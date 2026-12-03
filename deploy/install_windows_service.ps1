<#
.SYNOPSIS
    Install, remove or control TEMS as a Windows service (sc.exe).

.DESCRIPTION
    Registers the "TEMS" service with sc.exe. The service runs
    deploy\tems_service_host.py under the base Python interpreter; the host
    (tems.winservice, pywin32) supervises `tems run ...` and restarts it if it
    exits. State lives in -WorkDir (default C:\ProgramData\TEMS), which is
    restricted to SYSTEM and Administrators:

        config\policy_rules.yaml, config\blocklist.txt   (copied on first install)
        models\<phase>.joblib                             (per-phase baselines)
        tems_audit.jsonl                                  (audit log)
        evidence\                                         (forensic bundles)
        logs\tems-service.log                             (agent output)

    Responses are DRY RUN unless -Execute is given. With -AuditKeyFile (a file from
    `tems generate-key -o`), the audit log is encrypted at rest; the key file is
    copied into WorkDir\config (SYSTEM/Administrators only) and passed to the service as
    TEMS_AUDIT_KEY_FILE, never on the command line.

.EXAMPLE
    # From an elevated PowerShell in the repository root:
    .\deploy\install_windows_service.ps1                       # install + start, dry run
    .\deploy\install_windows_service.ps1 -Phase emcon -Execute -ExtraArgs '--allow-host','10.10.0.1'
    .\deploy\install_windows_service.ps1 -Action Status
    .\deploy\install_windows_service.ps1 -Action Uninstall
#>
[CmdletBinding()]
param(
    [ValidateSet('Install', 'Uninstall', 'Start', 'Stop', 'Status')]
    [string]$Action = 'Install',
    [string]$ServiceName = 'TEMS',
    [string]$Venv = (Join-Path $PSScriptRoot '..\.venv'),
    [string]$WorkDir = (Join-Path $env:ProgramData 'TEMS'),
    [string]$Phase = 'transit',
    [switch]$Execute,
    [string]$AuditKeyFile = '',
    [string[]]$ExtraArgs = @()
)

$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated (Administrator) PowerShell.'
    }
}

function Invoke-Sc([string]$Arguments) {
    # Start-Process passes the line verbatim, so sc.exe sees binPath's escaped quotes
    # exactly as written (Windows PowerShell 5.1 mangles embedded quotes otherwise).
    $out = Join-Path $env:TEMP "tems-sc-$PID.txt"
    $p = Start-Process -FilePath "$env:SystemRoot\System32\sc.exe" -ArgumentList $Arguments `
        -NoNewWindow -Wait -PassThru -RedirectStandardOutput $out
    $text = Get-Content $out -Raw -ErrorAction SilentlyContinue
    Remove-Item $out -ErrorAction SilentlyContinue
    if ($p.ExitCode -ne 0) { throw "sc.exe $($Arguments.Split(' ')[0]) failed ($($p.ExitCode)): $text" }
    return $text
}

function Quote([string]$Value) {
    # Quote one argument for the service command line (escaped for sc.exe's parser).
    # Trailing backslashes are dropped: before \" they would escape the quote.
    '\"' + $Value.Replace('"', '').TrimEnd('\') + '\"'
}

function Install-Tems {
    Assert-Admin
    $repo = Resolve-Path (Join-Path $PSScriptRoot '..')
    $venvPath = Resolve-Path $Venv -ErrorAction SilentlyContinue
    if (-not $venvPath) { throw "Virtual environment not found at $Venv. Run 'make setup' or create it first." }
    $venvPython = Join-Path $venvPath 'Scripts\python.exe'
    $temsExe = Join-Path $venvPath 'Scripts\tems.exe'
    foreach ($f in $venvPython, $temsExe) { if (-not (Test-Path $f)) { throw "Missing $f; install TEMS into the venv (pip install -e .)." } }

    & $venvPython -c 'import win32service' 2>$null
    if ($LASTEXITCODE -ne 0) { throw "pywin32 is missing: & '$venvPython' -m pip install pywin32" }
    $basePython = (& $venvPython -c 'import sys; print(getattr(sys, "_base_executable", sys.executable))').Trim()
    $hostScript = Join-Path $repo 'deploy\tems_service_host.py'

    # Working directory, restricted to SYSTEM and Administrators.
    foreach ($d in 'config', 'models', 'evidence', 'logs') { New-Item -ItemType Directory -Force (Join-Path $WorkDir $d) | Out-Null }
    & icacls $WorkDir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
    foreach ($f in 'policy_rules.yaml', 'blocklist.txt') {
        $target = Join-Path $WorkDir "config\$f"
        if (-not (Test-Path $target)) { Copy-Item (Join-Path $repo "config\$f") $target }
    }

    $temsArgs = @('run', '--phase', $Phase, '--no-dashboard', '--log-level', 'INFO',
        '--config', (Join-Path $WorkDir 'config\policy_rules.yaml'),
        '--blocklist', (Join-Path $WorkDir 'config\blocklist.txt'),
        '--model-dir', (Join-Path $WorkDir 'models'),
        '--audit-log', (Join-Path $WorkDir 'tems_audit.jsonl'),
        '--evidence-dir', (Join-Path $WorkDir 'evidence'))
    if ($Execute) { $temsArgs += '--execute' }
    $temsArgs += $ExtraArgs

    $parts = @((Quote $basePython), (Quote $hostScript), '--venv', (Quote $venvPath), '--workdir', (Quote $WorkDir), '--')
    $parts += $temsArgs | ForEach-Object { Quote $_ }
    $binPath = $parts -join ' '

    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        throw "Service '$ServiceName' already exists. Run with -Action Uninstall first."
    }
    Invoke-Sc "create $ServiceName binPath= `"$binPath`" start= auto obj= LocalSystem DisplayName= `"TEMS Tactical Edge Mission-Aware Sentinel`"" | Out-Null
    Invoke-Sc "description $ServiceName `"Offline-first anomaly detection and mission-aware response (TEMS).`"" | Out-Null
    # Restart the host if it ever crashes (the host itself restarts a crashed agent).
    Invoke-Sc "failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/300000" | Out-Null
    Invoke-Sc "failureflag $ServiceName 1" | Out-Null

    if ($AuditKeyFile) {
        $keyTarget = Join-Path $WorkDir 'config\audit.key'
        Copy-Item -LiteralPath $AuditKeyFile -Destination $keyTarget -Force
        # Service environment (REG_MULTI_SZ), read by the SCM when it starts the host.
        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
        New-ItemProperty -Path $regPath -Name 'Environment' -PropertyType MultiString `
            -Value @("TEMS_AUDIT_KEY_FILE=$keyTarget") -Force | Out-Null
        Write-Host "Audit log encryption enabled (key copied to $keyTarget)."
    }

    Write-Host "Installed service '$ServiceName' (state in $WorkDir)."
    if (-not $Execute) { Write-Host 'Responses are DRY RUN. Re-install with -Execute once the policy is tuned.' -ForegroundColor Yellow }
    if (-not (Test-Path (Join-Path $WorkDir "models\$Phase.joblib"))) {
        Write-Host "No '$Phase' baseline yet: the service will spend the first ~200 s learning one." -ForegroundColor Yellow
        Write-Host "Tip: & '$temsExe' train --phase $Phase --model-dir '$WorkDir\models'"
    }
    Invoke-Sc "start $ServiceName" | Out-Null
    Write-Host "Started. Logs: $WorkDir\logs\tems-service.log"
}

function Uninstall-Tems {
    Assert-Admin
    if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) { Write-Host "Service '$ServiceName' is not installed."; return }
    try { Invoke-Sc "stop $ServiceName" | Out-Null; Start-Sleep -Seconds 3 } catch { Write-Verbose $_ }
    Invoke-Sc "delete $ServiceName" | Out-Null
    Write-Host "Removed service '$ServiceName'. Data in $WorkDir was kept."
    Write-Host 'If an isolation rule is still active, lift it with: tems restore --execute'
}

switch ($Action) {
    'Install'   { Install-Tems }
    'Uninstall' { Uninstall-Tems }
    'Start'     { Assert-Admin; Invoke-Sc "start $ServiceName" | Out-Null; Write-Host 'Started.' }
    'Stop'      { Assert-Admin; Invoke-Sc "stop $ServiceName" | Out-Null; Write-Host 'Stopping.' }
    'Status'    { Invoke-Sc "query $ServiceName"; Invoke-Sc "qc $ServiceName" }
}
