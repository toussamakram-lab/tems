# Quick start

## Requirements

- Python **3.10, 3.11, 3.12 or 3.13**
- Linux, Windows or macOS. Detection runs anywhere; the network executors support Linux
  (`iptables`, `ip6tables`, `tc`), Windows (`netsh`, `NetQosPolicy`) and macOS
  (`pf`: `pfctl`, `dnctl`).
- For live response (`--execute`): root on Linux and macOS, an elevated Administrator
  shell on Windows.

## Install

=== "From source"

    ```bash
    git clone https://github.com/toussamakram-lab/tems.git
    cd tems
    python -m venv .venv
    source .venv/bin/activate          # Windows: .venv\Scripts\activate
    pip install --require-hashes -r requirements.lock   # hash-pinned dependencies
    pip install --no-deps -e .
    tems --version                                       # tems 1.4.0
    ```

=== "With make"

    ```bash
    make setup      # creates .venv, installs runtime + dev dependencies and TEMS
    make test
    make run
    ```

=== "Docker"

    ```bash
    docker build -t tems .
    docker run --rm -it tems                      # demo: synthetic data, EMCON phase
    docker run --rm -it -v "$PWD/data:/data" tems run --synthetic --phase transit
    ```

## First run: the demo

The `synthetic` collector generates realistic telemetry and injects exfiltration-like
bursts, so you can see the whole pipeline without touching anything real:

```bash
tems run --synthetic --phase emcon --iterations 60
```

Some injected attacks contact `198.51.100.42`, an entry in the example blocklist, so you
will also see **THREAT INTEL MATCH** panels.

You'll see:

1. a banner with the phase, collector, detector and **response mode** (`DRY-RUN`);
2. a live status panel (samples, anomalies, last score);
3. a **red panel** for each anomaly: the score, a table of the factors behind it
   (observed value, normal value, deviation), the triggered actions and the
   recommended one;
4. a `DRY-RUN` line showing what the executor *would* do;
5. a summary, including whether the audit chain is intact.

## Ask the operator first

```bash
tems run --synthetic --phase emcon --iterations 30 --interactive
```

Each anomaly ends with:

```text
Do you authorize isolate_network? [y/n]:
```

`y`/`yes` authorizes, `n`/`no` declines. If no answer can be read (closed input), the
action is **declined**. Every answer is written to the audit log as an
`operator_decision` entry linked to its anomaly.

## Monitor this host

```bash
tems run --phase garrison                     # train on 200 samples (1/s), then monitor
tems run --phase transit --baseline 600 --interval 0.5 --interactive
```

The baseline should reflect **normal** activity for the device and phase. Train when
the device is in a known-good state.

## Live response (`--execute`)

!!! danger "This changes the host"
    `--execute` turns dry runs into real firewall rules, traffic shaping and process
    termination. Test your policy in dry-run mode first, and keep a way back in to the
    device (console access, or `--allow-host` for your management address).

```bash
sudo tems run --phase emcon --execute --interactive --allow-host 10.10.0.1
```

| Action | Linux | Windows | macOS |
|---|---|---|---|
| `isolate_network` | `iptables`/`ip6tables` chains `TEMS_ISOLATE_IN/OUT`: drop everything except loopback and `--allow-host` | `netsh advfirewall` block rules `TEMS_ISOLATE_IN/OUT` (complement of the allow-list) | `pf` anchor `com.apple/tems.isolate`: pass `lo0` and `--allow-host`, drop the rest; existing connections are cut (state table flushed) |
| `throttle_network` | `tc` token bucket on the egress interface (`--interface`, `--throttle-kbit`) | `NetQosPolicy` `TEMS_THROTTLE` | `dnctl` dummynet pipe, fed by the `pf` anchor `com.apple/tems.throttle` (all interfaces, or `--interface`) |
| `kill_process` | Terminates the busiest non-protected process (graceful, then forced after 3 s) | same | same |
| `snapshot_evidence` | JSON snapshot of processes and connections in `--evidence-dir`, SHA-256 logged | same | same |
| `capture_forensics` | Incident bundle (process tree, connections, manifest), zipped, SHA-256 logged | same | same |
| `log`, `alert_operator` | Recorded in the audit log, shown to the operator | same | same |

TEMS never kills PID 0/1, itself, its parent, kernel threads or critical services
(`systemd`, `sshd`, `lsass.exe`, `csrss.exe`, `svchost.exe`, `launchd`, `WindowServer`, …).

On macOS, the `com.apple/` anchors are evaluated by the stock `/etc/pf.conf`, so nothing
in it needs editing. `tems restore` empties them and deletes the pipe; `pf` itself stays
enabled, because other software may rely on it.

Undo network isolation and throttling:

```bash
tems restore              # show what would be removed
sudo tems restore --execute
```

## Configure mission phases

Policies live in YAML (`config/policy_rules.yaml`, or `--config` / `TEMS_CONFIG`):

```yaml
version: 1
default_phase: garrison

threat_intel:
  require_confirmation: false        # blocklist hits isolate without asking (autonomous mode)

phases:
  emcon:
    description: Emission control. Any transmission can reveal position.
    anomaly_threshold: 0.55          # scores at or above this are anomalies
    high_score_threshold: 0.65       # at or above this, recommend containment first
    rules:
      - id: emcon-alert
        action: alert_operator
      - id: emcon-isolate-on-egress
        features: [net_bytes_sent, net_connections]   # only if these drove the score
        action: isolate_network
        require_confirmation: false  # may run without asking the operator
```

| Rule field | Meaning |
|---|---|
| `id` | Unique name, recorded in the audit log |
| `action` | `log`, `alert_operator`, `throttle_network`, `isolate_network`, `kill_process`, `snapshot_evidence` |
| `min_score` | Fire only at or above this score (default 0) |
| `features` | Fire only if one of these is among the top explained features (default: any) |
| `require_confirmation` | In autonomous mode, skip instead of running; in interactive mode the operator is always asked |

| Phase field | Meaning |
|---|---|
| `anomaly_threshold` | Scores at or above this are anomalies and the phase's rules are checked |
| `high_score_threshold` | Required. Scores at or above this are "very high"; must be ≥ `anomaly_threshold` and ≤ 1 |

Of all triggered actions, TEMS **recommends one**: at or above the phase's
`high_score_threshold` the most containing action (`isolate_network` first), otherwise
`alert_operator` first. Each phase escalates at its own level: in the example policy, EMCON
escalates at 0.65 and garrison at 0.85.

Check a policy before deploying it:

```bash
tems validate-config --config config/policy_rules.yaml
```

!!! tip "Score scale"
    Isolation Forest scores rarely exceed ~0.75, even for extreme outliers. On the
    synthetic data, normal samples score up to ~0.56 (99th percentile) and injected
    attacks ~0.59–0.69 (median ~0.62). Tune `anomaly_threshold`, `high_score_threshold`
    and `min_score` on your own baselines in dry-run mode.

## Per-phase baselines

What's normal depends on the phase: garrison traffic is heavy, EMCON is near-silent. TEMS
keeps **one model per mission phase** and scores each sample with the current phase's
model. Train each baseline while the device shows that phase's normal activity:

```bash
tems train --phase garrison --model-dir models          # at base
tems train --phase emcon --model-dir models             # during an EMCON rehearsal
tems run --phase emcon --model-dir models --interactive # loads models/*.joblib
```

- `tems run --model-dir DIR` loads every `<phase>.joblib` it finds. If the starting phase
  has no model, it trains one at startup and saves it there. `--retrain` forces retraining.
- If the agent switches to a phase without a baseline, it uses the default phase's
  baseline and warns once.
- Each model also remembers the remote IPs seen during training. Destinations that are
  new in a network anomaly are named as its subjects (see whitelisting below).

!!! warning "Model files are pickles"
    Only load model directories that you created, and keep them writable by administrators only.

## Local threat intel (blocklist)

`config/blocklist.txt` lists IPs and CIDR networks, one per line, with optional `# notes`.
Each sample's remote connections are checked **before** the ML model. A match:

- scores **1.0** and shows a red **THREAT INTEL MATCH** panel naming the IP, the process,
  the blocklist entry and its note;
- recommends **`isolate_network`** in every phase, even ones whose rules never isolate;
- runs without asking in autonomous mode, unless `threat_intel.require_confirmation: true`.

```bash
tems run --blocklist /etc/tems/blocklist.txt ...   # or TEMS_BLOCKLIST; --no-intel to disable
```

Matching is fully offline. The example entries use documentation address ranges
(RFC 5737/3849); replace them with your mission's indicators.

## Behavior detection

The ML model sees host counters, so a careful attacker who stays "low and slow" can
hide from it. Behavior detection looks at **what** happens instead, on every sample:

- **Process-launch rules** (`config/behavior_rules.yaml`, 19 by default): a shell started
  by a web or database server (directly or through another shell: each launch carries its
  **ancestry**, so `w3wp -> cmd -> powershell` still shows the web server), a script host
  started by Office, encoded PowerShell,
  `curl ... | sh` and `IEX (...DownloadString(...))` cradles, Mimikatz and LSASS dumps,
  shadow-copy deletion, disabled firewalls and antivirus, cleared event logs, new
  scheduled tasks and Run keys, reverse shells, scanners. Each rule has a severity and an
  ATT&CK technique.
- **New listening ports**: a TCP port that starts listening after start-up (or training)
  is reported once, e.g. a bind shell.
- **Beaconing**: a process that connects to the same IP on a regular timer
  (at least 6 times, jitter at most 15%, every 5 s to 1 h) is reported as C2 traffic,
  however little data it sends.
- **Persistence**: new or changed autostart entries, each with its ATT&CK technique: Run,
  RunOnce and Winlogon registry values, new services, scheduled tasks and Startup folders
  on Windows; cron, systemd units, init scripts, XDG autostart, `ld.so.preload` on Linux;
  LaunchAgents and LaunchDaemons on macOS; SSH `authorized_keys` and shell profiles on
  both. The system collector scans them every 10 s (`--autostart-interval`; one scan took
  about 13 ms on a Windows laptop, around 800 entries, reading only metadata); add your own
  files or folders with `--watch-path`, and see what is watched (and readable) with
  `tems list-autostarts`.
- **Discovery bursts**: one process running 4 or more different reconnaissance commands
  (`whoami`, `ipconfig`, `net`, `systeminfo`, `tasklist`, `netstat`...) within 2 minutes,
  the typical first minute of an intruder. Commands run through a fresh shell each
  (`cmd /c whoami`, as C2 implants and web shells do) are grouped by the program above the
  shell.
- **Lost telemetry**: if more processes start than the collector can buffer, the loss
  itself is reported, so a flood of launches cannot hide the one that matters.

A finding bypasses the ML model, shows a red **BEHAVIOR DETECTED** panel and is answered
according to the policy's `behavior` section:

```yaml
behavior:
  require_confirmation: true      # containment never runs unattended
  actions: {low: log, medium: alert_operator, high: alert_operator, critical: kill_process}
  evidence_from: high             # capture_forensics from this severity up
```

`kill_process` targets the detected process, and is refused if its PID now belongs to a
different process; for a finding that names no single process (beaconing, a listener
whose owner is unknown), nothing is killed. High and critical findings are handled even
during cooldown, are never silenced by the session whitelist (an attacker can choose a
process name), and a finding during training keeps that sample out of the baseline.

```bash
tems check-behavior-rules config/behavior_rules.yaml     # validate and list the rules
tems run --behavior-rules my_rules.yaml ...              # or TEMS_BEHAVIOR_RULES
tems run --no-behavior ...                               # disable it
tems run --synthetic --anomaly-rate 0 --behavior-rate 0.05 --iterations 300   # demo
```

A rule matches when **all** its conditions hold; a list means "any of":

```yaml
rules:
  - id: server-spawned-shell
    title: Shell started by a server process
    severity: high                       # low | medium | high | critical
    mitre_id: T1505.003
    mitre_name: "Server Software Component: Web Shell"
    match:
      ancestor_name: [nginx, httpd, w3wp]  # the parent or any process above it
      name: [sh, bash, cmd, powershell]    # case-insensitive, ".exe" optional
      # also: parent_name, path_contains, cmdline_contains, cmdline_regex (max 300
      # chars), user, sha256
```

**Renamed tools.** Process names are attacker-controlled, so TEMS does not rely on them
alone:

- a rule's `name` also matches the executable's **file name**, so changing only the
  displayed name (Linux `comm`, for example) does not evade it;
- every launch carries the **SHA-256** of its executable. Put known-bad hashes in the
  blocklist (one per line, like IPs) or in a STIX bundle (`file:hashes.'SHA-256'`): a
  match is reported as **Known-bad program started** (critical), whatever the file is
  called. Rules can also match `sha256: [...]`;
- **masquerading**: `svchost`, `lsass`, `sshd`, `launchd` and other system names running
  from outside their usual directories are reported (`masquerade:` in the rules file).

**Short-lived processes.** Launches are found by a watcher thread that lists the PIDs
every 50 ms (`--launch-interval`), independently of `--interval`, and reads each new
process's details at once. A one-shot command that exits between two samples is still
reported. When new processes appear, the PID list is checked again at once, so a child a
shell starts right away (`cmd /c whoami`) is caught too. Measured on a Windows laptop with
240 processes: 50 ms costs about 0.7% of one core and caught every process that lived
80 ms or more; `--launch-interval 0.02` costs about 4% and also caught 50 ms processes.
The fastest tools (`hostname`, `whoami` through `cmd /c`, about 30 ms) were seen about half
the time; a realistic reconnaissance session (`whoami /all`, `ipconfig /all`, `net user`,
`netstat -ano`, `tasklist /v`, `systeminfo`) was detected as a discovery burst in 3 runs
out of 3.

What remains: a renamed tool with an unknown hash and no tell-tale command line, and a
process that exits within a few tens of milliseconds, can still be missed. Keep the ML model and
threat intel on, and pair TEMS with OS-level auditing where the platform offers it.

## Whitelisting false positives

In `--interactive` mode, when the operator **declines** an action, TEMS offers:

```text
Add ip 203.0.113.7, process svc-update to whitelist for this session? [y/n]:
```

On `y`, these *subjects* are remembered for the rest of the run, and later anomalies whose
subjects are all whitelisted are **suppressed**. They are still recorded in the audit log
as `anomaly_suppressed`. Subjects are:

| Anomaly | Subjects |
|---|---|
| Blocklist match | The matched IP and its process |
| Network-driven (traffic, connections) | Remote IPs not seen in the phase's baseline, with their processes |
| Other (CPU, processes, disk) | The busiest process |

Blocklisted IPs can never be whitelisted. The whitelist is in memory only and starts
empty at every run.

## Store-and-forward sync

The audit log doubles as the outbound queue. `tems sync` sends entries the C2 hasn't
acknowledged yet, in batches, and records progress in `<audit log>.sync.json`:

```bash
tems sync --audit-log tems_audit.jsonl                  # simulated C2 (default)
tems sync --audit-log tems_audit.jsonl --status         # what's pending
tems sync --transport http --url https://c2.example/api/audit   # real HTTPS POST
```

| Result | Exit code | Meaning |
|---|---|---|
| `SYNCED` / `UP_TO_DATE` | 0 | Everything acknowledged |
| `QUEUED` / `PARTIAL` | 75 | Link down: *"DDIL detected, queuing logs"*. Retry later; nothing is lost |
| error | 1 | Audit chain broken (never forwarded) or the C2 rejected the data |

- The default **mock** transport simulates the C2 at `https://c2.military.local/api/audit`
  and transmits nothing. With `--link auto` it treats the link as up only if the C2 host
  name resolves; `--link up|down` forces either.
- The **http** transport requires `https://` and TLS 1.2+, always verifies the
  certificate and host name, and sends a bearer token from `TEMS_SYNC_TOKEN`. For a
  private C2 PKI, point `TEMS_SYNC_CA_FILE` at the CA bundle. A rejected certificate
  (expired, self-signed, wrong host) is an **error**, exit code 1, never a silent retry,
  because it may mean interception. Redirects are refused, so the token is never sent
  elsewhere. Its JSON body is `{"agent_id": ..., "entries": [...]}`.
- Run it from cron or a systemd timer. Exit code 75 tells the scheduler to retry.

## Automated forensics

`capture_forensics` builds an incident bundle for the anomaly that triggered it:

```text
evidence/20261123T125427Z_42/          # <UTC timestamp>_<anomaly seq>
├── processes.txt     process tree: pid [user] name: command line (children indented)
├── connections.txt   proto local remote status pid process
└── manifest.json     TEMS version, host/OS info, anomaly (score, explanation, phase,
                      recommended action, factors, threat-intel matches) + SHA-256 per file
evidence/20261123T125427Z_42.zip       # the folder, zipped
```

The zip's SHA-256 goes into the hash-chained audit log, so the bundle can later be
proven to be the one captured for that incident.

- **Evidence actions run alongside the main action.** If a phase's rules trigger
  `capture_forensics` or `snapshot_evidence`, they run next to the recommended action,
  even when the operator declines containment, because they only write files. A rule
  with `require_confirmation: true` runs only if the operator authorized the recommended action.
- **Rate-limited.** At most one capture per 60 s, so a sustained attack can't fill the disk.
- **Dry run** reports the exact folder and zip it *would* create, and writes nothing.
- The example policy captures forensics for every EMCON anomaly, and for exfiltration
  anomalies scoring at least 0.62.

## Deep packet inspection: replaying a PCAP

The `pcap` collector replays a capture file (`.pcap`/`.pcapng`) in fixed time windows
and extracts packet-level features that byte counters miss:

| Feature | What it catches |
|---|---|
| `pkt_rate` | Packets per second |
| `dns_query_length` | Average DNS query-name length: **DNS tunneling** hides data in long names |
| `unique_dest_ips` | Fan-out, scanning, C2 rotation |
| `tcp_syn_count` | Connection attempts: scans, connection storms |

Each window's destinations also feed the blocklist, so a beacon to a known C2 inside a
capture is caught at score 1.0.

```bash
python examples/generate_demo_pcap.py          # 2 min normal traffic, then 30 s of DNS tunneling
tems run --pcap examples/demo_dns_tunnel.pcap --phase transit --baseline 100
```

The first `--baseline` windows train the model; the rest are monitored until the capture
ends. On the demo capture, every tunneling window is flagged ("DNS query name length 28x
std above normal"), although the packet rate barely changes. Options: `--pcap-window SECONDS`
(default 1). Reading captures needs no libpcap/Npcap.

## Commander's Dashboard

A read-only web view of the audit log for the commander or a second operator:

```bash
tems dashboard --port 8080 --audit-log tems_audit.jsonl
# open http://127.0.0.1:8080/
```

It accepts only `localhost` (or the address it is bound to) in the `Host` header,
which blocks DNS-rebinding attacks from web pages. It refuses cross-origin requests and
rate-limits `/api/logs`. It shows the mission phase, a large **green/red audit-chain indicator** (red means
tampering or corruption), counters, the recent anomalies with their explanation,
recommended action, operator decision and actions run, and the event stream. It refreshes
every 2 s (`--refresh`). `GET /api/logs` returns the same data as JSON.

!!! warning "Exposing the dashboard"
    The dashboard binds to `127.0.0.1` by default. Bound to another address, it requires a
    **login token**: `TEMS_DASHBOARD_TOKEN` (32+ characters), or a random one printed once
    as a login URL. Opening `/?token=…` exchanges it for an `HttpOnly; SameSite=Strict`
    cookie. Use `--tls-cert`/`--tls-key` on any untrusted network, or the token and the
    audit data travel in clear.

The page is self-contained: its stylesheet and script are served with it, and it loads
nothing from the internet, so it looks the same on a disconnected device. Its
Content-Security-Policy allows only that stylesheet and script (per-request nonce).

## Deploy as a service

Train the baselines for the phases you'll use first, so the service doesn't spend its first
minutes learning, then install the service. Responses stay **dry run** until you add `--execute`.

=== "Linux (systemd)"

    ```bash
    # 1. Install TEMS under /opt/tems with its own virtual environment
    sudo git clone https://github.com/toussamakram-lab/tems.git /opt/tems
    sudo python3 -m venv /opt/tems/.venv
    sudo /opt/tems/.venv/bin/pip install --require-hashes -r /opt/tems/requirements.lock
    sudo /opt/tems/.venv/bin/pip install --no-deps /opt/tems

    # 2. Configuration (root-only)
    sudo install -d -m 0750 /etc/tems
    sudo install -m 0640 /opt/tems/config/policy_rules.yaml /opt/tems/config/blocklist.txt /etc/tems/

    # 3. Baselines, recorded while the device shows each phase's normal activity
    sudo install -d -m 0700 /var/lib/tems
    sudo /opt/tems/.venv/bin/tems train --config /etc/tems/policy_rules.yaml \
         --phase transit --model-dir /var/lib/tems/models \
         --audit-log /var/lib/tems/tems_audit.jsonl

    # 4. Agent service + store-and-forward sync every 5 minutes
    sudo install -m 0644 /opt/tems/deploy/tems.service /opt/tems/deploy/tems-sync.service \
         /opt/tems/deploy/tems-sync.timer /etc/systemd/system/
    sudo systemctl daemon-reload
    sudo systemctl enable --now tems.service tems-sync.timer

    # Operate
    systemctl status tems
    journalctl -u tems -f
    sudo /opt/tems/.venv/bin/tems verify-log /var/lib/tems/tems_audit.jsonl
    ```

    `deploy/tems.service` runs `tems run --phase transit` as a hardened unit:
    - It is read-only except for `/var/lib/tems`.
    - Its capabilities are limited to network administration, kill and process inspection.
    - It has no home access and a private `/tmp`.
    - It restarts on failure.

    To enable live response, add `--execute --allow-host <C2 relay>` to `ExecStart`
    (`sudo systemctl edit --full tems`). `tems-sync.timer` treats exit code 75 (link down)
    as success.

=== "Windows (service)"

    From an **elevated** PowerShell in the repository, after `make setup` (or creating
    `.venv` and installing `requirements.lock`, which includes pywin32):

    ```powershell
    .\.venv\Scripts\tems.exe train --phase transit --model-dir C:\ProgramData\TEMS\models
    .\deploy\install_windows_service.ps1                    # install + start, dry run
    .\deploy\install_windows_service.ps1 -Action Status
    Get-Content C:\ProgramData\TEMS\logs\tems-service.log -Wait

    # Live response, a different phase, extra arguments:
    .\deploy\install_windows_service.ps1 -Action Uninstall
    .\deploy\install_windows_service.ps1 -Phase emcon -Execute -ExtraArgs '--allow-host','10.10.0.1'
    ```

    The script registers the `TEMS` service with `sc.exe`. It:
    - starts automatically as LocalSystem;
    - restarts on failure;
    - stores state in `C:\ProgramData\TEMS`, restricted to SYSTEM and Administrators
      (config, models, audit log, evidence, logs).

    `sc.exe` can only start programs that implement the Windows service protocol, so the
    service runs `deploy\tems_service_host.py` rather than `tems.exe` directly. The host
    (`tems.winservice`, built on pywin32) supervises `tems run`, restarts it with back-off
    if it exits, and stops it cleanly when the service stops.

## MITRE ATT&CK mapping

Every anomaly carries a *possible* ATT&CK technique, shown in the console panel, the
dashboard and the After-Action Report, e.g. `[T1048.003] DNS tunneling`:

| Feature | Technique |
|---|---|
| `dns_query_length` | T1048.003 Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol (DNS tunneling) |
| `tcp_syn_count`, `unique_dest_ips` | T1046 Network Service Discovery |
| `net_connections` | T1071 Application Layer Protocol (C2 beaconing) |
| `net_bytes_sent` | T1041 Exfiltration Over C2 Channel |
| `net_bytes_recv` | T1105 Ingress Tool Transfer |
| `cpu_percent` | T1496 Resource Hijacking |
| `disk_write_bytes` | T1074 Data Staged |
| `pkt_rate` | T1498 Network Denial of Service |

- **How it's chosen:** the technique of the most influential *mappable* feature. Memory
  use and process count are not mapped.
- **It's a lead, not a verdict:** a statistical deviation is consistent with the
  technique, but doesn't prove it. That's why it's labelled "possible".
- **Threat-intel matches** use the indicator's own technique from STIX. Plain blocklist
  entries default to T1071 (C2 communication).
- **Plugins** register their own mappings with `tems.mitre.register_technique()`.

## STIX 2.1 threat intel

TEMS reads STIX 2.1 bundles, the standard format for exchanging threat intelligence,
alongside (or instead of) the text blocklist:

```bash
tems run --phase emcon --stix config/demo_stix.json            # repeatable; env TEMS_STIX
tems run --phase emcon --stix feed.json --no-intel             # --no-intel disables all intel
```

```text
STIX demo_stix.json: 1 IP indicators from 2 STIX indicators (observables ignored: domain-name)
```

- **Indicators used:** `indicator` objects with `pattern_type: "stix"` whose pattern
  compares an IP:
  - `[ipv4-addr:value = '198.51.100.42']`
  - `[ipv6-addr:value = …]`
  - `[network-traffic:dst_ref.value = …]` or `src_ref`
  - `ISSUBSET '203.0.113.0/24'` for CIDR ranges

  Compound patterns (`OR`/`AND`) contribute all of their addresses.
- **Skipped (and counted):** revoked, expired (`valid_until`) and not-yet-valid
  (`valid_from`) indicators. Non-IP observables, such as domains, URLs and file hashes,
  are also skipped and counted: TEMS matches network endpoints only.
- **Technique:** the indicator's own `external_references` (`source_name: mitre-attack`),
  or an `indicates` relationship to an `attack-pattern`.
- **Validation:** the bundle is checked with the official `stix2` library. An invalid
  bundle stops `tems run` with a one-line error. A valid bundle with no `objects` loads
  as an empty feed (before 1.2.1 it crashed the agent at startup).

`config/demo_stix.json` contains an example C2 relay, `198.51.100.42`, linked to
T1071.001 (Web Protocols), plus a domain indicator to show how skipped indicators are reported.

## Commander's-eyes-only evidence (RSA + AES)

Forensic evidence can be encrypted so that **only the Commander can read it**: a
captured device holds only the *public* key and cannot decrypt its own evidence.

```bash
# 1. On a trusted machine (not the device): create the Commander key pair
export TEMS_COMMANDER_PASSPHRASE='…'          # or you will be prompted
tems generate-keys --out-dir keys/            # RSA-4096; private key encrypted (PKCS#8, AES-256)

# 2. On each device: deploy only the public key
export TEMS_COMMANDER_PUBKEY=/etc/tems/commander_public.pem
tems run --phase emcon --execute ...
```

The banner then shows `Evidence: encrypted for Commander key SHA256:…`. For every
`capture_forensics` or `snapshot_evidence`:

1. A fresh random **AES-256** key encrypts the bundle with **GCM**. This is streamed,
   so large bundles never stall the agent, and it is tamper-evident.
2. The AES key is encrypted with the Commander's **RSA public key** (OAEP, SHA-256).
3. Only `evidence/<timestamp>_<seq>.zip.enc` and `<timestamp>_<seq>.key.enc` are
   written. The zip is built in memory, so no plaintext evidence ever touches the disk.
4. The audit log records the encryption scheme, the Commander key fingerprint, the
   SHA-256 of the `.zip.enc`, and the SHA-256 of the plaintext zip.

If `TEMS_COMMANDER_PUBKEY` is set but unreadable, not RSA, or smaller than 3072 bits,
TEMS **refuses to start** rather than write evidence in clear.

**Decrypting (Commander):**

```bash
tems decrypt-evidence evidence/20261123T125427Z_42.zip.enc --key keys/commander_private.pem
# -> evidence/20261123T125427Z_42.zip, and its SHA-256
```

Compare the printed SHA-256 with `plaintext_sha256` in the matching `action_executed`
entry of the audit log (or in the After-Action Report): if they match, this is exactly
the evidence captured for that incident. A modified file fails GCM authentication, and
nothing is written. A key that doesn't match is refused.

??? note "Decrypting without TEMS"
    The format is documented so evidence stays recoverable without TEMS:

    - `.key.enc` is the AES key, RSA-OAEP(MGF1-SHA256, SHA-256) encrypted.
    - `.zip.enc` is `b"TEMSENC1"` + 12-byte nonce + ciphertext + 16-byte GCM tag, with
      associated data `b"TEMSENC1" + b"SHA256:<public key fingerprint>"`.

    See `tems/commander.py` (`decrypt_evidence`) for a reference implementation.

## Strict policy validation

The policy is validated with a strict schema (Pydantic). Unknown keys, missing fields,
wrong types, out-of-range thresholds, duplicate rule IDs and an unknown `default_phase`
are all rejected, and **every** problem is listed with its location:

```text
$ tems validate-config --config my_policy.yaml
Error: invalid my_policy.yaml (2 problems):
  - phases.emcon.anomaly_threshold: required field is missing
  - phases.emcon.anomaly_thresholds: unknown field (did you mean 'anomaly_threshold'?)
```

Rule features that no built-in collector produces (e.g. `net_byte_sent`) are reported as
**warnings** with a suggestion. They are not errors, because a plugin might provide that
feature.

## Cooldown (circuit breaker)

A flood of anomalies (a DoS, or a misbehaving process) could exhaust the CPU and flood
the audit log. The policy's `cooldown` section configures a circuit breaker:

```yaml
cooldown:
  enabled: true
  max_anomalies: 30       # more than 30 anomalies...
  window_seconds: 60      # ...within 60 s (sample time)...
  duration_seconds: 120   # ...pauses ML detection for 120 s
```

When it trips, TEMS:

- logs a single `cooldown_triggered` event (`COOLDOWN TRIGGERED: High anomaly rate`);
- shows **COOLDOWN** in the console status and the dashboard;
- skips the ML model for every sample until the cooldown ends;
- logs `cooldown_ended` at the end, with the number of samples skipped.

!!! warning "Why threat intel stays on"
    A circuit breaker can be abused: flood the sensor with noise, then attack while it
    rests. So matching against threat intel (cheap, high-confidence) continues during
    cooldown. The **first** match of each cooldown is handled in full (alert, audit,
    response); later ones are only counted, so the log can't be flooded that way either.

## Anti-tamper watchdog

```bash
tems run --phase emcon --model-dir models --watchdog
```

The command runs as a **watchdog**: it starts the real agent as a child process with
the same options (minus `--watchdog`) and monitors it. If the agent dies unexpectedly
(killed, crashed), the watchdog:

1. records `CRITICAL: Agent process killed. Restarting in 5 seconds.` in the audit log,
   with the exit code and PID;
2. waits 5 seconds;
3. starts the agent again.

Ctrl-C (or `SIGTERM`) stops the agent gracefully, then the watchdog.

- **No pointless restarts:** a normal end (exit 0), a configuration or usage error
  (exit 2) and an interrupt (exit 130) are not restarted. A crash loop, where the agent
  fails 5 times each within 30 s of starting, stops the watchdog instead of restarting
  forever.
- **Isolated child:** it runs as `python -I -m tems run …` with the same interpreter
  and the watchdog's privileges (no escalation), so `PATH` or `PYTHONPATH` cannot swap
  the code. It is marked so it never starts a watchdog of its own.
- **Its own protection:** the watchdog doesn't restart *itself*. Run it under systemd
  (`Restart=on-failure`) or the Windows service, which restart it.

## Forward-secure audit log (unforgeable history)

The hash chain shows edits, but an attacker with write access could rebuild the whole
chain. Forward-secure MACs stop that:

```bash
tems init-audit-mac --state /var/lib/tems/mac.state --export-key k0.hex
# move k0.hex OFF the device (to the auditor / C2), then:
export TEMS_AUDIT_MAC_STATE=/var/lib/tems/mac.state
tems run ...
# later, the auditor verifies with K0:
tems verify-log tems_audit.jsonl --mac-key k0.hex
```

How it works:

- Each entry is authenticated with a key that is then evolved one-way, and the old key is
  overwritten.
- Someone who takes over the device learns only the *current* key. Every earlier entry
  stays unforgeable: altering, inserting, deleting or reordering one is detected, even
  after re-hashing the chain.
- `tems sync` also checks that entries the C2 already acknowledged were not rewritten or
  truncated locally.
- Entries written *after* a compromise are not protected, which is why frequent syncs matter.

## Installation integrity

```bash
tems sign-installation --key keys/plugin_signing_private.pem   # at deployment time
export TEMS_INTEGRITY_PUBKEY=<base64 public key>
tems verify-installation                                       # or just: tems run ...
```

The key is the one from `tems generate-plugin-keys` and is passphrase-protected:
`sign-installation` asks for the passphrase, or reads `TEMS_SIGNING_PASSPHRASE`.

`sign-installation` precompiles bytecode and signs a manifest of every file in the
installed `tems` package, `.pyc` files included. With `TEMS_INTEGRITY_PUBKEY` set,
`tems run` refuses to start if any file was modified, removed or **added**. Re-sign after
upgrading TEMS or Python. A root attacker can also modify the checker itself; see the
[threat model](threat_model.md).

## Hash-pinned dependencies

`requirements.lock` (runtime) and `requirements-dev.lock` (development) pin every package,
for all supported platforms and Python versions, with the SHA-256 of every file:

```bash
pip install --require-hashes -r requirements.lock   # production / Docker
make lock                                           # regenerate after editing requirements*.txt
```

A package whose content doesn't match its pinned hash is refused. CI fails if the locks
are out of date.

## Plugin signing

See [Writing plugins → Signing plugins](plugins.md#signing-plugins-ed25519):
`tems generate-plugin-keys`, `tems sign-plugin`, and `TEMS_PLUGIN_PUBKEY` on agents.

## Encrypting the audit log at rest

The audit log reveals a lot: processes, IPs, phases, operator decisions. On a device that
may be captured, encrypt it:

```bash
tems generate-key -o /etc/tems/audit.key  # owner-only file (Windows: restrict with icacls)
tems generate-key --print                 # show it on screen (lands in scrollback!)
tems generate-key > /run/secret-store     # stdout is fine when redirected

export TEMS_AUDIT_KEY=<key>               # PowerShell: $env:TEMS_AUDIT_KEY = '<key>'
# or point at the file:  export TEMS_AUDIT_KEY_FILE=/etc/tems/audit.key
tems run --phase emcon ...
```

- **What's encrypted:** each entry's event type and payload, with Fernet
  (AES-128-CBC + HMAC-SHA256). Only `seq`, `ts` and the chain hashes stay in clear.
- **Integrity without the key:** the hash chain covers the stored ciphertext, so
  `tems verify-log`, the dashboard indicator and the C2 can all check integrity without
  the key. A forged entry fails twice: the chain breaks, and Fernet's own authentication
  rejects it.
- **Content needs the key:** `tems report`, the dashboard tables, and any reading of entries.
- **Fail-closed:** a log that contains encrypted entries refuses new writes without the
  key, so a missing variable can never silently downgrade it to plaintext.
- **Key rotation:** set `TEMS_AUDIT_KEY=<new>,<old>`. The first key encrypts; all of
  them can decrypt.
- **Sync** forwards the stored records as they are, so entries stay encrypted on the link.

!!! danger "Keep the key"
    Without the key, encrypted entries cannot be read by anyone, including you. Store a
    copy offline (e.g. in the unit's key-management procedure).

Services: uncomment `TEMS_AUDIT_KEY_FILE` in `deploy/tems.service`, or pass
`-AuditKeyFile` to `deploy/install_windows_service.ps1`. The installer copies the key into
the protected work directory and sets it in the service's environment, never on its command line.

## After-Action Report

```bash
tems report --audit-log tems_audit.jsonl --output mission_report.html --title "Op NIGHT OWL"
```

This writes a **standalone HTML** file (no scripts, no external resources) that opens
offline, prints cleanly and can be attached to a debrief. It contains:

- mission window and **duration**, runs, phases visited;
- **samples processed**, **anomalies**, **threat-intel hits** and suppressed anomalies;
- **operator decisions**: authorized vs declined, and whitelisting;
- actions taken (executed / dry-run / failed);
- a table of all **forensic evidence** with its **SHA-256**;
- the anomalies, highest score first;
- the audit-chain verdict, shown as a prominent banner.

`tems run` records `run_started`/`run_summary` entries and a `heartbeat` every 300
samples. If a run is killed (power loss, a Windows service stop), its sample count is
shown as a minimum. `SIGTERM` (e.g. `systemctl stop`) ends a run gracefully, with a
summary. The command exits 1 if the chain is broken, and 2 if the log is encrypted and
no key is set.

## Calibrating thresholds for a device

Normal activity scores differently on every device. `tems train` measures this: after
training, it scores `--holdout` fresh samples (default 30) and suggests an
`anomaly_threshold` just above their 99th percentile:

```text
│ Phase │ Samples │ Normal score p99 / max │ Policy threshold │ Suggested │
│ emcon │      60 │            0.64 / 0.65 │             0.55 │      0.65 │
Normal activity on this device reaches the anomaly threshold of emcon: expect false positives.
```

Copy the policy and raise the phase's `anomaly_threshold` (and `high_score_threshold`,
which must stay at or above it) towards the suggestion. A longer baseline, recorded with
the device's usual applications running, narrows the normal range. Blocklist matches don't
depend on thresholds: they always score 1.0.

## Live demo: catching a simulated attack

`examples/live_attack_sim.py` attacks **this machine**, harmlessly:

- it keeps TCP connection attempts open to the blocklisted `198.51.100.42`
  (a documentation address that is never routed, so they just time out);
- then it loads the CPU for a few seconds;
- it cleans up on exit or Ctrl-C;
- it refuses non-documentation targets unless `--allow-any-target` is given.

```powershell
# Before the session: learn this laptop's quiet EMCON behaviour (~2.5 min) and calibrate
tems train --phase emcon --model-dir models --baseline 120 --holdout 30
#   -> set emcon's anomaly_threshold to the suggested value in a copy of the policy

# Terminal 1: the sentinel
tems run --phase emcon --model-dir models --config my_policy.yaml

# Terminal 2: the red team (after TEMS shows "monitoring")
python examples/live_attack_sim.py
```

What the audience sees:

| Attack stage | TEMS response | Reliability |
|---|---|---|
| `[RED TEAM] Simulating C2 Beaconing to blocklisted IP...` | Red **THREAT INTEL MATCH** panel: score 1.00, `198.51.100.42` by `python.exe`, recommended `isolate_network` (dry run lists the firewall commands) | Deterministic: caught every sample in rehearsals |
| `[RED TEAM] Spiking CPU...` | **ANOMALY DETECTED**: "running processes 16x, CPU load 6x std above normal" | Best effort: on a laptop the spike scores about 0.58–0.66, overlapping normal noise; caught at a threshold near 0.60, less often at 0.65 |

Afterwards: `tems report -o mission_report.html` and `tems dashboard`.

Tips:

- Start the attack only after TEMS has finished training. A beacon during training is
  still caught and kept out of the baseline, but the audience sees it before the monitoring view.
- Skip `--interactive` for the live part, or every noisy sample will ask a question. Show
  the human-in-the-loop flow separately on `--synthetic` data.
- For a clean machine-learning showcase, replay the DNS-tunneling capture
  (`tems run --pcap examples/demo_dns_tunnel.pcap --phase transit --baseline 100`). Its
  attack windows separate clearly from normal traffic.
- Never combine the simulator with `--execute`, unless you want the laptop's network
  really isolated (undo with `tems restore --execute`).

## Troubleshooting

Errors are reported in one line, without a Python traceback. To diagnose a problem,
re-run with `TEMS_DEBUG=1` to see the full traceback. Run `make security` for the same
checks as CI: `bandit`, `mypy --strict` and `pip-audit`.

## Verify the audit log

```bash
tems verify-log tems_audit.jsonl                     # exit code 0 = intact, 1 = tampered or corrupted
tems verify-log tems_audit.jsonl --mac-key k0.hex    # also checks the forward-secure MACs
```

## CLI reference

```text
tems run              Monitor, explain and respond (per-phase baselines, threat intel)
tems train            Learn per-phase baselines and save them to a model directory
tems sync             Store-and-forward the audit log to the C2
tems dashboard        Serve the Commander's Dashboard (read-only web view)
tems report           Write the standalone HTML After-Action Report
tems generate-key     Create a key for encrypting the audit log (TEMS_AUDIT_KEY)
tems generate-keys    Create the Commander RSA key pair for evidence encryption
tems generate-plugin-keys  Create the (passphrase-protected) Ed25519 signing key pair
tems sign-plugin      Sign a plugin file (writes <plugin>.py.sig)
tems init-audit-mac   Provision forward-secure MACs for the audit log
tems sign-installation / verify-installation   Sign / check TEMS's own files
tems decrypt-evidence Decrypt Commander's-eyes-only evidence
tems restore          Remove TEMS network isolation and throttling
tems verify-log       Check an audit log's hash chain (and MACs with --mac-key)
tems validate-config  Validate a policy file and show its phases and thresholds
tems check-behavior-rules  Validate a behavior rules file and list its rules
tems list-autostarts       Show the autostart locations watched on this host
tems plugins          List collector and detector plugins
```

Common `run` options:

| Option | Default | Description |
|---|---|---|
| `--config, -c FILE` | `config/policy_rules.yaml` | Policy file (env `TEMS_CONFIG`) |
| `--phase, -p PHASE` | policy default | Starting mission phase |
| `--collector NAME` / `--synthetic` | `system` | Telemetry source plugin |
| `--pcap FILE` / `--pcap-window S` | – / 1.0 | Replay a capture with DPI features |
| `--detector NAME` | `isolation_forest` | Detection plugin |
| `--plugin-dir DIR` | – | Load plugin files (repeatable) |
| `--baseline N` | 200 | Baseline samples (when a phase baseline is trained) |
| `--model-dir DIR` | – | Per-phase models to load/save (env `TEMS_MODEL_DIR`) |
| `--retrain` | off | Retrain the starting phase even if a model exists |
| `--blocklist FILE` | `config/blocklist.txt` if present | IOC blocklist (env `TEMS_BLOCKLIST`) |
| `--stix FILE` | – | STIX 2.1 bundle of indicators (repeatable; env `TEMS_STIX`) |
| `--no-intel` | off | Disable all threat-intel matching |
| `--behavior-rules FILE` | `config/behavior_rules.yaml` if present | Process-launch rules (env `TEMS_BEHAVIOR_RULES`) |
| `--no-behavior` | off | Disable behavior detection (rules, persistence, new listeners, beaconing) |
| `--launch-interval S` | 0.05 | Seconds between checks for new processes (lower catches shorter ones) |
| `--autostart-interval S` | 10 | Seconds between scans of autostart locations; 0 turns persistence telemetry off |
| `--watch-path PATH` | none | Also report new or changed files here (repeatable; folders recursively) |
| `--behavior-rate R` | 0 | Synthetic only: share of samples with a malicious process launch, plus a beacon |
| `--watchdog` | off | Supervise the agent and restart it if it is killed |
| `--ioc-rate R` | 0.25 | Synthetic only: share of attacks that contact a blocklisted IP |
| `--iterations N` | 0 (forever) | Samples to monitor |
| `--interval S` | 1.0 | Seconds between samples (real-time collectors) |
| `--explain` | `auto` | `auto`, `shap` or `zscore` |
| `--interactive, -i` | off | Ask before each action |
| `--execute` | off | Make real changes |
| `--allow-host IP/CIDR` | – | Stays reachable during isolation (repeatable) |
| `--interface IFACE` | auto | Interface to throttle (Linux) |
| `--throttle-kbit N` | 256 | Egress limit |
| `--evidence-dir DIR` | `evidence` | Snapshot location |
| `--audit-log FILE` | `tems_audit.jsonl` | Audit log (env `TEMS_AUDIT_LOG`) |
| `--no-dashboard` | – | Disable the live status panel |
| `--log-level` | `WARNING` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |

Run `tems run --help` for the full list.
