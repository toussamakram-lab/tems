# Changelog

All notable changes to TEMS are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and TEMS
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Refreshed hash-pinned lock files (cryptography 51.0.1, idna 3.21).

## [1.5.0] - 2026-12-04

TEMS now sees how an attacker stays and looks around: changes to autostart locations
(persistence), the full ancestry of each process, and bursts of reconnaissance commands.
Verified on a live Windows host with no false positives.

### Added

- **Persistence telemetry and detection** (`tems.autostart`): the system collector scans
  autostart locations every 10 s (`--autostart-interval`) and reports new or changed
  entries, each with its ATT&CK technique: Run/RunOnce and Winlogon registry values, new
  services (Windows' per-user service copies are recognised), scheduled tasks and Startup
  folders; cron, systemd units, init scripts, XDG autostart and `ld.so.preload`;
  LaunchAgents/LaunchDaemons; SSH `authorized_keys` and shell profiles. Only metadata is
  read, bounded and sanitised. `--watch-path` adds locations; `tems list-autostarts` shows
  what is watched and readable. Rules file section `persistence:` (severity per category,
  ignore list).
- **Process ancestry**: each launch carries up to 4 ancestors above its parent (checked by
  start time, so a reused PID never lends its name), and rules can match `ancestor_name`.
  The web-shell and Office rules use it, so `w3wp -> cmd -> powershell` is caught.
- **Discovery bursts**: 4 or more different reconnaissance commands from one process within
  2 minutes (`discovery_burst:`); commands run through a fresh shell each, as C2 implants
  do, are grouped by the program above the shell.
- **Lost telemetry is reported**: launches dropped because the buffer was full raise a
  `lost-launches` finding (`lost_launches:`).

### Changed

- The launch watcher reads each new process's volatile details first and checks the PID
  list again at once while new processes keep appearing, so a child started right away
  by a shell (`cmd /c whoami`) is caught more often.
- Findings show the full ancestry (`started by cmd.exe < w3wp.exe < ...`).

## [1.4.0] - 2026-12-03

TEMS now detects attacks by what processes do, not only by statistical anomalies: rules on
process launches, new listening ports, beaconing, renamed and masquerading tools, and
known-bad file hashes. Verified on a live Windows host with no false positives.

### Added

- **Behavior detection** (`tems.behavior`), run on every sample before the ML model:
  - 19 default process-launch rules in `config/behavior_rules.yaml`, each with a severity
    and an ATT&CK technique: shells started by servers, script hosts started by Office,
    encoded PowerShell, download cradles, credential dumping, shadow-copy deletion,
    disabled defenses, cleared logs, persistence, reverse shells, scanners;
  - new listening ports (reported once, after start-up and training);
  - beaconing: regular call-home connections per process and IP, however small.
- **Process telemetry**: the `system` collector reports processes started since the last
  sample (name, parent, path, command line, user, executable SHA-256; sanitised and
  capped) and listening ports. A watcher thread checks for new PIDs every 50 ms
  (`--launch-interval`), so processes that exit between two samples are still seen.
- **Renamed tools**: rule names also match the executable's file name; `sha256` rule
  condition; SHA-256 lines in the blocklist and `file:hashes.'SHA-256'` in STIX bundles
  report a "Known-bad program started" (critical); masquerade check for system process
  names (`svchost`, `lsass`, `sshd`...) running from unusual directories.
- Policy section `behavior`: severity -> action, operator confirmation for containment,
  forensics from a chosen severity.
- `kill_process` targets the detected process and refuses a PID that was reused.
- `tems check-behavior-rules`; `tems run --behavior-rules FILE` / `--no-behavior` /
  `--behavior-rate` (synthetic demo); behavior counts in the console, dashboard and
  After-Action Report.

### Changed

- High and critical behavior findings are handled during cooldown; any finding during
  training keeps the sample out of the baseline.

## [1.3.0] - 2026-12-03

TEMS now works fully offline, contains threats on macOS too, and protects its signing
key with a passphrase. CI covers Python 3.10–3.13 on Linux, Windows and macOS.

### Added

- **macOS response.** `isolate_network` loads `pf` rules into the `com.apple/tems.isolate`
  anchor (loopback and `--allow-host` pass, everything else is dropped, and existing
  connections are cut). `throttle_network` uses a `dnctl` dummynet pipe. `tems restore`
  undoes both. `kill_process` never targets core macOS processes.
- CI tests Python 3.13 on Ubuntu and Windows, and runs the tests on macOS with Python
  3.10 and 3.13. On macOS, the real `pfctl` parses the generated rules.

### Changed

- **Dashboard works fully offline.** Its stylesheet is served with the page instead of
  the Tailwind CSS CDN. The Content-Security-Policy no longer allows the CDN or
  `'unsafe-inline'`: only the page's own style and script, by per-request nonce.
- The docs site is built with Zensical, the successor of Material for MkDocs (end of life
  May 2027). `mkdocs.yml` is unchanged.
- `make lock` passes `--upgrade` to uv, so it resolves the latest releases exactly as CI's
  lock-file freshness check does. Without it, uv kept the existing pins.
- README: the release badge follows the latest GitHub release; the "What's new" section
  covers v1.2.1.
- Docs: the overview lists the 1.2 modules and all 17 CLI commands; SECURITY.md names
  1.2.1 as the latest supported version; CONTRIBUTING.md describes the hash-pinned
  install, `make security`, `make lock` and the rules for code that reads untrusted input.

### Security

- **Passphrase-protected signing key.** `tems generate-plugin-keys` encrypts the plugin and
  installation signing key (PKCS#8, AES-256) with a passphrase from
  `TEMS_SIGNING_PASSPHRASE` or a prompt. `sign-plugin` and `sign-installation` unlock it
  the same way. `--no-passphrase` is an explicit opt-out; unencrypted keys still work, with
  a warning.

## [1.2.1] - 2026-12-03

Patch release on top of 1.2.0. CI passes on Linux and Windows for Python 3.10, 3.11
and 3.12.

### Fixed

- The STIX parser no longer crashes on a bundle without `objects`. The `AttributeError`
  escaped the CLI's error handling and stopped `tems run --stix` at startup; such a bundle
  now loads as an empty feed. Fuzzing found the bug, and
  `test_stix_bundle_without_objects_does_not_crash` covers it.
- The CLI help tests strip the text styling that Typer and Rich add when `GITHUB_ACTIONS`
  is set, so they pass on every CI runner.

### Changed

- Refreshed the hash-pinned `requirements.lock` and `requirements-dev.lock`
  (cryptography 51.0.0, httpx 0.29.0, uvicorn 0.55.0 and others).
- The CI workflow uses `actions/checkout@v7` and `actions/setup-python@v7`, which run on
  Node.js 24.

## [1.2.0] - 2026-12-03

TEMS now protects its own code and history.

### Added

- **Ed25519 plugin signing.** With `TEMS_PLUGIN_PUBKEY` set, TEMS loads only signed
  plugins; unsigned, modified or wrongly signed plugins are refused. New commands:
  `tems generate-plugin-keys` and `tems sign-plugin`.
- **Anti-tamper watchdog.** `tems run --watchdog` restarts the agent if it is killed or
  crashes.
- **Forward-secure audit log.** Each entry carries an HMAC under a key that evolves one
  way, with the starting key (K0) kept off the device, so entries written before a
  compromise cannot be forged or deleted. Sync detects rewrites of entries that were
  already synced. New commands: `tems init-audit-mac` and `tems verify-log --mac-key`.
- **Installation integrity.** `tems sign-installation` signs a manifest of every installed
  file, bytecode included. With `TEMS_INTEGRITY_PUBKEY` set, `tems run` refuses to start
  if any file was modified, removed or added. `tems verify-installation` checks it on
  demand.
- **Dashboard login.** Token login (constant-time comparison, HttpOnly and
  SameSite=Strict cookie) and optional TLS.

### Security

- Hash-pinned universal lock files, installed with `--require-hashes` in CI and Docker.
- Property-based fuzzing (Hypothesis) of every parser that reads untrusted input.
- Untrusted text is read with size limits (`tems.safeio`) and has control, ANSI and bidi
  characters escaped before display (`tems.sanitize`).
- See [SECURITY.md](SECURITY.md) for the full protection matrix and known limitations.

## Earlier releases

Releases before 1.2.0 (1.0.x and 1.1.x) are no longer supported; see [SECURITY.md](SECURITY.md).

[Unreleased]: https://github.com/toussamakram-lab/tems/compare/v1.5.0...HEAD
[1.5.0]: https://github.com/toussamakram-lab/tems/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/toussamakram-lab/tems/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/toussamakram-lab/tems/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/toussamakram-lab/tems/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/toussamakram-lab/tems/releases/tag/v1.2.0
