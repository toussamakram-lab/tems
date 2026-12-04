<div align="center">

# TEMS

### Tactical Edge Mission-Aware Sentinel

**Offline-first, explainable, mission-aware security for tactical edge devices.**

[![CI](https://github.com/toussamakram-lab/tems/actions/workflows/python-app.yml/badge.svg?branch=main)](https://github.com/toussamakram-lab/tems/actions/workflows/python-app.yml?query=branch%3Amain)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-261230.svg)](https://github.com/astral-sh/ruff)
[![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)](#requirements)
[![Release](https://img.shields.io/github/v/release/toussamakram-lab/tems?label=release&color=success)](https://github.com/toussamakram-lab/tems/releases/latest)
[![ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20mapped-red)](docs/quickstart.md#mitre-attck-mapping)
[![STIX](https://img.shields.io/badge/threat%20intel-STIX%202.1-orange)](docs/quickstart.md#stix-21-threat-intel)

[Quick start](#quick-start) ·
[Why TEMS](#why-tems) ·
[Architecture](#architecture) ·
[Docs](docs/index.md) ·
[Plugins](docs/plugins.md) ·
[Contributing](CONTRIBUTING.md)

</div>

---

> ### What's new in v1.5.0: persistence, ancestry and reconnaissance
>
> - **Persistence detection.** New or changed autostart entries are reported with their
>   ATT&CK technique: Run keys, services, scheduled tasks and Startup folders on Windows;
>   cron, systemd and `ld.so.preload` on Linux; LaunchAgents on macOS; SSH keys and shell
>   profiles. `tems list-autostarts` shows what is watched; `--watch-path` adds your own.
> - **Process ancestry.** Each launch carries its chain of ancestors, so a web server that
>   starts PowerShell *through* `cmd.exe` is still caught (`ancestor_name` in rules).
> - **Reconnaissance bursts.** One program running 4+ discovery commands (`whoami`,
>   `ipconfig`, `net`, `systeminfo`...) within 2 minutes is reported, even when each runs in
>   its own `cmd /c`, as C2 implants do.
> - **No silent telemetry loss.** A flood of process launches that overflows the buffer is
>   itself reported.
>
> **In 1.4.0: behavior detection**
>
> - **Process-launch rules.** 19 default rules (`config/behavior_rules.yaml`), each with a
>   severity and an ATT&CK technique: encoded PowerShell, download cradles, credential
>   dumping, shells started by servers, disabled defenses, persistence, reverse shells...
> - **Network behavior.** New listening ports and beaconing (regular call-home
>   connections, however small) are reported.
> - **Renamed and masquerading tools.** Executables are hashed (SHA-256) and matched
>   against your blocklist and STIX feeds; `svchost`, `lsass`, `sshd` and other system
>   names running from the wrong folder are flagged.
> - **Short-lived processes.** A watcher checks for new processes every 50 ms, so a
>   one-shot command is caught even if it exits between two samples.
> - **Safer response.** `kill_process` targets the detected process and refuses a reused
>   PID. The policy's `behavior` section maps severity to action, with operator confirmation.
>
> **In 1.3.0:** a fully offline dashboard, macOS network response (`pf`, dummynet), a
> passphrase-protected signing key, and CI on Python 3.10–3.13 for Linux, Windows and macOS.
>
> **Fixed in 1.2.1:** the STIX parser no longer crashes on a bundle without `objects`.
>
> **New in the 1.2 line: TEMS protects its own code and history.**
>
> - **Signed plugins.** With `TEMS_PLUGIN_PUBKEY` set, TEMS loads only plugins signed
>   with Ed25519. A plugin that is unsigned, modified or signed with another key is refused.
>   Create keys with `tems generate-plugin-keys` and sign plugins with `tems sign-plugin`.
> - **Anti-tamper watchdog.** `tems run --watchdog` restarts the agent if it is killed or crashes.
> - **Forward-secure audit log.** Each entry's MAC uses a key that evolves one way,
>   and the starting key (K0) is kept off the device. An attacker who takes over the device
>   cannot forge or delete entries written before the takeover. Set this up with
>   `tems init-audit-mac`; an auditor checks the log with `tems verify-log --mac-key`.
> - **Installation integrity.** `tems sign-installation` signs a manifest of every
>   installed file, bytecode included. With `TEMS_INTEGRITY_PUBKEY` set, `tems run`
>   refuses to start if any file was modified, removed or added.
> - **Security audit.** Hash-pinned lock files, fuzzing of every parser that reads
>   untrusted input, and token login for the dashboard. See [SECURITY.md](SECURITY.md).
>
> Full history: [CHANGELOG.md](CHANGELOG.md) and the [Releases](https://github.com/toussamakram-lab/tems/releases) page.

TEMS is a lightweight security agent for devices that can't count on a network:
rugged laptops, vehicle mission computers, UxV ground stations. It is built for
**DDIL** conditions: *Denied, Disrupted, Intermittent, Limited* connectivity.
Everything runs on the device:

- **Detects** anomalies with unsupervised models trained **per mission phase**: busy garrison
  traffic is normal at base and a red flag under EMCON.
- **Matches local threat intel**: a connection to a blocklisted IP bypasses the model
  (score 1.0) and recommends isolating the network.
- **Explains** every alert in operator terms: *"outbound network traffic 73.5x std above normal"*,
  and names the possible **MITRE ATT&CK** technique.
- **Speaks STIX 2.1**: industry-standard threat-intel bundles, matched fully offline.
- **Responds by mission phase**: per-phase thresholds decide when to escalate from alerting to containment.
- **Keeps a human in the loop**: Y/N authorization before any action, and a session
  whitelist for false positives the operator has judged harmless.
- **Acts for real, but only when told to**: firewall isolation, traffic throttling, process
  termination, evidence snapshots, all **dry run unless `--execute`** is passed.
- **Preserves evidence automatically**: hashed forensic bundles (process tree, connections,
  manifest) tied to the incident in the audit log, optionally **encrypted for the
  Commander only** (RSA + AES-256-GCM).
- **Stays up under fire**: strict policy validation at startup, a cooldown circuit
  breaker against anomaly floods, and an **anti-tamper watchdog** that restarts a killed agent.
- **Trusts only signed plugins**: Ed25519 plugin signing (`TEMS_PLUGIN_PUBKEY`) blocks
  tampered or unapproved plugin code.
- **Proves its own history and code**: forward-secure audit MACs, a signed installation
  manifest, hash-pinned dependencies, and a [threat model](docs/threat_model.md)
  stating exactly what TEMS protects and where its protection ends.
- **Sees inside the packets**: PCAP replay with DPI features catches DNS tunneling and
  scans that byte counters miss.
- **Shows the commander**: a live, read-only web dashboard with a red/green audit-integrity indicator.
- **Proves what happened**: hash-chained, tamper-evident audit log, **encrypted at rest**
  when a key is set, forwarded with store-and-forward sync whenever a link is available.
- **Briefs the commander**: a standalone HTML **After-Action Report** with evidence hashes.
- **Deploys as a service**: hardened systemd units and a Windows service installer.

```text
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ ANOMALY DETECTED ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Score 0.61   Phase emcon   Explained by zscore                                            ┃
┃                                                                                           ┃
┃   Factor                            Observed    Normal          Deviation                 ┃
┃  ──────────────────────────────────────────────────────────────────────────               ┃
┃   outbound network traffic           811,439    49,561     73.5 std above                 ┃
┃   open network connections              51.8      12.2     13.5 std above                 ┃
┃   CPU load                              43.7      19.7      5.0 std above                 ┃
┃                                                                                           ┃
┃   Triggered  log, alert_operator, isolate_network                                         ┃
┃ Recommended  alert_operator                                                               ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
Do you authorize alert_operator? [y/n]:
```

## Quick start

```bash
git clone https://github.com/toussamakram-lab/tems.git && cd tems
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt && pip install -e .

# Demo on generated telemetry with injected attacks (some to a blocklisted C2);
# dry run, nothing on the host changes
tems run --synthetic --phase emcon --iterations 60

# Same, asking the operator before each action (and offering a session whitelist)
tems run --synthetic --phase emcon --iterations 60 --interactive

# Learn per-phase baselines, then monitor with them
tems train --synthetic --phase garrison --phase emcon --model-dir models
tems run --synthetic --phase emcon --model-dir models --iterations 60

# Deep packet inspection: replay a capture with DNS tunneling in it
python examples/generate_demo_pcap.py
tems run --pcap examples/demo_dns_tunnel.pcap --phase transit --baseline 100

# Commander's Dashboard at http://127.0.0.1:8080
tems dashboard --port 8080 --audit-log tems_audit.jsonl

# Forward the audit log upstream (simulated C2; exit code 75 = link down, queued)
tems sync --audit-log tems_audit.jsonl

# Encrypt the audit log at rest, then brief the commander
tems generate-key                      # export TEMS_AUDIT_KEY=<key> before tems run
tems report --audit-log tems_audit.jsonl --output mission_report.html

# Commander's-eyes-only evidence and STIX threat intel
tems generate-keys --out-dir keys/                     # on the Commander's machine
export TEMS_COMMANDER_PUBKEY=keys/commander_public.pem # on the device
tems run --phase emcon --stix config/demo_stix.json
tems decrypt-evidence evidence/<bundle>.zip.enc --key keys/commander_private.pem

# Check the audit trail for tampering (works without the key)
tems verify-log tems_audit.jsonl

# Live demo: TEMS in one terminal, a harmless simulated attack in the other
tems run --phase emcon --model-dir models
python examples/live_attack_sim.py
```

Or with Docker:

```bash
docker build -t tems . && docker run --rm -it tems
```

Monitoring a real host, and live response:

```bash
tems run --phase transit --interactive                                     # dry run
sudo tems run --phase emcon --interactive --execute --allow-host 10.10.0.1 # real changes
sudo tems restore --execute                                                # undo isolation/throttling
```

See the full [Quick start guide](docs/quickstart.md) for installation options, policy
configuration, service deployment and the CLI reference.

## Commander's Dashboard

`tems dashboard` serves a read-only web view of the audit log, refreshed every 2 seconds.
The rendering below uses data from the DNS-tunneling demo capture:

```text
┌──────────────────────────────────────────────────────────────────────────────────────────────┐
│ TEMS Commander's Dashboard                                       Mission phase  [ TRANSIT ]   │
│ Tactical Edge Mission-Aware Sentinel v0.4.0 · /var/lib/tems/tems_audit.jsonl                 │
├──────────────────────────────────────────────────────────────────────────────────────────────┤
│                         ✔  AUDIT CHAIN INTACT                    (green; red if tampered)     │
│                            68 entries, chain intact                                          │
├──────────────┬──────────────────┬──────────────┬──────────────┬──────────────────────────────┤
│ ANOMALIES 33 │ THREAT-INTEL  1  │ ACTIONS  33  │ DECLINED  0  │ SUPPRESSED  0                │
├──────────────┴──────────────────┴──────────────┴──────────────┴──────────────────────────────┤
│ RECENT ANOMALIES                                                                             │
│ Time      Phase    Score  Explanation                                Recommended   Operator  │
│ 12:57:41  TRANSIT  0.70   DNS query name length 28.0x std above...   alert_operator autonomous│
│ 12:57:40  TRANSIT  1.00   connection to blocklisted 198.51.100.42    isolate_network autonomous│
│                           THREAT INTEL MATCH                                                 │
│ 12:57:39  TRANSIT  0.68   DNS query name length 26.3x std above...   alert_operator autonomous│
├──────────────────────────────────────────────────────────────────────────────────────────────┤
│ EVENT STREAM (last 50)                                                                       │
│ #68 12:57:41 action_executed   operator alerted                                              │
│ #67 12:57:41 anomaly           Anomaly score 0.70. Main factors: DNS query name length ...   │
│ #66 12:57:40 action_executed   would block all traffic except the allow-list (4 commands)    │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
```

It binds to `127.0.0.1` by default and has no login. Audit data is always rendered as
text, never as HTML, and pages are served with a strict Content-Security-Policy.
`GET /api/logs` returns the same data as JSON.

## Why TEMS

Endpoint security products assume a reliable link to a cloud backend or a SOC: detections
are confirmed centrally, analysts write the explanations, policies are static. At the
tactical edge none of that holds.

| Gap in existing tools | TEMS approach |
|---|---|
| Detection and triage depend on a backend | Detection, explanation and response run **entirely on-device** |
| Alerts are written for security analysts | **Operator-readable explanations** (SHAP attribution, z-score fallback) |
| One baseline for all situations | **Per-phase baselines**: each mission phase has its own model of "normal" |
| Static, context-free policies | **Mission-phase-aware policies** and per-phase escalation thresholds |
| Threat intel needs a cloud lookup | **Local IOC blocklist**, matched on-device before the model |
| Anomaly models miss quiet, targeted attacks | **Behavior rules** on process launches (with ancestry), **persistence** (autostart changes), **discovery bursts**, **new listening ports** and **beaconing** detection |
| Byte counters miss stealthy exfiltration | **Packet-level DPI features** (DNS query length, SYNs, fan-out) from captures |
| Evidence is gathered by hand, later | **Automated forensic bundles**, hashed into the audit chain |
| Automated response with no human check | **Human-in-the-loop** authorization, per rule or for every action, plus a session whitelist |
| Logs lost or untrustworthy when offline or captured | **Hash-chained audit log** with **store-and-forward sync** to the C2 |
| Heavy agents | Small footprint: scikit-learn, YAML policy, JSONL log |
| Closed detection logic | **Plugin system** for custom collectors and detectors |

## Architecture

```text
               ┌──────────────────────────────── TEMS agent (on-device) ────────────────────────────────┐
               │                       blocklist hit: score 1.0, isolate_network                        │
               │                  ┌──────────────────────────────────────────────┐                      │
 OS / sensors ▶│  Collector ──▶ ThreatIntel ──▶ Detector[phase] ──▶ Explainer ──▶ PolicyEnforcer         │
               │  (plugin)      blocklist.txt   per-phase model     SHAP/z-score   phase rules +          │
               │  features +                    (models/*.joblib)   top factors    high_score_threshold   │
 Mission phase▶│  endpoints                                                              │              │
               │                                         Whitelist ◀── Operator (Y/N) ◀──┘ recommended  │
               │                                      (session, suppresses        │           action    │
               │                                       repeat false positives)    ▼                     │
               │                                                       ActionExecutor (dry run unless   │
               │                                                       --execute): iptables · netsh ·   │
               │                                                       tc · NetQos · psutil · snapshot  │
               │                                                                  │                     │
               │                               AuditLog: hash-chained JSONL ◀─────┘                     │
               └──────────────────────────────────────┬─────────────────────────────────────────────────┘
                                                      │ tems sync: store-and-forward when a link is up
                                                      ▼
                                             Upstream C2 / SOC
```

| Component | Module | Role |
|---|---|---|
| Collectors | `tems.collector`, `tems.plugins` | `BaseCollector`; built-in `system` (psutil) and `synthetic` |
| Detectors | `tems.detector`, `tems.plugins` | `BaseDetector`; built-in `isolation_forest`; one fitted model per phase |
| Threat intel | `tems.intel` | Blocklist matching, anomaly subjects, session whitelist |
| Behavior | `tems.behavior`, `tems.autostart` | Process-launch rules, persistence, discovery bursts, new listeners, beaconing (`config/behavior_rules.yaml`) |
| Explainer | `tems.explainer` | Top factors + one-line summary for the operator |
| Policy | `tems.policy_enforcer` | Phases, thresholds, rules, recommended best action |
| Agent | `tems.agent` | Pipeline, per-phase baselines, authorization, whitelisting |
| Executor | `tems.executor` | Isolate, throttle, kill, snapshot; dry run by default; `restore` |
| Sync | `tems.sync` | Store-and-forward audit forwarding (simulated or HTTPS C2) |
| DPI | `tems.plugins.pcap` | PCAP replay: packet rate, DNS query length, destinations, SYNs |
| Forensics | `tems.executor` | `capture_forensics`: zipped, hashed incident bundles |
| Dashboard | `tems.dashboard` | Read-only Commander's Dashboard (FastAPI; self-contained page, works offline) |
| Deployment | `deploy/`, `tems.winservice` | systemd units, Windows service host + `sc.exe` installer |
| UI / CLI | `tems.ui`, `tems.cli` | Rich dashboard and Typer CLI |
| Audit log | `tems.logger` | Tamper-evident JSONL, optional Fernet encryption, `tems verify-log` |
| Report | `tems.report` | Standalone HTML After-Action Report |
| ATT&CK | `tems.mitre` | Feature → technique mapping, shown on every alert |
| Commander crypto | `tems.commander` | RSA-OAEP + AES-256-GCM evidence encryption and decryption |

Details: [docs/index.md](docs/index.md).

## Mission-phase policies

```yaml
threat_intel:
  require_confirmation: false      # blocklist hits isolate without asking (autonomous mode)

phases:
  garrison:
    anomaly_threshold: 0.65        # anomaly at or above this
    high_score_threshold: 0.85     # escalate to containment at or above this
    rules:
      - { id: garrison-log-all, action: log }
      - { id: garrison-alert-high, min_score: 0.75, action: alert_operator }
  emcon:
    anomaly_threshold: 0.55
    high_score_threshold: 0.65     # EMCON escalates much earlier
    rules:
      - { id: emcon-alert, action: alert_operator }
      - id: emcon-isolate-on-egress
        features: [net_bytes_sent, net_connections]
        action: isolate_network
```

The full example with five phases is in [`config/policy_rules.yaml`](config/policy_rules.yaml).
Validate yours with `tems validate-config --config my_policy.yaml`.

## Extending TEMS

```python
from tems.collector import BaseCollector, Sample
from tems.plugins import register_collector

@register_collector("radio")
class RadioCollector(BaseCollector):
    feature_names = ("tx_bursts", "tx_seconds")

    def collect(self) -> Sample:
        return Sample(timestamp=..., features={"tx_bursts": ..., "tx_seconds": ...})
```

```bash
tems run --plugin-dir ./plugins --collector radio
```

Plugins can also ship as pip packages through the `tems.plugins` entry point. See the
[plugin guide](docs/plugins.md).

## Safety model

| Guarantee | How |
|---|---|
| No host changes by default | `ActionExecutor` is dry run unless `--execute`; dry runs list the exact commands |
| Operator stays in control | `--interactive` asks before every action; no answer = declined |
| Disruptive rules can't fire unattended | `require_confirmation: true` rules are skipped in autonomous mode |
| Critical processes are safe | PID 0/1, TEMS itself, its parent, kernel threads and system services are never killed |
| Isolation is reversible | Dedicated firewall chains/rules, `--allow-host` allow-list, `tems restore` |
| Whitelisting can't hide known threats | Blocklisted IPs can never be whitelisted; the whitelist lasts one session |
| Actions are accountable | Every anomaly, decision, whitelist choice and action is in the hash-chained audit log |
| Tampered logs aren't forwarded | `tems sync` verifies the chain first; the mock transport sends nothing |
| A captured device doesn't leak the log | Fernet encryption at rest; fail-closed if the key goes missing; ciphertext on the sync link |
| Attackers can't teach the model | Blocklist hits during training are handled as threats and kept out of the baseline |
| A captured device can't read its evidence | Evidence encrypted to the Commander's RSA public key; no plaintext written; fail-closed on a bad key |
| A typo can't silently weaken the policy | Strict schema validation with location and "did you mean" hints; unknown features warned |
| A flood can't exhaust or blind the sensor | Cooldown pauses ML only; threat intel keeps running, first match per cooldown fully handled |
| Evidence is bounded and provable | One forensic capture per 60 s; each zip's SHA-256 is in the audit chain |
| The dashboard can't be turned against you | Localhost by default, read-only, text-only rendering, strict CSP |
| Tests can't break your machine | The test suite blocks real commands, process signals and network access |

## Requirements

- Python 3.10–3.13, on Linux, Windows or macOS.
- Live network response: root + `iptables`/`ip6tables`/`tc` on Linux; an elevated
  Administrator shell on Windows; root + `pf` (`pfctl`, `dnctl`) on macOS.

## Development

```bash
make setup   # venv + dependencies
make test    # pytest
make lint    # ruff
make docs    # zensical build --strict
```

CI runs ruff and pytest on Ubuntu and Windows with Python 3.10–3.13 and on macOS, builds the
docs and builds the Docker image. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

- [x] Per-phase baselines and per-phase high-score thresholds
- [x] Local IOC blocklist and operator session whitelist
- [x] Store-and-forward audit sync (simulated C2 and HTTPS transport)
- [x] Automated forensics, PCAP replay with DPI features, Commander's Dashboard
- [x] systemd and Windows service deployment
- [x] Audit log encryption at rest, After-Action Report, threshold calibration, live attack simulator
- [x] **v1.0.0**: MITRE ATT&CK mapping, STIX 2.1, Commander's-eyes-only evidence, strict policy schema, cooldown
- [ ] STIX/TAXII feed polling when a link is available; domain/URL indicators via DNS inspection
- [ ] Live packet capture (not just replay) and DPI features on the host collector
- [ ] Dashboard authentication and vendored CSS for fully offline styling
- [ ] Signed mission-phase change messages from C2
- [ ] Automatic background sync during `tems run`; mutual-TLS C2 transport
- [ ] Threshold calibration from baseline score distributions
- [x] Process-launch telemetry, behavior rules, new-listener and beaconing detection
- [x] Persistence telemetry (autostart locations), process ancestry, discovery bursts
- [ ] More collectors: USB events, RF emission counters
- [ ] Response timeouts for unattended interactive mode
- [ ] Footprint benchmarks on ARM single-board computers
- [ ] Evaluation on public host-intrusion datasets

## Security

Found a vulnerability? Please report it privately. See [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License 2.0](LICENSE).
