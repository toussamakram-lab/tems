# TEMS: Tactical Edge Mission-Aware Sentinel

TEMS is an **offline-first security agent** for tactical edge devices: rugged laptops,
vehicle mission computers, UxV ground stations, radios with compute. These devices often
operate under **DDIL** conditions: *Denied, Disrupted, Intermittent, Limited* connectivity.

TEMS runs entirely on the device. It:

1. **collects** host telemetry locally, including who is talking to whom;
2. **matches** connections against a local **IOC blocklist**: a hit is maximum threat;
3. **detects** anomalies with a model trained on the device's own **per-phase baseline**;
4. **explains** each anomaly in plain language an operator can act on;
5. **decides** a response according to the current **mission phase** and its thresholds;
6. **asks** the operator (optional), who may **whitelist** a false positive for the session,
   and **acts**: isolate, throttle, kill, snapshot;
7. **records** everything in a tamper-evident audit log and **forwards** it (store-and-forward)
   when a link returns.

!!! warning "Safe by default"
    TEMS never changes the host unless started with `--execute`. Without it every action
    is a **dry run**: TEMS shows the exact commands it *would* run and logs them.

---

## Why TEMS exists

Endpoint security products (EDR/XDR, SIEM) assume a reliable link to a cloud backend or a
Security Operations Center. Detections are confirmed centrally, analysts write the
explanations, and response policies are static. At the tactical edge none of that holds:

| Assumption in existing tools | Reality at the edge | TEMS approach |
|---|---|---|
| Always-on link to a backend | Link denied or intermittent for hours | Detection, explanation and response all run **on-device** |
| A security analyst reads the alert | The operator is a soldier, pilot or technician | **Operator-readable explanations**: "outbound traffic 73x above normal" |
| One policy fits all | Acceptable behaviour depends on the mission | **Mission-phase-aware policy**: same anomaly, different response per phase |
| Logs are shipped and stored centrally | Device may be offline, captured or tampered with | **Hash-chained local audit log**, forwarded incrementally on reconnect |
| Plenty of CPU and memory | Constrained, battery-powered hardware | Lightweight models (Isolation Forest), YAML policy, JSONL log |

### Mission-phase awareness, by example

A burst of outbound traffic:

| Phase | What it likely means | TEMS response (example policy) |
|---|---|---|
| `garrison` | Updates, sync before deployment | Log; alert only if very strong |
| `transit` | Possibly untrusted network at a waypoint | Alert; throttle egress if strong |
| `on_objective` | Mission execution, availability critical | Alert, capture evidence; never isolate without the operator |
| `emcon` | Emission control: *any* transmission can reveal position | Isolate the network at once |
| `exfiltration` | Leaving the area of operations; protect mission data | Evidence; isolate after operator approval |

---

## Architecture

```text
                    ┌───────────────────────────── TEMS agent (on-device) ─────────────────────────────┐
                    │                                                                                   │
 OS counters ──────▶│  Collector ─────▶ Detector ─────▶ Explainer ─────▶ PolicyEnforcer                 │
 sensors, logs      │  (plugin)         (plugin)        SHAP / z-score    phase rules ──▶ recommended    │
                    │  Sample           score [0,1]     top factors       (policy_rules.yaml)   action   │
                    │                                   + summary                   │                    │
 Mission phase ────▶│                                                               ▼                    │
 (operator / C2)    │                                              Operator (rich UI, optional Y/N)      │
                    │                                                               │                    │
                    │                                                               ▼                    │
                    │                                   ActionExecutor  (dry run unless --execute)       │
                    │                                   iptables/netsh · tc/NetQos · psutil · snapshot   │
                    │                                                               │                    │
                    │                                   AuditLog: hash-chained JSONL ◀──────────────────┘ │
                    └───────────────────────────────────────────────────────────────┬───────────────────┘
                                                                                    │ when a link is up
                                                                                    ▼
                                                                       Upstream C2 / SOC (optional)
```

| Component | Module | Responsibility |
|---|---|---|
| Collector | `tems.collector`, `tems.plugins.builtin` | `BaseCollector` interface; built-in `system` (psutil) and `synthetic` (seeded, with injected attacks) |
| Detector | `tems.detector`, `tems.plugins.builtin` | `BaseDetector` interface; built-in `isolation_forest` |
| Plugin registry | `tems.plugins` | Registers built-in, `--plugin-dir` and pip-installed plugins |
| Threat intel | `tems.intel` | IOC blocklist matching, anomaly subjects, session whitelist |
| Explainer | `tems.explainer` | Ranks contributing features (SHAP or z-score) and writes a one-line summary |
| Policy enforcer | `tems.policy_enforcer` | Mission phases, per-phase thresholds, rules, recommended best action |
| Agent | `tems.agent` | The pipeline; one model per phase; authorization; whitelisting |
| Executor | `tems.executor` | Carries out actions; dry run by default; undo with `tems restore` |
| Sync | `tems.sync` | Store-and-forward forwarding of the audit log (simulated or HTTPS C2) |
| PCAP / DPI | `tems.plugins.pcap` | Replays captures as packet-level features (DNS tunneling, scans) |
| Forensics | `tems.executor` | `capture_forensics`: hashed incident bundles tied to the audit log |
| Dashboard | `tems.dashboard` | Read-only Commander's Dashboard (FastAPI) |
| After-Action Report | `tems.report` | Standalone HTML mission summary with evidence hashes |
| Encryption at rest | `tems.logger` | Fernet-encrypted entries; chain verifiable without the key |
| ATT&CK mapping | `tems.mitre` | Possible technique for every anomaly |
| STIX 2.1 | `tems.intel` | Indicators from STIX bundles, with their techniques |
| Commander crypto | `tems.commander` | RSA-OAEP + AES-256-GCM evidence encryption, decryption |
| Policy schema | `tems.policy_enforcer` | Strict Pydantic validation, cooldown settings |
| Service host | `tems.winservice`, `deploy/` | systemd units, Windows service host and installer |
| UI | `tems.ui` | Live dashboard, red anomaly panels, explanation tables, Y/N prompt |
| Audit log | `tems.logger` | Append-only, hash-chained JSONL with tamper detection |
| Forward-secure MACs | `tems.fsmac` | Per-entry MACs with one-way key evolution; the starting key K0 is kept off the device |
| Plugin signing | `tems.signing` | Ed25519 signatures for `--plugin-dir` plugins (`TEMS_PLUGIN_PUBKEY`) |
| Installation integrity | `tems.integrity` | Signed hash manifest of every installed file, bytecode included (`TEMS_INTEGRITY_PUBKEY`) |
| Watchdog | `tems.watchdog` | `tems run --watchdog`: restarts the agent if it is killed or crashes |
| Safe I/O | `tems.safeio`, `tems.sanitize` | Size- and depth-limited reads of untrusted files; untrusted text has control, ANSI and bidirectional characters escaped before display |
| CLI | `tems.cli` | `run`, `train`, `sync`, `dashboard`, `report`, `generate-key`, `generate-keys`, `generate-plugin-keys`, `sign-plugin`, `sign-installation`, `verify-installation`, `init-audit-mac`, `decrypt-evidence`, `restore`, `verify-log`, `validate-config`, `plugins` |

### Who authorizes an action?

```text
anomaly ──▶ recommended action
              │
              ├── --interactive ──▶ operator says Y ──▶ executor
              │                     operator says N / no input ──▶ declined (logged)
              │
              └── autonomous ─────▶ rule requires_confirmation? ── yes ──▶ skipped (logged)
                                                                 └─ no ──▶ executor

executor ──▶ --execute set? ── no ──▶ dry run: describe the commands
                             └─ yes ─▶ change the host
```

### The audit trail

Every event (baseline trained, phase change, anomaly, operator decision, action executed
or skipped) is appended to a JSONL file. Each entry includes the SHA-256 of the previous
one, so editing, deleting or reordering any entry breaks the chain:

```console
$ tems verify-log tems_audit.jsonl
OK tems_audit.jsonl: 42 entries, chain intact
```

Entries carry sequence numbers, so a forwarder only has to send entries after the last
acknowledged one when connectivity returns.

The hash chain detects edits, but an attacker who can write the file could rebuild the
whole chain. With **forward-secure MACs** (`tems init-audit-mac`), each entry is also
authenticated with a key that evolves one way, and the starting key K0 is kept off the
device. An attacker who takes over the device cannot forge or delete entries written
before the takeover. An auditor holding K0 checks the log with
`tems verify-log --mac-key`. See
[Forward-secure audit log](quickstart.md#forward-secure-audit-log-unforgeable-history).

---

## Design principles

- **Offline-first.** No component makes network calls. Upstream sync is optional and separate.
- **Safe by default.** Dry run unless `--execute`; protected processes are never killed;
  isolation always keeps loopback and an optional allow-list; `tems restore` undoes it.
- **Human in the loop.** Disruptive rules can require operator confirmation; no answer means no.
- **Explain everything.** Every alert carries the factors behind it, in operator terms.
- **Self-protecting.** TEMS can refuse unsigned plugins and modified installed files, restart
  the agent if it is killed, and keep an audit history that cannot be rewritten after a compromise.
  See the [threat model](threat_model.md).
- **Extensible.** Collectors and detectors are plugins. See [Writing plugins](plugins.md).
- **Testable.** Seeded synthetic data and a mocked executor make the whole pipeline testable
  on any laptop or CI runner without touching the host.

## Next steps

- [Quick start](quickstart.md): install, run the demo, configure policies.
- [Writing plugins](plugins.md): add your own telemetry sources and detection models.
- [Threat model](threat_model.md): what TEMS defends against, and how.
