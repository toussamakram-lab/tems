# Threat model

This document states what TEMS protects, against whom, how, and where its protection
**ends**. Security is a property of a whole system: TEMS is one layer of defence in
depth, not a guarantee that a device cannot be compromised.

This version describes **TEMS 1.4.0**. Section 9 lists what changed between releases.

Every mitigation below is backed by code and, where it can be automated, by tests
(`tests/test_hardening.py`, `tests/test_fuzz.py`). CI also runs `bandit`,
`mypy --strict`, `pip-audit`, and a check that dependency lock files are current.

## 1. System and scope

TEMS runs on a tactical edge device (Linux, Windows or macOS), usually as a service with root or
Administrator rights, so it can apply firewall rules and stop processes. It:

- collects telemetry;
- detects anomalies (ML and threat intel);
- explains them and recommends a response;
- optionally acts on the host;
- records everything in an audit log that is forwarded to a C2 when a link exists.

**In scope:** the TEMS agent, CLI, dashboard, sync, plugins and their data on the device.
**Out of scope:** the C2 server, the operating system and hardware, the network, and
physical security of the device. TEMS assumes these are protected by other means; see §7.

## 2. Assets

| # | Asset | Why it matters |
|---|---|---|
| A1 | **Audit log** (anomalies, decisions, actions) | Accountability and after-action review; must be complete and unforgeable |
| A2 | **Forensic evidence** | Proof for investigations; must be authentic and confidential |
| A3 | **Detection integrity** (models, policy, threat intel, TEMS code) | If corrupted, attacks go unseen |
| A4 | **Host availability** | TEMS can cut the network or kill processes; misuse is self-inflicted denial of service |
| A5 | **Keys and secrets** | Audit key, MAC state, Commander key (public only on device), plugin/installation keys, sync token, dashboard token |
| A6 | **Operator trust** | Operators act on what TEMS displays; forged display means wrong decisions |

## 3. Adversaries

| ID | Adversary | Capabilities assumed |
|---|---|---|
| T1 | **Remote attacker** on the network | Sends traffic to/through the device; may run a C2; can host malicious websites the operator visits |
| T2 | **Unprivileged local process** (malware without admin rights) | Runs code as a normal user; names its processes; writes to shared/temporary directories; floods local ports |
| T3 | **Supply-chain attacker** | Tampers with a dependency, a plugin, or TEMS files in transit or at rest |
| T4 | **Data-borne attacker** | Crafts the inputs TEMS parses: STIX bundles, blocklists, policies, PCAPs, process names |
| T5 | **Privileged attacker** (root/Administrator on the device) | Full control of the OS: reads any file, kills any process, edits any code |
| T6 | **Device capture** | Physical possession of a powered-off or seized device |

## 4. Trust boundaries

```text
 Network (T1) ──┬── sync over TLS 1.2+ ──────────────▶  C2 (trusted, holds audit copy and K0)
                └── dashboard (HTTP/TLS, token) ◀──── commander's browser (T1 websites run here)
                         │
   ┌────────────────────┼──────────────────── device ─────────────────────────────┐
   │  untrusted input (T4): telemetry, process names, PCAP, STIX, blocklist, YAML  │
   │        ▼                                                                      │
   │  TEMS agent (root) ──▶ executor ──▶ iptables / netsh / tc / psutil            │
   │        │   ▲ plugins (signed, T3)        ▲ watchdog (supervises agent)        │
   │        ▼   │                                                                  │
   │  audit log (encrypted, hash chain, forward-secure MAC)   evidence (RSA+AES)   │
   │                                                                               │
   │  other local users / malware (T2)   ·   root (T5) = trust boundary ends here  │
   └───────────────────────────────────────────────────────────────────────────────┘
```

## 5. Threats and mitigations (STRIDE)

### Spoofing

| Threat | Mitigation | Evidence |
|---|---|---|
| Fake C2 intercepts the sync (T1) | TLS 1.2+, certificate and host name always verified; private CA via `TEMS_SYNC_CA_FILE`; a rejected certificate is an error, never a silent retry | `test_tls_context_is_strict`, `test_bad_certificate_is_an_error_not_link_down` |
| Website reads the localhost dashboard via DNS rebinding (T1) | Only `localhost` / bound-address `Host` headers; foreign `Origin` refused; no CORS headers | `test_dns_rebinding_host_is_rejected`, `test_cross_origin_requests_are_refused` |
| Unauthorised dashboard user on the network (T1) | 256-bit token, constant-time comparison, `HttpOnly; SameSite=Strict` cookie; TLS option | `test_dashboard_requires_the_token`, `test_login_url_sets_a_strict_cookie` |
| Malicious plugin impersonates an approved one (T3) | Ed25519 signatures over file name and content hash, with domain separation; entry-point plugins refused under enforcement | `test_bad_or_missing_signature_is_refused`, `test_entry_points_are_refused_under_enforcement` |

### Tampering

| Threat | Mitigation | Evidence |
|---|---|---|
| Audit entry edited (T2/T5) | SHA-256 hash chain over stored records | `test_tampering_detected` |
| Whole audit chain rebuilt, or entries deleted (T5) | **Forward-secure HMAC**: key evolves one-way per entry, K0 held only by the auditor; entries before a compromise cannot be forged or removed | `test_rebuilt_chain_is_caught_by_the_mac`, `test_deleted_entry_is_caught_even_after_rechaining`, `test_compromised_current_key_cannot_forge_the_past` |
| Already-synced history rewritten or truncated (T5) | Sync compares the local log with the hash the C2 acknowledged | `test_sync_detects_history_rewritten_after_upload`, `…_truncation_after_upload` |
| Plugin swapped between verification and loading (T3) | Bytes are read once, verified, and executed from memory | `test_verified_bytes_are_the_bytes_that_run` |
| TEMS code or bytecode modified (T3, partial T5) | Signed manifest of every file, `.pyc` included; extra files rejected; enforced at start-up with `TEMS_INTEGRITY_PUBKEY` | `test_tampered_installation_is_detected` |
| Dependency replaced (T3) | Universal lock files with SHA-256 of every file, installed with `--require-hashes`; CI checks locks are current; `pip-audit` | lock install and tamper test |
| Model file replaced (pickle runs code, T2) | POSIX: refused if writable by others or owned by another user | `test_writable_model_directory_is_refused` |
| Symlink planted to redirect a root write (T2) | Outputs refuse symlinks; exclusive `O_EXCL`/`O_NOFOLLOW` creation; atomic writes | `test_outputs_refuse_symlinks` |
| Encrypted evidence modified (T5/T6) | AES-256-GCM authentication; decryption releases nothing if the tag fails | `test_tampering_is_detected_and_nothing_is_released` |
| Watchdog restarts the agent with weaker options (T5) | Options rebuilt from parsed parameters and verified by test; child isolated (`python -I`) | `test_cli_watchdog_replays_every_option` |

### Repudiation

| Threat | Mitigation |
|---|---|
| Operator denies a decision | Every authorise/decline/whitelist answer is in the chained, MAC'd audit log |
| An action is denied | Every execution (with commands, artifact and SHA-256) is logged; evidence hashes tie bundles to incidents |

### Information disclosure

| Threat | Mitigation | Evidence |
|---|---|---|
| Captured device reveals the log (T6) | Fernet encryption at rest; fail-closed if the key is missing; ciphertext on the sync link | `test_nothing_sensitive_is_stored_in_clear`, `test_encrypted_log_refuses_plaintext_appends` |
| Captured device reveals evidence (T6) | Hybrid RSA-4096-OAEP + AES-256-GCM to the Commander key; no plaintext ever written | `test_forensics_writes_only_ciphertext`, `test_failed_encryption_leaves_nothing_behind` |
| Local users read sensitive files (T2) | `0600` files in `0700` directories (POSIX); Windows installer restricts ACLs | `test_audit_log_and_evidence_are_private` |
| Secrets leak through output (T1/T2) | No tracebacks; keys not printed on a terminal; tokens never logged; redirects refused (token reuse) | `test_unexpected_errors_are_one_clean_line`, `test_redirects_are_refused` |

### Denial of service

| Threat | Mitigation | Evidence |
|---|---|---|
| Huge or deeply nested input exhausts memory or CPU (T4) | Size caps, depth limits, regular-file-only reads, no YAML aliases; indexed blocklist lookups | `test_yaml_billion_laughs_is_rejected`, `test_deeply_nested_json_is_rejected`, fuzz suite |
| Malformed STIX bundle stops the agent at start-up (T4) | A bundle without `objects` loads as an empty feed (fixed in 1.2.1); custom objects TEMS cannot use are skipped; other invalid bundles are a clean load error | `test_stix_bundle_without_objects_does_not_crash`, `test_stix_arbitrary_json_never_crashes` |
| Malformed PCAP crashes the agent (T4) | Header checks; corrupted records end the replay; bad packets skipped | `test_corrupted_pcap_body_ends_cleanly`, `test_pcap_reader_never_crashes` |
| Anomaly flood exhausts CPU or the log (T1/T2) | Cooldown circuit breaker; ML paused, threat intel stays on | `tests/test_cooldown.py` |
| Flood used to hide a real attack during cooldown (T1) | High and critical behavior findings are still handled in full during cooldown | `test_high_findings_pierce_cooldown_low_ones_are_counted` |
| Process or connection churn exhausts memory (T1) | At most 512 buffered launches (oldest dropped and counted), 64 reported and 128 listeners per sample; hash cache capped at 4096 files; command lines capped at 1 KiB; beacon tracking capped at 4096 (process, IP) pairs; discovery tracking capped at 1024 parents | `test_beacon_tracking_is_bounded` |
| Launch flood hides the launch that matters (T1) | Dropped launches are reported as a finding (`lost-launches`), not only counted | `test_lost_launches_are_counted_once_and_reported` |
| Planted files make autostart scans slow or unbounded (T1) | Only metadata is read (`lstat`, no file is opened, symbolic links are not followed); at most 2000 entries per location, 4 levels deep, 64 changes per scan (the rest counted); a location that becomes readable later is a new baseline, not a flood of additions | `test_autostart_watcher_walks_trees_without_following_links`, `test_autostart_changes_are_capped_and_sanitised`, `test_unreadable_locations_are_listed_and_never_flood` |
| Pathological behavior rule slows the agent (T2 editing config) | Rules are trusted configuration, read with the hardened YAML loader; regular expressions are validated and capped at 300 characters | `test_invalid_rules_are_rejected_with_location` |
| Agent killed (T2 with rights, T5) | Watchdog restarts it; crash-loop limit | `test_watchdog_restarts_a_killed_agent` |
| Dashboard flooded (T2) | Token-bucket rate limit, bounded concurrency | `test_api_is_rate_limited` |
| Dashboard depends on an outside server (T1, DDIL) | The page is self-contained: no CDN, nothing loaded from another host; CSP allows only its own nonce'd style and script | `test_index_page_and_security_headers` |
| Evidence fills the disk (T1) | One forensic capture per 60 s | `test_cooldown_prevents_disk_filling` |

### Elevation of privilege

| Threat | Mitigation | Evidence |
|---|---|---|
| Command injection into `iptables`/`netsh`/`tc` (T1/T4) | Argument lists, never a shell; validated IPs, interfaces, integers | `test_invalid_settings_rejected`, `test_detected_interface_name_is_validated` |
| `PATH`/`PYTHONPATH` hijack of a root process (T2) | Tools resolved from trusted system paths with a scrubbed environment; watchdog child uses `sys.executable -I` | `test_tools_resolve_only_from_trusted_locations`, `test_watchdog_child_is_isolated_and_marked` |
| Terminal or log injection misleads the operator (T2/T4) | All external strings neutralised (control, ANSI, newline, bidi characters), including process command lines | `test_console_cannot_be_injected_by_a_process_name`, `test_system_collector_reports_new_processes_once` |
| Response kills the wrong process after PID reuse (T1) | `kill_process` for a behavior finding checks the process start time and refuses a reused PID; it never falls back to "the busiest process" when the finding names none; containment needs operator approval by default | `test_kill_targets_detected_process_and_refuses_reused_pid`, `test_kill_for_finding_without_process_never_falls_back_to_busiest` |
| Attacker gets its process name whitelisted, then runs a real attack under it (T1) | The session whitelist never silences high or critical behavior findings, and is not offered for them | `test_whitelist_never_silences_severe_behavior` |
| Unsigned code runs as root (T3) | Plugin signing; installation integrity | see Tampering |

## 6. Residual risks (accepted, with rationale)

| Risk | Why it remains | Recommended compensating control |
|---|---|---|
| **A root/Administrator attacker (T5) can disable or subvert TEMS** | No user-space program can protect itself from the OS it runs on: root can stop the watchdog, patch the integrity checker, or replace Python | Secure boot, read-only system partition, AppLocker/WDAC or SELinux, EDR at OS level |
| Entries written **after** a root compromise can be forged; the newest entries can be truncated before sync | The device holds the current MAC key; forward security protects only the past | Sync often; the C2 copy is authoritative |
| ML evasion: low-and-slow attacks under the thresholds, gradual baseline drift | Anomaly detection is statistical | Threat intel, behavior rules and beaconing detection, per-phase thresholds, periodic retraining on vetted data |
| Behavior rules can still be evaded in narrow cases | Renamed tools are caught by executable file name, SHA-256 (rules, blocklist, STIX) and masquerade checks, but a renamed tool with an unknown hash and no tell-tale command line is not; new PIDs are polled every 50 ms (configurable), so a process that exits within a few tens of milliseconds can be missed (fast tools such as `whoami` through `cmd /c` were seen about half the time, which weakens discovery-burst detection); beacons with more than 15% jitter are not flagged | Keep the ML model and threat intel on; feed file hashes from threat intel; OS-level audit or EDR for complete launch visibility |
| Persistence outside the watched locations, or made and undone between two scans | Autostart locations are scanned every 10 s; WMI event subscriptions, COM hijacks, browser extensions, boot sectors and other locations are not watched; locations the account may not read (the Windows `Tasks` folder without administrator rights) are skipped and listed by `tems list-autostarts` | Run TEMS with administrator/root rights; add locations with `--watch-path`; OS-level audit |
| Unsetting `TEMS_PLUGIN_PUBKEY` / `TEMS_INTEGRITY_PUBKEY` disables enforcement (with a warning) | Required for development; whoever controls the agent's environment controls the agent | Set them in the root-owned service configuration |
| Overwritten keys may persist physically on flash storage | File systems and SSDs do not guarantee in-place erasure | Full-disk encryption |
| A stolen signing key file can be brute-forced offline | It is passphrase-protected (PKCS#8, AES-256), but a weak passphrase can be guessed; `--no-passphrase` keys have no protection | Strong passphrase; keep the key offline (air-gapped signer) |
| Windows file-permission checks rely on ACLs, not POSIX modes | Different OS model | Use the installer's restricted `ProgramData` directory |
| Never independently penetration-tested | Project scope | External assessment before operational use |

## 7. Assumptions

- The OS kernel, the Python interpreter and the hardware are not compromised at installation time.
- K0 (MAC), the Commander private key, and the plugin/installation signing keys are kept
  **off** the device.
- The C2 is trusted and authenticated by its TLS certificate.
- Operators are trained; TEMS supports their decisions, and it does not replace them.

## 8. Verification

| Check | Where |
|---|---|
| Unit, integration and attack tests | `pytest` (CI on Linux and Windows with Python 3.10–3.13, and on macOS) |
| macOS response rules | CI parses the generated `pf` and dummynet rules with the real `pfctl -n` on macOS |
| Property-based fuzzing of every parser | `tests/test_fuzz.py` (`HYPOTHESIS_PROFILE=deep` for long runs; a deep run found the 1.2.1 STIX bug) |
| Static security analysis | `bandit -c pyproject.toml -r src/tems` (all severities) |
| Type safety | `mypy --strict` |
| Known-vulnerable dependencies | `pip-audit -r requirements-dev.lock` |
| Dependency integrity | `pip install --require-hashes -r requirements*.lock`; CI checks the locks are current |
| Installation integrity | `tems verify-installation` |
| Audit-log authenticity | `tems verify-log --mac-key K0` |

## 9. Revision history

| TEMS version | Changes to this threat model |
|---|---|
| Unreleased | Process ancestry (`ancestor_name`) closes the "server -> cmd -> powershell" gap. Persistence telemetry (autostart locations) and discovery-burst detection added, with new denial-of-service rows (planted files, launch flood hiding an attack: lost launches are now reported) and a residual risk for unwatched persistence. Ancestry is read with start-time checks, so a reused PID never lends its name. |
| 1.4.0 | Renamed tools (file-name, SHA-256 and masquerade checks) and short-lived processes (50 ms PID watcher, measured to catch processes living 80 ms or more) narrow the evasion residual risk. Executables are hashed only if they are regular files under 64 MiB, opened non-blocking, so a planted FIFO cannot stall the agent. Behavior detection: new denial-of-service rows (flood hiding an attack, process churn, slow rules), PID-reuse protection for `kill_process`, command lines neutralised, and a residual risk for rule evasion. |
| 1.3.0 | Signing keys are passphrase-protected (residual risk narrowed to weak passphrases). The dashboard loads nothing from outside (new denial-of-service row). macOS joins the platforms, with `pf` isolation and dummynet throttling. |
| 1.2.1 | Denial of service: a STIX bundle without `objects` raised an unhandled `AttributeError` and stopped `tems run --stix` at start-up (T4). Fixed, with a regression test. No other threat, mitigation or residual risk changed. |
| 1.2.0 | First version. Covers plugin signing, the watchdog, the forward-secure audit log, installation integrity and the security audit. |

Full release notes are in the [changelog](https://github.com/toussamakram-lab/tems/blob/main/CHANGELOG.md).
