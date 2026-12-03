# Security policy

TEMS is a security tool that can run with root or Administrator privileges and change
firewall rules and processes. We take vulnerabilities in it seriously and appreciate
responsible disclosure.

## Supported versions

Security fixes are made on the latest 1.x release.

| Version | Supported |
|---|---|
| 1.3.x (latest: 1.3.0) | Yes |
| 1.0.x – 1.2.x | No: upgrade to 1.3.x |
| < 1.0 | No |

## Reporting a vulnerability

**Please do not report vulnerabilities in public issues, discussions or pull requests.**

Report privately through GitHub:

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability** (GitHub private vulnerability reporting).
3. Fill in the form.

Please include:

- the affected version (`tems --version`) and platform (OS, Python version);
- the component (executor, plugin loader, audit log, CLI, policy parser, …);
- steps to reproduce, ideally with a minimal policy file or proof of concept;
- the impact as you understand it (e.g. privilege escalation, audit log bypass);
- whether you would like to be credited, and under what name.

## What to expect

| Stage | Target time |
|---|---|
| Acknowledgement of your report | 3 business days |
| Initial assessment (valid? severity?) | 10 business days |
| Fix or mitigation for high/critical issues | 90 days, sooner when possible |

We will keep you updated, agree a disclosure date with you, and credit you in the release
notes and security advisory unless you prefer to stay anonymous.

## Scope

In scope, for example:

- Command or argument injection in the executor.
- Ways to make TEMS change the host **without** `--execute`, or bypass operator
  confirmation in interactive mode or `require_confirmation` rules.
- Killing protected processes, or isolation that cannot be undone with `tems restore`.
- Modifying, deleting or reordering audit log entries without `tems verify-log` detecting it.
- Reading encrypted audit content without the key, or making TEMS write plaintext to an
  encrypted log.
- Getting blocklisted traffic accepted into a baseline (baseline poisoning).
- Reading Commander's-eyes-only evidence without the Commander private key, making
  TEMS write plaintext evidence while a Commander key is configured, or modifying
  encrypted evidence without `tems decrypt-evidence` detecting it.
- Using the cooldown circuit breaker to blind TEMS to threat-intel matches
  (by design the first match of each cooldown is still handled in full).
- Policies that pass validation but are interpreted differently than written.
- Loading a plugin that is unsigned, modified or signed by another key while
  `TEMS_PLUGIN_PUBKEY` is set (including swapping the file during loading).
- Making the watchdog restart the agent with different options, run other code, or
  escalate privileges.
- Loading plugins from locations other users can write to.
- Unsafe deserialisation in policy parsing (TEMS uses `yaml.safe_load`).

Out of scope:

- Attacks that need privileges equal to or higher than the TEMS process (for example,
  root replacing the TEMS binary or editing its policy).
- Malicious plugins or model files deliberately installed by an administrator: plugins
  run with the agent's privileges by design (see [docs/plugins.md](docs/plugins.md)).
- Detection evasion of the built-in synthetic or demo models (detection quality issues
  are welcome as regular issues).
- Denial of service that needs local administrator access.

The full threat model (assets, adversaries, STRIDE analysis, residual risks) is in
[docs/threat_model.md](docs/threat_model.md).

## Built-in hardening (1.0.1)

The 1.0.1 security audit added the following; each item has a regression test in
`tests/test_hardening.py`, and CI runs `bandit` (all severities), `mypy --strict` and
`pip-audit` on every change.

| Area | Protection |
|---|---|
| Terminal/log injection | External strings (process names, STIX/blocklist notes, plugin feature names) have control characters, ANSI escapes, newlines and bidi/zero-width characters replaced with visible escapes before they are displayed or stored |
| Hostile input files | Policy ≤ 1 MiB, blocklist ≤ 16 MiB, STIX ≤ 64 MiB, keys ≤ 64 KiB; regular files only; JSON depth ≤ 64; YAML without anchors/aliases (billion laughs), without duplicate keys, depth ≤ 32 |
| PCAP | Truncated headers, corrupted records and invalid timestamps end the replay cleanly; malformed packets are skipped and counted |
| Command execution | Fixed argument lists, never a shell; tools resolved from trusted system paths only (`PATH` hijacking impossible), scrubbed environment on POSIX; auto-detected interface names validated |
| Files | Audit log, evidence, keys, models, report and sync state created `0600` in `0700` directories; never written through symlinks; created exclusively (no overwrite races); written atomically |
| Evidence | Collision-proof names; with a Commander key the bundle never touches the disk in plaintext, and a failed encryption leaves nothing behind |
| Audit log | Cross-process lock keeps one chain when several TEMS processes write; `fsync` per entry; a final line torn by power loss is trimmed and the repair recorded in the chain |
| Model files | Pickles: refused (POSIX) if they or their directory are writable by others or owned by another user |
| Dashboard | Only `localhost`/bound-address `Host` headers (DNS rebinding); cross-origin requests refused; no CORS headers; CSP, COOP, CORP, Permissions-Policy, `nosniff`, `DENY` framing; `/api/*` rate-limited (429); no server banner; bounded concurrency |
| Sync | TLS 1.2+, certificate and host name always verified (private CA via `TEMS_SYNC_CA_FILE`); certificate failures are errors (possible interception), never silent retries; redirects refused (they would re-send the token); credentials in URLs rejected |
| Errors & OPSEC | No Python tracebacks for users (`TEMS_DEBUG=1` to diagnose); keys are not printed to a terminal unless `--print`; secrets never appear in logs or the audit trail |

## Added in 1.2.0

| Area | Protection |
|---|---|
| Audit log | Forward-secure HMAC per entry (one-way key evolution, K0 off-device): history before a compromise cannot be forged or deleted; sync detects rewrites of already-synced entries |
| TEMS code | Signed manifest of every installed file, bytecode included; `tems run` refuses modified, missing or extra files when `TEMS_INTEGRITY_PUBKEY` is set |
| Dependencies | Universal lock files with SHA-256 of every file; `--require-hashes` installs in CI and Docker; CI fails on stale locks |
| Parsers | Property-based fuzzing (Hypothesis) of every untrusted-input parser |
| Dashboard | Token login (constant-time, HttpOnly/SameSite=Strict cookie) beyond localhost; optional TLS |

## Fixed in 1.2.1

| Area | Fix |
|---|---|
| STIX parser | A valid STIX bundle without `objects` raised an unexpected `AttributeError`, which stopped `tems run --stix` at startup. Such a bundle now loads as an empty feed. Found by fuzzing; covered by `test_stix_bundle_without_objects_does_not_crash` |

## Known limitations

- **Unsetting `TEMS_PLUGIN_PUBKEY` downgrades to unsigned plugins (with a warning).**
  This is by design for development. Anyone who can change the agent's environment
  already controls the agent, so set the key in the root-owned service configuration
  (systemd unit, Windows service registry), not in a user shell.
- The plugin and installation signing key is passphrase-protected, but a weak passphrase
  can be guessed from a stolen key file; use a strong one and keep the key offline.
- The watchdog restarts the agent but not itself: run it under a service manager.

## Hardening guidance for deployments

- Run in **dry-run mode** until the policy has been tuned on the device's real baseline.
- Prefer `--interactive` and `require_confirmation: true` for disruptive actions.
- Keep the policy file, plugin directory and TEMS installation writable by root/Administrator only.
- Ship the audit log upstream when a link is available, and run `tems verify-log` on
  received copies. The hash chain shows tampering but cannot prevent deletion of the whole file.
- Generate the Commander key pair (`tems generate-keys`) on a trusted machine, keep the
  private key and its passphrase off every agent, and deploy only `commander_public.pem`
  (`TEMS_COMMANDER_PUBKEY`). Evidence is then unreadable on a captured device.
- Set `TEMS_AUDIT_KEY_FILE` to a root/Administrator-only key file (`tems generate-key -o`)
  on devices that may be captured. Keep an offline copy of the key, and rotate it by
  prepending the new key (`new,old`).
- Always configure `--allow-host` for a management or C2 address before using `--execute`
  with isolation rules, so the device stays reachable.

## Safe harbor

We will not pursue legal action against researchers who act in good faith: who test only
against systems they own or are authorised to test, avoid privacy violations and service
disruption, and give us reasonable time to fix an issue before disclosure.
