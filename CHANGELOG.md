# Changelog

All notable changes to TEMS are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and TEMS
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- `make lock` passes `--upgrade` to uv, so it resolves the latest releases exactly as CI's
  lock-file freshness check does. Without it, uv kept the existing pins.
- README: the release badge follows the latest GitHub release; the "What's new" section
  covers v1.2.1.
- Docs: the overview lists the 1.2 modules and all 17 CLI commands; SECURITY.md names
  1.2.1 as the latest supported version; CONTRIBUTING.md describes the hash-pinned
  install, `make security`, `make lock` and the rules for code that reads untrusted input.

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

[Unreleased]: https://github.com/toussamakram-lab/tems/compare/v1.2.1...HEAD
[1.2.1]: https://github.com/toussamakram-lab/tems/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/toussamakram-lab/tems/releases/tag/v1.2.0
