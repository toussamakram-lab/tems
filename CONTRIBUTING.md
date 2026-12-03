# Contributing to TEMS

Thanks for your interest in TEMS! Bug reports, docs fixes, new plugins and features are
all welcome. This guide explains how to get set up and what we look for in a pull request.

> **Security issues:** please do **not** open a public issue. Follow [SECURITY.md](SECURITY.md).

## Ways to contribute

- **Report a bug.** Open an issue with steps to reproduce, the expected and actual
  behaviour, your OS, Python version and `tems --version`. Attach the relevant part of
  the audit log if it helps (remove anything sensitive first).
- **Suggest a feature.** Open an issue describing the operational problem first, before the
  solution. Mission context ("during EMCON we need…") is very useful.
- **Improve the docs.** Typos, unclear steps and missing examples are all fair game.
- **Write a plugin.** See [docs/plugins.md](docs/plugins.md). Generic, reusable plugins can
  be proposed for the built-in set. Fielded agents can be set to load only signed
  plugins, so check that your plugin works when signed with `tems sign-plugin`.
- **Fix an issue.** Issues labelled `good first issue` are a good starting point. Comment on
  the issue so others know you're working on it.

## Development setup

```bash
git clone https://github.com/toussamakram-lab/tems.git
cd tems
make setup            # .venv + hash-pinned dependencies + editable install
make test             # pytest
make lint             # ruff check + format check
make security         # bandit + mypy --strict + pip-audit
```

Without `make`:

```bash
python -m venv .venv
. .venv/bin/activate               # Windows: .venv\Scripts\activate
pip install --require-hashes -r requirements-dev.lock
pip install --no-deps -e .
pytest
ruff check src tests examples deploy && ruff format --check src tests examples deploy
bandit -c pyproject.toml -r src/tems && mypy && pip-audit -r requirements-dev.lock
```

Docs preview: `make docs-serve` (or `pip install -r docs/requirements.txt && zensical serve`).
`make docs` builds with `--strict`, as CI does.

### Changing dependencies

Dependencies are installed from hash-pinned lock files (`requirements.lock`,
`requirements-dev.lock`), never straight from `requirements*.txt`. After editing a
`requirements*.txt` file, run `make lock` and commit the lock files with your change.

CI checks that the lock files match a fresh resolve of the latest releases. When an
upstream package publishes a new version, that check fails without any code change.
Run `make lock`, run the tests against the new versions, and commit the result.

## Pull request checklist

- [ ] One logical change per PR, with a clear title and description (what and why).
- [ ] Tests added or updated; `pytest` passes.
- [ ] `make lint` passes (`ruff check` and `ruff format --check`).
- [ ] `make security` passes: no new bandit findings (or a justified `# nosec`),
      `mypy --strict` is clean, and `pip-audit` reports no known vulnerabilities.
- [ ] Public functions and classes have type hints and docstrings.
- [ ] Docs updated if behaviour, CLI options or the policy format changed.
- [ ] Lock files regenerated with `make lock` if dependencies changed.
- [ ] No new network calls in the agent path (TEMS is offline-first).

CI runs on every pull request and on every push to `main`:

- **Lint:** ruff check and format check.
- **Security:** bandit, `mypy --strict`, pip-audit, and a check that the lock files are up to date.
- **Tests:** pytest on Ubuntu and Windows with Python 3.10–3.13 and on macOS (3.10, 3.13),
  plus a CLI smoke test; on macOS, the real `pfctl` parses the generated `pf` rules.
- **Docs and Docker:** a strict docs build, and a Docker image build with a smoke test.

All checks must pass before merge.

CI sets `GITHUB_ACTIONS`, which makes Typer and Rich add text styling to CLI output.
If a test that checks CLI output passes locally but fails in CI, rerun it with
`GITHUB_ACTIONS=true` to reproduce. Strip ANSI styling before comparing text, as the
`plain()` helper in `tests/test_cli.py` does.

## Safety rules for code that changes the host

The executor can rewrite firewall rules and kill processes, so changes in this area get
extra review:

1. **Dry run stays the default.** Nothing may change the host unless `dry_run=False`,
   which only `--execute` sets.
2. **Tests must never touch the host.** `tests/conftest.py` blocks real commands and
   process signals for every test. Use the `fake_runner` and `mock_executor` fixtures;
   never weaken the autouse guard.
3. **No shell.** Commands are argument lists passed to `subprocess.run` without
   `shell=True`. Validate any value that ends up in a command.
4. **Reversible.** A new network restriction must be removable by `tems restore`, on
   every platform that has it (Linux, Windows and macOS).
5. **Fail safe.** Errors become failed `ExecutionResult`s, never exceptions that stop the
   agent. A missing operator answer means "declined".

## Rules for code that reads untrusted input

Blocklists, STIX bundles, PCAPs, policy files, plugin output and process names all come
from outside TEMS and may be hostile:

1. **Read with limits.** Use `tems.safeio` (`read_bytes_limited`, `load_json_limited`)
   rather than plain `open()` or `json.load()`, so a crafted file cannot exhaust memory.
2. **Escape before display.** Pass external text through `tems.sanitize.clean` before it
   reaches the terminal, the audit log, the dashboard or a report.
3. **Fuzz new parsers.** Every parser of untrusted input has a property-based test
   (Hypothesis) in `tests/test_fuzz.py`. Add one for a new parser. When fuzzing finds a
   crash, add a regression test with the exact input.
4. **Don't weaken the self-protection.** Keep plugin signature checks, the installation
   integrity check and forward-secure audit MACs working; see [SECURITY.md](SECURITY.md)
   and the [threat model](docs/threat_model.md).

## Coding style

- Python 3.10+, formatted with `ruff format` (line length 100).
- Type hints everywhere, checked with `mypy --strict`; Google-style docstrings
  (`Args:`, `Returns:`, `Raises:`).
- Prefer small, pure functions; keep I/O at the edges (CLI, collectors, executor).
- Log with the `logging` module (`log = logging.getLogger(__name__)`), never `print`
  outside the CLI and UI.

## Commit messages

Use the imperative mood and explain *why* in the body when it isn't obvious:

```text
Skip kernel threads when choosing a process to kill

kworker threads can top the CPU list during heavy I/O; terminating them
fails and hides the real culprit.
```

## Licensing

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE), the project's license.

## Code of conduct

Be respectful and constructive. Harassment or personal attacks are not tolerated in
issues, pull requests or any other project space. Maintainers may remove content or block
participants who don't follow this.
