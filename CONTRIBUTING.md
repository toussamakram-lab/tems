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
  be proposed for the built-in set.
- **Fix an issue.** Issues labelled `good first issue` are a good starting point. Comment on
  the issue so others know you're working on it.

## Development setup

```bash
git clone https://github.com/toussamakram-lab/tems.git
cd tems
make setup            # .venv + runtime/dev dependencies + editable install
make test             # pytest
make lint             # ruff check + format check
```

Without `make`:

```bash
python -m venv .venv
. .venv/bin/activate               # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
pip install -e .
pytest
ruff check src tests && ruff format --check src tests
```

Docs preview: `pip install -r docs/requirements.txt && mkdocs serve`.

## Pull request checklist

- [ ] One logical change per PR, with a clear title and description (what and why).
- [ ] Tests added or updated; `pytest` passes.
- [ ] `ruff check` and `ruff format --check` pass.
- [ ] Public functions and classes have type hints and docstrings.
- [ ] Docs updated if behaviour, CLI options or the policy format changed.
- [ ] No new network calls in the agent path (TEMS is offline-first).

CI runs lint and tests on Ubuntu and Windows with Python 3.10–3.12, builds the docs and
builds the Docker image. All checks must pass before merge.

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
4. **Reversible.** A new network restriction must be removable by `tems restore`.
5. **Fail safe.** Errors become failed `ExecutionResult`s, never exceptions that stop the
   agent. A missing operator answer means "declined".

## Coding style

- Python 3.10+, formatted with `ruff format` (line length 100).
- Type hints everywhere; Google-style docstrings (`Args:`, `Returns:`, `Raises:`).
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
