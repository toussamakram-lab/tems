"""Shared fixtures.

Safety: the autouse ``no_host_changes`` fixture makes any attempt to run a real
system command or signal a real process fail the test, so the suite can never
alter the machine it runs on (firewall, processes, traffic shaping).
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path
from unittest.mock import MagicMock

import psutil
import pytest

from tems.executor import ActionExecutor, ExecutionResult
from tems.plugins.builtin import IsolationForestDetector, SyntheticCollector

POLICY_PATH = Path(__file__).resolve().parents[1] / "config" / "policy_rules.yaml"


@pytest.fixture(autouse=True)
def no_ambient_audit_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests start without an audit key, whatever the developer's shell has set."""
    monkeypatch.delenv("TEMS_AUDIT_KEY", raising=False)
    monkeypatch.delenv("TEMS_AUDIT_KEY_FILE", raising=False)
    monkeypatch.delenv("TEMS_COMMANDER_PUBKEY", raising=False)
    monkeypatch.delenv("TEMS_COMMANDER_PASSPHRASE", raising=False)
    monkeypatch.delenv("TEMS_STIX", raising=False)
    for name in ("TEMS_PLUGIN_PUBKEY", "TEMS_INTEGRITY_PUBKEY", "TEMS_AUDIT_MAC_STATE",
                 "TEMS_DASHBOARD_TOKEN", "TEMS_WATCHDOG_CHILD", "TEMS_SIGNING_PASSPHRASE",
                 "TEMS_BEHAVIOR_RULES"):  # fmt: skip
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def no_host_changes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block real commands, process signals and network access for every test."""

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("tests must not run real system commands or signal processes")

    def no_network(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("tests must not touch the network")

    monkeypatch.setattr("tems.executor.run_command", refuse)
    for method in ("terminate", "kill", "send_signal", "suspend"):
        monkeypatch.setattr(psutil.Process, method, refuse)
    monkeypatch.setattr("socket.getaddrinfo", no_network)
    monkeypatch.setattr("urllib.request.urlopen", no_network)


@pytest.fixture
def baseline_samples():
    """300 normal synthetic samples."""
    return SyntheticCollector(seed=1).collect_many(300)


@pytest.fixture
def fitted_detector(baseline_samples):
    """Isolation Forest fitted on the baseline."""
    return IsolationForestDetector().fit(baseline_samples)


@pytest.fixture
def policy_path() -> Path:
    """The example policy shipped in config/."""
    return POLICY_PATH


@pytest.fixture
def mock_executor() -> MagicMock:
    """Executor double: records calls and returns a successful dry-run result."""
    executor = MagicMock(spec=ActionExecutor)
    executor.dry_run = True
    executor.commander_fingerprint = None
    executor.execute.side_effect = lambda action, **_: ExecutionResult(
        action=str(getattr(action, "value", action)),
        dry_run=True,
        success=True,
        detail="mocked",
    )
    return executor


def executed(executor: MagicMock) -> list[str]:
    """Actions passed to a mocked executor, in call order."""
    return [str(getattr(c.args[0], "value", c.args[0])) for c in executor.execute.call_args_list]


class FakeRunner:
    """Command runner double that records commands and returns set exit codes."""

    def __init__(self, fail_on: Sequence[str] = ()) -> None:
        """Commands containing any of ``fail_on`` return exit code 1."""
        self.commands: list[list[str]] = []
        self.fail_on = tuple(fail_on)

    def __call__(self, cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
        """Record ``cmd`` and pretend to run it."""
        self.commands.append(list(cmd))
        joined = " ".join(cmd)
        code = 1 if any(token in joined for token in self.fail_on) else 0
        return subprocess.CompletedProcess(list(cmd), code, "", "boom" if code else "")


@pytest.fixture
def fake_runner() -> FakeRunner:
    """A runner that succeeds for every command."""
    return FakeRunner()
