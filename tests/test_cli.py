"""CLI tests via Typer's runner. The executor class is replaced with a mock."""

import re
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from conftest import executed
from tems import __version__
from tems.cli import app
from tems.executor import ExecutionResult
from tems.logger import AuditLog

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def plain(text: str) -> str:
    """``text`` without ANSI styles.

    Typer forces Rich terminal output when ``GITHUB_ACTIONS``/``FORCE_COLOR`` is set,
    and ``NO_COLOR`` removes colours but not bold, so CI help text carries escape codes.
    """
    return _ANSI.sub("", text)


@pytest.fixture
def executor_cls(mock_executor):
    """Replace ActionExecutor in the CLI with a mock class returning ``mock_executor``."""
    cls = MagicMock(return_value=mock_executor)
    cls.return_value.has_privileges.return_value = True
    with patch("tems.cli.ActionExecutor", cls):
        yield cls


def run_args(policy_path, audit, *extra):
    return [
        "run", "--config", str(policy_path), "--synthetic", "--phase", "emcon",
        "--iterations", "40", "--explain", "zscore", "--no-dashboard",
        "--audit-log", str(audit), *extra,
    ]  # fmt: skip


def test_help_lists_commands():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("run", "train", "sync", "restore", "verify-log", "validate-config", "plugins"):
        assert command in plain(result.output)


def test_run_help_shows_new_options():
    result = runner.invoke(app, ["run", "--help"])
    assert result.exit_code == 0
    for option in ("--execute", "--interactive", "--blocklist", "--no-intel", "--model-dir",
                   "--retrain", "--ioc-rate", "whitelist"):  # fmt: skip
        assert option in plain(result.output)


def test_sync_help_documents_exit_codes():
    result = runner.invoke(app, ["sync", "--help"])
    assert result.exit_code == 0
    output = plain(result.output)
    assert "--transport" in output and "75" in output


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0 and __version__ in result.output


def test_run_is_dry_run_by_default(policy_path, tmp_path, executor_cls):
    audit = tmp_path / "audit.jsonl"
    result = runner.invoke(app, run_args(policy_path, audit))
    assert result.exit_code == 0, result.output
    assert executor_cls.call_args.kwargs["dry_run"] is True
    assert "DRY-RUN" in result.output
    events = [e["event"] for e in AuditLog(audit).entries()]
    assert "anomaly" in events and "action_executed" in events


def test_execute_flag_disables_dry_run(policy_path, tmp_path, executor_cls):
    result = runner.invoke(app, run_args(policy_path, tmp_path / "a.jsonl", "--execute"))
    assert result.exit_code == 0, result.output
    assert executor_cls.call_args.kwargs["dry_run"] is False
    assert "LIVE RESPONSE MODE" in result.output


def test_interactive_run_records_operator_choices(policy_path, tmp_path, executor_cls):
    audit = tmp_path / "audit.jsonl"
    with patch("tems.ui.TemsConfirm.ask", return_value=False) as ask:
        result = runner.invoke(app, run_args(policy_path, audit, "--interactive"))
    assert result.exit_code == 0, result.output

    entries = AuditLog(audit).entries()
    anomalies = [e for e in entries if e["event"] == "anomaly"]
    decisions = [e for e in entries if e["event"] == "operator_decision"]
    offers = [e for e in entries if e["event"] == "whitelist_decision"]
    assert anomalies and len(decisions) == len(anomalies)
    assert all(d["payload"]["response"] == "declined" for d in decisions)
    # Every decline is followed by a whitelist offer (declined too, by the mock).
    assert ask.call_count == len(decisions) + len(offers)
    assert offers and not any(o["payload"]["accepted"] for o in offers)
    assert set(executed(executor_cls.return_value)) == {"capture_forensics"}  # evidence only


def test_allow_host_validated(policy_path, tmp_path, executor_cls):
    result = runner.invoke(
        app, run_args(policy_path, tmp_path / "a.jsonl", "--allow-host", "not-an-ip")
    )
    assert result.exit_code == 2


def test_unknown_phase(policy_path, tmp_path, executor_cls):
    args = run_args(policy_path, tmp_path / "a.jsonl")
    args[args.index("emcon")] = "brunch"
    result = runner.invoke(app, args)
    assert result.exit_code == 2


def test_unknown_collector(policy_path, tmp_path, executor_cls):
    result = runner.invoke(app, ["run", "--config", str(policy_path), "--collector", "nope",
                                 "--audit-log", str(tmp_path / "a.jsonl")])  # fmt: skip
    assert result.exit_code == 2


def test_verify_log(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append("event", {"i": 1})
    ok = runner.invoke(app, ["verify-log", str(log.path)])
    assert ok.exit_code == 0 and "OK" in ok.output

    log.path.write_text(log.path.read_text().replace('"i": 1', '"i": 2'))
    bad = runner.invoke(app, ["verify-log", str(log.path)])
    assert bad.exit_code == 1 and "TAMPERED" in bad.output


def test_validate_config(policy_path, tmp_path):
    ok = runner.invoke(app, ["validate-config", "--config", str(policy_path)])
    assert ok.exit_code == 0 and "emcon" in ok.output

    broken = tmp_path / "bad.yaml"
    broken.write_text("phases: {}\ndefault_phase: missing\n")
    bad = runner.invoke(app, ["validate-config", "--config", str(broken)])
    assert bad.exit_code == 2


def test_plugins_lists_builtins():
    result = runner.invoke(app, ["plugins"])
    assert result.exit_code == 0
    for name in ("system", "synthetic", "isolation_forest"):
        assert name in result.output


def test_validate_config_shows_high_threshold(policy_path):
    result = runner.invoke(app, ["validate-config", "--config", str(policy_path)])
    assert result.exit_code == 0
    assert "High at" in result.output and "0.65" in result.output and "0.85" in result.output


def test_run_reports_threat_intel(policy_path, tmp_path, executor_cls):
    blocklist = policy_path.parent / "blocklist.txt"
    audit = tmp_path / "audit.jsonl"
    args = run_args(policy_path, audit, "--blocklist", str(blocklist), "--ioc-rate", "1",
                    "--anomaly-rate", "0.3")  # fmt: skip
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "4 indicators" in result.output and "THREAT INTEL MATCH" in result.output
    methods = {e["payload"]["method"] for e in AuditLog(audit).entries() if e["event"] == "anomaly"}
    assert "threat_intel" in methods


def test_run_with_missing_explicit_blocklist(policy_path, tmp_path, executor_cls):
    args = run_args(policy_path, tmp_path / "a.jsonl", "--blocklist", str(tmp_path / "none.txt"))
    assert runner.invoke(app, args).exit_code == 2


def test_train_then_run_with_model_dir(policy_path, tmp_path, executor_cls):
    models = tmp_path / "models"
    trained = runner.invoke(app, [
        "train", "--config", str(policy_path), "--synthetic", "--phase", "garrison",
        "--phase", "emcon", "--baseline", "60", "--model-dir", str(models),
        "--audit-log", str(tmp_path / "train.jsonl"),
    ])  # fmt: skip
    assert trained.exit_code == 0, trained.output
    assert sorted(p.name for p in models.iterdir()) == ["emcon.joblib", "garrison.joblib"]

    audit = tmp_path / "audit.jsonl"
    ran = runner.invoke(app, run_args(policy_path, audit, "--model-dir", str(models)))
    assert ran.exit_code == 0, ran.output
    assert "Loaded baselines for: garrison, emcon" in ran.output  # policy order
    events = [e["event"] for e in AuditLog(audit).entries()]
    assert "baselines_loaded" in events and "baseline_trained" not in events


def test_run_trains_and_saves_missing_phase(policy_path, tmp_path, executor_cls):
    models = tmp_path / "models"
    result = runner.invoke(
        app, run_args(policy_path, tmp_path / "a.jsonl", "--model-dir", str(models))
    )
    assert result.exit_code == 0, result.output
    assert (models / "emcon.joblib").exists()


def test_train_rejects_unknown_phase(policy_path, tmp_path):
    result = runner.invoke(app, ["train", "--config", str(policy_path), "--synthetic",
                                 "--phase", "brunch", "--model-dir", str(tmp_path)])  # fmt: skip
    assert result.exit_code == 2


def make_log(tmp_path, n=3):
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(n):
        log.append("event", {"i": i})
    return log.path


def test_sync_offline_exits_tempfail(tmp_path):
    path = make_log(tmp_path)
    result = runner.invoke(app, ["sync", "--audit-log", str(path), "--link", "down"])
    assert result.exit_code == 75
    assert "DDIL detected, queuing logs" in result.output and "QUEUED" in result.output


def test_sync_online_then_up_to_date(tmp_path):
    path = make_log(tmp_path)
    first = runner.invoke(app, ["sync", "--audit-log", str(path), "--link", "up"])
    assert first.exit_code == 0 and "SYNCED" in first.output
    status = runner.invoke(app, ["sync", "--audit-log", str(path), "--status"])
    assert "0" in status.output and "pending" in status.output
    second = runner.invoke(app, ["sync", "--audit-log", str(path), "--link", "up"])
    assert second.exit_code == 0 and "UP_TO_DATE" in second.output


def test_sync_refuses_tampered_log(tmp_path):
    path = make_log(tmp_path)
    path.write_text(path.read_text().replace('"i": 1', '"i": 5'))
    result = runner.invoke(app, ["sync", "--audit-log", str(path), "--link", "up"])
    assert result.exit_code == 1


def test_sync_http_requires_https(tmp_path):
    path = make_log(tmp_path)
    result = runner.invoke(app, ["sync", "--audit-log", str(path), "--transport", "http",
                                 "--url", "http://c2.example/api"])  # fmt: skip
    assert result.exit_code == 2


@pytest.fixture(scope="module")
def small_pcap(tmp_path_factory):
    from tems.demo_pcap import write_demo_pcap

    path = tmp_path_factory.mktemp("cli_pcap") / "demo.pcap"
    return write_demo_pcap(path, normal_seconds=60, tunnel_seconds=10)


def test_run_on_pcap(policy_path, tmp_path, executor_cls, small_pcap):
    audit = tmp_path / "audit.jsonl"
    result = runner.invoke(app, [
        "run", "--config", str(policy_path), "--pcap", str(small_pcap), "--phase", "transit",
        "--baseline", "50", "--explain", "zscore", "--no-dashboard", "--audit-log", str(audit),
    ])  # fmt: skip
    assert result.exit_code == 0, result.output
    assert "Input finished" in result.output
    assert "DNS query name length" in result.output
    events = [e["event"] for e in AuditLog(audit).entries()]
    assert "anomaly" in events


def test_pcap_too_short_for_baseline(policy_path, tmp_path, small_pcap):
    args = ["run", "--config", str(policy_path), "--pcap", str(small_pcap),
            "--baseline", "500", "--audit-log", str(tmp_path / "a.jsonl")]  # fmt: skip
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    assert "not enough data" in result.output


def test_pcap_and_synthetic_conflict(policy_path, tmp_path, small_pcap):
    args = ["run", "--config", str(policy_path), "--pcap", str(small_pcap),
            "--synthetic", "--audit-log", str(tmp_path / "a.jsonl")]  # fmt: skip
    result = runner.invoke(app, args)
    assert result.exit_code == 2


def test_dashboard_command_starts_uvicorn(tmp_path, mocker):
    run = mocker.patch("uvicorn.run")
    log = tmp_path / "a.jsonl"
    result = runner.invoke(app, ["dashboard", "--port", "9090", "--audit-log", str(log)])
    assert result.exit_code == 0, result.output
    run.assert_called_once()
    assert run.call_args.kwargs["host"] == "127.0.0.1" and run.call_args.kwargs["port"] == 9090
    assert "http://127.0.0.1:9090/" in result.output
    assert "exposed" not in result.output


def test_dashboard_warns_when_exposed(tmp_path, mocker):
    mocker.patch("uvicorn.run")
    result = runner.invoke(app, ["dashboard", "--host", "0.0.0.0", "--audit-log",
                                 str(tmp_path / "a.jsonl")])  # fmt: skip
    assert result.exit_code == 0
    assert "Dashboard exposed" in result.output


def test_restore_defaults_to_dry_run(mock_executor):
    mock_executor.restore_network.return_value = ExecutionResult(
        "restore_network", True, True, "would remove", ("iptables -X X",)
    )
    cls = MagicMock(return_value=mock_executor)
    with patch("tems.cli.ActionExecutor", cls):
        result = runner.invoke(app, ["restore"])
    assert result.exit_code == 0
    assert cls.call_args.kwargs["dry_run"] is True
    assert "--execute" in result.output
