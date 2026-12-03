"""After-Action Report generation."""

import re

import pytest
from typer.testing import CliRunner

from tems.cli import app
from tems.logger import AuditLog, generate_key
from tems.report import build_report, render_report

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
SHA = "a" * 64


def populate(log, with_summary=True):
    log.append("run_started", {"phase": "emcon", "collector": "system", "dry_run": False})
    log.append("phase_change", {"from": "garrison", "to": "emcon"})
    a1 = log.append("anomaly", {"phase": "emcon", "score": 0.71, "method": "zscore",
                                "summary": "CPU load 6.3x std above normal",
                                "recommended_action": "alert_operator"})  # fmt: skip
    log.record_operator_decision(a1["seq"], "emcon", 0.71, "alert_operator", True, "y")
    log.record_execution(a1["seq"], {"action": "alert_operator", "success": True,
                                     "dry_run": False})  # fmt: skip
    log.record_execution(a1["seq"], {"action": "capture_forensics", "success": True,
                                     "dry_run": False, "artifact": "evidence/x_3.zip",
                                     "sha256": SHA})  # fmt: skip
    a2 = log.append("anomaly", {"phase": "emcon", "score": 1.0, "method": "threat_intel",
                                "summary": "<script>alert(1)</script> to 198.51.100.42",
                                "recommended_action": "isolate_network"})  # fmt: skip
    log.record_operator_decision(a2["seq"], "emcon", 1.0, "isolate_network", False, "n")
    log.record_execution(a2["seq"], {"action": "capture_forensics", "success": True,
                                     "dry_run": True, "artifact": "evidence/y_8.zip"})  # fmt: skip
    log.append("anomaly_suppressed", {"subjects": ["process:x"]})
    log.append("heartbeat", {"samples": 300})
    if with_summary:
        log.append("run_summary", {"reason": "completed", "samples": 412})
    return log


@pytest.fixture
def log(tmp_path):
    return populate(AuditLog(tmp_path / "audit.jsonl"))


def test_report_numbers(log):
    r = build_report(log)
    assert r.chain_ok
    assert r.samples == 412 and r.samples_exact
    assert r.anomalies == 2 and r.intel_hits == 1 and r.suppressed == 1
    assert r.authorized == 1 and r.declined == 1
    assert r.phases == ["emcon"]
    assert r.duration_seconds >= 0
    assert [e["sha256"] for e in r.evidence] == [SHA, None]
    assert r.evidence[1]["dry_run"] is True
    assert r.actions["capture_forensics"] == 2
    assert r.top_anomalies[0]["score"] == 1.0  # highest first
    assert r.top_anomalies[1]["operator"] == "authorized"


def test_samples_from_heartbeat_when_run_was_killed(tmp_path):
    r = build_report(populate(AuditLog(tmp_path / "a.jsonl"), with_summary=False))
    assert r.samples == 300 and not r.samples_exact
    assert r.runs[0].end_reason == "unknown"


def test_html_is_standalone_and_escaped(log):
    html = render_report(build_report(log, title="Operation <Night> Owl"))
    assert html.startswith("<!DOCTYPE html>")
    assert "<script" not in html.lower()  # no scripts at all...
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html  # ...and data is escaped
    assert not re.search(r"(src|href)=\"https?://", html)  # no external resources
    assert "Operation &lt;Night&gt; Owl" in html
    for text in ("412", SHA, "evidence/x_3.zip", "Audit chain intact", "Threat-intel hits",
                 "Authorized", "Declined", "dry run, not written"):  # fmt: skip
        assert text in html


def test_broken_chain_is_flagged(log):
    log.path.write_text(log.path.read_text().replace('"score": 0.71', '"score": 0.11'))
    r = build_report(AuditLog.reader(log.path))
    assert not r.chain_ok
    assert "Audit chain BROKEN" in render_report(r)


def test_empty_log(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text("")
    r = build_report(AuditLog.reader(path))
    assert r.anomalies == 0 and r.samples == 0 and not r.samples_exact
    assert "No anomalies were recorded" in render_report(r)


def test_cli_report(log, tmp_path):
    out = tmp_path / "out" / "mission_report.html"
    result = runner.invoke(app, ["report", "--audit-log", str(log.path), "--output", str(out)])
    assert result.exit_code == 0, result.output
    assert out.is_file() and "After-Action Report" in result.output
    assert "412" in result.output


def test_cli_report_exit_code_on_tampering(log, tmp_path):
    log.path.write_text(log.path.read_text().replace('"score": 0.71', '"score": 0.11'))
    result = runner.invoke(app, ["report", "--audit-log", str(log.path),
                                 "-o", str(tmp_path / "r.html")])  # fmt: skip
    assert result.exit_code == 1 and (tmp_path / "r.html").exists()


def test_cli_report_on_encrypted_log(tmp_path):
    key = generate_key()
    log = populate(AuditLog(tmp_path / "enc.jsonl", key=key))
    out = tmp_path / "r.html"
    no_key = runner.invoke(app, ["report", "--audit-log", str(log.path), "-o", str(out)])
    assert no_key.exit_code == 2 and "TEMS_AUDIT_KEY" in no_key.output
    with_key = runner.invoke(app, ["report", "--audit-log", str(log.path), "-o", str(out)],
                             env={"TEMS_AUDIT_KEY": key, "COLUMNS": "200"})  # fmt: skip
    assert with_key.exit_code == 0
    assert "encrypted at rest" in out.read_text(encoding="utf-8")


def test_report_after_a_real_run(policy_path, tmp_path, mock_executor, mocker):
    mocker.patch("tems.cli.ActionExecutor", return_value=mock_executor)
    audit = tmp_path / "audit.jsonl"
    run = runner.invoke(app, ["run", "--config", str(policy_path), "--synthetic", "--phase",
                              "emcon", "--iterations", "30", "--explain", "zscore",
                              "--no-dashboard", "--audit-log", str(audit)])  # fmt: skip
    assert run.exit_code == 0, run.output
    r = build_report(AuditLog.reader(audit))
    assert r.samples == 30 and r.samples_exact
    assert r.runs[0].end_reason == "completed" and r.runs[0].dry_run is True
    assert r.anomalies >= 1
