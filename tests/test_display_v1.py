"""v1.0 display: MITRE technique and cooldown status in the console, dashboard and report."""

import io

from fastapi.testclient import TestClient
from rich.console import Console

from tems.agent import COOLDOWN_MESSAGE, RunStats
from tems.dashboard import create_app
from tems.explainer import Contribution, Explanation
from tems.logger import AuditLog
from tems.policy_enforcer import Action, Decision, PlannedAction
from tems.report import build_report, render_report
from tems.ui import RichConsoleUI


def ui():
    console = Console(file=io.StringIO(), width=140, record=True)
    return RichConsoleUI(console, live=False), console


def test_console_panel_shows_the_technique():
    view, console = ui()
    explanation = Explanation(
        0.71, "zscore", [Contribution("dns_query_length", 70, 16, 28, 28)],
        mitre_id="T1048.003",
        mitre_name="Exfiltration Over Alternative Protocol: Unencrypted Non-C2 Protocol",
        mitre_label="DNS tunneling",
    )  # fmt: skip
    alert = PlannedAction(Action.ALERT_OPERATOR, "r", False)
    decision = Decision("transit", 0.71, True, [alert], recommended_action="alert_operator")
    view.show_anomaly(decision, explanation)
    text = console.export_text()
    assert "Possible ATT&CK technique [T1048.003] DNS tunneling" in text
    assert "Exfiltration Over Alternative Protocol" in text  # the official name, dimmed


def test_status_panel_shows_cooldown_and_banner_shows_evidence():
    view, console = ui()
    view.banner(phase="emcon", collector="system", detector="isolation_forest", dry_run=True,
                interactive=False, audit_log="a.jsonl",
                evidence="encrypted for Commander key SHA256:abc")  # fmt: skip
    view._stats = RunStats(cooldown_until=123.0)
    console.print(view._render_status())
    view.summary(RunStats(cooldowns=2, cooldown_suppressed=40), True, "ok")
    text = console.export_text()
    assert "encrypted for Commander key SHA256:abc" in text
    assert "COOLDOWN" in text
    assert "Cooldowns / samples skipped" in text and "2 / 40" in text


def test_banner_warns_about_plaintext_evidence():
    view, console = ui()
    view.banner(phase="emcon", collector="x", detector="y", dry_run=True, interactive=False,
                audit_log="a.jsonl")  # fmt: skip
    assert "plaintext" in console.export_text()


def make_log(tmp_path, ended=False):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append("anomaly", {"phase": "transit", "score": 0.7, "method": "zscore",
                           "summary": "DNS query name length 28x std above normal",
                           "mitre_id": "T1048.003", "mitre_label": "DNS tunneling",
                           "mitre_name": "Exfiltration Over Alternative Protocol",
                           "recommended_action": "alert_operator"})  # fmt: skip
    log.append("cooldown_triggered", {"message": COOLDOWN_MESSAGE, "anomalies": 31,
                                      "window_seconds": 60, "duration_seconds": 120})  # fmt: skip
    if ended:
        log.append("cooldown_ended", {"suppressed_samples": 100})
    log.record_execution(1, {"action": "capture_forensics", "success": True, "dry_run": False,
                             "artifact": "evidence/x_1.zip.enc", "sha256": "c" * 64,
                             "metadata": {"encrypted_for": "SHA256:feed",
                                          "plaintext_sha256": "d" * 64}})  # fmt: skip
    return log


def test_dashboard_api_mitre_and_cooldown(tmp_path):
    log = make_log(tmp_path)
    data = TestClient(base_url="http://127.0.0.1", app=create_app(log.path)).get("/api/logs").json()
    [anomaly] = data["anomalies"]
    assert (anomaly["mitre_id"], anomaly["mitre_label"]) == ("T1048.003", "DNS tunneling")
    assert data["cooldown"]["active"] is True and data["cooldown"]["anomalies"] == 31
    assert data["stats"]["cooldowns"] == 1


def test_dashboard_cooldown_clears(tmp_path):
    data = (
        TestClient(base_url="http://127.0.0.1", app=create_app(make_log(tmp_path, ended=True).path))
        .get("/api/logs")
        .json()
    )
    assert data["cooldown"]["active"] is False


def test_dashboard_page_has_cooldown_banner_and_safe_mitre_links(tmp_path):
    html = (
        TestClient(base_url="http://127.0.0.1", app=create_app(make_log(tmp_path).path))
        .get("/")
        .text
    )
    assert 'id="cooldown"' in html and "COOLDOWN ACTIVE" in html
    assert "TECHNIQUE_ID.test(a.mitre_id)" in html  # links only from validated IDs
    assert 'rel = "noopener noreferrer"' in html
    assert "innerHTML" not in html


def test_report_lists_techniques_and_encrypted_evidence(tmp_path):
    r = build_report(make_log(tmp_path))
    assert r.techniques[("T1048.003", "DNS tunneling")] == 1
    assert r.cooldowns == 1
    assert r.evidence[0]["encrypted_for"] == "SHA256:feed"
    html = render_report(r)
    assert "MITRE ATT&amp;CK techniques observed" in html and "T1048.003" in html
    assert "Commander&#39;s eyes only" in html or "Commander's eyes only" in html
    assert "d" * 64 in html
