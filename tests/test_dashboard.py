"""Commander's Dashboard (FastAPI) via TestClient."""

import re

import pytest
from fastapi.testclient import TestClient

from tems.dashboard import AuditView, create_app
from tems.logger import AuditLog


@pytest.fixture
def audit(tmp_path):
    log = AuditLog(tmp_path / "tems_audit.jsonl")
    log.append("phase_change", {"from": "garrison", "to": "emcon", "has_baseline": True})
    anomaly = log.append(
        "anomaly",
        {
            "phase": "emcon",
            "score": 0.71,
            "method": "zscore",
            "summary": "Anomaly score 0.71. Main factors: outbound network traffic.",
            "recommended_action": "isolate_network",
        },
    )
    log.record_operator_decision(anomaly["seq"], "emcon", 0.71, "isolate_network", False, "n")
    log.record_execution(
        anomaly["seq"],
        {"action": "capture_forensics", "success": True, "dry_run": True, "detail": "would"},
    )
    log.append(
        "anomaly",
        {"phase": "emcon", "score": 1.0, "method": "threat_intel",
         "summary": "<script>alert('x')</script>", "recommended_action": "isolate_network"},
    )  # fmt: skip
    return log


def client_for(path):
    return TestClient(base_url="http://127.0.0.1", app=create_app(path))


def test_api_logs_summary(audit):
    data = client_for(audit.path).get("/api/logs").json()
    assert data["chain"] == {"ok": True, "message": "5 entries, chain intact"}
    assert data["phase"] == "emcon"
    assert data["stats"]["anomalies"] == 2 and data["stats"]["intel_hits"] == 1
    assert data["stats"]["declined"] == 1

    newest, first = data["anomalies"]
    assert newest["method"] == "threat_intel"
    assert newest["summary"] == "<script>alert('x')</script>"  # data stays data
    assert first["recommended_action"] == "isolate_network"
    assert first["operator"] == "declined"
    assert first["actions"] == [
        {"action": "capture_forensics", "success": True, "dry_run": True, "detail": "would"}
    ]


def test_returns_last_50_events(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(60):
        log.append("event", {"i": i})
    events = client_for(log.path).get("/api/logs").json()["events"]
    assert len(events) == 50
    assert events[0]["seq"] == 11 and events[-1]["seq"] == 60


def test_tampered_log_is_reported(audit):
    audit.path.write_text(audit.path.read_text().replace('"score": 0.71', '"score": 0.11'))
    chain = client_for(audit.path).get("/api/logs").json()["chain"]
    assert chain["ok"] is False and "modified" in chain["message"]


def test_corrupted_log_is_reported(audit):
    with audit.path.open("a") as fh:
        fh.write("{not json\n")
    chain = client_for(audit.path).get("/api/logs").json()["chain"]
    assert chain["ok"] is False and "invalid JSON" in chain["message"]


def test_missing_log(tmp_path):
    data = client_for(tmp_path / "none.jsonl").get("/api/logs").json()
    assert data["chain"]["ok"] is None and data["events"] == []
    assert not (tmp_path / "none.jsonl").exists()  # the dashboard never creates files


def test_index_page_and_security_headers(audit):
    response = client_for(audit.path).get("/")
    assert response.status_code == 200
    html = response.text
    # Works offline (DDIL): the page loads nothing from another host.
    assert not re.search(r'(src|href)="(https?:)?//', html)
    assert "cdn." not in html
    assert "AUDIT CHAIN" in html and "api/logs" in html
    assert "innerHTML" not in html  # audit data is only ever inserted as text

    csp = response.headers["content-security-policy"]
    nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
    assert html.count(f'nonce="{nonce}"') == 2  # our stylesheet and our script
    assert f"style-src 'nonce-{nonce}'" in csp and "unsafe-inline" not in csp
    assert 'style="' not in html  # no inline style attributes for the CSP to allow
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"

    other = client_for(audit.path).get("/").headers["content-security-policy"]
    assert other != csp  # a fresh nonce per request


def test_refresh_interval_is_rendered(audit):
    html = (
        TestClient(base_url="http://127.0.0.1", app=create_app(audit.path, refresh_seconds=5))
        .get("/")
        .text
    )
    assert "const REFRESH_MS = 5000;" in html


def test_no_api_docs_exposed(audit):
    client = client_for(audit.path)
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404
    assert client.get("/healthz").json() == {"status": "ok"}


def test_view_caches_until_file_changes(audit):
    view = AuditView(audit.path)
    first = view.summary()
    assert view.summary() is first
    audit.append("event", {"new": True})
    assert view.summary()["stats"]["events"] == first["stats"]["events"] + 1
