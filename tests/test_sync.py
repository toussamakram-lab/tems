"""Store-and-forward sync. No test touches the network (see conftest)."""

import io
import json
import socket
import urllib.error

import pytest

from tems.logger import AuditLog
from tems.sync import (
    DDIL_MESSAGE,
    DEFAULT_C2_URL,
    AuditSyncer,
    HttpTransport,
    LinkDown,
    MockC2Transport,
    SyncError,
)


@pytest.fixture
def audit(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(5):
        log.append("event", {"i": i})
    return log


def test_offline_queues_everything(audit, caplog):
    syncer = AuditSyncer(audit, MockC2Transport(link="down"))
    with caplog.at_level("WARNING"):
        result = syncer.sync()
    assert result.status == "queued" and result.link_down
    assert result.sent == 0 and result.pending == 5
    assert DDIL_MESSAGE in caplog.text
    assert not syncer.state_path.exists()


def test_auto_link_down_when_c2_does_not_resolve(audit, monkeypatch):
    def unresolvable(*_args, **_kwargs):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr("socket.getaddrinfo", unresolvable)
    result = AuditSyncer(audit, MockC2Transport(DEFAULT_C2_URL, link="auto")).sync()
    assert result.status == "queued"
    assert "c2.military.local" in result.detail


def test_online_sends_in_batches_then_only_new_entries(audit):
    c2 = MockC2Transport(link="up")
    syncer = AuditSyncer(audit, c2, batch_size=2)

    result = syncer.sync()
    assert result.status == "synced" and result.sent == 5 and result.last_synced_seq == 5
    assert [len(b) for b in c2.received] == [2, 2, 1]
    assert syncer.sync().status == "up_to_date"

    audit.append("event", {"i": 99})
    again = syncer.sync()
    assert again.sent == 1 and c2.received[-1][0]["payload"] == {"i": 99}


def test_link_drop_mid_sync_keeps_progress(audit):
    syncer = AuditSyncer(audit, MockC2Transport(link="up", fail_after_batches=1), batch_size=2)
    result = syncer.sync()
    assert result.status == "partial"
    assert result.sent == 2 and result.pending == 3 and result.last_synced_seq == 2
    assert json.loads(syncer.state_path.read_text())["last_synced_seq"] == 2

    resumed = AuditSyncer(audit, MockC2Transport(link="up"), batch_size=2)
    assert resumed.sync().sent == 3  # only what was still queued


def test_progress_is_per_c2(audit):
    AuditSyncer(audit, MockC2Transport("https://a.example/api", link="up")).sync()
    other = AuditSyncer(audit, MockC2Transport("https://b.example/api", link="up"))
    assert len(other.pending()) == 5


def test_replaced_log_is_resent(audit, tmp_path):
    syncer = AuditSyncer(audit, MockC2Transport(link="up"))
    syncer.sync()
    audit.path.unlink()
    new_log = AuditLog(audit.path)
    new_log.append("event", {"fresh": True})
    assert len(AuditSyncer(new_log, MockC2Transport(link="up")).pending()) == 1


def test_broken_chain_is_not_forwarded(audit):
    text = audit.path.read_text().replace('"i": 2', '"i": 7')
    audit.path.write_text(text)
    with pytest.raises(SyncError, match="broken"):
        AuditSyncer(AuditLog(audit.path), MockC2Transport(link="up")).sync()


# -- HTTPS transport ----------------------------------------------------------------


class FakeResponse(io.BytesIO):
    status = 200


def test_http_transport_requires_https():
    with pytest.raises(ValueError):
        HttpTransport("http://c2.example/api")


def test_http_transport_posts_json_with_token():
    calls = []

    def opener(request, timeout):
        calls.append((request, timeout))
        return FakeResponse(b"{}")

    transport = HttpTransport("https://c2.example/api", token="s3cret", timeout=5, opener=opener)
    transport.send([{"seq": 1}], agent_id="edge-01")
    [(request, timeout)] = calls
    assert request.get_method() == "POST" and timeout == 5
    assert request.get_header("Authorization") == "Bearer s3cret"
    assert json.loads(request.data) == {"agent_id": "edge-01", "entries": [{"seq": 1}]}


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (urllib.error.URLError("no route to host"), LinkDown),
        (TimeoutError("timed out"), LinkDown),
        (urllib.error.HTTPError("u", 503, "busy", {}, None), LinkDown),
        (urllib.error.HTTPError("u", 401, "nope", {}, None), SyncError),
    ],
)
def test_http_transport_error_mapping(error, expected):
    def opener(*_args, **_kwargs):
        raise error

    with pytest.raises(expected):
        HttpTransport("https://c2.example/api", opener=opener).send([], "x")


def test_http_offline_queues(audit):
    def opener(*_args, **_kwargs):
        raise urllib.error.URLError("network unreachable")

    result = AuditSyncer(audit, HttpTransport("https://c2.example/api", opener=opener)).sync()
    assert result.status == "queued" and result.pending == 5
