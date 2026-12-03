"""Audit log encryption at rest (Fernet)."""

import json
import os

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from tems.cli import app
from tems.dashboard import create_app
from tems.logger import (
    GENESIS_HASH,
    AuditLog,
    AuditLogKeyError,
    _hash_entry,
    generate_key,
    load_cipher,
)
from tems.sync import AuditSyncer, MockC2Transport

SENSITIVE_TEXT = "svc-update exfiltrating to 198.51.100.42"
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


@pytest.fixture
def key():
    return generate_key()


@pytest.fixture
def encrypted_log(tmp_path, key):
    log = AuditLog(tmp_path / "audit.jsonl", key=key)
    log.append("phase_change", {"from": "garrison", "to": "emcon"})
    log.append("anomaly", {"phase": "emcon", "score": 1.0, "summary": SENSITIVE_TEXT})
    log.append("operator_decision", {"anomaly_seq": 2, "authorized": False})
    return log


def stored(log):
    return [json.loads(line) for line in log.path.read_text().splitlines()]


# -- keys ---------------------------------------------------------------------------


def test_generated_key_is_a_valid_fernet_key(key):
    Fernet(key.encode())  # does not raise
    assert generate_key() != key


def test_no_key_means_plaintext():
    assert load_cipher() is None


@pytest.mark.parametrize("bad", ["not-a-key", "abc,def"])
def test_invalid_key_is_rejected(bad):
    with pytest.raises(AuditLogKeyError, match="invalid audit key"):
        load_cipher(bad)


def test_key_from_environment(tmp_path, key, monkeypatch):
    monkeypatch.setenv("TEMS_AUDIT_KEY", key)
    assert AuditLog(tmp_path / "a.jsonl").encrypted


def test_key_from_file(tmp_path, key, monkeypatch):
    key_file = tmp_path / "audit.key"
    key_file.write_text(key + "\n")
    monkeypatch.setenv("TEMS_AUDIT_KEY_FILE", str(key_file))
    assert AuditLog(tmp_path / "a.jsonl").encrypted


def test_unreadable_key_file(tmp_path, monkeypatch):
    monkeypatch.setenv("TEMS_AUDIT_KEY_FILE", str(tmp_path / "missing.key"))
    with pytest.raises(AuditLogKeyError, match="cannot read"):
        AuditLog(tmp_path / "a.jsonl")


# -- at rest ------------------------------------------------------------------------


def test_nothing_sensitive_is_stored_in_clear(encrypted_log):
    text = encrypted_log.path.read_text()
    assert "svc-update" not in text and "198.51.100.42" not in text
    assert "anomaly" not in text and "phase_change" not in text  # event types hidden too
    for record in stored(encrypted_log):
        assert set(record) == {"seq", "ts", "prev_hash", "enc", "data", "hash"}
        assert record["enc"] == "fernet"


def test_entries_are_decrypted_with_the_key(encrypted_log):
    entries = encrypted_log.entries()
    assert [e["event"] for e in entries] == ["phase_change", "anomaly", "operator_decision"]
    assert entries[1]["payload"]["summary"] == SENSITIVE_TEXT
    assert all(e["encrypted"] for e in entries)


def test_append_returns_plaintext_view(tmp_path, key):
    entry = AuditLog(tmp_path / "a.jsonl", key=key).append("anomaly", {"score": 0.7})
    assert entry["event"] == "anomaly" and entry["payload"] == {"score": 0.7}
    assert entry["seq"] == 1


def test_chain_verifies_without_the_key(encrypted_log):
    ok, message = AuditLog.reader(encrypted_log.path, key="").check()
    assert ok and "3 encrypted" in message
    with pytest.raises(AuditLogKeyError, match="set TEMS_AUDIT_KEY"):
        AuditLog.reader(encrypted_log.path, key="").entries()


def test_modified_ciphertext_breaks_the_chain(encrypted_log):
    records = stored(encrypted_log)
    data = records[1]["data"]
    records[1]["data"] = data[:-6] + ("A" if data[-6] != "A" else "B") + data[-5:]
    encrypted_log.path.write_text("".join(json.dumps(r) + "\n" for r in records))
    ok, message = encrypted_log.check()
    assert not ok and "seq 2" in message


def test_forged_chain_still_fails_decryption(encrypted_log):
    """An attacker without the key can rebuild the hash chain, but not a valid token."""
    records = stored(encrypted_log)
    records[1]["data"] = (
        Fernet(Fernet.generate_key()).encrypt(b'{"event":"x","payload":{}}').decode()
    )
    prev = GENESIS_HASH
    for record in records:
        record["prev_hash"] = prev
        record["hash"] = _hash_entry(record)
        prev = record["hash"]
    encrypted_log.path.write_text("".join(json.dumps(r) + "\n" for r in records))
    assert encrypted_log.check()[0]  # the chain alone is consistent...
    with pytest.raises(AuditLogKeyError, match="seq 2: cannot decrypt"):
        encrypted_log.entries()  # ...but Fernet authentication exposes the forgery


def test_wrong_key(encrypted_log):
    with pytest.raises(AuditLogKeyError, match="wrong key"):
        AuditLog.reader(encrypted_log.path, key=generate_key()).entries()


def test_encrypted_log_refuses_plaintext_appends(encrypted_log):
    """Losing the key must never silently downgrade the log to plaintext."""
    with pytest.raises(AuditLogKeyError, match="is encrypted"):
        AuditLog(encrypted_log.path, key="")


def test_plaintext_log_can_be_upgraded(tmp_path, key):
    path = tmp_path / "a.jsonl"
    AuditLog(path, key="").append("old", {"i": 1})
    AuditLog(path, key=key).append("new", {"i": 2})
    log = AuditLog.reader(path, key=key)
    assert log.verify()
    assert [e["event"] for e in log.entries()] == ["old", "new"]
    assert [("enc" in r) for r in stored(log)] == [False, True]


def test_key_rotation(tmp_path):
    old, new = generate_key(), generate_key()
    path = tmp_path / "a.jsonl"
    AuditLog(path, key=old).append("before", {})
    AuditLog(path, key=f"{new},{old}").append("after", {})
    assert [e["event"] for e in AuditLog.reader(path, key=f"{new},{old}").entries()] == [
        "before",
        "after",
    ]
    with pytest.raises(AuditLogKeyError):
        AuditLog.reader(path, key=new).entries()  # old entries need the old key too


# -- consumers ----------------------------------------------------------------------


def test_sync_forwards_ciphertext(encrypted_log):
    c2 = MockC2Transport(link="up")
    AuditSyncer(encrypted_log, c2).sync()
    [batch] = c2.received
    assert all("data" in r and "payload" not in r for r in batch)
    assert SENSITIVE_TEXT not in json.dumps(batch)


def test_dashboard_without_key_shows_integrity_only(encrypted_log):
    data = (
        TestClient(base_url="http://127.0.0.1", app=create_app(encrypted_log.path))
        .get("/api/logs")
        .json()
    )
    assert data["chain"]["ok"] is True
    assert "encrypted" in data["chain"]["message"]
    assert data["anomalies"] == [] and data["events"] == []


def test_dashboard_with_key(encrypted_log, key, monkeypatch):
    monkeypatch.setenv("TEMS_AUDIT_KEY", key)
    data = (
        TestClient(base_url="http://127.0.0.1", app=create_app(encrypted_log.path))
        .get("/api/logs")
        .json()
    )
    assert data["anomalies"][0]["summary"] == SENSITIVE_TEXT


def test_cli_generate_key_prints_a_key():
    result = runner.invoke(app, ["generate-key"])
    assert result.exit_code == 0
    Fernet(result.stdout.strip().encode())


def test_cli_generate_key_to_file(tmp_path):
    path = tmp_path / "keys" / "audit.key"
    assert runner.invoke(app, ["generate-key", "-o", str(path)]).exit_code == 0
    Fernet(path.read_text().strip().encode())
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0
    assert runner.invoke(app, ["generate-key", "-o", str(path)]).exit_code == 2  # no overwrite
    assert runner.invoke(app, ["generate-key", "-o", str(path), "--force"]).exit_code == 0


def test_cli_verify_log_needs_no_key(encrypted_log):
    result = runner.invoke(app, ["verify-log", str(encrypted_log.path)])
    assert result.exit_code == 0 and "3 encrypted" in result.output


def test_cli_run_writes_encrypted_log(policy_path, tmp_path, key, mock_executor, mocker):
    mocker.patch("tems.cli.ActionExecutor", return_value=mock_executor)
    audit = tmp_path / "audit.jsonl"
    result = runner.invoke(
        app,
        ["run", "--config", str(policy_path), "--synthetic", "--phase", "emcon",
         "--iterations", "20", "--explain", "zscore", "--no-dashboard", "--audit-log", str(audit)],
        env={"TEMS_AUDIT_KEY": key, "COLUMNS": "200"},
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert all("enc" in r for r in stored(AuditLog.reader(audit, key="")))
    events = [e["event"] for e in AuditLog.reader(audit, key=key).entries()]
    assert events[-1] == "run_summary"

    # Without the key, TEMS refuses to keep writing to the encrypted log.
    again = runner.invoke(
        app,
        ["run", "--config", str(policy_path), "--synthetic", "--iterations", "1",
         "--no-dashboard", "--audit-log", str(audit)],
    )  # fmt: skip
    assert again.exit_code == 2 and "encrypted" in again.output
