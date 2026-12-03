import json

from tems.logger import AuditLog


def test_chain_verifies(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(5):
        log.append("event", {"i": i})
    assert log.verify()
    assert [e["seq"] for e in log.entries(after_seq=3)] == [4, 5]


def test_chain_resumes_after_restart(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLog(path).append("a", {})
    AuditLog(path).append("b", {})
    assert AuditLog(path).verify()


def test_tampering_detected(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(3):
        log.append("event", {"i": i})

    lines = path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[1])
    entry["payload"]["i"] = 999
    lines[1] = json.dumps(entry, sort_keys=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert not AuditLog(path).verify()
