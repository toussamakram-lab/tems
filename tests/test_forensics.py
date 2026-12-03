"""capture_forensics: incident bundles. psutil is mocked; zips are written to tmp_path."""

import hashlib
import json
import re
import socket
import zipfile
from types import SimpleNamespace

import pytest

from tems.executor import ActionContext, ActionExecutor
from tems.policy_enforcer import Action, PolicyEnforcer

CONTEXT = ActionContext(
    anomaly_seq=42,
    phase="emcon",
    score=0.71,
    method="zscore",
    summary="Anomaly score 0.71. Main factors: outbound network traffic 80.0x std above normal.",
    recommended_action="isolate_network",
    contributions=({"feature": "net_bytes_sent", "zscore": 80.0},),
    subjects=("process:svc-update", "ip:203.0.113.7"),
)


def fake_proc(pid, ppid, name, cmdline, user="svc"):
    return SimpleNamespace(
        info={"pid": pid, "ppid": ppid, "name": name, "username": user, "cmdline": cmdline}
    )


def fake_conn(raddr, pid, status="ESTABLISHED"):
    return SimpleNamespace(
        type=socket.SOCK_STREAM,
        laddr=SimpleNamespace(ip="10.0.0.2", port=50000),
        raddr=SimpleNamespace(ip=raddr[0], port=raddr[1]) if raddr else None,
        status=status,
        pid=pid,
    )


@pytest.fixture
def fake_host(mocker):
    """A tiny, fixed process table and connection list."""
    mocker.patch(
        "tems.executor.psutil.process_iter",
        return_value=[
            fake_proc(1, 0, "init", ["/sbin/init"], user="root"),
            fake_proc(200, 1, "bash", ["bash"]),
            fake_proc(4242, 200, "svc-update", ["svc-update", "--upload", "/data"]),
        ],
    )
    mocker.patch(
        "tems.executor.psutil.net_connections",
        return_value=[fake_conn(("203.0.113.7", 443), 4242), fake_conn(None, None, "LISTEN")],
    )
    mocker.patch(
        "tems.executor.psutil.Process",
        side_effect=lambda pid: SimpleNamespace(name=lambda: {4242: "svc-update"}[pid]),
    )
    mocker.patch("tems.executor.psutil.boot_time", return_value=1_700_000_000.0)


def capture(tmp_path, **kwargs):
    executor = ActionExecutor(dry_run=False, evidence_dir=tmp_path / "evidence", **kwargs)
    return executor, executor.execute(Action.CAPTURE_FORENSICS, context=CONTEXT)


def test_action_exists():
    assert Action("capture_forensics") is Action.CAPTURE_FORENSICS
    assert Action.CAPTURE_FORENSICS.is_evidence


def test_dry_run_returns_the_path_without_writing(tmp_path):
    result = ActionExecutor(evidence_dir=tmp_path / "evidence").execute(
        "capture_forensics", context=CONTEXT
    )
    assert result.success and result.dry_run and result.sha256 is None
    assert re.search(r"evidence[\\/]\d{8}T\d{6}Z_42\.zip$", result.artifact)
    assert "would create" in result.detail
    assert not (tmp_path / "evidence").exists()


def test_bundle_is_written_zipped_and_hashed(tmp_path, fake_host):
    _, result = capture(tmp_path)
    assert result.executed
    archive = tmp_path / "evidence" / result.artifact.rsplit("evidence", 1)[1].strip("\\/")
    assert archive.is_file()
    assert result.sha256 == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert result.sha256 in result.detail

    folder = archive.with_suffix("")
    assert re.fullmatch(r"\d{8}T\d{6}Z_42", folder.name)
    with zipfile.ZipFile(archive) as zf:
        names = sorted(zf.namelist())
        assert names == [f"{folder.name}/{n}" for n in
                         ("connections.txt", "manifest.json", "processes.txt")]  # fmt: skip
        manifest = json.loads(zf.read(f"{folder.name}/manifest.json"))
        processes = zf.read(f"{folder.name}/processes.txt").decode()
        connections = zf.read(f"{folder.name}/connections.txt").decode()

    assert manifest["anomaly"]["seq"] == 42
    assert manifest["anomaly"]["phase"] == "emcon"
    assert manifest["anomaly"]["score"] == 0.71
    assert manifest["anomaly"]["explanation"].startswith("Anomaly score 0.71")
    assert manifest["anomaly"]["recommended_action"] == "isolate_network"
    assert manifest["system"]["hostname"] and manifest["system"]["boot_time"] == 1_700_000_000.0
    for name, digest in manifest["files"].items():
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest

    # Process tree: children are indented under their parent.
    assert "\n1 [root] init: /sbin/init" in processes
    assert "\n  200 [svc] bash: bash" in processes
    assert "\n    4242 [svc] svc-update: svc-update --upload /data" in processes
    assert "tcp 10.0.0.2:50000 203.0.113.7:443 ESTABLISHED 4242 svc-update" in connections
    assert "LISTEN" in connections


def test_cooldown_prevents_disk_filling(tmp_path, fake_host):
    executor, first = capture(tmp_path, forensics_cooldown=60)
    second = executor.execute("capture_forensics", context=CONTEXT)
    assert first.sha256 and second.success and second.sha256 is None
    assert "rate limit" in second.detail
    assert len(list((tmp_path / "evidence").glob("*.zip"))) == 1


def test_dry_run_respects_the_cooldown_too(tmp_path):
    executor = ActionExecutor(evidence_dir=tmp_path, forensics_cooldown=60)
    first = executor.execute("capture_forensics", context=CONTEXT)
    second = executor.execute("capture_forensics", context=CONTEXT)
    assert "would create" in first.detail and "rate limit" in second.detail


def test_without_context_uses_manual_label(tmp_path, fake_host):
    result = ActionExecutor(dry_run=False, evidence_dir=tmp_path).capture_forensics()
    assert result.artifact.endswith("_manual.zip")


def test_zip_failure_is_reported_not_raised(tmp_path, fake_host, mocker):
    mocker.patch("tems.executor.zipfile.ZipFile", side_effect=OSError("disk full"))
    _, result = capture(tmp_path)
    assert not result.success
    assert "disk full" in result.detail


def test_connections_access_denied(tmp_path, fake_host, mocker):
    import psutil

    mocker.patch("tems.executor.psutil.net_connections", side_effect=psutil.AccessDenied())
    _, result = capture(tmp_path)
    folder = next(p for p in (tmp_path / "evidence").iterdir() if p.is_dir())
    assert "access denied" in (folder / "connections.txt").read_text()
    assert result.executed


def test_process_tree_survives_pid_cycles(tmp_path, mocker):
    from tems.executor import render_process_tree

    mocker.patch(
        "tems.executor.psutil.process_iter",
        return_value=[fake_proc(10, 11, "a", []), fake_proc(11, 10, "b", [])],
    )
    tree = render_process_tree()  # must terminate
    assert tree.startswith("# process tree")
    assert "10 [svc] a" in tree and "11 [svc] b" in tree  # nothing is dropped


def test_policy_has_forensics_rules(policy_path):
    enforcer = PolicyEnforcer.from_yaml(policy_path)
    for phase in ("emcon", "exfiltration"):
        actions = {r.action for r in enforcer.phases[phase].rules}
        assert Action.CAPTURE_FORENSICS in actions
