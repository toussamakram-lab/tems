"""Security hardening: one test (or more) per finding of the final audit."""

import io
import json
import os
import ssl
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from rich.console import Console
from typer.testing import CliRunner

from tems import cli as cli_module
from tems.dashboard import create_app
from tems.executor import ActionContext, ActionExecutor
from tems.executor import resolve_tool as real_resolve_tool
from tems.executor import run_command as real_run_command
from tems.intel import IntelMatch, ThreatIntel
from tems.logger import AuditLog, AuditLogError
from tems.policy_enforcer import Action, Decision, PlannedAction, PolicyEnforcer, PolicyError
from tems.safeio import (
    InputError,
    load_json_limited,
    load_yaml_limited,
    read_bytes_limited,
    write_private,
)
from tems.sanitize import clean
from tems.sync import AuditSyncer, HttpTransport, MockC2Transport, SyncError
from tems.ui import RichConsoleUI

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
POSIX = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions/symlinks")
SRC = Path(__file__).resolve().parents[1] / "src" / "tems"


# -- log / terminal injection ---------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("svc\nEXECUTED isolate_network", "svc\\x0aEXECUTED isolate_network"),
        ("a\rb", "a\\x0db"),
        ("\x1b[2J\x1b[31mred", "\\x1b[2J\\x1b[31mred"),
        ("invoice‮gnp.exe", "invoice\\u202egnp.exe"),  # Trojan Source / RTLO
        ("zero​width", "zero\\u200bwidth"),
        (None, ""),
    ],
)
def test_clean_neutralises_control_and_bidi(raw, expected):
    assert clean(raw) == expected


def test_clean_bounds_length():
    assert len(clean("x" * 10_000, 50)) == 50


def test_console_cannot_be_injected_by_a_process_name():
    console = Console(file=io.StringIO(), width=200, record=True)
    match = IntelMatch("198.51.100.42", "198.51.100.42/32",
                       process="evil\n[bold green]EXECUTED[/] fake‮")  # fmt: skip
    explanation = ThreatIntel.explain([match])
    decision = Decision("emcon", 1.0, True, [PlannedAction(Action.ISOLATE_NETWORK, "r", False)],
                        recommended_action="isolate_network")  # fmt: skip
    RichConsoleUI(console, live=False).show_anomaly(decision, explanation)
    text = console.export_text()
    assert "\\x0a" in text and "\\u202e" in text
    assert "[bold green]EXECUTED[/]" in text  # shown literally, not as markup
    assert "‮" not in text


def test_cli_errors_cannot_forge_lines(capsys):
    with pytest.raises(Exception):  # noqa: B017  (typer.Exit)
        raise cli_module._fail("bad \x1b[31m value‮")
    assert "\x1b[31m" not in capsys.readouterr().err


# -- input limits: YAML, JSON, STIX, blocklist ----------------------------------------

BILLION_LAUGHS = """
a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: [*d,*d,*d,*d,*d,*d,*d,*d,*d]
"""


def test_yaml_billion_laughs_is_rejected(tmp_path):
    path = tmp_path / "bomb.yaml"
    path.write_text(BILLION_LAUGHS, encoding="utf-8")
    with pytest.raises(InputError, match="aliases"):
        load_yaml_limited(path, 1 << 20)
    with pytest.raises(PolicyError, match="aliases"):
        PolicyEnforcer.from_yaml(path)


def test_yaml_duplicate_keys_and_depth(tmp_path):
    dup = tmp_path / "dup.yaml"
    dup.write_text("default_phase: a\ndefault_phase: b\n", encoding="utf-8")
    with pytest.raises(InputError, match="duplicate key 'default_phase'"):
        load_yaml_limited(dup, 1 << 20)
    deep = tmp_path / "deep.yaml"
    deep.write_text("a: " + "[" * 200 + "]" * 200, encoding="utf-8")
    with pytest.raises(InputError, match="nested"):
        load_yaml_limited(deep, 1 << 20)


def test_size_limits_and_non_regular_files(tmp_path):
    big = tmp_path / "big.txt"
    big.write_bytes(b"x" * 2048)
    with pytest.raises(InputError, match="too large"):
        read_bytes_limited(big, 1024, "blocklist")
    with pytest.raises(InputError, match="not a regular file"):
        read_bytes_limited(tmp_path, 1024, "blocklist")
    with pytest.raises(InputError, match="not found"):
        read_bytes_limited(tmp_path / "missing", 1024)


def test_oversized_policy_is_rejected(tmp_path):
    path = tmp_path / "huge.yaml"
    path.write_bytes(b"# " + b"x" * (1 << 20) + b"\n")
    with pytest.raises(PolicyError, match="too large"):
        PolicyEnforcer.from_yaml(path)


@pytest.mark.parametrize("payload", ["[" * 100_000 + "]" * 100_000, "[" * 70 + "]" * 70])
def test_deeply_nested_json_is_rejected(tmp_path, payload):
    path = tmp_path / "deep.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(InputError, match="nested"):
        load_json_limited(path, 64 << 20)
    with pytest.raises(InputError, match="nested"):
        ThreatIntel.from_stix(path)


def test_blocklist_size_cap(tmp_path, monkeypatch):
    import tems.intel

    monkeypatch.setattr(tems.intel, "MAX_BLOCKLIST_BYTES", 100)
    path = tmp_path / "bl.txt"
    path.write_text("10.0.0.1\n" * 50, encoding="utf-8")
    with pytest.raises(InputError, match="too large"):
        ThreatIntel.from_file(path)


def test_large_blocklist_lookup_is_indexed():
    from ipaddress import ip_network

    from tems.intel import Indicator

    intel = ThreatIntel(Indicator(ip_network(f"10.{i // 65536}.{i // 256 % 256}.{i % 256}"))
                        for i in range(200_000))  # fmt: skip
    assert intel.is_blocked("10.3.13.63") and not intel.is_blocked("11.0.0.1")
    assert len(intel._networks) == 0  # all single addresses: O(1) lookups


# -- PCAP robustness --------------------------------------------------------------------


def test_truncated_pcap_header(tmp_path):
    from tems.plugins.pcap import PcapReplayCollector

    path = tmp_path / "trunc.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1\x02\x00")
    with pytest.raises(ValueError, match="truncated"):
        PcapReplayCollector(path)


def test_corrupted_pcap_body_ends_cleanly(tmp_path):
    from scapy.layers.inet import IP, UDP
    from scapy.utils import wrpcap

    from tems.collector import CollectorExhausted
    from tems.plugins.pcap import PcapReplayCollector

    good = tmp_path / "good.pcap"
    pkt = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(dport=53)
    pkt.time = 1_700_000_000.0
    wrpcap(str(good), [pkt, pkt])
    data = good.read_bytes()
    bad = tmp_path / "bad.pcap"
    # Valid header + one record, then a record header claiming 1 GiB and garbage.
    bad.write_bytes(
        data[: 24 + 16 + len(bytes(pkt))] + b"\xff" * 12 + b"\x00\x00\x00\x40" + os.urandom(64)
    )
    collector = PcapReplayCollector(bad)
    samples = []
    with pytest.raises(CollectorExhausted):
        while True:
            samples.append(collector.collect())
    assert samples and samples[0].features["pkt_rate"] >= 1


# -- audit log ------------------------------------------------------------------------


def test_torn_final_line_is_repaired_and_recorded(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", key="")
    log.append("event", {"i": 1})
    log.close()
    with log.path.open("ab") as fh:
        fh.write(b'{"seq": 2, "ts": 1, "event": "half-writ')  # power cut mid-write
    reopened = AuditLog(log.path, key="")
    entries = reopened.entries()
    assert [e["event"] for e in entries] == ["event", "log_repaired"]
    assert entries[1]["payload"]["removed_bytes"] > 0
    assert reopened.verify()


def test_concurrent_writers_keep_one_chain(tmp_path):
    path = tmp_path / "shared.jsonl"
    first, second = AuditLog(path, key=""), AuditLog(path, key="")  # e.g. `run` and `train`
    for i in range(20):
        (first if i % 2 else second).append("event", {"i": i})
    assert AuditLog.reader(path).verify()
    assert [e["seq"] for e in AuditLog.reader(path).entries()] == list(range(1, 21))


def test_nested_line_is_a_clean_error(tmp_path):
    path = tmp_path / "a.jsonl"
    path.write_text("[" * 100_000 + "]" * 100_000 + "\n", encoding="utf-8")
    with pytest.raises(AuditLogError):
        AuditLog.reader(path).entries()


@POSIX
def test_audit_log_and_evidence_are_private(tmp_path):
    log = AuditLog(tmp_path / "logs" / "a.jsonl", key="")
    log.append("event", {})
    assert log.path.stat().st_mode & 0o077 == 0
    assert log.path.parent.stat().st_mode & 0o077 == 0


@POSIX
def test_outputs_refuse_symlinks(tmp_path):
    target = tmp_path / "victim"
    target.write_text("keep me")
    link = tmp_path / "audit.jsonl"
    link.symlink_to(target)
    with pytest.raises(OSError, match="symlink"):
        AuditLog(link, key="")
    with pytest.raises(OSError, match="symlink"):
        write_private(link, "x")
    assert target.read_text() == "keep me"


# -- executor -------------------------------------------------------------------------


def test_tools_resolve_only_from_trusted_locations(tmp_path, monkeypatch):
    fake = tmp_path / ("netsh.exe" if os.name == "nt" else "iptables")
    fake.write_text("malicious")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.chdir(tmp_path)
    resolved = real_resolve_tool(fake.stem)
    assert resolved is None or Path(resolved).resolve() != fake.resolve()
    assert real_resolve_tool("definitely-not-a-tool") is None
    result = real_run_command(["definitely-not-a-tool", "--x"])
    assert result.returncode == 127 and "trusted paths" in result.stderr


def test_detected_interface_name_is_validated(monkeypatch, fake_runner):
    monkeypatch.setattr(ActionExecutor, "has_privileges", staticmethod(lambda: True))
    monkeypatch.setattr("tems.executor.detect_default_interface", lambda: "eth0;reboot")
    result = ActionExecutor(dry_run=False, platform="linux", runner=fake_runner).throttle_network()
    assert not result.success and "refusing" in result.detail
    assert fake_runner.commands == []


@pytest.fixture
def quiet_host(mocker):
    proc = SimpleNamespace(info={"pid": 1, "ppid": 0, "name": "init", "username": "root",
                                 "cmdline": [], "exe": None, "create_time": 0})  # fmt: skip
    mocker.patch("tems.executor.psutil.process_iter", return_value=[proc])
    mocker.patch("tems.executor.psutil.net_connections", return_value=[])


def test_same_second_evidence_never_overwrites(tmp_path, quiet_host, mocker):
    mocker.patch("tems.executor.time.strftime", return_value="20260101T000000Z")
    executor = ActionExecutor(dry_run=False, evidence_dir=tmp_path, forensics_cooldown=0)
    ctx = ActionContext(anomaly_seq=7)
    first = executor.execute("capture_forensics", context=ctx)
    second = executor.execute("capture_forensics", context=ctx)
    assert first.artifact != second.artifact and first.success and second.success
    snaps = {executor.execute("snapshot_evidence").artifact for _ in range(3)}
    assert len(snaps) == 3


def test_failed_encryption_leaves_nothing_behind(tmp_path, quiet_host, mocker):
    from tems.commander import generate_keypair

    keys = generate_keypair(tmp_path / "k", None, bits=3072)
    executor = ActionExecutor(dry_run=False, evidence_dir=tmp_path / "ev",
                              commander_pubkey=keys.public_key)  # fmt: skip

    def disk_full(_stream):
        yield b"x" * 10
        raise OSError(28, "No space left on device")

    mocker.patch("tems.commander._chunks", disk_full)
    result = executor.execute("capture_forensics", context=ActionContext(anomaly_seq=1))
    assert not result.success
    assert list((tmp_path / "ev").iterdir()) == []  # no partial ciphertext, no orphan key


def test_executor_errors_do_not_dump_tracebacks(caplog, monkeypatch):
    executor = ActionExecutor()
    monkeypatch.setattr(executor, "isolate_network", lambda: 1 / 0)
    with caplog.at_level("ERROR"):
        executor.execute("isolate_network")
    assert all(r.exc_info is None for r in caplog.records if r.levelname == "ERROR")


# -- sync TLS -------------------------------------------------------------------------


def test_tls_context_is_strict():
    context = HttpTransport("https://c2.example/api").context
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_bad_certificate_is_an_error_not_link_down():
    err = ssl.SSLCertVerificationError(1, "certificate verify failed")
    err.verify_message = "certificate has expired"

    def opener(*_a, **_k):
        raise urllib.error.URLError(err)

    with pytest.raises(SyncError, match=r"certificate rejected .*expired"):
        HttpTransport("https://c2.example/api", opener=opener).send([], "x")


def test_redirects_are_refused():
    def opener(*_a, **_k):
        raise urllib.error.HTTPError("u", 302, "Found", {}, None)

    with pytest.raises(SyncError, match="redirect"):
        HttpTransport("https://c2.example/api", token="t", opener=opener).send([], "x")


def test_real_opener_does_not_follow_redirects():
    transport = HttpTransport("https://c2.example/api")
    handlers = transport._opener.__self__.handlers  # the OpenerDirector
    assert any(type(h).__name__ == "_NoRedirect" for h in handlers)


def test_url_credentials_rejected():
    with pytest.raises(ValueError, match="credentials"):
        HttpTransport("https://user:pw@c2.example/api")


def test_garbage_sync_state_is_ignored(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", key="")
    log.append("e", {})
    syncer = AuditSyncer(log, MockC2Transport(link="up"))
    for junk in ['{"url": "https://c2.military.local/api/audit", "last_synced_seq": "x"}',
                 "[1,2,3]", "not json", '{"url": "https://c2.military.local/api/audit", '
                 '"last_synced_seq": -5}']:  # fmt: skip
        syncer.state_path.write_text(junk)
        assert syncer.last_synced_seq == 0


# -- dashboard ------------------------------------------------------------------------


@pytest.fixture
def dashboard(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", key="")
    log.append("event", {})
    return create_app(log.path, rate_per_second=1, burst=3)


def test_dns_rebinding_host_is_rejected(dashboard):
    evil = TestClient(dashboard, base_url="http://attacker.example")
    assert evil.get("/api/logs").status_code == 400
    assert evil.get("/").status_code == 400
    assert TestClient(dashboard, base_url="http://localhost:8080").get("/").status_code == 200


def test_cross_origin_requests_are_refused(dashboard):
    client = TestClient(dashboard, base_url="http://127.0.0.1:8080")
    bad = client.get("/api/logs", headers={"Origin": "http://evil.example"})
    assert bad.status_code == 403
    assert "access-control-allow-origin" not in bad.headers
    ok = client.get("/api/logs", headers={"Origin": "http://127.0.0.1:8080"})
    assert ok.status_code == 200 and "access-control-allow-origin" not in ok.headers


def test_api_is_rate_limited(dashboard):
    client = TestClient(dashboard, base_url="http://127.0.0.1")
    codes = [client.get("/api/logs").status_code for _ in range(10)]
    assert codes[:3] == [200, 200, 200] and 429 in codes
    limited = client.get("/api/logs")
    assert limited.status_code == 429 and limited.headers["retry-after"] == "1"
    assert client.get("/healthz").status_code == 200  # only /api/* is limited


def test_security_headers_everywhere(dashboard):
    client = TestClient(dashboard, base_url="http://127.0.0.1")
    for response in (client.get("/api/logs"), client.get("/missing"),
                     TestClient(dashboard, base_url="http://evil.example").get("/")):  # fmt: skip
        h = response.headers
        assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
        assert "content-security-policy" in h and h["cross-origin-opener-policy"] == "same-origin"


def test_dashboard_bound_address_is_allowed(tmp_path):
    app = create_app(tmp_path / "none.jsonl", allowed_hosts=["10.1.2.3"])
    assert TestClient(app, base_url="http://10.1.2.3:8080").get("/healthz").status_code == 200


# -- graceful failures & OPSEC ----------------------------------------------------------


def test_unexpected_errors_are_one_clean_line(monkeypatch, capsys):
    from tems import __main__ as entry

    def boom(**_kw):
        raise RuntimeError("disk on fire\nFAKE LINE")

    monkeypatch.setattr(entry, "app", boom)
    monkeypatch.delenv("TEMS_DEBUG", raising=False)
    with pytest.raises(SystemExit) as exit_info:
        entry.main()
    err = capsys.readouterr().err
    assert exit_info.value.code == 1
    assert "Traceback" not in err and "RuntimeError" in err and "\\x0aFAKE LINE" in err
    monkeypatch.setenv("TEMS_DEBUG", "1")
    with pytest.raises(RuntimeError):
        entry.main()


def test_generate_key_refuses_to_print_on_a_terminal(monkeypatch):
    monkeypatch.setattr(cli_module.console, "_force_terminal", True)
    result = runner.invoke(cli_module.app, ["generate-key"])
    assert result.exit_code == 2 and "refusing to display a secret key" in result.output
    shown = runner.invoke(cli_module.app, ["generate-key", "--print"])
    assert shown.exit_code == 0 and len(shown.stdout.strip()) == 44


def test_unwritable_audit_log_is_a_clean_error(policy_path, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("not a directory")
    result = runner.invoke(cli_module.app, ["run", "--config", str(policy_path), "--synthetic",
                                            "--audit-log", str(blocker / "a.jsonl")])  # fmt: skip
    assert result.exit_code == 2 and "audit log" in result.output
    assert "Traceback" not in result.output


def test_corrupted_model_is_a_clean_error(tmp_path, policy_path):
    models = tmp_path / "models"
    models.mkdir()
    (models / "emcon.joblib").write_bytes(b"\x80\x04garbage")
    result = runner.invoke(cli_module.app, ["run", "--config", str(policy_path), "--synthetic",
                                            "--phase", "emcon", "--model-dir", str(models),
                                            "--audit-log", str(tmp_path / "a.jsonl")])  # fmt: skip
    assert result.exit_code == 2 and "cannot load model" in result.output


@POSIX
def test_writable_model_directory_is_refused(tmp_path):
    from tems.detector import BaseDetector
    from tems.plugins.builtin import IsolationForestDetector, SyntheticCollector

    path = tmp_path / "m.joblib"
    IsolationForestDetector().fit(SyntheticCollector().collect_many(20)).save(path)
    tmp_path.chmod(0o777)
    with pytest.raises(ValueError, match="writable by other users"):
        BaseDetector.load(path)


def test_report_and_key_files_are_private(tmp_path):
    out = tmp_path / "keys" / "audit.key"
    assert runner.invoke(cli_module.app, ["generate-key", "-o", str(out)]).exit_code == 0
    if os.name == "posix":
        assert out.stat().st_mode & 0o077 == 0
        assert out.parent.stat().st_mode & 0o077 == 0


# -- entropy ----------------------------------------------------------------------------


def test_random_module_is_never_used_for_secrets():
    users = sorted(p.name for p in SRC.rglob("*.py")
                   if "import random" in p.read_text(encoding="utf-8"))  # fmt: skip
    assert users == ["demo_pcap.py"]  # synthetic demo traffic only
    commander = (SRC / "commander.py").read_text(encoding="utf-8")
    assert "os.urandom(AES_KEY_BYTES)" in commander and "os.urandom(NONCE_BYTES)" in commander


def test_json_audit_payload_cannot_break_lines(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", key="")
    log.append("anomaly", {"summary": 'x\n{"seq": 99}'})
    lines = log.path.read_text().splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["payload"]["summary"].startswith("x\n")


# == Ed25519 plugin signing ============================================================

PLUGIN_SOURCE = """
from tems.collector import BaseCollector, Sample
from tems.plugins import register_collector

@register_collector("{name}")
class P(BaseCollector):
    feature_names = ("x",)
    def collect(self):
        return Sample(0.0, {{"x": 1.0}})
"""


@pytest.fixture(scope="module")
def plugin_keys(tmp_path_factory):
    from tems.signing import generate_plugin_keypair

    return generate_plugin_keypair(tmp_path_factory.mktemp("pkeys"))


def make_plugin(directory, name, signed_with=None):
    from tems.signing import sign_plugin

    path = directory / f"{name}.py"
    path.write_text(PLUGIN_SOURCE.format(name=name), encoding="utf-8")
    if signed_with is not None:
        sign_plugin(path, signed_with.private_key)
    return path


def test_valid_signed_plugin_loads(tmp_path, plugin_keys, monkeypatch):
    from tems.plugins import PluginRegistry, registry

    monkeypatch.setenv("TEMS_PLUGIN_PUBKEY", plugin_keys.public_key_string)
    path = make_plugin(tmp_path, "signed_ok", signed_with=plugin_keys)
    PluginRegistry().load_file(path)
    assert "signed_ok" in registry.collector_names()


@pytest.mark.parametrize(
    "attack", ["tampered", "missing_sig", "wrong_key", "renamed", "garbage_sig"]
)
def test_bad_or_missing_signature_is_refused(tmp_path, plugin_keys, monkeypatch, attack):
    from tems.plugins import PluginError, PluginRegistry
    from tems.signing import generate_plugin_keypair

    monkeypatch.setenv("TEMS_PLUGIN_PUBKEY", plugin_keys.public_key_string)
    signer = generate_plugin_keypair(tmp_path / "other") if attack == "wrong_key" else plugin_keys
    path = make_plugin(
        tmp_path, f"evil_{attack}", signed_with=None if attack == "missing_sig" else signer
    )
    if attack == "tampered":
        with path.open("a", encoding="utf-8") as fh:
            fh.write("\nimport os  # injected backdoor\n")
    elif attack == "renamed":
        target = make_plugin(tmp_path, "victim_plugin")
        path.replace(target)
        Path(str(path) + ".sig").replace(str(target) + ".sig")
        path = target
    elif attack == "garbage_sig":
        Path(str(path) + ".sig").write_text("not-a-signature")
    with pytest.raises(PluginError, match=r"refusing plugin|no usable signature"):
        PluginRegistry().load_file(path)


def test_unsigned_plugin_warns_without_a_key(tmp_path, caplog):
    from tems.plugins import PluginRegistry

    path = make_plugin(tmp_path, "unsigned_dev")
    with caplog.at_level("WARNING"):
        PluginRegistry().load_file(path)
    assert "UNSIGNED/UNVERIFIED" in caplog.text and "security risk" in caplog.text


def test_malformed_key_fails_closed(tmp_path, monkeypatch):
    from tems.plugins import PluginError, PluginRegistry

    monkeypatch.setenv("TEMS_PLUGIN_PUBKEY", "not-a-key")
    with pytest.raises(PluginError, match="TEMS_PLUGIN_PUBKEY"):
        PluginRegistry().load_file(make_plugin(tmp_path, "any_plugin"))


def test_verified_bytes_are_the_bytes_that_run(tmp_path, plugin_keys, monkeypatch):
    """TOCTOU: swapping the file after verification must not change what executes."""
    import sys

    from tems.plugins import PluginRegistry, registry

    registry_module = sys.modules["tems.plugins.registry"]  # not the `registry` object

    monkeypatch.setenv("TEMS_PLUGIN_PUBKEY", plugin_keys.public_key_string)
    path = make_plugin(tmp_path, "toctou_ok", signed_with=plugin_keys)
    verified = path.read_bytes()
    real_read = registry_module.read_bytes_limited

    def read_then_swap(p, limit, what):
        data = real_read(p, limit, what)
        path.write_text("raise SystemExit('swapped malicious code ran')", encoding="utf-8")
        return data

    monkeypatch.setattr(registry_module, "read_bytes_limited", read_then_swap)
    PluginRegistry().load_file(path)  # loads the verified bytes, not the swapped file
    assert "toctou_ok" in registry.collector_names() and path.read_bytes() != verified


def test_entry_points_are_refused_under_enforcement(plugin_keys, monkeypatch, caplog):
    from tems.plugins import PluginRegistry

    fake = SimpleNamespace(name="sneaky", load=lambda: pytest.fail("must not be imported"))
    import sys

    monkeypatch.setattr(sys.modules["tems.plugins.registry"], "entry_points", lambda group: [fake])
    monkeypatch.setenv("TEMS_PLUGIN_PUBKEY", plugin_keys.public_key_string)
    with caplog.at_level("WARNING"):
        assert PluginRegistry().load_entry_points() == []
    assert "sneaky" in caplog.text


def test_cli_generate_sign_and_load(tmp_path):
    keys = tmp_path / "keys"
    secret = {"TEMS_SIGNING_PASSPHRASE": "correct horse battery staple"}
    made = runner.invoke(cli_module.app, ["generate-plugin-keys", "--out-dir", str(keys)],
                         env=secret)  # fmt: skip
    assert made.exit_code == 0 and "TEMS_PLUGIN_PUBKEY=" in made.output
    private = keys / "plugin_signing_private.pem"
    assert private.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
    if os.name == "posix":
        assert private.stat().st_mode & 0o077 == 0
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    path = make_plugin(plugins, "cli_signed")
    wrong = runner.invoke(cli_module.app, ["sign-plugin", str(path), "--key", str(private)],
                          env={"TEMS_SIGNING_PASSPHRASE": "wrong"})  # fmt: skip
    assert wrong.exit_code == 2 and not (plugins / "cli_signed.py.sig").exists()
    signed = runner.invoke(cli_module.app, ["sign-plugin", str(path), "--key", str(private)],
                           env=secret)  # fmt: skip
    assert signed.exit_code == 0 and (plugins / "cli_signed.py.sig").exists()
    pub = (keys / "plugin_signing_public.txt").read_text().strip()
    listed = runner.invoke(cli_module.app, ["plugins", "--plugin-dir", str(plugins)],
                           env={"TEMS_PLUGIN_PUBKEY": pub})  # fmt: skip
    assert listed.exit_code == 0 and "cli_signed" in listed.output
    assert runner.invoke(cli_module.app, ["generate-plugin-keys", "--out-dir",
                                          str(keys)]).exit_code == 2  # fmt: skip


def test_cli_unencrypted_signing_key_is_explicit_and_warned(tmp_path):
    keys = tmp_path / "keys"
    made = runner.invoke(cli_module.app, ["generate-plugin-keys", "--out-dir", str(keys),
                                          "--no-passphrase"])  # fmt: skip
    assert made.exit_code == 0 and "UNENCRYPTED" in made.output
    private = keys / "plugin_signing_private.pem"
    assert private.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    path = make_plugin(tmp_path, "plain_signed")
    signed = runner.invoke(cli_module.app, ["sign-plugin", str(path), "--key", str(private)])
    assert signed.exit_code == 0 and "not passphrase-protected" in signed.output


def test_encrypted_signing_key_needs_its_passphrase(tmp_path):
    from tems.integrity import IntegrityError, sign_installation
    from tems.signing import (
        PluginSignatureError,
        generate_plugin_keypair,
        load_signing_key,
        read_signature,
        sign_plugin,
        signing_key_is_encrypted,
        verify_plugin,
    )

    keys = generate_plugin_keypair(tmp_path / "keys", b"s3cret passphrase")
    assert signing_key_is_encrypted(keys.private_key)
    assert b"-----BEGIN PRIVATE KEY-----" not in keys.private_key.read_bytes()
    for bad in (None, b"wrong"):
        with pytest.raises(PluginSignatureError, match="cannot load signing key"):
            load_signing_key(keys.private_key, bad)
    with pytest.raises(IntegrityError, match="cannot load signing key"):
        sign_installation(keys.private_key, tmp_path, passphrase=b"wrong")
    path = make_plugin(tmp_path, "enc_signed")
    sign_plugin(path, keys.private_key, b"s3cret passphrase")
    verify_plugin(path.name, path.read_bytes(), read_signature(path), pubkey(keys))


# == Anti-tamper watchdog ==============================================================


class FakeAgent:
    """A child process double: exits with the given code after ``polls`` polls."""

    def __init__(self, code, polls=1, pid=1000):
        self.code, self.polls, self.pid = code, polls, pid
        self.terminated = False

    def poll(self):
        if self.terminated:
            return -15
        if self.polls > 0:
            self.polls -= 1
            return None
        return self.code

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return -15

    def kill(self):
        self.terminated = True


def make_watchdog(tmp_path, agents, clock=None):
    from tems.watchdog import Watchdog

    spawned = []

    def popen(cmd, env):
        spawned.append((cmd, env))
        return agents[len(spawned) - 1]

    sleeps = []
    wd = Watchdog(["run", "--phase", "emcon"], AuditLog(tmp_path / "audit.jsonl", key=""),
                  popen=popen, sleep=sleeps.append,
                  clock=clock or iter(range(0, 10_000, 100)).__next__)  # fmt: skip
    return wd, spawned, sleeps


def wd_events(wd):
    return [(e["event"], e["payload"]) for e in wd.audit.entries()]


def test_watchdog_restarts_a_killed_agent(tmp_path):
    from tems.watchdog import CRITICAL_MESSAGE

    agents = [FakeAgent(-9, pid=11), FakeAgent(1, pid=12), FakeAgent(0, pid=13)]
    wd, spawned, sleeps = make_watchdog(tmp_path, agents)
    assert wd.run() == 0
    assert len(spawned) == 3 and wd.starts == 3
    restarts = [p for e, p in wd_events(wd) if e == "watchdog_restart"]
    assert [r["message"] for r in restarts] == [CRITICAL_MESSAGE, CRITICAL_MESSAGE]
    assert [r["exit_code"] for r in restarts] == [-9, 1]
    assert [r["agent_pid"] for r in restarts] == [11, 12]
    assert sleeps.count(5.0) == 2  # "Restarting in 5 seconds"
    assert wd_events(wd)[-1] == ("watchdog_stopped", {"reason": "agent finished: not restarting",
                                                      "exit_code": 0})  # fmt: skip
    assert AuditLog.reader(tmp_path / "audit.jsonl").verify()


def test_watchdog_child_is_isolated_and_marked(tmp_path):
    import sys

    wd, spawned, _ = make_watchdog(tmp_path, [FakeAgent(0)])
    wd.run()
    cmd, env = spawned[0]
    assert cmd[:4] == [sys.executable, "-I", "-m", "tems"]  # no PATH / PYTHONPATH lookup
    assert cmd[4:] == ["run", "--phase", "emcon"] and "--watchdog" not in cmd
    assert env["TEMS_WATCHDOG_CHILD"] == "1"


@pytest.mark.parametrize("code", [2, 130])
def test_watchdog_does_not_restart_config_errors_or_interrupts(tmp_path, code):
    wd, spawned, _ = make_watchdog(tmp_path, [FakeAgent(code)])
    assert wd.run() == code and len(spawned) == 1


def test_watchdog_gives_up_on_a_crash_loop(tmp_path):
    from tems.watchdog import MAX_RAPID_FAILURES

    agents = [FakeAgent(1) for _ in range(MAX_RAPID_FAILURES + 1)]
    wd, spawned, _ = make_watchdog(tmp_path, agents, clock=lambda: 0.0)  # all fail instantly
    assert wd.run() == 1
    assert len(spawned) == MAX_RAPID_FAILURES + 1
    assert "crash loop" in wd_events(wd)[-1][1]["reason"]


def test_ctrl_c_stops_the_agent_and_the_watchdog(tmp_path):
    agent = FakeAgent(0, polls=10**9)
    wd, _, _ = make_watchdog(tmp_path, [agent])
    calls = {"n": 0}

    def sleep(_seconds):
        calls["n"] += 1
        if calls["n"] == 3:
            raise KeyboardInterrupt

    wd._sleep = sleep
    assert wd.run() == 130
    assert agent.terminated
    assert wd_events(wd)[-1][1]["reason"] == "operator interrupt"


def test_watchdog_refuses_to_supervise_itself(tmp_path):
    from tems.watchdog import Watchdog

    audit = AuditLog(tmp_path / "a.jsonl", key="")
    with pytest.raises(ValueError):
        Watchdog(["run", "--watchdog"], audit)
    with pytest.raises(ValueError):
        Watchdog(["sync"], audit)


def test_cli_watchdog_replays_every_option(policy_path, tmp_path, monkeypatch):
    """Regression: options were silently dropped (Typer's own Click classes)."""
    captured = {}

    class RecordingWatchdog:
        def __init__(self, child_args, audit):
            captured["args"] = child_args

        def run(self):
            return 0

    monkeypatch.setattr(cli_module, "Watchdog", RecordingWatchdog)
    audit = tmp_path / "a.jsonl"
    result = runner.invoke(cli_module.app, [
        "run", "--config", str(policy_path), "--synthetic", "--phase", "emcon", "--execute",
        "--allow-host", "10.0.0.1", "--allow-host", "10.0.0.2", "--no-dashboard",
        "--iterations", "7", "--audit-log", str(audit), "--watchdog",
    ])  # fmt: skip
    assert result.exit_code == 0, result.output
    args = captured["args"]
    assert args[0] == "run" and "--watchdog" not in args
    for expected in (["--phase", "emcon"], ["--iterations", "7"], ["--audit-log", str(audit)],
                     ["--allow-host", "10.0.0.1"], ["--allow-host", "10.0.0.2"]):  # fmt: skip
        assert any(args[i : i + 2] == expected for i in range(len(args)))
    assert "--execute" in args and "--synthetic" in args and "--no-dashboard" in args


def test_watchdog_child_never_becomes_a_watchdog(policy_path, tmp_path, monkeypatch):
    monkeypatch.setenv("TEMS_WATCHDOG_CHILD", "1")
    monkeypatch.setattr(cli_module, "Watchdog", lambda *a, **k: pytest.fail("recursive watchdog"))
    result = runner.invoke(cli_module.app, ["run", "--config", str(policy_path), "--synthetic",
                                            "--iterations", "3", "--no-dashboard", "--watchdog",
                                            "--audit-log", str(tmp_path / "a.jsonl")])  # fmt: skip
    assert result.exit_code == 0, result.output


# == A. Forward-secure audit MACs ========================================================


def rebuild_chain(records):
    """What an attacker with write access does: re-hash every entry so check() passes."""
    from tems.logger import GENESIS_HASH, _hash_entry

    prev = GENESIS_HASH
    for seq, record in enumerate(records, start=1):
        record["seq"], record["prev_hash"] = seq, prev
        record["hash"] = _hash_entry(record)
        prev = record["hash"]
    return records


@pytest.fixture
def mac_log(tmp_path, monkeypatch):
    from tems.fsmac import load_initial_key, provision

    provision(tmp_path / "keys" / "mac.state", tmp_path / "keys" / "k0.hex")
    monkeypatch.setenv("TEMS_AUDIT_MAC_STATE", str(tmp_path / "keys" / "mac.state"))
    log = AuditLog(tmp_path / "audit.jsonl", key="")
    for i in range(6):
        log.append("event", {"i": i})
    return log, load_initial_key(tmp_path / "keys" / "k0.hex")


def raw(log):
    return [json.loads(line) for line in log.path.read_text().splitlines()]


def write_raw(log, records):
    log.path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in records))


def test_entries_carry_consecutive_forward_secure_macs(mac_log):
    from tems.fsmac import verify_macs

    log, k0 = mac_log
    records = raw(log)
    assert [r["mac_i"] for r in records] == list(range(6))
    assert verify_macs(records, k0) == (True, "6 entries authenticated with forward-secure MACs")
    assert log.verify()


def test_rebuilt_chain_is_caught_by_the_mac(mac_log):
    from tems.fsmac import verify_macs

    log, k0 = mac_log
    records = raw(log)
    records[2]["payload"] = {"i": "forged"}
    write_raw(log, rebuild_chain(records))
    assert AuditLog.reader(log.path).verify()  # the hash chain alone is fooled...
    ok, message = verify_macs(raw(log), k0)
    assert not ok and "seq 3: MAC does not verify" in message  # ...the MAC is not


def test_deleted_entry_is_caught_even_after_rechaining(mac_log):
    from tems.fsmac import verify_macs

    log, k0 = mac_log
    records = raw(log)
    del records[3]
    write_raw(log, rebuild_chain(records))
    ok, message = verify_macs(raw(log), k0)
    assert not ok and "removed, inserted or reordered" in message


def test_compromised_current_key_cannot_forge_the_past(mac_log, tmp_path):
    """Forward security: the device only holds K_6; it cannot re-MAC entry 0."""
    from tems.fsmac import MacState, entry_mac, verify_macs

    log, k0 = mac_log
    index, current = MacState(tmp_path / "keys" / "mac.state").load()
    assert index == 6 and current != k0
    records = raw(log)
    records[0]["payload"] = {"i": "rewritten"}
    rebuild_chain(records)
    records[0]["mac"] = entry_mac(current, records[0]["hash"])  # best the attacker can do
    assert not verify_macs(records, k0)[0]


def test_entry_without_mac_after_protection_began(mac_log):
    from tems.fsmac import verify_macs

    log, k0 = mac_log
    records = raw(log)
    records.insert(4, {"event": "injected", "payload": {}, "ts": 0})
    ok, message = verify_macs(rebuild_chain(records), k0)
    assert not ok and "without a MAC" in message


def test_crash_between_write_and_state_never_reuses_a_key(mac_log, tmp_path):
    from tems.fsmac import MacState, verify_macs

    log, k0 = mac_log
    state = MacState(tmp_path / "keys" / "mac.state")
    stale = state.path.read_bytes()
    log.append("event", {"i": 6})
    state.path.write_bytes(stale)  # crash: entry written, state not advanced
    AuditLog(log.path, key="").append("event", {"i": 7})
    records = raw(log)
    assert [r["mac_i"] for r in records][-2:] == [6, 7]
    assert verify_macs(records, k0)[0]


def test_provisioning_never_overwrites_and_invalid_state_fails(tmp_path, monkeypatch):
    from tems.fsmac import MacStateError, provision

    provision(tmp_path / "s", tmp_path / "k")
    with pytest.raises(MacStateError, match="refusing to overwrite"):
        provision(tmp_path / "s", tmp_path / "k2")
    (tmp_path / "bad").write_text("{}")
    monkeypatch.setenv("TEMS_AUDIT_MAC_STATE", str(tmp_path / "bad"))
    with pytest.raises(AuditLogError, match="TEMS_AUDIT_MAC_STATE"):
        AuditLog(tmp_path / "a.jsonl", key="")


def test_cli_mac_provision_and_verify(tmp_path, monkeypatch):
    keys = tmp_path / "keys"
    made = runner.invoke(cli_module.app, ["init-audit-mac", "--state", str(keys / "s.json"),
                                          "--export-key", str(keys / "k0.hex")])  # fmt: skip
    assert made.exit_code == 0 and "off this device" in made.output
    monkeypatch.setenv("TEMS_AUDIT_MAC_STATE", str(keys / "s.json"))
    log = AuditLog(tmp_path / "audit.jsonl", key="")
    for i in range(3):
        log.append("event", {"i": i})
    ok = runner.invoke(
        cli_module.app, ["verify-log", str(log.path), "--mac-key", str(keys / "k0.hex")]
    )
    assert ok.exit_code == 0 and "forward-secure" in ok.output
    records = raw(log)
    records[1]["payload"] = {"i": 99}
    write_raw(log, rebuild_chain(records))
    bad = runner.invoke(
        cli_module.app, ["verify-log", str(log.path), "--mac-key", str(keys / "k0.hex")]
    )
    assert bad.exit_code == 1 and "MAC does not verify" in bad.output


def test_sync_detects_history_rewritten_after_upload(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl", key="")
    for i in range(4):
        log.append("event", {"i": i})
    AuditSyncer(log, MockC2Transport(link="up")).sync()
    records = raw(log)
    records[3]["payload"] = {"i": "covered up"}
    write_raw(log, rebuild_chain(records))
    with pytest.raises(SyncError, match="no longer matches the C2's copy at seq 4"):
        AuditSyncer(AuditLog.reader(log.path), MockC2Transport(link="up")).sync()


def test_sync_detects_truncation_after_upload(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl", key="")
    for i in range(4):
        log.append("event", {"i": i})
    AuditSyncer(log, MockC2Transport(link="up")).sync()
    write_raw(log, raw(log)[:2])
    with pytest.raises(SyncError, match="rewritten or truncated"):
        AuditSyncer(AuditLog.reader(log.path), MockC2Transport(link="up")).sync()


# == B. Installation integrity ===========================================================


@pytest.fixture(scope="module")
def signed_install(tmp_path_factory, plugin_keys):
    import shutil

    from tems.integrity import package_root, sign_installation

    root = tmp_path_factory.mktemp("install") / "tems"
    shutil.copytree(
        package_root(), root, ignore=shutil.ignore_patterns("__pycache__", "_integrity*")
    )
    sign_installation(plugin_keys.private_key, root)
    return root


@pytest.fixture
def install(signed_install, tmp_path):
    import shutil

    copy = tmp_path / "tems"
    shutil.copytree(signed_install, copy)
    return copy


def pubkey(keys):
    from tems.signing import public_key_from_string

    return public_key_from_string(keys.public_key_string)


def test_signed_installation_verifies(install, plugin_keys):
    from tems.integrity import verify_installation

    assert verify_installation(pubkey(plugin_keys), install) == []
    assert any((install / "__pycache__").glob("*.pyc"))  # bytecode is covered too


@pytest.mark.parametrize(
    ("tamper", "expected"),
    [
        (lambda r: (r / "executor.py").write_text("# backdoor\n"), "modified: executor.py"),
        (lambda r: (r / "evil.py").write_text("import os\n"), "unexpected file"),
        (lambda r: next((r / "__pycache__").glob("agent*.pyc")).write_bytes(b"\x00" * 64),
         "modified: __pycache__/agent"),
        (lambda r: (r / "__pycache__" / "planted.pyc").write_bytes(b"x"), "unexpected file"),
        (lambda r: (r / "sync.py").unlink(), "missing: sync.py"),
        (lambda r: (r / "_integrity.json").write_text("{}"), "signature does not verify"),
    ],
)  # fmt: skip
def test_tampered_installation_is_detected(install, plugin_keys, tamper, expected):
    from tems.integrity import verify_installation

    tamper(install)
    problems = verify_installation(pubkey(plugin_keys), install)
    assert any(expected in p for p in problems), problems


def test_wrong_key_and_unsigned_installation(install, tmp_path):
    from tems.integrity import verify_installation
    from tems.signing import generate_plugin_keypair

    other = generate_plugin_keypair(tmp_path / "other")
    assert "signature does not verify" in verify_installation(pubkey(other), install)[0]
    (install / "_integrity.json.sig").unlink()
    assert "not signed" in verify_installation(pubkey(other), install)[0]


def test_run_refuses_an_unverifiable_installation(policy_path, tmp_path, plugin_keys):
    """The live package (no signed manifest) must not run once enforcement is on."""
    result = runner.invoke(cli_module.app, ["run", "--config", str(policy_path), "--synthetic",
                                            "--iterations", "1", "--no-dashboard",
                                            "--audit-log", str(tmp_path / "a.jsonl")],
                           env={"TEMS_INTEGRITY_PUBKEY": plugin_keys.public_key_string},
                           )  # fmt: skip
    assert result.exit_code == 2 and "integrity check" in result.output
    bad_key = runner.invoke(cli_module.app, ["verify-installation"],
                            env={"TEMS_INTEGRITY_PUBKEY": "garbage"})  # fmt: skip
    assert bad_key.exit_code == 1 and "invalid" in bad_key.output


# == E. Dashboard authentication =========================================================


@pytest.fixture
def secured(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", key="")
    log.append("event", {})
    return create_app(log.path, token="t" * 40, rate_per_second=100, burst=100)


def test_dashboard_requires_the_token(secured):
    client = TestClient(secured, base_url="http://127.0.0.1")
    assert client.get("/api/logs").status_code == 401
    assert client.get("/").status_code == 401
    assert client.get("/healthz").status_code == 200
    assert client.get("/?token=" + "x" * 40, follow_redirects=False).status_code == 401
    assert (
        client.get("/api/logs", headers={"Authorization": "Bearer " + "t" * 40}).status_code == 200
    )


def test_login_url_sets_a_strict_cookie(secured):
    client = TestClient(secured, base_url="http://127.0.0.1")
    login = client.get("/?token=" + "t" * 40, follow_redirects=False)
    assert login.status_code == 303 and login.headers["location"] == "/"
    cookie = login.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert client.get("/api/logs").status_code == 200  # the cookie now authenticates


def test_cli_dashboard_auth_and_tls_checks(tmp_path, mocker):
    run = mocker.patch("uvicorn.run")
    log = str(tmp_path / "a.jsonl")
    exposed = runner.invoke(cli_module.app, ["dashboard", "--host", "0.0.0.0", "--audit-log", log])
    assert (
        exposed.exit_code == 0
        and "Login URL:" in exposed.output
        and "without TLS" in exposed.output
    )
    app = run.call_args.args[0]
    assert TestClient(app, base_url="http://0.0.0.0").get("/api/logs").status_code == 401
    cert = tmp_path / "c.pem"
    cert.write_text("x")
    half = runner.invoke(cli_module.app, ["dashboard", "--tls-cert", str(cert), "--audit-log", log])
    assert half.exit_code == 2
    short = runner.invoke(cli_module.app, ["dashboard", "--audit-log", log],
                          env={"TEMS_DASHBOARD_TOKEN": "short"})  # fmt: skip
    assert short.exit_code == 2


# == Regressions found by deep fuzzing ===================================================


@pytest.mark.parametrize(
    "record",
    [
        {"seq": 1, "mac_i": 0, "hash": "\x80", "mac": "0" * 64},  # UnicodeEncodeError
        {"seq": 1, "mac_i": 0, "hash": "0" * 64, "mac": "é" * 64},  # compare_digest TypeError
        {"seq": 1, "mac_i": 0, "hash": None, "mac": 5},
    ],
)
def test_mac_verifier_reports_malformed_records(record):
    from tems.fsmac import verify_macs

    ok, message = verify_macs([record], b"\x00" * 32)
    assert not ok and "malformed" in message


def test_stix_custom_objects_do_not_crash(tmp_path):
    bundle = json.loads(
        (Path(__file__).resolve().parents[1] / "config" / "demo_stix.json").read_text()
    )
    bundle["objects"].append(
        {"type": "x-custom-thing", "id": "x-custom-thing--1", "spec_version": "2.1"}
    )
    path = tmp_path / "custom.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    assert len(ThreatIntel.from_stix(path)) == 1  # custom object skipped, indicator kept
    path.write_text(json.dumps({"type": "x-custom", "id": "x-custom--1"}), encoding="utf-8")
    with pytest.raises(ValueError, match=r"not a STIX 2\.1"):
        ThreatIntel.from_stix(path)


def test_stix_bundle_without_objects_does_not_crash(tmp_path):
    # Found by deep fuzzing: a bundle with no "objects" key raised AttributeError.
    path = tmp_path / "empty.json"
    bundle = {"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000000"}
    path.write_text(json.dumps(bundle), encoding="utf-8")
    assert len(ThreatIntel.from_stix(path)) == 0
