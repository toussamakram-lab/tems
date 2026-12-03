"""Property-based fuzzing of every parser that handles untrusted input.

Property: whatever the input, each parser either succeeds or raises its own
documented error type. Any other exception (a crash, ``RecursionError``,
``KeyError``…) is a bug. Run more examples with ``HYPOTHESIS_PROFILE=deep``.
"""

import contextlib
import json
import os
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tems.fsmac import verify_macs
from tems.intel import ThreatIntel
from tems.logger import AuditLog, AuditLogError
from tems.policy_enforcer import PolicyEnforcer, PolicyError
from tems.safeio import InputError, json_depth_ok, load_yaml_limited
from tems.sanitize import _UNSAFE, clean
from tems.signing import PluginSignatureError, public_key_from_string, verify_plugin

settings.register_profile(
    "ci", max_examples=120, deadline=None, suppress_health_check=[HealthCheck.too_slow]
)
settings.register_profile("deep", max_examples=5000, deadline=None)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))

CONFIG = Path(__file__).resolve().parents[1] / "config"
POLICY_TEXT = (CONFIG / "policy_rules.yaml").read_text(encoding="utf-8")
STIX_TEXT = (CONFIG / "demo_stix.json").read_text(encoding="utf-8")

json_values = st.recursive(
    st.none() | st.booleans() | st.floats(allow_nan=False) | st.integers() | st.text(max_size=20),
    lambda children: (
        st.lists(children, max_size=5) | st.dictionaries(st.text(max_size=12), children, max_size=5)
    ),
    max_leaves=30,
)


def write_tmp(data: bytes | str, suffix: str = "") -> Path:
    fd, name = tempfile.mkstemp(suffix=suffix)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data.encode("utf-8", "surrogatepass") if isinstance(data, str) else data)
    return Path(name)


def mutate(text: str, data: st.DataObject) -> str:
    """Random byte-level edits of a valid document (keeps it near-valid, finds deep bugs)."""
    chars = list(text)
    for _ in range(data.draw(st.integers(1, 8))):
        pos = data.draw(st.integers(0, max(0, len(chars) - 1)))
        op = data.draw(st.sampled_from(["delete", "insert", "replace"]))
        char = data.draw(st.characters(blacklist_categories=("Cs",)))
        if op == "delete" and chars:
            del chars[pos]
        elif op == "insert":
            chars.insert(pos, char)
        elif chars:
            chars[pos] = char
    return "".join(chars)


# -- sanitize ----------------------------------------------------------------------------


@given(st.text())
def test_clean_output_is_always_inert(text):
    out = clean(text, 200)
    assert not _UNSAFE.search(out) and len(out) <= 200


# -- YAML / policy ------------------------------------------------------------------------


@given(st.text(max_size=300))
def test_yaml_loader_never_crashes(text):
    path = write_tmp(text, ".yaml")
    try:
        load_yaml_limited(path, 1 << 20)
    except InputError:
        pass
    finally:
        path.unlink()


@given(json_values)
def test_policy_schema_never_crashes(document):
    with contextlib.suppress(PolicyError):
        PolicyEnforcer.from_dict(document)


@given(st.data())
def test_mutated_policy_file_never_crashes(data):
    path = write_tmp(mutate(POLICY_TEXT, data), ".yaml")
    try:
        PolicyEnforcer.from_yaml(path)
    except PolicyError:
        pass
    finally:
        path.unlink()


# -- threat intel ------------------------------------------------------------------------


@given(st.text(max_size=400))
def test_blocklist_never_crashes(text):
    path = write_tmp(text, ".txt")
    try:
        ThreatIntel.from_file(path).is_blocked("198.51.100.42")
    except InputError:
        pass
    finally:
        path.unlink()


@given(json_values)
def test_stix_arbitrary_json_never_crashes(document):
    path = write_tmp(json.dumps(document), ".json")
    try:
        ThreatIntel.from_stix(path)
    except ValueError:  # InputError is a ValueError too
        pass
    finally:
        path.unlink()


@given(st.data())
def test_stix_mutated_bundle_never_crashes(data):
    path = write_tmp(mutate(STIX_TEXT, data), ".json")
    try:
        ThreatIntel.from_stix(path)
    except ValueError:
        pass
    finally:
        path.unlink()


# -- audit log ---------------------------------------------------------------------------


@given(st.lists(st.text(max_size=80) | json_values.map(json.dumps), max_size=8))
def test_audit_log_reader_never_crashes(lines):
    path = write_tmp("\n".join(lines) + "\n", ".jsonl")
    try:
        log = AuditLog.reader(path, key="")
        ok, message = log.check()  # check() reports, never raises
        assert isinstance(ok, bool) and isinstance(message, str)
        with contextlib.suppress(AuditLogError):
            log.entries()
    finally:
        path.unlink()


@given(st.lists(st.dictionaries(st.sampled_from(["seq", "hash", "mac", "mac_i"]), json_values),
                max_size=6))  # fmt: skip
def test_mac_verifier_never_crashes(records):
    ok, message = verify_macs(records, b"\x00" * 32)
    assert isinstance(ok, bool) and isinstance(message, str)


# -- PCAP ----------------------------------------------------------------------------------


@settings(max_examples=60)
@given(st.binary(max_size=2048))
def test_pcap_reader_never_crashes(body):
    from tems.collector import CollectorExhausted
    from tems.plugins.pcap import PcapReplayCollector

    header = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")  # pcap, Ethernet
    path = write_tmp(header + body, ".pcap")
    try:
        collector = PcapReplayCollector(path)
    except ValueError:
        path.unlink()
        return
    try:
        for _ in range(50):
            collector.collect()
    except CollectorExhausted:
        pass
    finally:
        collector.close()
        path.unlink()


# -- signatures / keys / misc --------------------------------------------------------------


@given(st.text(max_size=120))
def test_public_key_parsing_never_crashes(text):
    with contextlib.suppress(PluginSignatureError):
        public_key_from_string(text)


@given(st.text(max_size=200), st.binary(max_size=200))
def test_signature_verification_never_crashes(signature, content):
    key = public_key_from_string("CKfVamCAA5DDfB1OFB9zu4RizuA2MXOcgV+Hs4LvuN0=")
    with pytest.raises(PluginSignatureError):
        verify_plugin("p.py", content, signature, key)


@given(st.text(max_size=100), st.text(max_size=100))
def test_dashboard_host_parsing_never_crashes(host, origin):
    from tems.dashboard import _bare_host, _same_origin

    assert isinstance(_bare_host(host), str)
    assert isinstance(_same_origin(origin, host), bool)


@given(st.integers(1, 200))
def test_json_depth_limit_matches_real_depth(depth):
    value: object = 0
    for _ in range(depth):
        value = [value]
    assert json_depth_ok(value, 64) == (depth <= 64)
