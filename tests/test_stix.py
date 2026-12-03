"""STIX 2.1 threat-intel loading and its use in detection."""

import datetime as dt
from pathlib import Path

import pytest
import stix2
from typer.testing import CliRunner

from tems.agent import Agent
from tems.cli import app
from tems.collector import Endpoint, Sample
from tems.intel import ThreatIntel
from tems.logger import AuditLog
from tems.plugins.builtin import DEMO_IOC_IP, SyntheticCollector
from tems.policy_enforcer import PolicyEnforcer

CONFIG = Path(__file__).resolve().parents[1] / "config"
DEMO_STIX = CONFIG / "demo_stix.json"
NOW = dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc)
PAST = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def indicator(pattern, **kwargs):
    kwargs.setdefault("valid_from", PAST)
    kwargs.setdefault("pattern_type", "stix")
    return stix2.Indicator(pattern=pattern, **kwargs)


def write_bundle(tmp_path, *objects):
    path = tmp_path / "bundle.json"
    path.write_text(stix2.Bundle(*objects, allow_custom=True).serialize(), encoding="utf-8")
    return path


def sample_to(ip):
    return Sample(0.0, dict.fromkeys(SyntheticCollector.BASELINE, 1.0),
                  endpoints=(Endpoint(ip, 443, 7, "beacon.exe"),))  # fmt: skip


def test_demo_bundle(tmp_path):
    intel = ThreatIntel.from_stix(DEMO_STIX)
    [ind] = intel.indicators  # the IP is named twice in one pattern: de-duplicated
    assert str(ind.network) == "198.51.100.42/32"
    assert ind.mitre_id == "T1071.001"
    assert ind.mitre_name == "Application Layer Protocol: Web Protocols"
    assert ind.note == "Adversary C2 relay (HTTPS beaconing)"
    assert ind.source.startswith("STIX indicator--")
    assert intel.stix_stats.unsupported_observables == {"domain-name": 1}
    assert intel.is_blocked(DEMO_IOC_IP)


def test_patterns_cidr_ipv6_and_network_traffic(tmp_path):
    path = write_bundle(
        tmp_path,
        indicator("[ipv4-addr:value ISSUBSET '203.0.113.0/24']"),
        indicator("[ipv6-addr:value = '2001:db8:bad::1']"),
        indicator("[network-traffic:src_ref.value = '192.0.2.7']"),
        indicator("[ipv4-addr:value != '192.0.2.99']"),  # negation is not an IOC
    )
    intel = ThreatIntel.from_stix(path, now=NOW)
    assert intel.is_blocked("203.0.113.200")
    assert intel.is_blocked("2001:db8:bad::1")
    assert intel.is_blocked("192.0.2.7")
    assert not intel.is_blocked("192.0.2.99")


def test_validity_and_revocation(tmp_path):
    path = write_bundle(
        tmp_path,
        indicator("[ipv4-addr:value = '192.0.2.1']", revoked=True),
        indicator("[ipv4-addr:value = '192.0.2.2']", valid_until=dt.datetime(2026, 3, 1,
                                                                             tzinfo=dt.timezone.utc)),
        indicator("[ipv4-addr:value = '192.0.2.3']",
                  valid_from=dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc)),
        indicator("title: x", pattern_type="sigma"),
        indicator("[ipv4-addr:value = '192.0.2.4']"),
    )  # fmt: skip
    intel = ThreatIntel.from_stix(path, now=NOW)
    stats = intel.stix_stats
    assert (stats.revoked, stats.expired, stats.not_yet_valid, stats.non_stix_pattern) == (
        1,
        1,
        1,
        1,
    )
    assert [str(i.network) for i in intel.indicators] == ["192.0.2.4/32"]
    assert "1 revoked" in stats.describe() and "1 expired" in stats.describe()


def test_technique_from_own_external_reference(tmp_path):
    ref = {"source_name": "mitre-attack", "external_id": "T1041",
           "description": "Exfiltration Over C2 Channel"}  # fmt: skip
    path = write_bundle(tmp_path, indicator("[ipv4-addr:value = '192.0.2.5']",
                                            external_references=[ref]))  # fmt: skip
    [ind] = ThreatIntel.from_stix(path, now=NOW).indicators
    assert (ind.mitre_id, ind.mitre_name) == ("T1041", "Exfiltration Over C2 Channel")


@pytest.mark.parametrize("content", ["{not json", '{"type": "bundle", "id": "oops"}'])
def test_invalid_documents(tmp_path, content):
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=r"not a valid STIX 2\.1|not valid JSON"):
        ThreatIntel.from_stix(path)


def test_explanation_uses_the_stix_technique():
    intel = ThreatIntel.from_stix(DEMO_STIX)
    explanation = ThreatIntel.explain(intel.match(sample_to(DEMO_IOC_IP)))
    assert explanation.mitre_display == "[T1071.001] Application Layer Protocol: Web Protocols"
    assert "Adversary C2 relay" in explanation.summary


def test_plain_blocklist_defaults_to_c2_communication():
    intel = ThreatIntel.from_file(CONFIG / "blocklist.txt")
    explanation = ThreatIntel.explain(intel.match(sample_to(DEMO_IOC_IP)))
    assert explanation.mitre_id == "T1071" and explanation.mitre_label == "C2 communication"


def test_merge_prefers_stix_and_keeps_both():
    stix = ThreatIntel.from_stix(DEMO_STIX)
    plain = ThreatIntel.from_file(CONFIG / "blocklist.txt")
    merged = ThreatIntel.merge(stix, None, plain)
    assert len(merged) == len(stix) + len(plain)
    assert merged.lookup(DEMO_IOC_IP).mitre_id == "T1071.001"
    assert merged.is_blocked("192.0.2.66")  # only in the text blocklist
    assert ThreatIntel.merge(None, None) is None
    assert ThreatIntel.merge(plain) is plain


def test_agent_records_stix_technique(policy_path, tmp_path, mock_executor):
    collector = SyntheticCollector(seed=5, ioc_rate=1.0)
    agent = Agent(collector, PolicyEnforcer.from_yaml(policy_path), AuditLog(tmp_path / "a.jsonl"),
                  explain_method="zscore", executor=mock_executor,
                  intel=ThreatIntel.from_stix(DEMO_STIX))  # fmt: skip
    agent.train_baseline(60)
    collector.anomaly_rate = 1.0
    agent.step()
    [anomaly] = [e["payload"] for e in agent.audit.entries() if e["event"] == "anomaly"]
    assert anomaly["method"] == "threat_intel" and anomaly["mitre_id"] == "T1071.001"
    assert anomaly["intel_matches"][0]["source"].startswith("STIX indicator--")


def test_cli_run_with_stix(policy_path, tmp_path, mock_executor, mocker):
    mocker.patch("tems.cli.ActionExecutor", return_value=mock_executor)
    result = runner.invoke(app, [
        "run", "--config", str(policy_path), "--synthetic", "--phase", "emcon",
        "--iterations", "40", "--anomaly-rate", "0.3", "--ioc-rate", "1", "--explain", "zscore",
        "--no-dashboard", "--stix", str(DEMO_STIX), "--blocklist", str(CONFIG / "blocklist.txt"),
        "--audit-log", str(tmp_path / "a.jsonl"),
    ])  # fmt: skip
    assert result.exit_code == 0, result.output
    assert "STIX demo_stix.json: 1 IP indicators from 2 STIX indicators" in result.output
    assert "THREAT INTEL MATCH" in result.output and "T1071.001" in result.output


def test_cli_rejects_invalid_stix(policy_path, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    args = ["run", "--config", str(policy_path), "--synthetic",
            "--stix", str(bad), "--audit-log", str(tmp_path / "a.jsonl")]  # fmt: skip
    result = runner.invoke(app, args)
    assert result.exit_code == 2 and "STIX" in result.output
