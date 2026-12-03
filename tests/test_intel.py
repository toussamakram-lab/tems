"""Blocklist (IOC) matching, anomaly subjects and the session whitelist."""

from pathlib import Path

import pytest

from conftest import executed
from tems.agent import Agent
from tems.collector import Endpoint, Sample
from tems.explainer import Contribution, Explanation
from tems.intel import ThreatIntel, Whitelist, anomaly_subjects
from tems.logger import AuditLog
from tems.plugins.builtin import DEMO_IOC_IP, SyntheticCollector
from tems.policy_enforcer import PolicyEnforcer

BLOCKLIST = Path(__file__).resolve().parents[1] / "config" / "blocklist.txt"


@pytest.fixture
def intel():
    return ThreatIntel.from_file(BLOCKLIST)


def sample_with(*endpoints: Endpoint, top_process: str | None = None) -> Sample:
    features = dict.fromkeys(SyntheticCollector.BASELINE, 1.0)
    return Sample(0.0, features, endpoints=endpoints, top_process=top_process)


# -- blocklist ----------------------------------------------------------------------


def test_example_blocklist_loads(intel):
    assert len(intel) == 4
    assert intel.is_blocked("198.51.100.42")
    assert intel.lookup("198.51.100.42").note == "example: known C2 relay"


@pytest.mark.parametrize(
    ("ip", "blocked"),
    [
        ("198.51.100.42", True),
        ("203.0.113.200", True),  # inside 203.0.113.128/25
        ("203.0.113.7", False),  # outside the /25
        ("2001:db8:bad::1", True),
        ("::ffff:198.51.100.42", True),  # IPv4-mapped IPv6
        ("10.0.0.1", False),
        ("not-an-ip", False),
    ],
)
def test_lookup(intel, ip, blocked):
    assert intel.is_blocked(ip) is blocked


def test_invalid_lines_are_skipped(tmp_path, caplog):
    path = tmp_path / "bl.txt"
    path.write_text("# header\n\n10.0.0.1  # ok\nbanana\n10.1.0.0/16\n", encoding="utf-8")
    with caplog.at_level("WARNING"):
        intel = ThreatIntel.from_file(path)
    assert len(intel) == 2
    assert "banana" in caplog.text


def test_match_reports_process_once_per_ip(intel):
    sample = sample_with(
        Endpoint("10.20.0.5", 443, None, "sync-agent"),
        Endpoint(DEMO_IOC_IP, 443, 4321, "svc-update"),
        Endpoint(DEMO_IOC_IP, 8443, 4321, "svc-update"),
    )
    [match] = intel.match(sample)
    assert match.ip == DEMO_IOC_IP and match.process == "svc-update"
    assert match.indicator == "198.51.100.42/32"
    explanation = ThreatIntel.explain([match])
    assert explanation.score == 1.0 and explanation.method == "threat_intel"
    assert "svc-update" in explanation.summary


# -- agent integration --------------------------------------------------------------


@pytest.fixture
def make_agent(policy_path, tmp_path, mock_executor, intel):
    def _make(phase="garrison", policy=None):
        enforcer = policy or PolicyEnforcer.from_yaml(policy_path)
        collector = SyntheticCollector(seed=5, ioc_rate=1.0)
        agent = Agent(collector, enforcer, AuditLog(tmp_path / "audit.jsonl"),
                      explain_method="zscore", executor=mock_executor, intel=intel)  # fmt: skip
        agent.set_phase(phase)
        agent.train_baseline(150)
        collector.anomaly_rate = 1.0  # every sample attacks the blocklisted IP
        return agent

    return _make


def test_ioc_bypasses_ml_and_isolates(make_agent, mock_executor, monkeypatch):
    agent = make_agent(phase="garrison")  # garrison's own rules never isolate
    monkeypatch.setattr(
        agent.explainers["garrison"],
        "explain",
        lambda *_: pytest.fail("the ML model must be bypassed on an IOC match"),
    )
    decision = agent.step()

    assert decision.score == 1.0 and decision.is_anomaly
    assert decision.recommended_action == "isolate_network"
    assert executed(mock_executor) == ["isolate_network"]
    [anomaly] = [e for e in agent.audit.entries() if e["event"] == "anomaly"]
    assert anomaly["payload"]["method"] == "threat_intel"
    assert anomaly["payload"]["intel_matches"][0]["ip"] == DEMO_IOC_IP
    assert anomaly["payload"]["baseline_phase"] is None
    assert agent.stats.intel_hits == 1


def test_ioc_confirmation_follows_policy(make_agent, mock_executor, policy_path):
    enforcer = PolicyEnforcer.from_yaml(policy_path)
    enforcer.threat_intel_requires_confirmation = True
    agent = make_agent(policy=enforcer)
    agent.step()
    mock_executor.execute.assert_not_called()
    assert agent.audit.entries()[-1]["event"] == "action_skipped"


def test_without_intel_the_ml_path_is_used(policy_path, tmp_path, mock_executor):
    collector = SyntheticCollector(seed=5, ioc_rate=1.0)
    agent = Agent(collector, PolicyEnforcer.from_yaml(policy_path),
                  AuditLog(tmp_path / "a.jsonl"), explain_method="zscore",
                  executor=mock_executor)  # fmt: skip
    agent.train_baseline(150)
    collector.anomaly_rate = 1.0
    assert agent.step().score < 1.0


# -- subjects & whitelist -----------------------------------------------------------


def explanation_for(*features: str) -> Explanation:
    return Explanation(0.7, "zscore", [Contribution(f, 1, 0, 5, 5) for f in features])


def test_subjects_for_network_anomaly_are_new_destinations():
    sample = sample_with(
        Endpoint("10.20.0.5", 443, None, "sync-agent"),
        Endpoint("203.0.113.7", 443, None, "svc-update"),
        top_process="svc-update",
    )
    subjects = anomaly_subjects(sample, explanation_for("net_bytes_sent"), {"10.20.0.5"})
    assert subjects == ["ip:203.0.113.7", "process:svc-update"]


def test_subjects_when_all_destinations_known_use_top_talker():
    sample = sample_with(
        Endpoint("10.20.0.5", 443, None, "sync-agent"),
        Endpoint("10.20.0.5", 444, None, "sync-agent"),
        Endpoint("10.20.0.9", 443, None, "chat-client"),
    )
    known = {"10.20.0.5", "10.20.0.9"}
    assert anomaly_subjects(sample, explanation_for("net_connections"), known) == [
        "process:sync-agent"
    ]


def test_subjects_for_cpu_anomaly_are_the_busiest_process():
    sample = sample_with(Endpoint("10.20.0.5"), top_process="miner")
    assert anomaly_subjects(sample, explanation_for("cpu_percent")) == ["process:miner"]


def test_subjects_for_ioc():
    explanation = ThreatIntel.explain(
        ThreatIntel.from_file(BLOCKLIST).match(sample_with(Endpoint(DEMO_IOC_IP, 443, 1, "x")))
    )
    assert anomaly_subjects(sample_with(), explanation) == [f"ip:{DEMO_IOC_IP}", "process:x"]


def test_blocklisted_ip_cannot_be_whitelisted(intel):
    whitelist = Whitelist(intel)
    added = whitelist.add([f"ip:{DEMO_IOC_IP}", "process:svc-update", "ip:10.0.0.9"])
    assert added == ["process:svc-update", "ip:10.0.0.9"]
    assert f"ip:{DEMO_IOC_IP}" not in whitelist
    assert not whitelist.covers([f"ip:{DEMO_IOC_IP}", "process:svc-update"])


def test_covers_requires_every_subject():
    whitelist = Whitelist()
    whitelist.add(["process:a"])
    assert whitelist.covers(["process:a"])
    assert not whitelist.covers(["process:a", "ip:1.2.3.4"])
    assert not whitelist.covers([])  # nothing identifiable: never suppressed
