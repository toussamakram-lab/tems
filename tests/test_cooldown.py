"""Agent cooldown (circuit breaker) against anomaly floods."""

import pytest
import yaml

from tems.agent import COOLDOWN_MESSAGE, Agent, CircuitBreaker
from tems.intel import ThreatIntel
from tems.logger import AuditLog
from tems.plugins.builtin import SyntheticCollector
from tems.policy_enforcer import CooldownModel, PolicyEnforcer


def enforcer_with(policy_path, **cooldown):
    with open(policy_path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    data["cooldown"] = {"max_anomalies": 3, "window_seconds": 10, "duration_seconds": 20,
                        **cooldown}  # fmt: skip
    return PolicyEnforcer.from_dict(data)


@pytest.fixture
def make_agent(policy_path, tmp_path, mock_executor):
    def _make(intel=None, ioc_rate=0.0, **cooldown):
        collector = SyntheticCollector(seed=3, ioc_rate=ioc_rate)
        agent = Agent(collector, enforcer_with(policy_path, **cooldown),
                      AuditLog(tmp_path / "audit.jsonl"), explain_method="zscore",
                      executor=mock_executor, intel=intel)  # fmt: skip
        agent.set_phase("emcon")
        agent.train_baseline(100)
        collector.anomaly_rate = 1.0  # synthetic samples are 1 s apart (sample time)
        return agent

    return _make


def events(agent, name):
    return [e for e in agent.audit.entries() if e["event"] == name]


# -- the breaker ----------------------------------------------------------------------


def test_breaker_trips_on_the_next_anomaly_after_the_limit():
    breaker = CircuitBreaker(CooldownModel(max_anomalies=3, window_seconds=10, duration_seconds=5))
    assert [breaker.record(t) for t in (1, 2, 3)] == [False, False, False]
    assert breaker.record(4) is True
    assert breaker.active_until == 9
    assert breaker.record(5) is False  # already cooling down


def test_breaker_window_slides():
    breaker = CircuitBreaker(CooldownModel(max_anomalies=3, window_seconds=10, duration_seconds=5))
    assert not any(breaker.record(t) for t in (0, 6, 12, 18, 24, 30))  # never 4 within 10 s


def test_disabled_breaker_never_trips():
    breaker = CircuitBreaker(CooldownModel(enabled=False, max_anomalies=1))
    assert not any(breaker.record(t) for t in range(100))


# -- the agent ------------------------------------------------------------------------


def test_flood_triggers_a_single_cooldown(make_agent, monkeypatch):
    agent = make_agent()
    decisions = [agent.step() for _ in range(4)]
    assert all(d.is_anomaly for d in decisions)
    [trigger] = events(agent, "cooldown_triggered")
    assert trigger["payload"]["message"] == COOLDOWN_MESSAGE
    assert trigger["payload"]["anomalies"] == 4
    assert agent.stats.cooldowns == 1 and agent.stats.cooldown_until is not None

    # During cooldown the ML model is not even called, and nothing is logged per sample.
    monkeypatch.setattr(agent.explainers["emcon"], "explain",
                        lambda *_: pytest.fail("ML must be paused during cooldown"))  # fmt: skip
    anomalies_before = len(events(agent, "anomaly"))
    skipped = [agent.step() for _ in range(10)]
    assert all(d.cooldown and not d.is_anomaly for d in skipped)
    assert len(events(agent, "anomaly")) == anomalies_before
    assert len(events(agent, "cooldown_triggered")) == 1
    assert agent.stats.cooldown_suppressed == 10


def test_cooldown_ends_after_its_duration(make_agent):
    agent = make_agent()
    for _ in range(4):
        agent.step()  # trips at t = baseline end + 4
    for _ in range(25):  # 20 s of cooldown, then detection resumes
        agent.step()
    [ended] = events(agent, "cooldown_ended")
    assert ended["payload"]["duration_seconds"] == pytest.approx(20)
    assert ended["payload"]["suppressed_samples"] == 19
    resumed = [e for e in events(agent, "anomaly") if e["seq"] > ended["seq"]]
    assert resumed  # detection resumed after the cooldown


def test_threat_intel_still_works_during_cooldown(make_agent, policy_path):
    intel = ThreatIntel.from_file(policy_path.parent / "blocklist.txt")
    agent = make_agent(intel=intel, ioc_rate=1.0)
    for _ in range(4):
        agent.step()
    assert agent.breaker.active_until is not None
    before = len(events(agent, "anomaly"))
    first = agent.step()  # IOC during cooldown: handled in full, once
    assert first.is_anomaly and first.score == 1.0 and not first.cooldown
    later = [agent.step() for _ in range(3)]
    assert all(d.cooldown for d in later)
    assert len(events(agent, "anomaly")) == before + 1
    assert agent.breaker.intel_suppressed == 3


def test_disabled_cooldown(make_agent):
    agent = make_agent(enabled=False)
    for _ in range(10):
        assert not agent.step().cooldown
    assert events(agent, "cooldown_triggered") == []
