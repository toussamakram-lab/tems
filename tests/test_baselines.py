"""Per-phase baselines: one model per mission phase, chosen by the current phase."""

import pytest

from tems.agent import Agent
from tems.collector import Sample
from tems.logger import AuditLog
from tems.plugins.builtin import SyntheticCollector
from tems.policy_enforcer import PolicyEnforcer, PolicyError


@pytest.fixture
def agent(policy_path, tmp_path, mock_executor):
    return Agent(
        collector=SyntheticCollector(seed=3),
        enforcer=PolicyEnforcer.from_yaml(policy_path),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        explain_method="zscore",
        executor=mock_executor,
    )


def garrison_like_sample() -> Sample:
    """Busy garrison-level traffic: normal at base, a red flag under EMCON."""
    return Sample(
        0.0,
        {
            "cpu_percent": 20.0,
            "mem_percent": 45.0,
            "net_bytes_sent": 150_000.0,
            "net_bytes_recv": 400_000.0,
            "net_connections": 30.0,
            "process_count": 140.0,
            "disk_write_bytes": 200_000.0,
        },
    )


def test_one_model_per_phase(agent):
    agent.train_baseline(150, phase="garrison")
    agent.train_baseline(150, phase="emcon")
    assert set(agent.models) == {"garrison", "emcon"}
    assert agent.models["garrison"] is not agent.models["emcon"]
    assert agent.models["emcon"].metadata["phase"] == "emcon"


def test_same_traffic_judged_by_the_current_phase(agent):
    agent.train_baseline(200, phase="garrison")
    agent.train_baseline(200, phase="emcon")
    sample = garrison_like_sample()

    garrison_score = agent.models["garrison"].score(sample)
    emcon_score = agent.models["emcon"].score(sample)
    assert garrison_score < agent.enforcer.phases["garrison"].anomaly_threshold
    assert emcon_score >= agent.enforcer.phases["emcon"].anomaly_threshold


def test_step_uses_current_phase_model(agent, monkeypatch):
    agent.train_baseline(150, phase="garrison")
    agent.train_baseline(150, phase="emcon")
    used = []
    for phase, explainer in agent.explainers.items():
        original = explainer.explain
        monkeypatch.setattr(
            explainer,
            "explain",
            lambda s, _p=phase, _o=original: used.append(_p) or _o(s),
        )

    agent.set_phase("emcon")
    agent.step()
    agent.set_phase("garrison")
    agent.step()
    assert used == ["emcon", "garrison"]


def test_training_other_phase_uses_its_profile(agent):
    agent.train_baseline(100, phase="emcon")
    assert agent.phase == "garrison"  # training emcon did not switch the mission phase
    assert agent.collector.profile == "garrison"
    emcon_mean_sent = agent.models["emcon"].baseline_[:, 2].mean()
    assert emcon_mean_sent < 5_000  # EMCON profile is nearly silent


def test_missing_phase_falls_back_to_default_with_warning(agent, caplog):
    agent.train_baseline(150)  # garrison (default)
    agent.set_phase("transit")
    with caplog.at_level("WARNING"):
        agent.step()
        agent.step()
    warnings = [r for r in caplog.records if "no baseline for phase 'transit'" in r.message]
    assert len(warnings) == 1  # warned once, not every sample


def test_no_baseline_at_all(agent):
    with pytest.raises(RuntimeError, match="no baseline"):
        agent.step()


def test_unknown_phase_rejected(agent):
    with pytest.raises(PolicyError):
        agent.train_baseline(10, phase="brunch")


def test_known_destinations_recorded(agent):
    agent.train_baseline(100, phase="garrison")
    assert "10.20.0.5" in agent.known_ips["garrison"]
    assert agent.models["garrison"].metadata["known_ips"]


def test_save_and_load_models(agent, tmp_path, policy_path, mock_executor):
    agent.train_baseline(100, phase="garrison")
    agent.train_baseline(100, phase="emcon")
    paths = agent.save_models(tmp_path / "models")
    assert sorted(p.name for p in paths) == ["emcon.joblib", "garrison.joblib"]

    fresh = Agent(
        SyntheticCollector(seed=9),
        PolicyEnforcer.from_yaml(policy_path),
        AuditLog(tmp_path / "fresh.jsonl"),
        explain_method="zscore",
        executor=mock_executor,
    )
    assert sorted(fresh.load_models(tmp_path / "models")) == ["emcon", "garrison"]
    sample = garrison_like_sample()
    assert fresh.models["emcon"].score(sample) == pytest.approx(agent.models["emcon"].score(sample))
    assert fresh.known_ips["garrison"] == agent.known_ips["garrison"]
    assert "baselines_loaded" in [e["event"] for e in fresh.audit.entries()]


def test_load_skips_models_with_other_features(agent, tmp_path, policy_path, mock_executor):
    agent.train_baseline(50, phase="garrison")
    agent.save_models(tmp_path)

    class OtherFeatures(SyntheticCollector):
        feature_names = ("cpu_percent",)

    other = Agent(OtherFeatures(), PolicyEnforcer.from_yaml(policy_path),
                  AuditLog(tmp_path / "o.jsonl"), executor=mock_executor)  # fmt: skip
    assert other.load_models(tmp_path) == []


def test_attack_during_training_is_caught_and_excluded(policy_path, tmp_path, mock_executor):
    """Baseline poisoning protection: blocklist hits during training are handled, not learned."""
    from conftest import executed
    from tems.intel import ThreatIntel

    collector = SyntheticCollector(seed=4, anomaly_rate=0.3, ioc_rate=1.0)
    agent = Agent(collector, PolicyEnforcer.from_yaml(policy_path),
                  AuditLog(tmp_path / "audit.jsonl"), explain_method="zscore",
                  executor=mock_executor,
                  intel=ThreatIntel.from_file(policy_path.parent / "blocklist.txt"))  # fmt: skip
    agent.train_baseline(60)

    entries = agent.audit.entries()
    rejected = [e for e in entries if e["event"] == "baseline_sample_rejected"]
    intel = [e for e in entries if e["event"] == "anomaly"]
    [trained] = [e["payload"] for e in entries if e["event"] == "baseline_trained"]
    assert rejected and len(rejected) == len(intel) == trained["rejected_samples"]
    assert trained["n_samples"] == 60  # topped up with clean samples
    assert all(e["payload"]["method"] == "threat_intel" for e in intel)
    assert "isolate_network" in executed(mock_executor)
    baseline_sent = agent.models["garrison"].baseline_[:, 2]
    assert baseline_sent.max() < 500_000  # no exfiltration burst learned as normal


def test_training_gives_up_if_everything_is_hostile(policy_path, tmp_path, mock_executor):
    from tems.intel import ThreatIntel

    collector = SyntheticCollector(seed=4, anomaly_rate=1.0, ioc_rate=1.0)
    agent = Agent(collector, PolicyEnforcer.from_yaml(policy_path),
                  AuditLog(tmp_path / "audit.jsonl"), executor=mock_executor,
                  intel=ThreatIntel.from_file(policy_path.parent / "blocklist.txt"))  # fmt: skip
    with pytest.raises(ValueError, match="clean samples"):
        agent.train_baseline(20)


def test_heartbeat_records_progress(policy_path, tmp_path, mock_executor):
    agent = Agent(SyntheticCollector(seed=1), PolicyEnforcer.from_yaml(policy_path),
                  AuditLog(tmp_path / "a.jsonl"), executor=mock_executor,
                  explain_method="zscore", heartbeat_every=10)  # fmt: skip
    agent.train_baseline(50)
    for _ in range(25):
        agent.step()
    beats = [e["payload"] for e in agent.audit.entries() if e["event"] == "heartbeat"]
    assert [b["samples"] for b in beats] == [10, 20]


def test_calibrate_reports_normal_score_range(agent):
    agent.train_baseline(150, phase="emcon")
    result = agent.calibrate("emcon", n_samples=50)
    assert result["n_samples"] == 50
    assert result["p95"] <= result["p99"] <= result["max"] < 1
    assert result["suggested_threshold"] == pytest.approx(
        min(0.95, result["p99"] + 0.01), abs=0.006
    )
    assert agent.models["emcon"].metadata["calibration"] == result
    assert agent.audit.entries()[-1]["event"] == "baseline_calibrated"


def test_constant_feature_does_not_explode_the_explanation(baseline_samples):
    import numpy as np

    from tems.explainer import Explainer, robust_std
    from tems.plugins.builtin import IsolationForestDetector

    assert robust_std(np.array([0.0, 50.0]), np.array([0.0, 0.0])).tolist() == [1.0, 5.0]
    constant = [Sample(s.timestamp, {**s.features, "net_connections": 12.0})
                for s in baseline_samples]  # fmt: skip
    detector = IsolationForestDetector().fit(constant)
    probe = Sample(0.0, {**constant[0].features, "net_connections": 0.0})
    explanation = Explainer(detector, method="zscore").explain(probe)
    conn = next(c for c in explanation.contributions if c.feature == "net_connections")
    assert conn.zscore == pytest.approx(-10.0)  # 12 -> 0 with a floor of 1.2
    assert "1000000000" not in explanation.summary


def test_phase_change_records_baseline_availability(agent):
    agent.train_baseline(50, phase="emcon")
    agent.set_phase("emcon")
    agent.set_phase("transit")
    changes = [e["payload"] for e in agent.audit.entries() if e["event"] == "phase_change"]
    assert changes == [
        {"from": "garrison", "to": "emcon", "has_baseline": True},
        {"from": "emcon", "to": "transit", "has_baseline": False},
    ]
