import pytest

from tems.explainer import Contribution, Explanation
from tems.policy_enforcer import Action, PolicyEnforcer, PolicyError


def make_explanation(score, features):
    contribs = [Contribution(f, 1.0, 0.0, 5.0, 1.0) for f in features]
    return Explanation(score=score, method="test", contributions=contribs)


@pytest.fixture
def enforcer(policy_path):
    return PolicyEnforcer.from_yaml(policy_path)


def test_config_loads_all_phases(enforcer):
    assert {"garrison", "transit", "on_objective", "emcon", "exfiltration"} <= set(enforcer.phases)
    assert enforcer.current_phase == "garrison"


def test_below_threshold_is_not_anomaly(enforcer):
    decision = enforcer.evaluate(make_explanation(0.40, ["net_bytes_sent"]))
    assert not decision.is_anomaly
    assert decision.actions == []


def test_same_anomaly_differs_by_phase(enforcer):
    egress = make_explanation(0.62, ["net_bytes_sent"])

    enforcer.set_phase("garrison")
    assert not enforcer.evaluate(egress).is_anomaly

    enforcer.set_phase("emcon")
    decision = enforcer.evaluate(egress)
    assert decision.is_anomaly
    assert Action.ISOLATE_NETWORK.value in decision.action_names


def test_confirmation_flag_is_propagated(enforcer):
    enforcer.set_phase("on_objective")
    decision = enforcer.evaluate(make_explanation(0.80, ["cpu_percent"]))
    kill = [a for a in decision.actions if a.action is Action.KILL_PROCESS]
    assert kill and kill[0].require_confirmation


def test_unknown_phase_rejected(enforcer):
    with pytest.raises(PolicyError):
        enforcer.set_phase("does_not_exist")


@pytest.mark.parametrize(
    ("phase", "score", "features", "expected"),
    [
        # Very high score: containment comes first when the phase allows it.
        ("emcon", 0.85, ["net_bytes_sent"], "isolate_network"),
        ("exfiltration", 0.85, ["net_bytes_sent"], "isolate_network"),
        # Moderate score: alerting the operator comes first, even if isolation triggered.
        ("emcon", 0.62, ["net_bytes_sent"], "alert_operator"),
        # Very high, but garrison never isolates: best triggered action is the alert.
        ("garrison", 0.90, ["net_bytes_sent"], "alert_operator"),
        # High CPU on objective: kill_process is the strongest triggered action.
        ("on_objective", 0.85, ["cpu_percent"], "kill_process"),
        # Below the phase threshold, nothing is triggered.
        ("garrison", 0.40, ["net_bytes_sent"], "log"),
    ],
)
def test_recommend_best_action(enforcer, phase, score, features, expected):
    explanation = make_explanation(score, features)
    assert enforcer.recommend_best_action(score, explanation, phase) == expected


def test_thresholds_are_read_from_the_policy(enforcer):
    assert enforcer.phases["emcon"].high_score_threshold == 0.65
    assert enforcer.phases["garrison"].high_score_threshold == 0.85
    assert not hasattr(PolicyEnforcer, "HIGH_SCORE")


@pytest.mark.parametrize(
    ("phase", "score", "expected"),
    [
        # EMCON escalates at 0.65, far below the old global 0.8.
        ("emcon", 0.64, "alert_operator"),
        ("emcon", 0.65, "isolate_network"),  # boundary is inclusive
        ("emcon", 0.70, "isolate_network"),
        # Transit escalates at 0.70: throttling becomes the recommendation.
        ("transit", 0.71, "throttle_network"),
        # Exfiltration escalates at 0.66 (isolation itself triggers from 0.68).
        ("exfiltration", 0.70, "isolate_network"),
    ],
)
def test_dynamic_high_score_threshold(enforcer, phase, score, expected):
    explanation = make_explanation(score, ["net_bytes_sent"])
    assert enforcer.recommend_best_action(score, explanation, phase) == expected


def test_same_score_different_recommendation_per_phase(enforcer):
    explanation = make_explanation(0.70, ["net_bytes_sent"])
    by_phase = {
        phase: enforcer.recommend_best_action(0.70, explanation, phase)
        for phase in ("emcon", "exfiltration", "garrison")
    }
    assert by_phase == {
        "emcon": "isolate_network",
        "exfiltration": "isolate_network",
        "garrison": "log",  # 0.70 >= garrison's 0.65 anomaly threshold; only logging fires
    }


def test_custom_threshold_changes_recommendation():
    policy = {
        "default_phase": "p",
        "phases": {
            "p": {
                "anomaly_threshold": 0.5,
                "high_score_threshold": 0.9,
                "rules": [
                    {"id": "a", "action": "alert_operator"},
                    {"id": "i", "action": "isolate_network"},
                ],
            }
        },
    }
    enforcer = PolicyEnforcer.from_dict(policy)
    assert enforcer.recommend_best_action(0.85, make_explanation(0.85, [])) == "alert_operator"
    policy["phases"]["p"]["high_score_threshold"] = 0.8
    enforcer = PolicyEnforcer.from_dict(policy)
    assert enforcer.recommend_best_action(0.85, make_explanation(0.85, [])) == "isolate_network"


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ({"anomaly_threshold": 0.6}, r"phases\.p\.high_score_threshold: required field is missing"),
        ({"anomaly_threshold": 0.6, "high_score_threshold": 0.5}, "must be between"),
        ({"anomaly_threshold": 0.6, "high_score_threshold": 1.2}, "less than or equal to 1"),
    ],
)
def test_invalid_high_score_threshold(spec, message):
    with pytest.raises(PolicyError, match=message):
        PolicyEnforcer.from_dict({"default_phase": "p", "phases": {"p": spec}})


def test_threat_intel_decision(enforcer):
    enforcer.set_phase("garrison")
    decision = enforcer.evaluate_threat_intel(Explanation(score=1.0, method="threat_intel"))
    assert decision.is_anomaly and decision.score == 1.0
    assert decision.recommended_action == "isolate_network"
    assert decision.actions[0].rule_id == PolicyEnforcer.THREAT_INTEL_RULE_ID
    assert not decision.requires_confirmation()


def test_recommend_uses_given_phase_without_switching(enforcer):
    enforcer.recommend_best_action(0.85, make_explanation(0.85, ["net_bytes_sent"]), "emcon")
    assert enforcer.current_phase == "garrison"


def test_recommend_rejects_unknown_phase(enforcer):
    with pytest.raises(PolicyError):
        enforcer.recommend_best_action(0.9, make_explanation(0.9, []), "nope")


def test_evaluate_includes_recommendation(enforcer):
    enforcer.set_phase("emcon")
    decision = enforcer.evaluate(make_explanation(0.85, ["net_connections"]))
    assert decision.recommended_action == "isolate_network"


def test_invalid_policy_rejected():
    with pytest.raises(PolicyError):
        PolicyEnforcer.from_dict({"default_phase": "x", "phases": {}})
