"""Strict (Pydantic) policy validation."""

import copy

import pytest
import yaml
from typer.testing import CliRunner

from tems.cli import app
from tems.policy_enforcer import PolicyEnforcer, PolicyError

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


@pytest.fixture
def policy(policy_path):
    with open(policy_path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def rejected(data):
    with pytest.raises(PolicyError) as info:
        PolicyEnforcer.from_dict(data)
    return str(info.value)


def test_shipped_policy_is_valid_and_clean(policy_path):
    enforcer = PolicyEnforcer.from_yaml(policy_path)
    assert enforcer.warnings == []
    assert enforcer.cooldown.enabled and enforcer.cooldown.max_anomalies == 30


def test_typo_in_field_name_is_caught_with_a_suggestion(policy):
    phase = policy["phases"]["emcon"]
    phase["anomaly_thresholds"] = phase.pop("anomaly_threshold")
    message = rejected(policy)
    hint = "phases.emcon.anomaly_thresholds: unknown field (did you mean 'anomaly_threshold'?)"
    assert hint in message
    assert "phases.emcon.anomaly_threshold: required field is missing" in message


def test_all_problems_are_reported_at_once(policy):
    policy["phases"]["emcon"]["rules"][0]["action"] = "nuke_it"
    policy["phases"]["garrison"]["anomaly_threshold"] = "high"
    policy["cooldown"] = {"max_anomalies": 0}
    message = rejected(policy)
    assert "3 problems" in message
    assert "phases.emcon.rules.0.action" in message
    assert "phases.garrison.anomaly_threshold" in message
    assert "cooldown.max_anomalies" in message


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (lambda p: p.update(default_phase="brunch"), "default_phase 'brunch' is not one of"),
        (lambda p: p.update(version=2), "version"),
        (lambda p: p.update(phases={}), "phases"),
        (lambda p: p.update(unexpected=True), "unexpected: unknown field"),
        (lambda p: p["phases"]["emcon"]["rules"].append(dict(p["phases"]["emcon"]["rules"][0])),
         "duplicate rule id(s): emcon-log-all"),
        (lambda p: p["phases"]["emcon"]["rules"][0].update(min_score=1.5), "min_score"),
        (lambda p: p["phases"].update({"bad name!": p["phases"]["emcon"]}), "invalid phase name"),
        (lambda p: p["threat_intel"].update(require_confirmaton=True),
         "did you mean 'require_confirmation'?"),
    ],
)  # fmt: skip
def test_invalid_policies(policy, mutate, expected):
    data = copy.deepcopy(policy)
    mutate(data)
    assert expected in rejected(data)


def test_unknown_feature_is_a_warning_with_suggestion(policy):
    policy["phases"]["emcon"]["rules"][2]["features"] = ["net_byte_sent"]
    enforcer = PolicyEnforcer.from_dict(policy)
    [warning] = enforcer.warnings
    assert "'net_byte_sent'" in warning and "did you mean 'net_bytes_sent'?" in warning


def test_cooldown_settings(policy):
    policy["cooldown"] = {"enabled": False, "max_anomalies": 5, "window_seconds": 10,
                          "duration_seconds": 30}  # fmt: skip
    cooldown = PolicyEnforcer.from_dict(policy).cooldown
    assert (cooldown.enabled, cooldown.max_anomalies, cooldown.window_seconds) == (False, 5, 10)
    policy["cooldown"]["window_seconds"] = 0
    assert "cooldown.window_seconds" in rejected(policy)


def test_cli_validate_config_shows_errors_and_warnings(policy, tmp_path):
    bad = copy.deepcopy(policy)
    bad["phases"]["emcon"]["anomaly_thresholds"] = 0.5
    path = tmp_path / "bad.yaml"
    path.write_text(yaml.safe_dump(bad), encoding="utf-8")
    result = runner.invoke(app, ["validate-config", "--config", str(path)])
    assert result.exit_code == 2
    assert "did you mean 'anomaly_threshold'?" in result.output

    warn = copy.deepcopy(policy)
    warn["phases"]["emcon"]["rules"][2]["features"] = ["net_byte_sent"]
    path.write_text(yaml.safe_dump(warn), encoding="utf-8")
    result = runner.invoke(app, ["validate-config", "--config", str(path)])
    assert result.exit_code == 0
    assert "net_byte_sent" in result.output and "Cooldown" in result.output
