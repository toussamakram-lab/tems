"""Agent pipeline tests in autonomous mode; the executor is always a mock."""

import dataclasses

import pytest

from conftest import executed
from tems.agent import Agent
from tems.logger import AuditLog
from tems.plugins.builtin import SyntheticCollector
from tems.policy_enforcer import Action, PlannedAction, PolicyEnforcer


@pytest.fixture
def make_agent(policy_path, tmp_path, mock_executor):
    def _make(phase="emcon"):
        collector = SyntheticCollector(seed=11)
        agent = Agent(
            collector=collector,
            enforcer=PolicyEnforcer.from_yaml(policy_path),
            audit=AuditLog(tmp_path / "audit.jsonl"),
            explain_method="zscore",
            executor=mock_executor,
        )
        agent.set_phase(phase)
        agent.train_baseline(200)
        collector.anomaly_rate = 1.0  # every sample is an exfiltration burst
        return agent

    return _make


def events(agent):
    return [e["event"] for e in agent.audit.entries()]


def test_pipeline_end_to_end(make_agent, mock_executor):
    agent = make_agent()
    decision = agent.step()

    assert decision.is_anomaly
    assert "isolate_network" in decision.action_names
    # The recommended action, plus the EMCON forensics rule as an evidence companion.
    assert executed(mock_executor) == [decision.recommended_action, "capture_forensics"]
    assert decision.execution is not None and decision.execution.detail == "mocked"
    assert [e.action for e in decision.evidence] == ["capture_forensics"]
    context = mock_executor.execute.call_args_list[1].kwargs["context"]
    assert context.phase == "emcon" and context.anomaly_seq is not None
    assert events(agent) == [
        "phase_change", "baseline_trained", "anomaly", "action_executed", "action_executed",
    ]  # fmt: skip
    assert agent.audit.verify()
    assert agent.stats.anomalies == 1 and agent.stats.dry_run_actions == 2


def test_action_requiring_confirmation_is_skipped(make_agent, mock_executor, monkeypatch):
    agent = make_agent(phase="on_objective")
    real_evaluate = agent.enforcer.evaluate

    def evaluate(explanation):
        # Recommend kill_process from a rule that requires confirmation.
        kill = PlannedAction(Action.KILL_PROCESS, "objective-kill-runaway", True)
        return dataclasses.replace(
            real_evaluate(explanation), actions=[kill], recommended_action="kill_process"
        )

    monkeypatch.setattr(agent.enforcer, "evaluate", evaluate)
    decision = agent.step()

    mock_executor.execute.assert_not_called()
    assert decision.execution is None
    assert events(agent)[-1] == "action_skipped"
    assert agent.stats.skipped == 1


def test_enforcer_dry_run_follows_executor(policy_path, tmp_path, mock_executor):
    mock_executor.dry_run = False
    enforcer = PolicyEnforcer.from_yaml(policy_path)
    Agent(SyntheticCollector(), enforcer, AuditLog(tmp_path / "a.jsonl"), executor=mock_executor)
    assert enforcer.dry_run is False


def test_default_executor_is_dry_run(policy_path, tmp_path):
    agent = Agent(SyntheticCollector(), PolicyEnforcer.from_yaml(policy_path),
                  AuditLog(tmp_path / "a.jsonl"))  # fmt: skip
    assert agent.executor.dry_run is True


def test_step_before_training_fails(policy_path, tmp_path, mock_executor):
    agent = Agent(SyntheticCollector(), PolicyEnforcer.from_yaml(policy_path),
                  AuditLog(tmp_path / "a.jsonl"), executor=mock_executor)  # fmt: skip
    with pytest.raises(RuntimeError):
        agent.step()
