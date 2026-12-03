"""Interactive operator authorization. The rich prompt and the executor are mocked."""

import io
from unittest.mock import patch

import pytest
from rich.console import Console

from conftest import executed
from tems.agent import Agent
from tems.logger import AuditLog
from tems.plugins.builtin import SyntheticCollector
from tems.policy_enforcer import PolicyEnforcer
from tems.ui import RichConsoleUI, TemsConfirm

CONFIRM = "tems.ui.TemsConfirm.ask"


@pytest.fixture
def make_agent(policy_path, tmp_path, mock_executor):
    """Interactive agent in EMCON whose next sample is always an exfiltration burst."""

    def _make(input_stream=None):
        collector = SyntheticCollector(seed=11)
        ui = RichConsoleUI(Console(file=io.StringIO(), width=120), live=False,
                           input_stream=input_stream)  # fmt: skip
        agent = Agent(
            collector=collector,
            enforcer=PolicyEnforcer.from_yaml(policy_path),
            audit=AuditLog(tmp_path / "audit.jsonl"),
            explain_method="zscore",
            interactive=True,
            executor=mock_executor,
            operator=ui,
        )
        agent.set_phase("emcon")
        agent.train_baseline(200)
        collector.anomaly_rate = 1.0
        return agent

    return _make


def entries(agent, event):
    return [e for e in agent.audit.entries() if e["event"] == event]


def test_operator_authorizes(make_agent, mock_executor):
    agent = make_agent()
    with patch(CONFIRM, return_value=True) as ask:
        decision = agent.step()

    ask.assert_called_once()
    assert decision.operator_response == "authorized"
    assert executed(mock_executor) == [decision.recommended_action, "capture_forensics"]

    [op] = entries(agent, "operator_decision")
    [anomaly] = entries(agent, "anomaly")
    runs = entries(agent, "action_executed")
    assert op["payload"]["authorized"] is True
    assert op["payload"]["answer"] == "y"
    assert {r["payload"]["anomaly_seq"] for r in runs} == {op["payload"]["anomaly_seq"]}
    assert op["payload"]["anomaly_seq"] == anomaly["seq"]
    assert agent.audit.verify()


def test_operator_declines(make_agent, mock_executor):
    agent = make_agent()
    with patch(CONFIRM, return_value=False):
        decision = agent.step()

    assert decision.operator_response == "declined"
    assert decision.execution is None
    # Containment declined, but evidence is still preserved.
    assert executed(mock_executor) == ["capture_forensics"]
    [op] = entries(agent, "operator_decision")
    assert op["payload"]["authorized"] is False and op["payload"]["answer"] == "n"
    assert [e["payload"]["action"] for e in entries(agent, "action_executed")] == [
        "capture_forensics"
    ]


def test_closed_stdin_fails_safe_to_declined(make_agent, mock_executor):
    agent = make_agent()
    with patch(CONFIRM, side_effect=EOFError):
        decision = agent.step()
    assert decision.operator_response == "declined"
    assert executed(mock_executor) == ["capture_forensics"]
    [op] = entries(agent, "operator_decision")
    assert op["payload"]["answer"] is None


def test_prompt_asks_about_recommended_action(make_agent):
    agent = make_agent()
    with patch(CONFIRM, return_value=False) as ask:
        decision = agent.step()
    prompt = ask.call_args_list[0].args[0]  # first prompt: authorization
    assert decision.recommended_action in prompt


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        ("y\n", "authorized"),
        ("YES\n", "authorized"),
        ("\ufeffy\n", "authorized"),  # byte-order mark from piped shells
        ("maybe\n\nno\n", "declined"),  # invalid answers re-prompt
        ("", "declined"),  # end of input
    ],
)
def test_real_prompt_parsing(make_agent, typed, expected):
    agent = make_agent(input_stream=io.StringIO(typed))
    assert agent.step().operator_response == expected


def test_decline_then_whitelist_suppresses_repeats(make_agent, mock_executor):
    agent = make_agent()
    # Decline the action, accept the whitelist offer.
    with patch(CONFIRM, side_effect=[False, True]) as ask:
        first = agent.step()
    assert first.operator_response == "declined"
    offer_prompt = ask.call_args_list[1].args[0]
    assert "whitelist for this session" in offer_prompt and "svc-update" in offer_prompt

    [offer] = entries(agent, "whitelist_decision")
    assert offer["payload"]["accepted"] is True and offer["payload"]["answer"] == "y"
    assert "process:svc-update" in offer["payload"]["added"]
    assert "ip:203.0.113.7" in agent.whitelist

    # The same attack again: suppressed without asking anybody.
    with patch(CONFIRM, side_effect=AssertionError("must not prompt")):
        second = agent.step()
    assert second.suppressed
    [suppressed] = entries(agent, "anomaly_suppressed")
    assert set(suppressed["payload"]["subjects"]) <= agent.whitelist.items
    assert agent.stats.suppressed == 1 and agent.stats.anomalies == 1
    assert agent.audit.verify()
    assert executed(mock_executor) == ["capture_forensics"]  # the suppressed repeat ran nothing


def test_declining_the_whitelist_keeps_alerting(make_agent):
    agent = make_agent()
    with patch(CONFIRM, side_effect=[False, False]):
        agent.step()
    assert len(agent.whitelist) == 0
    [offer] = entries(agent, "whitelist_decision")
    assert offer["payload"]["accepted"] is False and offer["payload"]["added"] == []

    with patch(CONFIRM, return_value=False) as ask:
        assert not agent.step().suppressed
    assert ask.call_count == 2


def test_authorizing_does_not_offer_whitelist(make_agent):
    agent = make_agent()
    with patch(CONFIRM, return_value=True) as ask:
        agent.step()
    assert ask.call_count == 1
    assert entries(agent, "whitelist_decision") == []


def test_no_whitelist_offer_without_input(make_agent):
    agent = make_agent(input_stream=io.StringIO("n\n"))  # input ends after the first answer
    agent.step()
    [offer] = entries(agent, "whitelist_decision")
    assert offer["payload"]["answer"] is None and not offer["payload"]["accepted"]


def test_confirm_normalises_answers():
    confirm = TemsConfirm("ok?")
    assert confirm.process_response(" Yes ") is True
    assert confirm.process_response("\ufeffn") is False
