"""Rendering tests for the rich UI (recorded to a string console)."""

import io

from rich.console import Console
from rich.panel import Panel

from tems.agent import RunStats
from tems.executor import ExecutionResult
from tems.explainer import Contribution, Explanation
from tems.policy_enforcer import Action, Decision, PlannedAction
from tems.ui import RichConsoleUI


def make_ui():
    console = Console(file=io.StringIO(), width=120, record=True)
    return RichConsoleUI(console, live=False), console


def sample_decision():
    explanation = Explanation(
        score=0.71,
        method="zscore",
        contributions=[Contribution("net_bytes_sent", 900_000.0, 50_000.0, 80.0, 80.0)],
        summary="Anomaly score 0.71.",
    )
    decision = Decision(
        phase="emcon",
        score=0.71,
        is_anomaly=True,
        actions=[PlannedAction(Action.ISOLATE_NETWORK, "emcon-isolate", False)],
        recommended_action="isolate_network",
    )
    return decision, explanation


def test_anomaly_panel_has_red_border_and_table():
    ui, console = make_ui()
    decision, explanation = sample_decision()
    panel = ui.render_anomaly(decision, explanation)
    assert isinstance(panel, Panel)
    assert panel.border_style == "red"

    ui.show_anomaly(decision, explanation)
    text = console.export_text()
    for expected in ("ANOMALY DETECTED", "0.71", "emcon", "outbound network traffic",
                     "900,000", "80.0 std above", "isolate_network"):  # fmt: skip
        assert expected in text


def test_markup_in_names_is_escaped():
    ui, console = make_ui()
    decision, explanation = sample_decision()
    explanation = Explanation(
        score=0.7,
        method="zscore",
        contributions=[Contribution("[bold]evil[/bold]", 1.0, 0.0, 3.0, 3.0)],
    )
    ui.show_anomaly(decision, explanation)
    assert "[bold]evil[/bold]" in console.export_text()


def test_dry_run_execution_lists_commands():
    ui, console = make_ui()
    result = ExecutionResult("isolate_network", True, True, "would isolate",
                             tuple(f"iptables cmd{i}" for i in range(8)))  # fmt: skip
    ui.show_execution(result)
    text = console.export_text()
    assert "DRY-RUN" in text and "iptables cmd0" in text and "2 more" in text


def test_failed_execution():
    ui, console = make_ui()
    ui.show_execution(ExecutionResult("kill_process", False, False, "refusing [pid 1]"))
    text = console.export_text()
    assert "FAILED" in text and "refusing [pid 1]" in text


def test_banner_and_summary():
    ui, console = make_ui()
    ui.banner(phase="transit", collector="synthetic", detector="isolation_forest",
              dry_run=False, interactive=True, audit_log="a.jsonl")  # fmt: skip
    ui.summary(RunStats(samples=10, anomalies=2, max_score=0.66), True, "3 entries")
    text = console.export_text()
    assert "EXECUTE" in text and "transit" in text and "interactive" in text
    assert "Samples processed" in text and "intact" in text
