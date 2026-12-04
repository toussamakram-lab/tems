"""Rich terminal UI: live status dashboard, anomaly panels and operator prompts."""

from __future__ import annotations

from typing import TextIO

from rich import box
from rich.console import Console, Group, RenderableType
from rich.live import Live
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Confirm
from rich.table import Table
from rich.text import Text

from tems import __version__
from tems.agent import RunStats
from tems.executor import ExecutionResult
from tems.explainer import MAX_DISPLAY_Z, Explanation
from tems.intel import describe_subject
from tems.policy_enforcer import Decision
from tems.sanitize import clean

#: How many planned commands to show for a dry-run action before summarising.
MAX_COMMANDS_SHOWN = 6


class TemsConfirm(Confirm):
    """``Confirm`` that also accepts yes/no and treats end of input as no answer.

    * ``yes``/``no`` are accepted as well as ``y``/``n``.
    * A leading byte-order mark (added by some shells to piped input) is ignored.
    * End of input raises ``EOFError`` instead of re-prompting forever.
    """

    def process_response(self, value: str) -> bool:
        """Normalise the answer, then let ``Confirm`` validate it."""
        cleaned = value.lstrip("\ufeff").strip().lower()
        cleaned = {"yes": "y", "no": "n"}.get(cleaned, cleaned)
        return super().process_response(cleaned)

    @classmethod
    def get_input(
        cls,
        console: Console,
        prompt: str | Text,
        password: bool,
        stream: TextIO | None = None,
    ) -> str:
        """Read one answer; raise EOFError when the input stream is exhausted."""
        if stream is not None:
            console.print(prompt, end="")
            line = stream.readline()
            if not line:
                raise EOFError
            return line
        return super().get_input(console, prompt, password, stream=None)


def esc(value: object) -> str:
    """Make external text safe for rich markup: no control/bidi characters, no markup."""
    return escape(clean(value, 2000))


def format_deviation(zscore: float) -> str:
    """Deviation multiple for display, capped (constant baseline features can explode)."""
    size = abs(zscore)
    return f">{MAX_DISPLAY_Z:.0f}" if size > MAX_DISPLAY_Z else f"{size:.1f}"


def format_value(value: float) -> str:
    """Compact number formatting for tables."""
    if abs(value) >= 1000:
        return f"{value:,.0f}"
    return f"{value:.1f}"


class RichConsoleUI:
    """Operator interface built on rich (implements ``tems.agent.OperatorInterface``).

    Args:
        console: Console to draw on; a new one by default.
        live: Show a live-updating status panel (only on a real terminal).
        input_stream: Read operator answers from this stream instead of stdin.
    """

    def __init__(
        self,
        console: Console | None = None,
        *,
        live: bool = True,
        input_stream: TextIO | None = None,
    ) -> None:
        """Create the UI; nothing is drawn until a method is called."""
        self.console = console or Console()
        self.live_enabled = live and self.console.is_terminal
        self.input_stream = input_stream
        self.mode = "DRY-RUN"
        self.phase = "?"
        self._live: Live | None = None
        self._stats = RunStats()

    # -- dashboard -----------------------------------------------------------------

    def banner(
        self,
        *,
        phase: str,
        collector: str,
        detector: str,
        dry_run: bool,
        interactive: bool,
        audit_log: str,
        baselines: list[str] | None = None,
        intel: str | None = None,
        evidence: str | None = None,
        behavior: str | None = None,
    ) -> None:
        """Print the start-up banner with the run configuration.

        Args:
            phase: Starting mission phase.
            collector: Collector plugin name.
            detector: Detector plugin name.
            dry_run: Whether actions are only described.
            interactive: Whether the operator is asked before acting.
            audit_log: Audit log path.
            baselines: Phases with a trained or loaded baseline.
            intel: Description of the loaded blocklist, or None if disabled.
            evidence: How forensic evidence is protected (e.g. the Commander key).
            behavior: Description of the behavior rules, or None if disabled.
        """
        self.phase = phase
        self.mode = "DRY-RUN" if dry_run else "EXECUTE"
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold cyan", justify="right")
        grid.add_column()
        grid.add_row("Mission phase", f"[bold]{esc(phase)}[/]")
        grid.add_row("Collector", esc(collector))
        grid.add_row("Detector", esc(detector))
        if baselines is not None:
            grid.add_row("Baselines", esc(", ".join(baselines) or "none"))
        grid.add_row("Threat intel", esc(intel) if intel else "[dim]disabled[/]")
        grid.add_row("Behavior", esc(behavior) if behavior else "[dim]disabled[/]")
        grid.add_row(
            "Evidence",
            esc(evidence) if evidence else "[yellow]plaintext[/] (no Commander key)",
        )
        grid.add_row(
            "Operator", "interactive (asks before acting)" if interactive else "autonomous"
        )
        grid.add_row("Response mode", self._mode_text())
        grid.add_row("Audit log", esc(audit_log))
        self.console.print(
            Panel(
                grid,
                title=f"[bold]TEMS[/] v{__version__}  Tactical Edge Mission-Aware Sentinel",
                border_style="blue",
                box=box.ROUNDED,
            )
        )

    def start(self, stats: RunStats) -> None:
        """Start the live status panel."""
        self._stats = stats
        if self.live_enabled and self._live is None:
            self._live = Live(
                self._render_status(), console=self.console, refresh_per_second=4, transient=True
            )
            self._live.start()

    def update(self, stats: RunStats) -> None:
        """Refresh the live status panel."""
        self._stats = stats
        if self._live is not None:
            self._live.update(self._render_status())

    def stop(self) -> None:
        """Stop the live status panel."""
        if self._live is not None:
            self._live.stop()
            self._live = None

    def summary(self, stats: RunStats, chain_ok: bool, chain_message: str) -> None:
        """Print the end-of-run summary."""
        table = Table(title="Run summary", box=box.SIMPLE_HEAVY, show_header=False)
        table.add_column(style="bold")
        table.add_column(justify="right")
        table.add_row("Samples processed", str(stats.samples))
        table.add_row("Anomalies", f"[red]{stats.anomalies}[/]" if stats.anomalies else "0")
        table.add_row(
            "Threat-intel matches", f"[red]{stats.intel_hits}[/]" if stats.intel_hits else "0"
        )
        table.add_row(
            "Behavior detections",
            f"[red]{stats.behavior_hits}[/]" if stats.behavior_hits else "0",
        )
        table.add_row(
            "Whitelisted items / suppressed anomalies",
            f"{stats.whitelisted} / {stats.suppressed}",
        )
        table.add_row("Highest score", f"{stats.max_score:.2f}" if stats.max_score else "-")
        table.add_row("Authorized / declined", f"{stats.authorized} / {stats.declined}")
        table.add_row(
            "Cooldowns / samples skipped", f"{stats.cooldowns} / {stats.cooldown_suppressed}"
        )
        outcomes = (stats.executed, stats.dry_run_actions, stats.failed, stats.skipped)
        table.add_row("Executed / dry-run / failed / skipped", " / ".join(map(str, outcomes)))
        status = "[green]intact[/]" if chain_ok else "[bold red]BROKEN[/]"
        table.add_row("Audit chain", f"{status} ({esc(chain_message)})")
        self.console.print(table)

    def _mode_badge(self) -> str:
        if self.mode == "EXECUTE":
            return "[bold white on red] EXECUTE [/]"
        return "[bold black on green] DRY-RUN [/]"

    def _mode_text(self) -> str:
        if self.mode == "EXECUTE":
            return f"{self._mode_badge()} real system changes"
        return f"{self._mode_badge()} no system changes"

    def _render_status(self) -> RenderableType:
        s = self._stats
        grid = Table.grid(expand=True)
        for _ in range(8):
            grid.add_column(justify="center")
        state = (
            "[bold black on yellow] COOLDOWN [/]"
            if s.cooldown_until is not None
            else "[bold black on green] WATCHING [/]"
        )
        last = f"{s.last_score:.2f}" if s.last_score is not None else "-"
        grid.add_row(
            f"[dim]phase[/]\n[bold]{esc(self.phase)}[/]",
            f"[dim]samples[/]\n[bold]{s.samples}[/]",
            f"[dim]anomalies[/]\n[bold {'red' if s.anomalies else 'green'}]{s.anomalies}[/]",
            f"[dim]intel hits[/]\n[bold {'red' if s.intel_hits else 'green'}]{s.intel_hits}[/]",
            f"[dim]behavior[/]\n[bold {'red' if s.behavior_hits else 'green'}]{s.behavior_hits}[/]",
            f"[dim]last score[/]\n[bold]{last}[/]",
            f"[dim]mode[/]\n{self._mode_badge()}",
            f"[dim]state[/]\n{state}",
        )
        return Panel(grid, title="monitoring", border_style="blue", box=box.ROUNDED)

    # -- OperatorInterface -----------------------------------------------------------

    def show_anomaly(self, decision: Decision, explanation: Explanation) -> None:
        """Show the anomaly in a red panel with an explanation table."""
        self.console.print(self.render_anomaly(decision, explanation))

    def render_anomaly(self, decision: Decision, explanation: Explanation) -> Panel:
        """Build the anomaly panel (separate from printing, for tests and reuse)."""
        header = Text.assemble(
            ("Score ", "bold"),
            (f"{decision.score:.2f}", "bold red"),
            "   ",
            ("Phase ", "bold"),
            (clean(decision.phase), "bold yellow"),
            "   ",
            ("Explained by ", "dim"),
            (clean(explanation.method), "dim"),
        )

        if explanation.intel_matches:
            factors = self._intel_table(explanation)
            title = "[bold red]THREAT INTEL MATCH[/]"
        elif explanation.behavior_findings:
            factors = self._behavior_table(explanation)
            title = "[bold red]BEHAVIOR DETECTED[/]"
        else:
            factors = self._factor_table(explanation)
            title = "[bold red]ANOMALY DETECTED[/]"

        actions = Table.grid(padding=(0, 2))
        actions.add_column(style="bold", justify="right")
        actions.add_column()
        actions.add_row("Triggered", esc(", ".join(decision.action_names) or "none"))
        confirm = (
            " [dim](rule requires confirmation)[/]" if decision.requires_confirmation() else ""
        )
        actions.add_row(
            "Recommended", f"[bold magenta]{esc(str(decision.recommended_action))}[/]{confirm}"
        )
        if decision.dry_run:
            actions.add_row("", "[dim]dry run: actions are described, not executed[/]")

        parts: list[RenderableType] = [header]
        if explanation.mitre_display:
            parts.append(
                Text.assemble(
                    ("Possible ATT&CK technique ", "bold"),
                    (clean(explanation.mitre_display), "bold magenta"),
                    ("  " + clean(explanation.mitre_name), "dim")
                    if explanation.mitre_name and explanation.mitre_name != explanation.mitre_label
                    else "",
                )
            )
        parts += [factors, actions]
        return Panel(
            Group(*parts),
            title=title,
            border_style="red",
            box=box.HEAVY,
        )

    @staticmethod
    def _factor_table(explanation: Explanation) -> Table:
        factors = Table(box=box.SIMPLE, header_style="bold", expand=True)
        factors.add_column("Factor")
        factors.add_column("Observed", justify="right")
        factors.add_column("Normal", justify="right")
        factors.add_column("Deviation", justify="right")
        for c in explanation.contributions:
            direction = "above" if c.zscore >= 0 else "below"
            factors.add_row(
                esc(c.label),
                format_value(c.value),
                format_value(c.baseline_mean),
                f"[red]{format_deviation(c.zscore)} std {direction}[/]",
            )
        if not explanation.contributions:
            factors.add_row("[dim]no single factor stands out[/]", "", "", "")
        return factors

    @staticmethod
    def _intel_table(explanation: Explanation) -> Table:
        table = Table(box=box.SIMPLE, header_style="bold", expand=True)
        table.add_column("Remote IP", style="bold red")
        table.add_column("Process")
        table.add_column("Blocklist entry")
        table.add_column("Note")
        for m in explanation.intel_matches:
            remote = f"{m.ip}:{m.port}" if m.port else m.ip
            table.add_row(esc(remote), esc(m.process or "?"), esc(m.indicator), esc(m.note))
        return table

    @staticmethod
    def _behavior_table(explanation: Explanation) -> Table:
        colours = {"low": "dim", "medium": "yellow", "high": "red", "critical": "bold red"}
        table = Table(box=box.SIMPLE, header_style="bold", expand=True)
        table.add_column("Severity")
        table.add_column("Detection", style="bold")
        table.add_column("Process")
        table.add_column("Details")
        for f in explanation.behavior_findings:
            who = clean(f.process or ("-" if f.pid is None else "?"), 80)
            if f.pid is not None:
                who += f" ({f.pid})"
            for name in (f.parent, *f.ancestors)[: 1 + 4] if f.parent else ():
                who += f" < {clean(name, 80)}"
            colour = colours.get(f.severity, "red")
            table.add_row(
                f"[{colour}]{esc(f.severity.upper())}[/]",
                esc(clean(f.title, 120)),
                esc(who),
                esc(clean(f.detail or f.cmdline, 200)),
            )
        return table

    def confirm(self, decision: Decision) -> bool | None:
        """Ask the operator to authorize the recommended action."""
        return self._ask(
            f"Do you authorize [bold magenta]{esc(str(decision.recommended_action))}[/]?",
            on_eof="No operator input available; action declined.",
        )

    def offer_whitelist(self, subjects: list[str]) -> bool | None:
        """Ask whether to whitelist ``subjects`` for the rest of the session."""
        names = ", ".join(f"[bold]{esc(describe_subject(s))}[/]" for s in subjects)
        return self._ask(
            f"Add {names} to whitelist for this session?",
            on_eof="No operator input available; nothing whitelisted.",
        )

    def _ask(self, prompt: str, on_eof: str) -> bool | None:
        """Yes/no prompt that pauses the live panel; None if input is unavailable."""
        live = self._live
        if live is not None:
            live.stop()
        try:
            return TemsConfirm.ask(prompt, console=self.console, stream=self.input_stream)
        except EOFError:
            self.console.print(f"\n[yellow]{esc(on_eof)}[/]")
            return None
        finally:
            if live is not None:
                live.start()

    def show_execution(self, result: ExecutionResult) -> None:
        """Report an action's outcome, listing planned commands in dry-run mode."""
        if not result.success:
            self.console.print(f"[bold red]FAILED[/] {result.action}: {esc(result.detail)}")
            return
        if result.dry_run:
            self.console.print(f"[bold yellow]DRY-RUN[/] {result.action}: {esc(result.detail)}")
            for cmd in result.commands[:MAX_COMMANDS_SHOWN]:
                self.console.print(f"    [dim]$ {esc(cmd)}[/]", highlight=False)
            if len(result.commands) > MAX_COMMANDS_SHOWN:
                more = len(result.commands) - MAX_COMMANDS_SHOWN
                self.console.print(f"    [dim]... and {more} more (see the audit log)[/]")
            return
        self.console.print(f"[bold green]EXECUTED[/] {result.action}: {esc(result.detail)}")

    def notify(self, message: str) -> None:
        """Print a short warning-style message."""
        self.console.print(f"[yellow]{esc(message)}[/]")
