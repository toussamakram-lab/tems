"""Command-line interface (Typer + rich).

Commands: ``run``, ``train``, ``sync``, ``dashboard``, ``report``, ``generate-key``, ``restore``,
``verify-log``, ``validate-config``, ``plugins``. Run ``tems --help`` or ``tems COMMAND --help``.
"""

import dataclasses
import ipaddress
import os
import secrets
import signal
import time
from collections.abc import Callable
from enum import Enum
from pathlib import Path
from typing import Annotated, Any

import typer
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from tems import __version__
from tems.agent import Agent
from tems.behavior import BehaviorEngine, BehaviorError
from tems.collector import BaseCollector, CollectorExhausted
from tems.detector import BaseDetector
from tems.executor import ActionExecutor
from tems.intel import ThreatIntel
from tems.logger import (
    KEY_ENV,
    AuditLog,
    AuditLogError,
    AuditLogKeyError,
    generate_key,
    get_logger,
)
from tems.plugins import PluginError, registry
from tems.plugins.builtin import SyntheticCollector
from tems.policy_enforcer import PolicyEnforcer, PolicyError
from tems.safeio import secure_mkdir, write_private
from tems.sanitize import clean
from tems.sync import (
    DEFAULT_C2_URL,
    EX_TEMPFAIL,
    AuditSyncer,
    HttpTransport,
    MockC2Transport,
    SyncError,
)
from tems.ui import RichConsoleUI, esc
from tems.watchdog import Watchdog, is_watchdog_child

DEFAULT_CONFIG = Path("config/policy_rules.yaml")
DEFAULT_BLOCKLIST = Path("config/blocklist.txt")
DEFAULT_BEHAVIOR_RULES = Path("config/behavior_rules.yaml")

app = typer.Typer(
    name="tems",
    help=(
        "[bold]TEMS[/] — Tactical Edge Mission-Aware Sentinel.\n\n"
        "Offline-first anomaly detection with per-phase baselines, local threat intel, "
        "operator-readable explanations, mission-phase-aware response and "
        "store-and-forward audit sync for tactical edge devices under DDIL conditions."
    ),
    epilog=(
        "Examples:\n\n"
        "  [cyan]tems run --synthetic --phase emcon --iterations 40[/]  demo on generated data\n\n"
        "  [cyan]tems train --phase garrison --model-dir models[/]  learn a phase baseline\n\n"
        "  [cyan]tems run --phase emcon --model-dir models -i[/]  monitor, ask before acting\n\n"
        "  [cyan]tems run --pcap capture.pcap --baseline 100[/]  replay a capture with DPI\n\n"
        "  [cyan]tems sync --audit-log tems_audit.jsonl[/]  forward the audit log when online\n\n"
        "  [cyan]tems dashboard --port 8080[/]  web view for the commander\n\n"
        "  [cyan]tems report -o mission_report.html[/]  After-Action Report for the debrief\n\n"
        "  [cyan]tems verify-log tems_audit.jsonl[/]  check the audit trail for tampering"
    ),
    rich_markup_mode="rich",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,  # never print rich tracebacks (or their local variables)
    pretty_exceptions_show_locals=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)

console = Console()
err_console = Console(stderr=True)


class ExplainMethod(str, Enum):
    """Explanation methods offered on the command line."""

    auto = "auto"
    shap = "shap"
    zscore = "zscore"


class LogLevel(str, Enum):
    """Log levels offered on the command line."""

    debug = "DEBUG"
    info = "INFO"
    warning = "WARNING"
    error = "ERROR"


class TransportKind(str, Enum):
    """Sync transports."""

    mock = "mock"
    http = "http"


class LinkMode(str, Enum):
    """Link behaviour for the mock transport."""

    auto = "auto"
    up = "up"
    down = "down"


def _fail(message: str, code: int = 2) -> typer.Exit:
    """Print an error and return the Exit to raise."""
    # Clean line by line: keeps real line breaks, neutralises injected ones.
    safe = "\n".join(escape(clean(line, 2000)) for line in str(message).splitlines())
    err_console.print(f"[bold red]Error:[/] {safe}")
    return typer.Exit(code)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"tems {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-V",
            help="Show the version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = None,
) -> None:
    """TEMS command-line interface."""


# -- shared helpers -----------------------------------------------------------------


def _load_plugins(plugin_dirs: list[Path] | None) -> None:
    """Load entry-point plugins and every ``--plugin-dir``."""
    registry.load_entry_points()
    for directory in plugin_dirs or []:
        try:
            registry.load_directory(directory)
        except PluginError as exc:
            raise _fail(str(exc)) from exc


def _load_policy(config: Path, show_warnings: bool = True) -> PolicyEnforcer:
    try:
        enforcer = PolicyEnforcer.from_yaml(config)
    except PolicyError as exc:
        raise _fail(str(exc)) from exc
    if show_warnings:
        for warning in enforcer.warnings:
            err_console.print(f"[yellow]Policy warning:[/] {esc(warning)}")
    return enforcer


def _check_phases(enforcer: PolicyEnforcer, phases: list[str]) -> None:
    unknown = [p for p in phases if p not in enforcer.phases]
    if unknown:
        raise _fail(f"unknown phase {unknown[0]!r}; defined phases: {', '.join(enforcer.phases)}")


def _validate_hosts(hosts: list[str] | None) -> list[str]:
    out = []
    for host in hosts or []:
        try:
            ipaddress.ip_network(host, strict=False)
        except ValueError as exc:
            raise _fail(f"--allow-host {host!r} is not an IP address or network") from exc
        out.append(host)
    return out


def _make_collector(
    name: str,
    seed: int,
    ioc_rate: float = 0.0,
    pcap: Path | None = None,
    pcap_window: float = 1.0,
    launch_interval: float | None = None,
    autostart_interval: float | None = None,
    watch_paths: list[Path] | None = None,
) -> BaseCollector:
    kwargs: dict[str, object] = {}
    if name == "system":
        if launch_interval is not None:
            kwargs["launch_interval"] = launch_interval
        if autostart_interval is not None:
            # 0 turns persistence telemetry off.
            kwargs["autostart_interval"] = autostart_interval or None
        if watch_paths:
            kwargs["watch_paths"] = [str(p) for p in watch_paths]
    elif name == "synthetic":
        kwargs = {"seed": seed, "ioc_rate": ioc_rate}  # behavior_rate is set after training
    elif name == "pcap":
        if pcap is None:
            raise _fail("the pcap collector needs --pcap FILE")
        kwargs = {"path": pcap, "window": pcap_window}
    try:
        return registry.create_collector(name, **kwargs)
    except (PluginError, ValueError, OSError) as exc:
        raise _fail(str(exc)) from exc


def _collector_name(collector: str, synthetic: bool, pcap: Path | None) -> str:
    if synthetic and pcap is not None:
        raise _fail("use either --synthetic or --pcap, not both")
    if pcap is not None:
        return "pcap"
    return "synthetic" if synthetic else collector


def _train(agent: Agent, baseline: int, wait: float, phase: str | None = None) -> None:
    label = phase or agent.phase
    try:
        with console.status(f"Training {label!r} baseline on {baseline} samples..."):
            agent.train_baseline(baseline, interval=wait, phase=phase)
    except CollectorExhausted as exc:
        raise _fail(f"not enough data for a {baseline}-sample baseline: {exc}") from exc
    except ValueError as exc:  # e.g. too many samples rejected by threat intel
        raise _fail(str(exc)) from exc


def _detector_factory(name: str, collector: BaseCollector) -> Callable[[], BaseDetector]:
    try:
        registry.get_detector_class(name)
    except PluginError as exc:
        raise _fail(str(exc)) from exc

    def factory() -> BaseDetector:
        return registry.create_detector(name, feature_names=collector.feature_names)

    return factory


def _load_intel(
    blocklist: Path | None, stix: list[Path] | None, no_intel: bool
) -> ThreatIntel | None:
    """Load STIX bundles and the blocklist (the default blocklist is optional)."""
    if no_intel:
        return None
    sources: list[ThreatIntel] = []
    for path in stix or []:
        try:
            bundle = ThreatIntel.from_stix(path)
        except (OSError, ValueError) as exc:
            raise _fail(f"cannot load STIX bundle: {exc}") from exc
        if bundle.stix_stats is not None:
            console.print(f"STIX [bold]{esc(path.name)}[/]: {esc(bundle.stix_stats.describe())}")
        sources.append(bundle)
    path = blocklist or DEFAULT_BLOCKLIST
    if blocklist is not None or path.exists():
        try:
            sources.append(ThreatIntel.from_file(path))
        except (OSError, ValueError) as exc:
            raise _fail(f"cannot read blocklist {path}: {exc}") from exc
    return ThreatIntel.merge(*sources)  # STIX first: its indicators carry ATT&CK techniques


def _load_behavior(rules: Path | None, no_behavior: bool) -> BehaviorEngine | None:
    """Load the behavior rules (the default file is optional; checks without it still run)."""
    if no_behavior:
        return None
    path = rules or DEFAULT_BEHAVIOR_RULES
    if rules is None and not path.exists():
        return BehaviorEngine()  # new listeners and beaconing need no rules file
    try:
        return BehaviorEngine.from_file(path)
    except BehaviorError as exc:
        raise _fail(f"cannot load behavior rules {path}:\n{exc}") from exc


def _describe_behavior(engine: BehaviorEngine | None) -> str | None:
    if engine is None:
        return None
    checks = [f"{len(engine)} rules from {engine.source}"]
    if engine.bad_hashes:
        checks.append(f"{len(engine.bad_hashes)} known-bad file hashes")
    if engine.masquerade.enabled and engine.masquerade.expected:
        checks.append("masquerading")
    if engine.persistence.enabled:
        checks.append("persistence")
    if engine.discovery.enabled:
        checks.append("discovery bursts")
    if engine.new_listener.enabled:
        checks.append("new listeners")
    if engine.beaconing.enabled:
        checks.append("beaconing")
    return ", ".join(checks)


def _open_audit(path: Path) -> AuditLog:
    try:
        return AuditLog(path)
    except AuditLogKeyError as exc:
        raise _fail(str(exc)) from exc
    except AuditLogError as exc:
        raise _fail(f"{exc}; run `tems verify-log {path}`") from exc
    except OSError as exc:  # permission denied, read-only disk, unsafe location...
        raise _fail(f"cannot open audit log {path}: {exc.strerror or exc}") from None


class _Terminated(Exception):
    """SIGTERM received (e.g. `systemctl stop`): stop gracefully."""


def _raise_terminated(_signum: int, _frame: object) -> None:
    raise _Terminated


# -- option types shared by commands ------------------------------------------------

PANEL_INPUT = "Input & detection"
PANEL_BASELINE = "Baselines"
PANEL_INTEL = "Threat intel & whitelisting"
PANEL_RESPONSE = "Response"
PANEL_OUTPUT = "Output"

ConfigOption = Annotated[
    Path,
    typer.Option(
        "--config",
        "-c",
        metavar="FILE",
        envvar="TEMS_CONFIG",
        help="Mission-phase policy file.",
        exists=True,
        dir_okay=False,
        readable=True,
    ),
]
CollectorOption = Annotated[
    str,
    typer.Option(
        metavar="NAME", help="Collector plugin to read telemetry from.", rich_help_panel=PANEL_INPUT
    ),
]
SyntheticOption = Annotated[
    bool,
    typer.Option(
        "--synthetic",
        help="Use generated telemetry with injected attacks (same as --collector synthetic).",
        rich_help_panel=PANEL_INPUT,
    ),
]
DetectorOption = Annotated[
    str, typer.Option(metavar="NAME", help="Detector plugin.", rich_help_panel=PANEL_INPUT)
]
PluginDirOption = Annotated[
    list[Path] | None,
    typer.Option(
        "--plugin-dir",
        metavar="DIR",
        help="Directory of plugin .py files to load (repeatable).",
        file_okay=False,
        rich_help_panel=PANEL_INPUT,
    ),
]
BaselineOption = Annotated[
    int,
    typer.Option(min=2, help="Samples per phase baseline.", rich_help_panel=PANEL_BASELINE),
]
IntervalOption = Annotated[
    float,
    typer.Option(
        min=0.0, help="Seconds between samples (real-time collectors).", rich_help_panel=PANEL_INPUT
    ),
]
SeedOption = Annotated[
    int, typer.Option(help="Random seed for the synthetic collector.", rich_help_panel=PANEL_INPUT)
]
ModelDirOption = Annotated[
    Path | None,
    typer.Option(
        metavar="DIR",
        envvar="TEMS_MODEL_DIR",
        file_okay=False,
        help="Directory of per-phase baseline models (<phase>.joblib). "
        "Loaded at start; new baselines are saved here.",
        rich_help_panel=PANEL_BASELINE,
    ),
]
PcapOption = Annotated[
    Path | None,
    typer.Option(
        metavar="FILE",
        exists=True,
        dir_okay=False,
        help="Replay a capture with deep packet inspection (same as --collector pcap). "
        "Features: packet rate, DNS query length, destinations, SYNs.",
        rich_help_panel=PANEL_INPUT,
    ),
]
PcapWindowOption = Annotated[
    float,
    typer.Option(
        min=0.01, metavar="SECONDS", help="PCAP window length.", rich_help_panel=PANEL_INPUT
    ),
]
AuditLogOption = Annotated[
    Path,
    typer.Option(
        envvar="TEMS_AUDIT_LOG",
        metavar="FILE",
        help="Hash-chained audit log file.",
        rich_help_panel=PANEL_OUTPUT,
    ),
]


# -- commands -----------------------------------------------------------------------


@app.command()
def run(
    ctx: typer.Context,
    config: ConfigOption = DEFAULT_CONFIG,
    phase: Annotated[
        str | None,
        typer.Option(
            "--phase",
            "-p",
            metavar="PHASE",
            help="Mission phase to start in (default: policy's default).",
        ),
    ] = None,
    collector: CollectorOption = "system",
    synthetic: SyntheticOption = False,
    pcap: PcapOption = None,
    pcap_window: PcapWindowOption = 1.0,
    detector: DetectorOption = "isolation_forest",
    plugin_dir: PluginDirOption = None,
    iterations: Annotated[
        int,
        typer.Option(
            min=0, help="Samples to monitor; 0 runs until Ctrl-C.", rich_help_panel=PANEL_INPUT
        ),
    ] = 0,
    interval: IntervalOption = 1.0,
    seed: SeedOption = 7,
    anomaly_rate: Annotated[
        float,
        typer.Option(
            min=0.0,
            max=1.0,
            help="Share of synthetic samples with an injected attack.",
            rich_help_panel=PANEL_INPUT,
        ),
    ] = 0.1,
    ioc_rate: Annotated[
        float,
        typer.Option(
            min=0.0,
            max=1.0,
            help="Share of synthetic attacks that contact a blocklisted IP.",
            rich_help_panel=PANEL_INPUT,
        ),
    ] = 0.25,
    explain: Annotated[
        ExplainMethod,
        typer.Option(help="How to explain anomalies.", rich_help_panel=PANEL_INPUT),
    ] = ExplainMethod.auto,
    baseline: BaselineOption = 200,
    model_dir: ModelDirOption = None,
    retrain: Annotated[
        bool,
        typer.Option(
            "--retrain",
            help="Train the starting phase's baseline even if --model-dir has one.",
            rich_help_panel=PANEL_BASELINE,
        ),
    ] = False,
    blocklist: Annotated[
        Path | None,
        typer.Option(
            metavar="FILE",
            envvar="TEMS_BLOCKLIST",
            dir_okay=False,
            help=f"IOC blocklist (IPs/CIDRs). A match bypasses the ML model: score 1.0, "
            f"isolate_network. [default: {DEFAULT_BLOCKLIST} if present]",
            rich_help_panel=PANEL_INTEL,
        ),
    ] = None,
    stix: Annotated[
        list[Path] | None,
        typer.Option(
            "--stix",
            metavar="FILE",
            exists=True,
            dir_okay=False,
            help="STIX 2.1 bundle of indicators (repeatable), used alongside the blocklist. "
            "IP indicators are matched; techniques come from mitre-attack references.",
            rich_help_panel=PANEL_INTEL,
        ),
    ] = None,
    no_intel: Annotated[
        bool,
        typer.Option(
            "--no-intel", help="Disable all threat-intel matching.", rich_help_panel=PANEL_INTEL
        ),
    ] = False,
    behavior_rules: Annotated[
        Path | None,
        typer.Option(
            "--behavior-rules",
            metavar="FILE",
            envvar="TEMS_BEHAVIOR_RULES",
            dir_okay=False,
            help="Behavior rules for process launches (shells spawned by servers, encoded "
            f"PowerShell, credential dumping...). [default: {DEFAULT_BEHAVIOR_RULES} if present]",
            rich_help_panel=PANEL_INTEL,
        ),
    ] = None,
    no_behavior: Annotated[
        bool,
        typer.Option(
            "--no-behavior",
            help="Disable behavior detection (rules, persistence, new listeners, beaconing).",
            rich_help_panel=PANEL_INTEL,
        ),
    ] = False,
    launch_interval: Annotated[
        float,
        typer.Option(
            min=0.01,
            max=5.0,
            help="Seconds between checks for new processes (system collector). Lower "
            "catches shorter-lived processes: 0.05 costs about 0.7% of a core, 0.02 about 4%.",
            rich_help_panel=PANEL_INTEL,
        ),
    ] = 0.05,
    autostart_interval: Annotated[
        float,
        typer.Option(
            min=0.0,
            max=3600.0,
            help="Seconds between scans of autostart locations (Run keys, services, scheduled "
            "tasks, cron, systemd, LaunchAgents, SSH keys...) by the system collector; 0 "
            "turns persistence telemetry off.",
            rich_help_panel=PANEL_INTEL,
        ),
    ] = 10.0,
    watch_path: Annotated[
        list[Path] | None,
        typer.Option(
            "--watch-path",
            metavar="PATH",
            help="Also report new or changed files here, like an autostart location "
            "(repeatable; a directory is watched recursively).",
            rich_help_panel=PANEL_INTEL,
        ),
    ] = None,
    behavior_rate: Annotated[
        float,
        typer.Option(
            min=0.0,
            max=1.0,
            help="Share of synthetic samples with a malicious process launch; also adds a "
            "beaconing implant.",
            rich_help_panel=PANEL_INPUT,
        ),
    ] = 0.0,
    interactive: Annotated[
        bool,
        typer.Option(
            "--interactive",
            "-i",
            help="Ask the operator to authorize each recommended action. After a decline, "
            "offer to whitelist the process/IP for the rest of the session.",
            rich_help_panel=PANEL_RESPONSE,
        ),
    ] = False,
    execute: Annotated[
        bool,
        typer.Option(
            "--execute",
            help="[bold red]Make real system changes[/] (firewall, kill, throttle). "
            "Without it every action is a dry run.",
            rich_help_panel=PANEL_RESPONSE,
        ),
    ] = False,
    allow_host: Annotated[
        list[str] | None,
        typer.Option(
            "--allow-host",
            metavar="IP/CIDR",
            help="Stays reachable during isolation, e.g. a C2 relay (repeatable).",
            rich_help_panel=PANEL_RESPONSE,
        ),
    ] = None,
    interface: Annotated[
        str | None,
        typer.Option(
            metavar="IFACE",
            help="Interface to throttle on Linux (default: auto-detect).",
            rich_help_panel=PANEL_RESPONSE,
        ),
    ] = None,
    throttle_kbit: Annotated[
        int,
        typer.Option(
            min=1, help="Egress limit for throttle_network, kbit/s.", rich_help_panel=PANEL_RESPONSE
        ),
    ] = 256,
    evidence_dir: Annotated[
        Path,
        typer.Option(
            metavar="DIR",
            help="Where snapshot_evidence writes snapshots.",
            rich_help_panel=PANEL_RESPONSE,
        ),
    ] = Path("evidence"),
    audit_log: AuditLogOption = Path("tems_audit.jsonl"),
    dashboard: Annotated[
        bool,
        typer.Option(
            "--dashboard/--no-dashboard", help="Live status panel.", rich_help_panel=PANEL_OUTPUT
        ),
    ] = True,
    log_level: Annotated[
        LogLevel, typer.Option(help="Log verbosity.", rich_help_panel=PANEL_OUTPUT)
    ] = LogLevel.warning,
    watchdog: Annotated[
        bool,
        typer.Option(
            "--watchdog",
            help="Run the agent as a supervised child process and restart it (after 5 s) "
            "if it is killed; restarts are recorded in the audit log.",
            rich_help_panel=PANEL_OUTPUT,
        ),
    ] = False,
) -> None:
    """Monitor, explain and respond to anomalies using per-phase baselines and threat intel."""
    get_logger(level=log_level.value, console=console)
    _enforce_integrity()
    if watchdog and not is_watchdog_child():
        _run_watchdog(ctx, audit_log)
    _load_plugins(plugin_dir)
    enforcer = _load_policy(config)
    if phase is not None:
        _check_phases(enforcer, [phase])

    collector_name = _collector_name(collector, synthetic, pcap)
    source = _make_collector(
        collector_name, seed, ioc_rate, pcap, pcap_window, launch_interval=launch_interval,
        autostart_interval=autostart_interval, watch_paths=watch_path,
    )  # fmt: skip
    factory = _detector_factory(detector, source)
    intel = _load_intel(blocklist, stix, no_intel)
    behavior = _load_behavior(behavior_rules, no_behavior)
    if behavior is not None and intel is not None:
        behavior.bad_hashes = intel.file_hashes  # known-bad files, however they are named
    try:
        executor = ActionExecutor(
            dry_run=not execute,
            allowed_hosts=_validate_hosts(allow_host),
            interface=interface,
            throttle_kbit=throttle_kbit,
            evidence_dir=evidence_dir,
        )
    except ValueError as exc:
        raise _fail(str(exc)) from exc

    ui = RichConsoleUI(console, live=dashboard)
    if execute:
        console.print(
            Panel(
                "[bold]--execute is set.[/] Authorized actions will change this host: "
                "firewall rules, process termination, traffic shaping.\n"
                "Undo network restrictions with [cyan]tems restore --execute[/].",
                title="[bold red]LIVE RESPONSE MODE[/]",
                border_style="red",
            )
        )
        if not executor.has_privileges():
            err_console.print(
                "[yellow]Warning:[/] not running as root/Administrator; network actions will fail."
            )

    agent = Agent(
        collector=source,
        enforcer=enforcer,
        audit=_open_audit(audit_log),
        detector_factory=factory,
        explain_method=explain.value,
        interactive=interactive,
        executor=executor,
        operator=ui,
        intel=intel,
        behavior=behavior,
    )
    if phase:
        agent.set_phase(phase)

    wait = interval if source.realtime else 0.0
    try:
        if model_dir is not None and model_dir.is_dir():
            loaded = agent.load_models(model_dir)
            if loaded:
                console.print(f"Loaded baselines for: [bold]{esc(', '.join(loaded))}[/]")
        if retrain or agent.phase not in agent.models:
            _train(agent, baseline, wait)
            if model_dir is not None:
                agent.save_models(model_dir)
    except (OSError, ValueError) as exc:
        raise _fail(f"baseline models: {exc}") from None

    ui.banner(
        phase=agent.phase,
        collector=collector_name,
        detector=detector,
        dry_run=not execute,
        interactive=interactive,
        audit_log=str(audit_log),
        baselines=sorted(agent.models),
        intel=f"{len(intel)} indicators from {intel.source}" if intel is not None else None,
        behavior=_describe_behavior(behavior),
        evidence=(
            f"encrypted for Commander key {executor.commander_fingerprint}"
            if executor.commander_fingerprint
            else None
        ),
    )
    if isinstance(source, SyntheticCollector):
        source.anomaly_rate = anomaly_rate  # clean baseline, then inject attacks
        source.behavior_rate = behavior_rate

    agent.audit.append(
        "run_started",
        {
            "version": __version__,
            "phase": agent.phase,
            "collector": collector_name,
            "detector": detector,
            "dry_run": not execute,
            "interactive": interactive,
            "baselines": sorted(agent.models),
            "intel_indicators": len(intel) if intel is not None else 0,
            "behavior_rules": len(behavior) if behavior is not None else None,
            "encrypted_log": agent.audit.encrypted,
            "commander_key": executor.commander_fingerprint,
            "cooldown": enforcer.cooldown.model_dump(),
        },
    )
    previous_sigterm = None
    if hasattr(signal, "SIGTERM"):
        try:
            previous_sigterm = signal.signal(signal.SIGTERM, _raise_terminated)
        except ValueError:  # not the main thread (e.g. embedded use)
            previous_sigterm = None
    reason = "completed"
    ui.start(agent.stats)
    try:
        while iterations == 0 or agent.stats.samples < iterations:
            agent.step()
            ui.update(agent.stats)
            if wait:
                time.sleep(wait)
    except CollectorExhausted as exc:
        reason = "input finished"
        console.print(f"[dim]Input finished: {esc(str(exc))}[/]")
    except KeyboardInterrupt:
        reason = "interrupted"
        console.print("[dim]Interrupted by operator.[/]")
    except _Terminated:
        reason = "terminated"
        console.print("[dim]Terminated (SIGTERM).[/]")
    finally:
        if previous_sigterm is not None:
            signal.signal(signal.SIGTERM, previous_sigterm)
        agent.audit.append("run_summary", {"reason": reason, **dataclasses.asdict(agent.stats)})
        ui.stop()
        source.close()

    ok, message = agent.audit.check()
    ui.summary(agent.stats, ok, message)
    if not ok:
        raise typer.Exit(1)


@app.command()
def train(
    phase: Annotated[
        list[str] | None,
        typer.Option(
            "--phase",
            "-p",
            metavar="PHASE",
            help="Phase to train a baseline for (repeatable; default: the policy's default). "
            "Run it while the device shows that phase's normal activity.",
        ),
    ] = None,
    model_dir: Annotated[
        Path,
        typer.Option(
            metavar="DIR",
            envvar="TEMS_MODEL_DIR",
            file_okay=False,
            help="Where to save <phase>.joblib models.",
        ),
    ] = Path("models"),
    config: ConfigOption = DEFAULT_CONFIG,
    collector: CollectorOption = "system",
    synthetic: SyntheticOption = False,
    pcap: PcapOption = None,
    pcap_window: PcapWindowOption = 1.0,
    detector: DetectorOption = "isolation_forest",
    plugin_dir: PluginDirOption = None,
    baseline: BaselineOption = 200,
    interval: IntervalOption = 1.0,
    seed: SeedOption = 7,
    holdout: Annotated[
        int,
        typer.Option(
            min=0,
            help="Fresh normal samples scored after training to measure this device's "
            "normal score range and suggest an anomaly_threshold (0 to skip).",
            rich_help_panel=PANEL_BASELINE,
        ),
    ] = 30,
    audit_log: AuditLogOption = Path("tems_audit.jsonl"),
) -> None:
    """Learn per-phase baselines and save them for [cyan]tems run --model-dir[/].

    With [cyan]--holdout[/], also measure how high *normal* activity scores on this
    device and suggest an anomaly_threshold for the policy.
    """
    _load_plugins(plugin_dir)
    enforcer = _load_policy(config)
    phases = phase or [enforcer.current_phase]
    _check_phases(enforcer, phases)

    source = _make_collector(
        _collector_name(collector, synthetic, pcap), seed, pcap=pcap, pcap_window=pcap_window
    )
    agent = Agent(
        collector=source,
        enforcer=enforcer,
        audit=_open_audit(audit_log),
        detector_factory=_detector_factory(detector, source),
        explain_method="zscore",
    )
    wait = interval if source.realtime else 0.0
    table = Table(title="Baselines", box=box.ROUNDED, header_style="bold")
    table.add_column("Phase", style="bold cyan")
    table.add_column("Samples", justify="right")
    table.add_column("Known destinations", justify="right")
    table.add_column("Normal score p99 / max", justify="right")
    table.add_column("Policy threshold", justify="right")
    table.add_column("Suggested", justify="right")
    table.add_column("Saved to")
    calibration: dict[str, dict[str, float]] = {}
    try:
        for name in phases:
            _train(agent, baseline, wait, phase=name)
            if holdout:
                try:
                    with console.status(f"Scoring {holdout} fresh {name!r} samples..."):
                        calibration[name] = agent.calibrate(name, holdout, interval=wait)
                except CollectorExhausted:
                    err_console.print(f"[yellow]Not enough data left to calibrate {name!r}.[/]")
        paths = {p.stem: p for p in agent.save_models(model_dir)}
    except (OSError, ValueError) as exc:
        raise _fail(f"cannot save models to {model_dir}: {exc}") from None
    finally:
        source.close()
    loose = []
    for name in phases:
        cal = calibration.get(name)
        current = enforcer.phases[name].anomaly_threshold
        if cal:
            spread = f"{cal['p99']:.2f} / {cal['max']:.2f}"
            suggested = f"{cal['suggested_threshold']:.2f}"
            if cal["suggested_threshold"] > current:
                suggested = f"[bold yellow]{suggested}[/]"
                loose.append(name)
        else:
            spread = suggested = "-"
        table.add_row(
            esc(name),
            str(baseline),
            str(len(agent.known_ips[name])),
            spread,
            f"{current:.2f}",
            suggested,
            esc(str(paths.get(name, "-"))),
        )
    console.print(table)
    if loose:
        console.print(
            f"[yellow]Normal activity on this device reaches the anomaly threshold of "
            f"{', '.join(loose)}: expect false positives. Consider raising anomaly_threshold "
            f"(and high_score_threshold) in {esc(str(config))} to the suggested value.[/]"
        )


@app.command()
def sync(
    audit_log: Annotated[
        Path,
        typer.Option(
            envvar="TEMS_AUDIT_LOG",
            metavar="FILE",
            exists=True,
            dir_okay=False,
            help="Audit log to forward.",
        ),
    ] = Path("tems_audit.jsonl"),
    url: Annotated[
        str, typer.Option(envvar="TEMS_C2_URL", metavar="URL", help="C2 audit endpoint.")
    ] = DEFAULT_C2_URL,
    transport: Annotated[
        TransportKind,
        typer.Option(
            help="[bold]mock[/]: simulated C2, no data leaves the device. "
            "[bold]http[/]: real HTTPS POST."
        ),
    ] = TransportKind.mock,
    link: Annotated[
        LinkMode,
        typer.Option(help="Mock transport only: auto (up if the C2 host resolves), up or down."),
    ] = LinkMode.auto,
    batch_size: Annotated[
        int, typer.Option(min=1, help="Entries per request; smaller suits poor links.")
    ] = 100,
    token: Annotated[
        str | None,
        typer.Option(
            envvar="TEMS_SYNC_TOKEN",
            metavar="TOKEN",
            help="Bearer token for the http transport (prefer the env var).",
            show_default=False,
        ),
    ] = None,
    agent_id: Annotated[
        str | None,
        typer.Option(metavar="ID", help="Device identifier sent to the C2 (default: host name)."),
    ] = None,
    state_file: Annotated[
        Path | None,
        typer.Option(
            metavar="FILE",
            dir_okay=False,
            help="Sync progress file (default: <audit log>.sync.json).",
        ),
    ] = None,
    status: Annotated[
        bool, typer.Option("--status", help="Show what is pending without sending.")
    ] = False,
) -> None:
    """Store-and-forward: send unsynced audit entries to the C2 when the link allows.

    Exit codes: [bold]0[/] synced or up to date, [bold]75[/] link down (entries queued,
    retry later), [bold]1[/] audit log broken or data rejected.
    """
    get_logger(level="WARNING", console=console)
    try:
        sender = (
            HttpTransport(url, token=token)
            if transport is TransportKind.http
            else MockC2Transport(url, link=link.value)
        )
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    syncer = AuditSyncer(
        _open_audit(audit_log),
        sender,
        state_path=state_file,
        batch_size=batch_size,
        agent_id=agent_id,
    )

    pending = len(syncer.pending())
    if status:
        console.print(
            f"{esc(str(audit_log))}: [bold]{pending}[/] entries pending for "
            f"{esc(url)} (last acknowledged seq {syncer.last_synced_seq})"
        )
        return

    try:
        result = syncer.sync()
    except OSError as exc:  # e.g. the sync state file cannot be written
        raise _fail(f"sync failed: {exc}", code=1) from None
    except SyncError as exc:
        raise _fail(str(exc), code=1) from exc

    style = {"synced": "green", "up_to_date": "green", "partial": "yellow", "queued": "yellow"}
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold", justify="right")
    grid.add_column()
    grid.add_row("C2", esc(url))
    grid.add_row(
        "Transport", "simulated (no data sent)" if transport is TransportKind.mock else "https"
    )
    grid.add_row("Result", f"[bold {style[result.status]}]{result.status.upper()}[/]")
    grid.add_row("Sent", str(result.sent))
    grid.add_row("Still queued", str(result.pending))
    grid.add_row("Last acknowledged seq", str(result.last_synced_seq))
    grid.add_row("", esc(result.detail))
    console.print(Panel(grid, title="Audit sync", border_style=style[result.status]))
    if result.link_down:
        raise typer.Exit(EX_TEMPFAIL)


@app.command()
def dashboard(
    audit_log: Annotated[
        Path,
        typer.Option(
            envvar="TEMS_AUDIT_LOG", metavar="FILE", dir_okay=False, help="Audit log to display."
        ),
    ] = Path("tems_audit.jsonl"),
    port: Annotated[int, typer.Option(min=1, max=65535, help="TCP port to listen on.")] = 8080,
    host: Annotated[
        str,
        typer.Option(
            metavar="ADDRESS",
            help="Address to bind. The dashboard has no login: keep it on 127.0.0.1 "
            "unless the network is trusted.",
        ),
    ] = "127.0.0.1",
    refresh: Annotated[
        float, typer.Option(min=0.5, metavar="SECONDS", help="Browser refresh interval.")
    ] = 2.0,
    tls_cert: Annotated[
        Path | None,
        typer.Option(metavar="FILE", exists=True, dir_okay=False, help="TLS certificate (PEM)."),
    ] = None,
    tls_key: Annotated[
        Path | None,
        typer.Option(metavar="FILE", exists=True, dir_okay=False, help="TLS private key (PEM)."),
    ] = None,
) -> None:
    """Serve the Commander's Dashboard: live, read-only web view of the audit log.

    Beyond localhost, a login token is required (TEMS_DASHBOARD_TOKEN, or a random
    one printed at start); use --tls-cert/--tls-key so it is never sent in clear.
    """
    import uvicorn

    from tems.dashboard import create_app

    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if (tls_cert is None) != (tls_key is None):
        raise _fail("--tls-cert and --tls-key must be given together")
    tls = tls_cert is not None
    token = os.environ.get("TEMS_DASHBOARD_TOKEN") or (
        None if loopback else secrets.token_urlsafe(32)
    )
    if token is not None and len(token) < 32:
        raise _fail("TEMS_DASHBOARD_TOKEN must be at least 32 characters")
    scheme = "https" if tls else "http"
    if not loopback and not tls:
        err_console.print(
            Panel(
                f"Binding to [bold]{esc(host)}[/] without TLS: the login token and the audit "
                "data travel in clear. Use --tls-cert/--tls-key on any untrusted network.",
                title="[bold yellow]Dashboard exposed without TLS[/]",
                border_style="yellow",
            )
        )
    if token is not None:
        console.print(
            f"[bold]TEMS dashboard[/]: open [cyan]{scheme}://{esc(host)}:{port}/?token=...[/] "
            "with the login token (TEMS_DASHBOARD_TOKEN)."
        )
        if not os.environ.get("TEMS_DASHBOARD_TOKEN"):
            # Generated for this session; shown once so the operator can log in.
            console.print(f"Login URL: {scheme}://{esc(host)}:{port}/?token={token}")
    else:
        console.print(f"[bold]TEMS dashboard[/] on [cyan]{scheme}://{esc(host)}:{port}/[/]")
    console.print(f"Audit log {esc(str(audit_log))} (Ctrl-C to stop)")
    uvicorn.run(
        create_app(
            audit_log,
            refresh,
            allowed_hosts=[] if loopback else [host],
            token=token,
            secure_cookie=tls,
        ),
        ssl_certfile=str(tls_cert) if tls_cert else None,
        ssl_keyfile=str(tls_key) if tls_key else None,
        host=host,
        port=port,
        log_level="warning",
        server_header=False,  # don't advertise the server software
        date_header=False,
        proxy_headers=False,  # never trust X-Forwarded-* from local processes
        limit_concurrency=32,
        timeout_keep_alive=5,
        access_log=False,
    )


@app.command()
def restore(
    execute: Annotated[
        bool, typer.Option("--execute", help="Actually remove the rules (default: show the plan).")
    ] = False,
    interface: Annotated[
        str | None, typer.Option(metavar="IFACE", help="Interface that was throttled (Linux).")
    ] = None,
) -> None:
    """Remove TEMS network isolation and throttling from this host."""
    try:
        executor = ActionExecutor(dry_run=not execute, interface=interface)
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    result = executor.restore_network()
    RichConsoleUI(console, live=False).show_execution(result)
    if result.dry_run and result.success:
        for cmd in result.commands:
            console.print(f"  [dim]$ {esc(cmd)}[/]")
        console.print("Re-run with [cyan]--execute[/] to apply.")
    if not result.success:
        raise typer.Exit(1)


@app.command("verify-log")
def verify_log(
    path: Annotated[
        Path, typer.Argument(help="Audit log to verify.", exists=True, dir_okay=False)
    ] = Path("tems_audit.jsonl"),
    mac_key: Annotated[
        Path | None,
        typer.Option(
            metavar="FILE",
            exists=True,
            dir_okay=False,
            help="Initial forward-secure MAC key (K0, from init-audit-mac): also proves "
            "no entry was forged, even by an attacker who rebuilt the hash chain.",
        ),
    ] = None,
) -> None:
    """Check an audit log for tampering. Exits 1 if it is broken."""
    from tems.fsmac import MacStateError, load_initial_key, verify_macs

    ok, message = _check_log(path)
    if ok and mac_key is not None:
        try:
            k0 = load_initial_key(mac_key)
            ok, mac_message = verify_macs(AuditLog.reader(path, key="").raw_entries(), k0)
        except (MacStateError, AuditLogError) as exc:
            ok, mac_message = False, str(exc)
        message = f"{message}; {mac_message}"
    if ok:
        console.print(f"[bold green]OK[/] {esc(str(path))}: {esc(message)}")
        return
    console.print(f"[bold red]TAMPERED[/] {esc(str(path))}: {esc(message)}")
    raise typer.Exit(1)


@app.command("init-audit-mac")
def init_audit_mac(
    state: Annotated[
        Path,
        typer.Option(
            metavar="FILE",
            dir_okay=False,
            help="Device state file (set TEMS_AUDIT_MAC_STATE to it).",
        ),
    ],
    export_key: Annotated[
        Path,
        typer.Option(
            metavar="FILE", dir_okay=False, help="Auditor copy of K0: move it OFF the device."
        ),
    ],
) -> None:
    """Provision forward-secure MACs for the audit log (one-way key evolution).

    The device keeps only its current key; whoever holds the exported K0 can later
    prove that no entry written before a compromise was forged or deleted.
    """
    from tems.fsmac import MacStateError, provision

    try:
        provision(state, export_key)
    except (MacStateError, OSError) as exc:
        raise _fail(str(exc)) from None
    console.print(f"[bold green]Provisioned[/] forward-secure MAC state {esc(state)}")
    console.print(f"Set [cyan]TEMS_AUDIT_MAC_STATE={esc(state)}[/] for tems run.")
    console.print(
        f"[bold red]Move {esc(export_key)} off this device[/] (auditor/C2 only); "
        "verify with [cyan]tems verify-log --mac-key FILE[/]."
    )


def _check_log(path: Path) -> tuple[bool, str]:
    """Verify the chain on the stored records: works on encrypted logs without the key."""
    try:
        return AuditLog.reader(path, key="").check()
    except AuditLogError as exc:
        return False, str(exc)


@app.command("generate-key")
def generate_key_command(
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            metavar="FILE",
            dir_okay=False,
            help="Write the key to FILE (owner-only permissions). Use with TEMS_AUDIT_KEY_FILE.",
        ),
    ] = None,
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing key file.")] = False,
    show: Annotated[
        bool,
        typer.Option(
            "--print",
            help="Print the key to the terminal (it may end up in scrollback or recordings).",
        ),
    ] = False,
) -> None:
    """Generate a key for encrypting the audit log at rest ([cyan]TEMS_AUDIT_KEY[/]).

    OPSEC: the key is written to [cyan]--output[/] FILE. It is printed only when
    stdout is redirected (e.g. into a secret store) or with [cyan]--print[/].
    """
    if output is None and console.is_terminal and not show:
        raise _fail(
            "refusing to display a secret key on the terminal; use --output FILE "
            "(recommended), redirect stdout, or pass --print"
        )
    key = generate_key()
    if output is None:
        print(key)  # plain stdout: no styling, safe to redirect
        err_console.print(
            f"[dim]Set it before running TEMS:  {KEY_ENV}=<key>  "
            "(PowerShell: $env:TEMS_AUDIT_KEY = '<key>')\n"
            "Store it safely: without it, encrypted entries cannot be read.[/]"
        )
        return
    if (output.exists() or output.is_symlink()) and not force:
        raise _fail(
            f"{output} already exists; use --force to replace it (old entries need the old key)"
        )
    try:
        if not output.parent.exists():
            secure_mkdir(output.parent, "key directory")
        write_private(output, key + "\n", what="audit key")  # atomic, 0600, no symlinks
    except OSError as exc:
        raise _fail(f"cannot write key file {output}: {exc.strerror or exc}") from None
    console.print(f"Wrote a new audit key to [bold]{esc(str(output))}[/] (mode 0600).")
    console.print(f"Use it with: [cyan]TEMS_AUDIT_KEY_FILE={esc(str(output))}[/]")
    if os.name == "nt":
        err_console.print(
            "[yellow]Windows ignores POSIX modes: restrict the file with icacls, e.g.[/] "
            f"icacls {esc(str(output))} /inheritance:r /grant:r %USERNAME%:F"
        )


def _passphrase(prompt: str, confirm: bool, env: str | None = None) -> bytes:
    """Passphrase from ``env`` ($TEMS_COMMANDER_PASSPHRASE by default), else a hidden prompt."""
    from tems.commander import PASSPHRASE_ENV

    value = os.environ.get(env or PASSPHRASE_ENV) or typer.prompt(
        prompt, hide_input=True, confirmation_prompt=confirm
    )
    if not value:
        raise _fail("an empty passphrase is not allowed (use --no-passphrase deliberately)")
    return value.encode("utf-8")


@app.command("generate-keys")
def generate_keys_command(
    out_dir: Annotated[
        Path,
        typer.Option(metavar="DIR", file_okay=False, help="Where to write the key pair."),
    ] = Path("keys"),
    bits: Annotated[int, typer.Option(min=3072, help="RSA key size.")] = 4096,
    no_passphrase: Annotated[
        bool,
        typer.Option(
            "--no-passphrase",
            help="Store the private key unencrypted (not recommended; lab use only).",
        ),
    ] = False,
    force: Annotated[bool, typer.Option("--force", help="Replace an existing key pair.")] = False,
) -> None:
    """Generate the Commander's RSA key pair for [bold]Commander's-eyes-only[/] evidence.

    Deploy [cyan]commander_public.pem[/] to agents ([cyan]TEMS_COMMANDER_PUBKEY[/]); keep
    [cyan]commander_private.pem[/] off the device, with the Commander. The passphrase comes
    from [cyan]TEMS_COMMANDER_PASSPHRASE[/] or a prompt. (Not to be confused with
    [cyan]generate-key[/], the symmetric audit-log key.)
    """
    from tems.commander import CommanderKeyError, generate_keypair

    passphrase = None
    if no_passphrase:
        err_console.print("[yellow]Warning:[/] the private key will be stored UNENCRYPTED.")
    else:
        passphrase = _passphrase("Passphrase for the Commander private key", confirm=True)
    try:
        with console.status(f"Generating RSA-{bits} key pair..."):
            pair = generate_keypair(out_dir, passphrase, bits=bits, overwrite=force)
    except CommanderKeyError as exc:
        raise _fail(str(exc)) from exc
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold", justify="right")
    grid.add_column()
    grid.add_row("Public key", f"{esc(str(pair.public_key))}  [dim](deploy to agents)[/]")
    grid.add_row(
        "Private key",
        f"{esc(str(pair.private_key))}  [bold red](Commander only; never on the device)[/]",
    )
    grid.add_row("Protection", "unencrypted" if no_passphrase else "passphrase (PKCS#8, AES-256)")
    grid.add_row("Fingerprint", pair.fingerprint)
    grid.add_row("Agent setting", f"TEMS_COMMANDER_PUBKEY={esc(str(pair.public_key))}")
    console.print(Panel(grid, title=f"Commander key pair (RSA-{bits})", border_style="blue"))


def _enforce_integrity() -> None:
    """Refuse to run modified TEMS code when ``TEMS_INTEGRITY_PUBKEY`` is set."""
    from tems.integrity import PUBKEY_ENV, verify_from_env

    enforced, problems = verify_from_env()
    if not enforced:
        return
    if problems:
        shown = "\n".join(f"  - {p}" for p in problems[:20])
        more = f"\n  ... and {len(problems) - 20} more" if len(problems) > 20 else ""
        raise _fail(f"TEMS installation failed its integrity check ({PUBKEY_ENV}):\n{shown}{more}")
    console.print("[green]Installation integrity verified[/] (signed manifest).")


@app.command("sign-installation")
def sign_installation_command(
    key: Annotated[
        Path,
        typer.Option(
            "--key",
            "-k",
            metavar="FILE",
            exists=True,
            dir_okay=False,
            help="Ed25519 private key (PEM), e.g. from generate-plugin-keys.",
        ),
    ],
) -> None:
    """Sign this TEMS installation (hash manifest of every file, bytecode included).

    An encrypted key is unlocked with [cyan]TEMS_SIGNING_PASSPHRASE[/] or a prompt.
    """
    from tems.integrity import IntegrityError, package_root, sign_installation

    try:
        manifest = sign_installation(key, passphrase=_signing_key_passphrase(key))
    except (IntegrityError, OSError) as exc:
        raise _fail(str(exc)) from None
    console.print(f"[bold green]Signed[/] {esc(package_root())} -> {esc(manifest)}")
    console.print("Set [cyan]TEMS_INTEGRITY_PUBKEY[/] to the matching public key on the device.")


@app.command("verify-installation")
def verify_installation_command() -> None:
    """Check this TEMS installation against its signed manifest (TEMS_INTEGRITY_PUBKEY)."""
    from tems.integrity import PUBKEY_ENV, verify_from_env

    enforced, problems = verify_from_env()
    if not enforced:
        raise _fail(f"set {PUBKEY_ENV} to the installation signing public key")
    if problems:
        for p in problems:
            console.print(f"[bold red]TAMPERED[/] {esc(p)}")
        raise typer.Exit(1)
    console.print("[bold green]OK[/] installation matches its signed manifest")


def _replay_args(ctx: Any, exclude: set[str]) -> list[str]:
    """Rebuild a command line from the parsed options of ``ctx`` (minus ``exclude``).

    Used by the watchdog to start the agent with exactly the operator's options,
    without depending on ``sys.argv``. Parameters are recognised by what they
    are (``param_type_name == "option"``), not by class: Typer ships its own
    Click classes, and an ``isinstance(click.Option)`` test silently matched
    nothing, restarting the agent with default settings.
    """
    args = [ctx.info_name or "run"]
    for param in ctx.command.params:
        if getattr(param, "param_type_name", "") != "option" or param.name in exclude:
            continue
        value = ctx.params.get(param.name or "")
        if value is None:
            continue
        flag = max(param.opts, key=len)
        if param.is_flag:
            if param.secondary_opts:
                args.append(flag if value else max(param.secondary_opts, key=len))
            elif value:
                args.append(flag)
            continue
        for item in value if param.multiple else [value]:
            args += [flag, str(item.value if isinstance(item, Enum) else item)]
    return args


def _run_watchdog(ctx: Any, audit_log: Path) -> None:
    """Supervise the agent (``tems run`` without ``--watchdog``) and exit with its result."""
    child_args = _replay_args(ctx, {"watchdog"})
    audit = _open_audit(audit_log)
    console.print(
        Panel(
            "Supervising the TEMS agent; it is restarted 5 s after an unexpected exit. "
            "Ctrl-C stops both.",
            title="[bold]WATCHDOG[/]",
            border_style="blue",
        )
    )
    raise typer.Exit(Watchdog(child_args, audit).run())


def _signing_key_passphrase(key: Path) -> bytes | None:
    """The passphrase for an encrypted signing key; None (with a warning) for a plain one."""
    from tems.signing import PASSPHRASE_ENV, PluginSignatureError, signing_key_is_encrypted

    try:
        encrypted = signing_key_is_encrypted(key)
    except PluginSignatureError as exc:
        raise _fail(str(exc)) from None
    if encrypted:
        return _passphrase("Passphrase for the signing key", confirm=False, env=PASSPHRASE_ENV)
    err_console.print(
        f"[yellow]Warning:[/] {esc(key)} is not passphrase-protected. Create an encrypted "
        "key with [cyan]tems generate-plugin-keys[/]."
    )
    return None


@app.command("generate-plugin-keys")
def generate_plugin_keys_command(
    out_dir: Annotated[
        Path,
        typer.Option(metavar="DIR", file_okay=False, help="Where to write the key pair."),
    ] = Path("keys"),
    no_passphrase: Annotated[
        bool,
        typer.Option(
            "--no-passphrase",
            help="Store the private key unencrypted (not recommended; lab use only).",
        ),
    ] = False,
    force: Annotated[bool, typer.Option("--force", help="Replace an existing key pair.")] = False,
) -> None:
    """Generate an Ed25519 key pair for signing plugins and the installation.

    Keep [cyan]plugin_signing_private.pem[/] offline with whoever approves plugins;
    set [cyan]TEMS_PLUGIN_PUBKEY[/] on agents to the printed public key. The private
    key is passphrase-protected; the passphrase comes from
    [cyan]TEMS_SIGNING_PASSPHRASE[/] or a prompt.
    """
    from tems.signing import (
        PASSPHRASE_ENV,
        PRIVATE_KEY_NAME,
        PUBLIC_KEY_NAME,
        PluginSignatureError,
        generate_plugin_keypair,
    )

    if not force and any((out_dir / n).exists() for n in (PRIVATE_KEY_NAME, PUBLIC_KEY_NAME)):
        raise _fail(f"keys already exist in {out_dir}; use --force to replace")  # before prompting
    passphrase = None
    if no_passphrase:
        err_console.print("[yellow]Warning:[/] the private key will be stored UNENCRYPTED.")
    else:
        passphrase = _passphrase("Passphrase for the signing key", confirm=True, env=PASSPHRASE_ENV)
    try:
        pair = generate_plugin_keypair(out_dir, passphrase, overwrite=force)
    except (PluginSignatureError, OSError) as exc:
        raise _fail(str(exc)) from None
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold", justify="right")
    grid.add_column()
    grid.add_row("Private key", f"{esc(pair.private_key)}  [bold red](offline; never on agents)[/]")
    grid.add_row("Public key", esc(pair.public_key))
    grid.add_row("Protection", "unencrypted" if no_passphrase else "passphrase (PKCS#8, AES-256)")
    grid.add_row("Agent setting", f"TEMS_PLUGIN_PUBKEY={pair.public_key_string}")
    console.print(Panel(grid, title="Plugin signing key pair (Ed25519)", border_style="blue"))


@app.command("sign-plugin")
def sign_plugin_command(
    plugin: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, help="Plugin file (*.py) to sign.")
    ],
    key: Annotated[
        Path,
        typer.Option(
            "--key",
            "-k",
            metavar="FILE",
            exists=True,
            dir_okay=False,
            help="Ed25519 private key (PEM) from generate-plugin-keys.",
        ),
    ],
) -> None:
    """Sign a plugin file, writing [cyan]<plugin>.sig[/] next to it.

    An encrypted key is unlocked with [cyan]TEMS_SIGNING_PASSPHRASE[/] or a prompt.
    """
    from tems.signing import PluginSignatureError, sign_plugin

    if plugin.suffix != ".py":
        raise _fail(f"{plugin} is not a .py plugin")
    passphrase = _signing_key_passphrase(key)
    try:
        sig = sign_plugin(plugin, key, passphrase)
    except (PluginSignatureError, OSError) as exc:
        raise _fail(str(exc)) from None
    console.print(f"[bold green]Signed[/] {esc(plugin)} -> {esc(sig)}")


@app.command("decrypt-evidence")
def decrypt_evidence_command(
    evidence: Annotated[
        Path,
        typer.Argument(exists=True, dir_okay=False, help="Encrypted evidence (*.zip.enc)."),
    ],
    key: Annotated[
        Path,
        typer.Option(
            "--key",
            "-k",
            metavar="FILE",
            exists=True,
            dir_okay=False,
            help="Commander private key (PEM).",
        ),
    ] = Path("keys/commander_private.pem"),
    key_file: Annotated[
        Path | None,
        typer.Option(
            metavar="FILE",
            exists=True,
            dir_okay=False,
            help="Wrapped AES key (default: the matching *.key.enc next to the evidence).",
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", metavar="FILE", dir_okay=False, help="Decrypted file."),
    ] = None,
    force: Annotated[bool, typer.Option("--force", help="Overwrite the output file.")] = False,
) -> None:
    """Decrypt Commander's-eyes-only evidence with the Commander private key."""
    from tems.commander import (
        CommanderKeyError,
        EvidenceDecryptionError,
        decrypt_evidence,
        load_private_key,
        private_key_is_encrypted,
    )

    target = output or evidence.with_name(evidence.name.removesuffix(".enc"))
    if target.exists() and not force:
        raise _fail(f"{target} exists; use --force or --output")
    passphrase = (
        _passphrase("Passphrase for the Commander private key", confirm=False)
        if private_key_is_encrypted(key)
        else None
    )
    try:
        private_key = load_private_key(key, passphrase)
        digest = decrypt_evidence(evidence, private_key, target, key_file)
    except CommanderKeyError as exc:
        raise _fail(str(exc)) from exc
    except EvidenceDecryptionError as exc:
        raise _fail(str(exc), code=1) from exc
    console.print(f"[bold green]Decrypted[/] {esc(str(evidence))} -> {esc(str(target))}")
    console.print(f"SHA-256 {digest}")
    console.print(
        "[dim]Compare with plaintext_sha256 of the matching action_executed entry in the "
        "audit log to confirm this is the evidence recorded for the incident.[/]"
    )


@app.command()
def report(
    audit_log: Annotated[
        Path,
        typer.Option(
            envvar="TEMS_AUDIT_LOG",
            metavar="FILE",
            exists=True,
            dir_okay=False,
            help="Audit log to summarise (decrypted with TEMS_AUDIT_KEY if encrypted).",
        ),
    ] = Path("tems_audit.jsonl"),
    output: Annotated[
        Path,
        typer.Option("--output", "-o", metavar="FILE", dir_okay=False, help="HTML file to write."),
    ] = Path("mission_report.html"),
    title: Annotated[
        str, typer.Option(metavar="TEXT", help="Report title.")
    ] = "TEMS After-Action Report",
) -> None:
    """Write a standalone HTML After-Action Report for the commander."""
    from tems.report import build_report, render_report

    try:
        mission = build_report(AuditLog.reader(audit_log), title)
    except AuditLogError as exc:
        raise _fail(str(exc)) from exc
    try:
        if not output.parent.exists():
            secure_mkdir(output.parent, "report directory")
        # The report holds sensitive mission data: private, atomic, no symlinks.
        write_private(output, render_report(mission), what="report")
    except OSError as exc:
        raise _fail(f"cannot write report {output}: {exc.strerror or exc}") from None

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold", justify="right")
    grid.add_column()
    grid.add_row("Report", esc(str(output)))
    chain = "[green]intact[/]" if mission.chain_ok else "[bold red]BROKEN[/]"
    grid.add_row("Audit chain", f"{chain} ({esc(mission.chain_message)})")
    samples = f"{mission.samples:,}" + ("" if mission.samples_exact else " (at least)")
    grid.add_row("Samples / anomalies", f"{samples} / {mission.anomalies}")
    grid.add_row("Threat-intel hits", str(mission.intel_hits))
    grid.add_row("Authorized / declined", f"{mission.authorized} / {mission.declined}")
    grid.add_row("Evidence items", str(len(mission.evidence)))
    console.print(Panel(grid, title="After-Action Report", border_style="blue"))
    if not mission.chain_ok:
        raise typer.Exit(1)


@app.command("check-behavior-rules")
def check_behavior_rules(
    rules: Annotated[
        Path,
        typer.Argument(metavar="FILE", dir_okay=False, help="Behavior rules file."),
    ] = DEFAULT_BEHAVIOR_RULES,
) -> None:
    """Validate a behavior rules file and list its rules."""
    try:
        engine = BehaviorEngine.from_file(rules)
    except BehaviorError as exc:
        raise _fail(str(exc)) from exc
    table = Table(title=f"Behavior rules {rules}", box=box.ROUNDED, header_style="bold")
    table.add_column("Rule", style="bold cyan")
    table.add_column("Severity")
    table.add_column("ATT&CK")
    table.add_column("Title")
    for rule in engine.rules:
        table.add_row(esc(rule.id), rule.severity.value, esc(rule.mitre_id or "-"), esc(rule.title))
    console.print(table)
    nl, bc, mq = engine.new_listener, engine.beaconing, engine.masquerade
    if mq.enabled and mq.expected:
        console.print(
            f"Masquerading: on, {mq.severity.value} "
            f"({len(mq.expected)} system process names with expected locations)."
        )
    else:
        console.print("Masquerading: [yellow]off[/].")
    console.print(
        f"New listeners: {'on, ' + nl.severity.value if nl.enabled else '[yellow]off[/]'}.  "
        f"Beaconing: "
        + (
            f"on, {bc.severity.value} ({bc.min_connections} connections, jitter <= "
            f"{bc.max_jitter:.0%}, period {bc.min_period_seconds:g}-{bc.max_period_seconds:g}s)."
            if bc.enabled
            else "[yellow]off[/]."
        )
    )
    ps, db = engine.persistence, engine.discovery
    overrides = ", ".join(f"{k} {v.value}" for k, v in ps.category_severity.items())
    console.print(
        "Persistence: "
        + (
            f"on, {ps.severity.value}" + (f" ({esc(overrides)})" if overrides else "")
            + (f", {len(ps.ignore)} ignored location(s)" if ps.ignore else "") + "."
            if ps.enabled
            else "[yellow]off[/]."
        )
        + "  Discovery bursts: "
        + (
            f"on, {db.severity.value} ({db.min_distinct} of {len(db.names)} commands within "
            f"{db.window_seconds:g}s)."
            if db.enabled
            else "[yellow]off[/]."
        )
    )  # fmt: skip
    console.print("[bold green]Behavior rules are valid.[/]")


@app.command("list-autostarts")
def list_autostarts(
    watch_path: Annotated[
        list[Path] | None,
        typer.Option("--watch-path", metavar="PATH", help="Extra path to include (repeatable)."),
    ] = None,
) -> None:
    """Show the autostart locations TEMS watches on this host, and what it can read."""
    from tems.autostart import CATEGORIES, AutostartWatcher, custom_locations, default_locations

    watcher = AutostartWatcher(default_locations() + custom_locations(watch_path or []))
    table = Table(title="Autostart locations", box=box.ROUNDED, header_style="bold")
    table.add_column("Category", style="bold cyan")
    table.add_column("ATT&CK")
    table.add_column("Location", overflow="fold")
    table.add_column("Entries", justify="right", no_wrap=True)
    unreadable = 0
    for location, count in watcher.status():
        category = CATEGORIES.get(location.category, CATEGORIES["custom"])
        if count is None:
            unreadable += 1
        table.add_row(
            esc(location.category),
            esc(category.mitre_id or "-"),
            esc(location.path),
            "[yellow]not readable[/]" if count is None else str(count),
        )
    console.print(table)
    if unreadable:
        console.print(
            f"[yellow]{unreadable} location(s) not readable by this account[/]: run TEMS with "
            "administrator/root rights to watch them."
        )


@app.command("validate-config")
def validate_config(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Validate a policy file and show its mission phases and thresholds."""
    enforcer = _load_policy(config, show_warnings=False)
    table = Table(title=f"Policy {config}", box=box.ROUNDED, header_style="bold")
    table.add_column("Phase", style="bold cyan")
    table.add_column("Anomaly at", justify="right")
    table.add_column("High at", justify="right")
    table.add_column("Rules", justify="right")
    table.add_column("Actions")
    for name, phase in enforcer.phases.items():
        default = " [dim](default)[/]" if name == enforcer.current_phase else ""
        actions = sorted({r.action.value for r in phase.rules})
        table.add_row(
            f"{esc(name)}{default}",
            f"{phase.anomaly_threshold:.2f}",
            f"{phase.high_score_threshold:.2f}",
            str(len(phase.rules)),
            esc(", ".join(actions)),
        )
    console.print(table)
    confirm = (
        "requires confirmation" if enforcer.threat_intel_requires_confirmation else "automatic"
    )
    console.print(f"Threat-intel matches: isolate_network ({confirm}).")
    cd = enforcer.cooldown
    if cd.enabled:
        console.print(
            f"Cooldown: more than {cd.max_anomalies} anomalies within {cd.window_seconds:g}s "
            f"pauses ML detection for {cd.duration_seconds:g}s (threat intel stays active)."
        )
    else:
        console.print("Cooldown: [yellow]disabled[/].")
    bp = enforcer.behavior
    mapping = ", ".join(f"{k} -> {v.value}" for k, v in bp.actions.items())
    confirm_b = "containment needs confirmation" if bp.require_confirmation else "automatic"
    console.print(f"Behavior findings: {esc(mapping)} ({confirm_b}).")
    for warning in enforcer.warnings:
        console.print(f"[yellow]Warning:[/] {esc(warning)}")
    console.print("[bold green]Policy is valid.[/]")


@app.command()
def plugins(
    plugin_dir: Annotated[
        list[Path] | None,
        typer.Option(
            "--plugin-dir", help="Also load plugins from this directory.", file_okay=False
        ),
    ] = None,
) -> None:
    """List available collector and detector plugins."""
    _load_plugins(plugin_dir)
    table = Table(box=box.ROUNDED, header_style="bold")
    table.add_column("Type", style="bold")
    table.add_column("Name", style="cyan")
    table.add_column("Class")
    table.add_column("Description")
    entries: list[tuple[str, str, type]] = [
        ("collector", n, registry.get_collector_class(n)) for n in registry.collector_names()
    ]
    entries += [("detector", n, registry.get_detector_class(n)) for n in registry.detector_names()]
    for kind, name, cls in entries:
        doc = (cls.__doc__ or "").strip().splitlines()
        table.add_row(kind, name, f"{cls.__module__}.{cls.__name__}", esc(doc[0] if doc else ""))
    console.print(table)
