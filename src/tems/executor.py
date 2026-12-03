"""Response executors: carry out policy actions on the host.

:class:`ActionExecutor` is **dry-run by default**. In dry-run mode it works out
exactly what it would do (the commands, the target process) and reports it,
without changing anything. Real changes need ``dry_run=False``, which the CLI
sets only when ``--execute`` is passed.

Implemented actions:

``isolate_network``
    Linux: ``iptables``/``ip6tables`` chains that drop all traffic except
    loopback and allow-listed hosts. Windows: ``netsh advfirewall`` block rules.
    macOS: ``pf`` rules in the ``com.apple/tems.isolate`` anchor (evaluated by
    the stock ``/etc/pf.conf``), then the state table is flushed so existing
    connections are cut too.
``throttle_network``
    Linux: ``tc`` token-bucket filter on the egress interface.
    Windows: a ``NetQosPolicy`` throttle. macOS: a ``dnctl`` dummynet pipe fed
    by a ``pf`` rule in the ``com.apple/tems.throttle`` anchor.
``kill_process``
    Terminates (then kills) the given or busiest non-protected process via psutil.
``snapshot_evidence``
    Writes a JSON snapshot of processes and connections and reports its SHA-256.
``capture_forensics``
    Builds an incident bundle ``evidence/<timestamp>_<anomaly_seq>/`` (process
    tree, connections, manifest with system info and the anomaly), zips it and
    reports the zip's SHA-256. Rate-limited by ``forensics_cooldown``.
    With a Commander public key (``TEMS_COMMANDER_PUBKEY``), only
    ``<name>.zip.enc`` + ``<name>.key.enc`` are written (RSA-OAEP + AES-256-GCM,
    see :mod:`tems.commander`); no plaintext evidence ever touches the disk.
``log`` / ``alert_operator``
    No host change; recorded in the audit log and shown to the operator.

:meth:`ActionExecutor.restore_network` undoes isolation and throttling.

All commands are run as argument lists (never through a shell), so no value
can be interpreted as shell syntax.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import platform as platform_info
import re
import shlex
import shutil
import socket
import subprocess  # nosec B404 - fixed argument lists only, never a shell
import sys
import tempfile
import time
import zipfile
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field
from io import BytesIO
from pathlib import Path
from typing import IO, Any

import psutil

from tems import __version__
from tems.commander import encrypt_for_commander, fingerprint, load_public_key_from_env
from tems.policy_enforcer import Action
from tems.safeio import open_private, secure_mkdir, unique_path
from tems.sanitize import clean

log = logging.getLogger(__name__)

CHAIN_IN = "TEMS_ISOLATE_IN"
CHAIN_OUT = "TEMS_ISOLATE_OUT"
WINDOWS_RULE_IN = "TEMS_ISOLATE_IN"
WINDOWS_RULE_OUT = "TEMS_ISOLATE_OUT"
WINDOWS_QOS_POLICY = "TEMS_THROTTLE"
COMMAND_TIMEOUT_SECONDS = 30
#: pf anchors for macOS. The stock /etc/pf.conf evaluates ``anchor "com.apple/*"``
#: and ``dummynet-anchor "com.apple/*"``, so rules here apply without editing it.
MACOS_ISOLATE_ANCHOR = "com.apple/tems.isolate"
MACOS_THROTTLE_ANCHOR = "com.apple/tems.throttle"
#: dummynet pipe number used for throttling on macOS.
MACOS_DUMMYNET_PIPE = 47305
#: Shown in dry-run plans where the real, private rules file path will go.
PF_RULES_PLACEHOLDER = "<pf rules file>"

#: Process names (lower-case) that kill_process never targets.
PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        # Linux
        "systemd", "init", "kthreadd", "sshd", "systemd-journald", "systemd-logind",
        "systemd-networkd", "systemd-resolved", "dbus-daemon", "networkmanager",
        "udevd", "systemd-udevd", "containerd", "dockerd",
        # Windows
        "system", "system idle process", "registry", "smss.exe", "csrss.exe",
        "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
        "fontdrvhost.exe", "dwm.exe", "memcompression", "secure system",
        # macOS
        "launchd", "kernel_task", "windowserver", "loginwindow", "configd",
        "mdnsresponder", "opendirectoryd", "securityd", "syslogd", "logd", "notifyd",
    }
)  # fmt: skip
_KERNEL_THREAD_PREFIXES = ("kworker", "ksoftirqd", "migration", "rcu_", "kswapd", "watchdog")
_INTERFACE_NAME = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")

CommandRunner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


@dataclass(frozen=True)
class ActionContext:
    """What an action is responding to; recorded by evidence actions.

    Attributes:
        anomaly_seq: ``seq`` of the anomaly's audit entry (None for manual runs).
        phase: Mission phase at the time.
        score: Anomaly score.
        method: How the score was explained (``zscore``, ``shap``, ``threat_intel``).
        summary: Operator-readable explanation.
        mitre_id: Possible ATT&CK technique ID.
        mitre_name: Its name.
        recommended_action: The action TEMS recommended.
        contributions: Top contributing features, as dicts.
        intel_matches: Blocklist matches, as dicts.
        behavior_findings: Behavior findings, as dicts.
        subjects: Processes / IPs the anomaly is about.
        target_pid: Process ``kill_process`` should terminate (None: the busiest).
        target_create_time: Its start time; the kill is refused if the PID now
            belongs to a different process (PID reuse).
        target_required: Kill only ``target_pid`` (with its start time); never
            fall back to the busiest process. Set for behavior findings.
    """

    anomaly_seq: int | None = None
    phase: str | None = None
    score: float | None = None
    method: str | None = None
    summary: str = ""
    mitre_id: str | None = None
    mitre_name: str | None = None
    recommended_action: str | None = None
    contributions: tuple[dict[str, Any], ...] = ()
    intel_matches: tuple[dict[str, Any], ...] = ()
    behavior_findings: tuple[dict[str, Any], ...] = ()
    subjects: tuple[str, ...] = ()
    target_pid: int | None = None
    target_create_time: float | None = None
    target_required: bool = False


#: Where system tools are looked up on POSIX, regardless of the caller's PATH.
TRUSTED_PATH_POSIX = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
#: The only programs the executor may start on Windows, relative to %SystemRoot%.
_WINDOWS_TOOLS = {
    "netsh": r"System32\netsh.exe",
    "powershell": r"System32\WindowsPowerShell\v1.0\powershell.exe",
}


def resolve_tool(name: str) -> str | None:
    """Absolute path of a system tool, from trusted locations only.

    A poisoned ``PATH`` (or a ``netsh.exe`` dropped in the working directory)
    must not be able to substitute the binary TEMS runs as root/Administrator.
    """
    if os.path.isabs(name):
        return name if os.path.isfile(name) else None
    if os.name == "nt":
        relative = _WINDOWS_TOOLS.get(name.lower().removesuffix(".exe"))
        if relative is None:
            return None
        candidate = os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), relative)
        return candidate if os.path.isfile(candidate) else None
    return shutil.which(name, path=TRUSTED_PATH_POSIX)


def _command_env() -> dict[str, str] | None:
    """Minimal environment for system tools on POSIX (no LD_PRELOAD & co.)."""
    if os.name == "nt":
        return None  # inherit: PowerShell needs its module paths
    return {"PATH": TRUSTED_PATH_POSIX, "LANG": "C", "LC_ALL": "C"}


def run_command(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Run ``cmd`` without a shell and capture its output.

    The program is resolved from trusted locations only (:func:`resolve_tool`)
    and runs with a scrubbed environment on POSIX. A missing binary is reported
    as exit code 127 and a timeout as 124, so callers handle every failure
    through the return code.
    """
    argv = [str(part) for part in cmd]
    if not argv:
        return subprocess.CompletedProcess(argv, 127, "", "empty command")
    executable = resolve_tool(argv[0])
    if executable is None:
        return subprocess.CompletedProcess(argv, 127, "", f"{argv[0]}: not found in trusted paths")
    try:
        return subprocess.run(  # nosec B603 - argv list, no shell, values validated upstream
            [executable, *argv[1:]],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
            env=_command_env(),
            stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError as exc:
        return subprocess.CompletedProcess(list(cmd), 127, "", str(exc))
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(list(cmd), 124, "", "command timed out")


def format_command(cmd: Sequence[str]) -> str:
    """Render a command for display and the audit log."""
    return shlex.join(cmd)


@dataclass(frozen=True)
class ExecutionResult:
    """Outcome of one action.

    Attributes:
        action: The action name.
        dry_run: True if nothing was changed on the host.
        success: Whether the action (or, in dry run, its planning) succeeded.
        detail: Human-readable description of what happened or would happen.
        commands: Commands run, or that would be run in dry run.
        artifact: File or directory produced (or that would be, in dry run).
        sha256: SHA-256 of ``artifact`` when it is a file that was written.
        metadata: Extra facts for the audit log (e.g. the Commander key
            fingerprint and the plaintext hash of encrypted evidence).
    """

    action: str
    dry_run: bool
    success: bool
    detail: str = ""
    commands: tuple[str, ...] = ()
    artifact: str | None = None
    sha256: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def executed(self) -> bool:
        """True only if the action really changed the host successfully."""
        return self.success and not self.dry_run

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable form for the audit log."""
        data = asdict(self)
        data["commands"] = list(self.commands)
        data["executed"] = self.executed
        return data


class ActionExecutor:
    """Carries out response actions, in dry-run mode unless told otherwise.

    Args:
        dry_run: If True (the default), report what would happen without doing it.
        platform: Override ``sys.platform`` (used by tests and docs).
        allowed_hosts: IPs or CIDR networks that stay reachable during isolation,
            e.g. a C2 relay.
        interface: Network interface to throttle on Linux; auto-detected if None.
        throttle_kbit: Egress rate limit in kbit/s for ``throttle_network``.
        evidence_dir: Where ``snapshot_evidence`` writes snapshots.
        runner: Function that runs a command; defaults to :func:`run_command`.
        protected_names: Process names ``kill_process`` must never target.
        cpu_sample_seconds: How long to measure CPU when picking a process to kill.
        forensics_cooldown: Minimum seconds between two forensic captures, so a
            sustained attack cannot fill the disk with bundles.
        commander_pubkey: Commander RSA public key (PEM path) to encrypt evidence
            for. None reads ``TEMS_COMMANDER_PUBKEY``; ``""`` disables encryption.

    Raises:
        ValueError: for invalid settings, including an unusable Commander key
            (TEMS refuses to start rather than write evidence in clear).
    """

    def __init__(
        self,
        dry_run: bool = True,
        *,
        platform: str | None = None,
        allowed_hosts: Iterable[str] = (),
        interface: str | None = None,
        throttle_kbit: int = 256,
        evidence_dir: str | Path = "evidence",
        runner: CommandRunner | None = None,
        protected_names: Iterable[str] = PROTECTED_PROCESS_NAMES,
        cpu_sample_seconds: float = 0.5,
        forensics_cooldown: float = 60.0,
        commander_pubkey: str | Path | None = None,
    ) -> None:
        """Validate settings; nothing touches the host here."""
        if not isinstance(throttle_kbit, int) or throttle_kbit <= 0:
            raise ValueError("throttle_kbit must be a positive integer")
        if interface is not None and not _INTERFACE_NAME.match(interface):
            raise ValueError(f"invalid interface name {interface!r}")
        self.dry_run = dry_run
        self.platform = platform or sys.platform
        self.allowed_hosts = tuple(ipaddress.ip_network(h, strict=False) for h in allowed_hosts)
        self.interface = interface
        self.throttle_kbit = throttle_kbit
        self.evidence_dir = Path(evidence_dir)
        self.runner: CommandRunner = runner or run_command
        self.protected_names = frozenset(n.lower() for n in protected_names)
        self.cpu_sample_seconds = cpu_sample_seconds
        self.forensics_cooldown = forensics_cooldown
        self._last_forensics: float | None = None
        if commander_pubkey is None:
            self.commander_key = load_public_key_from_env()
        elif commander_pubkey:
            from tems.commander import load_public_key

            self.commander_key = load_public_key(commander_pubkey)
        else:
            self.commander_key = None
        self.commander_fingerprint = (
            fingerprint(self.commander_key) if self.commander_key is not None else None
        )

    # -- platform helpers ----------------------------------------------------------

    @property
    def is_linux(self) -> bool:
        """True when targeting Linux."""
        return self.platform.startswith("linux")

    @property
    def is_windows(self) -> bool:
        """True when targeting Windows."""
        return self.platform == "win32"

    @property
    def is_macos(self) -> bool:
        """True when targeting macOS."""
        return self.platform == "darwin"

    @staticmethod
    def has_privileges() -> bool:
        """Whether this process is root (POSIX) or an elevated Administrator (Windows)."""
        if os.name == "nt":
            try:
                import ctypes

                # getattr: windll exists (and is typed) only on Windows.
                windll = getattr(ctypes, "windll")  # noqa: B009
                return bool(windll.shell32.IsUserAnAdmin())
            except (AttributeError, OSError):
                return False
        return hasattr(os, "geteuid") and os.geteuid() == 0

    # -- dispatch ------------------------------------------------------------------

    def execute(
        self,
        action: Action | str,
        *,
        target_pid: int | None = None,
        context: ActionContext | None = None,
    ) -> ExecutionResult:
        """Carry out ``action`` (or describe it in dry-run mode).

        Never raises: failures are returned as an unsuccessful result so the
        agent keeps running.

        Args:
            action: The action to perform.
            target_pid: Process to kill for ``kill_process``; defaults to the
                context's target, else the busiest process.
            context: The anomaly being responded to (used by ``capture_forensics``).
        """
        try:
            act = Action(action)
        except ValueError:
            return self._result(str(action), False, f"unknown action {action!r}")
        handlers: dict[Action, Callable[[], ExecutionResult]] = {
            Action.LOG: lambda: self._result(act.value, True, "recorded in the audit log"),
            Action.ALERT_OPERATOR: lambda: self._result(act.value, True, "operator alerted"),
            Action.ISOLATE_NETWORK: self.isolate_network,
            Action.THROTTLE_NETWORK: self.throttle_network,
            Action.KILL_PROCESS: lambda: self._kill_target(target_pid, context),
            Action.SNAPSHOT_EVIDENCE: self.snapshot_evidence,
            Action.CAPTURE_FORENSICS: lambda: self.capture_forensics(context),
        }
        try:
            return handlers[act]()
        except Exception as exc:  # an executor bug must not take the agent down
            log.error("action %s failed: %s", act.value, clean(exc, 300))
            log.debug("action %s traceback", act.value, exc_info=True)
            return self._result(act.value, False, f"unexpected error: {exc}")

    # -- isolate / restore ---------------------------------------------------------

    def isolate_network(self) -> ExecutionResult:
        """Block all traffic except loopback and :attr:`allowed_hosts`."""
        action = Action.ISOLATE_NETWORK.value
        if self.is_linux:
            v4_teardown, v4_setup = self._iptables_plan("iptables", 4)
            v6_teardown, v6_setup = self._iptables_plan("ip6tables", 6)
            plan = v4_teardown + v4_setup + v6_teardown + v6_setup
            if self.dry_run:
                return self._planned(action, plan, "drop all traffic except loopback/allow-list")
            if (denied := self._privilege_error(action)) is not None:
                return denied
            self._run_all(v4_teardown, ignore_errors=True)
            ok, error = self._run_all(v4_setup)
            if not ok:
                self._run_all(v4_teardown, ignore_errors=True)  # roll back partial rules
                return self._result(action, False, f"IPv4 isolation failed: {error}", plan)
            self._run_all(v6_teardown, ignore_errors=True)
            ok6, error6 = self._run_all(v6_setup)
            if not ok6:
                self._run_all(v6_teardown, ignore_errors=True)
                return self._result(
                    action, True, f"IPv4 isolated; WARNING: IPv6 not isolated ({error6})", plan
                )
            return self._result(action, True, "IPv4 and IPv6 traffic isolated", plan)

        if self.is_windows:
            teardown, setup = self._netsh_plan()
            plan = teardown + setup
            if self.dry_run:
                return self._planned(action, plan, "block all traffic except the allow-list")
            if (denied := self._privilege_error(action)) is not None:
                return denied
            self._run_all(teardown, ignore_errors=True)
            ok, error = self._run_all(setup)
            if not ok:
                self._run_all(teardown, ignore_errors=True)
                return self._result(action, False, f"isolation failed: {error}", plan)
            return self._result(action, True, "network isolated by Windows Firewall", plan)

        if self.is_macos:
            return self._apply_pf(
                action,
                MACOS_ISOLATE_ANCHOR,
                self.pf_isolation_rules(),
                before=[],
                # Packets of existing connections match pf state entries and skip the
                # rules, so the state table is flushed to cut them as well.
                after=[["pfctl", "-F", "states"]],
                what="block all traffic except loopback/allow-list (pf)",
            )

        return self._unsupported(action)

    def restore_network(self) -> ExecutionResult:
        """Remove isolation and throttling put in place by TEMS.

        Removal commands that fail because nothing was in place are expected
        and ignored.
        """
        action = "restore_network"
        if self.is_linux:
            plan = self._iptables_plan("iptables", 4)[0] + self._iptables_plan("ip6tables", 6)[0]
            iface = self.interface or detect_default_interface()
            if iface is not None and not _INTERFACE_NAME.match(iface):
                return self._result(
                    action, False, f"refusing unexpected interface name {clean(iface, 40)!r}"
                )
            if iface:
                plan.append(["tc", "qdisc", "del", "dev", iface, "root"])
        elif self.is_windows:
            plan = self._netsh_plan()[0] + [self._powershell(self._qos_remove_script())]
        elif self.is_macos:
            # pf itself stays enabled: other software may rely on it, and the emptied
            # TEMS anchors no longer filter anything.
            plan = [
                ["pfctl", "-a", MACOS_ISOLATE_ANCHOR, "-F", "all"],
                ["pfctl", "-a", MACOS_THROTTLE_ANCHOR, "-F", "all"],
                ["dnctl", "pipe", "delete", str(MACOS_DUMMYNET_PIPE)],
            ]
        else:
            return self._unsupported(action)
        if self.dry_run:
            return self._planned(action, plan, "remove TEMS firewall and throttling rules")
        if (denied := self._privilege_error(action)) is not None:
            return denied
        self._run_all(plan, ignore_errors=True)
        return self._result(action, True, "TEMS network restrictions removed", plan)

    def _iptables_plan(self, tool: str, version: int) -> tuple[list[list[str]], list[list[str]]]:
        """Return (teardown, setup) commands for one iptables family."""
        teardown = [
            [tool, "-D", "INPUT", "-j", CHAIN_IN],
            [tool, "-D", "OUTPUT", "-j", CHAIN_OUT],
            [tool, "-F", CHAIN_IN],
            [tool, "-F", CHAIN_OUT],
            [tool, "-X", CHAIN_IN],
            [tool, "-X", CHAIN_OUT],
        ]
        hosts = [str(h) for h in self.allowed_hosts if h.version == version]
        setup = [
            [tool, "-N", CHAIN_IN],
            [tool, "-N", CHAIN_OUT],
            [tool, "-A", CHAIN_IN, "-i", "lo", "-j", "RETURN"],
            [tool, "-A", CHAIN_OUT, "-o", "lo", "-j", "RETURN"],
            *([tool, "-A", CHAIN_IN, "-s", h, "-j", "RETURN"] for h in hosts),
            *([tool, "-A", CHAIN_OUT, "-d", h, "-j", "RETURN"] for h in hosts),
            [tool, "-A", CHAIN_IN, "-j", "DROP"],
            [tool, "-A", CHAIN_OUT, "-j", "DROP"],
            # Hook the chains in last, so traffic is only dropped once the
            # allow-list is complete.
            [tool, "-I", "INPUT", "1", "-j", CHAIN_IN],
            [tool, "-I", "OUTPUT", "1", "-j", CHAIN_OUT],
        ]
        return teardown, setup

    def _netsh_plan(self) -> tuple[list[list[str]], list[list[str]]]:
        """Return (teardown, setup) netsh commands."""
        base = ["netsh", "advfirewall", "firewall"]
        teardown = [
            [*base, "delete", "rule", f"name={WINDOWS_RULE_IN}"],
            [*base, "delete", "rule", f"name={WINDOWS_RULE_OUT}"],
        ]
        remote = self._windows_block_ranges()
        setup = [
            [*base, "add", "rule", f"name={name}", f"dir={direction}", "action=block",
             f"remoteip={remote}", "profile=any", "enable=yes"]
            for name, direction in ((WINDOWS_RULE_OUT, "out"), (WINDOWS_RULE_IN, "in"))
        ]  # fmt: skip
        return teardown, setup

    def pf_isolation_rules(self) -> str:
        """pf rules (for :data:`MACOS_ISOLATE_ANCHOR`) that isolate a macOS host.

        Stateless passes for loopback and the allow-list (so existing connections to
        allowed hosts survive the state flush), then drop everything else. ``quick``
        ends evaluation at the first match. Rules without an address family cover
        IPv4 and IPv6.
        """
        rules = ["pass quick on lo0 all no state"]
        for host in self.allowed_hosts:
            rules.append(f"pass quick from any to {host} no state")
            rules.append(f"pass quick from {host} to any no state")
        rules.append("block drop quick all")
        return "\n".join(rules) + "\n"

    def pf_throttle_rules(self) -> str:
        """pf rule (for :data:`MACOS_THROTTLE_ANCHOR`) sending egress through the pipe."""
        on = f" on {self.interface}" if self.interface else ""
        return f"dummynet out quick{on} all pipe {MACOS_DUMMYNET_PIPE}\n"

    def _apply_pf(
        self,
        action: str,
        anchor: str,
        rules: str,
        *,
        before: list[list[str]],
        after: list[list[str]],
        what: str,
    ) -> ExecutionResult:
        """Load ``rules`` into a pf ``anchor`` (with setup commands around it).

        pfctl reads rules from a file, so they are written to a fresh private
        directory (0700, created by :func:`tempfile.mkdtemp`) that no other user can
        enter or plant a link in, and removed afterwards.
        """

        def plan_for(rules_file: str) -> list[list[str]]:
            return [*before, ["pfctl", "-a", anchor, "-f", rules_file], ["pfctl", "-E"], *after]

        if self.dry_run:
            shown = plan_for(PF_RULES_PLACEHOLDER)
            result = self._planned(action, shown, what)
            summary = "; ".join(rules.strip().splitlines())
            return self._result(action, True, f"{result.detail}; pf rules: {summary}", shown)
        if (denied := self._privilege_error(action)) is not None:
            return denied
        workdir = tempfile.mkdtemp(prefix="tems-pf-")
        try:
            rules_file = os.path.join(workdir, "rules.conf")
            with open_private(Path(rules_file), "w", "pf rules") as fh:
                fh.write(rules)
            plan = plan_for(rules_file)
            ok, error = self._run_all(plan)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        if not ok:
            self._run_all([["pfctl", "-a", anchor, "-F", "all"]], ignore_errors=True)  # roll back
            return self._result(action, False, f"{action} failed: {error}", plan)
        return self._result(action, True, what.removesuffix(" (pf)"), plan)

    def _windows_block_ranges(self) -> str:
        """Address ranges to block: everything except the allow-list.

        Windows Firewall block rules override allow rules, so the allow-list is
        expressed as the complement of the allowed addresses.
        """
        if not self.allowed_hosts:
            return "any"
        return ",".join(
            complement_ranges(self.allowed_hosts, 4) + complement_ranges(self.allowed_hosts, 6)
        )

    # -- throttle ------------------------------------------------------------------

    def throttle_network(self) -> ExecutionResult:
        """Rate-limit egress traffic to :attr:`throttle_kbit` kbit/s."""
        action = Action.THROTTLE_NETWORK.value
        if self.is_linux:
            iface = self.interface or detect_default_interface()
            if iface is not None and not _INTERFACE_NAME.match(iface):
                return self._result(
                    action, False, f"refusing unexpected interface name {clean(iface, 40)!r}"
                )
            if not iface:
                return self._result(action, False, "no network interface found to throttle")
            plan = [
                ["tc", "qdisc", "replace", "dev", iface, "root", "tbf",
                 "rate", f"{self.throttle_kbit}kbit", "burst", "32kbit", "latency", "400ms"],
            ]  # fmt: skip
            target = f"egress on {iface} limited to {self.throttle_kbit} kbit/s"
        elif self.is_windows:
            bits = self.throttle_kbit * 1000
            script = (
                f"{self._qos_remove_script()}; "
                f"New-NetQosPolicy -Name {WINDOWS_QOS_POLICY} -IPProtocolMatchCondition Both "
                f"-ThrottleRateActionBitsPerSecond {bits} -PolicyStore ActiveStore | Out-Null"
            )
            plan = [self._powershell(script)]
            target = f"TCP/UDP traffic limited to {self.throttle_kbit} kbit/s"
        elif self.is_macos:
            where = f"on {self.interface}" if self.interface else "on all interfaces"
            return self._apply_pf(
                action,
                MACOS_THROTTLE_ANCHOR,
                self.pf_throttle_rules(),
                before=[
                    [
                        "dnctl",
                        "pipe",
                        str(MACOS_DUMMYNET_PIPE),
                        "config",
                        "bw",
                        f"{self.throttle_kbit}Kbit/s",
                    ],
                ],
                after=[],
                what=f"egress {where} limited to {self.throttle_kbit} kbit/s",
            )
        else:
            return self._unsupported(action)

        if self.dry_run:
            return self._planned(action, plan, target)
        if (denied := self._privilege_error(action)) is not None:
            return denied
        ok, error = self._run_all(plan)
        return self._result(action, ok, target if ok else f"throttling failed: {error}", plan)

    @staticmethod
    def _qos_remove_script() -> str:
        return (
            f"Remove-NetQosPolicy -Name {WINDOWS_QOS_POLICY} -PolicyStore ActiveStore "
            "-Confirm:$false -ErrorAction SilentlyContinue"
        )

    @staticmethod
    def _powershell(script: str) -> list[str]:
        return ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]

    # -- kill process --------------------------------------------------------------

    def _kill_target(self, pid: int | None, context: ActionContext | None) -> ExecutionResult:
        """``kill_process`` for an explicit PID, else the context's target, else the busiest."""
        if pid is not None:
            return self.kill_process(pid)
        if context is not None and context.target_required:
            if context.target_pid is None or context.target_create_time is None:
                return self._result(
                    Action.KILL_PROCESS.value,
                    False,
                    "the detection names no single process to kill; nothing was killed",
                )
            return self.kill_process(context.target_pid, context.target_create_time)
        if context is not None and context.target_pid is not None:
            return self.kill_process(context.target_pid, context.target_create_time)
        return self.kill_process()

    def kill_process(
        self, pid: int | None = None, create_time: float | None = None
    ) -> ExecutionResult:
        """Terminate ``pid``, or the busiest non-protected process if None.

        The process gets a graceful terminate first and is killed if it has
        not exited after 3 seconds. With ``create_time``, the kill is refused
        if ``pid`` now belongs to a process started at a different time: the
        original exited and the PID was reused.
        """
        action = Action.KILL_PROCESS.value
        try:
            proc = psutil.Process(pid) if pid is not None else self.find_suspect_process()
        except psutil.NoSuchProcess:
            return self._result(action, False, f"no process with pid {pid}")
        if proc is None:
            return self._result(action, False, "no candidate process found")
        if pid is not None and create_time is not None:
            try:
                reused = abs(proc.create_time() - create_time) > 0.01
            except psutil.Error:
                reused = True
            if reused:
                return self._result(
                    action, False, f"pid {pid} now belongs to another process; not killed"
                )

        try:
            label = f"pid {proc.pid} ({proc.name()})"
        except psutil.Error:
            label = f"pid {proc.pid}"
        if self.is_protected(proc):
            return self._result(action, False, f"refusing to kill protected process {label}")
        if self.dry_run:
            return self._result(action, True, f"would terminate {label}")

        try:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except psutil.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        except psutil.NoSuchProcess:
            return self._result(action, True, f"{label} had already exited")
        except (psutil.AccessDenied, psutil.TimeoutExpired) as exc:
            return self._result(action, False, f"could not terminate {label}: {exc}")
        return self._result(action, True, f"terminated {label}")

    def is_protected(self, proc: psutil.Process) -> bool:
        """Whether ``proc`` is the agent itself, its parent, PID 0/1 or a critical service."""
        if proc.pid in {0, 1, os.getpid(), os.getppid()}:
            return True
        try:
            name = proc.name().lower()
        except psutil.Error:
            return True  # can't identify it, so don't touch it
        return name in self.protected_names or name.startswith(_KERNEL_THREAD_PREFIXES)

    def find_suspect_process(self) -> psutil.Process | None:
        """Return the non-protected process using the most CPU right now."""
        candidates: list[psutil.Process] = []
        for proc in psutil.process_iter():
            try:
                if self.is_protected(proc):
                    continue
                proc.cpu_percent(None)  # first call starts the measurement
                candidates.append(proc)
            except psutil.Error:
                continue
        time.sleep(self.cpu_sample_seconds)

        def usage(p: psutil.Process) -> float:
            try:
                return float(p.cpu_percent(None))
            except psutil.Error:
                return -1.0

        return max(candidates, key=usage, default=None)

    # -- evidence ------------------------------------------------------------------

    def snapshot_evidence(self) -> ExecutionResult:
        """Write a JSON snapshot of processes and connections for forensics."""
        action = Action.SNAPSHOT_EVIDENCE.value
        if self.dry_run:
            return self._result(action, True, f"would write a snapshot to {self.evidence_dir}")

        attrs = ["pid", "ppid", "name", "username", "exe", "cmdline", "create_time"]
        processes = [p.info for p in psutil.process_iter(attrs, ad_value=None)]
        try:
            connections = [
                {
                    "pid": c.pid,
                    "status": c.status,
                    "laddr": list(c.laddr) if c.laddr else None,
                    "raddr": list(c.raddr) if c.raddr else None,
                }
                for c in psutil.net_connections(kind="inet")
            ]
        except (psutil.AccessDenied, PermissionError):
            connections = []
        snapshot = {"taken_at": time.time(), "processes": processes, "connections": connections}

        secure_mkdir(self.evidence_dir, "evidence directory")
        base = self.evidence_dir / f"snapshot-{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}"
        data = json.dumps(snapshot, default=str, indent=1).encode("utf-8")
        if self.commander_key is not None:
            path = unique_path(base, ".json.enc").with_suffix("")  # x.json.enc -> x.json
            return self._encrypted_result(action, BytesIO(data), path, "snapshot")
        path, fh = _create_exclusive(base, ".json")
        with fh:
            fh.write(data)
        digest = hashlib.sha256(data).hexdigest()
        return ExecutionResult(
            action=action,
            dry_run=False,
            success=True,
            detail=f"snapshot written to {path} (sha256 {digest})",
            artifact=str(path),
            sha256=digest,
        )

    # -- forensics -----------------------------------------------------------------

    def capture_forensics(self, context: ActionContext | None = None) -> ExecutionResult:
        """Build, zip and hash an incident bundle for ``context``.

        Creates ``<evidence_dir>/<UTC timestamp>_<anomaly_seq>/`` with:

        * ``processes.txt``: the process tree (pid, user, name, command line);
        * ``connections.txt``: active network connections with owning process;
        * ``manifest.json``: TEMS version, system info, the anomaly (score,
          explanation, phase, recommended action) and each file's SHA-256;

        then ``<same name>.zip`` next to it. The zip's SHA-256 is returned so it
        lands in the hash-chained audit log, tying the bundle to the incident.
        """
        action = Action.CAPTURE_FORENSICS.value
        context = context or ActionContext()
        now = time.time()
        if (
            self._last_forensics is not None
            and now - self._last_forensics < self.forensics_cooldown
        ):
            wait = self.forensics_cooldown - (now - self._last_forensics)
            return self._result(
                action,
                True,
                f"skipped: rate limit, one capture per {self.forensics_cooldown:g}s "
                f"({wait:.0f}s left)",
            )

        seq = context.anomaly_seq if context.anomaly_seq is not None else "manual"
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))
        bundle = self.evidence_dir / f"{stamp}_{seq}"
        archive = bundle.with_name(bundle.name + ".zip")
        encrypted = self.commander_key is not None
        if self.dry_run:
            self._last_forensics = now  # mirror live mode: the cooldown applies here too
            if encrypted:
                key_fp = self.commander_fingerprint
                detail = (
                    f"would create {archive}.enc + {bundle.name}.key.enc "
                    f"(encrypted for Commander key {key_fp})"
                )
            else:
                detail = f"would create {bundle}{os.sep} and {archive}"
            return ExecutionResult(
                action=action,
                dry_run=True,
                success=True,
                detail=detail,
                artifact=str(archive) + (".enc" if encrypted else ""),
            )

        files = {
            "processes.txt": render_process_tree(),
            "connections.txt": render_connections(),
        }
        if encrypted:
            # Commander's eyes only: build the zip in memory, write only ciphertext.
            hashes = {n: hashlib.sha256(t.encode("utf-8")).hexdigest() for n, t in files.items()}
            files["manifest.json"] = json.dumps(build_manifest(context, now, hashes), indent=2)
            buffer = BytesIO()
            with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for name in sorted(files):
                    zf.writestr(f"{bundle.name}/{name}", files[name])
            buffer.seek(0)
            secure_mkdir(self.evidence_dir, "evidence directory")
            target = unique_path(bundle, ".zip.enc").with_suffix("")  # x.zip.enc -> x.zip
            result = self._encrypted_result(action, buffer, target, "forensic bundle")
            self._last_forensics = now
            return result

        secure_mkdir(self.evidence_dir, "evidence directory")
        bundle = _create_unique_dir(bundle)
        archive = bundle.with_name(bundle.name + ".zip")
        hashes = {}
        for name, text in files.items():
            data = text.encode("utf-8")
            with open_private(bundle / name, "wb", "evidence file") as fh:
                fh.write(data)
            hashes[name] = hashlib.sha256(data).hexdigest()
        manifest = build_manifest(context, now, hashes)
        with open_private(bundle / "manifest.json", "wb", "evidence file") as fh:
            fh.write(json.dumps(manifest, indent=2).encode("utf-8"))

        # Exclusive creation: a concurrent capture can never overwrite this archive.
        with (
            open_private(archive, "wb", "evidence archive") as raw,
            zipfile.ZipFile(raw, "w", compression=zipfile.ZIP_DEFLATED) as zf,
        ):
            for path in sorted(bundle.iterdir()):
                zf.write(path, arcname=f"{bundle.name}/{path.name}")
        digest = sha256_file(archive)
        self._last_forensics = now
        return ExecutionResult(
            action=action,
            dry_run=False,
            success=True,
            detail=f"forensic bundle {archive} (sha256 {digest})",
            artifact=str(archive),
            sha256=digest,
        )

    def _encrypted_result(
        self, action: str, source: BytesIO, plain_path: Path, what: str
    ) -> ExecutionResult:
        """Encrypt ``source`` for the Commander as ``<plain_path>.enc`` and describe it."""
        if self.commander_key is None:  # callers check; keeps type checkers happy
            raise RuntimeError("no Commander key configured")
        info = encrypt_for_commander(
            source, self.commander_key, plain_path.with_name(plain_path.name + ".enc")
        )
        return ExecutionResult(
            action=action,
            dry_run=False,
            success=True,
            detail=(
                f"{what} encrypted for Commander key {info.fingerprint}: {info.data_path} "
                f"(sha256 {info.sha256})"
            ),
            artifact=str(info.data_path),
            sha256=info.sha256,
            metadata={
                "encrypted_for": info.fingerprint,
                "encryption": "RSA-OAEP-SHA256 + AES-256-GCM",
                "key_file": str(info.key_path),
                "plaintext_sha256": info.plaintext_sha256,
            },
        )

    # -- internals -----------------------------------------------------------------

    def _run_all(self, commands: list[list[str]], ignore_errors: bool = False) -> tuple[bool, str]:
        """Run commands in order; stop at the first failure unless ``ignore_errors``."""
        for cmd in commands:
            proc = self.runner(cmd)
            if proc.returncode != 0 and not ignore_errors:
                message = (proc.stderr or proc.stdout or "").strip()
                return False, f"`{format_command(cmd)}` exited {proc.returncode}: {message}"
        return True, ""

    def _privilege_error(self, action: str) -> ExecutionResult | None:
        if self.has_privileges():
            return None
        who = "Administrator" if self.is_windows else "root"
        return self._result(action, False, f"{action} requires {who} privileges")

    def _unsupported(self, action: str) -> ExecutionResult:
        return self._result(action, False, f"{action} is not supported on {self.platform}")

    def _planned(self, action: str, plan: list[list[str]], what: str) -> ExecutionResult:
        return self._result(action, True, f"would {what} ({len(plan)} commands)", plan)

    def _result(
        self, action: str, success: bool, detail: str, plan: list[list[str]] | None = None
    ) -> ExecutionResult:
        return ExecutionResult(
            action=action,
            dry_run=self.dry_run,
            success=success,
            detail=detail,
            commands=tuple(format_command(c) for c in plan or ()),
        )


def _create_unique_dir(base: Path) -> Path:
    """Atomically create ``base`` (or ``base-2``, ``base-3``…) with mode 0700."""
    candidate, n = base, 2
    while True:
        try:
            candidate.mkdir(mode=0o700)
            return candidate
        except FileExistsError:
            candidate = base.with_name(f"{base.name}-{n}")
            n += 1


def _create_exclusive(base: Path, suffix: str) -> tuple[Path, IO[Any]]:
    """Atomically create ``base+suffix`` (or ``base-2+suffix``…) as a private file."""
    n = 1
    while True:
        candidate = base.with_name(base.name + (f"-{n}" if n > 1 else "") + suffix)
        try:
            return candidate, open_private(candidate, "wb", "evidence file")
        except FileExistsError:
            n += 1


def sha256_file(path: Path) -> str:
    """SHA-256 of a file, read in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def render_process_tree() -> str:
    """The process tree as indented text: ``pid user name cmdline``."""
    attrs = ["pid", "ppid", "name", "username", "cmdline"]
    procs = {p.info["pid"]: p.info for p in psutil.process_iter(attrs, ad_value=None)}
    children: dict[int | None, list[int]] = {}
    for pid, info in procs.items():
        parent = info.get("ppid")
        children.setdefault(parent if parent in procs and parent != pid else None, []).append(pid)

    lines = [f"# process tree captured {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"]
    seen: set[int] = set()

    def walk(pid: int, depth: int) -> None:
        if pid in seen:  # guard against PID-reuse cycles
            return
        seen.add(pid)
        info = procs[pid]
        cmd = " ".join(info.get("cmdline") or []) or "-"
        lines.append(f"{'  ' * depth}{pid} [{info.get('username') or '?'}] "
                     f"{info.get('name') or '?'}: {cmd}")  # fmt: skip
        for child in sorted(children.get(pid, [])):
            walk(child, depth + 1)

    for root in sorted(children.get(None, [])):
        walk(root, 0)
    for pid in sorted(procs):  # anything unreachable (PID-reuse cycles) is still recorded
        if pid not in seen:
            walk(pid, 0)
    return "\n".join(lines) + "\n"


def render_connections() -> str:
    """Active inet connections as text, with the owning process name."""
    lines = ["# proto local remote status pid process"]
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return "\n".join([*lines, "# access denied: run as root/Administrator"]) + "\n"
    names: dict[int, str] = {}
    for c in connections:
        if c.pid and c.pid not in names:
            try:
                names[c.pid] = psutil.Process(c.pid).name()
            except psutil.Error:
                names[c.pid] = "?"
        proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        local = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "-"
        remote = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "-"
        lines.append(f"{proto} {local} {remote} {c.status} {c.pid or '-'} {names.get(c.pid, '-')}")
    return "\n".join(lines) + "\n"


def build_manifest(
    context: ActionContext, taken_at: float, hashes: dict[str, str]
) -> dict[str, Any]:
    """The bundle's manifest: system info, the anomaly and file hashes."""
    return {
        "tems_version": __version__,
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(taken_at)),
        "system": {
            "hostname": socket.gethostname(),
            "platform": platform_info.platform(),
            "python": platform_info.python_version(),
            "boot_time": psutil.boot_time(),
            "cpu_count": psutil.cpu_count(),
            "memory_total": psutil.virtual_memory().total,
        },
        "anomaly": {
            "seq": context.anomaly_seq,
            "phase": context.phase,
            "score": context.score,
            "method": context.method,
            "explanation": context.summary,
            "mitre_attack": (
                {"id": context.mitre_id, "name": context.mitre_name} if context.mitre_id else None
            ),
            "recommended_action": context.recommended_action,
            "contributions": list(context.contributions),
            "intel_matches": list(context.intel_matches),
            "subjects": list(context.subjects),
        },
        "files": hashes,
    }


def complement_ranges(
    networks: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network], version: int
) -> list[str]:
    """Address ranges (``first-last``) covering everything outside ``networks``.

    Only networks of the given IP ``version`` are considered; with none, the
    whole address space of that version is returned.
    """
    make: type[ipaddress.IPv4Address] | type[ipaddress.IPv6Address]
    if version == 4:
        top, make = 2**32 - 1, ipaddress.IPv4Address
    else:
        top, make = 2**128 - 1, ipaddress.IPv6Address
    spans = sorted(
        (int(n.network_address), int(n.broadcast_address)) for n in networks if n.version == version
    )
    ranges: list[str] = []
    cursor = 0
    for start, end in spans:
        if start > cursor:
            ranges.append(f"{make(cursor)}-{make(start - 1)}")
        cursor = max(cursor, end + 1)
    if cursor <= top:
        ranges.append(f"{make(cursor)}-{make(top)}")
    return ranges


def detect_default_interface() -> str | None:
    """Best guess at the egress interface: the default route on Linux, else the first up NIC."""
    route_table = Path("/proc/net/route")
    if route_table.exists():
        for line in route_table.read_text().splitlines()[1:]:
            fields = line.split()
            if len(fields) > 3 and fields[1] == "00000000" and int(fields[3], 16) & 0x2:
                return str(fields[0])
    for name, stats in psutil.net_if_stats().items():
        if stats.isup and not name.lower().startswith(("lo", "loopback")):
            return str(name)
    return None
