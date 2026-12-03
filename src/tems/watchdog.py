"""Anti-tamper watchdog: keep the TEMS agent running.

With ``tems run --watchdog``, the CLI process becomes a watchdog: it starts the
real agent (``tems run`` with the same options) as a child process, monitors
it through ``psutil``, and if the agent dies unexpectedly it records

    CRITICAL: Agent process killed. Restarting in 5 seconds.

in the audit log, waits 5 seconds and starts it again. Ctrl-C (or SIGTERM)
stops the agent gracefully and exits.

Safety properties:

* The child is ``sys.executable -I -m tems ...``: the same interpreter, by
  absolute path, in *isolated mode*, so neither ``PATH`` nor ``PYTHONPATH``
  nor a planted module can substitute the code that runs (possibly as root).
  It is started without a shell and with the watchdog's own privileges.
* The child is marked (``TEMS_WATCHDOG_CHILD=1``) and never becomes a watchdog
  itself, so watchdogs cannot multiply.
* The agent is tracked through its process handle, not a bare PID, so a
  recycled PID can never be mistaken for it.
* Exit code 0 (finished), 2 (configuration/usage error) and 130 (interrupted)
  are not restarted; a crash loop (``MAX_RAPID_FAILURES`` failures, each
  within ``RAPID_FAILURE_SECONDS`` of starting) stops the watchdog instead of
  restarting forever and flooding the audit log.
"""

from __future__ import annotations

import contextlib
import logging
import os
import signal
import sys
import time
from collections.abc import Callable, Sequence
from types import FrameType
from typing import Any

import psutil

from tems.logger import AuditLog

log = logging.getLogger(__name__)

CRITICAL_MESSAGE = "CRITICAL: Agent process killed. Restarting in 5 seconds."
RESTART_DELAY_SECONDS = 5.0
POLL_SECONDS = 0.5
STOP_TIMEOUT_SECONDS = 15.0
#: Set in the agent's environment; an agent with it set never acts as a watchdog.
CHILD_ENV = "TEMS_WATCHDOG_CHILD"
#: Exit codes that mean "do not restart": normal end, usage/config error, Ctrl-C.
NO_RESTART_CODES = frozenset({0, 2, 130})
MAX_RAPID_FAILURES = 5
RAPID_FAILURE_SECONDS = 30.0


class _Terminated(Exception):
    """SIGTERM received by the watchdog."""


def _raise_terminated(_signum: int, _frame: FrameType | None) -> None:
    raise _Terminated


def is_watchdog_child() -> bool:
    """Whether this process is an agent started by a watchdog."""
    return os.environ.get(CHILD_ENV) == "1"


class Watchdog:
    """Supervises a ``tems run`` child process.

    Args:
        child_args: Arguments after ``tems`` for the agent, e.g. ``["run", "--phase", "emcon"]``.
        audit: Audit log for watchdog events (shared safely with the agent).
        restart_delay: Seconds to wait before restarting a dead agent.
        popen: ``psutil.Popen``-compatible factory (for tests).
        sleep: ``time.sleep``-compatible function (for tests).
        clock: ``time.monotonic``-compatible clock (for tests).
    """

    def __init__(
        self,
        child_args: Sequence[str],
        audit: AuditLog,
        restart_delay: float = RESTART_DELAY_SECONDS,
        popen: Callable[..., Any] = psutil.Popen,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Prepare the watchdog; nothing starts until :meth:`run`."""
        args = list(child_args)
        if not args or args[0] != "run":
            raise ValueError("the watchdog only supervises `tems run`")
        if "--watchdog" in args:
            raise ValueError("the agent command must not contain --watchdog")
        self.child_args = args
        self.audit = audit
        self.restart_delay = restart_delay
        self._popen = popen
        self._sleep = sleep
        self._clock = clock
        #: Number of times the agent was (re)started.
        self.starts = 0

    @property
    def command(self) -> list[str]:
        """The agent command line: this interpreter, isolated mode, ``-m tems``."""
        return [sys.executable, "-I", "-m", "tems", *self.child_args]

    def run(self) -> int:
        """Supervise until the agent ends for good or the operator stops us.

        Returns:
            The exit code the watchdog should exit with.
        """
        previous = None
        with contextlib.suppress(ValueError, AttributeError):  # not main thread / no SIGTERM
            previous = signal.signal(signal.SIGTERM, _raise_terminated)
        self.audit.append("watchdog_started", {"pid": os.getpid()})
        try:
            return self._supervise()
        finally:
            if previous is not None:
                signal.signal(signal.SIGTERM, previous)

    def _supervise(self) -> int:
        rapid_failures = 0
        while True:
            child = self._spawn()
            started = self._clock()
            try:
                code = self._wait(child)
            except (KeyboardInterrupt, _Terminated):
                self._stop(child)
                self._stopped("operator interrupt", None)
                return 130

            if code in NO_RESTART_CODES:
                reason = {0: "agent finished", 2: "agent configuration/usage error",
                          130: "agent interrupted"}[code]  # fmt: skip
                self._stopped(f"{reason}: not restarting", code)
                return code

            quick = self._clock() - started < RAPID_FAILURE_SECONDS
            rapid_failures = rapid_failures + 1 if quick else 1
            if rapid_failures > MAX_RAPID_FAILURES:
                self._stopped(
                    f"agent failed {rapid_failures} times within {RAPID_FAILURE_SECONDS:g}s "
                    "of starting: giving up (crash loop)",
                    code,
                )
                return code if code > 0 else 1

            self.audit.append(
                "watchdog_restart",
                {
                    "message": CRITICAL_MESSAGE,
                    "exit_code": code,
                    "agent_pid": child.pid,
                    "restarts": self.starts,
                },
            )
            log.critical("%s (agent pid %s exited with %s)", CRITICAL_MESSAGE, child.pid, code)
            try:
                self._sleep(self.restart_delay)
            except (KeyboardInterrupt, _Terminated):
                self._stopped("operator interrupt", None)
                return 130

    def _spawn(self) -> Any:
        env = dict(os.environ)
        env[CHILD_ENV] = "1"
        self.starts += 1
        child = self._popen(self.command, env=env)  # argv list, no shell, same privileges
        log.info("watchdog: agent started (pid %s, start #%d)", child.pid, self.starts)
        return child

    def _wait(self, child: Any) -> int:
        """Poll the agent through its process handle until it exits; return its code."""
        while True:
            code = child.poll()
            if code is not None:
                code = int(code)
                # Windows reports e.g. TerminateProcess(-1) as 4294967295: show it signed.
                return code - 2**32 if code >= 2**31 else code
            self._sleep(POLL_SECONDS)

    def _stop(self, child: Any) -> None:
        """Terminate the agent gracefully, then forcefully."""
        if child.poll() is not None:
            return
        with contextlib.suppress(psutil.NoSuchProcess):
            child.terminate()
            try:
                child.wait(timeout=STOP_TIMEOUT_SECONDS)
            except psutil.TimeoutExpired:
                child.kill()

    def _stopped(self, reason: str, code: int | None) -> None:
        self.audit.append("watchdog_stopped", {"reason": reason, "exit_code": code})
        log.warning("watchdog stopped: %s", reason)
