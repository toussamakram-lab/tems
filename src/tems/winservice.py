"""Windows service host for TEMS (requires pywin32).

``sc.exe`` can only start programs that speak the Windows service protocol; a
plain console program such as ``tems.exe`` is killed by the Service Control
Manager after ~30 s (error 1053). This module is that protocol layer: the
service it registers supervises ``tems run ...`` as a child process,
restarts it with back-off if it exits, and stops it when the service stops.

It is launched by ``deploy/tems_service_host.py`` (see
``deploy/install_windows_service.ps1``), with a command line such as::

    python.exe tems_service_host.py --venv C:\\TEMS\\.venv --workdir C:\\ProgramData\\TEMS
        -- run --phase transit --no-dashboard ...

Everything after ``--`` is passed to ``tems``.
"""

from __future__ import annotations

import logging
import subprocess  # nosec B404 - starts the tems child with an argv list, no shell
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

SERVICE_NAME = "TEMS"
SERVICE_DISPLAY_NAME = "TEMS Tactical Edge Mission-Aware Sentinel"
#: Back-off between restarts of a crashed agent, in seconds (last value repeats).
RESTART_BACKOFF = (5, 15, 60, 300)
#: A child that ran at least this long resets the back-off.
STABLE_AFTER_SECONDS = 600

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class HostArgs:
    """Parsed service host command line."""

    venv: Path
    workdir: Path
    tems_args: tuple[str, ...] = field(default_factory=tuple)

    @property
    def tems_exe(self) -> Path:
        """The ``tems`` console script inside the virtual environment."""
        return self.venv / "Scripts" / "tems.exe"

    @property
    def log_file(self) -> Path:
        """Where the agent's output goes."""
        return self.workdir / "logs" / "tems-service.log"


def parse_host_args(argv: Sequence[str]) -> HostArgs:
    """Parse ``--venv DIR --workdir DIR -- <tems args>``.

    Raises:
        ValueError: if a required option is missing.
    """
    argv = list(argv)
    tems_args: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, tems_args = argv[:split], argv[split + 1 :]
    options: dict[str, str] = {}
    it = iter(argv)
    for token in it:
        if token in {"--venv", "--workdir"}:
            try:
                options[token[2:]] = next(it)
            except StopIteration:
                raise ValueError(f"{token} needs a value") from None
        else:
            raise ValueError(f"unexpected argument {token!r}")
    missing = {"venv", "workdir"} - options.keys()
    if missing:
        raise ValueError(f"missing --{', --'.join(sorted(missing))}")
    if not tems_args:
        tems_args = ["run", "--phase", "transit", "--no-dashboard"]
    return HostArgs(Path(options["venv"]), Path(options["workdir"]), tuple(tems_args))


class Supervisor:
    """Keeps one ``tems`` child process running until asked to stop.

    Args:
        command: The child command line.
        cwd: Working directory for the child.
        log_file: Child stdout/stderr are appended here.
        popen: ``subprocess.Popen``-compatible factory (for tests).
        clock: ``time.monotonic``-compatible clock (for tests).
    """

    def __init__(
        self,
        command: Sequence[str],
        cwd: Path,
        log_file: Path,
        popen: Callable[..., Any] = subprocess.Popen,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Prepare the supervisor; nothing is started until :meth:`run`."""
        self.command = list(command)
        self.cwd = cwd
        self.log_file = log_file
        self._popen = popen
        self._clock = clock
        #: Number of times the child has been started.
        self.starts = 0

    def run(self, wait_for_stop: Callable[[float], bool]) -> None:
        """Run until ``wait_for_stop(timeout)`` returns True.

        ``wait_for_stop`` blocks for up to ``timeout`` seconds and returns
        True once a stop was requested (the service's stop event).
        """
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        failures = 0
        with self.log_file.open("a", encoding="utf-8") as out:
            while True:
                child, started = self._start(out), self._clock()
                while child.poll() is None:
                    if wait_for_stop(2.0):
                        self._stop(child, out)
                        return
                ran = self._clock() - started
                failures = 0 if ran >= STABLE_AFTER_SECONDS else failures + 1
                delay = RESTART_BACKOFF[min(max(failures - 1, 0), len(RESTART_BACKOFF) - 1)]
                self._note(out, f"tems exited with code {child.returncode}; restarting in {delay}s")
                if wait_for_stop(float(delay)):
                    return

    def _start(self, out: TextIO) -> Any:
        self.starts += 1
        self._note(out, f"starting: {subprocess.list2cmdline(self.command)}")
        return self._popen(
            self.command,
            cwd=str(self.cwd),
            stdout=out,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )

    def _stop(self, child: Any, out: TextIO) -> None:
        self._note(out, "service stop requested; stopping tems")
        child.terminate()
        try:
            child.wait(timeout=15)
        except subprocess.TimeoutExpired:
            child.kill()

    @staticmethod
    def _note(out: TextIO, message: str) -> None:
        out.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} [service] {message}\n")
        out.flush()


def run_service(argv: Sequence[str]) -> None:
    """Entry point when the Service Control Manager starts the host."""
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    args = parse_host_args(argv)

    # pywin32 is untyped, so its base class is Any for mypy.
    class TemsService(win32serviceutil.ServiceFramework):  # type: ignore[misc]
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY_NAME

        def __init__(self, service_args: Any) -> None:
            super().__init__(service_args)
            self.stop_event = win32event.CreateEvent(None, 0, 0, None)

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self.stop_event)

        def SvcDoRun(self) -> None:
            servicemanager.LogInfoMsg(f"{SERVICE_NAME}: supervising {args.tems_exe}")
            supervisor = Supervisor([str(args.tems_exe), *args.tems_args], args.workdir,
                                    args.log_file)  # fmt: skip

            def wait_for_stop(timeout: float) -> bool:
                result = win32event.WaitForSingleObject(self.stop_event, int(timeout * 1000))
                return bool(result == win32event.WAIT_OBJECT_0)

            supervisor.run(wait_for_stop)
            servicemanager.LogInfoMsg(f"{SERVICE_NAME}: stopped")

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(TemsService)
    servicemanager.StartServiceCtrlDispatcher()
