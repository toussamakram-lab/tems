"""Process-launch tracking for the host collector.

Sampling the process table once per telemetry sample (every second or more)
misses processes that start and exit in between: a one-shot `vssadmin delete
shadows`, a dropper, a `curl | sh`. :class:`LaunchWatcher` lists the PIDs on
its own thread every :data:`DEFAULT_INTERVAL` seconds and reads the details of
each new PID the moment it appears, buffering the events until the collector
drains them.

Listing PIDs is cheap (about 0.2 ms for 240 processes on a laptop), unlike
reading every process's start time (about 30 ms). Measured on a Windows laptop
with 240 processes: polling every 50 ms (the default) costs about 0.7% of one
core and caught every process that lived 80 ms or more; every 20 ms costs about
4% and also caught 50 ms processes. A full process-table scan every 250 ms
would cost about 12%.

Each launch also carries the SHA-256 of its executable (cached, size-capped),
so a rule can match a known tool however it was renamed.

Limits: a process that exits before its details can be read (a few ms) is missed;
only an OS event source (ETW, eBPF, the audit subsystem, Endpoint Security)
sees every launch. That is a residual risk, documented in the threat model.
"""

from __future__ import annotations

import hashlib
import logging
import os
import stat
import threading
from collections import OrderedDict, deque
from typing import Any

from tems.collector import ProcessEvent
from tems.sanitize import clean

log = logging.getLogger(__name__)

#: Seconds between PID-list polls on the watcher thread.
DEFAULT_INTERVAL = 0.05
#: Launch events buffered between two samples; older ones are dropped (and counted).
MAX_BUFFERED = 512
#: Command lines are cut to this length (they feed regular expressions and logs).
MAX_CMDLINE = 1024
#: Executables bigger than this are not hashed.
MAX_HASH_BYTES = 64 * 1024 * 1024
#: Hashes remembered, keyed by (path, size, mtime), so a busy host hashes each binary once.
MAX_HASH_CACHE = 4096
#: Process names remembered for parent lookups.
MAX_NAME_CACHE = 8192


class FileHasher:
    """SHA-256 of executables, cached by (path, size, modification time).

    Only regular files are read (opened non-blocking and checked with
    ``fstat``, so a FIFO or device planted at the path cannot stall the
    reader), and only up to :data:`MAX_HASH_BYTES`.
    """

    def __init__(self, max_bytes: int = MAX_HASH_BYTES) -> None:
        """Start with an empty cache."""
        self.max_bytes = max_bytes
        self._cache: OrderedDict[tuple[str, int, int], str] = OrderedDict()

    def sha256(self, path: str | None) -> str | None:
        """Hex SHA-256 of ``path``, or None if it is missing, unreadable, special or too big."""
        if not path:
            return None
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            return None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > self.max_bytes:
                return None
            key = (path, info.st_size, info.st_mtime_ns)
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
                return cached
            digest = hashlib.sha256()
            with os.fdopen(os.dup(fd), "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
            value = digest.hexdigest()
        except OSError:
            return None
        finally:
            os.close(fd)
        self._cache[key] = value
        if len(self._cache) > MAX_HASH_CACHE:
            self._cache.popitem(last=False)
        return value


class LaunchWatcher:
    """Finds new processes by polling the process table, optionally on a thread.

    Args:
        psutil_module: The ``psutil`` module (injectable for tests).
        interval: Seconds between polls on the background thread; 0 means no
            thread: :meth:`drain` polls once, synchronously.
        hash_executables: Add the SHA-256 of each launched executable.
    """

    def __init__(
        self, psutil_module: Any, interval: float = DEFAULT_INTERVAL, hash_executables: bool = True
    ) -> None:
        """Remember the processes already running; they are not launches."""
        self._ps = psutil_module
        self.interval = interval
        self.hasher = FileHasher() if hash_executables else None
        self.dropped = 0
        #: New PIDs that exited before their details could be read.
        self.missed = 0
        self._known: set[int] = set()
        self._names: OrderedDict[int, str | None] = OrderedDict()
        self._buffer: deque[ProcessEvent] = deque()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.poll(record=False)

    def start(self) -> LaunchWatcher:
        """Start the polling thread (no-op if ``interval`` is 0 or it already runs)."""
        if self.interval > 0 and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="tems-launches", daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        """Stop the polling thread."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.poll()
            except Exception:  # a psutil hiccup must not kill the watcher
                log.debug("process-table poll failed", exc_info=True)

    def drain(self, limit: int) -> tuple[ProcessEvent, ...]:
        """Up to ``limit`` buffered launches, oldest first; the rest wait for the next call."""
        if self._thread is None:
            self.poll()
        with self._lock:
            count = min(limit, len(self._buffer))
            return tuple(self._buffer.popleft() for _ in range(count))

    def poll(self, record: bool = True) -> None:
        """List the PIDs; describe and buffer the ones not present at the previous poll.

        A PID that disappears and comes back (reused) is a new process. With
        ``record=False`` the current PIDs are only remembered.
        """
        ps = self._ps
        current = set(ps.pids())
        fresh = sorted(current - self._known)
        self._known = current
        if not record:
            return
        events = []
        for pid in fresh:
            try:
                proc = ps.Process(pid)
                key = (pid, float(proc.create_time()))
            except (ps.NoSuchProcess, ps.AccessDenied, ps.ZombieProcess, OSError):
                self.missed += 1
                continue
            event = self._describe(proc, key)
            if event is None:
                self.missed += 1
            else:
                events.append(event)
        with self._lock:
            for event in events:
                if len(self._buffer) >= MAX_BUFFERED:
                    self._buffer.popleft()
                    self.dropped += 1
                self._buffer.append(event)

    def _describe(self, proc: Any, key: tuple[int, float]) -> ProcessEvent | None:
        ps = self._ps
        try:
            with proc.oneshot():
                name = proc.name()
                ppid = proc.ppid()
                exe = _optional(proc.exe, ps)
                cmdline_parts = _optional(proc.cmdline, ps)
                user = _optional(proc.username, ps)
        except (ps.NoSuchProcess, ps.AccessDenied, ps.ZombieProcess, OSError):
            return None
        self._remember(key[0], name)
        exe_path = exe if isinstance(exe, str) else ""
        cmdline = " ".join(cmdline_parts) if isinstance(cmdline_parts, list) else ""
        # Everything here is attacker-controlled: neutralise and cap it.
        return ProcessEvent(
            pid=key[0],
            name=clean(name, 128),
            ppid=ppid,
            parent_name=self._name_of(ppid),
            exe=clean(exe_path, 512) or None,
            cmdline=clean(cmdline, MAX_CMDLINE),
            user=clean(user, 128) if isinstance(user, str) and user else None,
            create_time=key[1],
            sha256=self.hasher.sha256(exe_path) if self.hasher is not None else None,
        )

    def _remember(self, pid: int, name: str | None) -> None:
        self._names[pid] = clean(name, 128) if name else None
        self._names.move_to_end(pid)
        if len(self._names) > MAX_NAME_CACHE:
            self._names.popitem(last=False)

    def _name_of(self, pid: int | None) -> str | None:
        """Name of a (parent) process; looked up live, so a reused PID is not misnamed."""
        if not pid:
            return None
        try:
            name = clean(self._ps.Process(pid).name(), 128)
        except self._ps.Error:
            return self._names.get(pid)  # parent already exited: last name seen for it
        self._remember(pid, name)
        return name


def _optional(getter: Any, ps: Any) -> Any:
    """``getter()``, or None when the OS refuses (e.g. another user's process)."""
    try:
        return getter()
    except (ps.AccessDenied, ps.ZombieProcess, KeyError, OSError):
        return None
