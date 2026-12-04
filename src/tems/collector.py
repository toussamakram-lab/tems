"""Telemetry samples and the collector plugin interface.

A collector turns some source of host activity (OS counters, sensors, logs,
a replay file) into :class:`Sample` objects. Concrete collectors live in
:mod:`tems.plugins.builtin` or in user plugins; this module only defines the
contract they share.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import ClassVar

import numpy as np

#: Default feature set produced by the built-in collectors.
FEATURES: tuple[str, ...] = (
    "cpu_percent",
    "mem_percent",
    "net_bytes_sent",
    "net_bytes_recv",
    "net_connections",
    "process_count",
    "disk_write_bytes",
)


class CollectorExhausted(Exception):
    """A finite source (e.g. a PCAP replay) has no more samples."""


@dataclass(frozen=True)
class Endpoint:
    """A remote network endpoint seen in a sample, with the local process using it."""

    ip: str
    port: int | None = None
    pid: int | None = None
    process: str | None = None


@dataclass(frozen=True)
class ProcessEvent:
    """A process that started since the previous sample.

    All text fields come from the process table and are attacker-controlled:
    collectors neutralise control, ANSI and bidi characters and cap their length.
    """

    pid: int
    name: str
    ppid: int | None = None
    parent_name: str | None = None
    exe: str | None = None
    cmdline: str = ""
    user: str | None = None
    create_time: float | None = None
    #: SHA-256 of the executable, if it could be read: matches a tool however it is renamed.
    sha256: str | None = None
    #: Names of the parent's own ancestors, nearest first (grandparent, great-grandparent...).
    ancestors: tuple[str, ...] = ()


@dataclass(frozen=True)
class AutostartChange:
    """A change to a place programs use to start automatically (persistence telemetry).

    ``kind`` is ``added``, ``modified`` or ``removed``; ``category`` names the
    kind of location (``run-key``, ``service``, ``cron``, ``ssh-keys``... see
    :data:`tems.autostart.CATEGORIES`); ``location`` is the file path or
    registry value; ``detail`` is the registry data or the program a new
    service runs. Text fields are attacker-controlled and sanitised.
    """

    kind: str
    category: str
    location: str
    detail: str = ""


@dataclass(frozen=True)
class Listener:
    """A local TCP port in the LISTEN state, with the process that owns it."""

    port: int
    address: str = ""
    pid: int | None = None
    process: str | None = None


@dataclass(frozen=True)
class Sample:
    """One observation of the host.

    Attributes:
        timestamp: When the sample was taken.
        features: Named numeric features, the detector's input.
        endpoints: Remote endpoints of active connections, used for threat-intel
            matching and operator whitelisting. Not seen by the detector.
        top_process: Name of the busiest process, if the collector tracks it.
        processes_started: Processes that started since the previous sample, for
            behavior rules. Not seen by the detector.
        listeners: Listening TCP ports, for new-listener detection. Not seen by
            the detector.
        autostart_changes: Changes to autostart locations since the previous
            scan, for persistence detection. Not seen by the detector.
        launches_lost: Process launches dropped since the previous sample
            because more started than the collector could buffer.
    """

    timestamp: float
    features: dict[str, float] = field(default_factory=dict)
    endpoints: tuple[Endpoint, ...] = ()
    top_process: str | None = None
    processes_started: tuple[ProcessEvent, ...] = ()
    listeners: tuple[Listener, ...] = ()
    autostart_changes: tuple[AutostartChange, ...] = ()
    launches_lost: int = 0

    @property
    def remote_ips(self) -> list[str]:
        """Distinct remote IPs, in first-seen order."""
        return list(dict.fromkeys(e.ip for e in self.endpoints))

    def vector(self, feature_names: tuple[str, ...] = FEATURES) -> np.ndarray:
        """Return the features as a vector ordered by ``feature_names``.

        Raises:
            ValueError: if a requested feature is missing from the sample.
        """
        missing = [name for name in feature_names if name not in self.features]
        if missing:
            raise ValueError(f"sample is missing features: {missing}")
        return np.array([self.features[name] for name in feature_names], dtype=float)


class BaseCollector(ABC):
    """Base class for telemetry collectors.

    Subclasses must implement :meth:`collect`. Register a subclass with
    :func:`tems.plugins.register_collector` to make it selectable from the CLI.

    Attributes:
        name: Registry name, set by the ``register_collector`` decorator.
        feature_names: Names of the features every sample contains.
        realtime: ``True`` if samples reflect wall-clock activity, so the agent
            should wait between samples. Replay and synthetic sources set ``False``.
    """

    name: ClassVar[str] = "base"
    feature_names: tuple[str, ...] = FEATURES
    realtime: ClassVar[bool] = True

    @abstractmethod
    def collect(self) -> Sample:
        """Return one telemetry sample.

        Raises:
            CollectorExhausted: if the source is finite and has no more samples.
        """

    def collect_many(self, n: int) -> list[Sample]:
        """Return ``n`` consecutive samples."""
        return [self.collect() for _ in range(n)]

    def on_phase_change(self, phase: str) -> None:  # noqa: B027  (optional hook)
        """Called when the mission phase changes. The default does nothing."""

    def close(self) -> None:  # noqa: B027  (optional hook, intentionally not abstract)
        """Release resources held by the collector. The default does nothing."""

    def __enter__(self) -> BaseCollector:
        """Use the collector as a context manager; :meth:`close` runs on exit."""
        return self

    def __exit__(self, *_exc: object) -> None:
        """Close the collector."""
        self.close()
