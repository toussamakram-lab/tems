"""Persistence telemetry: the places programs use to start automatically.

An attacker who gets in once wants to stay in: a Run registry value, a file in
a Startup folder, a scheduled task, a new service, a cron job, a systemd unit,
a LaunchAgent, a line in ``~/.ssh/authorized_keys`` or in a shell profile.
:class:`AutostartWatcher` takes a snapshot of these locations when it starts
and, every ``interval`` seconds, reports what was added, changed or removed
since the previous snapshot. The behavior engine turns additions and changes
into findings with their ATT&CK technique.

Only metadata is read: file sizes and modification times (``lstat``; symbolic
links are not followed and no file is opened), and registry value data.
Everything reported is sanitised and capped, because file names and registry
values are attacker-controlled. Locations the agent may not read (for example
the Windows ``Tasks`` folder without administrator rights) are skipped and
listed by :meth:`AutostartWatcher.status`.

Limits: a change made and undone between two scans is not seen, and only the
locations listed here (plus ``--watch-path``) are watched. WMI event
subscriptions, COM hijacks, browser extensions and boot sectors are not.
"""

from __future__ import annotations

import logging
import os
import re
import stat
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from tems.collector import AutostartChange
from tems.sanitize import clean

log = logging.getLogger(__name__)

#: Seconds between two scans.
DEFAULT_INTERVAL = 10.0
#: At most this many entries are read per location (a flood can't make scans slow).
MAX_ENTRIES_PER_LOCATION = 2000
#: Directories are walked at most this deep below a recursive location.
MAX_DEPTH = 4
#: At most this many changes are reported per scan; the rest are counted.
MAX_CHANGES = 64
#: Registry value data is cut to this length.
MAX_VALUE = 300

Kind = Literal["file", "dir", "tree", "regvalues", "regkeys"]


@dataclass(frozen=True)
class Category:
    """What a kind of autostart location is, in ATT&CK terms."""

    title: str
    mitre_id: str | None
    mitre_name: str | None


_RUN = "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder"

#: Autostart categories and their ATT&CK techniques.
CATEGORIES: dict[str, Category] = {
    "run-key": Category("Autostart registry value", "T1547.001", _RUN),
    "startup-folder": Category("Startup folder item", "T1547.001", _RUN),
    "winlogon": Category(
        "Winlogon setting", "T1547.004", "Boot or Logon Autostart Execution: Winlogon Helper DLL"
    ),
    "service": Category(
        "Windows service", "T1543.003", "Create or Modify System Process: Windows Service"
    ),
    "scheduled-task": Category("Scheduled task", "T1053.005", "Scheduled Task/Job: Scheduled Task"),
    "cron": Category("Cron job", "T1053.003", "Scheduled Task/Job: Cron"),
    "systemd": Category(
        "systemd unit", "T1543.002", "Create or Modify System Process: Systemd Service"
    ),
    "init-script": Category(
        "Boot script", "T1037.004", "Boot or Logon Initialization Scripts: RC Scripts"
    ),
    "xdg-autostart": Category(
        "Desktop autostart entry", "T1547.013",
        "Boot or Logon Autostart Execution: XDG Autostart Entries",
    ),
    "launch-agent": Category(
        "Launch agent", "T1543.001", "Create or Modify System Process: Launch Agent"
    ),
    "launch-daemon": Category(
        "Launch daemon", "T1543.004", "Create or Modify System Process: Launch Daemon"
    ),
    "ssh-keys": Category(
        "SSH authorized keys", "T1098.004", "Account Manipulation: SSH Authorized Keys"
    ),
    "shell-profile": Category(
        "Shell start-up file", "T1546.004",
        "Event Triggered Execution: Unix Shell Configuration Modification",
    ),
    "preload": Category(
        "Dynamic linker preload", "T1574.006", "Hijack Execution Flow: Dynamic Linker Hijacking"
    ),
    "custom": Category("Watched path", None, None),
}  # fmt: skip


@dataclass(frozen=True)
class Location:
    """One place to watch.

    ``kind`` is ``file`` (a single file), ``dir`` (the files directly in a
    directory), ``tree`` (a directory, recursively), ``regvalues`` (the values
    of a registry key) or ``regkeys`` (the sub-keys of a registry key).
    Registry paths start with ``HKLM\\`` or ``HKCU\\``.
    """

    category: str
    kind: Kind
    path: str
    #: For ``regvalues``: only these value names (case-insensitive); empty means all.
    only: tuple[str, ...] = ()


def default_locations(
    platform: str | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> list[Location]:
    """The autostart locations for ``platform`` (default: this host)."""
    platform = platform or sys.platform
    home = home or Path.home()
    env = os.environ if env is None else env
    if platform == "win32":
        return _windows_locations(env)
    if platform == "darwin":
        return _macos_locations(home)
    return _linux_locations(home)


def _windows_locations(env: Mapping[str, str]) -> list[Location]:
    run = r"Software\Microsoft\Windows\CurrentVersion"
    out = [
        Location("run-key", "regvalues", rf"HKCU\{run}\Run"),
        Location("run-key", "regvalues", rf"HKCU\{run}\RunOnce"),
        Location("run-key", "regvalues", rf"HKLM\{run}\Run"),
        Location("run-key", "regvalues", rf"HKLM\{run}\RunOnce"),
        Location("run-key", "regvalues", rf"HKLM\Software\WOW6432Node\{run[9:]}\Run"),
        Location(
            "winlogon", "regvalues", r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
            only=("Shell", "Userinit", "Taskman", "AppSetup"),
        ),
        Location("service", "regkeys", r"HKLM\SYSTEM\CurrentControlSet\Services"),
    ]  # fmt: skip
    startup = Path("Microsoft", "Windows", "Start Menu", "Programs", "Startup")
    for var in ("APPDATA", "PROGRAMDATA"):
        if env.get(var):
            out.append(Location("startup-folder", "dir", str(Path(env[var]) / startup)))
    windir = env.get("SystemRoot") or env.get("WINDIR") or r"C:\Windows"
    out.append(Location("scheduled-task", "tree", str(Path(windir) / "System32" / "Tasks")))
    return out


def _unix_user_files(home: Path) -> list[Location]:
    profiles = (".bashrc", ".bash_profile", ".profile", ".bash_login", ".bash_logout",
                ".zshrc", ".zprofile", ".zshenv")  # fmt: skip
    return [
        Location("ssh-keys", "file", str(home / ".ssh" / "authorized_keys")),
        Location("ssh-keys", "file", str(home / ".ssh" / "authorized_keys2")),
        *(Location("shell-profile", "file", str(home / name)) for name in profiles),
    ]


def _linux_locations(home: Path) -> list[Location]:
    cron_dirs = ("d", "hourly", "daily", "weekly", "monthly")
    out = [
        Location("cron", "file", "/etc/crontab"),
        *(Location("cron", "dir", f"/etc/cron.{d}") for d in cron_dirs),
        Location("cron", "tree", "/var/spool/cron"),
        Location("systemd", "tree", "/etc/systemd/system"),
        Location("systemd", "tree", str(home / ".config" / "systemd" / "user")),
        Location("init-script", "dir", "/etc/init.d"),
        Location("init-script", "file", "/etc/rc.local"),
        Location("xdg-autostart", "dir", "/etc/xdg/autostart"),
        Location("xdg-autostart", "dir", str(home / ".config" / "autostart")),
        Location("shell-profile", "file", "/etc/profile"),
        Location("shell-profile", "file", "/etc/bash.bashrc"),
        Location("shell-profile", "dir", "/etc/profile.d"),
        Location("preload", "file", "/etc/ld.so.preload"),
        Location("ssh-keys", "file", "/root/.ssh/authorized_keys"),
    ]
    return _dedupe(out + _unix_user_files(home))


def _macos_locations(home: Path) -> list[Location]:
    out = [
        Location("launch-agent", "dir", "/Library/LaunchAgents"),
        Location("launch-agent", "dir", str(home / "Library" / "LaunchAgents")),
        Location("launch-daemon", "dir", "/Library/LaunchDaemons"),
        Location("cron", "file", "/etc/crontab"),
        Location("cron", "dir", "/usr/lib/cron/tabs"),
        Location("init-script", "file", "/etc/rc.common"),
        Location("shell-profile", "file", "/etc/profile"),
        Location("shell-profile", "file", "/etc/zshrc"),
    ]
    return _dedupe(out + _unix_user_files(home))


def _dedupe(locations: Iterable[Location]) -> list[Location]:
    return list(dict.fromkeys(locations))


def custom_locations(paths: Iterable[str | Path]) -> list[Location]:
    """Operator-chosen paths: a directory is watched recursively, anything else as a file."""
    out = []
    for raw in paths:
        path = Path(raw).expanduser()
        out.append(Location("custom", "tree" if path.is_dir() else "file", str(path)))
    return out


# -- reading -----------------------------------------------------------------------------

#: entry key -> fingerprint (file size and mtime, or registry value data).
Snapshot = dict[str, str]
RegistryReader = Callable[["Location"], "Snapshot | None"]


def _stat_fingerprint(st: os.stat_result) -> str:
    return f"{st.st_size}:{st.st_mtime_ns}"


def _read_file(path: str) -> Snapshot | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {}
    except OSError:
        return None
    return {path: _stat_fingerprint(st)}


def _read_dir(path: str, recursive: bool) -> Snapshot | None:
    """Files under ``path`` (not following symbolic links), bounded in count and depth."""
    try:
        root = os.scandir(path)
    except FileNotFoundError:
        return {}  # not there (yet): creating it later is a change
    except OSError:
        return None  # e.g. permission denied: not watchable
    out: Snapshot = {}
    pending = [(root, 0)]
    while pending:
        scan, depth = pending.pop()
        with scan:
            for entry in scan:
                if len(out) >= MAX_ENTRIES_PER_LOCATION:
                    break
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISDIR(st.st_mode):
                    out[entry.path] = _stat_fingerprint(st)
                elif recursive and depth < MAX_DEPTH:
                    try:
                        pending.append((os.scandir(entry.path), depth + 1))
                    except OSError:
                        continue
    return out


if sys.platform == "win32":  # pragma: no cover - Windows only
    import winreg

    def _windows_registry(location: Location) -> Snapshot | None:
        """Values or sub-keys of a registry key (None: access denied)."""
        hive_name, _, sub = location.path.partition("\\")
        hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
        only = {name.lower() for name in location.only}
        out: Snapshot = {}
        try:
            key = winreg.OpenKey(hives[hive_name], sub, 0, winreg.KEY_READ)
        except FileNotFoundError:
            return {}
        except OSError:
            return None
        with key:
            index = 0
            while len(out) < MAX_ENTRIES_PER_LOCATION:
                try:
                    if location.kind == "regvalues":
                        name, data, _type = winreg.EnumValue(key, index)
                        if not only or name.lower() in only:
                            out[f"{location.path}\\{name}"] = str(data)[:MAX_VALUE]
                    else:
                        out[f"{location.path}\\{winreg.EnumKey(key, index)}"] = ""
                except OSError:  # no more items
                    break
                index += 1
        return out

    def _windows_service_image(entry: str) -> str:
        """The program a Windows service (``HKLM\\...\\Services\\<name>``) runs."""
        _hive, _, sub = entry.partition("\\")
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub) as key:
                value, _type = winreg.QueryValueEx(key, "ImagePath")
        except OSError:
            return ""
        return str(value)[:MAX_VALUE]

else:

    def _windows_registry(location: Location) -> Snapshot | None:
        """No registry outside Windows."""
        return None

    def _windows_service_image(entry: str) -> str:
        """No services registry outside Windows."""
        return ""


def _no_registry(_location: Location) -> Snapshot | None:
    return None


def _no_image(_entry: str) -> str:
    return ""


#: Per-user service instances are named after their template plus a hex suffix.
_PER_USER_SERVICE = re.compile(r"^(?P<template>.+)_[0-9a-f]{4,16}$", re.IGNORECASE)


# -- watcher -----------------------------------------------------------------------------


class AutostartWatcher:
    """Reports changes to autostart locations, at most every ``interval`` seconds.

    Args:
        locations: What to watch (default: :func:`default_locations`).
        interval: Seconds between scans; :meth:`poll` returns nothing until one is due.
        registry: Reads a registry location (injectable for tests); the
            default uses ``winreg`` on Windows and nothing elsewhere.
        service_image: The program a Windows service key runs (injectable for tests).
        clock: Monotonic clock (injectable for tests).
    """

    def __init__(
        self,
        locations: Iterable[Location] | None = None,
        interval: float = DEFAULT_INTERVAL,
        registry: RegistryReader | None = None,
        service_image: Callable[[str], str] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Take the first snapshot: what is there now is the baseline, not a change."""
        if interval < 0:
            raise ValueError("autostart interval must be >= 0")
        self.locations = tuple(default_locations() if locations is None else locations)
        self.interval = interval
        if registry is None:
            registry = _windows_registry if sys.platform == "win32" else _no_registry
        self._registry = registry
        if service_image is None:
            service_image = _windows_service_image if registry is _windows_registry else _no_image
        self._service_image = service_image
        self._clock = clock
        #: Changes not reported because a scan found more than :data:`MAX_CHANGES`.
        self.truncated = 0
        self.scans = 0
        self._unavailable: set[Location] = set()
        self._snapshot: dict[Location, Snapshot] = self._scan()
        self._next = clock() + interval

    def status(self) -> list[tuple[Location, int | None]]:
        """Each location with its number of entries (None: could not be read)."""
        return [
            (loc, None if loc in self._unavailable else len(self._snapshot.get(loc, {})))
            for loc in self.locations
        ]

    def poll(self, force: bool = False) -> tuple[AutostartChange, ...]:
        """Changes since the previous scan, if a scan is due (or ``force``)."""
        now = self._clock()
        if not force and now < self._next:
            return ()
        self._next = now + self.interval
        current = self._scan()
        changes: list[AutostartChange] = []
        for loc in self.locations:
            if loc not in current or loc not in self._snapshot:
                continue  # unreadable now, or readable for the first time (a new baseline)
            before, after = self._snapshot[loc], current[loc]
            for key in sorted(after.keys() - before.keys()):
                if loc.category == "service" and self._per_user_instance(key, after):
                    continue
                changes.append(self._change("added", loc, key, after[key]))
            for key in sorted(k for k in after.keys() & before.keys() if after[k] != before[k]):
                changes.append(self._change("modified", loc, key, after[key]))
            for key in sorted(before.keys() - after.keys()):
                changes.append(self._change("removed", loc, key, before[key]))
        for loc, snap in self._snapshot.items():
            current.setdefault(loc, snap)  # unreadable now: keep the last known state
        self._snapshot = current
        if len(changes) > MAX_CHANGES:
            self.truncated += len(changes) - MAX_CHANGES
            changes = changes[:MAX_CHANGES]
        return tuple(changes)

    def _scan(self) -> dict[Location, Snapshot]:
        self.scans += 1
        out: dict[Location, Snapshot] = {}
        self._unavailable = set()
        for loc in self.locations:
            try:
                if loc.kind == "file":
                    snap = _read_file(loc.path)
                elif loc.kind in ("dir", "tree"):
                    snap = _read_dir(loc.path, recursive=loc.kind == "tree")
                else:
                    snap = self._registry(loc)
            except Exception:  # one bad location must not stop the others
                log.debug("cannot read autostart location %s", loc.path, exc_info=True)
                snap = None
            if snap is None:
                self._unavailable.add(loc)
            else:
                out[loc] = snap
        return out

    def _change(self, kind: str, loc: Location, key: str, value: str) -> AutostartChange:
        detail = ""
        if loc.kind == "regvalues":
            detail = value
        elif loc.category == "service" and kind != "removed":
            image = self._service_image(key)
            detail = f"runs {image}" if image else ""
        return AutostartChange(
            kind=kind,
            category=loc.category,
            location=clean(key, 400),
            detail=clean(detail, MAX_VALUE),
        )

    def _per_user_instance(self, key: str, entries: Snapshot) -> bool:
        """Whether ``key`` is Windows' own per-user copy of an existing service.

        Windows creates ``<Template>_<hex>`` services at each logon. Such a key
        is ignored only if its template exists and runs the same program, so
        naming a new service ``Spooler_1234`` does not hide it.
        """
        parent, _, name = key.rpartition("\\")
        match = _PER_USER_SERVICE.match(name)
        if match is None:
            return False
        template = f"{parent}\\{match['template']}"
        if template not in entries:
            return False
        image = self._service_image(key)
        return bool(image) and image == self._service_image(template)
