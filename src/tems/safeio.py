"""Defensive file I/O used everywhere TEMS reads untrusted input or writes sensitive output.

Reading:

* :func:`read_bytes_limited` reads only *regular* files (never FIFOs or devices
  such as ``/dev/zero``) and refuses anything over a size cap, so a crafted
  input cannot exhaust memory.
* :func:`load_json_limited` additionally bounds nesting depth (deeply nested
  JSON otherwise raises ``RecursionError`` deep inside parsers).
* :func:`load_yaml_limited` uses a hardened loader: safe tags only, **no
  anchors/aliases** (the "billion laughs" expansion attack), **no duplicate
  keys** (which YAML silently resolves to the last value), bounded depth.

Writing:

* :func:`check_output_path` refuses to write *through* a symlink (an attacker
  who can create files in a shared directory could otherwise redirect a root
  process's writes) and, on POSIX, into a directory others can write to unless
  it has the sticky bit.
* :func:`secure_mkdir` creates directories ``0700`` (and tightens our own).
* :func:`open_private` creates files ``0600`` exclusively (``O_EXCL``, plus
  ``O_NOFOLLOW`` where available); :func:`write_private` writes atomically.

All failures raise :class:`InputError` / :class:`OutputError` (``ValueError`` /
``OSError`` subclasses) with a message fit for an operator.
"""

from __future__ import annotations

import json
import os
import secrets
import stat
from pathlib import Path
from typing import IO, Any

import yaml

KiB, MiB = 1024, 1024 * 1024
MAX_POLICY_BYTES = 1 * MiB
MAX_BLOCKLIST_BYTES = 16 * MiB
MAX_STIX_BYTES = 64 * MiB
MAX_KEY_BYTES = 64 * KiB
MAX_STATE_BYTES = 64 * KiB
#: STIX bundles need ~6 levels; generous but far below interpreter limits.
MAX_JSON_DEPTH = 64
MAX_YAML_DEPTH = 32


class InputError(ValueError):
    """An input file is unreadable, too large, not a regular file, or malformed."""


class OutputError(OSError):
    """An output location is unsafe or unwritable."""


# -- reading ------------------------------------------------------------------------


def read_bytes_limited(path: str | Path, max_bytes: int, what: str = "file") -> bytes:
    """Read a regular file of at most ``max_bytes`` bytes.

    Raises:
        InputError: if missing, not a regular file, too large, or unreadable.
    """
    path = Path(path)
    try:
        info = path.stat()
    except FileNotFoundError:
        raise InputError(f"{what} not found: {path}") from None
    except OSError as exc:
        raise InputError(f"cannot access {what} {path}: {exc.strerror or exc}") from None
    if not stat.S_ISREG(info.st_mode):
        raise InputError(f"{what} {path} is not a regular file")
    if info.st_size > max_bytes:
        raise InputError(
            f"{what} {path} is too large ({info.st_size:,} bytes; limit {max_bytes:,})"
        )
    try:
        with path.open("rb") as fh:
            data = fh.read(max_bytes + 1)  # bounded even if the file grows meanwhile
    except OSError as exc:
        raise InputError(f"cannot read {what} {path}: {exc.strerror or exc}") from None
    if len(data) > max_bytes:
        raise InputError(f"{what} {path} is too large (limit {max_bytes:,} bytes)")
    return data


def read_text_limited(path: str | Path, max_bytes: int, what: str = "file") -> str:
    """:func:`read_bytes_limited`, decoded as strict UTF-8 (a BOM is tolerated)."""
    data = read_bytes_limited(path, max_bytes, what)
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputError(f"{what} {path} is not valid UTF-8 text: {exc}") from None


def json_depth_ok(value: Any, max_depth: int) -> bool:
    """Whether ``value`` nests no deeper than ``max_depth`` (iterative, no recursion)."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            children = list(item.values())
        elif isinstance(item, list):
            children = item
        else:
            continue
        if depth > max_depth:
            return False
        stack.extend((child, depth + 1) for child in children)
    return True


def load_json_limited(
    path: str | Path, max_bytes: int, what: str = "JSON file", max_depth: int = MAX_JSON_DEPTH
) -> Any:
    """Parse a size- and depth-limited JSON file.

    Raises:
        InputError: on size, encoding, syntax or nesting problems.
    """
    text = read_text_limited(path, max_bytes, what)
    try:
        value = json.loads(text)
    except RecursionError:
        raise InputError(f"{what} {path} is nested too deeply") from None
    except json.JSONDecodeError as exc:
        raise InputError(f"{what} {path} is not valid JSON: {exc}") from None
    if not json_depth_ok(value, max_depth):
        raise InputError(f"{what} {path} is nested deeper than {max_depth} levels")
    return value


class StrictSafeLoader(yaml.SafeLoader):
    """``SafeLoader`` without aliases and duplicate keys, with bounded depth."""

    def __init__(self, stream: Any) -> None:
        """Create a loader for ``stream``."""
        super().__init__(stream)
        self._depth = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        """Reject aliases (``*ref``) and over-deep documents."""
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()  # type: ignore[no-untyped-call]
            raise yaml.composer.ComposerError(
                None, None, "YAML aliases (*ref) are not allowed", event.start_mark
            )
        self._depth += 1
        try:
            if self._depth > MAX_YAML_DEPTH:
                event = self.peek_event()  # type: ignore[no-untyped-call]
                raise yaml.composer.ComposerError(
                    None, None, f"YAML nested deeper than {MAX_YAML_DEPTH} levels",
                    event.start_mark,
                )  # fmt: skip
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(self, node: Any, deep: bool = False) -> Any:
        """Reject duplicate keys instead of silently keeping the last one."""
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            try:
                duplicate = key in seen
            except TypeError:  # unhashable key: let the base class report it
                break
            if duplicate:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep)


def load_yaml_limited(path: str | Path, max_bytes: int, what: str = "YAML file") -> Any:
    """Parse a size-limited YAML file with :class:`StrictSafeLoader`.

    Raises:
        InputError: on size, encoding, syntax, alias, duplicate-key or depth problems.
    """
    text = read_text_limited(path, max_bytes, what)
    try:
        return yaml.load(text, Loader=StrictSafeLoader)  # noqa: S506  # nosec B506 (SafeLoader subclass)
    except RecursionError:
        raise InputError(f"{what} {path} is nested too deeply") from None
    except yaml.YAMLError as exc:
        raise InputError(f"{what} {path} is not valid: {exc}") from None


# -- writing ------------------------------------------------------------------------

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)


def check_output_path(path: str | Path, what: str = "output") -> Path:
    """Refuse unsafe output locations; return the path.

    Raises:
        OutputError: if ``path`` is a symlink, or (POSIX) its directory is
            writable by other users without the sticky bit.
    """
    path = Path(path)
    if path.is_symlink():
        raise OutputError(f"refusing to write {what} through a symlink: {path}")
    if os.name == "posix":
        parent = path.parent if str(path.parent) else Path(".")
        try:
            mode = parent.stat().st_mode
        except FileNotFoundError:
            return path  # created later by secure_mkdir
        if mode & stat.S_IWOTH and not mode & stat.S_ISVTX:
            raise OutputError(
                f"refusing to write {what} into {parent}: it is writable by other users"
            )
    return path


def secure_mkdir(path: str | Path, what: str = "directory") -> Path:
    """Create ``path`` (and parents) with mode 0700; tighten it if it is ours.

    Raises:
        OutputError: if ``path`` is a symlink or exists but is not a directory.
    """
    path = Path(path)
    if path.is_symlink():
        raise OutputError(f"refusing to use {what} {path}: it is a symlink")
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    except FileExistsError:
        raise OutputError(f"{what} {path} exists and is not a directory") from None
    if os.name == "posix":
        info = path.stat()
        euid = getattr(os, "geteuid")()  # noqa: B009  (POSIX-only; typed only there)
        if info.st_uid == euid and stat.S_IMODE(info.st_mode) & 0o077:
            path.chmod(0o700)
    return path


def open_private(path: str | Path, mode: str = "wb", what: str = "file") -> IO[Any]:
    """Create ``path`` exclusively with permissions 0600 and open it for writing.

    Never follows a symlink and never truncates an existing file.

    Raises:
        FileExistsError: if ``path`` already exists.
        OutputError: if the location is unsafe.
    """
    if mode not in {"wb", "w"}:
        raise ValueError("open_private only writes ('wb' or 'w')")
    path = check_output_path(path, what)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY
    fd = os.open(path, flags, 0o600)
    if mode == "wb":
        return os.fdopen(fd, "wb")
    return os.fdopen(fd, "w", encoding="utf-8")


def write_private(
    path: str | Path, data: bytes | str, overwrite: bool = True, what: str = "file"
) -> Path:
    """Write ``data`` to ``path`` atomically with permissions 0600.

    The data goes to a randomly named temporary file in the same directory
    (``O_EXCL``, 0600), then replaces ``path`` in one step, so readers never
    see a partial file and a crash never leaves the target half-written.

    Raises:
        FileExistsError: if ``path`` exists and ``overwrite`` is False.
        OutputError: if the location is unsafe.
    """
    path = check_output_path(path, what)
    if not overwrite and path.exists():
        raise FileExistsError(f"{path} already exists")
    payload = data.encode("utf-8") if isinstance(data, str) else data
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    try:
        with open_private(tmp, "wb", what) as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    return path


def check_trusted_file(path: str | Path, what: str = "file") -> Path:
    """Refuse to *load code-bearing files* that someone else could have replaced.

    On POSIX the file and its directory must be owned by us or root and not
    writable by group/others. (Windows relies on the directory's ACL, which the
    installer restricts to SYSTEM and Administrators.)

    Raises:
        InputError: if the file is missing, not a regular file, or untrusted.
    """
    path = Path(path)
    try:
        info = path.stat()
    except OSError:
        raise InputError(f"{what} not found: {path}") from None
    if not stat.S_ISREG(info.st_mode):
        raise InputError(f"{what} {path} is not a regular file")
    if os.name == "posix":
        euid = getattr(os, "geteuid")()  # noqa: B009  (POSIX-only; typed only there)
        for item, st in ((path, info), (path.parent, path.parent.stat())):
            if st.st_uid not in (0, euid):
                raise InputError(f"refusing {what} {path}: {item} belongs to another user")
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise InputError(f"refusing {what} {path}: {item} is writable by other users")
    return path


def unique_path(base: Path, suffix: str = "") -> Path:
    """``base + suffix`` if free, else ``base-2 + suffix``, ``base-3 + suffix``… (best effort).

    Callers must still create the result exclusively (``O_EXCL`` / ``mkdir``);
    this only avoids predictable collisions.
    """
    candidate = base.with_name(base.name + suffix)
    n = 2
    while candidate.exists() or candidate.is_symlink():
        candidate = base.with_name(f"{base.name}-{n}{suffix}")
        n += 1
    return candidate
