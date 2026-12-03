"""Logging setup and the tamper-evident (optionally encrypted) audit trail.

:class:`AuditLog` is an append-only JSONL file where each entry carries the
SHA-256 hash of the previous one. Editing, deleting or reordering any entry
breaks the chain, which :meth:`AuditLog.verify` detects. Entries have sequence
numbers so they can be forwarded upstream incrementally once a link is
available (store-and-forward).

**Encryption at rest.** If ``TEMS_AUDIT_KEY`` (or a file named by
``TEMS_AUDIT_KEY_FILE``) holds a Fernet key, each entry's ``event`` and
``payload`` are encrypted together (AES-128-CBC + HMAC-SHA256) and stored as
``{"seq", "ts", "prev_hash", "enc": "fernet", "data": <token>, "hash"}``.
The hash chain covers the *stored* record, i.e. the ciphertext, so integrity
can be verified without the key (``tems verify-log``, the dashboard, the C2),
while reading the content requires it. Several comma-separated keys may be
given for rotation: the first encrypts, all can decrypt.

A log that already contains encrypted entries refuses to open for writing
without a key, so a lost environment variable can never make TEMS silently
fall back to plaintext.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import json
import logging
import os
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from cryptography.fernet import MultiFernet
    from rich.console import Console

from tems.fsmac import STATE_ENV, MacState, MacStateError, entry_mac, evolve
from tems.safeio import (
    MAX_KEY_BYTES,
    InputError,
    check_output_path,
    read_text_limited,
    secure_mkdir,
)

GENESIS_HASH = "0" * 64
LOCK_TIMEOUT_SECONDS = 30.0
TAIL_SCAN_BYTES = 64 * 1024
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)
KEY_ENV = "TEMS_AUDIT_KEY"
KEY_FILE_ENV = "TEMS_AUDIT_KEY_FILE"
ENCRYPTION_SCHEME = "fernet"


def get_logger(
    name: str = "tems",
    level: int | str = logging.INFO,
    logfile: str | Path | None = None,
    console: Console | None = None,
) -> logging.Logger:
    """Configure and return the ``tems`` logger.

    Args:
        name: Logger name.
        level: Log level, as a number or a name such as ``"INFO"``.
        logfile: Also write plain-text logs to this file.
        console: If given, log to it through rich's handler (colours, and plays
            well with the live dashboard); otherwise log to stderr.
    """
    logger = logging.getLogger(name)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)

    handlers: list[logging.Handler] = []
    if console is not None:
        from rich.logging import RichHandler

        handlers.append(RichHandler(console=console, show_path=False, rich_tracebacks=True))
    else:
        stream = logging.StreamHandler()
        stream.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        handlers.append(stream)
    if logfile:
        file_handler = logging.FileHandler(logfile, encoding="utf-8")
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        )
        handlers.append(file_handler)

    for handler in handlers:
        logger.addHandler(handler)
    logger.setLevel(level.upper() if isinstance(level, str) else level)
    logger.propagate = False
    return logger


def _hash_entry(entry: Mapping[str, Any]) -> str:
    # The MAC authenticates the hash, so it is not part of what is hashed.
    body = {k: v for k, v in entry.items() if k not in ("hash", "mac")}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLogError(Exception):
    """The audit log file is unreadable or corrupted."""


class AuditLogKeyError(AuditLogError):
    """The audit key is missing, invalid, or does not match the log."""


def generate_key() -> str:
    """A new random Fernet key (URL-safe base64, 256 bits) for ``TEMS_AUDIT_KEY``."""
    from cryptography.fernet import Fernet

    return Fernet.generate_key().decode("ascii")


def load_cipher(key: str | None = None) -> MultiFernet | None:
    """The cipher for ``key``, or for the environment if ``key`` is None.

    Looks at ``TEMS_AUDIT_KEY``, then the file named by ``TEMS_AUDIT_KEY_FILE``.
    Returns None when no key is configured (plaintext log).

    Raises:
        AuditLogKeyError: if a key is configured but invalid or unreadable.
    """
    from cryptography.fernet import Fernet, MultiFernet

    raw = key if key is not None else os.environ.get(KEY_ENV, "")
    if not raw and key is None and (key_file := os.environ.get(KEY_FILE_ENV)):
        try:
            raw = read_text_limited(key_file, MAX_KEY_BYTES, KEY_FILE_ENV)
        except InputError as exc:
            raise AuditLogKeyError(f"cannot read {exc}") from None
    keys = [k.strip() for k in raw.split(",") if k.strip()]
    if not keys:
        return None
    try:
        return MultiFernet([Fernet(k.encode("ascii")) for k in keys])
    except (ValueError, TypeError) as exc:
        raise AuditLogKeyError(
            "invalid audit key: expected a Fernet key from `tems generate-key`"
        ) from exc


class AuditLog:
    """Append-only, hash-chained JSONL audit log, encrypted when a key is set.

    Args:
        path: Log file; created (with parent directories) if missing.
        key: Fernet key(s), comma-separated. None means: use the environment
            (``TEMS_AUDIT_KEY`` / ``TEMS_AUDIT_KEY_FILE``); ``""`` forces plaintext.
    """

    def __init__(self, path: str | Path, key: str | None = None) -> None:
        """Open (or create) the log at ``path`` and resume its chain.

        Raises:
            AuditLogError: if the existing file is corrupted.
            AuditLogKeyError: if the log is encrypted but no valid key is set.
        """
        self.path = Path(path)
        self._lock_fd: int | None = None
        self._known_size: int | None = None
        self._cipher = load_cipher(key)
        mac_state = os.environ.get(STATE_ENV, "").strip()
        #: Forward-secure MAC state (see :mod:`tems.fsmac`), if provisioned.
        self._mac: MacState | None = MacState(mac_state) if mac_state else None
        if self._mac is not None:
            try:
                self._mac.load()  # fail at start-up, not at the first anomaly
            except MacStateError as exc:
                raise AuditLogError(f"{STATE_ENV}: {exc}") from None
        if not self.path.parent.exists():
            secure_mkdir(self.path.parent, "audit log directory")
        check_output_path(self.path, "audit log")
        self._seq = 0
        self._last_hash = GENESIS_HASH
        with self._locked():
            repaired = self._repair_torn_tail()
            encrypted_before = False
            for record in self.raw_entries():
                self._seq, self._last_hash = record["seq"], record["hash"]
                encrypted_before = encrypted_before or "enc" in record
        if encrypted_before and self._cipher is None:
            raise AuditLogKeyError(
                f"{self.path} is encrypted; set {KEY_ENV} (or {KEY_FILE_ENV}) to append to it"
            )
        if repaired is not None:
            # Accountability: the trimmed fragment's size and hash enter the chain.
            self.append("log_repaired", repaired)

    # -- concurrency & crash safety -------------------------------------------------

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        """Exclusive cross-process lock (``<log>.lock``) around reads/writes of the tail.

        Two TEMS processes writing the same log (e.g. ``run`` and ``train``)
        would otherwise both extend the chain from the same entry and fork it.
        """
        fd = getattr(self, "_lock_fd", None)
        if fd is None:  # opened once per AuditLog: opens are slow (AV scanning)
            lock_path = self.path.with_name(self.path.name + ".lock")
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | _NOFOLLOW, 0o600)
            self._lock_fd = fd
        try:
            if os.name == "nt":
                msvcrt: Any = importlib.import_module("msvcrt")
                deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
                while True:
                    try:
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() > deadline:
                            raise AuditLogError(
                                f"{self.path} is locked by another TEMS process"
                            ) from None
                        time.sleep(0.05)
            else:
                fcntl: Any = importlib.import_module("fcntl")
                fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                if os.name == "nt":
                    msvcrt_mod: Any = importlib.import_module("msvcrt")
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt_mod.locking(fd, msvcrt_mod.LK_UNLCK, 1)
                else:
                    fcntl_mod: Any = importlib.import_module("fcntl")
                    fcntl_mod.flock(fd, fcntl_mod.LOCK_UN)
            except OSError:
                pass

    def close(self) -> None:
        """Release the lock file handle (the log stays usable; it reopens on demand)."""
        fd = getattr(self, "_lock_fd", None)
        if fd is not None:
            self._lock_fd = None
            with contextlib.suppress(OSError):
                os.close(fd)

    def __del__(self) -> None:
        """Best-effort release of the lock file handle."""
        self.close()

    def _repair_torn_tail(self) -> dict[str, Any] | None:
        """Trim a final line left incomplete by a crash or power loss.

        Only an unterminated, unparsable *last* line is removed; anything else
        is left for :meth:`check` to report. Returns what was removed, or None.
        """
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return None
        if size == 0:
            return None
        with self.path.open("rb+") as fh:
            fh.seek(-1, os.SEEK_END)
            if fh.read(1) == b"\n":
                return None
            start = max(0, size - TAIL_SCAN_BYTES)
            fh.seek(start)
            chunk = fh.read()
            cut = chunk.rfind(b"\n") + 1  # 0 if the whole chunk is one line
            fragment = chunk[cut:]
            try:
                json.loads(fragment)
            except (ValueError, RecursionError):
                fh.truncate(start + cut)
                return {
                    "reason": "incomplete final line removed (crash or power loss)",
                    "removed_bytes": len(fragment),
                    "removed_sha256": hashlib.sha256(fragment).hexdigest(),
                }
            fh.seek(0, os.SEEK_END)
            fh.write(b"\n")  # complete record, only the newline was lost
            return None

    def _current_mac_key(self, tail: dict[str, Any] | None) -> tuple[int, bytes]:
        """The MAC key for the next entry, catching up if a crash left the state behind."""
        if self._mac is None:  # pragma: no cover - callers check
            raise AuditLogError("no MAC state")
        try:
            index, key = self._mac.load()
        except MacStateError as exc:
            raise AuditLogError(f"{STATE_ENV}: {exc}") from None
        # ``tail`` is None when we wrote the last entry ourselves (state already advanced).
        last = tail.get("mac_i") if tail else None
        if isinstance(last, int) and last >= index:
            # The entry was written but the state not yet advanced (crash): skip
            # past it so a key is never used twice.
            for _ in range(last + 1 - index):
                key = evolve(key)
            index = last + 1
        return index, key

    def _file_size(self) -> int | None:
        try:
            return self.path.stat().st_size
        except FileNotFoundError:
            return None

    def _read_tail(self) -> dict[str, Any] | None:
        """The last record in the file (read backwards, without loading the log)."""
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return None
        with self.path.open("rb") as fh:
            read = min(size, TAIL_SCAN_BYTES)
            while True:
                fh.seek(size - read)
                lines = [ln for ln in fh.read(read).split(b"\n") if ln.strip()]
                if lines and (read == size or len(lines) > 1):
                    try:
                        record: dict[str, Any] = json.loads(lines[-1])
                        return record
                    except (ValueError, RecursionError):
                        raise AuditLogError(f"{self.path}: last entry is corrupted") from None
                if read == size:
                    return None
                read = min(size, read * 2)

    @classmethod
    def reader(cls, path: str | Path, key: str | None = None) -> AuditLog:
        """Open a log for reading only (:meth:`entries`, :meth:`check`).

        Unlike the constructor, this creates no directories and does not
        parse the file up front, so a corrupted log can still be inspected.
        """
        log = cls.__new__(cls)
        log.path = Path(path)
        log._lock_fd = None
        log._known_size = None
        log._mac = None
        log._cipher = load_cipher(key)
        log._seq = 0
        log._last_hash = GENESIS_HASH
        return log

    @property
    def encrypted(self) -> bool:
        """Whether new entries are encrypted."""
        return self._cipher is not None

    def append(self, event: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Append an entry and return it in plaintext form (with ``seq`` and ``hash``)."""
        content = {"event": event, "payload": dict(payload)}
        with self._locked():
            size = self._file_size()
            tail: dict[str, Any] | None = None
            if size != getattr(self, "_known_size", None):
                # The file changed since we last wrote (another process, or first
                # append): re-read the tail and continue that chain.
                tail = self._read_tail()
                if tail is not None and tail.get("seq") != self._seq:
                    self._seq, self._last_hash = int(tail["seq"]), str(tail["hash"])
            record: dict[str, Any] = {
                "seq": self._seq + 1,
                "ts": time.time(),
                "prev_hash": self._last_hash,
            }
            mac_key: bytes | None = None
            if self._mac is not None:
                mac_index, mac_key = self._current_mac_key(tail)
                record["mac_i"] = mac_index
            if self._cipher is not None:
                plaintext = json.dumps(content, sort_keys=True, separators=(",", ":"))
                record["enc"] = ENCRYPTION_SCHEME
                record["data"] = self._cipher.encrypt(plaintext.encode("utf-8")).decode("ascii")
            else:
                record.update(content)
            record["hash"] = _hash_entry(record)
            if mac_key is not None:
                record["mac"] = entry_mac(mac_key, record["hash"])
            line = (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | _NOFOLLOW | _BINARY
            fd = os.open(self.path, flags, 0o600)
            try:
                os.write(fd, line)
                os.fsync(fd)  # an acknowledged entry survives power loss
                self._known_size = os.fstat(fd).st_size
            finally:
                os.close(fd)
            self._seq, self._last_hash = record["seq"], record["hash"]
            if self._mac is not None and mac_key is not None:
                # Evolve and overwrite: the key that authenticated this entry is gone.
                self._mac.save(record["mac_i"] + 1, evolve(mac_key))
        return {
            "seq": record["seq"],
            "ts": record["ts"],
            "prev_hash": record["prev_hash"],
            "hash": record["hash"],
            **content,
        }

    def record_operator_decision(
        self,
        anomaly_seq: int,
        phase: str,
        score: float,
        recommended_action: str,
        authorized: bool,
        answer: str | None = None,
    ) -> dict[str, Any]:
        """Record the operator's answer to a recommended action.

        Args:
            anomaly_seq: ``seq`` of the "anomaly" entry the decision is about.
            phase: Mission phase at the time.
            score: Anomaly score shown to the operator.
            recommended_action: The action the operator was asked about.
            authorized: The decision.
            answer: The operator's answer (``"y"``/``"n"``), or None when no
                answer could be read (e.g. stdin closed) and the action was
                declined by default.
        """
        return self.append(
            "operator_decision",
            {
                "anomaly_seq": anomaly_seq,
                "phase": phase,
                "score": round(score, 4),
                "recommended_action": recommended_action,
                "authorized": authorized,
                "response": "authorized" if authorized else "declined",
                "answer": answer,
            },
        )

    def record_whitelist_decision(
        self,
        anomaly_seq: int,
        subjects: list[str],
        accepted: bool,
        answer: str | None = None,
        added: list[str] | None = None,
    ) -> dict[str, Any]:
        """Record the operator's answer to "add to whitelist for this session?".

        Args:
            anomaly_seq: ``seq`` of the "anomaly" entry that prompted the question.
            subjects: What the operator was offered (e.g. ``process:x``, ``ip:1.2.3.4``).
            accepted: The decision.
            answer: ``"y"``/``"n"``, or None if no answer could be read.
            added: Subjects newly added (excludes ones already whitelisted).
        """
        return self.append(
            "whitelist_decision",
            {
                "anomaly_seq": anomaly_seq,
                "subjects": subjects,
                "accepted": accepted,
                "answer": answer,
                "added": added or [],
                "scope": "session",
            },
        )

    def record_execution(self, anomaly_seq: int, result: Mapping[str, Any]) -> dict[str, Any]:
        """Record the outcome of an action (see ``ExecutionResult.to_dict``)."""
        return self.append("action_executed", {"anomaly_seq": anomaly_seq, **result})

    def entries(self, after_seq: int = 0) -> list[dict[str, Any]]:
        """Entries with ``seq > after_seq``, decrypted.

        Encrypted entries come back with ``event`` and ``payload`` restored and
        ``"encrypted": True``.

        Raises:
            AuditLogError: if a line is not valid JSON.
            AuditLogKeyError: if an entry is encrypted and the key is missing or wrong.
        """
        return [self._decode(record) for record in self.raw_entries(after_seq)]

    def _decode(self, record: dict[str, Any]) -> dict[str, Any]:
        if "enc" not in record:
            return record
        if record["enc"] != ENCRYPTION_SCHEME:
            raise AuditLogError(f"seq {record.get('seq')}: unknown encryption {record['enc']!r}")
        if self._cipher is None:
            raise AuditLogKeyError(f"{self.path} is encrypted; set {KEY_ENV} to read it")
        from cryptography.fernet import InvalidToken

        try:
            content = json.loads(self._cipher.decrypt(record["data"].encode("ascii")))
        except (InvalidToken, ValueError) as exc:
            raise AuditLogKeyError(
                f"seq {record.get('seq')}: cannot decrypt (wrong key, or the entry was modified)"
            ) from exc
        plain = {k: v for k, v in record.items() if k not in {"enc", "data"}}
        return {
            **plain,
            "event": content["event"],
            "payload": content["payload"],
            "encrypted": True,
        }

    def raw_entries(self, after_seq: int = 0) -> list[dict[str, Any]]:
        """Entries as stored (ciphertext for encrypted ones); no key needed.

        This is what is hashed, verified and forwarded to the C2.

        Raises:
            AuditLogError: if a line is not valid JSON.
        """
        if not self.path.exists():
            return []
        out: list[dict[str, Any]] = []
        with self.path.open(encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise AuditLogError(f"{self.path}:{lineno}: invalid JSON ({exc})") from exc
                except RecursionError:
                    raise AuditLogError(f"{self.path}:{lineno}: nested too deeply") from None
                if not isinstance(entry, dict):
                    raise AuditLogError(f"{self.path}:{lineno}: not a JSON object")
                if entry.get("seq", 0) > after_seq:
                    out.append(entry)
        return out

    def check(self) -> tuple[bool, str]:
        """Verify the hash chain and explain the first problem found.

        Returns:
            ``(True, summary)`` if intact, else ``(False, description of the break)``.
        """
        try:
            entries = self.raw_entries()
        except AuditLogError as exc:
            return False, str(exc)
        prev, expected_seq = GENESIS_HASH, 1
        for entry in entries:
            seq = entry.get("seq")
            if seq != expected_seq:
                return (
                    False,
                    f"expected seq {expected_seq}, found {seq} (entry missing or reordered)",
                )
            if entry.get("prev_hash") != prev:
                return False, f"seq {seq}: chain broken (prev_hash does not match)"
            if _hash_entry(entry) != entry.get("hash"):
                return False, f"seq {seq}: entry was modified (hash mismatch)"
            prev, expected_seq = entry["hash"], expected_seq + 1
        encrypted = sum(1 for e in entries if "enc" in e)
        suffix = f", {encrypted} encrypted" if encrypted else ""
        return True, f"{len(entries)} entries, chain intact{suffix}"

    def verify(self) -> bool:
        """True if the hash chain is intact."""
        return self.check()[0]
