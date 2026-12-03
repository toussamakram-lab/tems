"""Forward-secure MACs for the audit log (Schneier & Kelsey style).

The hash chain detects *edits* to the log, but an attacker who can write the
file could rebuild the whole chain. A device-held signing key would not stop
them either: root can read it. Forward security solves this:

* At provisioning, a random 256-bit key K0 is generated. A copy is exported
  for the auditor / C2 and **removed from the device**; the device keeps only
  its *current* key in a state file.
* Entry *i* is authenticated with HMAC-SHA256 under K_i, then the key evolves
  K_{i+1} = SHA-256("TEMS-FS-MAC-evolve-v1" || K_i) and K_i is overwritten.

Because the evolution is one-way, an attacker who compromises the device at
entry *t* learns only K_t: every entry before *t* stays unforgeable, and
deleting or altering one breaks its MAC or leaves a gap in the MAC indices.
Only the holder of K0 (the auditor) can verify the whole log.

Limits: entries written *after* a compromise can be forged; truncating the
most recent entries is caught by comparing with the copy already synced to
the C2 (``tems sync`` checks this). Overwriting a file on flash storage may not
physically erase the old key; full-disk encryption covers that residue.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from tems.safeio import (
    MAX_STATE_BYTES,
    InputError,
    load_json_limited,
    secure_mkdir,
    write_private,
)

STATE_ENV = "TEMS_AUDIT_MAC_STATE"
KEY_BYTES = 32
_MAC_DOMAIN = b"TEMS-FS-MAC-v1\n"
_EVOLVE_DOMAIN = b"TEMS-FS-MAC-evolve-v1\n"
#: Longest run of key evolutions a verifier will perform for one entry.
MAX_EVOLUTION_GAP = 1_000_000


class MacStateError(ValueError):
    """The forward-secure MAC state is missing, corrupted or inconsistent."""


def evolve(key: bytes) -> bytes:
    """The next key: one-way, so past keys cannot be recomputed from it."""
    return hashlib.sha256(_EVOLVE_DOMAIN + key).digest()


def entry_mac(key: bytes, record_hash: str) -> str:
    """HMAC-SHA256 of an entry's chain hash under ``key``."""
    return hmac.new(key, _MAC_DOMAIN + record_hash.encode("ascii"), hashlib.sha256).hexdigest()


class MacState:
    """The device-side state: the *current* key and its index, nothing older."""

    def __init__(self, path: str | Path) -> None:
        """Bind to a state file (created by :func:`provision`)."""
        self.path = Path(path)

    def load(self) -> tuple[int, bytes]:
        """``(index, current key)``.

        Raises:
            MacStateError: if the state is unreadable or malformed.
        """
        try:
            data = load_json_limited(self.path, MAX_STATE_BYTES, "audit MAC state")
        except InputError as exc:
            raise MacStateError(str(exc)) from None
        try:
            index, key = int(data["index"]), bytes.fromhex(str(data["key"]))
        except (KeyError, TypeError, ValueError):
            raise MacStateError(f"{self.path} is not a valid audit MAC state") from None
        if index < 0 or len(key) != KEY_BYTES:
            raise MacStateError(f"{self.path} is not a valid audit MAC state")
        return index, key

    def save(self, index: int, key: bytes) -> None:
        """Atomically replace the state (the previous key is overwritten)."""
        write_private(
            self.path,
            json.dumps({"version": 1, "index": index, "key": key.hex()}),
            what="audit MAC state",
        )


def provision(state_path: str | Path, export_path: str | Path) -> None:
    """Create a fresh K0: device state at ``state_path``, auditor copy at ``export_path``.

    Raises:
        MacStateError: if either file already exists (never silently re-key).
    """
    state_path, export_path = Path(state_path), Path(export_path)
    for existing in (state_path, export_path):
        if existing.exists() or existing.is_symlink():
            raise MacStateError(f"{existing} already exists; refusing to overwrite a MAC key")
    for parent in {state_path.parent, export_path.parent}:
        if not parent.exists():
            secure_mkdir(parent, "key directory")
    k0 = os.urandom(KEY_BYTES)
    write_private(export_path, k0.hex() + "\n", overwrite=False, what="audit MAC initial key")
    MacState(state_path).save(0, k0)


def load_initial_key(path: str | Path) -> bytes:
    """Read an exported K0 (hex).

    Raises:
        MacStateError: if unreadable or malformed.
    """
    from tems.safeio import MAX_KEY_BYTES, read_text_limited

    try:
        key = bytes.fromhex(read_text_limited(path, MAX_KEY_BYTES, "audit MAC key").strip())
    except (InputError, ValueError) as exc:
        raise MacStateError(f"cannot read audit MAC key {path}: {exc}") from None
    if len(key) != KEY_BYTES:
        raise MacStateError(f"{path} does not contain a {KEY_BYTES}-byte key")
    return key


_HEX = frozenset("0123456789abcdef")


def _is_hex64(value: object) -> bool:
    """A lowercase hex SHA-256 / HMAC-SHA256 digest."""
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX


def verify_macs(records: Iterable[dict[str, Any]], initial_key: bytes) -> tuple[bool, str]:
    """Check every entry's forward-secure MAC with the auditor's K0.

    Entries before the first MAC'd entry (a log upgraded to MACs) are reported
    but accepted; after it, every entry must carry a MAC with consecutive
    indices, so inserted, deleted or reordered entries are detected.
    """
    key, index, macced, legacy = initial_key, 0, 0, 0
    for record in records:
        seq = record.get("seq")
        if "mac" not in record:
            if macced:
                return False, f"seq {seq}: entry without a MAC after MAC protection began"
            legacy += 1
            continue
        mac_index = record.get("mac_i")
        if not isinstance(mac_index, int) or isinstance(mac_index, bool):
            return False, f"seq {seq}: malformed MAC index"
        if macced and mac_index != index:
            return False, (
                f"seq {seq}: MAC index {mac_index}, expected {index} "
                "(entries were removed, inserted or reordered)"
            )
        if mac_index < index or mac_index - index > MAX_EVOLUTION_GAP:
            return False, f"seq {seq}: implausible MAC index {mac_index}"
        while index < mac_index:  # only before the first MAC'd entry of an upgraded log
            key, index = evolve(key), index + 1
        record_hash, mac = record.get("hash"), record.get("mac")
        if not (_is_hex64(record_hash) and _is_hex64(mac)):
            # Found by fuzzing: non-ASCII values crashed encode()/compare_digest().
            return False, f"seq {seq}: malformed hash or MAC (entry forged or corrupted)"
        if not hmac.compare_digest(entry_mac(key, str(record_hash)), str(mac)):
            return False, f"seq {seq}: MAC does not verify (entry forged or altered)"
        key, index, macced = evolve(key), index + 1, macced + 1
    if not macced:
        return False, "no entry carries a forward-secure MAC"
    note = f" ({legacy} earlier entries predate MAC protection)" if legacy else ""
    return True, f"{macced} entries authenticated with forward-secure MACs{note}"
