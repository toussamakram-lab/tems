"""Self-integrity: detect tampering with TEMS's own installed files.

``tems sign-installation --key <ed25519 private key>`` (run at release or
deployment time) precompiles the package's bytecode, then writes
``_integrity.json``, a manifest of SHA-256 hashes for *every* file in the
installed ``tems`` package, including ``__pycache__/*.pyc``, and signs it
(``_integrity.json.sig``, Ed25519, same key format as plugin signing).

With ``TEMS_INTEGRITY_PUBKEY`` set, ``tems run`` verifies the signature and
every hash before doing anything, and refuses to start if a file was
modified, removed, or **added** (a dropped-in module or a planted ``.pyc``,
which Python would load instead of the source, are both caught).

Limits (stated plainly): an attacker with root can also modify this checker,
the Python interpreter or the environment, so this raises the bar and catches
accidental or partial tampering; it does not replace OS-level protection
(secure boot, read-only system partition, application allow-listing).
Re-run ``sign-installation`` after upgrading TEMS or Python.
"""

from __future__ import annotations

import base64
import compileall
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from tems import __version__
from tems.safeio import MAX_KEY_BYTES, InputError, read_bytes_limited, write_private
from tems.signing import PluginSignatureError, public_key_from_string

PUBKEY_ENV = "TEMS_INTEGRITY_PUBKEY"
MANIFEST_NAME = "_integrity.json"
SIGNATURE_NAME = MANIFEST_NAME + ".sig"
DOMAIN = b"TEMS-INTEGRITY-v1\n"
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
#: Files never covered: the manifest and its signature themselves.
_EXCLUDED = {MANIFEST_NAME, SIGNATURE_NAME}


class IntegrityError(ValueError):
    """The installation could not be signed or does not verify."""


def package_root() -> Path:
    """Directory of the installed ``tems`` package."""
    return Path(__file__).resolve().parent


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _files(root: Path) -> dict[str, Path]:
    """Every regular file under ``root`` (relative POSIX path -> path)."""
    found: dict[str, Path] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            found[path.relative_to(root).as_posix()] = path  # reported: never trusted
        elif path.is_file() and path.name not in _EXCLUDED:
            found[path.relative_to(root).as_posix()] = path
    return found


def build_manifest(root: Path) -> dict[str, Any]:
    """Hashes of every file under ``root``."""
    return {
        "version": 1,
        "tems_version": __version__,
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "files": {rel: _sha256(p) for rel, p in _files(root).items() if not p.is_symlink()},
    }


def _message(manifest_bytes: bytes) -> bytes:
    return DOMAIN + hashlib.sha256(manifest_bytes).digest()


def sign_installation(private_key_path: str | Path, root: Path | None = None) -> Path:
    """Precompile bytecode, write the manifest of ``root`` and sign it.

    Raises:
        IntegrityError: if the key is unusable or files cannot be written.
    """
    root = root or package_root()
    try:
        pem = read_bytes_limited(private_key_path, MAX_KEY_BYTES, "signing key")
        key = serialization.load_pem_private_key(pem, password=None)
    except (InputError, ValueError, TypeError) as exc:
        raise IntegrityError(f"cannot load signing key {private_key_path}: {exc}") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise IntegrityError(f"{private_key_path} is not an Ed25519 private key")
    # Compile now so the .pyc files Python will load are covered by the manifest.
    compileall.compile_dir(str(root), quiet=1, force=True)
    manifest_bytes = json.dumps(build_manifest(root), sort_keys=True, indent=1).encode("utf-8")
    signature = key.sign(_message(manifest_bytes))
    write_private(root / MANIFEST_NAME, manifest_bytes, what="integrity manifest")
    write_private(
        root / SIGNATURE_NAME,
        base64.b64encode(signature).decode("ascii") + "\n",
        what="integrity signature",
    )
    for name in _EXCLUDED:  # readable by the (possibly non-root) agent
        os.chmod(root / name, 0o644)
    return root / MANIFEST_NAME


def verify_installation(key: Ed25519PublicKey, root: Path | None = None) -> list[str]:
    """Problems found (empty list: the installation is intact and signed).

    Never raises for tampering: every finding is returned so the operator sees
    the full picture.
    """
    root = root or package_root()
    try:
        manifest_bytes = read_bytes_limited(
            root / MANIFEST_NAME, MAX_MANIFEST_BYTES, "integrity manifest"
        )
        sig_text = read_bytes_limited(root / SIGNATURE_NAME, 1024, "integrity signature")
        signature = base64.b64decode(sig_text.strip(), validate=True)
    except (InputError, ValueError) as exc:
        return [f"installation is not signed or the signature is unreadable: {exc}"]
    try:
        key.verify(signature, _message(manifest_bytes))
    except InvalidSignature:
        return ["integrity manifest signature does not verify (manifest tampered or wrong key)"]
    try:
        manifest = json.loads(manifest_bytes)
        expected: dict[str, str] = dict(manifest["files"])
    except (ValueError, KeyError, TypeError):
        return ["integrity manifest is malformed"]

    problems: list[str] = []
    actual = _files(root)
    for rel, path in actual.items():
        if path.is_symlink():
            problems.append(f"unexpected symlink: {rel}")
        elif rel not in expected:
            problems.append(f"unexpected file (not in the signed manifest): {rel}")
        elif _sha256(path) != expected[rel]:
            problems.append(f"modified: {rel}")
    problems += [f"missing: {rel}" for rel in sorted(set(expected) - set(actual))]
    return problems


def verify_from_env(root: Path | None = None) -> tuple[bool, list[str]]:
    """``(enforced, problems)``: enforcement is on when ``TEMS_INTEGRITY_PUBKEY`` is set.

    A set but malformed key is itself a problem (fail closed).
    """
    value = os.environ.get(PUBKEY_ENV, "").strip()
    if not value:
        return False, []
    try:
        key = public_key_from_string(value)
    except PluginSignatureError as exc:
        return True, [f"{PUBKEY_ENV} is invalid: {exc}"]
    return True, verify_installation(key, root)
