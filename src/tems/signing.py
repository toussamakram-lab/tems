"""Ed25519 signing of plugin files (supply-chain protection).

A plugin runs with the agent's privileges, often root, so TEMS can require
that every ``--plugin-dir`` plugin is signed by a trusted key:

* ``tems generate-plugin-keys`` creates an Ed25519 key pair (keep the private
  key offline, with whoever approves plugins). The private key is encrypted
  with a passphrase (PKCS#8, AES-256) unless ``--no-passphrase`` is given.
  The same key format signs the installation manifest (``tems.integrity``).
* ``tems sign-plugin plugin.py --key plugin_signing_private.pem`` writes
  ``plugin.py.sig``.
* With ``TEMS_PLUGIN_PUBKEY`` set (the base64 public key), the loader refuses
  any plugin whose signature is missing or invalid.

What is signed is not the bare file, but::

    b"TEMS-PLUGIN-SIGNATURE-v1\\n" + <file name, UTF-8> + b"\\n" + SHA-256(content)

The prefix gives domain separation (a TEMS signature is useless elsewhere and
vice versa) and the file name binds the signature to that plugin, so a signed
plugin cannot be renamed to stand in for another one. ``.sig`` files hold the
64-byte signature, base64-encoded.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from tems.safeio import (
    MAX_KEY_BYTES,
    InputError,
    open_private,
    read_bytes_limited,
    read_text_limited,
    secure_mkdir,
    write_private,
)

PUBKEY_ENV = "TEMS_PLUGIN_PUBKEY"
#: Passphrase of the plugin/installation signing key, for non-interactive signing.
PASSPHRASE_ENV = "TEMS_SIGNING_PASSPHRASE"  # noqa: S105  # nosec B105
SIGNATURE_SUFFIX = ".sig"
DOMAIN = b"TEMS-PLUGIN-SIGNATURE-v1\n"
PRIVATE_KEY_NAME = "plugin_signing_private.pem"
PUBLIC_KEY_NAME = "plugin_signing_public.txt"
#: Plugins are small Python files; anything bigger is refused.
MAX_PLUGIN_BYTES = 4 * 1024 * 1024
MAX_SIGNATURE_BYTES = 1024


class PluginSignatureError(ValueError):
    """A key or signature is missing, malformed, or does not verify."""


def signed_message(file_name: str, content: bytes) -> bytes:
    """The exact bytes an Ed25519 plugin signature covers."""
    return DOMAIN + file_name.encode("utf-8") + b"\n" + hashlib.sha256(content).digest()


def signature_path(plugin: Path) -> Path:
    """``plugin.py`` -> ``plugin.py.sig``."""
    return plugin.with_name(plugin.name + SIGNATURE_SUFFIX)


def _decode_32_or_64(value: str, size: int, what: str) -> bytes:
    """Decode base64 (standard or URL-safe) or hex; require exactly ``size`` bytes."""
    text = "".join(value.split())
    candidates: list[bytes] = []
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        with contextlib.suppress(binascii.Error, ValueError):
            candidates.append(decoder(text + "=" * (-len(text) % 4)))
    with contextlib.suppress(ValueError):
        candidates.append(bytes.fromhex(text))
    for raw in candidates:
        if len(raw) == size:
            return raw
    raise PluginSignatureError(f"{what} must be {size} bytes, base64 or hex encoded")


def public_key_from_string(value: str) -> Ed25519PublicKey:
    """Parse an Ed25519 public key given as base64/hex of its 32 raw bytes.

    Raises:
        PluginSignatureError: if malformed.
    """
    return Ed25519PublicKey.from_public_bytes(
        _decode_32_or_64(value, 32, f"{PUBKEY_ENV} (Ed25519 public key)")
    )


def public_key_to_string(key: Ed25519PublicKey) -> str:
    """Base64 of the 32 raw public-key bytes (the ``TEMS_PLUGIN_PUBKEY`` format)."""
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def verification_key_from_env() -> Ed25519PublicKey | None:
    """The trusted plugin key from ``TEMS_PLUGIN_PUBKEY``, or None if unset.

    A set but malformed value raises instead of falling back to "unsigned
    allowed": a typo must never silently disable verification.

    Raises:
        PluginSignatureError: if the variable is set but not a valid key.
    """
    value = os.environ.get(PUBKEY_ENV, "")
    if not value.strip():
        return None
    return public_key_from_string(value)


def verify_plugin(
    file_name: str, content: bytes, signature_text: str, key: Ed25519PublicKey
) -> None:
    """Check ``signature_text`` over ``content`` for ``file_name``.

    Raises:
        PluginSignatureError: if malformed or invalid.
    """
    signature = _decode_32_or_64(signature_text, 64, "plugin signature")
    try:
        key.verify(signature, signed_message(file_name, content))
    except InvalidSignature:
        raise PluginSignatureError(
            "signature does not verify: the plugin was modified, renamed, or signed "
            "with a different key"
        ) from None


@dataclass(frozen=True)
class PluginKeyPair:
    """Where :func:`generate_plugin_keypair` wrote the keys."""

    private_key: Path
    public_key: Path
    public_key_string: str


def generate_plugin_keypair(
    out_dir: str | Path, passphrase: bytes | None = None, overwrite: bool = False
) -> PluginKeyPair:
    """Create ``plugin_signing_private.pem`` (0600) and ``plugin_signing_public.txt``.

    Args:
        out_dir: Directory for the two files (created if needed).
        passphrase: Encrypts the private key (PKCS#8, AES-256); None stores it unencrypted.
        overwrite: Replace existing files.

    Raises:
        PluginSignatureError: if the files exist and ``overwrite`` is False.
    """
    out_dir = Path(out_dir)
    private_path, public_path = out_dir / PRIVATE_KEY_NAME, out_dir / PUBLIC_KEY_NAME
    if not overwrite and (private_path.exists() or public_path.exists()):
        raise PluginSignatureError(f"keys already exist in {out_dir}; use --force to replace")
    secure_mkdir(out_dir, "key directory")
    key = Ed25519PrivateKey.generate()  # uses the OS CSPRNG
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    )
    if overwrite:
        private_path.unlink(missing_ok=True)
    with open_private(private_path, "wb", "plugin signing key") as fh:  # O_EXCL, no symlinks
        fh.write(pem)
    public_string = public_key_to_string(key.public_key())
    write_private(public_path, public_string + "\n", what="plugin public key")
    return PluginKeyPair(private_path, public_path, public_string)


def signing_key_is_encrypted(path: str | Path) -> bool:
    """Whether the PEM signing key at ``path`` needs a passphrase.

    Raises:
        PluginSignatureError: if the file cannot be read.
    """
    try:
        pem = read_bytes_limited(path, MAX_KEY_BYTES, "signing key")
    except InputError as exc:
        raise PluginSignatureError(str(exc)) from None
    return b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in pem


def load_signing_key(path: str | Path, passphrase: bytes | None = None) -> Ed25519PrivateKey:
    """Load an Ed25519 signing key (PEM, optionally passphrase-protected).

    Raises:
        PluginSignatureError: if unreadable, the passphrase is wrong or missing, or
            the key is not Ed25519.
    """
    try:
        pem = read_bytes_limited(path, MAX_KEY_BYTES, "signing key")
        key = serialization.load_pem_private_key(pem, password=passphrase)
    except InputError as exc:
        raise PluginSignatureError(str(exc)) from None
    except (ValueError, TypeError) as exc:
        # Never echo key material: only the loader's message ("bad decrypt", ...).
        raise PluginSignatureError(f"cannot load signing key {path}: {exc}") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise PluginSignatureError(f"{path} is not an Ed25519 private key")
    return key


def sign_plugin(
    plugin: str | Path, private_key_path: str | Path, passphrase: bytes | None = None
) -> Path:
    """Sign ``plugin`` and write ``<plugin>.sig``; return its path.

    Raises:
        PluginSignatureError: if the key or plugin cannot be read.
    """
    plugin = Path(plugin)
    try:
        content = read_bytes_limited(plugin, MAX_PLUGIN_BYTES, "plugin")
    except InputError as exc:
        raise PluginSignatureError(str(exc)) from None
    key = load_signing_key(private_key_path, passphrase)
    signature = key.sign(signed_message(plugin.name, content))
    sig_path = signature_path(plugin)
    write_private(sig_path, base64.b64encode(signature).decode("ascii") + "\n", what="signature")
    return sig_path


def read_signature(plugin: Path) -> str:
    """The ``.sig`` text next to ``plugin``.

    Raises:
        PluginSignatureError: if it is missing or unreadable.
    """
    try:
        return read_text_limited(signature_path(plugin), MAX_SIGNATURE_BYTES, "plugin signature")
    except InputError as exc:
        raise PluginSignatureError(f"no usable signature: {exc}") from None
