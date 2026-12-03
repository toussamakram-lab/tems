"""Commander's-eyes-only evidence: hybrid RSA + AES encryption.

Forensic evidence is encrypted so that only the holder of the Commander's
RSA *private* key can read it. The agent only ever has the *public* key, so a
captured device cannot decrypt its own evidence.

Hybrid scheme (one fresh key per file):

1. A random 256-bit AES key and 96-bit nonce are generated.
2. The data is encrypted with **AES-256-GCM** in streaming chunks, so large
   bundles never stall the agent; GCM authenticates the data (tamper-evident).
3. The AES key is encrypted with the Commander's **RSA public key** using
   **OAEP (MGF1 + SHA-256)**.

Files written for ``<name>``:

``<name>.enc``
    ``b"TEMSENC1"`` (magic) + 12-byte nonce + ciphertext + 16-byte GCM tag.
    The magic and the key fingerprint are authenticated as associated data.
``<name minus extension>.key.enc``
    The RSA-OAEP-encrypted AES key.

Keys: :func:`generate_keypair` creates a 4096-bit pair; the private key is
encrypted with a passphrase unless explicitly told not to. Public keys below
3072 bits are refused.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from tems.safeio import (
    MAX_KEY_BYTES,
    InputError,
    open_private,
    read_bytes_limited,
    secure_mkdir,
    write_private,
)

PUBKEY_ENV = "TEMS_COMMANDER_PUBKEY"
# The name of an environment variable, not a secret.
PASSPHRASE_ENV = "TEMS_COMMANDER_PASSPHRASE"  # noqa: S105  # nosec B105
MAGIC = b"TEMSENC1"
NONCE_BYTES = 12
TAG_BYTES = 16
AES_KEY_BYTES = 32
MIN_RSA_BITS = 3072
DEFAULT_RSA_BITS = 4096
CHUNK_BYTES = 1 << 20
PRIVATE_KEY_NAME = "commander_private.pem"
PUBLIC_KEY_NAME = "commander_public.pem"


class CommanderKeyError(ValueError):
    """A Commander key is missing, invalid, too weak, or does not match."""


class EvidenceDecryptionError(ValueError):
    """Evidence could not be decrypted: wrong key, or the file was modified."""


def _oaep() -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def fingerprint(public_key: rsa.RSAPublicKey) -> str:
    """``SHA256:<hex>`` of the DER SubjectPublicKeyInfo, identifying the key."""
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return "SHA256:" + hashlib.sha256(der).hexdigest()


def load_public_key(path: str | Path) -> rsa.RSAPublicKey:
    """Load and check a Commander public key (PEM).

    Raises:
        CommanderKeyError: if unreadable, not RSA, or shorter than 3072 bits.
    """
    try:
        key = serialization.load_pem_public_key(
            read_bytes_limited(path, MAX_KEY_BYTES, "Commander public key")
        )
    except (InputError, ValueError, TypeError) as exc:
        raise CommanderKeyError(f"cannot load Commander public key {path}: {exc}") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise CommanderKeyError(f"{path} is not an RSA public key")
    if key.key_size < MIN_RSA_BITS:
        raise CommanderKeyError(
            f"{path}: RSA-{key.key_size} is too weak; at least {MIN_RSA_BITS} bits are required"
        )
    return key


def load_public_key_from_env() -> rsa.RSAPublicKey | None:
    """The key at ``$TEMS_COMMANDER_PUBKEY``, or None if the variable is unset."""
    path = os.environ.get(PUBKEY_ENV)
    return load_public_key(path) if path else None


def load_private_key(path: str | Path, passphrase: bytes | None = None) -> rsa.RSAPrivateKey:
    """Load the Commander private key (PEM, optionally passphrase-protected).

    Raises:
        CommanderKeyError: if unreadable, the passphrase is wrong/missing, or not RSA.
    """
    try:
        pem = read_bytes_limited(path, MAX_KEY_BYTES, "Commander private key")
        key = serialization.load_pem_private_key(pem, password=passphrase)
    except (InputError, ValueError, TypeError) as exc:
        # Never echo key material: only the exception type/message from the loader.
        raise CommanderKeyError(f"cannot load private key {path}: {exc}") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CommanderKeyError(f"{path} is not an RSA private key")
    return key


def private_key_is_encrypted(path: str | Path) -> bool:
    """Whether the PEM private key at ``path`` needs a passphrase."""
    return b"ENCRYPTED" in read_bytes_limited(path, MAX_KEY_BYTES, "private key")[:200]


@dataclass(frozen=True)
class KeyPair:
    """Paths and fingerprint of a generated key pair."""

    private_key: Path
    public_key: Path
    fingerprint: str


def generate_keypair(
    out_dir: str | Path,
    passphrase: bytes | None,
    bits: int = DEFAULT_RSA_BITS,
    overwrite: bool = False,
) -> KeyPair:
    """Create ``commander_private.pem`` (mode 0600) and ``commander_public.pem``.

    Args:
        out_dir: Directory for the two files (created if needed).
        passphrase: Encrypts the private key; None stores it unencrypted.
        bits: RSA modulus size (at least 3072).
        overwrite: Replace existing files.

    Raises:
        CommanderKeyError: on weak sizes or existing files without ``overwrite``.
    """
    if bits < MIN_RSA_BITS:
        raise CommanderKeyError(f"RSA keys must be at least {MIN_RSA_BITS} bits")
    out_dir = Path(out_dir)
    private_path, public_path = out_dir / PRIVATE_KEY_NAME, out_dir / PUBLIC_KEY_NAME
    if not overwrite and (private_path.exists() or public_path.exists()):
        raise CommanderKeyError(f"keys already exist in {out_dir}; use --force to replace them")
    secure_mkdir(out_dir, "key directory")

    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    private_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    )
    # Exclusive, no-follow, 0600: a planted symlink can never redirect the private key.
    if overwrite:
        private_path.unlink(missing_ok=True)
    with open_private(private_path, "wb", "Commander private key") as fh:
        fh.write(private_pem)
    write_private(
        public_path,
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        what="Commander public key",
    )
    return KeyPair(private_path, public_path, fingerprint(key.public_key()))


def key_file_for(encrypted_path: Path) -> Path:
    """``x.zip.enc`` -> ``x.key.enc``; ``x.json.enc`` -> ``x.key.enc``."""
    name = encrypted_path.name.removesuffix(".enc")
    stem = name.rsplit(".", 1)[0] if "." in name else name
    return encrypted_path.with_name(stem + ".key.enc")


@dataclass(frozen=True)
class EncryptedEvidence:
    """What :func:`encrypt_for_commander` wrote."""

    data_path: Path
    key_path: Path
    fingerprint: str
    sha256: str
    plaintext_sha256: str


def _chunks(stream: BinaryIO) -> Iterator[bytes]:
    while chunk := stream.read(CHUNK_BYTES):
        yield chunk


def encrypt_for_commander(
    source: BinaryIO, public_key: rsa.RSAPublicKey, data_path: Path
) -> EncryptedEvidence:
    """Encrypt ``source`` to ``data_path`` (and its ``.key.enc``) for the Commander.

    The plaintext is streamed: it is never written to disk by this function.
    """
    aes_key = os.urandom(AES_KEY_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    key_fp = fingerprint(public_key)
    encryptor = Cipher(algorithms.AES(aes_key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(MAGIC + key_fp.encode("ascii"))

    plain_hash, cipher_hash = hashlib.sha256(), hashlib.sha256()
    if not data_path.parent.exists():
        secure_mkdir(data_path.parent, "evidence directory")
    key_path = key_file_for(data_path)
    wrapped = public_key.encrypt(aes_key, _oaep())
    created: list[Path] = []
    try:
        # Claim both names exclusively first, so evidence is never overwritten.
        with open_private(data_path, "wb", "encrypted evidence") as out:
            created.append(data_path)
            with open_private(key_path, "wb", "wrapped evidence key") as kf:
                created.append(key_path)
                kf.write(wrapped)

            def emit(block: bytes) -> None:
                out.write(block)
                cipher_hash.update(block)

            emit(MAGIC + nonce)
            for chunk in _chunks(source):
                plain_hash.update(chunk)
                emit(encryptor.update(chunk))
            emit(encryptor.finalize() + encryptor.tag)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        # No half-written ciphertext or orphaned key file is left behind.
        for path in created:
            path.unlink(missing_ok=True)
        raise
    return EncryptedEvidence(
        data_path=data_path,
        key_path=key_path,
        fingerprint=key_fp,
        sha256=cipher_hash.hexdigest(),
        plaintext_sha256=plain_hash.hexdigest(),
    )


def decrypt_evidence(
    data_path: Path, private_key: rsa.RSAPrivateKey, output: Path, key_path: Path | None = None
) -> str:
    """Decrypt ``data_path`` to ``output`` and return the plaintext SHA-256.

    The output is only kept if the GCM tag verifies; otherwise it is deleted.

    Raises:
        EvidenceDecryptionError: wrong private key, or a modified/corrupted file.
    """
    key_path = key_path or key_file_for(data_path)
    try:
        aes_key = private_key.decrypt(key_path.read_bytes(), _oaep())
    except (OSError, ValueError) as exc:
        raise EvidenceDecryptionError(
            f"cannot unwrap {key_path}: not encrypted for this private key ({exc})"
        ) from exc

    size = data_path.stat().st_size
    header = len(MAGIC) + NONCE_BYTES
    if size < header + TAG_BYTES:
        raise EvidenceDecryptionError(f"{data_path} is truncated")
    plain_hash = hashlib.sha256()
    # Unverified plaintext goes to a private, exclusively created temp file that is
    # deleted unless the GCM tag verifies.
    tmp = output.with_name(f".{output.name}.{os.urandom(6).hex()}.partial")
    try:
        with data_path.open("rb") as src, open_private(tmp, "wb", "decrypted evidence") as out:
            if src.read(len(MAGIC)) != MAGIC:
                raise EvidenceDecryptionError(f"{data_path} is not TEMS-encrypted evidence")
            nonce = src.read(NONCE_BYTES)
            src.seek(size - TAG_BYTES)
            tag = src.read(TAG_BYTES)
            src.seek(header)
            decryptor = Cipher(algorithms.AES(aes_key), modes.GCM(nonce, tag)).decryptor()
            decryptor.authenticate_additional_data(
                MAGIC + fingerprint(private_key.public_key()).encode("ascii")
            )
            remaining = size - header - TAG_BYTES
            while remaining:
                chunk = src.read(min(CHUNK_BYTES, remaining))
                remaining -= len(chunk)
                block = decryptor.update(chunk)
                plain_hash.update(block)
                out.write(block)
            out.write(decryptor.finalize())  # raises InvalidTag if anything was modified
    except InvalidTag as exc:
        tmp.unlink(missing_ok=True)
        raise EvidenceDecryptionError(
            f"{data_path} failed authentication: it was modified or is corrupted"
        ) from exc
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, output)
    return plain_hash.hexdigest()
