"""Commander's-eyes-only evidence: RSA-OAEP + AES-256-GCM hybrid encryption."""

import hashlib
import io
import json
import os
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from typer.testing import CliRunner

from tems.cli import app
from tems.commander import (
    CHUNK_BYTES,
    CommanderKeyError,
    EvidenceDecryptionError,
    decrypt_evidence,
    encrypt_for_commander,
    fingerprint,
    generate_keypair,
    load_private_key,
    load_public_key,
    private_key_is_encrypted,
)
from tems.executor import ActionContext, ActionExecutor

PASSPHRASE = b"correct horse battery staple"
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    return generate_keypair(tmp_path_factory.mktemp("keys"), PASSPHRASE, bits=3072)


@pytest.fixture(scope="module")
def private_key(keys):
    return load_private_key(keys.private_key, PASSPHRASE)


@pytest.fixture
def fake_host(mocker):
    proc = SimpleNamespace(info={"pid": 1, "ppid": 0, "name": "init", "username": "root",
                                 "cmdline": ["/sbin/init"]})  # fmt: skip
    mocker.patch("tems.executor.psutil.process_iter", return_value=[proc])
    mocker.patch("tems.executor.psutil.net_connections", return_value=[])


def write_pem(path, key):
    path.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))  # fmt: skip
    return path


# -- keys ---------------------------------------------------------------------------


def test_generated_pair(keys, private_key):
    assert keys.private_key.name == "commander_private.pem"
    assert private_key_is_encrypted(keys.private_key)
    assert fingerprint(private_key.public_key()) == keys.fingerprint
    assert keys.fingerprint == fingerprint(load_public_key(keys.public_key))
    if os.name == "posix":
        assert keys.private_key.stat().st_mode & 0o077 == 0


def test_private_key_needs_its_passphrase(keys):
    with pytest.raises(CommanderKeyError):
        load_private_key(keys.private_key, None)
    with pytest.raises(CommanderKeyError):
        load_private_key(keys.private_key, b"wrong")


def test_existing_keys_are_not_overwritten(keys):
    with pytest.raises(CommanderKeyError, match="already exist"):
        generate_keypair(keys.private_key.parent, PASSPHRASE, bits=3072)


def test_weak_and_non_rsa_keys_are_refused(tmp_path):
    with pytest.raises(CommanderKeyError, match="at least 3072"):
        generate_keypair(tmp_path, None, bits=2048)
    weak = write_pem(tmp_path / "weak.pem", rsa.generate_private_key(65537, 2048))
    with pytest.raises(CommanderKeyError, match="too weak"):
        load_public_key(weak)
    ecc = write_pem(tmp_path / "ec.pem", ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(CommanderKeyError, match="not an RSA"):
        load_public_key(ecc)


# -- hybrid encryption --------------------------------------------------------------


def test_roundtrip_multi_chunk(tmp_path, keys, private_key):
    data = os.urandom(CHUNK_BYTES * 2 + 12345)
    info = encrypt_for_commander(io.BytesIO(data), load_public_key(keys.public_key),
                                 tmp_path / "x.zip.enc")  # fmt: skip
    assert info.key_path.name == "x.key.enc"
    raw = info.data_path.read_bytes()
    assert raw.startswith(b"TEMSENC1") and data[:64] not in raw
    assert info.sha256 == hashlib.sha256(raw).hexdigest()
    assert info.plaintext_sha256 == hashlib.sha256(data).hexdigest()

    out = tmp_path / "x.zip"
    assert decrypt_evidence(info.data_path, private_key, out) == info.plaintext_sha256
    assert out.read_bytes() == data


def test_tampering_is_detected_and_nothing_is_released(tmp_path, keys, private_key):
    public = load_public_key(keys.public_key)
    info = encrypt_for_commander(io.BytesIO(b"secret evidence" * 1000), public,
                                 tmp_path / "e.zip.enc")  # fmt: skip
    raw = bytearray(info.data_path.read_bytes())
    raw[100] ^= 0x01
    info.data_path.write_bytes(bytes(raw))
    out = tmp_path / "e.zip"
    with pytest.raises(EvidenceDecryptionError, match="failed authentication"):
        decrypt_evidence(info.data_path, private_key, out)
    assert not out.exists() and not list(tmp_path.glob("*.partial"))


def test_wrong_private_key(tmp_path, keys):
    info = encrypt_for_commander(io.BytesIO(b"x"), load_public_key(keys.public_key),
                                 tmp_path / "w.zip.enc")  # fmt: skip
    other = rsa.generate_private_key(65537, 3072)
    with pytest.raises(EvidenceDecryptionError, match="not encrypted for this private key"):
        decrypt_evidence(info.data_path, other, tmp_path / "w.zip")


def test_never_overwrites_existing_ciphertext(tmp_path, keys):
    target = tmp_path / "dup.zip.enc"
    target.write_bytes(b"older evidence")
    with pytest.raises(FileExistsError):
        encrypt_for_commander(io.BytesIO(b"x"), load_public_key(keys.public_key), target)


# -- executor -----------------------------------------------------------------------

CONTEXT = ActionContext(anomaly_seq=9, phase="emcon", score=1.0, summary="C2 beacon",
                        mitre_id="T1071.001", mitre_name="Web Protocols")  # fmt: skip


def test_forensics_writes_only_ciphertext(tmp_path, keys, private_key, fake_host):
    executor = ActionExecutor(dry_run=False, evidence_dir=tmp_path / "ev",
                              commander_pubkey=keys.public_key)  # fmt: skip
    result = executor.execute("capture_forensics", context=CONTEXT)
    assert result.executed

    files = sorted(p.name for p in (tmp_path / "ev").iterdir())
    assert len(files) == 2
    assert files[0].endswith("_9.key.enc") and files[1].endswith("_9.zip.enc")
    assert not any(p.is_dir() for p in (tmp_path / "ev").iterdir())  # no plaintext bundle

    meta = result.metadata
    assert meta["encrypted_for"] == keys.fingerprint
    assert meta["encryption"] == "RSA-OAEP-SHA256 + AES-256-GCM"
    assert result.to_dict()["metadata"]["key_file"].endswith(".key.enc")
    enc = tmp_path / "ev" / files[1]
    assert result.sha256 == hashlib.sha256(enc.read_bytes()).hexdigest()

    out = tmp_path / "bundle.zip"
    assert decrypt_evidence(enc, private_key, out) == meta["plaintext_sha256"]
    with zipfile.ZipFile(out) as zf:
        names = sorted(n.split("/")[-1] for n in zf.namelist())
        manifest = json.loads(
            next(zf.read(n) for n in zf.namelist() if n.endswith("manifest.json"))
        )
    assert names == ["connections.txt", "manifest.json", "processes.txt"]
    assert manifest["anomaly"]["seq"] == 9
    assert manifest["anomaly"]["mitre_attack"] == {"id": "T1071.001", "name": "Web Protocols"}


def test_dry_run_mentions_the_key_and_writes_nothing(tmp_path, keys):
    executor = ActionExecutor(evidence_dir=tmp_path / "ev", commander_pubkey=keys.public_key)
    result = executor.execute("capture_forensics", context=CONTEXT)
    assert result.dry_run and keys.fingerprint in result.detail
    assert result.artifact.endswith(".zip.enc")
    assert not (tmp_path / "ev").exists()


def test_snapshot_is_encrypted_too(tmp_path, keys, fake_host):
    executor = ActionExecutor(dry_run=False, evidence_dir=tmp_path,
                              commander_pubkey=keys.public_key)  # fmt: skip
    result = executor.execute("snapshot_evidence")
    assert result.artifact.endswith(".json.enc") and result.metadata["encrypted_for"]
    assert not list(tmp_path.glob("*.json"))


def test_key_from_environment(tmp_path, keys, monkeypatch):
    monkeypatch.setenv("TEMS_COMMANDER_PUBKEY", str(keys.public_key))
    assert ActionExecutor().commander_fingerprint == keys.fingerprint
    assert ActionExecutor(commander_pubkey="").commander_key is None  # explicit opt-out


def test_bad_key_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("TEMS_COMMANDER_PUBKEY", str(tmp_path / "missing.pem"))
    with pytest.raises(CommanderKeyError):
        ActionExecutor()


# -- CLI ----------------------------------------------------------------------------


def test_cli_generate_keys_and_decrypt(tmp_path, fake_host):
    env = {"TEMS_COMMANDER_PASSPHRASE": "s3cret pass", "COLUMNS": "200"}
    made = runner.invoke(app, ["generate-keys", "--out-dir", str(tmp_path / "k"),
                               "--bits", "3072"], env=env)  # fmt: skip
    assert made.exit_code == 0, made.output
    assert "SHA256:" in made.output and "Commander only" in made.output
    again = runner.invoke(app, ["generate-keys", "--out-dir", str(tmp_path / "k"),
                                "--bits", "3072"], env=env)  # fmt: skip
    assert again.exit_code == 2

    executor = ActionExecutor(dry_run=False, evidence_dir=tmp_path / "ev",
                              commander_pubkey=tmp_path / "k" / "commander_public.pem")  # fmt: skip
    enc = executor.execute("capture_forensics", context=CONTEXT).artifact
    priv = str(tmp_path / "k" / "commander_private.pem")

    wrong = runner.invoke(app, ["decrypt-evidence", enc, "--key", priv],
                          env={"TEMS_COMMANDER_PASSPHRASE": "nope"})  # fmt: skip
    assert wrong.exit_code == 2

    ok = runner.invoke(app, ["decrypt-evidence", enc, "--key", priv, "-o",
                             str(tmp_path / "out.zip")], env=env)  # fmt: skip
    assert ok.exit_code == 0, ok.output
    assert zipfile.is_zipfile(tmp_path / "out.zip")
    digest = hashlib.sha256((tmp_path / "out.zip").read_bytes()).hexdigest()
    assert digest in ok.output


def test_cli_decrypt_detects_tampering(tmp_path, keys, fake_host):
    executor = ActionExecutor(dry_run=False, evidence_dir=tmp_path,
                              commander_pubkey=keys.public_key)  # fmt: skip
    enc = executor.execute("capture_forensics", context=CONTEXT).artifact
    path = Path(enc)
    data = bytearray(path.read_bytes())
    data[-20] ^= 0xFF
    path.write_bytes(bytes(data))
    result = runner.invoke(app, ["decrypt-evidence", enc, "--key", str(keys.private_key)],
                           env={"TEMS_COMMANDER_PASSPHRASE": PASSPHRASE.decode()})  # fmt: skip
    assert result.exit_code == 1 and "modified" in result.output


def test_cli_run_refuses_a_bad_commander_key(policy_path, tmp_path):
    result = runner.invoke(app, ["run", "--config", str(policy_path), "--synthetic",
                                 "--audit-log", str(tmp_path / "a.jsonl")],
                           env={"TEMS_COMMANDER_PUBKEY": str(tmp_path / "nope.pem")})  # fmt: skip
    assert result.exit_code == 2 and "Commander public key" in result.output
