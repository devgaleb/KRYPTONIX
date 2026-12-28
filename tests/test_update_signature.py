import base64
import subprocess
import sys
import pytest

pytest.importorskip('cryptography')
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT = __import__('pathlib').Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'security' / 'verify_update.py'


def public_key_b64(private_key):
    raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def test_update_verifier_accepts_valid_signature(tmp_path):
    artifact = tmp_path / 'release.bin'
    artifact.write_bytes(b'approved test content')
    key = Ed25519PrivateKey.generate()
    signature = tmp_path / 'release.sig'
    signature.write_text(base64.b64encode(key.sign(artifact.read_bytes())).decode())
    result = subprocess.run([sys.executable, str(SCRIPT), str(artifact), str(signature), public_key_b64(key)], capture_output=True, text=True)
    assert result.returncode == 0
    assert 'Signature valid' in result.stdout


def test_update_verifier_rejects_tampered_artifact(tmp_path):
    artifact = tmp_path / 'release.bin'
    artifact.write_bytes(b'original')
    key = Ed25519PrivateKey.generate()
    signature = tmp_path / 'release.sig'
    signature.write_text(base64.b64encode(key.sign(artifact.read_bytes())).decode())
    artifact.write_bytes(b'tampered')
    result = subprocess.run([sys.executable, str(SCRIPT), str(artifact), str(signature), public_key_b64(key)], capture_output=True, text=True)
    assert result.returncode != 0
