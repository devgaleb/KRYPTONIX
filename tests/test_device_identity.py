import json
import pytest

crypto = pytest.importorskip('cryptography')
from security.device_identity import create_identity, sign_file


def test_identity_creation_and_signature(tmp_path):
    identity_dir = tmp_path / 'identity'
    meta = create_identity(identity_dir)
    assert meta['algorithm'] == 'Ed25519'
    assert meta['device_id']
    assert json.loads((identity_dir / 'device.json').read_text()) == meta
    key_file = identity_dir / 'device_ed25519.pem'
    assert key_file.exists()
    payload = tmp_path / 'artifact.bin'
    payload.write_bytes(b'kryptonix test artifact')
    signature = sign_file(payload, key_file)
    assert signature


def test_identity_refuses_overwrite(tmp_path):
    create_identity(tmp_path / 'identity')
    with pytest.raises(FileExistsError):
        create_identity(tmp_path / 'identity')
