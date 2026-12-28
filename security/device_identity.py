"""Local device identity bootstrap using Ed25519 (requires cryptography package)."""
import base64, json, os, socket, uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

def create_identity(directory="state/identity"):
    d=Path(directory); d.mkdir(parents=True,exist_ok=True)
    key_path=d/"device_ed25519.pem"; meta_path=d/"device.json"
    if key_path.exists() or meta_path.exists():
        raise FileExistsError("Identity already exists; refusing to overwrite it.")
    key=Ed25519PrivateKey.generate()
    pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    key_path.write_bytes(pem); os.chmod(key_path,0o600)
    pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    meta={"device_id":str(uuid.uuid4()),"hostname":socket.gethostname(),
          "algorithm":"Ed25519","public_key_b64":base64.b64encode(pub).decode()}
    meta_path.write_text(json.dumps(meta,indent=2))
    return meta

def sign_file(path, private_key_path):
    key=serialization.load_pem_private_key(Path(private_key_path).read_bytes(),password=None)
    payload=Path(path).read_bytes()
    return base64.b64encode(key.sign(payload)).decode()
