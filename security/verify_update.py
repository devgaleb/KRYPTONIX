"""Verify detached Ed25519 update signatures before installation."""
import argparse, base64
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def main():
    p=argparse.ArgumentParser()
    p.add_argument("artifact"); p.add_argument("signature"); p.add_argument("public_key_b64")
    a=p.parse_args()
    key=Ed25519PublicKey.from_public_bytes(base64.b64decode(a.public_key_b64))
    key.verify(base64.b64decode(Path(a.signature).read_text().strip()),Path(a.artifact).read_bytes())
    print("Signature valid. This verifies integrity/authenticity only; it does not install the artifact.")
if __name__=="__main__": main()
