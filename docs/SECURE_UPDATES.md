# Secure identity and updates

`security/device_identity.py` creates a local Ed25519 identity and refuses to overwrite an existing identity. Protect the private key with OS key storage in production; the PEM file implementation is a development bootstrap only. `security/verify_update.py` verifies a detached signature before an installer is allowed to proceed. Production needs a trusted root key, key rotation/revocation, signed manifests, rollback protection, staged rollout, transparency/audit records and reproducible build provenance. Verification is not installation.
