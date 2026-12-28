# KRYPTONIX automated testing

This suite validates selected implemented components. It is not a certification, a penetration test, or proof that KRYPTONIX is a complete EDR.

## Run locally

```bash
python -m pip install -e '.[dev,identity]'
python scripts/run_tests.py
```

For a direct run without coverage:

```bash
python -m pytest -q
```

The suite covers the shared event schema, local Ed25519 identity bootstrap, detached update-signature verification, gateway ingestion/evidence integrity, and the existing engine tests. Cryptography tests are skipped when the optional `identity` dependency is absent.

## Result meanings

- **PASS**: the test's stated assertion passed in this environment.
- **FAIL**: the assertion failed and needs investigation.
- **SKIPPED**: an optional dependency or prerequisite was unavailable.
- **NOT IMPLEMENTED / NOT TESTED**: the product capability is absent or this suite does not validate it. Never count these as passes.

## Manual validation still required

Run integration tests in isolated, disposable VMs for every supported OS. Validate collector permissions, event completeness, timestamp handling, reconnect/retry behavior, resource use, service lifecycle, upgrade/rollback, access control, and multi-device behavior. Use benign test fixtures and controlled simulations only. Do not run adversary emulation against systems without explicit authorization.

## Known coverage boundaries

This suite does not validate raw Windows ETW collection, macOS Endpoint Security Framework collection, Linux eBPF collection, a production Sigma execution engine, cross-endpoint distributed correlation, local LLM evidence citations, GPU graph performance, managed device enrollment, key revocation/rotation, or production update installation/rollback. These remain separate engineering and acceptance-test work.
