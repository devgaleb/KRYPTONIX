# Operations baseline

## Local development
1. Install Python 3.10+ and Node.js 20+.
2. In `dashboard/`, run `npm ci` (or `npm install` if no lockfile exists).
3. Run `python engine_gateway.py` in one terminal.
4. Run `npm run dev` from `dashboard/` in another terminal.
5. Open `http://127.0.0.1:5173`.

## Health
Run `python scripts/healthcheck.py`. It checks gateway reachability, database status, evidence-chain integrity, engine registry and loopback exposure. It is a diagnostic, not a security certification.

## Data
The SQLite database is local application state. Back it up only after a clean shutdown or using a SQLite-consistent backup method. Define a retention period before collecting real endpoint telemetry. Test restore before relying on evidence for an investigation.

## Deployment
Do not expose the current gateway to a network. It has no multi-user authentication or mutual TLS. Do not put it behind a public reverse proxy. Do not use the demo seed as operational telemetry.

## Secrets and identity
Do not commit private keys. The Ed25519 identity helper is a development bootstrap and does not provide hardware-backed key storage, central enrolment, revocation or a managed trust root.
