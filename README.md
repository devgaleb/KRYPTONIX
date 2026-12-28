# KRYPTONIX
**LOCAL-FIRST DEFENSIVE INTELLIGENCE // BUILD 0.3**

KRYPTONIX is an open-source defensive security research platform. This upgrade adds a runnable local intelligence gateway, custom event-correlation engines, an explainable rule-scoring layer, a hash-linked evidence ledger, an OpenTelemetry JSON log receiver, optional RSigma/YARA-X command adapters, and a redesigned live command dashboard.

> **Honest capability boundary:** this is a functional local development/research build, not a finished commercial EDR or antivirus product. It ingests structured events submitted to its local API. It does not silently install operating-system agents, monitor every process, intercept network traffic, quarantine files, or remotely control devices. External RSigma and YARA-X functions activate only when the corresponding tools and local rules are installed.

## What works in this build

### Native KRYPTONIX engines
- **EventWeave Fusion:** normalises structured telemetry and evaluates time-windowed event rules.
- **Explainable Risk Engine (XRE):** produces deterministic scores with a human-readable explanation and source event references.
- **Baseline Drift Sentinel:** compares recent event volume with a prior observation window and emits an advisory drift signal when enough baseline data exists.
- **Signal Mesh Correlator:** creates endpoint → event → detection relationship data for investigation visualisation.
- **Provenance Ledger:** stores hash-linked evidence records and verifies the complete local evidence chain.
- **OTLP JSON Receiver:** accepts OpenTelemetry `resourceLogs` JSON envelopes and maps resource/log attributes into the normalised event schema.

### External engine adapters
- **RSigma:** invokes the installed `rsigma` CLI for Sigma evaluation using a local rule file/directory and a JSON event.
- **YARA-X:** invokes the installed `yr` CLI for local file scanning when `KRYPTONIX_YARA_RULES` points to a local rule directory.
- Adapter state is reported as `not_installed` until the executable is detected. No external executable is bundled.

### Dashboard
- Live overview metrics from the local gateway.
- Animated particle/network field with endpoint nodes derived from actual ingested event hostnames and incident markers derived from actual detections. Decorative background particles are ambient visuals, not telemetry.
- Engine health matrix, detection stream, evidence ledger and analysis workbench.
- Manual structured telemetry ingestion, safe synthetic demo fixtures, rule-corpus testing and local file hashing/YARA-X analysis.

## Requirements
- Python 3.10+
- Node.js 20+
- npm
- Optional: RSigma CLI (`rsigma`) and YARA-X CLI (`yr`) for those adapters.

## Run KRYPTONIX

1. Open a terminal in the project root.
2. Install dashboard dependencies:

   ```bash
   cd dashboard
   npm install
   cd ..
   ```

3. Start both local services:

   ```bash
   python start_kryptonix.py
   ```

4. Open the Vite URL printed in the terminal (normally `http://127.0.0.1:5173`).

The intelligence API listens on `127.0.0.1:8788` only. The existing Rust foundation remains in `core/` and can still be run independently with `cargo test` and `cargo run`; the new dashboard uses the Python intelligence gateway.

## Run tests

```bash
python -m unittest -v tests_engine.py
python -m py_compile engine_gateway.py tests_engine.py
```

Dashboard production build:

```bash
cd dashboard
npm install
npm run build
```

## API reference

All endpoints are loopback-only on `http://127.0.0.1:8788`.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v2/health` | Gateway health |
| GET | `/api/v2/overview` | Persisted metrics |
| GET | `/api/v2/engines` | Native/external engine states |
| GET | `/api/v2/events` | Recent telemetry |
| GET | `/api/v2/detections` | Recent detections |
| GET | `/api/v2/evidence` | Evidence records |
| GET | `/api/v2/evidence/verify` | Verify the entire local evidence chain |
| GET | `/api/v2/graph` | Endpoint/event/detection relationship graph |
| GET | `/api/v2/rules` | Built-in EventWeave rules |
| POST | `/api/v2/ingest` | Ingest one structured event |
| POST | `/api/v2/otlp/logs` | Ingest OTLP JSON `resourceLogs` |
| POST | `/api/v2/demo/seed` | Create clearly labelled synthetic test events |
| POST | `/api/v2/rules/test` | Test one event or an event corpus without persistence |
| POST | `/api/v2/files/scan` | Hash a local file and optionally run YARA-X |
| POST | `/api/v2/integrations/rsigma/evaluate` | Evaluate one JSON event with local RSigma |

Example event:

```json
{
  "source": "local-test-adapter",
  "host": "WORKSTATION-01",
  "category": "identity",
  "action": "authentication_failure"
}
```

Example request:

```bash
curl -X POST http://127.0.0.1:8788/api/v2/ingest \\
  -H "Content-Type: application/json" \\
  -d '{"source":"local-test-adapter","host":"WORKSTATION-01","category":"identity","action":"authentication_failure"}'
```

The demo button submits synthetic records explicitly marked as simulations. Do not treat demo detections as evidence of an actual incident.

## Optional integrations

### RSigma
Install RSigma using its upstream instructions, then confirm `rsigma --help` works in the same environment that launches KRYPTONIX. The adapter calls the `rsigma eval -r RULES -e EVENT --pretty` interface. RSigma project and CLI documentation: https://github.com/timescale/rsigma and https://rsigma.io/.

### YARA-X
Install the YARA-X CLI (`yr`) and create/obtain a local YARA rules directory from sources you trust. Set the environment variable before launching KRYPTONIX:

```bash
# Linux/macOS example
export KRYPTONIX_YARA_RULES="$HOME/security-rules"
python start_kryptonix.py
```

```powershell
# Windows PowerShell example
$env:KRYPTONIX_YARA_RULES = "$HOME\security-rules"
python start_kryptonix.py
```

The scanner invokes `yr scan --output-format json RULES_PATH FILE_PATH`, caps analysis at 100 MiB and applies a 45-second process timeout. YARA-X CLI reference: https://virustotal.github.io/yara-x/docs/cli/commands/.

## Security model and limitations
- The gateway binds to `127.0.0.1` only. Do not change this to a public/network bind.
- This build has no remote device-management plane, user accounts, mutual TLS, signed update channel, OS-level tamper protection, or native endpoint service installation.
- The local API is intended for a single-user development environment. Do not expose it to other machines or treat loopback binding as a substitute for authentication in a multi-user environment.
- File analysis reads a user-specified local path, computes SHA-256, and optionally invokes YARA-X. A hash by itself is not a malware verdict. No files are automatically modified, deleted, quarantined, or executed.
- Event rules are transparent starter rules, not a complete Sigma implementation. RSigma is an optional external adapter for real Sigma rule evaluation.
- Behaviour scoring is deterministic and advisory. It is not a trained ML model and cannot establish compromise by itself.
- The evidence chain detects accidental or partial tampering within the local database, but a privileged attacker who can rewrite the database and recompute the chain could forge it. Use independent signed/external anchoring for stronger assurance.
- The OTLP receiver currently accepts OTLP JSON logs. It is not a complete OTLP gRPC/HTTP protobuf collector.
- Native Windows ETW, Linux audit/eBPF, and macOS Endpoint Security collectors are not bundled in this build. The ingest schema and adapter boundary are ready for separately permissioned collectors.

## Repository layout

```text
core/                 Original Rust local core (preserved)
engine_gateway.py     Local event, detection, evidence and integration gateway
tests_engine.py       Original gateway unit tests
tests/                Automated schema, identity, signature and gateway tests
scripts/run_tests.py  Test runner with optional coverage reporting
docs/TESTING.md       Test scope and manual acceptance requirements
start_kryptonix.py    Starts the gateway and dashboard
dashboard/            React + TypeScript command interface
docs/                 Architecture, platform and threat-model documentation
```

## Licensing
Original KRYPTONIX code is Apache-2.0 unless otherwise noted. External integrations retain their own upstream licences and must be reviewed before redistribution.


## KRYPTONIX 1.0.0 expansion

See `docs/RELEASE_STATUS.md`, `docs/PLATFORM_COLLECTORS.md`, `docs/SIGMA_LAB.md`, `docs/LOCAL_AI.md`, and `docs/SECURE_UPDATES.md` for added components and exact capability boundaries. The expanded collectors are opt-in and visible; no remote control or automatic remediation is enabled.


## Release candidate 1.1.0-rc1

This package adds CI workflow, project metadata, example configuration, read-only health check, SHA-256 release manifest tooling, security policy, operations guidance, contribution rules and an explicit publication gate. See `docs/release/PUBLICATION_GATE.md` before making production or compliance claims.

## Automated tests

Install the development and identity test dependencies, then run the suite:

```bash
python -m pip install -e '.[dev,identity]'
python scripts/run_tests.py
```

See `docs/TESTING.md` for test scope, result meanings and capabilities that remain unimplemented or require manual cross-platform validation. A passing test suite is not a security certification or proof of production EDR completeness.

## Incident response workflow (1.3.0 development)

The local gateway automatically creates a durable incident and queues an analyst-alert record whenever a detection fires. Open `Incident response` in the dashboard to review incidents and acknowledge them. Incident creation and acknowledgement are written to the evidence ledger.

This release does **not** automatically isolate endpoints, terminate processes, change firewall rules, or quarantine files. Those actions require tested platform-specific agents, explicit operator approval, and a separately reviewed deployment design. The gateway is loopback-only and is not a remote management service.
