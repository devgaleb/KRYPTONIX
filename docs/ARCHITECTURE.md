# KRYPTONIX architecture — build 0.3

## Runtime topology

- `engine_gateway.py`: Python standard-library HTTP gateway bound to `127.0.0.1:8788`; owns SQLite persistence, event normalisation, EventWeave rules, adaptive volume drift checks, detection scoring, evidence records and optional local process adapters.
- `dashboard/`: React + TypeScript command interface. It reads persisted metrics and events from the gateway. The ambient particle field is decorative; endpoint and incident markers are derived from actual stored event/detection records.
- `core/`: original Rust + Axum local foundation, preserved for continued Rust-side development. It remains independently runnable and is not currently the dashboard's active API.
- `tests_engine.py`: standard-library tests for ingestion, temporal detection, evidence-chain verification and engine registration.

## Data flow

1. A local adapter/operator submits a normalised event or an OTLP JSON log envelope.
2. EventWeave stores the event and calculates a canonical SHA-256 event digest.
3. Built-in transparent rules evaluate event conditions and bounded time windows.
4. Baseline Drift Sentinel compares the current five-minute volume with the preceding 55-minute baseline when sufficient history exists.
5. XRE assigns a deterministic advisory score and records the contributing event IDs and explanation.
6. Signal Mesh exposes endpoint → event → detection relationships.
7. Provenance Ledger stores hash-linked evidence records and can verify the full chain.
8. Optional RSigma and YARA-X adapters invoke locally installed tools with argument arrays, bounded timeouts and no shell interpolation.

## Custom KRYPTONIX engines

- **EventWeave Fusion:** normalisation, temporal windows, grouping, correlation and suppression.
- **Explainable Risk Engine:** deterministic scores plus plain-language factors; no opaque model output.
- **Baseline Drift Sentinel:** current-vs-prior event volume analysis; advisory only.
- **Signal Mesh Correlator:** graph-shaped relationships between endpoint, event and detection records.
- **Provenance Ledger:** append-only application semantics and verifiable local hash links.
- **OTLP JSON Bridge:** maps OpenTelemetry resource/log attributes into EventWeave events.

## Boundaries

The new Python gateway is a local development service. It is not yet a multi-user service or a remote management plane. The OTLP bridge currently supports JSON logs, not OTLP protobuf/gRPC. Endpoint telemetry must be supplied by a separately installed and permissioned adapter; the gateway does not claim that native OS monitoring is active.
