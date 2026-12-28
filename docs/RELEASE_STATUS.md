# KRYPTONIX 1.0.0 — implementation status

This is an expanded local-first development release based on 0.3.0. It includes the existing Python gateway, React dashboard, Rust foundation, telemetry/evidence/graph APIs, a Linux audit-log forwarder, a Windows Event Log forwarder, an explicit macOS ESF integration boundary, an Ed25519 identity bootstrap, detached signature verification, and Sigma lab documentation/fixture.

It is **not yet a production EDR**. In particular:
- Windows adapter uses Windows Event Log polling, not raw ETW.
- macOS ESF requires Apple entitlements and a signed, approved native client; the included Swift file is a status stub.
- Linux eBPF is not included.
- Full Sigma YAML execution is not included; built-in rule tests are separate.
- No local LLM is bundled; AI evidence-citation connector remains an integration task.
- Multi-device remote correlation requires an authenticated central service; the existing gateway is loopback-only.
- GPU 3D rendering remains a dashboard visualisation enhancement; existing network universe should not be mistaken for a GPU-accelerated forensic graph.
- Secure production update signing needs a managed trust root and key lifecycle.

These limitations are deliberately visible. Do not advertise unavailable collectors or integrations as active.

## 1.2.0-rc1 test-suite update

Added a pytest suite for the shared event schema, local Ed25519 identity bootstrap, detached update-signature verification, and gateway ingestion/evidence checks. The existing engine tests are included in the unified runner. See `docs/TESTING.md` for exact scope and exclusions. This release candidate does not close the native collector, distributed trust, full Sigma, or production EDR gaps listed above.

## 1.3.0 protection workflow update

This development update adds a durable incident workflow to the local gateway. When a detection is created, KRYPTONIX also creates an incident record, queues an analyst-alert action, and records the incident in the hash-linked evidence ledger. A dashboard Incident Response view lists incidents and supports analyst acknowledgement.

This is protective alerting and evidence preservation, not autonomous endpoint containment. The gateway does not terminate processes, delete or quarantine files, modify firewall rules, or isolate endpoints. Endpoint containment remains a human-authorised operational task and requires platform-specific agents and tested controls. The local gateway remains loopback-only and must not be exposed to a network.

Validation in this build: 19 Python tests passed; Python bytecode compilation passed. Dashboard production build was not run because frontend dependencies were not installed in the environment. No Windows/macOS native sensor test, penetration test, or independent security assessment was performed.
