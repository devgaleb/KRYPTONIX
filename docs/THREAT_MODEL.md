# KRYPTONIX threat model — build 0.3

## Assets
Local telemetry database, detection history, evidence records, user-selected files during analysis, local rules and dashboard/API integrity.

## Trust boundaries
- Python gateway binds to loopback only (`127.0.0.1:8788`).
- React dashboard is served by Vite on loopback (`127.0.0.1:5173`).
- Optional `rsigma` and `yr` executables and local rule directories are external dependencies and must be reviewed separately.
- Incoming event fields and OTLP attributes are untrusted input.

## Current mitigations
- Loopback-only API binding.
- Bounded JSON request size.
- File-analysis size limit and subprocess timeouts.
- Subprocess invocation uses argument arrays rather than shell command interpolation.
- SQLite parameterised statements for event and evidence storage.
- Canonical SHA-256 event digests and hash-linked evidence records.
- Full evidence-chain verification endpoint.
- No automatic file modification, quarantine, process termination, device lock or network isolation.
- Synthetic test records are explicitly marked as simulations.

## Known gaps
- No authentication or authorisation for a multi-user deployment.
- No mutual TLS, remote device-management plane, signed policy distribution or signed update channel.
- No native Windows ETW, Linux audit/eBPF or macOS Endpoint Security collector bundled.
- OTLP JSON logs only; no OTLP protobuf/gRPC receiver.
- No trained local ML model; scoring is deterministic and advisory.
- No external immutable evidence anchor or hardware-backed signing key.
- No production rate limiting, CSRF defence for a remotely reachable deployment, secrets manager or formal penetration test.
- Optional external engine binaries and rules are not bundled or automatically trusted.

## Safety invariants
- A missing local indicator or detection is not proof that a device is safe.
- Never claim endpoint monitoring is active unless a real adapter is connected and tested.
- Never auto-terminate processes, quarantine files, lock devices or isolate networks in this build.
- Never execute user-supplied event content as a command.
- Keep the gateway on loopback; do not expose it as a remote administration service.
- Every score is advisory and must show its contributing evidence and limitations.
- A local hash chain is tamper-evident, not an absolute guarantee against a privileged database rewrite.
