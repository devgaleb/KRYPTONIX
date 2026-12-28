# Engine integration contracts

## RSigma adapter
The adapter detects `rsigma` on `PATH` and invokes the local CLI using an explicit argument list. It accepts a local Sigma rule file/directory and one JSON event. It does not download rules, execute arbitrary shell strings, or claim RSigma is present when it is not.

Upstream: https://github.com/timescale/rsigma · https://rsigma.io/

## YARA-X adapter
The file pipeline computes SHA-256 locally first. When `yr` and `KRYPTONIX_YARA_RULES` are both available, it runs the YARA-X CLI with a 45-second timeout and a 100 MiB file cap. Scan output is preserved as tool output; a hash-only result is never presented as a malware verdict.

Upstream CLI reference: https://virustotal.github.io/yara-x/docs/cli/commands/

## OpenTelemetry JSON bridge
`POST /api/v2/otlp/logs` accepts OTLP JSON `resourceLogs`, maps `service.name`, `host.name`, `event.category`, `event.action` and log body/severity into KRYPTONIX's normalised schema, and stores each record through EventWeave. This endpoint does not implement OTLP protobuf or gRPC.

## Custom integration opportunities
Future adapters can implement the same normalised event contract while remaining separately permissioned and testable. Each adapter should expose identity, version, permissions, health, last-event time, queue depth, dropped-event count and a test fixture. Adapter health must be derived from actual checks, never from a hardcoded online label.
