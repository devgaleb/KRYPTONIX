# Platform collectors and capability truth

## Windows
`collectors/windows_eventlog.ps1` is a visible Windows Event Log polling adapter. It is useful telemetry but **is not native ETW provider collection**. A production ETW collector needs a separately compiled and signed Windows service using the Windows Event Tracing APIs, provider allowlists, bounded buffers, service recovery, and platform tests. The dashboard must label this adapter `Windows Event Log`, not `ETW`.

## Linux
`collectors/linux_audit.py` tails an existing auditd log and forwards records. It does not install auditd, change audit rules, or require elevated permissions beyond read access to the configured log. eBPF is not included and must be a separately reviewed privileged adapter.

## macOS
Endpoint Security requires Apple-granted entitlements, signing, and user approval. `collectors/macos_esf_status.swift` is an explicit integration boundary, not a functioning ESF sensor. Do not label it active. FSEvents may provide file-change metadata but is not equivalent to ESF.

## Collector acceptance
- Visible process/service and user-consent documentation.
- Bounded queues, backpressure, reconnect behaviour and dropped-event counters.
- Event timestamps, source identifiers, schema version and collector health.
- No credential harvesting, stealth, covert persistence or remote command execution.
- Tests on supported OS versions and signed release artifacts.
