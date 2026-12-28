# Platform implementation plan
- Windows: signed Windows service, ETW event collection, Windows Filtering Platform only after a reviewed driver/service design; no kernel driver in the starter.
- Linux: systemd service, journald/audit adapters; eBPF/fanotify only with explicit permissions and platform tests.
- macOS: Endpoint Security framework requires Apple entitlements and user approval; FSEvents alone is not equivalent to endpoint prevention.
- Android: Kotlin app using supported platform APIs; `VpnService` requires user consent and has routing/battery constraints. Android app protection is not equivalent to desktop EDR.
- Chromium: Manifest V3 extension for navigation reputation checks and download metadata; browser APIs cannot inspect every file or all encrypted network traffic.
- Central services: PostgreSQL, authenticated device identity, mutual TLS, signed policy/update envelopes, tenant isolation, RBAC and auditable operator actions.

Every adapter requires separate tests, permissions documentation, failure-mode analysis and user-visible status reporting.
