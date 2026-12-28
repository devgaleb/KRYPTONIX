# KRYPTONIX 0.2 — research-informed capability plan

Research checked: 28 December 2026. This is a candidate review, not a claim that any third-party project has been integrated, audited, or production-qualified.

## Recommended defensive technology stack

### 1. Sigma detection and correlation: RSigma
Upstream: https://github.com/timescale/rsigma

RSigma describes a Rust-native Sigma toolkit with parsing, linting, evaluation, correlation, streaming ingestion, and editor/MCP integrations. This is the strongest candidate for the KRYPTONIX detection pipeline because it reduces the need to write a Sigma parser and evaluator from scratch.

Integration boundary:
- KRYPTONIX owns normalized event schemas, policy decisions, case management, and audit records.
- RSigma is an optional adapter for rule parsing/evaluation/correlation.
- Pin versions, validate rule provenance, sandbox rule execution, and run a known-good regression corpus before enabling rules.
- Do not allow an AI component to silently author and activate production rules.

### 2. Endpoint telemetry: eBPF / ETW / macOS Endpoint Security
Candidate architecture reference: https://www.synthaea.com/en
Linux telemetry can use eBPF where kernel and privilege requirements are met. Windows should use supported event sources such as ETW and Windows Event Log. macOS endpoint event collection requires Apple's Endpoint Security entitlement and user approval.

A new open-source EDR/XDR project, Synthaea, describes a Rust agent and self-hosted control plane. Its own published scenario report includes mixed outcomes (7 PASS, 5 UNEXPECTED, 2 FAIL, 1 SKIP), so treat it as a research candidate, not a validated drop-in product.

### 3. Cross-platform endpoint rules: Rustinel
Docs: https://docs.rustinel.io/

Rustinel describes local Sigma/YARA/IOC evaluation and normalized endpoint events for Windows, Linux, and macOS. Its documented limitations include no anti-tamper, no pre-execution blocking, and no management console. Evaluate it as an adapter or reference implementation only after verifying current source, releases, licences, platform coverage, and test evidence.

### 4. File detection: YARA-X and Sylvode SD
YARA-X: https://github.com/VirusTotal/yara-x
Sylvode SD: https://github.com/sylvode/sd

YARA-X is the candidate pattern-matching engine. Sylvode SD describes a Rust security engine combining hashes, YARA-X, heuristic analysis, and optional ONNX inference. Before adopting it, verify release maturity, false-positive behaviour, update provenance, platform support, and all component licences. Hashing a file is not malware scanning; a YARA match is an indicator that needs context, not automatically a definitive verdict.

### 5. AI-assisted security: bounded, explainable inference
Use ONNX Runtime or another locally deployable inference runtime only as a supporting signal:
- Feature extraction must be documented and privacy-minimised.
- Models must be versioned, signed, evaluated against representative benign and malicious corpora, and monitored for drift.
- Every score must include contributing features, model version, confidence calibration, and known limitations.
- AI can recommend investigation steps; it must not independently perform disruptive containment.
- Never send endpoint contents to an external model by default.

### 6. Software supply-chain assurance
Syft: https://github.com/anchore/syft
Grype: https://github.com/anchore/grype

Generate CycloneDX or SPDX SBOMs for every build; scan dependencies and container images; pin dependencies; produce provenance and signed release artifacts; and gate release promotion on policy checks. A signed artifact proves origin/integrity only when signing keys and build pipeline are protected.

### 7. Security telemetry transport
Adopt OpenTelemetry-compatible event export as an optional transport adapter. Keep the local SQLite queue durable and bounded. Remote export must be opt-in, authenticated, encrypted, tenant-scoped, and configurable for data minimisation. Offline mode must continue to work.

## Proposed KRYPTONIX 0.2 architecture

```text
OS sensors (opt-in, platform-approved)
  ├─ Linux: eBPF / audit / journald
  ├─ Windows: ETW / Windows Event Log
  ├─ macOS: Endpoint Security / Unified Logging
  ├─ Android: supported APIs / user-consented VpnService
  └─ Chromium: Manifest V3 navigation + download metadata
             |
             v
     Normalized event envelope
             |
     Local durable event queue
             |
     +-------+---------+----------------+
     |                 |                |
  IOC matcher       Sigma engine     File scanner
     |                 |                |
     +----------- Evidence graph -------+
                       |
             Explainable correlation
                       |
                Incident records
                       |
           Owner-authorised response gate
                       |
         Audit log + optional signed export
```

## Build sequence and acceptance criteria

### 0.2A — Detection pipeline
- Define versioned event schema and stable event IDs.
- Add RSigma adapter behind a feature flag.
- Import a small curated Sigma test corpus.
- Add deterministic replay tests and rule-lint checks.
- Acceptance: all fixture events produce expected detections; invalid rules fail closed; every alert records rule ID, version, source event IDs, and explanation.

### 0.2B — File analysis
- Add YARA-X adapter behind a feature flag.
- Hash files using streaming reads; impose file-size/time limits.
- Treat archives and nested files with explicit depth/size limits.
- Quarantine remains disabled until a reviewed, reversible, owner-approved workflow exists.
- Acceptance: harmless test fixtures, known test samples from approved repositories, malformed files, timeout tests, and false-positive review.

### 0.2C — Endpoint sensors
- Separate sensor crates per OS; no kernel driver in the initial iterations.
- Explicit permission checks and visible sensor health.
- No stealth, persistence tricks, credential collection, or covert remote control.
- Acceptance: platform-specific integration tests, dropped-event counters, resource benchmarks, and documented permissions.

### 0.2D — Behaviour analytics
- Start with transparent deterministic baselines and explainable rules.
- Add optional local ML only after a labelled evaluation set exists.
- Acceptance: precision/recall, false-positive rate, calibration, performance, and drift report published for each model release.

### 0.2E — Secure management plane
- PostgreSQL, device identity, mutual TLS, RBAC, signed policy bundles, signed updates, key rotation, tenant isolation, and immutable external audit anchoring.
- Remote actions must be explicit, scoped, approved, time-limited, and logged. No hidden remote access.
- Acceptance: threat model, penetration test, recovery test, key-compromise exercise, and audit review.

## Autonomy policy

- OBSERVE: collect and explain; no blocking or containment.
- GUARD: apply only narrowly scoped, reversible preventive controls explicitly approved by the owner.
- DEFEND: propose containment; disruptive actions require a fresh owner approval.
- CUSTOM: owner-defined policy with explicit per-action permissions.

Process termination, quarantine, device lock, and network isolation remain disabled by default. A mode name alone never grants permission.

## Research notes and caution

A 2026 roundup from Help Net Security highlights newer open-source work around AI endpoint exposure, agent telemetry, agent-focused detection rules, and agentic static analysis. These are useful signals for the KRYPTONIX application-security and AI-agent audit roadmap, but each project needs independent source, licence, maintenance, and security review.

Sources:
- https://www.helpnetsecurity.com/2026/07/08/20-latest-open-source-cybersecurity-tools/
- https://github.com/timescale/rsigma
- https://www.synthaea.com/en
- https://docs.rustinel.io/
- https://github.com/sylvode/sd
- https://github.com/VirusTotal/yara-x
- https://github.com/anchore/syft
- https://github.com/anchore/grype
