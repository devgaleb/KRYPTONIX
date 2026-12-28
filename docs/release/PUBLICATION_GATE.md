# Publication gate — KRYPTONIX 1.1.0-rc1

This is a release-candidate engineering baseline, not a certified production EDR.

## Release blockers

A public release must not claim production endpoint coverage until these gates pass:

1. **Platform sensors:** native ETW provider collection and service tests on supported Windows versions; Linux audit/eBPF adapters with permission and kernel matrix; macOS Endpoint Security client with Apple entitlement, signing and user approval.
2. **Transport:** authenticated multi-device enrolment, mutual TLS, certificate rotation/revocation, replay protection, rate limits and tenant isolation. The present gateway is loopback-only.
3. **Detection:** complete Sigma parsing/backend pipeline, documented field mapping, test corpus, false-positive review, regression tests and rule provenance. Built-in EventWeave rules are not full Sigma compatibility.
4. **AI:** local model integration, prompt-injection isolation, evidence retrieval/citation validation, model evaluation, data-flow controls and explicit no-external-egress defaults.
5. **Forensics:** graph queries over persisted evidence, export format, clock-skew handling, provenance verification, external evidence anchoring and reproducible case bundles.
6. **Updates:** trusted release root, signed manifest, key rotation/revocation, rollback protection, staged deployment and reproducible build provenance.
7. **Operations:** database backup/restore, retention/deletion controls, upgrade and downgrade tests, observability, resource benchmarks and disaster recovery.
8. **Assurance:** independent penetration test, dependency/SBOM review, vulnerability disclosure process, incident response plan, privacy impact assessment and legal/licence review.

## Claims policy

Do not claim FIPS validation, FedRAMP authorisation, CJIS compliance, ISO 27001 certification, SOC 2 attestation, government approval, or detection efficacy without the relevant independent evidence and formal status.

## Current release truth

- The existing gateway and dashboard are a local development foundation.
- Windows PowerShell adapter uses Windows Event Log polling, not raw ETW.
- Linux adapter forwards existing auditd log records; it does not configure audit policy.
- macOS Swift file is an integration-status stub, not an Endpoint Security sensor.
- The Sigma YAML file is a fixture; the current rule test endpoint tests built-in EventWeave rules.
- No local LLM is bundled or connected.
- Multi-endpoint remote correlation is not provided by the loopback-only gateway.
- The current network universe should not be described as a GPU-accelerated forensic graph.
- No automatic process termination, quarantine, device lock or network isolation is enabled.

## Pre-release operator checklist

- [ ] Review all source and third-party licences.
- [ ] Run CI on supported operating systems.
- [ ] Build and test clean install from a clean machine.
- [ ] Run health check and evidence-chain verification.
- [ ] Verify no secrets, keys, local databases or customer data are in the package.
- [ ] Generate and sign the release manifest.
- [ ] Publish security contact and vulnerability disclosure policy.
- [ ] Publish supported-platform matrix and known limitations.
- [ ] Complete independent security review before production claims.
