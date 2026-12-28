# KRYPTONIX

A local-first defensive security research platform for developers and analysts who want to ingest, correlate, and investigate structured security events on their own machine.

<p align="center">
  <img src="https://img.shields.io/github/stars/devgaleb/KRYPTONIX?style=flat-square" alt="GitHub stars">
  <img src="https://img.shields.io/github/last-commit/devgaleb/KRYPTONIX?style=flat-square" alt="Last commit">
  <img src="https://img.shields.io/github/languages/top/devgaleb/KRYPTONIX?style=flat-square" alt="Top language">
  <img src="https://img.shields.io/github/actions/workflow/status/devgaleb/KRYPTONIX/ci.yml?style=flat-square" alt="CI status">
  <img src="https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/React-20232A?style=flat-square&logo=react&logoColor=61DAFB" alt="React">
  <img src="https://img.shields.io/badge/TypeScript-3178C6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript">
  <img src="https://img.shields.io/badge/Rust-000000?style=flat-square&logo=rust&logoColor=white" alt="Rust">
</p>

## Contents

- [Overview](#overview)
- [At a glance](#at-a-glance)
- [Features](#features)
- [Tech stack](#tech-stack)
- [Getting started](#getting-started)
- [Usage](#usage)
- [Testing](#testing)
- [Project structure](#project-structure)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

## Overview

KRYPTONIX provides a local API and dashboard for submitting structured telemetry, evaluating event rules, and examining detections and their evidence. Its native engines include explainable risk scoring, baseline drift signals, event correlation, and a hash-linked evidence ledger.

This is a functional local development and research build, not a finished commercial EDR or antivirus product. It processes events submitted to its local API; it does not silently install operating-system agents, monitor every process, intercept network traffic, quarantine files, or remotely control devices. RSigma and YARA-X adapters require their respective tools and local rules.

## At a glance

| | |
|---|---|
| **What it is** | Local-first defensive security research platform |
| **Who it is for** | Developers and analysts working with structured security events |
| **Entry point** | `python start_kryptonix.py` |
| **License** | See [LICENSE](LICENSE) |

## Features

- **Correlate structured events:** EventWeave normalises submitted telemetry and evaluates time-windowed rules.
- **Understand detections:** The Explainable Risk Engine produces deterministic scores, explanations, and source-event references.
- **Spot volume changes:** Baseline Drift Sentinel compares recent event volume with a prior observation window when enough baseline data is available.
- **Trace relationships:** Signal Mesh builds endpoint, event, and detection relationships for investigation.
- **Verify local evidence:** The Provenance Ledger stores hash-linked records and verifies the local evidence chain.
- **Ingest OpenTelemetry logs:** The OTLP JSON receiver maps `resourceLogs` attributes into the normalised event schema.
- **Use optional local scanners:** Adapters can invoke installed RSigma and YARA-X command-line tools; neither tool is bundled.
- **Investigate in the dashboard:** View gateway metrics, engine state, detections, evidence, and relationship data; submit events, test rules, and hash or scan local files.
- **Try labelled simulations:** Seed synthetic demo events explicitly marked as simulations. They are not evidence of an actual incident.

## Tech stack

| Layer | Choice | Why it fits |
|---|---|---|
| Intelligence gateway | Python | Runs the local API and event-processing engines |
| Dashboard | React, TypeScript, Vite | Provides the browser-based local dashboard |
| Existing foundation | Rust | Separate foundation in `core/`, runnable independently |
| Optional integrations | RSigma, YARA-X CLIs | Invoke local rule evaluation and file scanning when installed |

## Getting started

### Prerequisites

- Python 3.10+
- Node.js 20+
- npm
- Optional: RSigma CLI (`rsigma`) and YARA-X CLI (`yr`) for their adapters

### Clone and install

```bash
git clone https://github.com/devgaleb/KRYPTONIX.git
cd KRYPTONIX
cd dashboard
npm install
cd ..
```

### Environment variables

The YARA-X adapter uses `KRYPTONIX_YARA_RULES` to locate a local rules directory. Leave it unset if you are not using that adapter.

<details>
<summary>Environment variables</summary>

| Name | Required | Purpose |
|---|---|---|
| `KRYPTONIX_YARA_RULES` | No | Path to a local YARA rules directory for YARA-X scanning |

</details>

### Development

Start the local services:

```bash
python start_kryptonix.py
```

Open the Vite URL printed in the terminal, normally `http://127.0.0.1:5173`. The intelligence API listens only on `127.0.0.1:8788`.

### Production dashboard build

```bash
cd dashboard
npm run build
```

The Rust foundation can also be run independently from the project root:

```bash
cd core
cargo test
cargo run
```

## Usage

Submit a structured event to the local gateway:

```bash
curl -X POST http://127.0.0.1:8788/api/v2/ingest \
  -H "Content-Type: application/json" \
  -d '{"source":"local-test-adapter","host":"WORKSTATION-01","category":"identity","action":"authentication_failure"}'
```

The dashboard also supports manual event ingestion, synthetic demo fixtures, rule-corpus testing, and local file hashing with optional YARA-X analysis.

## Testing

Run the Python engine tests and a syntax check from the project root:

```bash
python -m unittest -v tests_engine.py
python -m py_compile engine_gateway.py tests_engine.py
```

The repository also includes pytest tests for the engine gateway, event schema, device identity, and update-signature verification:

```bash
python -m pytest
```

Build the dashboard with `npm run build` from `dashboard/`. The Rust foundation has its own `cargo test` suite in `core/`.

## Project structure

```text
.
├── collectors/   # Platform event collectors and event schema
├── core/         # Rust foundation
├── dashboard/    # React and TypeScript dashboard
├── docs/         # Architecture, operations, security, and integration docs
├── rules/        # Local rule examples
├── scripts/      # Test, health-check, and packaging utilities
├── security/     # Device identity and update verification
└── tests/        # Python tests for gateway and security components
```

## Roadmap

- [ ] Expand platform collector integrations beyond submitted local API events.
- [ ] Extend the rule corpus and event-correlation coverage.
- [ ] Continue documenting and validating secure update and release workflows.

## Contributing

- Open an issue using the repository’s issue templates to report a bug or propose a change.
- Use a descriptive branch name for your work.
- In pull requests, summarize the change and include relevant tests or build results.

## License

See [LICENSE](LICENSE).