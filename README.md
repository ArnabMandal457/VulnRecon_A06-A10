# VulnRecon — OWASP Top 10:2025 (A06–A10)

## Project Overview

VulnRecon is a modular, context-aware web vulnerability assessment framework developed in Python as part of an academic capstone project.

This repository contains the implementation of my assigned contribution, covering categories A06–A10 of the OWASP Top 10:2025.

The framework emphasizes context-aware vulnerability assessment, structured evidence validation, conservative finding classification, modular architecture, and controlled security testing.

## Module Development Status

| ID | Vulnerability Category | Status |
|---|---|---|
| A06 | Insecure Design | Development Complete |
| A07 | Authentication Failures | Pending |
| A08 | Software or Data Integrity Failures | Pending |
| A09 | Security Logging and Alerting Failures | Pending |
| A10 | Mishandling of Exceptional Conditions | Pending |

## A06 — Insecure Design

The A06 module implements four detector families:

- Business Logic Validation
- Rate Limiting Validation
- Transaction Security Validation
- Workflow Validation

These detector families implement 11 security checks within the defined assessment scope.

### Key Features

- Modular vulnerability assessment architecture
- Context-aware security requirement validation
- Structured evidence validation
- Conservative vulnerability classification
- Controlled HTTP request handling
- Local security testing laboratories
- Automated unit and integration testing
- Reproducible benchmark evaluation
- JSON and Markdown evaluation reports
- SHA-256 release integrity verification

## Technology Stack

- Python
- Flask
- Requests
- Pytest
- JSON
- Markdown
- Git and GitHub

## Project Structure

```text
VulnRecon/
├── config/
├── core/
├── docs/
│   └── A06/
├── lab/
├── modules/
│   ├── a06_insecure_design/
│   ├── a07_authentication_failures/
│   ├── a08_integrity_failures/
│   ├── a09_logging_failures/
│   └── a10_exceptional_conditions/
├── reports/
│   └── evaluation/
├── tests/
├── tools/
├── .gitignore
├── HANDOFF.md
├── README.md
├── requirements.txt
└── TESTING.md
```

The remaining module directories are reserved for future development. Their names and structure may evolve.

## Installation

Clone the repository:

```powershell
git clone https://github.com/ArnabMandal457/VulnRecon_A06-A10.git
cd VulnRecon_A06-A10
```

Create a Python virtual environment:

```powershell
python -m venv venv
```

Activate the virtual environment on Windows:

```powershell
.\venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Verify dependencies:

```powershell
python -m pip check
```

## Automated Testing

Run the developer regression suite:

```powershell
python -m pytest -q tests modules/a06_insecure_design/tests tools/tests
```

### A06 Developer Testing Baseline

| Metric | Result |
|---|---:|
| Total tests collected | 2074 |
| Passed | 2067 |
| Failed | 0 |
| Skipped | 7 |
| Original tester suite | 1668 passed |

The seven skipped tests relate to Windows symbolic-link creation privileges.

These results represent the recorded developer testing baseline. Independent tester acceptance is pending.

## Benchmark Evaluation

Execute the A06 benchmark:

```powershell
python -m modules.a06_insecure_design.evaluation.dataset
```

### Controlled Benchmark Results

| Metric | Result |
|---|---:|
| Total scenarios | 48 |
| Correct outcomes | 48 |
| True positives | 16 |
| True negatives | 16 |
| False positives | 0 |
| False negatives | 0 |
| Correct ambiguous outcomes | 16 |
| Conditional accuracy | 100% |
| Conditional precision | 100% |
| Conditional recall | 100% |
| Assessment coverage | 66.67% |

The benchmark uses controlled synthetic scenarios. These results do not establish real-world detection accuracy, complete OWASP coverage, or independent validation.

## Evaluation Report Generation

```powershell
python -m modules.a06_insecure_design.evaluation.report_generator
```

Reports are generated in:

```text
reports/evaluation/
```

- `a06_benchmark.json`
- `a06_benchmark.md`

Running the report generator replaces existing reports with the same filenames.

## Documentation

| Document | Purpose |
|---|---|
| HANDOFF.md | Tester handoff and project overview |
| TESTING.md | Testing instructions and procedures |
| docs/A06/README.md | A06 module documentation |
| docs/A06/ARCHITECTURE.md | Technical architecture |
| docs/A06/TESTER_GUIDE.md | Independent testing guide |
| docs/A06/BENCHMARK_RESULTS.md | Benchmark methodology and results |
| docs/A06/LIMITATIONS.md | Known limitations and future improvements |

## Security and Ethical Usage

VulnRecon is intended for academic research, educational purposes, and authorized security assessment.

The current A06 implementation uses controlled local environments and structured evidence. HTTP safety restrictions are intentionally enforced.

Do not use this framework against unauthorized systems.

Potential findings require appropriate manual validation before being treated as confirmed vulnerabilities.

## Releases

### A06 v1.0

The A06 release candidate contains:

- 84 approved payload files
- SHA-256 integrity manifest
- Source code and automated tests
- Technical documentation
- Benchmark evaluation reports

The verified release archive and its SHA-256 checksum are intended for distribution through GitHub Releases.

Fresh-environment verification and independent tester acceptance remain pending.

## Development Roadmap

- [x] A06 implementation
- [x] A06 automated testing
- [x] A06 benchmark evaluation
- [x] A06 technical documentation
- [x] A06 release package creation
- [ ] Fresh-environment verification
- [ ] Independent A06 testing
- [ ] A07 implementation
- [ ] A08 implementation
- [ ] A09 implementation
- [ ] A10 implementation
- [ ] Final team integration

## Author

**Arnab Mandal**

Academic Capstone Project — VulnRecon

## Project Status

Active development.

A06 development is complete within its defined scope. The remaining assigned OWASP categories will be implemented incrementally in this repository.