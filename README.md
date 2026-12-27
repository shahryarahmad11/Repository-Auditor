# 🛡️ AI-Powered DevOps Repository Auditing Agent

<div align="center">

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)

An AI-powered DevOps repository auditing agent that examines GitHub repositories, investigates potential engineering and configuration issues, and produces structured, evidence-based audit reports with actionable recommendations.

Unlike a fixed checklist that runs the same inspections against every repository, Repository Auditor uses an LLM-driven tool-calling loop to select inspection tools based on the information observed, investigate relevant files, and gather additional evidence before submitting its findings.

</div>

---

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Architecture and Agent Workflow](#architecture-and-agent-workflow)
- [Available Tools](#available-tools)
- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Audit Report Format](#audit-report-format)
- [Rule Catalog](#rule-catalog)
- [Benchmark](#benchmark)
- [Running Tests](#running-tests)
- [Continuous Integration](#continuous-integration)
- [Security and Safety](#security-and-safety)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [License](#license)

---

## Overview

Repository Auditor is designed to help developers identify potential DevOps and repository-maintenance issues in software projects hosted on GitHub.

The agent uses a language model to investigate repository contents through a collection of Python inspection tools. It can inspect files, search source code, examine Git history, and run supported static-analysis checks. Based on its observations, it can select further tools to investigate potential findings before producing a JSON report.

The project is implemented in Python with an explicit agent/tool-calling loop rather than relying on an agent orchestration framework.

### Project Goals

- Automate repository inspection and DevOps auditing.
- Use observations to guide inspection-tool selection.
- Support follow-up investigations when additional evidence is needed.
- Produce structured findings with evidence and remediation guidance.
- Validate and normalize model-generated findings before reporting them.
- Handle repository inspection errors without unnecessarily terminating the audit.
- Avoid executing untrusted repository code as part of the inspection workflow.

## Key Features

### Dynamic Tool Selection

The language model chooses from the available inspection tools according to the repository information it receives. The agent processes tool calls, returns their results to the model, and supports additional investigation steps before report submission.

### Deterministic Checks, Verified by the Agent

The `run_checks` tool runs fast, read-only checks over GitHub Actions workflows,
secrets, dependency manifests (Python and Node), Dockerfiles, repository hygiene and
configuration. It returns *signals*: located, rule-tagged leads such as
`SEC-004 .github/workflows/pr.yml:12 pull_request_target checks out the PR head`.
Signals are not findings. The model must open the file and confirm each one, and
every high-confidence signal must either be reported or explicitly dismissed with
a reason, so easy-to-miss defects are never silently skipped. If `gitleaks` or
`actionlint` are installed they are used too; otherwise they are reported as
unavailable rather than guessed.

### Stable Rule Catalog

Every finding maps to a rule in [`rules.py`](rules.py) (for example `SEC-004` always
means "pull_request_target runs untrusted code"). Each rule records the evidence it
needs and which alternatives are acceptable, which keeps healthy repositories free
of false positives and makes reports comparable across runs.

### Evidence-Based Findings

Reported violations contain supporting evidence and a recommended remediation. The agent normalizes findings, validates relevant file and line references, and removes duplicate findings. Findings about files the agent never actually inspected are dropped as unsupported, and repeated hits of one repo-wide problem (for example twelve tracked `.pyc` files) are merged into a single finding.

### Repository Inspection

The agent can enumerate files, inspect file contents, search for patterns, examine Git history, and run Ruff where supported by the implementation.

### Secret Redaction

The inspection tools apply pattern-based redaction to recognized credential formats and secret-like assignments before returning matching content. This reduces the risk of exposing credentials in tool output and reports.

Redaction is not guaranteed to detect every possible secret format.

### Structured Reports: JSON, Markdown and SARIF

Each completed audit produces a JSON report containing the repository URL and a list of normalized violations. Reports can be consumed by scripts, CI workflows, dashboards, or other automation. Optional `--markdown` and `--sarif` outputs give a readable report and a SARIF 2.1.0 file that GitHub code scanning can display.

### Trace Support

An optional trace file records tool-call activity to help developers inspect the agent's investigation process and troubleshoot its behavior.

### Automated Testing and CI

The project includes automated tests for agent behavior, repository inspection tools, input validation, secret redaction, and other important functionality. GitHub Actions runs linting and tests across supported Python versions configured in the workflow.

## Architecture and Agent Workflow

Repository Auditor follows an explicit Python agent/tool-calling architecture.

```text
GitHub Repository URL
        |
        v
Validate Repository URL
        |
        v
Clone Repository into a Temporary Workspace
        |
        v
Initialize the AI Agent
        |
        v
Observe Repository Information
        |
        v
Model Selects an Inspection Tool
        |
        v
Execute Tool and Return Its Results
        |
        v
Model Evaluates the New Evidence
        |
        +----> Select Another Tool if Needed
        |
        v
Submit Proposed Findings
        |
        v
Validate and Normalize Findings
        |
        v
Write JSON Audit Report
```

The agent can perform multiple investigation steps. Its next tool call depends on the information returned from earlier inspections, rather than following only a predetermined sequence.

### Main Components

**`agent.py`**

Responsible for the agent workflow, model interaction, tool-call handling, violation normalization, report generation, and command-line interface.

**`tools.py`**

Implements repository inspection tools, including file enumeration, bounded file reading, code searching, Git history inspection, static-analysis integration, and report-submission support.

**`checks.py`**

Deterministic, read-only DevOps checks behind the `run_checks` tool. Produces located,
rule-tagged signals for the agent to verify.

**`rules.py`**

The rule catalog: stable IDs, categories, default severities, required evidence and
acceptable alternatives. Rendered into the model's instructions.

**`report_formats.py`**

Markdown and SARIF renderings derived from the canonical JSON report.

**`eval/`**

Benchmark fixtures with injected defects, a precision/recall scorer and a runner.

**`tests/`**

Contains automated tests covering the agent and inspection tools.

**`.github/workflows/ci.yml`**

Defines the GitHub Actions workflow for linting and automated testing.

**`sample_report.json`**

Authentic output of a real audit of [httpie/cli](https://github.com/httpie/cli), produced with the exact command `python agent.py --repo https://github.com/httpie/cli --output sample_report.json`. The agent reported one genuine issue (a third-party action pinned to `@master`) and verified and dismissed nine lower-confidence check signals. `examples/sample_trace.json` is the tool-call trace of that same run and `examples/sample_report.md` its Markdown rendering.

## Available Tools

The agent exposes inspection capabilities through Python functions that it can select during its investigation.

| Tool | Purpose |
|---|---|
| `list_files()` | Enumerates repository files for initial discovery. |
| `read_file(path)` | Reads repository file content with bounded reading and redaction. |
| `search_code(pattern)` | Searches repository files using a regular expression and returns matching locations. |
| `git_log()` | Retrieves Git history information for repository investigation. |
| `run_ruff()` | Runs Ruff static-analysis checks where supported. |
| `run_checks()` | Runs deterministic DevOps checks and returns the detected stack, facts and rule-tagged signals to verify. |
| `submit_report(violations, dismissed_signals)` | Submits confirmed findings, plus any high-confidence signals rejected after verification (with reasons). |

Tool arguments and return values are handled by the Python agent. The available inspection results inform subsequent model decisions.

The agent may choose different tools or make follow-up calls depending on the repository and the evidence discovered.

## Project Structure

```text
Repository-Auditor/
├── .github/
│   └── workflows/
│       └── ci.yml
├── eval/
│   ├── fixtures.py
│   ├── run.py
│   └── score.py
├── tests/
│   ├── conftest.py
│   ├── test_agent.py
│   ├── test_checks.py
│   └── test_tools.py
├── .env.example
├── .gitignore
├── agent.py
├── checks.py
├── report_formats.py
├── rules.py
├── tools.py
├── pyproject.toml
├── requirements.txt
├── examples/
│   ├── sample_report.md
│   └── sample_trace.json
├── sample_report.json
├── LICENSE
└── README.md
```

Generated audit reports and traces are created when requested and are not part of the source-code structure.

## Prerequisites

Before running the project, ensure you have:

- Python 3.10 or later, subject to dependency compatibility.
- Git installed and available on your system's PATH.
- A Gemini API key for model access.
- Internet access to clone the target GitHub repository and communicate with the model API.

The automated CI workflow currently tests Python 3.10, 3.11, and 3.12.

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/shahryarahmad11/Repository-Auditor.git
cd Repository-Auditor
```

### 2. Create a Virtual Environment

Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Install Dependencies

Upgrade pip and install the project dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Configuration

Repository Auditor requires a Gemini API key to communicate with the language model.

### 1. Create Your Environment File

Copy the example configuration:

Linux or macOS:

```bash
cp .env.example .env
```

Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

### 2. Configure Your API Key

Open `.env` and set your key using the variable expected by the application:

```dotenv
GEMINI_API_KEY=your_gemini_api_key_here
```

Replace the placeholder with your actual key. Do not commit `.env` or share your API key publicly.

The default model and any supported model override are determined by the application's configuration and command-line arguments.

## Usage

### Basic Audit

Run the agent against a public GitHub repository:

```bash
python agent.py \
  --repo https://github.com/owner/repository \
  --output report.json
```

Replace `owner/repository` with the GitHub repository you want to inspect.

For example, to audit this project:

```bash
python agent.py \
  --repo https://github.com/shahryarahmad11/Repository-Auditor \
  --output report.json
```

### Specify a Model

The default model is `gemini-3.5-flash-lite`: fast (a few seconds per turn), within free-tier quotas for repeated audits, and it scored as well as larger models on the benchmark. To use a different model, set `GEMINI_MODEL` in `.env` or pass `--model`:

```bash
python agent.py \
  --repo https://github.com/owner/repository \
  --output report.json \
  --model gemini-3.5-flash
```

Use a model identifier that is available to your API key. Model availability and rate limits may vary.

### Save an Investigation Trace

To save the agent's tool-call trace:

```bash
python agent.py \
  --repo https://github.com/owner/repository \
  --output report.json \
  --trace trace.json
```

The trace is useful for understanding which tools were called and diagnosing unexpected results.

### Audit a Local Repository

Audit a repository already on disk instead of cloning one. It is inspected
read-only; nothing in it is modified or executed.

```bash
python agent.py --local path/to/repo --output report.json
```

### Markdown and SARIF Reports

```bash
python agent.py --repo https://github.com/owner/repo --output report.json \
  --markdown report.md --sarif report.sarif
```

The JSON report stays the canonical output; the other formats are derived from it.

### Command-Line Arguments

| Argument | Required | Description |
|---|---|---|
| `--repo` | One of `--repo` / `--local` | Public GitHub repository URL to audit. |
| `--local` | One of `--repo` / `--local` | Path to a local git repository to audit read-only. |
| `--output` | Yes | Destination path for the JSON audit report. |
| `--model` | No | Overrides the configured language model. |
| `--trace` | No | Destination path for the optional investigation trace. |
| `--markdown` | No | Destination path for a Markdown report. |
| `--sarif` | No | Destination path for a SARIF 2.1.0 report. |

Run `python agent.py --help` to inspect the options exposed by your current version.

## Audit Report Format

A completed audit produces a JSON document with the repository URL and a `violations` array.

A violation contains the following fields:

| Field | Description |
|---|---|
| `rule_id` | Stable rule identifier from the [rule catalog](#rule-catalog); `<PREFIX>-099` for confirmed issues no catalog rule covers. |
| `category` | Category of the reported issue. |
| `severity` | Severity classification: `critical`, `high`, `medium`, or `low`. |
| `file` | Relevant repository file, or `null` when no specific file applies. |
| `line` | Relevant line number, or `null` when no specific line applies. |
| `description` | Explanation of the potential violation. |
| `evidence` | Supporting evidence observed during the audit. |
| `recommendation` | Suggested remediation or next step. |

### Example Report

An audit with no findings still produces valid JSON:

```json
{
  "repository": "https://github.com/example/demo-project",
  "violations": []
}
```

Real output from auditing [httpie/cli](https://github.com/httpie/cli) (also in
[`sample_report.json`](sample_report.json)):

```json
{
  "repository": "https://github.com/httpie/cli",
  "violations": [
    {
      "rule_id": "CI-004",
      "category": "ci",
      "severity": "medium",
      "file": ".github/workflows/release-pypi.yml",
      "line": 28,
      "description": "Third-party GitHub Action pinned to a mutable branch reference (master) instead of a specific version tag or commit SHA.",
      "evidence": "uses: pypa/gh-action-pypi-publish@master at line 28 in .github/workflows/release-pypi.yml",
      "recommendation": "Pin the action to a specific version tag (e.g., @v1.8.1) or full commit SHA."
    }
  ]
}
```

A finding should be reviewed in context before remediation. The absence of a file or configuration does not necessarily establish that a project has a defect; a repository may use an alternative mechanism or configuration location.

## Rule Catalog

Defined in [`rules.py`](rules.py), where each rule also lists the evidence it requires
and what is **not** a violation. Severity shown is the default; the agent adjusts it
only with a concrete reason.

| Rule | Category | Default severity | Title |
|---|---|---|---|
| `HYG-001` | repository_hygiene | low | Missing README |
| `HYG-002` | repository_hygiene | medium | Missing or inadequate .gitignore |
| `HYG-003` | repository_hygiene | low | Generated or temporary files are tracked |
| `HYG-004` | repository_hygiene | low | Build artifacts or large binaries tracked |
| `DEP-001` | dependency_management | medium | Unpinned or unbounded dependencies |
| `DEP-002` | dependency_management | medium | Missing lockfile |
| `DEP-003` | dependency_management | medium | Inconsistent dependency specifications |
| `QUA-001` | code_quality | low | No linting or formatting configured |
| `QUA-002` | code_quality | high | Code does not parse or lint gate fails |
| `QUA-003` | code_quality | low | Obvious maintainability problem |
| `TST-001` | testing | high | No automated tests |
| `TST-002` | testing | high | Tests are not executed in CI |
| `TST-003` | testing | high | Tests are broken, disabled or skipped |
| `CI-001` | ci | high | Ineffective CI quality gate |
| `CI-002` | ci | high | Incorrect workflow triggers |
| `CI-003` | ci | high | Validation step skipped or disabled |
| `CI-004` | ci | medium | Third-party action pinned to a mutable branch |
| `SEC-001` | security | critical | Hardcoded credential |
| `SEC-002` | security | critical | Secret or credential file committed |
| `SEC-003` | security | high | Overly broad workflow permissions |
| `SEC-004` | security | critical | pull_request_target runs untrusted code |
| `SEC-005` | security | high | Workflow script injection |
| `SEC-006` | security | high | Remote code piped into a shell or unsafe eval |
| `SEC-007` | security | high | Secrets exposed in logs |
| `SEC-008` | security | medium | Insecure configuration default |
| `CFG-001` | configuration | medium | Machine-specific absolute path |
| `CFG-002` | configuration | low | Committed local or IDE settings |
| `CFG-003` | configuration | medium | Poor environment separation |
| `COL-001` | collaboration | high | Unsafe pull-request automation |
| `COL-002` | collaboration | low | Missing review or contribution guidance |
| `BLD-001` | build_release | medium | No build validation |
| `BLD-002` | build_release | high | Risky release or deployment automation |
| `BLD-003` | build_release | medium | Non-reproducible or unsafe container build |

## Benchmark

`eval/` contains fixture repositories modelled on hidden-repository grading:
(A) obvious defects, (B) subtle CI/security/configuration defects and (C) healthy
repositories that must produce no findings. Each fixture lists its expected
`(rule_id, file)` findings. They are generated at run time, so their fake
credentials never live in this repository.

```bash
# Offline, no API key: deterministic checks only
python -m eval.run --mode checks --include-medium

# Full agent (needs GEMINI_API_KEY); writes per-fixture reports and traces
python -m eval.run --mode agent --out eval/results
```

Scoring follows the assignment: precision = matched / reported, recall =
matched / expected; duplicates earn nothing and count against precision.

### Results

Full agent with the default model `gemini-3.5-flash-lite`, three complete runs over
all six fixtures (32 expected findings per run):

| Run | Matched | Reported | Precision | Recall |
|---|---|---|---|---|
| 1 | 30 | 31 | 0.97 | 0.94 |
| 2 | 31 | 31 | 1.00 | 0.97 |
| 3 | 32 | 32 | 1.00 | 1.00 |
| **Total** | **93 / 96** | **94** | **0.99** | **0.97** |

No findings were reported on either healthy repository in any run. Results vary
slightly between runs because the model is not deterministic; the misses were a
second Dockerfile issue merged into the first, a CI trigger defect, and one
correct `.gitignore` finding reported without its file path.

Treat the fixture scores with care. The fixtures and the checks were written by
the same author, so a perfect checks-mode score is a regression guard, not proof
of real-world accuracy. To measure precision on code the checks were never tuned
on, they were also run over eight well-maintained public repositories (flask,
requests, fastapi, express, gin, pydantic, axios, httpie). After fixing the false
positives this exposed, those repositories produce one high-confidence signal in
total (`pypa/gh-action-pypi-publish@master` in httpie, a genuine mutable action
ref). Medium-confidence signals there are left for the agent to verify or dismiss.

## Running Tests

The project includes automated tests that can be run locally without requiring a live audit of a GitHub repository.

Run the test suite:

```bash
python -m pytest -q
```

Compile the main Python modules:

```bash
python -m py_compile agent.py tools.py checks.py rules.py report_formats.py
```

Run Ruff:

```bash
python -m ruff check .
```

Check for whitespace errors in Git changes:

```bash
git diff --check
```

The test suite includes a checks-mode benchmark regression test and regression cases for false positives found on real repositories. It also covers repository URL validation, violation normalization, report serialization, secret redaction, file reading, path traversal protection, code searching, and agent tool-call behavior.

## Continuous Integration

The project includes a GitHub Actions workflow at:

```text
.github/workflows/ci.yml
```

The workflow runs on pushes and pull requests and performs:

1. Python environment setup.
2. Dependency installation.
3. Ruff linting.
4. Automated pytest execution.

The configured Python version matrix includes Python 3.10, 3.11, and 3.12.

After pushing changes, inspect the repository's **Actions** tab on GitHub to review the workflow results.

## Security and Safety

Repository auditing involves inspecting untrusted repository contents and handling potentially sensitive information. The implementation includes safeguards intended to reduce these risks.

### Repository Validation

The agent validates repository URLs before cloning and uses Git subprocess arguments rather than constructing shell commands from the supplied URL.

### Temporary Workspace

The target repository is cloned into a temporary workspace for inspection. The agent's inspection workflow is designed not to modify the target repository.

### File Access Restrictions

File inspection applies path containment checks to help prevent path traversal outside the repository. File reading is bounded, and symbolic links are treated cautiously.

### Secret Redaction

Recognized secrets are redacted from supported tool outputs before they are returned to the agent. However, pattern-based redaction cannot guarantee that every credential or sensitive value will be detected.

### No Intentional Execution of Target Code

The auditing workflow inspects repository content and uses supported static-analysis tools. It is not intended to run the target project's application, build scripts, or tests as part of the audit.

### API Key Protection

Keep API credentials in `.env` or another appropriate secret-management mechanism. Do not place API keys in source code, audit reports, trace files, screenshots, or public commits.

### Responsible Reporting

Findings should be supported by observed evidence. Review reported issues before making changes, especially when a recommendation depends on project-specific conventions or configuration that the agent may not have discovered.

## Limitations

- The quality of findings depends on the model, repository contents, available tools, and evidence discovered during inspection.
- The agent may produce false positives or miss genuine issues.
- Pattern-based secret detection is not exhaustive.
- Deterministic checks cover GitHub Actions, Python, Node and Docker most deeply; other CI systems and ecosystems rely on the agent's own investigation.
- Benchmark fixtures are self-authored; see [Benchmark](#benchmark).
- Missing optional files or configurations do not automatically establish a violation.
- API rate limits, temporary service outages, network failures, and model availability can interrupt an audit.
- Static inspection cannot establish every aspect of runtime behavior, deployment security, or infrastructure configuration.
- A successful audit report does not certify that a repository is secure, compliant, or free of defects.

Repository Auditor is intended to support engineering review, not replace human verification or dedicated security testing.

## Troubleshooting

### Gemini API Errors

If the model API returns a rate-limit or service-availability error:

- Confirm that the API key is valid.
- Verify that the selected model is available to your account.
- Check API usage and rate limits.
- Retry later if the provider is experiencing a temporary outage.

### Invalid Repository URL

Provide a supported public GitHub repository URL rather than a URL to a file, branch page, or unrelated Git hosting service.

### Missing Dependencies

Activate the project's virtual environment and reinstall dependencies:

```bash
python -m pip install -r requirements.txt
```

### Test Failures

Run the test suite with more detailed output:

```bash
python -m pytest -v
```

For linting issues, run:

```bash
python -m ruff check agent.py tools.py tests
```

### Missing Report

Check the terminal output for cloning errors, API errors, or other fatal failures. Verify that the output directory exists or that the application has permission to create it.

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE) for the full license text.

---

**Repository:** [shahryarahmad11/Repository-Auditor](https://github.com/shahryarahmad11/Repository-Auditor)
