# SOC Home Lab — Elastic Detection Engineering

## Overview

This project documents my personal Security Operations Center (SOC) home lab, built to practice security monitoring, endpoint telemetry analysis, threat detection, and investigation using Elastic Security.

Detections are maintained as code: versioned in Git, validated in CI, and planned to be deployed automatically to Elastic Security through the Detection Rules API and an agentic OpenCode + LLM workflow.

The goal is to understand how security events are generated on an endpoint, collected into a SIEM, and analyzed to identify potentially suspicious activity.

## Objectives

- Build Elastic Security detections using ES|QL and Sysmon / Windows telemetry.
- Develop, test, and document detection packages as code.
- Validate every detection package in CI before merge.
- Deploy rules through the Elastic Detection Rules API from GitHub Actions.
- Connect OpenCode + an LLM to Elastic MCP for agentic detection engineering.
- Document investigation findings, limitations, and improvement opportunities.

## Lab Architecture

The lab components currently relevant to this project:

| Component | Purpose |
|---|---|
| Windows 10 (`win10`, `192.168.207.10`) | Monitored endpoint generating Sysmon and Windows event telemetry |
| Sysmon | Endpoint telemetry: process creation, network connections, file creation, DNS, etc. |
| Ubuntu VM (`theAdmin`, `192.168.207.128`) | Attacker VM for controlled security testing |
| Elastic deployment (planned: Elastic Cloud on GCP) | SIEM and detection rule platform |

No live Elastic deployment exists yet. Telemetry ingestion into Elastic (for example via Elastic Agent on `win10`) will be set up and verified in Phase 4.

**Architecture diagram:** `diagrams/SOC Home Lab Architecture Diagram.png`

## Tools and Technologies

- Elastic Security (ES|QL / EQL detection rules)
- Elastic Cloud on GCP (planned)
- Elastic MCP and Detection Rules API (planned Phases 5–7)
- Microsoft Sysmon and Windows 10 telemetry
- GitHub Actions (Detection-as-Code CI)
- OpenCode + LLM agents (planned agentic workflows)
- Python validator (`scripts/validate_detections.py`)

## Detection Engineering

### Detection 01 — PowerShell Process Execution

**Objective:** Identify PowerShell process creation events in endpoint telemetry for analyst triage.

**Data source (planned Elastic index pattern):** `logs-windows.sysmon_operational-*`, host `win10`, Sysmon Event ID `1` (Process Create).

**Package:** [`detections/detection-01-powershell-sysmon/`](detections/detection-01-powershell-sysmon/)

- `detection.yml` — metadata, Elastic rule settings, validation status
- `search.esql` — ES|QL detection query
- `detection.md` — documentation, validation notes, investigation steps, limitations

**ES|QL query:**

```esql
FROM logs-windows.sysmon_operational-*
| WHERE event.code == "1"
    AND host.name == "win10"
    AND ENDS_WITH(TO_LOWER(process.executable), "\\powershell.exe")
| EVAL User = MV_CONCAT(user.name, "; ")
| KEEP @timestamp, host.name, User, process.parent.executable, process.executable, process.command_line, winlog.event_data.IntegrityLevel
```

**Validation status:** pending — the query has not been executed against a live Elastic deployment yet. Static CI validation runs on every PR.

**Investigation focus:**

- When was the process executed, and on which host?
- Which user account and integrity level were involved?
- What process launched PowerShell?
- What command-line arguments were recorded?
- Are there related network, DNS, or file events around the same time?
- Does the activity require further investigation?

**Important:** PowerShell execution is not inherently malicious. Findings must be assessed in context before classifying activity as suspicious.

## OpenCode <-> Elastic MCP

OpenCode connects to the Elastic Agent Builder MCP server through a remote MCP server named `elastic` configured in `opencode.json`, enabling read-only querying and validation of Elastic telemetry and rules. Credentials are supplied through the `ELASTIC_KIBANA_URL` and `ELASTIC_API_KEY` environment variables and are never committed. Setup, privileges, verification, and troubleshooting are documented in [`docs/elastic-mcp.md`](docs/elastic-mcp.md).

## Detection-as-Code

Detection-as-Code standards, package requirements, branch/PR workflow, and secrets policy are documented in:

- [`docs/detection-as-code.md`](docs/detection-as-code.md)
- [`docs/elastic-detections.md`](docs/elastic-detections.md)
- [`docs/elastic-mcp.md`](docs/elastic-mcp.md)

Run validation locally from the repository root:

```powershell
python -m pip install -r requirements.txt
python scripts/validate_detections.py
```

Every PR into `main` runs `.github/workflows/ValidateDetections.yml`, which validates all packages under `detections/`. Unfinished work stays in `drafts/` and is not validated or deployed.

## Roadmap

1. **GitHub + CI/CD + DaC foundation** — protected `main`, PR workflow, Elastic package standard, strict CI validator (current phase).
2. **OpenCode + LLM setup** — configure OpenCode and a model provider for the repo.
3. **Integrate OpenCode with the repo** — agent can create a branch, write a detection package, run the validator, commit, push, and open a PR.
4. **Elastic Cloud on GCP** — deploy Elastic and ingest telemetry.
5. **Elastic API + MCP** — restricted API key, Detection Rules API, Elastic MCP connected.
6. **OpenCode + Elastic MCP** — agent can query telemetry and test ES|QL.
7. **CI/CD auto-deploy to Elastic** — merged packages deploy via GitHub Actions using protected secrets.
8. **Agentic workflows** — research telemetry, author rules, validate, deploy, verify.

## Legacy Splunk Work

Earlier Splunk detection packages and lab notes are preserved for reference under [`archive/splunk/`](archive/splunk/). They are no longer validated by CI or part of the active project.
