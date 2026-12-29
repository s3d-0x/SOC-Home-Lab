# SOC Home Lab — Elastic Detection-as-Code (Project Agent Guide)

This repository is the active workspace for the SOC Home Lab's **Elastic Security** detection engineering.
The project is **Elastic only**. Splunk work is archived for reference; do not build on it, validate it, or suggest Splunk steps unless the user explicitly asks.

## Repository purpose

Maintain Elastic Security detections as code with a repeatable workflow:

1. Detection package under `detections/<package>/`
2. Static validation via `scripts/validate_detections.py`
3. Pull request + GitHub Actions CI
4. Later phases: Elastic Cloud on GCP, Elastic Detection Rules API + MCP, pipeline auto-deploy, OpenCode agentic workflows

## Package format

Every package under `detections/<package>/` must contain:

- `detection.yml` — metadata, Elastic rule settings (`rule_id` UUIDv4, `type`, `interval`, `from`, `enabled`, `severity`, `risk_score`), log source, tags, MITRE mapping, validation status
- `search.esql` — ES|QL detection query (starts with `FROM`, no unbounded `FROM *`; also supports EQL/query types via `elastic.type`)
- `detection.md` — Objective, Data Source, Detection Logic, ES|QL Query, Validation, Investigation Procedure, Limitations

Current package: `detections/detection-01-powershell-sysmon/` (ID `DET-0001`, `validation.status: pending` until a live Elastic deployment is available).

Unfinished work goes in `drafts/` and must not be promoted until complete and validated.

`archive/splunk/` is read-only history. Do not edit or restore files from it.

`templates/rule-template.json` is a generic template and is never deployed.

## Validator

Run from the repository root before committing:

```powershell
python scripts/validate_detections.py
```

Expected for a valid package with no live deployment: `PASSED`, with a non-blocking warning that `validation.status` is `pending`.

## Git workflow

- Work on a feature branch; never commit directly to `main`.
- Use a branch name like `feat/detection-06-...`, `fix/...`, or `chore/...`.
- Run the validator before committing.
- Keep commits focused; do not rewrite published history or force-push.
- Do not delete or move `archive/splunk/` unless the user explicitly asks.
- When the user wants to commit/push/open a PR, prefer clear PowerShell commands they can run, unless they explicitly ask the agent to do it.

## Lab facts (do not invent)

- Windows endpoint: hostname `win10`, IP `192.168.207.10`; Sysmon telemetry planned for Elastic index pattern `logs-windows.sysmon_operational-*`
- Ubuntu attacker VM: hostname `theAdmin`, IP `192.168.207.128` (controlled testing only)
- Elastic deployment: not yet live; planned as Elastic Cloud on GCP (Phase 4)
- Do not add Splunk hosts, indexes, or deployment steps

## Security rules

- Never commit secrets, API keys, tokens, Elastic Cloud URLs, passwords, or `.env` files.
- Never print secret values in chat or logs. Refer to environment variables or GitHub Secrets by name only.
- Do not weaken CI validation or bypass branch protection.
- Ask before destructive operations (deleting files, rewriting git history, broad shell commands).
- Reversible, low-risk edits to detection packages/docs inside this repo may be made directly when the user requests work.

## Secrets / config conventions

- Local secrets live outside the repo in environment variables or user-profile files.
- GitHub Actions deployment secrets belong in GitHub Actions secrets and protected environments (Phase 7).
- `opencode.json` uses `{env:VAR}` substitutions when credentials are needed; never inline credentials.

## Elastic MCP

- OpenCode has a remote MCP server named `elastic` (configured in `opencode.json`) exposing read-only Elastic Agent Builder tools.
- Credentials come from the `ELASTIC_KIBANA_URL` and `ELASTIC_API_KEY` environment variables; never commit or print them.
- Use the MCP tools for read-only querying and validation of telemetry and rules. See `docs/elastic-mcp.md`.

## Roadmap context

- Phase 1: GitHub + CI/CD + DaC foundation — complete
- Phase 2: OpenCode + LLM ready — current
- Phase 3: Integrate OpenCode with repo/DaC workflow
- Phase 4: Elastic Cloud on GCP + telemetry ingestion
- Phase 5: Elastic API key + Detection Rules API + Elastic MCP
- Phase 6: OpenCode + Elastic MCP
- Phase 7: CI/CD auto-deploy to Elastic
- Phase 8: Agentic detection workflows
