# Elastic Detection Engineering

This repository contains Elastic Security detection rules written in ES|QL / EQL, maintained as code for the planned Elastic deployment (Elastic Cloud on GCP, Elastic MCP, and CI/CD auto-deploy).

The starter folder was contributed by `secure0` in PR #3 and is being converted into proper detection-as-code packages.

## Repository layout

```
detections/
└── detection-01-powershell-sysmon/
    ├── detection.yml           # Metadata, Elastic rule settings, validation status
    ├── search.esql             # Detection query (source of truth)
    └── detection.md            # Objective, data source, logic, validation, limitations
templates/
└── rule-template.json          # Generic Elastic rule template (NOT deployable)
archive/
└── splunk/                     # Legacy Splunk work (reference only, not validated)
```

## Package standard

Every package under `detections/<package>/` must contain:

| File | Purpose |
|---|---|
| `detection.yml` | Metadata and Elastic rule settings (`rule_id` UUIDv4, `type`, `interval`, `from`, `enabled`, `severity`, `risk_score`), log source, tags, MITRE mapping, validation status |
| `search.esql` | The detection query (ES|QL; must start with `FROM` and not use unbounded `FROM *`) |
| `detection.md` | Documentation: Objective, Data Source, Detection Logic, ES|QL Query, Validation, Investigation Procedure, Limitations |

`templates/rule-template.json` is a generic template only. Do **not** place template or placeholder rules under `detections/`.

## Lifecycle

1. **Draft:** unfinished work stays in `drafts/`.
2. **Package:** complete package under `detections/` with `validation.status: pending` until tested against a live Elastic deployment.
3. **Validate:** CI runs `scripts/validate_detections.py` on every PR.
4. **Promote / deploy:** after Elastic Cloud, MCP, and CI/CD deployment are wired up (Phases 4–7), rules with live validation may be marked `passed` and deployed through the Elastic Detection Rules API.

## Validation

From the repository root:

```powershell
python scripts/validate_detections.py
```

There is no live Elastic deployment yet, so the current Elastic rule is marked `validation.status: pending` (CI shows a non-blocking warning).

## Secrets

Never commit Elastic Cloud URLs, API keys, or service tokens. Deployment secrets belong in GitHub Actions secrets and protected environments (Phase 7).
