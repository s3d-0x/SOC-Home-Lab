# Detection-as-Code (DaC) Workflow

This repository treats detections as code: every detection is a versioned package reviewed by pull request, validated by CI, and later deployed automatically to the SIEM.

## Principles

1. **Git is the source of truth** — detections are edited in the repo, not in the SIEM UI.
2. **PR-only changes** — `main` is protected; every change goes through a branch, pull request, and CI check.
3. **One package per detection** — metadata, query, validation evidence, and documentation live together.
4. **Validation is repeatable** — the same validator runs locally and in GitHub Actions.
5. **No secrets in Git** — SIEM URLs/API keys live only in GitHub Actions secrets or protected environments.
6. **Drafts are isolated** — unfinished work stays in `drafts/` and is never deployed.

## Repository layout

```
.
├── detections/                                  # Validated Splunk packages
│   └── detection-XX-name/
│       ├── detection.yml                        # Metadata, log source, logic, schedule, validation
│       ├── search.spl                           # Production SPL (no earliest=0)
│       ├── backtest.spl                         # Historical backtest SPL (earliest=0)
│       └── detection-XX-name.md                 # Documentation and evidence
├── Elasticsearch/
│   ├── README.md
│   ├── templates/rule-template.json             # Generic template (never deployed)
│   └── detections/
│       └── detection-XX-name/
│           ├── detection.yml                    # Metadata + Elastic rule settings
│           ├── search.esql                      # ES|QL query
│           └── detection.md                     # Documentation and validation notes
├── drafts/                                      # Unfinished work (not validated, not deployed)
├── scripts/validate_detections.py               # Shared local + CI validator
├── docs/detection-as-code.md                    # This document
└── .github/
    ├── pull_request_template.md
    └── workflows/ValidateDetections.yml
```

## Splunk package requirements

- `detection.yml` includes required keys: `id`, `name`, `description`, `status`, `severity`, `owner`, `log_source`, `logic`, `schedule`, `mitre_attack`, `tags`, `spl_file`, `backtest_file`, `validation`.
- `log_source` includes `index`, `host`, `sourcetype`, `source`, `event_ids`.
- `schedule` includes `cron`, `earliest`, `latest`.
- `validation.backtest.status` must be `passed`.
- `search.spl` and `backtest.spl` exist, are non-empty, have balanced quotes/parentheses, do not use `index=*` or broken `| search src_ip=*`, and avoid `source=` typos.
- `backtest.spl` contains `earliest=0`; `search.spl` does not.
- At least one `.md` document exists with Objective, Data Source, Detection Logic, Validation, Investigation, and Limitations sections.

## Elastic package requirements

- `detection.yml` includes `id`, `platform: elastic`, `name`, `description`, `status`, `severity`, `owner`, `log_source`, `elastic`, `mitre_attack`, `tags`, `query_file`, `validation`.
- `elastic` includes a real UUIDv4 `rule_id` (unique, not the placeholder all-zero UUID), `type`, `interval`, `from`, `enabled`, `severity`, `risk_score`.
- `log_source` includes `index_pattern`, `host`, `event_ids`; `index_pattern` must not be `*`.
- `query_file` (`search.esql`) exists, is non-empty, has balanced quotes/parentheses, starts with `FROM` for ES|QL, and does not use unbounded `FROM *`.
- Validation status is tracked; `pending` is allowed for experimental rules and produces a CI warning.
- Documentation includes the same sections as Splunk packages.

## Local workflow

1. Start from updated `main` and create a branch:

   ```powershell
   git checkout main
   git pull
   git checkout -b feat/detection-06-example
   ```

2. Add or edit the package (or work in `drafts/` first).
3. Install validator dependency once:

   ```powershell
   python -m pip install -r requirements.txt
   ```

4. Run the validator from the repository root:

   ```powershell
   python scripts/validate_detections.py
   ```

5. Commit and push:

   ```powershell
   git add detections Elasticsearch drafts README.md docs
   git commit -m "Add Detection 06: example"
   git push -u origin feat/detection-06-example
   ```

6. Open a pull request into `main`. CI must pass before merge; delete the branch after merge.

## CI

`.github/workflows/ValidateDetections.yml` runs on pushes to `main`, pull requests to `main`, and manual dispatch. It installs `requirements.txt` and runs `python scripts/validate_detections.py`. Any validation error fails the job; documentation/validation warnings are shown as annotations.

## Promotion from draft

1. Complete metadata, query, validation, and documentation.
2. Move the folder:
   - Splunk: `git mv drafts/<package> detections/<package>`
   - Elastic: `git mv drafts/<package> Elasticsearch/detections/<package>`
3. Run the validator and open a PR.

## Secrets policy

- Never commit API keys, tokens, passwords, webhook URLs, or Elastic Cloud credentials.
- Never paste secrets into chat or issue/PR descriptions.
- Deployment credentials will be stored in GitHub Actions secrets and protected environments (planned Phase 7: CI/CD auto-deploy to Elastic Detection Rules API).

## Planned agentic workflow (Phases 2–7)

1. OpenCode + LLM configured for the repo with guardrails.
2. OpenCode connects to Elastic MCP to inspect telemetry and test ES|QL.
3. Agent creates a branch, writes the package + docs, runs the validator, commits, pushes, and opens a PR.
4. CI validates the PR.
5. After merge, GitHub Actions upserts the rule via Elastic Detection Rules API using protected secrets.
6. Agent verifies the deployed rule in Kibana/Elastic and records the result.
