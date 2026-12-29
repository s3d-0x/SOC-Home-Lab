# Detection-as-Code (DaC) Workflow

This repository treats detections as code: every detection is a versioned package reviewed by pull request, validated by CI, and later deployed automatically to Elastic Security.

## Principles

1. **Git is the source of truth** — detections are edited in the repo, not only in the Kibana UI.
2. **PR-only changes** — `main` is protected; every change goes through a branch, pull request, and CI check.
3. **One package per detection** — metadata, query, validation evidence, and documentation live together.
4. **Validation is repeatable** — the same validator runs locally and in GitHub Actions.
5. **No secrets in Git** — Elastic URLs, API keys, and tokens live only in GitHub Actions secrets or protected environments.
6. **Drafts are isolated** — unfinished work stays in `drafts/` and is never deployed.

## Repository layout

```
.
├── detections/                                  # Validated Elastic detection packages
│   └── detection-XX-name/
│       ├── detection.yml                        # Metadata + Elastic rule settings
│       ├── search.esql                          # ES|QL (or EQL/query) detection logic
│       └── detection.md                         # Documentation and validation notes
├── templates/
│   └── rule-template.json                       # Generic template (never deployed)
├── drafts/                                      # Unfinished work (not validated, not deployed)
├── archive/splunk/                              # Archived Splunk work (reference only)
├── scripts/
│   ├── validate_detections.py                   # Shared local + CI validator
│   └── deploy_elastic_rules.py                  # Kibana Detection Rules API upsert
├── docs/
│   ├── detection-as-code.md                     # This document
│   ├── elastic-detections.md                    # Elastic package standard and lifecycle
│   └── elastic-deployment.md                    # CI/CD deployment via Detection Rules API
└── .github/
    ├── pull_request_template.md
    └── workflows/
        ├── ValidateDetections.yml
        └── DeployElasticRules.yml
```

## Elastic package requirements

- `detection.yml` includes required keys: `id`, `platform: elastic`, `name`, `description`, `status`, `severity`, `owner`, `log_source`, `elastic`, `mitre_attack`, `tags`, `query_file`, `validation`.
- `elastic` includes a real UUIDv4 `rule_id` (unique, not the placeholder all-zero UUID), `type`, `interval`, `from`, `enabled`, `severity`, `risk_score`.
- `log_source` includes `index_pattern`, `host`, `event_ids`; `index_pattern` must not be `*`.
- `query_file` (`search.esql`) exists, is non-empty, has balanced quotes/parentheses, starts with `FROM` for ES|QL, and does not use unbounded `FROM *`.
- `validation.status` is tracked; `pending` is allowed for untested rules and produces a non-blocking CI warning.
- At least one `.md` document exists with Objective, Data Source, Detection Logic, Validation, Investigation, and Limitations sections.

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
   git add detections drafts README.md docs
   git commit -m "Add Detection 06: example"
   git push -u origin feat/detection-06-example
   ```

6. Open a pull request into `main`. CI must pass before merge; delete the branch after merge.

## CI

`.github/workflows/ValidateDetections.yml` runs on pushes to `main`, pull requests to `main`, and manual dispatch. It installs `requirements.txt` and runs `python scripts/validate_detections.py`. Any validation error fails the job; documentation/validation warnings are shown as annotations.

`.github/workflows/DeployElasticRules.yml` deploys detection packages to Elastic Security after merges to `main` (and supports manual `workflow_dispatch` with a `dry_run` input). It validates first, then runs `python scripts/deploy_elastic_rules.py` against the Kibana Detection Rules API, performing an idempotent upsert by `rule_id` using secrets scoped to the `elastic-production` environment. It never runs on pull requests. See [elastic-deployment.md](elastic-deployment.md) for architecture, required secrets, and dry-run usage.

## Promotion from draft

1. Complete metadata, ES|QL query, validation, and documentation.
2. Move the folder:

   ```powershell
   git mv drafts/<package> detections/<package>
   ```

3. Run the validator and open a PR.

## Secrets policy

- Never commit Elastic Cloud URLs, API keys, tokens, passwords, or webhook URLs.
- Never paste secrets into chat or issue/PR descriptions.
- Deployment credentials are stored in GitHub Actions secrets and the protected `elastic-production` environment; see [elastic-deployment.md](elastic-deployment.md).

## Planned agentic workflow (Phases 2–7)

1. OpenCode + LLM configured for the repo with guardrails.
2. OpenCode connects to Elastic MCP to inspect telemetry and test ES|QL.
3. Agent creates a branch, writes the package + docs, runs the validator, commits, pushes, and opens a PR.
4. CI validates the PR.
5. After merge, GitHub Actions upserts the rule via the Elastic Detection Rules API using protected secrets.
6. Agent verifies the deployed rule in Kibana/Elastic and records the result.
