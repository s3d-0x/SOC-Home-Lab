# Elastic Detection Rule Deployment

Detection packages under `detections/<package>/` are deployed to Elastic Security through the Kibana Detection Rules API.

## Architecture flow

```
merge to main
  -> Validate (Validate Detections / deploy workflow validation step)
  -> Deploy (Deploy Elastic Rules workflow)
  -> Detection Rules API (/api/detection_engine/rules)
  -> Kibana Security rules
```

Deployment runs only on pushes to `main` (and manual `workflow_dispatch`); pull requests never deploy. The workflow runs the validator before deploying and fails if validation fails.

## GitHub configuration

- **Secrets:** `ELASTIC_KIBANA_URL` (the Kibana base URL) and `ELASTIC_API_KEY` (an API key with permission to manage detection rules). Never commit these values or any Elastic URL to Git; they are passed to the job only via environment variables and are never echoed.
- **Environment:** the deploy job uses the `elastic-production` GitHub environment, which can be protected with required reviewers and environment-scoped secrets.

## Simulation

`scripts/deploy_elastic_rules.py` reads every package under `detections/` and builds a Detection Rules API payload from `detection.yml` and its `query_file`. ES|QL rules omit `index` (indices are in the `FROM` clause); `eql` and `query` rules use `index: [log_source.index_pattern]`. Packages with `validation.status: failed` are refused.

Deployment is an **idempotent upsert by `rule_id`**:

1. `GET /api/detection_engine/rules?rule_id=<rule_id>`
2. If not found (404), `POST /api/detection_engine/rules`
3. If found, `PUT /api/detection_engine/rules` with the full payload plus the existing rule `id`

Each package prints one line with the action (`CREATE`, `UPDATE`, or `DRY-RUN`), detection id, `rule_id`, name, and enabled state. HTTP errors print the status and response body and fail the run.

Rules are deployed as defined in `detection.yml`; with `elastic.enabled: false`, the rule is still upserted but deployed disabled in Kibana so it does not alert until enabled.

## Dry-run usage

Locally, no Elastic credentials or network access are needed:

```bash
python scripts/deploy_elastic_rules.py --dry-run
```

Via GitHub Actions: run the **Deploy Elastic Rules** workflow manually (`workflow_dispatch`) with `dry_run` set to `true`. This prints payloads without calling the API.

## Secrets policy

- Never commit Elastic Cloud/Kibana URLs, API keys, tokens, passwords, or `.env` files.
- Store credentials only in GitHub Actions secrets scoped to the `elastic-production` environment.
