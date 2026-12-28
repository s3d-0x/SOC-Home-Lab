# OpenCode Agent Workflow

This document describes how the OpenCode agent operates in the SOC Home Lab repository.

## Agent environment

| Component | Value |
|---|---|
| Agent VM | Ubuntu 26.04 LTS (`192.168.207.133`) |
| Agent CLI | OpenCode CLI 2.6.7 |
| Model | `opencode/deepseek-v4.1-flash-free` |

## Project configuration

- **`opencode.json`** — selects the default model, loads project instructions (`AGENTS.md`, `docs/detection-as-code.md`, `docs/elastic-detections.md`), and defines tool permissions.
- **`AGENTS.md`** — project guide covering repository purpose, detection package format, validator, git workflow, lab facts, and security rules.

## Standard workflow

1. **Branch** from updated `main`:
   ```bash
   git checkout main && git pull
   git checkout -b chore/<short-description>
   ```
2. **Edit** only the files required for the task, following the package and documentation standards.
3. **Validate**:
   ```bash
   python scripts/validate_detections.py
   ```
   The validator must pass before committing. A non-blocking `pending` validation warning is expected until a live Elastic deployment is available.
4. **Commit** with a focused message:
   ```bash
   git add <files>
   git commit -m "<type>: <summary>"
   ```
5. **Push** the branch:
   ```bash
   git push -u origin chore/<short-description>
   ```
6. **Open a pull request** into `main`:
   ```bash
   gh pr create --base main --title "<type>: <summary>" --body "<summary and validation result>"
   ```

Include the validator result in the pull request description. CI (`.github/workflows/ValidateDetections.yml`) re-runs validation on the PR.

## Guardrails

- **Elastic only** — do not build on, validate, or suggest Splunk steps.
- **`archive/splunk/` is read-only** — never edit, delete, or move it; it is reference history only.
- **Never commit secrets** — no API keys, tokens, passwords, Elastic Cloud URLs, or `.env` files. Never print secret values in chat or logs.
- **Permissions in `opencode.json`**:
  - External directory access asks by default; only `~/AppData/Local/Temp/opencode/*` is allowed.
  - Reading `*.env`, `*.env.*` (except `*.env.example`), `secrets/*`, `*.pem`, and `*.key` is denied.
  - Editing `archive/*` is denied; editing `.github/workflows/*` requires approval.
  - Shell commands ask by default, with read-only git/validation commands allowed and destructive commands (force-push, hard reset, `git clean`, recursive delete) denied.
- **Never commit directly to `main`**, force-push, or bypass CI/branch protection.
