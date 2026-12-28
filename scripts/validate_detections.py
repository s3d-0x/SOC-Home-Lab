#!/usr/bin/env python3
"""Validate detection-as-code packages for the SOC Home Lab repository.

Run from the repository root:
    python scripts/validate_detections.py

Checks:
- Splunk packages under detections/
- Elastic packages under Elasticsearch/detections/
"""

from __future__ import annotations

import re
import sys
import uuid
from pathlib import Path

import yaml

SPLUNK_ROOT = Path("detections")
ELASTIC_ROOT = Path("Elasticsearch") / "detections"

REQUIRED_SPLUNK_TOP = [
    "id", "name", "description", "status", "severity", "owner",
    "log_source", "logic", "schedule", "mitre_attack", "tags",
    "spl_file", "backtest_file", "validation",
]
REQUIRED_SPLUNK_LOG_SOURCE = ["index", "host", "sourcetype", "source", "event_ids"]
REQUIRED_SPLUNK_SCHEDULE = ["cron", "earliest", "latest"]
FORBIDDEN_SPL = [
    (r"^\s*\|\s*search\s+src_ip=\*", "known-broken '| search src_ip=*' filter"),
    (r"\bindex=\*", "unscoped 'index=*' search"),
    (r"(?<!s)ource=", "likely 'source=' typo (missing 's')"),
]

REQUIRED_ELASTIC_TOP = [
    "id", "platform", "name", "description", "status", "severity",
    "owner", "log_source", "elastic", "mitre_attack", "tags",
    "query_file", "validation",
]
REQUIRED_ELASTIC_LOG_SOURCE = ["index_pattern", "host", "event_ids"]
REQUIRED_ELASTIC_RULE = [
    "rule_id", "type", "interval", "from", "enabled", "severity", "risk_score",
]
ALLOWED_ELASTIC_RULE_TYPES = {"esql", "eql", "query"}
ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}
ALLOWED_ELASTIC_VALIDATION = {"pending", "passed", "failed", "experimental"}

DOC_REQUIREMENTS = {
    "objective": ["objective"],
    "data source": ["data source"],
    "detection logic / query": ["detection logic", "spl query", "esql query"],
    "validation": ["validation"],
    "investigation": ["investigation"],
    "limitations": ["limitations"],
}


def count_unescaped_quotes(line: str) -> int:
    count = 0
    escaped = False
    for ch in line:
        if ch == '"' and not escaped:
            count += 1
        if ch == "\\" and not escaped:
            escaped = True
        else:
            escaped = False
    return count


def read_text(path: Path, label: str, errors: list[str]) -> str | None:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        errors.append(f"{label}: cannot read {path.name}: {exc}")
        return None
    if not text.strip():
        errors.append(f"{label}: {path.name} is empty")
        return None
    return text


def check_balanced_syntax(text: str, filename: str, label: str, errors: list[str]) -> None:
    if text.count("(") != text.count(")"):
        errors.append(f"{label}: {filename} has unbalanced parentheses")
    for lineno, line in enumerate(text.splitlines(), 1):
        if count_unescaped_quotes(line) % 2 != 0:
            errors.append(f"{label}: {filename}:{lineno} has unbalanced quotes")


def validate_spl_file(label: str, spl_path: Path, spl_key: str, errors: list[str]) -> None:
    text = read_text(spl_path, label, errors)
    if text is None:
        return

    check_balanced_syntax(text, spl_path.name, label, errors)

    for pattern, desc in FORBIDDEN_SPL:
        if re.search(pattern, text, re.IGNORECASE | re.MULTILINE):
            errors.append(f"{label}: {spl_path.name} contains {desc}")

    if spl_key == "backtest_file" and "earliest=0" not in text:
        errors.append(f"{label}: {spl_path.name} should include earliest=0")
    if spl_key == "spl_file" and "earliest=0" in text:
        errors.append(f"{label}: {spl_path.name} should not include earliest=0")

    print(f"  OK: {spl_path.name} ({len(text.splitlines())} lines)")


def validate_query_file(
    label: str, query_path: Path, rule_type: str, errors: list[str]
) -> None:
    text = read_text(query_path, label, errors)
    if text is None:
        return

    check_balanced_syntax(text, query_path.name, label, errors)

    if rule_type == "esql" and not text.lstrip().upper().startswith("FROM "):
        errors.append(f"{label}: {query_path.name} must be an ES|QL query starting with FROM")
    if re.search(r"\bFROM\s+\*\s*(?:\||$)", text, re.IGNORECASE | re.MULTILINE):
        errors.append(f"{label}: {query_path.name} uses unbounded 'FROM *'")

    print(f"  OK: {query_path.name} ({len(text.splitlines())} lines)")


def validate_docs(label: str, pkg: Path, errors: list[str], warnings: list[str]) -> None:
    docs = sorted(pkg.glob("*.md"))
    if not docs:
        errors.append(f"{label}: missing markdown documentation")
        return

    doc_text = "\n".join(doc.read_text(encoding="utf-8") for doc in docs)
    headings = "\n".join(re.findall(r"(?m)^#{1,3}\s+.*$", doc_text)).lower()

    for section, options in DOC_REQUIREMENTS.items():
        if not any(option in headings for option in options):
            warnings.append(f"{label}: docs missing section '{section}'")
    if doc_text.count("```") % 2 != 0:
        warnings.append(f"{label}: docs have an unclosed code fence")


def validate_splunk_packages(
    errors: list[str], warnings: list[str]
) -> int:
    packages = [
        p for p in sorted(SPLUNK_ROOT.iterdir())
        if p.is_dir() and not p.name.startswith((".", "_"))
    ] if SPLUNK_ROOT.is_dir() else []

    if not SPLUNK_ROOT.is_dir():
        errors.append("detections/ directory not found")
    elif not packages:
        errors.append("No detection packages found under detections/")
    else:
        print(f"Found {len(packages)} Splunk detection package(s)")

    seen_ids: set[str] = set()

    for pkg in packages:
        name = pkg.name
        label = f"splunk/{name}"
        print(f"\nChecking {label}...")
        meta_path = pkg / "detection.yml"

        if not meta_path.is_file():
            errors.append(
                f"{label}: missing detection.yml (move unfinished work to drafts/)"
            )
            continue

        try:
            meta = yaml.safe_load(meta_path.read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                raise ValueError("detection.yml must be a YAML mapping")
        except Exception as exc:
            errors.append(f"{label}: invalid detection.yml: {exc}")
            continue

        for key in REQUIRED_SPLUNK_TOP:
            if key not in meta:
                errors.append(f"{label}: detection.yml missing required key '{key}'")

        det_id = meta.get("id")
        if det_id:
            if det_id in seen_ids:
                errors.append(f"{label}: duplicate Splunk detection id '{det_id}'")
            seen_ids.add(det_id)

        log_source = meta.get("log_source") or {}
        for key in REQUIRED_SPLUNK_LOG_SOURCE:
            if key not in log_source:
                errors.append(f"{label}: log_source missing '{key}'")

        schedule = meta.get("schedule") or {}
        for key in REQUIRED_SPLUNK_SCHEDULE:
            if key not in schedule:
                errors.append(f"{label}: schedule missing '{key}'")

        validation = meta.get("validation") or {}
        backtest_status = (validation.get("backtest") or {}).get("status")
        if backtest_status != "passed":
            errors.append(
                f"{label}: validation.backtest.status must be 'passed' "
                f"(got {backtest_status!r})"
            )

        for spl_key in ("spl_file", "backtest_file"):
            spl_name = meta.get(spl_key)
            if not isinstance(spl_name, str) or not spl_name:
                errors.append(f"{label}: {spl_key} must be a file name string")
                continue
            spl_path = pkg / spl_name
            if not spl_path.is_file():
                errors.append(f"{label}: {spl_key} '{spl_name}' does not exist")
                continue
            validate_spl_file(label, spl_path, spl_key, errors)

        validate_docs(label, pkg, errors, warnings)

    return len(packages)


def validate_elastic_packages(
    errors: list[str], warnings: list[str]
) -> int:
    packages = [
        p for p in sorted(ELASTIC_ROOT.iterdir())
        if p.is_dir() and not p.name.startswith((".", "_"))
    ] if ELASTIC_ROOT.is_dir() else []

    if not ELASTIC_ROOT.is_dir():
        errors.append("Elasticsearch/detections/ directory not found")
    elif not packages:
        errors.append("No Elastic detection packages found under Elasticsearch/detections/")
    else:
        print(f"\nFound {len(packages)} Elastic detection package(s)")

    seen_ids: set[str] = set()
    seen_rule_ids: set[str] = set()

    for pkg in packages:
        name = pkg.name
        label = f"elastic/{name}"
        print(f"\nChecking {label}...")
        meta_path = pkg / "detection.yml"

        if not meta_path.is_file():
            errors.append(
                f"{label}: missing detection.yml (move unfinished work to drafts/)"
            )
            continue

        try:
            meta = yaml.safe_load(meta_path.read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                raise ValueError("detection.yml must be a YAML mapping")
        except Exception as exc:
            errors.append(f"{label}: invalid detection.yml: {exc}")
            continue

        for key in REQUIRED_ELASTIC_TOP:
            if key not in meta:
                errors.append(f"{label}: detection.yml missing required key '{key}'")

        if meta.get("platform") != "elastic":
            errors.append(f"{label}: platform must be 'elastic'")

        det_id = meta.get("id")
        if det_id:
            if det_id in seen_ids:
                errors.append(f"{label}: duplicate Elastic detection id '{det_id}'")
            seen_ids.add(det_id)

        log_source = meta.get("log_source") or {}
        for key in REQUIRED_ELASTIC_LOG_SOURCE:
            if key not in log_source:
                errors.append(f"{label}: log_source missing '{key}'")
        index_pattern = log_source.get("index_pattern")
        if isinstance(index_pattern, str) and index_pattern.strip() == "*":
            errors.append(f"{label}: log_source.index_pattern must not be '*'")

        elastic = meta.get("elastic") or {}
        for key in REQUIRED_ELASTIC_RULE:
            if key not in elastic:
                errors.append(f"{label}: elastic section missing '{key}'")

        rule_id = elastic.get("rule_id")
        if rule_id is not None:
            try:
                rule_uuid = uuid.UUID(str(rule_id))
            except (ValueError, AttributeError, TypeError):
                errors.append(f"{label}: elastic.rule_id is not a valid UUID")
            else:
                if rule_uuid.int == 0:
                    errors.append(f"{label}: elastic.rule_id is a placeholder UUID")
                elif rule_uuid.version != 4:
                    errors.append(f"{label}: elastic.rule_id must be a UUIDv4")
                if str(rule_uuid) in seen_rule_ids:
                    errors.append(f"{label}: duplicate elastic.rule_id '{rule_uuid}'")
                seen_rule_ids.add(str(rule_uuid))

        rule_type = elastic.get("type")
        if rule_type is not None and rule_type not in ALLOWED_ELASTIC_RULE_TYPES:
            errors.append(
                f"{label}: elastic.type must be one of {sorted(ALLOWED_ELASTIC_RULE_TYPES)}"
            )

        severity = elastic.get("severity")
        if severity is not None and severity not in ALLOWED_SEVERITIES:
            errors.append(
                f"{label}: elastic.severity must be one of {sorted(ALLOWED_SEVERITIES)}"
            )

        risk_score = elastic.get("risk_score")
        if risk_score is not None and (
            isinstance(risk_score, bool)
            or not isinstance(risk_score, int)
            or not 1 <= risk_score <= 100
        ):
            errors.append(f"{label}: elastic.risk_score must be an integer 1-100")

        interval = elastic.get("interval")
        if interval is not None and not re.fullmatch(r"\d+[smhd]", str(interval)):
            errors.append(f"{label}: elastic.interval must look like '5m', '1h', '1d'")

        if "from" in elastic and not isinstance(elastic.get("from"), str):
            errors.append(f"{label}: elastic.from must be a string such as 'now-9m'")

        if "enabled" in elastic and not isinstance(elastic.get("enabled"), bool):
            errors.append(f"{label}: elastic.enabled must be true or false")

        validation = meta.get("validation")
        if not isinstance(validation, dict):
            errors.append(f"{label}: validation must be a mapping")
        else:
            status = validation.get("status")
            if status not in ALLOWED_ELASTIC_VALIDATION:
                errors.append(
                    f"{label}: validation.status must be one of "
                    f"{sorted(ALLOWED_ELASTIC_VALIDATION)} (got {status!r})"
                )
            elif status == "pending":
                warnings.append(f"{label}: validation.status is 'pending' (experimental)")

        query_name = meta.get("query_file")
        if not isinstance(query_name, str) or not query_name:
            errors.append(f"{label}: query_file must be a file name string")
        else:
            query_path = pkg / query_name
            if not query_path.is_file():
                errors.append(f"{label}: query_file '{query_name}' does not exist")
            else:
                validate_query_file(
                    label, query_path, str(rule_type) if rule_type else "", errors
                )

        validate_docs(label, pkg, errors, warnings)

    return len(packages)


def main() -> int:
    errors: list[str] = []
    warnings: list[str] = []

    splunk_count = validate_splunk_packages(errors, warnings)
    elastic_count = validate_elastic_packages(errors, warnings)
    total = splunk_count + elastic_count

    print("\n=== Validation summary ===")
    for warning in warnings:
        print(f"::warning::{warning}")
    for error in errors:
        print(f"::error::{error}")

    counts = f"{total} package(s) checked ({splunk_count} Splunk, {elastic_count} Elastic)"
    if errors:
        print(f"FAILED: {counts}, {len(errors)} error(s), {len(warnings)} warning(s)")
        return 1

    print(f"PASSED: {counts}, 0 error(s), {len(warnings)} warning(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
