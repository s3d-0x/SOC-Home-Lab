#!/usr/bin/env python3
"""Validate Elastic detection-as-code packages.

Run from the repository root:
    python scripts/validate_detections.py
"""

from __future__ import annotations

import re
import sys
import uuid
from pathlib import Path

import yaml

DETECTIONS_ROOT = Path("detections")

REQUIRED_TOP = [
    "id", "platform", "name", "description", "status", "severity",
    "owner", "log_source", "elastic", "mitre_attack", "tags",
    "query_file", "validation",
]
REQUIRED_LOG_SOURCE = ["index_pattern", "host", "event_ids"]
REQUIRED_ELASTIC_RULE = [
    "rule_id", "type", "interval", "from", "enabled", "severity", "risk_score",
]
ALLOWED_RULE_TYPES = {"esql", "eql", "query"}
ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}
ALLOWED_VALIDATION = {"pending", "passed", "failed", "experimental"}

DOC_REQUIREMENTS = {
    "objective": ["objective"],
    "data source": ["data source"],
    "detection logic / query": ["detection logic", "esql query", "eql query"],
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


def validate_query_file(
    label: str, query_path: Path, rule_type: str, errors: list[str]
) -> None:
    text = read_text(query_path, label, errors)
    if text is None:
        return

    if text.count("(") != text.count(")"):
        errors.append(f"{label}: {query_path.name} has unbalanced parentheses")
    for lineno, line in enumerate(text.splitlines(), 1):
        if count_unescaped_quotes(line) % 2 != 0:
            errors.append(f"{label}: {query_path.name}:{lineno} has unbalanced quotes")

    if rule_type == "esql" and not text.lstrip().upper().startswith("FROM "):
        errors.append(
            f"{label}: {query_path.name} must be an ES|QL query starting with FROM"
        )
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


def validate_packages(errors: list[str], warnings: list[str]) -> int:
    if not DETECTIONS_ROOT.is_dir():
        errors.append("detections/ directory not found")
        return 0

    packages = [
        p for p in sorted(DETECTIONS_ROOT.iterdir())
        if p.is_dir() and not p.name.startswith((".", "_"))
    ]

    if not packages:
        errors.append("No Elastic detection packages found under detections/")
        return 0

    print(f"Found {len(packages)} Elastic detection package(s)")

    seen_ids: set[str] = set()
    seen_rule_ids: set[str] = set()

    for pkg in packages:
        label = f"elastic/{pkg.name}"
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

        for key in REQUIRED_TOP:
            if key not in meta:
                errors.append(f"{label}: detection.yml missing required key '{key}'")

        if meta.get("platform") != "elastic":
            errors.append(f"{label}: platform must be 'elastic'")

        det_id = meta.get("id")
        if det_id:
            if det_id in seen_ids:
                errors.append(f"{label}: duplicate detection id '{det_id}'")
            seen_ids.add(det_id)

        log_source = meta.get("log_source") or {}
        for key in REQUIRED_LOG_SOURCE:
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
        if rule_type is not None and rule_type not in ALLOWED_RULE_TYPES:
            errors.append(
                f"{label}: elastic.type must be one of {sorted(ALLOWED_RULE_TYPES)}"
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
            if status not in ALLOWED_VALIDATION:
                errors.append(
                    f"{label}: validation.status must be one of "
                    f"{sorted(ALLOWED_VALIDATION)} (got {status!r})"
                )
            elif status in ("pending", "experimental"):
                warnings.append(f"{label}: validation.status is '{status}'")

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

    count = validate_packages(errors, warnings)

    print("\n=== Validation summary ===")
    for warning in warnings:
        print(f"::warning::{warning}")
    for error in errors:
        print(f"::error::{error}")

    counts = f"{count} Elastic package(s) checked"
    if errors:
        print(f"FAILED: {counts}, {len(errors)} error(s), {len(warnings)} warning(s)")
        return 1

    print(f"PASSED: {counts}, 0 error(s), {len(warnings)} warning(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
