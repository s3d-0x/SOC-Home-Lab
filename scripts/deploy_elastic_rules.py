#!/usr/bin/env python3
"""Deploy Elastic detection-as-code packages to the Kibana Detection Rules API.

Run from the repository root:
    python scripts/deploy_elastic_rules.py
    python scripts/deploy_elastic_rules.py --dry-run
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

DETECTIONS_ROOT = Path("detections")
RULES_API = "/api/detection_engine/rules"

LANGUAGE_BY_TYPE = {
    "esql": "esql",
    "eql": "eql",
    "query": "kuery",
}


def load_packages() -> list[dict]:
    """Load all detection packages and build Detection Rules API payloads."""
    if not DETECTIONS_ROOT.is_dir():
        raise SystemExit("ERROR: detections/ directory not found")

    packages = [
        p for p in sorted(DETECTIONS_ROOT.iterdir())
        if p.is_dir() and not p.name.startswith((".", "_"))
    ]
    if not packages:
        raise SystemExit("ERROR: no detection packages found under detections/")

    payloads: list[dict] = []
    errors: list[str] = []

    for pkg in packages:
        meta_path = pkg / "detection.yml"
        if not meta_path.is_file():
            errors.append(f"{pkg.name}: missing detection.yml")
            continue

        try:
            meta = yaml.safe_load(meta_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{pkg.name}: invalid detection.yml: {exc}")
            continue
        if not isinstance(meta, dict):
            errors.append(f"{pkg.name}: detection.yml must be a YAML mapping")
            continue

        det_id = meta.get("id")
        elastic = meta.get("elastic") or {}
        log_source = meta.get("log_source") or {}
        validation = meta.get("validation") or {}

        if not isinstance(elastic, dict):
            errors.append(f"{det_id or pkg.name}: elastic must be a mapping")
            continue
        if not isinstance(log_source, dict):
            errors.append(f"{det_id or pkg.name}: log_source must be a mapping")
            continue
        if not isinstance(validation, dict):
            validation = {}

        status = validation.get("status")
        if status == "failed":
            errors.append(
                f"{det_id or pkg.name}: validation.status is 'failed'; "
                "refusing to deploy"
            )
            continue

        rule_id = elastic.get("rule_id")
        rule_type = elastic.get("type")
        if rule_id is None or not str(rule_id).strip():
            errors.append(f"{det_id or pkg.name}: missing elastic.rule_id")
            continue
        if rule_type not in LANGUAGE_BY_TYPE:
            errors.append(
                f"{det_id or pkg.name}: unsupported elastic.type {rule_type!r} "
                f"(expected one of {sorted(LANGUAGE_BY_TYPE)})"
            )
            continue

        query_name = meta.get("query_file")
        if not isinstance(query_name, str) or not query_name:
            errors.append(f"{det_id or pkg.name}: missing query_file")
            continue
        query_path = pkg / query_name
        if not query_path.is_file():
            errors.append(f"{det_id or pkg.name}: query_file '{query_name}' not found")
            continue

        query_text = query_path.read_text(encoding="utf-8").strip()
        description = " ".join(str(meta.get("description", "")).split())

        rule_id_str = str(rule_id).strip()
        payload: dict = {
            "rule_id": rule_id_str,
            "name": meta.get("name"),
            "description": description,
            "type": rule_type,
            "language": LANGUAGE_BY_TYPE[rule_type],
            "query": query_text,
            "severity": elastic.get("severity"),
            "risk_score": elastic.get("risk_score"),
            "interval": elastic.get("interval"),
            "from": elastic.get("from"),
            "enabled": bool(elastic.get("enabled", False)),
            "tags": list(meta.get("tags") or []),
            "author": [meta.get("owner")] if meta.get("owner") else [],
            "note": f"Managed by detection-as-code from detections/{pkg.name}",
        }

        # ES|QL rules specify indices in FROM; EQL/query rules use index patterns.
        if rule_type in ("eql", "query"):
            index_pattern = log_source.get("index_pattern")
            if not index_pattern:
                errors.append(
                    f"{det_id or pkg.name}: missing log_source.index_pattern"
                )
                continue
            payload["index"] = [index_pattern]

        payloads.append({
            "package": pkg.name,
            "detection_id": det_id,
            "rule_id": rule_id_str,
            "name": meta.get("name"),
            "enabled": payload["enabled"],
            "payload": payload,
        })

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)

    return payloads


def api_request(
    method: str, url: str, api_key: str, body: dict | None = None
) -> tuple[int, dict | list | str]:
    """Perform an authenticated Kibana Detection Rules API request."""
    data = None
    headers = {
        "Authorization": f"ApiKey {api_key}",
        "Content-Type": "application/json",
        "kbn-xsrf": "true",
    }
    if body is not None:
        data = json.dumps(body).encode("utf-8")

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed: dict | list | str
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                parsed = raw
            return resp.status, parsed
    except urllib.error.HTTPError as exc:
        raw_body = exc.read().decode("utf-8", errors="replace")
        return exc.code, raw_body
    except urllib.error.URLError as exc:
        print(f"ERROR: request failed for {method} {url}: {exc.reason}", file=sys.stderr)
        raise SystemExit(1)


def find_existing_rule(response: dict | list | str) -> dict | None:
    """Extract the existing rule object from a GET rules response."""
    if isinstance(response, dict):
        if isinstance(response.get("data"), list):
            return response["data"][0] if response["data"] else None
        if response.get("id") or response.get("rule_id"):
            return response
    if isinstance(response, list):
        return response[0] if response else None
    return None


def deploy_package(item: dict, kibana_url: str, api_key: str) -> int:
    rule_id = item["rule_id"]
    payload = item["payload"]
    encoded_rule_id = urllib.parse.quote(rule_id, safe="")
    get_url = f"{kibana_url}{RULES_API}?rule_id={encoded_rule_id}"

    status, response = api_request("GET", get_url, api_key)
    if status == 404:
        action = "CREATE"
        post_url = f"{kibana_url}{RULES_API}"
        post_status, body = api_request("POST", post_url, api_key, payload)
        if post_status < 200 or post_status >= 300:
            print(
                f"ERROR: {item['detection_id']} POST failed with HTTP {post_status}: {body}",
                file=sys.stderr,
            )
            return 1
    elif 200 <= status < 300:
        existing = find_existing_rule(response)
        if existing is None or not existing.get("id"):
            action = "CREATE"
            post_url = f"{kibana_url}{RULES_API}"
            post_status, body = api_request("POST", post_url, api_key, payload)
            if post_status < 200 or post_status >= 300:
                print(
                    f"ERROR: {item['detection_id']} POST failed with HTTP {post_status}: {body}",
                    file=sys.stderr,
                )
                return 1
        else:
            action = "UPDATE"
            update_payload = dict(payload)
            update_payload["id"] = existing["id"]
            put_url = f"{kibana_url}{RULES_API}"
            put_status, body = api_request("PUT", put_url, api_key, update_payload)
            if put_status < 200 or put_status >= 300:
                print(
                    f"ERROR: {item['detection_id']} PUT failed with HTTP {put_status}: {body}",
                    file=sys.stderr,
                )
                return 1
    else:
        print(
            f"ERROR: {item['detection_id']} GET failed with HTTP {status}: {response}",
            file=sys.stderr,
        )
        return 1

    print(
        f"{action} {item['detection_id']} rule_id={rule_id} "
        f"name={item['name']!r} enabled={str(item['enabled']).lower()}"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Deploy Elastic detection packages via the Kibana Detection Rules API."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print payloads without making network calls or requiring env vars.",
    )
    args = parser.parse_args()

    items = load_packages()

    if args.dry_run:
        for item in items:
            print(
                f"DRY-RUN {item['detection_id']} rule_id={item['rule_id']} "
                f"name={item['name']!r} enabled={str(item['enabled']).lower()}"
            )
            print(json.dumps(item["payload"], indent=2, sort_keys=True))
        return 0

    kibana_url = os.environ.get("ELASTIC_KIBANA_URL", "").strip()
    api_key = os.environ.get("ELASTIC_API_KEY", "").strip()
    missing = [
        name for name, value in (
            ("ELASTIC_KIBANA_URL", kibana_url),
            ("ELASTIC_API_KEY", api_key),
        )
        if not value
    ]
    if missing:
        print(
            "ERROR: missing required environment variable(s): "
            + ", ".join(missing),
            file=sys.stderr,
        )
        return 1
    kibana_url = kibana_url.rstrip("/")

    failures = 0
    for item in items:
        failures += deploy_package(item, kibana_url, api_key)

    if failures:
        print(f"FAILED: {failures} package(s) failed to deploy", file=sys.stderr)
        return 1
    print(f"SUCCESS: deployed {len(items)} package(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
