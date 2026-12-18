"""SARIF 2.1.0 output for GitHub Code Scanning.

One result per reportable attack path (rule ``PG-PATH-<SEVERITY>``) plus one per
policy deny violation (rule = the Rego rule id). ``security-severity`` lets
GitHub rank alerts; ``partialFingerprints`` keep alerts stable across runs.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pathguard.models import AttackPath, ScanReport, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/rohanyadav53/pathguard"

_PATH_RULES = {
    Severity.CRITICAL: ("error", "9.5"),
    Severity.HIGH: ("error", "7.5"),
    Severity.MEDIUM: ("warning", "5.0"),
    Severity.LOW: ("note", "2.0"),
}

_POLICY_RULE_TEXT = {
    "PG001-critical-attack-path": "Attack path with a critical composite risk score",
    "PG002-public-cve-to-cluster-credentials": (
        "Internet-exposed workload with a high/critical CVE reaches cluster-admin or Secrets"
    ),
    "PG003-critical-cve-to-crown-jewel": (
        "Critical CVE on an internet-exposed foothold reaches a crown-jewel asset"
    ),
}


def _path_rule(sev: Severity) -> dict[str, Any]:
    level, sec = _PATH_RULES[sev]
    return {
        "id": f"PG-PATH-{sev.value.upper()}",
        "name": f"{sev.value.capitalize()}AttackPath",
        "shortDescription": {"text": f"{sev.value.capitalize()} attack path to a sensitive asset"},
        "fullDescription": {
            "text": (
                "A public entry point reaches a sensitive asset through workloads and "
                "identities declared in this repository's SBOM and infrastructure code."
            )
        },
        "defaultConfiguration": {"level": level},
        "helpUri": f"{INFO_URI}#composite-risk-score",
        "help": {
            "text": "Break the chain: patch the foothold CVE, drop the token mount, "
            "or narrow the RBAC / IAM grant on the path."
        },
        "properties": {"tags": ["security", "attack-path"], "security-severity": sec},
    }


def _policy_rule(rule_id: str) -> dict[str, Any]:
    return {
        "id": rule_id,
        "name": rule_id.split("-", 1)[-1].replace("-", " ").title().replace(" ", ""),
        "shortDescription": {"text": _POLICY_RULE_TEXT.get(rule_id, f"Policy rule {rule_id}")},
        "defaultConfiguration": {"level": "error"},
        "helpUri": f"{INFO_URI}#policies",
        "properties": {"tags": ["security", "policy"], "security-severity": "9.0"},
    }


def _location(path: AttackPath) -> list[dict[str, Any]]:
    if path.source is None:
        return []
    return [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": path.source.file, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": max(1, path.source.line)},
            },
            "message": {"text": path.steps[1].name if len(path.steps) > 1 else path.steps[0].name},
        }
    ]


def _chain(path: AttackPath) -> str:
    return " -> ".join(s.name for s in path.steps)


def build_sarif(report: ScanReport) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    by_id = {p.id: p for p in report.paths}

    for path in report.reportable_paths:
        rule = _path_rule(path.severity)
        rules.setdefault(rule["id"], rule)
        cves = ", ".join(path.foothold.cves[:3]) or "no known CVE"
        results.append(
            {
                "ruleId": rule["id"],
                "level": rule["defaultConfiguration"]["level"],
                "message": {
                    "text": (
                        f"Attack path {path.id} (score {path.score}, {path.severity.value}): "
                        f"{_chain(path)}. Foothold: {cves}."
                    )
                },
                "locations": _location(path),
                "partialFingerprints": {"pathguardPath/v1": path.id},
                "properties": {
                    "score": path.score,
                    "severity": path.severity.value,
                    "hops": path.hops,
                    "target": path.target,
                    "security-severity": f"{path.score / 10:.1f}",
                },
            }
        )

    if report.policy is not None:
        for violation in report.policy.deny:
            rule = _policy_rule(violation.rule)
            rules.setdefault(rule["id"], rule)
            vpath = by_id.get(violation.path_id or "")
            results.append(
                {
                    "ruleId": violation.rule,
                    "level": "error",
                    "message": {"text": violation.message},
                    "locations": _location(vpath) if vpath else [],
                    "partialFingerprints": {
                        "pathguardPolicy/v1": f"{violation.rule}:{violation.path_id}"
                    },
                }
            )

    rule_list = sorted(rules.values(), key=lambda r: str(r["id"]))
    index = {r["id"]: i for i, r in enumerate(rule_list)}
    for res in results:
        res["ruleIndex"] = index[res["ruleId"]]

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PathGuard",
                        "version": report.version,
                        "semanticVersion": report.version,
                        "informationUri": INFO_URI,
                        "rules": rule_list,
                    }
                },
                "originalUriBaseIds": {"%SRCROOT%": {"uri": "./"}},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": w}}
                            for w in report.warnings[:100]
                        ],
                    }
                ],
                "properties": {
                    "policyAllow": None if report.policy is None else report.policy.allow,
                    "graph": report.graph.model_dump(mode="json"),
                },
            }
        ],
    }


def write_sarif(report: ScanReport, path: Path) -> Path:
    path.write_text(json.dumps(build_sarif(report), indent=2) + "\n", encoding="utf-8")
    return path
