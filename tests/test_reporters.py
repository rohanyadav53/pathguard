from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from pathguard.models import ScanReport
from pathguard.reporters.html_reporter import build_mermaid, render_html, write_html
from pathguard.reporters.json_reporter import render_json, write_json
from pathguard.reporters.sarif_reporter import build_sarif, write_sarif
from pathguard.scanner import ScanOptions, scan
from tests.conftest import POLICIES, requires_opa

SCHEMA = json.loads((Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text())


def validate_sarif(doc: dict[str, Any]) -> None:
    jsonschema.Draft4Validator(SCHEMA).validate(doc)


@pytest.mark.parametrize("name", ["s01", "s03", "s07", "s09", "s10", "s11"])
def test_sarif_is_schema_valid_without_policy(scenario: Any, name: str) -> None:
    report = scan(scenario(name), ScanOptions()).report
    doc = build_sarif(report)
    validate_sarif(doc)
    assert len(doc["runs"][0]["results"]) == len(report.reportable_paths)


@requires_opa
def test_sarif_with_policy_violations(scenario: Any, tmp_path: Path) -> None:
    report = scan(scenario("s05"), ScanOptions(policy_dir=POLICIES)).report
    out = write_sarif(report, tmp_path / "r.sarif")
    doc = json.loads(out.read_text())
    validate_sarif(doc)
    run = doc["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert rule_ids == sorted(rule_ids)
    assert "PG002-public-cve-to-cluster-credentials" in rule_ids
    for res in run["results"]:
        assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"].endswith("orders.yaml")
        assert loc["region"]["startLine"] >= 1
    assert run["properties"]["policyAllow"] is False


def test_json_round_trip(scenario: Any, tmp_path: Path) -> None:
    report = scan(scenario("s04"), ScanOptions()).report
    data = json.loads(write_json(report, tmp_path / "r.json").read_text())
    assert data["reportable_paths"] == [report.paths[0].id]
    data.pop("reportable_paths")
    assert ScanReport.model_validate(data) == report
    assert render_json(report).endswith("\n")


def test_html_escapes_untrusted_names(write: Any, tmp_path: Path) -> None:
    write(
        "evil.yaml",
        """
apiVersion: apps/v1
kind: Deployment
metadata: {name: "<script>alert(1)</script>", namespace: x}
spec:
  template:
    metadata: {labels: {app: e}}
    spec:
      containers: [{name: c, image: e:1}]
---
apiVersion: v1
kind: Service
metadata: {name: e, namespace: x}
spec: {type: LoadBalancer, selector: {app: e}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: b}
roleRef: {kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: default, namespace: x}]
""",
    )
    report = scan(tmp_path, ScanOptions()).report
    page = render_html(report)
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    mermaid = build_mermaid(report.paths)
    assert "<script>" not in mermaid and '"' not in mermaid.split("[", 1)[1].split("]", 1)[0][2:-2]


def test_html_structure(scenario: Any, tmp_path: Path) -> None:
    report = scan(scenario("s07"), ScanOptions()).report
    page = write_html(report, tmp_path / "r.html").read_text()
    assert page.startswith("<!DOCTYPE html>")
    assert "cdn.jsdelivr.net/npm/mermaid" in page and "pathguardFallback" in page
    assert page.count('class="path sev-') == len(report.paths)
    assert "not evaluated" in page  # no policy run
    mermaid = build_mermaid(report.paths)
    assert mermaid.startswith("flowchart LR")
    assert "stroke:#d1242f" in mermaid  # critical path drawn in red
    assert "class " in mermaid


@requires_opa
def test_html_verdicts(scenario: Any) -> None:
    deny = render_html(scan(scenario("s02"), ScanOptions(policy_dir=POLICIES)).report)
    allow = render_html(scan(scenario("s09"), ScanOptions(policy_dir=POLICIES)).report)
    assert 'verdict fail">FAIL' in deny and "PG001-critical-attack-path" in deny
    assert 'verdict pass">PASS' in allow and "No attack paths" in allow
