from __future__ import annotations

import stat
from pathlib import Path
from typing import Any

import pytest

from pathguard.policy.opa_engine import (
    OpaEngine,
    OpaError,
    OpaUnavailableError,
    build_policy_input,
    find_opa,
)
from pathguard.scanner import ScanOptions, scan
from tests.conftest import POLICIES, requires_opa


def fake_opa(tmp_path: Path, body: str) -> Path:
    script = tmp_path / "opa"
    script.write_text("#!/bin/sh\n" + body + "\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


@requires_opa
def test_vulnerable_scenario_is_denied(scenario: Any) -> None:
    report = scan(scenario("s01"), ScanOptions(policy_dir=POLICIES)).report
    assert report.policy is not None
    assert not report.policy.allow
    assert {v.rule for v in report.policy.deny} == {
        "PG001-critical-attack-path",
        "PG002-public-cve-to-cluster-credentials",
        "PG003-critical-cve-to-crown-jewel",
    }
    assert report.policy.engine.startswith("opa 0.")
    assert all(v.path_id == report.paths[0].id for v in report.policy.deny)


@requires_opa
def test_secure_scenario_is_allowed(scenario: Any) -> None:
    report = scan(scenario("s09"), ScanOptions(policy_dir=POLICIES)).report
    assert report.policy is not None and report.policy.allow
    assert report.policy.deny == [] and report.policy.warn == []


@requires_opa
def test_config_override_and_warnings(scenario: Any) -> None:
    artifacts = scan(scenario("s07"), ScanOptions())
    engine = OpaEngine(POLICIES)
    decision = engine.evaluate(
        artifacts.report.paths,
        {"critical_score": 95, "critical_cve": 10.0, "crown_jewel_criticality": 1.1},
    )
    assert decision.allow
    assert [v.rule for v in decision.warn] == ["PG100-attack-path", "PG100-attack-path"]


def test_policy_input_shape(scenario: Any) -> None:
    paths = scan(scenario("s05"), ScanOptions()).report.paths
    doc = build_policy_input(paths, {"critical_score": 70})
    p = doc["paths"][0]
    assert doc["config"] == {"critical_score": 70}
    assert p["target_kind"] == "k8s-secrets"
    assert p["foothold_cves"] == ["CVE-2022-22965"]
    assert p["chain"].startswith("Service shop/orders (NodePort) -> orders")


def test_find_opa_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    binary = fake_opa(tmp_path, "exit 0")
    assert find_opa(binary) == binary.resolve()
    monkeypatch.setenv("PATHGUARD_OPA", str(binary))
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert find_opa() == binary.resolve()
    monkeypatch.delenv("PATHGUARD_OPA")
    with pytest.raises(OpaUnavailableError):
        find_opa(tmp_path / "missing")


def test_engine_rejects_bad_policy_dirs(tmp_path: Path) -> None:
    with pytest.raises(OpaError, match="does not exist"):
        OpaEngine(tmp_path / "nope")
    with pytest.raises(OpaError, match=r"no \.rego"):
        OpaEngine(tmp_path)


@pytest.mark.parametrize(
    ("body", "match", "timeout"),
    [
        ("echo boom >&2; exit 3", "exit 3", 30.0),
        ("echo not-json", "returned no decision", 30.0),
        ('echo \'{"result": [{"expressions": [{"value": {"allow": "yes"}}]}]}\'', "boolean", 30.0),
        ("sleep 30", "timed out", 1.5),
    ],
)
def test_engine_error_handling(tmp_path: Path, body: str, match: str, timeout: float) -> None:
    binary = fake_opa(
        tmp_path, 'if [ "$1" = version ]; then echo "Version: 9.9"; exit 0; fi\n' + body
    )
    engine = OpaEngine(POLICIES, opa_binary=binary, timeout_s=timeout)
    with pytest.raises(OpaError, match=match):
        engine.evaluate([])


def test_engine_parses_custom_decision(tmp_path: Path) -> None:
    payload = (
        '{"result": [{"expressions": [{"value": {"allow": false, '
        '"deny": [{"rule": "X", "message": "m", "path_id": "PG-1"}, "junk"], "warn": "bad"}}]}]}'
    )
    binary = fake_opa(
        tmp_path, f'if [ "$1" = version ]; then echo "Version: 9.9"; exit 0; fi\necho \'{payload}\''
    )
    decision = OpaEngine(POLICIES, opa_binary=binary).evaluate([])
    assert not decision.allow
    assert [(v.rule, v.path_id) for v in decision.deny] == [("X", "PG-1")]
    assert decision.warn == []
    assert decision.engine == "opa 9.9"


def test_engine_reports_exec_failure(tmp_path: Path) -> None:
    binary = fake_opa(tmp_path, "exit 0")
    engine = OpaEngine(POLICIES, opa_binary=binary)
    binary.chmod(0o644)  # no longer executable after resolution
    with pytest.raises(OpaError, match="could not execute"):
        engine.evaluate([])
