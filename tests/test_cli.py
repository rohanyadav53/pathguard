from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from pathguard import __version__
from pathguard.cli import app, default_policy_dir
from tests.conftest import POLICIES, requires_opa

runner = CliRunner()


@pytest.fixture(autouse=True)
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


def run(*args: str) -> Any:
    return runner.invoke(app, list(args))


@requires_opa
def test_scan_vulnerable_exits_1_and_writes_reports(scenario: Any, tmp_path: Path) -> None:
    result = run("scan", str(scenario("s01")), "--policy-dir", str(POLICIES), "-o", "out")
    assert result.exit_code == 1, result.output
    for name in ("pathguard-report.json", "pathguard.sarif", "pathguard-report.html"):
        assert (tmp_path / "out" / name).is_file()
    data = json.loads((tmp_path / "out" / "pathguard-report.json").read_text())
    assert data["policy"]["allow"] is False


@requires_opa
def test_scan_secure_exits_0(scenario: Any) -> None:
    result = run("scan", str(scenario("s09")), "--policy-dir", str(POLICIES), "-f", "json")
    assert result.exit_code == 0, result.output


@requires_opa
def test_exit_zero_overrides_deny(scenario: Any) -> None:
    result = run("scan", str(scenario("s02")), "--policy-dir", str(POLICIES), "--exit-zero")
    assert result.exit_code == 0


@requires_opa
def test_default_policy_dir_from_env(scenario: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATHGUARD_POLICY_DIR", str(POLICIES))
    assert default_policy_dir() == POLICIES
    assert run("scan", str(scenario("s06")), "-f", "sarif").exit_code == 1


def test_no_policy_exits_0_even_when_vulnerable(scenario: Any) -> None:
    result = run("scan", str(scenario("s03")), "--no-policy", "-f", "json,html")
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "does-not-exist", "--no-policy"],
        ["scan", ".", "--no-policy", "--format", "pdf"],
        ["scan", ".", "--no-policy", "-o", "../escape"],
        ["scan", ".", "--policy-dir", "missing-dir"],
        ["scan", ".", "--policy-dir", str(POLICIES), "--opa-binary", "/nonexistent/opa"],
    ],
)
def test_runtime_errors_exit_2(args: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PATHGUARD_OPA", raising=False)
    monkeypatch.setenv("PATH", "/nonexistent")
    result = run(*args)
    assert result.exit_code == 2, result.output


def test_no_policy_dir_found_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("pathguard.cli.default_policy_dir", lambda: None)
    assert run("scan", ".").exit_code == 2
    assert run("benchmark").exit_code == 2


def test_graph_export(scenario: Any, tmp_path: Path) -> None:
    result = run("graph", str(scenario("s04")), "-o", "g/graph.json")
    assert result.exit_code == 0, result.output
    data = json.loads((tmp_path / "g" / "graph.json").read_text())
    assert any(n["id"] == "identity:aws-role:report-api-irsa" for n in data["nodes"])
    assert run("graph", str(scenario("s04")), "-o", "graph.mmd").exit_code == 0
    assert (tmp_path / "graph.mmd").read_text().startswith("flowchart LR")
    assert run("graph", str(scenario("s04")), "-o", "graph.png").exit_code == 2
    assert run("graph", "missing").exit_code == 2
    assert run("graph", str(scenario("s04")), "-o", "../graph.json").exit_code == 2


@requires_opa
def test_benchmark_command(tmp_path: Path) -> None:
    repo = POLICIES.parent
    gt = json.loads((repo / "benchmarks" / "ground_truth.json").read_text())
    gt["scenarios"] = {k: v for k, v in gt["scenarios"].items() if k.startswith(("s02", "s12"))}
    (tmp_path / "gt.json").write_text(json.dumps(gt))
    result = run(
        "benchmark",
        "--scenarios",
        str(repo / "benchmarks" / "scenarios"),
        "--ground-truth",
        "gt.json",
        "--policy-dir",
        str(POLICIES),
        "--repeats",
        "1",
        "-o",
        "res/out.md",
    )
    assert result.exit_code == 0, result.output
    assert "| Path F1-score | 1.000 |" in (tmp_path / "res" / "out.md").read_text()
    assert (
        run("benchmark", "--ground-truth", "missing.json", "--policy-dir", str(POLICIES)).exit_code
        == 2
    )


def test_version() -> None:
    result = run("version")
    assert result.exit_code == 0
    assert result.output.strip() == f"pathguard {__version__}"
