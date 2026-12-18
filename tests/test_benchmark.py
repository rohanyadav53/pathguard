from __future__ import annotations

from pathguard.benchmark import (
    BenchmarkResult,
    ExpectedPath,
    ScenarioResult,
    ScenarioTruth,
    render_markdown,
)
from tests.conftest import POLICIES, SCENARIOS, requires_opa


def _result(  # noqa: PLR0917 - compact test helper
    name: str,
    expected: list[tuple[str, str]],
    predicted: set[tuple[str, str]],
    exp_decision: str,
    decision: str,
    latencies: list[float],
) -> ScenarioResult:
    truth = ScenarioTruth(
        description=name,
        vulnerable=exp_decision == "deny",
        expected_decision=exp_decision,
        expected_paths=[ExpectedPath(entry=e, target=t) for e, t in expected],
    )
    return ScenarioResult(name, truth, predicted, decision, 50.0, latencies)


def test_metrics_math() -> None:
    result = BenchmarkResult(
        scenarios=[
            _result(
                "a",
                [("e1", "t1"), ("e2", "t2")],
                {("e1", "t1"), ("e3", "t3")},
                "deny",
                "deny",
                [10.0, 20.0],
            ),
            _result("b", [], {("e4", "t4")}, "allow", "deny", [30.0, 40.0]),
            _result("c", [], set(), "allow", "allow", [50.0, 100.0]),
        ],
        opa_engine="opa test",
    )
    assert (result.tp, result.fp, result.fn) == (1, 2, 1)
    assert result.precision == 1 / 3
    assert result.recall == 1 / 2
    assert round(result.f1, 3) == 0.4
    assert result.false_positive_rate == 0.5
    assert result.negative_control_path_fps == 1
    assert round(result.gate_accuracy, 3) == 0.667
    assert result.median_ms == 35.0
    assert result.p95_ms == 100.0
    md = render_markdown(result)
    assert "allow → deny ✗" in md and "| Path precision | 0.333" in md


def test_empty_edge_cases() -> None:
    result = BenchmarkResult(
        scenarios=[_result("x", [], set(), "deny", "deny", [1.0])], opa_engine=""
    )
    assert result.precision == 1.0 and result.recall == 1.0
    assert result.false_positive_rate == 0.0
    assert result.baseline_accuracy == 0.0  # default baseline "allow" vs expected "deny"
    assert result.baseline_false_positive_rate == 0.0


@requires_opa
def test_full_benchmark_matches_ground_truth() -> None:
    from pathguard.benchmark import run_benchmark

    result = run_benchmark(SCENARIOS, SCENARIOS.parent / "ground_truth.json", POLICIES, repeats=1)
    assert len(result.scenarios) == 12
    assert sum(s.truth.vulnerable for s in result.scenarios) == 8
    assert result.gate_accuracy == 1.0
    assert result.fn == 0 and result.fp == 0
    # The CVE-only baseline blocks the internal-only scenario (critical CVE, no public route).
    baseline = {s.name[:3]: s.baseline_decision for s in result.scenarios}
    assert baseline["s12"] == "deny" and baseline["s10"] == "allow"
    assert result.baseline_false_positive_rate == 0.25
