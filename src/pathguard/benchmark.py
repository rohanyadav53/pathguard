"""Benchmark harness: run PathGuard over labelled scenarios and score it.

Metrics
-------
Path level (unit = a distinct ``(entry point, sensitive asset)`` pair reported at or
above the scan's ``min_score``):

* precision = TP / (TP + FP), recall = TP / (TP + FN), F1 = harmonic mean.

Gate level (unit = scenario, positive = "the OPA gate should deny"):

* gate accuracy, and false positive rate = secure scenarios denied / secure scenarios.

Latency: wall-clock time of the full pipeline (discovery, parsing, graph,
path enumeration, ``opa eval`` subprocess) per run; median and P95 over all
``scenarios x repeats`` runs.
"""

from __future__ import annotations

import json
import platform
import statistics
import time
from dataclasses import dataclass, field
from pathlib import Path

import networkx as nx
from pydantic import BaseModel, Field

from pathguard import __version__
from pathguard.scanner import ScanOptions, scan

BASELINE_CVSS = 7.0


class ExpectedPath(BaseModel):
    entry: str
    target: str
    note: str = ""


class ScenarioTruth(BaseModel):
    description: str
    vulnerable: bool
    pattern: str = ""
    expected_decision: str = Field(pattern="^(allow|deny)$")
    expected_paths: list[ExpectedPath] = Field(default_factory=list)


class GroundTruth(BaseModel):
    min_score: float = 40.0
    scenarios: dict[str, ScenarioTruth]


@dataclass
class ScenarioResult:
    name: str
    truth: ScenarioTruth
    predicted: set[tuple[str, str]]
    decision: str
    top_score: float
    latencies_ms: list[float]
    deny_rules: list[str] = field(default_factory=list)
    baseline_decision: str = "allow"

    @property
    def expected(self) -> set[tuple[str, str]]:
        return {(p.entry, p.target) for p in self.truth.expected_paths}

    @property
    def tp(self) -> int:
        return len(self.predicted & self.expected)

    @property
    def fp(self) -> int:
        return len(self.predicted - self.expected)

    @property
    def fn(self) -> int:
        return len(self.expected - self.predicted)

    @property
    def gate_correct(self) -> bool:
        return self.decision == self.truth.expected_decision


@dataclass
class BenchmarkResult:
    scenarios: list[ScenarioResult]
    opa_engine: str

    @property
    def tp(self) -> int:
        return sum(s.tp for s in self.scenarios)

    @property
    def fp(self) -> int:
        return sum(s.fp for s in self.scenarios)

    @property
    def fn(self) -> int:
        return sum(s.fn for s in self.scenarios)

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    @property
    def gate_accuracy(self) -> float:
        return sum(s.gate_correct for s in self.scenarios) / len(self.scenarios)

    @property
    def baseline_accuracy(self) -> float:
        hits = sum(s.baseline_decision == s.truth.expected_decision for s in self.scenarios)
        return hits / len(self.scenarios)

    @property
    def baseline_false_positive_rate(self) -> float:
        neg = self.negatives
        return sum(s.baseline_decision == "deny" for s in neg) / len(neg) if neg else 0.0

    @property
    def negatives(self) -> list[ScenarioResult]:
        return [s for s in self.scenarios if s.truth.expected_decision == "allow"]

    @property
    def false_positive_rate(self) -> float:
        neg = self.negatives
        return sum(s.decision == "deny" for s in neg) / len(neg) if neg else 0.0

    @property
    def negative_control_path_fps(self) -> int:
        return sum(s.fp for s in self.negatives)

    @property
    def latencies(self) -> list[float]:
        return [ms for s in self.scenarios for ms in s.latencies_ms]

    @property
    def median_ms(self) -> float:
        return statistics.median(self.latencies)

    @property
    def p95_ms(self) -> float:
        data = sorted(self.latencies)
        # nearest-rank P95
        rank = max(1, -(-95 * len(data) // 100))
        return data[rank - 1]


def cve_only_baseline(graph: nx.DiGraph, threshold: float = BASELINE_CVSS) -> str:
    """What a conventional SCA gate does: deny if any (non-VEX-suppressed) CVE >= threshold."""
    worst = max(
        (float(d["cvss"]) for _, d in graph.nodes(data=True) if d["node_type"] == "vulnerability"),
        default=0.0,
    )
    return "deny" if worst >= threshold else "allow"


def run_benchmark(
    scenarios_dir: Path,
    ground_truth_file: Path,
    policy_dir: Path,
    opa_binary: str | None = None,
    repeats: int = 5,
) -> BenchmarkResult:
    truth = GroundTruth.model_validate(json.loads(ground_truth_file.read_text("utf-8")))
    results: list[ScenarioResult] = []
    engine = ""
    for name, scenario in sorted(truth.scenarios.items()):
        directory = (scenarios_dir / name).resolve(strict=True)
        options = ScanOptions(
            policy_dir=policy_dir, opa_binary=opa_binary, min_score=truth.min_score
        )
        latencies: list[float] = []
        artifacts = None
        for _ in range(repeats):
            start = time.perf_counter()
            artifacts = scan(directory, options)
            latencies.append((time.perf_counter() - start) * 1000)
        report = artifacts.report if artifacts is not None else None
        if (
            artifacts is None or report is None or report.policy is None
        ):  # pragma: no cover - repeats >= 1
            raise RuntimeError("benchmark scan produced no policy decision")
        engine = report.policy.engine
        results.append(
            ScenarioResult(
                name=name,
                truth=scenario,
                predicted={(p.entry, p.target) for p in report.reportable_paths},
                decision="allow" if report.policy.allow else "deny",
                top_score=report.paths[0].score if report.paths else 0.0,
                latencies_ms=latencies,
                deny_rules=sorted({v.rule.split("-", 1)[0] for v in report.policy.deny}),
                baseline_decision=cve_only_baseline(artifacts.graph.graph),
            )
        )
    return BenchmarkResult(scenarios=results, opa_engine=engine)


def render_markdown(result: BenchmarkResult) -> str:
    lines = [
        "| Scenario | Type | Expected paths | TP | FP | FN | Top score | Gate (expected → actual) |"
        " Deny rules | Median ms |",
        "|---|---|---:|---:|---:|---:|---:|---|---|---:|",
    ]
    for s in result.scenarios:
        kind = "vulnerable" if s.truth.vulnerable else "secure"
        gate = f"{s.truth.expected_decision} → {s.decision}" + ("" if s.gate_correct else " ✗")
        lines.append(
            f"| `{s.name}` | {kind} | {len(s.expected)} | {s.tp} | {s.fp} | {s.fn} | "
            f"{s.top_score:.1f} | {gate} | {', '.join(s.deny_rules) or '-'} | "
            f"{statistics.median(s.latencies_ms):.1f} |"
        )
    runs = len(result.latencies)
    lines += [
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Path precision | {result.precision:.3f} ({result.tp} TP / {result.tp + result.fp}"
        " reported) |",
        f"| Path recall | {result.recall:.3f} ({result.tp} TP / {result.tp + result.fn}"
        " expected) |",
        f"| Path F1-score | {result.f1:.3f} |",
        f"| Gate accuracy | {result.gate_accuracy:.3f} "
        f"({sum(s.gate_correct for s in result.scenarios)}/{len(result.scenarios)} scenarios) |",
        f"| False positive rate (secure scenarios denied) | {result.false_positive_rate:.3f} "
        f"({sum(s.decision == 'deny' for s in result.negatives)}/{len(result.negatives)}) |",
        f"| Paths reported on secure scenarios | {result.negative_control_path_fps} |",
        f"| Baseline: CVE-only gate (any CVE >= {BASELINE_CVSS}) accuracy | "
        f"{result.baseline_accuracy:.3f} |",
        f"| Baseline: CVE-only gate false positive rate | "
        f"{result.baseline_false_positive_rate:.3f} "
        f"({sum(s.baseline_decision == 'deny' for s in result.negatives)}"
        f"/{len(result.negatives)}) |",
        f"| Median scan latency | {result.median_ms:.1f} ms |",
        f"| P95 scan latency | {result.p95_ms:.1f} ms |",
        "",
        f"PathGuard {__version__}, {result.opa_engine}, Python {platform.python_version()} on "
        f"{platform.system()} {platform.machine()}; {runs} timed runs "
        f"({len(result.scenarios)} scenarios x {runs // max(1, len(result.scenarios))}). "
        "Latency covers discovery, parsing, graph build, path enumeration and the `opa eval` "
        "subprocess.",
    ]
    return "\n".join(lines) + "\n"
