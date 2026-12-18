from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pathguard.graph.analyzer import (
    composite_score,
    exploitability,
    find_attack_paths,
    hop_factor,
    summarize,
)
from pathguard.graph.builder import GraphBuilder
from pathguard.models import (
    Edge,
    EdgeType,
    EntryPoint,
    Identity,
    ParseResult,
    SensitiveAsset,
    Severity,
    Workload,
)
from pathguard.scanner import ScanOptions, scan


def test_exploitability_bounds() -> None:
    assert exploitability(0.0, False) == 0.35
    assert exploitability(10.0, False) == 1.0
    assert exploitability(9.8, True) == 1.0
    assert exploitability(7.5, False) == pytest.approx(0.8375)


@pytest.mark.parametrize(("hops", "factor"), [(1, 1.0), (3, 1.0), (4, 0.95), (6, 0.85), (20, 0.6)])
def test_hop_factor(hops: int, factor: float) -> None:
    assert hop_factor(hops) == factor


def test_composite_score_is_clamped_and_rounded() -> None:
    assert composite_score(1, 1, 1, 1, 1) == 100.0
    assert composite_score(0.987, 0.8, 0.9, 0.95, 1.0) == 67.5
    assert composite_score(2, 2, 1, 1, 1) == 100.0


@pytest.mark.parametrize(
    ("score", "sev"),
    [
        (80, Severity.CRITICAL),
        (79.9, Severity.HIGH),
        (60, Severity.HIGH),
        (40, Severity.MEDIUM),
        (39.9, Severity.LOW),
    ],
)
def test_severity_bands(score: float, sev: Severity) -> None:
    assert Severity.from_score(score) is sev


def test_log4shell_scenario_score_breakdown(scenario: Any) -> None:
    report = scan(scenario("s01"), ScanOptions()).report
    top = report.paths[0]
    assert top.score == 95.0
    assert top.severity is Severity.CRITICAL
    assert top.foothold.cves == ["CVE-2021-44228"]
    assert top.foothold.known_exploited
    assert top.breakdown.criticality == 0.95
    assert [s.via for s in top.steps[1:]] == [
        EdgeType.EXPOSES,
        EdgeType.ASSUMES_IDENTITY,
        EdgeType.CAN_ACCESS,
    ]
    assert top.id.startswith("PG-") and len(top.id) == 13
    # deterministic ids across runs
    assert scan(scenario("s01"), ScanOptions()).report.paths[0].id == top.id


def test_internal_decoy_is_not_reported(scenario: Any) -> None:
    report = scan(scenario("s08"), ScanOptions()).report
    assert {p.target for p in report.paths} == {"asset:cluster-admin"}
    assert all("indexer" not in s.node for p in report.paths for s in p.steps)


def test_vex_suppression_keeps_path_but_below_threshold(scenario: Any) -> None:
    report = scan(scenario("s10"), ScanOptions()).report
    assert [p.severity for p in report.paths] == [Severity.LOW]
    assert report.reportable_paths == []
    assert summarize(report.paths) == {"critical": 0, "high": 0, "medium": 0, "low": 1}


def _chain_graph(width: int) -> Any:
    """entry -> width workloads -> width identities (fully connected) -> asset."""
    nodes: list[Any] = [EntryPoint(id="e", name="e", kind="k8s-ingress")]
    edges: list[Edge] = []
    for i in range(width):
        nodes.append(Workload(id=f"w{i}", name=f"w{i}", kind="Pod", platform="kubernetes"))
        nodes.append(Identity(id=f"i{i}", name=f"i{i}", kind="k8s-serviceaccount"))
        edges.append(Edge(source="e", target=f"w{i}", edge_type=EdgeType.EXPOSES))
    for i in range(width):
        for j in range(width):
            edges.append(Edge(source=f"w{i}", target=f"i{j}", edge_type=EdgeType.ASSUMES_IDENTITY))
            if i != j:
                edges.append(
                    Edge(source=f"i{i}", target=f"i{j}", edge_type=EdgeType.ASSUMES_IDENTITY)
                )
        edges.append(Edge(source=f"i{i}", target="a", edge_type=EdgeType.CAN_ACCESS))
    nodes.append(SensitiveAsset(id="a", name="a", kind="cluster-admin", criticality=1.0))
    builder = GraphBuilder()
    builder.add_parse_result(ParseResult(nodes=nodes, edges=edges))
    return builder.build()


def test_max_depth_bounds_path_length() -> None:
    graph = _chain_graph(4)
    shallow = find_attack_paths(graph, max_depth=3)
    deep = find_attack_paths(graph, max_depth=5)
    assert {p.hops for p in shallow.paths} == {3}
    assert len(deep.paths) > len(shallow.paths)
    assert max(p.hops for p in deep.paths) == 5


def test_max_paths_truncates_path_explosion() -> None:
    result = find_attack_paths(_chain_graph(8), max_depth=8, max_paths=200)
    assert result.truncated
    assert len(result.paths) == 200
    scores = [p.score for p in result.paths]
    assert scores == sorted(scores, reverse=True)


def test_invalid_depth_and_non_public_entries() -> None:
    with pytest.raises(ValueError, match="max_depth"):
        find_attack_paths(_chain_graph(1), max_depth=0)
    builder = GraphBuilder()
    builder.add_parse_result(
        ParseResult(
            nodes=[
                EntryPoint(id="e", name="e", kind="k8s-loadbalancer", public=False),
                SensitiveAsset(id="a", name="a", kind="aws-s3-bucket", criticality=0.7),
            ],
            edges=[Edge(source="e", target="a", edge_type=EdgeType.EXPOSES)],
        )
    )
    assert find_attack_paths(builder.build()).paths == []


def test_scan_truncation_warning(tmp_path: Path, scenario: Any) -> None:
    report = scan(scenario("s03"), ScanOptions(max_paths=1)).report
    assert report.graph.truncated
    assert any("max_paths=1" in w for w in report.warnings)
