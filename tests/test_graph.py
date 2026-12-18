from __future__ import annotations

from pathlib import Path
from typing import Any

from pathguard.graph.builder import GraphBuilder, build_graph, image_name
from pathguard.models import Edge, EdgeType, NodeType, ParseResult, Workload
from pathguard.parsers.kubernetes import parse_kubernetes
from pathguard.parsers.sbom import VulnDB, parse_sbom
from pathguard.parsers.terraform import parse_terraform
from tests.conftest import cyclonedx, lib


def test_image_name() -> None:
    assert image_name("ghcr.io/a/b:1.2@sha256:abc") == "ghcr.io/a/b"
    assert image_name("localhost:5000/app") == "localhost:5000/app"
    assert image_name("nginx:1.25") == "nginx"


def test_irsa_and_sbom_linking(scenario: Any) -> None:
    root = scenario("s04")
    sbom = parse_sbom(next(root.rglob("*.cdx.json")), root, VulnDB.default())
    graph = build_graph(
        [
            parse_kubernetes(sorted(root.rglob("*.yaml")), root),
            parse_terraform(sorted(root.rglob("*.tf")), root),
        ],
        [sbom],
    )
    g = graph.graph
    assert g.edges["identity:k8s-sa:reporting/report-api", "identity:aws-role:report-api-irsa"]
    wl = "workload:k8s:reporting/deployment/report-api"
    pkgs = {t for t in g.successors(wl) if g.nodes[t]["node_type"] == NodeType.PACKAGE}
    assert "pkg:pypi/pyyaml@5.3.1" in pkgs
    stats = graph.stats()
    assert stats.entry_points == 1 and stats.sensitive_assets == 1
    assert graph.nodes_of(NodeType.VULNERABILITY) == ["vuln:CVE-2020-14343"]


def test_unmatched_sbom_and_missing_irsa_role_warn(write: Any, tmp_path: Path) -> None:
    manifest = write(
        "sa.yaml",
        "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: x\n  namespace: n\n"
        "  annotations: {eks.amazonaws.com/role-arn: 'arn:aws:iam::1:role/ghost'}\n",
    )
    sbom = parse_sbom(
        write("x.cdx.json", cyclonedx(components=[lib("pkg:npm/a@1", "a", "1")])), tmp_path
    )
    graph = build_graph([parse_kubernetes([manifest], tmp_path)], [sbom])
    joined = " ".join(graph.warnings)
    assert "matches no workload" in joined
    assert "ghost not found" in joined


def test_dangling_and_duplicate_edges() -> None:
    builder = GraphBuilder()
    wl = Workload(id="w", name="w", kind="Pod", platform="kubernetes")
    wl2 = Workload(id="w2", name="w2", kind="Pod", platform="kubernetes")
    builder.add_parse_result(
        ParseResult(
            nodes=[wl, wl2, wl],
            edges=[
                Edge(source="w", target="w2", edge_type=EdgeType.CAN_ACCESS, likelihood=0.5),
                Edge(source="w", target="w2", edge_type=EdgeType.CAN_ACCESS, likelihood=0.9),
                Edge(source="w", target="w2", edge_type=EdgeType.CAN_ACCESS, likelihood=0.1),
                Edge(source="w", target="ghost", edge_type=EdgeType.CAN_ACCESS),
            ],
        )
    )
    graph = builder.build()
    assert graph.graph.number_of_nodes() == 2
    assert graph.graph.edges["w", "w2"]["likelihood"] == 0.9
    assert any("dangling" in w for w in graph.warnings)
