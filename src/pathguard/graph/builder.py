"""Unify SBOM, Kubernetes and Terraform findings into one ``networkx.DiGraph``.

Node ids are namespaced strings (``workload:k8s:prod/deployment/api``) and every
node carries its pydantic model dump as attributes, so the graph is fully
serialisable with ``networkx.node_link_data``.

Cross-source links made here:

* SBOM subject  ->  workloads running that image (or named via ``pathguard:workload``)
* Kubernetes ServiceAccount with an IRSA annotation  ->  the Terraform IAM role
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

import networkx as nx

from pathguard.models import (
    Edge,
    EdgeType,
    GraphStats,
    Identity,
    Node,
    NodeType,
    ParseResult,
    Workload,
)
from pathguard.parsers.sbom import SbomDocument


@dataclass
class AttackGraph:
    graph: nx.DiGraph
    warnings: list[str] = field(default_factory=list)

    def nodes_of(self, node_type: NodeType) -> list[str]:
        return sorted(n for n, d in self.graph.nodes(data=True) if d["node_type"] == node_type)

    def stats(self, truncated: bool = False) -> GraphStats:
        counts = Counter(str(d["node_type"]) for _, d in self.graph.nodes(data=True))
        return GraphStats(
            nodes=self.graph.number_of_nodes(),
            edges=self.graph.number_of_edges(),
            by_type=dict(sorted(counts.items())),
            entry_points=counts.get(NodeType.ENTRY_POINT.value, 0),
            sensitive_assets=counts.get(NodeType.SENSITIVE_ASSET.value, 0),
            truncated=truncated,
        )


def image_name(image: str) -> str:
    """Strip tag and digest: ``ghcr.io/acme/api:1.2@sha256:..`` -> ``ghcr.io/acme/api``."""
    ref = image.split("@", 1)[0]
    last_slash = ref.rfind("/")
    colon = ref.rfind(":")
    return ref[:colon] if colon > last_slash else ref


def _subject_matches(subject: str, wl: Workload) -> bool:
    if subject in (wl.name, wl.labels.get("tf_name"), f"{wl.namespace}/{wl.name}"):
        return True
    return any(subject in (image, image_name(image)) for image in wl.images)


class GraphBuilder:
    def __init__(self) -> None:
        self.g = nx.DiGraph()
        self.warnings: list[str] = []

    def add_node(self, node: Node) -> None:
        if node.id in self.g:
            return
        self.g.add_node(node.id, **node.model_dump(mode="json"))

    def add_edge(self, edge: Edge) -> None:
        if edge.source not in self.g or edge.target not in self.g:
            self.warnings.append(f"dangling edge {edge.source} -> {edge.target} dropped")
            return
        existing = self.g.get_edge_data(edge.source, edge.target)
        if existing is not None and existing["likelihood"] >= edge.likelihood:
            return
        self.g.add_edge(edge.source, edge.target, **edge.model_dump(mode="json"))

    def add_parse_result(self, result: ParseResult) -> None:
        for node in result.nodes:
            self.add_node(node)
        for edge in result.edges:
            self.add_edge(edge)
        self.warnings.extend(result.warnings)

    def _workloads(self) -> list[Workload]:
        return [
            Workload.model_validate(d)
            for _, d in self.g.nodes(data=True)
            if d["node_type"] == NodeType.WORKLOAD
        ]

    def add_sboms(self, docs: Iterable[SbomDocument]) -> None:
        workloads = self._workloads()
        for doc in docs:
            self.warnings.extend(doc.warnings)
            for pkg in doc.packages:
                self.add_node(pkg)
            for vuln in doc.vulnerabilities:
                self.add_node(vuln)
            for pkg_id, vuln_id in doc.affects:
                self.add_edge(Edge(source=pkg_id, target=vuln_id, edge_type=EdgeType.HAS_VULN))
            matched = [w for w in workloads if any(_subject_matches(s, w) for s in doc.subjects)]
            if not matched:
                self.warnings.append(
                    f"{doc.source.file}: SBOM subject {doc.subjects or ['<none>']} matches no "
                    "workload; its vulnerabilities are not on any path"
                )
            for wl in matched:
                for pkg in doc.packages:
                    self.add_edge(
                        Edge(
                            source=wl.id,
                            target=pkg.id,
                            edge_type=EdgeType.USES_PACKAGE,
                            reason=f"from {doc.source.file}",
                        )
                    )

    def link_irsa(self) -> None:
        for node_id, data in list(self.g.nodes(data=True)):
            if data["node_type"] != NodeType.IDENTITY or not data.get("linked_role_arn"):
                continue
            ident = Identity.model_validate(data)
            role_arn = str(ident.linked_role_arn)
            target = f"identity:aws-role:{role_arn.rsplit('/', 1)[-1]}"
            if target not in self.g:
                self.warnings.append(
                    f"{ident.name}: IRSA role {role_arn} not found in Terraform inputs"
                )
                continue
            self.add_edge(
                Edge(
                    source=node_id,
                    target=target,
                    edge_type=EdgeType.ASSUMES_IDENTITY,
                    reason="IRSA web identity (eks.amazonaws.com/role-arn)",
                )
            )

    def build(self) -> AttackGraph:
        return AttackGraph(graph=self.g, warnings=sorted(set(self.warnings)))


def build_graph(results: Iterable[ParseResult], sboms: Iterable[SbomDocument]) -> AttackGraph:
    builder = GraphBuilder()
    for result in results:
        builder.add_parse_result(result)
    builder.add_sboms(sboms)
    builder.link_irsa()
    return builder.build()
