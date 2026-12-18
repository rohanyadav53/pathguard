"""Attack-path enumeration and the Composite Risk Score.

Paths are simple paths from a *public* ``EntryPoint`` to a ``SensitiveAsset``
over the traversal layer of the graph (entry points, workloads, identities,
assets). Packages and vulnerabilities are not hops: they describe how
exploitable the first workload (the *foothold*) is.

Composite Risk Score (0-100, deterministic)::

    score = 100 * E * X * C * L * H

    E  exploitability   0.35 + 0.65 * (max CVSS on the foothold / 10), +0.05 if the
                        CVE is known-exploited (CISA KEV), capped at 1.0. With no CVE
                        the 0.35 floor stands for "exposed, no known way in".
                        Directly exposed assets (public buckets) get E = 1.0.
    X  exposure         entry point exposure: Ingress / LoadBalancer / 0.0.0.0/0 = 1.0,
                        NodePort = 0.8
    C  criticality      target asset criticality (cluster-admin 1.0 ... plain bucket 0.7)
    L  likelihood       product of edge likelihoods (RBAC get=0.95, escape via
                        privileged=0.9, conditional IAM=0.7, ...)
    H  hop factor       1.0 up to 3 hops, then -0.05 per extra hop (floor 0.6)

Enumeration is bounded by ``max_depth`` (edges per path) and ``max_paths``
(total), so dense graphs cannot cause exponential blow-up; ``truncated`` is set
when a bound was hit.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from itertools import pairwise

import networkx as nx

from pathguard.graph.builder import AttackGraph
from pathguard.models import (
    AttackPath,
    EdgeType,
    Foothold,
    NodeType,
    PathStep,
    ScoreBreakdown,
    Severity,
    SourceRef,
)

TRAVERSAL_TYPES = {
    NodeType.ENTRY_POINT,
    NodeType.WORKLOAD,
    NodeType.IDENTITY,
    NodeType.SENSITIVE_ASSET,
}
DEFAULT_MAX_DEPTH = 6
DEFAULT_MAX_PATHS = 5000
NO_CVE_FLOOR = 0.35
KEV_BONUS = 0.05


@dataclass
class AnalysisResult:
    paths: list[AttackPath]
    truncated: bool


def exploitability(max_cvss: float, known_exploited: bool) -> float:
    value = NO_CVE_FLOOR + (1.0 - NO_CVE_FLOOR) * (max_cvss / 10.0)
    if known_exploited:
        value += KEV_BONUS
    return min(1.0, round(value, 4))


def hop_factor(hops: int) -> float:
    if hops <= 3:
        return 1.0
    return max(0.6, round(1.0 - 0.05 * (hops - 3), 4))


def composite_score(e: float, x: float, c: float, likelihood: float, h: float) -> float:
    raw = 100.0 * e * x * c * likelihood * h
    return round(min(100.0, max(0.0, raw)), 1)


def foothold_for(g: nx.DiGraph, workload: str) -> Foothold:
    """Collect CVEs reachable via USES_PACKAGE -> HAS_VULN from a workload."""
    data = g.nodes[workload]
    cves: dict[str, float] = {}
    kev = False
    for pkg in g.successors(workload):
        if g.edges[workload, pkg]["edge_type"] != EdgeType.USES_PACKAGE:
            continue
        for vuln in g.successors(pkg):
            if g.edges[pkg, vuln]["edge_type"] != EdgeType.HAS_VULN:
                continue
            v = g.nodes[vuln]
            cves[v["name"]] = max(cves.get(v["name"], 0.0), float(v["cvss"]))
            kev = kev or bool(v["known_exploited"])
    ranked = sorted(cves.items(), key=lambda kv: (-kv[1], kv[0]))
    return Foothold(
        workload=workload,
        max_cvss=ranked[0][1] if ranked else 0.0,
        cves=[name for name, _ in ranked],
        known_exploited=kev,
        misconfigurations=list(data.get("misconfigurations") or []),
    )


def _path_id(nodes: list[str]) -> str:
    digest = hashlib.sha256("->".join(nodes).encode()).hexdigest()[:10]
    return f"PG-{digest.upper()}"


def _score_path(g: nx.DiGraph, nodes: list[str]) -> AttackPath:
    entry, target = nodes[0], nodes[-1]
    entry_d, target_d = g.nodes[entry], g.nodes[target]
    hops = len(nodes) - 1

    if g.nodes[nodes[1]]["node_type"] == NodeType.WORKLOAD:
        foothold = foothold_for(g, nodes[1])
        e = exploitability(foothold.max_cvss, foothold.known_exploited)
    else:  # entry point exposes the asset directly (e.g. public bucket)
        foothold = Foothold(workload=None)
        e = 1.0

    likelihood = 1.0
    steps = [PathStep(node=entry, node_type=NodeType(entry_d["node_type"]), name=entry_d["name"])]
    for a, b in pairwise(nodes):
        edge = g.edges[a, b]
        likelihood *= float(edge["likelihood"])
        steps.append(
            PathStep(
                node=b,
                node_type=NodeType(g.nodes[b]["node_type"]),
                name=g.nodes[b]["name"],
                via=EdgeType(edge["edge_type"]),
                reason=edge.get("reason", ""),
            )
        )
    likelihood = round(likelihood, 4)
    x = float(entry_d.get("exposure", 1.0))
    c = float(target_d["criticality"])
    h = hop_factor(hops)
    score = composite_score(e, x, c, likelihood, h)

    src = None
    first = g.nodes[nodes[1]]
    for candidate in (first, entry_d):
        if candidate.get("source"):
            src = SourceRef.model_validate(candidate["source"])
            break

    return AttackPath(
        id=_path_id(nodes),
        entry=entry,
        target=target,
        target_kind=str(target_d["kind"]),
        target_criticality=c,
        entry_public=bool(entry_d.get("public", True)),
        hops=hops,
        steps=steps,
        foothold=foothold,
        score=score,
        severity=Severity.from_score(score),
        breakdown=ScoreBreakdown(
            exploitability=e, exposure=x, criticality=c, likelihood=likelihood, hop_factor=h
        ),
        source=src,
    )


def find_attack_paths(
    attack_graph: AttackGraph,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_paths: int = DEFAULT_MAX_PATHS,
) -> AnalysisResult:
    if max_depth < 1:
        raise ValueError("max_depth must be >= 1")
    g = attack_graph.graph
    traversal = g.subgraph(n for n, d in g.nodes(data=True) if d["node_type"] in TRAVERSAL_TYPES)
    sources = sorted(
        n
        for n, d in traversal.nodes(data=True)
        if d["node_type"] == NodeType.ENTRY_POINT and d.get("public", True)
    )
    targets = {
        n for n, d in traversal.nodes(data=True) if d["node_type"] == NodeType.SENSITIVE_ASSET
    }
    paths: list[AttackPath] = []
    truncated = False
    for source in sources:
        reachable = targets & nx.descendants(traversal, source)
        if not reachable:
            continue
        for nodes in nx.all_simple_paths(traversal, source, reachable, cutoff=max_depth):
            # Entry points are only valid as the first hop; assets only as the last.
            if any(
                traversal.nodes[n]["node_type"] in (NodeType.ENTRY_POINT, NodeType.SENSITIVE_ASSET)
                for n in nodes[1:-1]
            ):
                continue
            paths.append(_score_path(g, list(nodes)))
            if len(paths) >= max_paths:
                truncated = True
                break
        if truncated:
            break
    paths.sort(key=lambda p: (-p.score, p.hops, p.id))
    return AnalysisResult(paths=paths, truncated=truncated)


def summarize(paths: list[AttackPath]) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for p in paths:
        counts[p.severity.value] += 1
    return counts


__all__ = [
    "AnalysisResult",
    "composite_score",
    "exploitability",
    "find_attack_paths",
    "foothold_for",
    "hop_factor",
    "summarize",
]
