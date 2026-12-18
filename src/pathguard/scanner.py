"""End-to-end scan pipeline: discover -> parse -> graph -> analyze -> policy."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pathguard import __version__
from pathguard.fsutil import discover, display_path, resolve_within
from pathguard.graph.analyzer import DEFAULT_MAX_DEPTH, DEFAULT_MAX_PATHS, find_attack_paths
from pathguard.graph.builder import AttackGraph, build_graph
from pathguard.models import ParseResult, PolicyDecision, ScanReport
from pathguard.parsers.kubernetes import parse_kubernetes
from pathguard.parsers.sbom import SbomDocument, SbomError, VulnDB, parse_sbom
from pathguard.parsers.terraform import parse_terraform
from pathguard.policy.opa_engine import OpaEngine


@dataclass
class ScanOptions:
    extra_sboms: list[Path] = field(default_factory=list)
    vulndb: Path | None = None
    use_default_vulndb: bool = True
    max_depth: int = DEFAULT_MAX_DEPTH
    max_paths: int = DEFAULT_MAX_PATHS
    min_score: float = 40.0
    policy_dir: Path | None = None
    opa_binary: str | None = None
    opa_timeout_s: float = 30.0
    policy_config: dict[str, Any] | None = None


@dataclass
class ScanArtifacts:
    report: ScanReport
    graph: AttackGraph


def report_root(target: Path) -> Path:
    """Paths in reports are relative to the CWD (repo root in CI) when possible."""
    base = target if target.is_dir() else target.parent
    cwd = Path.cwd().resolve()
    return cwd if base == cwd or cwd in base.parents else base


def load_inputs(
    target: Path, options: ScanOptions
) -> tuple[list[ParseResult], list[SbomDocument], list[str], list[str]]:
    root = report_root(target)
    sbom_files, manifests, tf_files = discover(target)
    for extra in options.extra_sboms:
        sbom_files.append(resolve_within(extra, Path.cwd()))
    db = VulnDB.default() if options.use_default_vulndb else VulnDB()
    if options.vulndb is not None:
        db = db.merge(VulnDB.load(options.vulndb))
    warnings: list[str] = []
    sboms: list[SbomDocument] = []
    for f in sorted(set(sbom_files)):
        try:
            sboms.append(parse_sbom(f, root, db))
        except SbomError as exc:
            warnings.append(str(exc))
    results = [parse_kubernetes(manifests, root), parse_terraform(tf_files, root)]
    inputs = sorted(display_path(p, root) for p in [*sbom_files, *manifests, *tf_files])
    return results, sboms, warnings, inputs


def scan(target: Path, options: ScanOptions | None = None) -> ScanArtifacts:
    opts = options or ScanOptions()
    started = time.perf_counter()
    target = target.resolve(strict=True)
    results, sboms, warnings, inputs = load_inputs(target, opts)
    graph = build_graph(results, sboms)
    analysis = find_attack_paths(graph, max_depth=opts.max_depth, max_paths=opts.max_paths)
    if analysis.truncated:
        warnings.append(
            f"path enumeration stopped at max_paths={opts.max_paths}; results are a lower bound"
        )
    reportable = [p for p in analysis.paths if p.score >= opts.min_score]

    decision: PolicyDecision | None = None
    if opts.policy_dir is not None:
        engine = OpaEngine(opts.policy_dir, opts.opa_binary, timeout_s=opts.opa_timeout_s)
        decision = engine.evaluate(analysis.paths, opts.policy_config)

    report = ScanReport(
        version=__version__,
        target=target.name,
        inputs=inputs,
        graph=graph.stats(truncated=analysis.truncated),
        paths=analysis.paths,
        min_score=opts.min_score,
        reportable_count=len(reportable),
        policy=decision,
        warnings=sorted(set(warnings + graph.warnings)),
        duration_ms=round((time.perf_counter() - started) * 1000, 2),
    )
    return ScanArtifacts(report=report, graph=graph)
