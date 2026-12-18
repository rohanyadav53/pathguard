"""PathGuard command-line interface.

Exit codes (stable, for CI):
  0  scan finished and the policy gate allowed the change (or no policy was run)
  1  the policy gate denied the change
  2  runtime error (bad input, missing opa, policy error, ...)
"""

from __future__ import annotations

import json
import os
from enum import IntEnum
from pathlib import Path
from typing import Annotated

import networkx as nx
import typer
from rich.console import Console
from rich.table import Table

from pathguard import __version__
from pathguard.benchmark import render_markdown, run_benchmark
from pathguard.fsutil import PathSecurityError, safe_output_dir
from pathguard.graph.analyzer import DEFAULT_MAX_DEPTH, DEFAULT_MAX_PATHS, find_attack_paths
from pathguard.graph.builder import build_graph
from pathguard.models import ScanReport
from pathguard.reporters.html_reporter import build_mermaid, write_html
from pathguard.reporters.json_reporter import write_json
from pathguard.reporters.sarif_reporter import write_sarif
from pathguard.scanner import ScanOptions, load_inputs, scan

app = typer.Typer(
    name="pathguard",
    help="CI/CD supply-chain and attack-path analyzer (SBOM + Kubernetes + Terraform -> OPA gate).",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
console = Console(stderr=True)
SEVERITY_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "dim"}
FORMATS = {"json", "sarif", "html"}


class ExitCode(IntEnum):
    OK = 0
    POLICY_DENY = 1
    ERROR = 2


def default_policy_dir() -> Path | None:
    """--policy-dir > $PATHGUARD_POLICY_DIR > ./policies > policies bundled with the package."""
    env = os.environ.get("PATHGUARD_POLICY_DIR")
    candidates = [Path(env)] if env else []
    here = Path(__file__).resolve().parent
    candidates += [Path.cwd() / "policies", here / "policies", here.parent.parent / "policies"]
    for cand in candidates:
        if cand.is_dir() and any(cand.glob("*.rego")):
            return cand
    return None


def _fail(message: str) -> typer.Exit:
    console.print(f"[bold red]error:[/] {message}")
    return typer.Exit(ExitCode.ERROR)


def _print_summary(report: ScanReport, limit: int = 10) -> None:
    g = report.graph
    console.print(
        f"[bold]PathGuard {report.version}[/] scanned [cyan]{report.target}[/]: "
        f"{len(report.inputs)} inputs, {g.nodes} nodes, {g.edges} edges, "
        f"{g.entry_points} entry points, {g.sensitive_assets} sensitive assets "
        f"({report.duration_ms} ms)"
    )
    paths = report.reportable_paths
    if paths:
        table = Table(title=f"Attack paths (score >= {report.min_score:g})", show_lines=False)
        table.add_column("Score", justify="right")
        table.add_column("Sev")
        table.add_column("Path")
        table.add_column("Foothold CVEs")
        for p in paths[:limit]:
            style = SEVERITY_STYLE[p.severity.value]
            table.add_row(
                f"[{style}]{p.score:.1f}[/]",
                f"[{style}]{p.severity.value}[/]",
                " → ".join(s.name for s in p.steps),
                ", ".join(p.foothold.cves[:2]) or "-",
            )
        console.print(table)
        if len(paths) > limit:
            console.print(f"  … {len(paths) - limit} more in the reports")
    else:
        console.print("[green]No attack paths at or above the reporting threshold.[/]")
    below = len(report.paths) - len(paths)
    if below:
        console.print(f"[dim]{below} lower-scored path(s) kept in the JSON/HTML report.[/]")
    for w in report.warnings[:20]:
        console.print(f"[dim]warning: {w}[/]")
    if report.policy is None:
        console.print("[dim]Policy gate: not evaluated (--no-policy)[/]")
        return
    for v in report.policy.deny:
        console.print(f"[bold red]DENY[/] {v.rule}: {v.message}")
    for v in report.policy.warn:
        console.print(f"[yellow]WARN[/] {v.rule}: {v.message}")
    verdict = "[bold green]PASS[/]" if report.policy.allow else "[bold red]FAIL[/]"
    console.print(f"Policy gate ({report.policy.engine}): {verdict}")


@app.command("scan")
def scan_cmd(
    target: Annotated[
        Path, typer.Argument(help="Repository or directory to scan (SBOMs, K8s YAML, Terraform).")
    ],
    output_dir: Annotated[
        Path, typer.Option("--output-dir", "-o", help="Where reports are written (inside CWD).")
    ] = Path("pathguard-output"),
    formats: Annotated[
        str, typer.Option("--format", "-f", help="Comma-separated: json,sarif,html.")
    ] = "json,sarif,html",
    sbom: Annotated[
        list[Path] | None, typer.Option("--sbom", help="Extra CycloneDX SBOM (repeatable).")
    ] = None,
    vulndb: Annotated[
        Path | None, typer.Option("--vulndb", help="Extra offline vulnerability map (JSON).")
    ] = None,
    no_default_vulndb: Annotated[
        bool, typer.Option("--no-default-vulndb", help="Do not load the bundled offline map.")
    ] = False,
    policy_dir: Annotated[
        Path | None, typer.Option("--policy-dir", help="Directory of .rego policies.")
    ] = None,
    no_policy: Annotated[
        bool, typer.Option("--no-policy", help="Skip the OPA gate (report only).")
    ] = False,
    opa_binary: Annotated[
        str | None, typer.Option("--opa-binary", help="Path to the opa binary.")
    ] = None,
    opa_timeout: Annotated[float, typer.Option(help="Seconds before opa eval is killed.")] = 30.0,
    max_depth: Annotated[
        int, typer.Option(min=1, max=12, help="Max edges per attack path.")
    ] = DEFAULT_MAX_DEPTH,
    max_paths: Annotated[
        int, typer.Option(min=1, help="Stop enumerating after this many paths.")
    ] = DEFAULT_MAX_PATHS,
    min_score: Annotated[
        float, typer.Option(min=0, max=100, help="Report threshold for SARIF / summary.")
    ] = 40.0,
    exit_zero: Annotated[
        bool, typer.Option("--exit-zero", help="Always exit 0 when the scan itself succeeds.")
    ] = False,
) -> None:
    """Scan a repository, score attack paths, and enforce the OPA policy gate."""
    wanted = {f.strip().lower() for f in formats.split(",") if f.strip()}
    if not wanted <= FORMATS:
        raise _fail(f"unknown format(s): {', '.join(sorted(wanted - FORMATS))}")
    if not target.exists():
        raise _fail(f"target {target} does not exist")
    resolved_policy: Path | None = None
    if not no_policy:
        resolved_policy = policy_dir or default_policy_dir()
        if resolved_policy is None:
            raise _fail("no policy directory found; pass --policy-dir or --no-policy")
    options = ScanOptions(
        extra_sboms=list(sbom or []),
        vulndb=vulndb,
        use_default_vulndb=not no_default_vulndb,
        max_depth=max_depth,
        max_paths=max_paths,
        min_score=min_score,
        policy_dir=resolved_policy,
        opa_binary=opa_binary,
        opa_timeout_s=opa_timeout,
    )
    try:
        out = safe_output_dir(output_dir, Path.cwd())
        report = scan(target, options).report
        written = []
        if "json" in wanted:
            written.append(write_json(report, out / "pathguard-report.json"))
        if "sarif" in wanted:
            written.append(write_sarif(report, out / "pathguard.sarif"))
        if "html" in wanted:
            written.append(write_html(report, out / "pathguard-report.html"))
    except PathSecurityError as exc:
        raise _fail(str(exc)) from exc
    except Exception as exc:
        raise _fail(f"{exc.__class__.__name__}: {exc}") from exc

    _print_summary(report)
    for path in written:
        console.print(f"[dim]wrote {path}[/]")
    if report.policy is not None and not report.policy.allow and not exit_zero:
        raise typer.Exit(ExitCode.POLICY_DENY)


@app.command("graph")
def graph_cmd(
    target: Annotated[Path, typer.Argument(help="Directory to scan.")],
    output: Annotated[
        Path, typer.Option("--output", "-o", help="Output file: .json (node-link) or .mmd.")
    ] = Path("pathguard-graph.json"),
    vulndb: Annotated[Path | None, typer.Option("--vulndb")] = None,
) -> None:
    """Export the unified attack graph without scoring or policy evaluation."""
    if not target.exists():
        raise _fail(f"target {target} does not exist")
    if output.suffix not in (".json", ".mmd"):
        raise _fail("output must end in .json or .mmd")
    try:
        out_dir = safe_output_dir(output.parent if str(output.parent) else Path(), Path.cwd())
        out_file = out_dir / output.name
        results, sboms, warnings, _ = load_inputs(target.resolve(), ScanOptions(vulndb=vulndb))
        graph = build_graph(results, sboms)
        if output.suffix == ".mmd":
            out_file.write_text(build_mermaid(find_attack_paths(graph).paths) + "\n", "utf-8")
        else:
            data = nx.node_link_data(graph.graph, edges="edges")
            out_file.write_text(json.dumps(data, indent=2, default=str) + "\n", "utf-8")
    except Exception as exc:
        raise _fail(f"{exc.__class__.__name__}: {exc}") from exc
    stats = graph.stats()
    for w in warnings + graph.warnings:
        console.print(f"[dim]warning: {w}[/]")
    console.print(f"wrote {out_file} ({stats.nodes} nodes, {stats.edges} edges)")


@app.command("benchmark")
def benchmark_cmd(
    scenarios: Annotated[Path, typer.Option(help="Directory of benchmark scenarios.")] = Path(
        "benchmarks/scenarios"
    ),
    ground_truth: Annotated[Path, typer.Option(help="Ground-truth JSON.")] = Path(
        "benchmarks/ground_truth.json"
    ),
    repeats: Annotated[int, typer.Option(min=1, max=100, help="Timed runs per scenario.")] = 5,
    policy_dir: Annotated[Path | None, typer.Option("--policy-dir")] = None,
    opa_binary: Annotated[str | None, typer.Option("--opa-binary")] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Also write the Markdown table here.")
    ] = None,
) -> None:
    """Run PathGuard over the labelled scenarios and print precision/recall/F1/latency."""
    resolved = policy_dir or default_policy_dir()
    if resolved is None:
        raise _fail("no policy directory found; pass --policy-dir")
    try:
        result = run_benchmark(scenarios, ground_truth, resolved, opa_binary, repeats)
    except Exception as exc:
        raise _fail(f"{exc.__class__.__name__}: {exc}") from exc
    markdown = render_markdown(result)
    typer.echo(markdown)
    if output is not None:
        out = safe_output_dir(output.parent if str(output.parent) else Path(), Path.cwd())
        (out / output.name).write_text(markdown, encoding="utf-8")


@app.command("version")
def version_cmd() -> None:
    """Print the PathGuard version."""
    typer.echo(f"pathguard {__version__}")


def main() -> None:  # pragma: no cover - console entry point
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
