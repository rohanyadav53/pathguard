"""Self-contained HTML report.

The attack graph is drawn with Mermaid.js from a CDN; critical paths are red.
Everything else (summary, policy decision, the path list with per-hop reasons,
severity filters) is inline HTML/CSS/JS, so the report stays useful offline or
when the CDN is blocked: the page then shows the Mermaid source and the path
list instead of the drawing. All dynamic text is HTML-escaped.
"""

from __future__ import annotations

import html
import json
import re
from itertools import pairwise
from pathlib import Path

from pathguard.models import AttackPath, NodeType, ScanReport, Severity

MERMAID_CDN = "https://cdn.jsdelivr.net/npm/mermaid@10.9.1/dist/mermaid.min.js"
MAX_GRAPH_PATHS = 25

_SHAPES = {
    NodeType.ENTRY_POINT: ('(["', '"])'),
    NodeType.WORKLOAD: ('["', '"]'),
    NodeType.IDENTITY: ('{{"', '"}}'),
    NodeType.SENSITIVE_ASSET: ('[("', '")]'),
}


def _mermaid_label(text: str) -> str:
    cleaned = re.sub(r'["<>`{}\[\]|]', " ", text)
    return re.sub(r"\s+", " ", cleaned).strip()[:80]


def build_mermaid(paths: list[AttackPath]) -> str:
    lines = ["flowchart LR"]
    ids: dict[str, str] = {}
    edges: dict[tuple[str, str], Severity] = {}
    for path in paths[:MAX_GRAPH_PATHS]:
        for step in path.steps:
            if step.node not in ids:
                ids[step.node] = f"n{len(ids)}"
                left, right = _SHAPES.get(step.node_type, ('["', '"]'))
                lines.append(f"  {ids[step.node]}{left}{_mermaid_label(step.name)}{right}")
        for a, b in pairwise(path.steps):
            key = (a.node, b.node)
            prev = edges.get(key)
            if prev is None or path.severity.rank > prev.rank:
                edges[key] = path.severity
    for idx, ((src, dst), sev) in enumerate(edges.items()):
        lines.append(f"  {ids[src]} --> {ids[dst]}")
        color = {"critical": "#d1242f", "high": "#e16f24", "medium": "#bf8700"}.get(
            sev.value, "#8c959f"
        )
        width = "3px" if sev is Severity.CRITICAL else "2px"
        lines.append(f"  linkStyle {idx} stroke:{color},stroke-width:{width}")
    crit_nodes = {
        step.node
        for p in paths[:MAX_GRAPH_PATHS]
        if p.severity is Severity.CRITICAL
        for step in p.steps
    }
    lines.append("  classDef crit fill:#ffebe9,stroke:#d1242f,color:#82071e")
    if crit_nodes:
        lines.append(f"  class {','.join(ids[n] for n in sorted(crit_nodes))} crit")
    return "\n".join(lines)


def _esc(text: object) -> str:
    return html.escape(str(text), quote=True)


def _path_rows(paths: list[AttackPath]) -> str:
    rows = []
    for p in paths:
        hops = []
        for step in p.steps:
            via = f'<span class="via">{_esc(step.via.value)}</span>' if step.via else ""
            title = f' title="{_esc(step.reason)}"' if step.reason else ""
            hops.append(
                f'{via}<span class="hop {step.node_type.value}"{title}>{_esc(step.name)}</span>'
            )
        cves = ", ".join(p.foothold.cves[:4]) or "none"
        reasons = "".join(
            f"<li><b>{_esc(s.via.value if s.via else '')}</b> {_esc(s.name)}: {_esc(s.reason)}</li>"
            for s in p.steps[1:]
        )
        rows.append(
            f'<details class="path sev-{p.severity.value}" data-sev="{p.severity.value}">'
            f'<summary><span class="badge {p.severity.value}">{p.score:.1f}</span>'
            f'<span class="chain">{"".join(hops)}</span></summary>'
            f'<div class="detail"><p><code>{_esc(p.id)}</code> · {p.hops} hops · '
            f"foothold CVEs: {_esc(cves)} · max CVSS {p.foothold.max_cvss}</p>"
            f"<p>E {p.breakdown.exploitability} &times; X {p.breakdown.exposure} &times; "
            f"C {p.breakdown.criticality} &times; L {p.breakdown.likelihood} &times; "
            f"H {p.breakdown.hop_factor}</p><ul>{reasons}</ul></div></details>"
        )
    return "\n".join(rows) or '<p class="empty">No attack paths from public entry points.</p>'


def render_html(report: ScanReport) -> str:
    paths = report.paths
    counts = {s.value: sum(1 for p in paths if p.severity is s) for s in Severity}
    mermaid = build_mermaid(report.reportable_paths or paths)
    policy = report.policy
    if policy is None:
        verdict, verdict_cls = "not evaluated", "na"
    elif policy.allow:
        verdict, verdict_cls = "PASS", "pass"
    else:
        verdict, verdict_cls = "FAIL", "fail"
    violations = ""
    if policy is not None:
        items = [
            f'<li class="{v.level}"><b>{_esc(v.rule)}</b> {_esc(v.message)}</li>'
            for v in [*policy.deny, *policy.warn]
        ]
        violations = "<ul class='violations'>" + "".join(items) + "</ul>" if items else ""
    warnings = "".join(f"<li>{_esc(w)}</li>" for w in report.warnings)
    summary_json = _esc(json.dumps(report.graph.model_dump(mode="json")))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PathGuard report: {_esc(report.target)}</title>
<style>
:root {{ --fg:#1f2328; --muted:#59636e; --line:#d1d9e0; --bg:#fff; --panel:#f6f8fa;
  --crit:#d1242f; --high:#e16f24; --med:#bf8700; --low:#8c959f; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;
  color:var(--fg); background:var(--bg); }}
header, main {{ max-width:1200px; margin:0 auto; padding:16px 24px; }}
header {{ border-bottom:1px solid var(--line); display:flex; gap:24px; align-items:baseline;
  flex-wrap:wrap; }}
h1 {{ font-size:20px; margin:0; }} h2 {{ font-size:16px; margin:24px 0 8px; }}
.muted {{ color:var(--muted); }}
.verdict {{ font-weight:700; padding:2px 10px; border-radius:6px; }}
.verdict.pass {{ background:#dafbe1; color:#116329; }} .verdict.fail {{ background:#ffebe9; color:#82071e; }}
.verdict.na {{ background:var(--panel); }}
.stats {{ display:flex; gap:12px; flex-wrap:wrap; }}
.stat {{ border:1px solid var(--line); border-radius:8px; padding:8px 14px; min-width:110px; }}
.stat b {{ display:block; font-size:22px; }}
.filters button {{ border:1px solid var(--line); background:var(--bg); border-radius:6px;
  padding:4px 10px; cursor:pointer; margin-right:6px; }}
.filters button[aria-pressed=true] {{ background:var(--fg); color:#fff; }}
#graph {{ border:1px solid var(--line); border-radius:8px; padding:12px; overflow:auto;
  background:var(--bg); min-height:80px; }}
#graph-fallback {{ display:none; }}
pre {{ background:var(--panel); padding:12px; border-radius:8px; overflow:auto; font-size:12px; }}
.path {{ border:1px solid var(--line); border-left:4px solid var(--low); border-radius:6px;
  margin:6px 0; background:var(--bg); }}
.path.sev-critical {{ border-left-color:var(--crit); }} .path.sev-high {{ border-left-color:var(--high); }}
.path.sev-medium {{ border-left-color:var(--med); }}
.path summary {{ padding:8px 10px; cursor:pointer; display:flex; gap:10px; align-items:center; }}
.badge {{ font-weight:700; font-variant-numeric:tabular-nums; min-width:46px; text-align:center;
  border-radius:4px; padding:1px 6px; color:#fff; background:var(--low); }}
.badge.critical {{ background:var(--crit); }} .badge.high {{ background:var(--high); }}
.badge.medium {{ background:var(--med); }}
.chain {{ display:flex; flex-wrap:wrap; gap:4px; align-items:center; }}
.hop {{ border:1px solid var(--line); border-radius:4px; padding:0 6px; background:var(--panel); }}
.hop.entry_point {{ border-color:#0969da; }} .hop.sensitive_asset {{ border-color:var(--crit); font-weight:600; }}
.via {{ font-size:10px; color:var(--muted); }} .via::before {{ content:"→ "; }}
.detail {{ padding:0 14px 10px; color:var(--muted); }}
.violations li.deny {{ color:#82071e; }} .violations li.warn {{ color:#7d4e00; }}
.empty {{ color:var(--muted); }}
</style>
</head>
<body>
<header>
  <h1>PathGuard</h1>
  <span class="muted">{_esc(report.target)} · v{_esc(report.version)} · {report.duration_ms} ms</span>
  <span>Policy gate: <span class="verdict {verdict_cls}">{verdict}</span></span>
</header>
<main>
  <div class="stats">
    <div class="stat"><b>{counts["critical"]}</b>critical paths</div>
    <div class="stat"><b>{counts["high"]}</b>high</div>
    <div class="stat"><b>{counts["medium"]}</b>medium</div>
    <div class="stat"><b>{counts["low"]}</b>low (below gate)</div>
    <div class="stat"><b>{report.graph.nodes}</b>graph nodes</div>
    <div class="stat"><b>{report.graph.edges}</b>graph edges</div>
  </div>
  {violations}
  <h2>Attack graph</h2>
  <div id="graph" data-summary="{summary_json}"><pre class="mermaid">{_esc(mermaid)}</pre></div>
  <div id="graph-fallback"><p class="muted">Mermaid.js could not be loaded (offline or blocked);
  the graph source is below and every path is listed in full.</p><pre>{_esc(mermaid)}</pre></div>
  <h2>Attack paths</h2>
  <div class="filters" role="group" aria-label="Filter by severity">
    <button data-filter="all" aria-pressed="true">All</button>
    <button data-filter="critical" aria-pressed="false">Critical</button>
    <button data-filter="high" aria-pressed="false">High</button>
    <button data-filter="medium" aria-pressed="false">Medium</button>
    <button data-filter="low" aria-pressed="false">Low</button>
  </div>
  <div id="paths">{_path_rows(paths)}</div>
  <h2>Inputs</h2>
  <ul>{"".join(f"<li><code>{_esc(i)}</code></li>" for i in report.inputs)}</ul>
  {"<h2>Warnings</h2><ul>" + warnings + "</ul>" if warnings else ""}
</main>
<script>
document.querySelectorAll(".filters button").forEach(function (btn) {{
  btn.addEventListener("click", function () {{
    var f = btn.getAttribute("data-filter");
    document.querySelectorAll(".filters button").forEach(function (b) {{
      b.setAttribute("aria-pressed", String(b === btn));
    }});
    document.querySelectorAll("#paths .path").forEach(function (el) {{
      el.style.display = (f === "all" || el.getAttribute("data-sev") === f) ? "" : "none";
    }});
  }});
}});
function pathguardFallback() {{
  document.getElementById("graph").style.display = "none";
  document.getElementById("graph-fallback").style.display = "block";
}}
</script>
<script src="{MERMAID_CDN}" onerror="pathguardFallback()"></script>
<script>
if (window.mermaid) {{
  try {{ mermaid.initialize({{ startOnLoad: true, securityLevel: "strict", theme: "neutral" }}); }}
  catch (e) {{ pathguardFallback(); }}
}} else {{ pathguardFallback(); }}
</script>
</body>
</html>
"""


def write_html(report: ScanReport, path: Path) -> Path:
    path.write_text(render_html(report), encoding="utf-8")
    return path
