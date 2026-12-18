"""Machine-readable JSON report (the ScanReport model, pretty-printed)."""

from __future__ import annotations

import json
from pathlib import Path

from pathguard.models import ScanReport


def render_json(report: ScanReport) -> str:
    data = report.model_dump(mode="json")
    data["reportable_paths"] = [p.id for p in report.reportable_paths]
    return json.dumps(data, indent=2, sort_keys=False) + "\n"


def write_json(report: ScanReport, path: Path) -> Path:
    path.write_text(render_json(report), encoding="utf-8")
    return path
