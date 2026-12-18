#!/usr/bin/env python3
"""Run PathGuard over the 12 labelled scenarios and print a Markdown results table.

Usage:
    python benchmarks/run_benchmark.py [--repeats N] [--output benchmarks/RESULTS.md]

Requires the ``opa`` binary (``$PATHGUARD_OPA``, ``--opa-binary`` or on ``$PATH``).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO / "src"))

from pathguard.benchmark import render_markdown, run_benchmark  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=5, help="timed runs per scenario")
    parser.add_argument("--opa-binary", default=None)
    parser.add_argument("--output", type=Path, default=HERE / "RESULTS.md")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be >= 1")
    result = run_benchmark(
        HERE / "scenarios",
        HERE / "ground_truth.json",
        REPO / "policies",
        opa_binary=args.opa_binary,
        repeats=args.repeats,
    )
    markdown = render_markdown(result)
    print(markdown)
    args.output.write_text(markdown, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
