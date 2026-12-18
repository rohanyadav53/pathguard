from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
SCENARIOS = REPO / "benchmarks" / "scenarios"
POLICIES = REPO / "policies"
LOCAL_OPA = REPO / ".tools" / "opa"

if not os.environ.get("PATHGUARD_OPA") and LOCAL_OPA.is_file():
    os.environ["PATHGUARD_OPA"] = str(LOCAL_OPA)


def opa_available() -> bool:
    env = os.environ.get("PATHGUARD_OPA")
    return bool((env and Path(env).is_file()) or shutil.which("opa"))


requires_opa = pytest.mark.skipif(
    not opa_available(),
    reason="opa binary not installed (run `docker compose run --rm opa-test` or install opa)",
)


@pytest.fixture
def scenario() -> Any:
    def _get(name: str) -> Path:
        matches = sorted(SCENARIOS.glob(f"{name}*"))
        assert matches, name
        return matches[0]

    return _get


@pytest.fixture
def write(tmp_path: Path) -> Any:
    """Write a file under tmp_path and return its path."""

    def _write(rel: str, content: str | dict[str, Any]) -> Path:
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else json.dumps(content)
        path.write_text(text, encoding="utf-8")
        return path

    return _write


def cyclonedx(
    subject: str = "registry.example/app",
    components: list[dict[str, Any]] | None = None,
    vulnerabilities: list[dict[str, Any]] | None = None,
    spec: str = "1.5",
    workload: str | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {"component": {"type": "container", "name": subject, "version": "1.0"}}
    if workload:
        meta["properties"] = [{"name": "pathguard:workload", "value": workload}]
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        "version": 1,
        "metadata": meta,
        "components": components or [],
    }
    if vulnerabilities is not None:
        doc["vulnerabilities"] = vulnerabilities
    return doc


def lib(purl: str, name: str, version: str) -> dict[str, Any]:
    return {"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl}
