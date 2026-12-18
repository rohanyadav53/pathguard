"""CycloneDX (1.4 / 1.5 / 1.6) JSON SBOM parser with offline vulnerability enrichment.

An SBOM describes one *subject* (usually a container image). The graph builder
links the subject to workloads whose image matches ``metadata.component.name``,
or to workloads named in a ``pathguard:workload`` metadata property (used for
EC2 instances / Lambda functions that have no image reference).

Vulnerabilities come from two places:

* ``vulnerabilities[]`` embedded in the SBOM (Grype/Trivy/Syft style), and
* an offline vulnerability database (``VulnDB``) keyed by package URL, so scans
  and tests are deterministic and never touch the network.

CycloneDX VEX ``analysis.state`` values of ``not_affected``, ``false_positive``
or ``resolved`` suppress a finding: that is PathGuard's main false-positive
control for unreachable CVEs.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from importlib import resources
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from pathguard.fsutil import display_path, load_json_bounded
from pathguard.models import Package, SourceRef, Vulnerability

SUPPORTED_SPEC_VERSIONS = {"1.4", "1.5", "1.6"}
SUPPRESSING_VEX_STATES = {"not_affected", "false_positive", "resolved", "resolved_with_pedigree"}
SEVERITY_TO_SCORE = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
PREFERRED_METHODS = ("CVSSv4", "CVSSv31", "CVSSv3", "CVSSv2", "OWASP", "other")


class SbomError(ValueError):
    """Raised for SBOMs that are not valid CycloneDX JSON."""


class VulnRecord(BaseModel):
    id: str
    cvss: float = 0.0
    severity: str = "unknown"
    known_exploited: bool = False
    description: str = ""


class AffectedRange(BaseModel):
    purl: str  # package URL without version, e.g. pkg:maven/org.apache.logging.log4j/log4j-core
    versions: list[str]
    id: str


class VulnDB(BaseModel):
    """Offline vulnerability/severity map (see ``data/offline_vulndb.json``)."""

    vulnerabilities: dict[str, VulnRecord] = Field(default_factory=dict)
    affected: list[AffectedRange] = Field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> VulnDB:
        raw = load_json_bounded(path)
        return cls._from_raw(raw)

    @classmethod
    def default(cls) -> VulnDB:
        text = resources.files("pathguard.data").joinpath("offline_vulndb.json").read_text("utf-8")
        return cls._from_raw(json.loads(text))

    @classmethod
    def _from_raw(cls, raw: Any) -> VulnDB:
        if not isinstance(raw, dict):
            raise SbomError("vulnerability database must be a JSON object")
        vulns = {
            vid: VulnRecord(id=vid, **rec)
            for vid, rec in (raw.get("vulnerabilities") or {}).items()
            if isinstance(rec, dict)
        }
        affected = [AffectedRange(**a) for a in raw.get("affected") or [] if isinstance(a, dict)]
        return cls(vulnerabilities=vulns, affected=affected)

    def merge(self, other: VulnDB) -> VulnDB:
        return VulnDB(
            vulnerabilities={**self.vulnerabilities, **other.vulnerabilities},
            affected=[*self.affected, *other.affected],
        )

    def lookup(self, purl_base: str, version: str) -> list[str]:
        return [a.id for a in self.affected if a.purl == purl_base and version in a.versions]


class SbomDocument(BaseModel):
    source: SourceRef
    spec_version: str
    subjects: list[str]
    packages: list[Package]
    vulnerabilities: list[Vulnerability]
    affects: list[tuple[str, str]]  # (package id, vulnerability id)
    suppressed: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _iter_components(components: Iterable[Any]) -> Iterator[dict[str, Any]]:
    for comp in components:
        if not isinstance(comp, dict):
            continue
        yield comp
        nested = comp.get("components")
        if isinstance(nested, list):
            yield from _iter_components(nested)


def split_purl(purl: str) -> tuple[str, str]:
    """``pkg:npm/lodash@4.17.20?x=y`` -> (``pkg:npm/lodash``, ``4.17.20``)."""
    core = purl.split("?", 1)[0].split("#", 1)[0]
    # The version separator is the last '@' after the final '/', so scoped npm
    # names such as pkg:npm/%40scope/name@1.0 survive.
    slash = core.rfind("/")
    at = core.rfind("@")
    if at > slash:
        return core[:at], core[at + 1 :]
    return core, ""


def package_id(name: str, version: str, purl: str | None) -> str:
    if purl:
        return purl.split("?", 1)[0]
    return f"pkg:generic/{name}@{version}" if version else f"pkg:generic/{name}"


def _best_rating(ratings: Any) -> tuple[float, str]:
    if not isinstance(ratings, list):
        return 0.0, "unknown"
    best_score = 0.0
    best_sev = "unknown"
    for rating in ratings:
        if not isinstance(rating, dict):
            continue
        score = rating.get("score")
        sev = str(rating.get("severity") or "").lower()
        if isinstance(score, int | float) and 0 <= float(score) <= 10:
            if float(score) > best_score:
                best_score = float(score)
                best_sev = sev or best_sev
        elif sev in SEVERITY_TO_SCORE and SEVERITY_TO_SCORE[sev] > best_score:
            best_score = SEVERITY_TO_SCORE[sev]
            best_sev = sev
    return best_score, best_sev


def _severity_label(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


def _subjects(bom: dict[str, Any]) -> list[str]:
    meta = as_dict(bom.get("metadata"))
    subjects: list[str] = []
    comp = meta.get("component")
    if isinstance(comp, dict) and comp.get("name"):
        name = str(comp["name"])
        subjects.append(name)
        if comp.get("version"):
            subjects.append(f"{name}:{comp['version']}")
    for prop in meta.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == "pathguard:workload":
            subjects.extend(v.strip() for v in str(prop.get("value", "")).split(",") if v.strip())
    return subjects


def parse_sbom(path: Path, root: Path, vulndb: VulnDB | None = None) -> SbomDocument:
    raw = load_json_bounded(path)
    if not isinstance(raw, dict) or raw.get("bomFormat") != "CycloneDX":
        raise SbomError(f"{path.name}: not a CycloneDX JSON document")
    spec = str(raw.get("specVersion", ""))
    warnings: list[str] = []
    if spec not in SUPPORTED_SPEC_VERSIONS:
        warnings.append(f"{path.name}: CycloneDX specVersion {spec!r} is untested; parsing anyway")
    db = vulndb or VulnDB()
    source = SourceRef(file=display_path(path, root), line=1)

    packages: dict[str, Package] = {}
    ref_to_pkg: dict[str, str] = {}
    for comp in _iter_components(raw.get("components") or []):
        name = str(comp.get("name") or "").strip()
        if not name:
            continue
        version = str(comp.get("version") or "")
        purl = comp.get("purl") if isinstance(comp.get("purl"), str) else None
        pid = package_id(name, version, purl)
        packages.setdefault(
            pid, Package(id=pid, name=name, version=version, purl=purl, source=source)
        )
        bom_ref = comp.get("bom-ref")
        ref_to_pkg[str(bom_ref) if bom_ref else pid] = pid
        if purl:
            ref_to_pkg.setdefault(purl, pid)

    vulns: dict[str, Vulnerability] = {}
    affects: set[tuple[str, str]] = set()
    suppressed_pairs: set[tuple[str, str]] = set()
    suppressed_ids: set[str] = set()

    def add_vuln(vid: str, score: float, sev: str, description: str = "") -> str:
        rec = db.vulnerabilities.get(vid)
        if score <= 0 and rec is not None:
            score, sev = rec.cvss, rec.severity
        if sev in ("", "unknown"):
            sev = _severity_label(score)
        node_id = f"vuln:{vid}"
        existing = vulns.get(node_id)
        if existing is None or existing.cvss < score:
            vulns[node_id] = Vulnerability(
                id=node_id,
                name=vid,
                cvss=round(min(max(score, 0.0), 10.0), 1),
                severity=sev,
                known_exploited=bool(rec and rec.known_exploited),
                description=(description or (rec.description if rec else ""))[:500],
                source=source,
            )
        return node_id

    for entry in raw.get("vulnerabilities") or []:
        if not isinstance(entry, dict) or not entry.get("id"):
            continue
        vid = str(entry["id"])
        targets = [
            ref_to_pkg.get(str(a.get("ref")))
            for a in entry.get("affects") or []
            if isinstance(a, dict)
        ]
        resolved_targets = [t for t in targets if t]
        analysis = as_dict(entry.get("analysis"))
        state = str(analysis.get("state") or "").lower()
        if state in SUPPRESSING_VEX_STATES:
            if resolved_targets:
                suppressed_pairs.update((t, vid) for t in resolved_targets)
            else:
                suppressed_ids.add(vid)
            continue
        if not resolved_targets:
            warnings.append(f"{path.name}: {vid} affects no known component; skipped")
            continue
        score, sev = _best_rating(entry.get("ratings"))
        node_id = add_vuln(vid, score, sev, str(entry.get("description") or ""))
        affects.update((t, node_id) for t in resolved_targets)

    # Offline enrichment: match package URLs against the vulnerability database.
    for pid, pkg in packages.items():
        if not pkg.purl:
            continue
        base, purl_version = split_purl(pkg.purl)
        for vid in db.lookup(base, pkg.version or purl_version):
            if vid in suppressed_ids or (pid, vid) in suppressed_pairs:
                continue
            node_id = add_vuln(vid, 0.0, "unknown")
            affects.add((pid, node_id))

    suppressed = sorted({v for _, v in suppressed_pairs} | suppressed_ids)
    return SbomDocument(
        source=source,
        spec_version=spec,
        subjects=_subjects(raw),
        packages=sorted(packages.values(), key=lambda p: p.id),
        vulnerabilities=sorted(vulns.values(), key=lambda v: v.id),
        affects=sorted(affects),
        suppressed=suppressed,
        warnings=warnings,
    )
