from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pathguard.parsers.sbom import SbomError, VulnDB, parse_sbom, split_purl
from tests.conftest import cyclonedx, lib

LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"


def test_embedded_vulnerability_uses_highest_rating(write: Any, tmp_path: Path) -> None:
    doc = cyclonedx(
        components=[lib(LOG4J, "log4j-core", "2.14.1")],
        vulnerabilities=[
            {
                "id": "CVE-2021-44228",
                "ratings": [
                    {"score": 9.3, "method": "CVSSv2", "severity": "high"},
                    {"score": 10.0, "method": "CVSSv31", "severity": "critical"},
                ],
                "affects": [{"ref": LOG4J}],
            }
        ],
    )
    sbom = parse_sbom(write("app.cdx.json", doc), tmp_path, VulnDB.default())
    assert [v.cvss for v in sbom.vulnerabilities] == [10.0]
    assert sbom.vulnerabilities[0].known_exploited is True  # from the offline map
    assert sbom.affects == [(LOG4J, "vuln:CVE-2021-44228")]
    assert sbom.subjects == ["registry.example/app", "registry.example/app:1.0"]
    assert sbom.source.file == "app.cdx.json"


def test_offline_enrichment_matches_purl(write: Any, tmp_path: Path) -> None:
    doc = cyclonedx(
        components=[
            lib("pkg:npm/lodash@4.17.20", "lodash", "4.17.20"),
            lib("pkg:npm/lodash-es@4.17.20", "lodash-es", "4.17.20"),
            lib("pkg:npm/minimist@1.2.8", "minimist", "1.2.8"),
        ]
    )
    sbom = parse_sbom(write("a.cdx.json", doc), tmp_path, VulnDB.default())
    assert [(v.name, v.cvss, v.severity) for v in sbom.vulnerabilities] == [
        ("CVE-2021-23337", 7.2, "high")
    ]


def test_without_vulndb_enrichment_is_off(write: Any, tmp_path: Path) -> None:
    doc = cyclonedx(components=[lib("pkg:npm/lodash@4.17.20", "lodash", "4.17.20")])
    assert parse_sbom(write("a.cdx.json", doc), tmp_path).vulnerabilities == []


def test_vex_not_affected_suppresses_embedded_and_enriched(write: Any, tmp_path: Path) -> None:
    doc = cyclonedx(
        components=[lib(LOG4J, "log4j-core", "2.14.1")],
        vulnerabilities=[
            {
                "id": "CVE-2021-44228",
                "analysis": {"state": "not_affected"},
                "affects": [{"ref": LOG4J}],
            }
        ],
    )
    sbom = parse_sbom(write("a.cdx.json", doc), tmp_path, VulnDB.default())
    assert sbom.vulnerabilities == []
    assert sbom.suppressed == ["CVE-2021-44228"]


def test_vex_without_affects_suppresses_by_id(write: Any, tmp_path: Path) -> None:
    doc = cyclonedx(
        components=[lib(LOG4J, "log4j-core", "2.14.1")],
        vulnerabilities=[{"id": "CVE-2021-44228", "analysis": {"state": "false_positive"}}],
    )
    assert parse_sbom(write("a.cdx.json", doc), tmp_path, VulnDB.default()).vulnerabilities == []


def test_severity_only_rating_and_unknown_ref(write: Any, tmp_path: Path) -> None:
    doc = cyclonedx(
        components=[{"name": "nopurl", "version": "1.0", "bom-ref": "ref-1"}],
        vulnerabilities=[
            {"id": "GHSA-xxxx", "ratings": [{"severity": "high"}], "affects": [{"ref": "ref-1"}]},
            {"id": "CVE-0000-0001", "affects": [{"ref": "missing"}]},
            {"description": "no id"},
        ],
    )
    sbom = parse_sbom(write("a.cdx.json", doc), tmp_path)
    assert [(v.name, v.cvss, v.severity) for v in sbom.vulnerabilities] == [
        ("GHSA-xxxx", 7.5, "high")
    ]
    assert sbom.packages[0].id == "pkg:generic/nopurl@1.0"
    assert any("CVE-0000-0001" in w for w in sbom.warnings)


def test_nested_components_and_workload_property(write: Any, tmp_path: Path) -> None:
    doc = cyclonedx(
        components=[
            {
                **lib("pkg:maven/a/b@1", "b", "1"),
                "components": [lib("pkg:maven/a/c@2", "c", "2"), "junk", {"version": "x"}],
            }
        ],
        workload="web, api",
        spec="1.4",
    )
    sbom = parse_sbom(write("a.cdx.json", doc), tmp_path)
    assert [p.name for p in sbom.packages] == ["b", "c"]
    assert sbom.subjects[-2:] == ["web", "api"]
    assert sbom.warnings == []


def test_untested_spec_version_warns(write: Any, tmp_path: Path) -> None:
    sbom = parse_sbom(write("a.cdx.json", cyclonedx(spec="1.2")), tmp_path)
    assert "untested" in sbom.warnings[0]


@pytest.mark.parametrize("payload", [{"bomFormat": "SPDX"}, [1, 2]])
def test_rejects_non_cyclonedx(write: Any, tmp_path: Path, payload: Any) -> None:
    with pytest.raises(SbomError):
        parse_sbom(write("a.json", payload), tmp_path)


def test_vulndb_load_merge_and_validation(write: Any) -> None:
    extra = write(
        "db.json",
        {
            "vulnerabilities": {"CVE-1": {"cvss": 5.0, "severity": "medium"}},
            "affected": [{"purl": "pkg:npm/x", "versions": ["1"], "id": "CVE-1"}],
        },
    )
    db = VulnDB.default().merge(VulnDB.load(extra))
    assert db.lookup("pkg:npm/x", "1") == ["CVE-1"]
    assert "CVE-2021-44228" in db.vulnerabilities
    with pytest.raises(SbomError):
        VulnDB.load(write("bad.json", "[]"))


@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        ("pkg:npm/lodash@4.17.20", ("pkg:npm/lodash", "4.17.20")),
        ("pkg:npm/%40scope/name@1.0.0?arch=x#sub", ("pkg:npm/%40scope/name", "1.0.0")),
        ("pkg:pypi/requests", ("pkg:pypi/requests", "")),
    ],
)
def test_split_purl(purl: str, expected: tuple[str, str]) -> None:
    assert split_purl(purl) == expected
