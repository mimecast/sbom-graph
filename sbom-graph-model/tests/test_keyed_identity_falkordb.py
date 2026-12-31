"""Blank and whitespace-padded keys of the other keyed nodes, on a real FalkorDB.

Requirement (maintainer decision F2, Brett Crawley, 2026-12-31): the indexed
string keys ``Defect.id``, ``License.spdx_id``, ``PointOfContact.email``,
``SourceRepository.url``, ``TrustScore.purl``, ``SBOMRecord.record_id``,
``PolicyAnnotation.annotation_id`` and ``VexStatement.statement_id`` have the
Version identity defect (FalkorDB v4.24.1's index trims ASCII whitespace when
it indexes a value, not when it looks one up; ``identity_text``). So:

- a padded key is stored stripped (``normalise_identity``), and a padded
  lookup finds it;
- a blank key means "no such entity": nothing is written;
- ``Persistence.merge_duplicate_keyed_nodes`` normalises the keys written
  before and merges the nodes that are then equal, so a lookup of ``'a'``
  finds one node, not ``' a'`` as well; its dry run changes nothing.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set (see
``tests/test_identity_missing_falkordb.py``). Each test uses its own graph,
with the production indexes, and deletes it.
"""

import os
import uuid
from collections.abc import Callable
from dataclasses import dataclass

import pytest

from sbom_graph_model.cyclonedx.processor import CycloneDXProcessor
from sbom_graph_model.model import Defect, Project, Version, VersionDefect
from sbom_graph_model.persistence import Persistence

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)

PURL = "pkg:npm/lib@1.0"
BLANKS = ["", " ", "\t", " \n "]


@pytest.fixture
def persistence():
    p = Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=f"test_keyed_{uuid.uuid4().hex[:12]}",
        password=PASSWORD,
        ssl=False,
    )
    assert p.create_indexes()["failed"] == 0
    project = Project()
    project.name = "lib"
    project.purl = PURL
    v = Version()
    v.project = project
    v.version = "1.0"
    v.scan_id = "s1"
    p.create_project_version(v)
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def _rows(p, query, params=None):
    return p.run_query(query, params=params or {}).result_set


def _edges(p, rel):
    # Safety: rel is a test literal.
    return _rows(p, f"MATCH ()-[r:`{rel}`]->() RETURN count(r) AS c")[0]["c"]


def _version_defect(p, defect_id):
    project = Project()
    project.name = "lib"
    project.purl = PURL
    v = Version()
    v.project = project
    v.version = "1.0"
    defect = Defect()
    defect.id = defect_id
    link = VersionDefect()
    link.project_version = v
    link.defect = defect
    p.create_version_defect(link)


def _defect(p, key):
    d = Defect()
    d.id = key
    p.create_defect(d)


def _trust(p, key):
    p.create_trust_score(
        purl=key,
        direct_score=5.0,
        confidence=1.0,
        security_practices_score=5.0,
        vulnerability_profile_score=5.0,
        maintenance_health_score=5.0,
        supply_chain_hygiene_score=5.0,
        sources_used=["test"],
        scored_at="t",
    )


@dataclass(frozen=True)
class Keyed:
    """One keyed node type: how to write it and how to look it up by key."""

    label: str
    prop: str
    value: str
    write: Callable[[Persistence, str], None]
    # Looks the node up by the given key and returns how many it found.
    lookup: Callable[[Persistence, str], int]

    def __str__(self) -> str:
        return f"{self.label}.{self.prop}"


def _defect_lookup(p, key):
    _version_defect(p, key)
    p.update_defect_enrichment(key, source="osv", timestamp="t")
    enriched = _rows(
        p, "MATCH (d:Defect) WHERE d.enrichment_source = 'osv' RETURN count(d) AS c"
    )[0]["c"]
    return min(_edges(p, "VERSION_DEFECT"), enriched)


def _record_lookup(p, key):
    p.link_version_to_sbom_record(PURL, key)
    found = p.get_sbom_record(key) is not None
    return min(_edges(p, "PRODUCED_BY_SBOM"), int(found))


def _trust_lookup(p, key):
    p.update_trust_score_propagation(key, 6.0, 6.0, 6.0, 1)
    p.link_version_to_trust_score(key)
    updated = _rows(
        p, "MATCH (t:TrustScore) WHERE t.effective_score = 6.0 RETURN count(t) AS c"
    )[0]["c"]
    return min(_edges(p, "HAS_TRUST_SCORE"), updated)


def _repo_lookup(p, key):
    p.link_version_to_source(PURL, key)
    p.link_version_to_source_by_name("lib", None, "1.0", key, package_url=PURL)
    return _edges(p, "HAS_SOURCE")


def _licence_lookup(p, key):
    p.create_version_license(PURL, key)
    p.create_version_license_by_name("lib", None, "1.0", key, package_url=PURL)
    return _edges(p, "HAS_LICENSE")


def _vex_lookup(p, key):
    p.create_defect(_make_defect("CVE-2026-0009"))
    p.link_vex_to_version(key, PURL)
    p.link_vex_to_defect(key, "CVE-2026-0009")
    return min(_edges(p, "HAS_VEX"), _edges(p, "REFERS_TO"))


def _make_defect(defect_id):
    d = Defect()
    d.id = defect_id
    return d


def _policy_lookup(p, key):
    p.link_policy_to_version(PURL, key)
    return _edges(p, "HAS_POLICY")


KEYED = [
    Keyed("Defect", "id", "CVE-2026-0001", _defect, _defect_lookup),
    Keyed(
        "License",
        "spdx_id",
        "MIT",
        lambda p, k: p.create_license(spdx_id=k),
        _licence_lookup,
    ),
    Keyed(
        "PointOfContact",
        "email",
        "dev@example.org",
        lambda p, k: p.create_point_of_contact(k, team="t"),
        lambda p, k: (p.link_contact_to_version(k, PURL), _edges(p, "CONTACT_FOR"))[1],
    ),
    Keyed(
        "SourceRepository",
        "url",
        "https://example.org/lib",
        lambda p, k: p.create_source_repository(url=k),
        _repo_lookup,
    ),
    Keyed("TrustScore", "purl", PURL, _trust, _trust_lookup),
    Keyed(
        "SBOMRecord",
        "record_id",
        "rec-1",
        lambda p, k: p.create_sbom_record(
            record_id=k, sbom_format="cyclonedx", ingested_at="t", source="cli"
        ),
        _record_lookup,
    ),
    Keyed(
        "PolicyAnnotation",
        "annotation_id",
        "ann-1",
        lambda p, k: p.create_policy_annotation(k, "bad", "j", "u", "t"),
        _policy_lookup,
    ),
    Keyed(
        "VexStatement",
        "statement_id",
        "stmt-1",
        lambda p, k: p.create_vex_statement(k, "affected"),
        _vex_lookup,
    ),
]


def _scan(p, k: Keyed):
    # A full scan with a function on the key, never served by the index.
    # Safety: label and prop are the test table's literals.
    return _rows(
        p,
        f"MATCH (n:`{k.label}`) RETURN id(n) AS id, n.`{k.prop}` + '' AS key "
        "ORDER BY id",
    )


def _indexed(p, k: Keyed, value):
    # Safety: label and prop are the test table's literals.
    return _rows(
        p,
        f"MATCH (n:`{k.label}` {{`{k.prop}`: $v}}) RETURN id(n) AS id, "
        f"n.`{k.prop}` AS key",
        {"v": value},
    )


@pytest.mark.parametrize("k", KEYED, ids=str)
class TestKeyedNodes:
    def test_padded_write_is_stored_stripped(self, persistence, k):
        k.write(persistence, f" {k.value}\t")
        k.write(persistence, f"\n{k.value}")
        assert [r["key"] for r in _scan(persistence, k)] == [k.value]

    def test_padded_lookup_finds_it(self, persistence, k):
        k.write(persistence, k.value)
        assert k.lookup(persistence, f"\n{k.value} ") == 1

    @pytest.mark.parametrize("blank", [*BLANKS, None])
    def test_blank_key_is_not_written(self, persistence, k, blank):
        k.write(persistence, blank)
        assert _scan(persistence, k) == []

    def test_repair_merges_padded_duplicates(self, persistence, k):
        # What writes made before the fix, with an edge on a padded copy.
        ids = []
        for key in (k.value, f" {k.value}", f"{k.value}\n"):
            ids.append(
                _rows(
                    persistence,
                    f"CREATE (n:`{k.label}`) SET n.`{k.prop}` = $key, "
                    "n.seen = $key RETURN id(n) AS id",
                    {"key": key},
                )[0]["id"]
            )
        _rows(persistence, f"CREATE (:`{k.label}` {{`{k.prop}`: ' '}})")
        _rows(
            persistence,
            "MATCH (v:Version), (n) WHERE id(n) = $d CREATE (v)-[:LINKED {w: 1}]->(n)",
            {"d": ids[1]},
        )
        # Before the repair the index returns the padded copies for the value.
        assert len(_indexed(persistence, k, k.value)) == 3

        expected = {
            "groups": 1,
            "removed": 2,
            "normalised": 2,
            "blank": 1,
            "invalid": 0,
        }  # Requirement moved (review M2): "invalid" added.
        dry = persistence.merge_duplicate_keyed_nodes(dry_run=True)
        assert dry[str(k)] == expected
        assert len(_scan(persistence, k)) == 4  # nothing written

        summary = persistence.merge_duplicate_keyed_nodes()
        assert summary[str(k)] == expected
        [node] = _indexed(persistence, k, k.value)
        assert node == {"id": ids[0], "key": k.value}
        moved = _rows(
            persistence,
            "MATCH (:Version)-[r:LINKED]->(n) RETURN id(n) AS id, r.w AS w",
        )
        assert moved == [{"id": ids[0], "w": 1}]
        # The blank-key node is reported and left for a person to decide.
        assert len(_scan(persistence, k)) == 2

        again = persistence.merge_duplicate_keyed_nodes()
        assert again[str(k)] == {
            "groups": 0,
            "removed": 0,
            "normalised": 0,
            "blank": 1,
            # Requirement moved (review M2, 2026-12-31): "invalid" is counted too.
            "invalid": 0,
        }


def test_cyclonedx_padded_keys(persistence):
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {
                "bom-ref": "root",
                "type": "application",
                "name": "app",
                "version": "1.0",
                "purl": "pkg:npm/app@1.0",
            }
        },
        "components": [
            {
                "bom-ref": "lib",
                "type": "library",
                "name": "lib",
                "version": "1.0",
                "purl": PURL,
                "licenses": [{"license": {"id": " MIT "}}],
                "externalReferences": [
                    {"type": "vcs", "url": " https://example.org/lib\n"}
                ],
            }
        ],
        "dependencies": [{"ref": "root", "dependsOn": ["lib"]}],
        "vulnerabilities": [
            {"id": " CVE-2026-0001 ", "affects": [{"ref": "lib"}]},
        ],
    }
    for _ in range(2):
        CycloneDXProcessor(persistence).process_cyclone_dx_json("app", "app", None, doc)
    for k, value in (
        (KEYED[0], "CVE-2026-0001"),
        (KEYED[1], "MIT"),
        (KEYED[3], "https://example.org/lib"),
    ):
        assert [r["key"] for r in _scan(persistence, k)] == [value]
    assert _edges(persistence, "VERSION_DEFECT") == 1
    assert _edges(persistence, "HAS_LICENSE") == 1
    assert _edges(persistence, "HAS_SOURCE") == 1
