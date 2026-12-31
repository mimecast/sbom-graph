"""Ingest identity and licence classification against a real FalkorDB.

Requirements (2026-12-30 contained fixes; reproductions of leads L4, L7, L8):

- **L4**: an SBOM ingest never downgrades a classified licence. Only a real
  classification (the enrichment ClearlyDefined path,
  ``sbom_graph_enrichment.tasks._persist_license``) may change
  ``License.risk_category``; ``unknown`` never overwrites a classification.
- **L7**: ingest labels internal nodes with the configured
  ``FALKORDB_INTERNAL_LABEL``, which the API, the flags and centrality use.
- **L8**: one ``Version`` node per identity (``name``, ``project_name``,
  ``project_group``, ``package_url``, nulls omitted), whatever its type or
  internal status in a given SBOM. The node keeps exactly one type label:
  ``Application`` wins over any other type, so a component occurrence never
  demotes an application. The internal label is added by ingest and never
  removed by it, and an internal node never gains ``upstream_key``.
- ``Persistence.merge_duplicate_versions`` merges the duplicates that ingest
  made before the L8 fix, by the same rules, and is idempotent.

Skipped unless SBOM_GRAPH_TEST_FALKORDB_HOST is set, e.g.:

    docker run -d --rm --name fresh-model -p 127.0.0.1:16625:6379 \\
        falkordb/falkordb-server:v4.24.1
    SBOM_GRAPH_TEST_FALKORDB_HOST=127.0.0.1 SBOM_GRAPH_TEST_FALKORDB_PORT=16625 \\
        .venv-ci/bin/python -m pytest tests/test_ingest_identity_falkordb.py

Each test uses its own graph and deletes it afterwards.
"""

import os
import uuid

import pytest

from sbom_graph_model.cyclonedx.processor import CycloneDXProcessor
from sbom_graph_model.persistence import Persistence

HOST = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_HOST")
PORT = int(os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PORT", "6379"))
PASSWORD = os.environ.get("SBOM_GRAPH_TEST_FALKORDB_PASSWORD", "")
pytestmark = pytest.mark.skipif(
    not HOST, reason="SBOM_GRAPH_TEST_FALKORDB_HOST not set"
)

TYPE_LABELS = {
    "Application",
    "Library",
    "Framework",
    "Container",
    "Platform",
    "Device",
    "Firmware",
    "File",
    "Machine-Learning-Model",
    "Data",
}


def _connect(graph_name: str, internal_prefixes=None) -> Persistence:
    return Persistence(
        host=HOST or "",
        port=PORT,
        graph_name=graph_name,
        password=PASSWORD,
        ssl=False,
        internal_prefixes=internal_prefixes,
    )


@pytest.fixture
def graph_name():
    return f"test_identity_{uuid.uuid4().hex[:12]}"


@pytest.fixture
def persistence(graph_name):
    p = _connect(graph_name, [("group", "com.acme")])
    yield p
    try:
        p.graph.delete()
    finally:
        p.close()


def _comp(ref, name, version, group=None, purl=None, ctype="library", licenses=None):
    c = {"bom-ref": ref, "type": ctype, "name": name, "version": version}
    if group:
        c["group"] = group
    if purl:
        c["purl"] = purl
    if licenses:
        c["licenses"] = [{"license": {"id": lid}} for lid in licenses]
    return c


def _sbom(root_name, root_version, components, deps, root_group=None, root_purl=None):
    root = {
        "bom-ref": "root",
        "type": "application",
        "name": root_name,
        "version": root_version,
    }
    if root_group:
        root["group"] = root_group
    if root_purl:
        root["purl"] = root_purl
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": root},
        "components": components,
        "dependencies": deps,
    }


def _ingest(p, doc, app_id="app"):
    CycloneDXProcessor(p).process_cyclone_dx_json(app_id, app_id, None, doc)


def _rows(p, query, params=None):
    return p.run_query(query, params=params or {}).result_set


def _nodes(p, purl):
    return _rows(
        p,
        "MATCH (v:Version {package_url: $p}) "
        "RETURN id(v) AS id, labels(v) AS labels, properties(v) AS props "
        "ORDER BY id",
        {"p": purl},
    )


def _type_labels(labels):
    return set(labels) & TYPE_LABELS


# --------------------------------------------------------------------- L4
class TestLicenceClassificationKept:
    def _risk(self, p, spdx_id):
        return _rows(
            p,
            "MATCH (l:License {spdx_id: $s}) RETURN l.risk_category AS r",
            {"s": spdx_id},
        )[0]["r"]

    def _doc(self):
        lib = _comp(
            "lib", "x", "1.0.0", purl="pkg:npm/x@1.0.0", licenses=["GPL-3.0-only"]
        )
        return _sbom("any-app", "1.0.0", [lib], [{"ref": "root", "dependsOn": ["lib"]}])

    def test_sbom_ingest_keeps_classified_risk(self, persistence):
        persistence.create_license(
            spdx_id="GPL-3.0-only",
            name="GPL-3.0-only",
            risk_category="strong_copyleft",
        )
        _ingest(persistence, self._doc())
        assert self._risk(persistence, "GPL-3.0-only") == "strong_copyleft"

    def test_new_licence_from_sbom_is_unknown(self, persistence):
        _ingest(persistence, self._doc())
        assert self._risk(persistence, "GPL-3.0-only") == "unknown"

    def test_enrichment_classifies_after_sbom(self, persistence):
        _ingest(persistence, self._doc())
        persistence.create_license(
            spdx_id="GPL-3.0-only", risk_category="strong_copyleft"
        )
        assert self._risk(persistence, "GPL-3.0-only") == "strong_copyleft"

    def test_enrichment_reclassifies(self, persistence):
        persistence.create_license(spdx_id="MPL-2.0", risk_category="permissive")
        persistence.create_license(spdx_id="MPL-2.0", risk_category="weak_copyleft")
        assert self._risk(persistence, "MPL-2.0") == "weak_copyleft"

    def test_unknown_never_overwrites_a_classification(self, persistence):
        persistence.create_license(spdx_id="MIT", risk_category="permissive")
        persistence.create_license(spdx_id="MIT", risk_category="unknown")
        persistence.create_license(spdx_id="MIT", risk_category="not-a-category")
        persistence.create_license(spdx_id="MIT")
        assert self._risk(persistence, "MIT") == "permissive"


# --------------------------------------------------------------------- L7
class TestConfiguredInternalLabel:
    def test_ingest_uses_configured_label(self, graph_name, monkeypatch):
        monkeypatch.setenv("FALKORDB_INTERNAL_LABEL", "ACME_INTERNAL")
        p = _connect(graph_name, [("group", "com.acme")])
        try:
            purl = "pkg:maven/com.acme/acme-lib@1.0.0"
            _ingest(
                p,
                _sbom(
                    "acme-svc",
                    "1.0.0",
                    [_comp("l", "acme-lib", "1.0.0", group="com.acme", purl=purl)],
                    [{"ref": "root", "dependsOn": ["l"]}],
                    root_group="com.acme",
                ),
            )
            [node] = _nodes(p, purl)
            assert "ACME_INTERNAL" in node["labels"]
            assert "upstream_key" not in node["props"]
            internal = _rows(p, "MATCH (v:Version:ACME_INTERNAL) RETURN count(v) AS n")[
                0
            ]["n"]
            assert internal == 2  # the root and the library
        finally:
            p.graph.delete()
            p.close()

    def test_default_label_is_internal(self, persistence, monkeypatch):
        monkeypatch.delenv("FALKORDB_INTERNAL_LABEL", raising=False)
        purl = "pkg:maven/com.acme/acme-lib@1.0.0"
        _ingest(
            persistence,
            _sbom(
                "svc",
                "1.0.0",
                [_comp("l", "acme-lib", "1.0.0", group="com.acme", purl=purl)],
                [{"ref": "root", "dependsOn": ["l"]}],
            ),
        )
        [node] = _nodes(persistence, purl)
        assert "INTERNAL" in node["labels"]


# --------------------------------------------------------------------- L8
SHARED = "pkg:npm/shared-lib@3.0.0"


def _shared_as_root():
    return _sbom(
        "shared-lib",
        "3.0.0",
        [_comp("d", "dep", "1.0.0", purl="pkg:npm/dep@1.0.0")],
        [{"ref": "root", "dependsOn": ["d"]}],
        root_purl=SHARED,
    )


def _shared_as_component(consumer="app2"):
    return _sbom(
        consumer,
        "1.0.0",
        [_comp("s", "shared-lib", "3.0.0", purl=SHARED, ctype="library")],
        [{"ref": "root", "dependsOn": ["s"]}],
        root_purl=f"pkg:npm/{consumer}@1.0.0",
    )


class TestOneNodePerIdentity:
    def test_root_then_component_is_one_application(self, persistence):
        _ingest(persistence, _shared_as_root(), "lib-team")
        _ingest(persistence, _shared_as_component(), "b")
        [node] = _nodes(persistence, SHARED)
        assert _type_labels(node["labels"]) == {"Application"}
        assert node["props"]["type"] == 0  # ProjectType.Application
        consumers = _rows(
            persistence,
            "MATCH (a:Version)-[:DEPENDENCY_VERSION]->(v:Version {package_url: $p}) "
            "RETURN a.project_name AS a",
            {"p": SHARED},
        )
        assert [r["a"] for r in consumers] == ["app2"]
        deps = _rows(
            persistence,
            "MATCH (v:Version {package_url: $p})-[:DEPENDENCY_VERSION]->(c) "
            "RETURN c.project_name AS c",
            {"p": SHARED},
        )
        assert [r["c"] for r in deps] == ["dep"]

    def test_component_then_root_promotes_to_application(self, persistence):
        _ingest(persistence, _shared_as_component(), "b")
        _ingest(persistence, _shared_as_root(), "lib-team")
        [node] = _nodes(persistence, SHARED)
        assert _type_labels(node["labels"]) == {"Application"}
        assert node["props"]["type"] == 0
        app_roots = _rows(
            persistence,
            "MATCH (v:Version:Application) RETURN v.project_name AS n ORDER BY n",
        )
        assert [r["n"] for r in app_roots] == ["app2", "shared-lib"]

    def test_reingest_is_stable(self, persistence):
        for _ in range(2):
            _ingest(persistence, _shared_as_root(), "lib-team")
            _ingest(persistence, _shared_as_component(), "b")
        assert len(_nodes(persistence, SHARED)) == 1
        total = _rows(persistence, "MATCH (v:Version) RETURN count(v) AS n")[0]["n"]
        assert total == 3  # shared-lib, dep, app2

    def test_internal_status_split_is_one_node(self, graph_name):
        purl = "pkg:maven/org.partner/plib@1.0.0"
        c = _comp("s", "plib", "1.0.0", group="org.partner", purl=purl)
        # The worker reads INTERNAL_PREFIXES only; the API sync path also
        # merges the admin overlay, so the same package can differ.
        api_sync = _connect(
            graph_name, [("group", "com.acme"), ("group", "org.partner")]
        )
        worker = _connect(graph_name, [("group", "com.acme")])
        try:
            _ingest(
                api_sync,
                _sbom(
                    "a2",
                    "1.0.0",
                    [c],
                    [{"ref": "root", "dependsOn": ["s"]}],
                    root_purl="pkg:npm/a2@1",
                ),
            )
            _ingest(
                worker,
                _sbom(
                    "a1",
                    "1.0.0",
                    [c],
                    [{"ref": "root", "dependsOn": ["s"]}],
                    root_purl="pkg:npm/a1@1",
                ),
            )
            [node] = _nodes(worker, purl)
            # Added by the internal ingest, never removed by the external one.
            assert "INTERNAL" in node["labels"]
            # The upstream_key guard still sees the internal label.
            assert "upstream_key" not in node["props"]
            assert _type_labels(node["labels"]) == {"Library"}
        finally:
            worker.graph.delete()
            worker.close()
            api_sync.close()

    def test_external_then_internal_adds_label(self, graph_name):
        purl = "pkg:maven/org.partner/plib@1.0.0"
        c = _comp("s", "plib", "1.0.0", group="org.partner", purl=purl)
        worker = _connect(graph_name, [("group", "com.acme")])
        api_sync = _connect(graph_name, [("group", "org.partner")])
        try:
            doc = _sbom("a1", "1.0.0", [c], [{"ref": "root", "dependsOn": ["s"]}])
            _ingest(worker, doc)
            _ingest(api_sync, doc)
            [node] = _nodes(worker, purl)
            assert "INTERNAL" in node["labels"]
            # Keyed by the external ingest; the internal one removes the key.
            assert "upstream_key" not in node["props"]
        finally:
            worker.graph.delete()
            worker.close()
            api_sync.close()

    def test_external_node_still_gets_upstream_key(self, persistence):
        _ingest(persistence, _shared_as_component(), "b")
        [node] = _nodes(persistence, SHARED)
        assert node["props"]["upstream_key"] == "NPM:shared-lib"


# ------------------------------------------------- merge_duplicate_versions
def _create_dup(p, labels, props):
    # Labels are test literals; properties are parameters.
    label_text = ":".join(f"`{label}`" for label in labels)
    return _rows(
        p,
        f"CREATE (v:Version:{label_text}) SET v = $props RETURN id(v) AS id",
        {"props": props},
    )[0]["id"]


class TestMergeDuplicateVersions:
    def _ident(self, **extra):
        base = {
            "name": "3.0.0",
            "project_name": "shared-lib",
            "package_url": SHARED,
        }
        base.update(extra)
        return base

    def _graph_with_duplicates(self, p):
        app = _create_dup(
            p, ["Application"], self._ident(type=0, scan_ids=["s1"], app_id="lib-team")
        )
        lib = _create_dup(
            p,
            ["Library", "INTERNAL"],
            self._ident(type=1, scan_ids=["s2"], repo="https://example.org/r"),
        )
        third = _create_dup(p, ["Library"], self._ident(type=1, scan_ids=["s1", "s3"]))
        _rows(
            p,
            "CREATE (:Version:Application {name: '1', project_name: 'app2', "
            "package_url: 'pkg:npm/app2@1'})",
        )
        _rows(
            p,
            "CREATE (:Version:Library {name: '1', project_name: 'dep', "
            "package_url: 'pkg:npm/dep@1'})",
        )
        _rows(p, "CREATE (:License {spdx_id: 'MIT'})")
        # app2 -> lib duplicate; app duplicate -> dep; lib duplicate -> dep;
        # third -> MIT with an edge property; an edge between duplicates.
        _rows(
            p,
            "MATCH (a:Version {project_name: 'app2'}), (l) WHERE id(l) = $lib "
            "CREATE (a)-[:DEPENDENCY_VERSION]->(l)",
            {"lib": lib},
        )
        for src in (app, lib):
            _rows(
                p,
                "MATCH (s), (d:Version {project_name: 'dep'}) WHERE id(s) = $s "
                "CREATE (s)-[:DEPENDENCY_VERSION]->(d)",
                {"s": src},
            )
        _rows(
            p,
            "MATCH (t), (m:License {spdx_id: 'MIT'}) WHERE id(t) = $t "
            "CREATE (t)-[:HAS_LICENSE {source: 'sbom'}]->(m)",
            {"t": third},
        )
        _rows(
            p,
            "MATCH (a), (b) WHERE id(a) = $a AND id(b) = $b "
            "CREATE (a)-[:DEPENDENCY_VERSION]->(b)",
            {"a": app, "b": third},
        )
        return app, lib, third

    def test_merges_by_the_ingest_rules(self, persistence):
        app, _lib, _third = self._graph_with_duplicates(persistence)
        summary = persistence.merge_duplicate_versions()
        # Requirement moved (review D3, 2026-12-30): the summary also counts
        # the identities normalised; none here. Was {"groups": 1, "removed": 2}.
        assert summary == {
            "groups": 1,
            "removed": 2,
            "normalised": 0,
            "invalid": 0,
        }  # Requirement moved (review M2): "invalid" added.
        [node] = _nodes(persistence, SHARED)
        assert node["id"] == app  # the lowest id is kept
        assert _type_labels(node["labels"]) == {"Application"}
        assert "INTERNAL" in node["labels"]
        props = node["props"]
        assert props["type"] == 0
        assert sorted(props["scan_ids"]) == ["s1", "s2", "s3"]
        assert props["app_id"] == "lib-team"
        assert props["repo"] == "https://example.org/r"
        consumers = _rows(
            persistence,
            "MATCH (a)-[:DEPENDENCY_VERSION]->(v) WHERE id(v) = $k "
            "RETURN a.project_name AS a",
            {"k": app},
        )
        assert [r["a"] for r in consumers] == ["app2"]
        deps = _rows(
            persistence,
            "MATCH (v)-[:DEPENDENCY_VERSION]->(d) WHERE id(v) = $k "
            "RETURN d.project_name AS d",
            {"k": app},
        )
        # One edge to dep, though two duplicates had it; no self-loop.
        assert [r["d"] for r in deps] == ["dep"]
        lic = _rows(
            persistence,
            "MATCH (v)-[r:HAS_LICENSE]->(m) WHERE id(v) = $k "
            "RETURN m.spdx_id AS s, r.source AS src",
            {"k": app},
        )
        assert lic == [{"s": "MIT", "src": "sbom"}]

    def test_internal_merged_node_loses_upstream_key(self, persistence):
        _create_dup(
            persistence, ["Library"], self._ident(upstream_key="NPM:shared-lib")
        )
        _create_dup(persistence, ["Library", "INTERNAL"], self._ident())
        persistence.merge_duplicate_versions()
        [node] = _nodes(persistence, SHARED)
        assert "INTERNAL" in node["labels"]
        assert "upstream_key" not in node["props"]

    def test_configured_internal_label_also_counts(self, persistence, monkeypatch):
        monkeypatch.setenv("FALKORDB_INTERNAL_LABEL", "ACME_INTERNAL")
        _create_dup(
            persistence, ["Library"], self._ident(upstream_key="NPM:shared-lib")
        )
        _create_dup(persistence, ["Library", "ACME_INTERNAL"], self._ident())
        persistence.merge_duplicate_versions()
        [node] = _nodes(persistence, SHARED)
        assert "ACME_INTERNAL" in node["labels"]
        assert "upstream_key" not in node["props"]

    def test_idempotent(self, persistence):
        self._graph_with_duplicates(persistence)
        persistence.merge_duplicate_versions()
        before = _rows(
            persistence,
            "MATCH (v:Version) OPTIONAL MATCH (v)-[r]-() "
            "RETURN count(DISTINCT v) AS v, count(r) AS r",
        )
        # Requirement moved (review D3, 2026-12-30): "normalised" added.
        assert persistence.merge_duplicate_versions() == {
            "groups": 0,
            "removed": 0,
            "normalised": 0,
            # Requirement moved (review M2, 2026-12-31): "invalid" is counted too.
            "invalid": 0,
        }
        after = _rows(
            persistence,
            "MATCH (v:Version) OPTIONAL MATCH (v)-[r]-() "
            "RETURN count(DISTINCT v) AS v, count(r) AS r",
        )
        assert before == after

    def test_different_identities_are_not_merged(self, persistence):
        _create_dup(persistence, ["Library"], self._ident())
        _create_dup(persistence, ["Library"], self._ident(project_group="org.other"))
        _create_dup(persistence, ["Library"], self._ident(name="3.0.1"))
        # Requirement moved (review D3, 2026-12-30): "normalised" added.
        assert persistence.merge_duplicate_versions() == {
            "groups": 0,
            "removed": 0,
            "normalised": 0,
            # Requirement moved (review M2, 2026-12-31): "invalid" is counted too.
            "invalid": 0,
        }
        assert len(_nodes(persistence, SHARED)) == 3

    def test_null_purl_identities_merge(self, persistence):
        ident = {"name": "1.0", "project_name": "nopurl", "project_group": "g"}
        _create_dup(persistence, ["Library"], ident)
        _create_dup(persistence, ["Application"], ident)
        # Requirement moved (review D3, 2026-12-30): "normalised" added.
        assert persistence.merge_duplicate_versions() == {
            "groups": 1,
            "removed": 1,
            "normalised": 0,
            # Requirement moved (review M2, 2026-12-31): "invalid" is counted too.
            "invalid": 0,
        }
        rows = _rows(
            persistence,
            "MATCH (v:Version {project_name: 'nopurl'}) RETURN labels(v) AS l",
        )
        assert len(rows) == 1
        assert _type_labels(rows[0]["l"]) == {"Application"}

    def test_merges_reproduced_l8_duplicates(self, persistence):
        # The pre-fix ingest made these with the type label in the MERGE.
        persistence.run_query(
            "CREATE (:Version:Application {name: '3.0.0', project_name: "
            "'shared-lib', package_url: $p, type: 0})",
            params={"p": SHARED},
        )
        _ingest(persistence, _shared_as_component(), "b")
        persistence.run_query(
            "CREATE (:Version:Library {name: '3.0.0', project_name: "
            "'shared-lib', package_url: $p, type: 1})",
            params={"p": SHARED},
        )
        assert persistence.merge_duplicate_versions()["removed"] == 1
        [node] = _nodes(persistence, SHARED)
        assert _type_labels(node["labels"]) == {"Application"}


# ------------------------------------------------------------- create_indexes
class TestCreateIndexes:
    def test_idempotent_on_falkordb(self, persistence):
        first = persistence.create_indexes()
        second = persistence.create_indexes()
        assert first["failed"] == 0 and first["created"] > 0
        assert second == {"created": 0, "existing": first["created"], "failed": 0}

    def test_version_package_url_is_indexed(self, persistence):
        persistence.create_indexes()
        rows = _rows(
            persistence,
            "CALL db.indexes() YIELD label, properties RETURN label, properties",
        )
        assert any(
            r["label"] == "Version" and "package_url" in r["properties"] for r in rows
        )
