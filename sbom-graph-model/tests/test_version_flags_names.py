"""Version-flag refresh with project names that are not strings.

Found by the freshness review (review 2, L4): a graph node whose
``project_name`` is an integer, in the same group as string names, made
``refresh_version_flags`` fail on ``sorted()`` (``int < str``), so the whole
flag backfill stopped. Names that are not strings cannot be matched by the
flag queries' string parameters either, so they are skipped.
"""

from __future__ import annotations

from sbom_graph_model import version_flags as vf


def test_non_string_project_names_are_skipped_not_fatal() -> None:
    seen: list[list[dict]] = []

    def run(query, params):
        if query is vf.READ_VERSIONS_QUERY:
            seen.append(params["keys"])
            return [
                {
                    "grp": k["grp"],
                    "name": k["name"],
                    "version": "1.0.0",
                    "ingested_at": None,
                }
                for k in params["keys"]
            ]
        return []

    written = vf.refresh_version_flags(
        run,
        [("com.acme", "app-a"), ("com.acme", 42), ("com.acme", "app-b"), (None, ["x"])],
    )
    assert written == 2
    assert sorted(k["name"] for batch in seen for k in batch) == ["app-a", "app-b"]
