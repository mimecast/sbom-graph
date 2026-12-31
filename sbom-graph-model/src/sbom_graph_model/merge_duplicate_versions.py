"""One-off repair: merge duplicate ``Version`` nodes (lead L8, review D3).

With ``--keyed-entities`` it also repairs the other keyed nodes (decision F2,
2026-12-31): ``Defect``, ``License``, ``PointOfContact``,
``SourceRepository``, ``TrustScore``, ``SBOMRecord``, ``PolicyAnnotation``
and ``VexStatement``, whose keys were stored padded before
(:meth:`sbom_graph_model.persistence.Persistence.merge_duplicate_keyed_nodes`).
Nodes with a blank key are counted, not deleted.

Before 2026-12-30 ingest put the type and internal labels in the Version
MERGE pattern, and stored blank or whitespace-padded identity text that
FalkorDB's index cannot find, so one identity could have two or more nodes
(see :meth:`sbom_graph_model.persistence.Persistence.merge_duplicate_versions`).
It first normalises every identity (:mod:`sbom_graph_model.identity_text`),
then merges the nodes that are equal.
Run this once after upgrading; it is idempotent, and nothing runs it
automatically::

    FALKORDB_HOST=... FALKORDB_PASSWORD=... FALKORDB_GRAPH_NAME=acme-corp \\
        python -m sbom_graph_model.merge_duplicate_versions --keyed-entities \\
        --dry-run
    FALKORDB_HOST=... FALKORDB_PASSWORD=... FALKORDB_GRAPH_NAME=acme-corp \\
        python -m sbom_graph_model.merge_duplicate_versions --keyed-entities

The connection comes from the same environment variables as the enrichment
workers (``FALKORDB_HOST``, ``FALKORDB_PORT``, ``FALKORDB_GRAPH_NAME``,
``FALKORDB_USERNAME``, ``FALKORDB_PASSWORD``, ``FALKORDB_SSL``,
``FALKORDB_CACERTS``, ``FALKORDB_CLIENT_CERT``, ``FALKORDB_CLIENT_KEY``) and
``FALKORDB_INTERNAL_LABEL``. After merging or normalising it recomputes the
version flags (``Persistence.refresh_all_version_flags``), since the merged
nodes' flags and consumer counts, and the flags keyed by a stripped group, are
stale; ``--skip-flags`` leaves that to the next
enrichment backfill.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys

from .log_redaction import install_redaction
from .persistence import Persistence

logger = logging.getLogger(__name__)


def _persistence_from_env() -> Persistence:
    """Connect with the enrichment workers' environment variables."""
    return Persistence(
        host=os.environ.get("FALKORDB_HOST", "localhost") or "localhost",
        port=int(os.environ.get("FALKORDB_PORT", "6379")),
        graph_name=os.environ.get("FALKORDB_GRAPH_NAME", "acme-corp"),
        password=os.environ.get("FALKORDB_PASSWORD", ""),
        username=os.environ.get("FALKORDB_USERNAME", "") or None,
        ssl=os.environ.get("FALKORDB_SSL", "false").lower() == "true",
        ssl_ca_certs=os.environ.get("FALKORDB_CACERTS") or None,
        ssl_certfile=os.environ.get("FALKORDB_CLIENT_CERT") or None,
        ssl_keyfile=os.environ.get("FALKORDB_CLIENT_KEY") or None,
    )


def main(argv: list[str] | None = None) -> int:
    """Merge the duplicates, print a JSON summary and return the exit code.

    Args:
        argv: Command-line arguments (default: ``sys.argv[1:]``).

    Returns:
        ``0`` on success, ``1`` when the merge failed (logged with its
        traceback; the summary then names no counts).
    """
    parser = argparse.ArgumentParser(
        prog="python -m sbom_graph_model.merge_duplicate_versions",
        description=(
            "Merge duplicate Version nodes made before the L8 fix, and with "
            "--keyed-entities the other keyed nodes."
        ),
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="count the duplicates only"
    )
    parser.add_argument(
        "--keyed-entities",
        action="store_true",
        help="also normalise and merge the other keyed nodes (Defect, "
        "License, SourceRepository, ...)",
    )
    parser.add_argument(
        "--skip-flags",
        action="store_true",
        help="do not recompute the version flags afterwards",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    install_redaction()  # AGENTS.md rule 10: before anything can log a secret.

    persistence = _persistence_from_env()
    try:
        summary: dict[str, object] = dict(
            persistence.merge_duplicate_versions(dry_run=args.dry_run)
        )
        # A merge or a stripped group (review D3) makes the flags stale.
        changed = summary.get("removed") or summary.get("normalised")
        if not args.dry_run and not args.skip_flags and changed:
            summary["flags"] = persistence.refresh_all_version_flags()
        if args.keyed_entities:
            # Decision F2: no flag reads these keys, so no refresh follows.
            summary["keyed"] = persistence.merge_duplicate_keyed_nodes(
                dry_run=args.dry_run
            )
    except Exception:  # pylint: disable=broad-exception-caught
        logger.exception("Merging duplicate Version nodes failed")
        print(json.dumps({"error": "merge failed; see the log"}))
        return 1
    finally:
        persistence.close()
    summary["dry_run"] = args.dry_run
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
