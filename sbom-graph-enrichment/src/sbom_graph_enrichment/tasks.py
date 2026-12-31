"""Celery tasks for the enrichment pipeline.

Tasks run synchronously -- Celery's prefork pool provides concurrency
and each certifier makes at most one HTTP request per invocation, so
async I/O adds complexity without benefit.  A shared :class:`httpx.Client`
is cached per worker process alongside the :class:`Persistence` instance
to enable TCP/TLS connection pooling.
"""

from __future__ import annotations

import json
import logging
import os
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any, LiteralString, cast

import redis
from celery import shared_task
from sbom_graph_model import Defect, Project, Version, VersionDefect
from sbom_graph_model.identity_text import IdentityTypeError, coerce_identity
from sbom_graph_model.result_cap import PAGE_ROWS

from . import freshness_rows
from .bounded_http import ResponseBodyRefused
from .celery_app import BROKER_URL, app
from .certifiers import outbound
from .certifiers.base import Finding, FindingKind
from .certifiers.depsdev import DepsDevCertifier
from .certifiers.eol import EOLCertifier
from .certifiers.license import LicenseCertifier
from .certifiers.ossindex import OSSIndexCertifier
from .certifiers.osv import OSVCertifier
from .certifiers.scorecard import ScorecardCertifier
from .certifiers.source_repo import SourceRepoCertifier
from .certifiers.trust_score import TrustScoreCalculator
from .persistence_helpers import (
    apply_internal_prefix_overlay,
    get_http_client,
    get_persistence,
)
from .upstream import refresh as upstream_refresh

logger = logging.getLogger(__name__)

_CERTIFIERS: dict[str, type] = {
    "osv": OSVCertifier,
    "clearlydefined": LicenseCertifier,
    "scorecard": ScorecardCertifier,
    "ossindex": OSSIndexCertifier,
    "depsdev": DepsDevCertifier,
    "eol": EOLCertifier,
    "source_repo": SourceRepoCertifier,
}


@shared_task(bind=True, max_retries=3, default_retry_delay=60)
def enrich_package(
    self: Any, purl: str, sources: list[str] | None = None
) -> dict[str, Any]:
    """Enrich a single package identified by *purl*.

    Args:
        purl: The package URL to enrich.
        sources: Optional list of certifier names to run.
            Defaults to all registered certifiers.

    Returns:
        Summary dict with counts per finding kind, or
        ``{"skipped_internal": True}`` for an internal package (no purl:
        Celery logs task results).
    """
    # Every certifier sends the purl, or a name derived from it, to a third
    # party, so an internal package (in any spelling; fails closed) runs
    # none. Nothing is recorded for it either: no last_enriched_at and no
    # trust score, which would say it had been checked. Not logged by purl.
    if outbound.refuses_internal(purl):
        logger.info("Enrichment skipped: internal package or rules unavailable")
        return {"skipped_internal": True}

    if sources is None:
        sources = list(_CERTIFIERS.keys())

    http_client = get_http_client()
    persistence = get_persistence()
    all_findings: list[Finding] = []
    refused: list[str] = []
    for source_name in _scorecard_last(sources):
        cls = _CERTIFIERS.get(source_name)
        if cls is None:
            logger.warning("Unknown certifier: %s", source_name)
            continue
        if source_name == "scorecard":
            certifier = cls(
                repo_url=_scorecard_repo_url(persistence, purl, all_findings)
            )
        else:
            certifier = cls()
        try:
            findings = certifier.enrich(purl, client=http_client)
            all_findings.extend(findings)
        except ResponseBodyRefused:
            # Not transient: the same answer would come back on every retry
            # and every cycle. Record this certifier's outcome, keep the
            # others' results, and let the staleness interval decide when
            # to ask again (certifier review residual 2). Internal purls
            # never reach here (refused above).
            logger.warning(
                "Certifier %s: response body refused for %s", source_name, purl
            )
            refused.append(source_name)
        except Exception as exc:
            logger.exception("Certifier %s failed for %s", source_name, purl)
            raise self.retry(exc=exc)

    vuln_count = 0
    license_count = 0
    eol_count = 0
    source_repo_count = 0
    depsdev_count = 0

    for finding in all_findings:
        if finding.kind == FindingKind.VULNERABILITY:
            _persist_vulnerability(persistence, finding)
            vuln_count += 1
        elif finding.kind == FindingKind.LICENSE:
            _persist_license(persistence, finding)
            license_count += 1
        elif finding.kind == FindingKind.EOL:
            _persist_eol(persistence, finding)
            eol_count += 1
        elif finding.kind == FindingKind.SOURCE_REPO:
            _persist_source_repo(persistence, finding)
            source_repo_count += 1
        elif finding.kind == FindingKind.DEPSDEV:
            _persist_depsdev(persistence, finding)
            depsdev_count += 1

    # Stamp the canonical "package was fully enriched" timestamp.  Only
    # written when every certifier in `sources` succeeded -- a transient
    # failure raises self.retry above and never reaches this point, so
    # the freshness filter in `enrich_all_packages` will pick the purl
    # up again on the next beat tick. A certifier whose answer was refused
    # as too large (ResponseBodyRefused) is not a transient failure: it is
    # listed in enrichment_refused (null when none), and the package is
    # stamped, so it is asked again after the normal interval.
    persistence.run_query(
        query=(
            "MATCH (v:Version {package_url: $purl}) "
            "SET v.last_enriched_at = $ts, v.enrichment_refused = $refused"
        ),
        params={
            "purl": purl,
            "ts": datetime.now(UTC).isoformat(),
            "refused": refused or None,
        },
    )

    if _TRUST_SCORE_ENABLED and all_findings:
        compute_trust_score.delay(purl, _serialise_findings(all_findings))

    summary: dict[str, Any] = {
        "purl": purl,
        "vulnerabilities": vuln_count,
        "licenses": license_count,
        "eol": eol_count,
        "source_repo": source_repo_count,
        "depsdev": depsdev_count,
    }
    if refused:
        summary["refused"] = refused
    return summary


def _scorecard_last(sources: list[str]) -> list[str]:
    """Return *sources* with ``scorecard`` moved to the end.

    Scorecard needs the repository URL that ``source_repo`` discovers, so it
    must run after it whatever order the caller listed them in.
    """
    return [s for s in sources if s != "scorecard"] + [
        s for s in sources if s == "scorecard"
    ]


def _scorecard_repo_url(
    persistence: Any, purl: str, findings: list[Finding]
) -> str | None:
    """Return the repository URL to query OpenSSF Scorecard with, or ``None``.

    Only deps.dev-derived URLs are trusted: a ``SOURCE_REPO`` finding from
    this run, else a ``FROM_REPO`` edge persisted by an earlier run. The
    SBOM's own VCS claim (``HAS_SOURCE``) is deliberately not used, because
    any authenticated user can set it (threat model T5) and it would let a
    package borrow another project's Scorecard rating.
    """
    for finding in findings:
        if finding.kind == FindingKind.SOURCE_REPO and finding.data.get("repo_url"):
            return str(finding.data["repo_url"])
    result = persistence.run_query(
        query=(
            "MATCH (:Version {package_url: $purl})-[:FROM_REPO]->"
            "(r:SourceRepository) RETURN r.url AS url LIMIT 1"
        ),
        params={"purl": purl},
    )
    for row in result.result_set:
        if row.get("url"):
            return str(row["url"])
    return None


_DISPATCH_BATCH_SIZE = 500

#: Every distinct purl, one keyset page (``$after`` / ``$limit`` on the purl).
_ALL_PURLS_PAGE_QUERY = (
    "MATCH (v:Version) WHERE v.package_url IS NOT NULL "
    "WITH DISTINCT v.package_url AS purl "
    "WHERE purl > $after "
    "RETURN purl ORDER BY purl LIMIT $limit"
)

#: Purls not enriched since ``$cutoff`` and not queued since
#: ``$queued_cutoff``, one keyset page.
_STALE_PURLS_PAGE_QUERY = (
    "MATCH (v:Version) "
    "WHERE v.package_url IS NOT NULL "
    "AND (v.last_enriched_at IS NULL OR v.last_enriched_at < $cutoff) "
    "AND (v.enrichment_queued_at IS NULL OR v.enrichment_queued_at < $queued_cutoff) "
    "WITH DISTINCT v.package_url AS purl "
    "WHERE purl > $after "
    "RETURN purl ORDER BY purl LIMIT $limit"
)

# Use 90% of the configured interval as the freshness cutoff so a beat tick
# that runs slightly slow does not lag the previous one and accidentally
# re-enqueue work that was just completed.
_ENRICHMENT_INTERVAL_SECONDS = int(os.environ.get("ENRICHMENT_INTERVAL", "3600"))
_FRESHNESS_CUTOFF_SECONDS = max(int(_ENRICHMENT_INTERVAL_SECONDS * 0.9), 1)

# ``last_enriched_at`` only advances when a dispatched task actually
# *completes*.  If the worker pool falls behind (or stalls entirely -- e.g.
# an OOM-restart loop), purls dispatched on one beat tick are still sitting
# in the queue, unprocessed, on the next tick.  The freshness filter alone
# can't see that: it re-queries the same "not yet enriched" purls and
# re-dispatches a full duplicate batch on top of the one still stuck,
# compounding every cycle.  ``enrichment_queued_at`` closes that gap: a
# purl dispatched within the last ``_QUEUED_STALE_SECONDS`` is skipped on
# the next tick even though it hasn't completed yet.  Set generously above
# a single interval so a task that's merely slow (not lost) isn't
# re-dispatched out from under itself; a task whose worker genuinely lost
# the message becomes eligible again once this window elapses.
_QUEUED_STALE_SECONDS = max(int(_ENRICHMENT_INTERVAL_SECONDS * 2), 1)

# Hard backpressure ceiling on the `enrichment` broker queue depth. Even with
# the dispatch-time guard above, a sustained worker outage should stop this
# task from adding more work rather than trusting the guard alone -- this is
# the belt to the guard's suspenders. Checked via a direct LLEN against the
# broker (the same Redis instance FalkorDB and the graph share), not via
# Celery's inspect API, which talks to live workers rather than the broker
# and would report nothing useful when the worker pool is down -- exactly
# the scenario this exists to catch.
_QUEUE_BACKPRESSURE_THRESHOLD = int(
    os.environ.get("ENRICHMENT_QUEUE_BACKPRESSURE_THRESHOLD", "5000")
)


def _enrichment_queue_depth() -> int | None:
    """Return the current length of the ``enrichment`` broker queue.

    Returns ``None`` if the depth can't be determined (broker unreachable,
    etc.) -- callers should treat that as "unknown" and proceed rather than
    blocking dispatch on a diagnostic that itself just failed.

    Connects with the broker's TLS options (:func:`_broker_redis`): without
    them a TLS broker with a private CA refused the connection, the depth
    was always unknown and back-pressure never applied (threat model D18).
    ``_broker_redis`` is defined below; it is looked up at call time.
    """
    try:
        client = _broker_redis()
        try:
            # redis-py's stubs type `llen` to cover both the sync and async
            # client via a shared generic base, so it reports a union
            # including Awaitable[int] even though `redis.Redis` (as
            # opposed to `redis.asyncio.Redis`) always returns plain int.
            return int(client.llen("enrichment"))  # type: ignore[arg-type]
        finally:
            client.close()
    except Exception:  # pylint: disable=broad-exception-caught
        logger.warning("Unable to determine enrichment queue depth", exc_info=True)
        return None


@shared_task
def enrich_all_packages(
    sources: list[str] | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Fan-out enrichment for every package in the graph.

    Only dispatches :func:`enrich_package` tasks for purls whose
    ``last_enriched_at`` is older than ``_FRESHNESS_CUTOFF_SECONDS``
    (or has never been enriched) *and* whose ``enrichment_queued_at``
    (if any) is older than ``_QUEUED_STALE_SECONDS``. In steady state
    this means each beat tick dispatches a small number of tasks
    (newly-ingested packages, or packages whose certifier set changed)
    rather than the entire graph -- without the freshness filter a
    single missed beat tick caused the queue to grow by tens of
    thousands of tasks that could not be drained fast enough, eventually
    OOM-killing FalkorDB; without the queued-at guard, a worker pool that
    stalls entirely (rather than merely falling behind) causes the same
    purls to be re-dispatched on every subsequent tick since none of them
    ever reach ``last_enriched_at``, growing the backlog without bound.

    A queue-depth backpressure check runs before dispatch: if the
    ``enrichment`` broker queue is already past
    ``ENRICHMENT_QUEUE_BACKPRESSURE_THRESHOLD`` (default 5000), this task
    skips dispatching entirely rather than adding to a backlog the worker
    pool has already demonstrably fallen behind on.

    Internal packages are never dispatched (``certifiers.outbound``); the
    result's ``skipped_internal`` counts them. The guard is asked once for
    all eligible purls, one graph query per 1,000. Benchmark (2026-12-30,
    FalkorDB v4.24.1 in Docker on a laptop, 20,000 versions, one in ten
    internal; ``tests/test_dispatch_guard_cost_falkordb.py``, bounds 10 s and
    60 s): steady state, 500 stale purls, 0.04 s (0.20 s with one query per
    purl; 0.02 s with no guard); ``force=True`` over 20,000 purls, 0.55 s
    (6.5 s per purl; 0.17 s with no guard).

    Args:
        sources: Optional list of certifier names to run for each
            dispatched task.  ``None`` (the default) runs every
            registered certifier.
        force: When ``True``, bypass the freshness filter and
            re-enrich every package in the graph.  Intended for
            manual / on-demand use (e.g. after a schema change or
            certifier addition); never set this from the periodic
            beat schedule.
    """
    # Reuse the per-process cached Persistence (one FalkorDB connection per
    # worker) instead of opening a fresh connection pool on every beat tick,
    # which would leak connections/sockets over the worker's lifetime.
    persistence = get_persistence()

    # Keyset-paged by purl (string order) below the result-set cap: one
    # unpaged read lost every purl past FalkorDB's RESULTSET_SIZE, and
    # Persistence.run_query now raises at that size (threat model D4,
    # docs/design/falkordb-query-limits.md). Each page re-reads the
    # eligible versions, so the cost grows with versions x pages: measured
    # 2026-12-30 on v4.24.1, 21,000 versions in 5 pages took 0.09 s.
    if force:
        query = _ALL_PURLS_PAGE_QUERY
        params: dict[str, Any] = {}
    else:
        now = datetime.now(UTC)
        cutoff_iso = (now - timedelta(seconds=_FRESHNESS_CUTOFF_SECONDS)).isoformat()
        queued_cutoff_iso = (now - timedelta(seconds=_QUEUED_STALE_SECONDS)).isoformat()
        query = _STALE_PURLS_PAGE_QUERY
        params = {"cutoff": cutoff_iso, "queued_cutoff": queued_cutoff_iso}

    purls: list[str] = []
    after = ""
    while True:
        page = persistence.run_query(
            query=query, params={**params, "after": after, "limit": PAGE_ROWS}
        ).result_set
        purls.extend(row["purl"] for row in page if row.get("purl"))
        if len(page) < PAGE_ROWS:
            break
        after = page[-1]["purl"]

    if not force and purls:
        queue_depth = _enrichment_queue_depth()
        if queue_depth is not None and queue_depth > _QUEUE_BACKPRESSURE_THRESHOLD:
            logger.warning(
                "Skipping enrichment dispatch: enrichment queue depth %d exceeds "
                "backpressure threshold %d (%d packages were eligible)",
                queue_depth,
                _QUEUE_BACKPRESSURE_THRESHOLD,
                len(purls),
            )
            return {
                "dispatched": 0,
                "force": force,
                "skipped_backpressure": True,
                "queue_depth": queue_depth,
            }

    # No internal purl is dispatched: every certifier would send it to a
    # third party (enrich_package refuses one again). Not stamped queued,
    # so a package that stops matching a rule is dispatched next tick.
    # Counted, never named. The guard reads the graph once per 1,000 purls
    # not already refused by the rules or the internal-key set (one query
    # per purl took 6.5 s for 20,000; see the docstring).
    refused = outbound.refused_internal(purls)
    external = [purl for purl in purls if purl not in refused]
    skipped_internal = len(purls) - len(external)
    purls = external
    if skipped_internal:
        logger.info(
            "Enrichment not dispatched for %d package(s): internal, or the "
            "internal rules could not be read",
            skipped_internal,
        )

    logger.info(
        "Dispatching enrichment for %d packages (force=%s) in batches of %d",
        len(purls),
        force,
        _DISPATCH_BATCH_SIZE,
    )
    now_iso = datetime.now(UTC).isoformat()
    for i in range(0, len(purls), _DISPATCH_BATCH_SIZE):
        batch = purls[i : i + _DISPATCH_BATCH_SIZE]
        if not force:
            persistence.run_query(
                query=(
                    "UNWIND $purls AS purl "
                    "MATCH (v:Version {package_url: purl}) "
                    "SET v.enrichment_queued_at = $ts"
                ),
                params={"purls": batch, "ts": now_iso},
            )
        for purl in batch:
            enrich_package.delay(purl, sources)
        logger.debug("Dispatched batch %d-%d of %d", i, i + len(batch), len(purls))

    summary: dict[str, Any] = {"dispatched": len(purls), "force": force}
    if skipped_internal:
        # Only when there were some, so the common result is unchanged.
        summary["skipped_internal"] = skipped_internal
    return summary


def _persist_vulnerability(persistence: Any, finding: Finding) -> None:
    """Create or update a Defect node from a vulnerability finding."""
    data = finding.data
    defect = Defect()
    defect.id = data.get("id", "")
    defect.severity = data.get("severity")
    defect.source = (finding.source, "")
    defect.cvss_string = data.get("cvss_vector")
    defect.description = data.get("summary")
    defect.aliases = data.get("aliases", [])
    defect.enrichment_source = finding.source
    defect.last_enriched_at = finding.timestamp.isoformat()

    persistence.create_defect(defect=defect)

    purl = finding.package_url
    for row in persistence.get_versions_by_purl(purl):
        version = Version()
        version.version = row.get("name")
        project = Project()
        project.name = row.get("project_name")
        project.group = row.get("project_group")
        project.purl = purl
        version.project = project

        vd = VersionDefect()
        vd.defect = defect
        vd.project_version = version
        persistence.create_version_defect(version_defect=vd)


def _persist_license(persistence: Any, finding: Finding) -> None:
    """Create or update a License node and HAS_LICENSE edge."""
    data = finding.data
    spdx_id = data.get("spdx_id", "")
    name = data.get("name", spdx_id)
    risk_category = data.get("risk_category", "unknown")

    persistence.create_license(
        spdx_id=spdx_id,
        name=name,
        risk_category=risk_category,
    )

    purl = finding.package_url
    persistence.create_version_license(purl=purl, spdx_id=spdx_id)


def _persist_eol(persistence: Any, finding: Finding) -> None:
    """Store EOL data on the Version node."""
    data = finding.data
    purl = finding.package_url
    eol = data.get("eol")
    eol_date = data.get("eol_date")

    persistence.run_query(
        query=(
            "MATCH (v:Version {package_url: $purl}) "
            "SET v.eol = $eol, v.eol_date = $eol_date, "
            "v.eol_product = $product, v.eol_cycle = $cycle, "
            "v.eol_last_enriched = $ts"
        ),
        params={
            "purl": purl,
            "eol": eol is True or (isinstance(eol, str) and eol != "false"),
            "eol_date": eol_date or "",
            "product": data.get("product", ""),
            "cycle": data.get("cycle", ""),
            "ts": finding.timestamp.isoformat(),
        },
    )


def _persist_source_repo(persistence: Any, finding: Finding) -> None:
    """Create or link a SourceRepository node.

    The URL and purl are written and matched in their stored form (review
    L1, decision F2): ``SourceRepository.url`` and ``Version.package_url`` are
    indexed keys, and FalkorDB's index cannot find a padded string. A blank
    URL, or one that is not text, is not written.
    """
    data = finding.data
    try:
        repo_url = coerce_identity(data.get("repo_url"))
        purl = coerce_identity(finding.package_url)
    except IdentityTypeError as exc:
        logger.warning("Skipping source repository finding: %s", exc)
        return
    if not repo_url:
        return
    persistence.run_query(
        query=(
            "MERGE (r:SourceRepository {url: $repo_url}) "
            "ON CREATE SET r.host = $host "
            "WITH r "
            "MATCH (v:Version {package_url: $purl}) "
            "MERGE (v)-[:FROM_REPO]->(r)"
        ),
        params={
            "repo_url": repo_url,
            "host": data.get("repo_host", ""),
            "purl": purl,
        },
    )


def _persist_depsdev(persistence: Any, finding: Finding) -> None:
    """Persist deps.dev metadata on the Version node and optionally a Scorecard node.

    Stores advisory count, publication date, default-version flag, and
    deps.dev license data directly on the Version node.  If OpenSSF
    Scorecard data is present, creates (or merges) a ``Scorecard`` node
    linked to the version.
    """
    data = finding.data
    purl = finding.package_url

    licenses_json = json.dumps(data.get("licenses", []))

    persistence.run_query(
        query=(
            "MATCH (v:Version {package_url: $purl}) "
            "SET v.depsdev_advisory_count = $advisory_count, "
            "    v.depsdev_published_at   = $published_at, "
            "    v.depsdev_is_default     = $is_default, "
            "    v.depsdev_licenses       = $licenses, "
            "    v.depsdev_last_enriched  = $ts"
        ),
        params={
            "purl": purl,
            "advisory_count": data.get("advisory_count", 0),
            "published_at": data.get("published_at") or "",
            "is_default": data.get("is_default", False),
            "licenses": licenses_json,
            "ts": finding.timestamp.isoformat(),
        },
    )

    scorecard_overall = data.get("scorecard_overall")
    if scorecard_overall is not None:
        checks_json = json.dumps(data.get("scorecard_checks", {}))
        persistence.run_query(
            query=(
                "MATCH (v:Version {package_url: $purl}) "
                "MERGE (sc:Scorecard {purl: $purl}) "
                "ON CREATE SET sc.overall_score = $overall, "
                "             sc.checks         = $checks, "
                "             sc.source          = 'depsdev', "
                "             sc.scored_at       = $ts "
                "ON MATCH SET  sc.overall_score = $overall, "
                "             sc.checks         = $checks, "
                "             sc.scored_at       = $ts "
                "MERGE (v)-[:HAS_SCORECARD]->(sc)"
            ),
            params={
                "purl": purl,
                "overall": scorecard_overall,
                "checks": checks_json,
                "ts": finding.timestamp.isoformat(),
            },
        )

    oss_fuzz = data.get("oss_fuzz")
    if oss_fuzz:
        persistence.run_query(
            query=(
                "MATCH (v:Version {package_url: $purl}) SET v.oss_fuzz = $oss_fuzz_json"
            ),
            params={
                "purl": purl,
                "oss_fuzz_json": json.dumps(oss_fuzz),
            },
        )

    project_key = data.get("project_key")
    if project_key:
        persistence.run_query(
            query=(
                "MATCH (v:Version {package_url: $purl}) "
                "SET v.depsdev_project_key = $project_key"
            ),
            params={
                "purl": purl,
                "project_key": project_key,
            },
        )

    logger.debug(
        "Persisted deps.dev metadata for %s (advisory_count=%d, scorecard=%s)",
        purl,
        data.get("advisory_count", 0),
        scorecard_overall,
    )


# ---------------------------------------------------------------------------
# Trust score tasks
# ---------------------------------------------------------------------------

_TRUST_SCORE_ENABLED = os.environ.get("TRUST_SCORE_ENABLED", "true").lower() == "true"


@shared_task(bind=True, max_retries=2, default_retry_delay=120)
def compute_trust_score(  # pylint: disable=unused-argument
    self: Any, purl: str, findings_data: list[dict[str, Any]]
) -> dict[str, Any]:
    """Compute and persist the direct trust score for a single PURL.

    Called after :func:`enrich_package` completes.  Receives serialised
    findings (dicts) and reconstructs them before passing to the calculator.

    Args:
        purl: The package URL being scored.
        findings_data: List of serialised Finding dicts.

    Returns:
        Summary dict with the direct_score and confidence.
    """
    if not _TRUST_SCORE_ENABLED:
        return {"purl": purl, "skipped": True}

    findings = _deserialise_findings(findings_data)
    calculator = TrustScoreCalculator()
    result = calculator.compute(purl, findings)

    persistence = get_persistence()
    persistence.create_trust_score(
        purl=purl,
        direct_score=result.direct_score,
        confidence=result.confidence,
        security_practices_score=result.security_practices_score,
        vulnerability_profile_score=result.vulnerability_profile_score,
        maintenance_health_score=result.maintenance_health_score,
        supply_chain_hygiene_score=result.supply_chain_hygiene_score,
        sources_used=result.sources_used,
        scored_at=datetime.now(UTC).isoformat(),
        scorecard_raw=result.scorecard_raw,
        depsdev_raw=result.depsdev_raw,
    )
    persistence.link_version_to_trust_score(purl)

    logger.info(
        "Trust score computed for %s: direct=%.2f confidence=%.2f",
        purl,
        result.direct_score,
        result.confidence,
    )
    return {
        "purl": purl,
        "direct_score": result.direct_score,
        "confidence": result.confidence,
    }


@shared_task
def propagate_effective_scores() -> dict[str, Any]:
    """Propagate inherited risk through the dependency graph.

    Performs a depth-bounded bottom-up propagation (see ``_propagate``) to compute
    ``effective_score``, ``inherited_score``, and ``min_path_score`` for
    every package that has a TrustScore node.

    Configurable via environment variables:
    - ``TRUST_SCORE_ALPHA``: blend weight for own vs inherited (default 0.4).
    - ``TRUST_SCORE_DECAY``: depth attenuation factor (default 0.8).
    - ``TRUST_SCORE_MAX_DEPTH``: maximum traversal depth (default 20).
    """
    if not _TRUST_SCORE_ENABLED:
        return {"skipped": True}

    alpha = float(os.environ.get("TRUST_SCORE_ALPHA", "0.4"))
    decay = float(os.environ.get("TRUST_SCORE_DECAY", "0.8"))
    max_depth = int(os.environ.get("TRUST_SCORE_MAX_DEPTH", "20"))

    # Reuse the per-process cached Persistence (see enrich_all_packages) rather
    # than opening a new FalkorDB connection pool on each scheduled run.
    persistence = get_persistence()

    scores_rows = persistence.get_all_trust_scores()
    direct_scores: dict[str, float] = {}
    for row in scores_rows:
        p = row.get("purl")
        ds = row.get("direct_score")
        if p and ds is not None:
            direct_scores[p] = float(ds)

    edges = persistence.get_dependency_graph_for_propagation()
    children: dict[str, list[str]] = defaultdict(list)
    for edge in edges:
        parent = edge.get("parent_purl")
        child = edge.get("child_purl")
        if parent and child:
            children[parent].append(child)

    effective, inherited, min_path, dep_counts = _propagate(
        direct_scores,
        children,
        alpha,
        decay,
        max_depth,
    )

    alert_threshold = float(os.environ.get("TRUST_SCORE_ALERT_THRESHOLD", "4.0"))

    updated = 0
    alerts: list[dict[str, Any]] = []
    for purl in effective:
        eff_score = effective[purl]
        path_score = min_path.get(purl, direct_scores.get(purl, 5.0))
        persistence.update_trust_score_propagation(
            purl=purl,
            effective_score=eff_score,
            inherited_score=inherited.get(purl, 0.0),
            min_path_score=path_score,
            dep_count=dep_counts.get(purl, 0),
        )
        updated += 1

        # The effective score averages the dependencies, so one very weak
        # dependency among healthy ones is diluted (99 healthy plus one at 0
        # gives 8.95). Alert on the weakest path too, as trust-check gates on
        # it (maintainer decision, 2026-12-30).
        if eff_score < alert_threshold or path_score < alert_threshold:
            alerts.append(
                {
                    "purl": purl,
                    "effective_score": eff_score,
                    "min_path_score": path_score,
                    "direct_score": direct_scores.get(purl, 5.0),
                    "dep_count": dep_counts.get(purl, 0),
                }
            )

    weakest_path_only = sum(
        1 for a in alerts if a["effective_score"] >= alert_threshold
    )
    if alerts:
        alerts.sort(
            key=lambda a: (min(a["effective_score"], a["min_path_score"]), a["purl"])
        )
        top_alerts = alerts[:20]
        logger.warning(
            "Trust score alert: %d packages below threshold %.1f (%d only on the"
            " weakest dependency path). Top concerns: %s",
            len(alerts),
            alert_threshold,
            weakest_path_only,
            ", ".join(
                f"{a['purl']} (effective {a['effective_score']:.1f},"
                f" weakest path {a['min_path_score']:.1f})"
                for a in top_alerts
            ),
        )

    logger.info("Propagated effective scores for %d packages", updated)
    return {
        "updated": updated,
        "alerts": len(alerts),
        "alerts_weakest_path": weakest_path_only,
    }


def _propagate(
    direct_scores: dict[str, float],
    children: dict[str, list[str]],
    alpha: float,
    decay: float,
    max_depth: int,
) -> tuple[dict[str, float], dict[str, float], dict[str, float], dict[str, int]]:
    """Bottom-up propagation of inherited risk, bounded by ``max_depth``.

    For each node ``v`` with scored dependencies ``c``::

        upstream(c)  = direct(c) + decay * (effective(c) - direct(c))
        inherited(v) = mean(upstream(c) for c in deps(v))
        effective(v) = alpha * direct(v) + (1 - alpha) * inherited(v)

    Depth attenuation is applied to what each dependency passes *up*: its
    own direct score counts in full, while the part of its effective score
    it inherited from deeper levels is scaled by ``decay``. Applied
    recursively, a dependency at depth ``k`` therefore carries relative
    weight ``decay ** (k - 1)``. ``decay = 1`` disables attenuation;
    ``decay = 0`` considers only direct dependencies' own scores.

    Note: attenuation cannot be expressed as a per-dependency weight in the
    mean, because every dependency of ``v`` is at depth 1 relative to ``v``
    and a uniform weight cancels out of a normalised mean.

    **Depth bound.** The values are computed in rounds. Before round 1
    every node holds only its own direct score (depth 0). Round ``d``
    recomputes each node from its dependencies' round ``d - 1`` values, so
    after round ``d`` a node reflects dependencies down to depth ``d`` and
    nothing deeper. Running exactly ``max_depth`` rounds gives the bound
    ``TRUST_SCORE_MAX_DEPTH`` promises, for ``effective``, ``inherited``,
    ``min_path`` and ``dep_count`` alike.

    **dep_count** is the number of *distinct* scored packages reachable
    within ``max_depth`` levels, excluding the package itself (a cycle back
    to it does not count). Summing children's counts would count paths, not
    packages: a diamond counts its bottom twice, and on a dense graph the
    path count grows exponentially and can overflow FalkorDB's 64-bit
    integers. Each node instead carries its reachable set as a bitset
    (a Python ``int``, bit ``i`` = package ``i``); a round ORs the children's
    sets, which runs in C and costs about one machine word per 64 packages.

    Rounds use only the previous round's values (Jacobi, not Gauss-Seidel)
    so the result does not depend on iteration order. This also makes
    cycles deterministic: a cycle is unrolled to ``max_depth`` levels
    instead of being cut at an arbitrary node.

    Cost: a round revisits only the parents of nodes that changed in the
    previous round. In an acyclic graph a node stops changing once ``d``
    exceeds its height, so total work is roughly
    ``sum(min(height(v), max_depth) * outdeg(v))``, and the loop ends early
    once nothing changes. Reachable sets only grow from round to round, so
    after round 1 a node merges in only the children whose set grew. Values
    are kept at full precision between rounds and rounded to two decimals
    only on output. Measured with ``benchmarks/bench_propagate.py`` at 80k
    packages: ~8 s and ~420 MiB peak on a realistic graph; ~45 s and
    ~820 MiB on a dense, deep worst case. The bitsets dominate memory.

    Raises:
        ValueError: If ``alpha`` or ``decay`` is outside ``[0, 1]``, or
            ``max_depth`` is less than 1.

    Returns four dicts keyed by purl:
    - effective_score
    - inherited_score
    - min_path_score
    - dep_count
    """
    if not 0.0 <= alpha <= 1.0:
        raise ValueError("TRUST_SCORE_ALPHA must be between 0 and 1")
    if not 0.0 <= decay <= 1.0:
        raise ValueError("TRUST_SCORE_DECAY must be between 0 and 1")
    if max_depth < 1:
        raise ValueError("TRUST_SCORE_MAX_DEPTH must be at least 1")

    # Only dependencies that have a TrustScore take part; unscored ones are
    # ignored exactly as before, so a node with none of them is a leaf.
    scored_deps: dict[str, list[str]] = {
        purl: [d for d in children.get(purl, []) if d in direct_scores]
        for purl in direct_scores
    }
    parents: dict[str, list[str]] = defaultdict(list)
    for purl, deps in scored_deps.items():
        for dep in deps:
            parents[dep].append(purl)

    # Depth 0: every node knows only itself and reaches nothing.
    effective: dict[str, float] = dict(direct_scores)
    inherited: dict[str, float] = dict.fromkeys(direct_scores, 0.0)
    min_path: dict[str, float] = dict(direct_scores)

    # Bit positions, not the bits themselves: ``1 << i`` is ``i`` bits wide,
    # so a table of 80k prebuilt bits alone would hold ~400 MB.
    index = {purl: i for i, purl in enumerate(_postorder(scored_deps))}
    reach: dict[str, int] = dict.fromkeys(direct_scores, 0)
    reach_changed: set[str] = set()

    pending = {purl for purl, deps in scored_deps.items() if deps}
    for round_no in range(max_depth):
        if not pending:
            break
        updates: dict[str, tuple[float, float, float, int]] = {}
        first_round = round_no == 0
        for purl in pending:
            deps = scored_deps[purl]
            upstream_sum = 0.0
            local_min = direct_scores[purl]
            # Reachable sets only grow from round to round, so after the
            # first round only children whose set grew need merging in.
            reachable = reach[purl]
            for dep in deps:
                dep_direct = direct_scores[dep]
                # Attenuate only the dependency's transitive influence.
                upstream_sum += dep_direct + decay * (effective[dep] - dep_direct)
                local_min = min(local_min, min_path[dep])
                if first_round:
                    reachable |= 1 << index[dep]
                elif dep in reach_changed:
                    reachable |= reach[dep]
            inh = upstream_sum / len(deps)
            eff = alpha * direct_scores[purl] + (1 - alpha) * inh
            if reachable >> index[purl] & 1:  # a cycle led back to purl
                reachable ^= 1 << index[purl]
            updates[purl] = (eff, inh, local_min, reachable)

        changed: set[str] = set()
        reach_changed = set()
        for purl, (eff, inh, low, reachable) in updates.items():
            if reachable != reach[purl]:
                reach_changed.add(purl)
                changed.add(purl)
            elif (eff, low) != (effective[purl], min_path[purl]):
                changed.add(purl)
            effective[purl] = eff
            inherited[purl] = inh
            min_path[purl] = low
            reach[purl] = reachable
        pending = {parent for purl in changed for parent in parents[purl]}

    dep_counts = {purl: r.bit_count() for purl, r in reach.items()}
    return (
        {p: round(v, 2) for p, v in effective.items()},
        {p: round(v, 2) for p, v in inherited.items()},
        {p: round(v, 2) for p, v in min_path.items()},
        dep_counts,
    )


def _postorder(graph: dict[str, list[str]]) -> list[str]:
    """Return every node of ``graph`` in depth-first postorder.

    Each node comes after all nodes reachable from it (except along a
    cycle), so numbering nodes in this order gives every node's descendants
    lower numbers than the node itself. ``_propagate`` uses that to keep its
    reachable-set bitsets narrow: a Python ``int`` is only as wide as its
    highest set bit. Roots and children are visited in sorted order so the
    numbering, and therefore the result, is reproducible. Iterative, so deep
    dependency chains cannot hit the recursion limit.
    """
    order: list[str] = []
    seen: set[str] = set()
    for root in sorted(graph):
        if root in seen:
            continue
        seen.add(root)
        stack = [(root, iter(sorted(graph[root])))]
        while stack:
            node, it = stack[-1]
            for child in it:
                if child not in seen:
                    seen.add(child)
                    stack.append((child, iter(sorted(graph[child]))))
                    break
            else:
                stack.pop()
                order.append(node)
    return order


def _deserialise_findings(data_list: list[dict[str, Any]]) -> list[Finding]:
    """Reconstruct Finding objects from serialised dicts."""
    findings: list[Finding] = []
    for item in data_list:
        try:
            kind = FindingKind(item["kind"])
        except KeyError, ValueError:
            continue
        findings.append(
            Finding(
                kind=kind,
                source=item.get("source", ""),
                package_url=item.get("package_url", ""),
                data=item.get("data", {}),
            )
        )
    return findings


def _serialise_findings(findings: list[Finding]) -> list[dict[str, Any]]:
    """Serialise Finding objects to JSON-safe dicts for task dispatch."""
    return [
        {
            "kind": f.kind.value,
            "source": f.source,
            "package_url": f.package_url,
            "data": f.data,
        }
        for f in findings
    ]


@shared_task
def refresh_internal_centrality() -> dict[str, Any]:
    """Recompute and store ``inDegree`` / ``outDegree`` on internal Version nodes.

    Aligns with the internal-centrality report: only nodes carrying the
    configured internal secondary label (``FALKORDB_INTERNAL_LABEL``, default
    ``INTERNAL``) are updated. Scheduled by Celery beat (see ``celery_app``).
    """
    internal_label = os.environ.get("FALKORDB_INTERNAL_LABEL", "INTERNAL") or "INTERNAL"
    persistence = get_persistence()
    persistence.refresh_internal_degree_centrality(internal_label=internal_label)
    logger.info(
        "Refreshed internal degree centrality for label %s",
        internal_label,
    )
    return {"internal_label": internal_label, "status": "ok"}


@shared_task
def refresh_version_flags() -> dict[str, Any]:
    """Backfill / reconcile ``is_latest`` and ``is_latest_minor`` on every Version.

    Ingest refreshes the flags for the projects in each SBOM; this task
    recomputes them for the whole graph and records completion on the
    ``GraphMeta`` marker that the API reports as ``version_flags_complete``.
    Run it once after upgrading (``celery call
    sbom_graph_enrichment.tasks.refresh_version_flags``); beat also runs it
    daily (see ``celery_app``). Design: ``docs/design/version-scope-filtering.md``.
    """
    persistence = get_persistence()
    result = persistence.refresh_all_version_flags()
    logger.info(
        "Refreshed version flags: projects=%d versions=%d",
        result["projects"],
        result["versions"],
    )
    return {"status": "ok", **result}


def _broker_redis() -> redis.Redis:
    """A Redis client on the broker database, with the broker's TLS options.

    Used by the upstream lock and by ``_enrichment_queue_depth``: the
    configured CA and client certificate are passed, with
    ``CERT_REQUIRED`` and redis-py's hostname check, so it also works
    against a FalkorDB whose certificate comes from a private CA (D18).
    """
    ssl_opts = app.conf.broker_use_ssl or {}
    return redis.Redis.from_url(BROKER_URL, **ssl_opts)


@shared_task(
    soft_time_limit=upstream_refresh.SOFT_TIME_LIMIT,
    time_limit=upstream_refresh.TIME_LIMIT,
)
def refresh_upstream_latest() -> dict[str, Any]:
    """Refresh each external dependency's upstream latest release (deps.dev).

    Design: ``docs/design/dependency-freshness-upstream.md`` §4.3; the run is
    :func:`sbom_graph_enrichment.upstream.refresh.run_locked`. Runs on the
    enrichment worker only (it is not in the ingest worker's allow-list),
    scheduled by beat every ``UPSTREAM_LATEST_INTERVAL`` seconds. It takes no
    arguments, so a forged queue message can only start a run that the lock,
    the TTL and the budgets already bound (threat model D3, D12); the enable
    rule is checked inside the run. The soft and hard time limits (270 s,
    290 s) are below the lock's 300 s expiry.

    The upstream data is informational only (threat model T8): this task
    never creates a Finding and never schedules ``compute_trust_score``.
    """
    persistence = get_persistence()

    def run_query(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        # Query texts are the constants of upstream.refresh (AGENTS.md rule 9).
        return persistence.run_query(cast(LiteralString, query), params).result_set

    # The internal rules must include the admin overlay, or a package internal
    # only by the overlay would be sent to deps.dev (L7); if the overlay cannot
    # be read, the run sends nothing external (fail closed).
    rules_complete = apply_internal_prefix_overlay(persistence)

    def is_internal(group: str, name: str, purl: str | None) -> bool:
        project = Project()
        project.group, project.name, project.purl = group or None, name or None, purl
        return persistence.is_internal(project)

    client = _broker_redis()
    try:
        return upstream_refresh.run_locked(
            run_query,
            get_http_client(),
            client,
            external_allowed=rules_complete,
            is_internal=is_internal,
        )
    finally:
        client.close()


@shared_task(
    soft_time_limit=freshness_rows.SOFT_TIME_LIMIT,
    time_limit=freshness_rows.TIME_LIMIT,
)
def refresh_freshness_rows() -> dict[str, Any]:
    """Rebuild the precomputed rows of the dependency-freshness report.

    Design: ``docs/design/dependency-freshness-upstream.md`` §15; the run is
    :func:`sbom_graph_enrichment.freshness_rows.run_locked`. Runs on the
    enrichment worker only (not in the ingest worker's allow-list), scheduled
    by beat every ``FRESHNESS_ROWS_INTERVAL`` seconds. No arguments and no
    outbound calls; a lock in the broker database keeps runs apart, and the
    soft and hard time limits (840 s, 870 s) are below its 900 s expiry.

    The rows copy data already on the graph and are informational only
    (threat model T8): this task never creates a Finding and never schedules
    ``compute_trust_score``.
    """
    persistence = get_persistence()

    def run_query(query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        # Query texts are the constants of sbom_graph_model.freshness_rows
        # (AGENTS.md rule 9).
        return persistence.run_query(cast(LiteralString, query), params).result_set

    client = _broker_redis()
    try:
        return freshness_rows.run_locked(run_query, client)
    finally:
        client.close()
