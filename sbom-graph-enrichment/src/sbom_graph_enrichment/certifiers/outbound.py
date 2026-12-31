"""The one internal-package check every outbound certifier makes.

Every certifier in ``tasks._CERTIFIERS`` sends something derived from the
purl to a third party (OSV, ClearlyDefined, OSS Index, OpenSSF Scorecard,
deps.dev, endoflife.date). An internal package's name must never reach any
of them, however its SBOM spells it. :func:`refuses_internal` asks the
worker's :class:`~sbom_graph_enrichment.upstream.internal_guard.InternalGuard`
(prefix rules and the admin overlay in every canonical spelling, the purl's
own nodes, the internal ``upstream_key`` set; fails closed).

It is checked at three places, so one missed call site does not leak a name:
``tasks.enrich_all_packages`` dispatches no internal purl,
``tasks.enrich_package`` runs no certifier for one, and each certifier's
``enrich`` (and OSS Index's ``enrich_batch``) refuses one itself, before it
logs or parses the purl.

The guard instance is the deps.dev certifier's per-process one
(:func:`~sbom_graph_enrichment.certifiers.depsdev.get_internal_guard`),
looked up at call time, so there is one guard and one cache per process.
"""

from __future__ import annotations

from . import depsdev


def refuses_internal(purl: str) -> bool:
    """Whether no request may be made for ``purl`` (internal, or unknown).

    Args:
        purl: The package URL a certifier is about to look up.

    Returns:
        ``True`` when the purl names an internal package in any spelling, or
        when the internal rules could not be loaded (fail closed). Never logs
        the purl: it may be the internal name.
    """
    return depsdev.get_internal_guard().refuses(purl)


def refused_internal(purls: list[str]) -> set[str]:
    """The purls among ``purls`` for which no request may be made.

    :func:`refuses_internal` for many purls, with one graph query per batch
    (``InternalGuard.refused``); for dispatch.
    """
    return depsdev.get_internal_guard().refused(purls)
