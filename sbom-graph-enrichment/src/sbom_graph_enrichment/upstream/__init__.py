"""Dependency freshness against the upstream latest release.

Design: ``docs/design/dependency-freshness-upstream.md``. Modules:

* :mod:`.versions` -- per-ecosystem normalisation, pre-release rule and order;
* :mod:`.fields` -- the stored ``upstream_*`` fields of §4.4;
* :mod:`.client` -- the bounded, validating deps.dev GetPackage client;
* :mod:`.refresh` -- the ``refresh_upstream_latest`` run (lock, budgets,
  selection, writes).

The data is informational only (threat model T8): nothing here creates a
certifier result or feeds the trust score or a policy gate.
"""
