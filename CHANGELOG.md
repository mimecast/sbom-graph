# Changelog

All notable changes to sbom-graph are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). One version
covers every sub-project and the Helm chart (`scripts/bump-version.sh`).

## [2.0.0] - Unreleased

This is a major release: several changes break existing deployments or CI
pipelines. Read **Changed (breaking)** and the upgrade steps in
[`GETTING_STARTED.md`](GETTING_STARTED.md#upgrading) before you upgrade.

### Upgrade steps

1. Run `python -m sbom_graph_model.merge_duplicate_versions --dry-run` and then
   without `--dry-run`, once per graph. It normalises stored identity text and
   merges the duplicate package versions that blank or padded identity fields
   created. Add `--keyed-entities` to repair defects, licences, contacts,
   source repositories, trust scores, SBOM records, policy annotations and
   VEX statements the same way. Package versions wrongly merged by earlier
   releases are not split back: re-ingest the affected SBOMs to create the
   correct, separate nodes. `python -m sbom_graph_model.report_mismerges`
   (read-only) lists the suspected mis-merges and the SBOM records not yet
   re-ingested.
2. With `falkordb.tls.enabled`, make sure the FalkorDB certificate names the
   host the services connect to (see **Changed (breaking)**).
3. Expect every user to sign in again, and re-create every LDAP API token.
4. Review CI pipelines that call `trust-check` (see **Changed (breaking)**).

### Changed (breaking)

- **FalkorDB TLS checks the host name** (CWE-297). The client library turned
  the check off by default; the API, the workers and the init-data job now
  require the certificate to name the host. Connecting to an IPv4 address
  needs mutual TLS.
- **Sessions and tokens can be revoked** (threat model S7). Every user signs in
  again after the upgrade, and every LDAP API token ends and must be
  re-created. Disabling a user ends their tokens permanently. Logout is POST
  only, and there is no refresh cookie.
- **Token scopes** are enforced.
- **`trust-check` checks the weakest dependency path.** A package fails when
  any dependency path scores below `min_path_score` (default 4.0;
  `?min_path_score=0` turns it off), however healthy its average is.
- **`trust-check` reports internal packages as internal.** The response has
  `"internal": true`, any stored score is ignored, and the package fails
  unless `?allow_internal=true`. If the internal-package rules cannot be
  read, the package fails whatever `allow_internal` says.
- **Internal packages are never sent to an external enrichment service**, so
  they get no external enrichment data or trust score.
- **Dependency freshness** compares against the latest upstream release from
  deps.dev for direct dependencies, and this is now the default view (report
  contract v2).
- **Identity text is normalised.** Leading and trailing ASCII whitespace is
  stripped from a package's group, name, version and purl at ingest and at
  the API, and a component with a blank name is not stored. The keys of
  defects, licences, contacts, source repositories, trust scores, SBOM
  records, policy annotations and VEX statements are normalised the same
  way, and a blank key is not stored. See upgrade step 1.
- **A missing identity field matches only a missing field.** A component
  with no group or no purl is no longer merged into a same-named package
  version that has one, so `left-pad@1.3.0` without a group stays separate
  from the `acme` group's `left-pad@1.3.0`. Dependency and defect links match
  a package version on its whole identity and on its exact purl, not a purl
  prefix. An SBOM record is linked to each package version on its whole
  identity too. Ingest takes about 5–10% longer on an empty graph.
- **Identity values must be text.** A number in an SBOM's name, group,
  version or purl is stored as its text, so `1` and `"1"` are the same
  version. A component whose identity is any other type (a list, an object,
  a boolean) is skipped with a warning, and a root component of that kind
  fails the upload.
- **Chart and configuration defaults:**
  - `initData.enabled` is now `false`;
  - the API's default graph name is `acme-corp`;
  - a malformed `ENRICHMENT_SOURCES` stops start-up;
  - `MAX_LIMIT` is 5000.
- **API behaviour:**
  - a URL parameter that contains whitespace after its ends are trimmed (for
    example a non-breaking space) is refused with 400;
  - policy `expires_at` is validated;
  - ingest jobs no longer report a `STARTED` state;
  - a failed page of a graph walk returns 500;
  - the VEX badge shows the latest release.
- **The FalkorDB ACL upgrade** needs a short outage.

### Added

- Dependency freshness against deps.dev, with a precomputed view refreshed by
  the workers. On a 100,000-package graph a report page now takes about
  25 ms (it took about 450 ms) and the summary about 6 ms (about 1.1 s).
- A "latest release only" option (`version_scope`) for the source packages
  report, and new modes for the centrality report.
- The `trust-check` parameters `min_path_score` and `allow_internal`.
- Trust-score alerts fire on the weakest dependency path as well as on the
  effective score. The task result reports `alerts_weakest_path`.
- `merge_duplicate_versions` also normalises stored identity text and reports
  how many values it changed, and `--keyed-entities` repairs the other keyed
  nodes. On a 100,000-node graph a repair takes about 6 s.
- `python -m sbom_graph_model.report_mismerges`, a read-only report of the
  package versions that earlier releases may have merged wrongly (a version
  with no group, purl or version number merged into one that had it), with
  the evidence for each, and of the SBOM records ingested before 2.0.0 that
  have not been re-ingested. On a 100,000-node graph it takes about 5 s.
- TLS with cert-manager in the Helm chart, and an egress NetworkPolicy for
  the enrichment workers.
- Redaction of secrets in every log record of every service.
- A 32 MiB cap on every response body from an external enrichment service.

### Fixed

- Trust propagation: the decay weight had no effect on scores. A common
  positive weight was normalised out, so changing decay (e.g. 0.2 → 0.8)
  left every score unchanged. Decay now scales the trust each dependency
  inherits from further down before the mean is taken, so trust from k levels
  below reaches the parent with weight decay^(k−1).
  ([#16](https://github.com/mimecast/sbom-graph/pull/16))

  Thanks to @prathwiknaik08, whose sensitivity study
  (https://github.com/prathwiknaik08/sbom-trust-propagation) surfaced this.
- Blank or padded identity fields in an SBOM created a duplicate package
  version on every re-ingest and dropped its dependency edges, because
  FalkorDB's index trims whitespace when it stores a value but not when it
  looks one up.
- Package versions with no group never had their scan IDs recorded.
- API routes validated a purl from the path but then looked up the raw value,
  so a padded purl found nothing.
- Dependency-freshness exports could stop early without saying so, and
  library grouping depended on the case of the purl type.
- Version flags failed when a project's versions mixed numbers and strings.
- Trust-score alerts and `trust-check` could hide one very weak dependency
  among healthy ones, because the effective score is an average.
- A component with no group or purl was merged into another group's
  package version of the same name, and its scan IDs and edges were added
  there.
- `merge_duplicate_versions` never merges package versions across groups,
  and skips and counts (`invalid`) a stored identity that is not text
  instead of failing on every run.
- An SBOM record was linked to every package version with the same purl,
  including other groups' packages.
- A component without a version lost its licence, source-repository and
  SBOM-record links, and a package version without a scan ID could not be
  stored.
- Source-repository URLs from deps.dev were stored without trimming, so a
  padded URL created a new node on every enrichment run.
- `find_version_by_purl` could return a different package version on each
  call when several share a purl.

### Removed

- `POST /api/v1/enrich/vulnerabilities` (it now returns 404). Enrichment runs
  on the workers' schedule.

### Security

- Internal package names no longer reach any external service, in any
  spelling of their purl.
- Contact email addresses are no longer written to the logs.
- Policy expiry, a cross-site scripting issue, graph-name validation and the
  init-data wipe guard are fixed. The admin prefix-overlay view no longer
  discloses data.
- FalkorDB is upgraded to v4.24.1.
- The threat model is rewritten (v3.2) and covers the FalkorDB graph schema.
