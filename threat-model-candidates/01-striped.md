# 01 — STRIPED (STR·)

| Prompt | Element | Outcome | ID | Title | Category | Severity | Note |
|---|---|---|---|---|---|---|---|
| STR·S1 | `/webhook` on the listener | finding | S3 | Webhook authenticity rests on HMAC-SHA1 over one static shared secret | STRIPED-S | Low | mitigated; v1 S1 |
| STR·S1 | `@auth_required` in `routes/auth.py:236` | no exposure | — | — | — | — | identity from a verified JWT or server-signed session, never a caller header |
| STR·S2 | Flask-JWT-Extended config in `app.py:90-99` | no exposure | — | — | — | — | signature, algorithm and expiry verified by the library; HS256 key auto-generated per install |
| STR·S3 | API tokens from `/auth/tokens/create` | finding | S1 | Revoked or deleted API tokens stay valid because JWT checks never consult the token store, and tokens may be minted with no expiry | STRIPED-S | High | mitigated 2026-12-30 |
| STR·S3 | Session cookie and refresh JWT checks in `routes/auth.py:334-363, 555-581` | finding | S7 | Logout, disabling or deleting a user does not end their browser session or refresh token | STRIPED-S | Medium | found in reconciliation with the API component model |
| STR·S4 | FalkorDB client identity in `tls-secret.yaml` and `falkordb-secret.yaml` | finding | S2 | Every component authenticates to FalkorDB with the same password and the same `sbom-graph-client` certificate | STRIPED-S | Medium | |
| STR·S4 | FalkorDB server key mounted in the API pod (`sbom-graph-api-deployment.yaml`) | finding | S6 | The internet-facing API pod held FalkorDB's server private key | STRIPED-S | Low | mitigated 2026-12-29 |
| STR·S4 | FalkorDB TLS clients (`Persistence`, `FalkorDBService`, `populate_acme_corp.py`) | finding | S8 | FalkorDB clients did not check the server's host name over TLS | STRIPED-S | Medium | mitigated 2026-12-30; found while verifying the model fixes |
| STR·S5 | `GET /ingest/jobs/<job_id>` | finding | S5 | Any authenticated user can read any ingest job's status and summary by its UUID | STRIPED-S | Low | |
| STR·S6 | `/auth/login` throttle at `routes/auth.py:64` | finding | S4 | Login throttle is per IP, kept in memory per Gunicorn worker, and keyed on X-Forwarded-For | STRIPED-S | Medium | |
| STR·S7 | LDAP bind in `services/ldap_service.py` | no exposure | — | — | — | — | no OAuth/OIDC/SAML federation; LDAP transport covered by T2 |
| STR·S8 | Policy annotations and VEX statements | no exposure | — | — | — | — | the system never acts on behalf of a user towards a third party |
| STR·T1 | Traefik `ServersTransport` in `serverstransport.yaml` | finding | T1 | Traefik ServersTransport disabled certificate verification on the ingress-to-API hop | STRIPED-T | Medium | mitigated 2026-12-29 |
| STR·T1 | LDAP settings in `values.yaml` `sbomGraphApi.auth.ldap` | finding | T2 | LDAP defaults to plaintext port 389 with `useSsl: false`, exposing user passwords at bind | STRIPED-T | Medium | conditional on LDAP enabled |
| STR·T1 | FalkorDB hop from API, workers, listener and init job | finding | T3 | FalkorDB hop uses TLS with mandatory client certificates for every chart-deployed client | STRIPED-T | Low | mitigated; v1 S3, S6, S8 |
| STR·T1 | Listener to Sonatype fetch (`SonaTypeClient`) | finding | T12 | An empty SONATYPE_CACERTS turned off TLS verification on the listener's credentialed Sonatype fetch | STRIPED-T | Low | mitigated 2026-12-30; from the listener component model |
| STR·T1 | Ingress to listener hop (`gunicorn.conf.py:32-34`) | finding | T14 | The ingress-to-listener hop is plain HTTP | STRIPED-T | Info | from the listener component model |
| STR·T2 | Cypher in `sbom-graph-model/persistence.py` and `falkordb_service.py` | no exposure | — | — | — | — | parameterised queries, label allowlist and safe-identifier regex |
| STR·T3 | JSON Schema envelopes in `schemas/inbound.py` | no exposure | — | — | — | — | Draft-07 with `additionalProperties: false`, enforced server-side |
| STR·T3 | API identity inputs: path arguments, JSON bodies, admin form | finding | T32 | The API validated a purl and then queried with the raw, padded value | STRIPED-T | Low | decision F3; mitigated 2026-12-31 |
| STR·T3 | `validate_url` in `utils/validation.py` | finding | T33 | URL validation accepted inner whitespace and non-breaking spaces | STRIPED-T | Low | mitigated 2026-12-31 |
| STR·T4 | `POST /ingest/cyclonedx`, `/ingest/spdx`, `/ingest/sbom` | finding | T4 | Any authenticated user can ingest structurally valid but false dependency data | STRIPED-T | Medium | v1 S11, S24 |
| STR·T4 | Version flags in `version_flags.py` over every node of a project key | finding | T18 | An SBOM can claim a higher release of another team's project, which becomes latest and hides the real one | STRIPED-T | High | lead L6b; design `docs/design/ingest-authorisation.md` |
| STR·T4 | `DEPENDENCY_VERSION` edges written from any SBOM's component list | finding | T19 | An SBOM can add edges out of a library it does not own, changing that library's trust gate for every consumer | STRIPED-T | High | lead L5; design |
| STR·T4 | `Defect` nodes merged by ID from SBOM `vulnerabilities` | finding | T20 | One SBOM's severity and CVSS for a CVE overwrite the shared Defect node for every application | STRIPED-T | High | lead L3; design |
| STR·T4 | `PolicyAnnotation.expires_at` in `check_policy` and the violation readers | finding | T23 | Expired policy annotations kept blocking the gate and counting as violations | STRIPED-T | Medium | lead L2; mitigated 2026-12-30 |
| STR·T4 | `License.risk_category` in `create_license` | finding | T24 | Re-ingesting an SBOM reset a licence's risk classification to unknown | STRIPED-T | Medium | lead L4; mitigated 2026-12-30 |
| STR·T4 | Internal label and admin prefix overlay at ingest | finding | T25 | Ingest ignored the configured internal label and the admin overlay, so internal projects were stored as external | STRIPED-T | Medium | lead L7; mitigated 2026-12-30 |
| STR·T4 | Version identity text on indexed FalkorDB properties (`identity_text.py`, `create_project_version`) | finding | T28 | Blank or padded identity text made a new Version node on every re-ingest and dropped its dependency edges | STRIPED-T | High | FalkorDB v4.24.1 index trims on store, not on lookup; fixed for new data 2026-12-31 |
| STR·T4 | Version writes and links with a missing group or purl | finding | T29 | A component with no group or purl merged into another group's package version of the same name | STRIPED-T | High | decision F1; residual needs a named maintainer's risk acceptance |
| STR·T4 | Other indexed keys (Defect, License, PointOfContact, SourceRepository, TrustScore, SBOMRecord, PolicyAnnotation, VexStatement) | finding | T30 | Padded or blank keys of defects, licences, contacts and other keyed nodes made duplicates and false matches | STRIPED-T | Medium | decision F2 |
| STR·T4 | SBOM-record link at ingest (`_link_versions_to_sbom_record`) | finding | T31 | An SBOM record was linked to every package version with the same purl, including other groups' | STRIPED-T | Medium | review M1; mitigated 2026-12-31 |
| STR·T4 | Version-less components and missing scan IDs | finding | T34 | A component without a version lost its licence, source and record links, and a missing scan ID failed the write | STRIPED-T | Low | review L2; mitigated 2026-12-31 |
| STR·T4 | deps.dev source-repository URLs in enrichment (`_persist_source_repo`) | finding | T35 | Enrichment stored deps.dev source-repository URLs untrimmed, making a new node on each run | STRIPED-T | Low | review L1; mitigated 2026-12-31 |
| STR·T4 | `find_version_by_purl` in `falkordb_service.py` | finding | T36 | Purl lookups returned an arbitrary package version when several share a purl | STRIPED-T | Info | mitigated 2026-12-31 |
| STR·T4 | Version MERGE identity in `create_project_version` | finding | T26 | A package seen as an SBOM root and as a component became two Version nodes | STRIPED-T | Low | lead L8; new duplicates prevented, existing ones need the manual merge |
| STR·T4 | `SourceRepository` nodes from SBOM `externalReferences` and `downloadLocation` | finding | T5 | Source repository URLs are stored without checking that the package comes from that repository | STRIPED-T | Medium | v1 S25 |
| STR·T4 | `POST /ingest/vex` | finding | T7 | Any authenticated user can upload VEX that marks vulnerabilities `not_affected` and suppresses them in reports | STRIPED-T | Medium | v1 S22 |
| STR·T4 | VEX statement ordering (`falkordb_service.py` `ORDER BY s.ingested_at`) and `vex.py` uuid4 statement IDs | finding | T21 | A re-sent VEX upload or queue message gets new statements that override later ones | STRIPED-T | Medium | lead L6a; design |
| STR·T4 | Enrichment certifiers writing Defect, License and TrustScore nodes | finding | T8 | Wrong or compromised upstream APIs poison vulnerability, licence, EOL and trust-score data | STRIPED-T | Medium | v1 S17, S27, S31 |
| STR·T4 | `propagate_effective_scores` in `sbom-graph-enrichment/tasks.py` | finding | T9 | Injected dependency edges skew trust-score propagation for a target application | STRIPED-T | Medium | v1 S29 |
| STR·T4 | Listener webhook body parsing (`app.py:130-164`) | finding | T13 | Signed webhook bodies are not type-checked, so a wrong shape ends in an unhandled 500 with no reference | STRIPED-T | Info | from the listener component model |
| STR·T4 | CLI table rendering (`sbom-graph-cli/commands/query.py`) | finding | T15 | The CLI renders SBOM-sourced text as Rich markup in operators' terminals | STRIPED-T | Low | from the CLI component model; CLI added to scope 2026-12-30 |
| STR·T4 | Risk-propagation page (`templates/risk_propagation_graph.html`) | finding | T27 | The risk-propagation page loaded an unpinned script from a CDN and built HTML from graph text | STRIPED-T | Low | lead L9; mitigated 2026-12-30 |
| STR·T4 | Component and VEX statement mapping in `sbom_graph_model` | finding | T16 | Fields inside SBOM components and VEX statements are not type-checked before persistence | STRIPED-T | Low | from the model component model |
| STR·T5 | `PUT/POST /api/v1/config/internal-prefixes/overlay` | no exposure | — | — | — | — | guarded by `@api_admin_required` and validated |
| STR·T5 | deps.dev SOURCE_REPO link handling (`certifiers/source_repo.py`) | finding | T17 | Source-repository URLs from deps.dev are checked by host but not by scheme | STRIPED-T | Low | from the enrichment component model |
| STR·T6 | `POST /ingest/sbom` format auto-detection | finding | T6 | Format auto-detection could route a hybrid document past format-specific validation | STRIPED-T | Low | mitigated; v1 S26 |
| STR·T7 | Webhook delivery from Sonatype IQ to `/webhook` | finding | T10 | Signed webhook requests carry no timestamp or nonce and can be replayed | STRIPED-T | Low | |
| STR·T7 | Celery `ingest` queue on the FalkorDB Redis instance | finding | T11 | Any holder of the FalkorDB password can enqueue ingest tasks directly, bypassing API authentication and schema checks | STRIPED-T | Medium | |
| STR·T7 | Graph and Celery result keys writable by every worker identity | finding | T22 | Any component with graph or result-backend write access can forge records, job results and provenance | STRIPED-T | Medium | lead L10; design review 1 M3; detection designed, prevention not possible |
| STR·T8 | `build-images.sh` and repository CI configuration | finding | O3 | No CI pipeline in the repository enforces the SAST/SCA gates AGENTS.md mandates | Cross-cutting | Medium | if present elsewhere |
| STR·R1 | `DELETE /api/v1/policy/annotate/<id>` | finding | R1 | Deleting a policy annotation leaves no record of who deleted it or what it said | STRIPED-R | Medium | mitigated 2026-12-30 |
| STR·R2 | Ingest, VEX, annotation and token logging in `routes/ingest.py:107` and `routes/api_v1.py` | finding | R2 | Security-relevant actions are logged without the acting user and only to pod stdout | STRIPED-R | Medium | |
| STR·R2 | LDAP login failure log (`ldap_service.py:160`) | finding | R4 | The login username is logged unvalidated, so CR/LF can forge log lines in LDAP mode | STRIPED-R | Low | from the API component model |
| STR·R2 | Listener log format (`logging.conf`) | finding | R5 | The listener's error reference and webhook IDs never reached its logs | STRIPED-R | Low | mitigated 2026-12-30; from the listener component model |
| STR·R3 | Listener-to-worker ingest chain | no exposure | — | — | — | — | webhook ingests are attributed to the Sonatype source and request_id; no human delegation |
| STR·R4 | `created_by` and `source_document` fields in FalkorDB | finding | R3 | Audit fields live in the graph that every component can rewrite with the shared credential | STRIPED-R | Low | |
| STR·R5 | Listener 403 and 400 paths in `sonatype_lifecycle_release_listener/app.py` | finding | R2 | — | STRIPED-R | Medium | denials logged, but no off-pod sink makes loss detectable |
| STR·R6 | `request_id`, `job_id` and `record_id` | no exposure | — | — | — | — | the IDs link API request, Celery task and graph record |
| STR·R7 | Pod stdout logs and Celery `result_expires=86400` | finding | R2 | — | STRIPED-R | Medium | no retention defined |
| STR·I1 | `/api/v1/blast-radius`, `/patch-plan` and report routes | finding | I1 | Every authenticated user can read the whole graph, including internal projects, contacts and blast radius | STRIPED-I | Medium | v1 S21 |
| STR·I1 | CLI API URL handling (`cli.py:55-62`) | finding | I10 | The CLI's plaintext-HTTP warning is skipped for any URL containing "localhost", and it never refuses | STRIPED-I | Low | from the CLI component model |
| STR·I1 | FalkorDB and broker TLS defaults in application code | finding | I12 | Outside the chart, FalkorDB and broker TLS default to off with no warning | STRIPED-I | Low | from the model component model |
| STR·I2 | Ingest and webhook error responses | finding | I8 | Ingest and webhook errors could leak internals to the caller | STRIPED-I | Low | mitigated; v1 S13 |
| STR·I2 | CLI token input (`cli.py:20-25`, `README.md:92`) | finding | I11 | The CLI accepts the API token on the command line, and its README puts the token in shell history | STRIPED-I | Low | from the CLI component model |
| STR·I3 | `GET /auth/tokens/debug` | finding | I6 | Admin-only `/auth/tokens/debug` lists every user's token metadata | STRIPED-I | Low | |
| STR·I4 | `/api/v1/package/<purl>` and `/api/v1/sbom/<record_id>` | finding | I1 | — | STRIPED-I | Medium | no object-level read model exists |
| STR·I5 | FalkorDB PVC `falkordb-pvc.yaml` | finding | I5 | FalkorDB data at rest is not encrypted by the chart | STRIPED-I | Low | v1 D3 |
| STR·I5 | Token SQLite DB on `sbom-graph-api-pvc.yaml` | no exposure | — | — | — | — | tokens Fernet-encrypted at rest, passwords PBKDF2-SHA256 600k |
| STR·I5 | Token and user DB directory (`token_storage.py:99-100`) | finding | I13 | The token and user database directory's 0o700 mode is never applied | STRIPED-I | Info | from the API component model |
| STR·I6 | `FLASK_SECRET_KEY`, `JWT_SECRET_KEY`, `SONATYPE_PASSWORD` env delivery | finding | I2 | Secrets reach most pods as environment variables and may be set inline in Helm values | STRIPED-I | Medium | v1 D4 |
| STR·I6 | Celery broker URL in `sbom-graph-enrichment/celery_app.py` | finding | I3 | Redis password is embedded in the Celery broker URL | STRIPED-I | Low | v1 S18 |
| STR·I6 | `redis-server --requirepass` args in `falkordb-deployment.yaml:99` | finding | I4 | FalkorDB password appears on the redis-server and probe command lines | STRIPED-I | Low | |
| STR·I6 | `OSSINDEX_USER`/`OSSINDEX_TOKEN` in `ossindex-secret.yaml` | finding | I9 | OSS Index credentials could leak and be reused | STRIPED-I | Low | mitigated; v1 S30 |
| STR·I7 | Certifier HTTP calls in `sbom-graph-enrichment/certifiers/` | finding | I7 | A crafted purl could steer enrichment requests to an internal host | STRIPED-I | Low | mitigated; v1 S15 |
| STR·I7 | `refresh_upstream_latest` task calling deps.dev GetPackage | finding | I14 | The freshness task sends deps.dev the names of external packages that internal projects use | STRIPED-I | Low | residual accepted by Brett Crawley 2026-12-30; review H1 fixed |
| STR·I7 | `enrich_all_packages` dispatch to OSV, ClearlyDefined, OSS Index, Scorecard, endoflife.date and source-repo lookups | finding | I15 | Internal package identities are sent to the third-party enrichment services | STRIPED-I | Medium | mitigated 2026-12-30; verified 2026-12-31 |
| STR·I7 | `ENRICHMENT_SOURCES` parsing in `celery_app.py` | finding | I16 | A malformed ENRICHMENT_SOURCES turned on every third-party certifier | STRIPED-I | Low | mitigated 2026-12-30 |
| STR·I8 | FalkorDB graph `acme-corp` | no exposure | — | — | — | — | single-tenant by design; one graph per deployment |
| STR·P1 | `PointOfContact` nodes from `POST /api/v1/contacts` | finding | P1 | Contact records hold names, emails and Slack channels with no stated basis, retention or deletion path | STRIPED-P | Low | v1 S23 |
| STR·P2 | `POST /api/v1/contacts` schema | no exposure | — | — | — | — | fields limited to email, name, team and channel needed for patch routing |
| STR·P3 | CycloneDX `metadata.authors` and SPDX `creators` | no exposure | — | — | — | — | the model persists components, licences and relationships, not author contact blocks |
| STR·P4 | `PointOfContact` nodes and FalkorDB RDB snapshots | finding | P1 | — | STRIPED-P | Low | |
| STR·P4 | Usernames and client IPs in pod logs and the token DB | finding | P2 | Usernames and client IPs persist in logs and the token DB with no retention period | STRIPED-P | Low | |
| STR·P4 | Contact log lines in `create_point_of_contact` and `link_contact_to_version` | finding | P3 | Contact email addresses were written to the logs at info and warning level | STRIPED-P | Low | review L5; mitigated 2026-12-31 |
| STR·P5 | Subject rights for contacts and local users | finding | P1 | — | STRIPED-P | Low | no erase or export path for contacts |
| STR·P6 | Graph data and trust scores | no exposure | — | — | — | — | scores rate packages, not people |
| STR·P7 | Outbound calls to OSV, ClearlyDefined, Scorecard, OSS Index, deps.dev, endoflife.date | no exposure | — | — | — | — | no personal data leaves the cluster; package identities do (I14, I15) |
| STR·P8 | Contacts in `/api/v1/patch-plan` | no exposure | — | — | — | — | used only for patch routing |
| STR·P9 | Processing notice for contacts and users | finding | P1 | — | STRIPED-P | Low | no notice or DPIA screening recorded |
| STR·E1 | Celery tasks in `tasks.py` and `ingest_tasks.py` | finding | T11 | — | STRIPED-T | Medium | background path has no authorisation decision |
| STR·E1 | CLI request path construction (`client.py:315,373`) | finding | E7 | The CLI puts defect IDs and report names into request paths unencoded, reaching any same-origin GET | STRIPED-E | Low | from the CLI component model |
| STR·E2 | `POST /api/v1/policy/annotate` at `routes/api_v1.py:138` | finding | E1 | Any authenticated user can place bad or hold annotations that block every pipeline using a package | STRIPED-E | Medium | v1 S19 re-framed: `check_policy` ignores good annotations |
| STR·E3 | `DELETE /api/v1/policy/annotate/<id>` at `routes/api_v1.py:214` | finding | E2 | Any authenticated user can delete any annotation, including security-team bad blocks, so the policy gate passes | STRIPED-E | High | mitigated 2026-12-30 |
| STR·E4 | `/admin/policies`, internal-prefix overlay, `apply-internal-label` | no exposure | — | — | — | — | `@admin_required` or `@api_admin_required` server-side |
| STR·E5 | Ingest request bodies in `routes/ingest.py` | finding | E6 | Extra JSON fields in ingest bodies could set unintended properties | STRIPED-E | Low | mitigated; v1 S14 |
| STR·E6 | Listener credentials in `sonatype-lifecycle-release-listener-deployment.yaml:37-83` | finding | E4 | Release listener holds full FalkorDB graph credentials though the design says enqueue-only | STRIPED-E | Medium | |
| STR·E7 | `AUTH_ENABLED` default in `config.py:280` | finding | E5 | Application auth defaults to off when `AUTH_ENABLED` is unset | STRIPED-E | Medium | v1 D2 |
| STR·E8 | `is_admin` claim minted into API tokens at `routes/auth.py:560` | finding | E3 | API tokens freeze the `is_admin` claim at creation, so demoted admins keep admin rights | STRIPED-E | Medium | mitigated 2026-12-30 |
| STR·E9 | Sonatype IQ account used by the listener | no exposure | — | — | — | — | reads only the app named in a signed webhook |
| STR·D1 | `MAX_CONTENT_LENGTH` on ingest routes | finding | D1 | Oversized SBOM uploads could exhaust API memory or CPU | STRIPED-D | Medium | mitigated; v1 S12 |
| STR·D1 | Listener to Sonatype fetch timeouts | finding | D6 | The listener's Sonatype fetches had no timeout | STRIPED-D | Low | mitigated 2026-12-30; from the listener component model |
| STR·D1 | VEX statement processing (`vex.py:60-66`) | finding | D10 | VEX statement lists are not capped | STRIPED-D | Low | from the model component model |
| STR·D1 | Certifier response reads (`client.get().json()`) | finding | D20 | Certifier responses are parsed with no size or decompression cap | STRIPED-D | Low | mitigated 2026-12-30; verified 2026-12-31 |
| STR·D2 | Calls to Scorecard, OSS Index and deps.dev | finding | D3 | Trust-score enrichment could exhaust upstream API rate limits | STRIPED-D | Medium | mitigated; v1 S28 |
| STR·D2 | Listener SBOM enqueue (`app.py:292-305`) | finding | D7 | The listener enqueues the whole Sonatype response into Redis with no size cap | STRIPED-D | Low | from the listener component model |
| STR·D2 | Listener enqueue backpressure | finding | D8 | The listener accepts webhooks however deep the ingest queue is | STRIPED-D | Low | from the listener component model |
| STR·D2 | Forced enrichment dispatch (`tasks.py:237-292`) | finding | D12 | Dispatching with force=True skips the queued-at guard and the backpressure check | STRIPED-D | Low | from the enrichment component model |
| STR·D2 | Enrichment back-pressure check (`tasks._enrichment_queue_depth`) | finding | D18 | With broker TLS on, the enrichment back-pressure check cannot connect, so it never applies | STRIPED-D | Low | mitigated 2026-12-30; verified 2026-12-31 |
| STR·D3 | `enrich_all_packages` (the on-demand `POST /api/v1/enrich/vulnerabilities` was removed 2026-12-30) | finding | D2 | One request or schedule can fan out one enrichment task per package | STRIPED-D | Medium | mitigated; v1 S16, S20 |
| STR·D3 | Ingest task retry policy (`ingest_tasks.py:416-422`) | finding | D9 | Ingest retries every non-validation error as if it were transient, repeating partial writes | STRIPED-D | Low | from the model and enrichment component models |
| STR·D3 | Celery task time limits (`celery_app.py`) | finding | D11 | Celery tasks have no hard or soft time limit | STRIPED-D | Low | from the enrichment component model |
| STR·D3 | Repair script over stored identities (`merge_duplicate_versions`, `merge_duplicate_keyed_nodes`) | finding | D21 | A non-string identity value from one SBOM made the upgrade repair fail on every run | STRIPED-D | Medium | review M2; mitigated 2026-12-31 |
| STR·D3 | Version-flag backfill (`version_flags.refresh_version_flags`) | finding | D22 | A non-string project name stopped the whole version-flag backfill | STRIPED-D | Low | freshness review 2 L4; mitigated 2026-12-30 |
| STR·D4 | Report routes under `routes/reports/` | finding | D4 | Heavy report endpoints load whole result sets into API memory | STRIPED-D | Medium | partial; PR #14 |
| STR·D4 | Dependency-freshness report (`services/dependency_freshness.py`) | finding | D16 | The dependency-freshness report aggregates every consumer edge on each request | STRIPED-D | Medium | precompute chosen by the maintainer 2026-12-30; mitigated, verified 2026-12-31 |
| STR·D4 | FalkorDB module limits (`RESULTSET_SIZE`, `TIMEOUT_*`) and the query helpers | finding | D17 | Helm FalkorDB had no query limits, and other deployments cut results silently at 10,000 rows | STRIPED-D | Medium | mitigated 2026-12-30; design `falkordb-query-limits.md` |
| STR·D4 | Graph indexes (`create_indexes`) | finding | D15 | No production code created the graph indexes, and the purl match key had none | STRIPED-D | Low | mitigated 2026-12-30 |
| STR·D4 | CLI error handling (`cli.py:74-81`) | finding | D13 | CLI errors outside the API client print tracebacks and exit 1, the code reserved for policy violations | STRIPED-D | Info | from the CLI component model |
| STR·D5 | FalkorDB single instance shared by API, workers and broker | no exposure | — | — | — | — | single-tenant; sizing covered by D2 and D4 |
| STR·D5 | Init-data job (`init-data-job.yaml`, `populate_acme_corp.py`) | finding | D14 | The init-data job deleted the whole graph whenever it ran | STRIPED-D | Medium | mitigated 2026-12-30 |
| STR·D5 | `FALKORDB_GRAPH_NAME` defaults in API and workers | finding | D19 | The API and the workers defaulted to different graph names | STRIPED-D | Low | lead L12; mitigated 2026-12-30 |
| STR·D6 | Certifier retries and `httpx` 30 s timeout | no exposure | — | — | — | — | bounded retries, timeouts, token buckets |
| STR·D7 | `ingest` queue with `task_acks_late=True` | no exposure | — | — | — | — | `max_retries=3` and JSON-only serializer bound poison messages |
| STR·D8 | Vulnerability reports for packages never or long ago enriched | finding | D5 | Vulnerability reports cannot tell never-enriched or stale packages from clean ones | STRIPED-D | Medium | if present; `trust-check` itself fails closed when no score exists |
