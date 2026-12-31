### STRIPED and privacy coverage

| Prompt | Elements walked | Outcome |
|---|---|---|
| STR·S1 | `/webhook`; `@auth_required` | S3; no exposure — identity from a verified JWT or a signed client-side session cookie (revocation gap: S7) |
| STR·S2 | Flask-JWT-Extended config | no exposure — signature, algorithm and expiry verified by the library |
| STR·S3 | API tokens from `/auth/tokens/create`; session and refresh JWTs | S1, S7 |
| STR·S4 | FalkorDB client identity; FalkorDB server key in the API pod; FalkorDB TLS host-name check | S2, S6, S8 |
| STR·S5 | `GET /ingest/jobs/<job_id>` | S5 |
| STR·S6 | `/auth/login` throttle | S4 |
| STR·S7 | LDAP bind | no exposure — no federation; direct bind covered by T2 |
| STR·S8 | annotations, VEX | no exposure — the system never acts on behalf of a user |
| STR·T1 | Traefik ServersTransport; LDAP; FalkorDB hop; listener to Sonatype; ingress to listener | T1, T2, T3, T12, T14 |
| STR·T2 | Cypher in `persistence.py`, `falkordb_service.py` | no exposure — parameterised queries, label allowlist |
| STR·T3 | JSON Schema envelopes; API identity inputs; `validate_url` | T32, T33; no exposure for the envelopes — server-side Draft-07 with `additionalProperties: false` |
| STR·T4 | ingest routes; SourceRepository; VEX; certifiers; propagation; webhook body; CLI rendering; SBOM inner fields; version flags; edges from unowned parents; shared Defect; VEX ordering; policy expiry; licence risk; internal label; Version identity; risk-propagation page; identity text on indexed properties; missing group or purl; other keyed nodes; SBOM-record links; version-less components; deps.dev source URLs; purl lookup order | T4, T5, T7, T8, T9, T13, T15, T16, T18, T19, T20, T21, T23, T24, T25, T26, T27, T28, T29, T30, T31, T34, T35, T36 |
| STR·T5 | internal-prefix overlay; deps.dev source-repo links | T17; no exposure for the overlay — `@api_admin_required` and validation |
| STR·T6 | `/ingest/sbom` auto-detection | T6 |
| STR·T7 | webhook delivery; Celery `ingest` queue; graph and result keys writable by workers | T10, T11, T22 |
| STR·T8 | `build-images.sh`, repository CI | O3 |
| STR·R1 | annotation delete | R1 |
| STR·R2 | ingest, VEX, annotation, token logging; LDAP login log; listener log format | R2, R4, R5 |
| STR·R3 | listener-to-worker chain | no exposure — attributed to Sonatype source and request_id |
| STR·R4 | `created_by`, `source_document` | R3 |
| STR·R5 | listener 403 and 400 paths | R2 |
| STR·R6 | `request_id`, `job_id`, `record_id` | no exposure — IDs link request, task and record |
| STR·R7 | pod stdout logs | R2 |
| STR·I1 | blast-radius, patch-plan, reports; CLI API URL; FalkorDB and broker TLS defaults | I1, I10, I12 |
| STR·I2 | ingest and webhook errors; CLI token input | I8, I11 |
| STR·I3 | `/auth/tokens/debug` | I6 |
| STR·I4 | `/package/<purl>`, `/sbom/<record_id>` | I1 |
| STR·I5 | FalkorDB PVC; token DB | I5, I13; tokens Fernet-encrypted, passwords PBKDF2 |
| STR·I6 | secret env vars; broker URL; redis-server args; OSS Index creds | I2, I3, I4, I9 |
| STR·I7 | certifier HTTP calls; freshness task to deps.dev; enrichment dispatch; `ENRICHMENT_SOURCES` parsing | I7, I14, I15, I16 |
| STR·I8 | FalkorDB graph `acme-corp` | no exposure — single-tenant, one graph per deployment |
| STR·P1 | `PointOfContact` | P1 |
| STR·P2 | contacts schema | no exposure — fields limited to patch-routing need |
| STR·P3 | SBOM author metadata | no exposure — author contact blocks not persisted |
| STR·P4 | contacts and snapshots; logs and token DB; contact log lines | P1, P2, P3 |
| STR·P5 | subject rights for contacts and users | P1 |
| STR·P6 | graph data, trust scores | no exposure — scores rate packages, not people |
| STR·P7 | outbound enrichment calls | no exposure — only purls leave the cluster |
| STR·P8 | contacts in patch-plan | no exposure — used only for patch routing |
| STR·P9 | processing notice | P1 |
| STR·E1 | Celery tasks; CLI request paths | T11, E7 |
| STR·E2 | `POST /api/v1/policy/annotate` | E1 |
| STR·E3 | annotation delete | E2 |
| STR·E4 | admin routes | no exposure — server-side admin decorators |
| STR·E5 | ingest bodies | E6 |
| STR·E6 | listener credentials | E4 |
| STR·E7 | `AUTH_ENABLED` default | E5 |
| STR·E8 | `is_admin` claim in API tokens | E3 |
| STR·E9 | Sonatype IQ account | no exposure — reads only the app named in a signed webhook |
| STR·D1 | `MAX_CONTENT_LENGTH`; listener fetch timeouts; VEX statements; certifier response bodies | D1, D6, D10, D20 |
| STR·D2 | Scorecard, OSS Index, deps.dev calls; listener enqueue; forced dispatch; back-pressure under TLS | D3, D7, D8, D12, D18 |
| STR·D3 | `enrich_all_packages`, enrich endpoint; ingest retries; task time limits; identity repair; version-flag backfill | D2, D9, D11, D21, D22 |
| STR·D4 | report routes; CLI error handling; freshness report; FalkorDB query limits; graph indexes | D4, D13, D15, D16, D17 |
| STR·D5 | shared FalkorDB instance; init-data job; default graph names | D14, D19; otherwise no exposure — single-tenant; sizing covered by D2 and D4 |
| STR·D6 | certifier retries, httpx timeout | no exposure — bounded retries, timeouts, token buckets |
| STR·D7 | `ingest` queue | no exposure — `max_retries=3`, JSON-only serializer |
| STR·D8 | reports for never-enriched packages | D5 |
| PRV·L | contacts linked to versions | no exposure — linking is the stated purpose |
| PRV·I | aggregate endpoints | no exposure — aggregates over packages, not people |
| PRV·Nr | `created_by` | no exposure — accountability for security decisions is legitimate |
| PRV·D | login errors | no exposure — one generic message for both failure cases |
| PRV·Dd | patch-plan contact emails | I1 |
| PRV·U | contacts registered by others | P1 |
| PRV·Nc | GDPR obligations for contacts and users | P1 |
| PRV·Di | trust scores, CI gate | no exposure — decisions about packages, not people |
| PRV·Ad | `trust-check` | no exposure — gates builds, no legal effect on people |

---

