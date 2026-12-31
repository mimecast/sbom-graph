## 14. Appendices

### A. Sources
- `threat-model.md` v1 (revision history 2026-02-28 to 2026-07-28).
- `AGENTS.md`, `README.md`, `SPECIFICATION.md`, `GETTING_STARTED.md`, the backlog notes file at the repo root, `docs/falkordb-backup-and-restore.md`.

### B. Repositories / file map analysed
- `sbom-graph-api/src/sbom_graph_api/` — `app.py`, `config.py`, `routes/auth.py`, `routes/api_v1.py`, `routes/ingest.py`, `routes/admin.py`, `services/token_storage.py`.
- `sbom-graph-enrichment/src/sbom_graph_enrichment/` — `celery_app.py`, `tasks.py`, `ingest_tasks.py`, `certifiers/`.
- `sbom-graph-model/src/sbom_graph_model/persistence.py`.
- `sonatype-lifecycle-release-listener/src/sonatype_lifecycle_release_listener/app.py`, `gunicorn.conf.py`, `pyproject.toml`.
- `helm/charts/sbom-graph/values.yaml` and `templates/` — all 24 templates.
- `*/Dockerfile`, `build-images.sh`.
- `sbom-graph-cli/src/sbom_graph_cli/` — `cli.py`, `client.py`, `commands/`.
- Component threat models, retired into this one on 2026-12-30 (§12): `sbom-graph-api/`, `sonatype-lifecycle-release-listener/`, `sbom-graph-model/`, `sbom-graph-enrichment/` and `sbom-graph-cli/threat-model.md`; each is now a pointer.

### C. Associated tickets
None exist yet. Open one per launch gate in §10 and cite it in the Status column of §11.

### D. Next steps
1. Commit and release the E2/R1, S1 and E3 fixes, then close the remaining §10 launch gates in order: T7, S2/E4/T11, IA1/SF7, E1, SF1/SF2.
2. Commit the v3.3 identity fixes (T28–T36, D21, P3) with the 2.0.0 release, run `merge_duplicate_versions` on every graph, then `report_mismerges` and re-ingest the SBOM records it lists (T29's and T30's residuals accepted 2026-12-31). Then commit the O1 decay and `TRUST_SCORE_MAX_DEPTH` fixes and the PQ1 certificate renewal, cert-manager mode and production profile; then add an expiry alert for PQ1 and run one cert-manager install on a real cluster.
3. Apply the fast hardening list in §10.
4. Commit the S7 fix (session revocation, designed and reviewed in four rounds), and tell LDAP users before the upgrade that every LDAP API token must be re-created. With LDAP, set `LDAP_BIND_DN` so revocation is live, not bounded by the 8-hour session.
5. Deployment checklist for production installs:
   - `authEnabled: true` and LDAP over TLS (`useSsl: "true"`, port 636) with `requireGroupMembership: true`.
   - With LDAP, `sbomGraphApi.auth.ldap.bindDn` and `bindPasswordSecret` set, so admin rights follow group changes (E3).
   - `ingress.tls` set, and `ingress.backendTLS.verify` left at `true` (T1); user-provided certificates include `falkordb.tls.apiKey`/`apiCert` (S6).
   - `enrichment.networkPolicy.enabled: true` plus a FalkorDB ingress policy (C7).
   - `initData.enabled: false` (O2).
   - Secrets from `existingSecret` or CSI, never inline values (I2).
   - Encrypted StorageClass for both PVCs (I5).
   - Off-cluster backup CronJob configured (RR1).
   - If `falkordb.connectHost` is set, its name is in the FalkorDB server certificate's SANs (S8).
   - After the upgrade, run `python -m sbom_graph_model.merge_duplicate_versions --dry-run`, take a backup, then run it without `--dry-run` (T26).
   - Label every private package internal (`INTERNAL_PREFIXES` or the admin overlay) before enabling deps.dev (I14).
6. Bring the ingest authorisation design's decisions (D1–D26) to a named maintainer, with D12, D13 and D21 as risk acceptances needing a name and a date; then implement it in the design's phase order (T4, T18–T22, KC5).
7. Verify and commit the in-progress work: internal identities kept from every certifier and bounded certifier bodies (I15, D20), and the freshness precompute (D16); then fix D18.
8. **Breaking changes to announce with the release** (all from 2026-12-30): API tokens carry scopes (IA1); ingest jobs have no `STARTED` state; enabling FalkorDB ACL users needs a short outage at upgrade (S2/E4); everyone signs in again (S7); every LDAP API token must be re-created (S7, decided by Brett Crawley); logout is `POST` (AP3); there is no refresh cookie; disabling a user ends their tokens permanently; the dependency-freshness report has a new default view and a v2 JSON contract; a malformed `ENRICHMENT_SOURCES` stops start-up (I16); `limit` is capped at `MAX_LIMIT` 5000 (D17); the VEX badge reflects the latest release; a walk page that reaches the result cap returns 500 (D17); `initData` defaults to `false` (O2, D14); the API's default graph name is `acme-corp` (D19); `expires_at` must be a future ISO 8601 date-time with a time zone (T23); `POST /api/v1/enrich/vulnerabilities` returns 404 (D2); FalkorDB TLS checks the server's host name (S8).
9. **Open items outside the findings:** the release listener has no NetworkPolicy (related C7, T14); Helm has no value for `LDAP_ACTIVE_FILTER`, so the S7 disabled-account filter can only be set through extra environment variables; `_enrichment_queue_depth` lacks the broker TLS options (D18).

### E. MITRE cross-map

| Finding | ATT&CK technique |
|---|---|
| S1, E3 | T1078 Valid Accounts |
| S2, E4, T11 | T1078 Valid Accounts; T1552.007 Container API credentials |
| T1 | T1557 Adversary-in-the-Middle |
| S6 | T1557 Adversary-in-the-Middle, T1552.004 Private Keys |
| T2 | T1040 Network Sniffing |
| T4, T7, E1 | T1565.001 Stored Data Manipulation |
| R1, R3 | T1070 Indicator Removal |
| I4 | T1552.001 Credentials in Files |
| C1 | T1525 Implant Internal Image |
| C2 | T1195.002 Compromise Software Supply Chain |
| C3 | T1610 Deploy Container |
| C4, C5 | T1611 Escape to Host |
| C6 | T1528 Steal Application Access Token |
| C7 | T1046 Network Service Discovery |
| RR1 | T1485 Data Destruction; T1490 Inhibit System Recovery |

No ATLAS mapping: there is no AI/ML surface.

### F. Baseline-control coverage per finding
Not applicable — no inherited organisational baseline is documented (§4).

### G. Session validation log

| Session | Facilitator | Validated by | Date | Outcome |
|---|---|---|---|---|
| 1 | Brett Crawley, Principal Application Security Engineer | Brett Crawley | not recorded — to be added by the facilitator | v2.0 findings reviewed; reviewer is author and validator, so there was no independent architect or owner validation |

Corrections, confirmed mitigations, accepted risks and severity changes from that session: E1 raised from Medium to High; I5 and O4 carried as accepted from v1. Action items: one tracking issue per §10 launch gate, owner to be assigned.

### H. Licence assessment (carried from v1)

The project is MIT-licensed. Production dependency licences and obligations:

| Licence | Production dependencies | Obligation | Position |
|---|---|---|---|
| MIT, BSD-2, BSD-3, Apache-2.0, ISC, PSF-2.0 | Flask, Werkzeug, Jinja2, Flask-JWT-Extended, Flask-WTF, gunicorn, celery, kombu, httpx, requests, cryptography, redis, SQLAlchemy, PyJWT, jsonschema, pandas, networkx, pyvis, openpyxl and transitive | licence notice in distribution | compatible; notices not yet shipped (O5) |
| MPL-2.0 | certifi, pathspec (transitive) | file-level copyleft; unmodified use | compatible; include licence text (O5) |
| LGPL-3.0 | ldap3 | replaceable library, licence text, no modification | accepted (O4) |
| SSPLv1 | FalkorDB server (separate service, not linked) | service-provision clause for external offerings | accepted for internal use (O4) |
| GPL-2.0+, LGPL-2.1+ | pylint, astroid (dev only) | none — not distributed | excluded from images by multi-stage builds |

v1 compliance actions: L1–L3 (licence notices) open as O5; L4 (document SSPL) done; L5 (ldap3 replaceable) done; L6 (dev tools excluded) done; L7 (legal review of copyleft) open, folded into O4.
