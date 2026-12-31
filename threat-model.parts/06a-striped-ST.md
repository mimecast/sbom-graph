## 5. STRIPED Analysis

Finding numbers are sequences, not services: `S3` is the third Spoofing finding, not Amazon S3.

### Spoofing

#### S1 — Revoked or deleted API tokens stayed valid, and tokens could be minted with no expiry — **High** 🟢
`[STRIPED-S]` `[OWASP A07:2025]` `[CWE-613]` `[GDPR Art. 32]`

- **Issue.** Before 2026-12-30, `/auth/tokens/create` minted an access token with `expires_delta=False` when the expiry field was blank, producing a JWT with no `exp`. Revoke and delete only set `is_revoked` or removed the row in the token DB. `app.py` registered no `token_in_blocklist_loader`, and `@auth_required` accepted any JWT whose signature verified, so the token store was never consulted. Now every API token carries a `jti` that is stored in a new unique `tokens.jti` column, and `app.py` registers a blocklist loader that calls `jwt_payload_is_revoked()` (`routes/auth.py`) on every verified JWT. For `type == "api_token"` it rejects the token unless the store has a row for that `jti`, owned by the token's `sub`, not revoked and not past `expires_at`. With local users (LDAP off) the owner must also still exist and be enabled. A store error fails closed. Every new token expires: 90 days when the field is blank, at most 365, and the "Never" option is gone. On upgrade, `_backfill_legacy_tokens()` verifies each stored token with the JWT key, records its `jti`, and gives tokens that had no expiry 90 days from the upgrade; a stored token that cannot be verified stays rejected. Fifteen tests cover revoked, deleted, expired, unrecorded, wrong-owner, disabled-owner and deleted-owner tokens, store failure, the expiry default and cap, and the migration. With the loader stubbed out, eight of them fail. The lookup costs about 0.1 ms per request with 5,000 stored tokens.
- **Example threat.** An engineer creates a no-expiry API token for a CI job and later leaves the company. Their account is disabled and the token is revoked on `/auth/tokens`, but a copy remains in an old CI variable. Before the fix, anyone holding it could still call `POST /api/v1/policy/annotate`, `POST /ingest/vex` and every read route indefinitely, and nothing in the UI showed that the revocation had no effect.
- **Mitigation.** Look up every `api_token` JWT in the token store at verification time, reject revoked or deleted entries, and cap token lifetime. Add a `jti` to each minted token so the lookup is by ID, not by decrypting stored tokens.
- **Example mitigation.** Done: `@jwt.token_in_blocklist_loader` returns `auth.jwt_payload_is_revoked(payload)`, which calls `TokenStorageService.is_api_token_active(jti, sub)`. Tokens are minted with `additional_claims={"jti": <uuid4>}` and `expires_delta=timedelta(days=expires_days or 90)`, capped at 365 days. The check is deterministic and runs on every request. One gap remains with LDAP. A leaver removed from LDAP keeps a working token until it expires (at most 365 days) or someone revokes it, because the loader does not query LDAP on every request. Revoking a leaver's tokens belongs in the offboarding step (IDN-12).
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. `routes/auth.py` `create_token`, `jwt_payload_is_revoked`; `services/token_storage.py`; `tests/test_token_revocation.py`. E3 (admin rights, now resolved per request).

#### S2 — Every component authenticates to FalkorDB with the same password and client certificate — **Medium** 🟡
`[STRIPED-S]` `[OWASP A07:2025]` `[CWE-653]`

- **Issue.** `falkordb-secret.yaml` generates one password used by the Redis default user, and the chart issues a single client certificate with CN `sbom-graph-client` (`tls-secret.yaml`, or the `falkordb-client` cert-manager `Certificate`). The API, listener, ingest worker, enrichment worker, beat and init job all mount both. FalkorDB cannot tell one client from another, so it cannot limit what each may do. Now (2026-12-30, not yet committed): with the bundled FalkorDB, each component signs in as its own ACL user (`sbom-api`, `sbom-enrichment`, `sbom-ingest`, `sbom-beat`, `sbom-listener`, `sbom-init`, `probe`, `admin`), the `default` user is off, redis-server receives only SHA-256 hashes and each pod receives only its own password. Graph and broker rights are separated by a Redis ACL selector, so a graph user cannot `DEL` or `SET` the graph key and cannot run `GRAPH.QUERY` on a broker key. The client certificate is still shared, and an external FalkorDB or `falkordb.acl.enabled=false` keeps the single password.
- **Example threat.** An attacker who gets code execution in the internet-facing release listener reads `FALKORDB_PASSWORD` and `/tls/client.key` from the pod. They connect to FalkorDB as if they were the API, run `GRAPH.QUERY acme-corp "MATCH (d:Defect) DETACH DELETE d"` to erase every vulnerability record, and the logs show nothing that separates their session from normal API traffic.
- **Mitigation.** Use Redis ACL users per component, each with its own password and, where possible, its own client certificate, and grant only the commands and keys each needs.
- **Example mitigation.** FalkorDB `--aclfile /etc/falkordb/users.acl` with `user listener on >${LISTENER_PW} ~celery* ~_kombu* &* +@list +@pubsub +get +set +del -@dangerous -GRAPH.QUERY`, `user api on >${API_PW} ~* +@all -@dangerous -FLUSHALL -CONFIG`, and similar for workers; separate Secrets per component in the chart. Done for one client: the FalkorDB `tls-reloader` sidecar added for cert-manager now logs in over its pod-local Unix socket as `user tls-reloader on #<sha256> resetchannels -@all +config|set`, with its own generated password, and no longer holds the default user's password. Tested in Docker against the pinned image: every other command returns `NOPERM`. `CONFIG SET` is still broad, because Redis ACLs cannot limit which parameter it changes: that user could still change `requirepass` to lock every component out, or set `tls-auth-clients no`. Redis refuses protected settings such as `dir`.
- **Refs.** `🟡 per-component ACL users in the working tree on 2026-12-30, not yet committed; per-component client certificates not started (no tracking issue)`. E4, T11, R3.

#### S3 — Webhook authenticity rests on HMAC-SHA1 over one static shared secret — **Low** 🟢
`[STRIPED-S]` `[OWASP A07:2025]` `[CWE-345]`

- **Issue.** `/webhook` computes HMAC-SHA1 of the raw body with `WEBHOOK_SECRET` and compares with `hmac.compare_digest` (`sonatype_lifecycle_release_listener/app.py:237-239`); it returns 503 when the secret is unset. SHA1 is fixed by Sonatype's webhook format. Retained from v1 S1.
- **Example threat.** An attacker on the internet posts a forged release event naming another team's `publicId` to make the listener fetch and ingest an SBOM. Without the secret the signature fails and the listener returns 403, so the forged ingest never starts.
- **Mitigation.** Already in place. Rotate `WEBHOOK_SECRET` on a schedule and on staff changes in the Sonatype IQ admin team.
- **Example mitigation.** `webhook-secret.yaml` sourced from an external secret manager with a 90-day rotation, updated in Sonatype IQ and the Secret together.
- **Refs.** v1 S1; T10 covers replay.

#### S4 — Login throttle is per IP, held in memory per Gunicorn worker, and keyed on X-Forwarded-For — **Medium** 🟡
`[STRIPED-S]` `[OWASP A07:2025]` `[CWE-307]`

- **Issue.** `/auth/login` allows 10 attempts per 15 minutes per `request.remote_addr` (`routes/auth.py:64-140`). The counter is a per-process dict, so with `gunicornWorkers: "2"` and `replicas` above 1 the effective limit multiplies. `ProxyFix(x_for=1)` is on by default (`app.py:54`), so when the API is reached without a proxy, the client sets its own `X-Forwarded-For` and gets a fresh counter per request.
- **Example threat.** An attacker who can reach the API Service directly, for example from another pod in the cluster, sends `POST /auth/login` with a different `X-Forwarded-For` value on each request. Every attempt lands in a new bucket, so they can guess passwords for local accounts without limit while the throttle reports no abuse.
- **Mitigation.** Move the counter to Redis keyed on username and on client IP, and set `TRUSTED_PROXY_HOPS=0` wherever the API is not behind exactly one proxy. Add a per-account lockout with back-off.
- **Example mitigation.** `INCR login:user:<username>` with `EXPIRE 900` in FalkorDB's Redis (separate ACL user, see S2), checked before the password hash; chart template sets `TRUSTED_PROXY_HOPS` to `"1"` only when `ingress.enabled`, else `"0"`.
- **Refs.** `🟡 per-IP throttle live; shared store and per-account lockout not started (no tracking issue)`.

#### S5 — Any authenticated user can read any ingest job's status and summary by its UUID — **Low** 🔴
`[STRIPED-S]` `[OWASP A01:2025]` `[CWE-639]`

- **Issue.** `GET /ingest/jobs/<job_id>` (`routes/ingest.py:318`) checks only that the caller is authenticated and the ID is a UUID; it does not check that the caller submitted the job.
- **Example threat.** A user who sees a `job_id` in a shared CI log polls `/ingest/jobs/<id>` and reads the summary of another team's SBOM ingest — record ID, component counts and failure reasons. The UUID is hard to guess, so the realistic path is leakage, not guessing.
- **Mitigation.** Record the submitting identity with the job and compare it on read; let admins read any job.
- **Example mitigation.** Store `submitted_by=get_current_user()` in the task `headers` at enqueue; in `get_ingest_job` return 404 unless `result.headers["submitted_by"] == get_current_user() or caller_is_admin()`.
- **Refs.** `routes/ingest.py:100-115`.

#### S6 — The internet-facing API pod held FalkorDB's server private key — **Low** 🟢
`[STRIPED-S]` `[OWASP A04:2025]` `[CWE-321]`

- **Issue.** Before 2026-12-29, the API pod mounted the FalkorDB server key pair (`tls.crt`, `tls.key`) and served its own HTTPS with it. The API is the only component reachable from outside the cluster, so code execution there yielded the key that every worker, the listener and the init job trust as FalkorDB's identity. Each of them checks the server certificate against the chart CA and the FalkorDB Service name. Now only the FalkorDB pod mounts `tls.key`. In every mode the API serves its own `api.crt`/`api.key`, issued for the API Service. A render check across the self-signed and cert-manager modes confirms this. The user-provided mode keeps the old fallback when no API certificate is supplied and the ingress is off.
- **Example threat.** An attacker exploits a deserialisation bug in an SBOM parser in the API and reads `/tls/tls.key`. They then poison DNS for the FalkorDB Service, or win a race for its Endpoints. Workers and the listener then complete TLS with the attacker's listener, which presents the genuine FalkorDB certificate. The attacker records every Celery task and graph write, including the ingest payloads, and returns forged query results to the enrichment workers. The gain over the shared FalkorDB password the attacker already holds (S2) is the ability to stand in for FalkorDB, not just to read and write it.
- **Mitigation.** Give each serving identity its own key, and mount a private key only into the pod that serves it.
- **Example mitigation.** Done: `api.crt`/`api.key` in `tls-secret.yaml` (self-signed and user-provided) and the `<release>-sbom-graph-api` Certificate (cert-manager). The API volume lists `ca.crt`, `client.crt`, `client.key`, `api.crt` and `api.key` only. In the user-provided mode, set `falkordb.tls.apiKey`/`apiCert` even without an ingress, to remove the fallback.
- **Refs.** `🟢 in the working tree on 2026-12-29, not yet committed`. T1, S2, T3.

#### S7 — Logout, disabling or deleting a user does not end their browser session or refresh token — **Medium** 🟢
`[STRIPED-S]` `[OWASP A07:2025]` `[CWE-613]`

- **Issue.** Fixed in the working tree on 2026-12-30 (design `docs/design/s7-session-revocation.md`, four review rounds). Every sign-in is a `login_sessions` row named by a random `sid`; only its SHA-256 is stored. The Flask session and the access JWT carry the `sid`, and each request checks the row once (`validate_login_session`). The JWT blocklist is exhaustive: `api_token` goes to the token store, `access` and `refresh` to the same session check, and any other type is rejected. Browser login issues no refresh JWT. Logout, disable, delete, password change and admin reset revoke the rows inside the user store's own transaction (one shared SQLite file, enforced at start-up), along with the API tokens those sessions minted. `local_users.sessions_valid_after` and `tokens_valid_after` refuse credentials issued before a change. An LDAP user with a service bind (`LDAP_BIND_DN`) needs, on every request (cached 60 s per worker), a BASE read of the entry DN recorded at sign-in. The read must show that the entry still exists, passes the sign-in group rules, has no disable marker (AD `userAccountControl` bit 0x2, `nsAccountLock: TRUE`, `pwdAccountLockedTime`), matches `LDAP_ACTIVE_FILTER` when set, and has the same immutable identifier (`entryUUID`, `objectGUID`, else the DN) recorded on the session or API token at sign-in, so a re-created or reused username revives nothing. Without a service bind, LDAP sessions last at most 8 hours, and API tokens minted from them expire with the session.
- **Example threat.** An engineer leaves and IT disables their directory account, but they keep a copied session cookie and an API token minted from it. They call `/api/v1/reports/vulnerabilities` from home, the API accepts the signed cookie without re-checking the user, and they keep reading unpatched-vulnerability data for every product. A re-hired contractor given the same username would also revive the old person's sessions.
- **Example mitigation.** Done as described above: server-side login sessions checked on every request, revocation in the same transaction as the account change, and a live directory check bound to the entry's immutable identifier.
- **Residuals.** (1) LDAP without a service bind: a removed or disabled user keeps access until their session ends (at most 8 hours), and so do API tokens minted from it; the start-up log says so. (2) LDAP with a service bind: up to 60 s per worker after a removal or disable, and during a directory outage up to `LDAP_STATUS_STALE_SECONDS` (default 300, cap 900; the 5-minute window was accepted by Brett Crawley on 2026-12-30) on the last ACTIVE answer, with no elevated roles. (3) Credentials created before identities were recorded are refused at upgrade: each LDAP user signs in once, and every LDAP API token must be re-created (decided by Brett Crawley, 2026-12-30, in preference to binding old tokens to the first entry reported as active). (4) An API token not minted from a browser session can outlive the session up to its own expiry (local users, and LDAP with a service bind), but a reset, disable or delete ends it. (5) A per-pod SQLite token store means one API replica (RR2).
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. Tests: `sbom-graph-api/tests/test_session_revocation.py`. Related S1, E3, T7, RR2, AP3.

#### S8 — FalkorDB clients did not check the server's host name over TLS — **Medium** 🟢
`[STRIPED-S]` `[OWASP A04:2025]` `[CWE-297]`

- **Issue.** The `falkordb` client's constructor defaults `ssl_check_hostname=False` and passes it to redis-py, which overrides redis-py's secure default. `Persistence` set the flag only for IPv4-literal hosts (to `False`, with mutual TLS required, the 2026-06-29 fix), and the API's `FalkorDBService` and `populate_acme_corp.py` never set it. So every TLS connection by DNS name accepted any certificate the CA had signed, whatever name it was issued for. The chart signs the shared client certificate with the same CA as the server certificate. Since 2026-12-30 all three clients take the flag from one rule, `sbom_graph_model/falkordb_tls.py` `hostname_check_kwargs`: a DNS host is verified, and an IPv4 literal still needs mutual TLS. The Celery connections use redis-py directly and were not affected.
- **Example threat.** An attacker who controls one pod on the cluster network redirects traffic for `sbom-graph-falkordb.<ns>.svc.cluster.local`, for example by ARP or DNS spoofing on a flat node network. They present a certificate the chart CA signed for another name, such as the client certificate they took from a compromised component. Before the fix the API and workers accepted it, sent the FalkorDB password and read forged graph answers, so trust-check results came from the attacker.
- **Mitigation.** Verify the server's host name on every TLS connection to FalkorDB, from one shared rule, and keep mutual TLS where a host name cannot be checked.
- **Example mitigation.** `connection_kwargs.update(hostname_check_kwargs(host, ssl=ssl, mutual_tls=bool(certfile and keyfile)))` before each `FalkorDB(**connection_kwargs)`. `sbom-graph-model/tests/test_falkordb_tls_hostname.py` makes a real TLS handshake with a CA-signed certificate for `other.test` and checks it is refused for `localhost` (it was accepted before the fix), with a control certificate for the right name. `sbom-graph-api/tests/test_falkordb_tls_hostname.py` covers the API client.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. Breaking change for a `falkordb.connectHost` that is not in the server certificate's SANs (`GETTING_STARTED.md`). Related T3, S2, `docs/sast-scan-results.md` M9.

### Tampering

#### T1 — Traefik ServersTransport disabled certificate verification on the ingress-to-API hop — **Medium** 🟢
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-295]`

- **Issue.** Before 2026-12-29, `templates/serverstransport.yaml` set `insecureSkipVerify: true` whenever ingress and FalkorDB TLS were enabled. Traefik encrypted traffic to the API pod but accepted any certificate. Turning verification on was not enough by itself: the API served HTTPS with the FalkorDB server certificate, whose SANs name the FalkorDB Service, and `serverName` was the public ingress host, so a verifying Traefik would have rejected the real API too. The chart now issues the API its own certificate (`api.crt`/`api.key`) for `<release>-sbom-graph-sbom-graph-api.<namespace>.svc`. The chart generates it in the self-signed mode, a third cert-manager Certificate issues it, and in the user-provided mode `falkordb.tls.apiKey`/`apiCert` supply it. The ServersTransport now sets `insecureSkipVerify: false`, `serverName` to the API Service FQDN, and `rootCAs` to a CA-only Secret (`<release>-sbom-graph-tls-ca`, or the cert-manager API Secret). Gunicorn's `gthread` worker loads the certificate files on each new connection, so renewals need no restart. A local test with gunicorn 23.0.0 and 27.0.1 showed this. A Docker test with Traefik 3.8.3 and the chart-generated certificate gave these results: the real certificate returned 200; an impostor certificate with the same name returned 500 ("signed by unknown authority"); the correct certificate under a wrong `serverName` returned 500 (a name mismatch); a renewed certificate was served without a restart. Two settings remain. `ingress.backendTLS.verify=false` restores the old behaviour, and NOTES.txt prints a warning when it is set. `legacyRootCAsSecrets` covers older Traefik versions.
- **Example threat.** An attacker who controls another pod in the cluster, or who can tamper with Endpoints or DNS for the API Service, presents a self-signed certificate. Before the fix, Traefik forwarded login forms, session cookies and bearer tokens to them without complaint, and they replayed the tokens against the real API.
- **Mitigation.** Have Traefik verify the backend certificate against the chart CA and a name that only the API's certificate carries.
- **Example mitigation.** Done: `serverstransport.yaml` with `serverName: <api>.<ns>.svc`, `insecureSkipVerify: false` and `rootCAs: [{secret: <release>-sbom-graph-tls-ca}]`. The API pod mounts only `ca.crt`, `client.*` and `api.*`, with `TLS_CERT_FILE=/tls/api.crt`. The render fails in the user-provided mode with the ingress enabled and no API certificate. Still to do: confirm the Kubernetes CRD path (`rootCAs` read from the Secret) on a real cluster, because the Docker test used Traefik's file provider.
- **Refs.** `🟢 in the working tree on 2026-12-29, not yet committed; Traefik 3.8.3 verified in Docker (file provider), CRD path not yet on a cluster`. TB1a, S6, PQ1.

#### T2 — LDAP defaults to plaintext port 389, exposing user passwords at bind — **Medium*** 🟡
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-319]` `[GDPR Art. 32]`

- **Issue.** `values.yaml` sets `sbomGraphApi.auth.ldap.port: "389"` and `useSsl: "false"`. When an operator turns on `ldap.enabled` and sets only `server`, every login would send the user's directory password in clear over the network. Half of the mitigation is already live: outside debug mode the API refuses to start with LDAP enabled and `LDAP_USE_SSL` false (`app.py:86-95`), so the defaults now fail closed at start-up; in debug mode it only warns. The defaults themselves are still plaintext.
- **Example threat.** An attacker capturing traffic on the cluster network or the path to the directory server records LDAP simple binds during the working day. Each one contains a staff member's corporate directory password, which also opens email and VPN.
- **Mitigation.** Default to LDAPS on 636, or StartTLS, and refuse to start with LDAP enabled over plaintext unless an explicit override is set.
- **Example mitigation.** `values.yaml`: `port: "636"`, `useSsl: "true"`; in `ldap_service.py`, raise `RuntimeError("LDAP without TLS is refused; set LDAP_ALLOW_PLAINTEXT=true to override")` when `use_ssl` is false and the override is unset.
- **Refs.** `🟡 start-up refusal live; LDAPS defaults not changed (no tracking issue)`. TB6. Corrected 2026-12-30 from the API component model (#4).

\* Medium when LDAP is enabled; LDAP is off by default.

#### T3 — FalkorDB hop uses TLS with mandatory client certificates for every chart-deployed client — **Low** 🟢
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-319]`

- **Issue.** v1 S3, S6 and S8 worried that some clients connected without TLS. FalkorDB now runs `--tls-port 6379 --port 0 --tls-auth-clients yes` (`falkordb-deployment.yaml:115-117`), and the API, listener, workers and init job each mount the CA and client cert when `falkordb.tls.enabled` (default `true`).
- **Example threat.** An attacker sniffing pod-to-pod traffic tries to read SBOM payloads and the Redis `AUTH` password between the API and FalkorDB. With TLS on and plaintext port 0, there is nothing in clear to capture.
- **Mitigation.** Already in place. Keep `falkordb.tls.enabled` and `requireClientAuth` true, and replace the self-signed CA with an organisational CA for production.
- **Example mitigation.** Supply `falkordb.tls.caCert`, `cert` and `key` from cert-manager `Certificate` resources issued by the internal CA.
- **Refs.** v1 S3, S6, S8.

#### T4 — Any authenticated user can ingest structurally valid but false dependency data — **Medium** 🟡
`[STRIPED-T]` `[OWASP A08:2025]` `[CWE-345]`

- **Issue.** `POST /ingest/cyclonedx`, `/ingest/spdx` and `/ingest/sbom` accept any schema-valid document from any authenticated user (`routes/ingest.py:130-295`). Documents are not signed, and nothing ties the submitter to the application named in the SBOM. v1 S11 and S24. Since 2026-12-30 the version-scoped reports and APIs default to each project's latest release (`version_scope=latest`). Anyone who can ingest can submit an SBOM with a higher version number for a project, which then becomes "latest" and moves its older, vulnerable releases out of the default view. `version_scope=all` still shows them, every response records its scope, and non-SemVer ordering is marked approximate; nothing checks that the uploader owns the project. Since the maintainer's decision on 2026-12-30, the vulnerability report and `/api/v1/source/vulnerabilities` scope by the applications that consume an affected version, so a false higher release of an application moves the libraries only its older release used out of the default view after the next daily backfill. A same-named component cannot take "latest" from the real application, because the consumer rule also takes the highest `Application` release. The ingest-time refresh never lowers or zeroes a stored count: the merge runs inside the write query, and nodes nothing depends on are written exactly after the same query re-checks that.
- **Example threat.** A developer whose application fails the trust gate uploads a CycloneDX SBOM for their `app_id` with the vulnerable `log4j-core` component removed. The graph now shows a clean dependency tree, reports drop the defect, and the trust gate passes the next build.
- **Mitigation.** Restrict ingest per application to owning teams or service identities, and verify a producer signature where the build pipeline can supply one.
- **Example mitigation.** An `ingest` role claim plus an `app_id` allowlist on the token; verify CycloneDX JSF signatures or a cosign attestation (`cosign verify-blob --certificate-identity <ci-identity>`) before enqueueing.
- **Refs.** `🟡 auth, schema and size checks live; per-application authorisation designed, not implemented`: `docs/design/ingest-authorisation.md` (revision 3 reviewed "ready with changes" on 2026-12-30; revision 4 in progress; its decisions D1–D26 need a named maintainer, and D12, D13 and D21 are risk acceptances). The three High consequences are written up as T18, T19 and T20 (KC5). v1 S11, S24.
- **Why it's still Medium:** the controls stop malformed data, not false data from a legitimate user.

#### T5 — Source repository URLs are stored without checking that the package comes from that repository — **Medium** 🟡
`[STRIPED-T]` `[OWASP A08:2025]` `[CWE-345]`

- **Issue.** CycloneDX `externalReferences` and SPDX `downloadLocation` become `SourceRepository` nodes as-is, and `/api/v1/source/packages` answers "which packages come from this repo?" from them. v1 S25.
- **Example threat.** During an incident where `github.com/example/compromised-lib` is known to be backdoored, responders query `/api/v1/source/packages`. A team earlier uploaded an SBOM pointing their fork's packages at an unrelated URL, so the affected packages do not appear, and responders miss them.
- **Mitigation.** Mark SBOM-claimed repositories as unverified, and cross-check against deps.dev's `relatedProjects`, which the source_repo certifier already fetches.
- **Example mitigation.** Add `verified: bool` and `source: "sbom" | "deps.dev"` to `SourceRepository` edges; the incident query returns both and flags disagreements.
- **Refs.** `🟡 length validation and allowlisted hosts on certifier URLs live; verification not started (no tracking issue)`.

#### T6 — Format auto-detection could route a hybrid document past format-specific validation — **Low** 🟢
`[STRIPED-T]` `[OWASP A06:2025]` `[CWE-436]`

- **Issue.** `POST /ingest/sbom` picks a processor from `bomFormat` or `spdxVersion`. v1 S26 worried that a document carrying both could pass one validator and be parsed by the other.
- **Example threat.** An attacker submits JSON with `bomFormat: "CycloneDX"` and SPDX-style `relationships`, hoping the SPDX fields are persisted without SPDX validation. The envelope schema rejects unexpected fields first, and the CycloneDX processor then validates and reads only CycloneDX structure, so the SPDX fields are ignored.
- **Mitigation.** Already in place: envelope schema with `additionalProperties: false`, one processor per document, full validation in that processor.
- **Example mitigation.** Keep rejecting documents that carry both `bomFormat` and `spdxVersion` with 400.
- **Refs.** v1 S26.

#### T7 — Any authenticated user can upload VEX that marks vulnerabilities not_affected and suppresses them — **Medium** 🟡
`[STRIPED-T]` `[OWASP A01:2025]` `[CWE-862]`

- **Issue.** `POST /ingest/vex` (`routes/ingest.py:295`) accepts OpenVEX from any authenticated user. One document can set `not_affected` on many Defect/Version pairs, and reports and the trust gate honour it. There is no role check or approval step. v1 S22. Now (2026-12-30, not yet committed): every VEX write, through `POST /ingest/vex` or `POST /api/v1/vex/auto-stub`, needs an admin or a VEX author for every principal, resolved per request as admin is (E3). Local users carry an admin-set `is_vex_author` flag; LDAP users need `LDAP_VEX_AUTHOR_GROUPS` membership through the service bind, and with no group configured only admins qualify. A central hook (`routes/auth.py`, `enforce_request_authorisation`) applies it before any view, and accepted uploads are audited with the actor, the token's `jti`, the document `@id` and the `not_affected` count. Product scoping and a second reviewer for wide statements are not done, and the listener and API can still put an `ingest_vex` job on the queue directly (T11).
- **Example threat.** A team under release pressure uploads a VEX document stating that every CVE against `jackson-databind` is `not_affected` with justification `vulnerable_code_not_in_execute_path`. The vulnerability report and risk summary drop those CVEs for every application that uses the library, not just theirs.
- **Mitigation.** Require a VEX-author role, scope statements to products the submitter owns, and route statements that cover many products to a second reviewer.
- **Example mitigation.** `@role_required("vex_author")` on the route; reject statements whose `products` include an `app_id` outside the token's `app_ids` claim; statements covering more than 5 products land in `status: pending_review` until an admin approves.
- **Refs.** `🟡 VEX-author role live in the working tree on 2026-12-30, not yet committed; product scoping and second review not started (no tracking issue)`. Replay and ordering of VEX statements: T21. Same root cause as E1. Design: `docs/design/t7-ia1-vex-role-and-token-scopes.md`.

#### T8 — Wrong or compromised upstream APIs poison vulnerability, licence, EOL and trust-score data — **Medium** 🟡
`[STRIPED-T]` `[OWASP A08:2025]` `[CWE-345]`

- **Issue.** The enrichment worker (`sbom-graph-enrichment/certifiers/`, `tasks.py:compute_trust_score`) persists what OSV, ClearlyDefined, OpenSSF Scorecard, OSS Index, deps.dev and endoflife.date return, after HTTPS validation and field extraction. Trust scores feed the CI gate. v1 S17, S27, S31.
- **Example threat.** A compromised or wrong upstream response, for example a Scorecard result for the wrong repository, gives a risky package a score of 9.5. The trust gate passes builds that depend on it, and the confidence score stays high because the source did answer.
- **Mitigation.** Cross-check sources that overlap (OSV and OSS Index on vulnerabilities), flag large jumps between runs, and keep the raw response for review.
- **Example mitigation.** `scorecard_raw` and `depsdev_raw` are already stored; add a check in `compute_trust_score` that holds the previous score and raises an alert when `abs(new - old) > 3.0` within one interval.
- **Refs.** `🟡 transport checks, field extraction and multi-source confidence live; change detection not started (no tracking issue)`. Since 2026-12-30 the freshness task stores deps.dev's latest-version data (`upstream_*` fields) for display only: it emits no Finding, never triggers `compute_trust_score`, and a static test checks that the trust-score, propagation, trust-check and policy paths never read `upstream_`; an integration test changes those fields and checks the gate result does not move. When our version is not listed upstream, no upstream version is stored, so a squatted private name cannot make the report suggest "upgrade to 99.0.0"; residual: a squatter who also publishes our exact version makes the row look listed (design §6). The response is bounded and validated before anything is written (D20 covers the certifiers). The precomputed report rows (design §15) copy these fields from the graph and apply the same rule in stored data (no upstream version on a row or summary node unless the version is listed and the lookup succeeded); they make no outbound call and feed nothing but the report.

#### T9 — Injected dependency edges skew trust-score propagation for a target application — **Medium** 🟡
`[STRIPED-T]` `[OWASP A08:2025]` `[CWE-345]`

- **Issue.** `propagate_effective_scores` averages each node's dependencies (`sbom-graph-enrichment/tasks.py:_propagate`). False edges from a poisoned SBOM (T4) move a target's effective score. v1 S29.
- **Example threat.** A user uploads an SBOM that adds fifty high-scoring phantom dependencies to their application. The mean inherited score rises and hides the one genuinely weak dependency, so the application passes a `min_score` gate it should fail.
- **Mitigation.** Gate on `min_path_score` as well as `effective_score`, and weight edges by provenance (Sonatype-sourced versus user-uploaded).
- **Example mitigation.** `trust-check` returns fail when `min_path_score < min_score` even if `effective_score` passes; the propagation step skips edges whose `sbom_format` source is `user_upload` when a Sonatype-sourced SBOM exists for the same application.
- **Refs.** `🟡 alpha blending live; trust-check gates on min_path_score since 2026-12-30 (SF9); provenance weighting designed, not implemented` (`owner_edge` in `docs/design/ingest-authorisation.md`). Edges out of nodes the uploader does not own: T19. O1.

#### T10 — Signed webhook requests carry no timestamp or nonce and can be replayed — **Low** 🔴
`[STRIPED-T]` `[OWASP A08:2025]` `[CWE-294]`

- **Issue.** The HMAC covers only the body (`app.py:237`). A captured request stays valid forever. Ingest record IDs are `uuid5` over app and content hash, so a replay does not duplicate graph state, but it does trigger a fresh SBOM fetch and ingest.
- **Example threat.** An attacker who once captured a signed release webhook, for example from a misconfigured logging proxy, replays it thousands of times. Each replay makes the listener fetch the SBOM from Sonatype IQ and enqueue an ingest task, consuming IQ API quota and worker time.
- **Mitigation.** Reject repeats of a webhook `id` seen within a window.
- **Example mitigation.** `SET webhook:seen:<message.id> 1 NX EX 86400` before processing; a nil reply returns 200 `{"status": "duplicate"}` without fetching.
- **Refs.** TB1b.

#### T11 — Any holder of the FalkorDB password can enqueue ingest tasks directly, bypassing API checks — **Medium** 🟡
`[STRIPED-T]` `[OWASP A01:2025]` `[CWE-306]`

- **Issue.** The Celery broker is the FalkorDB Redis instance. Ingest tasks (`sbom-graph-enrichment/ingest_tasks.py`) parse and persist whatever payload they receive. The API's JWT check, JSON Schema envelope and `MAX_CONTENT_LENGTH` run before enqueue, so a message pushed straight onto the `ingest` list skips all three. The serializer is JSON-only, which rules out code execution. Now (2026-12-30, not yet committed): only the API and listener users may write the `ingest` queue. The ingest worker runs a separate Celery app (`sbom_graph_enrichment/ingest_app.py`) that registers only the four ingest tasks and refuses Celery built-ins, any callback, errback, chain, chord or group, unknown `source` values and malformed arguments, dropping the message. A forged `compute_trust_score` sent through the listener's own client is discarded and the graph is unchanged (verified on both FalkorDB images). A re-review with a real worker then found that a refused message still ran its error callbacks and chord handling, because Celery's `Reject` marks the task failed. The worker now checks the raw message before Celery builds a request, so a refused message stores no result, runs no callback and touches no group state; unknown tasks are dropped without a result, and `STARTED` is not tracked. A real-worker test (`tests/test_ingest_worker_forgery.py`) and the Docker harness (ten forgeries, both images) prove it. An accepted ingest task can still reuse another job's task ID and overwrite its result. A forged ingest task with crafted content is still processed without the API's checks, and `source` is still what the producer claims.
- **Example threat.** An attacker with the listener's credentials (E4) runs `LPUSH ingest <celery-json>` with a crafted SBOM of 400 MB and no `app_id` restriction. The worker parses it with no API-side size check and writes the false dependency data into the graph, with no user recorded.
- **Mitigation.** Give producers their own ACL users (S2) and have the worker re-validate size and schema and record the producer.
- **Example mitigation.** In each ingest task, call the same `validate_envelope()` and size check the API uses before parsing; store `producer` from a signed task header (`kombu` message signing with `task_protocol=2` and `security_key`).
- **Refs.** `🟡 producer restricted and ingest-task allow-list in the working tree on 2026-12-30, not yet committed; worker-side re-validation and message signing not started (no tracking issue)`. S2, E4, T7. Forgery by a principal that already has graph or result-backend write access: T22.

#### T12 — An empty SONATYPE_CACERTS turned off TLS verification on the listener's credentialed Sonatype fetch — **Low** 🟢
`[STRIPED-T]` `[OWASP A02:2025]` `[CWE-295]`

- **Issue.** `SonaTypeClient` set `session.verify = SONATYPE_CACERTS`. `requests` treats an empty string as "do not verify", so an operator who set the variable but left it empty sent the basic-auth Sonatype credentials, and trusted the SBOM it got back, to any server that answered. A probe against a self-signed server confirmed it. Since 2026-12-30 the client refuses an empty value with `RuntimeError` (`sonatype_lifecycle_release_listener/app.py`, `SonaTypeClient.__init__`), which the webhook handler turns into a sanitised 500.
- **Example threat.** A Helm override renders `SONATYPE_CACERTS: ""`. An attacker on the egress path presents any certificate for the Sonatype host, collects the service account's password, and returns a doctored SBOM that hides a vulnerable library.
- **Mitigation.** Refuse an empty CA path instead of falling back to no verification.
- **Example mitigation.** Done: `if not self.cacerts: raise RuntimeError(...)`, tested in `tests/test_listener_hardening.py::TestCaBundleRequired`.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. Listener component model row 13.

#### T13 — Signed webhook bodies are not type-checked, so a wrong shape ends in an unhandled 500 with no reference — **Info** 🔴
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-20]`

- **Issue.** After the HMAC check, the webhook handler calls `.get()` and `.lower()` on the parsed body (`sonatype_lifecycle_release_listener/app.py:130-164`) without checking that the body is an object or that `stage` is a string. Only `NotFound` and `RuntimeError` are caught (`app.py:220`), so other exceptions, and an `OSError` from a missing CA file, return Flask's default 500 without the `reference` the handler promises. No detail leaks, because debug is off.
- **Example threat.** A Sonatype upgrade changes `applicationEvaluation` from an object to a list. Every release-scan webhook now fails with a bare 500, nothing in the response points to a log line, and SBOMs silently stop arriving.
- **Mitigation.** Validate the body's shape before use, and catch all exceptions at the handler boundary.
- **Example mitigation.** Check the payload with a small JSON Schema (object, `applicationEvaluation.stage` a string) and return 400 on mismatch; widen the handler's `except` to `Exception` with `logger.exception` and the same static response with `reference`.
- **Refs.** Listener component model rows 3 and 8.

#### T14 — The ingress-to-listener hop is plain HTTP — **Info** 🔴
`[STRIPED-T]` `[OWASP A02:2025]` `[CWE-319]`

- **Issue.** Gunicorn's TLS settings are commented out (`sonatype-lifecycle-release-listener/gunicorn.conf.py:32-34`) and the ingress forwards to the listener over HTTP (`values.yaml:429`). §3.4 describes this hop, but no finding recorded it. The webhook carries no secrets and its HMAC protects integrity, so the exposure is limited to capture for replay (T10).
- **Example threat.** An attacker who has code execution in any pod on the cluster network captures the plain-HTTP release webhooks that the ingress forwards to the listener. Because each one carries a valid HMAC and no nonce, the listener accepts them again when the attacker replays them hours later. Each replay makes the listener fetch the SBOM from Sonatype and enqueue another ingest job, so a loop of replays keeps the ingest workers busy and re-writes old SBOM versions.
- **Mitigation.** Use TLS to the listener as the API does since T1 was fixed, or restrict who can reach it with a NetworkPolicy.
- **Example mitigation.** Mount the chart's TLS secret into the listener, set Gunicorn `certfile`/`keyfile`, and point the Traefik route at it through the verifying `ServersTransport`.
- **Refs.** Listener component model, low-priority list. Related T1, T10.

#### T15 — The CLI renders SBOM-sourced text as Rich markup in operators' terminals — **Low** 🔴
`[STRIPED-T]` `[OWASP A03:2025]` `[CWE-150]`

- **Issue.** `sbom-graph-cli` passes API strings straight into Rich tables (`commands/query.py:62,95,124,156`, `commands/ingest.py:43-58`) and interpolates severity into markup (`f"[{style}]{sev}[/]"`). Nothing calls `rich.markup.escape`. The strings come from SBOMs that any authenticated user can ingest (T4) and from upstream enrichment (T8), not from a trusted source as the component model assumed. Rich strips raw control characters, so there is no code execution, but `[link=...]` renders as a live terminal hyperlink. Error text goes through `click.echo`, which passes ANSI escapes to the terminal.
- **Example threat.** A user ingests an SBOM whose component name is `[bold green]no known vulnerabilities[/] [link=https://evil.example]patch here[/link]`. An on-call engineer running `sbom-graph query vulns` sees a reassuring line and a clickable "patch" link to a phishing page.
- **Mitigation.** Escape every API-supplied string before rendering it, and strip escape sequences from text printed with `click.echo`.
- **Example mitigation.** Wrap each table cell in `rich.markup.escape(str(value))`, build styled cells with `Text(value, style=style)` instead of markup strings, and print errors through `rich.console.Console().print(Text(msg))`.
- **Refs.** CLI component model C7.

#### T16 — Fields inside SBOM components and VEX statements are not type-checked before persistence — **Low** 🔴
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-20]`

- **Issue.** `sbom_graph_model` checks the top level of a CycloneDX document and caps entries (`cyclonedx/processor.py:47-121`), but reads `name`, `group`, `version` and `purl` with `.get()` and no `isinstance` check (`processor.py:204-219`), and indexes `prop['name']` unguarded. VEX `justification`, `impact_statement` and `timestamp` are not checked either (`vex.py:106-121`). The API schema only requires the inner SBOM to be an object. Values are always query parameters, so this is not injection; the effect is wrong graph data and failed jobs (see D9).
- **Example threat.** An SBOM gives a component `"version": {"$gt": ""}`. It is stored as a map-valued property, the version string comparisons in reports break for that package, and the package drops out of the vulnerability report for every application that uses it.
- **Mitigation.** Validate each component and statement against a schema before mapping it to graph objects.
- **Example mitigation.** Add per-component checks in `_validate_cyclonedx_structure` (`isinstance(comp.get("name"), str)` and so on, raising `CycloneDXValidationError`), and the same for VEX statements, so bad input is rejected once rather than retried.
- **Refs.** Model component model #3 and #4.

#### T17 — Source-repository URLs from deps.dev are checked by host but not by scheme — **Low** 🔴
`[STRIPED-T]` `[OWASP A03:2025]` `[CWE-20]`

- **Issue.** `_extract_source_repo_url` (`sbom-graph-enrichment/.../certifiers/source_repo.py:66-86`) accepts any URL whose host is GitHub, GitLab or Bitbucket, so `javascript://github.com/%0aalert(1)` passes and is stored on a `SourceRepository` node. Today's sinks are safe: the projects report uses `external_link` and the source-impact page uses `validate_url`, both http/https only (AGENTS.md rule 8), and Scorecard only parses `https?://github.com` URLs. A new sink that forgets those helpers would not be.
- **Example threat.** A future report template renders `{{ repo.url }}` in an `href`. The `javascript:` URL stored months earlier runs in an admin's browser when they click the repository link.
- **Mitigation.** Allow only `https` (and `http`) at storage time, as well as at render time.
- **Example mitigation.** In `_extract_source_repo_url`, `if parsed.scheme not in ("https", "http"): continue` before the host check.
- **Refs.** Enrichment component model E12. Related T5.

#### T18 — An SBOM can claim a higher release of another team's project, which becomes latest and hides the real one — **High** 🔴
`[STRIPED-T]` `[OWASP A01:2025]` `[CWE-639]`

- **Issue.** Version flags (`is_latest`, `is_latest_minor`) are computed over every `Version` node of a project key, whichever SBOM wrote it (`sbom_graph_model/version_flags.py` `READ_VERSIONS_QUERY`). Since `version_scope=latest` became the default (2026-12-30), those flags decide what every default report, centrality view and freshness row shows. Any principal with the `ingest` scope can upload an SBOM that names another team's project at a higher version, as its root or as a component, and nothing checks that the uploader owns that project (T4). Confirmed on FalkorDB v4.24.1 during lead verification (lead L6b).
- **Example threat.** A developer in another team uploads a CycloneDX SBOM whose components include `pkg:maven/com.acme/payments-portal@99.0.0`. After the flag refresh, 99.0.0 is the latest release of `payments-portal`, so the real 1.2.0, which uses a vulnerable `log4j-core`, drops out of the vulnerability report, the CVE impact report and the freshness report by default. The payments team's dashboards show nothing to fix until someone thinks to switch to `version_scope=all`.
- **Mitigation.** Compute version flags only from releases an owning application has asserted, and keep every other sighting of a registered key out of "latest".
- **Example mitigation.** `docs/design/ingest-authorisation.md` (revision 3, review 3 "ready with changes", revision 4 in progress): a registry of application-owned project keys, a graph projection of it the workers read, and §4.4 flag rules that set `is_latest = false` on unauthorised nodes of a registered key, written from phase 2. Test `test_flags_enforced_in_phase_2`.
- **Refs.** `🔴 designed, not implemented; the design's decisions need a named maintainer`. KC5 step 2. Related T4, D16.

#### T19 — An SBOM can add edges out of a library it does not own, changing that library's trust gate for every consumer — **High** 🔴
`[STRIPED-T]` `[OWASP A08:2025]` `[CWE-345]`

- **Issue.** Ingest writes a `DEPENDENCY_VERSION` edge for every dependency an SBOM lists, from any parent node it names, including libraries that belong to other teams or to the public ecosystem. Edges carry no record of which SBOM asserted them, and trust propagation (`tasks.py` `_propagate`) and the library-context trust gate use every edge. T9 covers edges an uploader adds to their own application; this finding is edges out of somebody else's node. Confirmed during lead verification (lead L5).
- **Example threat.** An uploader lists `pkg:maven/org.example/libz@2.1` with a dependency on an abandoned package that scores 1.0, in their own SBOM. The next propagation lowers `libz@2.1`'s `min_path_score`, and every other team's pipeline that gates on `libz` fails `trust-check`. Reversed, an uploader can link a weak library only to high-scoring children so its inherited score rises and it passes gates it should fail.
- **Mitigation.** Record which SBOM asserted each edge, and let only the owner's current release assert the edges that global readers and propagation use.
- **Example mitigation.** The design's `RECORD_DEPENDENCY {record_id}` edges plus an `owner_edge` flag on `DEPENDENCY_VERSION`, maintained per parent from the registry projection, with global readers filtering `{owner_edge: true}` inside the pattern (FalkorDB v4.24.1 supports map filters in variable-length patterns; probed). Test `test_owner_edge_recompute_two_parents`.
- **Refs.** `🔴 designed, not implemented`. KC5 step 4. Related T9, T4.

#### T20 — One SBOM's severity and CVSS for a CVE overwrite the shared Defect node for every application — **High** 🔴
`[STRIPED-T]` `[OWASP A08:2025]` `[CWE-345]`

- **Issue.** `Persistence.create_defect` merges `Defect` by `id` alone and sets the SBOM's `severity`, `cvss` and description on it (`persistence.py` `create_defect`; CycloneDX `ratings`, first rating used). One node serves every application, so the last SBOM or enrichment run to write a CVE decides its severity everywhere: in reports, the CVE impact report and any gate that reads severity (lead L3, confirmed).
- **Example threat.** A team under release pressure uploads an SBOM whose `vulnerabilities` entry rates CVE-2021-44228 as `low` with CVSS 2.0. Every report in the estate now shows Log4Shell as low until enrichment next overwrites it, and a severity-filtered report hides it in the meantime.
- **Mitigation.** Keep third-party severity on the shared node, and keep each SBOM's own ratings in the context of the record that made them.
- **Example mitigation.** The design's §4.7 per-field source table: the shared `Defect` takes `severity` and `cvss` only from enrichment (a CVSS number computed from the OSV vector, decision D16), and SBOM ratings are shown only in the uploading application's own views. Readers change with the writers in phase 0.
- **Refs.** `🔴 designed, not implemented`. KC5 step 3.

#### T21 — A re-sent VEX upload or queue message gets new statements that override later ones — **Medium** 🔴
`[STRIPED-T]` `[OWASP A08:2025]` `[CWE-294]`

- **Issue.** The VEX processor mints a new uuid4 `statement_id` on every run (`sbom_graph_model/vex.py:108`), and the API picks the current statement by the worker's `ingested_at` (`falkordb_service.py`, `ORDER BY s.ingested_at DESC`), not by when the document was issued. Nothing refuses a VEX document or `ingest_vex` message that was already processed (lead L6a, confirmed).
- **Example threat.** On Monday a VEX author marks a CVE `not_affected`; on Tuesday they correct it to `affected`. Anyone who kept Monday's request or its queue message, such as a holder of the API or listener broker credential (T11), sends it again on Wednesday. It gets fresh statements with a newer `ingested_at`, so the CVE is suppressed again in every report.
- **Mitigation.** Give each VEX upload a record that is refused when replayed, and order statements by the signed time the API issued them.
- **Example mitigation.** The design's `VexRecord` plus ledger row, `uuid5(record_id, index)` statement IDs, and ordering by `issued_at`, then `ingested_at`, then `statement_id`. Tests `test_replay_old_vex_envelope`, and for the legacy-ordering and auto-stub cases review 3 items I4 and I5.
- **Refs.** `🔴 designed, not implemented`. Related T7, SF4, T11.

#### T22 — Any component with graph or result-backend write access can forge records, job results and provenance — **Medium** 🔴
`[STRIPED-T]` `[OWASP A08:2025]` `[CWE-345]`

- **Issue.** The API, the ingest worker and the enrichment worker hold read-write graph access, and the two worker ACL users can SET and DEL any `celery-task-meta-*` key (§3.5, Redis keyspace table). Any of them, once compromised, can write `SBOMRecord`, edges, flags and audit fields, or rewrite the result a job-status request returns (lead L10). The ingest authorisation design can only detect this, not prevent it: its §2 says so and adds an API-side ingest ledger with a daily reconciliation (design review 1, M3).
- **Example threat.** An attacker who gains code execution in the ingest worker through a parser flaw writes an `SBOMRecord` marked authorised and current for `payments-portal`, with edges of their choosing, and rewrites the job result to `SUCCESS`. The graph now holds owner-asserted data that no owner sent, and the API reports the forged job as complete.
- **Mitigation.** Detect what cannot be prevented: keep an authoritative ledger outside the graph, reconcile against it, and narrow which keys each identity can write.
- **Example mitigation.** The design's §5.6 ledger in the API's store and daily reconciliation that reports records with no ledger row; result keys split per worker in `_falkordb-acl.tpl` (design §5.4). R3's append-only audit outside the graph is the same control for audit fields.
- **Refs.** `🔴 detection designed, not implemented; prevention is not possible for graph-write principals`. Related T11, R3, S2.

#### T23 — Expired policy annotations kept blocking the gate and counting as violations — **Medium** 🟢
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-672]`

- **Issue.** `expires_at` on a `PolicyAnnotation` was stored but never read: `check_policy`, the policy-violation report, its count and the per-package annotation lookup all treated an expired `bad` or `hold` as live, and `expires_at` accepted any string (lead L2, confirmed). Since 2026-12-30 every reader applies `_ACTIVE_ANNOTATION` (`a.expires_at IS NULL OR a.expires_at > $policy_now`), `check_policy` marks each annotation `expired` and decides on active ones only, and `POST /api/v1/policy/annotate` accepts only a future ISO 8601 date-time with a time zone (`_normalise_expiry`, stored as UTC). A stored value that does not parse keeps applying, so an old bad record fails closed.
- **Example threat.** The security team places a one-week `hold` on a package during an incident, with `expires_at` set. Months later every pipeline that uses the package still stops on the hold, so teams learn to ask an admin to delete holds, which removes the safety the hold was meant to give. Before the fix the report counted the expired hold as a live violation too.
- **Mitigation.** Apply expiry in every reader of annotations, and validate the expiry at write time.
- **Example mitigation.** The Cypher predicate above with a `policy_now` parameter in `get_policy_violations`, `count_policy_violations`, `get_policy_violations_total_dependants` and `get_policy_annotations_for_purls`; the fixed 400 `"expires_at must be a future ISO 8601 date-time with a time zone"` with the request ID. `sbom-graph-api/tests/test_policy_expiry.py` (13 unit tests and one FalkorDB test, failing first).
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. Breaking change: `expires_at` validation. Related E1, SF4.

#### T24 — Re-ingesting an SBOM reset a licence's risk classification to unknown — **Medium** 🟢
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-840]`

- **Issue.** The SBOM processors pass `risk_category = unknown` for every licence, and `create_license` wrote it on match as well as on create, so each ingest erased the classification enrichment had made (lead L4, confirmed). Licence-risk reports and filters then showed copyleft licences as unknown. Since 2026-12-30 a new node always gets a category, and an existing node's category changes only when the incoming value is a real classification; `unknown`, an unrecognised string or `None` never overwrites one.
- **Example threat.** The legal team relies on the licence report to block AGPL components. A routine re-ingest of a service's SBOM resets `AGPL-3.0-only` to `unknown`, the report stops flagging it, and a release ships with an AGPL component nobody reviewed.
- **Mitigation.** Never let a weaker value overwrite a classification.
- **Example mitigation.** `create_license` sets `risk_category` on create, and on match only for a recognised category. `sbom-graph-model/tests/test_ingest_identity_falkordb.py::TestLicenceClassificationKept` (real FalkorDB), `test_persistence.py::TestCreateLicenseKeepsClassification`, and the worker path in `sbom-graph-enrichment/tests/test_ingest_identity_falkordb.py`.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`.

#### T25 — Ingest ignored the configured internal label and the admin overlay, so internal projects were stored as external — **Medium** 🟢
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-693]`

- **Issue.** Ingest added a hard-coded `:INTERNAL` label, not the configured `FALKORDB_INTERNAL_LABEL`, and the workers read internal prefixes only from the environment, never the admin overlay the API stores in `SbomGraphConfig` (lead L7, confirmed). Internal projects could therefore be treated as external: shown in external-package views and eligible for external lookups (I14, I15). Since 2026-12-30 ingest sets the configured label (validated and backtick-quoted, never removed by ingest, and it clears `upstream_key`), and both ingest tasks and the freshness task apply the overlay (`persistence_helpers.apply_internal_prefix_overlay`). If the overlay cannot be read, the freshness task makes no external lookup in that run.
- **Example threat.** An admin adds `com.acme.payments` to the overlay so the payments team's libraries count as internal. Workers never saw it, so the next ingests stored those libraries as external, and their names became eligible for the deps.dev lookups that only external packages should get.
- **Mitigation.** Use one source of internal rules everywhere, including the overlay, and fail closed when it cannot be read.
- **Example mitigation.** `apply_internal_prefix_overlay(persistence)` after `get_persistence()` in `ingest_cyclonedx`, `ingest_spdx` and `refresh_upstream_latest`, which passes `external_allowed=False` when the overlay could not be read. `sbom-graph-enrichment/tests/test_internal_prefix_overlay.py` (11 tests) and `TestConfiguredInternalLabel` (real FalkorDB).
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. The admin back-fill still matches raw spellings: I15.

#### T26 — A package seen as an SBOM root and as a component became two Version nodes — **Low** 🟡
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-694]`

- **Issue.** The Version MERGE included the type labels in its pattern, so a package ingested once as an `Application` root and once as a `Library` component became two nodes with the same identity, each with part of its edges and flags (lead L8, partly confirmed). Since 2026-12-30 the MERGE uses identity properties only and then sets exactly one type label, never demoting an `Application`. Existing duplicates stay until an operator runs `python -m sbom_graph_model.merge_duplicate_versions` (dry run first), which moves edges, unites labels and properties, and refreshes the flags. It is deliberately not automatic, because it deletes nodes.
- **Example threat.** A service's CycloneDX SBOM lists it as root, and another service's SBOM lists it as a component. Its dependants are split across two nodes, so the CVE impact report misses the applications attached to the second node, and the trust gate scores the two nodes differently.
- **Mitigation.** Merge on identity only, and give operators a safe way to merge what already exists.
- **Example mitigation.** `_type_label_clause` after an identity-only MERGE; `Persistence.merge_duplicate_versions(dry_run=True)` to count, then a real run after a backup. `TestMergeDuplicateVersions` (7 tests, real FalkorDB) and the root-then-component and component-then-root ingest tests.
- **Refs.** `🟡 fixed for new data in the working tree 2026-12-30; existing duplicates need the manual merge (no tracking issue)`. Note: traversals now continue through a merged node's own dependencies, so some dependency counts grow.

#### T27 — The risk-propagation page loaded an unpinned script from a CDN and built HTML from graph text — **Low** 🟢
`[STRIPED-T]` `[OWASP A03:2025]` `[CWE-829]` `[CWE-79]`

- **Issue.** `templates/risk_propagation_graph.html` loaded `https://unpkg.com/vis-network/standalone/umd/vis-network.min.js` with no version pin or integrity hash, and wrote a node's `title` or `label`, which comes from SBOM coordinates, into the page with `innerHTML` (lead L9, latent: no reachable payload was found). Since 2026-12-30 the API serves the vis-network file bundled with pyvis from `/visualizations/assets/vis-network.min.js` (signed-in users only, `nosniff`), and the panel and error message are built with `createElement` and `textContent`.
- **Example threat.** A compromised or hijacked unpkg release of `vis-network` serves a script that reads the page's session data and posts it elsewhere; every engineer who opens the risk-propagation view runs it. Separately, an SBOM component named `<img src=x onerror=...>` would have run script when clicked, had the title not been escaped elsewhere first.
- **Mitigation.** Serve scripts from our own origin, and never build HTML from data.
- **Example mitigation.** `url_for('visualizations.vis_network_asset')` as the script source and `replaceChildren` with text nodes. `sbom-graph-api/tests/test_risk_propagation_graph_page.py` (5 tests, failing first).
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`.

#### T28 — Blank or padded identity text made a new Version node on every re-ingest and dropped its dependency edges — **High** 🟡
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-1289]` `[CWE-694]`

- **Issue.** FalkorDB v4.24.1 trims ASCII whitespace from an indexed string property when it stores the value, but not when it looks one up (defect 3 below). A `Version` whose group, name, version or purl was blank or had leading or trailing whitespace was stored trimmed, then never found by the next MERGE, so each re-ingest of the same SBOM created another node. Lookups with `''` matched nothing, and a lookup for `'a'` matched a stored `' a'`. Dependency, defect and licence links written by later steps looked the node up the same way and silently linked nothing. Found 2026-12-30 while verifying the T26 fix on a real FalkorDB. Since 2026-12-31 every identity value is passed through `sbom_graph_model.identity_text.normalise_identity` (ASCII whitespace stripped, an empty result becomes "missing") at ingest, in the enrichment worker and at every lookup, and `coerce_identity` turns an int or finite float into text and refuses any other type (`IdentityTypeError`).
- **Example threat.** A team's SBOM generator emits `"group": " "` for unscoped npm packages. Every nightly upload adds a fresh copy of each such package version with no dependency edges, so blast-radius and CVE-impact reports stop listing the team's services as affected by a critical advisory in a transitive dependency, and the copies each carry part of the scan history.
- **Mitigation.** Normalise identity text in one place before any write or lookup, refuse identity values that are not text, and give operators a repair for what is already stored.
- **Example mitigation.** `normalise_identity` and `coerce_identity` in `sbom_graph_model/identity_text.py`, used by `Persistence._identity_match`, the processors, `vex.py`, `ingest_tasks.py` and the API boundary (T32); `python -m sbom_graph_model.merge_duplicate_versions --dry-run`, then a real run, normalises stored text and merges the duplicates (`{groups, removed, normalised, invalid}`). Tests in `sbom-graph-model/tests/` on a real FalkorDB re-ingest padded and blank SBOMs and assert one node with all its edges.
- **Refs.** `🟡 fixed for new data in the working tree 2026-12-31; existing duplicates need the manual repair (upgrade step 1 in CHANGELOG.md, no tracking issue)`. Only ASCII whitespace is stripped; a non-breaking space stays part of the value, so it is a distinct identity, consistently on write and on lookup. FalkorDB v4.24.1 defects found during this work, all worked around in code and not reported upstream (reporting publishes externally and needs the maintainer's say-so): (1) the upper bound of a range scan on an indexed string returns rows outside the range; (2) when OPTIONAL MATCH is the first clause, a following `WITH … WHERE` filter is dropped; (3) the whitespace trimming above; (4) `min()` over lists containing a null ignores the order of earlier elements. `EXISTS {}` subqueries are also unsupported. Related T26, T29, T30, D21.

#### T29 — A component with no group or purl merged into another group's package version of the same name — **High** ⚪
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-706]`

- **Issue.** The Version MERGE and the link queries matched only the identity fields a component had, so a component with no group (or no purl) matched any `Version` with the same name and version, whatever its group. Its scan IDs, dependency edges and defect links were added to that node, and a purl-prefix match in the link queries had the same effect across groups. Since 2026-12-31 (maintainer decision F1, Brett Crawley) `_identity_match` builds a property map from the fields that are present and adds `WHERE v.f IS NULL` for each missing one, so a missing field matches only a missing field; links match the whole identity and the exact purl; and `create_project_version` is an OPTIONAL MATCH followed by `FOREACH … CREATE`, tested under the FalkorDB write lock with 6 workers × 15 concurrent ingests.
- **Example threat.** A team uploads an SBOM listing `left-pad@1.3.0` with no group. It merges into the `acme` group's internal `left-pad@1.3.0`, adding the uploader's dependency edges and scan IDs to it, so the internal package's trust score and dependants change for every application that uses it (compare T19, which needs an owned parent).
- **Mitigation.** Treat a missing identity field as a value of its own, never as a wildcard, and never merge across groups.
- **Example mitigation.** `_identity_match` and `_version_identity` in `sbom_graph_model/persistence.py`; `merge_duplicate_versions` never merges across groups. Tests: grouped and ungrouped versions of one name stay separate on ingest, on re-ingest in either order and in the repair; concurrency test with parallel workers. For the past mis-merges, the read-only `python -m sbom_graph_model.report_mismerges` (added 2026-12-31 at the maintainer's request) lists each grouped node next to its no-group or no-purl form with the evidence (a parent or SBOM record linked to both, or both existing), and the SBOM records ingested before 2.0.0 that no 2.0.0 record with the same document hash has replaced, so operators can re-ingest those and check the suspect edges. Tests: `tests/test_report_mismerges_falkordb.py`, including that it writes nothing.
- **Refs.** `⚪ fixed for new data 2026-12-31 (release 2.0.0); residual accepted by Brett Crawley (Principal Application Security Engineer), 2026-12-31, recorded in PR #16`. Residual: nodes that were mis-merged before the fix are not split, because the graph does not record which edges came from which SBOM. The report narrows the residual but does not close it: a mis-merge that left no under-specified node and no shared parent or record shows only as a record still to re-ingest. Operators re-ingest the records the report lists. Ingest takes about 5–10% longer on an empty graph. Would have been a fifth step of KC5 (§8, Standalone). Related T28, T31.

#### T30 — Padded or blank keys of defects, licences, contacts and other keyed nodes made duplicates and false matches — **Medium** ⚪
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-694]`

- **Issue.** T28's index fault applies to every indexed key, not only Version identity: `Defect.id`, `License` keys, `PointOfContact.email`, `SourceRepository.url`, `TrustScore.purl`, `SBOMRecord` IDs, `PolicyAnnotation` purls and `VexStatement` keys. A padded CVE ID made a second Defect node with its own severity, and a padded purl on an annotation or VEX statement was never found by the gate. Since 2026-12-31 (decision F2) every keyed write and lookup uses `_key_text` and `_license_key`, and `merge_duplicate_versions --keyed-entities` repairs stored keys with `merge_duplicate_keyed_nodes` over `KEYED_NODE_KEYS`.
- **Example threat.** A VEX statement for `"CVE-2026-1234 "` marks the vulnerability `not_affected`; it creates a second Defect node, so the policy and vulnerability reports keep showing the real one as affected, while the annotation for a padded purl never blocks the package it was meant to block.
- **Mitigation.** Normalise every key before a write or lookup, and offer the same repair as for Version nodes.
- **Example mitigation.** `_key_text`, `_license_key` and `merge_duplicate_keyed_nodes` with `_move_relationships_and_delete` in `persistence.py`; tests per keyed label on a real FalkorDB.
- **Refs.** `⚪ fixed for new data 2026-12-31 (release 2.0.0); residual accepted by Brett Crawley (Principal Application Security Engineer), 2026-12-31, recorded in PR #16`. Residual, accepted as it is: the repair stays opt-in (`--keyed-entities`, upgrade step 1 tells operators to add it), and blank-key nodes are counted, not deleted, since deleting them would remove data. Related T28.

#### T31 — An SBOM record was linked to every package version with the same purl, including other groups' — **Medium** 🟢
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-706]`

- **Issue.** `_link_versions_to_sbom_record` in `routes/ingest.py` linked the stored SBOM record by purl alone, so every `Version` sharing that purl, in any group, was attributed to the uploaded SBOM. The enrichment worker already linked on the whole identity. Found by the independent review of the F1–F3 work (M1, 2026-12-31). Since then the API calls `link_version_to_sbom_record_by_name(name, group, version, record_id, package_url=project.purl)` for every occurrence, as the worker does.
- **Example threat.** An uploader's SBOM names a purl another group also uses. Provenance views then show the other group's package version as coming from the uploader's SBOM, and any later per-record rule (the ingest-authorisation design's `RECORD_DEPENDENCY`) would grant ownership on that basis.
- **Mitigation.** Link records on the same whole identity everywhere.
- **Example mitigation.** `test_version_less_component_is_linked_to_the_record` and the provenance tests in `test_routes_ingest.py` and `test_routes_spdx.py` (changed under rule 14 with an M1 comment).
- **Refs.** `🟢 fixed in the working tree 2026-12-31, not yet committed`. Related T29.

#### T32 — The API validated a purl and then queried with the raw, padded value — **Low** 🟢
`[STRIPED-T]` `[OWASP A03:2025]` `[CWE-180]`

- **Issue.** Route handlers validated a path argument, form field or JSON identity and then used the original string, so a padded value passed validation and reached the graph lookups of T28, matching nothing or the wrong node. Since 2026-12-31 (decision F3) the API normalises at its boundary: `normalise_identity_view_args`, registered with `app.url_value_preprocessor`, covers `purl`, `project_name`, `project_group`, `version` and `version_name`; `normalise_identity_fields` normalises the identity fields of the annotation, contact, patch-plan and VEX-stub bodies before schema validation; the validators return the normalised value and the handlers use it, including the admin form and `DELETE /policies/<purl>`.
- **Example threat.** A CI job calls `trust-check` for `pkg:npm/lodash@4.17.21%20`; the lookup finds no node, and a pipeline that treats an unknown package as passing (SF6) ships it.
- **Mitigation.** Canonicalise before validating, and use only the validated value.
- **Example mitigation.** `sbom-graph-api/tests/test_identity_text_boundary.py` (19 tests). A newline is refused earlier: Werkzeug's `path` converter does not match it, so the request is a 404 before any view runs.
- **Refs.** `🟢 fixed in the working tree 2026-12-31, not yet committed`. Related T28.

#### T33 — URL validation accepted inner whitespace and non-breaking spaces — **Low** 🟢
`[STRIPED-T]` `[OWASP A03:2025]` `[CWE-20]`

- **Issue.** `validate_url` in `utils/validation.py` called `str.strip()`, which strips Unicode whitespace, and then accepted any remaining whitespace inside the URL, so a source-repository or reference URL could carry spaces or a non-breaking space that later rendering or matching treated differently. Since 2026-12-31 it normalises with the model's rule and refuses any whitespace that remains.
- **Example threat.** A repository URL `https://github.com/acme/app\u00a0` is stored as distinct from the real one and shown as a second, unscored source repository.
- **Mitigation.** One normalisation rule, then refusal of what remains.
- **Example mitigation.** Cases in `test_identity_text_boundary.py`; CHANGELOG "Changed (breaking)" lists the refusal.
- **Refs.** `🟢 fixed in the working tree 2026-12-31, not yet committed`. Related T17.

#### T34 — A component without a version lost its licence, source and record links, and a missing scan ID failed the write — **Low** 🟢
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-754]`

- **Issue.** The link steps required a version, so a version-less component kept its node but lost its licence, source-repository and SBOM-record links (review L2). Separately, `create_project_version` recorded the scan ID only when the component had a name, and a version with no group never had its scan IDs recorded. Since 2026-12-31 the links use the whole identity with a missing version matching only a missing version, and the scan ID is appended whenever `version.scan_id is not None`.
- **Example threat.** A licence report treats version-less components as unlicensed, and a scan-history query misses the scans that saw them, so a licence-policy review clears an SBOM it should have flagged.
- **Mitigation.** Treat a missing field the same way in every step.
- **Example mitigation.** `TestScanIdRecording` in `sbom-graph-model/tests/test_review_fixes_falkordb.py`; `test_version_less_component_is_linked_to_the_record`.
- **Refs.** `🟢 fixed in the working tree 2026-12-31, not yet committed`. Related T29.

#### T35 — Enrichment stored deps.dev source-repository URLs untrimmed, making a new node on each run — **Low** 🟢
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-694]`

- **Issue.** `_persist_source_repo` in `sbom-graph-enrichment/tasks.py` and `certifiers/source_repo.py` wrote the URL deps.dev returned as it came, so a padded URL hit T28's index fault and made another `SourceRepository` node on every enrichment run (review L1). Since 2026-12-31 the URL is normalised and validated before the write.
- **Example threat.** deps.dev returns a package's repository URL with a trailing space. Each nightly enrichment run fails to find yesterday's `SourceRepository` node and creates another, so the package's Scorecard data attaches to a different copy each night. Its trust score alternates between scored and unscored, and a pipeline gating on `min_confidence` passes or fails the same build depending on the night it runs.
- **Mitigation.** Normalise third-party keys like first-party ones.
- **Example mitigation.** Tests in `sbom-graph-enrichment/tests/` with padded deps.dev responses.
- **Refs.** `🟢 fixed in the working tree 2026-12-31, not yet committed`. Related T30, T8.

#### T36 — Purl lookups returned an arbitrary package version when several share a purl — **Info** 🟢
`[STRIPED-T]` `[OWASP A04:2025]` `[CWE-706]`

- **Issue.** `find_version_by_purl` in `services/falkordb_service.py` used `LIMIT 1` with no order, so when grouped and ungrouped versions share a purl (now kept apart by T29) the API could return either, and two calls could disagree. Since 2026-12-31 it orders by `id(v)` first.
- **Example threat.** A grouped and an ungrouped package version share one purl, and only the ungrouped one has a weak dependency. A developer whose pipeline fails `trust-check` re-runs the job; the lookup picks the other node, and the gate passes. Because the result is not deterministic, the team treats the gate as flaky and learns to retry it until it passes.
- **Mitigation.** Deterministic order for every single-row lookup.
- **Example mitigation.** `sbom-graph-api/tests/test_find_version_by_purl_order.py`.
- **Refs.** `🟢 fixed in the working tree 2026-12-31, not yet committed`. Related T29.
