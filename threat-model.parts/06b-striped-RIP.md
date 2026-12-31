### Repudiation

#### R1 — Deleting a policy annotation left no record of who deleted it or what it said — **Medium** 🟢
`[STRIPED-R]` `[OWASP A09:2025]` `[CWE-778]`

- **Issue.** Before 2026-12-30, `DELETE /api/v1/policy/annotate/<id>` and the admin page's `DELETE /admin/policies/<purl>` ran `DETACH DELETE` and returned. There was no log line and no tombstone, so the annotation, its `created_by` and the deleter's identity were lost. API-created annotations also recorded `created_by: "api"` rather than the user. Both delete paths now tombstone instead, in one write. They remove the `HAS_POLICY` edge, relabel the node `DeletedPolicyAnnotation`, add `deleted_by`, `deleted_at` and `package_url`, and link it with `HAD_POLICY`. Every reader, including `check_policy`, matches only `HAS_POLICY` to `:PolicyAnnotation`, so a tombstone cannot affect a verdict and no reader needs a filter it could forget. The API now records the caller as `created_by`. Creates, deletes and refused deletes go to the `sbom_graph_api.audit` logger with the actor, annotation ID, package, type and creator. Values are written with `repr()`, so a newline in a value cannot forge a log line. Integration tests against FalkorDB v4.18.11 confirm that a tombstone keeps type, justification, creator, deleter and time, and that the gate then returns `pass`.
- **Example threat.** A user deletes a `bad` annotation that a security engineer placed on a malicious package. Builds start passing again. Before the fix, nobody in the incident review could tell who removed the block, when, or what it said.
- **Mitigation.** Soft-delete with `deleted_by` and `deleted_at`, and log the action.
- **Example mitigation.** Done: `FalkorDBService.delete_policy_annotation()` and `remove_policy_annotation()` run `DELETE r REMOVE a:PolicyAnnotation SET a:DeletedPolicyAnnotation, a.deleted_by = $actor, a.deleted_at = $now CREATE (v)-[:HAD_POLICY]->(a)`. Each deletion then writes an audit line such as `policy_annotation_deleted actor='sec' annotation_id='…' created_by='sec' type='bad' purl='pkg:…'`. The audit log still reaches only pod stdout, and the tombstone lives in the same FalkorDB that every component can write (R2, S2, R3). `Persistence.delete_policy_annotation()` in `sbom-graph-model` still hard deletes, but no service calls it.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. `tests/test_policy_annotation_delete.py`, `tests/test_policy_tombstone_integration.py`; E2, R2.

#### R2 — Security-relevant actions are logged without the acting user and only to pod stdout — **Medium** 🔴
`[STRIPED-R]` `[OWASP A09:2025]` `[CWE-778]` `[SOC 2 CC7.2]`

- **Issue.** The ingest log line (`routes/ingest.py:107-112`) records `record_id`, `job_id` and task but not the user. VEX upload, annotation create, token create and revoke log no actor either. Logs go to stdout only; the chart ships no log pipeline and the repo defines no retention. Until 2026-12-30 the API's INFO records were not written at all under gunicorn, because nothing configured the root logger and Python's fallback handler prints WARNING and above only. That included the R1 audit lines. `logging_setup.configure_logging()` now installs a handler at `LOG_LEVEL` (default INFO), adds a request ID to each line, and masks secrets in every record.
- **Example threat.** After a bad VEX upload (T7) suppresses CVEs across the estate, investigators look for who uploaded it. The graph's `source_document` names the file but the logs hold no username, and pod logs from three weeks ago have already rotated away.
- **Mitigation.** Emit one structured audit event per security-relevant action with actor, action, target and outcome, and ship it off-cluster with a defined retention.
- **Example mitigation.** A helper `audit(action, target, outcome)` that logs JSON `{"event": "audit", "actor": get_current_user(), "action": "vex_upload", "target": record_id, "outcome": "accepted"}` to a dedicated `sbom_graph.audit` logger, collected by the operator's log agent with 1-year retention.
- **Refs.** STR·R2, STR·R5, STR·R7.

#### R3 — Audit fields live in the graph that every component can rewrite — **Low** 🔴
`[STRIPED-R]` `[OWASP A09:2025]` `[CWE-653]`

- **Issue.** `created_by` on annotations and `source_document` on VEX statements are graph properties. Every component holds the shared FalkorDB credential (S2), so any compromised component can rewrite them.
- **Example threat.** An attacker in the enrichment worker pod runs `MATCH (a:PolicyAnnotation) SET a.created_by = 'security-team'` to make their own bad annotations look authorised. The UI and API then show a false author.
- **Mitigation.** Keep the authoritative audit record outside FalkorDB (R2), and limit write rights per component (S2).
- **Example mitigation.** The audit events from R2 become the source of truth; a weekly job compares graph `created_by` values with the audit log and alerts on mismatches.
- **Refs.** S2, R2.

#### R4 — The login username is logged unvalidated, so CR/LF can forge log lines in LDAP mode — **Low** 🔴
`[STRIPED-R]` `[OWASP A09:2025]` `[CWE-117]`

- **Issue.** `/auth/login` does not run `validate_username` before LDAP authentication (`routes/auth.py:403`), and `ldap_service.py:160` logs `"LDAP authentication failed for user %s"` with the raw value. The log format is plain text (`logging_setup.py`), and the redaction layer masks secrets but does not escape newlines. No credentials are needed; only LDAP mode is affected.
- **Example threat.** An attacker posts `username=x%0d%0a2026-12-30 10:00:00 INFO sbom_graph_api.audit annotation_delete actor=alice` to the login form. The audit log now shows a forged line blaming another user for a deletion.
- **Mitigation.** Validate the username before use, and escape control characters in everything the log formatter writes.
- **Example mitigation.** Call `validate_username(username)` at the top of `login()` and return the generic failure on error; in `configure_logging`, use a formatter that replaces `\r` and `\n` with `\\r` and `\\n`, as the listener's `ContextFormatter` does.
- **Refs.** API component model #16 (its claim that usernames are not logged was false). Related R2, P2.

#### R5 — The listener's error reference and webhook IDs never reached its logs — **Low** 🟢
`[STRIPED-R]` `[OWASP A09:2025]` `[CWE-778]`

- **Issue.** The webhook handler returned a `reference` (its `request_id`) and logged it, with `webhook_id` and `public_id`, only as `extra=` fields. Neither `logging.conf` nor the fallback format printed extra fields, so the reference given to a caller could not be found in any log, which defeated the mitigation for I8. Since 2026-12-30, `log_context.ContextFormatter` appends those fields, escaped and truncated, in both configurations.
- **Example threat.** Sonatype reports that release webhooks fail with reference `3f2b…`. The on-call engineer searches the listener's logs for it and finds nothing, so a broken Sonatype integration goes undiagnosed for days.
- **Mitigation.** Render the correlation fields in every log line that carries them.
- **Example mitigation.** Done: `class=sonatype_lifecycle_release_listener.log_context.ContextFormatter` in `logging.conf`, tested in `tests/test_listener_hardening.py::TestContextInLogs`.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. Listener component model row 9. Related I8, R2.

### Information Disclosure

#### I1 — Every authenticated user can read the whole graph, including internal projects, contacts and blast radius — **Medium** 🔴
`[STRIPED-I]` `[OWASP A01:2025]` `[CWE-200]` `[GDPR Art. 25]`

- **Issue.** Read routes (`/api/v1/blast-radius`, `/patch-plan`, `/package/<purl>`, `/sbom/<record_id>`, reports) require authentication only. There is no team or application scoping, so every LDAP user who can log in sees every internal project, its vulnerabilities and its contacts. v1 S21.
- **Example threat.** A contractor with a standard account calls `/api/v1/analysis/remediation-priorities` and `/patch-plan/<defect>` and gets a ranked list of internal applications with unpatched critical CVEs, plus the owning team's emails. That is a target list for an intrusion.
- **Mitigation.** Restrict LDAP sign-in to a group (`requireGroupMembership`), and add application-level read scoping for sensitive views.
- **Example mitigation.** `values.yaml`: `ldap.requiredGroup: "cn=sbom-graph-users,..."`, `requireGroupMembership: true`; a `team` claim filters `blast-radius` and `patch-plan` to applications the team owns, with admins unfiltered.
- **Refs.** v1 S21; PRV·Dd.

#### I2 — Secrets reach most pods as environment variables and may be set inline in Helm values — **Medium** 🟡
`[STRIPED-I]` `[OWASP A02:2025]` `[CWE-526]` `[CIS-K8s 5.4.1]`

- **Issue.** `FALKORDB_PASSWORD`, `SONATYPE_PASSWORD`, `WEBHOOK_SECRET` and the API keys are injected via `secretKeyRef` env vars. `values.yaml` accepts inline values (`falkordb.password`, `sbomGraphApi.secrets.*`). The API alone supports file or AWS Secrets Manager CSI delivery (`sbomGraphApi.secrets.delivery`). v1 D4.
- **Example threat.** An operator sets `falkordb.password` in a values file committed to a deployment repo. Anyone with read access to that repo, or to `helm get values` output in CI logs, now has the FalkorDB credential.
- **Mitigation.** Extend file and CSI delivery to every component, and fail rendering when secret values are set inline outside development.
- **Example mitigation.** In each template: `{{- if and .Values.falkordb.password (not .Values.global.allowInlineSecrets) }}{{ fail "set falkordb.existingSecret, not an inline password" }}{{- end }}`; mount secrets at `/etc/<component>/secrets` and read them from files.
- **Refs.** `🟡 file and CSI delivery live for the API only (no tracking issue)`; CN·OR7.

#### I3 — Redis password is embedded in the Celery broker URL — **Low** 🟡
`[STRIPED-I]` `[OWASP A09:2025]` `[CWE-522]`

- **Issue.** Celery's Redis transport takes the password in `redis://:password@host`. `_RedactSecretsFilter` masks it in `celery` and `kombu` log output. v1 S18.
- **Example threat.** A worker crashes with an unhandled exception that prints the broker URL to stderr before logging is configured. The password lands in the cluster log store, readable by every engineer with log access.
- **Mitigation.** Keep the redaction filter, install it before Celery initialises, and pass the password through `broker_transport_options` where kombu supports it.
- **Example mitigation.** Build the URL without a password and set `broker_transport_options={"password": os.environ["FALKORDB_PASSWORD"]}` if the installed kombu version honours it; otherwise keep the filter installed at module import time.
- **Refs.** `🟡 log redaction live; residual in process memory (no tracking issue)`.

#### I4 — FalkorDB password appears on the redis-server and probe command lines — **Low** 🟢
`[STRIPED-I]` `[OWASP A02:2025]` `[CWE-214]`

- **Issue.** `falkordb-deployment.yaml:99` starts `redis-server --requirepass "${FALKORDB_PASSWORD}"`, and the liveness and readiness probes run `redis-cli ... -a "${FALKORDB_PASSWORD}"` (`:140`, `:155`). The expanded password is visible in `/proc/<pid>/cmdline` to any process in the pod and in node-level process listings. Now (2026-12-30, not yet committed): redis-server receives only SHA-256 password hashes, with ACL users on and off (`--user default on resetpass "#<hash>"` replaces `--requirepass`). Probes, wait containers and the documented operator `redis-cli` commands use `REDISCLI_AUTH`, never `-a`. The plaintext appears in no process command line (checked in `/proc/1/cmdline`).
- **Example threat.** An attacker with node access, or a node monitoring agent that records process arguments, reads the FalkorDB password from `ps` output. That gives them the shared credential from S2.
- **Mitigation.** Pass the password through a config file and use `REDISCLI_AUTH` for probes.
- **Example mitigation.** Done: hashed users in `falkordb-deployment.yaml`, `REDISCLI_AUTH` in probes and docs.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. S2.

#### I5 — FalkorDB data at rest is not encrypted by the chart — **Low** ⚪
`[STRIPED-I]` `[OWASP A04:2025]` `[CWE-311]` `[GDPR Art. 32]`

- **Issue.** `dump.rdb` and backups sit unencrypted on the PVC. The chart relies on StorageClass encryption. v1 D3.
- **Example threat.** A storage administrator at the hosting provider, or an attacker who obtains a volume snapshot of `falkordb-pvc`, attaches it to another machine and opens `dump.rdb` with `redis-check-rdb` or a local FalkorDB. They read the full graph, including every internal project's unpatched vulnerabilities and the staff contacts in `PointOfContact` nodes, without ever touching the cluster.
- **Mitigation.** Accepted in v1 on the basis of StorageClass encryption. Document the requirement in `GETTING_STARTED.md` and name an encrypted StorageClass in production values.
- **Example mitigation.** `falkordb.persistence.storageClass: gp3-encrypted` with `encrypted: "true"` and a KMS key in the StorageClass parameters.
- **Refs.** v1 D3.

#### I6 — Admin-only /auth/tokens/debug lists every user's token metadata — **Low** 🔴
`[STRIPED-I]` `[OWASP A02:2025]` `[CWE-200]`

- **Issue.** `GET /auth/tokens/debug` (`routes/auth.py:774`) is a leftover debugging route. It returns every stored token's owner, name, revocation state and dates for all users.
- **Example threat.** An attacker who has stolen an admin session cookie, for example through an ingress hop left unverified with `ingress.backendTLS.verify=false` (T1), calls `GET /auth/tokens/debug`. The response lists every user's token names, creation dates and revocation state, which tells the attacker exactly which users hold long-lived tokens worth stealing next under S1.
- **Mitigation.** Remove the route or gate it on `config.debug`.
- **Example mitigation.** Delete `debug_tokens()`; if it is still needed, wrap it in `if not current_app.debug: abort(404)`.
- **Refs.** STR·I3.

#### I7 — A crafted purl could steer enrichment requests to an internal host — **Low** 🟢
`[STRIPED-I]` `[OWASP A01:2025]` `[CWE-918]`

- **Issue.** v1 S15. Certifiers use hardcoded base URLs and put only the purl into the path; `_purl_to_coordinates` allowlists package types; the source_repo certifier allowlists github.com, gitlab.com, bitbucket.org, sourcehut.org and codeberg.org; the opt-in egress policy blocks RFC 1918 ranges.
- **Example threat.** An attacker uploads an SBOM with a purl like `pkg:npm/@x/y@1?repository_url=http://169.254.169.254/` hoping the worker fetches the cloud metadata endpoint. The host comes from the constant `OSV_API_URL`, not the purl, so the request goes to OSV with an odd path and fails.
- **Mitigation.** Already in place. Turn on `enrichment.networkPolicy.enabled` in production (C7).
- **Example mitigation.** `OSV_API_URL = "https://api.osv.dev/v1/query"` is a module constant and the purl is sent in the JSON body; `provider_map` rejects unknown purl types before any request; the enrichment NetworkPolicy's `ipBlock` excludes `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16` on egress 443.
- **Refs.** v1 S15.

#### I8 — Ingest and webhook errors could leak internals to the caller — **Low** 🟢
`[STRIPED-I]` `[OWASP A02:2025]` `[CWE-209]`

- **Issue.** v1 S13. Ingest returns validation details only for `CycloneDXValidationError` at 422, and generic messages at 500. The listener returns `"Internal processing error"` with a `reference` request ID.
- **Example threat.** An attacker sends malformed SBOMs to provoke database errors that reveal the FalkorDB host or Cypher text. They get a static message and a reference ID instead.
- **Mitigation.** Already in place, per AGENTS.md working agreement 10.
- **Example mitigation.** The listener's handler returns `{"status": "error", "message": "Internal processing error", "reference": request_id}` with 500 and logs the exception with `logger.exception(..., extra={"request_id": ...})`, so the detail goes only to the server log.
- **Refs.** v1 S13.

#### I9 — OSS Index credentials could leak and be reused — **Low** 🟢
`[STRIPED-I]` `[OWASP A02:2025]` `[CWE-522]`

- **Issue.** v1 S30. `OSSINDEX_USER` and `OSSINDEX_TOKEN` come from `ossindex-secret.yaml`, rendered only when a user is set. The API is read-only.
- **Example threat.** A leaked token lets someone else spend the organisation's OSS Index rate limit. It grants no write access.
- **Mitigation.** Already in place.
- **Example mitigation.** `ossindex-secret.yaml` renders only when `enrichment.ossindex.user` is non-empty, and the workers read the values via `secretKeyRef`; rotate the token in the OSS Index account settings when the owning engineer changes role.
- **Refs.** v1 S30.

#### I10 — The CLI's plaintext-HTTP warning is skipped for any URL containing "localhost", and it never refuses — **Low** 🔴
`[STRIPED-I]` `[OWASP A02:2025]` `[CWE-319]`

- **Issue.** `sbom-graph-cli/src/sbom_graph_cli/cli.py:55-62` warns when the bearer token would go over `http://`, unless `"localhost"`, `"127.0.0.1"` or `"[::1]"` appears anywhere in the URL. `http://localhost.attacker.example` or `http://api.example/?localhost` therefore send the token in cleartext with no warning. Even when it fires, it only warns.
- **Example threat.** A CI job is configured with `SBOM_GRAPH_API_URL=http://localhost.internal-proxy.example:8080`. The token crosses the network in cleartext with no warning, and anyone on the path can replay it against the API.
- **Mitigation.** Parse the URL and compare the host exactly, and refuse plaintext to a non-loopback host unless the operator opts in.
- **Example mitigation.** `host = urlsplit(api_url).hostname; if scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"} and not allow_insecure: raise click.UsageError(...)`, with an explicit `--allow-insecure-http` flag.
- **Refs.** CLI component model C9.

#### I11 — The CLI accepts the API token on the command line, and its README puts the token in shell history — **Low** 🔴
`[STRIPED-I]` `[OWASP A07:2025]` `[CWE-214]`

- **Issue.** `--token` is accepted (`cli.py:20-25`) with only a warning (`cli.py:48-54`), so the token shows in `ps` output and CI logs that echo commands. The README's own example, `export SBOM_GRAPH_TOKEN=your-token` (`README.md:92`), writes the token to shell history. I4 covers the FalkorDB password on command lines, not the API token.
- **Example threat.** A developer follows the README on a shared jump host. Another user reads `~/.bash_history` or `ps aux` and reuses the token, which carries the developer's full rights (IA1).
- **Mitigation.** Read the token from a file or prompt by default, and document a way to set it without echoing it.
- **Example mitigation.** Add `--token-file` (and `SBOM_GRAPH_TOKEN_FILE`), deprecate `--token`, and change the README to `read -rs SBOM_GRAPH_TOKEN && export SBOM_GRAPH_TOKEN`.
- **Refs.** CLI component model C1, C2. Related I4, IA1.

#### I12 — Outside the chart, FalkorDB and broker TLS default to off with no warning — **Low** 🔴
`[STRIPED-I]` `[OWASP A02:2025]` `[CWE-319]`

- **Issue.** The chart turns TLS on (T3), but the code defaults are plaintext: `FALKORDB_SSL` defaults to `"false"` in the API (`config.py:89`) and the workers (`persistence_helpers.py:45`), and `CELERY_REDIS_SSL` defaults to `"false"` (`celery_app.py:31`). Nothing logs a warning when a component connects without TLS. This is the same pattern as E5: safe in the chart, unsafe by default in the application.
- **Example threat.** A team runs the API and workers with Docker Compose against a shared FalkorDB, without the chart. The FalkorDB password and every SBOM cross the network in cleartext, and nothing in the logs says so.
- **Mitigation.** Warn, or refuse outside debug, when a non-loopback FalkorDB or broker connection is made without TLS.
- **Example mitigation.** At start-up: `if not ssl and host not in ("localhost", "127.0.0.1"): logger.warning("FalkorDB connection to %s is not encrypted", host)`, and raise `RuntimeError` when `FLASK_DEBUG` is false, matching the LDAP check in `app.py:86-91`.
- **Refs.** Model component model #6. Related T3, E5.

#### I13 — The token and user database directory's 0o700 mode is never applied — **Info** 🔴
`[STRIPED-I]` `[OWASP A05:2025]` `[CWE-276]`

- **Issue.** `token_storage.py:99-100` and `user_storage.py:75` create the database directory with `mode=0o700` only when it does not exist. `/data` always exists (the Dockerfile creates it, and the PVC is mounted there), so the mode is never set. The API component model relied on it. The pod runs as one UID with `fsGroup: 65532`, so no other user shares the volume today.
- **Example threat.** The volume is later shared with a backup sidecar running as another user in the same fsGroup. The sidecar can read `tokens.db`, which holds encrypted tokens and password hashes, because the directory is group-readable.
- **Mitigation.** Set the permissions explicitly on every start, not only when creating the directory.
- **Example mitigation.** After `makedirs(..., exist_ok=True)`, call `os.chmod(db_dir, 0o700)` and `os.chmod(db_path, 0o600)` once the database file exists.
- **Refs.** API component model #10, #14.

#### I14 — The freshness task sends deps.dev the names of external packages that internal projects use — **Low** ⚪
`[STRIPED-I]` `[OWASP A01:2025]` `[CWE-359]` `[API10:2023]`

- **Issue.** The dependency-freshness task `refresh_upstream_latest` calls deps.dev GetPackage (Google) for the external packages that the latest release of an internal project uses directly, to read each one's latest version. That tells Google which packages the organisation uses. Controls (design `docs/design/dependency-freshness-upstream.md` §6): it runs only where deps.dev is already enabled; only names are sent, never versions; purls with a `repository_url` qualifier are never sent; a key is never sent if any node with that key or project is internal, or matches an internal prefix rule or the admin overlay in any canonical spelling (lowercase type, decoded path, npm scope with `@`, PEP 503), or is the key of any internal-labelled node however it is grouped; the `depsdev` certifier applies the same guard. The independent review found five internal spellings that were sent (finding H1); they are fixed, and the reviewer's probes re-run against a real FalkorDB send nothing. Residual: a private package that is not labelled internal, shares no project with an internal node and has no `repository_url` qualifier is still sent.
- **Example threat.** A team's private npm package `acme-billing-sdk` is published only to an internal registry, but nobody added it to `INTERNAL_PREFIXES` or the overlay and its purl has no `repository_url`. The freshness task asks deps.dev about `npm/acme-billing-sdk`, revealing the name of an internal product to a third party, and a squatter who sees the name could register it publicly (SF3).
- **Mitigation.** Send nothing that could be internal, keep the sending path narrow, and document the residual.
- **Example mitigation.** `sbom_graph_enrichment/upstream/internal_guard.py` `InternalGuard.refuses(purl)` and `internal_upstream_keys` before any request; `tests/test_upstream_internal_h1_falkordb.py` replays the review's probes against real FalkorDB with zero calls. Labelling private packages (`INTERNAL_PREFIXES`, the overlay) is the operator's part.
- **Refs.** `⚪ residual accepted by Brett Crawley, 2026-12-30 (design §11 item 1); controls fixed in the working tree, not yet committed`. Related SF3, I15, T25.

#### I15 — Internal package identities are sent to the third-party enrichment services — **Medium** 🟢
`[STRIPED-I]` `[OWASP A01:2025]` `[CWE-359]` `[API10:2023]`

- **Issue.** `tasks.enrich_all_packages` and `enrich_package` pass every package's purl, internal ones included, to the certifiers that call OSV, ClearlyDefined, OSS Index, OpenSSF Scorecard, endoflife.date and the deps.dev source-repository lookup. Only the `depsdev` certifier checks `InternalGuard` (since 2026-12-30). Two related gaps: the admin back-fill `apply_internal_label_for_prefix_rules` matches raw spellings, so a node internal only by a canonical spelling is labelled at its next ingest, and a node keyed while external keeps its `upstream_key` after the back-fill labels it internal. Found by the model fixes on 2026-12-30.
- **Example threat.** Scheduled enrichment runs every night over the whole graph. It sends `pkg:maven/com.acme.payments/ledger-core@4.2.0` to OSS Index, ClearlyDefined and OSV, so three third parties learn the names and versions of internal components, which helps an attacker plan dependency-confusion names (SF3) and maps the estate.
- **Mitigation.** Check every purl against the same internal guard before any outbound call, at the dispatch point and in each outbound certifier.
- **Example mitigation.** `if guard.refuses(purl): skip` in `enrich_package` and before OSS Index batching, plus a defensive check in each certifier; the back-fill decides with `matches_internal_rules` in Python, labels by node ID and removes `upstream_key`. Tests that patch every outbound HTTP client and assert zero requests for internal purls in each spelling.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, verified 2026-12-31, not yet committed`: `certifiers/outbound.py` refuses internal purls in every outbound certifier, and the dispatch skips them (`sbom-graph-enrichment/tests/test_internal_never_sent.py`, `test_internal_never_sent_falkordb.py`, `test_dispatch_guard_cost_falkordb.py`). Related I14, T25, D20, SF10.

#### I16 — A malformed ENRICHMENT_SOURCES turned on every third-party certifier — **Low** 🟢
`[STRIPED-I]` `[OWASP A02:2025]` `[CWE-636]`

- **Issue.** `ENRICHMENT_SOURCES` is the list that limits which certifiers, and so which third parties, enrichment calls. Before 2026-12-30 `celery_app.py` caught any JSON error and fell back to `None`, which means every certifier, so a typo in a restrictive list silently sent purls to every service. Since 2026-12-30 `parse_enrichment_sources` raises a fixed `ValueError` that does not echo the value, so the worker and beat refuse to start; blank still means every certifier, as documented.
- **Example threat.** An operator who must not send package names to Google sets `ENRICHMENT_SOURCES='["osv","clearlydefined",]'`, with a trailing comma. Before the fix the value failed to parse, every certifier ran, and deps.dev, Scorecard and OSS Index received the whole estate's purls on the next scheduled run, with nothing in the logs to say so.
- **Mitigation.** Fail closed on a malformed restriction.
- **Example mitigation.** `parse_enrichment_sources(raw)` returns `None` only for blank input and raises for anything that is not a JSON array of strings; `sbom-graph-enrichment/tests/test_celery_app.py::test_a_malformed_value_is_refused` (parametrised over malformed values).
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. Breaking change: a malformed `ENRICHMENT_SOURCES` stops start-up. Related I15.

### Privacy

#### P1 — Contact records hold names, emails and Slack channels with no stated basis, retention or deletion path — **Low** 🔴
`[STRIPED-P]` `[LINDDUN-Nc]` `[LINDDUN-U]` `[GDPR Art. 5(1)(e)]` `[GDPR Art. 17]`

- **Issue.** `POST /api/v1/contacts` creates `PointOfContact` nodes (`sbom-graph-model/persistence.py:981`) holding an email address, team and Slack channel, often for people other than the submitter. There is no name field, but the email is usually a named person's. There is no delete route, no retention, no notice to the person named, and no record of lawful basis. v1 S23.
- **Example threat.** A former employee asks for their personal data to be erased. Their email is still attached to forty package versions as the patch contact, it is returned by `/patch-plan` to every user, and the only way to remove it is a hand-written Cypher query.
- **Mitigation.** Prefer team mailboxes and channels to personal emails; add a delete-by-email admin route that also removes the address from backups at next rotation; record legitimate interest as the basis in the privacy notice for internal tools.
- **Example mitigation.** `DELETE /api/v1/contacts/<email>` (`@api_admin_required`) running `MATCH (c:PointOfContact {email: $email}) DETACH DELETE c`; a schema rule that warns when `email` is not on the team-mailbox domain list.
- **Refs.** v1 S23; STR·P1, P4, P5, P9; PRV·U, PRV·Nc.

#### P2 — Usernames and client IPs persist in logs and the token DB with no retention period — **Low** 🔴
`[STRIPED-P]` `[LINDDUN-Nc]` `[GDPR Art. 5(1)(e)]`

- **Issue.** Request logging records client IPs, and login throttling holds them in memory. The token DB keeps revoked tokens with usernames indefinitely (`include_revoked=True`), and nothing schedules `cleanup_expired()`. Annotation tombstones (R1) and audit lines keep the usernames of authors and deleters, also with no retention set. No retention is defined for any of these (§3.5 personal data schema). Until 2026-12-30, every token listing also logged the username of every token holder at INFO. That has been removed, and a test covers it.
- **Example threat.** Years of login logs with usernames and IPs build a record of when each engineer works and from where. A breach of the log store exposes that pattern for the whole engineering organisation.
- **Mitigation.** Set retention for logs and purge revoked or expired tokens after a fixed window.
- **Example mitigation.** A daily beat task `purge_tokens` deleting rows where `is_revoked` or `expires_at < now() - 90 days`; log retention of 1 year for audit events (R2) and 30 days for request logs.
- **Refs.** STR·P4.

#### P3 — Contact email addresses were written to the logs at info and warning level — **Low** 🟢
`[STRIPED-P]` `[LINDDUN-Dd]` `[CWE-532]` `[GDPR Art. 5(1)(c)]`

- **Issue.** `create_point_of_contact` and `link_contact_to_version` in `sbom_graph_model/persistence.py` logged the contact's email address, so every contact change copied personal data into pod logs, which have no retention period (P2). Found by the independent review (L5, 2026-12-31). Since then the log lines carry no email.
- **Example threat.** An engineer with read access to the cluster's log store, but no account on the API, searches for `create_point_of_contact`. Every contact change since install appears with its email address, kept for as long as the logs are, so they collect the address of every patch-routing contact, a ready-made list for a phishing campaign against the people who approve security fixes.
- **Mitigation.** Log the event and a non-personal reference, not the address.
- **Example mitigation.** Tests in `sbom-graph-model/tests/` capture the logs of both calls and assert the address is absent.
- **Refs.** `🟢 fixed in the working tree 2026-12-31, not yet committed`. STR·P4. Related P1, P2.
