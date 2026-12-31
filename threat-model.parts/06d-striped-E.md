### Elevation of Privilege

#### E1 — Any authenticated user can place bad or hold annotations that block every pipeline using a package — **Medium** 🔴
`[STRIPED-E]` `[OWASP A01:2025]` `[CWE-862]` `[API6:2023]` `[NIS2 Art. 21(2)(d)]`

- **Issue.** `POST /api/v1/policy/annotate` (`routes/api_v1.py:138`) needs only `@auth_required`. The accepted types are `bad`, `hold` and `good`. `check_policy` (`falkordb_service.py:4700-4749`) returns `fail` if any annotation on the version is `bad` and `hold` if any is `hold`. One user's annotation is therefore a verdict for every consumer of `/package/<purl>/policy`. A `good` annotation changes no gate verdict, so v2.0's claim that "good" passes the gate was wrong and is withdrawn (see §1). v1 S19.
- **Example threat.** A disgruntled engineer posts `{"purl": "pkg:pypi/requests@2.32.3", "type": "bad", "justification": "reviewed"}`. Every pipeline that calls the policy gate for that version fails until someone finds and deletes the annotation. E2 means anyone can delete it, and R1 means nobody can see who placed or removed it.
- **Mitigation.** Restrict annotation writes to a policy-author role. Record the author's team, and let consumers scope the gate to annotations from teams they trust.
- **Example mitigation.** Add a `policy_author` check in `create_policy_annotation` (`if not caller_has_role("policy_author"): return 403`). Add `?trusted_by=security-team` to `/package/<purl>/policy`, matching `a.created_by_team IN $teams` in the Cypher.
- **Refs.** v1 S19; E2, R1, O7; abuse case SAC-10.

#### E2 — Any authenticated user could delete any annotation, including security-team bad blocks, so the policy gate passed — **High** 🟢
`[STRIPED-E]` `[OWASP A01:2025]` `[CWE-639]` `[API1:2023]` `[SF-SG-J]` `[NIS2 Art. 21(2)(d)]`

- **Issue.** Before 2026-12-30, `delete_policy_annotation` (`routes/api_v1.py`) checked only that the caller was authenticated and that the ID was a UUID. It did not compare the caller with `created_by`, and it did not require admin. `GET /package/<purl>/policy` returns every annotation's `annotation_id`, so the ID is never secret, and deleting the only `bad` annotation turned the gate's verdict from `fail` to `pass`. Now the route looks up the annotation's creator. If the caller is neither the creator nor an admin, the route returns 403 and writes a `policy_annotation_delete_denied` audit record. Otherwise it soft-deletes (R1). The same `WHERE $is_admin OR a.created_by = $actor` test sits inside the tombstoning write, so a change between the check and the write cannot widen it. Annotations created through the API before the fix carry `created_by: "api"`, which matches no user, so only an admin can delete them. Route tests cover a non-owner (403, no write), the creator, an admin, a legacy `api` owner, an unknown ID, a concurrent change and an unauthenticated call. Integration tests confirm that a non-owner write changes nothing and the gate still returns `fail`.
- **Example threat.** A security team bans `pkg:maven/org.apache.commons/commons-text@1.9` (CVE-2022-42889) with a `bad` annotation. A developer whose release is blocked calls the policy route, copies the `annotation_id`, and sends `DELETE /api/v1/policy/annotate/<id>`. Before the fix, the next build passed and no record showed who removed the ban. Now the request returns 403 and the attempt is logged with the developer's name.
- **Mitigation.** Allow deletion only by the creator or an admin. Make deletion a soft delete with an audit record.
- **Example mitigation.** Done: `MATCH (v:Version)-[r:HAS_POLICY]->(a:PolicyAnnotation {annotation_id: $id}) WHERE $is_admin OR a.created_by = $actor` followed by the R1 tombstone, with 403 when the annotation exists but the caller may not delete it. `check_policy` ignores tombstones because they are no longer `HAS_POLICY`. `$is_admin` is resolved at request time (E3), so a demoted admin loses this right on the next request. A user can also still place their own `good` annotation (E1) or a VEX `not_affected` statement (T7), but neither removes a `bad` ban.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. R1, E1, E3, S1; kill chain KC1; abuse case SAC-01.

#### E3 — API tokens froze the is_admin claim at creation, so demoted admins kept admin rights — **Medium** 🟢
`[STRIPED-E]` `[OWASP A01:2025]` `[CWE-269]`

- **Issue.** Before 2026-12-30, `/auth/tokens/create` wrote `"is_admin": bool(session.get("is_admin"))` into each API token, and `caller_is_admin()` trusted that claim. Removing a user from the admin role did not affect tokens they already held. Browser sessions had the same weakness for up to 8 hours, because `admin_required` read the login-time `session["is_admin"]`. Now no JWT claim is trusted, and new API tokens carry none. `caller_is_admin()` and `admin_required` call `current_admin_status()` (`routes/auth.py`), which asks the source of truth on each check:
  - Local users: the user store. The user must exist, be enabled and be an admin.
  - LDAP with a service bind (`LDAP_BIND_DN`, chart `sbomGraphApi.auth.ldap.bindDn` with `bindPasswordSecret`): `LDAPService.lookup_is_admin()` reads the user's current `memberOf`. The answer is cached for 60 seconds per worker, and a failed lookup counts as not admin.
  - LDAP without a service bind: a browser session keeps the result of its own login, and API tokens are never admin.

  Ten new tests cover a demoted local admin's token and session, a forged claim, a promoted user, a disabled admin, the LDAP live lookup, its cache, a lookup failure, and both no-service-bind cases. Four of them fail against the previous code.
- **Example threat.** An engineer is moved out of the platform admin group after a role change. Before the fix, their API token still carried `is_admin: true`, so they could still call `PUT /api/v1/config/internal-prefixes/overlay` and change which packages count as internal across the graph, or delete another team's `bad` annotation (E2). Now the next request after the change returns 403. Under LDAP with a service bind, the 403 comes at most 60 seconds after the group change.
- **Mitigation.** Resolve admin status at request time from the user store or LDAP group, not from the token.
- **Example mitigation.** Done: `caller_is_admin()` calls `current_admin_status(identity, login_flag)`, where `login_flag` is None for API tokens. Some delay remains. Under LDAP with a service bind, a demotion can take up to 60 seconds to apply. Under LDAP without one, a browser session keeps its login-time admin status for up to 8 hours. Operators who need API-token admin under LDAP must configure the service bind.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. `tests/test_admin_status_live.py`; S1, E2, IDN-11.

#### E4 — Release listener holds full FalkorDB graph credentials though the design says enqueue-only — **Medium** 🟢
`[STRIPED-E]` `[OWASP A06:2025]` `[CWE-250]`

- **Issue.** AGENTS.md and the v1 model state the listener "holds no direct FalkorDB graph-write capability". The chart gives it `FALKORDB_PASSWORD`, `FALKORDB_GRAPH_NAME` and the shared client cert (`sonatype-lifecycle-release-listener-deployment.yaml:37-83`), so it can run any Redis or graph command. The listener is the only component whose input path is a public webhook. Now (2026-12-30, not yet committed): with the bundled FalkorDB, the listener signs in as its own ACL user, `sbom-listener`, which may only push to the `ingest` queue and its priority lists, register its two binding keys and subscribe to task results. Every graph command, the graph key, `CONFIG`, `KEYS`, `SCAN`, `FLUSH*`, `EVAL`, `SORT`, `GEORADIUS*` and `XREAD*` are refused (verified on FalkorDB v4.18.11 and v4.24.1). Its Deployment no longer receives the graph name or any other component's password.
- **Example threat.** A vulnerability in the listener's JSON handling gives an attacker code execution in the pod. Because the pod holds the same credential as the API, they can rewrite the graph directly, not just enqueue tasks, and the documented boundary that was meant to contain them does not exist.
- **Mitigation.** Give the listener a Redis ACL user limited to the broker keys (S2), and remove `FALKORDB_GRAPH_NAME` from its environment.
- **Example mitigation.** Done: the rules in `helm/charts/sbom-graph/templates/_falkordb-acl.tpl`, from an explicit `-@all` allow-list; proof in `scripts/verify-falkordb-acl/` (65 refusals per image, empty `ACL LOG` during real traffic).
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. S2, T11. Design: `docs/design/e4-s2-falkordb-acl-users.md`.

#### E5 — Application auth defaults to off when AUTH_ENABLED is unset — **Medium** 🟡
`[STRIPED-E]` `[OWASP A02:2025]` `[CWE-1188]`

- **Issue.** `config.py:280` reads `AUTH_ENABLED` with default `"false"`, and every auth decorator returns early when it is off (`routes/auth.py:196`, `:212`, `:246`). `caller_is_admin()` returns `True` when auth is off. The chart sets `authEnabled: true`, so Helm installs are safe; anything run outside the chart is not. v1 D2.
- **Example threat.** A team runs the API image with `docker run` for a quick demo against a copy of the production graph and forgets `AUTH_ENABLED`. Anyone on the network can create annotations, upload VEX and change internal prefixes as an admin.
- **Mitigation.** Default to auth on, and require an explicit, loud opt-out.
- **Example mitigation.** `auth_enabled=os.environ.get("AUTH_ENABLED", "true").lower() == "true"`, plus `logger.critical("AUTHENTICATION DISABLED")` at startup when it is off.
- **Refs.** `🟡 chart default safe; application default unsafe (no tracking issue)`. v1 D2; PRV·H1.

#### E6 — Extra JSON fields in ingest bodies could set unintended properties — **Low** 🟢
`[STRIPED-E]` `[OWASP A06:2025]` `[CWE-915]`

- **Issue.** v1 S14. Every POST body is validated against a Draft-07 schema with `additionalProperties: false`, and handlers read only `sbom`, `app_id`, `public_app_id` and `project_url`.
- **Example threat.** An attacker adds `"is_admin": true` or `"created_by": "security-team"` to an ingest body hoping it is bound to a model. The schema rejects the request with 400 before the handler runs.
- **Mitigation.** Already in place.
- **Example mitigation.** The ingest schema in `schemas/inbound.py` declares only `sbom`, `app_id`, `public_app_id` and `project_url` with `"additionalProperties": false`, and `jsonschema.validate()` runs before the handler reads the body.
- **Refs.** v1 S14.

#### E7 — The CLI puts defect IDs and report names into request paths unencoded, reaching any same-origin GET — **Low** 🔴
`[STRIPED-E]` `[OWASP A01:2025]` `[CWE-22]`

- **Issue.** `sbom-graph-cli/src/sbom_graph_cli/client.py:315` builds `/reports/incident-response/{defect_id}` and `client.py:373` builds `/reports/{report_name}` without encoding, while the other paths use `quote(..., safe="")`. httpx normalises dot segments, so `patch-plan ../../auth/tokens` sends an authenticated `GET /auth/tokens`. The host cannot change. It matters when automation feeds the CLI IDs from untrusted sources such as scanner or VEX output.
- **Example threat.** A pipeline runs `sbom-graph query patch-plan "$CVE"` for every ID in a third-party advisory feed. A poisoned entry `../../auth/logout` logs the pipeline's session out through the GET logout route (AP3), and `../../auth/tokens/debug` would fetch admin-only token metadata with an admin's token (I6).
- **Mitigation.** Percent-encode every caller-supplied path segment, and validate IDs against the server's own patterns.
- **Example mitigation.** `f"/reports/incident-response/{quote(defect_id, safe='')}"`, plus a `click` callback that applies the API's defect-ID pattern `^[A-Za-z0-9._-]{1,128}$`.
- **Refs.** CLI component model, recommendation 6. Related AP3, I6.
