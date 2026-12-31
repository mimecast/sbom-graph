# Design: VEX-author role (threat model T7) and scoped API tokens (IA1)

**Status:** implemented 2026-12-30; independently reviewed 2026-12-30 (no blockers). Review fixes applied the same day:
request IDs on hook refusals (S1), `token_jti` and the VEX `@id` in audit records (S4, N4), unauthenticated VEX attempts
audited (N4), the token form offers only token-usable scopes (N1), `admin.*` refused for tokens (N2), and tests for the
hook's own checks and mixed bearer-plus-cookie requests (T1–T3; `sbom-graph-api/tests/test_scope_review_fixes.py`).
Open: the listener enqueues `ingest_vex` straight onto the broker with no VEX-author check (review S2; tracked under T7,
E4 and S2). Repeated token-store lookups per request (N3) are fixed with the S7 per-request cache. The LDAP-mode HTML
toggle route answers JSON 400, as `toggle-admin` already does (N4, cosmetic).
**Findings:** T7 (Medium, `threat-model.parts/06a-striped-ST.md`), IA1
(Medium, `threat-model.parts/07e-6k.md`); kill chain KC2
(`threat-model.parts/08-killchains.md`).
**Why a design first:** both change authorisation and the token store's data
model (root `AGENTS.md` rule 3).

## 1. Problem

- **T7.** Any authenticated user can write VEX. `POST /ingest/vex` and
  `POST /api/v1/vex/auto-stub` accept OpenVEX / create `not_affected`
  statements from anyone signed in. Reports and the gate honour those
  statements, so one upload can hide a CVE for every product that uses the
  package.
- **IA1.** A personal API token carries all of its owner's rights. A token
  handed to CI for read-only gate checks can also ingest, write VEX, create
  and delete policy annotations and, for an admin, call admin endpoints.

KC2 chains the two: a pipeline's shared read token (IA1) uploads VEX that
suppresses a CVE (T7).

## 2. Decisions

### 2.1 VEX-author role (T7)

1. **Who may write VEX:** an admin, or a VEX author. Everyone else gets
   `403 {"error": "VEX author role required"}`.
2. **Resolved at request time, like admin status (E3).** Never read from a
   JWT claim.
   - *Local users* (LDAP off): new `local_users.is_vex_author` flag, toggled
     by an admin on `/auth/admin/users` (`POST
     /auth/admin/users/<username>/toggle-vex-author`) or set at creation.
     Read from the user store on every check; the user must be active.
   - *LDAP with a service bind* (`LDAP_BIND_DN`/`LDAP_BIND_PASSWORD`):
     membership of a group in the new `LDAP_VEX_AUTHOR_GROUPS`
     (comma-separated, like `LDAP_ADMIN_GROUPS`), looked up with the service
     account and cached per worker for `ADMIN_STATUS_CACHE_SECONDS` (60 s).
   - *LDAP without a service bind:* only the session's login-time result
     counts (at most `PERMANENT_SESSION_LIFETIME` old); API tokens are never
     VEX authors.
   - **Fail closed:** with `LDAP_VEX_AUTHOR_GROUPS` empty, only admins may
     write VEX. A failed LDAP lookup is "not a VEX author".
3. **Enforced centrally.** A `before_app_request` hook registered by the auth
   blueprint (`routes/auth.py`) checks every request whose endpoint is a VEX
   write (the endpoints mapped to the `vex` scope in §2.2). Routes do not
   need a decorator, and a new VEX endpoint is protected as soon as it is
   mapped. An unauthenticated request to a VEX endpoint gets 401 from the
   hook, so a missing `@auth_required` cannot open it.
4. **Audit.** Every accepted VEX upload writes a `sbom_graph_api.audit`
   record naming the actor and how they authenticated (`vex_uploaded`,
   `vex_auto_stub_created`). Every refusal writes `vex_write_denied` at
   WARNING.
5. **Other VEX write paths.** SBOM ingest (`/ingest/cyclonedx|spdx|sbom`)
   creates `Defect` nodes only; neither parser writes `VexStatement`
   (checked: `sbom_graph_model/cyclonedx/processor.py`,
   `sbom_graph_model/spdx/processor.py`). The Sonatype listener enqueues
   `ingest_vex` straight onto the `ingest` queue, outside the API; that path
   is service-originated (Sonatype is the configured VEX source) and is
   covered by the broker ACL findings (E4, S2), not by this change.
6. **Out of scope (follow-up):** limiting an author to certain products, and
   second-reviewer approval for statements covering many products (T7's
   remaining mitigation).

### 2.2 Token scopes (IA1)

1. **Scopes:** `read`, `ingest`, `annotate`, `vex`, `admin`.
2. **Creation.** The token form offers only the scopes the user holds now:
   `read`, `ingest`, `annotate` for everyone; `vex` for admins and VEX
   authors; `admin` for admins. Nothing ticked means `read`. An unknown scope
   or one the user does not hold is a 400 with a fixed message. Tokens can
   only be created from a browser session (§2.2.6).
3. **Storage.** New nullable column `tokens.scopes` (space-separated, sorted).
   The store is authoritative: it is read in the same per-request lookup that
   already checks revocation (S1). The JWT also carries a `scopes` claim, for
   information only; it is never used to decide.
4. **Migration.** `_migrate_schema()` adds `tokens.scopes` (and
   `local_users.is_vex_author`) with `ALTER TABLE` when missing; a worker that
   loses the race to add it carries on. Existing rows keep `scopes = NULL`.
5. **Legacy tokens** (`scopes` NULL) get `read` and `ingest` only. **Breaking
   change:** a pre-existing token that annotated, wrote VEX or used admin
   rights must be replaced. Documented in the README and the API docs.
6. **Enforcement, central, API tokens only.** The same hook maps each request
   to one required scope:

   | Request | Required scope |
   |---|---|
   | `GET`, `HEAD`, `OPTIONS` on any endpoint not listed below | `read` |
   | `POST /ingest/cyclonedx`, `/ingest/spdx`, `/ingest/sbom` | `ingest` |
   | `POST /api/v1/enrich/vulnerabilities` | `ingest` |
   | `POST /ingest/vex`, `POST /api/v1/vex/auto-stub` | `vex` |
   | `POST /api/v1/policy/annotate`, `DELETE /api/v1/policy/annotate/<id>` | `annotate` |
   | `POST /api/v1/contacts` | `annotate` |
   | `POST /api/v1/patch-plan/evaluate` (computes, writes nothing) | `read` |
   | `PUT`/`POST /api/v1/config/internal-prefixes/overlay`, `POST /api/v1/graph/apply-internal-label` | `admin` |
   | any method on `admin.*` (`/admin/policies…`) | refused: the policy admin UI accepts only a browser session (changed after review, N2) |
   | any `auth.*` endpoint except `GET /auth/tokens` and `GET /auth/status` | **refused** — token and account management need a browser session |
   | any other non-safe request | **refused** (fail closed) |

   The map is keyed on Flask endpoint names, in one module
   (`utils/token_scopes.py`). A test walks `app.url_map` and fails if a
   route with a non-safe method has no mapping.

   Refusing tokens on `GET /auth/tokens/<id>` matters: that route returns a
   stored token's value, so a `read` token could otherwise fetch the owner's
   `admin` token.
7. **Checked again at use.** A scope counts only while the owner still holds
   it: `vex` needs current VEX-author (or admin) status and `admin` needs
   current admin status, resolved as in §2.1. Rights can be removed after the
   token was minted.
8. **Rights, not only endpoints.** `caller_is_admin()` and
   `caller_is_vex_author()` return False for an API token without the `admin`
   / `vex` scope, so an admin's `annotate` token cannot delete other users'
   annotations (the owner-or-admin check in E2).
9. **Session users are unaffected** by scopes; they still need the VEX role.

## 3. Failure modes

| Failure | Result |
|---|---|
| Token store lookup fails | token rejected (existing S1 behaviour) |
| Stored `scopes` contains an unknown value | the unknown value is ignored |
| LDAP lookup fails | not admin, not VEX author |
| `LDAP_VEX_AUTHOR_GROUPS` unset | only admins write VEX |
| Endpoint not in the map, non-safe method | 403 for tokens |
| JWT invalid/expired/revoked | hook does nothing; the route's own auth answers 401 (VEX endpoints: hook answers 401) |
| No route matched (404/405) | hook does nothing |

## 4. Tests

New: `tests/test_token_scopes.py`, `tests/test_vex_author_role.py`.

- Map completeness: every non-safe route is mapped or refused.
- Each scope allows its endpoints and nothing else; legacy tokens get
  `read`+`ingest`; default creation is `read`.
- Creation refuses `vex`/`admin` the user does not hold, and unknown scopes.
- A `vex`/`admin` token stops working when the role is removed.
- An admin's non-admin token cannot exercise admin rights (E2 delete).
- Tokens cannot read token values or create tokens.
- VEX writes: 403 for a plain user (session and token), allowed for admin and
  VEX author, 401 unauthenticated; LDAP group lookup, cache and fail-closed.
- Audit record names the actor; denial is audited.
- Migration adds the columns to an old database and keeps old rows legacy.
- Admin UI toggles `is_vex_author`.
