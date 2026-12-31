# Design: ending browser sessions and refresh tokens on logout, disable and delete (threat model S7)

**Status:** Implemented (not committed), 2026-12-30, implementation-review fixes applied the same day, on top of the IA1/T7 working tree, following §11 where it overrides §1–§10. Tests: `sbom-graph-api/tests/test_session_revocation.py` (plus `test_log_secrets.py::TestSessionIdNeverLogged` and the model's `test_log_redaction.py`). The threat-model update (S7, AP3, RR2, personal data schema) is still to be applied to `threat-model.parts/`.

**Deviations from the design, with reasons:**

1. `StoredToken.created_by_sid` is stored as `created_by_sid_hash` (SHA-256), because §3.1 says the `sid` itself is never stored.
2. `lookup_user_status` derives the DN from `LDAP_USER_DN_TEMPLATE` with the same RDN escaping as login, instead of recording it at login: the result is the same DN, and API tokens (which have no login row) need it too.
3. ~~Separate role caches~~ Withdrawn after the implementation review (issue 7): admin and VEX-author status are now derived per request from the groups of the one cached `lookup_user_status` read, so a user costs one directory read per window per worker. `lookup_is_admin` / `lookup_is_vex_author` remain as `LDAPService` methods but the request path no longer calls them.
4. §4.2 and §8 test 5 (`directory_removed` rows) are superseded by §11 issue 1: nothing is written from a directory answer, so `directory_removed` is not a revocation reason.
5. Logout refuses a request that carries neither `Sec-Fetch-Site` nor `Origin` (403); §11 issue 12 did not say what to do with neither.
6. "Offers to, defaulting on" (§11 issue 4) is an unticked "Keep my API tokens" box, so a form without the field revokes.
7. The "revoke all rows" admin action (§6) exists as storage methods (`revoke_all_sessions`, `invalidate_all_sessions`, one `UPDATE` each) without a page; the page is a `todo.md` follow-up because it adds an endpoint.
8. The stale window is measured from the last `ACTIVE` answer; an `UNKNOWN` answer is cached for 10 s (`LDAP_UNKNOWN_CACHE_SECONDS`, a constant).
9. `busy_timeout` is set as the sqlite3 `timeout` connect argument (5 s) on both engines.
10. `SESSION_MAX_HOURS` is clamped to 1–168; LDAP timeouts must be above zero.
11. Session JWTs no longer carry `is_admin` (E3 never read it).
12. Rule 14 asks for failing tests first; most of the first-round tests were written alongside the code rather than run red first. The implementation-review fixes below were all written red first.

**Implementation review (2026-12-30), ten issues, all fixed** (tests: the classes after the "Second review" banner in `test_session_revocation.py`):

1. Login racing a password change or reset: a login session (and an API token) is stamped with the *start of its request*, before the password check, not the time it is written; `_start_login` also refuses when `sessions_valid_after` is later than that stamp. The browser that changes its password gets a session stamped with the change's own commit time (`UserStorageService.change_password_at`). The reviewer's "reset during PBKDF2" ordering was not reproducible (authenticate re-reads the user after the hash check and sees `must_change_password`), but the same race one step later (reset just before the session row is written) was, and is fixed.
2. API tokens with no live session link: new `local_users.tokens_valid_after`, checked on every API-token request (`get_active_api_token_scopes(..., not_before=...)`). Set at creation, admin reset, disable and self-service change (unless "keep" is ticked). Delete revokes the token rows in its own transaction, and a recreated user gets a new `tokens_valid_after`. **Decision:** disable sets it too, so re-enabling an account no longer revives its API tokens (it did under S1); the user mints new ones.
3. Token revocation as a separate write: gone. The `tokens` rows are marked revoked inside the password-change / reset / disable / delete transaction (the token store shares the SQLite file), so a failure fails the whole operation and the actor sees the failure; `tokens_valid_after` refuses the tokens whatever the rows say.
4. Weak tests: new tests use tokens with no session link and tokens from an expired session, check `tokens_valid_after` with the rows un-revoked, and the disable test re-enables before checking. Mutation runs (each protection removed in turn) fail at least one test each.
5. Logout after the request hook cleared the session: the refused `sid` is kept on `flask.g` and logout revokes it.
6. Token minted from a concurrently revoked session: `store_token` inserts, then checks the session row is open, in one transaction (the insert holds the write lock), and rolls back otherwise.
7. LDAP path: service-bind lookups use `get_info=NONE`; roles come from the cached groups (one read per user per window); a per-worker circuit breaker stops lookups for `LDAP_UNKNOWN_CACHE_SECONDS` after the directory is unreachable, with one probe at a time after that. Only an unreachable directory trips it (`DirectoryStatus.unreachable`), not a bad entry. While the directory is unknown a user inside the stale window stays signed in but holds no admin or VEX-author role (as before).
8. Docs/UI: the token page says a browser-created token is revoked when its session is signed out (not when it expires); the password page says what "Keep my API tokens" keeps; api_docs.html is exact about expiry versus revocation. `revoke_user_sessions` now skips already-expired sessions, so their tokens are kept when the user keeps tokens.
9. Logout's `Origin` fallback: exact comparison kept (scheme included); new optional `PUBLIC_ORIGIN` names the browser-facing origin for TLS termination with `TRUSTED_PROXY_HOPS=0`.
10. Nits: the directory cache and the LDAP row check fold ASCII letters only (`ß`/`ss` and the Kelvin sign stay distinct); `/auth/status` resolves `is_admin` per request; the user DN escapes NUL as `\00`.

**Third review (second fresh-context review of the fixes, 2026-12-30), all fixed** (tests: the classes after the "Third review" banner in `test_session_revocation.py`):

- N3 (issue 1 again): a login could still start between a change's timestamp and its commit. Now the change takes SQLite's write lock (`BEGIN IMMEDIATE`) before it reads the clock (password hashing is done before the lock), and recording a local login session re-reads the user row in the insert's own transaction: refused unless the verified hash is still stored, the user is enabled and `sessions_valid_after` has not passed the session's start. `authenticate` carries the hash it verified. The separate re-read check in `_start_login` (`changed_since`) was removed as redundant.
- N2: the session rows and the tokens those sessions minted are revoked inside the password-change, reset, disable and delete transactions (`user_storage._end_login_session_rows`), so "keep my API tokens" cannot keep a token of a signed-out session even if the token store's own write would fail; the routes only audit (`login_sessions_revoked`).
- N1/N4: only connect / service-bind failures, communication and socket errors, response timeouts and busy/unavailable results mark the directory unreachable; any other result (insufficientAccessRights, referral, sizeLimit, invalidDNSyntax) is UNKNOWN for that user only. Any answer that reached the directory closes the breaker.
- N7: `create_app` refuses to start unless the user store and the token store use the same file.
- N5/N6: README and SPECIFICATION state exactly what is guaranteed; the Disable button asks for confirmation and says API tokens end for good.

**Fourth review (LDAP gaps, 2026-12-30), all fixed** (tests: the classes after the "Fourth review" banner in `test_session_revocation.py`). Deviation 2 above is withdrawn: the entry DN is now recorded at login.

- H1: the per-request BASE read (and, with a service bind, login) also reads AD `userAccountControl` (bit 0x2), `nsAccountLock` (`TRUE`) and `pwdAccountLockedTime` (present); any marker set means `NOT_PERMITTED`. Optional `LDAP_ACTIVE_FILTER` is the read's filter, so a non-matching entry is `NOT_PERMITTED`; it is parsed at start-up.
- M1: login records the entry's `entryUUID` / `objectGUID` / DN (`directory_id`) and DN (`directory_dn`) on the login session and on API tokens minted from it (nullable columns, additive migration). A credential whose `directory_id` differs from the directory's is refused; nothing is written on `UNKNOWN`. Rows without an identifier: sessions are refused (each user signs in once after upgrading). API tokens were first bound to the entry on their first fresh `ACTIVE` answer; **superseded by maintainer decision (Brett Crawley, 2026-12-30, S7 residual 3): every LDAP API token without a recorded `directory_id` is refused, with or without a service bind, so every LDAP API token must be re-created after the upgrade.** No-bind logins record `dn:<bound DN>` (`bind:<name>` for a UPN template) so tokens minted after the upgrade work. The refusal is logged (username only, no identifier); like the other credential refusals it is not audited. `bind_api_token_directory_identity` was removed. The reused-username residual of legacy binding is gone.
- M2: with LDAP and no service bind, a token's expiry is capped at its minting session's (the form says so); the README and start-up warning say it.
- L1: `authenticate` logs group counts only, never e-mail, display name or group names.
- L2: each request reads the DN recorded at login; `create_app` refuses a `LDAP_USER_DN_TEMPLATE` that is not a DN when `LDAP_SEARCH_FILTER` is empty.
- L3: the breaker has a generation counter; a lookup closes it only if it was not opened after the lookup started.
**Finding:** S7, Medium, open (`threat-model.parts/06a-striped-ST.md`).
**Why a design first:** it changes authentication (root `AGENTS.md` rule 3).
It needs an independent security review before implementation, and an update
to the threat model when it lands.

## 1. Problem

After a user signs in to the web UI, the API trusts three credentials without
checking the user again:

| Credential | Where it lives | Lifetime | What checks it today |
|---|---|---|---|
| Flask session cookie | the browser; signed with `FLASK_SECRET_KEY`, client-side, nothing kept on the server | 8 hours (`PERMANENT_SESSION_LIFETIME`, `app.py:116`) | signature and age only |
| Session access JWT (`access_token_cookie`, or a bearer header) | the browser, or anything that copied it | 1 hour (`JWT_ACCESS_TOKEN_EXPIRES_HOURS`) | signature and expiry; `jwt_payload_is_revoked` returns `False` for anything that is not an API token (`routes/auth.py:183-185`) |
| Refresh JWT (`refresh_token_cookie`) | the browser | 30 days (`JWT_REFRESH_TOKEN_EXPIRES_DAYS`, `config.py:130`) | signature and expiry; `/auth/refresh` (`routes/auth.py:555-581`, CSRF-exempt) mints a new access token from it |

So:

- **Logout** (`routes/auth.py:538-552`) clears the cookies in *this* browser.
  A copy of any of the three, taken earlier, keeps working.
- **Disabling or deleting a local user** blocks new logins and the user's API
  tokens (S1), but not their browser credentials. The refresh JWT renews
  access for up to 30 days.
- **In LDAP mode**, nothing re-reads the directory after login. A leaver
  removed from the directory keeps access until the refresh JWT expires.
- **Password change and admin password reset** leave other sessions running,
  so a user who changes a password because they suspect a stolen session does
  not end it.

Admin *rights* are already re-checked on every request (E3); this design is
about whether the person may use the system at all.

## 2. Goals and non-goals

**Goals**

1. A logout ends that login everywhere it was copied to, within one request.
2. Disabling or deleting a local user ends all their sessions and refresh
   tokens within one request.
3. In LDAP mode with a service bind, removing a user from the directory, or
   from `LDAP_REQUIRED_GROUP` / `LDAP_ALLOWED_GROUPS`, ends their access
   within the cache window (60 seconds, as for admin status).
4. A password change ends every other session of that user; an admin password
   reset ends all of them.
5. No measurable cost on the request path: one indexed lookup, no write on
   most requests.

**Non-goals**

- API tokens. S1 already checks them against the token store, and IA1 adds
  scopes. This design reuses that store but does not change API tokens.
- MFA (IA2) and single sign-on.
- A "sign out of all devices" page for users. The data model supports it; the
  page is a follow-up (§9).
- Multi-replica deployments. The token database is SQLite on one pod (RR2).
  §7 says what has to change if the API scales out.

## 3. Decision: a server-side login session record, named by `sid`

Every interactive login creates one row in a new `login_sessions` table in the
existing token database (`services/token_storage.py`, the same SQLite file and
engine as API tokens). The row is the single thing that is revoked. All three
credentials carry its identifier, and every check looks it up.

Alternatives considered and rejected:

| Option | Why not |
|---|---|
| Server-side Flask sessions (Flask-Session with Redis or SQL) | New dependency (rule 16) and a new data store; still leaves the two JWTs to solve separately |
| A blocklist of revoked JWT `jti`s | Covers logout, but not "disable user": we would have to know every `jti` a user holds. Needs the same table anyway |
| Shorten every lifetime (for example 15-minute access, no refresh) | Reduces the window but never closes it, and makes the UI sign users out constantly |
| Re-check the user only on `/auth/refresh` | Leaves the 8-hour session cookie and the 1-hour access JWT unchecked |

### 3.1 Data model

New table `login_sessions` (SQLAlchemy model next to `StoredToken`):

| Column | Type | Notes |
|---|---|---|
| `id` | integer PK | |
| `sid_hash` | `String(64)`, unique, indexed | SHA-256 of the `sid`. The `sid` itself is never stored, so a copy of the database cannot be replayed as a session |
| `username` | `String(255)`, indexed | needed to revoke all of a user's sessions |
| `auth_method` | `String(16)` | `local` or `ldap` |
| `created_at` | datetime, UTC | |
| `expires_at` | datetime, UTC | absolute end: `created_at` + `SESSION_MAX_HOURS` (new, default 12). Refresh never extends it |
| `revoked_at` | datetime, nullable | |
| `revoked_reason` | `String(32)`, nullable | `logout`, `user_disabled`, `user_deleted`, `password_changed`, `password_reset`, `admin_revoked` |

No IP address and no user agent are stored: they are personal data with no
purpose here (minimisation, threat model §3.3 personal data schema). Rows are
deleted 30 days after `expires_at` or `revoked_at`, by the same sweep that
runs at login (§5), so the table does not grow without bound.

The migration follows the existing `_migrate_schema` pattern: create the table
if it is missing. No existing data is touched.

### 3.2 The `sid`

- 32 bytes from `secrets.token_urlsafe(32)`, generated at login.
- Stored in the Flask session (`session["sid"]`) and as a `sid` claim in the
  session access JWT and the refresh JWT.
- Never logged. `sbom_graph_model.log_redaction` gets a pattern for a `sid=`
  key so an accidental log line is masked (rule 10), with a test in
  `tests/test_log_secrets.py`.

### 3.3 Login

In each of the three login paths (`routes/auth.py` LDAP at ~419, local admin at
~467, local user at ~502, plus the first-user and password-change paths at
~914 that also mint tokens):

1. `session.clear()` before writing the new session. This also fixes the false
   claim, noted in the v3.1 reconciliation, that sessions regenerate on login.
2. `sid = token_storage.create_login_session(username, auth_method)`.
3. `session["sid"] = sid`, and `additional_claims={"sid": sid, ...}` on
   `create_access_token` and `create_refresh_token`.

A helper `_start_login(user, auth_method, response)` replaces the duplicated
code in those paths, so a future login path cannot forget the `sid`.

## 4. Checks

One function decides whether an interactive credential is still good:

```python
def login_session_is_active(sid: str | None, username: str | None) -> bool:
    """True only if sid names an unrevoked, unexpired session of username,
    and username may still use the system (local: exists and is_active;
    LDAP: §4.2)."""
```

It is called from three places:

| Place | Credential | Change |
|---|---|---|
| `jwt_payload_is_revoked` (`routes/auth.py:169`), the Flask-JWT-Extended blocklist loader | session access JWT and refresh JWT | Today returns `False` for anything but an API token. New: for `type` access or refresh, return `not login_session_is_active(payload.get("sid"), payload.get("sub"))`. This covers `/auth/refresh` automatically, because `@jwt_required(refresh=True)` runs the blocklist loader |
| `auth_required` session branch (`routes/auth.py:358`) | Flask session cookie | Require `login_session_is_active(session.get("sid"), session.get("username"))`; otherwise `session.clear()` and treat as signed out |
| `caller_is_admin` session branch (`routes/auth.py:279`) and `admin_required` | Flask session cookie | Same check before the admin check |

Credentials issued before the change have no `sid`, so they fail the check:
everyone signs in once more after the upgrade. That is the intended,
fail-closed behaviour, and the release notes say so.

### 4.1 Local users

`login_session_is_active` reads the user with `get_user_by_username` and
requires `is_active`. That is the same query `current_admin_status` already
runs per request, so the two share one lookup per request (a request-scoped
`flask.g` cache).

### 4.2 LDAP users

- **With a service bind** (`LDAP_BIND_DN` set): a new
  `LDAPService.lookup_user_status(username)` returns the user's existence and
  groups in one search. `lookup_is_admin` is rebuilt on top of it, so one
  directory search serves both checks. The user is active if the entry exists
  and passes `LDAP_REQUIRED_GROUP` / `LDAP_ALLOWED_GROUPS` exactly as login
  does (one shared function, so the two rules cannot drift). Results are cached
  per worker for 60 seconds, like admin status today. When the directory finds
  the user gone, every session of theirs is revoked with reason
  `directory_removed`, so the revocation survives a later directory outage.
- **On a directory error:** keep the last good answer for up to the cache
  window, then fail closed (signed out), logged with `logger.exception()`.
  An outage longer than 60 seconds signs LDAP users out; the admin page shows
  why. This is a deliberate trade: availability of the UI against a leaver
  keeping access.
- **Without a service bind:** the API cannot ask the directory anything after
  login. The session row still makes logout work, but disable and delete in
  the directory are not seen. To bound that, the absolute session lifetime
  (`expires_at`) in this mode is the Flask session lifetime (8 hours), not 30
  days, and the start-up log says so. The threat model records this residual
  under S7.

### 4.3 Revocation points

| Event | Call | Sessions revoked |
|---|---|---|
| `/auth/logout` | `revoke_login_session(sid, "logout")` | this one |
| Admin disables a user (`routes/auth.py:1150`) | `revoke_user_sessions(username, "user_disabled")` | all of that user's |
| Admin deletes a user (`routes/auth.py:1223`) | `revoke_user_sessions(username, "user_deleted")` | all |
| User changes password (`routes/auth.py:936`) | `revoke_user_sessions(username, "password_changed", keep=sid)` | all but the current one |
| Admin resets a password (`routes/auth.py:1181`) | `revoke_user_sessions(username, "password_reset")` | all |
| LDAP lookup finds the user gone or outside the allowed groups | `revoke_user_sessions(username, "directory_removed")` | all |

Each revocation writes an audit record (`sbom_graph_api.audit` logger) with the
actor, the subject and the reason, never the `sid`.

Logout is reachable by GET today (finding AP3), so a cross-site link can sign a
user out. With this design that becomes a real revocation, which is a nuisance
but not an escalation. AP3 should be fixed in the same change: make
`/auth/logout` POST-only with CSRF, and change the navigation link to a form.

## 5. Performance

- **Read path:** one `SELECT` by the unique `sid_hash` index per request, plus
  the user lookup the admin check already does. The S1 check for API tokens
  has the same shape; it was measured at well under a millisecond on SQLite.
  The implementation benchmarks `login_session_is_active` (10 000 rows, 10 000
  calls), records the number in the docstring, and adds a loose upper-bound
  test (root `AGENTS.md`, "Performance").
- **Write path:** `last_seen_at` is written only when it is more than a minute
  old, so a page that fires ten API calls writes at most once. SQLite runs in
  WAL mode (check and set at engine creation) so these writes do not block
  readers in other gunicorn workers.
- **Sweep:** at each login, delete rows whose `expires_at` or `revoked_at` is
  more than 30 days old. This is a bounded `DELETE` on an indexed column.

## 6. Failure modes

| Failure | Behaviour |
|---|---|
| Token database unreadable or locked past the busy timeout | Fail closed: signed out (401 or redirect), `logger.exception()` with the request ID. No exception text in the response (rule 10) |
| Credential without a `sid` (issued before the upgrade) | Signed out; sign in again |
| `sid` valid but the user was renamed | Usernames are immutable in the local store; in LDAP a rename is a new identity, so the old sessions fail the directory check |
| Clock skew between gunicorn workers | All workers share one host clock; `expires_at` is compared in UTC |
| `FLASK_SECRET_KEY` or `JWT_SECRET_KEY` leaks | Out of scope for S7; rotating the key signs everyone out, as today. Revoking all rows (`revoke_user_sessions` for everyone) is offered as an admin action |
| Auth disabled (`AUTH_ENABLED=false`) | No change: no checks run |

## 7. Scaling out

The table lives in the per-pod SQLite token database, as API tokens do. With
more than one API replica, a logout on one pod would not reach the others. When
RR2 adds replicas, the token database (both tables) must move to a shared
store first, for example PostgreSQL through the existing SQLAlchemy layer. The
interfaces in §4 do not change. This is recorded under RR2.

## 8. Tests

Write the failing tests first (rule 14). In `sbom-graph-api/tests/test_session_revocation.py`:

1. After logout, the old session cookie, access JWT and refresh JWT each get
   401 (JSON) or a redirect to login (browser).
2. After an admin disables a user: their other browser's session, access JWT
   and `/auth/refresh` all fail on the next request.
3. Same after delete; after admin password reset.
4. After a self-service password change, the current session keeps working and
   another session fails.
5. LDAP with a service bind: a user removed from `LDAP_REQUIRED_GROUP` is
   signed out once the 60-second cache expires (time is injected, not slept),
   and their rows show `directory_removed`.
6. LDAP directory error: last good answer within the window, signed out after
   it.
7. LDAP without a service bind: logout works; `expires_at` is 8 hours.
8. Credentials without a `sid` are rejected.
9. The `sid` never appears in captured logs at any level (added to
   `tests/test_log_secrets.py`), and the stored value is a hash.
10. Migration: an existing token database without the table gains it, and API
    tokens keep working.
11. Performance: the loose upper-bound test from §5.
12. AP3: `GET /auth/logout` no longer signs out; `POST` with a CSRF token does.

## 9. Documentation and threat-model changes when this lands

- `threat-model.parts/06a-striped-ST.md` S7 → 🟢 with evidence, keeping the
  LDAP-without-bind residual; AP3 → 🟢 if fixed here; register and roll-up
  recomputed; personal data schema (`04-surface.md`) gains the
  `login_sessions` row (username, timestamps, 30-day retention after end).
- `api_docs.html`: `/auth/logout` is POST; 401 `token_revoked` now applies to
  session tokens; sign-in-again note for the upgrade.
- API `README.md`: behaviour on disable and password change; LDAP service
  bind is now needed for leaver detection.
- `SPECIFICATION.md` authentication section; `sbom-graph-api/AGENTS.md`
  "Security Considerations".
- Follow-ups for `todo.md`: a user-facing "your sessions" page with "sign out
  everywhere"; an admin view of a user's active sessions.

## 10. Questions for the reviewer

1. Is failing closed on a directory outage longer than 60 seconds acceptable,
   or should the window be configurable (for example up to 15 minutes)?
2. Should refresh tokens rotate on each use (a new refresh JWT, old `sid`
   kept)? It would detect a stolen refresh cookie being used in parallel, at
   the cost of more state. This design does not rotate, because revocation
   already ends a stolen copy once anyone notices.
3. Is 30 days still the right absolute lifetime now that it can be revoked, or
   should it come down to, say, 7 days?

## 11. Review outcome (2026-12-30) — these decisions override §1–§10 where they differ

An independent reviewer, starting from the code and this document, confirmed
the library behaviour the design rests on: the Flask-JWT-Extended blocklist
loader runs for refresh tokens and for `verify_jwt_in_request(optional=True)`
whenever a token is present. It also found the issues below. Each is accepted
into the design.

| # | Severity | Issue | Decision |
|---|---|---|---|
| 1 | **Blocker** | `_get_user_info` returns `{}` on an LDAP error (`ldap_service.py:238-241`), so "could not ask" looked like "user gone", and §4.2 would have written permanent `directory_removed` revocations for every LDAP user after one failed search | `lookup_user_status` returns one of three states: `ACTIVE`, `NOT_PERMITTED` (found and outside the allowed groups, or a successful search with no entry) or `UNKNOWN` (any exception, a non-success result, or more than one entry). **No revocation row is ever written from a directory answer**; the per-request check denies a removed user anyway. The lookup reads the same entry login binds to (a BASE-scope read of the DN from `user_dn_template`, recorded at login), not a `search_filter` search that can name another entry |
| 2 | Should-fix | Many places read the session directly: `/`, the `after_request` home-button hook, `policy_admin.html`, `/auth/status`, `/auth/refresh`, `change_password`, `admin_users` | Validate the session once in `app.before_request`: if it is marked authenticated and `login_session_is_active` fails, `session.clear()` before any view, decorator or template runs. When a session JWT and a session cookie carry different `sid`s, ignore the cookie for that request. Tests cover `/`, `/auth/status` and a bearer token for one user alongside a cookie for another |
| 3 | Should-fix | `/auth/refresh` mints an access token without a `sid` (`auth.py:570-573`) | Refresh copies `sid` from the verified refresh token and takes nothing from the Flask session (drop the `is_admin` copy; E3 resolves admin per request) |
| 4 | Should-fix | An API token minted from a stolen session survives logout and password change, and LDAP API tokens are not checked against the directory (`jwt_payload_is_revoked` checks the owner only when LDAP is off) | Extend the cached LDAP status check to API tokens. Add `created_by_sid` to `StoredToken`; revoking a session also revokes the tokens minted from it. Admin password reset revokes the user's API tokens; a self-service password change offers to, defaulting on |
| 5 | Should-fix | `keep=sid` on password change keeps a thief who copied this browser's cookies | Revoke every session including the current one, then start a new login for this browser with a new `sid` |
| 6 | Should-fix | The forced-password-change path does not check `is_active` (`user_storage.py:406-411`) and sets the pending state without clearing the session; a user disabled while the change is pending can still sign in. **This bug exists today** | `session.clear()` before the pending state; the pending state expires after 10 minutes; `_start_login` re-reads the user and refuses an inactive or missing one. Failing test first |
| 7 | Should-fix | The user change and the revocation are separate writes: a failed second write leaves old sessions alive after a password reset, and a login racing a reset can survive it | Add `users.sessions_valid_after` (UTC), set in the same transaction as a password change or reset, disable or delete; a session is active only if `created_at >= sessions_valid_after`. Row revocations stay for audit. "Sign everyone out" is one `UPDATE` |
| 8 | Should-fix | A request runs `verify_jwt_in_request`, and so the blocklist loader, up to three times | Cache the loader's verdict and the user row in `flask.g` per request. Benchmark the whole decorator stack, not one function |
| 9 | Should-fix | ldap3 has no timeouts by default, and the lookup would now sit on every LDAP request; a hung directory pins all four gunicorn threads per pod | `Server(connect_timeout=3)` and `Connection(receive_timeout=3)`, configurable; one lookup per username per worker at a time; `UNKNOWN` cached briefly so an outage does not reconnect on every request |
| 10 | Should-fix | `last_seen_at` had no reader and is activity-tracking personal data | Dropped (minimisation), with the WAL write path it needed. `busy_timeout` is still set explicitly |
| 11 | Should-fix | The blocklist loader lets any token `type` other than `api_token` through, and the concurrent IA1/T7 work touches the same loader, token store and login paths | The loader is exhaustive: `api_token` → token store; `access` or `refresh` → session check; anything else → revoked. Implement after IA1/T7 lands; any role added by that work is resolved per request like admin, never from a login-time flag |
| 12 | Should-fix | Logout | Logout revokes every `sid` found in any presented credential (session, access cookie or bearer, refresh cookie; JWTs decoded with `allow_expired=True` and the revocation check skipped) and needs no authentication. POST-only, accepted on a same-origin `Origin`/`Sec-Fetch-Site` check instead of a CSRF token, so a page left open past the CSRF time limit can still sign out. If the revocation write fails, the cookies are still cleared and the user is told sign-out may be incomplete. The six logout links become forms |
| 13 | Nit | Accuracy | The Flask session lifetime is sliding, not absolute. The login paths are LDAP, first-user, local, forced change and refresh. `create_all` creates the table. Never log the session or a JWT whole. Name all the LDAP group settings and share one function with login. Compare LDAP usernames case-insensitively, or store the canonical `uid`. The chart fails to render with `sbomGraphApi.replicas > 1` while the token store is SQLite. The API-token default lifetime is separated from the refresh lifetime |

**Answers to §10, as recommended by the reviewer (the outage window needs a
named maintainer's decision, AGENTS.md "Who decides"):**

1. Directory outage: `LDAP_STATUS_STALE_SECONDS`, default 300, hard cap 900.
   **Accepted by Brett Crawley (maintainer), 2026-12-30:** up to 5 minutes of
   continued access for a last-known-active user during a directory outage.
   The last `ACTIVE` answer is used only while the directory returns
   `UNKNOWN`; a `NOT_PERMITTED` answer takes effect at the next 60-second
   cache expiry. The first stale use and the final fail-closed are logged.
2. Refresh rotation: not now. Nothing in the UI or the CLI calls
   `/auth/refresh`. Record rotation with reuse detection in `todo.md` for when
   a client needs it.
3. Lifetime: the absolute session lifetime drops from 30 days to 12 hours
   (`SESSION_MAX_HOURS`), and browser login stops issuing a refresh cookie
   until a client needs one.

**Test changes from the review:** test 4 now expects the current session to be
replaced (new `sid`), not kept. Added: issue-6 regression test, mixed-identity
request, `/` and `/auth/status` after revocation, refresh keeps `sid`, unknown
token type rejected, LDAP `UNKNOWN` never signs out within the stale window and
never writes a revocation, LDAP timeouts, API tokens minted from a revoked
session, and logout with an expired CSRF page.
