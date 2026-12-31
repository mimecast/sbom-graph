# 12 — Identity (IDN)

| Prompt | Element | Outcome | ID | Title | Category | Severity | Note |
|---|---|---|---|---|---|---|---|
| IDN-01 | `/auth/login` for local and LDAP accounts | finding | IA2 | Neither local nor LDAP sign-in offers multi-factor authentication, including for admins | Identity | Medium | |
| IDN-02 | Admin sign-in | finding | IA2 | — | Identity | Medium | no phishing-resistant factor |
| IDN-03 | `/change-password-required` and admin password reset | no exposure | — | — | — | — | no self-service recovery channel to subvert |
| IDN-04 | Flask session cookie and JWT refresh cookie | finding | S1 | — | STRIPED-S | High | logout cannot revoke a 30-day refresh token |
| IDN-05 | OAuth and OIDC flows | no exposure | — | — | — | — | the system uses neither |
| IDN-06 | JWT validation in Flask-JWT-Extended | no exposure | — | — | — | — | single issuer and audience; HS256 pinned in config |
| IDN-07 | Access and refresh tokens in cookies | finding | S1 | — | STRIPED-S | High | no rotation or reuse detection |
| IDN-08 | LDAP bind to the directory | finding | T2 | — | STRIPED-T | Medium | |
| IDN-09 | Object-level authorisation on annotations | finding | E2 | — | STRIPED-E | High | |
| IDN-09 | API token rights | finding | IA1 | API tokens carry the creating user's full rights, so a token issued only to read the gate can also ingest, upload VEX and delete annotations | Identity | Medium | |
| IDN-10 | FalkorDB service credentials | finding | S2 | — | STRIPED-S | Medium | |
| IDN-10 | Listener credentials | finding | E4 | — | STRIPED-E | Medium | |
| IDN-11 | Admin flag frozen in tokens | finding | E3 | — | STRIPED-E | Medium | |
| IDN-12 | API tokens of users removed from LDAP | finding | S1 | — | STRIPED-S | High | tokens keep working after the directory account is disabled |
