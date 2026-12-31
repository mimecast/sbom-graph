# 02 — Privacy (PRV·L, PRV·DP, PRV·H)

| Prompt | Element | Outcome | ID | Title | Category | Severity | Note |
|---|---|---|---|---|---|---|---|
| PRV·L | Contacts linked to versions and teams | no exposure | — | — | — | — | linking contact to package is the stated purpose |
| PRV·I | Aggregate trust-score and risk-summary endpoints | no exposure | — | — | — | — | aggregates over packages, not people |
| PRV·Nr | `created_by` on annotations and VEX | no exposure | — | — | — | — | attributing security decisions to staff is legitimate accountability |
| PRV·D | `/auth/login` error messages | no exposure | — | — | — | — | one generic message for both failure cases |
| PRV·Dd | `GET /api/v1/patch-plan` returning contact emails | finding | I1 | — | STRIPED-I | Medium | |
| PRV·U | Contacts registered by other users | finding | P1 | — | STRIPED-P | Low | |
| PRV·Nc | GDPR obligations for contact and user data | finding | P1 | — | STRIPED-P | Low | |
| PRV·Di | Trust scores and CI gate decisions | no exposure | — | — | — | — | decisions about packages, not people |
| PRV·Ad | `/api/v1/package/<purl>/trust-check` | no exposure | — | — | — | — | gates builds; no legal effect on people |
| PRV·DP1 | `/auth/login` and token-creation pages | no exposure | — | — | — | — | no consent choices presented |
| PRV·DP2 | Admin-created accounts | no exposure | — | — | — | — | no consent or marketing opt-in exists |
| PRV·DP3 | Token revoke and delete pages | no exposure | — | — | — | — | one-step revoke and delete |
| PRV·DP4 | Login and onboarding flow | no exposure | — | — | — | — | internal staff tool; nothing revealed after commitment |
| PRV·DP5 | Decline paths in the UI | no exposure | — | — | — | — | no shaming copy |
| PRV·DP6 | Report and visualisation pages | no exposure | — | — | — | — | no advertising or tracking |
| PRV·DP7 | Login on report pages | no exposure | — | — | — | — | authentication protects internal data |
| PRV·DP8 | Consent modals | no exposure | — | — | — | — | none exist |
| PRV·H1 | `AUTH_ENABLED` and `initData.enabled` defaults | finding | E5 | — | STRIPED-E | Medium | |
| PRV·H1 | `ingress.tls` and `enrichment.networkPolicy.enabled` defaults | finding | C7 | FalkorDB ingress is unrestricted and the enrichment egress policy is off by default | Container | Medium | |
| PRV·H2 | API token expiry field on `/auth/tokens/create` | finding | S1 | — | STRIPED-S | High | a blank expiry is the easiest path and yields a never-expiring token |
| PRV·H3 | Annotation delete and VEX upload | finding | E2 | — | STRIPED-E | High | the gate-defeating action has no more friction than a read |
| PRV·H4 | Webhook and ingest error bodies | no exposure | — | — | — | — | static messages with a reference ID |
| PRV·H5 | Policy annotation form | no exposure | — | — | — | — | package vulnerability state is shown on the package page |
| PRV·H6 | `/change-password-required` | no exposure | — | — | — | — | admin-driven reset; no self-service recovery channel |
| PRV·H7 | Token creation and admin changes | no exposure | — | — | — | — | internal tool without mail; R2 covers the server-side record |
| PRV·H8 | `/auth/tokens` listing | no exposure | — | — | — | — | users see and revoke their own tokens; S1 covers whether revocation works |
