# 10 — API (OWASP API Security Top 10 2023)

| Prompt | Element | Outcome | ID | Title | Category | Severity | Note |
|---|---|---|---|---|---|---|---|
| API1:2023 | `DELETE /api/v1/policy/annotate/<id>` | finding | E2 | — | STRIPED-E | High | no owner check |
| API1:2023 | `GET /ingest/jobs/<job_id>` | finding | S5 | — | STRIPED-S | Low | |
| API1:2023 | `/api/v1/package/<purl>` and `/api/v1/sbom/<record_id>` | finding | I1 | — | STRIPED-I | Medium | single read model by design; flagged for internal projects |
| API2:2023 | `/auth/tokens/create` and JWT validation | finding | S1 | — | STRIPED-S | High | |
| API2:2023 | `/auth/login` throttle | finding | S4 | — | STRIPED-S | Medium | |
| API3:2023 | Ingest and annotation request bodies | finding | E6 | — | STRIPED-E | Low | mitigated by `additionalProperties: false` |
| API3:2023 | Contact emails returned by `/api/v1/patch-plan` | finding | I1 | — | STRIPED-I | Medium | |
| API4:2023 | Upload size on `/ingest/*` | finding | D1 | — | STRIPED-D | Medium | mitigated |
| API4:2023 | Report routes under `routes/reports/` | finding | D4 | — | STRIPED-D | Medium | |
| API4:2023 | Authenticated `/api/v1/*` routes | finding | AP2 | Authenticated API routes have no per-caller rate limit | API | Low | |
| API5:2023 | `/admin/*` and internal-prefix overlay routes | no exposure | — | — | — | — | `@admin_required` and `@api_admin_required` checked server-side |
| API5:2023 | `caller_is_admin()` reading the token claim | finding | E3 | — | STRIPED-E | Medium | |
| API5:2023 | `AUTH_ENABLED` unset | finding | E5 | — | STRIPED-E | Medium | |
| API6:2023 | `POST /api/v1/policy/annotate` with `type: bad` | finding | E1 | — | STRIPED-E | Medium | one request blocks every consumer of a package |
| API6:2023 | `POST /ingest/vex` | finding | T7 | — | STRIPED-T | Medium | |
| API7:2023 | Certifier URLs built from purls | finding | I7 | — | STRIPED-I | Low | mitigated |
| API8:2023 | `api_v1.bp` and `/ingest/*` CSRF exemptions in `app.py:148-153` | finding | AP1 | API, ingest and VEX routes are CSRF-exempt while accepting cookie authentication, leaving SameSite=Lax as the only defence | API | Medium | |
| API8:2023 | `/auth/logout` at `routes/auth.py:1454` | finding | AP3 | Logout is a GET request, so any page can sign a user out | API | Low | mitigated 2026-12-30 (POST, same-origin, S7) |
| API8:2023 | Traefik to API TLS | finding | T1 | — | STRIPED-T | Medium | |
| API8:2023 | `GET /auth/tokens/debug` | finding | I6 | — | STRIPED-I | Low | |
| API8:2023 | Error responses | finding | I8 | — | STRIPED-I | Low | mitigated |
| API9:2023 | `/api/v1`, `/ingest`, `/auth`, `/admin`, `/webhook` | no exposure | — | — | — | — | every route is documented in `api_docs.html`; one live version |
| API10:2023 | OSV, ClearlyDefined, Scorecard, OSS Index, deps.dev, endoflife.date responses | finding | T8 | — | STRIPED-T | Medium | |
| API10:2023 | deps.dev GetPackage responses read by `refresh_upstream_latest` | finding | T8 | — | STRIPED-T | Medium | display only; bounded body, validated fields (freshness design §5–6) |
| API10:2023 | Certifier responses parsed with `.json()` | finding | D20 | — | STRIPED-D | Low | mitigated 2026-12-30; verified 2026-12-31 |
| API10:2023 | Sonatype IQ REST responses fetched by the listener | no exposure | — | — | — | — | pinned CA, timeouts, the fetched SBOM is schema-checked by the ingest worker |
