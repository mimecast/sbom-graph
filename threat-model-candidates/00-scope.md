# SBOM Graph System — Candidate Register (phase 1)

**Version:** 3.2 · **Date:** 2026-12-30
**Model:** Claude Opus 5.5 (claude-opus-5-5)
**Skills:** threat-modeling 8.3.0
**Walked against:** `threat-model.md` §3 architecture map (03 role, standalone threat model) · `threat-model-abuse-cases.md` (02 role: UC, SAC, PAC)
**Surfaces in scope:** STRIPED · privacy · containers · software factory · API · identity · crypto/PQC · dependencies

### Taxonomy relevance

| Taxonomy | Groups screened | Checked entry by entry | Relevant | Groups dealt | Reason |
|---|---|---|---|---|---|
| AI and Agentic Systems (EOA) | 5/5 | — | No | — | no model inference, embeddings, agents or MCP in the runtime system; trust scores are deterministic arithmetic |
| Software Factory (SF) | 18/18 | SF-WS, SF-PD, SF-RN, SF-ID, SF-FW, SF-IC, SF-RG, SF-DL | Yes | SF-WS, SF-VC, SF-ID, SF-BS, SF-DR, SF-SG, SF-PV, SF-RG, SF-BM, SF-IM, SF-RT, SF-OR, SF-DL | sbom-graph is an SBOM/VEX store and a CI gate, built with `build-images.sh`/`release.sh` and deployed with Helm; SF-PD and SF-RN out because the repo has no pipeline definition or runner; SF-FW out because the design contains no dependency firewall; SF-IC out because the only infrastructure code is the Helm chart (no state, plan or apply identity), which SF-DL and SF-OR cover |
| Email Infrastructure (EM) | 10/10 | — | No | — | the system sends and receives no mail; contact emails are stored strings only |
| Care Assistant (EOC) | 10/10 | — | No | — | no sensing, monitoring of a person, alerting or care circle |
| Smart Home (OPH) | 14/14 | — | No | — | no devices, hub, radio, vendor cloud or household |
| Critical Infrastructure (BKS) | 19/19 | — | No | — | no OT, SCADA, field devices or essential-service process; BKS-SC and BKS-IX describe essential-service supply chains, which this internal tool is not |
| Hospital and Medical Devices (CRI) | 18/18 | — | No | — | no clinical systems, devices or patient data |

### Elements

| Element | Kind | Trust zone | Source (threat-model.md §) |
|---|---|---|---|
| Traefik ingress and `ServersTransport` | entry point | edge | 3.1, TB1, TB1a |
| `/webhook` on sonatype-lifecycle-release-listener | entry point | application | 3.1, TB1b |
| `/auth/*` routes in `sbom-graph-api/routes/auth.py` | entry point | application | 3.1, TB2 |
| `/ingest/*` routes in `routes/ingest.py` | entry point | application | 3.1, TB2 |
| `/api/v1/*` routes in `routes/api_v1.py` | entry point | application | 3.1, TB2 |
| `/admin/*` routes in `routes/admin.py` | entry point | application | 3.1, TB2 |
| FalkorDB graph `acme-corp` | store | data | 3.5 |
| FalkorDB as Celery broker (`ingest` queue) | store / flow | data | 3.5, TB3 |
| Token and user SQLite DB `/data/tokens.db` | store | data | 3.5 |
| Kubernetes Secrets rendered by the chart | store | cluster | 3.5 |
| Enrichment certifiers and `propagate_effective_scores` | integration | application | 3.1, TB5 |
| LDAP bind from `ldap_service.py` | integration | application | TB6 |
| Downstream CI calling `trust-check` and `policy` | integration | external | TB7 |
| `build-images.sh`, `release.sh`, `deploy.sh` on a workstation | build / deploy | build host | 3.2 |
| Dockerfiles and `helm/charts/sbom-graph/` | build / deploy config | repository | 3.2, 3.4 |
| Pod security contexts and NetworkPolicy templates | runtime / orchestrator | cluster | 3.4, TB8 |

### Inventories

**API inventory.**

| API | Version | Audience | Authentication | Data returned | Owner |
|---|---|---|---|---|---|
| `/api/v1/*` | v1 | engineers, CI pipelines | JWT bearer or session | graph data, scores, policy status, contacts | sbom-graph-api |
| `/ingest/*` | unversioned | engineers, CI pipelines | JWT bearer or session | job and record IDs | sbom-graph-api |
| `/auth/*` | unversioned | engineers | form login, session, JWT | tokens, token metadata | sbom-graph-api |
| `/admin/*` | unversioned | admins | session with `is_admin` | policies | sbom-graph-api |
| `/webhook` | Sonatype IQ format | Sonatype IQ | HMAC-SHA1 | status only | listener |
| `/health` | — | kubelet | none | static status | listener, API |
| Consumed: OSV, ClearlyDefined, Scorecard, OSS Index, deps.dev, endoflife.date, Sonatype IQ REST | external | enrichment, listener | none / API token / basic auth | advisories, licences, scores, SBOMs | upstream |

**Identity flows.** Local login (PBKDF2) · LDAP simple bind · signed Flask session cookie (8 h) · JWT access (1 h) and refresh (30 d) cookies or bearer · personal API tokens (up to 3650 d or no expiry) · admin flag from local DB or LDAP group · service identity to FalkorDB (shared password + `sbom-graph-client` cert) · listener to Sonatype IQ (basic auth) · Sonatype IQ to listener (HMAC secret) · enrichment to OSS Index (user + token).

**Crypto inventory.**

| Use | Algorithm | Controlled by | Protects | Lifetime needed | Quantum-vulnerable |
|---|---|---|---|---|---|
| Ingress TLS | operator certificate, ECDHE | operator | user traffic | session | key exchange yes |
| Traefik to API TLS | self-signed pod cert, unverified | chart | user traffic | session | yes |
| FalkorDB mTLS | Helm `genCA` RSA 2048, 365-day CA and certs | chart | graph and broker traffic | 1 year then expiry | yes |
| JWT signing | HS256 | API | sessions, API tokens | up to never-expiring | no (symmetric) |
| Flask session | itsdangerous HMAC-SHA1 | API | session cookie | 8 h | no |
| Token DB encryption | Fernet (AES-128-CBC + HMAC-SHA256), one key | API | stored API tokens | token lifetime | no |
| Password hashing | PBKDF2-SHA256, 600k | API | local passwords | account lifetime | no |
| Webhook signature | HMAC-SHA1 | Sonatype IQ format | webhook authenticity | per request | no |
| Outbound TLS | public CAs, ECDHE | upstream | enrichment, Sonatype traffic | session | key exchange yes |
