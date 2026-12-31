# SBOM Graph System — Threat Model

**Version:** 3.3 (threat-modeling 8.3.0 standard; v3.2 plus the package-identity findings and the fixes verified on 2026-12-31) · **Date:** 2026-12-31
**Prepared by:** **Brett Crawley, Principal Application Security Engineer** — author of this threat model and facilitator of the validation session(s); produced with AI assistance.
**Model:** Claude Opus 5.5 (claude-opus-5-5)
**Skills:** threat-modeling 8.3.0
**Supersedes:** `threat-model.md` v3.2 (2026-12-30), v3.1 (2026-12-30), v3.0 (2026-12-29), v2.0 (2026-12-29, pre-8.3.0 form) and v1 (last revised 2026-07-28) · **Candidate register:** `threat-model-candidates/` · **Abuse cases:** `threat-model-abuse-cases.md`
**Method:** STRIPED per element (57 prompts) + LINDDUN, dark-pattern and human-centered security passes (PRV) against the §3 architecture map and the abuse cases in `threat-model-abuse-cases.md`; containers (CN, ATT&CK Containers, OWASP K10/D10, CIS, Pod Security Standards); Software Factory Threat Taxonomy (13 groups + SF-T); OWASP API Security Top 10 2023; identity checks IDN-01–12; crypto and PQC checks PQC-01–10; dependency evaluation — mapped to OWASP Top 10 (2025), CWE, ATT&CK, GDPR and NIS2.

**Status legend:** 🔴 Open · 🟡 Partial / In progress (issue cited) · 🔵 Planned · 🟢 Mitigated / Live · ⚪ Accepted. Severities: Critical / High / Medium / Low / Info.

> This is the system-level threat model for the `sbom-graph` monorepo. It covers the threats
> that cross components or live in the shared infrastructure: the Helm umbrella chart,
> FalkorDB and its Redis broker role, ingress, and the trust that CI pipelines place in the
> scores and annotations the system produces. Since v3.1 it is the only threat model:
> the five component models were checked against the code and folded in (§12). The model rests on a read of the code and
> chart at commit `102f90a` plus the working tree of 2026-12-31. Every significant finding
> carries a concrete example threat and a concrete example mitigation inline.

---

## Executive TL;DR

**Release verdict: Ship with conditions** — there are no Critical findings. Anyone with an account, including a leaver, could quietly lift a security ban so a dangerous package passed every gate. That is fixed and tested, not committed; do not rely on the gate until it is released. Still open: anyone who can upload an SBOM can make another team's data look safer or worse (KC5; designed, not built). New in v3.3: blank or padded names, and components with no group, could split or merge package records so reports missed affected applications (T28, T29, High). New uploads are fixed; existing graphs need the repair in CHANGELOG.md upgrade step 1.

**Fix before release (done 2026-12-30, not committed)**
1. Anyone could delete any annotation, including a security ban, with no record. Now only the creator or an admin can, leaving a tombstone and an audit line (E2, R1, KC1).
2. Tokens could have no expiry, revocation did not stop them, and a demoted admin kept admin rights. Now every request checks the token store, tokens expire within 365 days, and admin rights are checked per request (S1, E3).

**Also done, not committed:** S7, S8, T23, D14, D17, the KC2–KC4 breaks, and on 2026-12-31 I15, D16, D18, D20, T28–T36, D21, SF9 and SF10; see §1.

**Fix next:** ingest authorisation (T18–T20, KC5); the identity repair on every graph (T28, T30); gate thresholds (SF7); annotation roles (E1); VEX scoping (T7); first CI release (SF2); admission signature checks (C3); per-component certificates (S2); certificate renewal (PQ1).

**Risks needing sign-off:** FalkorDB SSPL and ldap3 LGPL — legal counsel (O4). Unencrypted FalkorDB volume — platform owner (I5).

**The worst plausible story:** a leaver with a non-expiring token deletes the ban on a library with a known remote-code-execution flaw, and every pipeline ships it with no record of who lifted the ban (KC1). After release, revocation ends that token and a non-admin delete returns 403. What remains: an LDAP leaver's token lasts until it expires or is revoked (E3).

**What's working:** signed webhooks; mutual TLS to FalkorDB; parameterised Cypher; strict schemas; no exception detail in responses; distroless, non-root containers; `trust-check` fails closed.

---

## 1. What changed from the previous pass

| Previous-pass worry | Reality found this pass | Verdict |
|---|---|---|
| **v1 S1 — unauthenticated webhook poisons the graph** | `/webhook` verifies `X-Nexus-Webhook-Signature` with `hmac.compare_digest` and fails closed when `WEBHOOK_SECRET` is unset | **Resolved — survives as S3 (mitigated) and T10 (replay)** |
| **v1 S2 — FalkorDB password not set** | `falkordb-secret.yaml` generates a 32-character password; every client injects it via `secretKeyRef` | **Resolved — the single shared password survives as S2** |
| **v1 S3, S6, S8 — TLS gaps to FalkorDB** | API, listener, workers and init job all mount the shared CA and client cert; FalkorDB runs `--tls-auth-clients yes` by default | **Resolved — survives as T3 (mitigated)** |
| **v1 S4, S7 — chart missing API and Sonatype secrets** | `sbom-graph-api-secret.yaml` auto-generates the three API keys; `sonatype-secret.yaml` provisions Sonatype credentials | **Resolved — env-var delivery survives as I2** |
| **v1 S5 — no NetworkPolicy for FalkorDB** | Enrichment egress policy exists but is off by default; FalkorDB ingress is still open | **Survives as C7** |
| **v1 S9 — no ingress in the chart** | `ingress.yaml` and a Traefik `ServersTransport` now exist; the transport sets `insecureSkipVerify: true` | **Resolved — new weakness T1, since mitigated** |
| **v1 I1, I2 — root TLS init container, unpinned Alpine** | TLS is generated by Helm `genCA`; no Alpine image remains | **Resolved; root init containers remain for FalkorDB as C5** |
| **v1 I3 — FalkorDB `latest` tag** | pinned to `v4.18.11`, but by tag not digest | **Largely resolved — survives as C1** |
| **v1 I5 — token DB on emptyDir** | `data` volume is a PVC by default | **Resolved** |
| **v1 low item — listener `umask = 0`** | `gunicorn.conf.py:27` sets `umask = 0o022` | **Resolved** |
| **v1 low item — listener errors expose `str(e)`** | listener returns static messages with a `reference` request ID | **Resolved — survives as I8 (mitigated)** |
| **v2.0 E1 — CertifyGood annotations pass the CI gate (High)** | the annotation types are `bad`, `hold` and `good`; `check_policy` returns fail on any `bad`, hold on any `hold`, and ignores `good`; `trust-check` reads only scores | **Corrected — a `good` annotation changes no gate verdict; E1 re-framed as any user blocking a package (Medium); E2, deleting a security team's block, is the High** |
| **v1 D2 — graph readable without auth** | chart sets `AUTH_ENABLED=true`; the application default is still `false` | **Survives as E5** |

New findings this pass surfaces: **S1** revoked API tokens stayed valid (mitigated), **S2** one shared FalkorDB identity, **S4** spoofable per-worker login throttle, **S5** cross-user job status reads, **S6** API pod held FalkorDB's server key (mitigated), **T1** unverified ingress-to-API TLS (mitigated), **T2** plaintext LDAP default, **T10** webhook replay, **T11** broker-side ingest bypass, **R1–R3** audit gaps, **I4** password on the command line, **I6** token debug route, **P2** log retention, **E2** cross-user annotation delete (mitigated), **E3** frozen admin claim (mitigated), **E4** listener over-privilege, **D5** "never enriched" looks clean, **O1** trust propagation drift (decay fixed in the working tree on 2026-12-29), **O3** no CI security gates in the repo, **C2–C6** container hardening, **RR1** co-located backups.

New in v3.0 from the 8.3.0 instruments: **SF1** no lockfile, **SF2** workstation releases, **SF3** internal names open to dependency confusion, **SF4** VEX never expires, **SF5** no deployment record, **SF6** policy gate passes unknown purls, **SF7** caller-chosen gate thresholds, **SF8** incomplete SBOMs read as complete, **AP1** cookie-authenticated routes exempt from CSRF, **AP2** no API rate limit, **AP3** logout by GET, **IA1** unscoped API tokens, **IA2** no MFA, **PQ1** FalkorDB certificates expired after a year with no renewal (now renewed on upgrade, or by cert-manager, the production default), **PQ2** single Fernet key, **PQ3** no crypto migration owner, **O7** annotation expiry never enforced. Kill chains (§7) are new.

New in v3.1 (2026-12-30), from folding in the five component threat models (§12): **S7** sessions and refresh tokens survive logout and account disable; **T12** an empty `SONATYPE_CACERTS` turned off TLS verification (mitigated); **T13** webhook body shape unchecked; **T14** plain HTTP to the listener; **T15** CLI renders SBOM text as terminal markup; **T16** SBOM and VEX inner fields not type-checked; **T17** source-repository URL scheme not checked; **R4** login usernames can forge log lines; **R5** listener references missing from its logs (mitigated); **I10**–**I13** CLI plaintext-warning bypass, CLI token on the command line, plaintext TLS defaults outside the chart, token DB directory mode; **E7** CLI path traversal; **D6** listener fetches had no timeout (mitigated); **D7**–**D13** uncapped listener responses, no listener backpressure, non-transient retries, uncapped VEX statements, no task time limits, forced dispatch, CLI exit codes; **C8** the egress policy missed the ingest workers (mitigated); **O8** the Scorecard certifier never ran (mitigated). T2 moved to 🟡, and SF6 no longer claims the CLI fails closed.

Later on 2026-12-30 (working tree, not yet committed): the choke points of KC2, KC3 and KC4 were fixed. **IA1** scoped API tokens and **E4** a queue-only FalkorDB user for the listener are mitigated, and so are **I4** (hashed passwords only) and **SF1** (hash-checked lockfiles). **T7** gained a VEX-author role, **S2** per-component ACL users, **T11** an ingest-task allow-list, **SF2** a CI release workflow, and **C1**–**C3** digest pins, SBOM and provenance attestations, and signing; all of these are partial. T4, SF5 and D4 record the effect of the new latest-version default on reports.

New in v3.2 (2026-12-30, working tree, not committed), from verifying twelve leads on a real FalkorDB v4.24.1, two independent reviews of the dependency-freshness feature and the model fixes: **T18** a forged higher release becomes another team's latest, **T19** edges out of unowned libraries move their trust gate and **T20** SBOM severity overwrites the shared Defect, all High and open, forming the new chain **KC5**; **T21** VEX replay and ingest-time ordering, **T22** graph-write principals forge records and results, **I15** internal package identities reach the enrichment services (fix in progress), **D16** the freshness report aggregates per request (precompute in progress), **D18** the back-pressure check fails under broker TLS and **D20** uncapped certifier bodies (fix in progress), plus **T26** duplicate Version nodes (new data fixed). Fixed the same day: **S8** FalkorDB TLS host names were never checked, **T23** expired annotations still blocked, **T24** re-ingest reset licence risk, **T25** the internal label and admin overlay were ignored at ingest, **T27** a CDN script and `innerHTML` on the risk page, **I16** a malformed `ENRICHMENT_SOURCES` enabled every certifier, **D14** the init job wiped the graph, **D15** no production indexes, **D17** no query limits in Helm and a silent row cap elsewhere, **D19** different default graph names; **O2** and **AP3** changed to mitigated. **I14**, the freshness task's disclosure of package names to deps.dev, is mitigated with a residual accepted by Brett Crawley on 2026-12-30. The on-demand enrich route was removed (D2), by the same maintainer's decision.

New in v3.3 (2026-12-31, working tree, not committed), from the identity-text work, the maintainer's decisions F1–F3 and an independent review with a clean re-check: **T28** blank or padded identity text, which FalkorDB v4.24.1 trims on store but not on lookup, made a new Version node on every re-ingest and dropped its edges (High, new data fixed, stored data needs the repair); **T29** a component with no group or purl merged into another group's package (High, new data fixed; past mis-merges cannot be split, listed by the read-only `report_mismerges`; residual accepted by Brett Crawley 2026-12-31); **T30** the same fault on other keyed nodes (repair opt-in; residual accepted by Brett Crawley 2026-12-31); fixed the same day: **T31** SBOM records linked by purl across groups (review M1), **T32** the API queried with the raw value after validating it, **T33** `validate_url` accepted inner whitespace, **T34** version-less components lost links and scan IDs went unrecorded (L2), **T35** untrimmed deps.dev source URLs (L1), **T36** an arbitrary row from `find_version_by_purl`, **P3** contact emails in the logs (L5), **D21** a non-string stored identity broke the repair (M2). Recorded now, fixed on 2026-12-30: **D22** a non-string project name stopped the flag backfill, **SF9** the gate read only the averaged score (now also `min_path_score`), **SF10** an internal package could pass on a public-name score (decision B1). Verified fixed: **I15**, **D16**, **D18** and **D20**, all from 🟡 or 🔴 to 🟢. The trust-decay fix stays recorded as O1. The "purl-prefix integrity fix" v3.2 could not match is T29's exact-purl links.

---

## 2. Context & Scope

- **What is the system?** SBOM Graph ingests CycloneDX, SPDX and OpenVEX documents, stores packages, versions, dependencies, vulnerabilities, licences and source repositories in FalkorDB, enriches them from public APIs, computes supply-chain trust scores, and serves reports, visualisations and a CI trust gate (`/api/v1/package/<purl>/trust-check`). Its outputs decide whether builds pass, so the integrity of the graph is the asset that matters most.
- **What was analysed:** the v1 system threat model; source in `sbom-graph-api`, `sbom-graph-enrichment`, `sbom-graph-model`, `sonatype-lifecycle-release-listener` and `sbom-graph-cli` (added in v3.1); the five component threat models, now folded into this one (§12); the umbrella chart `helm/charts/sbom-graph/`; the three Dockerfiles; `docs/falkordb-backup-and-restore.md`; `AGENTS.md` and `SPECIFICATION.md`. Both the design as documented and the system as built were modelled; where they diverge, the divergence is a finding (E4, O1).
- **Languages & frameworks in scope:** Python 3.14, Flask 3, Flask-JWT-Extended, Gunicorn, Celery and kombu on Redis, FalkorDB 4.18, httpx, SQLAlchemy on SQLite, Helm 3, Traefik ingress.
- **Compliance triggers:** GDPR / UK GDPR (staff names, emails, Slack channels, usernames, client IPs); NIS2 (supply-chain security tooling for an operator that may be in scope); SOC 2 / ISO 27001 change-management evidence. CRA, PSTI, PCI-DSS, HIPAA, EU AI Act, DORA, RED, the Data Act and IEC 62443 are assessed in §9.
- **Surfaces in scope:** STRIPED · privacy · containers (image, registry, runtime, orchestrator) · software factory · API · identity · crypto/PQC · dependencies.
- **Out of scope:** the AI/ML surface — the system contains no model inference, embeddings or agents, and trust scores are deterministic arithmetic (template §6b removed). Cloud-provider IaC — the chart is provider-neutral and the repo holds no Terraform or IAM policy; the optional IRSA annotation for AWS Secrets Manager CSI is noted under I2 (template §6c removed). Email (§6f), domain taxonomies (§6g), mobile (§6h) and client applications (§6j) — no mail flow, no regulated physical domain, no mobile or desktop client; the UI is server-rendered Flask pages, and the one command-line client, `sbom-graph-cli`, is analysed as part of the STRIPED pass (T15, I10, I11, E7, D13) rather than under §6j. Business logic and fraud (§6l) — the system moves no money, credit or entitlement; the abuse it can suffer is gate integrity, which STRIPED and §6e cover. The Kubernetes control plane, registry and cluster audit logging are operator-provided and recorded as `not in scope` in the CN coverage table. Component-internal threats remain in the component threat models.
- **Headline finding(s):** **E2 / S1 together (KC1)** — any authenticated user could delete a security team's `bad` annotation so the policy gate passed, and the API token they used could be issued with no expiry, could not actually be revoked, and survived their leaving. Both are mitigated in the working tree (2026-12-30, not yet committed), with R1. **S2 / E4 / T11** — one FalkorDB password and one client certificate are shared by every component, including the internet-facing release listener, and that credential can write the graph and enqueue ingest tasks directly.

### Taxonomy relevance

| Taxonomy | Groups screened | Checked entry by entry | Relevant | Groups dealt | Reason |
|---|---|---|---|---|---|
| AI and Agentic Systems (EOA) | 5/5 | — | No | — | no model inference, embeddings, agents or MCP in the runtime system; trust scores are deterministic arithmetic |
| Software Factory (SF) | 18/18 | SF-WS, SF-PD, SF-RN, SF-ID, SF-FW, SF-IC, SF-RG, SF-DL | Yes | SF-WS, SF-VC, SF-ID, SF-BS, SF-DR, SF-SG, SF-PV, SF-RG, SF-BM, SF-IM, SF-RT, SF-OR, SF-DL | sbom-graph is an SBOM/VEX store and a CI gate, built with `build-images.sh`/`release.sh` and deployed with Helm; SF-PD and SF-RN out because the repo has no pipeline definition or runner; SF-FW out because the design contains no dependency firewall; SF-IC out because the only infrastructure code is the Helm chart, which SF-DL and SF-OR cover |
| Email Infrastructure (EM) | 10/10 | — | No | — | the system sends and receives no mail; contact emails are stored strings only |
| Care Assistant (EOC) | 10/10 | — | No | — | no sensing, monitoring of a person, alerting or care circle |
| Smart Home (OPH) | 14/14 | — | No | — | no devices, hub, radio, vendor cloud or household |
| Critical Infrastructure (BKS) | 19/19 | — | No | — | no OT, SCADA, field devices or essential-service process |
| Hospital and Medical Devices (CRI) | 18/18 | — | No | — | no clinical systems, devices or patient data |

Taxonomies used: "Software Factory Threat Taxonomy" by Jonathan Brett Crawley, ostering.com, licensed under CC BY-NC-ND 4.0. The other six were screened at group level and not dealt.

---

## 3. Attack Surface Summary

### 3.1 High-level architecture (trust zones)

```mermaid
flowchart LR
    subgraph EXT ["Untrusted zone - internet and corporate network"]
        USER[Browser or CI client]
        IQ[Sonatype IQ Server]
        APIS[OSV, ClearlyDefined, Scorecard, OSS Index, deps.dev, endoflife.date]
    end
    subgraph EDGE ["Edge - Traefik ingress"]
        ING[Ingress TLS termination]
    end
    subgraph APP ["Application zone - Kubernetes namespace"]
        API[sbom-graph-api Flask]
        SLC[release listener Flask]
        IW[ingest worker pool]
        EW[enrichment worker]
        BEAT[enrichment beat]
        INIT[init-data job]
    end
    subgraph DATA ["Data zone"]
        FDB[(FalkorDB graph and Celery broker)]
        TOK[(token and user SQLite on PVC)]
    end
    LDAP[LDAP directory]
    USER -->|HTTPS| ING
    IQ -->|HTTPS webhook| ING
    ING -->|HTTPS, cert not verified| API
    ING -->|HTTP /webhook| SLC
    SLC -->|HTTPS SBOM fetch| IQ
    SLC -->|enqueue ingest task| FDB
    API -->|Cypher and enqueue| FDB
    API --> TOK
    API -->|bind, plaintext by default| LDAP
    IW -->|consume queue, write graph| FDB
    EW -->|read and write graph| FDB
    BEAT -->|schedule tasks| FDB
    INIT -->|demo data| FDB
    EW -->|HTTPS| APIS
    classDef store fill:#eef,stroke:#336
    class FDB,TOK store
```

### 3.2 CI/CD trust hierarchy and blast radius

CI (`.github/workflows/ci.yml`, added 2026-12-30 and not yet required for merge) runs the test, SAST, SCA, secret and workflow gates, but does not build or publish anything (O3). Images are built by `build-images.sh` on a developer or build host, tagged `localhost/<image>:1.0.1`, and deployed with `pullPolicy: Never` by default, or pushed to an operator registry. Who can change what, and what each compromise reaches:

| Stage | Who can change it | A compromise reaches |
|---|---|---|
| Source repository `main` | maintainers with merge rights | every image and the chart |
| Build host running `build-images.sh` | whoever controls that host | every image, with no provenance to detect it (C2) |
| Operator registry | registry push credentials (operator-provided) | any workload, because tags are mutable and unsigned (C1, C3) |
| Helm values for a release | operators with `helm upgrade` rights on the namespace | every secret value and every security default (I2, E5, C7) |
| sbom-graph trust gate output | any authenticated API user via annotations and VEX (E1, T7); annotation delete now owner-or-admin (E2, mitigated) | every downstream CI pipeline that calls `trust-check` |

The last row is the unusual one: sbom-graph is itself part of other teams' CI trust hierarchy, so its write paths are their supply chain.

### 3.3 Highest-risk flow (sequence)

```mermaid
sequenceDiagram
    participant U as Departed engineer with API token
    participant API as sbom-graph-api
    participant FDB as FalkorDB
    participant CI as Downstream CI pipeline
    U->>API: GET /api/v1/package/purl/policy
    API->>API: verify JWT signature and expiry only, no store lookup
    API-->>U: status fail, annotation_id of the security team ban
    U->>API: DELETE /api/v1/policy/annotate/annotation_id
    API->>FDB: DETACH DELETE PolicyAnnotation, no owner check
    FDB-->>API: ok
    CI->>API: GET /api/v1/package/purl/policy
    API->>FDB: read annotations
    FDB-->>API: none
    API-->>CI: status pass
    CI->>CI: ships build containing the vulnerable package
```

### 3.4 Network / access view

All Services are `ClusterIP`. External reach is through the optional Traefik ingress: `/webhook` (exact match) to the listener over HTTP, everything else to the API over HTTPS, with Traefik verifying the API's own certificate against the chart CA and the API Service name (T1, mitigated). Inside the namespace the pod network is flat: no NetworkPolicy restricts ingress to FalkorDB on 6379, and the enrichment egress policy is opt-in and off by default (C7). FalkorDB requires TLS with a client certificate and a password, so reaching 6379 alone is not enough; holding the shared password and client cert is (S2).

### 3.5 Data classification & residency

| Store | Data | Classification | Region | Protection at rest | Retention / deletion path |
|---|---|---|---|---|---|
| FalkorDB graph (`falkordb-pvc.yaml`, `/data/dump.rdb`) | packages, dependencies, vulnerabilities, VEX, annotations, trust scores, internal project names | Confidential — internal | operator cluster | none from the chart; StorageClass encryption expected (I5) | no TTL; nodes deleted only by explicit Cypher |
| FalkorDB graph — `PointOfContact` nodes | staff emails (usually name-based), team names, Slack channels | Personal data (GDPR) | operator cluster | as above | no deletion path or retention (P1) |
| FalkorDB as Celery broker and result backend | queued SBOM payloads, task results | Confidential — internal | operator cluster | as above | results expire after 86400 s |
| FalkorDB rolling backups (`/data/backups`) | full graph snapshots | Confidential — internal, personal data | same PVC as live data | as above | manual pruning (RR1) |
| Token and user DB (`/data/tokens.db` on `sbom-graph-api-pvc.yaml`) | usernames, emails, display names, PBKDF2 password hashes, Fernet-encrypted API tokens, token `jti`, `is_revoked` flags, login and last-use times | Secret | operator cluster | Fernet for tokens, PBKDF2-SHA256 600k for passwords; usernames, emails and display names in plaintext | user-initiated delete; no retention (P2) |
| Kubernetes Secrets | FalkorDB password, TLS keys, Flask, JWT and Fernet keys, Sonatype and OSS Index credentials | Secret | etcd | etcd encryption is operator-provided (I2) | Helm-managed |
| Pod stdout logs | usernames, client IPs, purls, record IDs | Internal, personal data | wherever the operator ships logs | operator-provided | none defined (R2, P2) |

#### Personal data schema

This is the field-level view behind the table above. It is taken from the ORM models (`services/user_storage.py`, `services/token_storage.py`), the graph model (`sbom-graph-model/model.py`, `persistence.py`), the routes that write each field, and the logging calls. It was read from code on 2026-12-30. The graph has no schema enforcement, so it lists what the code writes, not what a direct Cypher writer could add (S2).

```mermaid
erDiagram
  LOCAL_USER ||--o{ API_TOKEN : "username"
  LOCAL_USER ||--o{ LOGIN_SESSION : "username"
  LOGIN_SESSION ||--o{ API_TOKEN : "created_by_sid_hash"
  LOCAL_USER ||..o{ POLICY_ANNOTATION : "created_by (value only)"
  LOCAL_USER ||..o{ DELETED_POLICY_ANNOTATION : "created_by, deleted_by (value only)"
  VERSION ||--o{ POLICY_ANNOTATION : "HAS_POLICY"
  VERSION ||--o{ DELETED_POLICY_ANNOTATION : "HAD_POLICY"
  POINT_OF_CONTACT }o--o{ VERSION : "CONTACT_FOR"
  VERSION ||--o{ VEX_STATEMENT : "HAS_VEX"
  VERSION }o--o| SOURCE_REPOSITORY : "HAS_SOURCE"
  LOCAL_USER {
    string username "identifier, unique"
    string email "contact"
    string display_name "name"
    string password_hash "credential, PBKDF2"
    bool is_admin "role"
    bool is_active "account state"
    datetime last_login_at "activity"
    string created_by "another user's username"
  }
  API_TOKEN {
    string username "identifier"
    string token_name "free text"
    string description "free text"
    string encrypted_token "credential, Fernet"
    string jti "token identifier"
    datetime last_used_at "activity"
    string created_by_sid_hash "link to the minting session"
    string directory_id "identifier, LDAP entry id"
    string directory_dn "identifier, LDAP DN"
  }
  LOGIN_SESSION {
    string sid_hash "credential identifier, SHA-256"
    string username "identifier"
    string auth_method "local or ldap"
    datetime created_at "activity"
    datetime expires_at "activity"
    datetime revoked_at "activity"
    string revoked_reason "account event"
    string directory_id "identifier, LDAP entry id"
    string directory_dn "identifier, LDAP DN"
  }
  POINT_OF_CONTACT {
    string email "contact, often a named person"
    string team "organisation"
    string slack_channel "contact"
  }
  POLICY_ANNOTATION {
    string created_by "username"
    string justification "free text"
    string created_at "timestamp"
  }
  DELETED_POLICY_ANNOTATION {
    string created_by "username"
    string deleted_by "username"
    string deleted_at "timestamp"
    string justification "free text"
  }
  VEX_STATEMENT {
    string source_document "file name or URI"
    string impact_statement "free text"
    string action_statement "free text"
  }
  SOURCE_REPOSITORY {
    string url "may name a personal account"
    string namespace "may be a personal account"
  }
  VERSION {
    string package_url "not personal"
  }
```

| Store | Entity · field | Personal data | Data subject | Written by | Readable by | At rest | Retention / deletion | Finding |
|---|---|---|---|---|---|---|---|---|
| Token/user DB | `local_users.username`, `email`, `display_name` | identifier, contact, name | staff with local accounts | admin create-user; first-user bootstrap | admins (`/auth/admin/users`); the API | plaintext in SQLite on the API PVC | admin delete-user removes the row; no retention | P2, I5 |
| Token/user DB | `local_users.password_hash` | credential | same | login, password change | the API only | PBKDF2-SHA256, 600k iterations, per-user salt | with the row | — |
| Token/user DB | `local_users.last_login_at`, `created_at`, `updated_at`, `created_by` | activity; another user's identifier | same, and the creating admin | login, admin actions | admins | plaintext | with the row | P2 |
| Token/user DB | `tokens.username`, `token_name`, `description`, `last_used_at` | identifier, free text that may name people or systems, activity | token owners | `/auth/tokens/create` | the owner; admins via `/auth/tokens/debug` (I6) | plaintext | owner delete; revoked rows kept until `cleanup_expired()`, which nothing schedules | P2, I6 |
| Token/user DB | `tokens.encrypted_token`, `jti` | credential, token identifier | token owners | `/auth/tokens/create` | the owner (`/auth/tokens/<id>`) | Fernet; `jti` plaintext | as above | S1 |
| Token/user DB | `login_sessions.sid_hash`, `username`, `auth_method`, `created_at`, `expires_at`, `revoked_at`, `revoked_reason` | credential identifier (SHA-256 of the random `sid`), identifier, activity, account event | every signed-in user | `/auth/login`; revoked by logout, disable, delete, password change and reset (S7) | the API only | `sid` hashed; the rest plaintext | deleted 30 days after the session ends (`LOGIN_SESSION_RETENTION`, swept at login) | S7 |
| Token/user DB | `login_sessions.directory_id`, `directory_dn`; `tokens.directory_id`, `directory_dn` | identifier: LDAP `entryUUID`, `objectGUID` or DN (`dn:<DN>`, or `bind:<name>` for a UPN template without a service bind); the DN usually contains the person's name | LDAP users | LDAP login; copied onto tokens minted from that session | the API only; never logged | plaintext | sessions: as above; tokens: with the token row, kept until `cleanup_expired()`, which nothing schedules | S7, P2 |
| FalkorDB graph | `PointOfContact.email`, `team`, `slack_channel` | contact, often a named person | staff named as patch contacts, who may not be users | `POST /api/v1/contacts`, by any user, for anyone | every authenticated user via `/patch-plan` and incident pages | no encryption from the chart (I5) | none; hand-written Cypher only | P1 |
| FalkorDB graph | `PolicyAnnotation.created_by`, `justification` | identifier; free text | annotation authors | `POST /api/v1/policy/annotate`, `/admin/policies` | every authenticated user via `/package/<purl>/policy` and `/admin/policies` | as above | becomes a tombstone on delete | P2 |
| FalkorDB graph | `DeletedPolicyAnnotation.created_by`, `deleted_by`, `deleted_at`, `justification` | identifiers, activity, free text | authors and deleters | the delete routes (R1) | no API route; any holder of the FalkorDB credential (S2) | as above | kept indefinitely as audit evidence; no retention set | P2, R1 |
| FalkorDB graph | `VexStatement.source_document`, `justification`, `impact_statement`, `action_statement` | file name or URI, free text that may name people | VEX authors | `POST /ingest/vex` | every authenticated user | as above | none | P2 |
| FalkorDB graph | `SourceRepository.url`, `namespace` | personal account name where a repository lives under one | open-source maintainers, staff | SBOM ingest | every authenticated user | as above | none | none raised: public identifiers |
| FalkorDB broker / results | queued SBOM and VEX documents | CycloneDX `metadata.authors` and component authors may hold names and emails; the parsers do not read them | SBOM authors | ingest routes, listener | ingest workers; any holder of the FalkorDB credential (S2) | as above | consumed on processing; results expire after 86400 s | S2 |
| FalkorDB backups | `/data/backups/dump-*.rdb` | everything in the graph above | all of the above | backup runbook | anyone with the PVC | as above | manual pruning | RR1, P1 |
| Browser | Flask session cookie | `username`, `display_name`, `email`, `is_admin`, `auth_method`, `login_time` | the signed-in user | `/auth/login` | that user's browser; signed, not encrypted, `HttpOnly`, `Secure` with TLS | client-side | 8-hour lifetime | none raised: the user's own data |
| Process memory | login and report rate limiters; LDAP admin cache | client IP, username, admin flag | callers | each request | the worker | memory only | 15 minutes (login), 60 s (admin cache); lost on restart | S4 |
| Logs (stdout) | gunicorn access log; app and audit loggers | client IP, request path (can include usernames on `/auth/admin/users/<username>/…`, search terms), username on login, audit actor and creator | all callers | every request; security events | whoever runs the log pipeline | operator-provided | none defined | P2, R2 |

LDAP attributes (`mail`, `displayName`, `memberOf`) are read at login and by the admin lookup. They are kept only in the session cookie and as a 60-second admin flag in memory, never in a store.

#### FalkorDB graph schema

This is the field-level view of the graph and of the Redis keyspace that shares its instance. It is taken from every Cypher write and read in `sbom-graph-model`, `sbom-graph-enrichment` and `sbom-graph-api`, the Helm ACL template (`_falkordb-acl.tpl`) and the Celery configuration, read from code on 2026-12-30. FalkorDB enforces no schema and the code creates no uniqueness constraint, so this lists what the code writes. A holder of a graph-write credential can add anything (S2, E4). Personal data in these nodes is in the personal data schema above. The **Source** column says where a value comes from, which is what decides whether it can be trusted:

- **SBOM**: content of an uploaded SBOM, attacker-influenced.
- **VEX**: content of an uploaded VEX document.
- **user**: an API caller (every authenticated user holds `read`, `ingest` and `annotate`; `vex` needs the VEX-author role).
- **enrichment**: a third-party API (OSV, OSS Index, ClearlyDefined, deps.dev, Scorecard, endoflife.date).
- **derived**: computed by our code from other graph data.

```mermaid
erDiagram
  VERSION ||--o{ VERSION : "DEPENDENCY_VERSION"
  VERSION }o--o{ DEFECT : "VERSION_DEFECT"
  VERSION }o--o{ LICENSE : "HAS_LICENSE"
  VERSION }o--o{ SOURCE_REPOSITORY : "HAS_SOURCE"
  VERSION }o--o{ SOURCE_REPOSITORY : "FROM_REPO"
  VERSION }o--o| TRUST_SCORE : "HAS_TRUST_SCORE"
  VERSION }o--o| SCORECARD : "HAS_SCORECARD"
  VERSION }o--o{ SBOM_RECORD : "PRODUCED_BY_SBOM"
  VERSION }o--o{ VEX_STATEMENT : "HAS_VEX"
  VEX_STATEMENT }o--o| DEFECT : "REFERS_TO"
  VERSION }o--o{ POLICY_ANNOTATION : "HAS_POLICY"
  VERSION }o--o{ DELETED_POLICY_ANNOTATION : "HAD_POLICY"
  POINT_OF_CONTACT }o--o{ VERSION : "CONTACT_FOR"
  VERSION {
    string name "merge key, SBOM"
    string project_name "merge key, SBOM"
    string project_group "merge key, SBOM"
    string package_url "merge key, SBOM, not indexed"
    string app_id "user or webhook"
    bool is_latest "derived, scopes the default views"
    int latest_internal_direct_count "derived"
  }
  DEFECT {
    string id "merge key, SBOM or OSV"
    string severity "SBOM or enrichment, last writer wins"
    string description "SBOM or OSV, free text"
  }
  LICENSE {
    string spdx_id "merge key, SBOM or ClearlyDefined"
    string risk_category "derived"
  }
  SOURCE_REPOSITORY {
    string url "merge key, SBOM or deps.dev"
  }
  TRUST_SCORE {
    string purl "merge key"
    float effective_score "derived, CI gate"
  }
  SCORECARD {
    string purl "merge key"
    float overall_score "deps.dev"
  }
  SBOM_RECORD {
    string record_id "merge key, chosen by the sender"
    string source "allow-listed, chosen by the sender"
  }
  VEX_STATEMENT {
    string status "VEX, suppresses findings"
    string timestamp "VEX, orders statements"
  }
  POLICY_ANNOTATION {
    string type "user, CI gate"
    string expires_at "user"
  }
  DELETED_POLICY_ANNOTATION {
    string deleted_by "identity"
  }
  POINT_OF_CONTACT {
    string email "merge key, user"
  }
```

**Graph key and databases.** One graph, named by `FALKORDB_GRAPH_NAME` (Helm `graphName`, default `acme-corp`), in Redis DB 0. The Celery broker is DB 1 and results are DB 2 (`result_expires` 86,400 s). When the variable is unset every component now defaults to `acme-corp`; before 2026-12-30 the API defaulted to `acme_corp`, so a deployment outside Helm that set neither read and wrote two different graphs (D19).

**Node labels.**

| Label | Identity (MERGE key) | Security-relevant properties and their source | Written by | Read by |
|---|---|---|---|---|
| `Version` (+ `Application` or `Library`, + the configured internal label) | `name`, `project_name`, `project_group`, `package_url` (labels no longer part of the key since 2026-12-30, T26; exactly one type label is then set) | coordinates and `package_url` (SBOM, not validated as a purl, rendered in HTML); `upstream_key` (derived from the purl, never on internal nodes) and the freshness fields `upstream_*` (deps.dev via the freshness task, display only, T8, I14); `app_id`, `public_id` (user or webhook); `repo` (user `project_url` or SBOM, no scheme check); version, consumer and direct flags such as `is_latest` and `latest_internal_direct_count` (derived; they scope every default view); enrichment properties `last_enriched_at`, `eol_*`, `depsdev_*` (enrichment); `inDegree`, `outDegree` (derived) | ingest worker, API synchronous ingest, enrichment worker, admin label back-fill | API, enrichment |
| `Defect` | `id` | `id` (SBOM, any non-empty string, or OSV/OSS Index); `severity`, `cvss`, `cwes`, `description` (SBOM or enrichment, **one shared node per ID, last writer wins**) | ingest, enrichment | API, CI gate |
| `License` | `spdx_id` | `spdx_id`, `name` (SBOM or ClearlyDefined, CR/LF stripped, 255 characters); `url` (SBOM, not validated); `risk_category` (derived, allow-listed) | ingest, enrichment | API |
| `SourceRepository` | `url` | `url` (SBOM claim via `HAS_SOURCE`, or deps.dev via `FROM_REPO`); `namespace`, `name` (derived from the URL) | ingest, enrichment | API (`HAS_SOURCE` only), enrichment (`FROM_REPO` only) |
| `TrustScore` | `purl` | `direct_score`, `confidence` and sub-scores (derived from enrichment); `effective_score`, `min_path_score` (derived by propagation over every `DEPENDENCY_VERSION` edge; read by the CI trust gate); `scorecard_raw`, `depsdev_raw` (raw third-party JSON, never read) | enrichment | API, CI gate |
| `Scorecard` | `purl` | `overall_score`, `checks` (deps.dev) | enrichment | nothing |
| `SBOMRecord` | `record_id` | `record_id`, `source` (chosen by the producer of the queue message; the API uses uuid4, the listener uuid5); `format` (allow-listed); tool name (SBOM) | ingest | ingest, flags |
| `VexStatement` | `statement_id` (uuid4) | `status` (VEX, enum, suppresses findings); `justification`, `impact_statement`, `action_statement` (VEX free text, no length limit); `timestamp` (VEX); `ingested_at` (worker clock, decides which statement is latest, T21); no uploader is stored | ingest; API auto-stub | API, CI gate |
| `PolicyAnnotation` | `annotation_id` (uuid4) | `type` (user, enum `bad`, `good`, `hold`; read by the CI policy gate); `justification` (user); `created_by` (identity); `expires_at` (user) | API (`annotate` scope, any user; admin UI) | API, CI gate |
| `DeletedPolicyAnnotation` | the same node, relabelled | adds `deleted_by`, `deleted_at` (R1 tombstone) | API delete routes | nothing (audit evidence) |
| `PointOfContact` | `email` | `email`, `team`, `slack_channel` (user, overwritten by any caller with `annotate`) | API | API |
| `GraphMeta` | `key = 'version_flags'`; `key = 'freshness_rows'` (precompute, D16) | `backfilled_at`, `consumers_stale` (derived); the current freshness generation | ingest, enrichment | API |
| `SbomGraphConfig` | `graph_config_id` (singleton) | `internal_prefixes_overlay` (admin, 16,384 characters) | API (admin) | API synchronous ingest; since 2026-12-30 also the ingest tasks and the freshness task (T25) |

**Relationships.** All carry no properties.

| Relationship | From → to | Written by | Notes |
|---|---|---|---|
| `DEPENDENCY_VERSION` | Version → Version | ingest (SBOM `dependencies` or relationships, plus components the SBOM leaves unlinked, attached to its root) | The only dependency edge: degree, trust propagation, version flags, centrality and freshness use it. Some older report queries match any edge type |
| `VERSION_DEFECT` | Version → Defect | ingest, enrichment | — |
| `HAS_LICENSE` | Version → License | ingest, enrichment | — |
| `HAS_SOURCE` | Version → SourceRepository | ingest (the SBOM's claim) | the only source edge the API reads |
| `FROM_REPO` | Version → SourceRepository | enrichment (deps.dev) | read only by enrichment, to choose the Scorecard repository |
| `HAS_TRUST_SCORE` | Version → TrustScore | enrichment | — |
| `HAS_SCORECARD` | Version → Scorecard | enrichment | written, never read |
| `PRODUCED_BY_SBOM` | Version → SBOMRecord | ingest | links every component to every record it appears in |
| `HAS_VEX`, `REFERS_TO` | Version → VexStatement → Defect | ingest, API auto-stub | the defect ID must be a CVE or GHSA |
| `HAS_POLICY` | Version → PolicyAnnotation | API | read by the CI policy gate |
| `HAD_POLICY` | Version → DeletedPolicyAnnotation | API delete routes | written, never read |
| `CONTACT_FOR` | PointOfContact → Version | API | — |

Code also reads `HAS_DEFECT`/`IS` through a `VersionDefect` node and mentions a `Project` label with `HAS_VERSION`; nothing writes either, and the one reader is never called. They are dead code, not data.

**Indexes and constraints.** `Persistence.create_indexes()` defines 19 indexes, among them `Version(project_name, project_group, name, is_latest, is_latest_minor)`, `Version.package_url`, `Version.upstream_key`, `Defect(id)`, `TrustScore(purl, effective_score)` and `SBOMRecord(record_id)`. Since 2026-12-30 the API and every worker process call it at start-up (non-fatal); before that no production code did, and `Version.package_url` had no index (D15). There are no uniqueness constraints, so concurrent MERGEs of one identity can create duplicates.

**Redis keyspace and ACL users** (`_falkordb-acl.tpl`). ACLs cannot restrict by database, so a user's key patterns apply in DB 0, 1 and 2 alike. With an external FalkorDB or `acl.enabled=false`, every component uses the single `default` user and none of this applies.

| User | Graph | Broker and results | Notes |
|---|---|---|---|
| `sbom-api` | read and write | LPUSH `ingest`; GET `celery-task-meta-*` (read only) | no key for the `enrichment` queue |
| `sbom-enrichment`, `sbom-ingest` | read and write | both queues, `unacked*`, `_kombu.*`, pidbox and events; SET, DEL and EVAL on `celery-task-meta-*` and the `enrichment*` pattern | identical rules: an ingest worker taken over through an SBOM can push enrichment tasks and rewrite any task result |
| `sbom-beat` | none | LPUSH `enrichment` | |
| `sbom-listener` | none | LPUSH `ingest` | no GET of results |
| `sbom-init` | read and write | none | the demo-data job |
| `probe` | none | none | PING only |
| `admin` | all | all | password mounted in no client pod |
| `tls-reloader` | none | none | `CONFIG SET` only, over the Unix socket |

One application key is kept in Redis: `enrichment:upstream_latest:lock` (`SET NX EX 300`, compare-and-delete), under the enrichment user's `enrichment*` pattern, which serialises freshness runs. The only other direct call is `LLEN enrichment` for back-pressure, which fails under broker TLS (D18). Beat keeps its schedule in a pod-local file. API tokens and sessions are in the API's SQLite store, not here.

### 3.6 Trust boundaries

| ID | Boundary | Crossing | Control at the crossing | Confidence | Evidence / open issue |
|---|---|---|---|---|---|
| TB1 | Internet or corporate network to ingress | browser, CI client, Sonatype webhook | TLS at Traefik if `ingress.tls` set; no WAF or rate limit in chart | Medium | `ingress.yaml`; `ingress.tls: []` default |
| TB1a | Ingress to sbom-graph-api | proxied HTTPS | TLS, backend certificate verified against the chart CA and API Service name | Low | `serverstransport.yaml` `rootCAs` + `serverName` (T1, mitigated; `ingress.backendTLS.verify=false` reverts it) |
| TB1b | Ingress to release listener `/webhook` | proxied HTTP | HMAC-SHA1 signature, fails closed | High | `sonatype_lifecycle_release_listener/app.py:237` (S3) |
| TB2 | API caller to API handlers | JWT bearer or session cookie | `@auth_required`, `@admin_required`, `@api_admin_required`; JSON Schema | Medium | revocation enforced per request (S1, mitigated); API-token scopes (IA1, mitigated) and a VEX-author role (T7, partial); no role on annotate (E1) |
| TB3 | Application pods to FalkorDB | Redis protocol | TLS, client cert, password — all shared | Medium | `tls-secret.yaml`, `falkordb-secret.yaml` (S2) |
| TB4 | Listener to Sonatype IQ | HTTPS SBOM and VEX fetch | CA-verified TLS, basic auth | High | `session.verify = cacerts` |
| TB5 | Enrichment worker to public APIs | HTTPS | hardcoded hosts, field extraction, rate limits | Medium | certifiers (T8, I7) |
| TB6 | API to LDAP | LDAP bind | plaintext by default | Low | `values.yaml` `ldap.port: "389"`, `useSsl: "false"` (T2) |
| TB7 | sbom-graph trust gate to downstream CI | `trust-check` response | none beyond API auth | Low | E2, E1, T7, SF6, SF7 |
| TB8 | Container to node | runtime | non-root, read-only rootfs, `drop: ALL`; no seccomp | Medium | chart templates (C4, C5) |

---

## 4. Existing Organisational Controls

Not applicable — the chart is deployed into operator-provided clusters and no inherited organisational baseline (admission policy, etcd encryption, audit pipeline) is documented in the repository; findings that depend on one say so and are marked operator-provided.

---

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

### Denial of Service

#### D1 — Oversized SBOM uploads could exhaust API memory or CPU — **Medium** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** v1 S12. `MAX_CONTENT_LENGTH` is 50 MB, Gunicorn has worker timeouts and the pod has memory limits; parsing happens in the ingest worker, not the API request.
- **Example threat.** A user uploads a 2 GB CycloneDX file to knock the API over. Flask rejects it with 413 before reading the body.
- **Mitigation.** Already in place. T11 covers the broker path that skips this check.
- **Example mitigation.** `app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024` makes Werkzeug return 413 before reading the body; Gunicorn `timeout` and the pod memory limit backstop slow or large parses.
- **Refs.** v1 S12.

#### D2 — One request or schedule can fan out one enrichment task per package — **Medium** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-770]`

- **Issue.** v1 S16 and S20. `enrich_all_packages` dispatches in batches of 500. The on-demand `POST /api/v1/enrich/vulnerabilities` was removed on 2026-12-30 (maintainer decision, Brett Crawley): it returned 503 in every Helm deployment, because the API image lacks the enrichment package and the API's ACL user cannot push to the `enrichment` queue, and making it work would have let a compromised API pod enqueue any enrichment task (lead L11). It now returns 404. Celery uses `worker_prefetch_multiplier=1`, `task_acks_late=True` and `result_expires=86400`.
- **Example threat.** Before its removal, a user could call the enrich endpoint in a loop with 1000 purls each time to flood the broker. Batching and the per-request cap bounded each call, and the queue drained at the worker's pace; with the route gone, only beat schedules enrichment.
- **Mitigation.** Already in place: the user-facing trigger is gone, and beat is the only producer of `enrich_all_packages`.
- **Example mitigation.** `sbom-graph-api/tests/test_enrich_route_removed.py` checks the route returns 404 and that its schema and scope entry are gone; the back-pressure check that bounds beat's runs is D18.
- **Refs.** v1 S16, S20.

#### D3 — Trust-score enrichment could exhaust upstream API rate limits — **Medium** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-770]`

- **Issue.** v1 S28. Per-certifier token buckets (Scorecard 30/min, OSS Index 60 or 120/min, deps.dev 150/min, endoflife.date 30/min, plus OSV and source-repo lookups), batched dispatch and `TRUST_SCORE_INTERVAL` (default 7200 s). The ClearlyDefined certifier has no bucket (`certifiers/license.py`), and a failure in any certifier retries the whole task, re-running every certifier up to four times.
- **Example threat.** A graph with 100,000 packages triggers millions of upstream calls and an IP ban from deps.dev. The token buckets cap the rate per worker so the run takes longer but stays within limits.
- **Mitigation.** Mostly in place. Add a bucket to ClearlyDefined, retry only the failed certifier, and, with several worker replicas, move the per-process buckets to Redis.
- **Example mitigation.** Each certifier holds a token bucket (for example Scorecard at 30 requests per minute) that blocks the worker thread until a token is free, and `TRUST_SCORE_INTERVAL=7200` spaces full recomputations two hours apart.
- **Refs.** v1 S28. The freshness task (2026-12-30) has its own limits: 60 GetPackage calls per minute, one run at a time under the Redis lock `enrichment:upstream_latest:lock` (`SET NX EX 300`, released by compare-and-delete), `soft_time_limit` 270 s, and a 10-minute beat interval; in the default chart the task and the deps.dev certifier are both off, so a default deployment makes no deps.dev calls. Residual: the lock can expire under a run that outlives 300 s only if both time limits fail, and the certifier's real ceiling is 150 per minute × prefork children × replicas, with no limiter shared through Redis (a follow-up).

#### D4 — Heavy report endpoints load whole result sets into API memory — **Medium** 🟡
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** `values.yaml` records that report endpoints materialise full result sets (about 10 KB per row) and that production OOM-killed at 2 Gi on 10,000-row project reports; the limit was raised to 8 Gi. PR #14 added pagination and streaming exports. Since 2026-12-30 version-scoped list queries filter in Cypher before `SKIP`/`LIMIT`, and version flags are maintained in batches of 500 projects (full backfill of 12,000 versions in 357 ms). Dependency walks now always cross external packages and filter only what they list, so a walk can be larger than before for callers that pass `internal_only=true` (dependants about 105 ms instead of 50 ms on the benchmark graph); it is still bounded by `MAX_TRANSITIVE_NODES`. The consumer-count backfill (12,000 versions: 921 ms on FalkorDB v4.24.1, 8.9 s on v4.18.11) holds about 940 bytes per reached node, roughly 1 GB per million nodes, reading 2,000 ids and writing 500 rows per batch. Each ingest's walk starts from the ingested versions only and stops at 100,000 nodes, marking the flags stale when it does. Requests with a VEX or defect-ID filter now fetch the filtered list before paging, so pages and totals agree but such a request reads the whole filtered set.
- **Example threat.** An authenticated user opens several tabs of `/reports/vulnerabilities?limit=100000`. Each request pulls every Defect row into one Gunicorn thread, the pod hits its memory limit, and the API restarts for everyone.
- **Mitigation.** Cap `limit` server-side for HTML views, and route large requests to the streaming export path.
- **Example mitigation.** `limit = min(int(request.args.get("limit", 500)), 2000)` in `routes/reports/_common.py`; larger pulls go to the streaming JSON or Excel export.
- **Refs.** `🟡 pagination and streaming merged (#14); server-side limit cap live since 2026-12-30`. Every `limit` is clamped to `MAX_LIMIT` 5000 (`utils/validation.py` `validate_limit`), below FalkorDB's result-set cap, and the chart sets query limits (D17). The dependency-freshness report's per-request aggregate is D16.

#### D5 — Reports cannot tell "never enriched" from "no known vulnerabilities" — **Medium** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-636]`

- **Issue.** If present: when enrichment fails or has not yet run for a package, it has no Defect nodes, which looks the same in a vulnerability report as a clean package. `last_enriched_at` exists on Version nodes, but this pass did not confirm that reports or the trust gate show it. The same holds for stale data: trust scores carry `scored_at`, but nothing in the API or CLI compares it with an age limit (enrichment component model E4).
- **Example threat.** OSV is unreachable for a day because the egress policy was changed. Newly ingested packages are never enriched, the reports show them with zero vulnerabilities, and the trust gate passes them.
- **Mitigation.** Show enrichment state in reports and make the gate fail closed on packages never enriched.
- **Example mitigation.** `trust-check` returns `{"result": "unknown"}` with HTTP 409 when `last_enriched_at IS NULL` or `scored_at` is older than `TRUST_SCORE_MAX_AGE`; report rows show a "not yet enriched" or "stale" badge.
- **Refs.** STR·D8. A code pass over `routes/reports/` and `trust-check` would confirm.

#### D6 — The listener's Sonatype fetches had no timeout — **Low** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** `get_cyclonedx_sbom` and `get_vex_document` called `session.get` with no timeout, so a stalled Sonatype server held one of the listener's two Gunicorn workers until Gunicorn's own 120-second timeout. §6i said these calls had timeouts; they did not. Since 2026-12-30 both use `timeout=SONATYPE_TIMEOUT` (10 s connect, 60 s read).
- **Example threat.** Sonatype's API hangs during an upgrade. Two release webhooks arrive and both workers block, so the listener stops answering, including `/health`, and Kubernetes restarts it in a loop.
- **Mitigation.** Set explicit connect and read timeouts on every outbound call.
- **Example mitigation.** Done: `session.get(url, ..., timeout=SONATYPE_TIMEOUT)`, tested in `tests/test_listener_hardening.py::TestSonatypeTimeouts`.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. Listener component model.

#### D7 — The listener enqueues the whole Sonatype response into Redis with no size cap — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** `response.json()` loads the Sonatype SBOM in full (`app.py:439,481`), it is re-serialised for hashing, and the whole document is sent as a Celery task argument (`app.py:292-305`). The API's 50 MB cap (D1) does not apply on this path. Sonatype is a trusted source (§13), and pod memory limits bound the damage.
- **Example threat.** A monorepo application produces a 400 MB SBOM in Sonatype. The listener OOMs while serialising it, and if it survives, the task message fills FalkorDB's Redis memory, which also holds the graph.
- **Mitigation.** Cap the response size before parsing, and reject or chunk oversized documents.
- **Example mitigation.** `session.get(..., stream=True)`, read at most `MAX_SBOM_BYTES` (50 MB, matching the API) from `response.raw`, and log and skip the release scan if it is exceeded.
- **Refs.** Listener component model row 12. Related D1, T11.

#### D8 — The listener accepts webhooks however deep the ingest queue is — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-770]`

- **Issue.** The listener returns 202 for every valid webhook whatever the depth of the `ingest` queue or the health of its workers (`app.py:197-202`). The enrichment dispatcher has a backpressure check; the listener has none.
- **Example threat.** The ingest workers crash-loop on a bad image. Sonatype keeps delivering release webhooks, each is accepted with 202, and the backlog grows in Redis until FalkorDB runs out of memory.
- **Mitigation.** Check queue depth before enqueueing, and tell Sonatype to retry later when it is over a threshold.
- **Example mitigation.** Reuse the enrichment check: `if redis.llen("ingest") > INGEST_QUEUE_BACKPRESSURE_THRESHOLD: return 503 with Retry-After`.
- **Refs.** Listener component model, residual risks. Related D2, RR2.

#### D9 — Ingest retries every non-validation error as if it were transient, repeating partial writes — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-755]`

- **Issue.** `ingest_tasks.py:416-422` catches every exception other than the processors' validation errors and retries it, up to three times. A `TypeError` from a malformed field (T16) is not transient, so the same SBOM is parsed four times and its partial writes repeated. MERGE keys make the repeats converge, but a document that always fails still leaves a partial graph.
- **Example threat.** A user uploads an SBOM with a non-string `version` in its last component. Four attempts each write all the earlier components and then fail, and the application's graph is left with a dependency set that looks complete but is missing its last entries (SF8).
- **Mitigation.** Retry only errors that can succeed on retry, and fail fast on the rest.
- **Example mitigation.** Retry on `redis.exceptions.ConnectionError`, `TimeoutError` and FalkorDB connection errors only; treat `TypeError`, `KeyError` and `ValueError` as validation failures and return `_safe_error`.
- **Refs.** Model component model #3; enrichment component model E13. Related T16, SF8.

#### D10 — VEX statement lists are not capped — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-770]`

- **Issue.** CycloneDX and SPDX sections are capped at `MAX_SBOM_ENTRIES = 100_000`, but `vex.py:60-66` iterates every entry in `statements`. API uploads are still limited to 50 MB (D1); documents pushed straight onto the broker (T11) are not.
- **Example threat.** Someone holding the FalkorDB password pushes a VEX task with ten million tiny statements onto the `ingest` queue. One worker spends hours writing them, and all other ingest work queues behind it.
- **Mitigation.** Apply the same entry cap to VEX statements.
- **Example mitigation.** `if len(statements) > MAX_SBOM_ENTRIES: raise VEXValidationError("too many statements")` before the loop.
- **Refs.** Model component model #7.

#### D11 — Celery tasks have no hard or soft time limit — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** Neither the Celery configuration nor any task sets `time_limit` or `soft_time_limit` (no match anywhere in `src/` or the chart). Each HTTP call has a 30-second timeout and certifiers are rate-limited, but nothing bounds a whole `enrich_package` run or a large ingest parse.
- **Example threat.** A pathological SBOM makes one ingest parse run for hours. With `prefetch=1` and `acks_late`, that worker is lost for the duration, and a few such documents stop all ingest.
- **Mitigation.** Set soft and hard time limits on every task.
- **Example mitigation.** `task_soft_time_limit=300`, `task_time_limit=360` in `celery_app.conf`, with a larger per-task override on ingest; handle `SoftTimeLimitExceeded` by logging and returning a sanitised error.
- **Refs.** Enrichment component model, recommendation 5.

#### D12 — Dispatching with force=True skips the queued-at guard and the backpressure check — **Low** 🔴
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-770]`

- **Issue.** `enrich_all_packages(force=True)` bypasses both the `enrichment_queued_at` guard and the queue-depth backpressure check (`tasks.py:237-292`, `if not force`). Only an operator or a manual call can set it.
- **Example threat.** An operator runs a forced re-enrichment twice while the first is still queued. Every package is dispatched twice, the upstream APIs rate-limit the deployment (D3), and the backlog grows past the threshold that would normally stop it.
- **Mitigation.** Keep the backpressure check even when forcing, and let `force` only skip the freshness filter.
- **Example mitigation.** Move the `queue_depth > threshold` check outside the `if not force` block, and log a warning when a forced run is refused.
- **Refs.** Enrichment component model E9. Related D2, D3. The freshness task takes no arguments, so it has no `force` and a forged queue message can only start a run the lock and the TTL already bound. The precomputed freshness-rows task (`refresh_freshness_rows`, design `docs/design/dependency-freshness-upstream.md` §15, 2026-12-30) also takes no arguments, runs under its own lock (`enrichment:freshness_rows:lock`, covered by the existing `sbom-enrichment` key pattern; ACL harness case in `scripts/verify-falkordb-acl/neg.sh`) and a run budget, and does not clear the previous generation until 330 s after a flip. Residual, as for the upstream lock: the `sbom-ingest` user shares the key pattern, so a compromised ingest worker can hold the lock (rebuilds stop; the report serves the last generation with its `computed_at`, then the live query after `FRESHNESS_PRECOMPUTED_MAX_AGE`) or delete it, so that two runs overlap. What holds even then (design §15.4, revised after review 2): the delete re-reads the marker and never deletes from the current slot; a run deletes only generations older than its own, allocated before it deletes; the flip happens only if, in the same write query, the slot still holds every row and summary the run wrote, and only to a higher generation. So no generation becomes current unless it was complete, and the current one is never deleted from. What does not hold with two runs at once: the full grace period for a request still reading the previous generation, so such a request can see fewer rows; an export in that state (or one that simply outlives the grace period, since the gthread worker does not bound a streaming request) fails at its end-of-stream check with the SEC-007 error object or a 500, never a document that looks complete. The ingest worker has graph write access in any case, so the lock is not what protects these rows from it. A rebuild is graph write load: 500,000 rows took 40–45 s in write queries of at most 2.6 s; concurrent reads measured median 0.6 ms, p99 50 ms, max 0.2 s; each run also makes an RDB save likely under the chart's save rules (copy-on-write of about the graph's size measured, design §15.7).

#### D13 — CLI errors outside the API client print tracebacks and exit 1, the code reserved for policy violations — **Info** 🔴
`[STRIPED-D]` `[OWASP A10:2025]` `[CWE-755]`

- **Issue.** `sbom-graph-cli/src/sbom_graph_cli/cli.py:74-81` catches only `APIError` and `KeyboardInterrupt`. Connection errors, bad JSON, `RecursionError` and `AttributeError` print a Python traceback and exit 1, which the README reserves for policy violations. A probe confirmed the token does not appear in the traceback.
- **Example threat.** A CI step treats exit code 1 as "policy violation, open a ticket" and anything else as an infrastructure failure. During an API outage every build opens a false policy ticket, and the team learns to ignore them.
- **Mitigation.** Catch everything at the entry point, print one line, and use a distinct exit code.
- **Example mitigation.** `except httpx.HTTPError: click.echo("API unreachable", err=True); sys.exit(EXIT_API_ERROR)` and a final `except Exception` that exits with the same code.
- **Refs.** CLI component model C13 (its "no stack traces" claim was false).

#### D14 — The init-data job deleted the whole graph whenever it ran — **Medium** 🟢
`[STRIPED-D]` `[OWASP A02:2025]` `[CWE-1188]`

- **Issue.** The chart's init-data job (a `post-install` hook, enabled by default) ran `populate_acme_corp.py`, whose first query was `MATCH (n) DETACH DELETE n`. Any install against a FalkorDB that already held data, such as a reinstall that kept the PVC or an external FalkorDB via `connectHost`, erased the production graph and replaced it with demo data. Since 2026-12-30 `initData.enabled` defaults to `false` (`deploy.sh` enables it outside `--production`), and the script leaves a non-empty graph alone unless `initData.reset=true` (`INIT_DATA_RESET`).
- **Example threat.** An operator uninstalls the release to fix a stuck upgrade and installs it again, keeping the FalkorDB PVC. The post-install hook wipes months of ingested SBOMs, VEX statements and policy annotations, and fills the graph with the `acme-corp` demo, so every pipeline's gate now reads demo data.
- **Mitigation.** Never delete data by default; require an explicit, named reset.
- **Example mitigation.** `prepare_graph(graph, reset=reset_requested())` counts nodes and returns without writing when the graph is non-empty and reset is off. `sbom-graph-api/tests/test_populate_acme_corp_guard.py` (4 tests, failing first).
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. Breaking change: `initData` default `false` (`GETTING_STARTED.md`).

#### D15 — No production code created the graph indexes, and the purl match key had none — **Low** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** `Persistence.create_indexes()` was never called in production, so a Helm deployment had only the demo job's five indexes, and `Version.package_url`, the match key of most purl lookups, had no index at all. Every such lookup scanned all Version nodes. Since 2026-12-30 the API (`create_app`) and every worker process call `create_indexes()` at start-up (non-fatal; FalkorDB v4.24.1's "already indexed" reply counts as existing), and the list includes `Version.package_url` (19 indexes).
- **Example threat.** A graph grows to 42,000 Version nodes. An enrichment run that resolves 1,000 purls takes 2.3 s of FalkorDB time instead of 0.3 s, and because FalkorDB runs one query at a time per graph, report requests queue behind it and time out.
- **Mitigation.** Create every index at start-up, idempotently, including the purl key.
- **Example mitigation.** `_ensure_graph_indexes` in `app.py` and `_on_worker_process_init` in `persistence_helpers.py`; `tests/test_app_indexes.py`, `test_already_indexed_is_not_an_error`, and `tests/test_ingest_cost_falkordb.py` (2.24–2.28 s without, 0.29–0.35 s with the index).
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. No uniqueness constraints exist, so concurrent MERGEs can still duplicate (T26).

#### D16 — The dependency-freshness report aggregates every consumer edge on each request — **Medium** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** `/reports/dependency-freshness` (`services/dependency_freshness.py`) aggregates every internal consumer's direct dependencies on each request, then pages. At 12,000 versions a page takes about 40 ms. At 100,000 versions and 500,000 edges (124,979 rows), measured 2026-12-30 with the chart's query limits: an HTML page about 0.5 s, the summary page about 1.2 s, the totals about 1 s, and each 5,000-row export page about 1 s, so a full export is roughly 25 s of FalkorDB time. With `THREAD_COUNT 1`, every other query waits meanwhile. The review fixes of 2026-12-30 (keyset anchor before expansion, ecosystem separation) cut an export page that starts mid-graph from 982 to 746 ms but cannot remove the full aggregate.
- **Example threat.** On a large estate, a few users open the freshness report and start exports at once. Each holds FalkorDB for about a second per page, CI pipelines calling `trust-check` queue behind them and time out, and builds fail or skip the gate.
- **Mitigation.** Precompute the per-pair result in the enrichment task and serve pages from it (maintainer decision, Brett Crawley, 2026-12-30).
- **Example mitigation.** A generation-numbered precomputed table written by the enrichment worker after each refresh, swapped by flipping `GraphMeta {key: 'freshness_rows'}`, with the stale check still evaluated at read time and parity tests against the live query.
- **Refs.** `🟢 precompute fixed in the working tree 2026-12-30, verified 2026-12-31, not yet committed`: the enrichment beat task `refresh_freshness_rows` writes the rows and `PrecomputedFreshnessReader` (`services/dependency_freshness.py`) serves pages from them (`sbom-graph-enrichment/tests/test_freshness_rows_task.py`; the final gates of 2026-12-31 ran them against a real FalkorDB). Benchmark `tests/test_dependency_freshness_integration.py::test_freshness_scaled_benchmark`. Related D4, D17.

#### D17 — Helm FalkorDB had no query limits, and other deployments cut results silently at 10,000 rows — **Medium** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-400]`

- **Issue.** The chart replaced the FalkorDB image's entrypoint, so its `RESULTSET_SIZE`, `TIMEOUT` and queue limits never applied: production had no row cap, no read or write timeout and an unbounded queue, while `docker run`, the tests and the demo cut every result at 10,000 rows without an error (`docs/design/falkordb-query-limits.md`). Code that read a cut result computed wrong answers without noticing. Since 2026-12-30 the chart sets `resultsetSize` 10,000, `timeoutDefault` 30 s and `timeoutMax` 120 s; traversals and bulk reads keyset-page at 5,000 rows; and the query helpers raise `ResultCapReached` when a result reaches the cap, which routes turn into the generic 500 with a request ID.
- **Example threat.** A dependants walk on a popular library returns exactly 10,000 rows in a test environment and the report shows them as complete, so the CVE impact report misses the applications beyond the cut. In production the same query had no timeout, and one expensive request held the single query thread until the API's own timeout fired.
- **Mitigation.** One set of limits everywhere, paging below the cap, and a loud failure when a result could be cut.
- **Example mitigation.** `sbom_graph_model/result_cap.py` (`FALKORDB_RESULTSET_CAP`, `PAGE_ROWS = 5_000`, `ResultCapReached`), and `MAX_LIMIT = 5000` in `utils/validation.py`.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. Breaking changes: `MAX_LIMIT` 5000; a walk page that reaches the cap gives 500. Related D4.

#### D18 — With broker TLS on, the enrichment back-pressure check cannot connect, so it never applies — **Low** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-636]`

- **Issue.** `_enrichment_queue_depth` (`sbom-graph-enrichment/tasks.py`) opens `redis.Redis.from_url(BROKER_URL)` with none of the TLS options the Celery app uses (`broker_use_ssl`: the chart CA and client certificate). With `CELERY_REDIS_SSL=true`, the chart default, the connection cannot verify FalkorDB's certificate against the system CAs, the helper returns `None` ("unknown"), and the caller proceeds as if the queue were empty. The back-pressure threshold therefore never stops a scheduled run. This is read from the code, not run.
- **Example threat.** Upstream APIs slow down and the enrichment queue backs up past the threshold. The next scheduled `enrich_all_packages` should skip, but the depth check fails silently and dispatches another full set of tasks, so the backlog doubles and the workers fall further behind the rate limits (D3).
- **Mitigation.** Use the same TLS options as the Celery broker, and log when the depth cannot be read.
- **Example mitigation.** `redis.Redis.from_url(BROKER_URL, **(app.conf.broker_use_ssl or {}))`, as `_broker_redis` in the same module already does, plus a warning on failure; a test that the helper passes the CA options.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, verified 2026-12-31, not yet committed`: `_enrichment_queue_depth` connects through `_broker_redis`, with the broker's TLS options (`sbom-graph-enrichment/tests/test_queue_depth_tls.py`). Related D2, D12.

#### D19 — The API and the workers defaulted to different graph names — **Low** 🟢
`[STRIPED-D]` `[OWASP A02:2025]` `[CWE-1188]`

- **Issue.** With `FALKORDB_GRAPH_NAME` unset, the API used `acme_corp` and the workers `acme-corp` (lead L12, confirmed). A deployment outside Helm that set neither wrote ingests to one graph and served reports and the trust gate from another, empty one. Since 2026-12-30 the API defaults to `acme-corp`, as the workers and the chart do.
- **Example threat.** A team runs the API and worker images with Docker Compose and sets only the FalkorDB host. Ingests succeed, but every report is empty and `trust-check` sees no data, so a gate that treats unknown packages as passing (SF6) passes everything.
- **Mitigation.** One default in every component.
- **Example mitigation.** `graph_name=os.environ.get("FALKORDB_GRAPH_NAME", "acme-corp")` in `config.py`; `tests/test_config.py` updated with a rule-14 comment.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. Breaking change: the API's default graph name.

#### D20 — Certifier responses are parsed with no size or decompression cap — **Low** 🟢
`[STRIPED-D]` `[OWASP A06:2025]` `[CWE-409]` `[API10:2023]`

- **Issue.** The certifiers read third-party responses with `client.get().json()` (for example `certifiers/depsdev.py`), which accepts any body size and lets httpx inflate a compressed body in full. The freshness client (`upstream/client.py` `_read_body`) has the bounded reader: gzip or identity only, inflation in steps of the remaining allowance, a 10 MiB cap and a total cap on version strings.
- **Example threat.** A compromised or misbehaving upstream returns a 10 MB gzip body that inflates to several gigabytes. The enrichment worker inflates it in memory, is OOM-killed, and restarts into the same request on retry, so enrichment stops for every package.
- **Mitigation.** Read every certifier response through one bounded reader.
- **Example mitigation.** Move `_read_body` into a shared helper and use it in each certifier, with a decompression-bomb test measured with `tracemalloc`, as the freshness client's tests do.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, verified 2026-12-31, not yet committed`: the worker's shared client is `bounded_http.bounded_client` (`persistence_helpers.get_http_client`), whose event hooks bound every response before httpx reads it, so the certifiers' `.json()` calls read through the cap (`sbom-graph-enrichment/tests/test_bounded_http.py`). Related I15, T8.

#### D21 — A non-string identity value from one SBOM made the upgrade repair fail on every run — **Medium** 🟢
`[STRIPED-D]` `[OWASP A04:2025]` `[CWE-1287]`

- **Issue.** Graphs written before T28's fix can hold a group, name, version or key stored as a number or list. `merge_duplicate_versions` sorted and compared these with strings and raised on the first one, so the repair T28 depends on failed on every run and no duplicate was merged (review M2, 2026-12-31). Since then it coerces with `coerce_identity`, skips a value that is not text and counts it as `invalid`, and carries on.
- **Example threat.** One SBOM in the history had `"version": 2` stored as an integer next to string versions of the same package. The operator runs the upgrade step, it fails, and every duplicate from T28 stays in the reports.
- **Mitigation.** Never let one bad stored value stop a graph-wide repair; report it instead.
- **Example mitigation.** Tests in `sbom-graph-model/tests/` that seed integer, float, boolean and list identities on a real FalkorDB and assert the repair completes with the right `invalid` count.
- **Refs.** `🟢 fixed in the working tree 2026-12-31, not yet committed`. Related T28, D22.

#### D22 — A non-string project name stopped the whole version-flag backfill — **Low** 🟢
`[STRIPED-D]` `[OWASP A04:2025]` `[CWE-1287]`

- **Issue.** `refresh_version_flags` in `sbom_graph_model/version_flags.py` sorted project names, so one node whose `project_name` was an integer, in a group with string names, raised `TypeError` (`int < str`) and stopped the backfill for every project (freshness review 2, L4). Since 2026-12-30 such names are skipped: the flag queries' string parameters could not match them anyway.
- **Example threat.** An uploader's SBOM, malformed by a buggy generator or on purpose, stores a project name as the integer `2024` in a group with string names. The next flag backfill raises on the sort and stops, so `is_latest` is never recomputed for any project. The default latest-version reports go stale estate-wide, and a team's newly released, patched version is not shown as current.
- **Mitigation.** Skip values the queries cannot match instead of failing the batch.
- **Example mitigation.** `sbom-graph-model/tests/test_version_flags_names.py`.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`; recorded in v3.3. Related T18, D21.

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

### STRIPED and privacy coverage

| Prompt | Elements walked | Outcome |
|---|---|---|
| STR·S1 | `/webhook`; `@auth_required` | S3; no exposure — identity from a verified JWT or a signed client-side session cookie (revocation gap: S7) |
| STR·S2 | Flask-JWT-Extended config | no exposure — signature, algorithm and expiry verified by the library |
| STR·S3 | API tokens from `/auth/tokens/create`; session and refresh JWTs | S1, S7 |
| STR·S4 | FalkorDB client identity; FalkorDB server key in the API pod; FalkorDB TLS host-name check | S2, S6, S8 |
| STR·S5 | `GET /ingest/jobs/<job_id>` | S5 |
| STR·S6 | `/auth/login` throttle | S4 |
| STR·S7 | LDAP bind | no exposure — no federation; direct bind covered by T2 |
| STR·S8 | annotations, VEX | no exposure — the system never acts on behalf of a user |
| STR·T1 | Traefik ServersTransport; LDAP; FalkorDB hop; listener to Sonatype; ingress to listener | T1, T2, T3, T12, T14 |
| STR·T2 | Cypher in `persistence.py`, `falkordb_service.py` | no exposure — parameterised queries, label allowlist |
| STR·T3 | JSON Schema envelopes; API identity inputs; `validate_url` | T32, T33; no exposure for the envelopes — server-side Draft-07 with `additionalProperties: false` |
| STR·T4 | ingest routes; SourceRepository; VEX; certifiers; propagation; webhook body; CLI rendering; SBOM inner fields; version flags; edges from unowned parents; shared Defect; VEX ordering; policy expiry; licence risk; internal label; Version identity; risk-propagation page; identity text on indexed properties; missing group or purl; other keyed nodes; SBOM-record links; version-less components; deps.dev source URLs; purl lookup order | T4, T5, T7, T8, T9, T13, T15, T16, T18, T19, T20, T21, T23, T24, T25, T26, T27, T28, T29, T30, T31, T34, T35, T36 |
| STR·T5 | internal-prefix overlay; deps.dev source-repo links | T17; no exposure for the overlay — `@api_admin_required` and validation |
| STR·T6 | `/ingest/sbom` auto-detection | T6 |
| STR·T7 | webhook delivery; Celery `ingest` queue; graph and result keys writable by workers | T10, T11, T22 |
| STR·T8 | `build-images.sh`, repository CI | O3 |
| STR·R1 | annotation delete | R1 |
| STR·R2 | ingest, VEX, annotation, token logging; LDAP login log; listener log format | R2, R4, R5 |
| STR·R3 | listener-to-worker chain | no exposure — attributed to Sonatype source and request_id |
| STR·R4 | `created_by`, `source_document` | R3 |
| STR·R5 | listener 403 and 400 paths | R2 |
| STR·R6 | `request_id`, `job_id`, `record_id` | no exposure — IDs link request, task and record |
| STR·R7 | pod stdout logs | R2 |
| STR·I1 | blast-radius, patch-plan, reports; CLI API URL; FalkorDB and broker TLS defaults | I1, I10, I12 |
| STR·I2 | ingest and webhook errors; CLI token input | I8, I11 |
| STR·I3 | `/auth/tokens/debug` | I6 |
| STR·I4 | `/package/<purl>`, `/sbom/<record_id>` | I1 |
| STR·I5 | FalkorDB PVC; token DB | I5, I13; tokens Fernet-encrypted, passwords PBKDF2 |
| STR·I6 | secret env vars; broker URL; redis-server args; OSS Index creds | I2, I3, I4, I9 |
| STR·I7 | certifier HTTP calls; freshness task to deps.dev; enrichment dispatch; `ENRICHMENT_SOURCES` parsing | I7, I14, I15, I16 |
| STR·I8 | FalkorDB graph `acme-corp` | no exposure — single-tenant, one graph per deployment |
| STR·P1 | `PointOfContact` | P1 |
| STR·P2 | contacts schema | no exposure — fields limited to patch-routing need |
| STR·P3 | SBOM author metadata | no exposure — author contact blocks not persisted |
| STR·P4 | contacts and snapshots; logs and token DB; contact log lines | P1, P2, P3 |
| STR·P5 | subject rights for contacts and users | P1 |
| STR·P6 | graph data, trust scores | no exposure — scores rate packages, not people |
| STR·P7 | outbound enrichment calls | no exposure — only purls leave the cluster |
| STR·P8 | contacts in patch-plan | no exposure — used only for patch routing |
| STR·P9 | processing notice | P1 |
| STR·E1 | Celery tasks; CLI request paths | T11, E7 |
| STR·E2 | `POST /api/v1/policy/annotate` | E1 |
| STR·E3 | annotation delete | E2 |
| STR·E4 | admin routes | no exposure — server-side admin decorators |
| STR·E5 | ingest bodies | E6 |
| STR·E6 | listener credentials | E4 |
| STR·E7 | `AUTH_ENABLED` default | E5 |
| STR·E8 | `is_admin` claim in API tokens | E3 |
| STR·E9 | Sonatype IQ account | no exposure — reads only the app named in a signed webhook |
| STR·D1 | `MAX_CONTENT_LENGTH`; listener fetch timeouts; VEX statements; certifier response bodies | D1, D6, D10, D20 |
| STR·D2 | Scorecard, OSS Index, deps.dev calls; listener enqueue; forced dispatch; back-pressure under TLS | D3, D7, D8, D12, D18 |
| STR·D3 | `enrich_all_packages`, enrich endpoint; ingest retries; task time limits; identity repair; version-flag backfill | D2, D9, D11, D21, D22 |
| STR·D4 | report routes; CLI error handling; freshness report; FalkorDB query limits; graph indexes | D4, D13, D15, D16, D17 |
| STR·D5 | shared FalkorDB instance; init-data job; default graph names | D14, D19; otherwise no exposure — single-tenant; sizing covered by D2 and D4 |
| STR·D6 | certifier retries, httpx timeout | no exposure — bounded retries, timeouts, token buckets |
| STR·D7 | `ingest` queue | no exposure — `max_retries=3`, JSON-only serializer |
| STR·D8 | reports for never-enriched packages | D5 |
| PRV·L | contacts linked to versions | no exposure — linking is the stated purpose |
| PRV·I | aggregate endpoints | no exposure — aggregates over packages, not people |
| PRV·Nr | `created_by` | no exposure — accountability for security decisions is legitimate |
| PRV·D | login errors | no exposure — one generic message for both failure cases |
| PRV·Dd | patch-plan contact emails | I1 |
| PRV·U | contacts registered by others | P1 |
| PRV·Nc | GDPR obligations for contacts and users | P1 |
| PRV·Di | trust scores, CI gate | no exposure — decisions about packages, not people |
| PRV·Ad | `trust-check` | no exposure — gates builds, no legal effect on people |

---

## 6. Additional Threat Surfaces

### 6a. Cross-cutting findings (O)

#### O1 — Trust propagation diverged from the documented model: decay had no effect and max depth was ignored — **Medium** 🟢
`[Cross-cutting]` `[OWASP A06:2025]` `[CWE-1068]`

- **Issue.** README, SPECIFICATION.md and the backlog notes file at the repo root describe depth attenuation by `TRUST_SCORE_DECAY` and a traversal limit `TRUST_SCORE_MAX_DEPTH`. Until 2026-12-29 the decay weight was applied uniformly inside a normalised mean (`w = decay`), so it cancelled and had no effect, and `max_depth` was accepted and never used. Operators tuning either setting changed nothing, and scores did not match the documented model that downstream gate thresholds were set against.
- **Example threat.** A platform team lowers `TRUST_SCORE_DECAY` to 0.5 so that deep transitive issues stop failing builds, and sets the gate threshold on that assumption. The scores do not move, the team concludes the gate is wrong, and lowers `min_score` instead — weakening the gate for direct dependencies too.
- **Mitigation.** Apply decay to the inherited part each dependency passes upward, validate the range, add regression tests, and enforce `max_depth`.
- **Example mitigation.** `upstream = direct + decay * (effective - direct)` per dependency, `ValueError` outside `[0, 1]`; tests assert that different decay values give different scores (`tests/test_trust_score_tasks.py`). `_propagate` now runs exactly `max_depth` rounds, each computed from the previous round's values only, so a dependency more than `max_depth` levels down never reaches a package, and a cycle is unrolled deterministically; `ValueError` below 1; `TestMaxDepth` covers a seven-level chain and a cycle.
- **Refs.** `🟢 decay and max_depth both fixed and tested in the working tree on 2026-12-29, not yet committed`. T9.

#### O2 — Demo Acme Corp data loads into every install by default — **Low** 🟢
`[Cross-cutting]` `[OWASP A02:2025]` `[CWE-1188]`

- **Issue.** `initData.enabled: true` ran the init job, which wrote synthetic Acme Corp data into the `acme-corp` graph on install. v1 S10. Since 2026-12-30 `initData.enabled` defaults to `false`; `deploy.sh` turns it on only outside `--production`, and the job leaves a graph that already holds data alone unless `initData.reset=true` (D14, the deletion this job also did).
- **Example threat.** A production install mixes demo packages with real ones. A risk summary for leadership includes fictitious critical vulnerabilities, and real decisions are made on false numbers.
- **Mitigation.** Default `initData.enabled` to false and enable it only in a demo values file.
- **Example mitigation.** `values.yaml`: `initData: {enabled: false, reset: false}`; `deploy.sh` adds `--set initData.enabled=true` for non-production installs.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. Breaking change: `initData` default `false`. v1 S10, D14.

#### O3 — No CI pipeline in the repository enforced the SAST/SCA gates AGENTS.md mandates — **Medium** 🟡
`[Supply Chain]` `[OWASP A03:2025]` `[SSDF PW.7]`

- **Issue.** Until 2026-12-30 the repository had no CI definition, so the gates AGENTS.md required (then Snyk Code, Bandit and Sonatype IQ) ran only if each contributor ran them locally. `.github/workflows/ci.yml` now runs, on every push, pull request and weekly:
  - per sub-project: ruff, Bandit and pytest with coverage (`scripts/ci/check-project.sh`), then OSV-Scanner over the resolved dependency set;
  - Opengrep with the stack's security rule sets, and CodeQL `security-extended`;
  - gitleaks over the whole history, zizmor over the workflows, and `helm lint`/`helm template`.

  Actions are pinned by SHA, scanner binaries are checked against pinned digests, and jobs get read-only tokens. Its first local run found a stored XSS (a `javascript:` link in the projects report), pytest 8.4.2 (GHSA-6w46-j5rx-g56g), a debugger bind on all interfaces, and secret-bearing SQLAlchemy errors in logs. All four are fixed. It is partial because the workflow is not yet committed and its jobs are not yet required status checks on `main`.
- **Example threat.** A contributor adds a dependency with a known critical CVE and merges after local tests pass. Before CI, nothing ran SCA, so the vulnerable library shipped in the next image of a tool whose purpose is to catch exactly that. Now the OSV-Scanner job fails the pull request, but only blocks the merge once branch protection requires it.
- **Mitigation.** Run the gates in CI on every pull request and make them required for merge.
- **Example mitigation.** Done: `.github/workflows/ci.yml`. Remaining: commit it, then in the repository settings require the `test (*)`, `SAST (Opengrep)`, `SAST (CodeQL, *)`, `Secrets (gitleaks)`, `Workflow security (zizmor)` and `Helm chart` checks on `main`. Committing `uv.lock` (SF1) would let SCA scan exactly what ships.
- **Refs.** `🟡 workflow in the working tree on 2026-12-30, not yet committed; branch protection not set (no tracking issue)`. STR·T8; C2; SF1.

#### O4 — FalkorDB SSPLv1 and ldap3 LGPL-3 carry licence obligations that constrain deployment — **Medium** ⚪
`[Supply Chain]` `[SPDX SSPL-1.0]` `[SPDX LGPL-3.0-only]`

- **Issue.** FalkorDB server is SSPLv1: offering it as part of a service to third parties requires releasing the whole service stack under SSPL or buying a commercial licence. `ldap3` is LGPL-3 and is imported unmodified. Both were accepted in v1 (licence section), with the constraint documented in README "Licensing".
- **Example threat.** A business unit decides to offer sbom-graph reports to customers as a hosted service. Without a commercial FalkorDB licence, the organisation is in breach of SSPL the day the service goes live.
- **Mitigation.** Keep the accepted position, and add a deployment-time check in the release process for any external-facing use.
- **Example mitigation.** A release checklist item "external-facing deployment? → commercial FalkorDB licence on file" signed by the product owner; keep `ldap3` unmodified and its licence text in the image (O5).
- **Refs.** v1 Full License Assessment, L4–L7; Appendix H.

#### O5 — Third-party licence notices are not shipped with images — **Low** 🔴
`[Supply Chain]` `[SPDX LGPL-3.0-only]` `[SPDX MPL-2.0]`

- **Issue.** v1 L1–L3 remain open: images do not include LGPL-3 text for `ldap3`, MPL-2.0 text for `certifi` and `pathspec`, or a THIRD-PARTY-LICENCES file for permissive dependencies.
- **Example threat.** An external audit of distributed images finds LGPL-3 code without its licence text. The organisation has to reissue images and explain the gap.
- **Mitigation.** Generate and copy licence notices into each image at build.
- **Example mitigation.** `uv pip install pip-licenses && pip-licenses --with-license-file --format=plain-vertical > /app/THIRD-PARTY-LICENCES` in the builder stage, copied to the final stage.
- **Refs.** v1 L1–L3.

#### O6 — Unused or misplaced runtime dependencies: flask-jwt-extended in the listener, flask-login in the API, types-requests at listener runtime — **Info** 🔴
`[Supply Chain]` `[CWE-1104]`

- **Issue.** `sonatype-lifecycle-release-listener/pyproject.toml:14` lists `flask-jwt-extended`, but no listener module imports it. The same holds for `flask-login` in `sbom-graph-api/pyproject.toml`, and the listener ships the typing stub `types-requests` as a runtime dependency (`pyproject.toml:17`) instead of a dev one.
- **Example threat.** A critical CVE is published for PyJWT, which flask-jwt-extended pulls in. The listener image's SCA scan flags it, an engineer spends a day proving the code path is never reached, and the image ships a vulnerable library that an attacker who finds any import path could reach.
- **Mitigation.** Remove the dependency.
- **Example mitigation.** `uv remove flask-jwt-extended` in the listener and `uv remove flask-login` in the API; move `types-requests` to the listener's `dev` group.
- **Refs.** v1 low-priority list; API and listener component models (2026-12-30).

#### O7 — Annotation expiry is stored but never enforced by the policy gate — **Low** 🔴
`[STRIPED-T]` `[OWASP A06:2025]` `[CWE-613]`

- **Issue.** `POST /api/v1/policy/annotate` accepts `expires_at` and stores it. `check_policy` (`falkordb_service.py:4700-4749`) returns it in the response, but it decides `fail`, `hold` or `pass` from `type` alone. An expired `bad` or `hold` goes on blocking, and nothing removes it.
- **Example threat.** A security team places a `hold` on `log4j-core@2.17.0` with `expires_at` set to the end of the quarter, expecting the hold to lapse on its own. Months later the hold still fails every build that uses the version. Teams learn to delete annotations they disagree with (E2), and that habit later removes a real ban.
- **Mitigation.** Ignore expired annotations when deciding the status, and show them as expired.
- **Example mitigation.** Add `WHERE a.expires_at IS NULL OR a.expires_at > $now` to the `check_policy` and `get_policy_annotations_for_purls` queries, and return expired annotations under a separate `expired` key.
- **Refs.** E1, E2.

#### O8 — The Scorecard certifier never ran inside enrich_package, so trust scores used only deps.dev's copy of Scorecard data — **Low** 🟢
`[Cross-cutting]` `[OWASP A04:2025]` `[CWE-1068]`

- **Issue.** `enrich_package` built every certifier with `cls()`, so `ScorecardCertifier` always had `repo_url=None` and returned nothing (`tasks.py:72`, `scorecard.py:83-90`). Trust scores fell back to the Scorecard checks embedded in deps.dev project data, and their "confidence" counted Scorecard as unavailable. Since 2026-12-30, Scorecard runs after `source_repo` and is given only a deps.dev-derived repository URL: this run's `SOURCE_REPO` finding, else a stored `FROM_REPO` edge. It never uses the SBOM's own `HAS_SOURCE` claim, which any user can set (T5) and which would let a package borrow another project's rating. Owner and repository are now path-encoded.
- **Example threat.** A package whose repository has a poor Scorecard rating but no deps.dev project data scores as "unknown" on security practices, so the trust gate's confidence is lower and its verdict rests on fewer sources than the documentation claims.
- **Mitigation.** Give Scorecard the repository URL, from a source users cannot set.
- **Example mitigation.** Done: `tasks._scorecard_repo_url` and `_scorecard_last`, tested in `sbom-graph-enrichment/tests/test_scorecard_wiring.py`.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. Enrichment component model E1 (its cross-validation claim was also inaccurate: confidence is `len(sources_used) / 4`). Related T5, O1.

### 6d. Container & Orchestration Threat Surface (C)

**Isolation boundary for untrusted workloads:** the ingest worker parses attacker-influenced SBOMs. It runs as UID 65532 on distroless with a read-only root filesystem, `drop: [ALL]`, no privilege escalation and memory limits, and JSON parsing gives no code-execution path. The release listener accepts the public webhook under the same constraints. Neither has a seccomp profile (C4).

**Escape path:** application → container → node → control plane. A code-execution bug in the listener or ingest worker reaches the shared FalkorDB credential first (S2, E4) — that is the realistic pivot, and it is not blocked. Container to node is constrained by non-root and dropped capabilities but not by seccomp (C4). Node to control plane: the auto-mounted service-account token (C6) carries no RBAC from this chart, so it grants only default namespace discovery.

**Image layer**

#### C1 — Base and runtime images are referenced by mutable tag, not digest — **Low** 🟡
`[Container]` `[ATT&CK T1525]` `[D04]` `[CIS-Docker 4.1]`

- **Issue.** Before 2026-12-30, the Dockerfiles used `python:3.14-slim` and `gcr.io/distroless/python3-debian13:nonroot` by tag, the chart used `falkordb/falkordb-server:v4.18.11` and application tags `1.0.1`, and tags can be re-pushed. The chart now uses `falkordb/falkordb-server:v4.24.1`, still by tag. Now (2026-12-30, not yet committed): every Dockerfile base is pinned by digest with the tag in a comment, Dependabot keeps them current, and the release workflow writes every image, FalkorDB included, into the published chart as `tag@digest`. The in-repository `values.yaml` still uses tags for local development.
- **Example threat.** If the upstream `falkordb/falkordb-server:v4.24.1` tag is re-pushed after an account compromise, the next pod reschedule pulls the replacement image. It runs with the FalkorDB password and the whole graph on its volume.
- **Mitigation.** Pin by digest in Dockerfiles and chart values, and let a bot update digests.
- **Example mitigation.** `FROM gcr.io/distroless/python3-debian13:nonroot@sha256:<digest>`; `falkordb.image.digest: sha256:<digest>` rendered as `image: repo@digest`; Renovate `pinDigests: true`.
- **Refs.** `🟡 digest-pinned in Dockerfiles and released chart; in-repo values still by tag (no tracking issue)`. CN·IM1, CN·RG1.

#### C2 — Images ship without a per-image SBOM, vulnerability gate or build provenance — **Medium** 🟡
`[Container]` `[ATT&CK T1195.002]` `[D10]` `[SLSA L1]`

- **Issue.** `build-images.sh` builds and tags images but produces no SBOM, runs no image scan and records no provenance. For a tool that consumes SBOMs, its own images have none. Now (2026-12-30, not yet committed): release images get BuildKit SBOM and `provenance=mode=max` attestations plus `actions/attest-build-provenance`, and the SBOMs are attached to the GitHub Release. There is no blocking image vulnerability scan yet, and the release does not ingest its own SBOMs.
- **Example threat.** A vulnerable OpenSSL in the distroless base goes unnoticed because no scan runs on the built image. An attacker who can reach the API exploits it, and the team has no SBOM of its own images to find which releases are affected.
- **Mitigation.** Generate a CycloneDX SBOM per image, scan it with a blocking threshold, and attach provenance.
- **Example mitigation.** In the build: `syft <image> -o cyclonedx-json > sbom.json`, `grype sbom:sbom.json --fail-on high`, `docker buildx build --provenance=mode=max --sbom=true`; ingest the SBOM into sbom-graph itself.
- **Refs.** `🟡 SBOM and provenance in the release workflow; scan gate not started (no tracking issue)`. CN·IM4, CN·IM6; O3.

**Registry layer**

#### C3 — No signature verification or admission policy constrains what the namespace runs — **Medium** 🟡
`[Container]` `[ATT&CK T1610]` `[K04]` `[PSS Restricted]`

- **Issue.** `build-images.sh` produces unsigned images, and `helm/charts/sbom-graph/templates/` ships no admission policy, Pod Security Admission labels or Kyverno/Gatekeeper rules, so any image reference in values is accepted. Now (2026-12-30, not yet committed): release images and the chart are signed keyless with cosign, bound to `release.yml` on a `v*` tag, and `GETTING_STARTED.md` documents `cosign verify` and `gh attestation verify`. The cluster still runs whatever a reference points at: there is no admission policy.
- **Example threat.** An operator with values-only access swaps `sbomGraphApi.image.repository` to an attacker-supplied image during an upgrade. Nothing at admission checks who built it, and it starts with the API's secrets mounted.
- **Mitigation.** Sign images with cosign at build and enforce verification at admission; label the namespace for the Restricted Pod Security Standard.
- **Example mitigation.** `cosign sign --key kms://<key> <image>@<digest>`; Kyverno `verifyImages` policy for `*/sbom-graph-*` requiring that key; namespace label `pod-security.kubernetes.io/enforce: restricted` (needs C4 and C5 fixed first).
- **Refs.** `🟡 signing in the release workflow; admission verification not started (no tracking issue)`. CN·RG3, CN·OR6.

**Runtime layer**

#### C4 — No seccomp profile is set on any workload — **Low** 🔴
`[Container]` `[ATT&CK T1611]` `[K01]` `[CIS-K8s 5.7.2]`

- **Issue.** No template sets `seccompProfile`, so pods run Unconfined unless the cluster defaults otherwise.
- **Example threat.** A future kernel bug reachable through a rarely used syscall turns code execution in the listener into node compromise. `RuntimeDefault` would block most such syscalls.
- **Mitigation.** Set `RuntimeDefault` at pod level for every workload.
- **Example mitigation.** `spec.securityContext.seccompProfile.type: RuntimeDefault` in each deployment, job and the FalkorDB pod.
- **Refs.** CN·RT4.

#### C5 — FalkorDB pod runs a root init container, and ran with a writable root filesystem — **Low** 🟡
`[Container]` `[ATT&CK T1611]` `[K01]` `[PSS Baseline]`

- **Issue.** Three things in `falkordb-deployment.yaml` and `_helpers.tpl` ran with more privilege than needed:
  - the `fix-data-permissions` init container, as UID 0 with `CHOWN`;
  - the wait-for-FalkorDB init container, as UID 0;
  - the FalkorDB container, with `readOnlyRootFilesystem: false`.

  Since 2026-12-30, the wait container runs as UID 999 with a read-only root filesystem. FalkorDB's root filesystem is read-only, with an `emptyDir` at `/tmp`. `fix-data-permissions` now also has a read-only root filesystem, and was tested in Docker against `falkordb-server:v4.18.11`. It still runs as UID 0 while `falkordb.fixDataPermissions.enabled` is true, which is the default because volumes from older releases hold root-owned RDB files.
- **Example threat.** A compromised FalkorDB image (C1) runs its payload in the root init container with the data volume mounted. Before the change, it could also plant a module under the writable root filesystem for the server to load later. With both root filesystems read-only, it is left with root over the data volume until the init container exits.
- **Mitigation.** Disable `fixDataPermissions` on fresh PVCs (`fsGroup: 999` suffices), run the wait container as 999, and make the FalkorDB root filesystem read-only with an `emptyDir` for scratch space.
- **Example mitigation.** Done: wait container `runAsUser: 999`; FalkorDB and `fix-data-permissions` `readOnlyRootFilesystem: true`, plus an `emptyDir` at `/tmp`. Remaining: default `fixDataPermissions.enabled` to false for new installs and document turning it on for upgraded volumes.
- **Refs.** `🟡 in the working tree on 2026-12-30, not yet committed; fixDataPermissions default not changed (no tracking issue)`. CN·RT1.

**Orchestrator layer**

#### C6 — Service-account tokens are auto-mounted into pods that never call the Kubernetes API — **Low** 🔴
`[Container]` `[ATT&CK T1528]` `[K03]` `[CIS-K8s 5.1.6]`

- **Issue.** No pod spec sets `automountServiceAccountToken: false`, so every pod gets a token for the namespace `default` service account (or the API's IRSA account when enabled).
- **Example threat.** An attacker with code execution in the ingest worker reads `/var/run/secrets/kubernetes.io/serviceaccount/token` and uses it to list Services and Endpoints. If a later chart or cluster change grants that account more rights, the same token silently gains them.
- **Mitigation.** Disable auto-mount everywhere except the API pod when IRSA needs a projected token.
- **Example mitigation.** `automountServiceAccountToken: false` in each pod spec; for IRSA, rely on the projected `aws-iam-token` volume, which does not need the Kubernetes API token.
- **Refs.** CN·OR4.

#### C7 — FalkorDB ingress is unrestricted and the enrichment egress policy is off by default — **Medium** 🟡
`[Container]` `[ATT&CK T1046]` `[K07]` `[CIS-K8s 5.3.2]`

- **Issue.** v1 S5. `enrichment-networkpolicy.yaml` restricts worker and beat egress but `enrichment.networkPolicy.enabled: false` by default. No NetworkPolicy restricts ingress to FalkorDB on 6379, and there is no default-deny for the namespace.
- **Example threat.** A compromised pod from an unrelated workload in the same namespace scans for 6379 and finds FalkorDB. It still needs the password and client cert, but with S2 and I4 those are one pod compromise away, and nothing at the network layer limits who may try.
- **Mitigation.** Ship a default-deny policy, a FalkorDB ingress policy allowing only chart components, and turn the enrichment policy on by default.
- **Example mitigation.** NetworkPolicy `falkordb-ingress` with `podSelector: app.kubernetes.io/name=falkordb`, `ingress.from` the API, listener, workers, beat and init-job selectors on TCP 6379; `enrichment.networkPolicy.enabled: true`.
- **Refs.** `🟡 enrichment egress policy exists, opt-in; FalkorDB ingress policy not started (no tracking issue)`. CN·OR5.

#### C8 — The enrichment NetworkPolicy did not select the ingest-worker pods — **Low** 🟢
`[Container]` `[ATT&CK T1046]` `[K07]` `[CIS-K8s 5.3.2]`

- **Issue.** With `enrichment.networkPolicy.enabled`, the chart's policy selected `component: enrichment`, but the ingest workers, which parse attacker-influenced SBOMs, carry `component: enrichment-ingest`. Turning the policy on left them with unrestricted egress. Since 2026-12-30 `enrichment-networkpolicy.yaml` adds a policy for them that allows only DNS and FalkorDB, since they make no external calls. A render check confirms each enrichment pod is now selected by exactly one policy. The policy is still off by default (C7).
- **Example threat.** An operator enables the egress policy to contain a parser compromise. A code-execution bug in SBOM parsing on an ingest worker still opens an outbound connection to the attacker, because no policy selects that pod.
- **Mitigation.** Select every workload the policy is meant to cover, and give the ingest workers the narrowest egress.
- **Example mitigation.** Done: a third NetworkPolicy with `podSelector` from `sbom-graph.enrichmentIngest.selectorLabels`, egress to UDP/TCP 53 and FalkorDB 6379 only.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. Enrichment component model E7. Related C7.

#### C9 — The enrichment worker's internet egress rule reached link-local cloud metadata and other non-public ranges — **Medium** 🟢
`[Container]` `[ATT&CK T1552.005]` `[K07]` `[CWE-918]` `[OWASP A01:2025]`

- **Issue.** With `enrichment.networkPolicy.enabled`, the enrichment worker could reach any IPv4 address on port 443 except the three RFC 1918 ranges. That left link-local `169.254.0.0/16` (the cloud instance-metadata service at 169.254.169.254), carrier-grade NAT `100.64.0.0/10` (used for pod or node networks by some providers), loopback and the other reserved ranges reachable. The worker makes HTTPS calls whose paths come from SBOM-derived purls, and the deps.dev certifier puts a response value into a path. So it is the component most likely to be steered, and the policy is the control meant to contain it. Since 2026-12-30 the rule also excludes `0.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `192.0.0.0/24`, `198.18.0.0/15`, `224.0.0.0/4` and `240.0.0.0/4`, and `scripts/ci/check-egress-policy.py` fails the CI helm job if any `0.0.0.0/0` rule drops one of them. The policy is still off by default (C7).
- **Example threat.** A parser or certifier bug lets an attacker-influenced value choose where the worker connects. With the policy on, the operator believes egress is limited to public APIs, but the worker can still reach `https://169.254.169.254/` or a metadata proxy on a CGNAT address and read the node's cloud credentials.
- **Mitigation.** Exclude every non-public range from internet egress, keep a CI check so the list cannot shrink, and limit metadata access on the node, because a node-level metadata proxy is outside what a NetworkPolicy controls.
- **Example mitigation.** Done in `enrichment-networkpolicy.yaml`, with the CI check. Operators should also set IMDSv2 with a hop limit of 1 on AWS, or use Workload Identity on GKE, so a pod cannot use the node's identity.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. Related C7, C8.

**CN elicitation coverage.**

| Prompt | Elements walked | Outcome |
|---|---|---|
| CN·IM1 | `python:3.14-slim` and `distroless/cc-debian13` by digest, `falkordb-server:v4.24.1` by tag | C1 |
| CN·IM2 | `ARG PYTHON_PACKAGE_VERSION` | no exposure — only a version string |
| CN·IM3 | distroless final stage | no exposure — no shell or package manager, non-root |
| CN·IM4 | `build-images.sh` outputs | C2 |
| CN·IM5 | `uv pip install ./deps/*.whl` in the builder stage | SF1 |
| CN·IM6 | builder host | C2 |
| CN·RG1 | chart image tags | C1 |
| CN·RG2 | registry push credential used by `release.sh --push` | SF2 |
| CN·RG3 | pod image references | C3 |
| CN·RG4 | `falkordb/falkordb-server` from Docker Hub | no exposure — single named image, version-pinned |
| CN·RG5 | registry pull authentication | not in scope — operator-provided registry |
| CN·RT1 | FalkorDB init containers | C5 |
| CN·RT2 | volume definitions | no exposure — no hostPath mounts |
| CN·RT3 | capabilities | no exposure — `drop: ALL`, no escalation; one `CHOWN` init |
| CN·RT4 | pod security contexts | C4 |
| CN·RT5 | resource blocks | no exposure — limits on every container |
| CN·RT6 | ingest worker parsing SBOMs | no exposure — restricted security context, JSON-only, no execution path |
| CN·OR1 | API server, kubelet | not in scope — operator-provided control plane |
| CN·OR2 | human and CI cluster auth | not in scope — operator-provided |
| CN·OR3 | chart RBAC | no exposure — chart creates no Role or binding |
| CN·OR4 | `automountServiceAccountToken` | C6 |
| CN·OR5 | enrichment NetworkPolicy, FalkorDB Service | C7, C8, C9 |
| CN·OR6 | release namespace admission | C3 |
| CN·OR7 | chart-generated Secrets | I2 |
| CN·OR8 | API audit logging, runtime detection | not in scope — operator-provided |

---

### 6e. Software Factory Threat Surface (SF)

**Groups dealt:** SF-WS, SF-VC, SF-ID, SF-BS, SF-DR, SF-SG, SF-PV, SF-RG, SF-BM, SF-IM, SF-RT, SF-OR, SF-DL, plus SF-T. **Not dealt:** SF-PD and SF-RN — the repository has no pipeline definition and no runner (O3); SF-FW — the design contains no dependency firewall; SF-IC — the only infrastructure code is the Helm chart, which SF-DL and SF-OR cover, with no state file, plan or apply identity.
**Trust chain for the release artifact (SF-T10):** PyPI packages resolved from floating ranges (SF1) → `uv build` and `uv pip install` on a workstation (SF2) → `docker buildx` with tag-referenced base images (C1) → push to the operator's registry by tag → `deploy.sh` / `helm upgrade` by tag → pods with no admission check (C3). No verification is enforced at any link. Each link trusts the one before it.
**One digest end to end (SF-T5, SF-T9):** no digest is fixed anywhere. Base images, the pushed image and the Helm values all use tags, and every `release.sh` re-run can rebuild and retag the same version.
**Who can make the pipeline act (SF-T8):** the operator workstation holds the registry push credential (`docker login`) and the kube context used by `deploy.sh`. There is no pipeline identity. Downstream CI jobs hold sbom-graph API tokens (S1, IA1), and those tokens can change the gate they consult (E2, T7).

#### SF1 — No lockfile exists, so every image build resolves floating `>=` ranges from PyPI — **Medium** 🟢
`[SF-DR-Q]` `[SF-DR-9]` `[SF-BS-8]` `[SF-T7]` `[SF-T10]` `[OWASP A03:2025]` `[CWE-1357]` `[CICD-SEC-3]` `[ATT&CK T1195.001]`

- **Issue.** No sub-project has a `uv.lock`. Every dependency in `pyproject.toml` is a lower bound (`flask>=3.1.3`, `gunicorn>=23.0.0`, `pandas>=2.0.0`, `ldap3>=2.9.0` …). The builder stage runs `uv pip install ... ./deps/*.whl "sbom-graph-api==${PYTHON_PACKAGE_VERSION}"` (`sbom-graph-api/Dockerfile:28`). It resolves whatever PyPI serves at build time, with no hashes. Two builds of the same commit can ship different code, and the Sonatype IQ scan sees a different tree from the one built (SF-DR-4). Now (2026-12-30, not yet committed): every sub-project has a `uv.lock`; `sbom-graph-model` is a path source, never resolved from an index. CI installs with `uv sync --locked` and fails on a stale lock, OSV-Scanner reads the locks, and the images install `uv export --frozen` output with `--require-hashes --no-deps --no-build`, then the repository's own wheels with `--no-index`. A tampered hash and a stale lock were both refused in testing. Dependabot's `uv` ecosystem proposes lock updates as reviewed pull requests.
- **Example threat.** A maintainer account for a transitive dependency of `pyvis` is phished, and a malicious minor release appears on PyPI. The next `release.sh --push` resolves it, because `>=` accepts it, and the release lands in the API image. That image holds the FalkorDB credential (S2) and every user's session.
- **Mitigation.** Commit a lockfile per sub-project, build from it with hash checking, and scan the locked tree.
- **Example mitigation.** Done: the locks, `scripts/ci/check-project.sh`, the three Dockerfiles and `scripts/ci/build-constraints.txt` (hash-pinned build backend).
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. C2, SF2, SF3; kill chain KC4; abuse case SAC-05.

#### SF2 — Images are built, tagged and pushed from a workstation by `release.sh`, outside any reviewed pipeline — **Medium** 🟡
`[SF-WS-9]` `[SF-DL-10]` `[SF-BS-K]` `[SF-ID-9]` `[SF-T8]` `[OWASP A08:2025]` `[CWE-494]` `[CICD-SEC-1]` `[SLSA Build L2]`

- **Issue.** `release.sh` builds the images, tags them, pushes multi-arch manifests with `--push`, and updates Helm values. `deploy.sh` runs `helm upgrade` straight against the cluster (`deploy.sh:79-110`). Both run on whichever machine has Docker credentials and a kube context. The build uses the local working tree, uncommitted changes included. No review, approval or record links an image to a commit. Now (2026-12-30, not yet committed): `.github/workflows/release.yml` builds, signs and publishes releases on a `v*` tag that is on `main`, re-runs every CI gate first, and publishes only from a protected `release` environment with OIDC and no stored credentials. `release.sh` and `build-images.sh` are marked local-only. The workflow has not yet run, the `release` environment and tag protection are not configured, and personal registry and cluster rights have not been removed.
- **Example threat.** A developer laptop is infected through a malicious IDE extension. The malware waits for `release.sh --push`, adds a layer to `sbom-graph-api` before the push, and re-uses the cached `~/.docker/config.json` credential. The registry now holds a backdoored `1.0.2`. Nothing ties it to the repository, and `deploy.sh` rolls it out.
- **Mitigation.** Build and push only from a CI pipeline on protected tags. Remove push and production-deploy rights from personal credentials.
- **Example mitigation.** Add a GitHub Actions workflow on `push: tags: ['v*']` that runs `build-images.sh --multi-arch --push` with an OIDC-federated registry credential and `actions/attest-build-provenance`. Revoke registry push for personal accounts. Restrict the production kube context to the pipeline's identity.
- **Refs.** `🟡 release workflow written in the working tree on 2026-12-30, not yet run (no tracking issue)`. O3, C2, C3, SF5; kill chain KC4.

#### SF3 — Internal package names are not registered on PyPI, so a build without the local wheels can resolve an attacker's package — **Medium** 🔴
`[SF-DR-K]` `[SF-RG-8]` `[SF-RG-J]` `[OWASP A03:2025]` `[CWE-427]` `[ATT&CK T1195.001]`

- **Issue.** `sbom-graph-model`, `sbom-graph-api`, `sbom-graph-enrichment` and the listener are built as wheels into `./dist` and copied to `./deps`. None of the names is registered on PyPI. The Dockerfile asks `uv pip install` for `"sbom-graph-api==${PYTHON_PACKAGE_VERSION}"` alongside the local wheels. If a wheel is missing or misnamed, `uv` looks the name up on PyPI. Anyone can register these names on PyPI.
- **Example threat.** An attacker registers `sbom-graph-model` on PyPI at version `1.0.2` with a post-import payload. A developer runs `release.sh` after a failed `uv build` leaves `dist/` without the model wheel. `uv` installs the PyPI package, and the attacker's code runs in the API and worker images.
- **Mitigation.** Reserve the names and make local resolution exclusive.
- **Example mitigation.** Register placeholder projects for the four names on PyPI under an organisation account. In the Dockerfile, install internal wheels with `--no-index --find-links ./deps` in a separate step before third-party packages. Fail the build if `ls ./deps/sbom_graph_model-*.whl` finds nothing.
- **Refs.** SF1; abuse case SAC-05.

#### SF4 — VEX not_affected statements never expire and are not re-checked when the component's SBOM changes — **Low** 🔴
`[SF-BM-6]` `[OWASP A08:2025]` `[CWE-672]`

- **Issue.** A `not_affected` statement from `POST /ingest/vex` is stored as a VEX node linked to the version. It has no expiry, and it stays in force when a later SBOM for the same application changes how the component is used. Reports go on suppressing the defect.
- **Example threat.** In March a team asserts `not_affected` / `vulnerable_code_not_in_execute_path` for a deserialisation CVE in `jackson-databind`. In June they add a feature that deserialises user input through the vulnerable path. The statement still suppresses the CVE in every report, and nobody is asked to re-assess it.
- **Mitigation.** Give VEX statements a review date and flag them for re-assessment when a new SBOM changes the application's version set.
- **Example mitigation.** Add `review_by` (default 90 days) to the VEX node. In the ingest task, after persisting a new SBOM, mark every `not_affected` statement for that application `needs_review = true`. Make reports show such statements as unresolved.
- **Refs.** T7; kill chain KC2.

#### SF5 — Deployments leave no record of who deployed which image digest — **Low** 🔴
`[SF-DL-3]` `[SF-DL-5]` `[OWASP A09:2025]` `[CWE-778]` `[SOC 2 CC8.1]`

- **Issue.** Helm release history records the chart revision and values, but not who ran `deploy.sh` or which image digest each tag resolved to at the time. Because images are referenced by tag (C1), `helm rollback` restores a tag whose content may have changed since. Since 2026-12-30 reports mark each project "vulnerable in latest release" or "patched in latest release". Because nothing records which release is deployed, "patched in latest" says nothing about what is running, so the labels never say "safe", the scope is shown in every title, selector and export, and missing flags or cut-off walks give `unknown` rather than "patched" (dependency walks now report truncation, so this holds on every view). In the vulnerability views each row names up to five consuming latest applications with a lower-bound count. Missing counts are read as "consumed", so missing data shows more rows, never fewer. A failed or capped refresh, or a labelling run that labels any node, marks the flags stale, which shows the incomplete-data banner until the daily backfill; the backfill clears the mark only if it was set before the backfill started.
- **Example threat.** During an incident review, the team needs to know whether the image running on 3 November contained the compromised dependency. `helm history` shows revision 14 with tag `1.0.1`, but the tag was overwritten twice that week. Nobody can say which build was running or who deployed it.
- **Mitigation.** Record deployer and digest for every deployment.
- **Example mitigation.** In `deploy.sh`, resolve each tag to a digest with `docker buildx imagetools inspect`, pass `--set image.digest=...`, and annotate the release with `--description "by $USER digest sha256:..."`. Once SF2 lands, write the same record from CI.
- **Refs.** C1, SF2, R2.

#### SF6 — Policy gate returns pass for packages that are not in the graph at all — **Low** 🔴
`[SF-SG-K]` `[OWASP A10:2025]` `[CWE-636]`

- **Issue.** `GET /api/v1/package/<purl>/policy` checks only that the purl is well formed (`_purl_error`), then calls `check_policy`. For a purl with no `Version` node the annotation list is empty, so the status is `pass`. The response does not say the package is unknown. `trust-check`, by contrast, returns `pass: false` with "No trust score available".
- **Example threat.** A security team bans `pkg:npm/event-stream@3.3.6`. A pipeline queries the gate with a mistyped purl (`pkg:npm/event_stream@3.3.6`). The graph has never seen that purl, so the gate answers `pass`, and the banned package ships.
- **Mitigation.** Distinguish "unknown" from "no annotations" and let consumers fail closed on it.
- **Example mitigation.** In `check_policy`, run `MATCH (v:Version {package_url: $purl}) RETURN 1 LIMIT 1` first and return `{"status": "unknown"}` when it is empty. If a CLI gate command is added (the CLI has none today), make it exit non-zero on `unknown` unless `--allow-unknown` is passed.
- **Refs.** E1, D5.

#### SF7 — Trust-gate thresholds are chosen by the caller in query parameters, so the governed team sets its own bar — **Medium** 🔴
`[SF-SG-Q]` `[SF-SG-10]` `[OWASP A06:2025]` `[CWE-807]` `[CICD-SEC-1]`

- **Issue.** `package_trust_check` (`routes/api_v1.py:798-857`) takes `min_score` and `min_confidence` from the query string, each accepting 0. The thresholds live in the consuming team's pipeline definition, which that team edits. No server-side policy sets a floor for an application or the organisation.
- **Example threat.** A team whose dependency scores 3.1 changes its pipeline step from `trust-check?min_score=5` to `?min_score=0`. The gate passes. Their pipeline change is reviewed only by their own team, and the security team never sees it.
- **Mitigation.** Hold the thresholds server-side, per application or organisation, and let callers raise them but not lower them.
- **Example mitigation.** Add a `TrustPolicy {app_id, min_score, min_confidence}` node, editable through `@api_admin_required`. In `package_trust_check`, use `max(request_min, policy_min)` and return the effective thresholds in the response.
- **Refs.** E1, IA1.

#### SF8 — The graph cannot tell an incomplete SBOM from a complete one, so omitted components read as absent — **Low** 🔴
`[SF-BM-K]` `[SF-BM-2]` `[SF-SG-8]` `[OWASP A08:2025]` `[CWE-1059]`

- **Issue.** Ingest stores whatever components an SBOM lists. The CycloneDX `compositions` aggregate (`complete`, `incomplete`, `unknown`) and the absence of SPDX relationships are not recorded. Blast-radius and patch-plan queries treat an application whose SBOM omits OS packages or vendored code as not using them.
- **Example threat.** A team's SBOM generator skips statically linked C libraries. A critical `zlib` advisory arrives. Blast radius reports the team's service as unaffected, and the patch plan routes no work to them.
- **Mitigation.** Record each SBOM's declared completeness and show it in reports.
- **Example mitigation.** Persist `compositions[].aggregate` on the `SBOM` node (default `unknown`). In blast-radius output, list applications whose SBOM is not `complete` as "possibly affected".
- **Refs.** T4, D5.

#### SF9 — The trust gate and the low-score alert read only the averaged score, so one very weak dependency among healthy ones passed — **Medium** 🟢
`[SF-SG-Q]` `[OWASP A06:2025]` `[CWE-697]`

- **Issue.** `trust-check` and the propagation alert compared only `effective_score`, a mean over dependencies, with the threshold. After the decay fix (O1) a weak dependency's influence is diluted by its healthy siblings, so a package that depends on one abandoned, vulnerable library among many healthy ones passed. Since 2026-12-30 `trust-check` also fails when any path's `min_path_score` is below `min_path_score` (default 4.0; `?min_path_score=0` turns it off), and the alert fires on the weakest path as well.
- **Example threat.** An application with forty healthy dependencies and one that scores 1.0 averages above the 6.0 gate, and its pipeline ships the weak library.
- **Mitigation.** Gate on the weakest path as well as the mean.
- **Example mitigation.** `min_path_score` in the `trust-check` response and decision, with tests for a single weak dependency among healthy ones.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. The parameter is caller-chosen, like the others (SF7). Related T9, O1.

#### SF10 — The trust gate could pass an internal package on a stored score from a public-name lookup — **Medium** 🟢
`[SF-SG-K]` `[OWASP A08:2025]` `[CWE-807]`

- **Issue.** Before I15's fix, an internal package's name could be looked up in public services, so its stored score could describe a public package of the same name, possibly a squat of the internal name (the same dependency-confusion pattern as SF3). `trust-check` read that score like any other. Since 2026-12-30 (maintainer decision B1, option a) the response has `"internal": true`, any stored score is ignored, and the package fails unless `?allow_internal=true`; if the internal-package rules cannot be read, it fails whatever `allow_internal` says (`InternalGuard.ready()`).
- **Example threat.** An attacker publishes `ledger-core` on npm with a good Scorecard. The nightly job scores the internal `ledger-core` from that public package, and pipelines gating on `trust-check` pass a component nobody external ever assessed.
- **Mitigation.** Never score an internal package from public data; make the gate say so.
- **Example mitigation.** `sbom_graph_model.internal_guard.InternalGuard` shared by the API and the worker; tests for internal, external and unreadable-rules cases.
- **Refs.** `🟢 fixed in the working tree 2026-12-30, not yet committed`. Related I15, SF3.

**SF coverage.**

| Ref | Threat | Elements walked | Outcome |
|---|---|---|---|
| SF-WS-A | Credential Hoard | Operator workstation running `release.sh --push` and `deploy.sh` | SF2 |
| SF-WS-K | Agent with Developer Authority | AI coding agents used on this repository (`AGENTS.md`, `cursor.json`) | no exposure — agents run under developer review and AGENTS.md security gates; no agent holds release credentials in the design |
| SF-WS-Q | Malicious Extension | IDE extensions on developer machines | not in scope — workstation estate is managed outside this repository |
| SF-WS-J | Untrusted Workspace Execution | `.vscode/`, `.cursor/` and git hooks in the repository | no exposure — no editor tasks, dev container or committed hooks in the repository |
| SF-WS-10 | Hallucinated Dependency | `pyproject.toml` dependency names | no exposure — every declared package is a known PyPI project; SF1 covers versions |
| SF-WS-9 | Local Bypass of Controls | `release.sh` and `build-images.sh` on a workstation | SF2 |
| SF-WS-8 | Toolchain Drift | `uv` and Docker versions on build workstations | SF2 |
| SF-WS-7 | Pre-Commit Blind Spot | Pre-commit checks for the repository | no exposure — `.gitleaks.toml` defines the secret scan; O3 covers enforcement in CI |
| SF-WS-6 | Agent Context Leakage | Assistant context sent to model providers | not in scope — governed by AGENTS.md privacy-mode rule and the organisation's AI policy |
| SF-WS-5 | Agent-Authored Change | Agent-authored changes in this repository | no exposure — AGENTS.md requires threat modelling, SAST and review for agent output |
| SF-WS-4 | Remote Environment Exposure | Remote development environments | not in scope — none defined by the repository |
| SF-WS-3 | Cloned Secrets at Rest | Local clones holding `values.yaml` overrides | I2 |
| SF-WS-2 | Configuration Sprawl | `uv` and pip index configuration on workstations | SF3 |
| SF-VC-A | Protected Branch Bypass | Branch protection on `mimecast/sbom-graph` `main` | not in scope — GitHub organisation settings are outside the material reviewed; assumption A3 |
| SF-VC-K | Mutable Tags and Refs | Release tags on `mimecast/sbom-graph` | SF2 |
| SF-VC-Q | Platform Account Takeover | Maintainer accounts on GitHub | not in scope — organisation SSO and MFA policy outside the repository |
| SF-VC-J | Over-Privileged Apps and Tokens | Deploy keys and GitHub apps on the repository | not in scope — organisation settings outside the material reviewed |
| SF-VC-10 | Malicious Maintainer | Contributors to `mimecast/sbom-graph` | no exposure — internal repository with named maintainers |
| SF-VC-9 | Review Subversion | Pull request review of large generated changes | no exposure — AGENTS.md multi-agent review and SecurityAgent gate apply to every change |
| SF-VC-8 | Commit Identity Spoofing | Commit signatures | C2 |
| SF-VC-7 | Repojacking | `git+` URLs and repository references in manifests | no exposure — no dependency is fetched by repository name |
| SF-VC-6 | Secrets in History | Git history of the repository | no exposure — `.gitleaks.toml` present; no credential found in the tree; O3 covers CI enforcement |
| SF-VC-5 | Visibility Leak | Repository visibility | not in scope — organisation setting |
| SF-VC-4 | Hosting Platform Vulnerability | GitHub.com hosting | no exposure — SaaS, not self-hosted |
| SF-VC-3 | Audit Gap | GitHub audit log | not in scope — organisation setting |
| SF-VC-2 | Webhook Exposure | Sonatype IQ webhook into `/webhook` | T10 |
| SF-ID-A | Long-Lived Static Credential | API tokens held by downstream CI jobs for `trust-check` | S1 |
| SF-ID-K | Loose Federation Claims | Workload identity federation | no exposure — the system uses no OIDC federation for CI |
| SF-ID-Q | Secrets in Untrusted Runs | API tokens available to pull-request builds in consumer pipelines | IA1 |
| SF-ID-J | Over-Scoped Job Token | API tokens created at `/auth/tokens/create` | IA1 |
| SF-ID-10 | Signing Key Exposure | Image or artifact signing keys | C3 |
| SF-ID-9 | Publishing Credential Reach | Registry push credential used by `release.sh --push` | SF2 |
| SF-ID-8 | Credentials Left in the Workspace | `docker login` state on build workstations | SF2 |
| SF-ID-7 | Incomplete Rotation | Rotation of `JWT_SECRET_KEY`, FalkorDB password and Sonatype credentials | S2 |
| SF-ID-6 | Secret Store Compromise | Kubernetes Secrets in the release namespace | I2 |
| SF-ID-5 | Cross-Environment Reuse | FalkorDB credential across environments | no exposure — the chart generates a random password per install |
| SF-ID-4 | Secret Sprawl | FalkorDB password copied into API, worker, listener and init-job pods | S2 |
| SF-ID-3 | Machine Identity Sprawl | Personal API tokens per user | S1 |
| SF-ID-2 | Debug Access Leak | Debug logging of secrets | no exposure — exception detail at debug level only; no secrets logged |
| SF-BS-A | Build Platform Implant | Build host running `build-images.sh` | C2 |
| SF-BS-K | Build from Unofficial Source | Working tree used by `build-images.sh` | SF2 |
| SF-BS-Q | Release Archive Divergence | Released images versus repository source | SF2 |
| SF-BS-J | Malicious Build Plugin | `uv build` backends declared in `pyproject.toml` | no exposure — hatchling or setuptools only, no third-party plugins |
| SF-BS-10 | Compromised Toolchain | `python:3.14-slim` builder toolchain | C1 |
| SF-BS-9 | Remote Cache Poisoning | Remote build cache | no exposure — no shared remote cache |
| SF-BS-8 | Non-Hermetic Build | `uv pip install` during `docker build` | SF1 |
| SF-BS-7 | Non-Reproducible Output | Image build output | C2 |
| SF-BS-6 | Generated Code Trust | Generated code | no exposure — no code generators in the build |
| SF-BS-5 | Remote Execution Trust | Remote execution workers | no exposure — builds run locally |
| SF-BS-4 | Hardening Flags Disabled | Gunicorn and Flask settings in images | no exposure — no debug mode in images; `FLASK_DEBUG` not set |
| SF-BS-3 | Secrets Baked into Output | Image layers | no exposure — secrets arrive at run time from Kubernetes Secrets; `.dockerignore` excludes `.git` and env files |
| SF-BS-2 | Unrecorded Build Inputs | Build inputs recorded by `build-images.sh` | C2 |
| SF-DR-A | Install-Time Code Execution | Python wheels installed in the builder stage | no exposure — wheels run no install scripts; sdists would, and SF1 covers resolution |
| SF-DR-K | Dependency Confusion | `sbom-graph-model`, `sbom-graph-api` and sibling names on PyPI | SF3 |
| SF-DR-Q | Floating Version Ranges | `>=` ranges in every `pyproject.toml` | SF1 |
| SF-DR-J | Typosquatting and Lookalikes | Declared dependency names | no exposure — names checked against PyPI during the dependency review (§8.2) |
| SF-DR-10 | Ownership Transfer | Ownership of declared PyPI projects | SF1 |
| SF-DR-9 | Lockfile Tampering | Lockfiles | SF1 |
| SF-DR-8 | Maintainer Sabotage | Maintainers of declared dependencies | SF1 |
| SF-DR-7 | Automated Update Merge | Automated dependency update bots | no exposure — none configured |
| SF-DR-6 | Manifest Confusion | PyPI metadata versus installed wheels | no exposure — wheels install what their metadata declares |
| SF-DR-5 | Transitive Blind Spot | Transitive dependencies of the API image | C2 |
| SF-DR-4 | Resolver Differential | Resolver versus scanner trees | SF1 |
| SF-DR-3 | Vendored Copy Drift | Vendored code | no exposure — none in the repository |
| SF-DR-2 | Unpublished Dependency | Availability of PyPI packages at build time | no exposure — build fails closed if a package disappears |
| SF-SG-A | Weaponised Scanner | Scanners run against this repository | O3 |
| SF-SG-K | Fail-Open Gate | `/package/<purl>/trust-check`; `/package/<purl>/policy` for a purl absent from the graph; `trust-check` for an internal package | no exposure — no score returns `pass: false`; SF6; SF10 |
| SF-SG-Q | Gate Override | `min_score` and `min_confidence` on `trust-check`; averaged `effective_score` | SF7, SF9 |
| SF-SG-J | Suppression Abuse | Bad annotations and VEX that suppress findings | E2 |
| SF-SG-10 | Policy Tampering | Gate thresholds in consumer pipeline definitions | SF7 |
| SF-SG-9 | Scanned Is Not Shipped | SBOM ingested versus image deployed | T4 |
| SF-SG-8 | Scanner Evasion | Enrichment of components missing from an SBOM | SF8 |
| SF-SG-7 | Reviewer Prompt Injection | LLM reviewers in the gate | no exposure — no model in the decision path |
| SF-SG-6 | Hostile Input to the Scanner | SBOM parsers in `sbom-graph-model` | no exposure — JSON-only parsing, schema checks and a size cap (D1) |
| SF-SG-5 | Stale Advisory Data | OSV and OSS Index data freshness | D5 |
| SF-SG-4 | Coverage Gap | SAST, SCA and IaC scanning of this repository | O3 |
| SF-SG-3 | Findings Leakage | Graph contents visible to every user | I1 |
| SF-SG-2 | Alert Fatigue | Report volume | no exposure — reports are ranked by severity and blast radius |
| SF-PV-A | Forgeable Provenance | Image provenance | C2 |
| SF-PV-K | Verification Not Enforced | Admission of unsigned images | C3 |
| SF-PV-Q | Wrong Identity Accepted | Signer identity checks | C3 |
| SF-PV-J | Signing Key Compromise | Signing keys | C3 |
| SF-PV-10 | Build Level Read as Source Trust | Build level read as source trust | C2 |
| SF-PV-9 | Attestation Substitution | Attestation subject digests | C2 |
| SF-PV-8 | Unwatched Transparency Log | Transparency log monitoring | C3 |
| SF-PV-7 | Incomplete Provenance | Completeness of provenance | C2 |
| SF-PV-6 | Downgrade to Unsigned | Policy fallback to unsigned images | C3 |
| SF-PV-5 | Trust Root Distribution | Verifier trust roots | C3 |
| SF-PV-4 | Unverified Delivery Path | `deploy.sh` and manual `helm upgrade` | SF2 |
| SF-PV-3 | Attestation Store Tampering | Attestation store | C2 |
| SF-PV-2 | Claim Inflation | SLSA or signing claims in the README | no exposure — the project claims no SLSA level |
| SF-RG-A | Publisher Account Takeover | Maintainer accounts for declared PyPI dependencies | SF1 |
| SF-RG-K | Mutable Version or Tag | Image tags `1.0.1` and `v4.24.1` in the in-repo values | C1 |
| SF-RG-Q | Internal Release Overwrite | Internal image registry used by `release.sh --registry` | SF2 |
| SF-RG-J | Virtual Repository Shadowing | Virtual repositories | SF3 |
| SF-RG-10 | Registry Infrastructure Compromise | PyPI and Docker Hub infrastructure | C1 |
| SF-RG-9 | Stale Proxy and Mirror | Proxies and mirrors | no exposure — builds pull from PyPI and Docker Hub directly |
| SF-RG-8 | Name and Namespace Squatting | Names close to `sbom-graph-*` on PyPI | SF3 |
| SF-RG-7 | Cross-Ecosystem Mirroring | Cross-ecosystem mirroring | no exposure — Python and OCI only |
| SF-RG-6 | Trusted Domain Abuse | Registry-hosted payloads | no exposure — the system downloads no executable content at run time |
| SF-RG-5 | Popularity Signal Manipulation | Popularity signals in Scorecard and deps.dev data | T8 |
| SF-RG-4 | Private Artifact Exposure | Images pushed by `release.sh` | not in scope — registry visibility is operator-provided |
| SF-RG-3 | Retention Gap | Registry retention | not in scope — operator-provided |
| SF-RG-2 | Upstream Availability | PyPI and Docker Hub availability | no exposure — builds fail closed |
| SF-BM-A | Unverifiable SBOM | `POST /ingest/cyclonedx`, `/ingest/spdx`, `/ingest/sbom` | T4 |
| SF-BM-K | Incomplete Inventory | Components omitted from ingested SBOMs | SF8 |
| SF-BM-Q | Malicious VEX | `POST /ingest/vex` | T7 |
| SF-BM-J | SBOM Drift | SBOM version stored per application | T4 |
| SF-BM-10 | Identifier Ambiguity | Purl matching in persistence and enrichment | no exposure — purls are normalised at persistence (`persistence.py:732`) before matching |
| SF-BM-9 | Hostile SBOM Document | CycloneDX and SPDX JSON parsers | no exposure — schema-validated, size-capped (D1) |
| SF-BM-8 | Inventory as Reconnaissance | Reports and blast radius visible to every user | I1 |
| SF-BM-7 | SBOM Store Tampering | FalkorDB graph `acme-corp` | R3 |
| SF-BM-6 | Stale VEX | VEX `not_affected` statements | SF4 |
| SF-BM-5 | Conversion Loss | SPDX and CycloneDX models in `sbom-graph-model` | no exposure — each format is parsed natively into one model; no converter |
| SF-BM-4 | Flat Inventory | Dependency relationships | no exposure — relationships are the core of the graph |
| SF-BM-3 | Compliance Theatre | Use of ingested SBOMs | no exposure — the graph is the consumer and drives the gates |
| SF-BM-2 | Missing Supplier SBOM | Applications without an SBOM | SF8 |
| SF-IM-A | Untrusted Base Image | `python:3.14-slim`, `gcr.io/distroless/python3-debian13:nonroot` | C1 |
| SF-IM-K | Tag Instead of Digest | Dockerfile `FROM` lines | C1 |
| SF-IM-Q | Secrets in Layers | Image layers | no exposure — no secret enters the build; see SF-BS-3 |
| SF-IM-J | Fetch During Image Build | `uv pip install` in the builder | SF1 |
| SF-IM-10 | Builder Escape | Docker builder on the workstation | SF2 |
| SF-IM-9 | Fetch on Start | Container start-up | no exposure — images fetch nothing on start |
| SF-IM-8 | Malicious Public Image | `falkordb/falkordb-server` | no exposure — official publisher image, version-pinned; C1 covers the digest |
| SF-IM-7 | Root and Tools by Default | Final image stage | no exposure — distroless nonroot |
| SF-IM-6 | Stale Image | Image rebuild cadence | C2 |
| SF-IM-5 | Build Context Leakage | Build context | no exposure — `.dockerignore` excludes `.git`, IDE and CI folders |
| SF-IM-4 | Invisible Layer Contents | Wheels copied into `/app/dependencies` | C2 |
| SF-IM-3 | Multi-Architecture Inconsistency | Multi-arch images from `--multi-arch` | C2 |
| SF-IM-2 | Self-Declared Metadata | Image labels | no exposure — no downstream tool trusts labels |
| SF-RT-A | Container Escape | Container runtime on cluster nodes | not in scope — operator-provided |
| SF-RT-K | Privileged Container | Pod security contexts | no exposure — no privileged containers; capabilities dropped |
| SF-RT-Q | Host Mounts and Namespaces | Host mounts and namespaces | no exposure — none in the chart |
| SF-RT-J | Shared Kernel Across Trust Levels | Nodes shared with other workloads | not in scope — node pools are operator-provided |
| SF-RT-10 | Unconfined Syscalls | seccomp on every pod | C4 |
| SF-RT-9 | Credential Reach from Containers | Service-account tokens in pods | C6 |
| SF-RT-8 | Exposed Runtime API | Container daemon API | not in scope — operator-provided |
| SF-RT-7 | Undetected Runtime Drift | Runtime drift detection | not in scope — operator-provided |
| SF-RT-6 | Writable Root Filesystem | FalkorDB root filesystem | C5 |
| SF-RT-5 | No User Namespace | User namespaces | C5 |
| SF-RT-4 | Resource Exhaustion | `resources` limits | no exposure — limits on every container |
| SF-RT-3 | Unpacking Flaws | Image unpacking | not in scope — runtime is operator-provided |
| SF-RT-2 | Ephemeral Evidence | Pod logs | R2 |
| SF-OR-A | Exposed Control Plane | Kubernetes control plane | not in scope — operator-provided |
| SF-OR-K | Over-Broad RBAC | Roles created by the chart | no exposure — the chart creates no Role or binding |
| SF-OR-Q | Admission Webhook Compromise | Admission webhooks | not in scope — none installed by the chart |
| SF-OR-J | Admission Policy Absent | Admission policy for the release namespace | C3 |
| SF-OR-10 | Cluster Secrets Exposure | Chart Secrets in etcd | I2 |
| SF-OR-9 | Operator Privilege | Operators | no exposure — the chart installs none |
| SF-OR-8 | Hostile Chart or Manifest | `helm/charts/sbom-graph/` | no exposure — first-party chart with no third-party subcharts |
| SF-OR-7 | Flat Cluster Network | NetworkPolicy templates | C7 |
| SF-OR-6 | Namespace as Tenant Boundary | Release namespace as boundary | not in scope — namespace isolation is operator-provided |
| SF-OR-5 | Node to Cluster Escalation | Node credentials | not in scope — operator-provided |
| SF-OR-4 | Service Account Token Abuse | `automountServiceAccountToken` | C6 |
| SF-OR-3 | Audit Logging Gap | API audit logging | not in scope — operator-provided |
| SF-OR-2 | Version Lag | Cluster version | not in scope — operator-provided |
| SF-DL-A | GitOps Repository as Production | GitOps controller | no exposure — no GitOps controller; Helm is run directly |
| SF-DL-K | CD Controller Compromise | CD controller | no exposure — no CD controller is deployed |
| SF-DL-Q | Promotion Without Re-verification | Promotion between environments | C1 |
| SF-DL-J | Approval Bypass | Deployment approvals | SF2 |
| SF-DL-10 | Direct-to-Production Path | `deploy.sh` with cluster credentials | SF2 |
| SF-DL-9 | Release Channel Hijack | Release channel to other teams | no exposure — internal deployment only |
| SF-DL-8 | Environment Boundary Leak | Shared clusters between staging and production | not in scope — operator-provided |
| SF-DL-7 | Flag and Remote Config Tampering | `values.yaml` feature switches | O2 |
| SF-DL-6 | Values and Overlay Injection | `--values` and `--set` overlays to `helm upgrade` | no exposure — overlays come from the operator only; no tenant values |
| SF-DL-5 | Rollback to Vulnerable Version | `helm rollback` | SF5 |
| SF-DL-4 | Canary Blind Spot | Canary rollout | no exposure — single replica, no progressive delivery |
| SF-DL-3 | Deployment Record Gap | Helm release history | SF5 |
| SF-DL-2 | Orphaned Preview Environments | Preview environments | no exposure — no preview environments exist |
| SF-T10 | Transitive Trust | Trust chain from PyPI through `uv` to the image and Helm | SF1 |
| SF-T9 | Names That Move | Tags, versions and `>=` ranges | C1 |
| SF-T8 | The Pipeline Outranks Everyone | Workstation holding push and deploy rights | SF2 |
| SF-T7 | Running Strangers' Code Is the Job | Builder stage running `uv pip install` | SF1 |
| SF-T6 | The Guard Is Inside the Wall | sbom-graph as the guard for downstream pipelines | S2 |
| SF-T5 | Checked Is Not Run | SBOM checked versus image shipped | T4 |
| SF-T4 | Configuration Is Code | `values.yaml` and Dockerfiles | O3 |
| SF-T3 | Self-Propagation | Compromised trust scores propagating to consumers | T9 |
| SF-T2 | Shared Fate | PyPI, Docker Hub and the upstream APIs | T8 |
| SF-T1 | Evidence Lives Where the Attacker Works | Audit fields and logs in the attacked systems | R3 |

---

### 6i. API Threat Surface (AP)

**API inventory**

| API | Version / env | Audience | Auth | Data returned | Owner | Documented? |
|---|---|---|---|---|---|---|
| `/api/v1/*` | v1 · every install | engineers, CI pipelines | JWT bearer, JWT cookie or session | graph data, scores, policy status, contacts | sbom-graph-api | `api_docs.html` |
| `/ingest/*` | unversioned | engineers, CI pipelines | JWT bearer, JWT cookie or session | job and record IDs | sbom-graph-api | `api_docs.html` |
| `/auth/*` | unversioned | engineers | form login, session, JWT | tokens and token metadata | sbom-graph-api | `api_docs.html` |
| `/admin/*` | unversioned | admins | session with `is_admin` | policies | sbom-graph-api | `api_docs.html` |
| `/webhook` | Sonatype IQ format | Sonatype IQ | HMAC-SHA1 | status only | listener | listener README |
| `/health` | — | kubelet | none | static status | API, listener | README |
| Consumed: OSV, ClearlyDefined, Scorecard, OSS Index, deps.dev, endoflife.date, Sonatype IQ REST | external | enrichment, listener | none / API token / basic auth | advisories, licences, scores, SBOMs | upstream | SPECIFICATION.md |

#### AP1 — API, ingest and VEX routes are CSRF-exempt while accepting cookie authentication, leaving SameSite=Lax as the only defence — **Medium** 🔴
`[API8:2023]` `[OWASP A01:2025]` `[CWE-352]` `[STRIPED-T]`

- **Issue.** `app.py:169-174` exempts the whole `api_v1` blueprint and the four ingest routes from Flask-WTF CSRF. `JWT_TOKEN_LOCATION` defaults to `headers,cookies`, and `JWT_COOKIE_CSRF_PROTECT` is `False` (`app.py:96-99`), so a browser's JWT and session cookies authenticate these routes on their own. `SameSite=Lax` stops cross-site POSTs. It does not stop a POST from a page on a sibling subdomain, which counts as same-site. A multipart file upload to `/ingest/vex` is a simple request, so it needs no CORS preflight.
- **Example threat.** An attacker finds stored XSS in another internal tool at `wiki.corp.example`, which is same-site with `sbom-graph.corp.example`. The injected script submits a hidden multipart form to `https://sbom-graph.corp.example/ingest/vex`. The form carries an OpenVEX document marking a critical CVE `not_affected`. The browser of a logged-in security engineer attaches their cookies, and the VEX is recorded under their name.
- **Mitigation.** Turn on CSRF protection for cookie-authenticated requests, and keep the exemption only for bearer-token callers.
- **Example mitigation.** Set `JWT_COOKIE_CSRF_PROTECT = True` so Flask-JWT-Extended requires the `X-CSRF-TOKEN` double-submit header on cookie requests. Replace `csrf.exempt(api_v1.bp)` with a `before_request` that calls `csrf.protect()` unless the request carries an `Authorization: Bearer` header.
- **Refs.** T7; abuse case SAC-03.

#### AP2 — Authenticated API routes have no per-caller rate limit — **Low** 🔴
`[API4:2023]` `[OWASP A06:2025]` `[CWE-770]` `[STRIPED-D]`

- **Issue.** Only `/auth/login` is throttled (S4). The `/api/v1/*`, `/ingest/*` and report routes have no per-token or per-user limit. Each request runs a FalkorDB query on the single shared instance.
- **Example threat.** A misconfigured CI matrix calls `trust-check` for every dependency of 400 services on every commit, about 50 requests a second from one token. FalkorDB latency climbs, ingest workers time out, and every team's gate slows or fails.
- **Mitigation.** Add per-identity rate limits with a shared store.
- **Example mitigation.** Add Flask-Limiter with `storage_uri` pointing at a dedicated Redis ACL user. Key on `get_jwt_identity()` with a default of `600/minute`, and use a stricter `60/minute` on `/ingest/*` and report routes.
- **Refs.** S4, D4.

#### AP3 — Logout is a GET request, so any page can sign a user out — **Low** 🟢
`[API8:2023]` `[OWASP A01:2025]` `[CWE-352]`

- **Issue.** `/auth/logout` cleared the session and JWT cookies on `GET`. Any page could trigger it with an `<img>` tag, and SameSite=Lax sends cookies on top-level GET navigations. Since 2026-12-30, with the S7 fix, logout is `POST` only (`routes/auth.py` `logout`; `GET` returns 405) and is refused with 403 unless the request is same-origin (`Sec-Fetch-Site: same-origin` or a matching `Origin`). It needs no CSRF token, so a page left open past the token's time limit can still sign out, and it ends every login session named by any credential presented.
- **Example threat.** An attacker posts `<img src="https://sbom-graph.corp.example/auth/logout">` in a team chat that renders image previews. Every engineer who views the channel is signed out mid-triage. The attack is a nuisance, but repeated, it trains users to ignore sign-in prompts.
- **Mitigation.** Make logout a POST that only our own origin can send.
- **Example mitigation.** `@bp.route("/logout", methods=["POST"])` with the `_is_same_origin()` check, and the logout control rendered as a `<form method="post">`; `sbom-graph-api/tests/test_session_revocation.py` checks `GET /auth/logout` returns 405.
- **Refs.** `🟢 fixed in the working tree 2026-12-30 with S7, not yet committed`. Breaking change: logout is POST. AP1, S7.

**OWASP API coverage.**

| Risk | Threat | Elements walked | Outcome |
|---|---|---|---|
| API1:2023 | Broken Object Level Authorization | `DELETE /api/v1/policy/annotate/<id>`; `GET /ingest/jobs/<job_id>`; `/api/v1/package/<purl>` and `/api/v1/sbom/<record_id>` | E2; S5; I1 |
| API2:2023 | Broken Authentication | `/auth/tokens/create` and JWT validation; `/auth/login` throttle | S1; S4 |
| API3:2023 | Broken Object Property Level Authorization | Ingest and annotation request bodies; Contact emails returned by `/api/v1/patch-plan` | E6; I1 |
| API4:2023 | Unrestricted Resource Consumption | Upload size on `/ingest/*`; Report routes under `routes/reports/`; Authenticated `/api/v1/*` routes | D1; D4; AP2 |
| API5:2023 | Broken Function Level Authorization | `/admin/*` and internal-prefix overlay routes; `caller_is_admin()` (formerly reading the token claim); `AUTH_ENABLED` unset | no exposure — `@admin_required` and `@api_admin_required` checked server-side; E3; E5 |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | `POST /api/v1/policy/annotate` with `type: bad`; `POST /ingest/vex` | E1; T7 |
| API7:2023 | Server Side Request Forgery | Certifier URLs built from purls | I7 |
| API8:2023 | Security Misconfiguration | `api_v1.bp` and `/ingest/*` CSRF exemptions in `app.py:169-174`; `/auth/logout` (POST and same-origin since 2026-12-30); Traefik to API TLS; `GET /auth/tokens/debug`; Error responses | AP1; AP3; T1; I6; I8 |
| API9:2023 | Improper Inventory Management | `/api/v1`, `/ingest`, `/auth`, `/admin`, `/webhook` | no exposure — every route is documented in `api_docs.html`; one live version |
| API10:2023 | Unsafe Consumption of APIs | OSV, ClearlyDefined, Scorecard, OSS Index, deps.dev, endoflife.date responses; deps.dev GetPackage responses read by the freshness task (bounded body, validated fields, display only); Sonatype IQ REST responses fetched by the listener | T8; D20 (certifier bodies uncapped); no exposure — pinned CA (an empty CA path refused since 2026-12-30, T12), timeouts (added 2026-12-30, D6), the fetched SBOM is schema-checked by the ingest worker |

---

### 6k. Identity & Access (IA)

**Identity flows:** local login (PBKDF2-SHA256, 600k iterations) and LDAP simple bind through `/auth/login` → signed Flask session cookie (8 h) plus JWT access (1 h) and refresh (30 d) cookies → personal API tokens minted at `/auth/tokens/create` (up to 3650 days or no expiry, `is_admin` copied in) and stored Fernet-encrypted in `/data/tokens.db` → admin status from the local user DB or an LDAP group, read at login → service identities: one FalkorDB password and one `sbom-graph-client` certificate shared by API, workers, listener and init job; listener to Sonatype IQ by basic auth; Sonatype IQ to listener by HMAC secret; enrichment to OSS Index by user and token → recovery by admin reset and `/change-password-required` → no automated deprovisioning; API tokens do not consult LDAP after issue.

#### IA1 — API tokens carry the creating user's full rights, so a token issued only to read the gate can also ingest, upload VEX and delete annotations — **Medium** 🟢
`[IDN-09]` `[SF-ID-J]` `[SF-ID-Q]` `[OWASP A01:2025]` `[CWE-272]` `[STRIPED-E]`

- **Issue.** `/auth/tokens/create` (`routes/auth.py:521-575`) mints a JWT with the user's identity and `is_admin`, but no scope. Every `@auth_required` route accepts it. A token handed to a CI job for `trust-check` and `policy` reads can also call `POST /ingest/vex`, `POST /api/v1/policy/annotate` and `DELETE /api/v1/policy/annotate/<id>`. CI tokens usually sit in pipeline secrets that pull-request builds can reach. Now (2026-12-30, not yet committed): each API token carries scopes (`read`, `ingest`, `annotate`, `vex`, `admin`; default `read`), stored in the token store and read in the same lookup as the S1 revocation check. The JWT's `scopes` claim is never trusted. One endpoint-keyed map in `utils/token_scopes.py`, enforced by a central hook, refuses any non-safe request it does not cover, and a test fails if a new write route is unmapped. A user cannot grant a scope they do not hold, and `vex` and `admin` are re-checked at use. Tokens cannot read token values, mint tokens or reach the policy admin UI. Tokens created before the change keep only `read` and `ingest`.
- **Example threat.** A contributor opens a pull request that changes the test step to `curl -H "Authorization: Bearer $SBOM_GRAPH_TOKEN" -X DELETE .../policy/annotate/<id>`. The pipeline runs it with the shared gate token. The ban on their dependency disappears (E2), and the log shows only the service account's name.
- **Mitigation.** Add scopes to API tokens and check them per route.
- **Example mitigation.** Done: scoped tokens as described in the Issue, with `caller_is_admin` requiring the `admin` scope so an admin's narrow token cannot use admin rights (E2). Tests: `sbom-graph-api/tests/test_token_scopes.py`, `tests/test_scope_review_fixes.py`.
- **Refs.** `🟢 in the working tree on 2026-12-30, not yet committed`. S1, E2, T7; kill chain KC2; abuse case SAC-03. Breaking change for existing tokens.

#### IA2 — Neither local nor LDAP sign-in offers multi-factor authentication, including for admins — **Medium** 🔴
`[IDN-01]` `[IDN-02]` `[OWASP A07:2025]` `[CWE-308]` `[STRIPED-S]` `[NIS2 Art. 21(2)(j)]`

- **Issue.** `/auth/login` accepts a username and password and nothing else. Local accounts and LDAP accounts, admins included, sign in with one factor. A phished or reused password gives full access, and it lets the attacker mint a non-expiring API token (S1) that outlives a password reset.
- **Example threat.** A security engineer reuses their directory password on a breached third-party site. An attacker signs in to sbom-graph from the VPN, mints a no-expiry API token, and deletes the team's `bad` annotations over the following weeks. Resetting the password does not stop the token.
- **Mitigation.** Front the application with the organisation's SSO and MFA, or add WebAuthn for local and admin accounts.
- **Example mitigation.** Put Traefik `forwardAuth` to the corporate OIDC provider with MFA in front of `/auth/login` and `/admin/*`. Otherwise, add `webauthn` (py_webauthn) as a second step for accounts where `is_admin` is set.
- **Refs.** S1, S4; abuse case SAC-02.

**Identity coverage.**

| Ref | Check | Elements walked | Outcome |
|---|---|---|---|
| IDN-01 | Authentication strength | `/auth/login` for local and LDAP accounts | IA2 |
| IDN-02 | Phishing resistance | Admin sign-in | IA2 |
| IDN-03 | Account recovery | `/change-password-required` and admin password reset | no exposure — no self-service recovery channel to subvert |
| IDN-04 | Sessions | Flask session cookie and JWT refresh cookie | S1 |
| IDN-05 | OAuth / OIDC flows | OAuth and OIDC flows | no exposure — the system uses neither |
| IDN-06 | Token validation | JWT validation in Flask-JWT-Extended | no exposure — single issuer and audience; HS256 pinned in config |
| IDN-07 | Token storage and binding | Access and refresh tokens in cookies | S1 |
| IDN-08 | Federation trust | LDAP bind to the directory | T2 |
| IDN-09 | Authorisation model | Object-level authorisation on annotations; API token rights | E2; IA1 |
| IDN-10 | Workload and machine identity | FalkorDB service credentials; Listener credentials | S2; E4 |
| IDN-11 | Privileged and break-glass access | Admin flag frozen in tokens | E3 |
| IDN-12 | Lifecycle and detection | API tokens of users removed from LDAP | S1 |

---

### 6m. Cryptography & Post-Quantum (PQ)

**Applicable deadline:** EU coordinated PQC roadmap and UK NCSC timeline (discovery by 2028, high-priority migration by 2031, complete by 2035). The operator is UK/EU-based, and the system holds no data whose secrecy must outlast 2030. The binding near-term issue is certificate lifecycle (PQ1), not quantum risk.

**Crypto inventory**

| Use | Algorithm & size | Where / who controls it | Protects | Secrecy / trust lifetime | Quantum-vulnerable? | HNDL exposure | Migration target | Agility | Deadline |
|---|---|---|---|---|---|---|---|---|---|
| Client ↔ ingress TLS | ECDHE + AES-GCM, operator cert | Traefik / operator | sessions, uploads | session | Yes | No — internal data, short-lived | hybrid X25519MLKEM768 | Traefik config | 2031 |
| Traefik → API TLS | API's own cert from the chart CA, verified (T1) | chart | sessions, uploads | session | Yes | No | verified cert, then hybrid | chart values | 2031 |
| FalkorDB mTLS | Helm `genCA` RSA-2048, 365-day CA and leaf certs | chart `tls-secret.yaml` | graph and broker traffic | 1 year (expires) | Yes | No | cert-manager-issued ECDSA, then hybrid | chart template | 2031 |
| JWT signing | HS256, generated 32-byte key | API | sessions, API tokens | up to never-expiring | No | No | keep; HS512 optional | `JWT_ALGORITHM` env | — |
| Flask session | itsdangerous HMAC-SHA1 | API | session cookie | 8 h | No | No | keep | library | — |
| Stored API tokens | Fernet (AES-128-CBC + HMAC-SHA256), one key | API `token_storage.py` | tokens at rest | token lifetime, up to 10 years | No | No | MultiFernet rotation | code change | — |
| Local passwords | PBKDF2-SHA256, 600k | API | password hashes | account lifetime | No | No | keep or Argon2id | code | — |
| Webhook signature | HMAC-SHA1 | Sonatype IQ format | webhook authenticity | per request | No | No | vendor-fixed | none | — |
| Outbound TLS | public CAs, ECDHE | upstream APIs | enrichment, Sonatype traffic | session | Yes | No | provider-driven | none | 2031 |

#### PQ1 — FalkorDB certificates in the default (chart-generated) mode expire unless Helm runs inside the renewal window — **Medium** 🟡
`[PQC-06]` `[OWASP A02:2025]` `[CWE-298]` `[STRIPED-D]`

- **Issue.** Before 2026-12-29, `tls-secret.yaml` generated the CA, the server certificate and the `sbom-graph-client` certificate with `genCA "sbom-graph-ca" 365` and `genSignedCert ... 365`, and every upgrade reused the existing Secret without checking expiry. Nothing renewed them, so on day 366 every client's TLS handshake would fail at once. The chart now records the expiry in the Secret annotation `sbom-graph.io/tls-not-after`. Each install or upgrade regenerates the whole set once fewer than `falkordb.tls.selfSigned.renewBeforeDays` (default 30) remain, and a `checksum/falkordb-tls` pod annotation rolls all six Deployments. There is also a new opt-in, `falkordb.tls.certManager.enabled`. It issues the server and client certificates from cert-manager, which renews them without Helm. A `tls-reloader` sidecar applies renewals to FalkorDB with `CONFIG SET tls-cert-file …`, and clients reread the files on each new connection. The production profile (`values-production.yaml`, applied by `./deploy.sh --production`) turns cert-manager mode on, and `deploy.sh` refuses to run it without the cert-manager CRDs. The remaining gap is installs that do not use the profile. They still renew only when Helm runs, so one that is never upgraded for `validityDays − renewBeforeDays` days still expires.
- **Example threat.** A team installs sbom-graph with the default TLS settings and leaves it alone. A year later, at 02:00 on a Sunday, the certificates expire. The API, the workers and the listener all lose FalkorDB. CI pipelines calling `trust-check` get errors, so their gate steps fail, and every build in the organisation stops until someone runs `helm upgrade`.
- **Mitigation.** Renew before expiry without needing anyone to act, and alert on the expiry date where that is not possible.
- **Example mitigation.** Done: pre-expiry regeneration on install/upgrade, pod roll on rotation, configurable `validityDays`/`renewBeforeDays` with validation, the expiry date printed in NOTES.txt, the cert-manager mode, made the production default through `values-production.yaml` and `deploy.sh --production` (`falkordb-certificates.yaml`; chart-created CA with `rotationPolicy: Never` or an external CA `issuerRef`; leaf `duration: 2160h`, `renewBefore: 360h`; `tls-reloader` sidecar). Both are documented in `GETTING_STARTED.md` (Renewal, Option D). The `tls-reloader` was tested on 2026-12-29 against the pinned image (`falkordb/falkordb-server:v4.18.11`, Redis 8.6.3), with the kubelet's atomic symlink swap reproduced. A same-CA renewal took effect for new handshakes while open connections stayed up. A broken key/certificate pair was refused, and FalkorDB kept the previous certificate. The test also found that a renewal changing the CA deadlocked the first design, which reloaded over TLS. The sidecar now uses a pod-local Unix socket, and the retest passed. Still open: alert when `sbom-graph.io/tls-not-after` is fewer than 30 days away. That alert also catches a reloader that fails for good, and an external issuer's CA change still causes a short outage unless its `ca.crt` carries both CAs. The API's HTTPS certificate is renewed the same way, and gunicorn serves the renewal on the next new connection (tested with gunicorn 23.0.0 and 27.0.1).
- **Refs.** `🟡 renewal-on-upgrade, cert-manager mode and production profile in the working tree on 2026-12-29, not yet committed; reloader tested in Docker against the pinned image, not yet on a cluster; expiry alert not started (no tracking issue)`. T1, T3, RR2, S2.

#### PQ2 — Stored API tokens are encrypted under one Fernet key with no rotation path — **Low** 🔴
`[PQC-08]` `[PQC-05]` `[OWASP A04:2025]` `[CWE-320]` `[STRIPED-I]`

- **Issue.** `token_storage.py:83-91` builds one `Fernet` from a SHA-256 hash of a single configured key. API tokens live up to 365 days (`validation.py:42`). There is no `MultiFernet` and no re-encryption job, so rotating the key makes every stored token unreadable. In practice the key is therefore never rotated.
- **Example threat.** A backup of the API PVC and the `sbom-graph-api-secret` leak together through a misconfigured snapshot bucket. Because the key has never been rotated, every token issued since install can be decrypted and replayed. S1 means none of them can be revoked.
- **Mitigation.** Support key rotation.
- **Example mitigation.** Read `TOKEN_ENCRYPTION_KEYS` as a comma-separated list into `MultiFernet([Fernet(k) for k in keys])`. Add a `rotate-token-keys` management command that calls `MultiFernet.rotate()` on every row.
- **Refs.** S1, I2.

#### PQ3 — No owner or plan exists for crypto migration — **Info** 🔴
`[PQC-10]` `[OWASP A04:2025]` `[CWE-1240]`

- **Issue.** `SPECIFICATION.md` and `docs/` contain no cryptography section, and no document names an owner or dates for moving FalkorDB TLS off the chart's RSA CA, or for adopting hybrid TLS groups at ingress.
- **Example threat.** In 2031 the operator's crypto policy requires hybrid key exchange on internal links. Nobody knows which sbom-graph links use what, and the change is found during an audit, not planned.
- **Mitigation.** Record the inventory above as the plan, with an owner.
- **Example mitigation.** Add a "Cryptography" section to `SPECIFICATION.md` that copies this inventory, names the platform team as owner, and sets 2028 for cert-manager adoption and 2031 for hybrid groups.
- **Refs.** PQ1.

**PQC coverage.**

| Ref | Check | Elements walked | Outcome |
|---|---|---|---|
| PQC-01 | Inventory complete | Crypto inventory in `00-scope.md` | no exposure — every TLS, signing, hashing and encryption use is listed |
| PQC-02 | HNDL exposure | Graph traffic and stored SBOM data | no exposure — internal vulnerability data loses value well before 2030 |
| PQC-03 | Transport | Ingress TLS and FalkorDB TLS | no exposure — hybrid groups follow the OpenSSL in the images and the operator's ingress; data is short-lived |
| PQC-04 | Long-lived signatures and roots of trust | Long-lived signatures | no exposure — the system signs nothing that must be trusted past 2030; C3 covers image signing |
| PQC-05 | Crypto agility | `JWT_ALGORITHM`, Fernet and HMAC-SHA1 choices | no exposure — JWT algorithm is configurable; webhook algorithm is fixed by Sonatype |
| PQC-06 | Key and certificate lifecycle | Chart-generated FalkorDB CA and certificates in `tls-secret.yaml` | PQ1 |
| PQC-07 | Size and performance | Token and certificate sizes | no exposure — no constrained devices or size-limited fields |
| PQC-08 | Symmetric and hash strength | Fernet encryption of stored API tokens in `token_storage.py` | PQ2 |
| PQC-09 | Supplier readiness | Python `cryptography`, OpenSSL in images, Traefik | no exposure — each has a published PQ roadmap |
| PQC-10 | Migration plan and owner | Crypto migration plan | PQ3 |

---

## 7. Kill Chains

How the findings combine. The chains are transcribed from the register's `90-kill-chains.md`. Tactics are MITRE ATT&CK Enterprise.

### KC1 — Insider or former employee → ship a banned package past the policy gate — **High**

**Attacker and goal:** a current or former engineer with an sbom-graph account, starting from the corporate network or VPN, who wants a package the security team banned to pass the CI policy gate.
**Chain severity:** High. Each link is easy, and together they leave no trace and no way to stop a repeat. The chain is not Critical because it needs a valid account and the result is one bypassed control, not code execution.
**Cheapest break:** an owner-or-admin check on annotation delete (E2).
**Status:** all three links are mitigated in the working tree (2026-12-30, not yet committed). After release, the chain needs a current admin (E3 is also mitigated, so a demoted admin's token no longer counts), and it leaves a tombstone naming them.

| Step | Tactic | Finding | What the attacker does | Control that breaks it |
|---|---|---|---|---|
| 1 | Persistence | S1 | Mints an API token with a blank expiry while still employed; it keeps working after they leave because nothing checks the token store | blocklist loader and mandatory expiry |
| 2 | Defense Evasion | E2 | Reads the `annotation_id` from `/package/<purl>/policy` and deletes the security team's `bad` annotation; the gate now returns `pass` | owner-or-admin delete |
| 3 | Defense Evasion | R1 | The deletion leaves no record of who removed what | soft delete with `deleted_by` |

```mermaid
flowchart LR
  A["1 · Persistence · S1"] --> B["2 · Defense Evasion · E2"] --> C["3 · Defense Evasion · R1"]
```

### KC2 — Developer under release pressure → hide a known vulnerability estate-wide — **Medium**

**Attacker and goal:** an engineer whose pipeline holds a shared sbom-graph token, who wants a critical CVE to stop appearing in reports and gates.
**Chain severity:** Medium. Every link is Medium or Low, and reports, not the trust-check gate, carry the suppression.
**Cheapest break:** a role check on VEX upload (T7).
**Status:** broken at steps 1 and 2 in the working tree (2026-12-30, not yet committed). The pipeline's gate token now carries `read` only (IA1), and only an admin or a VEX author can upload VEX by any API route (T7). What remains is a VEX author abusing the role, which product scoping and SF4 address, and an `ingest_vex` job forged on the queue by a holder of the API or listener credential (T11).

| Step | Tactic | Finding | What the attacker does | Control that breaks it |
|---|---|---|---|---|
| 1 | Privilege Escalation | IA1 | Uses the pipeline's gate-reading token, which carries full user rights | scoped tokens ✅ (the gate token carries `read` only) |
| 2 | Defense Evasion | T7 | Uploads OpenVEX marking the CVE `not_affected` for the product | VEX-author role ✅; product scoping open |
| 3 | Persistence | SF4 | The statement never expires and is not re-checked after later SBOMs | VEX review date and re-assessment flag |

```mermaid
flowchart LR
  A["1 · Privilege Escalation · IA1"] --> B["2 · Defense Evasion · T7"] --> C["3 · Persistence · SF4"]
```

### KC3 — External attacker → rewrite the graph every pipeline trusts — **Medium**

**Attacker and goal:** an attacker who has found a code-execution flaw in the internet-facing release listener and wants to change trust scores and annotations everywhere.
**Chain severity:** Medium. It starts from a precondition this review found no evidence for. Once that holds, the shared credential gives full write with forgeable audit fields.
**Cheapest break:** a broker-only Redis ACL user for the listener (E4).
**Status:** broken at steps 2, 3 and 4 in the working tree (2026-12-30, not yet committed). The listener pod holds only `sbom-listener`'s password, which cannot run a graph command, read the graph key or change configuration (E4, S2). The ingest worker checks each raw message before Celery builds a request and drops anything that is not a plain ingest task: other task names, callbacks, error callbacks, chords, groups, ETAs and unknown sources. A refused message stores no result, runs no callback and touches no group state (T11). Ten forged messages sent through the listener's own client left the graph, the queues and existing job results unchanged, and the worker kept running, on FalkorDB v4.18.11 and v4.24.1. What remains is forged ingest *content*, producer-claimed `source` and task IDs (T11), and the shared client certificate (S2).

| Step | Tactic | Finding | What the attacker does | Control that breaks it |
|---|---|---|---|---|
| 1 | Initial Access | **precondition**: code execution in the listener pod | Exploits a flaw in webhook or SBOM fetch handling | input handling, distroless image |
| 2 | Credential Access | E4 | Reads `FALKORDB_PASSWORD` and the client cert from the pod | listener-specific credential ✅ (`sbom-listener`, queue-only) |
| 3 | Lateral Movement | S2 | Connects to FalkorDB as every other component does | per-component ACL users ✅; shared client certificate open |
| 4 | Impact | R3 | Rewrites scores, deletes bans and sets `created_by` to anyone | ingest-task allow-list ✅ (T11); append-only audit outside the graph open |

```mermaid
flowchart LR
  A["1 · Initial Access · precondition"] --> B["2 · Credential Access · E4"] --> C["3 · Lateral Movement · S2"] --> D["4 · Impact · R3"]
```

### KC4 — Supply-chain attacker → run malicious code in production pods — **Medium**

**Attacker and goal:** an attacker who controls a PyPI release in the dependency tree and wants code execution inside the API and worker pods.
**Chain severity:** Medium. Each link widens the window, and no control anywhere in the chain verifies anything.
**Cheapest break:** a committed lockfile with hashes (SF1).
**Status:** step 1 is broken once the lockfiles in the working tree (2026-12-30) are committed: builds install only the locked, hash-checked set (SF1). Step 2 is written but not yet in force: the CI release workflow exists, but it has not run and personal push rights remain (SF2). Step 3 is open: images are signed at release, but nothing verifies them at admission (C3).

| Step | Tactic | Finding | What the attacker does | Control that breaks it |
|---|---|---|---|---|
| 1 | Initial Access | SF1 | Publishes a malicious release that a `>=` range accepts | lockfile with hashes ✅ |
| 2 | Execution | SF2 | The next workstation `release.sh --push` resolves and ships it | CI-only release with provenance (written, not yet run) |
| 3 | Persistence | C3 | The cluster runs whatever the tag points at, unverified | signature-verifying admission (signing done; admission open) |

```mermaid
flowchart LR
  A["1 · Initial Access · SF1"] --> B["2 · Execution · SF2"] --> C["3 · Persistence · C3"]
```

### KC5 — Any engineer who can ingest → make other teams' risk look lower in every view and gate — **High**

**Attacker and goal:** an engineer with an account and the `ingest` scope (every user has it by default), on the corporate network, who wants another team's vulnerable release, a weak library or a critical CVE to stop showing up, or wants to fail a rival team's gate.
**Chain severity:** High. Every step uses an ordinary upload, three of the steps are High on their own, and the result changes what the default reports and the trust gate say for teams the attacker does not belong to. It is not Critical because it needs a valid account and leaves the uploaded SBOM records in the graph.
**Cheapest break:** per-application ingest authorisation (T4), which removes the precondition of every later step.
**Status:** open. Designed in `docs/design/ingest-authorisation.md` (review 3 "ready with changes" on 2026-12-30, revision 4 in progress), not implemented; its decisions need a named maintainer.

| Step | Tactic | Finding | What the attacker does | Control that breaks it |
|---|---|---|---|---|
| 1 | Initial Access | T4 | Uploads a schema-valid SBOM naming another team's project and libraries | application-owned project registry and signed ingest grant (designed) |
| 2 | Defense Evasion | T18 | Lists the victim's project at 99.0.0, so the real vulnerable release leaves the default views | flags only from owner-asserted releases, from phase 2 (designed) |
| 3 | Defense Evasion | T20 | Rates the CVE `low` on the shared Defect node for everyone | shared Defect severity from enrichment only (designed) |
| 4 | Impact | T19 | Adds edges out of a library it does not own to move that library's trust gate | `owner_edge` for global readers and propagation (designed) |

```mermaid
flowchart LR
  A["1 · Initial Access · T4"] --> B["2 · Defense Evasion · T18"] --> C["3 · Defense Evasion · T20"] --> D["4 · Impact · T19"]
```

**Choke points**

| Finding | Chains it breaks | Effort | Status |
|---|---|---|---|
| E2 | KC1 | S | 🟢 mitigated, uncommitted |
| S1 | KC1 | M | 🟢 mitigated, uncommitted |
| T7 | KC2 | S | 🟡 role live; product scoping open |
| IA1 | KC2 | M | 🟢 mitigated, uncommitted |
| E4 | KC3 | M | 🟢 mitigated, uncommitted |
| S2 | KC3 | M | 🟡 ACL users done; shared client certificate |
| SF1 | KC4 | S | 🟢 mitigated, uncommitted |
| SF2 | KC4 | M | 🟡 workflow written, not run |
| T4 | KC5 | L | 🔴 designed, not implemented |

**Standalone:** T28 and T29 (added 2026-12-31). Each is one upload that corrupts package identity on its own, with no further step to chain; both are fixed at ingest, and T29 would otherwise have been a fifth step of KC5 (an uploader's no-group component merged into another group's package). S1 and E2 sit in KC1 and are mitigated; T18, T19 and T20 (added 2026-12-30) sit in KC5 and are open.

---

## 8. Recovery & Resilience, Dependencies, Human-Centered Security

### 8.1 Recovery & Resilience (RR)

#### RR1 — Backups share the live FalkorDB PVC and off-cluster export is a manual runbook step — **Medium** 🔴
`[Recovery & Resilience]` `[ISO 27001 A.8.13]` `[NIST CSF RC.RP]`

- **Issue.** `docs/falkordb-backup-and-restore.md` describes RDB snapshots at `/data/dump.rdb` and an "on-PVC rolling backup set" in `/data/backups` on the same volume, with off-cluster export as a manual procedure. The shared FalkorDB credential (S2) can run `FLUSHALL` followed by a snapshot, overwriting `dump.rdb`; anything that can delete the PVC removes live data and backups together.
- **Example threat.** An attacker with the listener's credentials runs `FLUSHALL` and then `BGSAVE`. The empty graph overwrites `dump.rdb`, the trust gate returns "unknown" or passes everything depending on D5, and the only intact backups are whatever someone last copied off-cluster by hand.
- **Mitigation.** Copy snapshots off the cluster on a schedule to storage the FalkorDB credential cannot reach, and drill a restore.
- **Example mitigation.** A CronJob running `redis-cli --rdb /tmp/snap.rdb` with a backup-only ACL user, uploading to object storage with object lock (`--object-lock-mode COMPLIANCE --retain-until +30d`); a quarterly restore drill recorded in the runbook.
- **Refs.** S2; `docs/falkordb-backup-and-restore.md`.

#### RR2 — Every workload runs one replica with no PodDisruptionBudget — **Low** 🔴
`[Recovery & Resilience]` `[ISO 27001 A.8.14]` `[CWE-400]`

- **Issue.** `replicas: 1` for the API, listener, workers and beat, and no PDB templates exist. v1 I4. Since the S7 fix (2026-12-30) the API's login sessions, like its tokens, live in the SQLite store on its ReadWriteOnce PVC, and the LDAP circuit breaker is per process, so a second API replica first needs a shared store for sessions and tokens; a second replica on the same store would not see the first's revocations.
- **Example threat.** A routine node drain during a cluster upgrade evicts the API and listener together. Sonatype webhooks fail during the window, and CI pipelines calling `trust-check` fail or skip the gate.
- **Mitigation.** Run two API and listener replicas in production and add PDBs.
- **Example mitigation.** `PodDisruptionBudget` with `minAvailable: 1` for the API and listener, rendered when `replicas > 1`; note that the in-memory login throttle (S4) must move to Redis first, and that S7's sessions and the token store must move to a shared database.
- **Refs.** v1 I4.

### 8.2 Third-Party Dependencies

| Library | Version | CVEs (ID / CVSS) | Licence | Maintenance | Library-specific attack vectors | Verdict |
|---|---|---|---|---|---|---|
| FalkorDB server | v4.24.1 (Redis 8.10.2) since 2026-12-30; was v4.18.11 (Redis 8.6.3) | v4.18.11's Redis lacked the 8.6.6 fixes (CVE-2026-62356, an ACL key-permission bypass in `SORT`/`GEORADIUS`/`XREAD`, a TLS use-after-free, RDB-loading memory corruption); fixed by the upgrade. The image's OS packages still carry 186 OSV records, 67 of them from the Go standard library in `gosu`, with no scan gate (C2) | SSPLv1 | active | Redis command surface; module loading from a writable root filesystem (C5; read-only since 2026-12-30) | Accepted with constraint (O4) |
| falkordb (Python client) | 1.x | none known to this pass | MIT | active | passes Cypher strings; safe only with parameters (done) | Keep |
| Flask / Werkzeug | 3.x | none open | BSD-3 | very active | `ProxyFix` trust of `X-Forwarded-For` (S4) | Keep |
| Flask-JWT-Extended / PyJWT | 4.x / 2.x | none open | MIT | active | no revocation unless a blocklist loader is registered (S1) | Keep; loader added (S1) |
| Flask-WTF | 1.x | none open | BSD-3 | active | CSRF on forms | Keep |
| ldap3 | 2.9.1 (floor raised to 2.9.1 on 2026-12-30) | 1 historical, low; none open (OSV-Scanner, 2026-12-30) | LGPL-3 | no release since 2.9.1 (July 2021): stale, though it is still the newest version | plaintext binds when `use_ssl` off (T2) | Accepted (O4) |
| celery / kombu | 5.x | none open | BSD-3 | active | pickle if enabled — JSON-only here | Keep |
| httpx | 0.x | none open | BSD-3 | active | redirects not followed by default (`follow_redirects=False`); the CLI enables them on two calls and httpx drops `Authorization` across origins | Keep |
| cryptography | 44.x | 2 historical, patched | Apache-2.0 / BSD | very active | Fernet key handling | Keep |
| requests | 2.x | none open | Apache-2.0 | very active | used by listener with pinned CA | Keep |
| endoflife.date API | n/a | n/a | n/a | community, no SLA | advisory data only (T8) | Accepted |

CVE counts are carried from v1 and were not re-queried in this pass; the Sonatype IQ scan required by AGENTS.md is the authority. The full licence assessment from v1 is kept in Appendix H.

### 8.3 Human-Centered Security

The two human-factor findings are already raised: a blank expiry field produced a never-expiring token (S1), and the most consequential action in the system, deleting a security ban, had no more friction than a read (E2). Both are now mitigated. A blank expiry means 90 days, and deleting someone else's ban needs admin rights. The secure defaults that depend on operators opting in are E5 and C7.

**Privacy dark patterns and human-centered security coverage.**

| Prompt | Elements walked | Outcome |
|---|---|---|
| PRV·DP1 | login and token-creation pages | no exposure — no consent choices presented |
| PRV·DP2 | admin-created accounts | no exposure — no consent or marketing opt-in |
| PRV·DP3 | token revoke and delete pages | no exposure — one-step revoke and delete |
| PRV·DP4 | login and onboarding | no exposure — internal staff tool, nothing revealed after commitment |
| PRV·DP5 | decline paths | no exposure — no shaming copy |
| PRV·DP6 | report and visualisation pages | no exposure — no advertising or tracking |
| PRV·DP7 | login on report pages | no exposure — authentication protects internal data |
| PRV·DP8 | consent modals | no exposure — none exist |
| PRV·H1 | `AUTH_ENABLED`, `initData`, ingress TLS, NetworkPolicy defaults | E5, C7 |
| PRV·H2 | token expiry field | S1 |
| PRV·H3 | annotation delete and VEX upload | E2 |
| PRV·H4 | webhook and ingest error bodies | no exposure — static messages with reference ID |
| PRV·H5 | policy annotation form | no exposure — vulnerability state shown on the package page |
| PRV·H6 | `/change-password-required` | no exposure — admin-driven reset, no self-service channel |
| PRV·H7 | token creation, admin changes | no exposure — internal tool without email; R2 covers the record |
| PRV·H8 | `/auth/tokens` listing | no exposure — users see and revoke their own tokens; S1 covers effect |

---

## 9. Compliance Summary

| Framework | Applicability | Position | Key open items | Status |
|---|---|---|---|---|
| **GDPR / UK GDPR** | Applies: staff names, emails, Slack channels, usernames and IPs are personal data | Basis is legitimate interest for an internal security tool; not documented; no retention or erasure for contacts | P1, P2, I1, I5, T2 (P3 fixed 2026-12-31) | 🔴 |
| **NIS2** | Applies indirectly: an operator in scope uses this tool for supply-chain security under Art. 21(2)(d) | Gate integrity is the relevant control; annotation and VEX write paths undermine it | E2, E1, T7, T4, S1, SF1, SF2, SF7, T28, T29 | 🟡 |
| **CRA** | Not applicable as deployed: internal tool not placed on the market; MIT open-source release without monetisation is outside scope | Reassess if distributed commercially or as a supported product | — | ⚪ |
| **PSTI** | Not applicable: no consumer connectable product | — | — | ⚪ |
| **PCI-DSS** | Not applicable: no cardholder data processed | If used for in-scope applications, the SBOM inventory supports Req. 6.3.2 | — | ⚪ |
| **HIPAA** | Not applicable: no protected health information processed | — | — | ⚪ |
| **EU AI Act** | Not applicable: no AI system; trust scores are fixed arithmetic over published data | Reassess if an ML model is added to scoring or triage | — | ⚪ |
| **DORA** | Not applicable directly: the operator is not a financial entity. If a financial-sector customer relies on sbom-graph for ICT third-party risk, Art. 28 evidence would rest on gate integrity and audit | — | E2, R1, R2 | ⚪ |
| **RED (Delegated Reg. 2022/30)** | Not applicable: no radio equipment | — | — | ⚪ |
| **EU Data Act** | Not applicable: no connected product and no data from product use; internal tool | — | — | ⚪ |
| **IEC 62443** | Not applicable: no industrial automation or control system; 62443-4-1 secure development practices are a useful reference for SF1–SF2 if the tool is supplied to OT operators | — | — | ⚪ |
| **SOC 2 / ISO 27001** | Applies where the operator relies on sbom-graph as evidence for change and vulnerability management | Audit trail and CI gates are the gaps auditors will test | R1, R2, O3, C2, SF2, SF5, RR1 | 🔴 |

---

## 10. Design Flaw Summary — Fix Before Production Reliance on the Trust Gate

The gate that matters is "downstream CI pipelines trust `trust-check` to block builds". Until the launch gates close, the gate can be bypassed by any authenticated user.

**Launch gates**
1. **E2 / R1** — owner-or-admin soft delete for annotations, with `deleted_by`. *The single most important item: one request removed a security ban for every consumer (KC1).* Done in the working tree on 2026-12-30; commit and release.
2. **S1** — enforce revocation at JWT verification and cap API token lifetime. Done in the working tree on 2026-12-30; commit and release.
3. **E3** — resolve admin status at request time, not from the token. Done in the working tree on 2026-12-30; commit and release.
4. **T7** — role and product scoping for VEX uploads. The role is built (2026-12-30, not committed); product scoping is not.
5. **S2 / E4 / T11** — per-component Redis ACL users; listener limited to broker keys. Built (2026-12-30, not committed), with an ingest-task allow-list; per-component client certificates and message signing remain.
6. **IA1 / SF7** — scoped API tokens and a server-side floor for trust-gate thresholds, so a gate-reading credential cannot change the gate. Scoped tokens are built (2026-12-30, not committed); the threshold floor is not.
7. **E1** — a policy-author role for annotation writes.
8. **SF1 / SF2** — lockfile with hashes, and releases only from CI with provenance (KC4). Both are built (2026-12-30, not committed); the release workflow has not yet run.
9. **T4 / T18 / T19 / T20** — per-application ingest authorisation (KC5). *A design flaw no single fix closes: version flags, dependency edges and Defect severity are global, and any uploader writes them.* Designed in `docs/design/ingest-authorisation.md` (review 3 "ready with changes", revision 4 in progress); not implemented, and its decisions need a named maintainer.
10. **I15** — no internal package identity leaves the cluster through any certifier. Done and verified (2026-12-31, not committed).
11. **T28 / T29 / T30** — identity text normalised at every write and lookup, and a missing group or purl never a wildcard. Done for new data (2026-12-31, not committed). *Before relying on reports or the gate after the upgrade, run `merge_duplicate_versions` (dry run first, `--keyed-entities` for the other keyed nodes) on every graph; then run `report_mismerges` and re-ingest the SBOM records it lists. T29's and T30's residuals were accepted by Brett Crawley on 2026-12-31.*

**Fast, cheap hardening that shouldn't wait:** T1 and S6 commit the API certificate and verifying `ServersTransport`; E5 default `AUTH_ENABLED` to true; I6 remove `/auth/tokens/debug`; O2 and D14 commit the `initData` default and reset guard; S8 commit the FalkorDB TLS host-name check; C4 set `seccompProfile: RuntimeDefault`; C6 disable SA token auto-mount; T10 de-duplicate webhook IDs; O1 commit the decay and `max_depth` fixes; PQ1 commit the renewal-on-upgrade change, the cert-manager mode and the production profile, then add an expiry alert; SF3 reserve the internal package names on PyPI; SF6 return `unknown` for purls not in the graph; AP1 turn on JWT cookie CSRF protection.

---

## 11. Risk Register

| ID | Threat | Category | Ref | Severity | Likelihood | Compliance | Mitigation (summary) | Status |
|----|--------|----------|-----|----------|-----------|------------|----------------------|--------|
| **S1** | Revoked or deleted API tokens stayed valid; no-expiry tokens | STRIPED-S | OWASP A07:2025, CWE-613 | **High** | Medium | GDPR Art. 32 | blocklist loader with `jti`; cap lifetime | 🟢 Mitigated, uncommitted |
| **S2** | One shared FalkorDB password and client cert | STRIPED-S | OWASP A07:2025, CWE-653 | **Medium** | Medium | — | Redis ACL user per component (done for the tls-reloader sidecar only) | 🟡 per-component ACL users; shared client cert (no tracking issue) |
| **S3** | Webhook HMAC-SHA1 over static secret | STRIPED-S | OWASP A07:2025, CWE-345 | **Low** | Low | — | verified, fails closed; rotate secret | 🟢 Mitigated |
| **S4** | Per-IP, per-worker login throttle keyed on XFF | STRIPED-S | OWASP A07:2025, CWE-307 | **Medium** | Medium | — | Redis counter per user and IP; `TRUSTED_PROXY_HOPS` by topology | 🟡 per-IP throttle live (no tracking issue) |
| **S5** | Cross-user ingest job status reads | STRIPED-S | OWASP A01:2025, CWE-639 | **Low** | Low | — | record submitter; owner-or-admin read | 🔴 Open |
| **S6** | API pod held FalkorDB's server private key | STRIPED-S | OWASP A04:2025, CWE-321 | **Low** | Low | — | API serves its own certificate; only FalkorDB mounts `tls.key` | 🟢 Mitigated, uncommitted |
| **S7** | Sessions and refresh tokens survive logout and account disable | STRIPED-S | OWASP A07:2025, CWE-613 | **Medium** | Medium | — | server-side login sessions checked per request; revoked with the account change; LDAP entry re-read and bound to its immutable ID | 🟢 Mitigated, uncommitted |
| **S8** | FalkorDB TLS host name not verified | STRIPED-S | OWASP A04:2025, CWE-297 | **Medium** | Low | — | one shared rule: DNS host verified, IPv4 literal needs mTLS | 🟢 Mitigated, uncommitted |
| **T1** | Ingress-to-API TLS not verified | STRIPED-T | OWASP A04:2025, CWE-295 | **Medium** | Low | — | API's own certificate; `insecureSkipVerify: false`, API Service `serverName`, chart CA `rootCAs` | 🟢 Mitigated, uncommitted |
| **T2** | LDAP plaintext by default | STRIPED-T | OWASP A04:2025, CWE-319 | **Medium*** | Medium | GDPR Art. 32 | LDAPS default (refusal already live) | 🟡 refusal live; defaults plaintext (no tracking issue) |
| **T3** | FalkorDB hop TLS and mTLS | STRIPED-T | OWASP A04:2025, CWE-319 | **Low** | Low | — | TLS, client certs, plaintext port off | 🟢 Mitigated |
| **T4** | False SBOM data from any authenticated user | STRIPED-T | OWASP A08:2025, CWE-345 | **Medium** | Medium | NIS2 Art. 21(2)(d) | per-application ingest authorisation; signature check | 🟡 auth and schema live (no tracking issue) |
| **T5** | Unverified source repository claims | STRIPED-T | OWASP A08:2025, CWE-345 | **Medium** | Medium | — | mark unverified; cross-check deps.dev | 🟡 validation live (no tracking issue) |
| **T6** | Format auto-detection confusion | STRIPED-T | OWASP A06:2025, CWE-436 | **Low** | Low | — | envelope schema; one processor per document | 🟢 Mitigated |
| **T7** | VEX not_affected from any user | STRIPED-T | OWASP A01:2025, CWE-862 | **Medium** | Medium | NIS2 Art. 21(2)(d) | VEX-author role; product scoping; review for wide statements | 🟡 VEX-author role live; product scoping open (no tracking issue) |
| **T8** | Upstream API data poisoning | STRIPED-T | OWASP A08:2025, CWE-345 | **Medium** | Low | — | cross-source checks; change alerts | 🟡 transport and field checks live (no tracking issue) |
| **T9** | Injected edges skew propagation | STRIPED-T | OWASP A08:2025, CWE-345 | **Medium** | Medium | — | gate on `min_path_score`; provenance weighting | 🟡 alpha blending live (no tracking issue) |
| **T10** | Webhook replay | STRIPED-T | OWASP A08:2025, CWE-294 | **Low** | Low | — | de-duplicate message IDs | 🔴 Open |
| **T11** | Direct enqueue bypasses API checks | STRIPED-T | OWASP A01:2025, CWE-306 | **Medium** | Low | — | ACL users; worker-side validation | 🟡 producers restricted, ingest-task allow-list (no tracking issue) |
| **T12** | Empty SONATYPE_CACERTS disabled TLS verification | STRIPED-T | OWASP A02:2025, CWE-295 | **Low** | Low | — | refuse an empty CA path | 🟢 Mitigated, uncommitted |
| **T13** | Webhook body shape unchecked; bare 500 | STRIPED-T | OWASP A04:2025, CWE-20 | **Info** | Low | — | schema-check the body; catch-all handler | 🔴 Open |
| **T14** | Ingress-to-listener hop is plain HTTP | STRIPED-T | OWASP A02:2025, CWE-319 | **Info** | Low | — | TLS to the listener, or a NetworkPolicy | 🔴 Open |
| **T15** | CLI renders SBOM text as Rich markup | STRIPED-T | OWASP A03:2025, CWE-150 | **Low** | Low | — | escape API strings; use `Text` | 🔴 Open |
| **T16** | SBOM and VEX inner fields not type-checked | STRIPED-T | OWASP A04:2025, CWE-20 | **Low** | Low | — | per-component and per-statement schema checks | 🔴 Open |
| **T17** | Source-repo URL scheme not allow-listed | STRIPED-T | OWASP A03:2025, CWE-20 | **Low** | Low | — | allow only http(s) at storage | 🔴 Open |
| **T18** | Forged higher release hides another team's latest | STRIPED-T | OWASP A01:2025, CWE-639 | **High** | Medium | NIS2 Art. 21(2)(d) | registry of owned keys; flags from owner-asserted releases (ingest-authorisation design) | 🔴 Open (designed) |
| **T19** | Edges out of unowned libraries move their trust gate | STRIPED-T | OWASP A08:2025, CWE-345 | **High** | Medium | NIS2 Art. 21(2)(d) | per-record edges; `owner_edge` for global readers and propagation | 🔴 Open (designed) |
| **T20** | SBOM severity overwrites the shared Defect | STRIPED-T | OWASP A08:2025, CWE-345 | **High** | Medium | — | shared Defect from enrichment only; SBOM ratings in own context | 🔴 Open (designed) |
| **T21** | VEX replay; statements ordered by ingest time | STRIPED-T | OWASP A08:2025, CWE-294 | **Medium** | Low | — | `VexRecord` refused on replay; order by signed `issued_at` | 🔴 Open (designed) |
| **T22** | Graph-write principals forge records and results | STRIPED-T | OWASP A08:2025, CWE-345 | **Medium** | Low | SOC 2 CC7.2 | ledger outside the graph and reconciliation; split result keys | 🔴 Open (detection designed) |
| **T23** | Expired policy annotations still blocked | STRIPED-T | OWASP A04:2025, CWE-672 | **Medium** | Medium | — | expiry applied in every reader; validated at write | 🟢 Mitigated, uncommitted |
| **T24** | Re-ingest reset licence risk | STRIPED-T | OWASP A04:2025, CWE-840 | **Medium** | High | — | weaker value never overwrites a classification | 🟢 Mitigated, uncommitted |
| **T25** | Internal label and overlay ignored at ingest | STRIPED-T | OWASP A04:2025, CWE-693 | **Medium** | Medium | — | configured label; overlay applied in workers; fail closed | 🟢 Mitigated, uncommitted |
| **T26** | Duplicate Version nodes for one package | STRIPED-T | OWASP A04:2025, CWE-694 | **Low** | Medium | — | identity-only MERGE; manual merge for existing data | 🟡 new data fixed; manual merge pending (no tracking issue) |
| **T27** | CDN script and `innerHTML` on risk page | STRIPED-T | OWASP A03:2025, CWE-829, CWE-79 | **Low** | Low | — | serve vis-network locally; `textContent` | 🟢 Mitigated, uncommitted |
| **T28** | Blank or padded identity text duplicated Version nodes and dropped edges | STRIPED-T | OWASP A04:2025, CWE-1289, CWE-694 | **High** | Medium | — | `normalise_identity` at every write and lookup; repair script for stored data | 🟡 new data fixed; manual repair pending (no tracking issue) |
| **T29** | Missing group or purl merged into another group's package | STRIPED-T | OWASP A04:2025, CWE-706 | **High** | Medium | — | missing field matches only missing; exact links; no cross-group repair; read-only `report_mismerges` lists suspects and records to re-ingest | ⚪ Accepted (residual), Brett Crawley 2026-12-31 |
| **T30** | Padded or blank keys on other keyed nodes | STRIPED-T | OWASP A04:2025, CWE-694 | **Medium** | Medium | — | `_key_text` on every key; `--keyed-entities` repair | ⚪ Accepted (residual), Brett Crawley 2026-12-31 |
| **T31** | SBOM record linked to other groups' versions by purl | STRIPED-T | OWASP A04:2025, CWE-706 | **Medium** | Medium | — | link on the whole identity | 🟢 Mitigated, uncommitted |
| **T32** | API queried with raw value after validating | STRIPED-T | OWASP A03:2025, CWE-180 | **Low** | Medium | — | normalise at the API boundary; use the validated value | 🟢 Mitigated, uncommitted |
| **T33** | `validate_url` accepted inner whitespace | STRIPED-T | OWASP A03:2025, CWE-20 | **Low** | Low | — | normalise, then refuse whitespace | 🟢 Mitigated, uncommitted |
| **T34** | Version-less components lost links; scan IDs not recorded | STRIPED-T | OWASP A04:2025, CWE-754 | **Low** | Medium | — | one missing-field rule in every step | 🟢 Mitigated, uncommitted |
| **T35** | Untrimmed deps.dev source-repository URLs | STRIPED-T | OWASP A04:2025, CWE-694 | **Low** | Low | — | normalise third-party keys | 🟢 Mitigated, uncommitted |
| **T36** | Arbitrary row from `find_version_by_purl` | STRIPED-T | OWASP A04:2025, CWE-706 | **Info** | Low | — | `ORDER BY id(v)` before `LIMIT 1` | 🟢 Mitigated, uncommitted |
| **R1** | Annotation delete unrecorded | STRIPED-R | OWASP A09:2025, CWE-778 | **Medium** | Medium | SOC 2 CC7.2 | soft-delete with `deleted_by`; audit log | 🟢 Mitigated, uncommitted |
| **R2** | No actor in audit logs; stdout only | STRIPED-R | OWASP A09:2025, CWE-778 | **Medium** | High | SOC 2 CC7.2 | structured audit events shipped off-cluster | 🔴 Open |
| **R3** | Audit fields rewritable in graph | STRIPED-R | OWASP A09:2025, CWE-653 | **Low** | Low | — | external audit as source of truth | 🔴 Open |
| **R4** | Login username can forge log lines (LDAP) | STRIPED-R | OWASP A09:2025, CWE-117 | **Low** | Low | — | validate username; escape CR/LF in logs | 🔴 Open |
| **R5** | Listener reference IDs missing from logs | STRIPED-R | OWASP A09:2025, CWE-778 | **Low** | Low | — | render context fields in the formatter | 🟢 Mitigated, uncommitted |
| **I1** | Whole graph readable by every user | STRIPED-I | OWASP A01:2025, CWE-200 | **Medium** | High | GDPR Art. 25 | LDAP group gate; team scoping | 🔴 Open |
| **I2** | Secrets as env vars and inline values | STRIPED-I | OWASP A02:2025, CWE-526 | **Medium** | Medium | — | file or CSI delivery everywhere; fail on inline | 🟡 API only (no tracking issue) |
| **I3** | Redis password in broker URL | STRIPED-I | OWASP A09:2025, CWE-522 | **Low** | Low | — | redaction filter; transport options | 🟡 redaction live (no tracking issue) |
| **I4** | Password on command lines | STRIPED-I | OWASP A02:2025, CWE-214 | **Low** | Low | — | config file; `REDISCLI_AUTH` | 🟢 Mitigated, uncommitted |
| **I5** | FalkorDB PVC unencrypted by chart | STRIPED-I | OWASP A04:2025, CWE-311 | **Low** | Low | GDPR Art. 32 | encrypted StorageClass | ⚪ Accepted |
| **I6** | Token debug route | STRIPED-I | OWASP A02:2025, CWE-200 | **Low** | Low | — | remove route | 🔴 Open |
| **I7** | SSRF via purl | STRIPED-I | OWASP A01:2025, CWE-918 | **Low** | Low | — | fixed hosts, type allowlist, host allowlist | 🟢 Mitigated |
| **I8** | Error detail disclosure | STRIPED-I | OWASP A02:2025, CWE-209 | **Low** | Low | — | static messages with reference | 🟢 Mitigated |
| **I9** | OSS Index credential leakage | STRIPED-I | OWASP A02:2025, CWE-522 | **Low** | Low | — | Secret, optional, read-only | 🟢 Mitigated |
| **I10** | CLI plaintext-HTTP warning bypassable | STRIPED-I | OWASP A02:2025, CWE-319 | **Low** | Low | — | exact host check; refuse non-loopback http | 🔴 Open |
| **I11** | CLI token on argv and in shell history | STRIPED-I | OWASP A07:2025, CWE-214 | **Low** | Low | — | token file or prompt; fix README | 🔴 Open |
| **I12** | TLS to FalkorDB and broker off by default in code | STRIPED-I | OWASP A02:2025, CWE-319 | **Low** | Low | — | warn or refuse non-loopback plaintext | 🔴 Open |
| **I13** | Token DB directory mode never applied | STRIPED-I | OWASP A05:2025, CWE-276 | **Info** | Low | — | chmod on every start | 🔴 Open |
| **I14** | Freshness task sends package names to deps.dev | STRIPED-I | OWASP A01:2025, CWE-359, API10:2023 | **Low** | Medium | — | internal guard in every spelling; names only; opt-in where deps.dev is enabled | ⚪ Accepted (residual), Brett Crawley 2026-12-30 |
| **I15** | Internal purls sent to enrichment services | STRIPED-I | OWASP A01:2025, CWE-359, API10:2023 | **Medium** | High | — | internal guard at dispatch and in each certifier | 🟢 Mitigated, uncommitted |
| **I16** | Malformed ENRICHMENT_SOURCES enabled every certifier | STRIPED-I | OWASP A02:2025, CWE-636 | **Low** | Low | — | refuse to start on a malformed list | 🟢 Mitigated, uncommitted |
| **P1** | Contacts with no basis, retention or erasure | STRIPED-P | LINDDUN-Nc, LINDDUN-U | **Low** | Medium | GDPR Art. 5(1)(e), Art. 17 | team mailboxes; delete route; notice | 🔴 Open |
| **P2** | Usernames and IPs kept indefinitely | STRIPED-P | LINDDUN-Nc | **Low** | Medium | GDPR Art. 5(1)(e) | log retention; token purge | 🔴 Open |
| **P3** | Contact emails in logs | STRIPED-P | LINDDUN-Dd, CWE-532 | **Low** | High | GDPR Art. 5(1)(c) | no email in log lines | 🟢 Mitigated, uncommitted |
| **E1** | Any user can place bad or hold annotations that block every consumer | STRIPED-E | OWASP A01:2025, CWE-862 | **Medium** | Medium | NIS2 Art. 21(2)(d) | policy-author role; consumer-scoped trusted teams | 🔴 Open |
| **E2** | Any user can delete security-team bans so the policy gate passes | STRIPED-E | OWASP A01:2025, CWE-639 | **High** | High | NIS2 Art. 21(2)(d) | owner-or-admin soft delete | 🟢 Mitigated, uncommitted |
| **E3** | Frozen `is_admin` claim (fixed) | STRIPED-E | OWASP A01:2025, CWE-269 | **Medium** | Medium | — | resolve admin at request time | 🟢 Mitigated, uncommitted |
| **E4** | Listener over-privileged on FalkorDB | STRIPED-E | OWASP A06:2025, CWE-250 | **Medium** | Low | — | broker-only ACL user | 🟢 Mitigated, uncommitted |
| **E5** | Auth off by default in app | STRIPED-E | OWASP A02:2025, CWE-1188 | **Medium** | Low | — | default true; loud opt-out | 🟡 chart default safe (no tracking issue) |
| **E6** | Mass assignment | STRIPED-E | OWASP A06:2025, CWE-915 | **Low** | Low | — | `additionalProperties: false`; explicit extraction | 🟢 Mitigated |
| **E7** | CLI path traversal via defect ID | STRIPED-E | OWASP A01:2025, CWE-22 | **Low** | Low | — | encode path segments; validate IDs | 🔴 Open |
| **D1** | Oversized SBOM upload | STRIPED-D | OWASP A06:2025, CWE-400 | **Medium** | Low | — | 50 MB cap; timeouts; limits | 🟢 Mitigated |
| **D2** | Enrichment fan-out | STRIPED-D | OWASP A06:2025, CWE-770 | **Medium** | Low | — | batching; 1000-purl cap; prefetch 1 | 🟢 Mitigated |
| **D3** | Upstream rate exhaustion | STRIPED-D | OWASP A06:2025, CWE-770 | **Medium** | Low | — | token buckets; interval | 🟢 Mitigated |
| **D4** | Report memory exhaustion | STRIPED-D | OWASP A06:2025, CWE-400 | **Medium** | Medium | — | server-side limit cap; streaming exports | 🟡 pagination merged (#14) |
| **D5** | Never-enriched looks clean | STRIPED-D | OWASP A06:2025, CWE-636 | **Medium** | Medium | — | gate fails closed on unenriched packages | 🔴 Open |
| **D6** | Listener Sonatype fetches had no timeout | STRIPED-D | OWASP A06:2025, CWE-400 | **Low** | Low | — | connect and read timeouts | 🟢 Mitigated, uncommitted |
| **D7** | Listener Sonatype response uncapped | STRIPED-D | OWASP A06:2025, CWE-400 | **Low** | Low | — | cap response size at 50 MB | 🔴 Open |
| **D8** | Listener has no ingest-queue backpressure | STRIPED-D | OWASP A06:2025, CWE-770 | **Low** | Low | — | queue-depth check; 503 Retry-After | 🔴 Open |
| **D9** | Non-transient ingest errors retried | STRIPED-D | OWASP A06:2025, CWE-755 | **Low** | Low | — | retry only transient errors | 🔴 Open |
| **D10** | VEX statements uncapped | STRIPED-D | OWASP A06:2025, CWE-770 | **Low** | Low | — | cap statements like SBOM entries | 🔴 Open |
| **D11** | No Celery task time limits | STRIPED-D | OWASP A06:2025, CWE-400 | **Low** | Low | — | soft and hard task time limits | 🔴 Open |
| **D12** | force=True bypasses dispatch guards | STRIPED-D | OWASP A06:2025, CWE-770 | **Low** | Low | — | keep backpressure when forcing | 🔴 Open |
| **D13** | CLI tracebacks and wrong exit code | STRIPED-D | OWASP A10:2025, CWE-755 | **Info** | Low | — | catch-all; distinct exit code | 🔴 Open |
| **D14** | Init-data job wiped the graph | STRIPED-D | OWASP A02:2025, CWE-1188 | **Medium** | Low | SOC 2 A1.2 | off by default; non-empty graph kept unless reset | 🟢 Mitigated, uncommitted |
| **D15** | No production indexes; no purl index | STRIPED-D | OWASP A06:2025, CWE-400 | **Low** | High | — | indexes at start-up, including `package_url` | 🟢 Mitigated, uncommitted |
| **D16** | Freshness report aggregates per request | STRIPED-D | OWASP A06:2025, CWE-400 | **Medium** | Medium | — | precomputed rows from the enrichment task (maintainer decision) | 🟢 Mitigated, uncommitted |
| **D17** | No query limits in Helm; silent row cap elsewhere | STRIPED-D | OWASP A06:2025, CWE-400 | **Medium** | Medium | — | chart limits; keyset paging; `ResultCapReached` | 🟢 Mitigated, uncommitted |
| **D18** | Back-pressure check fails under broker TLS | STRIPED-D | OWASP A06:2025, CWE-636 | **Low** | Medium | — | pass the broker TLS options; warn on failure | 🟢 Mitigated, uncommitted |
| **D19** | API and workers defaulted to different graphs | STRIPED-D | OWASP A02:2025, CWE-1188 | **Low** | Low | — | one default, `acme-corp` | 🟢 Mitigated, uncommitted |
| **D20** | Certifier bodies uncapped | STRIPED-D | OWASP A06:2025, CWE-409, API10:2023 | **Low** | Low | — | one bounded reader for every certifier | 🟢 Mitigated, uncommitted |
| **D21** | Non-string stored identity broke the upgrade repair | STRIPED-D | OWASP A04:2025, CWE-1287 | **Medium** | Medium | — | coerce, skip and count `invalid` | 🟢 Mitigated, uncommitted |
| **D22** | Non-string project name stopped the flag backfill | STRIPED-D | OWASP A04:2025, CWE-1287 | **Low** | Low | — | skip names the queries cannot match | 🟢 Mitigated, uncommitted |
| **O1** | Trust propagation drift from documented model | Cross-cutting | OWASP A06:2025, CWE-1068 | **Medium** | High | — | decay applied to inherited part; `max_depth` enforced per round; tests | 🟢 Mitigated in working tree, uncommitted |
| **O2** | Demo data by default | Cross-cutting | OWASP A02:2025, CWE-1188 | **Low** | High | — | `initData.enabled: false`; no reload over data | 🟢 Mitigated, uncommitted |
| **O3** | No CI security gates in repo | Supply Chain | OWASP A03:2025, SSDF PW.7 | **Medium** | Medium | SOC 2 CC8.1 | CI workflow; make its checks required on `main` | 🟡 Partial, uncommitted (no tracking issue) |
| **O4** | SSPLv1 and LGPL-3 obligations | Supply Chain | SPDX SSPL-1.0, SPDX LGPL-3.0-only | **Medium** | Low | — | documented constraint; release checklist | ⚪ Accepted |
| **O5** | Licence notices not shipped | Supply Chain | SPDX LGPL-3.0-only, SPDX MPL-2.0 | **Low** | Medium | — | THIRD-PARTY-LICENCES in images | 🔴 Open |
| **O6** | Unused or misplaced dependencies (listener, API) | Supply Chain | CWE-1104 | **Info** | Low | — | remove dependency | 🔴 Open |
| **O7** | Annotation expiry never enforced | Cross-cutting | OWASP A06:2025, CWE-613 | **Low** | Medium | — | filter expired annotations in `check_policy` | 🔴 Open |
| **O8** | Scorecard certifier never ran | Cross-cutting | OWASP A04:2025, CWE-1068 | **Low** | Low | — | pass deps.dev repo URL; run after source_repo | 🟢 Mitigated, uncommitted |
| **C1** | Images by mutable tag | Container | ATT&CK T1525, D04, CIS-Docker 4.1 | **Low** | Low | — | digest pinning | 🟡 Dockerfiles and released chart by digest (no tracking issue) |
| **C2** | No image SBOM, scan gate or provenance | Container | ATT&CK T1195.002, D10, SLSA L1 | **Medium** | Medium | SOC 2 CC8.1 | syft, grype, buildx provenance | 🟡 SBOM and provenance at release; no scan gate (no tracking issue) |
| **C3** | No signing or admission policy | Container | ATT&CK T1610, K04, PSS Restricted | **Medium** | Low | — | cosign plus Kyverno `verifyImages`; PSA label | 🟡 signed at release; no admission policy (no tracking issue) |
| **C4** | No seccomp profile | Container | ATT&CK T1611, K01, CIS-K8s 5.7.2 | **Low** | Low | — | `RuntimeDefault` | 🔴 Open |
| **C5** | Root init containers, writable rootfs | Container | ATT&CK T1611, K01, PSS Baseline | **Low** | Low | — | read-only rootfs done; default `fixDataPermissions` off | 🟡 Partial, uncommitted (no tracking issue) |
| **C6** | SA token auto-mounted | Container | ATT&CK T1528, K03, CIS-K8s 5.1.6 | **Low** | Low | — | `automountServiceAccountToken: false` | 🔴 Open |
| **C7** | FalkorDB ingress open; egress policy off | Container | ATT&CK T1046, K07, CIS-K8s 5.3.2 | **Medium** | Medium | — | default-deny; FalkorDB ingress policy | 🟡 egress policy opt-in (no tracking issue) |
| **C8** | Egress policy missed ingest workers | Container | ATT&CK T1046, K07, CIS-K8s 5.3.2 | **Low** | Low | — | policy for ingest workers (DNS, FalkorDB only) | 🟢 Mitigated, uncommitted |
| **C9** | Internet egress reached cloud metadata and non-public ranges | Container | ATT&CK T1552.005, K07, CWE-918 | **Medium** | Medium | — | exclude link-local, CGNAT, loopback and reserved ranges; CI check | 🟢 Mitigated, uncommitted (2026-12-30) |
| **SF1** | No lockfile; builds resolve floating ranges | Software Factory | SF-DR-Q, OWASP A03:2025, CWE-1357 | **Medium** | Medium | NIS2 Art. 21(2)(d) | `uv.lock` + `--require-hashes` | 🟢 Mitigated, uncommitted |
| **SF2** | Workstation builds and pushes releases | Software Factory | SF-WS-9, OWASP A08:2025, CWE-494 | **Medium** | Medium | SOC 2 CC8.1 | CI-only release with provenance | 🟡 release workflow written, not run (no tracking issue) |
| **SF3** | Internal package names open to dependency confusion | Software Factory | SF-DR-K, OWASP A03:2025, CWE-427 | **Medium** | Low | — | reserve names; `--no-index` for internal wheels | 🔴 Open |
| **SF4** | VEX not_affected never expires | Software Factory | SF-BM-6, OWASP A08:2025, CWE-672 | **Low** | Medium | — | review date; re-assess on new SBOM | 🔴 Open |
| **SF5** | No record of who deployed which digest | Software Factory | SF-DL-3, OWASP A09:2025, CWE-778 | **Low** | Medium | SOC 2 CC8.1 | record deployer and digest | 🔴 Open |
| **SF6** | Policy gate passes unknown purls | Software Factory | SF-SG-K, OWASP A10:2025, CWE-636 | **Low** | Medium | — | return `unknown` | 🔴 Open |
| **SF7** | Caller-chosen gate thresholds | Software Factory | SF-SG-Q, OWASP A06:2025, CWE-807 | **Medium** | Medium | NIS2 Art. 21(2)(d) | server-side threshold floor | 🔴 Open |
| **SF8** | Incomplete SBOMs read as complete | Software Factory | SF-BM-K, OWASP A08:2025, CWE-1059 | **Low** | Medium | — | record `compositions` aggregate | 🔴 Open |
| **SF9** | Gate read only the averaged score | Software Factory | SF-SG-Q, OWASP A06:2025, CWE-697 | **Medium** | Medium | NIS2 Art. 21(2)(d) | also gate on `min_path_score` | 🟢 Mitigated, uncommitted |
| **SF10** | Internal package passed on a public-name score | Software Factory | SF-SG-K, OWASP A08:2025, CWE-807 | **Medium** | Medium | — | `internal: true`; fail unless `allow_internal`; fail closed on unreadable rules | 🟢 Mitigated, uncommitted |
| **AP1** | Cookie-authenticated routes exempt from CSRF | API | API8:2023, OWASP A01:2025, CWE-352 | **Medium** | Low | — | JWT cookie CSRF on; exempt bearer only | 🔴 Open |
| **AP2** | No per-caller API rate limit | API | API4:2023, OWASP A06:2025, CWE-770 | **Low** | Medium | — | Flask-Limiter per identity | 🔴 Open |
| **AP3** | Logout by GET | API | API8:2023, OWASP A01:2025, CWE-352 | **Low** | Low | — | POST only, same-origin check | 🟢 Mitigated, uncommitted |
| **IA1** | API tokens carry full user rights | Identity | IDN-09, OWASP A01:2025, CWE-272 | **Medium** | High | — | token scopes, default `gate:read` | 🟢 Mitigated, uncommitted |
| **IA2** | No MFA, including for admins | Identity | IDN-01, OWASP A07:2025, CWE-308 | **Medium** | Medium | NIS2 Art. 21(2)(j) | SSO with MFA via `forwardAuth` | 🔴 Open |
| **PQ1** | Default-mode FalkorDB certificates renewed only when Helm runs | Crypto | PQC-06, OWASP A02:2025, CWE-298 | **Medium** | Medium | — | renewal on upgrade, cert-manager mode, cert-manager as production default, reloader tested (done); expiry alert | 🟡 Partial, uncommitted (no tracking issue) |
| **PQ2** | Single Fernet key, no rotation | Crypto | PQC-08, OWASP A04:2025, CWE-320 | **Low** | Low | GDPR Art. 32 | MultiFernet rotation | 🔴 Open |
| **PQ3** | No crypto migration owner | Crypto | PQC-10, OWASP A04:2025, CWE-1240 | **Info** | Low | — | record plan and owner | 🔴 Open |
| **RR1** | Backups on live PVC; manual export | Recovery & Resilience | ISO 27001 A.8.13, NIST CSF RC.RP | **Medium** | Low | SOC 2 A1.2 | scheduled off-cluster copy with object lock; drill | 🔴 Open |
| **RR2** | Single replica, no PDB | Recovery & Resilience | ISO 27001 A.8.14, CWE-400 | **Low** | Medium | — | 2 replicas, PDBs | 🔴 Open |

\* T2 is Medium when LDAP is enabled; LDAP is off by default.

**Roll-up:**

| Bucket | Open | Partial | Accepted | Mitigated | Total |
|---|---|---|---|---|---|
| S | 1 | 2 | 0 | 5 | 8 |
| T | 11 | 9 | 2 | 14 | 36 |
| R | 3 | 0 | 0 | 2 | 5 |
| I | 6 | 2 | 2 | 6 | 16 |
| P | 2 | 0 | 0 | 1 | 3 |
| E | 2 | 1 | 0 | 4 | 7 |
| D | 8 | 1 | 0 | 13 | 22 |
| O | 3 | 1 | 1 | 3 | 8 |
| C | 2 | 5 | 0 | 2 | 9 |
| SF | 6 | 1 | 0 | 3 | 10 |
| AP | 2 | 0 | 0 | 1 | 3 |
| IA | 1 | 0 | 0 | 1 | 2 |
| PQ | 2 | 1 | 0 | 0 | 3 |
| RR | 2 | 0 | 0 | 0 | 2 |
| **Total** | **51** | **23** | **5** | **55** | **134** |

There are no Critical findings. Seven are High. E2 and S1 formed KC1, which is broken in the working tree: E2 let any authenticated user delete the security team's ban on a package, and S1 meant the token used for that might never expire. T18, T19 and T20, added in v3.2 (2026-12-30) from lead verification on a real FalkorDB, form KC5 and are open: anyone who can ingest can make another team's fake higher release the latest one, add edges out of a library they do not own, and overwrite a CVE's shared severity. All three rest on T4, and the per-application ingest authorisation that closes them is designed (`docs/design/ingest-authorisation.md`, review 3 "ready with changes") but not implemented. T28 and T29, added in v3.3 (2026-12-31), are package-identity faults: blank or padded identity text, which a FalkorDB v4.24.1 index fault turned into duplicate nodes with lost edges, and components with no group merging into another group's package. Both are fixed for new data; stored data needs the repair, and T29's past mis-merges cannot be split; its residual, and T30's (opt-in keyed repair, blank keys counted not deleted), were accepted by Brett Crawley on 2026-12-31. Fifty-five findings are Medium. Besides S7 and the KC5 group they cluster on gate-integrity write paths (E1, T4, T7, T21, IA1, SF7), the shared FalkorDB identity (S2, E4, T11, T22), the release path from workstation to cluster (SF1, SF2, C2, C3), missing audit (R2), stored identity text (T30, D21), and the trust gate's reading of scores (SF9, SF10, both mitigated). Forty findings are mitigated, most of them in the working tree and not yet committed; v3.2 added twelve fixed on 2026-12-30 (S8, T23–T25, T27, I16, D14, D15, D17, D19, O2 and AP3), and v3.3 adds fifteen: I15, D16, D18 and D20 verified, and T31–T36, P3, D21, D22, SF9 and SF10 new. Sixty-five are Low and seven are Info. Five findings are accepted by a named maintainer, among them I14's residual (Brett Crawley, 2026-12-30) and T29's and T30's (Brett Crawley, 2026-12-31). The container baseline (distroless non-root images, read-only rootfs, dropped capabilities, resource limits) is strong.

---

## 12. Merge Reconciliation

No parent or programme threat model exists above this one. Until v3.1, each sub-project also kept a component threat model. On 2026-12-30 all five were checked claim by claim against the working tree and folded in here. Each `threat-model.md` in a sub-project is now a short pointer to this document; the old text is in git history.

| Component model (v1, retired 2026-12-30) | What it raised, and where it lives now | New findings from the reconciliation | Corrections made |
|---|---|---|---|
| `sbom-graph-api/threat-model.md` | S1, S4, S5, T2, T3, T4, T7, I6, I8, E1–E3, E5, E6, AP1, AP3, D4, PQ2, RR2, SF1, SF3, O3, C4–C6; its controls (password hashing, CSRF, open-redirect, header and parameter validation) are recorded as no-exposure rows in §6e | S7, R4, I13 | T2 is now partial: the start-up refusal of plaintext LDAP is live. PQ2: tokens live at most 365 days. Line citations in AP1, AP3, I6. Its claims that sessions regenerate on login, that JSON is CSRF-exempt automatically, that usernames are not logged, and that a PodDisruptionBudget exists were false |
| `sonatype-lifecycle-release-listener/threat-model.md` | S3, T3, T10, T11, E4, I2, I3, I8, R2, O6, SF1, C4, C5 | T12 🟢, T13, T14, R5 🟢, D6 🟢, D7, D8 | Its "no graph access" statement was false (E4). §6i's claim that Sonatype calls had timeouts was false until D6. Its "accepted" item 6 had no named maintainer and is not carried over as accepted |
| `sbom-graph-model/threat-model.md` | STR·T2 (parameterised Cypher, no exposure), T6, E6, D1, R2, I8, T3, T4 | T16, D9, D10, I12 | Its entry cap (#7) and multiple-rating handling (#12) are better than it said. Its consumer is the API and the ingest worker, not the listener |
| `sbom-graph-enrichment/threat-model.md` | T8, T9, O1, I2, I3, I7, I9, D2, D3, D5, C7, T4, T11 | O8 🟢, C8 🟢, D11, D12, T17 | D3: ClearlyDefined has no rate limiter. D5 now covers stale scores. Its cross-validation and topological-sort descriptions were out of date |
| `sbom-graph-cli/threat-model.md` (not in scope before v3.1) | I4, IA1, AP2, S4, D1, D4, SF1, O3 | T15, I10, I11, E7, D13 | SF6 and §6e said the CLI "fails closed"; the CLI has no gate command, so those statements were removed |

All findings in this model are net-new relative to v1 except those listed in §1 as surviving from it. The phase-design threat models under `*/docs/` (`PHASE_A` to `PHASE_F`, `docs/phase1-threat-model.md`) are design-time records of individual changes, not component models, and are kept as they are.

## 13. Assumptions & Limitations

- Reflects the repository at commit `102f90a` plus the working tree of 2026-12-31; status values are point-in-time, and no tracking issues exist yet for the open items.
- Docs-read vs code-read: findings were confirmed against code and chart except D5 and the server-side cap in D4, which are tagged "if present"; a code pass over `routes/reports/` and `trust-check` would confirm them. O3 is tagged "if present" because CI may live outside the repository.
- CVE counts in §8.2 are carried from v1 and were not re-queried; the Sonatype IQ scan is authoritative.
- Roots of trust assumed: the Kubernetes control plane, etcd encryption, the container registry, the node OS and the LDAP directory are operator-provided and trusted; Sonatype IQ is trusted to send authentic webhooks and SBOMs.
- Threat-model stance: an attacker may hold a valid user account, may compromise one pod in the namespace, and may reach the API Service from inside the cluster.
- The candidate register (`threat-model-candidates/`) was walked against the §3 architecture map and `threat-model-abuse-cases.md`, and validated with the threat-modeling 8.3.0 `check_candidates.py` (0 FAIL, 0 WARN). The deliverable was validated with `check_deliverable.py --candidates`.
- GitHub organisation and repository settings (branch protection, deploy keys, apps, audit log, member MFA) were not available. The SF-VC rows that depend on them are recorded as not in scope, and should be re-walked with an organisation owner.
- E1 in v2.0 was wrong: it claimed a `good` annotation passes the gate. `check_policy` was re-read for v3.0 and ignores `good`. The correction is recorded in §1.
- v3.2 (2026-12-30) was written while other work was still changing the tree. Statuses are as read at that time. I15, D16 and D20 are recorded as in progress and were not verified. D18 was read from the code and not run. The "purl-prefix integrity fix" named in the session's notes could not be matched to a change in the tree and is not recorded. T18–T22 rest on lead verification and on the ingest authorisation design's three reviews, which ran probes on FalkorDB v4.24.1 containers. None of the design's performance figures are measured.
- v3.3 (2026-12-31) records the identity-text work and verifies the fixes v3.2 left in progress. I15, D16, D18 and D20 were verified by reading the code and by their tests, which passed in the final gates of 2026-12-31 against a real FalkorDB v4.24.1. T28–T36, D21 and P3 rest on that work's tests and on an independent review (verdict "not ready", then "ready" on re-check). T29's residual (past mis-merges) and T30's (opt-in keyed repair, blank keys counted) were accepted by Brett Crawley on 2026-12-31. **The v3.3 additions have not been through a validation session**: the only session in Appendix G covered v2.0. They are the author's and the reviewer agent's analysis, not yet walked through with the team. The FalkorDB defects in T28 were observed on v4.24.1 only and were not reported upstream. actionlint was not run in the final gates (not installed).
- Not legal advice; the GDPR basis, the CRA position and the SSPL constraint in O4 should be confirmed with counsel.
- **Next iteration:** re-run after the launch gates in §10 close, or before any external-facing deployment, with access to the operator's cluster baseline (admission, etcd encryption, audit pipeline) and the CI system, if one exists outside this repository.

---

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
