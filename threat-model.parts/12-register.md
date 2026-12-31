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

