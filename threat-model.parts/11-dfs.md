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

