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
