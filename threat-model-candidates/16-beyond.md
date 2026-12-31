# 16 — Beyond the instruments

| Prompt | Element | Outcome | ID | Title | Category | Severity | Note |
|---|---|---|---|---|---|---|---|
| — | `propagate_effective_scores` decay and `max_depth` | finding | O1 | Trust propagation diverged from the documented model: decay had no effect and max depth was ignored | Cross-cutting | Medium | decay and depth both fixed in this change set |
| — | `initData.enabled: true` in `values.yaml:352` | finding | O2 | Demo Acme Corp data loads into every install by default | Cross-cutting | Low | |
| — | Repository CI | finding | O3 | No CI pipeline in the repository enforces the SAST/SCA gates AGENTS.md mandates | Cross-cutting | Medium | |
| — | `expires_at` on policy annotations in `check_policy` | finding | O7 | Annotation expiry is stored but never enforced by the policy gate | Cross-cutting | Low | |
| — | FalkorDB backups in `docs/falkordb-backup-and-restore.md` | finding | RR1 | Backups share the live FalkorDB PVC and off-cluster export is a manual runbook step | Recovery | Medium | |
| — | Replica counts and PodDisruptionBudgets | finding | RR2 | Every workload runs one replica with no PodDisruptionBudget | Recovery | Low | |
| — | `enrich_package` certifier construction | finding | O8 | The Scorecard certifier never ran inside enrich_package, so trust scores used only deps.dev's copy of Scorecard data | Cross-cutting | Low | mitigated 2026-12-30; from the enrichment component model |
