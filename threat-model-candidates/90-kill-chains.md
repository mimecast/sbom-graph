# 90 — Kill chains

| Chain | Attacker → goal | Steps | Chain severity | Cheapest break |
|---|---|---|---|---|
| KC1 | Insider or ex-employee → ship a banned package past the policy gate | S1 → E2 → R1 | High | E2 |
| KC2 | Developer under release pressure → hide a known vulnerability estate-wide | IA1 → T7 → SF4 | Medium | T7 |
| KC3 | External attacker → rewrite the graph that every pipeline trusts | precondition: code execution in the listener → E4 → S2 → R3 | Medium | E4 |
| KC4 | Supply-chain attacker → run malicious code in production pods | SF1 → SF2 → C3 | Medium | SF1 |
| KC5 | Any engineer who can ingest → make other teams' risk look lower in every view and gate | T4 → T18 → T20 → T19 | High | T4 |

**Standalone:** T28 and T29 (added 2026-12-31). Each is one upload that corrupts identity on its own, with no further step to chain, and both are fixed at ingest; T29 would otherwise extend KC5. S1 and E2 sit in KC1; T18, T19 and T20, added 2026-12-30, sit in KC5.

**Status, 2026-12-30 (working tree, not yet committed):** KC1 broken (E2, S1, R1). KC2 broken at steps 1 and 2 (IA1, T7). KC3 broken at steps 2 to 4 (E4, S2, T11's pre-execution ingest-task allow-list, verified with a real worker). KC4 broken at step 1 once the lockfiles are committed (SF1); SF2 written, not yet run; C3 admission open. KC5 (added 2026-12-30) is open: per-application ingest authorisation is designed (`docs/design/ingest-authorisation.md`, review 3 "ready with changes") and not implemented.
