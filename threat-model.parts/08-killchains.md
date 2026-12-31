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
