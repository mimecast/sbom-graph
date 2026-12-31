## Executive TL;DR

**Release verdict: Ship with conditions** — there are no Critical findings. Anyone with an account, including a leaver, could quietly lift a security ban so a dangerous package passed every gate. That is fixed and tested, not committed; do not rely on the gate until it is released. Still open: anyone who can upload an SBOM can make another team's data look safer or worse (KC5; designed, not built). New in v3.3: blank or padded names, and components with no group, could split or merge package records so reports missed affected applications (T28, T29, High). New uploads are fixed; existing graphs need the repair in CHANGELOG.md upgrade step 1.

**Fix before release (done 2026-12-30, not committed)**
1. Anyone could delete any annotation, including a security ban, with no record. Now only the creator or an admin can, leaving a tombstone and an audit line (E2, R1, KC1).
2. Tokens could have no expiry, revocation did not stop them, and a demoted admin kept admin rights. Now every request checks the token store, tokens expire within 365 days, and admin rights are checked per request (S1, E3).

**Also done, not committed:** S7, S8, T23, D14, D17, the KC2–KC4 breaks, and on 2026-12-31 I15, D16, D18, D20, T28–T36, D21, SF9 and SF10; see §1.

**Fix next:** ingest authorisation (T18–T20, KC5); the identity repair on every graph (T28, T30); gate thresholds (SF7); annotation roles (E1); VEX scoping (T7); first CI release (SF2); admission signature checks (C3); per-component certificates (S2); certificate renewal (PQ1).

**Risks needing sign-off:** T29's past mis-merges, which cannot be split — a named maintainer. FalkorDB SSPL and ldap3 LGPL — legal counsel (O4). Unencrypted FalkorDB volume — platform owner (I5).

**The worst plausible story:** a leaver with a non-expiring token deletes the ban on a library with a known remote-code-execution flaw, and every pipeline ships it with no record of who lifted the ban (KC1). After release, revocation ends that token and a non-admin delete returns 403. What remains: an LDAP leaver's token lasts until it expires or is revoked (E3).

**What's working:** signed webhooks; mutual TLS to FalkorDB; parameterised Cypher; strict schemas; no exception detail in responses; distroless, non-root containers; `trust-check` fails closed.

---
