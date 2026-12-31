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

