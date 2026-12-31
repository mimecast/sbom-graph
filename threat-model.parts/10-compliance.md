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

