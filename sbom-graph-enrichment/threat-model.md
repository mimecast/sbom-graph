# sbom-graph-enrichment — threat model (moved)

This component no longer keeps its own threat model. On 2026-12-30 its content
was checked claim by claim against the code and folded into the system threat
model, [`../threat-model.md`](../threat-model.md) (version 3.1). Section 12 of
that document lists what moved, what was new and what was corrected. The old
text is in git history.

Findings that concern the enrichment and ingest workers: T8, T9, T11, T17, I2, I3, I7, I9, I12, D2, D3, D5, D9, D11, D12, C7, C8, O1, O8.

To change the threat model, edit `../threat-model.parts/` and reassemble it, as
the root [`AGENTS.md`](../AGENTS.md) describes.
