# sbom-graph-model — threat model (moved)

This component no longer keeps its own threat model. On 2026-12-30 its content
was checked claim by claim against the code and folded into the system threat
model, [`../threat-model.md`](../threat-model.md) (version 3.1). Section 12 of
that document lists what moved, what was new and what was corrected. The old
text is in git history.

Findings that concern the model library: T4, T6, T16, R2, I8, I12, E6, D1, D9, D10, and the no-exposure Cypher-injection row STR·T2 in §6e.

To change the threat model, edit `../threat-model.parts/` and reassemble it, as
the root [`AGENTS.md`](../AGENTS.md) describes.
