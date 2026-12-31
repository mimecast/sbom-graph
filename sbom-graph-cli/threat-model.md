# sbom-graph-cli — threat model (moved)

This component no longer keeps its own threat model. On 2026-12-30 its content
was checked claim by claim against the code and folded into the system threat
model, [`../threat-model.md`](../threat-model.md) (version 3.1). Section 12 of
that document lists what moved, what was new and what was corrected. The old
text is in git history.

Findings that concern the CLI: T15, I10, I11, E7, D13, and the shared items IA1, AP2, SF1.

To change the threat model, edit `../threat-model.parts/` and reassemble it, as
the root [`AGENTS.md`](../AGENTS.md) describes.
