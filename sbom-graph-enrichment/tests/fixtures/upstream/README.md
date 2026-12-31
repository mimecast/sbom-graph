# Hand-made deps.dev GetPackage fixtures

These files are **written by hand**, not captured from the network. Each one
has the shape of a deps.dev v3 GetPackage response
(`GET /v3/systems/{system}/packages/{name}`) and lists versions from the
package's real release history as remembered when the fixture was written
(2026-12-30). Lists are abridged, and publish dates are approximate. The
tests use them to check the comparators and field computation of
`sbom_graph_enrichment.upstream` on realistic version strings
(`docs/design/dependency-freshness-upstream.md` §4.4, §7 items 2–4). No test
makes a network call.

`request.json` marks every version deprecated, as the npm `request` package is.
