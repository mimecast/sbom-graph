# SBOM Graph System — Use and Abuse Cases

**Version:** 1.0 · **Date:** 2026-12-29
**Prepared by:** **Brett Crawley, Principal Application Security Engineer** — author of this threat model; produced with AI assistance using the security-review skill set authored by **Brett Crawley, Principal Application Security Engineer**.
**Model:** claude-opus-5-5
**Skills:** threat-modeling 8.3.0

This file sets the adversary model the candidate register (`threat-model-candidates/`) is walked
against. The architecture map it refers to is §3 of `threat-model.md`. Counter-use cases are the
mitigations written up under each finding in `threat-model.md`.

## 1. Use cases

| ID | Actor | Use case | Boundary crossed |
|---|---|---|---|
| UC-01 | Sonatype IQ | Sends a signed release webhook; the listener fetches the SBOM and VEX and enqueues ingest | TB1b, TB4, TB3 |
| UC-02 | Engineer or CI job | Uploads a CycloneDX, SPDX or OpenVEX document with a JWT | TB1, TB1a, TB2 |
| UC-03 | Engineer | Signs in with a local or LDAP account and browses reports and visualisations | TB1, TB2, TB6 |
| UC-04 | Engineer | Creates, lists and revokes personal API tokens for CI use | TB2 |
| UC-05 | Downstream CI pipeline | Calls `/package/<purl>/trust-check` and `/package/<purl>/policy` to pass or fail a build | TB7 |
| UC-06 | Security engineer | Places bad, hold or good policy annotations on package versions | TB2 |
| UC-07 | Admin | Changes internal-prefix configuration and manages policies | TB2 |
| UC-08 | Enrichment worker | Queries OSV, ClearlyDefined, Scorecard, OSS Index, deps.dev and endoflife.date and writes results | TB5, TB3 |
| UC-09 | Operator | Builds images with `build-images.sh`/`release.sh` and deploys with `deploy.sh` and Helm | build host, cluster |
| UC-10 | Engineer | Registers team contacts for patch routing | TB2 |

## 2. Security abuse cases (SAC)

| ID | Against | Adversary | Abuse |
|---|---|---|---|
| SAC-01 | UC-05, UC-06 | Insider or former employee | Deletes a security team's bad annotation so blocked builds pass |
| SAC-02 | UC-04 | Former employee | Keeps using a revoked, non-expiring API token after leaving |
| SAC-03 | UC-02 | Developer under release pressure | Uploads a VEX or SBOM that hides vulnerabilities across the estate |
| SAC-04 | UC-01 | External attacker | Gains code execution in the listener and reuses its FalkorDB credential to rewrite or wipe the graph |
| SAC-05 | UC-09 | Supply-chain attacker | Publishes a malicious PyPI release that the next image build resolves and ships |
| SAC-06 | UC-03 | Network attacker | Captures LDAP passwords or session tokens on unverified or plaintext hops |
| SAC-07 | UC-08 | Compromised upstream API | Returns data that makes a risky package score well |
| SAC-08 | UC-05 | Attacker probing gates | Exploits gaps between "no data" and "clean" so unenriched packages look safe |
| SAC-09 | UC-07 | Demoted admin | Keeps admin rights through a token minted while still an admin |
| SAC-10 | UC-06 | Insider | Places bad or hold annotations on a common library to block every team's builds |

## 3. Privacy abuse cases (PAC)

| ID | Against | Adversary | Abuse |
|---|---|---|---|
| PAC-01 | UC-10 | Any authenticated user | Harvests staff emails and team channels from patch plans |
| PAC-02 | UC-03 | Log-store reader | Builds a profile of when and from where engineers work from login logs |
| PAC-03 | UC-10 | Former employee as data subject | Cannot get their contact record erased |
