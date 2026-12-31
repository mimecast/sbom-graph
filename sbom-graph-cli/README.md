# sbom-graph-cli

Command-line interface for the [sbom-graph](../README.md) API. Ingest SBOMs,
query vulnerabilities and dependencies, manage policy annotations, and export
reports.

## Installation

From the monorepo root:

```bash
cd sbom-graph-cli
uv sync
```

Or install in development mode:

```bash
uv pip install -e .
```

## Usage

```bash
sbom-graph [--api-url URL] [--token TOKEN] [--output table|json] <command> [args]
```

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `SBOM_GRAPH_API_URL` | Base URL of the sbom-graph API | `http://localhost:5000` |
| `SBOM_GRAPH_TOKEN` | API token for authentication | (none) |

### Commands

#### Ingest

```bash
sbom-graph ingest <file> [--wait/--no-wait] [--sync] [--poll-interval SECS] [--poll-timeout SECS]
```

Upload a CycloneDX or SPDX SBOM file. Auto-detects format. The server ingests
asynchronously by default (`202` + `job_id`); the CLI defaults to `--wait` and
polls the job status until it finishes, then prints the same summary
(projects, dependencies, defects, record_id) the legacy synchronous API
returned. Use `--no-wait` to submit and exit immediately with the job id, or
`--sync` to force the legacy inline `?sync=true` server path.

#### Query

```bash
sbom-graph query vulns <purl>
sbom-graph query deps <purl>
sbom-graph query dependants <purl>
sbom-graph query patch-plan <defect_id>
sbom-graph query cve-impact <defect_id>
```

- **vulns**: List vulnerabilities for a package (by PURL).
- **deps**: List dependencies (direct and transitive).
- **dependants**: List dependants (reverse dependencies).
- **patch-plan**: Show patch plan for a vulnerability (CVE/GHSA/OSV ID).
- **cve-impact**: Show a vulnerability's direct dependants and affected
  applications (latest release of each by default), with an example path per
  application (`/api/v1/vulnerability/{defect_id}/impact`).

`dependants`, `patch-plan` and `cve-impact` take `--version-scope latest|latest_minor|all`
and `--all-projects`. Without them the server defaults apply: only the latest
release of each internal project is listed. The table has a "Latest release"
column (`vulnerable in latest release` / `patched in latest release`), and the
JSON output carries `latest_status` and `latest_version` per row. `vulns` shows
the same column for the package's own project.

```bash
sbom-graph query dependants pkg:maven/com.acme/lib@1.2.0 --version-scope all --all-projects
```

#### Policy

```bash
sbom-graph policy annotate <purl> --type bad|good|hold --justification "reason"
```

Create a policy annotation (banned, approved, or deprecated) on a package.

#### Export

```bash
sbom-graph export <report_name> --format json|excel|csv [--output FILE]
```

Export a report. Examples: `vulnerabilities`, `snapshots`, `projects`,
`incident-response/CVE-2024-1234`.

## CI/CD Integration

- **Exit codes**: 0 = success, 2 = error (e.g. bad PURL, API error). Exit code
  1 is reserved for policy violations but is not yet raised by any command
  (`EXIT_POLICY_VIOLATIONS` in `utils.py` is currently unused).
- **`--output json`**: Machine-parseable output for pipelines.

Example:

```bash
export SBOM_GRAPH_API_URL=https://sbom.example.com
export SBOM_GRAPH_TOKEN=your-token
sbom-graph --output json query vulns pkg:maven/org/foo@1.0 | jq '.vulnerabilities | length'
```

## Development

```bash
uv sync
uv run pytest -v --tb=short
uv run ruff check src/ tests/
```
