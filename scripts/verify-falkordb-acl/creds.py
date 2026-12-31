"""Print `export FALKORDB_USERNAME=... FALKORDB_PASSWORD=...` for a component, from the rendered Secret."""

import json
import shlex
import sys
from pathlib import Path

out, comp = sys.argv[1:3]
sec = json.loads(Path(f"{out}/secret.json").read_text())
users = {
    "api": "sbom-api",
    "worker": "sbom-enrichment",
    "ingest": "sbom-ingest",
    "beat": "sbom-beat",
    "listener": "sbom-listener",
    "init": "sbom-init",
    "probe": "probe",
    "admin": "admin",
}
print(
    f"export FALKORDB_USERNAME={users[comp]} FALKORDB_PASSWORD={shlex.quote(sec[comp + '-password'])}"
)
