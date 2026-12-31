"""Write the rendered wait-for-falkordb script and its env (the component's ACL user) for one Deployment/Job.

Usage: extract_wait.py <rendered.yaml> <workload-name> <out-prefix>
"""

import json
import sys
from pathlib import Path

import yaml

docs = [d for d in yaml.safe_load_all(Path(sys.argv[1]).read_text()) if d]
for d in docs:
    if d["kind"] in ("Deployment", "Job") and d["metadata"]["name"] == sys.argv[2]:
        init = d["spec"]["template"]["spec"]["initContainers"]
        wait = next(c for c in init if c["name"] == "wait-for-falkordb")
        Path(sys.argv[3] + ".sh").write_text(wait["args"][0])
        env = {
            e["name"]: e.get("value") or e["valueFrom"]["secretKeyRef"]["key"]
            for e in wait["env"]
        }
        Path(sys.argv[3] + ".json").write_text(json.dumps(env))
