"""Extract the rendered FalkorDB container script, probe command and env from `helm template` output.

Usage: extract.py <rendered.yaml> <outdir>
Writes: start.sh (container args[0]), probe.sh (readiness exec command),
        reloader.sh (tls-reloader args, cert-manager mode), env.json (env var ->
        Secret key), secret.json (decoded Secret data), tls/ (decoded TLS files).
"""

import base64
import hashlib
import json
import sys
from pathlib import Path

import yaml

docs = [d for d in yaml.safe_load_all(Path(sys.argv[1]).read_text()) if d]
out = Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
for d in docs:
    kind, name = d["kind"], d["metadata"]["name"]
    if kind == "Deployment" and name.endswith("-falkordb"):
        for c in d["spec"]["template"]["spec"]["containers"]:
            if c["name"] == "falkordb":
                (out / "start.sh").write_text(c["args"][0])
                probe = c["readinessProbe"]
                if "exec" in probe:
                    (out / "probe.sh").write_text(probe["exec"]["command"][2])
                env = {
                    e["name"]: e["valueFrom"]["secretKeyRef"]["key"]
                    for e in c["env"]
                    if "valueFrom" in e
                }
                (out / "env.json").write_text(json.dumps(env, indent=1))
            if c["name"] == "tls-reloader":
                (out / "reloader.sh").write_text(c["args"][0])
    if kind == "Secret" and name.endswith("-falkordb"):
        data = {k: base64.b64decode(v).decode() for k, v in d["data"].items()}
        (out / "secret.json").write_text(json.dumps(data))
    if kind == "Secret" and name.endswith("-tls"):
        (out / "tls").mkdir(exist_ok=True)
        for k, v in d["data"].items():
            (out / "tls" / k).write_bytes(base64.b64decode(v))

# The checksum/falkordb-credentials annotation must be the SHA-256 of the
# credentials this render wrote to the Secret (same values, one render).
secret_file = out / "secret.json"
if secret_file.exists():
    plain = {
        k: v
        for k, v in json.loads(secret_file.read_text()).items()
        if not k.endswith("-sha256")
    }
    expected = hashlib.sha256(
        json.dumps(plain, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    seen = sorted(
        {
            d["spec"]["template"]["metadata"]["annotations"][
                "checksum/falkordb-credentials"
            ]
            for d in docs
            if d["kind"] == "Deployment"
        }
    )
    verdict = (
        "matches the Secret" if seen == [expected] else f"MISMATCH {seen} != {expected}"
    )
    print(
        f"{out}: checksum/falkordb-credentials on {len(seen)} distinct value(s) across Deployments: {verdict}"
    )
