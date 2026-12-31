"""Enqueue a real ingest task through the release listener's own celery_client."""

import json
import sys
import uuid
from pathlib import Path

from sonatype_lifecycle_release_listener.celery_client import get_celery_client

sbom = json.loads(Path(sys.argv[1]).read_text())
app = get_celery_client()
r = app.send_task(
    "sbom_graph_enrichment.ingest_tasks.ingest_cyclonedx",
    args=[str(uuid.uuid4()), sbom, "acl-app", "acl-app", None, "webhook"],
    queue="ingest",
)
print("enqueued", r.id)
if len(sys.argv) > 2:
    print("result state:", r.state)
    print("result:", r.get(timeout=60))
