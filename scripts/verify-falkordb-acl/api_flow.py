"""Mirror the API's ingest enqueue + status poll (routes/ingest.py)."""

import json
import sys
import uuid
from pathlib import Path

from celery.result import AsyncResult
from sbom_graph_api.services.celery_client import get_celery_client

app = get_celery_client()
if sys.argv[1] == "send":
    sbom = json.loads(Path(sys.argv[2]).read_text())
    r = app.send_task(
        "sbom_graph_enrichment.ingest_tasks.ingest_cyclonedx",
        args=[str(uuid.uuid4()), sbom, "acl-api", "acl-api", None, "api_upload"],
        queue="ingest",
    )
    print(r.id)
else:
    r = AsyncResult(sys.argv[2], app=app)
    print("state:", r.state, "result:", r.result if r.state == "SUCCESS" else None)
