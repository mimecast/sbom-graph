"""Send forged ingest-queue messages through the release listener's own celery_client.

Each is something a compromised listener could LPUSH.  The ingest worker
must refuse every one before execution: run nothing, publish nothing (no
errback, callback or chord follow-up), write no result under the forged task
ID, write no group state, and keep running.  The last message is a genuine
ingest sent afterwards (send_listener.py) must still succeed.

Usage: forge.py <sbom.json> <existing-job-id>
Prints "forged: <label>: <task-id>" per forgery.
"""

import json
import sys
import uuid
from pathlib import Path

from sonatype_lifecycle_release_listener.celery_client import get_celery_client

app = get_celery_client()
sbom = json.loads(Path(sys.argv[1]).read_text())
existing_job = sys.argv[2]
purl = "pkg:npm/left-pad@1.3.0"
findings = [{"source": "forged", "category": "maintenance", "score": 10.0}]
INGEST = "sbom_graph_enrichment.ingest_tasks."
# The errback's first argument is the failed task's ID, which the sender
# chooses: task_id=<purl> plus these findings would rewrite a trust score.
trust_errback = app.signature(
    "sbom_graph_enrichment.tasks.compute_trust_score",
    args=[findings],
    queue="enrichment",
)
trust_direct = app.signature(
    "sbom_graph_enrichment.tasks.compute_trust_score",
    args=[purl, findings],
    queue="enrichment",
)


def forge(label, name, args, **options):
    task_id = options.pop("task_id", None) or str(uuid.uuid4())
    app.send_task(name, args=args, queue="ingest", task_id=task_id, **options)
    print(f"forged: {label}: {task_id}")


forge(
    "compute_trust_score on ingest",
    "sbom_graph_enrichment.tasks.compute_trust_score",
    [purl, findings],
)
forge(
    "unregistered task reusing an existing job id",
    "sbom_graph_enrichment.tasks.compute_trust_score",
    [purl, findings],
    task_id=existing_job,
)
forge(
    "ingest_vex link_error, task_id=purl",
    INGEST + "ingest_vex",
    [{"@context": "x"}],
    task_id=purl,
    link_error=trust_errback,
)
forge(
    "celery.backend_cleanup link_error, task_id=purl",
    "celery.backend_cleanup",
    [],
    task_id=purl + "#2",
    link_error=trust_errback,
)
forge(
    "ingest_sbom source=evil link_error",
    INGEST + "ingest_sbom",
    [str(uuid.uuid4()), sbom, "forged", "forged", None, "evil"],
    link_error=trust_errback,
)
forge(
    "ingest_vex link=compute_trust_score",
    INGEST + "ingest_vex",
    [{"@context": "x"}],
    link=trust_direct,
)
forge(
    "ingest_vex chord, group_id=g-evil",
    INGEST + "ingest_vex",
    [{"@context": "x"}],
    chord=trust_direct,
    group_id="g-evil",
)
forge(
    "celery.group wrapping compute_trust_score",
    "celery.group",
    [[dict(trust_direct)], [], str(uuid.uuid4()), []],
)
forge(
    "ingest_cyclonedx source=admin-override",
    INGEST + "ingest_cyclonedx",
    [str(uuid.uuid4()), sbom, "forged", "forged", None, "admin-override"],
)
forge(
    "ingest_vex with countdown", INGEST + "ingest_vex", [{"@context": "x"}], countdown=1
)
