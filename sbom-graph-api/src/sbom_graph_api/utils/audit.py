"""Audit log for security-relevant actions.

Audit records go to the ``sbom_graph_api.audit`` logger at INFO, one line per
event, as ``event key=value ...``.  They name the acting user so an incident
review can answer who did what, and when (finding R1).

Values are rendered with ``repr()`` so that a CR, LF or other control
character in a user-supplied value cannot forge a second log line
(CWE-117).
"""

import logging

audit_logger = logging.getLogger("sbom_graph_api.audit")


def audit(event: str, *, level: int = logging.INFO, **fields: object) -> None:
    """Write one audit record.

    Args:
        event: Short, fixed event name, e.g. ``policy_annotation_deleted``.
            Never user-supplied.
        level: Logging level; WARNING for refused attempts.
        **fields: Context such as ``actor`` and ``annotation_id``.  Each value
            is written with ``repr()``.
    """
    parts = " ".join(f"{key}={value!r}" for key, value in sorted(fields.items()))
    audit_logger.log(level, "%s %s", event, parts)
