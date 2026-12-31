"""Normalisation of the text properties that identify a ``Version`` node.

A ``Version`` node is identified by ``name``, ``project_name``,
``project_group`` and ``package_url`` (SPECIFICATION.md, "Version identity").
All four are indexed (:meth:`sbom_graph_model.persistence.Persistence.create_indexes`),
and FalkorDB v4.24.1 range indexes trim ASCII whitespace from a string when they
index it but not when they look it up, and do not check the match afterwards.
Measured on 2026-12-30 against ``falkordb/falkordb-server:v4.24.1``:

- a lookup of ``''``, ``' '``, ``' a'`` or ``'a\\n'`` (``= $v``, ``IN [...]``,
  ``{p: $v}``) finds nothing, so ``MERGE`` makes a new node on every ingest
  and every edge lookup by that value fails;
- a lookup of ``'a'`` also returns the nodes stored as ``' a'``, ``'a '``,
  ``'\\ta'`` and ``'a\\n'``.

Without an index the same queries are exact. The trimmed characters are the C
``isspace`` set below; a no-break space or other Unicode space is indexed as is.

So identity text is normalised once, before it reaches a query: the ASCII
whitespace is stripped, and a value that is then empty is ``None`` (no
property). Stored identities then never start or end with whitespace, and the
index is exact for them. Both SBOM processors and every identity query in
:class:`~sbom_graph_model.persistence.Persistence` use :func:`normalise_identity`;
``merge_duplicate_versions`` applies it to nodes written before.

The other indexed string keys (``Persistence.KEYED_NODE_KEYS``: ``Defect.id``,
``License.spdx_id``, ``SourceRepository.url`` and the rest) have the same
defect and are normalised the same way (decision F2, 2026-12-31);
``merge_duplicate_keyed_nodes`` repairs the nodes written before.
"""

import math
from typing import Any

__all__ = [
    "IDENTITY_WHITESPACE",
    "IdentityTypeError",
    "coerce_identity",
    "normalise_identity",
]

#: The characters FalkorDB's index trims: C ``isspace`` in the "C" locale.
IDENTITY_WHITESPACE = " \t\n\r\v\f"


def normalise_identity(value: Any) -> Any:
    """Return the stored form of one identity text property.

    Args:
        value: A name, version, group or purl as parsed from a document, or
            ``None``.

    Returns:
        The string without leading or trailing :data:`IDENTITY_WHITESPACE`,
        or ``None`` when nothing is left. A value that is not a string is
        returned unchanged: it cannot hit the string-index defect, and the
        callers' own type checks decide what to do with it.
    """
    if not isinstance(value, str):
        return value
    stripped = value.strip(IDENTITY_WHITESPACE)
    return stripped or None


class IdentityTypeError(TypeError):
    """A value that should become identity text or a node key is not text.

    The message names the type only, never the value, so it is safe to log.
    """


def coerce_identity(value: Any) -> str | None:
    """Return the stored form of a document value used as identity or key.

    Review M2 (2026-12-31): a value read from an SBOM or VEX document can be
    any JSON type. Stored as it is, a list ``project_group`` made the
    repairs fail (an unhashable identity), and an int version ``1`` never
    matched the string ``"1"``. So a string is normalised
    (:func:`normalise_identity`), an int or a finite float becomes its
    decimal text, ``None`` stays ``None``, and anything else is refused.

    Args:
        value: The value as parsed.

    Returns:
        The normalised text, or ``None`` when missing or blank.

    Raises:
        IdentityTypeError: ``value`` is a bool, a non-finite float, or any
            other type than str, int, float or None.
    """
    if value is None:
        return None
    # bool is an int subclass: refuse it before the int case.
    if isinstance(value, bool):
        raise IdentityTypeError("unsupported identity type bool")
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise IdentityTypeError("unsupported identity type float (not finite)")
        return str(value)
    if isinstance(value, str):
        return normalise_identity(value)
    raise IdentityTypeError(f"unsupported identity type {type(value).__name__}")
