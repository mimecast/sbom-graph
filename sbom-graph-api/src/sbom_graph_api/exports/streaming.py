"""Memory-safe streaming exporters (Phase 1).

Both writers stream page-by-page and never buffer the full result set in memory
(PERF-001 / SEC-003):

* :func:`stream_workbook_response` builds an ``openpyxl`` workbook in *write_only*
  mode (cells flushed to a 0600 temp file), then streams the file in chunks and
  unlinks it — on success and on error (SEC-006). A build error propagates before
  the HTTP response body commits, so the caller can surface a clean 500 (SEC-007).
* :func:`stream_json_response` emits the JSON document incrementally via
  ``stream_with_context``. The first row is read before the response is
  returned, so a source that fails at once (for example a query that hit
  FalkorDB's result-set cap and raised ``ResultCapReached``) fails the request
  before the first byte: the caller gets the generic 500 with the request ID.
  A failure after that can no longer change the 200 status, so the stream
  stops WITHOUT the closing brace/stats and ends with a terminal error object
  on its own line, ``{"error": "Export failed before completion",
  "request_id": "..."}``: the body is detectably invalid JSON and never
  forged-complete (SEC-007, threat model D4), and it says why.
"""

from __future__ import annotations

import itertools
import json
import logging
import os
import tempfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from flask import Response, stream_with_context
from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from sbom_graph_api.logging_setup import current_request_id
from sbom_graph_api.utils.validation import sanitize_content_disposition

logger = logging.getLogger(__name__)

XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
_CHUNK_BYTES = 65536

_HEADER_FONT = Font(bold=True, color="FFFFFF")
_HEADER_FILL = PatternFill("solid", fgColor="366092")
_HEADER_ALIGN = Alignment(horizontal="center")


@dataclass
class SheetSpec:
    """Specification for a single sheet in a multi-sheet workbook."""

    title: str
    headers: list[str]
    rows: Iterable[list[Any]]
    col_widths: list[float] | None = field(default=None)


def _text_safe_row(worksheet: Any, row: Iterable[Any]) -> list[Any]:
    """Return ``row`` with every string that starts with ``=`` forced to text.

    openpyxl stores such strings as formulas, and report cells carry
    SBOM-derived names, so an SBOM could otherwise plant a formula such as
    ``=HYPERLINK(...)`` in an export (CWE-1236). Only ``=`` matters: openpyxl
    writes every other string as text, and the xlsx keeps that type.
    """
    out: list[Any] = []
    for value in row:
        if isinstance(value, str) and value.startswith("="):
            cell = WriteOnlyCell(worksheet, value=value)
            cell.data_type = "s"
            out.append(cell)
        else:
            out.append(value)
    return out


def stream_workbook_response(
    headers: list[str],
    row_iter: Iterable[list[Any]],
    filename: str,
    sheet_title: str = "Report",
) -> Response:
    """Build a write-only xlsx from a row generator and stream it from a temp file.

    Memory stays flat: cells are flushed to disk as they are appended, and the
    finished file is streamed in fixed-size chunks. The temp file is always
    removed — after a successful stream or if the build raises.
    """
    fd, path = tempfile.mkstemp(suffix=".xlsx")
    os.close(fd)  # openpyxl writes by path; keep the 0600 file mkstemp created
    workbook = Workbook(write_only=True)
    worksheet = workbook.create_sheet(sheet_title[:31] or "Report")
    try:
        worksheet.append(_text_safe_row(worksheet, headers))
        for row in row_iter:
            worksheet.append(_text_safe_row(worksheet, row))
        workbook.save(path)  # drives + closes the write-only row generator
    except BaseException:
        # row_iter raised before save(): the write-only worksheet's lazy
        # ``_write_rows`` generator is still suspended mid-``<sheetData>``. If left
        # to GC, its close writes the closing tag to an already-closed file and
        # raises "I/O operation on closed file" as an *unraisable* exception, which
        # pytest 9 then blames (flakily) on whatever test runs next. Closing the
        # worksheet here finalises that generator deterministically.
        try:
            if not worksheet.closed:
                worksheet.close()
        except Exception:  # pragma: no cover - best-effort resource release
            logger.debug("write_only worksheet close failed", exc_info=True)
        if os.path.exists(path):
            os.unlink(path)
        raise
    finally:
        try:
            workbook.close()
        except Exception:  # pragma: no cover - best-effort resource release
            logger.debug("write_only workbook close failed", exc_info=True)

    def generate() -> Iterator[bytes]:
        try:
            with open(path, "rb") as handle:
                while True:
                    chunk = handle.read(_CHUNK_BYTES)
                    if not chunk:
                        break
                    yield chunk
        finally:
            if os.path.exists(path):
                os.unlink(path)

    disposition = sanitize_content_disposition(f"attachment; filename={filename}").replace(
        "inline", "attachment"
    )
    return Response(
        generate(),
        mimetype=XLSX_MIME,
        headers={"Content-Disposition": disposition},
    )


def stream_multi_sheet_workbook_response(
    sheets: list[SheetSpec],
    filename: str,
) -> Response:
    """Build a write-only xlsx with multiple styled sheets and stream it from a temp file.

    Each SheetSpec supplies a title, headers (styled bold/white on #366092), a row
    iterable, and optional column widths. Temp-file lifecycle mirrors
    stream_workbook_response (created 0600, always unlinked).
    """
    fd, path = tempfile.mkstemp(suffix=".xlsx")
    os.close(fd)
    workbook = Workbook(write_only=True)
    worksheets = []
    try:
        for spec in sheets:
            ws = workbook.create_sheet(spec.title[:31] or "Sheet")
            worksheets.append((ws, spec))
            if spec.col_widths:
                for idx, width in enumerate(spec.col_widths, start=1):
                    ws.column_dimensions[get_column_letter(idx)].width = width
            header_cells = []
            for h in spec.headers:
                cell = WriteOnlyCell(ws, value=h)
                if isinstance(h, str) and h.startswith("="):
                    cell.data_type = "s"  # CWE-1236, see _text_safe_row
                cell.font = _HEADER_FONT
                cell.fill = _HEADER_FILL
                cell.alignment = _HEADER_ALIGN
                header_cells.append(cell)
            ws.append(header_cells)
            for row in spec.rows:
                ws.append(_text_safe_row(ws, row))
        workbook.save(path)
    except BaseException:
        for ws, _ in worksheets:
            try:
                if not ws.closed:
                    ws.close()
            except Exception:  # pragma: no cover
                logger.debug("write_only worksheet close failed", exc_info=True)
        if os.path.exists(path):
            os.unlink(path)
        raise
    finally:
        try:
            workbook.close()
        except Exception:  # pragma: no cover
            logger.debug("write_only workbook close failed", exc_info=True)

    def generate() -> Iterator[bytes]:
        try:
            with open(path, "rb") as handle:
                while True:
                    chunk = handle.read(_CHUNK_BYTES)
                    if not chunk:
                        break
                    yield chunk
        finally:
            if os.path.exists(path):
                os.unlink(path)

    disposition = sanitize_content_disposition(f"attachment; filename={filename}").replace(
        "inline", "attachment"
    )
    return Response(
        generate(),
        mimetype=XLSX_MIME,
        headers={"Content-Disposition": disposition},
    )


def stream_json_response(
    meta: dict[str, Any],
    row_iter: Iterable[dict[str, Any]],
    filename: str,
    data_key: str = "data",
    stats: dict[str, Any] | None = None,
    extra_arrays: list[tuple[str, Iterable[dict[str, Any]]]] | None = None,
) -> Response:
    """Stream a JSON report document: ``{...meta, "data": [...], "stats": {...}}``.

    Rows are pulled lazily from ``row_iter`` so the full set is never materialised.
    The first row is pulled here, before the response exists, so an error in it
    propagates to the caller (a 500 before the first byte). On a later error the
    generator logs, stops without closing the document and appends a terminal
    error object with the request ID (see the module docstring).

    ``extra_arrays`` adds further streamed arrays after ``data``, as
    ``"<key>": [...]`` (for example a report's summary table); an error in
    one is handled like an error in ``data``.
    """
    rows = iter(row_iter)
    # Raises here, inside the view, on a source that fails at once.
    pending = list(itertools.islice(rows, 1))
    request_id = current_request_id() or "-"

    def generate() -> Iterator[bytes]:
        head = json.dumps(meta)
        if head.endswith("}"):
            head = head[:-1]
        sep = "," if meta else ""
        yield f'{head}{sep}"{data_key}":['.encode()
        first = True
        try:
            for row in itertools.chain(pending, rows):
                yield (("" if first else ",") + json.dumps(row, default=str)).encode()
                first = False
            for key, extra_rows in extra_arrays or []:
                yield ("]," + json.dumps(key) + ":[").encode()
                for index, row in enumerate(extra_rows):
                    yield (("," if index else "") + json.dumps(row, default=str)).encode()
        except Exception:  # pylint: disable=broad-exception-caught
            # SEC-007: log server-side, stop WITHOUT closing -> truncated/invalid,
            # never a forged-complete document; the terminal object says so
            # with a fixed message (never exception text, AGENTS.md rule 10).
            logger.exception("report JSON stream failed; emitting truncated document")
            terminal = {"error": "Export failed before completion", "request_id": request_id}
            yield ("\n" + json.dumps(terminal)).encode()
            return
        if stats is not None:
            yield ('],"stats":' + json.dumps(stats) + "}").encode()
        else:
            yield b"]}"

    disposition = sanitize_content_disposition(f"attachment; filename={filename}").replace(
        "inline", "attachment"
    )
    return Response(
        stream_with_context(generate()),
        mimetype="application/json",
        headers={"Content-Disposition": disposition},
    )
