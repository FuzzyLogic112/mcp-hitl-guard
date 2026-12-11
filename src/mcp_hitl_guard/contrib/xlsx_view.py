"""Read-only, prompt-injection-hardened XLSX row search for untrusted attachments."""

from __future__ import annotations

import importlib
import io
import re
import zipfile
from collections.abc import Sequence
from datetime import date, datetime, time
from typing import Any

from mcp_hitl_guard.tabular import TabularSearchResult, sanitize_cell

# OOXML parts that carry executable or embedded content, or references to other
# workbooks. A read-only search view never needs them, so their mere presence
# refuses the whole package before openpyxl parses anything.
_FORBIDDEN_PARTS = (
    "xl/vbaproject",
    "xl/activex/",
    "xl/embeddings/",
    "xl/externallinks/",
)
_EXTERNAL_REL_RE = re.compile(rb"""targetmode\s*=\s*["']external["']""")


def _cell_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime) and value.time() == time.min:
        return value.date().isoformat()
    if isinstance(value, (date, time)):
        return value.isoformat()
    return str(value)


def _validate_package(data: bytes, *, max_uncompressed_bytes: int) -> None:
    """Refuse macros, external links, and oversized or malformed OOXML packages.

    This inspects only the zip directory plus the content-types and relationship
    parts, so a hostile workbook is rejected before any spreadsheet XML is parsed.
    """
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("Input is not a valid XLSX (OOXML zip) package.") from exc

    with archive:
        infos = archive.infolist()
        names = [info.filename.lower() for info in infos]
        if len(set(names)) != len(names):
            raise ValueError("XLSX package contains duplicate parts.")
        if "[content_types].xml" not in names or "xl/workbook.xml" not in names:
            raise ValueError("XLSX package is missing required workbook parts.")
        if any(info.flag_bits & 0x1 for info in infos):
            raise ValueError("Encrypted XLSX packages are not accepted.")
        if sum(info.file_size for info in infos) > max_uncompressed_bytes:
            raise ValueError("XLSX package exceeds max_uncompressed_bytes.")
        if any(name.startswith(_FORBIDDEN_PARTS) for name in names):
            raise ValueError("XLSX macros, embedded objects, and external links are refused.")

        for info, name in zip(infos, names, strict=True):
            if name == "[content_types].xml":
                content_types = archive.read(info).lower()
                if b"macroenabled" in content_types or b"vbaproject" in content_types:
                    raise ValueError("Macro-enabled workbooks are refused.")
            elif name.endswith(".rels"):
                relationships = archive.read(info).lower()
                if b"externallink" in relationships or _EXTERNAL_REL_RE.search(relationships):
                    raise ValueError("XLSX external links are refused.")


class SafeXlsxView:
    """Query one sheet of an untrusted XLSX workbook through strict limits.

    The workbook is opened with openpyxl in ``read_only=True, data_only=True``
    mode, so formulas are never evaluated (only their cached values, if any,
    are seen). Packages containing macros, embedded objects, or external links
    are refused up front; sheet, row, column, and cell sizes are capped; and
    every header and cell passes through :func:`sanitize_cell`, mirroring
    ``SafeTabularView`` for CSV/TSV input.

    Requires the optional ``xlsx`` extra (``pip install 'mcp-hitl-guard[xlsx]'``).
    """

    def __init__(
        self,
        xlsx_bytes: bytes,
        *,
        sheet_name: str | None = None,
        allowed_columns: Sequence[str] | None = None,
        max_sheets: int = 16,
        max_rows_scanned: int = 25_000,
        max_columns: int = 64,
        max_cell_chars: int = 200,
        max_file_bytes: int = 10_000_000,
        max_uncompressed_bytes: int = 50_000_000,
    ) -> None:
        if max_sheets < 1:
            raise ValueError("max_sheets must be >= 1")
        if max_rows_scanned < 1:
            raise ValueError("max_rows_scanned must be >= 1")
        if max_columns < 1:
            raise ValueError("max_columns must be >= 1")
        if max_cell_chars < 8:
            raise ValueError("max_cell_chars must be >= 8")
        if max_file_bytes < 1 or max_uncompressed_bytes < 1:
            raise ValueError("max_file_bytes and max_uncompressed_bytes must be >= 1")
        if len(xlsx_bytes) > max_file_bytes:
            raise ValueError("XLSX input exceeds max_file_bytes.")

        _validate_package(xlsx_bytes, max_uncompressed_bytes=max_uncompressed_bytes)

        try:
            openpyxl = importlib.import_module("openpyxl")
        except ModuleNotFoundError as exc:
            raise ImportError(
                "openpyxl is required for SafeXlsxView; "
                "install it with `pip install 'mcp-hitl-guard[xlsx]'`."
            ) from exc

        try:
            workbook: Any = openpyxl.load_workbook(
                io.BytesIO(xlsx_bytes), read_only=True, data_only=True
            )
        except Exception as exc:
            raise ValueError("Input could not be read as an XLSX workbook.") from exc

        try:
            raw_sheet_names = [str(name) for name in workbook.sheetnames]
            if not raw_sheet_names:
                raise ValueError("XLSX workbook does not contain any sheets.")
            if len(raw_sheet_names) > max_sheets:
                raise ValueError("XLSX workbook exceeds max_sheets.")
            self._sheet_names = tuple(
                sanitize_cell(name, max_cell_chars=64) for name in raw_sheet_names
            )
            selected = self._select_sheet(raw_sheet_names, sheet_name)
            self._sheet_name = sanitize_cell(selected, max_cell_chars=64)
            self._columns, self._rows = self._read_sheet(
                workbook[selected],
                allowed_columns=allowed_columns,
                max_rows_scanned=max_rows_scanned,
                max_columns=max_columns,
                max_cell_chars=max_cell_chars,
            )
        finally:
            workbook.close()

    def _select_sheet(self, raw_sheet_names: list[str], sheet_name: str | None) -> str:
        if sheet_name is None:
            return raw_sheet_names[0]
        if sheet_name in raw_sheet_names:
            return sheet_name
        # Also accept the sanitized names exposed through ``sheet_names``.
        for raw, clean in zip(raw_sheet_names, self._sheet_names, strict=True):
            if sheet_name == clean:
                return raw
        raise ValueError("sheet_name does not exist in the XLSX workbook.")

    @staticmethod
    def _read_sheet(
        sheet: Any,
        *,
        allowed_columns: Sequence[str] | None,
        max_rows_scanned: int,
        max_columns: int,
        max_cell_chars: int,
    ) -> tuple[tuple[str, ...], tuple[dict[str, str], ...]]:
        declared_columns = sheet.max_column
        if isinstance(declared_columns, int) and declared_columns > max_columns:
            raise ValueError("XLSX sheet exceeds max_columns.")

        row_iter = iter(sheet.iter_rows(values_only=True))
        header_row = next(row_iter, None)
        if header_row is None:
            raise ValueError("XLSX sheet does not contain a valid header row.")
        if len(header_row) > max_columns:
            raise ValueError("XLSX sheet exceeds max_columns.")

        headers = [
            (index, text)
            for index, value in enumerate(header_row)
            if (text := _cell_text(value).strip())
        ]
        if not headers:
            raise ValueError("XLSX sheet does not contain a valid header row.")
        if len({name for _, name in headers}) != len(headers):
            raise ValueError("XLSX sheet contains duplicate column headers.")

        if allowed_columns is not None:
            allow_set = {column.strip() for column in allowed_columns}
            headers = [(index, name) for index, name in headers if name in allow_set]
            if not headers:
                raise ValueError("None of the allowed_columns exist in the XLSX header.")

        indexed_columns = [
            (index, sanitize_cell(name, max_cell_chars=64)) for index, name in headers
        ]
        columns = tuple(name for _, name in indexed_columns)
        if len(set(columns)) != len(columns):
            raise ValueError("XLSX sheet contains duplicate column headers.")

        parsed_rows: list[dict[str, str]] = []
        for idx, row in enumerate(row_iter):
            if idx >= max_rows_scanned:
                break
            if len(row) > max_columns:
                raise ValueError("XLSX sheet exceeds max_columns.")
            if all(value is None or value == "" for value in row):
                continue
            parsed_rows.append(
                {
                    name: sanitize_cell(
                        _cell_text(row[index]) if index < len(row) else "",
                        max_cell_chars=max_cell_chars,
                    )
                    for index, name in indexed_columns
                }
            )
        return columns, tuple(parsed_rows)

    @property
    def sheet_names(self) -> tuple[str, ...]:
        """Sanitized names of every sheet in the workbook."""
        return self._sheet_names

    @property
    def sheet_name(self) -> str:
        """Sanitized name of the sheet this view searches."""
        return self._sheet_name

    @property
    def columns(self) -> tuple[str, ...]:
        return self._columns

    def search(self, query: str, *, limit: int = 10) -> TabularSearchResult:
        """Return up to `limit` sanitized rows matching all whitespace-separated query tokens."""
        if limit < 1 or limit > 100:
            raise ValueError("limit must be between 1 and 100.")
        tokens = [t.lower() for t in query.strip().split() if t]
        matches: list[dict[str, str]] = []
        truncated = False

        for row in self._rows:
            haystack = " ".join(row.values()).lower()
            if all(tok in haystack for tok in tokens):
                if len(matches) >= limit:
                    truncated = True
                    break
                matches.append(dict(row))

        return TabularSearchResult(
            columns=self._columns,
            rows=tuple(matches),
            total_scanned=len(self._rows),
            truncated=truncated,
        )
