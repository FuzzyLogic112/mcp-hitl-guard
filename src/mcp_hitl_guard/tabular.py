"""Read-only, prompt-injection-hardened CSV/TSV row search for untrusted attachments."""

from __future__ import annotations

import csv
import io
import json
import re
import string
from collections.abc import Sequence
from dataclasses import asdict, dataclass

# Escaping punctuation keeps cell text literal inside a Markdown table.
_MARKDOWN_ESCAPES = str.maketrans({char: "\\" + char for char in string.punctuation})
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass(frozen=True)
class TabularSearchResult:
    """Bounded, sanitized read-only row search result safe to return to an LLM tool caller."""

    columns: tuple[str, ...]
    rows: tuple[dict[str, str], ...]
    total_scanned: int
    truncated: bool


def sanitize_cell(value: str, *, max_cell_chars: int = 200) -> str:
    """Neutralize spreadsheet formula prefixes, strip control bytes, and cap cell length."""
    cleaned = _CONTROL_CHAR_RE.sub("", value).strip()
    if cleaned.startswith(_FORMULA_PREFIXES):
        cleaned = "'" + cleaned
    if len(cleaned) > max_cell_chars:
        return cleaned[: max_cell_chars - 1] + "…"
    return cleaned


class SafeTabularView:
    """Query untrusted CSV/TSV text through strict column projection and row limits."""

    def __init__(
        self,
        csv_text: str,
        *,
        delimiter: str = ",",
        allowed_columns: Sequence[str] | None = None,
        max_rows_scanned: int = 25_000,
        max_cell_chars: int = 200,
    ) -> None:
        if max_rows_scanned < 1:
            raise ValueError("max_rows_scanned must be >= 1")
        if max_cell_chars < 8:
            raise ValueError("max_cell_chars must be >= 8")

        reader = csv.DictReader(io.StringIO(csv_text), delimiter=delimiter)
        raw_headers = [h.strip() for h in (reader.fieldnames or []) if h and h.strip()]
        if not raw_headers:
            raise ValueError("Tabular input does not contain a valid header row.")

        if allowed_columns is not None:
            allow_set = {c.strip() for c in allowed_columns}
            selected = tuple(h for h in raw_headers if h in allow_set)
            if not selected:
                raise ValueError("None of the allowed_columns exist in the tabular header.")
        else:
            selected = tuple(sanitize_cell(h, max_cell_chars=64) for h in raw_headers)

        self._raw_to_clean_col: dict[str, str] = {
            raw: sanitize_cell(raw, max_cell_chars=64)
            for raw in raw_headers
            if (allowed_columns is None or raw in selected)
        }
        self._columns: tuple[str, ...] = tuple(self._raw_to_clean_col.values())

        parsed_rows: list[dict[str, str]] = []
        for idx, row in enumerate(reader):
            if idx >= max_rows_scanned:
                break
            clean_row: dict[str, str] = {}
            for raw_col, clean_col in self._raw_to_clean_col.items():
                raw_val = row.get(raw_col) or ""
                clean_row[clean_col] = sanitize_cell(raw_val, max_cell_chars=max_cell_chars)
            parsed_rows.append(clean_row)

        self._rows: tuple[dict[str, str], ...] = tuple(parsed_rows)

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

    def format_json(self, query: str, *, limit: int = 10) -> str:
        """Serialize the bounded search result, including its columns and truncation flag."""
        return json.dumps(asdict(self.search(query, limit=limit)), ensure_ascii=False)

    def format_markdown(self, query: str, *, limit: int = 10) -> str:
        """Render the selected columns and matching rows as a Markdown table."""
        result = self.search(query, limit=limit)

        def table_row(cells: Sequence[str]) -> str:
            escaped = (" ".join(cell.splitlines()).translate(_MARKDOWN_ESCAPES) for cell in cells)
            return "| " + " | ".join(escaped) + " |"

        lines = [table_row(result.columns), "| " + " | ".join("---" for _ in result.columns) + " |"]
        lines.extend(table_row([row[col] for col in result.columns]) for row in result.rows)
        return "\n".join(lines)
