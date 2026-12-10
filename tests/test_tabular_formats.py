import json

import pytest

from mcp_hitl_guard import SafeTabularView


def test_json_uses_the_bounded_projected_search_result() -> None:
    view = SafeTabularView(
        "name,hidden\n=1+1,one\n+2,two\n@three,three\n",
        allowed_columns=["name"],
        max_rows_scanned=2,
    )
    assert json.loads(view.format_json("", limit=1)) == {
        "columns": ["name"],
        "rows": [{"name": "'=1+1"}],
        "total_scanned": 2,
        "truncated": True,
    }
    assert view.search("").rows == ({"name": "'=1+1"}, {"name": "'+2"})


def test_markdown_keeps_headers_and_multiline_cells_inside_the_table() -> None:
    source = 'na|me,hidden\n"`code`|x\ny",secret\n@two,secret\n'
    view = SafeTabularView(source)
    projected = SafeTabularView(source, allowed_columns=["na|me"])
    assert projected.format_markdown("", limit=1).splitlines() == [
        r"| na\|me |",
        "| --- |",
        r"| \`code\`\|x y |",
    ]
    assert view.format_markdown("absent").splitlines() == [r"| na\|me | hidden |", "| --- | --- |"]
    assert json.loads(projected.format_json("@two"))["rows"] == [{"na|me": "'@two"}]


def test_formatters_use_the_same_limit_validation_as_search() -> None:
    view = SafeTabularView("name\none\n")
    with pytest.raises(ValueError, match="limit"):
        view.format_json("", limit=0)
    with pytest.raises(ValueError, match="limit"):
        view.format_markdown("", limit=101)
