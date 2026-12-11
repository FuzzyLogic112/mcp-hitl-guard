# `mcp-hitl-guard`

**Stateless human-in-the-loop signed confirmation tokens, multi-tenant workspace scope pinning, and prompt-injection-hardened tabular search primitives for Model Context Protocol (MCP) servers.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Typed](https://img.shields.io/badge/typing-strict-brightgreen.svg)](src/mcp_hitl_guard/py.typed)

---

## Why `mcp-hitl-guard`?

Connecting external AI clients (Claude, Claude Code, VS Code, Cursor, or custom agent harnesses) to multi-tenant production systems over **Model Context Protocol (MCP)** introduces three recurring failure modes:

1. **Unconfirmed or Bait-and-Switch Writes:** An agent executes a state-changing tool (`approve_purchase_order`, `delete_record`, `transfer_funds`) without explicit user confirmation—or asks the human to approve `$50` and invokes the tool with `$50,000`.
2. **Cross-Workspace Memory Drift:** Older chat history carries `workspace_id="ws-alpha"` after the user switched to `"ws-beta"`, leaking reads or mutating the wrong tenant.
3. **Untrusted Spreadsheet / CSV Prompt Injection:** Passing raw user-uploaded CSV/TSV attachments directly into tool outputs exposes formula injection (`=CMD|...`), control-byte smuggling, and context-window overflow.

`mcp-hitl-guard` provides zero-dependency, strictly typed building blocks that drop cleanly into the official Python `mcp` SDK, `FastMCP`, or custom ASGI/JSON-RPC MCP servers.

---

## Quickstart

```bash
pip install mcp-hitl-guard
```

### 1. Protect Mutating MCP Tools (`@guard_mcp_write`)

```python
from mcp_hitl_guard import (
    ScopeContext,
    SignedConfirmationManager,
    StaticRolePolicy,
    guard_mcp_write,
)

manager = SignedConfirmationManager(
    secret="replace-with-32-byte-hmac-signing-key",
    ttl_seconds=300.0,  # 5-minute human confirmation window
)

policy = StaticRolePolicy({"buyer": {"orders:create", "orders:read"}})


def current_context() -> ScopeContext:
    # Populate from your OAuth 2.1 access token / ASGI contextvar
    return ScopeContext(
        actor_id="user_42",
        active_workspace_id="ws_prod_east",
        roles=frozenset({"buyer"}),
    )


@guard_mcp_write(
    manager,
    context_getter=current_context,
    required_permission="orders:create",
    policy=policy,
)
async def submit_purchase_order(
    vendor_id: str,
    amount_usd: float,
    workspace_id: str = "ws_prod_east",
    confirmation_token: str | None = None,
) -> dict[str, object]:
    # Executes ONLY after valid, single-use, payload-bound human confirmation!
    return {"status": "submitted", "vendor_id": vendor_id, "amount_usd": amount_usd}
```

- **Step 1 (Unconfirmed call):** Calling `await submit_purchase_order("V-9", 1250.0)` does **not** run the function body. Instead, it returns a deterministic challenge:
  ```json
  {
    "status": "confirmation_required",
    "tool": "submit_purchase_order",
    "workspace_id": "ws_prod_east",
    "actor_id": "user_42",
    "summary": "Approve submit_purchase_order(vendor_id='V-9', amount_usd=1250.0, workspace_id='ws_prod_east')",
    "confirmation_token": "hitl1.<payload>.<hmac_sha256>",
    "expires_at": 1765242300.125
  }
  ```
- **Step 2 (Confirmed call):** Re-invoking with `confirmation_token="hitl1..."` verifies the constant-time HMAC signature, 5-minute TTL, caller & workspace binding, **exact SHA-256 canonical arguments hash**, and single-use replay nonce before running `submit_purchase_order`.

### 2. Query Untrusted CSV Attachments Safely (`SafeTabularView`)

```python
from mcp_hitl_guard import SafeTabularView

view = SafeTabularView(
    raw_csv_bytes.decode("utf-8"),
    allowed_columns=("sku", "description", "unit_price"),
    max_cell_chars=120,
)
result = view.search("6204-2RS bearing", limit=5)
# Formula prefixes (=, +, -, @) are neutralized and non-allowlisted columns are stripped.

# The same query and limit can be rendered for a text tool response.
table = view.format_markdown("6204-2RS bearing", limit=5)
payload = view.format_json("6204-2RS bearing", limit=5)
```

XLSX attachments get the same treatment via the optional `xlsx` extra
(`pip install 'mcp-hitl-guard[xlsx]'`):

```python
from mcp_hitl_guard.contrib import SafeXlsxView

view = SafeXlsxView(
    raw_xlsx_bytes,
    sheet_name="Orders",  # defaults to the first sheet
    allowed_columns=("sku", "description", "unit_price"),
)
result = view.search("6204-2RS bearing", limit=5)
# Opened read-only with data_only=True; macros, embedded objects, and external
# links are refused, and sheet/row/column/cell sizes are strictly capped.
```

---

## Security Properties

| Threat | Mitigation in `mcp-hitl-guard` |
| :--- | :--- |
| **Argument tampering after approval** | Canonical JSON SHA-256 digest (`sha`) inside signed token payload (`PayloadMismatchError`) |
| **Token replay across turns** | Single-use `jti` nonce tracked in `ReplayStore` (`ReplayDetectedError`; persistent `SQLiteReplayStore` and `RedisReplayStore` in `mcp_hitl_guard.contrib`) |
| **Cross-tenant / stale chat-memory drift** | `enforce_active_workspace()` blocks or pins `workspace_id` to active session scope (`WorkspaceMismatchError`) |
| **Signing key rotation** | Zero-downtime verification across `secret` + `fallback_secrets` via `hmac.compare_digest` |
| **CSV formula & control-char injection** | `SafeTabularView` & `sanitize_cell` neutralize formula prefixes, strip control bytes, and cap row/cell sizes |

---

## Development & Verification

```bash
uv sync --extra dev
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src tests
uv run pytest -v -W error
```

---

## Contributing

Contributions, framework adapters, and security reviews are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and open adapter tracks (Redis/Postgres replay stores, Permit.io/OpenFGA policies, FastMCP middleware, and XLSX readers).

## License

[MIT](LICENSE)
