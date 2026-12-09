# Contributing to `mcp-hitl-guard`

Thank you for helping make Model Context Protocol (MCP) tool execution safer in multi-tenant production systems!

## Local Setup

Requires Python 3.10+ and [`uv`](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/harsha6107/mcp-hitl-guard.git
cd mcp-hitl-guard
uv sync --extra dev
```

Before opening a pull request, ensure all checks pass with zero warnings:

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src tests
uv run pytest -v -W error
```

## Design Guidelines

1. **Zero required runtime dependencies in core:** Optional framework or storage integrations (`redis`, `fastmcp`, `mcp`, `openpyxl`, `openfga-sdk`) belong in optional extras (`pip install mcp-hitl-guard[redis]`) under `src/mcp_hitl_guard/contrib/` so core remains pure Python stdlib.
2. **Strict typing:** All new modules and tests must pass `mypy --strict`.
3. **Security regression tests:** Every bug fix or adapter must include tests for failure modes (expired tokens, tampered arguments, cross-tenant workspace IDs, replay attempts).

## Open Community Adapter Tracks (`help wanted` / `good first issue`)

We actively welcome community pull requests for the following self-contained adapters and extensions:

1. **Replay Stores (`ReplayStore` implementations):**
   - Redis atomic `SET NX EX` replay store (`contrib/redis_store.py`)
   - [x] SQLite WAL local persistent replay store (`contrib/sqlite_store.py`)
   - PostgreSQL `INSERT ... ON CONFLICT DO NOTHING` replay store (`contrib/postgres_store.py`)
   - Async `AsyncReplayStore` protocol & `asyncio.Lock` store
2. **Policy Engines (`AccessPolicy` implementations):**
   - OpenFGA relationship check adapter (`contrib/openfga_policy.py`)
   - Permit.io ReBAC check adapter (`contrib/permit_policy.py`)
   - AWS Cedar / Cedar-Py policy evaluator (`contrib/cedar_policy.py`)
   - Casbin policy adapter (`contrib/casbin_policy.py`)
3. **MCP Framework & Transport Integrations:**
   - Official `mcp` Python SDK `Server` tool-call wrapper helper
   - `FastMCP` middleware hook & `Context` extractor
   - ASGI `contextvars` OAuth 2.1 Bearer JWT `ScopeContext` middleware (Starlette / FastAPI)
   - MCP Elicitation (`elicitation/create`) bridge for interactive human confirmation clients
4. **Cryptography & Auditability:**
   - Asymmetric Ed25519 (`cryptography`) token signer/verifier for split UI-approver / MCP-executor deployments
   - Structured JSON / OpenTelemetry span audit logger hook (`on_challenge`, `on_redeem`, `on_deny`)
5. **Safe Attachment Readers:**
   - Read-only XLSX bounded sheet & row search (`openpyxl` read-only streaming mode)
   - JSONL / NDJSON schema-projected bounded search view
