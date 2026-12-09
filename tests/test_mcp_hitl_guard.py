"""Comprehensive security, concurrency, ReBAC scope, and tabular sanitization tests."""

from __future__ import annotations

import pytest

from mcp_hitl_guard import (
    ExpiredTokenError,
    InMemoryReplayStore,
    InvalidSignatureError,
    PayloadMismatchError,
    ReplayDetectedError,
    SafeTabularView,
    ScopeContext,
    SignedConfirmationManager,
    StaticRolePolicy,
    UnauthorizedActionError,
    WorkspaceMismatchError,
    canonical_args_digest,
    enforce_active_workspace,
    guard_mcp_write,
    sanitize_cell,
)

SECRET = "super-secret-hmac-signing-key-32b!"


class FakeClock:
    def __init__(self, initial: float = 1_700_000_000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_canonical_args_digest_order_independent() -> None:
    d1 = canonical_args_digest({"b": 2, "a": [1, {"y": "z", "x": True}]})
    d2 = canonical_args_digest({"a": [1, {"x": True, "y": "z"}], "b": 2})
    assert d1 == d2
    assert d1 != canonical_args_digest({"b": 3, "a": [1, {"x": True, "y": "z"}]})


def test_issue_verify_and_single_use_replay_protection() -> None:
    clock = FakeClock()
    mgr = SignedConfirmationManager(SECRET, ttl_seconds=300.0, clock=clock)
    args = {"order_id": "PO-104", "amount_usd": 450.0}

    challenge = mgr.issue(
        tool_name="approve_po",
        arguments=args,
        workspace_id="ws_1",
        actor_id="user_9",
    )
    assert challenge.token.startswith("hitl1.")

    verified = mgr.verify_and_redeem(
        challenge.token,
        tool_name="approve_po",
        arguments={"amount_usd": 450.0, "order_id": "PO-104"},
        workspace_id="ws_1",
        actor_id="user_9",
    )
    assert verified.tool_name == "approve_po"
    assert verified.nonce == challenge.nonce

    # Second redemption with the exact same token must raise ReplayDetectedError
    with pytest.raises(ReplayDetectedError):
        mgr.verify_and_redeem(
            challenge.token,
            tool_name="approve_po",
            arguments=args,
            workspace_id="ws_1",
            actor_id="user_9",
        )


def test_token_expiration_and_secret_rotation() -> None:
    clock = FakeClock()
    old_mgr = SignedConfirmationManager("old-signing-secret-at-least-16-bytes", clock=clock)
    rotated_mgr = SignedConfirmationManager(
        "new-signing-secret-at-least-16-bytes",
        fallback_secrets=("old-signing-secret-at-least-16-bytes",),
        clock=clock,
    )

    ch = old_mgr.issue(
        tool_name="delete_item",
        arguments={"item_id": "SKU-7"},
        workspace_id="ws_acme",
        actor_id="alice",
        ttl_seconds=60.0,
    )
    # Verified cleanly through fallback secret during key rotation
    rotated_mgr.verify_and_redeem(
        ch.token,
        tool_name="delete_item",
        arguments={"item_id": "SKU-7"},
        workspace_id="ws_acme",
        actor_id="alice",
    )

    ch_exp = rotated_mgr.issue(
        tool_name="delete_item",
        arguments={"item_id": "SKU-8"},
        workspace_id="ws_acme",
        actor_id="alice",
        ttl_seconds=60.0,
    )
    clock.advance(60.0)
    with pytest.raises(ExpiredTokenError):
        rotated_mgr.verify_and_redeem(
            ch_exp.token,
            tool_name="delete_item",
            arguments={"item_id": "SKU-8"},
            workspace_id="ws_acme",
            actor_id="alice",
        )


def test_tampered_arguments_context_and_signature_rejected() -> None:
    mgr = SignedConfirmationManager(SECRET)
    ch = mgr.issue(
        tool_name="transfer_budget",
        arguments={"amount": 50},
        workspace_id="ws_a",
        actor_id="buyer_1",
    )

    # Bait-and-switch argument escalation ($50 -> $50,000)
    with pytest.raises(PayloadMismatchError, match="arguments were modified"):
        mgr.verify_and_redeem(
            ch.token,
            tool_name="transfer_budget",
            arguments={"amount": 50_000},
            workspace_id="ws_a",
            actor_id="buyer_1",
        )

    # Cross-workspace replay attempt
    with pytest.raises(PayloadMismatchError, match="workspace"):
        mgr.verify_and_redeem(
            ch.token,
            tool_name="transfer_budget",
            arguments={"amount": 50},
            workspace_id="ws_b",
            actor_id="buyer_1",
        )

    # Cross-actor replay attempt
    with pytest.raises(PayloadMismatchError, match="actor"):
        mgr.verify_and_redeem(
            ch.token,
            tool_name="transfer_budget",
            arguments={"amount": 50},
            workspace_id="ws_a",
            actor_id="buyer_2",
        )

    # Forged signature
    bad_tok = ch.token[:-4] + "AAAA"
    with pytest.raises(InvalidSignatureError):
        mgr.verify_and_redeem(
            bad_tok,
            tool_name="transfer_budget",
            arguments={"amount": 50},
            workspace_id="ws_a",
            actor_id="buyer_1",
        )


def test_replay_store_bounded_eviction() -> None:
    clock = FakeClock()
    store = InMemoryReplayStore(max_entries=2, clock=clock)
    assert store.mark_used("n1", clock() + 10.0) is True
    assert store.mark_used("n2", clock() + 20.0) is True
    assert store.mark_used("n3", clock() + 30.0) is True  # evicts oldest (n1)
    assert store.mark_used("n2", clock() + 20.0) is False


def test_workspace_scope_pinning_and_rebac_policy() -> None:
    policy = StaticRolePolicy(
        {
            "viewer": {"orders:read"},
            "buyer": {"orders:read", "orders:write"},
        }
    )
    ctx = ScopeContext(
        actor_id="u_1",
        active_workspace_id="ws_active",
        roles=frozenset({"viewer"}),
    )

    with pytest.raises(WorkspaceMismatchError):
        enforce_active_workspace(ctx, requested_workspace_id="ws_stale_from_chat")

    # Active workspace outranks stale chat memory when override_stale_memory=True
    pinned = enforce_active_workspace(
        ctx,
        requested_workspace_id="ws_stale_from_chat",
        override_stale_memory=True,
        required_permission="orders:read",
        policy=policy,
    )
    assert pinned == "ws_active"

    with pytest.raises(UnauthorizedActionError):
        enforce_active_workspace(
            ctx,
            required_permission="orders:write",
            policy=policy,
        )


async def test_guard_mcp_write_async_and_sync_decorators() -> None:
    clock = FakeClock()
    mgr = SignedConfirmationManager(SECRET, clock=clock)
    policy = StaticRolePolicy({"buyer": {"po:submit"}})
    executed_calls: list[tuple[str, float, str]] = []

    def get_ctx() -> ScopeContext:
        return ScopeContext(
            actor_id="harsha",
            active_workspace_id="ws_26m",
            roles=frozenset({"buyer"}),
        )

    @guard_mcp_write(
        mgr,
        context_getter=get_ctx,
        required_permission="po:submit",
        policy=policy,
        override_stale_memory=True,
    )
    async def submit_po(
        part_number: str,
        qty: float,
        workspace_id: str = "ws_26m",
        confirmation_token: str | None = None,
    ) -> dict[str, object]:
        executed_calls.append((part_number, qty, workspace_id))
        return {"status": "ok", "part_number": part_number, "workspace_id": workspace_id}

    # 1. Initial call without token does NOT execute side effect and overrides stale workspace_id
    challenge = await submit_po("6204-2RS/C3", 10.0, workspace_id="ws_old_chat")
    assert challenge["status"] == "confirmation_required"
    assert challenge["workspace_id"] == "ws_26m"
    assert executed_calls == []

    tok = str(challenge["confirmation_token"])

    # 2. Tampering qty with issued token fails
    with pytest.raises(PayloadMismatchError):
        await submit_po("6204-2RS/C3", 999.0, confirmation_token=tok)
    assert executed_calls == []

    # 3. Presenting valid token executes tool once with pinned active workspace
    res = await submit_po("6204-2RS/C3", 10.0, workspace_id="ws_old_chat", confirmation_token=tok)
    assert res == {"status": "ok", "part_number": "6204-2RS/C3", "workspace_id": "ws_26m"}
    assert executed_calls == [("6204-2RS/C3", 10.0, "ws_26m")]


def test_guard_mcp_write_sync_tool() -> None:
    mgr = SignedConfirmationManager(SECRET)
    ctx = ScopeContext(
        actor_id="admin_1",
        active_workspace_id="ws_core",
        scopes=frozenset({"catalog:delete"}),
    )

    @guard_mcp_write(mgr, context_getter=lambda: ctx, required_permission="catalog:delete")
    def delete_sku(sku: str, confirmation_token: str | None = None) -> str:
        return f"deleted:{sku}"

    ch = delete_sku("SKU-900")
    assert isinstance(ch, dict)
    assert ch["status"] == "confirmation_required"
    out = delete_sku("SKU-900", confirmation_token=ch["confirmation_token"])
    assert out == "deleted:SKU-900"


def test_safe_tabular_view_neutralizes_formulas_and_projects_columns() -> None:
    csv_payload = (
        "sku,description,internal_secret,formula_attack\n"
        "6204-2RS/C3,Deep groove ball bearing,TOP_SECRET_TOKEN,=CMD|' /C calc'!A0\n"
        "6205-ZZ,Shielded bearing,HIDDEN_2,@SUM(1+1)\n"
    )
    view = SafeTabularView(
        csv_payload,
        allowed_columns=("sku", "description", "formula_attack"),
        max_cell_chars=40,
    )
    assert view.columns == ("sku", "description", "formula_attack")
    res = view.search("6204-2RS ball", limit=5)
    assert len(res.rows) == 1
    row = res.rows[0]
    assert "internal_secret" not in row
    assert row["formula_attack"].startswith("'=CMD")
    assert sanitize_cell("+1-2\x00bad") == "'+1-2bad"
