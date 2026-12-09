"""Drop-in sync and async decorators protecting mutating MCP / FastMCP tools."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable, Mapping
from typing import Any

from mcp_hitl_guard.scope import AccessPolicy, ScopeContext, enforce_active_workspace
from mcp_hitl_guard.tokens import SignedConfirmationManager


def _bind_clean_arguments(
    sig: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    *,
    token_param: str,
) -> tuple[str | None, dict[str, Any]]:
    bound = sig.bind_partial(*args, **kwargs)
    bound.apply_defaults()
    raw_token = bound.arguments.get(token_param)
    if raw_token is not None and not isinstance(raw_token, str):
        raise TypeError(f"{token_param} must be str | None, got {type(raw_token).__name__}.")
    token = raw_token.strip() if isinstance(raw_token, str) and raw_token.strip() else None
    payload_args = {k: v for k, v in bound.arguments.items() if k != token_param}
    return token, payload_args


def _render_summary(
    tool_name: str,
    payload_args: Mapping[str, Any],
    summary_builder: Callable[[Mapping[str, Any]], str] | None,
) -> str:
    if summary_builder is not None:
        return summary_builder(payload_args)
    preview = ", ".join(f"{k}={v!r}" for k, v in payload_args.items())
    return f"Approve {tool_name}({preview})"


def guard_mcp_write(
    manager: SignedConfirmationManager,
    *,
    context_getter: Callable[[], ScopeContext],
    tool_name: str | None = None,
    required_permission: str | None = None,
    policy: AccessPolicy | None = None,
    workspace_param: str = "workspace_id",
    override_stale_memory: bool = False,
    token_param: str = "confirmation_token",
    summary_builder: Callable[[Mapping[str, Any]], str] | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Protect a sync or async MCP tool with workspace scope checks and signed human confirmation.

    When the wrapped tool is invoked without a non-empty `confirmation_token`, the underlying
    function does NOT execute; instead, a structured confirmation challenge dictionary is
    returned. When invoked again with `confirmation_token`, the signature, TTL, active
    workspace, actor identity, exact canonical arguments, and single-use nonce are verified
    before executing the tool.
    """

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        resolved_name = tool_name or fn.__name__
        sig = inspect.signature(fn)
        if token_param not in sig.parameters:
            raise ValueError(
                f"Guarded MCP tool {resolved_name!r} must accept a "
                f"{token_param!r} keyword parameter (defaulting to None)."
            )

        def _precheck(
            args: tuple[Any, ...], kwargs: dict[str, Any]
        ) -> tuple[dict[str, Any] | None, tuple[Any, ...], dict[str, Any]]:
            ctx = context_getter()
            token, payload_args = _bind_clean_arguments(sig, args, kwargs, token_param=token_param)

            req_ws_raw = payload_args.get(workspace_param)
            req_ws = req_ws_raw if isinstance(req_ws_raw, str) else None
            pinned_ws = enforce_active_workspace(
                ctx,
                requested_workspace_id=req_ws,
                override_stale_memory=override_stale_memory,
                required_permission=required_permission,
                policy=policy,
            )

            call_kwargs = dict(kwargs)
            if workspace_param in sig.parameters:
                payload_args[workspace_param] = pinned_ws
                if workspace_param in call_kwargs or override_stale_memory:
                    call_kwargs[workspace_param] = pinned_ws

            if token is None:
                challenge = manager.issue(
                    tool_name=resolved_name,
                    arguments=payload_args,
                    workspace_id=pinned_ws,
                    actor_id=ctx.actor_id,
                )
                summary = _render_summary(resolved_name, payload_args, summary_builder)
                return challenge.to_mcp_response(summary=summary), args, call_kwargs

            manager.verify_and_redeem(
                token,
                tool_name=resolved_name,
                arguments=payload_args,
                workspace_id=pinned_ws,
                actor_id=ctx.actor_id,
            )
            return None, args, call_kwargs

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                challenge_resp, clean_args, clean_kwargs = _precheck(args, kwargs)
                if challenge_resp is not None:
                    return challenge_resp
                return await fn(*clean_args, **clean_kwargs)

            return async_wrapper

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            challenge_resp, clean_args, clean_kwargs = _precheck(args, kwargs)
            if challenge_resp is not None:
                return challenge_resp
            return fn(*clean_args, **clean_kwargs)

        return sync_wrapper

    return decorator
