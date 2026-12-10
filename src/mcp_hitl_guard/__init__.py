"""Stateless human-in-the-loop tokens, ReBAC scope guards, and safe tabular search for MCP."""

from mcp_hitl_guard.decorators import guard_mcp_write
from mcp_hitl_guard.scope import (
    AccessPolicy,
    ScopeContext,
    ScopeSecurityError,
    StaticRolePolicy,
    UnauthorizedActionError,
    WorkspaceMismatchError,
    enforce_active_workspace,
)
from mcp_hitl_guard.tabular import SafeTabularView, TabularSearchResult, sanitize_cell
from mcp_hitl_guard.tokens import (
    ConfirmationChallenge,
    ConfirmationError,
    ExpiredTokenError,
    InMemoryReplayStore,
    InvalidSignatureError,
    PayloadMismatchError,
    ReplayDetectedError,
    ReplayStore,
    SignedConfirmationManager,
    VerifiedConfirmation,
    canonical_args_digest,
)

__version__ = "0.2.0"

__all__ = [
    "AccessPolicy",
    "ConfirmationChallenge",
    "ConfirmationError",
    "ExpiredTokenError",
    "InMemoryReplayStore",
    "InvalidSignatureError",
    "PayloadMismatchError",
    "ReplayDetectedError",
    "ReplayStore",
    "SafeTabularView",
    "ScopeContext",
    "ScopeSecurityError",
    "SignedConfirmationManager",
    "StaticRolePolicy",
    "TabularSearchResult",
    "UnauthorizedActionError",
    "VerifiedConfirmation",
    "WorkspaceMismatchError",
    "__version__",
    "canonical_args_digest",
    "enforce_active_workspace",
    "guard_mcp_write",
    "sanitize_cell",
]
