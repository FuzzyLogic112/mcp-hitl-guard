"""Multi-tenant workspace pinning and Relationship-Based Access Control (ReBAC) guards."""

from __future__ import annotations

from collections.abc import Mapping, Set
from dataclasses import dataclass, field
from typing import Protocol


class ScopeSecurityError(Exception):
    """Base error raised on multi-tenant workspace or permission violations."""


class WorkspaceMismatchError(ScopeSecurityError):
    """Raised when an LLM tool call attempts to cross out of the caller's active workspace."""


class UnauthorizedActionError(ScopeSecurityError):
    """Raised when an actor lacks the required permission in the active workspace."""


@dataclass(frozen=True)
class ScopeContext:
    """Authenticated caller & active-workspace context derived from OAuth / session state."""

    actor_id: str
    active_workspace_id: str
    roles: frozenset[str] = field(default_factory=frozenset)
    scopes: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not self.actor_id.strip():
            raise ValueError("actor_id must be non-empty.")
        if not self.active_workspace_id.strip():
            raise ValueError("active_workspace_id must be non-empty.")


class AccessPolicy(Protocol):
    """Pluggable policy evaluator (Permit.io, OpenFGA, Cedar, or static RBAC/ReBAC)."""

    def is_allowed(self, context: ScopeContext, permission: str) -> bool:
        """Return True iff `context` grants `permission` within `context.active_workspace_id`."""


class StaticRolePolicy:
    """Deterministic role-and-scope evaluator suitable for standalone MCP servers and tests."""

    def __init__(self, role_permissions: Mapping[str, Set[str]]) -> None:
        self._role_permissions: dict[str, frozenset[str]] = {
            role: frozenset(perms) for role, perms in role_permissions.items()
        }

    def is_allowed(self, context: ScopeContext, permission: str) -> bool:
        if permission in context.scopes:
            return True
        for role in context.roles:
            granted = self._role_permissions.get(role, frozenset())
            if "*" in granted or permission in granted:
                return True
        return False


def enforce_active_workspace(
    context: ScopeContext,
    *,
    requested_workspace_id: str | None = None,
    override_stale_memory: bool = False,
    required_permission: str | None = None,
    policy: AccessPolicy | None = None,
) -> str:
    """Pin tool execution to `context.active_workspace_id` and verify action permissions.

    When `override_stale_memory=False` (default), a conflicting `requested_workspace_id`
    from older LLM chat turns raises `WorkspaceMismatchError`. When `True`, the active
    session workspace deterministically outranks stale conversation memory.
    """
    if (
        requested_workspace_id is not None
        and requested_workspace_id.strip()
        and requested_workspace_id != context.active_workspace_id
        and not override_stale_memory
    ):
        raise WorkspaceMismatchError(
            f"Tool requested workspace {requested_workspace_id!r}, "
            f"which conflicts with active workspace {context.active_workspace_id!r}."
        )

    if required_permission is not None:
        if policy is None:
            if required_permission not in context.scopes:
                raise UnauthorizedActionError(
                    f"Actor {context.actor_id!r} lacks scope {required_permission!r} "
                    f"in workspace {context.active_workspace_id!r}."
                )
        elif not policy.is_allowed(context, required_permission):
            raise UnauthorizedActionError(
                f"Actor {context.actor_id!r} is not permitted to perform "
                f"{required_permission!r} in workspace {context.active_workspace_id!r}."
            )

    return context.active_workspace_id
