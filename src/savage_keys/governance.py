"""AI governance & per-tenant/per-asset credential isolation contracts."""

from __future__ import annotations

from dataclasses import dataclass

from .metadata import CredentialPolicy

READ_ACTIONS = frozenset({"verify", "status", "health_check", "check"})
PLAN_ACTIONS = frozenset({"verify", "status", "health_check", "check", "plan", "dry_run"})
MUTATING_ACTIONS = frozenset(
    {
        "deploy",
        "deploy_cloudrun",
        "sync_cloudflare",
        "dns_write",
        "push_https",
        "push_stdin",
        "exec",
        "delete_key",
        "rotate_key",
        "reveal_bank_details",
        "reveal_pii",
    }
)


class GovernanceViolationError(PermissionError):
    """Raised when an AI or caller violates tenant, asset, or approval boundaries."""


@dataclass(frozen=True)
class AIGovernanceDecision:
    """Explicit authorization verdict for an AI credential/action request."""

    allowed: bool
    requires_approval: bool
    reason: str
    key: str
    target_owner_id: str | None
    target_asset_id: str | None
    action: str


def authorize_ai_credential_use(
    policy: CredentialPolicy,
    *,
    target_owner_id: str | None = None,
    target_asset_id: str | None = None,
    action: str,
    human_approved: bool = False,
) -> AIGovernanceDecision:
    """Evaluate whether an actor may consume ``policy.key`` for the given target & action."""
    clean_action = action.strip()

    if policy.ai_access == "deny":
        return AIGovernanceDecision(
            allowed=False,
            requires_approval=False,
            reason=f"AI access is denied for credential '{policy.key}'.",
            key=policy.key,
            target_owner_id=target_owner_id,
            target_asset_id=target_asset_id,
            action=clean_action,
        )

    if (
        policy.scope_type in ("owner", "asset")
        and policy.owner_id
        and not policy.cross_tenant_allowed
        and target_owner_id != policy.owner_id
    ):
        return AIGovernanceDecision(
            allowed=False,
            requires_approval=False,
            reason=(
                f"Tenant boundary violation: '{policy.key}' is locked to owner '{policy.owner_id}', "
                f"cannot be used for '{target_owner_id}'."
            ),
            key=policy.key,
            target_owner_id=target_owner_id,
            target_asset_id=target_asset_id,
            action=clean_action,
        )

    if policy.scope_type == "asset" and policy.asset_id and target_asset_id != policy.asset_id:
        return AIGovernanceDecision(
            allowed=False,
            requires_approval=False,
            reason=(
                f"Asset boundary violation: '{policy.key}' is locked to asset '{policy.asset_id}', "
                f"cannot be used for '{target_asset_id}'."
            ),
            key=policy.key,
            target_owner_id=target_owner_id,
            target_asset_id=target_asset_id,
            action=clean_action,
        )

    if policy.ai_access == "read_only" and clean_action not in READ_ACTIONS:
        return AIGovernanceDecision(
            allowed=False,
            requires_approval=False,
            reason=f"AI access tier 'read_only' blocks action '{clean_action}'.",
            key=policy.key,
            target_owner_id=target_owner_id,
            target_asset_id=target_asset_id,
            action=clean_action,
        )

    if policy.ai_access == "plan_and_dry_run" and clean_action not in PLAN_ACTIONS:
        return AIGovernanceDecision(
            allowed=False,
            requires_approval=False,
            reason=f"AI access tier 'plan_and_dry_run' blocks mutating action '{clean_action}'.",
            key=policy.key,
            target_owner_id=target_owner_id,
            target_asset_id=target_asset_id,
            action=clean_action,
        )

    if policy.allowed_actions and clean_action not in policy.allowed_actions:
        return AIGovernanceDecision(
            allowed=False,
            requires_approval=False,
            reason=f"Action '{clean_action}' is not in allowed_actions {list(policy.allowed_actions)}.",
            key=policy.key,
            target_owner_id=target_owner_id,
            target_asset_id=target_asset_id,
            action=clean_action,
        )

    is_mutating = clean_action in MUTATING_ACTIONS
    needs_approval = is_mutating and (
        policy.require_human_approval or policy.ai_access == "deploy_with_approval"
    )
    if needs_approval and not human_approved:
        return AIGovernanceDecision(
            allowed=False,
            requires_approval=True,
            reason=(
                f"Human approval required before AI executes '{clean_action}' "
                f"using credential '{policy.key}'."
            ),
            key=policy.key,
            target_owner_id=target_owner_id,
            target_asset_id=target_asset_id,
            action=clean_action,
        )

    return AIGovernanceDecision(
        allowed=True,
        requires_approval=False,
        reason="Authorized",
        key=policy.key,
        target_owner_id=target_owner_id,
        target_asset_id=target_asset_id,
        action=clean_action,
    )
