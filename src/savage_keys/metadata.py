"""Non-secret credential lifecycle & AI governance metadata."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

VALID_SCOPE_TYPES = frozenset({"global", "owner", "asset"})
VALID_AI_ACCESS = frozenset(
    {"deny", "read_only", "plan_and_dry_run", "deploy_with_approval", "autonomous"}
)
DEFAULT_ALLOWED_ACTIONS = ("verify", "status", "plan", "dry_run")


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _parse_date(value: str | None) -> date | None:
    if not value:
        return None
    clean = value.strip()
    if not clean:
        return None
    try:
        return date.fromisoformat(clean[:10])
    except ValueError:
        return None


def make_scoped_key_name(
    base_key: str,
    *,
    owner_id: str | None = None,
    asset_id: str | None = None,
) -> str:
    """Build a deterministic storage key name scoped to an owner and/or asset."""
    clean_base = base_key.strip()
    if asset_id and owner_id:
        return f"{owner_id.strip()}__{asset_id.strip()}__{clean_base}"
    if owner_id:
        return f"{owner_id.strip()}__{clean_base}"
    return clean_base


@dataclass(frozen=True)
class CredentialPolicy:
    """Lifecycle, tenant scope, and AI governance policy for one credential key."""

    key: str
    updated_at: str | None = None
    expires_at: str | None = None
    rotation_interval_days: int | None = None
    auto_rotate: bool = False
    last_rotated_at: str | None = None
    scope_type: str = "global"
    owner_id: str | None = None
    asset_id: str | None = None
    ai_access: str = "plan_and_dry_run"
    allowed_actions: tuple[str, ...] = DEFAULT_ALLOWED_ACTIONS
    require_human_approval: bool = True
    cross_tenant_allowed: bool = False

    def evaluate(self, *, today: date | None = None, warn_days: int = 14) -> dict[str, Any]:
        """Compute days remaining, expiration status, and governance summary."""
        ref_today = today or datetime.now(UTC).date()
        exp_date = _parse_date(self.expires_at)
        days_remaining: int | None = None
        exp_status = "unset"
        rotation_due = False

        if exp_date is not None:
            days_remaining = (exp_date - ref_today).days
            if days_remaining < 0:
                exp_status = "expired"
                rotation_due = True
            elif days_remaining <= warn_days:
                exp_status = "expiring_soon"
                rotation_due = True
            else:
                exp_status = "ok"

        return {
            "key": self.key,
            "updated_at": self.updated_at,
            "expires_at": exp_date.isoformat() if exp_date else None,
            "rotation_interval_days": self.rotation_interval_days,
            "auto_rotate": self.auto_rotate,
            "last_rotated_at": self.last_rotated_at,
            "days_remaining": days_remaining,
            "expiration_status": exp_status,
            "rotation_due": rotation_due,
            "scope_type": self.scope_type,
            "owner_id": self.owner_id,
            "asset_id": self.asset_id,
            "ai_access": self.ai_access,
            "allowed_actions": list(self.allowed_actions),
            "require_human_approval": self.require_human_approval,
            "cross_tenant_allowed": self.cross_tenant_allowed,
        }

    @classmethod
    def from_dict(cls, key: str, raw: dict[str, Any]) -> CredentialPolicy:
        interval = raw.get("rotation_interval_days")
        parsed_interval = int(interval) if isinstance(interval, int) and interval > 0 else None

        scope_type = str(raw.get("scope_type") or "global").strip()
        if scope_type not in VALID_SCOPE_TYPES:
            scope_type = "global"

        ai_access = str(raw.get("ai_access") or "plan_and_dry_run").strip()
        if ai_access not in VALID_AI_ACCESS:
            ai_access = "plan_and_dry_run"

        raw_actions = raw.get("allowed_actions")
        if isinstance(raw_actions, list):
            actions = tuple(str(a).strip() for a in raw_actions if str(a).strip())
        else:
            actions = DEFAULT_ALLOWED_ACTIONS

        return cls(
            key=key,
            updated_at=str(raw.get("updated_at") or "").strip() or None,
            expires_at=str(raw.get("expires_at") or "").strip() or None,
            rotation_interval_days=parsed_interval,
            auto_rotate=bool(raw.get("auto_rotate", False)),
            last_rotated_at=str(raw.get("last_rotated_at") or "").strip() or None,
            scope_type=scope_type,
            owner_id=str(raw.get("owner_id") or "").strip() or None,
            asset_id=str(raw.get("asset_id") or "").strip() or None,
            ai_access=ai_access,
            allowed_actions=actions,
            require_human_approval=bool(raw.get("require_human_approval", True)),
            cross_tenant_allowed=bool(raw.get("cross_tenant_allowed", False)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "updated_at": self.updated_at,
            "expires_at": self.expires_at,
            "rotation_interval_days": self.rotation_interval_days,
            "auto_rotate": self.auto_rotate,
            "last_rotated_at": self.last_rotated_at,
            "scope_type": self.scope_type,
            "owner_id": self.owner_id,
            "asset_id": self.asset_id,
            "ai_access": self.ai_access,
            "allowed_actions": list(self.allowed_actions),
            "require_human_approval": self.require_human_approval,
            "cross_tenant_allowed": self.cross_tenant_allowed,
        }


class CredentialPolicyStore:
    """File-backed store for credential expiration, tenant scope & AI governance metadata."""

    def __init__(self, policy_file: Path) -> None:
        self.policy_file = Path(policy_file)

    def load_all(self) -> dict[str, CredentialPolicy]:
        if not self.policy_file.is_file():
            return {}
        try:
            raw = json.loads(self.policy_file.read_text(encoding="utf-8"))
        except Exception:
            return {}
        if not isinstance(raw, dict):
            return {}
        out: dict[str, CredentialPolicy] = {}
        for key, entry in raw.items():
            if isinstance(entry, dict) and str(key).strip():
                clean_key = str(key).strip()
                out[clean_key] = CredentialPolicy.from_dict(clean_key, entry)
        return out

    def _save_all(self, policies: dict[str, CredentialPolicy]) -> None:
        self.policy_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {k: v.to_dict() for k, v in sorted(policies.items())}
        tmp = self.policy_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self.policy_file)

    def get(self, key: str) -> CredentialPolicy:
        clean = key.strip()
        return self.load_all().get(clean, CredentialPolicy(key=clean))

    def upsert(
        self,
        key: str,
        *,
        rotation_interval_days: int | None = None,
        expires_at: str | None = None,
        clear_expiry: bool = False,
        auto_rotate: bool | None = None,
        mark_rotated: bool = False,
        scope_type: str | None = None,
        owner_id: str | None = None,
        asset_id: str | None = None,
        clear_scope: bool = False,
        ai_access: str | None = None,
        allowed_actions: list[str] | tuple[str, ...] | None = None,
        require_human_approval: bool | None = None,
        cross_tenant_allowed: bool | None = None,
        today: date | None = None,
    ) -> CredentialPolicy:
        """Create or update lifecycle + AI governance policy for ``key``."""
        clean = key.strip()
        if not clean:
            raise ValueError("Credential key name cannot be empty")

        policies = self.load_all()
        existing = policies.get(clean, CredentialPolicy(key=clean))
        now_iso = _utc_now_iso()
        ref_today = today or datetime.now(UTC).date()

        next_interval = existing.rotation_interval_days
        if clear_expiry:
            next_interval = None
        elif rotation_interval_days is not None:
            if rotation_interval_days <= 0:
                raise ValueError("rotation_interval_days must be greater than 0")
            next_interval = int(rotation_interval_days)

        next_expires = existing.expires_at
        if clear_expiry:
            next_expires = None
        elif expires_at is not None and expires_at.strip():
            parsed = _parse_date(expires_at)
            if parsed is None:
                raise ValueError(f"Invalid expires_at date {expires_at!r}; expected YYYY-MM-DD")
            next_expires = parsed.isoformat()
        elif rotation_interval_days is not None or (mark_rotated and next_interval is not None):
            assert next_interval is not None
            next_expires = (ref_today + timedelta(days=next_interval)).isoformat()

        next_auto = existing.auto_rotate if auto_rotate is None else bool(auto_rotate)
        next_rotated = now_iso if mark_rotated else existing.last_rotated_at

        next_scope = existing.scope_type
        next_owner = existing.owner_id
        next_asset = existing.asset_id
        if clear_scope:
            next_scope = "global"
            next_owner = None
            next_asset = None
        else:
            if scope_type is not None:
                if scope_type not in VALID_SCOPE_TYPES:
                    raise ValueError(f"Invalid scope_type: {scope_type!r}")
                next_scope = scope_type
            if owner_id is not None:
                next_owner = owner_id.strip() or None
            if asset_id is not None:
                next_asset = asset_id.strip() or None
            if next_scope == "global":
                next_owner = None
                next_asset = None
            elif next_scope == "owner":
                next_asset = None

        next_ai_access = existing.ai_access
        if ai_access is not None:
            if ai_access not in VALID_AI_ACCESS:
                raise ValueError(f"Invalid ai_access: {ai_access!r}")
            next_ai_access = ai_access

        next_actions = existing.allowed_actions
        if allowed_actions is not None:
            next_actions = tuple(str(a).strip() for a in allowed_actions if str(a).strip())

        next_human = (
            existing.require_human_approval
            if require_human_approval is None
            else bool(require_human_approval)
        )
        next_cross = (
            existing.cross_tenant_allowed
            if cross_tenant_allowed is None
            else bool(cross_tenant_allowed)
        )

        updated = CredentialPolicy(
            key=clean,
            updated_at=now_iso if (mark_rotated or existing.updated_at is None) else existing.updated_at,
            expires_at=next_expires,
            rotation_interval_days=next_interval,
            auto_rotate=next_auto,
            last_rotated_at=next_rotated,
            scope_type=next_scope,
            owner_id=next_owner,
            asset_id=next_asset,
            ai_access=next_ai_access,
            allowed_actions=next_actions,
            require_human_approval=next_human,
            cross_tenant_allowed=next_cross,
        )
        policies[clean] = updated
        self._save_all(policies)
        return updated

    def delete(self, key: str) -> bool:
        clean = key.strip()
        policies = self.load_all()
        if clean not in policies:
            return False
        del policies[clean]
        self._save_all(policies)
        return True
