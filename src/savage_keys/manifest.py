"""API-agnostic key manifest (`savage-keys.json`) for product repositories."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .aead import validate_key_name


@dataclass(frozen=True)
class KeySpec:
    """Declarative non-secret specification for one key used by a web/app product."""

    key: str
    required: bool = True
    env_var: str | None = None
    description: str = ""
    targets: tuple[str, ...] = ()
    rotation_interval_days: int | None = None

    @property
    def target_env_name(self) -> str:
        return self.env_var or self.key

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> KeySpec:
        key = validate_key_name(str(raw.get("key") or ""))
        env_var_raw = raw.get("env_var")
        env_var = validate_key_name(str(env_var_raw)) if env_var_raw else None
        raw_targets = raw.get("targets") or ()
        targets = tuple(str(t).strip() for t in raw_targets if str(t).strip())
        rot = raw.get("rotation_interval_days")
        rot_days = int(rot) if isinstance(rot, int) and rot > 0 else None
        return cls(
            key=key,
            required=bool(raw.get("required", True)),
            env_var=env_var,
            description=str(raw.get("description") or "").strip(),
            targets=targets,
            rotation_interval_days=rot_days,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "key": self.key,
            "required": self.required,
        }
        if self.env_var and self.env_var != self.key:
            out["env_var"] = self.env_var
        if self.description:
            out["description"] = self.description
        if self.targets:
            out["targets"] = list(self.targets)
        if self.rotation_interval_days is not None:
            out["rotation_interval_days"] = self.rotation_interval_days
        return out


@dataclass(frozen=True)
class KeyManifest:
    """Repository key manifest mapping any API/service keys cleanly without storing values."""

    app_name: str
    service: str
    keys: tuple[KeySpec, ...] = field(default_factory=tuple)

    @property
    def required_keys(self) -> list[str]:
        return [spec.key for spec in self.keys if spec.required]

    @property
    def all_keys(self) -> list[str]:
        return [spec.key for spec in self.keys]

    @property
    def env_map(self) -> dict[str, str]:
        return {spec.key: spec.target_env_name for spec in self.keys}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> KeyManifest:
        app_name = str(raw.get("app_name") or "savage-app").strip() or "savage-app"
        service = str(raw.get("service") or app_name).strip() or app_name
        raw_keys = raw.get("keys") or []
        specs = tuple(KeySpec.from_dict(item) for item in raw_keys if isinstance(item, dict))
        return cls(app_name=app_name, service=service, keys=specs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1",
            "app_name": self.app_name,
            "service": self.service,
            "keys": [spec.to_dict() for spec in self.keys],
        }

    @classmethod
    def load(cls, path: Path) -> KeyManifest:
        loaded = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Manifest at {path} must be a JSON object")
        return cls.from_dict(loaded)

    def save(self, path: Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, target)
        return target
