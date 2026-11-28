"""Unified SecretStore protocol and KeyringVault implementation."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable

from .aead import (
    delete_aead_store,
    list_aead_keys,
    read_aead_store,
    validate_key_name,
    write_aead_store_result,
)
from .backends import (
    default_os_secrets_dir,
    default_shared_vault_dir,
    default_systemd_creds_dir,
    describe_platform_storage,
    linux_secret_delete,
    linux_secret_get,
    linux_secret_set,
    mac_keychain_delete,
    mac_keychain_get,
    mac_keychain_set,
    systemd_creds_delete,
    systemd_creds_get,
    systemd_creds_list_keys,
    systemd_creds_set_with_error,
    win_cred_delete,
    win_cred_get,
    win_cred_list_keys,
    win_cred_set,
)

DEFAULT_SERVICE = "savage-keys"
SHARED_VAULT_SERVICE = "savage-vault:global"
_CI_ENV_MARKERS = (
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "BUILDKITE",
    "CIRCLECI",
    "TRAVIS",
    "JENKINS_URL",
    "TF_BUILD",
    "AZURE_PIPELINES",
    "BITBUCKET_PIPELINE_UUID",
    "DRONE",
    "WOODPECKER_CI",
)


def is_ci_environment(env: dict[str, str] | os._Environ[str] | None = None) -> bool:
    """Return True when running inside a standard CI/CD pipeline environment."""
    source = os.environ if env is None else env
    for var in _CI_ENV_MARKERS:
        raw = (source.get(var) or "").strip().lower()
        if raw and raw not in {"0", "false", "no", "off"}:
            return True
    return False


@dataclass(frozen=True)
class StoreResult:
    """Result of storing a secret; never includes the secret value itself."""

    ok: bool
    key: str
    backends: tuple[str, ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class SecretLookup:
    """Metadata + value returned from a secret lookup."""

    key: str
    value: str | None
    source: str | None = None

    @property
    def found(self) -> bool:
        return bool(self.value)


@runtime_checkable
class SecretStore(Protocol):
    """Protocol for pluggable API-agnostic credential stores."""

    def get(self, key: str) -> str | None: ...
    def set(self, key: str, value: str) -> StoreResult: ...
    def delete(self, key: str) -> bool: ...
    def exists(self, key: str) -> bool: ...
    def list_keys(self) -> list[str]: ...
    def describe(self) -> dict[str, object]: ...


@dataclass
class KeyringVault:
    """OS-native Credential Manager + systemd-creds + HKDF/ChaCha20-Poly1305 vault.

    Security defaults (fail-closed):
    - ``allow_master_key_file=False`` refuses co-located ``.master.key`` files; store
      secrets in OS Credential Manager / ``systemd-creds`` or supply ``SAVAGE_VAULT_MASTER_KEY``.
    - ``require_vetted_aead=True`` requires ``ChaCha20-Poly1305`` via ``cryptography`` for AEAD
      vault writes instead of silently falling back to stdlib HMAC/SHA-256 CTR.
    - ``allow_env=None`` auto-enables process environment fallback inside CI pipelines
      (with ``env_precedence="vault_first"`` so stored keys still win) and disables ambient
      env lookup elsewhere unless ``allow_env=True`` is explicitly set.
    - ``env_precedence="vault_first"`` ensures even with env fallback enabled, stored
      credentials win unless ``env_precedence="env_first"`` is requested.
    - On Linux, ``systemd-creds`` uses ``--user`` automatically on systemd >= 256 for
      unprivileged users and reports explicit errors rather than silently falling back.
    """

    service: str = DEFAULT_SERVICE
    fallback_services: tuple[str, ...] = (SHARED_VAULT_SERVICE,)
    os_secrets_dir: Path | None = None
    shared_vault_dir: Path | None = None
    systemd_creds_dir: Path | None = None
    use_os_native: bool = True
    use_systemd_creds: bool = True
    systemd_creds_key_mode: str = "auto"
    use_shared_vault: bool = True
    allow_env: bool | None = None
    env_precedence: Literal["vault_first", "env_first"] = "vault_first"
    allow_master_key_file: bool = False
    require_vetted_aead: bool = True
    _resolved_os_dir: Path = field(init=False, repr=False)
    _resolved_shared_dir: Path = field(init=False, repr=False)
    _resolved_sc_dir: Path = field(init=False, repr=False)
    _resolved_allow_env: bool = field(init=False, repr=False)
    _env_auto_ci: bool = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._resolved_os_dir = self.os_secrets_dir or default_os_secrets_dir(self.service)
        self._resolved_shared_dir = self.shared_vault_dir or default_shared_vault_dir()
        self._resolved_sc_dir = self.systemd_creds_dir or default_systemd_creds_dir(self.service)
        if self.allow_env is None:
            ci = is_ci_environment()
            self._resolved_allow_env = ci
            self._env_auto_ci = ci
        else:
            self._resolved_allow_env = bool(self.allow_env)
            self._env_auto_ci = False

    @property
    def effective_allow_env(self) -> bool:
        """Whether environment fallback is currently active (explicit or CI auto-detected)."""
        return self._resolved_allow_env

    def _lookup_env(self, clean_key: str) -> SecretLookup | None:
        if not self._resolved_allow_env:
            return None
        env_val = (os.environ.get(clean_key) or "").strip()
        if env_val:
            return SecretLookup(key=clean_key, value=env_val, source="process-env")
        return None

    def lookup(self, key: str) -> SecretLookup:
        """Look up ``key`` cleanly (stored backends before env by default).

        Raises ``MissingCryptoBackendError`` / ``VaultIntegrityError`` / ``VaultError`` when
        an encrypted vault entry exists on disk but cannot be decrypted (never masks cipher
        or dependency failures as a missing key).
        """
        try:
            clean = validate_key_name(key)
        except ValueError:
            return SecretLookup(key="", value=None, source=None)

        if self._resolved_allow_env and self.env_precedence == "env_first":
            hit = self._lookup_env(clean)
            if hit is not None:
                return hit

        services_to_check = tuple(dict.fromkeys([self.service, *self.fallback_services]))
        if self.use_os_native:
            getters = (
                ("windows-credential-manager", win_cred_get),
                ("macos-keychain", mac_keychain_get),
                ("linux-secretservice", linux_secret_get),
            )
            for svc in services_to_check:
                for source_name, getter in getters:
                    val = getter(svc, clean)
                    if val:
                        return SecretLookup(key=clean, value=val, source=f"{source_name}:{svc}")

        if self.use_systemd_creds:
            for svc in services_to_check:
                val = systemd_creds_get(svc, clean, creds_dir=self._resolved_sc_dir)
                if val:
                    return SecretLookup(key=clean, value=val, source=f"systemd-creds:{svc}")

        val = read_aead_store(
            self._resolved_os_dir,
            self.service,
            clean,
            allow_key_file=self.allow_master_key_file,
        )
        if val:
            return SecretLookup(key=clean, value=val, source=f"os-encrypted-vault:{self.service}")

        if self.use_shared_vault:
            for svc in (SHARED_VAULT_SERVICE, self.service):
                val = read_aead_store(
                    self._resolved_shared_dir,
                    svc,
                    clean,
                    allow_key_file=self.allow_master_key_file,
                )
                if val:
                    return SecretLookup(key=clean, value=val, source=f"shared-aead-vault:{svc}")

        if self._resolved_allow_env and self.env_precedence == "vault_first":
            hit = self._lookup_env(clean)
            if hit is not None:
                return hit

        return SecretLookup(key=clean, value=None, source=None)

    def get(self, key: str) -> str | None:
        """Return secret value or ``None`` if absent."""
        return self.lookup(key).value

    def exists(self, key: str) -> bool:
        """Check whether ``key`` exists in any configured backend."""
        return self.lookup(key).found

    def list_keys(self) -> list[str]:
        """Return sorted list of key names across configured vaults (never values)."""
        keys: set[str] = set()
        if self.use_os_native:
            for svc in (self.service, *self.fallback_services):
                keys.update(win_cred_list_keys(svc))
        if self.use_systemd_creds:
            for svc in (self.service, *self.fallback_services):
                keys.update(systemd_creds_list_keys(svc, creds_dir=self._resolved_sc_dir))
        keys.update(list_aead_keys(self._resolved_os_dir, self.service))
        if self.use_shared_vault:
            for svc in (SHARED_VAULT_SERVICE, self.service):
                keys.update(list_aead_keys(self._resolved_shared_dir, svc))
        return sorted(keys)

    def set(self, key: str, value: str, *, share_globally: bool = True) -> StoreResult:
        """Store ``key`` into OS native keyring, systemd-creds (Linux), and/or AEAD vault."""
        try:
            clean_key = validate_key_name(key)
        except ValueError as exc:
            return StoreResult(ok=False, key=key.strip(), error=str(exc))
        clean_val = value.strip()
        if not clean_val:
            return StoreResult(ok=False, key=clean_key, error="Secret value cannot be empty")

        backends: list[str] = []
        errors: list[str] = []
        if self.use_os_native:
            if win_cred_set(self.service, clean_key, clean_val, comment=f"{self.service} secret"):
                backends.append("windows-credential-manager")
            if mac_keychain_set(self.service, clean_key, clean_val):
                backends.append("macos-keychain")
            if linux_secret_set(self.service, clean_key, clean_val):
                backends.append("linux-secretservice")

        if self.use_systemd_creds:
            sc_ok, sc_err = systemd_creds_set_with_error(
                self.service,
                clean_key,
                clean_val,
                creds_dir=self._resolved_sc_dir,
                with_key=self.systemd_creds_key_mode,
            )
            if sc_ok:
                backends.append(f"systemd-creds:{self.systemd_creds_key_mode}")
            elif sc_err:
                errors.append(f"systemd-creds: {sc_err}")

        os_ok, os_err = write_aead_store_result(
            self._resolved_os_dir,
            self.service,
            clean_key,
            clean_val,
            allow_key_file=self.allow_master_key_file,
            require_vetted_aead=self.require_vetted_aead,
        )
        if os_ok:
            backends.append("os-encrypted-vault")
        elif os_err:
            errors.append(f"os-encrypted-vault: {os_err}")

        if self.use_shared_vault and share_globally:
            sh_ok, sh_err = write_aead_store_result(
                self._resolved_shared_dir,
                SHARED_VAULT_SERVICE,
                clean_key,
                clean_val,
                allow_key_file=self.allow_master_key_file,
                require_vetted_aead=self.require_vetted_aead,
            )
            if sh_ok:
                backends.append("shared-aead-vault")
            elif sh_err:
                errors.append(f"shared-aead-vault: {sh_err}")

        if not backends:
            detail = "; ".join(dict.fromkeys(errors))
            return StoreResult(
                ok=False,
                key=clean_key,
                error=detail or "No secret storage backend succeeded",
            )
        return StoreResult(ok=True, key=clean_key, backends=tuple(backends))

    def delete(self, key: str, *, include_shared: bool = True) -> bool:
        """Delete ``key`` from all configured storage backends."""
        try:
            clean = validate_key_name(key)
        except ValueError:
            return False

        removed = False
        if self.use_os_native:
            removed = win_cred_delete(self.service, clean) or removed
            removed = mac_keychain_delete(self.service, clean) or removed
            removed = linux_secret_delete(self.service, clean) or removed

        if self.use_systemd_creds:
            removed = (
                systemd_creds_delete(self.service, clean, creds_dir=self._resolved_sc_dir) or removed
            )

        removed = delete_aead_store(self._resolved_os_dir, self.service, clean) or removed
        if self.use_shared_vault and include_shared:
            removed = delete_aead_store(self._resolved_shared_dir, SHARED_VAULT_SERVICE, clean) or removed
        return removed

    def describe(self) -> dict[str, object]:
        """Return non-sensitive metadata describing active credential storage & cipher posture."""
        info = describe_platform_storage(
            service=self.service,
            os_secrets_dir=self._resolved_os_dir,
            shared_vault_dir=self._resolved_shared_dir,
            systemd_creds_dir=self._resolved_sc_dir,
        )
        info["allow_env"] = self._resolved_allow_env
        info["allow_env_auto_ci"] = self._env_auto_ci
        info["env_precedence"] = self.env_precedence
        info["allow_master_key_file"] = self.allow_master_key_file
        info["require_vetted_aead"] = self.require_vetted_aead
        return info
