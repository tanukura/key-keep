"""Check-or-store credential workflows and ephemeral runtime env injection."""

from __future__ import annotations

import getpass
import os
import sys
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from .aead import validate_key_name
from .store import KeyringVault, SecretStore


class MissingCredentialError(RuntimeError):
    """Raised when a required credential is absent and cannot be prompted."""

    def __init__(self, missing_keys: list[str]) -> None:
        self.missing_keys = missing_keys
        joined = ", ".join(missing_keys)
        super().__init__(
            f"Missing credential(s): {joined}. "
            f"Store them with: savage-keys set <KEY_NAME>"
        )


@dataclass(frozen=True)
class CredentialStatus:
    """Presence metadata for a single credential key (never holds secret value)."""

    key: str
    present: bool
    source: str | None = None


@dataclass(frozen=True)
class CredentialCheckResult:
    """Aggregate credential check report."""

    statuses: tuple[CredentialStatus, ...]

    @property
    def all_present(self) -> bool:
        return all(item.present for item in self.statuses)

    @property
    def missing_keys(self) -> list[str]:
        return [item.key for item in self.statuses if not item.present]


def _default_prompt(key: str) -> str:
    return getpass.getpass(f"Enter value for credential '{key}' (input hidden): ").strip()


def check_keys(keys: Iterable[str], store: SecretStore | None = None) -> CredentialCheckResult:
    """Audit whether all ``keys`` exist in the credential store without exposing values."""
    vault = store or KeyringVault()
    statuses: list[CredentialStatus] = []
    seen: set[str] = set()
    for raw_key in keys:
        key = validate_key_name(raw_key)
        if key in seen:
            continue
        seen.add(key)
        if isinstance(vault, KeyringVault):
            found = vault.lookup(key)
            statuses.append(CredentialStatus(key=key, present=found.found, source=found.source))
        else:
            val = vault.get(key)
            statuses.append(
                CredentialStatus(key=key, present=bool(val), source="store" if val else None)
            )
    return CredentialCheckResult(statuses=tuple(statuses))


def ensure_secret(
    key: str,
    *,
    store: SecretStore | None = None,
    prompt_if_missing: bool = False,
    prompt_fn: Callable[[str], str] | None = None,
) -> str:
    """Return ``key`` from the credential store, or prompt & persist it when missing."""
    clean_key = validate_key_name(key)

    vault = store or KeyringVault()
    existing = vault.get(clean_key)
    if existing:
        return existing

    can_prompt = prompt_if_missing and (prompt_fn is not None or sys.stdin.isatty())
    if not can_prompt:
        raise MissingCredentialError([clean_key])

    chooser = prompt_fn or _default_prompt
    entered = chooser(clean_key).strip()
    if not entered:
        raise MissingCredentialError([clean_key])

    res = vault.set(clean_key, entered)
    if not res.ok:
        raise RuntimeError(f"Failed to store credential '{clean_key}': {res.error}")
    return entered


@contextmanager
def ephemeral_env(
    keys: Iterable[str],
    *,
    store: SecretStore | None = None,
    prompt_if_missing: bool = False,
    prompt_fn: Callable[[str], str] | None = None,
    mutate_os_environ: bool = False,
    env_map: dict[str, str] | None = None,
) -> Iterator[dict[str, str]]:
    """Inject resolved secrets strictly in-memory for the duration of a block.

    Yields a dict containing resolved ``{target_env_name: value}`` pairs (mapped via
    optional ``env_map`` if provided) so subprocesses receive them via
    ``env={**os.environ, **injected}`` without mutating global env or writing disk.
    """
    vault = store or KeyringVault()
    injected: dict[str, str] = {}
    missing: list[str] = []

    for raw_key in keys:
        key = validate_key_name(raw_key)
        target_name = (env_map or {}).get(key, key)
        if target_name in injected:
            continue
        try:
            injected[target_name] = ensure_secret(
                key,
                store=vault,
                prompt_if_missing=prompt_if_missing,
                prompt_fn=prompt_fn,
            )
        except MissingCredentialError:
            missing.append(key)

    if missing:
        raise MissingCredentialError(missing)

    previous: dict[str, str | None] = {}
    if mutate_os_environ:
        for k, v in injected.items():
            previous[k] = os.environ.get(k)
            os.environ[k] = v

    try:
        yield dict(injected)
    finally:
        injected.clear()
        if mutate_os_environ:
            for k, prev in previous.items():
                if prev is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = prev
