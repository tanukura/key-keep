"""Tests for stdlib-only isolation, AEAD vault, OS store abstraction, and AI governance."""

from __future__ import annotations

import ast
import os
import sys
from datetime import date
from pathlib import Path

import pytest

from savage_keys import (
    CredentialPolicyStore,
    KeyringVault,
    MissingCredentialError,
    authorize_ai_credential_use,
    check_keys,
    ensure_secret,
    ephemeral_env,
    validate_key_name,
)
from savage_keys.aead import delete_aead_store, list_aead_keys, read_aead_store, write_aead_store


def test_package_has_zero_third_party_dependencies() -> None:
    """Verify every module under `savage_keys` imports only Python stdlib + relative modules."""
    pkg_dir = Path(__file__).resolve().parent.parent / "src" / "savage_keys"
    stdlib = sys.stdlib_module_names
    for py_file in pkg_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib or top == "savage_keys", (
                        f"Non-stdlib import {alias.name} in {py_file.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                assert top in stdlib or top == "savage_keys", (
                    f"Non-stdlib import {node.module} in {py_file.name}"
                )


def test_validate_key_name_is_api_agnostic_and_safe() -> None:
    assert validate_key_name("  OPENAI_API_KEY ") == "OPENAI_API_KEY"
    assert validate_key_name("stripe.live/secret:v2") == "stripe.live/secret:v2"
    for bad in ("", "   ", "../escape", "/abs/path", "has spaces", "bad;cmd"):
        with pytest.raises(ValueError):
            validate_key_name(bad)


def test_aead_roundtrip_aad_tamper_and_key_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SAVAGE_VAULT_MASTER_KEY", "test-master-secret")
    assert write_aead_store(tmp_path, "my-app", "ANY_VENDOR_KEY", "sec-abc-999")
    assert write_aead_store(tmp_path, "my-app", "WEBHOOK_SECRET", "whsec-111")
    assert list_aead_keys(tmp_path, "my-app") == ["ANY_VENDOR_KEY", "WEBHOOK_SECRET"]
    assert read_aead_store(tmp_path, "my-app", "ANY_VENDOR_KEY") == "sec-abc-999"
    # AAD prevents cross-service decryption
    assert read_aead_store(tmp_path, "other-app", "ANY_VENDOR_KEY") is None

    raw = (tmp_path / "vault.enc.json").read_text(encoding="utf-8")
    assert "sec-abc-999" not in raw
    assert "whsec-111" not in raw

    assert delete_aead_store(tmp_path, "my-app", "ANY_VENDOR_KEY")
    assert read_aead_store(tmp_path, "my-app", "ANY_VENDOR_KEY") is None
    assert list_aead_keys(tmp_path, "my-app") == ["WEBHOOK_SECRET"]


def test_vault_crud_prompt_and_ephemeral_env_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SAVAGE_VAULT_MASTER_KEY", "vault-test-key")
    monkeypatch.delenv("STRIPE_KEY", raising=False)
    monkeypatch.delenv("CUSTOM_API_TOKEN", raising=False)

    vault = KeyringVault(
        service="agnostic-app",
        os_secrets_dir=tmp_path / "os_secrets",
        shared_vault_dir=tmp_path / "shared_vault",
        use_os_native=False,
        allow_env=False,
    )

    before = check_keys(["STRIPE_KEY", "CUSTOM_API_TOKEN"], store=vault)
    assert not before.all_present
    assert before.missing_keys == ["STRIPE_KEY", "CUSTOM_API_TOKEN"]

    with pytest.raises(MissingCredentialError):
        ensure_secret("STRIPE_KEY", store=vault, prompt_if_missing=False)

    val = ensure_secret(
        "STRIPE_KEY",
        store=vault,
        prompt_if_missing=True,
        prompt_fn=lambda k: f"sk_test_{k}",
    )
    assert val == "sk_test_STRIPE_KEY"
    assert vault.list_keys() == ["STRIPE_KEY"]

    with ephemeral_env(
        ["STRIPE_KEY"],
        store=vault,
        env_map={"STRIPE_KEY": "HOSTED_PAYMENT_KEY"},
        mutate_os_environ=True,
    ) as injected:
        assert injected == {"HOSTED_PAYMENT_KEY": "sk_test_STRIPE_KEY"}
        assert os.environ["HOSTED_PAYMENT_KEY"] == "sk_test_STRIPE_KEY"

    assert "HOSTED_PAYMENT_KEY" not in os.environ
    assert vault.delete("STRIPE_KEY")
    assert not vault.exists("STRIPE_KEY")


def test_policy_and_ai_governance_enforcement(tmp_path: Path) -> None:
    store = CredentialPolicyStore(tmp_path / "policies.json")
    pol = store.upsert(
        "tenant-a__web__CUSTOM_API_KEY",
        rotation_interval_days=30,
        mark_rotated=True,
        scope_type="asset",
        owner_id="tenant-a",
        asset_id="web",
        ai_access="deploy_with_approval",
        allowed_actions=["status", "push_https", "exec"],
        require_human_approval=True,
        today=date(2026, 11, 21),
    )
    assert pol.evaluate(today=date(2026, 11, 21))["days_remaining"] == 30

    assert authorize_ai_credential_use(
        pol, target_owner_id="tenant-a", target_asset_id="web", action="status"
    ).allowed
    assert not authorize_ai_credential_use(
        pol, target_owner_id="tenant-b", target_asset_id="web", action="status"
    ).allowed
    needs_hum = authorize_ai_credential_use(
        pol, target_owner_id="tenant-a", target_asset_id="web", action="push_https", human_approved=False
    )
    assert not needs_hum.allowed and needs_hum.requires_approval
    assert authorize_ai_credential_use(
        pol, target_owner_id="tenant-a", target_asset_id="web", action="push_https", human_approved=True
    ).allowed
