"""Tests for stdlib-only isolation, AEAD vault, OS store abstraction, and AI governance."""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
import sys
from datetime import date
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from savage_keys import (
    CredentialPolicyStore,
    KeyringVault,
    MissingCredentialError,
    active_cipher_info,
    authorize_ai_credential_use,
    check_keys,
    ensure_secret,
    ephemeral_env,
    validate_key_name,
)
from savage_keys.aead import (
    aead_decrypt,
    aead_encrypt,
    delete_aead_store,
    get_master_key,
    list_aead_keys,
    read_aead_store,
    write_aead_store,
)


def test_package_has_zero_required_third_party_dependencies() -> None:
    """Verify every module imports only stdlib/relative, except optional `cryptography` in aead.py."""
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
                if py_file.name == "aead.py" and top == "cryptography":
                    continue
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


def test_vetted_chacha20_hkdf_fallback_and_legacy_pbkdf2_decrypt(tmp_path: Path) -> None:
    master = hashlib.sha256(b"high-entropy-master").digest()

    # 1. Vetted ChaCha20-Poly1305 + HKDF-SHA256 when cryptography is present
    info = active_cipher_info()
    assert info["vetted_aead"] is True
    assert info["kdf"] == "hkdf-sha256"
    rec_v2 = aead_encrypt(master, "chacha-secret", "svc:K1")
    assert rec_v2["alg"] == "chacha20-poly1305"
    assert rec_v2["kdf"] == "hkdf-sha256"
    assert aead_decrypt(master, rec_v2, "svc:K1") == "chacha-secret"
    assert aead_decrypt(master, rec_v2, "wrong:K1") is None

    # 2. Stdlib HMAC-SHA256-CTR + HKDF-SHA256 fallback works seamlessly without cryptography
    with patch("savage_keys.aead._load_chacha20_poly1305", return_value=None):
        rec_fb = aead_encrypt(master, "stdlib-secret", "svc:K2")
        assert rec_fb["alg"] == "hmac-sha256-ctr"
        assert rec_fb["kdf"] == "hkdf-sha256"
        assert aead_decrypt(master, rec_fb, "svc:K2") == "stdlib-secret"

    # 3. Legacy v1 PBKDF2 record still decrypts transparently
    import base64
    from savage_keys.aead import LEGACY_PBKDF2_ITERATIONS, _keystream

    salt = b"0123456789abcdef"
    nonce = b"fedcba9876543210"
    derived = hashlib.pbkdf2_hmac("sha256", master, salt, LEGACY_PBKDF2_ITERATIONS, dklen=64)
    pt = b"legacy-val"
    ct = bytes(a ^ b for a, b in zip(pt, _keystream(derived[:32], nonce, len(pt))))
    tag = hmac.new(derived[32:], b"svc:LEG" + nonce + ct, hashlib.sha256).hexdigest()
    legacy_rec = {
        "s": base64.b64encode(salt).decode("ascii"),
        "n": base64.b64encode(nonce).decode("ascii"),
        "c": base64.b64encode(ct).decode("ascii"),
        "t": tag,
    }
    assert aead_decrypt(master, legacy_rec, "svc:LEG") == "legacy-val"


def test_env_does_not_override_stored_key_and_master_key_file_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SAVAGE_VAULT_MASTER_KEY", raising=False)
    with pytest.raises(RuntimeError):
        get_master_key(tmp_path / "strict", allow_key_file=False)

    monkeypatch.setenv("SAVAGE_VAULT_MASTER_KEY", "vault-env-master")
    monkeypatch.setenv("MY_API_KEY", "hijacked-env-value")

    # Default KeyringVault has allow_env=False and env_precedence="vault_first"
    vault_strict = KeyringVault(
        service="env-test",
        os_secrets_dir=tmp_path / "os_secrets",
        shared_vault_dir=tmp_path / "shared_vault",
        use_os_native=False,
        use_systemd_creds=False,
    )
    assert vault_strict.allow_env is False
    assert vault_strict.get("MY_API_KEY") is None  # Env ignored!

    vault_strict.set("MY_API_KEY", "stored-vault-value")
    # Even when allow_env=True (with default vault_first), stored vault wins over env
    vault_opt_in = KeyringVault(
        service="env-test",
        os_secrets_dir=tmp_path / "os_secrets",
        shared_vault_dir=tmp_path / "shared_vault",
        use_os_native=False,
        use_systemd_creds=False,
        allow_env=True,
    )
    assert vault_opt_in.get("MY_API_KEY") == "stored-vault-value"
    assert vault_opt_in.lookup("MY_API_KEY").source == "os-encrypted-vault:env-test"


def test_systemd_creds_backend_integration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from savage_keys import backends

    monkeypatch.setenv("SAVAGE_VAULT_MASTER_KEY", "sc-test-master")
    creds_dir = tmp_path / "credstore.encrypted"
    stored_blobs: dict[str, str] = {}

    def fake_sc_run(cmd, **kwargs):
        proc = MagicMock()
        if cmd[1] == "encrypt":
            out_file = Path(cmd[-1])
            name_arg = next(c for c in cmd if c.startswith("--name=")).split("=", 1)[1]
            stored_blobs[name_arg] = kwargs["input"]
            out_file.write_bytes(b"SYSTEMD-CRED-BLOB")
            proc.returncode = 0
            proc.stdout = ""
        elif cmd[1] == "decrypt":
            name_arg = next(c for c in cmd if c.startswith("--name=")).split("=", 1)[1]
            proc.returncode = 0 if name_arg in stored_blobs else 1
            proc.stdout = stored_blobs.get(name_arg, "")
        return proc

    with patch.object(backends.sys, "platform", "linux"), patch.object(
        backends.shutil, "which", side_effect=lambda name: "/usr/bin/systemd-creds" if name == "systemd-creds" else None
    ), patch.object(backends.subprocess, "run", side_effect=fake_sc_run):
        assert backends.systemd_creds_available()
        vault = KeyringVault(
            service="vps-app",
            os_secrets_dir=tmp_path / "os_secrets",
            shared_vault_dir=tmp_path / "shared_vault",
            systemd_creds_dir=creds_dir,
            use_os_native=False,
            use_systemd_creds=True,
            use_shared_vault=False,
        )
        res = vault.set("PROD_DB_URL", "postgres://db.internal/app", share_globally=False)
        assert res.ok
        assert any(b.startswith("systemd-creds") for b in res.backends)
        assert (creds_dir / "vps-app__PROD_DB_URL.cred").is_file()
        assert json.loads((tmp_path / "os_secrets" / "vault.enc.json").read_text())["vps-app"]["PROD_DB_URL"]["alg"] == "chacha20-poly1305"
        assert vault.list_keys() == ["PROD_DB_URL"]

        # Verify decryption goes straight through systemd-creds
        lookup = vault.lookup("PROD_DB_URL")
        assert lookup.value == "postgres://db.internal/app"
        assert lookup.source == "systemd-creds:vps-app"
        assert vault.delete("PROD_DB_URL")
        assert not (creds_dir / "vps-app__PROD_DB_URL.cred").exists()
