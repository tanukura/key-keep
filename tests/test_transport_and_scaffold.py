"""Tests for secure OS-to-hosted delivery transports, redaction, scaffolding & CLI."""

from __future__ import annotations

import http.server
import importlib.util
import json
import sys
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

from savage_keys import (
    KeyManifest,
    KeyringVault,
    cli,
    deliver_via_https,
    deliver_via_stdin_command,
    redact_text,
    run_with_ephemeral_env,
    scaffold_project,
    seal_payload,
    sign_request_headers,
    unseal_payload,
    validate_hosted_url,
    verify_request_signature,
)


def test_url_tls_policy_and_signature_verification() -> None:
    with pytest.raises(ValueError):
        validate_hosted_url("http://prod.example.com/keys")
    with pytest.raises(ValueError):
        validate_hosted_url("http://127.0.0.1:8080/keys", allow_insecure_local=False)

    assert (
        validate_hosted_url("http://127.0.0.1:8080/keys", allow_insecure_local=True)
        == "http://127.0.0.1:8080/keys"
    )
    assert validate_hosted_url("https://api.example.com/keys") == "https://api.example.com/keys"

    body = b'{"ok":true}'
    hdrs = sign_request_headers(body, "hmac-secret-1", timestamp=1_700_000_000, nonce="abc123")
    assert verify_request_signature(body, hdrs, "hmac-secret-1", now_ts=1_700_000_050)
    assert not verify_request_signature(body + b"x", hdrs, "hmac-secret-1", now_ts=1_700_000_050)
    assert not verify_request_signature(body, hdrs, "wrong-secret", now_ts=1_700_000_050)
    assert not verify_request_signature(body, hdrs, "hmac-secret-1", now_ts=1_700_001_000)

    sealed = seal_payload({"MY_KEY": "super-secret-value"}, "seal-key-xyz")
    assert "super-secret-value" not in json.dumps(sealed)
    assert unseal_payload(sealed, "seal-key-xyz") == {"MY_KEY": "super-secret-value"}
    with pytest.raises(ValueError):
        unseal_payload(sealed, "wrong-seal-key")


def test_deliver_via_https_signed_and_sealed_loopback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SAVAGE_VAULT_MASTER_KEY", "https-test-master")
    vault = KeyringVault(
        service="hosted-test",
        os_secrets_dir=tmp_path / "os_secrets",
        shared_vault_dir=tmp_path / "shared_vault",
        use_os_native=False,
        allow_env=False,
    )
    vault.set("ANY_THIRD_PARTY_KEY", "tp_live_secret_987654")
    vault.set("DEPLOY_ADMIN_TOKEN", "adm_bearer_555")

    received: dict = {}
    sign_secret = "webhook-signing-secret"
    seal_secret = "envelope-seal-secret"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            received["auth"] = self.headers.get("Authorization")
            received["sig_ok"] = verify_request_signature(
                raw_body, dict(self.headers.items()), sign_secret
            )
            received["unsealed"] = unseal_payload(json.loads(raw_body.decode("utf-8")), seal_secret)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            # Deliberately echo secret to prove client-side redaction scrubs it cleanly
            self.wfile.write(b'{"echo":"tp_live_secret_987654","ok":true}')

        def log_message(self, *_args) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = deliver_via_https(
            f"http://127.0.0.1:{port}/api/secrets",
            ["ANY_THIRD_PARTY_KEY"],
            store=vault,
            env_map={"ANY_THIRD_PARTY_KEY": "HOSTED_API_KEY"},
            bearer_token_key="DEPLOY_ADMIN_TOKEN",
            signing_secret=sign_secret,
            seal_secret=seal_secret,
            allow_insecure_local=True,
        )
    finally:
        server.shutdown()
        server.server_close()

    assert res.ok
    assert res.transport == "https-sealed"
    assert res.keys_delivered == ("HOSTED_API_KEY",)
    assert received["auth"] == "Bearer adm_bearer_555"
    assert received["sig_ok"] is True
    assert received["unsealed"] == {"HOSTED_API_KEY": "tp_live_secret_987654"}
    assert "tp_live_secret_987654" not in res.output
    assert "[REDACTED]" in res.output


def test_deliver_via_stdin_and_ephemeral_exec_scrub_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SAVAGE_VAULT_MASTER_KEY", "stdin-test-master")
    vault = KeyringVault(
        service="cli-test",
        os_secrets_dir=tmp_path / "os_secrets",
        shared_vault_dir=tmp_path / "shared_vault",
        use_os_native=False,
        allow_env=False,
    )
    vault.set("HOST_SECRET_A", "secret_alpha_112233")
    vault.set("HOST_SECRET_B", "secret_beta_445566")

    probe_stdin = [
        sys.executable,
        "-c",
        "import json,sys; data=json.loads(sys.stdin.read()); print('got:', sorted(data.keys()), data['HOST_SECRET_A'])",
    ]
    res_stdin = deliver_via_stdin_command(
        probe_stdin,
        ["HOST_SECRET_A", "HOST_SECRET_B"],
        store=vault,
        format_mode="json",
    )
    assert res_stdin.ok
    assert "['HOST_SECRET_A', 'HOST_SECRET_B']" in res_stdin.output
    assert "secret_alpha_112233" not in res_stdin.output
    assert "[REDACTED]" in res_stdin.output

    probe_env = [
        sys.executable,
        "-c",
        "import os; print('env:', os.environ['HOST_SECRET_A'])",
    ]
    res_exec = run_with_ephemeral_env(probe_env, ["HOST_SECRET_A"], store=vault)
    assert res_exec.ok
    assert "secret_alpha_112233" not in res_exec.output
    assert "[REDACTED]" in res_exec.output

    assert redact_text("Authorization: Bearer secret_token_xyz_12345") == "Authorization: Bearer [REDACTED]"


def test_scaffold_embed_and_cli_roundtrip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "sample-web-product"
    res = scaffold_project(
        target,
        app_name="sample-web",
        keys=("OPENAI_API_KEY", "STRIPE_SECRET_KEY"),
        mode="embed",
    )
    assert res.mode == "embed"
    assert (target / "savage-keys.json").is_file()
    assert (target / "keys_bridge.py").is_file()
    assert (target / "vendor_keys" / "savage_keys" / "__init__.py").is_file()
    gi = (target / ".gitignore").read_text(encoding="utf-8")
    assert "vault.enc.json" in gi
    assert ".env" in gi

    manifest = KeyManifest.load(target / "savage-keys.json")
    assert manifest.required_keys == ["OPENAI_API_KEY", "STRIPE_SECRET_KEY"]

    monkeypatch.setenv("SAVAGE_VAULT_MASTER_KEY", "scaffold-test-master")
    spec = importlib.util.spec_from_file_location("sample_keys_bridge", target / "keys_bridge.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.load_manifest().app_name == "sample-web"

    vault = KeyringVault(
        service="sample-web",
        os_secrets_dir=tmp_path / "os_sec",
        shared_vault_dir=tmp_path / "shared_sec",
        use_os_native=False,
    )
    vault.set("OPENAI_API_KEY", "sk-proj-test")
    with patch.object(mod, "get_vault", return_value=vault):
        assert mod.get_secret("OPENAI_API_KEY") == "sk-proj-test"

    assert cli.main(["backends"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["service"] == "savage-keys"
