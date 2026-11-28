"""Tests for Podman, Docker, nerdctl, and Kubernetes container secret mounting."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from savage_keys import (
    KeyringVault,
    build_k8s_mount_snippet,
    build_k8s_secret_manifest,
    ephemeral_secret_mounts,
    mount_keys_to_container,
    mount_keys_to_kubernetes,
    normalize_container_runtime,
)


def _make_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> KeyringVault:
    monkeypatch.setenv("SAVAGE_VAULT_MASTER_KEY", "container-test-master")
    vault = KeyringVault(
        service="container-test",
        os_secrets_dir=tmp_path / "os_secrets",
        shared_vault_dir=tmp_path / "shared_vault",
        use_os_native=False,
        allow_env=False,
    )
    vault.set("OPENAI_API_KEY", "sk-live-secret-container-123")
    vault.set("DB_PASSWORD", "pg-pass-xyz-987")
    return vault


def test_ephemeral_secret_mounts_creates_and_wipes_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = _make_vault(tmp_path, monkeypatch)
    captured_dir: Path | None = None
    captured_file: Path | None = None

    with ephemeral_secret_mounts(
        ["OPENAI_API_KEY", "DB_PASSWORD"],
        store=vault,
        env_map={"DB_PASSWORD": "DATABASE_PASS"},
        staging_parent=tmp_path / "staging",
    ) as bundle:
        captured_dir = bundle.mount_dir
        captured_file = bundle.host_files["DATABASE_PASS"]
        assert bundle.mount_dir.is_dir()
        assert bundle.host_files["OPENAI_API_KEY"].read_text(encoding="utf-8") == "sk-live-secret-container-123"
        assert captured_file.read_text(encoding="utf-8") == "pg-pass-xyz-987"
        assert bundle.volume_args() == ["-v", f"{bundle.mount_dir}:/run/secrets:ro"]
        assert "--mount" in bundle.mount_args()

    assert captured_dir is not None and not captured_dir.exists()
    assert captured_file is not None and not captured_file.exists()


def test_linux_tmpfs_auto_selection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from savage_keys import containers

    vault = _make_vault(tmp_path, monkeypatch)
    fake_shm = tmp_path / "dev_shm"
    fake_shm.mkdir()

    with patch.object(containers, "find_tmpfs_staging_dir", return_value=fake_shm), patch.object(
        containers, "is_tmpfs_path", side_effect=lambda p: p == fake_shm
    ):
        with ephemeral_secret_mounts(["OPENAI_API_KEY"], store=vault) as bundle:
            assert bundle.staging_backing == "tmpfs"
            assert bundle.warnings == ()
            assert bundle.mount_dir.parent == fake_shm


def test_mount_keys_to_podman_and_docker_bind_and_engine_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert normalize_container_runtime("prodman") == "podman"
    assert normalize_container_runtime("Docker") == "docker"
    vault = _make_vault(tmp_path, monkeypatch)

    calls: list[tuple[list[str], str | None]] = []

    def fake_run(cmd, **kwargs):
        calls.append((list(cmd), kwargs.get("input")))
        proc = MagicMock()
        proc.returncode = 0
        proc.stdout = "ok sk-live-secret-container-123"
        proc.stderr = ""
        return proc

    with patch("savage_keys.containers.subprocess.run", side_effect=fake_run):
        res_bind = mount_keys_to_container(
            "prodman",
            "ghcr.io/tanukura/app:latest",
            ["OPENAI_API_KEY"],
            store=vault,
            mode="bind-mount",
            staging_parent=tmp_path / "staging",
        )
        assert res_bind.ok
        assert res_bind.transport == "podman:bind-mount"
        bind_cmd, bind_stdin = calls[0]
        assert bind_cmd[0] == "podman"
        assert "sk-live-secret-container-123" not in " ".join(bind_cmd)
        assert any(arg.endswith(":/run/secrets:ro") for arg in bind_cmd)
        assert bind_stdin is None
        assert "sk-live-secret-container-123" not in res_bind.output
        assert "[REDACTED]" in res_bind.output

        calls.clear()
        res_pod_sec = mount_keys_to_container(
            "podman",
            "ghcr.io/tanukura/app:latest",
            ["OPENAI_API_KEY"],
            store=vault,
            mode="podman-secret",
            secret_prefix="app_",
        )
        assert res_pod_sec.ok
        assert res_pod_sec.transport == "podman:podman-secret"
        assert calls[0][0] == ["podman", "secret", "create", "--replace", "app_openai_api_key", "-"]
        assert calls[0][1] == "sk-live-secret-container-123"
        assert "--secret" in calls[1][0]
        assert "app_openai_api_key,type=mount,target=/run/secrets/OPENAI_API_KEY" in calls[1][0]

        calls.clear()
        res_doc_sec = mount_keys_to_container(
            "docker",
            "ghcr.io/tanukura/app:latest",
            ["OPENAI_API_KEY"],
            store=vault,
            mode="docker-secret",
        )
        assert res_doc_sec.ok
        assert calls[0][0] == ["docker", "secret", "rm", "openai_api_key"]
        assert calls[1][0] == ["docker", "secret", "create", "openai_api_key", "-"]
        assert calls[1][1] == "sk-live-secret-container-123"
        assert "source=openai_api_key,target=/run/secrets/OPENAI_API_KEY" in calls[2][0]


def test_mount_keys_to_kubernetes_manifest_and_kubectl_stdin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = _make_vault(tmp_path, monkeypatch)

    snippet = build_k8s_mount_snippet("app_prod_keys", keys=["OPENAI_API_KEY"])
    assert snippet["volume"]["secret"]["secretName"] == "app-prod-keys"
    assert snippet["volumeMount"]["mountPath"] == "/run/secrets"
    assert snippet["volumeMount"]["readOnly"] is True

    m = build_k8s_secret_manifest("app_prod_keys", {"OPENAI_API_KEY": "sk-test-123"}, namespace="web")
    assert m["kind"] == "Secret"
    assert m["metadata"]["namespace"] == "web"
    assert base64.b64decode(m["data"]["OPENAI_API_KEY"]).decode("utf-8") == "sk-test-123"

    captured: list[tuple[list[str], str | None]] = []

    def fake_kubectl(cmd, **kwargs):
        captured.append((list(cmd), kwargs.get("input")))
        proc = MagicMock()
        proc.returncode = 0
        b64_val = base64.b64encode(b"sk-live-secret-container-123").decode("ascii")
        proc.stdout = f"secret/app-prod-keys configured ({b64_val})"
        proc.stderr = ""
        return proc

    with patch("savage_keys.containers.subprocess.run", side_effect=fake_kubectl):
        res = mount_keys_to_kubernetes(
            "app_prod_keys",
            ["OPENAI_API_KEY", "DB_PASSWORD"],
            store=vault,
            namespace="prod",
            context="gke_tanukura_prod",
            dry_run=True,
        )

    assert res.ok
    assert res.transport == "kubernetes-stdin"
    assert res.target == "k8s://prod/app-prod-keys"
    cmd, stdin_json = captured[0]
    assert cmd == ["kubectl", "--context", "gke_tanukura_prod", "apply", "-f", "-", "--dry-run=client"]
    parsed = json.loads(stdin_json or "{}")
    assert parsed["metadata"]["name"] == "app-prod-keys"
    assert base64.b64decode(parsed["data"]["OPENAI_API_KEY"]).decode("utf-8") == "sk-live-secret-container-123"
    assert "sk-live-secret-container-123" not in res.output
    assert base64.b64encode(b"sk-live-secret-container-123").decode("ascii") not in res.output


def test_quadlet_secret_lines_and_rootless_service_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from savage_keys import build_systemd_quadlet_secret_lines, cli, verify_rootless_service_ready

    lines = build_systemd_quadlet_secret_lines(
        {
            "SERVICE_TLS_KEY": "/run/service/tls.pem",
            "WEBHOOK_SECRET": "webhook_secret",
        }
    )
    assert lines == [
        "Secret=service_tls_key,type=mount,target=/run/service/tls.pem,mode=0400",
        "Secret=webhook_secret,type=mount,target=/run/secrets/webhook_secret,mode=0400",
    ]
    env_lines = build_systemd_quadlet_secret_lines(
        {"WEBHOOK_SECRET": "WEBHOOK_SECRET"},
        secret_type="env",
    )
    assert env_lines == ["Secret=webhook_secret,type=env,target=WEBHOOK_SECRET"]

    monkeypatch.setenv("SAVAGE_VAULT_MASTER_KEY", "rootless-svc-master")
    strict_vault = KeyringVault(
        service="my-service",
        os_secrets_dir=tmp_path / "os_secrets",
        shared_vault_dir=tmp_path / "shared_vault",
        use_os_native=False,
    )
    ready = verify_rootless_service_ready(store=strict_vault)
    assert ready["service"] == "my-service"
    assert ready["strict_flags"] is True
    assert ready["vetted_aead_available"] is True
    assert ready["ready"] is True

    # Strict CLI flags --no-master-key-file --require-vetted-aead work cleanly
    code = cli.main(
        [
            "--service",
            "my-service",
            "--no-native",
            "--no-master-key-file",
            "--require-vetted-aead",
            "quadlet-secrets",
            "--map",
            "SERVICE_TLS_KEY=/run/service/tls.pem",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "Secret=service_tls_key,type=mount,target=/run/service/tls.pem,mode=0400" in out
