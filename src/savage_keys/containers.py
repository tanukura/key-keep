"""Container & Kubernetes host secret mounting for Podman, Docker, nerdctl, and k8s-like targets.

All functions resolve secrets strictly in memory from ``SecretStore`` and deliver
them without putting secret values in command-line arguments or persistent `.env` files:
- Ephemeral bind mounts (`/run/secrets/<KEY>:ro`) shredded on context exit
- Podman / Docker native secret stores piped strictly via ``stdin``
- Kubernetes-compatible ``Secret`` manifests piped via ``stdin`` to ``kubectl apply -f -``
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .aead import validate_key_name
from .backends import probe_systemd_creds
from .redaction import redact_text
from .store import KeyringVault, SecretStore
from .transport import DeliveryResult, resolve_secret_bundle

_RUNTIME_ALIASES = {
    "prodman": "podman",  # common typo / alias
    "podman": "podman",
    "docker": "docker",
    "nerdctl": "nerdctl",
}


def normalize_container_runtime(runtime: str) -> str:
    """Normalize runtime names (e.g. ``podman``, ``prodman`` -> ``podman``, ``docker``)."""
    clean = runtime.strip().lower()
    if clean in _RUNTIME_ALIASES:
        return _RUNTIME_ALIASES[clean]
    if not clean:
        raise ValueError("Container runtime cannot be empty")
    return clean


def is_tmpfs_path(path: Path) -> bool:
    """Return True when ``path`` sits on a Linux ``tmpfs``/``ramfs`` mount (via /proc/mounts)."""
    if not sys.platform.startswith("linux"):
        return False
    mounts_file = Path("/proc/mounts")
    if not mounts_file.is_file():
        return False
    target = str(path.resolve(strict=False))
    best_len = -1
    best_fstype = ""
    try:
        for line in mounts_file.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            mnt_point, fstype = parts[1], parts[2]
            if (target == mnt_point or target.startswith(mnt_point.rstrip("/") + "/")) and len(
                mnt_point
            ) > best_len:
                best_len = len(mnt_point)
                best_fstype = fstype
    except OSError:
        return False
    return best_fstype in ("tmpfs", "ramfs")


def find_tmpfs_staging_dir() -> Path | None:
    """Locate a writable RAM-backed ``tmpfs`` staging directory on Linux ($XDG_RUNTIME_DIR or /dev/shm)."""
    if not sys.platform.startswith("linux"):
        return None
    candidates: list[Path] = []
    xdg_runtime = (os.environ.get("XDG_RUNTIME_DIR") or "").strip()
    if xdg_runtime:
        candidates.append(Path(xdg_runtime))
    candidates.append(Path("/dev/shm"))
    for cand in candidates:
        if cand.is_dir() and os.access(cand, os.W_OK | os.X_OK) and is_tmpfs_path(cand):
            return cand
    return None


@dataclass(frozen=True)
class SecretMountBundle:
    """Active container secret mount layout and ready-to-pass runtime CLI flags."""

    mount_dir: Path
    container_mount_path: str
    mounted_keys: tuple[str, ...]
    host_files: dict[str, Path]
    staging_backing: str = "filesystem"
    warnings: tuple[str, ...] = ()

    def volume_args(self, *, readonly: bool = True) -> list[str]:
        suffix = ":ro" if readonly else ""
        return ["-v", f"{self.mount_dir}:{self.container_mount_path}{suffix}"]

    def mount_args(self, *, readonly: bool = True) -> list[str]:
        ro_part = ",readonly" if readonly else ""
        return [
            "--mount",
            f"type=bind,src={self.mount_dir},dst={self.container_mount_path}{ro_part}",
        ]


def _secure_wipe_dir(root: Path) -> None:
    if not root.exists():
        return
    for item in root.rglob("*"):
        if item.is_file():
            try:
                size = item.stat().st_size
                if size > 0:
                    item.write_bytes(b"\x00" * size)
            except OSError:
                pass
            try:
                item.unlink()
            except OSError:
                pass
    shutil.rmtree(root, ignore_errors=True)


@contextmanager
def ephemeral_secret_mounts(
    keys: Iterable[str],
    *,
    store: SecretStore | None = None,
    env_map: Mapping[str, str] | None = None,
    container_mount_path: str = "/run/secrets",
    staging_parent: Path | None = None,
    prefer_tmpfs: bool = True,
    prompt_if_missing: bool = False,
) -> Iterator[SecretMountBundle]:
    """Create temporary ``0o600`` secret files mounted read-only at ``/run/secrets/<KEY>``.

    On Linux, automatically stages into RAM-backed ``tmpfs`` (``$XDG_RUNTIME_DIR`` or
    ``/dev/shm``) when ``staging_parent`` is omitted so plaintext never touches SSD/CoW blocks.
    """
    vault = store or KeyringVault()
    secret_bundle = resolve_secret_bundle(
        keys,
        store=vault,
        env_map=env_map,
        prompt_if_missing=prompt_if_missing,
    )
    chosen_parent = staging_parent
    if chosen_parent is None and prefer_tmpfs:
        chosen_parent = find_tmpfs_staging_dir()

    if chosen_parent is not None:
        chosen_parent.mkdir(parents=True, exist_ok=True)

    backing = "tmpfs" if (chosen_parent is not None and is_tmpfs_path(chosen_parent)) else "filesystem"
    warnings: list[str] = []
    if backing != "tmpfs":
        warnings.append(
            "Staging mount directory is on non-tmpfs storage; pass a tmpfs/RAM-disk staging_parent on SSD/CoW hosts if zero disk touch is required."
        )

    tmp_root = Path(
        tempfile.mkdtemp(
            prefix="savage-keys-mnt-",
            dir=str(chosen_parent) if chosen_parent else None,
        )
    )
    if os.name == "posix":
        try:
            os.chmod(tmp_root, 0o700)
        except OSError:
            pass

    host_files: dict[str, Path] = {}
    try:
        for target_name, val in secret_bundle.items():
            safe_name = validate_key_name(target_name).replace("/", "_").replace(":", "_")
            file_path = tmp_root / safe_name
            file_path.write_text(val, encoding="utf-8")
            if os.name == "posix":
                try:
                    os.chmod(file_path, 0o600)
                except OSError:
                    pass
            host_files[target_name] = file_path

        yield SecretMountBundle(
            mount_dir=tmp_root,
            container_mount_path=container_mount_path.rstrip("/") or "/run/secrets",
            mounted_keys=tuple(host_files.keys()),
            host_files=host_files,
            staging_backing=backing,
            warnings=tuple(warnings),
        )
    finally:
        secret_bundle.clear()
        _secure_wipe_dir(tmp_root)


def mount_keys_to_container(
    runtime: str,
    image: str,
    keys: Iterable[str],
    *,
    store: SecretStore | None = None,
    env_map: Mapping[str, str] | None = None,
    container_command: Sequence[str] = (),
    runtime_args: Sequence[str] = (),
    container_mount_path: str = "/run/secrets",
    mode: str = "bind-mount",
    secret_prefix: str = "",
    detach: bool = False,
    staging_parent: Path | None = None,
    timeout_sec: float | None = None,
) -> DeliveryResult:
    """Mount OS keystore secrets into a Podman, Docker, or nerdctl container run.

    Modes:
    - ``bind-mount`` (default): mounts an ephemeral ``0o600`` directory read-only at
      ``/run/secrets/<KEY>`` for the duration of the run, then zeroes & deletes it.
    - ``podman-secret``: syncs secrets via ``podman secret create --replace`` (stdin)
      and attaches ``--secret <name>,type=mount,target=<container_mount_path>/<KEY>``.
    - ``docker-secret``: syncs secrets via ``docker secret create`` (stdin) and attaches
      ``--secret source=<name>,target=<container_mount_path>/<KEY>``.
    """
    rt = normalize_container_runtime(runtime)
    vault = store or KeyringVault()
    secret_bundle = resolve_secret_bundle(keys, store=vault, env_map=env_map)
    redactions = list(secret_bundle.values())

    try:
        if mode in ("podman-secret", "docker-secret"):
            sync_res = sync_container_engine_secrets(
                rt,
                secret_bundle.keys(),
                store=vault,
                env_map=env_map,
                secret_prefix=secret_prefix,
                replace=True,
                resolved_override=secret_bundle,
            )
            if not sync_res.ok:
                return sync_res
            secret_flags: list[str] = []
            mount_base = container_mount_path.rstrip("/") or "/run/secrets"
            for target_name in secret_bundle.keys():
                sec_name = _container_secret_name(target_name, prefix=secret_prefix)
                if rt == "podman":
                    secret_flags.extend(
                        ["--secret", f"{sec_name},type=mount,target={mount_base}/{target_name}"]
                    )
                else:
                    secret_flags.extend(
                        ["--secret", f"source={sec_name},target={mount_base}/{target_name}"]
                    )
            cmd = [rt, "run"]
            if detach:
                cmd.append("-d")
            cmd.extend(str(a) for a in runtime_args)
            cmd.extend(secret_flags)
            cmd.append(image)
            cmd.extend(str(c) for c in container_command)
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
            combined = "\n".join(p for p in (proc.stdout, proc.stderr) if p).strip()
            return DeliveryResult(
                ok=proc.returncode == 0,
                transport=f"{rt}:{mode}",
                keys_delivered=tuple(secret_bundle.keys()),
                target=image,
                status_code=int(proc.returncode),
                output=redact_text(combined, redactions),
                error=None if proc.returncode == 0 else f"{rt} exited with code {proc.returncode}",
            )

        if mode != "bind-mount":
            raise ValueError(
                f"Unsupported container mount mode {mode!r}; expected 'bind-mount', 'podman-secret', or 'docker-secret'"
            )

        with ephemeral_secret_mounts(
            keys,
            store=vault,
            env_map=env_map,
            container_mount_path=container_mount_path,
            staging_parent=staging_parent,
        ) as bundle:
            cmd = [rt, "run"]
            if detach:
                cmd.append("-d")
            cmd.extend(str(a) for a in runtime_args)
            cmd.extend(bundle.volume_args(readonly=True))
            cmd.append(image)
            cmd.extend(str(c) for c in container_command)
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
            combined = "\n".join(p for p in (proc.stdout, proc.stderr) if p).strip()
            return DeliveryResult(
                ok=proc.returncode == 0,
                transport=f"{rt}:bind-mount",
                keys_delivered=bundle.mounted_keys,
                target=image,
                status_code=int(proc.returncode),
                output=redact_text(combined, redactions),
                error=None if proc.returncode == 0 else f"{rt} exited with code {proc.returncode}",
            )
    finally:
        secret_bundle.clear()


def _container_secret_name(key: str, *, prefix: str = "") -> str:
    clean = validate_key_name(key).lower().replace("/", "_").replace(":", "_").replace(".", "_")
    return f"{prefix}{clean}" if prefix else clean


def sync_container_engine_secrets(
    runtime: str,
    keys: Iterable[str],
    *,
    store: SecretStore | None = None,
    env_map: Mapping[str, str] | None = None,
    secret_prefix: str = "",
    replace: bool = True,
    resolved_override: Mapping[str, str] | None = None,
    timeout_sec: float = 20.0,
) -> DeliveryResult:
    """Create/update Podman or Docker engine secrets piped cleanly via ``stdin``.

    Note: Podman's default local ``file`` secret driver stores secrets unencrypted
    on disk under Podman storage; on Linux hosts requiring encryption at rest,
    prefer ``systemd-creds`` or ``bind-mount`` staged on RAM-backed ``tmpfs``.
    """
    rt = normalize_container_runtime(runtime)
    if resolved_override is not None:
        secret_bundle = {str(k): str(v) for k, v in resolved_override.items()}
    else:
        vault = store or KeyringVault()
        secret_bundle = resolve_secret_bundle(keys, store=vault, env_map=env_map)

    redactions = list(secret_bundle.values())
    outputs: list[str] = []
    delivered: list[str] = []

    try:
        for target_name, val in secret_bundle.items():
            sec_name = _container_secret_name(target_name, prefix=secret_prefix)
            if rt == "podman":
                cmd = [rt, "secret", "create"]
                if replace:
                    cmd.append("--replace")
                cmd.extend([sec_name, "-"])
            else:
                if replace:
                    subprocess.run(
                        [rt, "secret", "rm", sec_name],
                        capture_output=True,
                        text=True,
                        timeout=timeout_sec,
                        check=False,
                    )
                cmd = [rt, "secret", "create", sec_name, "-"]

            proc = subprocess.run(
                cmd,
                input=val,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
            combined = "\n".join(p for p in (proc.stdout, proc.stderr) if p).strip()
            if combined:
                outputs.append(redact_text(combined, redactions))
            if proc.returncode != 0:
                return DeliveryResult(
                    ok=False,
                    transport=f"{rt}-secret",
                    keys_delivered=tuple(delivered),
                    target=sec_name,
                    status_code=int(proc.returncode),
                    output="\n".join(outputs),
                    error=f"{rt} secret create failed for '{sec_name}' (exit {proc.returncode})",
                )
            delivered.append(target_name)

        return DeliveryResult(
            ok=True,
            transport=f"{rt}-secret",
            keys_delivered=tuple(delivered),
            target=f"{rt}://secrets",
            status_code=0,
            output="\n".join(outputs),
        )
    finally:
        if resolved_override is None:
            secret_bundle.clear()


def build_k8s_secret_manifest(
    secret_name: str,
    secrets_map: Mapping[str, str],
    *,
    namespace: str = "default",
    secret_type: str = "Opaque",
    labels: Mapping[str, str] | None = None,
    immutable: bool = False,
) -> dict[str, Any]:
    """Build a Kubernetes v1 ``Secret`` object in memory (base64 ``data``, zero disk writes)."""
    clean_name = validate_key_name(secret_name).lower().replace("_", "-")
    encoded_data = {
        str(k): base64.b64encode(str(v).encode("utf-8")).decode("ascii")
        for k, v in secrets_map.items()
    }
    metadata: dict[str, Any] = {
        "name": clean_name,
        "namespace": namespace.strip() or "default",
        "labels": {"app.kubernetes.io/managed-by": "savage-keys", **(dict(labels or {}))},
    }
    manifest: dict[str, Any] = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": metadata,
        "type": secret_type,
        "data": encoded_data,
    }
    if immutable:
        manifest["immutable"] = True
    return manifest


def build_k8s_mount_snippet(
    secret_name: str,
    *,
    mount_path: str = "/run/secrets",
    volume_name: str | None = None,
    keys: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Return Kubernetes PodSpec ``volumes`` and container ``volumeMounts`` snippets."""
    clean_name = validate_key_name(secret_name).lower().replace("_", "-")
    vol = volume_name or f"{clean_name}-vol"
    secret_spec: dict[str, Any] = {"secretName": clean_name, "defaultMode": 0o400}
    if keys:
        secret_spec["items"] = [{"key": k, "path": k} for k in keys]
    return {
        "volume": {"name": vol, "secret": secret_spec},
        "volumeMount": {"name": vol, "mountPath": mount_path, "readOnly": True},
    }


def mount_keys_to_kubernetes(
    secret_name: str,
    keys: Iterable[str],
    *,
    store: SecretStore | None = None,
    env_map: Mapping[str, str] | None = None,
    namespace: str = "default",
    kubectl_bin: str = "kubectl",
    context: str | None = None,
    secret_type: str = "Opaque",
    labels: Mapping[str, str] | None = None,
    immutable: bool = False,
    dry_run: bool = False,
    timeout_sec: float = 30.0,
) -> DeliveryResult:
    """Pipe a Kubernetes ``Secret`` manifest over ``stdin`` to ``kubectl apply -f -``.

    Works agnostically with ``kubectl``, ``oc`` (OpenShift), ``k3s kubectl``, or any
    Kubernetes-compatible orchestrator without ever writing secrets to disk.
    """
    vault = store or KeyringVault()
    secret_bundle = resolve_secret_bundle(keys, store=vault, env_map=env_map)
    redactions = list(secret_bundle.values())
    # Also redact base64-encoded forms from captured stdout/stderr
    for v in list(redactions):
        redactions.append(base64.b64encode(v.encode("utf-8")).decode("ascii"))

    try:
        manifest = build_k8s_secret_manifest(
            secret_name,
            secret_bundle,
            namespace=namespace,
            secret_type=secret_type,
            labels=labels,
            immutable=immutable,
        )
        manifest_json = json.dumps(manifest, separators=(",", ":"), sort_keys=True)
        cmd = [*kubectl_bin.split()]
        if context:
            cmd.extend(["--context", context])
        cmd.extend(["apply", "-f", "-"])
        if dry_run:
            cmd.append("--dry-run=client")

        proc = subprocess.run(
            cmd,
            input=manifest_json,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        combined = "\n".join(p for p in (proc.stdout, proc.stderr) if p).strip()
        clean_name = manifest["metadata"]["name"]
        return DeliveryResult(
            ok=proc.returncode == 0,
            transport="kubernetes-stdin",
            keys_delivered=tuple(secret_bundle.keys()),
            target=f"k8s://{namespace}/{clean_name}",
            status_code=int(proc.returncode),
            output=redact_text(combined, redactions),
            error=None if proc.returncode == 0 else f"{kubectl_bin} exited with code {proc.returncode}",
        )
    finally:
        secret_bundle.clear()


def build_systemd_quadlet_secret_lines(
    secret_mappings: Mapping[str, str],
    *,
    prefix: str = "",
    mount_dir: str = "/run/secrets",
    mode: int = 0o400,
    secret_type: str = "mount",
) -> list[str]:
    """Generate Podman Quadlet ``[Container]`` ``Secret=`` unit lines without exposing secret values.

    For example, a rootless systemd service unit can map ``SERVICE_TLS_KEY`` synced into
    Podman secrets (via ``sync_container_engine_secrets``) directly to
    ``Secret=service_tls_key,type=mount,target=/run/secrets/tls.key,mode=0400``.
    """
    clean_mode = f"{int(mode):04o}"
    base_dir = mount_dir.rstrip("/") or "/run/secrets"
    lines: list[str] = []
    for key, target_spec in secret_mappings.items():
        clean_key = validate_key_name(key)
        podman_name = f"{prefix}{clean_key}".lower()
        if secret_type == "env":
            env_name = target_spec.strip() or clean_key
            lines.append(f"Secret={podman_name},type=env,target={env_name}")
        else:
            raw_target = target_spec.strip() or clean_key
            target_path = raw_target if raw_target.startswith("/") else f"{base_dir}/{raw_target}"
            lines.append(
                f"Secret={podman_name},type=mount,target={target_path},mode={clean_mode}"
            )
    return lines


def verify_rootless_service_ready(
    store: KeyringVault | None = None,
    *,
    service: str = "savage-keys",
    systemd_creds_with_key: str = "auto",
) -> dict[str, object]:
    """Check whether the current service user can store/read credentials strictly.

    Evaluates ``systemd-creds`` encryptability (including ``--user`` on systemd >= 256),
    ``cryptography`` AEAD readiness, co-located ``.master.key`` posture, and tmpfs availability.
    """
    vault = store or KeyringVault(service=service)
    desc = vault.describe()
    probe = probe_systemd_creds(with_key=systemd_creds_with_key)
    has_env_master = bool((os.environ.get("SAVAGE_VAULT_MASTER_KEY") or "").strip())
    vetted_ok = bool(desc.get("vetted_aead"))
    strict_flags_ok = (not bool(vault.allow_master_key_file)) and bool(vault.require_vetted_aead)
    native_desc = str(desc.get("native_backend") or "")
    has_os_native_keyring = bool(vault.use_os_native) and any(
        tag in native_desc
        for tag in ("Windows Credential Manager", "macOS Keychain", "Linux SecretService")
    )
    storage_ready = bool(probe.get("usable")) or has_env_master or has_os_native_keyring
    notes: list[str] = []
    if not vetted_ok:
        notes.append("Install cryptography>=41 so ChaCha20-Poly1305 AEAD is available.")
    if not storage_ready:
        sc_err = probe.get("error") or "systemd-creds unusable"
        notes.append(
            f"No encrypted key-root for this user ({sc_err}); upgrade systemd >= 256 for "
            "rootless `systemd-creds --user`, use an OS keyring session, or set "
            "SAVAGE_VAULT_MASTER_KEY outside the vault directory."
        )
    if vault.allow_master_key_file:
        notes.append("Pass --no-master-key-file to disable co-located .master.key fallback.")
    if not vault.require_vetted_aead:
        notes.append("Pass --require-vetted-aead to enforce ChaCha20-Poly1305.")

    return {
        "service": vault.service,
        "ready": bool(vetted_ok and storage_ready and strict_flags_ok),
        "strict_flags": strict_flags_ok,
        "vetted_aead_available": vetted_ok,
        "systemd_creds": probe,
        "env_master_key_present": has_env_master,
        "tmpfs_staging_dir": str(find_tmpfs_staging_dir() or ""),
        "threat_model": desc.get("threat_model"),
        "notes": notes,
    }
