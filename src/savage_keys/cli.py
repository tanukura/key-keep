"""API-agnostic CLI for OS key storage, governance, hosted sync, and scaffolding."""

from __future__ import annotations

import argparse
import getpass
import json
import shlex
import sys
from pathlib import Path
from typing import Any

from .containers import (
    mount_keys_to_container,
    mount_keys_to_kubernetes,
)
from .governance import authorize_ai_credential_use
from .manifest import KeyManifest
from .metadata import CredentialPolicyStore
from .store import DEFAULT_SERVICE, KeyringVault
from .transport import (
    deliver_via_https,
    deliver_via_stdin_command,
    run_with_ephemeral_env,
)
from .workflow import MissingCredentialError, check_keys
from .scaffold import scaffold_project


def _default_policy_path(service: str) -> Path:
    vault = KeyringVault(service=service)
    return vault._resolved_os_dir / "credential_policies.json"


def _emit_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _resolve_keys_list(explicit_keys: list[str], manifest_path: Path | None) -> list[str]:
    if explicit_keys:
        return list(explicit_keys)
    target = manifest_path or (Path.cwd() / "savage-keys.json")
    if target.is_file():
        return KeyManifest.load(target).required_keys
    return []


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="savage-keys",
        description="API-agnostic OS credential vault, hosted transport, and project scaffolder.",
    )
    parser.add_argument(
        "--service",
        default=DEFAULT_SERVICE,
        help=f"Service namespace in OS keystore & AEAD vault (default: {DEFAULT_SERVICE})",
    )
    parser.add_argument(
        "--no-native",
        action="store_true",
        help="Skip OS native credential manager and use systemd-creds / AEAD vault directly",
    )
    parser.add_argument(
        "--allow-env",
        action="store_true",
        help="Allow process environment variables as a fallback lookup source",
    )
    parser.add_argument(
        "--no-master-key-file",
        action="store_true",
        help="Refuse co-located .master.key fallback (require env master key, OS keyring, or systemd-creds)",
    )
    parser.add_argument(
        "--require-vetted-aead",
        action="store_true",
        help="Require ChaCha20-Poly1305 via `cryptography` (fail instead of stdlib fallback)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("backends", help="Describe active OS keyring & AEAD vault backends")

    sub.add_parser("list", help="List stored key names (never prints secret values)")

    p_check = sub.add_parser("check", help="Verify required keys exist without exposing values")
    p_check.add_argument("--keys", nargs="*", default=[])
    p_check.add_argument("--manifest", type=Path, default=None)

    p_set = sub.add_parser("set", help="Store any secret key via hidden prompt or --stdin")
    p_set.add_argument("key")
    p_set.add_argument("--stdin", action="store_true", help="Read secret value from stdin")
    p_set.add_argument("--no-share", action="store_true", help="Do not mirror into shared vault")

    p_del = sub.add_parser("delete", help="Delete a stored key")
    p_del.add_argument("key")

    p_pol = sub.add_parser("policy", help="Set expiration, rotation, or AI governance policy")
    p_pol.add_argument("key")
    p_pol.add_argument("--rotation-days", type=int, default=None)
    p_pol.add_argument("--expires-at", default=None)
    p_pol.add_argument("--auto-rotate", action="store_true", default=None)
    p_pol.add_argument("--mark-rotated", action="store_true")
    p_pol.add_argument("--scope", choices=("global", "owner", "asset"), default=None)
    p_pol.add_argument("--owner", default=None)
    p_pol.add_argument("--asset", default=None)
    p_pol.add_argument(
        "--ai-access",
        choices=("deny", "read_only", "plan_and_dry_run", "deploy_with_approval", "autonomous"),
        default=None,
    )
    p_pol.add_argument("--allowed-action", action="append", default=None)
    p_pol.add_argument("--no-human-approval", action="store_true")

    p_auth = sub.add_parser("authorize", help="Evaluate AI governance boundary for a key")
    p_auth.add_argument("key")
    p_auth.add_argument("--action", required=True)
    p_auth.add_argument("--owner", default=None)
    p_auth.add_argument("--asset", default=None)
    p_auth.add_argument("--human-approved", action="store_true")

    p_exec = sub.add_parser("exec", help="Run a command with keys injected strictly into child memory")
    p_exec.add_argument("--keys", nargs="*", default=[])
    p_exec.add_argument("--manifest", type=Path, default=None)
    p_exec.add_argument("cmd", nargs=argparse.REMAINDER)

    p_https = sub.add_parser(
        "push-https",
        help="Securely push keys from OS keystore to a hosted HTTPS endpoint",
    )
    p_https.add_argument("--url", required=True)
    p_https.add_argument("--keys", nargs="*", default=[])
    p_https.add_argument("--manifest", type=Path, default=None)
    p_https.add_argument("--bearer-key", default=None, help="Key name containing bearer auth token")
    p_https.add_argument("--sign-key", default=None, help="Key name containing HMAC signing secret")
    p_https.add_argument("--seal-key", default=None, help="Key name containing AEAD envelope secret")
    p_https.add_argument("--allow-insecure-local", action="store_true")

    p_stdin = sub.add_parser(
        "push-stdin",
        help="Pipe key(s) cleanly over stdin to any host CLI (gh, gcloud, wrangler, fly, etc.)",
    )
    p_stdin.add_argument("--cmd", required=True, help="Target command string (executed without shell interpolation)")
    p_stdin.add_argument("--keys", nargs="*", default=[])
    p_stdin.add_argument("--key", default=None, help="Single key convenience alias")
    p_stdin.add_argument("--manifest", type=Path, default=None)
    p_stdin.add_argument("--format", choices=("raw", "dotenv", "json"), default="raw")

    p_scaf = sub.add_parser("scaffold", help="Scaffold savage-keys into any web/app repository")
    p_scaf.add_argument("target_dir", type=Path)
    p_scaf.add_argument("--app", default=None)
    p_scaf.add_argument("--keys", nargs="*", default=[])
    p_scaf.add_argument("--mode", choices=("dependency", "embed"), default="dependency")
    p_scaf.add_argument("--bridge", default="keys_bridge.py")
    p_scaf.add_argument("--overwrite", action="store_true")

    p_mc = sub.add_parser(
        "mount-container",
        help="Mount OS keystore secrets into a Podman, Docker, or nerdctl container",
    )
    p_mc.add_argument("--runtime", default="podman", help="podman, docker, or nerdctl")
    p_mc.add_argument("--image", required=True)
    p_mc.add_argument("--keys", nargs="*", default=[])
    p_mc.add_argument("--manifest", type=Path, default=None)
    p_mc.add_argument(
        "--mode",
        choices=("bind-mount", "podman-secret", "docker-secret"),
        default="bind-mount",
    )
    p_mc.add_argument("--mount-path", default="/run/secrets")
    p_mc.add_argument("--prefix", default="")
    p_mc.add_argument("--staging-parent", type=Path, default=None)
    p_mc.add_argument("cmd", nargs=argparse.REMAINDER)

    p_k8s = sub.add_parser(
        "mount-k8s",
        help="Apply OS keystore secrets as a Kubernetes Secret via kubectl stdin",
    )
    p_k8s.add_argument("--secret-name", required=True)
    p_k8s.add_argument("--namespace", default="default")
    p_k8s.add_argument("--keys", nargs="*", default=[])
    p_k8s.add_argument("--manifest", type=Path, default=None)
    p_k8s.add_argument("--kubectl", default="kubectl")
    p_k8s.add_argument("--context", default=None)
    p_k8s.add_argument("--dry-run", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    vault = KeyringVault(
        service=args.service,
        use_os_native=not args.no_native,
        allow_env=args.allow_env,
        allow_master_key_file=not args.no_master_key_file,
        require_vetted_aead=args.require_vetted_aead,
    )

    if args.command == "backends":
        _emit_json(vault.describe())
        return 0

    if args.command == "list":
        _emit_json({"service": vault.service, "keys": vault.list_keys()})
        return 0

    if args.command == "check":
        keys = _resolve_keys_list(args.keys, args.manifest)
        report = check_keys(keys, store=vault)
        _emit_json(
            {
                "all_present": report.all_present,
                "missing_keys": report.missing_keys,
                "statuses": [
                    {"key": s.key, "present": s.present, "source": s.source}
                    for s in report.statuses
                ],
            }
        )
        return 0 if report.all_present else 1

    if args.command == "set":
        if args.stdin:
            secret_val = sys.stdin.read().strip()
        else:
            secret_val = getpass.getpass(f"Enter secret value for '{args.key}' (hidden): ").strip()
        res = vault.set(args.key, secret_val, share_globally=not args.no_share)
        _emit_json(
            {
                "ok": res.ok,
                "key": res.key,
                "backends": list(res.backends),
                "error": res.error,
            }
        )
        return 0 if res.ok else 1

    if args.command == "delete":
        ok = vault.delete(args.key)
        _emit_json({"ok": ok, "key": args.key})
        return 0 if ok else 1

    if args.command == "policy":
        pstore = CredentialPolicyStore(_default_policy_path(vault.service))
        pol = pstore.upsert(
            args.key,
            rotation_interval_days=args.rotation_days,
            expires_at=args.expires_at,
            auto_rotate=args.auto_rotate,
            mark_rotated=args.mark_rotated,
            scope_type=args.scope,
            owner_id=args.owner,
            asset_id=args.asset,
            ai_access=args.ai_access,
            allowed_actions=args.allowed_action,
            require_human_approval=False if args.no_human_approval else None,
        )
        _emit_json(pol.evaluate())
        return 0

    if args.command == "authorize":
        pstore = CredentialPolicyStore(_default_policy_path(vault.service))
        pol = pstore.get(args.key)
        dec = authorize_ai_credential_use(
            pol,
            target_owner_id=args.owner,
            target_asset_id=args.asset,
            action=args.action,
            human_approved=args.human_approved,
        )
        _emit_json(
            {
                "allowed": dec.allowed,
                "requires_approval": dec.requires_approval,
                "reason": dec.reason,
                "key": dec.key,
                "action": dec.action,
            }
        )
        return 0 if dec.allowed else 1

    if args.command == "exec":
        cmd = list(args.cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        keys = _resolve_keys_list(args.keys, args.manifest)
        try:
            res = run_with_ephemeral_env(cmd, keys, store=vault)
        except MissingCredentialError as exc:
            _emit_json({"ok": False, "error": str(exc), "missing_keys": exc.missing_keys})
            return 1
        _emit_json(
            {
                "ok": res.ok,
                "transport": res.transport,
                "keys_delivered": list(res.keys_delivered),
                "status_code": res.status_code,
                "output": res.output,
                "error": res.error,
            }
        )
        return 0 if res.ok else (res.status_code or 1)

    if args.command == "push-https":
        keys = _resolve_keys_list(args.keys, args.manifest)
        sign_sec = vault.get(args.sign_key) if args.sign_key else None
        seal_sec = vault.get(args.seal_key) if args.seal_key else None
        try:
            res = deliver_via_https(
                args.url,
                keys,
                store=vault,
                bearer_token_key=args.bearer_key,
                signing_secret=sign_sec,
                seal_secret=seal_sec,
                allow_insecure_local=args.allow_insecure_local,
            )
        except MissingCredentialError as exc:
            _emit_json({"ok": False, "error": str(exc), "missing_keys": exc.missing_keys})
            return 1
        _emit_json(
            {
                "ok": res.ok,
                "transport": res.transport,
                "keys_delivered": list(res.keys_delivered),
                "target": res.target,
                "status_code": res.status_code,
                "output": res.output,
                "error": res.error,
            }
        )
        return 0 if res.ok else 1

    if args.command == "push-stdin":
        keys = [args.key] if args.key else _resolve_keys_list(args.keys, args.manifest)
        cmd_parts = shlex.split(args.cmd, posix=False)
        try:
            res = deliver_via_stdin_command(cmd_parts, keys, store=vault, format_mode=args.format)
        except MissingCredentialError as exc:
            _emit_json({"ok": False, "error": str(exc), "missing_keys": exc.missing_keys})
            return 1
        _emit_json(
            {
                "ok": res.ok,
                "transport": res.transport,
                "keys_delivered": list(res.keys_delivered),
                "status_code": res.status_code,
                "output": res.output,
                "error": res.error,
            }
        )
        return 0 if res.ok else (res.status_code or 1)

    if args.command == "scaffold":
        res = scaffold_project(
            args.target_dir,
            app_name=args.app,
            service=args.service if args.service != DEFAULT_SERVICE else (args.app or None),
            keys=tuple(args.keys),
            mode=args.mode,
            bridge_subpath=args.bridge,
            overwrite=args.overwrite,
        )
        _emit_json(
            {
                "ok": True,
                "target_dir": str(res.target_dir),
                "mode": res.mode,
                "files_written": [str(p) for p in res.files_written],
            }
        )
        return 0

    if args.command == "mount-container":
        c_cmd = list(args.cmd)
        if c_cmd and c_cmd[0] == "--":
            c_cmd = c_cmd[1:]
        keys = _resolve_keys_list(args.keys, args.manifest)
        try:
            res = mount_keys_to_container(
                args.runtime,
                args.image,
                keys,
                store=vault,
                container_command=c_cmd,
                container_mount_path=args.mount_path,
                mode=args.mode,
                secret_prefix=args.prefix,
                staging_parent=args.staging_parent,
            )
        except MissingCredentialError as exc:
            _emit_json({"ok": False, "error": str(exc), "missing_keys": exc.missing_keys})
            return 1
        _emit_json(
            {
                "ok": res.ok,
                "transport": res.transport,
                "keys_delivered": list(res.keys_delivered),
                "target": res.target,
                "status_code": res.status_code,
                "output": res.output,
                "error": res.error,
            }
        )
        return 0 if res.ok else (res.status_code or 1)

    if args.command == "mount-k8s":
        keys = _resolve_keys_list(args.keys, args.manifest)
        try:
            res = mount_keys_to_kubernetes(
                args.secret_name,
                keys,
                store=vault,
                namespace=args.namespace,
                kubectl_bin=args.kubectl,
                context=args.context,
                dry_run=args.dry_run,
            )
        except MissingCredentialError as exc:
            _emit_json({"ok": False, "error": str(exc), "missing_keys": exc.missing_keys})
            return 1
        _emit_json(
            {
                "ok": res.ok,
                "transport": res.transport,
                "keys_delivered": list(res.keys_delivered),
                "target": res.target,
                "status_code": res.status_code,
                "output": res.output,
                "error": res.error,
            }
        )
        return 0 if res.ok else (res.status_code or 1)

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
