"""Secure, API-agnostic transports for communicating OS keystore secrets to hosted solutions.

All transports obey strict invariants:
- Secrets are resolved strictly in memory from ``SecretStore`` (never written to disk).
- Network delivery requires HTTPS (unless loopback + ``allow_insecure_local=True``).
- Replay-resistant HMAC-SHA256 signing and optional AEAD payload sealing are built in.
- CLI delivery pipes secrets over ``stdin`` or child ``env`` memory, never ``argv``.
- Any captured output or error messages pass through ``redact_text``.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import secrets as py_secrets
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .aead import aead_decrypt, aead_encrypt, validate_key_name
from .redaction import redact_text
from .store import KeyringVault, SecretStore
from .workflow import MissingCredentialError, ensure_secret, ephemeral_env

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


@dataclass(frozen=True)
class DeliveryResult:
    """Non-secret receipt returned by any hosted delivery transport."""

    ok: bool
    transport: str
    keys_delivered: tuple[str, ...]
    target: str
    status_code: int | None = None
    output: str = ""
    error: str | None = None


def _is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    low = hostname.strip().lower()
    if low in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(low).is_loopback
    except ValueError:
        return False


def validate_hosted_url(url: str, *, allow_insecure_local: bool = False) -> str:
    """Validate target URL, enforcing HTTPS for all non-loopback hosts."""
    clean = url.strip()
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme not in ("https", "http"):
        raise ValueError(f"Unsupported URL scheme {parsed.scheme!r}; expected https://")
    if not parsed.netloc:
        raise ValueError(f"Hosted URL must include a host: {url!r}")
    if parsed.scheme == "http":
        if not (allow_insecure_local and _is_loopback_host(parsed.hostname)):
            raise ValueError(
                "Refusing plaintext http:// transport to non-loopback host; use https://"
            )
    return clean


def _derive_envelope_key(shared_secret: str) -> bytes:
    if not shared_secret or not shared_secret.strip():
        raise ValueError("Shared transport secret cannot be empty")
    return hashlib.sha256(shared_secret.strip().encode("utf-8")).digest()


def seal_payload(
    secrets_map: Mapping[str, str],
    shared_secret: str,
    *,
    context: str = "savage-keys:hosted-v1",
) -> dict[str, Any]:
    """AEAD-encrypt a ``{key: value}`` dictionary for end-to-end hosted delivery."""
    master = _derive_envelope_key(shared_secret)
    plaintext = json.dumps(dict(secrets_map), separators=(",", ":"), sort_keys=True)
    record = aead_encrypt(master, plaintext, context)
    return {"format": "savage-keys-aead-v1", "context": context, "envelope": record}


def unseal_payload(sealed: Mapping[str, Any], shared_secret: str) -> dict[str, str]:
    """Decrypt and authenticate a ``seal_payload`` bundle on the hosted receiver."""
    if sealed.get("format") != "savage-keys-aead-v1":
        raise ValueError(f"Unsupported sealed format: {sealed.get('format')!r}")
    context = str(sealed.get("context") or "savage-keys:hosted-v1")
    record = sealed.get("envelope")
    if not isinstance(record, dict):
        raise ValueError("Missing envelope object")
    master = _derive_envelope_key(shared_secret)
    decrypted = aead_decrypt(master, record, context)
    if decrypted is None:
        raise ValueError("Failed to authenticate or decrypt sealed key payload")
    parsed = json.loads(decrypted)
    if not isinstance(parsed, dict):
        raise ValueError("Decrypted payload must be a JSON object")
    return {str(k): str(v) for k, v in parsed.items()}


def sign_request_headers(
    body_bytes: bytes,
    signing_secret: str,
    *,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Compute replay-resistant HMAC-SHA256 authentication headers."""
    ts = int(timestamp if timestamp is not None else time.time())
    nc = nonce or py_secrets.token_hex(16)
    msg = f"{ts}.{nc}.".encode("utf-8") + body_bytes
    sig = hmac.new(signing_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return {
        "X-Savage-Timestamp": str(ts),
        "X-Savage-Nonce": nc,
        "X-Savage-Signature": f"v1={sig}",
    }


def verify_request_signature(
    body_bytes: bytes,
    headers: Mapping[str, str],
    signing_secret: str,
    *,
    max_skew_sec: int = 300,
    now_ts: int | None = None,
) -> bool:
    """Verify HMAC-SHA256 headers on the hosted service side."""
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    ts_raw = lowered.get("x-savage-timestamp", "").strip()
    nc = lowered.get("x-savage-nonce", "").strip()
    sig_hdr = lowered.get("x-savage-signature", "").strip()
    if not ts_raw or not nc or not sig_hdr.startswith("v1="):
        return False
    try:
        ts = int(ts_raw)
    except ValueError:
        return False
    ref_now = int(now_ts if now_ts is not None else time.time())
    if abs(ref_now - ts) > max_skew_sec:
        return False
    msg = f"{ts}.{nc}.".encode("utf-8") + body_bytes
    expected = "v1=" + hmac.new(signing_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_hdr)


def resolve_secret_bundle(
    keys: Iterable[str],
    *,
    store: SecretStore | None = None,
    env_map: Mapping[str, str] | None = None,
    prompt_if_missing: bool = False,
) -> dict[str, str]:
    """Resolve requested keys from OS keystore/vault into a clean mapping."""
    vault = store or KeyringVault()
    resolved: dict[str, str] = {}
    missing: list[str] = []
    for raw_k in keys:
        key = validate_key_name(raw_k)
        target_name = (env_map or {}).get(key, key)
        try:
            resolved[target_name] = ensure_secret(
                key,
                store=vault,
                prompt_if_missing=prompt_if_missing,
            )
        except MissingCredentialError:
            missing.append(key)
    if missing:
        raise MissingCredentialError(missing)
    return resolved


def deliver_via_https(
    url: str,
    keys: Iterable[str],
    *,
    store: SecretStore | None = None,
    env_map: Mapping[str, str] | None = None,
    bearer_token: str | None = None,
    bearer_token_key: str | None = None,
    signing_secret: str | None = None,
    seal_secret: str | None = None,
    method: str = "POST",
    extra_headers: Mapping[str, str] | None = None,
    timeout_sec: float = 15.0,
    allow_insecure_local: bool = False,
    opener: Any = None,
) -> DeliveryResult:
    """Push resolved secrets from OS keystore directly to a hosted HTTPS endpoint.

    Never writes plaintext payloads to disk and scrubs any secret strings from
    returned status/error messages.
    """
    safe_url = validate_hosted_url(url, allow_insecure_local=allow_insecure_local)
    vault = store or KeyringVault()
    secret_bundle = resolve_secret_bundle(keys, store=vault, env_map=env_map)

    auth_token = bearer_token
    if not auth_token and bearer_token_key:
        auth_token = ensure_secret(bearer_token_key, store=vault)

    secrets_for_redaction = list(secret_bundle.values())
    if auth_token:
        secrets_for_redaction.append(auth_token)
    if signing_secret:
        secrets_for_redaction.append(signing_secret)
    if seal_secret:
        secrets_for_redaction.append(seal_secret)

    try:
        if seal_secret:
            payload_obj: dict[str, Any] = seal_payload(secret_bundle, seal_secret)
        else:
            payload_obj = {"secrets": secret_bundle}

        body = json.dumps(payload_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "savage-keys/0.1",
        }
        if auth_token:
            headers["Authorization"] = f"Bearer {auth_token}"
        if signing_secret:
            headers.update(sign_request_headers(body, signing_secret))
        if extra_headers:
            for hk, hv in extra_headers.items():
                headers[str(hk)] = str(hv)

        req = urllib.request.Request(safe_url, data=body, headers=headers, method=method.upper())
        ssl_ctx = ssl.create_default_context() if safe_url.startswith("https://") else None

        if opener is not None:
            resp_ctx = opener(req, timeout=timeout_sec)
        else:
            resp_ctx = urllib.request.urlopen(req, timeout=timeout_sec, context=ssl_ctx)

        with resp_ctx as resp:
            status = int(getattr(resp, "status", 200))
            raw_out = resp.read().decode("utf-8", errors="replace")
        return DeliveryResult(
            ok=200 <= status < 300,
            transport="https-sealed" if seal_secret else "https",
            keys_delivered=tuple(secret_bundle.keys()),
            target=safe_url,
            status_code=status,
            output=redact_text(raw_out, secrets_for_redaction),
        )
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
        return DeliveryResult(
            ok=False,
            transport="https-sealed" if seal_secret else "https",
            keys_delivered=tuple(secret_bundle.keys()),
            target=safe_url,
            status_code=int(exc.code),
            error=redact_text(f"HTTP {exc.code}: {err_body}", secrets_for_redaction),
        )
    except Exception as exc:
        return DeliveryResult(
            ok=False,
            transport="https-sealed" if seal_secret else "https",
            keys_delivered=tuple(secret_bundle.keys()),
            target=safe_url,
            error=redact_text(str(exc), secrets_for_redaction),
        )
    finally:
        secret_bundle.clear()


def deliver_via_stdin_command(
    command: Sequence[str],
    keys: Iterable[str],
    *,
    store: SecretStore | None = None,
    env_map: Mapping[str, str] | None = None,
    format_mode: str = "raw",
    cwd: Path | None = None,
    timeout_sec: float = 30.0,
) -> DeliveryResult:
    """Pipe secret value(s) strictly via ``stdin`` to an external hosted-target CLI.

    Examples: ``gh secret set KEY``, ``gcloud secrets versions add NAME --data-file=-``,
    ``wrangler secret put KEY``, ``fly secrets import``. Secrets never appear in ``argv``.
    """
    cmd_list = [str(part) for part in command if str(part)]
    if not cmd_list:
        raise ValueError("Target command cannot be empty")
    key_list = [validate_key_name(k) for k in keys]
    if not key_list:
        raise ValueError("At least one key must be supplied")
    if format_mode == "raw" and len(key_list) != 1:
        raise ValueError("format_mode='raw' requires exactly one key; use format_mode='json' for multiple")

    vault = store or KeyringVault()
    secret_bundle = resolve_secret_bundle(key_list, store=vault, env_map=env_map)
    redactions = list(secret_bundle.values())

    try:
        if format_mode == "raw":
            stdin_text = next(iter(secret_bundle.values()))
        elif format_mode == "dotenv":
            stdin_text = "\n".join(f"{k}={v}" for k, v in secret_bundle.items()) + "\n"
        elif format_mode == "json":
            stdin_text = json.dumps(secret_bundle, separators=(",", ":"), sort_keys=True)
        else:
            raise ValueError(f"Unsupported format_mode {format_mode!r}; expected raw, dotenv, or json")

        proc = subprocess.run(
            cmd_list,
            input=stdin_text,
            text=True,
            capture_output=True,
            cwd=str(cwd) if cwd else None,
            timeout=timeout_sec,
            check=False,
        )
        combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part).strip()
        return DeliveryResult(
            ok=proc.returncode == 0,
            transport=f"stdin-{format_mode}",
            keys_delivered=tuple(secret_bundle.keys()),
            target=" ".join(cmd_list),
            status_code=int(proc.returncode),
            output=redact_text(combined, redactions),
            error=None if proc.returncode == 0 else f"Command exited with code {proc.returncode}",
        )
    finally:
        secret_bundle.clear()


def run_with_ephemeral_env(
    command: Sequence[str],
    keys: Iterable[str],
    *,
    store: SecretStore | None = None,
    env_map: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    capture_output: bool = True,
    timeout_sec: float | None = None,
) -> DeliveryResult:
    """Execute ``command`` with keys injected solely into child process memory."""
    cmd_list = [str(part) for part in command if str(part)]
    if not cmd_list:
        raise ValueError("Command cannot be empty")
    vault = store or KeyringVault()

    with ephemeral_env(keys, store=vault, env_map=dict(env_map) if env_map else None) as injected:
        proc_env = {**os.environ, **injected}
        redactions = list(injected.values())
        proc = subprocess.run(
            cmd_list,
            env=proc_env,
            cwd=str(cwd) if cwd else None,
            capture_output=capture_output,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        combined = ""
        if capture_output:
            combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part).strip()
        return DeliveryResult(
            ok=proc.returncode == 0,
            transport="ephemeral-env",
            keys_delivered=tuple(injected.keys()),
            target=" ".join(cmd_list),
            status_code=int(proc.returncode),
            output=redact_text(combined, redactions),
            error=None if proc.returncode == 0 else f"Command exited with code {proc.returncode}",
        )
