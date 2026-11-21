"""Pure-stdlib authenticated encryption (AEAD) file vault.

Provides per-entry PBKDF2-HMAC-SHA256 key derivation, SHA256-CTR stream
encryption, and HMAC-SHA256 integrity verification bound to ``service:key`` AAD.
Never writes plaintext secrets to disk. Compatible with ``~/.savage-vault``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any

PBKDF2_ITERATIONS = 60_000

_VALID_KEY_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,160}$")


def validate_key_name(key: str) -> str:
    """Validate and normalize an API-agnostic credential key identifier."""
    clean = key.strip()
    if not clean:
        raise ValueError("Credential key name cannot be empty")
    if ".." in clean or clean.startswith(("/", "\\")):
        raise ValueError(f"Unsafe credential key name: {key!r}")
    if not _VALID_KEY_RE.match(clean):
        raise ValueError(
            f"Invalid credential key name {key!r}: only [A-Za-z0-9._:@/-] up to 160 chars allowed"
        )
    return clean


def _restrict_file_permissions(path: Path) -> None:
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def get_master_key(vault_dir: Path, env_var: str = "SAVAGE_VAULT_MASTER_KEY") -> bytes:
    """Resolve or lazily initialize the local vault master key."""
    env_key = (os.environ.get(env_var) or "").strip()
    if env_key:
        return hashlib.sha256(env_key.encode("utf-8")).digest()

    vault_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(vault_dir, 0o700)
        except OSError:
            pass
    key_file = vault_dir / ".master.key"
    if not key_file.exists():
        tmp = key_file.with_suffix(".tmp")
        tmp.write_text(secrets.token_hex(32) + "\n", encoding="utf-8")
        _restrict_file_permissions(tmp)
        os.replace(tmp, key_file)
    _restrict_file_permissions(key_file)
    return hashlib.sha256(key_file.read_text(encoding="utf-8").strip().encode("utf-8")).digest()


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hmac.new(enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])


def aead_encrypt(
    master: bytes,
    plaintext: str,
    aad: str,
    *,
    iterations: int = PBKDF2_ITERATIONS,
) -> dict[str, str]:
    """Encrypt ``plaintext`` with authenticated associated data ``aad``."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", master, salt, iterations, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    pt = plaintext.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, stream))
    tag = hmac.new(mac_key, aad.encode("utf-8") + nonce + ct, hashlib.sha256).hexdigest()
    return {
        "s": base64.b64encode(salt).decode("ascii"),
        "n": base64.b64encode(nonce).decode("ascii"),
        "c": base64.b64encode(ct).decode("ascii"),
        "t": tag,
    }


def aead_decrypt(
    master: bytes,
    record: dict[str, Any],
    aad: str,
    *,
    iterations: int = PBKDF2_ITERATIONS,
) -> str | None:
    """Decrypt and authenticate an AEAD record; returns ``None`` on mismatch."""
    try:
        salt = base64.b64decode(record["s"])
        nonce = base64.b64decode(record["n"])
        ct = base64.b64decode(record["c"])
        tag = str(record["t"])
        rec_iters = int(record.get("i") or iterations)
    except Exception:
        return None
    derived = hashlib.pbkdf2_hmac("sha256", master, salt, rec_iters, dklen=64)
    enc_key, mac_key = derived[:32], derived[32:]
    expected = hmac.new(mac_key, aad.encode("utf-8") + nonce + ct, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, tag):
        return None
    stream = _keystream(enc_key, nonce, len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, stream))
    return pt.decode("utf-8")


def _load_store_json(store_file: Path) -> dict[str, Any]:
    if not store_file.is_file():
        return {}
    try:
        loaded = json.loads(store_file.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}
    except Exception:
        return {}


def list_aead_keys(vault_dir: Path, service: str) -> list[str]:
    """List stored key names under ``service`` without decrypting secret values."""
    data = _load_store_json(vault_dir / "vault.enc.json")
    keys: set[str] = set()
    scoped = data.get(service)
    if isinstance(scoped, dict):
        keys.update(str(k) for k in scoped.keys())
    prefix = f"{service}:"
    for raw_k in data.keys():
        if isinstance(raw_k, str) and raw_k.startswith(prefix):
            keys.add(raw_k[len(prefix) :])
    return sorted(keys)


def read_aead_store(vault_dir: Path, service: str, key: str) -> str | None:
    """Read and decrypt ``key`` under ``service`` from ``vault.enc.json``."""
    store_file = vault_dir / "vault.enc.json"
    data = _load_store_json(store_file)
    if not data:
        return None

    aad = f"{service}:{key}"
    scoped = data.get(service)
    rec = scoped.get(key) if isinstance(scoped, dict) else None
    if not isinstance(rec, dict):
        flat = data.get(aad)
        rec = flat if isinstance(flat, dict) else None
    if not isinstance(rec, dict):
        return None

    master = get_master_key(vault_dir)
    return aead_decrypt(master, rec, aad)


def write_aead_store(vault_dir: Path, service: str, key: str, value: str) -> bool:
    """Encrypt and atomically write ``key`` under ``service`` into ``vault.enc.json``."""
    try:
        vault_dir.mkdir(parents=True, exist_ok=True)
        store_file = vault_dir / "vault.enc.json"
        data = _load_store_json(store_file)
        master = get_master_key(vault_dir)
        aad = f"{service}:{key}"
        service_bucket = data.get(service)
        if not isinstance(service_bucket, dict):
            service_bucket = {}
            data[service] = service_bucket
        service_bucket[key] = aead_encrypt(master, value, aad)

        tmp = store_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        _restrict_file_permissions(tmp)
        os.replace(tmp, store_file)
        return True
    except Exception:
        return False


def delete_aead_store(vault_dir: Path, service: str, key: str) -> bool:
    """Delete ``key`` under ``service`` from ``vault.enc.json`` if present."""
    store_file = vault_dir / "vault.enc.json"
    data = _load_store_json(store_file)
    if not data:
        return False

    removed = False
    scoped = data.get(service)
    if isinstance(scoped, dict) and key in scoped:
        del scoped[key]
        removed = True
    flat_key = f"{service}:{key}"
    if flat_key in data:
        del data[flat_key]
        removed = True

    if removed:
        try:
            tmp = store_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            _restrict_file_permissions(tmp)
            os.replace(tmp, store_file)
        except Exception:
            return False
    return removed
