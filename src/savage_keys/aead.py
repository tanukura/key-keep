"""Authenticated encryption (AEAD) file vault with HKDF-SHA256 key derivation.

Requires vetted ``ChaCha20Poly1305`` from ``cryptography`` by default
(``require_vetted_aead=True``; install ``savage-keys[crypto]``). Pure-stdlib
``HMAC-SHA256`` + ``SHA256-CTR`` is available only as an explicit opt-in fallback
(``require_vetted_aead=False``) and remains readable for legacy vault entries.

Never silently masks unreadable encrypted entries as "not found": missing
``cryptography`` on a ChaCha20-Poly1305 record or failed authentication raises
``MissingCryptoBackendError`` / ``VaultIntegrityError``.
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

LEGACY_PBKDF2_ITERATIONS = 60_000

_VALID_KEY_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,160}$")


class VaultError(RuntimeError):
    """Base error raised when an existing vault entry cannot be read or written safely."""


class MissingCryptoBackendError(VaultError):
    """Raised when vetted ChaCha20-Poly1305 is required/stored without `cryptography`."""


class VaultIntegrityError(VaultError):
    """Raised when decrypting/authenticating an existing vault record fails."""


def _load_chacha20_poly1305():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        return ChaCha20Poly1305
    except ImportError:
        return None


def active_cipher_info() -> dict[str, Any]:
    """Return metadata describing the active AEAD cipher & KDF backend."""
    vetted = _load_chacha20_poly1305() is not None
    return {
        "aead": "chacha20-poly1305 (cryptography)" if vetted else "hmac-sha256-ctr (stdlib-fallback)",
        "vetted_aead": vetted,
        "kdf": "hkdf-sha256",
    }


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


def hkdf_sha256(ikm: bytes, *, salt: bytes, info: bytes, length: int = 64) -> bytes:
    """RFC 5869 HKDF-SHA256 for high-entropy 256-bit master keys."""
    prk = hmac.new(salt or (b"\x00" * 32), ikm, hashlib.sha256).digest()
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def get_master_key(
    vault_dir: Path,
    env_var: str = "SAVAGE_VAULT_MASTER_KEY",
    *,
    allow_key_file: bool = False,
    create_if_missing: bool = True,
) -> bytes:
    """Resolve the vault master key from env, or `.master.key` only if explicitly allowed."""
    env_key = (os.environ.get(env_var) or "").strip()
    if env_key:
        return hashlib.sha256(env_key.encode("utf-8")).digest()

    if not allow_key_file:
        raise VaultError(
            f"Refusing co-located .master.key fallback because allow_key_file=False; "
            f"set {env_var} or use OS keyring / systemd-creds."
        )

    key_file = vault_dir / ".master.key"
    if not key_file.exists():
        if not create_if_missing:
            raise VaultError(f"Vault master key does not exist at {key_file}")
        vault_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            try:
                os.chmod(vault_dir, 0o700)
            except OSError:
                pass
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
    require_vetted_aead: bool = True,
) -> dict[str, Any]:
    """Encrypt ``plaintext`` using HKDF-SHA256 + ChaCha20-Poly1305 (or explicit stdlib fallback)."""
    salt = secrets.token_bytes(16)
    aad_bytes = aad.encode("utf-8")
    pt = plaintext.encode("utf-8")
    chacha_cls = _load_chacha20_poly1305()

    if chacha_cls is not None:
        nonce = secrets.token_bytes(12)
        subkey = hkdf_sha256(master, salt=salt, info=aad_bytes, length=32)
        ct_and_tag = chacha_cls(subkey).encrypt(nonce, pt, aad_bytes)
        return {
            "v": 2,
            "alg": "chacha20-poly1305",
            "kdf": "hkdf-sha256",
            "s": base64.b64encode(salt).decode("ascii"),
            "n": base64.b64encode(nonce).decode("ascii"),
            "c": base64.b64encode(ct_and_tag).decode("ascii"),
        }

    if require_vetted_aead:
        raise MissingCryptoBackendError(
            "Vetted AEAD (ChaCha20-Poly1305) is required by default, but `cryptography` is not installed. "
            "Install `savage-keys[crypto]` or pass require_vetted_aead=False (--allow-stdlib-aead)."
        )

    nonce = secrets.token_bytes(16)
    derived = hkdf_sha256(master, salt=salt, info=aad_bytes, length=64)
    enc_key, mac_key = derived[:32], derived[32:]
    stream = _keystream(enc_key, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, stream))
    tag = hmac.new(mac_key, aad_bytes + nonce + ct, hashlib.sha256).hexdigest()
    return {
        "v": 2,
        "alg": "hmac-sha256-ctr",
        "kdf": "hkdf-sha256",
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
    raise_on_error: bool = False,
) -> str | None:
    """Decrypt and authenticate a v2 or legacy v1 vault record.

    Always raises ``MissingCryptoBackendError`` when ``alg == "chacha20-poly1305"``
    and ``cryptography`` is absent, so encrypted secrets are never misreported as absent.
    """
    try:
        alg = str(record.get("alg") or "hmac-sha256-ctr")
        kdf = str(record.get("kdf") or "pbkdf2-sha256")
        salt = base64.b64decode(record["s"])
        nonce = base64.b64decode(record["n"])
        ct = base64.b64decode(record["c"])
    except Exception as exc:
        if raise_on_error:
            raise VaultIntegrityError(f"Malformed vault entry for {aad!r}") from exc
        return None

    aad_bytes = aad.encode("utf-8")

    if alg == "chacha20-poly1305":
        chacha_cls = _load_chacha20_poly1305()
        if chacha_cls is None:
            raise MissingCryptoBackendError(
                f"Vault entry '{aad}' is encrypted with ChaCha20-Poly1305, "
                "but `cryptography` is not installed. Install `savage-keys[crypto]`."
            )
        try:
            subkey = hkdf_sha256(master, salt=salt, info=aad_bytes, length=32)
            pt = chacha_cls(subkey).decrypt(nonce, ct, aad_bytes)
            return pt.decode("utf-8")
        except Exception as exc:
            if raise_on_error:
                raise VaultIntegrityError(f"Failed to decrypt/authenticate '{aad}'") from exc
            return None

    try:
        tag = str(record["t"])
    except Exception as exc:
        if raise_on_error:
            raise VaultIntegrityError(f"Missing authentication tag for '{aad}'") from exc
        return None

    if kdf == "hkdf-sha256":
        derived = hkdf_sha256(master, salt=salt, info=aad_bytes, length=64)
    else:
        rec_iters = int(record.get("i") or LEGACY_PBKDF2_ITERATIONS)
        derived = hashlib.pbkdf2_hmac("sha256", master, salt, rec_iters, dklen=64)

    enc_key, mac_key = derived[:32], derived[32:]
    expected = hmac.new(mac_key, aad_bytes + nonce + ct, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, tag):
        if raise_on_error:
            raise VaultIntegrityError(f"MAC verification failed for '{aad}'")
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


def read_aead_store(
    vault_dir: Path,
    service: str,
    key: str,
    *,
    allow_key_file: bool = False,
) -> str | None:
    """Read and decrypt ``key`` under ``service`` from ``vault.enc.json``.

    Returns ``None`` only when ``key`` does not exist in ``vault.enc.json``.
    Raises ``VaultError`` if the record exists but cannot be unlocked/decrypted.
    """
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

    if rec.get("alg") == "chacha20-poly1305" and _load_chacha20_poly1305() is None:
        raise MissingCryptoBackendError(
            f"Vault entry '{aad}' is encrypted with ChaCha20-Poly1305, "
            "but `cryptography` is not installed. Install `savage-keys[crypto]`."
        )

    master = get_master_key(
        vault_dir,
        allow_key_file=allow_key_file,
        create_if_missing=False,
    )
    return aead_decrypt(master, rec, aad, raise_on_error=True)


def write_aead_store_result(
    vault_dir: Path,
    service: str,
    key: str,
    value: str,
    *,
    allow_key_file: bool = False,
    require_vetted_aead: bool = True,
) -> tuple[bool, str | None]:
    """Encrypt and atomically write ``key`` under ``service``, returning ``(ok, error)``."""
    try:
        master = get_master_key(vault_dir, allow_key_file=allow_key_file, create_if_missing=True)
        vault_dir.mkdir(parents=True, exist_ok=True)
        store_file = vault_dir / "vault.enc.json"
        data = _load_store_json(store_file)
        aad = f"{service}:{key}"
        service_bucket = data.get(service)
        if not isinstance(service_bucket, dict):
            service_bucket = {}
            data[service] = service_bucket
        service_bucket[key] = aead_encrypt(
            master,
            value,
            aad,
            require_vetted_aead=require_vetted_aead,
        )

        tmp = store_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        _restrict_file_permissions(tmp)
        os.replace(tmp, store_file)
        return True, None
    except Exception as exc:
        return False, str(exc)


def write_aead_store(
    vault_dir: Path,
    service: str,
    key: str,
    value: str,
    *,
    allow_key_file: bool = False,
    require_vetted_aead: bool = True,
) -> bool:
    """Boolean wrapper around ``write_aead_store_result``."""
    ok, _ = write_aead_store_result(
        vault_dir,
        service,
        key,
        value,
        allow_key_file=allow_key_file,
        require_vetted_aead=require_vetted_aead,
    )
    return ok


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
