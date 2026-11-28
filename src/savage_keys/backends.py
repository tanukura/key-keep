"""OS-native Credential Manager backends (Windows CredMan, macOS Keychain, Linux SecretService)."""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from .aead import active_cipher_info


def default_os_secrets_dir(app_name: str = "savage-keys") -> Path:
    """Return the per-user OS config secrets directory (never inside a repository)."""
    clean_app = (app_name or "savage-keys").strip() or "savage-keys"
    if sys.platform == "win32":
        base = os.environ.get("APPDATA")
        root = Path(base) if base else Path.home() / "AppData" / "Roaming"
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support"
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        root = Path(xdg) if xdg else Path.home() / ".config"

    target = root / clean_app / "secrets"
    target.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(target, 0o700)
        except OSError:
            pass
    return target


def default_shared_vault_dir() -> Path:
    """Return the user-level shared encrypted vault directory."""
    env_home = (os.environ.get("SAVAGE_VAULT_HOME") or "").strip()
    if env_home:
        return Path(env_home).expanduser()
    return Path.home() / ".savage-vault"


def _win_credential_struct():
    import ctypes.wintypes as wt

    class CREDENTIALW(ctypes.Structure):
        _fields_ = [
            ("Flags", wt.DWORD),
            ("Type", wt.DWORD),
            ("TargetName", wt.LPWSTR),
            ("Comment", wt.LPWSTR),
            ("LastWritten", wt.FILETIME),
            ("CredentialBlobSize", wt.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
            ("Persist", wt.DWORD),
            ("AttributeCount", wt.DWORD),
            ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wt.LPWSTR),
            ("UserName", wt.LPWSTR),
        ]

    return wt, CREDENTIALW


def win_cred_targets(service: str, key: str) -> list[str]:
    """Return candidate Windows Credential Manager target names in lookup order."""
    return [f"{service}:{key}", f"{key}@{service}"]


def win_cred_get(service: str, key: str) -> str | None:
    """Read a generic credential from Windows Credential Manager."""
    if sys.platform != "win32":
        return None
    wt, CREDENTIALW = _win_credential_struct()
    advapi32 = ctypes.windll.advapi32
    advapi32.CredReadW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        wt.DWORD,
        ctypes.POINTER(ctypes.POINTER(CREDENTIALW)),
    ]
    advapi32.CredReadW.restype = wt.BOOL
    advapi32.CredFree.argtypes = [ctypes.c_void_p]

    for target in win_cred_targets(service, key):
        pcred = ctypes.POINTER(CREDENTIALW)()
        if not advapi32.CredReadW(target, 1, 0, ctypes.byref(pcred)):
            continue
        try:
            cred = pcred.contents
            raw = bytes(cred.CredentialBlob[: cred.CredentialBlobSize])
            for enc in ("utf-16-le", "utf-8"):
                try:
                    decoded = raw.decode(enc).rstrip("\x00")
                    if decoded:
                        return decoded
                except UnicodeDecodeError:
                    continue
            return None
        finally:
            advapi32.CredFree(pcred)
    return None


def win_cred_set(service: str, key: str, value: str, comment: str | None = None) -> bool:
    """Write a generic credential into Windows Credential Manager."""
    if sys.platform != "win32":
        return False
    wt, CREDENTIALW = _win_credential_struct()
    advapi32 = ctypes.windll.advapi32
    advapi32.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIALW), wt.DWORD]
    advapi32.CredWriteW.restype = wt.BOOL

    blob = value.encode("utf-16-le")
    buf = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
    cred = CREDENTIALW(
        Flags=0,
        Type=1,  # CRED_TYPE_GENERIC
        TargetName=f"{service}:{key}",
        Comment=comment or f"{service} credential",
        CredentialBlobSize=len(blob),
        CredentialBlob=buf,
        Persist=2,  # CRED_PERSIST_LOCAL_MACHINE
        AttributeCount=0,
        Attributes=None,
        TargetAlias=None,
        UserName=key,
    )
    return bool(advapi32.CredWriteW(ctypes.byref(cred), 0))


def win_cred_delete(service: str, key: str) -> bool:
    """Delete a generic credential from Windows Credential Manager."""
    if sys.platform != "win32":
        return False
    import ctypes.wintypes as wt

    advapi32 = ctypes.windll.advapi32
    advapi32.CredDeleteW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD]
    advapi32.CredDeleteW.restype = wt.BOOL

    deleted = False
    for target in win_cred_targets(service, key):
        if advapi32.CredDeleteW(target, 1, 0):
            deleted = True
    return deleted


def win_cred_list_keys(service: str) -> list[str]:
    """Enumerate stored key names for ``service`` in Windows Credential Manager (never reads secrets)."""
    if sys.platform != "win32":
        return []
    wt, CREDENTIALW = _win_credential_struct()
    advapi32 = ctypes.windll.advapi32
    advapi32.CredEnumerateW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(ctypes.POINTER(ctypes.POINTER(CREDENTIALW))),
    ]
    advapi32.CredEnumerateW.restype = wt.BOOL
    advapi32.CredFree.argtypes = [ctypes.c_void_p]

    count = wt.DWORD(0)
    creds = ctypes.POINTER(ctypes.POINTER(CREDENTIALW))()
    prefix = f"{service}:"
    suffix = f"@{service}"
    keys: set[str] = set()
    for pattern in (f"{prefix}*", f"*{suffix}"):
        if not advapi32.CredEnumerateW(pattern, 0, ctypes.byref(count), ctypes.byref(creds)):
            continue
        try:
            for idx in range(count.value):
                target = creds[idx].contents.TargetName or ""
                if target.startswith(prefix):
                    keys.add(target[len(prefix) :])
                elif target.endswith(suffix):
                    keys.add(target[: -len(suffix)])
        finally:
            advapi32.CredFree(creds)
    return sorted(k for k in keys if k)


def mac_keychain_get(service: str, key: str) -> str | None:
    """Read a generic password from macOS Keychain."""
    if sys.platform != "darwin" or not shutil.which("security"):
        return None
    proc = subprocess.run(
        ["security", "find-generic-password", "-s", service, "-a", key, "-w"],
        capture_output=True,
        text=True,
        timeout=5.0,
    )
    val = proc.stdout.strip()
    return val if proc.returncode == 0 and val else None


def mac_keychain_set(service: str, key: str, value: str) -> bool:
    """Write or update a generic password in macOS Keychain."""
    if sys.platform != "darwin" or not shutil.which("security"):
        return False
    proc = subprocess.run(
        ["security", "add-generic-password", "-U", "-s", service, "-a", key, "-w", value],
        capture_output=True,
        text=True,
        timeout=5.0,
    )
    return proc.returncode == 0


def mac_keychain_delete(service: str, key: str) -> bool:
    """Delete a generic password from macOS Keychain."""
    if sys.platform != "darwin" or not shutil.which("security"):
        return False
    proc = subprocess.run(
        ["security", "delete-generic-password", "-s", service, "-a", key],
        capture_output=True,
        timeout=5.0,
    )
    return proc.returncode == 0


def linux_secret_get(service: str, key: str) -> str | None:
    """Read a secret from Linux SecretService via ``secret-tool``."""
    if not sys.platform.startswith("linux") or not shutil.which("secret-tool"):
        return None
    proc = subprocess.run(
        ["secret-tool", "lookup", "service", service, "key", key],
        capture_output=True,
        text=True,
        timeout=5.0,
    )
    val = proc.stdout.strip()
    return val if proc.returncode == 0 and val else None


def linux_secret_set(service: str, key: str, value: str) -> bool:
    """Write a secret to Linux SecretService via ``secret-tool``."""
    if not sys.platform.startswith("linux") or not shutil.which("secret-tool"):
        return False
    proc = subprocess.run(
        ["secret-tool", "store", f"--label={service} {key}", "service", service, "key", key],
        input=value,
        capture_output=True,
        text=True,
        timeout=5.0,
    )
    return proc.returncode == 0


def linux_secret_delete(service: str, key: str) -> bool:
    """Delete a secret from Linux SecretService via ``secret-tool``."""
    if not sys.platform.startswith("linux") or not shutil.which("secret-tool"):
        return False
    proc = subprocess.run(
        ["secret-tool", "clear", "service", service, "key", key],
        capture_output=True,
        timeout=5.0,
    )
    return proc.returncode == 0


def _systemd_version(sc_bin: str) -> int | None:
    try:
        proc = subprocess.run(
            [sc_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        m = re.search(r"systemd\s+(\d+)", (proc.stdout or "") + "\n" + (proc.stderr or ""))
        if m:
            return int(m.group(1))
    except Exception:
        pass
    return None


def _is_unprivileged_user() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() != 0)


def probe_systemd_creds(*, with_key: str = "auto") -> dict[str, object]:
    """Probe whether `systemd-creds` is both present AND able to encrypt for this UID."""
    sc_bin = shutil.which("systemd-creds")
    if not sys.platform.startswith("linux") or not sc_bin:
        return {
            "available": False,
            "usable": False,
            "version": None,
            "user_mode": False,
            "error": None,
        }
    ver = _systemd_version(sc_bin)
    unprivileged = _is_unprivileged_user()
    supports_user_flag = bool(ver is not None and ver >= 256)
    use_user = unprivileged and supports_user_flag

    cmd = [sc_bin, "encrypt", "--name=savage-keys-probe", f"--with-key={with_key}"]
    if use_user:
        cmd.append("--user")
    cmd.extend(["-", "-"])

    try:
        proc = subprocess.run(
            cmd,
            input="probe",
            capture_output=True,
            text=True,
            timeout=8.0,
            check=False,
        )
        if proc.returncode == 0:
            return {
                "available": True,
                "usable": True,
                "version": ver,
                "user_mode": use_user,
                "error": None,
            }
        err_msg = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        if unprivileged and not supports_user_flag and "permission denied" in err_msg.lower():
            err_msg += " (--user credentials require systemd >= 256 for unprivileged users)"
        return {
            "available": True,
            "usable": False,
            "version": ver,
            "user_mode": use_user,
            "error": err_msg,
        }
    except Exception as exc:
        return {
            "available": True,
            "usable": False,
            "version": ver,
            "user_mode": use_user,
            "error": str(exc),
        }


def describe_platform_storage(
    service: str = "savage-keys",
    os_secrets_dir: Path | None = None,
    shared_vault_dir: Path | None = None,
    systemd_creds_dir: Path | None = None,
) -> dict[str, object]:
    """Describe active OS credential backends, live `systemd-creds` usability, AEAD & posture."""
    cipher = active_cipher_info()
    sc_probe = probe_systemd_creds()
    warnings: list[str] = []

    if sys.platform == "win32":
        native = "Windows Credential Manager (advapi32)"
    elif sys.platform == "darwin":
        native = "macOS Keychain (security)" if shutil.which("security") else "macOS AEAD Vault"
    else:
        has_ss = bool(shutil.which("secret-tool") and os.environ.get("DBUS_SESSION_BUS_ADDRESS"))
        if has_ss:
            native = "Linux SecretService (secret-tool)"
        elif sc_probe["usable"]:
            mode_note = "--user TPM2/host" if sc_probe["user_mode"] else "system TPM2/host"
            native = f"Linux systemd-creds ({mode_note})"
        elif sc_probe["available"]:
            native = f"Linux AEAD Vault (systemd-creds unusable: {sc_probe['error']})"
            warnings.append(f"systemd-creds present but cannot encrypt for this user: {sc_probe['error']}")
        else:
            native = "Linux headless AEAD Vault (requires SAVAGE_VAULT_MASTER_KEY unless .master.key allowed)"

    if not cipher["vetted_aead"]:
        warnings.append(
            "cryptography not installed: strict mode rejects writes/reads of ChaCha20-Poly1305 entries; install `savage-keys[crypto]`."
        )

    geteuid = getattr(os, "geteuid", None)
    uid_val = int(geteuid()) if geteuid is not None else None

    return {
        "platform": sys.platform,
        "uid": uid_val,
        "service": service,
        "native_backend": native,
        "aead": cipher["aead"],
        "vetted_aead": cipher["vetted_aead"],
        "kdf": cipher["kdf"],
        "systemd_creds_available": bool(sc_probe["available"]),
        "systemd_creds_usable": bool(sc_probe["usable"]),
        "systemd_creds_version": sc_probe["version"],
        "systemd_creds_user_mode": bool(sc_probe["user_mode"]),
        "systemd_creds_error": sc_probe["error"],
        "systemd_creds_dir": str(systemd_creds_dir or default_systemd_creds_dir(service)),
        "os_secrets_dir": str(os_secrets_dir or default_os_secrets_dir(service)),
        "shared_vault_dir": str(shared_vault_dir or default_shared_vault_dir()),
        "threat_model": (
            "At-rest encryption protects against disk/snapshot/backup theft and cross-user reads. "
            "Same-UID processes can decrypt stored credentials; isolate services with separate OS users or systemd LoadCredentialEncrypted=."
        ),
        "warnings": warnings,
    }


def default_systemd_creds_dir(app_name: str = "savage-keys") -> Path:
    """Return directory storing `systemd-creds` encrypted `.cred` files."""
    env_dir = (os.environ.get("SAVAGE_SYSTEMD_CREDS_DIR") or "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    clean_app = (app_name or "savage-keys").strip() or "savage-keys"
    if sys.platform.startswith("linux"):
        xdg = os.environ.get("XDG_CONFIG_HOME")
        root = Path(xdg) if xdg else Path.home() / ".config"
    else:
        root = Path.home() / ".config"
    return root / clean_app / "credstore.encrypted"


def _systemd_cred_slug(service: str, key: str) -> str:
    raw = f"{service}__{key}".strip()
    return re.sub(r"[^A-Za-z0-9._-]", "_", raw)


def systemd_creds_available() -> bool:
    """Return True when `systemd-creds` is both present and usable for the current user."""
    return bool(probe_systemd_creds()["usable"])


def systemd_creds_set_with_error(
    service: str,
    key: str,
    value: str,
    *,
    creds_dir: Path | None = None,
    with_key: str = "auto",
) -> tuple[bool, str | None]:
    """Encrypt ``value`` with `systemd-creds`, automatically passing ``--user`` on systemd >= 256 when unprivileged."""
    sc_bin = shutil.which("systemd-creds")
    if not sys.platform.startswith("linux") or not sc_bin:
        return False, "systemd-creds unavailable on this platform"

    ver = _systemd_version(sc_bin)
    unprivileged = _is_unprivileged_user()
    if unprivileged and (ver is None or ver < 256):
        return (
            False,
            f"systemd-creds unprivileged `--user` requires systemd >= 256 (detected {ver or 'unknown'})",
        )

    target_dir = creds_dir or default_systemd_creds_dir(service)
    target_dir.mkdir(parents=True, exist_ok=True)
    slug = _systemd_cred_slug(service, key)
    out_file = target_dir / f"{slug}.cred"
    tmp_file = target_dir / f"{slug}.cred.tmp"
    cmd = [sc_bin, "encrypt", f"--name={slug}", f"--with-key={with_key}"]
    if unprivileged:
        cmd.append("--user")
    cmd.extend(["-", str(tmp_file)])

    proc = subprocess.run(cmd, input=value, capture_output=True, text=True, timeout=10.0, check=False)
    if proc.returncode != 0:
        tmp_file.unlink(missing_ok=True)
        err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        return False, f"systemd-creds encrypt failed: {err}"
    try:
        os.chmod(tmp_file, 0o600)
    except OSError:
        pass
    os.replace(tmp_file, out_file)
    return True, None


def systemd_creds_set(
    service: str,
    key: str,
    value: str,
    *,
    creds_dir: Path | None = None,
    with_key: str = "auto",
) -> bool:
    ok, _ = systemd_creds_set_with_error(
        service,
        key,
        value,
        creds_dir=creds_dir,
        with_key=with_key,
    )
    return ok


def systemd_creds_get(
    service: str,
    key: str,
    *,
    creds_dir: Path | None = None,
) -> str | None:
    """Decrypt a `systemd-creds` encrypted `.cred` file directly to memory via stdout."""
    sc_bin = shutil.which("systemd-creds")
    if not sys.platform.startswith("linux") or not sc_bin:
        return None
    target_dir = creds_dir or default_systemd_creds_dir(service)
    slug = _systemd_cred_slug(service, key)
    cred_file = target_dir / f"{slug}.cred"
    if not cred_file.is_file():
        return None

    cmd = [sc_bin, "decrypt", f"--name={slug}"]
    ver = _systemd_version(sc_bin)
    if _is_unprivileged_user() and ver is not None and ver >= 256:
        cmd.append("--user")
    cmd.extend([str(cred_file), "-"])

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10.0, check=False)
    if proc.returncode != 0:
        return None
    val = proc.stdout.rstrip("\r\n")
    return val or None


def systemd_creds_delete(
    service: str,
    key: str,
    *,
    creds_dir: Path | None = None,
) -> bool:
    """Delete an encrypted `.cred` file for ``service`` and ``key``."""
    target_dir = creds_dir or default_systemd_creds_dir(service)
    cred_file = target_dir / f"{_systemd_cred_slug(service, key)}.cred"
    if cred_file.is_file():
        cred_file.unlink(missing_ok=True)
        return True
    return False


def systemd_creds_list_keys(service: str, *, creds_dir: Path | None = None) -> list[str]:
    """List key names stored as `.cred` files for ``service`` (never decrypts values)."""
    target_dir = creds_dir or default_systemd_creds_dir(service)
    if not target_dir.is_dir():
        return []
    prefix = f"{re.sub(r'[^A-Za-z0-9._-]', '_', service.strip())}__"
    keys: list[str] = []
    for p in target_dir.glob("*.cred"):
        stem = p.stem
        if stem.startswith(prefix):
            keys.append(stem[len(prefix) :])
    return sorted(keys)
