"""OS-native Credential Manager backends (Windows CredMan, macOS Keychain, Linux SecretService)."""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
from pathlib import Path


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


def describe_platform_storage(
    service: str = "savage-keys",
    os_secrets_dir: Path | None = None,
    shared_vault_dir: Path | None = None,
) -> dict[str, str]:
    """Describe active OS credential manager backend and encrypted vault directories."""
    if sys.platform == "win32":
        native = "Windows Credential Manager (advapi32)"
    elif sys.platform == "darwin":
        native = "macOS Keychain (security)" if shutil.which("security") else "macOS AEAD Vault"
    else:
        native = (
            "Linux SecretService (secret-tool)"
            if shutil.which("secret-tool")
            else "Linux XDG AEAD Vault"
        )
    return {
        "platform": sys.platform,
        "service": service,
        "native_backend": native,
        "os_secrets_dir": str(os_secrets_dir or default_os_secrets_dir(service)),
        "shared_vault_dir": str(shared_vault_dir or default_shared_vault_dir()),
    }
