"""API-agnostic OS credential vault, AI governance, hosted transport & scaffolder."""

from .aead import active_cipher_info, hkdf_sha256, validate_key_name
from .backends import describe_platform_storage, systemd_creds_available
from .containers import (
    SecretMountBundle,
    build_k8s_mount_snippet,
    build_k8s_secret_manifest,
    ephemeral_secret_mounts,
    find_tmpfs_staging_dir,
    is_tmpfs_path,
    mount_keys_to_container,
    mount_keys_to_kubernetes,
    normalize_container_runtime,
    sync_container_engine_secrets,
)
from .governance import AIGovernanceDecision, GovernanceViolationError, authorize_ai_credential_use
from .manifest import KeyManifest, KeySpec
from .metadata import CredentialPolicy, CredentialPolicyStore, make_scoped_key_name
from .redaction import REDACTED, redact_mapping, redact_text
from .scaffold import ScaffoldResult, scaffold_project
from .store import DEFAULT_SERVICE, KeyringVault, SecretLookup, SecretStore, StoreResult
from .transport import (
    DeliveryResult,
    deliver_via_https,
    deliver_via_stdin_command,
    resolve_secret_bundle,
    run_with_ephemeral_env,
    seal_payload,
    sign_request_headers,
    unseal_payload,
    validate_hosted_url,
    verify_request_signature,
)
from .workflow import (
    CredentialCheckResult,
    CredentialStatus,
    MissingCredentialError,
    check_keys,
    ensure_secret,
    ephemeral_env,
)

__all__ = [
    "AIGovernanceDecision",
    "CredentialCheckResult",
    "CredentialPolicy",
    "CredentialPolicyStore",
    "CredentialStatus",
    "DEFAULT_SERVICE",
    "DeliveryResult",
    "GovernanceViolationError",
    "KeyManifest",
    "KeySpec",
    "KeyringVault",
    "MissingCredentialError",
    "REDACTED",
    "ScaffoldResult",
    "SecretMountBundle",
    "SecretLookup",
    "SecretStore",
    "StoreResult",
    "active_cipher_info",
    "authorize_ai_credential_use",
    "build_k8s_mount_snippet",
    "build_k8s_secret_manifest",
    "check_keys",
    "deliver_via_https",
    "deliver_via_stdin_command",
    "describe_platform_storage",
    "ensure_secret",
    "ephemeral_env",
    "ephemeral_secret_mounts",
    "find_tmpfs_staging_dir",
    "hkdf_sha256",
    "is_tmpfs_path",
    "make_scoped_key_name",
    "mount_keys_to_container",
    "mount_keys_to_kubernetes",
    "normalize_container_runtime",
    "redact_mapping",
    "redact_text",
    "resolve_secret_bundle",
    "run_with_ephemeral_env",
    "scaffold_project",
    "seal_payload",
    "sign_request_headers",
    "sync_container_engine_secrets",
    "systemd_creds_available",
    "unseal_payload",
    "validate_hosted_url",
    "validate_key_name",
    "verify_request_signature",
]
