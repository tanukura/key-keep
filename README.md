# savage-keys

API-agnostic OS credential vault, lifecycle/AI governance, secure **OS Keystore → Hosted / Container / Kubernetes** transport, and project scaffolder.

Core runtime has **zero required external dependencies** (pure Python 3.11+ standard library) so any web/app repository can depend on it or embed it via `savage-keys scaffold --mode embed`. Installing with the optional `[crypto]` extra enables vetted **ChaCha20-Poly1305** AEAD via `cryptography`.

## Security Architecture & Fail-Closed Defaults

- **Fail-Closed by Default**:
  - `allow_master_key_file=False` (`--no-master-key-file` default): never silently creates a co-located `.master.key` next to `vault.enc.json`. Headless hosts must have OS keyring, usable `systemd-creds`, or `SAVAGE_VAULT_MASTER_KEY` supplied externally (pass `--allow-master-key-file` only for disposable local dev).
  - `require_vetted_aead=True` (`--require-vetted-aead` default): requires **ChaCha20-Poly1305** via `cryptography` (`savage-keys[crypto]`) with RFC 5869 **HKDF-SHA256**. Pass `--allow-stdlib-aead` (`require_vetted_aead=False`) explicitly if you want pure-stdlib `HMAC-SHA256-CTR`.
  - **No Masked Cipher Errors**: If a vault contains `chacha20-poly1305` entries and `cryptography` is missing, `lookup()` / `get()` raises `MissingCryptoBackendError` (and CLI `check` exits with code `2` + JSON error) instead of pretending the key is absent.
- **OS-Native & Live-Probed `systemd-creds`**:
  - **Windows:** Windows Credential Manager (`advapi32`)
  - **macOS:** Keychain (`security`)
  - **Linux Desktop:** SecretService (`secret-tool`)
  - **Headless Linux VPS:** `systemd-creds` (`.cred` files bound to TPM2 / host key via `--with-key=auto`).
    - On **systemd >= 256** when running as a non-root user (`os.geteuid() != 0`), `savage-keys` automatically passes `--user` to `systemd-creds encrypt/decrypt`.
    - `savage-keys backends` runs a live `systemd-creds encrypt` probe (`systemd_creds_usable`) so unprivileged systemd <= 255 `Permission denied` errors are surfaced explicitly instead of misreporting `systemd-creds` as active or silently falling back to `.master.key`.
- **Vault Precedence & CI Compatibility**:
  - `KeyringVault` uses `env_precedence="vault_first"` so ambient environment variables can never silently override stored keys.
  - `allow_env=None` (default) auto-enables `vault_first` env fallback inside CI pipelines (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `BUILDKITE`, etc.) and ignores process env elsewhere unless `--allow-env` is passed. Pass `--no-env` (`allow_env=False`) to disable env fallback even in CI.
- **Threat Model Boundary**:
  - At-rest encryption (`systemd-creds` / ChaCha20 vault) protects against disk, snapshot, and backup theft and cross-user reads. Any process running under the **same UID** can run `systemd-creds decrypt` or call the same user key root; isolate services with dedicated OS service users or systemd unit `LoadCredentialEncrypted=`.
- **Promiscuous / API-agnostic**: Stores any named secret, token, webhook secret, or API key (`OPENAI_API_KEY`, `STRIPE_SECRET_KEY`, `WEBHOOK_SECRET`, `custom.svc/token:v2`, etc.) without provider lock-in.
- **No plaintext on disk or argv**: Secrets are never read from CLI arguments, never written to `.env` files, never printed in status output, and automatically scrubbed from logs/stderr (`redact_text`).

## Rootless `systemd` & Podman Quadlet Workflow

For any headless service running rootless Podman Quadlets (`*.container`), verify storage and strict defaults under the **actual service user** (`sudo -u <service-user>` or the user unit environment):

```bash
# 1. Inspect live systemd-creds usability (--user on systemd >= 256), UID, and AEAD readiness
savage-keys --service my-service --no-master-key-file --require-vetted-aead backends
savage-keys --service my-service --no-master-key-file --require-vetted-aead service-ready

# 2. Test writing a secret as the service user (fails loudly on systemd <= 255 rootless rather than writing .master.key)
printf '%s' "$SERVICE_PRIVATE_KEY" | savage-keys --service my-service --no-master-key-file --require-vetted-aead set SERVICE_PRIVATE_KEY --stdin --no-share

# 3. Generate Podman Quadlet [Container] Secret= lines without printing any secret values
savage-keys quadlet-secrets --map SERVICE_PRIVATE_KEY=/run/secrets/service.pem
```

## Hosted, Container & Kubernetes Delivery

- **Ephemeral child env (`exec` / `ephemeral_env`)**: Injects resolved keys only into child process memory.
- **HTTPS + HMAC-SHA256 / Sealed Envelope (`push-https` / `deliver_via_https`)**: Enforces `https://` (`allow_insecure_local=True` required for loopback HTTP), signs payloads with timestamp + nonce HMAC headers, and supports end-to-end AEAD sealing (`seal_payload` / `unseal_payload`).
- **Stdin-piped host CLIs (`push-stdin` / `deliver_via_stdin_command`)**: Pipes `raw`, `dotenv`, or `json` payloads via `stdin` to `gh secret set`, `gcloud secrets`, `wrangler secret put`, `fly secrets`, etc.
- **Podman, Docker & `nerdctl` (`mount-container` / `mount_keys_to_container` / `ephemeral_secret_mounts`)**:
  - `bind-mount` (default): Stages `0o600` secret files read-only at `/run/secrets/<KEY>:ro` — auto-selecting RAM-backed Linux **`tmpfs`** (`$XDG_RUNTIME_DIR` or `/dev/shm`) when available so secrets never touch SSD/CoW blocks, then wiping on exit.
  - `podman-secret` / `docker-secret`: Pipes secrets via `stdin` to `podman secret create --replace` or `docker secret create` and attaches `--secret ...,target=/run/secrets/<KEY>`. *(Note: Podman's local `file` secret driver is unencrypted on disk; prefer `tmpfs` `bind-mount` or `systemd-creds` on Linux hosts requiring encryption at rest.)*
- **Kubernetes / OpenShift / k3s (`mount-k8s` / `mount_keys_to_kubernetes`)**: Builds `v1` `Secret` manifests purely in memory and pipes via `stdin` to `kubectl apply -f -` (plus `build_k8s_mount_snippet()` for PodSpec `volumes`/`volumeMounts`).

## Quickstart

```bash
# Install with vetted ChaCha20-Poly1305 crypto (or omit [crypto] for pure stdlib)
pip install -e ".[crypto,dev]"

# Inspect active backend, cipher, KDF, and warnings
savage-keys backends

# Store any API key interactively (hidden input) or via stdin
savage-keys set OPENAI_API_KEY
echo "secret-val" | savage-keys set CUSTOM_API_TOKEN --stdin

# Verify presence without revealing values
savage-keys check --keys OPENAI_API_KEY CUSTOM_API_TOKEN

# Run any command with secrets injected solely into child memory
savage-keys exec --keys OPENAI_API_KEY -- python app.py

# Push keys cleanly over HTTPS (TLS + HMAC signed + AEAD sealed)
savage-keys push-https --url https://host.example.com/api/secrets --keys OPENAI_API_KEY --bearer-key DEPLOY_TOKEN --sign-key HMAC_SECRET --seal-key SEAL_KEY

# Mount secrets into Podman or Docker (/run/secrets/<KEY>, tmpfs-backed on Linux)
savage-keys mount-container --runtime podman --image ghcr.io/tanukura/app:latest --keys OPENAI_API_KEY

# Apply secrets directly to Kubernetes via kubectl stdin
savage-keys mount-k8s --secret-name app-secrets --namespace prod --keys OPENAI_API_KEY

# Scaffold savage-keys into any product repository (dependency or zero-dep --mode embed)
savage-keys scaffold C:\path\to\my-app --app my-app --mode embed
```
