# savage-keys

API-agnostic OS credential vault, lifecycle/AI governance, secure **OS Keystore → Hosted / Container / Kubernetes** transport, and project scaffolder.

Core runtime has **zero required external dependencies** (pure Python 3.11+ standard library) so any web/app repository can depend on it or embed it via `savage-keys scaffold --mode embed`. Installing with the optional `[crypto]` extra enables vetted **ChaCha20-Poly1305** AEAD via `cryptography`.

## Security Architecture & Invariants

- **OS-native & TPM/machine-bound storage first**:
  - **Windows:** Windows Credential Manager (`advapi32`)
  - **macOS:** Keychain (`security`)
  - **Linux Desktop:** SecretService (`secret-tool`)
  - **Headless Linux VPS:** `systemd-creds` (`.cred` files bound to TPM2 / host key via `--with-key=auto`), avoiding co-located `.master.key` risk on headless servers. Pass `--no-master-key-file` (or `allow_master_key_file=False`) to refuse `.master.key` fallback altogether unless `SAVAGE_VAULT_MASTER_KEY`, OS keyring, or `systemd-creds` is active.
- **Vetted AEAD + Fast HKDF-SHA256**:
  - Uses **ChaCha20-Poly1305** (`cryptography`, via `savage-keys[crypto]`) with RFC 5869 **HKDF-SHA256** key derivation for 256-bit vault keys (pass `--require-vetted-aead` / `require_vetted_aead=True` to fail closed if `cryptography` is absent).
  - Pure-stdlib `HMAC-SHA256` + `SHA256-CTR` AEAD fallback keeps zero-dependency mode functional and maintains read compatibility with legacy PBKDF2 entries in `~/.savage-vault`.
- **Vault Precedence (No Silent Env Hijacking)**:
  - `KeyringVault` defaults to `allow_env=False` and `env_precedence="vault_first"` so ambient process environment variables cannot silently override stored keys. Opt in explicitly with `--allow-env` or `allow_env=True`.
- **Promiscuous / API-agnostic**: Stores any named secret, token, webhook secret, or API key (`OPENAI_API_KEY`, `STRIPE_SECRET_KEY`, `CF_API_TOKEN`, `custom.svc/token:v2`, etc.) without hardcoded provider lock-in.
- **No plaintext on disk or argv**: Secrets are never read from CLI arguments, never written to `.env` files, never printed in status output, and automatically scrubbed from logs/stderr (`redact_text`).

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
