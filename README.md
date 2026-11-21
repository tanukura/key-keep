# savage-keys

API-agnostic OS credential vault, lifecycle/AI governance, secure **OS Keystore → Hosted Target** transport, and project scaffolder.

Designed with **zero external runtime dependencies** (Python 3.11+ standard library only) so any web/app repository can depend on it or embed it via `savage-keys scaffold`.

## Security Invariants

- **OS-native first**: Uses Windows Credential Manager (`advapi32`), macOS Keychain (`security`), or Linux SecretService (`secret-tool`), backed by a per-user PBKDF2-HMAC-SHA256 + SHA256-CTR/HMAC-SHA256 AEAD encrypted vault (`vault.enc.json`).
- **Promiscuous / API-agnostic**: Stores any named secret, token, webhook secret, or API key (`OPENAI_API_KEY`, `STRIPE_SECRET_KEY`, `CF_API_TOKEN`, `CUSTOM_SERVICE_KEY`, etc.) without hardcoded provider lock-in.
- **No plaintext on disk or argv**: Secrets are never read from CLI arguments, never written to `.env` files, never printed in status output, and automatically scrubbed from logs/stderr (`redact_text`).
- **Secure delivery to hosted apps**:
  - **Ephemeral child env (`exec` / `ephemeral_env`)**: Injects resolved keys only into child process memory.
  - **HTTPS + HMAC-SHA256 / Sealed Envelope (`push-https`)**: Pushes encrypted or signed secret payloads to hosted admin endpoints over verified TLS.
  - **Stdin-piped CLI transport (`push-stdin`)**: Pipes secret values purely over `stdin` to any host CLI (`gcloud secrets`, `gh secret set`, `wrangler secret put`, `fly secrets`, etc.).

## Quickstart

```bash
pip install -e ".[dev]"

# Store any API key interactively (hidden input) or via stdin
savage-keys set ANY_API_KEY
echo "secret-val" | savage-keys set OTHER_TOKEN --stdin

# Verify presence without revealing values
savage-keys check --keys ANY_API_KEY OTHER_TOKEN

# Run a command with secrets injected solely in memory
savage-keys exec --keys ANY_API_KEY -- python deploy.py

# Deliver a secret over stdin to any external host CLI
savage-keys push-stdin --key ANY_API_KEY --cmd "gh secret set ANY_API_KEY"

# Scaffold savage-keys into any product repo
savage-keys scaffold C:\path\to\my-app --app my-app
```
