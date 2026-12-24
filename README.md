# sftp-gateway

Stateless, ultra-lightweight (~5–10 MB RAM) **SFTP + FTP/FTPS** file transfer gateway written in **100% Rust**, backed by **S3-compatible Object Storage** and **XSQLD / libSQL (Hrana over HTTP)**, paired with a **Cloudflare Worker** Web Admin Console.

## Highlights

* **Zero local state**: All files stream directly to S3-compatible storage (AWS S3, Cloudflare R2, UpCloud Object Storage, MinIO) via Apache OpenDAL; all accounts, ACL rules, delivery routes, jobs, pull schedules, and audit logs live in XSQLD / libSQL.
* **SFTP + FTP + Explicit FTPS**:
  * Pure Rust SFTP server (`russh` + `russh-sftp`) supporting password (Argon2 / PBKDF2-SHA256) and SSH public key authentication, with global & per-IP connection caps.
  * Pure Rust FTP/FTPS server (`libunftp`) with explicit `AUTH TLS` + `PROT P`, IP-based brute-force protection, and per-protocol / IP allowlist enforcement.
* **Fine-grained Virtual Path ACL**: Map multiple virtual paths (`/inbox`, `/outbox`, etc.) to isolated S3 prefixes with granular permissions (`list`, `read`, `write`, `mkdir`, `rename`, `delete`).
* **Outbound Delivery & Inbound Pull**:
  * Automatic routing rules & manual jobs pushing files from S3 to external SFTP/FTP/FTPS servers with exponential backoff retries, `.part` atomic rename, SSRF blocking, and **Fail-Closed SSH Host Key SHA256 fingerprint verification** (explicit opt-out required only for legacy manual targets).
  * Built-in `pull_schedules` worker periodically pulling matching files from external SFTP/FTP/FTPS servers into S3 with deduplication (`pull_history`).
* **Internal HTTPS Control & MFT Plane (`:8443`)**: Zero-I/O live status & telemetry (`/internal/status`), instant auth reload (`/internal/reload`), 55s graceful drain restart with 3s soft-drain window (`/internal/restart`), and dual-env (`staging` / `prod`) Xshipping MFT APIs with pre-body Bearer auth, dual concurrency pools, 96 MiB working-set memory budget, connection/header timeouts, bounded MFT audit logging, and Fail-Closed egress proxy allowlist.
* **Zero Plaintext Secrets in Database**: S3 credentials and external target passwords / SSH private keys are encrypted with **AAD-scoped AES-256-GCM (`aes256gcm2$`)** (`APP_MASTER_KEY`) and decrypted only in memory.
* **Standard Data Modeling**: All UUID v7 primary/foreign keys are stored as 16-byte `BLOB`s; all timestamps are UTC Unix epoch milliseconds (`INTEGER`).
* **Secure Cloudflare Worker Control Plane**: WebAuthn Passkey + password login, signed `__Host-` `HttpOnly; Secure; SameSite=Strict` Cookie sessions with real-time `ip_bans` enforcement, CSRF `Origin` validation, strict per-request `nonce` CSP (zero inline event handlers), drain-aware dynamic port & UpCloud firewall sync (`POST /api/gateway-ports/verify`), and bilingual (`zh`/`en`) 4-workspace Admin Console.

## Repository Layout

```text
sftp-gateway/
├── gateway/          # Rust SFTP + FTP/FTPS server, :8443 HTTPS API, delivery & pull workers
├── admin-worker/     # Cloudflare Worker Web UI + REST API
├── design-system/    # Admin console UI design tokens & overrides (`sftp-gateway-admin/MASTER.md`)
├── sql/              # XSQLD / libSQL schema (`schema.sql`) & incremental `migrations/`
├── scripts/          # Unified deployment, smoke-test & rollback helper (`deploy.sh`)
├── env/              # Sanitized templates (`*.example`); local real configs are gitignored
├── docs/             # API references (`API.md`, `api-gateway.md`, `api-admin.md`), deploy runbook (`DEPLOY.md`) & engineering playbook (`ENGINEERING-PLAYBOOK.md`)
└── AGENTS.md         # Engineering & production redlines for agents and contributors
```

## Quick Start

### 1. Initialize or Migrate Database Schema

* **Fresh install**: apply [sql/schema.sql](sql/schema.sql) to your XSQLD / libSQL database.
* **Upgrading an existing DB**: apply additive migrations in [sql/migrations/](sql/migrations/) **before** deploying `admin-worker` or `gateway`.

### 2. Deploy Cloudflare Worker Admin Console

Keep [admin-worker/wrangler.toml](admin-worker/wrangler.toml) sanitized with placeholder `[vars]`. Configure real targets in gitignored `env/deploy.env` and `env/secrets.env` (copied from `env/*.example`), set Worker secrets once (`XSQLD_KEY`, `ADMIN_TOKEN`, `APP_MASTER_KEY`), then deploy via:

```bash
./scripts/deploy.sh worker
```

### 3. Build & Run the Rust Gateway

```bash
cd gateway
cp config.example.toml config.toml
# Edit config.toml (db_url, s3 endpoint/bucket, ftp.passive_host, optional FTPS cert/key)

export XSQLD_KEY="..."
export APP_MASTER_KEY="..."   # Used to decrypt S3 & target secrets in memory
cargo run --release -- config.toml
# Note: if local rustc < 1.95 (opendal@0.60 MSRV), add `--ignore-rust-version`.
```

For complete API specifications (SFTP/FTPS client guide, `:8443` internal & Xshipping MFT APIs, `xqueued` event envelope, and Admin Worker `/api/*` REST API), see [docs/API.md](docs/API.md). For production rollout on constrained VPS hosts (atomic binary swap, systemd memory limits, zero-impact co-hosted service checks, and instant rollback), see [docs/DEPLOY.md](docs/DEPLOY.md) and [scripts/deploy.sh](scripts/deploy.sh) (plus [gateway/Dockerfile](gateway/Dockerfile) and [gateway/deploy/sftp-gateway.service](gateway/deploy/sftp-gateway.service)).

## License

Apache-2.0
