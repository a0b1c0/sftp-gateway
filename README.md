# sftp-gateway

Stateless, ultra-lightweight (~3–5 MB RAM) **SFTP + FTP/FTPS** file transfer gateway written in **100% Rust**, backed by **S3-compatible Object Storage** and **XSQLD / libSQL (Hrana over HTTP)**, paired with a **Cloudflare Worker** Web Admin Console.

## Highlights

* **Zero local state**: All files stream directly to S3-compatible storage (AWS S3, Cloudflare R2, UpCloud Object Storage, MinIO) via Apache OpenDAL; all accounts, ACL rules, delivery routes, jobs, pull schedules, and audit logs live in XSQLD / libSQL.
* **SFTP + FTP + Explicit FTPS**:
  * Pure Rust SFTP server (`russh` + `russh-sftp`) supporting password (Argon2 / PBKDF2-SHA256) and SSH public key authentication.
  * Pure Rust FTP/FTPS server (`libunftp`) with explicit `AUTH TLS` + `PROT P`, IP-based brute-force protection, and per-protocol / IP allowlist enforcement.
* **Fine-grained Virtual Path ACL**: Map multiple virtual paths (`/inbox`, `/outbox`, etc.) to isolated S3 prefixes with granular permissions (`list`, `read`, `write`, `mkdir`, `rename`, `delete`).
* **Outbound Delivery & Inbound Pull**:
  * Automatic routing rules & manual jobs pushing files from S3 to external SFTP/FTP/FTPS servers with exponential backoff retries, `.part` atomic rename, and optional SSH Host Key SHA256 fingerprint verification.
  * Built-in `pull_schedules` worker periodically pulling matching files from external SFTP/FTP/FTPS servers into S3 with deduplication (`pull_history`).
* **Zero Plaintext Secrets in Database**: S3 credentials and external target passwords / SSH private keys are encrypted with **AES-256-GCM** (`APP_MASTER_KEY`) and decrypted only in memory.
* **Standard Data Modeling**: All UUID v7 primary/foreign keys are stored as 16-byte `BLOB`s; all timestamps are UTC Unix epoch milliseconds (`INTEGER`).
* **Secure Cloudflare Worker Control Plane**: Signed `__Host-` `HttpOnly; Secure; SameSite=Strict` Cookie sessions, CSRF `Origin` validation, responsive UI, and Dynamic Island toast notifications.

## Repository Layout

```text
sftp-gateway/
├── gateway/          # Rust SFTP + FTP/FTPS server, delivery worker, pull scheduler
├── admin-worker/     # Cloudflare Worker Web UI + REST API
└── sql/schema.sql    # SQLite / XSQLD schema (16-byte BLOB UUID v7)
```

## Quick Start

### 1. Initialize Database Schema

Apply `sql/schema.sql` to your XSQLD / libSQL database.

### 2. Deploy Cloudflare Worker Admin Console

```bash
cd admin-worker
# Edit wrangler.toml vars (XSQLD_DB_URL, GATEWAY_HOST, S3_BUCKET_LABEL)
npx wrangler secret put XSQLD_KEY
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put APP_MASTER_KEY   # 64-char hex (openssl rand -hex 32)
npx wrangler deploy
```

### 3. Run the Rust Gateway

```bash
cd gateway
cp config.example.toml config.toml
# Edit config.toml (db_url, s3 endpoint/bucket, ftp.passive_host, optional FTPS cert/key)

export XSQLD_KEY="..."
export APP_MASTER_KEY="..."   # Used to decrypt S3 & target secrets in memory
cargo run --release -- config.toml
```

See `gateway/Dockerfile` and `gateway/deploy/sftp-gateway.service` for production deployment.

## License

Apache-2.0
