# Project Rules & Production Guardrails (`sftp-gateway`)

These rules apply to all engineering, maintenance, and deployment tasks in this repository:

## 1. Production Host Redlines (Strict)
- **Zero Impact on Co-Hosted Services**: On the shared production VPS, ONLY `sftp-gateway.service` (and explicitly verified 0-container / 0-image idle Docker) may be touched. NEVER restart, reconfigure, or disrupt co-hosted services (`agent-bridge-rs`, `cloudflared`, `valkey-sentinel-arbiter`, `ssh`, etc.). Always record co-hosted `MainPID` values before and after gateway changes to verify zero interruption.
- **No On-Host Builds or Docker**: Target VPS is a constrained 1-vCPU / 848 MiB RAM host. Always compile and `strip` the Rust release binary locally, verify SHA-256, keep `.bak`, and perform an atomic swap via `scripts/deploy.sh gateway`.
- **Expand-First Migrations**: Apply additive SQL migrations (`sql/migrations/*.sql`) to XSQLD **before** deploying `admin-worker` or `gateway`.

## 2. Secrets & Local `env/` Hygiene
- Local real deployment configs live strictly under gitignored `env/deploy.env` (non-secret targets) and `env/secrets.env` (`chmod 600`, tokens only).
- NEVER commit `env/deploy.env`, `env/secrets.env`, `.env`, `*.pem`, `*.key`, or real API tokens/keys into git. Only `env/*.example` templates belong in version control.
- NEVER print raw secret values (`XSQLD_KEY`, `APP_MASTER_KEY`, `CLOUDFLARE_API_TOKEN`, `ADMIN_TOKEN`, private keys) to stdout or logs.

## 3. Build, Test & Worker Deploy Conventions
- **Rust Build/Test**: Local toolchain (`rustc 1.94.1`) may be older than `opendal@0.60`'s declared MSRV (`1.95`); use `cargo check/test/build --manifest-path gateway/Cargo.toml --offline --ignore-rust-version`.
- **Admin Worker**: Run `for f in admin-worker/src/*.js; do node --check "$f"; done` and `node --test admin-worker/test/admin-worker.test.mjs` before deploying.
- **Prevent Placeholder Overwrites**: `admin-worker/wrangler.toml` contains sanitized placeholder `[vars]`. Always deploy via `./scripts/deploy.sh worker` (which passes explicit `--var` values from `env/deploy.env` plus `--keep-vars` and target `CLOUDFLARE_ACCOUNT_ID`).
- **Safe Remote Scripts**: When running inline scripts over SSH containing `$` (e.g., PBKDF2/AES prefixes like `pbkdf2_sha256$100000$`), ALWAYS use a single-quoted heredoc (`<< 'EOF'`) to prevent remote shell variable expansion.

## 4. Verified Production Baseline (2026-12-24)
- Rust gateway (`217dda3`, `MainPID=23688`, `55s` max protocol drain + `<= 5s` `xqueued` tail drain within `62s` hard budget `< TimeoutStopSec=65s`, `96 MiB` Xshipping memory budget + `GuardedBody` response-lifecycle permit/memory guards + accurate decompression working-set & early download-guard release + `32 MiB` SFTP read-ahead cap, `cpu_sem` owned permit inside `spawn_blocking`, zero-config anti-self-loop guard via own SSH host key fingerprint + FTPS self-TLS leaf cert SHA-256 + IPv4/IPv6/passive_host IPs returning `403 SELF_LOOP_FORBIDDEN`, bounded 500ms SFTP/FTP teardown & bounded 3s normal-EOF / immediate-drop `io_error` FTP finish & strict `before_rename` / `allow_posix_overwrite` uncertain-phase guards, `corrupt_archive` vs `too_large` separation & downloaded-size verification, idempotent SFTP/FTP `already_deleted` with Fail-Closed positive `SIZE` confirmation, concurrent `live`-first `stale-files` with 6s soft deadline / 500-key per-binding cap / partial-degradation fault isolation without N+1 S3 `stat()`, strict `ip_whitelist` CIDR validation rejecting blanks & `/0` + IPv4-mapped IPv6 `canonical_ip` matching, `Retry-After: 5` on `429`/`503` including `SANDBOX_POLICY_UNVERIFIED`, zero-S3 `GET /internal/v1/xshipping/ready` with env-scoped `xqueued` telemetry, `117/117` tests), XSQLD schema (`0002` + `0003_audit_logs_admin_ip_idx.sql`), and Cloudflare `admin-worker` (`sftp-gateway-admin`, Version `6373230b-3c4f-4a55-8d20-f1ff7632b444`, `27/27` tests) are deployed and smoke-verified.

See [docs/DEPLOY.md](docs/DEPLOY.md) for the full deployment runbook and lessons learned.
