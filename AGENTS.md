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

## 4. Verified Production Baseline (2026-12-15)
- Rust gateway (`71b250e`, `MainPID=298420`, `drain_secs=55` across `:8443`/SFTP/FTP, `TimeoutStopSec=65s`, `96 MiB` Xshipping memory budget + `32 MiB` SFTP read-ahead cap, bounded `spawn_blocking` password verification, fail-closed `ftps_required`, multi-member `.gz`, `russh-sftp` 30s/8-write tuning + 2s `.tmp` cleanup timeout, zero-S3 `GET /internal/v1/xshipping/ready` probe, `Retry-After: 5` on all `429`/`503` backpressure paths, isolated dual-env `xqueued` publisher with canonical `runtime_env`, 101/101 tests), XSQLD schema (`0002` + `0003_audit_logs_admin_ip_idx.sql`), and Cloudflare `admin-worker` (`sftp-gateway-admin`, Version `6373230b-3c4f-4a55-8d20-f1ff7632b444`, Balanced Ops View + Diagnostic Details Mode, strict optimistic-lock `PUT /api/gateway-ports`, per-request nonce CSP & esbuild `__name` shim, 27/27 tests) are deployed and smoke-verified.

See [docs/DEPLOY.md](docs/DEPLOY.md) for the full deployment runbook and lessons learned.
