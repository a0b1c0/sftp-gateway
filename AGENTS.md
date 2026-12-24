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

## 4. Rust Protocol, Security & Memory Redlines
- **3-Layer Anti-Self-Loop (Xshipping Outbound Scope & Cert Restart Rule)**: Every Xshipping outbound SFTP/FTPS path (`push`, `pull-ack`, `ack-remote`) MUST enforce all 3 self-guards (own/passive IPs via `canonical_ip`, own SSH Host Key SHA-256, and own FTPS leaf TLS cert DER SHA-256 via `SelfLoopGuardingCertVerifier`) and map violations to HTTP `403 SELF_LOOP_FORBIDDEN` (`outbound/push` also sets `retryable: false`; `pull-ack`/`ack-remote` DTOs carry no `retryable` field and rely on HTTP status + `error_code`). Note: `self_tls_cert_sha256` is a startup snapshot—`/internal/reload` does **not** refresh it (TLS cert renewal requires process restart, and any future TLS hot-reload must atomically refresh it; cloud NAT plaintext FTP still requires `passive_host`/`self_ips`, and legacy built-in `delivery/pull` tasks are outside this guard).
- **Bounded Protocol Teardown**: Never await unbounded `stream.finish()` or `quit()` on SFTP/FTP errors. On `io_error` or download-cap breach, drop the stream immediately; bound normal EOF `finish()` (`<= 3s`) and post-loop `quit` (`<= 500ms`) so already-pulled ACKs are never lost.
- **Fail-Closed FTP Delete Idempotency**: Never treat arbitrary FTP `550` as `already_deleted` (could be permission denied); require a follow-up `SIZE` with positive not-found confirmation before reporting `already_deleted`.
- **Response-Lifecycle Backpressure & Accurate RAM Accounting**: Attach env concurrency permits and memory guards to `GuardedBody` until stream completion; move `OwnedSemaphorePermit` (`cpu_sem`) inside `spawn_blocking`; in BOTH SFTP and FTP `pull-ack`, include archive decompression working-set RAM, reserve `item_bytes` on upfront `too_large` skips, and `drop(dl_mem_guard)` strictly before `try_reserve(item_bytes)`.
- **Fail-Closed Allowlist Deserialization & Dual-Stack IP Matching**: Never silently `.filter()` empty elements in `ip_whitelist` deserializers (turns `[""]` into unrestricted `[]`). Reject blanks, `/0` wildcards, and `> 64` entries with `400 INVALID_IP_WHITELIST`; canonicalize dual-stack `::ffff:a.b.c.d` via `net_guard::canonical_ip` in both auth and self-loop checks.
- **Bounded, Fault-Isolated Sweeps (`stale-files`)**: Prioritize `live` over `test`, enforce internal soft deadline (`6s`) + per-binding scan cap (`500`) without N+1 `stat()`, and degrade single-binding S3 errors/timeouts into `200` with `partial: true` & `failed_bindings` instead of poisoning healthy bindings with `502`.
- **Protocol & Shutdown Hygiene**: Never emit `Connection: close` on HTTP/2 (`RFC 9113`); attach `Retry-After: 5` on all Xshipping data-plane & policy overload `429`/`503` exits (including `SANDBOX_POLICY_UNVERIFIED`; note `AUTH_RELOAD_FAILED` and `/internal/reload` `503` currently omit `Retry-After`); keep `TimeoutStopSec (65s) > hard budget (62s) == protocol wait cap (57s = drain_timeout <= 55s + 2s grace) + xqueued tail (<= 5s)`.

## 5. Verified Production Baseline (2026-12-24)
- Rust gateway (`c5cb07c`, `MainPID=24851`, `119/119` tests; zero-I/O `GET /internal/status`, bounded MFT audit hooks, hardened per §4 and [docs/ENGINEERING-PLAYBOOK.md](docs/ENGINEERING-PLAYBOOK.md)), XSQLD schema (`0002` + `0003_audit_logs_admin_ip_idx.sql`), and Cloudflare `admin-worker` (`sftp-gateway-admin`, Version `b0fff14d-b9a6-4bdd-9414-05f4415264e3`, `30/30` tests) are deployed and live-E2E verified (`0` console/CSP errors).

See [docs/DEPLOY.md](docs/DEPLOY.md) for the deployment runbook and [docs/ENGINEERING-PLAYBOOK.md](docs/ENGINEERING-PLAYBOOK.md) for detailed protocol/memory pitfalls and pre-release checklist.
