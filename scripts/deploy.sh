#!/usr/bin/env bash
# Unified, safe production deployment helper for sftp-gateway + admin-worker.
# Reads non-secret targets from `env/deploy.env` and optional tokens from `env/secrets.env`.
#
# Production redlines enforced by this script:
#   1. NEVER compile or run Docker on the 1-vCPU / 848 MiB target host.
#   2. NEVER touch or restart co-hosted services (records & verifies their PIDs before/after).
#   3. ALWAYS verify SHA-256 and retain `.bak` before atomic binary swap.
#   4. ALWAYS pass real `--var` values + `--keep-vars` when deploying `admin-worker` so
#      `admin-worker/wrangler.toml` example placeholders NEVER overwrite live Worker vars.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY_ENV_FILE="${DEPLOY_ENV_FILE:-$ROOT_DIR/env/deploy.env}"
SECRETS_ENV_FILE="${SECRETS_ENV_FILE:-$ROOT_DIR/env/secrets.env}"

usage() {
  cat <<'EOF'
Usage: ./scripts/deploy.sh <command>

Commands:
  preflight         Read-only check of remote host, co-hosted services, RAM/disk, and DB schema
  gateway           Run Rust tests, build stripped release locally, SHA-256 verify, atomic swap & smoke test
  worker            Run admin-worker tests, deploy to Cloudflare with real --var + --keep-vars, verify HTTP 200/401
  smoke             Post-deploy smoke checks (co-hosted PIDs, ports, cgroup limits, :8443 auth, Worker 200/401)
  rollback-gateway  Restore remote /opt/sftp-gateway/sftp-gateway.bak and restart ONLY sftp-gateway
  rollback-worker   Run `wrangler rollback` for the configured Cloudflare Worker

Config files (gitignored):
  env/deploy.env    Non-secret production targets (copy from env/deploy.env.example)
  env/secrets.env   Optional local tokens, chmod 600 (copy from env/secrets.env.example)
EOF
}

load_env() {
  if [[ ! -f "$DEPLOY_ENV_FILE" ]]; then
    echo "ERROR: missing $DEPLOY_ENV_FILE" >&2
    echo "Copy env/deploy.env.example -> env/deploy.env and fill in your target settings." >&2
    exit 1
  fi
  local orig_wrangler_bin="${WRANGLER_BIN:-}"
  set -a
  # shellcheck disable=SC1090
  source "$DEPLOY_ENV_FILE"
  [[ -n "$orig_wrangler_bin" ]] && WRANGLER_BIN="$orig_wrangler_bin"
  if [[ -f "$SECRETS_ENV_FILE" ]]; then
    # Preserve any caller-provided env overrides (e.g. CLOUDFLARE_API_TOKEN=... ./scripts/deploy.sh worker)
    local orig_cf_token="${CLOUDFLARE_API_TOKEN:-}"
    local orig_xsqld_key="${XSQLD_KEY:-}"
    # shellcheck disable=SC1090
    source "$SECRETS_ENV_FILE"
    [[ -n "$orig_cf_token" ]] && CLOUDFLARE_API_TOKEN="$orig_cf_token"
    [[ -n "$orig_xsqld_key" ]] && XSQLD_KEY="$orig_xsqld_key"
  fi
  set +a

  GATEWAY_REMOTE_DIR="${GATEWAY_REMOTE_DIR:-/opt/sftp-gateway}"
  GATEWAY_SERVICE_NAME="${GATEWAY_SERVICE_NAME:-sftp-gateway}"
  COHOSTED_SERVICES="${COHOSTED_SERVICES:-}"
  CARGO_BUILD_FLAGS="${CARGO_BUILD_FLAGS:---offline --ignore-rust-version}"
}

require_var() {
  local name="$1"
  if [[ -z "${!name:-}" ]]; then
    echo "ERROR: required variable '$name' is empty. Check env/deploy.env or env/secrets.env." >&2
    exit 1
  fi
}

resolve_wrangler() {
  if [[ -n "${WRANGLER_BIN:-}" && -x "$WRANGLER_BIN" ]]; then
    echo "$WRANGLER_BIN"
    return
  fi
  if command -v wrangler >/dev/null 2>&1; then
    command -v wrangler
    return
  fi
  local cached
  cached="$(find "$HOME/.npm/_npx" -maxdepth 4 -path "*/node_modules/.bin/wrangler" \( -type f -o -type l \) 2>/dev/null | head -n 1 || true)"
  if [[ -n "$cached" && -x "$cached" ]]; then
    echo "$cached"
    return
  fi
  echo "ERROR: wrangler not found in PATH or ~/.npm/_npx cache. Install wrangler or set WRANGLER_BIN in env/deploy.env." >&2
  exit 1
}

validate_unit_name() {
  local label="$1"
  local svc="$2"
  if [[ -z "$svc" || "$svc" == *".."* || ! "$svc" =~ ^[A-Za-z0-9][A-Za-z0-9@._:-]*$ ]]; then
    echo "ERROR: invalid systemd unit name in ${label}: '${svc}'" >&2
    exit 1
  fi
}

parse_cohosted_services() {
  validate_unit_name "GATEWAY_SERVICE_NAME" "$GATEWAY_SERVICE_NAME"
  COHOSTED_ARR=()
  if [[ -z "${COHOSTED_SERVICES//[[:space:]]/}" ]]; then
    return 0
  fi
  read -r -a COHOSTED_ARR <<< "$COHOSTED_SERVICES"
  local svc
  for svc in ${COHOSTED_ARR[@]+"${COHOSTED_ARR[@]}"}; do
    validate_unit_name "COHOSTED_SERVICES" "$svc"
  done
}

run_remote_bash() {
  local escaped_args=""
  local arg
  for arg in "$@"; do
    escaped_args+=" $(printf '%q' "$arg")"
  done
  ssh -o BatchMode=yes -o ConnectTimeout=8 "$DEPLOY_SSH_HOST" "bash -s --${escaped_args}"
}

snapshot_cohosted_pids() {
  parse_cohosted_services
  if (( ${#COHOSTED_ARR[@]} == 0 )); then
    return 0
  fi
  run_remote_bash "${COHOSTED_ARR[@]}" <<'EOF'
set -euo pipefail
systemctl show -p Id -p MainPID -p ActiveState -- "$@"
EOF
}

cmd_preflight() {
  require_var DEPLOY_SSH_HOST
  parse_cohosted_services
  echo "=== [preflight] Host: $DEPLOY_SSH_HOST ==="
  run_remote_bash "$GATEWAY_REMOTE_DIR" "$GATEWAY_SERVICE_NAME" ${COHOSTED_ARR[@]+"${COHOSTED_ARR[@]}"} <<'EOF'
set -euo pipefail
REMOTE_DIR="$1"
SVC="$2"
shift 2
COHOSTED=("$@")

echo "--- Files in $REMOTE_DIR ---"
ls -la "$REMOTE_DIR"
echo "--- Resources ---"
free -h
df -h /
echo "--- Service status ---"
systemctl show -p Id -p MainPID -p ActiveState -p MemoryCurrent -p MemoryHigh -p MemoryMax -- "$SVC" ${COHOSTED[@]+"${COHOSTED[@]}"}
echo "--- Listening ports ---"
ss -tlnp | grep -E ':(21|2222|8443|26379|8788)\b' || true
echo "--- DB quick schema check ---"
set -a; source "$REMOTE_DIR/.env"; set +a
DB_URL="$(grep -E '^db_url' "$REMOTE_DIR/config.toml" | head -n1 | cut -d\" -f2)"
curl -fsS -X POST "${DB_URL%/}/v2/pipeline" \
  -H "Authorization: Bearer ${XSQLD_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"requests":[{"type":"execute","stmt":{"sql":"SELECT COUNT(*) AS users_cnt FROM users"}},{"type":"execute","stmt":{"sql":"SELECT key, value FROM gateway_settings WHERE key = '\''ports'\''"}},{"type":"close"}]}' \
  | python3 -m json.tool
EOF
}

cmd_gateway() {
  require_var DEPLOY_SSH_HOST
  echo "=== [1/5] Running Rust unit tests locally ==="
  # shellcheck disable=SC2086
  cargo test --manifest-path "$ROOT_DIR/gateway/Cargo.toml" $CARGO_BUILD_FLAGS

  echo "=== [2/5] Building & stripping release binary locally ==="
  # shellcheck disable=SC2086
  cargo build --manifest-path "$ROOT_DIR/gateway/Cargo.toml" --release $CARGO_BUILD_FLAGS
  local bin_path="$ROOT_DIR/gateway/target/release/sftp-gateway"
  strip "$bin_path"
  local local_sha
  local_sha="$(sha256sum "$bin_path" | awk '{print $1}')"
  echo "Stripped binary: $(ls -lh "$bin_path" | awk '{print $5}')  SHA-256: $local_sha"

  echo "=== [3/5] Snapshotting co-hosted service PIDs BEFORE swap ==="
  parse_cohosted_services
  local pids_before=""
  if (( ${#COHOSTED_ARR[@]} > 0 )); then
    pids_before="$(snapshot_cohosted_pids)"
    echo "$pids_before"
  fi

  echo "=== [4/5] Uploading binary + systemd unit and atomically swapping ONLY $GATEWAY_SERVICE_NAME ==="
  scp -o BatchMode=yes "$bin_path" "$DEPLOY_SSH_HOST:$GATEWAY_REMOTE_DIR/sftp-gateway.new"
  scp -o BatchMode=yes "$ROOT_DIR/gateway/deploy/sftp-gateway.service" "$DEPLOY_SSH_HOST:$GATEWAY_REMOTE_DIR/${GATEWAY_SERVICE_NAME}.service.new"

  run_remote_bash "$GATEWAY_REMOTE_DIR" "$GATEWAY_SERVICE_NAME" "$local_sha" <<'EOF'
set -euo pipefail
REMOTE_DIR="$1"
SVC="$2"
EXPECTED_SHA="$3"

test -f "$REMOTE_DIR/${SVC}.service.new"
ACTUAL_SHA="$(sha256sum "$REMOTE_DIR/sftp-gateway.new" | awk '{print $1}')"
if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
  echo "ERROR: SHA-256 mismatch! expected=$EXPECTED_SHA actual=$ACTUAL_SHA" >&2
  rm -f "$REMOTE_DIR/sftp-gateway.new" "$REMOTE_DIR/${SVC}.service.new"
  exit 1
fi

chmod 0755 "$REMOTE_DIR/sftp-gateway.new"
chmod 0644 "$REMOTE_DIR/${SVC}.service.new"
if [[ -f "$REMOTE_DIR/sftp-gateway" ]]; then
  cp -a "$REMOTE_DIR/sftp-gateway" "$REMOTE_DIR/sftp-gateway.bak"
fi
if [[ -f "/etc/systemd/system/${SVC}.service" ]]; then
  cp -a "/etc/systemd/system/${SVC}.service" "/etc/systemd/system/${SVC}.service.bak"
fi
mv -f "$REMOTE_DIR/sftp-gateway.new" "$REMOTE_DIR/sftp-gateway"
mv -f "$REMOTE_DIR/${SVC}.service.new" "/etc/systemd/system/${SVC}.service"

systemctl daemon-reload
systemctl restart "$SVC"
ready=0
for _ in $(seq 1 20); do
  if systemctl is-active --quiet "$SVC"; then
    st_probe="$(curl -sk --max-time 2 -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:8443/internal/reload || true)"
    if [[ "$st_probe" == "404" ]]; then
      ready=1
      break
    fi
  fi
  sleep 0.5
done
if [[ "$ready" -ne 1 ]]; then
  echo "ERROR: $SVC failed :8443 readiness probe after restart (expected HTTP 404 on unauth POST /internal/reload)" >&2
  systemctl status "$SVC" --no-pager -n 20 || true
  exit 1
fi
systemctl is-active "$SVC"
EOF

  echo "=== [5/5] Verifying co-hosted service PIDs unchanged & running smoke test ==="
  if (( ${#COHOSTED_ARR[@]} > 0 )); then
    local pids_after
    pids_after="$(snapshot_cohosted_pids)"
    if [[ "$pids_before" != "$pids_after" ]]; then
      echo "WARNING: co-hosted service PID state changed!" >&2
      echo "--- BEFORE ---" >&2
      echo "$pids_before" >&2
      echo "--- AFTER ---" >&2
      echo "$pids_after" >&2
      exit 1
    fi
    echo "Verified: all co-hosted services kept identical PIDs (zero impact)."
  fi
  cmd_smoke
}

cmd_worker() {
  require_var CF_ACCOUNT_ID
  require_var CF_WORKER_NAME
  require_var XSQLD_DB_URL
  require_var GATEWAY_HOST
  require_var S3_BUCKET_LABEL
  require_var CLOUDFLARE_API_TOKEN

  echo "=== [1/3] Running admin-worker syntax & unit tests ==="
  local f
  for f in "$ROOT_DIR"/admin-worker/src/*.js; do
    node --check "$f"
  done
  node --test "$ROOT_DIR/admin-worker/test/admin-worker.test.mjs"

  local wrangler
  wrangler="$(resolve_wrangler)"
  echo "=== [2/3] Deploying $CF_WORKER_NAME to account $CF_ACCOUNT_ID (preserving secrets & live vars) ==="
  CLOUDFLARE_API_TOKEN="$CLOUDFLARE_API_TOKEN" \
  CLOUDFLARE_ACCOUNT_ID="$CF_ACCOUNT_ID" \
    "$wrangler" deploy \
      --config "$ROOT_DIR/admin-worker/wrangler.toml" \
      --name "$CF_WORKER_NAME" \
      --var "XSQLD_DB_URL:$XSQLD_DB_URL" \
      --var "GATEWAY_HOST:$GATEWAY_HOST" \
      --var "S3_BUCKET_LABEL:$S3_BUCKET_LABEL" \
      --keep-vars

  if [[ -n "${ADMIN_CONSOLE_URL:-}" ]]; then
    echo "=== [3/3] Probing live Admin Console ($ADMIN_CONSOLE_URL) ==="
    local st_root st_api
    st_root="$(curl -sS -o /dev/null -w '%{http_code}' "${ADMIN_CONSOLE_URL%/}/")"
    st_api="$(curl -sS -o /dev/null -w '%{http_code}' "${ADMIN_CONSOLE_URL%/}/api/users")"
    echo "GET / -> HTTP $st_root (expected 200)"
    echo "GET /api/users (unauth) -> HTTP $st_api (expected 401)"
    test "$st_root" = "200"
    test "$st_api" = "401"
  fi
}

cmd_smoke() {
  require_var DEPLOY_SSH_HOST
  parse_cohosted_services
  echo "=== [smoke] Checking remote gateway & co-hosted services ==="
  run_remote_bash "$GATEWAY_REMOTE_DIR" "$GATEWAY_SERVICE_NAME" ${COHOSTED_ARR[@]+"${COHOSTED_ARR[@]}"} <<'EOF'
set -euo pipefail
REMOTE_DIR="$1"
SVC="$2"
shift 2
COHOSTED=("$@")

systemctl show -p Id -p MainPID -p ActiveState -p MemoryCurrent -p MemoryHigh -p MemoryMax -- "$SVC" ${COHOSTED[@]+"${COHOSTED[@]}"}
free -h
st_reload="$(curl -sk -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:8443/internal/reload)"
st_xs="$(curl -sk -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:8443/internal/v1/xshipping/outbound/push)"
echo "unauth_reload=$st_reload (expected 404)"
echo "unauth_xshipping=$st_xs (expected 401)"
test "$st_reload" = "404"
test "$st_xs" = "401"

set -a; source "$REMOTE_DIR/.env"; set +a
TOKEN="$(printf '%s' "sftp-gateway-reload-v1:${APP_MASTER_KEY}" | sha256sum | awk '{print $1}')"
auth_resp="$(curl -sk -w '\n%{http_code}' -X POST https://127.0.0.1:8443/internal/reload -H "Authorization: Bearer ${TOKEN}")"
auth_code="$(echo "$auth_resp" | tail -n 1)"
echo "auth_reload_http=$auth_code (expected 200)"
echo "$auth_resp" | head -n -1
test "$auth_code" = "200"
EOF

  if [[ -n "${ADMIN_CONSOLE_URL:-}" ]]; then
    local st_root st_api
    st_root="$(curl -sS -o /dev/null -w '%{http_code}' "${ADMIN_CONSOLE_URL%/}/")"
    st_api="$(curl -sS -o /dev/null -w '%{http_code}' "${ADMIN_CONSOLE_URL%/}/api/users")"
    echo "Admin Console: GET / -> $st_root, GET /api/users (unauth) -> $st_api"
    test "$st_root" = "200"
    test "$st_api" = "401"
  fi
}

cmd_rollback_gateway() {
  require_var DEPLOY_SSH_HOST
  parse_cohosted_services
  echo "=== [rollback-gateway] Snapshotting co-hosted PIDs & restoring $GATEWAY_REMOTE_DIR/sftp-gateway.bak ==="
  local pids_before=""
  if (( ${#COHOSTED_ARR[@]} > 0 )); then
    pids_before="$(snapshot_cohosted_pids)"
    echo "$pids_before"
  fi

  run_remote_bash "$GATEWAY_REMOTE_DIR" "$GATEWAY_SERVICE_NAME" <<'EOF'
set -euo pipefail
REMOTE_DIR="$1"
SVC="$2"
test -f "$REMOTE_DIR/sftp-gateway.bak"
# Copy via temp file + atomic mv so `.bak` remains intact if restart/probe needs retry
cp -a "$REMOTE_DIR/sftp-gateway.bak" "$REMOTE_DIR/sftp-gateway.rollback"
mv -f "$REMOTE_DIR/sftp-gateway.rollback" "$REMOTE_DIR/sftp-gateway"
if [[ -f "/etc/systemd/system/${SVC}.service.bak" ]]; then
  cp -a "/etc/systemd/system/${SVC}.service.bak" "/etc/systemd/system/${SVC}.service.rollback"
  mv -f "/etc/systemd/system/${SVC}.service.rollback" "/etc/systemd/system/${SVC}.service"
  systemctl daemon-reload
fi
systemctl restart "$SVC"
ready=0
for _ in $(seq 1 20); do
  if systemctl is-active --quiet "$SVC"; then
    st_probe="$(curl -sk --max-time 2 -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:8443/internal/reload || true)"
    if [[ "$st_probe" == "404" ]]; then
      ready=1
      break
    fi
  fi
  sleep 0.5
done
if [[ "$ready" -ne 1 ]]; then
  echo "ERROR: $SVC failed :8443 readiness probe after rollback" >&2
  systemctl status "$SVC" --no-pager -n 20 || true
  exit 1
fi
systemctl is-active "$SVC"
EOF

  if (( ${#COHOSTED_ARR[@]} > 0 )); then
    local pids_after
    pids_after="$(snapshot_cohosted_pids)"
    if [[ "$pids_before" != "$pids_after" ]]; then
      echo "WARNING: co-hosted service PID state changed during rollback!" >&2
      echo "--- BEFORE ---" >&2
      echo "$pids_before" >&2
      echo "--- AFTER ---" >&2
      echo "$pids_after" >&2
      exit 1
    fi
    echo "Verified: all co-hosted services kept identical PIDs during rollback (zero impact)."
  fi
  cmd_smoke
}

cmd_rollback_worker() {
  require_var CF_ACCOUNT_ID
  require_var CF_WORKER_NAME
  require_var CLOUDFLARE_API_TOKEN
  local wrangler
  wrangler="$(resolve_wrangler)"
  CLOUDFLARE_API_TOKEN="$CLOUDFLARE_API_TOKEN" \
  CLOUDFLARE_ACCOUNT_ID="$CF_ACCOUNT_ID" \
    "$wrangler" rollback --name "$CF_WORKER_NAME"
}

main() {
  local cmd="${1:-}"
  case "$cmd" in
    preflight)        load_env; cmd_preflight ;;
    gateway)          load_env; cmd_gateway ;;
    worker)           load_env; cmd_worker ;;
    smoke)            load_env; cmd_smoke ;;
    rollback-gateway) load_env; cmd_rollback_gateway ;;
    rollback-worker)  load_env; cmd_rollback_worker ;;
    -h|--help|"")     usage ;;
    *)                echo "Unknown command: $cmd" >&2; usage; exit 1 ;;
  esac
}

main "$@"
