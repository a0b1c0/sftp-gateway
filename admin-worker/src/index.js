import {
  base64ToBytes,
  bytesToUuid,
  constantTimeEqual,
  decryptAes256Gcm,
  deriveCookieKey,
  encryptAes256Gcm,
  generateChecksummedUsername,
  hashPassword,
  newId,
  randomHex,
  signSessionCookie,
  uuidToBase64,
  verifyChecksummedUsername,
  verifyPasswordHash,
  verifySessionCookie,
} from "./crypto.js";
import { uuidBlob, xsqldQuery } from "./xsqld.js";
import { renderAppHtml, renderLoginHtml } from "./ui.js";
import {
  DEFAULT_PORTS,
  LOCKED_RELOAD_PORT,
  addMissingManagedRules,
  buildDesiredManagedRules,
  listManagedFirewallRules,
  pruneObsoleteManagedRules,
  validatePortConfig,
} from "./upcloud.js";
import {
  issueChallenge,
  verifyAuthentication,
  verifyRegistration,
} from "./webauthn.js";

const SESSION_TTL_SECS = 43200; // 12 hours
const ADMIN_BAN_LADDER_MS = [
  10 * 60 * 1000,         // Strike 1: 10m
  60 * 60 * 1000,         // Strike 2: 1h
  24 * 60 * 60 * 1000,    // Strike 3: 24h
  7 * 24 * 60 * 60 * 1000, // Strike 4: 7d
  30 * 24 * 60 * 60 * 1000, // Strike 5+: 30d
];
const USERNAME_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

export function isReservedXshippingS3Path(raw) {
  const trimmed = String(raw ?? "").trim().replace(/^\/+|\/+$/g, "");
  const firstSeg = trimmed.split("/")[0]?.toLowerCase() ?? "";
  return firstSeg === "xshipping";
}

export function validateS3Prefix(raw) {
  const s = String(raw ?? "");
  if (CONTROL_CHAR_RE.test(s) || s.includes("\\")) {
    return { ok: false, error: "s3_prefix 不能包含反斜杠或控制字符" };
  }
  const trimmed = s.trim().replace(/^\/+|\/+$/g, "");
  if (!trimmed) {
    return { ok: false, error: "s3_prefix 不能为空或根路径（不能挂载整个 sftp/ 根目录）" };
  }
  const segments = trimmed.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      return { ok: false, error: "s3_prefix 不能包含空段、'.' 或 '..' 路径遍历片段" };
    }
  }
  if (isReservedXshippingS3Path(trimmed)) {
    return { ok: false, error: "s3_prefix 不能使用系统保留的 xshipping/ 命名空间" };
  }
  return { ok: true, value: s.trim() };
}

export function validateSafeFilename(name) {
  const s = String(name ?? "");
  if (CONTROL_CHAR_RE.test(s) || s.includes("/") || s.includes("\\")) {
    return { ok: false, error: "文件名不能包含路径分隔符（/、\\）或控制字符" };
  }
  const trimmed = s.trim();
  if (!trimmed || trimmed === "." || trimmed === "..") {
    return { ok: false, error: "文件名不能为空且不能为 '.' 或 '..'" };
  }
  return { ok: true, value: trimmed };
}

export function validateRelativePath(p, { allowEmpty = true } = {}) {
  const s = String(p ?? "");
  if (CONTROL_CHAR_RE.test(s) || s.includes("\\")) {
    return { ok: false, error: "路径不能包含反斜杠或控制字符" };
  }
  const trimmed = s.trim();
  if (!trimmed) {
    return allowEmpty
      ? { ok: true, value: "" }
      : { ok: false, error: "路径不能为空" };
  }
  const stripped = trimmed.replace(/^\/+|\/+$/g, "");
  if (!stripped) {
    return allowEmpty
      ? { ok: true, value: "" }
      : { ok: false, error: "路径不能为空或根路径" };
  }
  const segments = stripped.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") {
      return { ok: false, error: "路径不能包含空段、'.' 或 '..' 路径遍历片段" };
    }
  }
  return { ok: true, value: trimmed };
}

function canonicalizeUuid(id) {
  return bytesToUuid(base64ToBytes(uuidToBase64(id)));
}

function parseBoolFlag(val, fallback = 1) {
  if (val === undefined || val === null) return fallback;
  if (val === false || val === 0) return 0;
  if (val === true || val === 1) return 1;
  if (typeof val === "string") {
    const s = val.trim().toLowerCase();
    if (s === "0" || s === "false") return 0;
    if (s === "1" || s === "true") return 1;
  }
  return fallback;
}

function getSessionVersion(override) {
  const v = Number(override?.session_version);
  return Number.isInteger(v) && v >= 1 ? v : 1;
}

function isBlockedTargetHost(host) {
  let h = String(host || "").trim().toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  h = h.replace(/\.+$/, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  if (h === "0.0.0.0" || h === "::1" || h === "::" || h === "0:0:0:0:0:0:0:1" || h === "0:0:0:0:0:0:0:0") {
    return true;
  }
  if (h.startsWith("127.")) return true;
  if (h === "169.254.169.254" || h.startsWith("169.254.")) return true;
  if (h.startsWith("::ffff:")) {
    const mapped = h.slice("::ffff:".length);
    if (mapped === "0.0.0.0" || mapped.startsWith("127.") || mapped.startsWith("169.254.")) {
      return true;
    }
  }
  return false;
}

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders,
    },
  });
}

function newCspNonce() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function buildCspHeader(nonce) {
  return [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "connect-src 'self'",
    "img-src 'self' data:",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

function htmlResp(html, status = 200, extraHeaders = {}, cspNonce = "") {
  const headers = {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  };
  if (cspNonce) {
    headers["content-security-policy"] = buildCspHeader(cspNonce);
  }
  return new Response(html, {
    status,
    headers: {
      ...headers,
      ...extraHeaders,
    },
  });
}

function isSecureOrigin(url) {
  return url.protocol === "https:";
}

function cookieNameFor(url) {
  return isSecureOrigin(url) ? "__Host-sftp_admin" : "sftp_admin";
}

function parseCookie(request, name) {
  const raw = request.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

function buildSetCookie(url, value, maxAgeSecs) {
  const name = cookieNameFor(url);
  const attrs = [
    `${name}=${encodeURIComponent(value)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${maxAgeSecs}`,
  ];
  if (isSecureOrigin(url)) {
    attrs.push("Secure");
  }
  return attrs.join("; ");
}

function clientIpOf(request) {
  return (
    request.headers.get("cf-connecting-ip") ||
    (request.headers.get("x-forwarded-for") || "").split(",")[0].trim() ||
    ""
  );
}

async function writeAdminAudit(env, request, { action, path = "", status = "ok", detail = "" }) {
  try {
    const id = newId();
    const now = Date.now();
    const rawIp = clientIpOf(request);
    const remoteIp = normalizeIp(rawIp) || rawIp;
    await xsqldQuery(
      env,
      `INSERT INTO audit_logs (id, protocol, username, action, path, size_bytes, status, detail, remote_ip, created_at)
       VALUES (?, 'admin', 'admin', ?, ?, 0, ?, ?, ?, ?)`,
      [uuidBlob(id), action, path, status, detail, remoteIp, now]
    );
  } catch {
    // Do not block auth/admin operations if audit insert fails
  }
}

function isSameOrigin(request, url) {
  const origin = request.headers.get("origin");
  if (!origin) return false;
  return origin === url.origin;
}

function ipLookupVariants(ip) {
  const raw = String(ip || "").trim();
  if (!raw) return [];
  const norm = normalizeIp(raw);
  const out = new Set();
  if (norm) out.add(norm);
  out.add(raw);
  if (norm && /^\d+\.\d+\.\d+\.\d+$/.test(norm)) {
    out.add(`::ffff:${norm}`);
  }
  return [...out];
}

async function getActiveIpBan(env, ip) {
  const variants = ipLookupVariants(ip);
  if (!variants.length) return null;
  const now = Date.now();
  const placeholders = variants.map(() => "?").join(", ");
  const sql = `SELECT id, ip, fail_count, strike_level, banned_until, reason
     FROM ip_bans
     WHERE ip IN (${placeholders}) AND (banned_until = -1 OR banned_until > ?)
     LIMIT 1`;
  const { rows } = await xsqldQuery(env, sql, [...variants, now]);
  return rows?.[0] || null;
}

async function recordAdminAuthFailure(env, ctx, request, reasonLabel = "后台登录连续失败自动封禁") {
  const rawIp = clientIpOf(request);
  const ip = normalizeIp(rawIp) || rawIp;
  if (!ip) return;
  try {
    const now = Date.now();
    const windowStart = now - 3600_000;
    const variants = ipLookupVariants(ip);
    const placeholders = variants.map(() => "?").join(", ");
    const [banRes, resetRes] = await Promise.all([
      xsqldQuery(
        env,
        `SELECT id, ip, fail_count, strike_level, banned_until, updated_at FROM ip_bans WHERE ip IN (${placeholders})`,
        variants
      ),
      xsqldQuery(
        env,
        `SELECT MAX(created_at) AS last_reset FROM audit_logs
         WHERE protocol = 'admin' AND username = 'admin' AND status = 'ok' AND created_at > ?
           AND ((action = 'login' AND remote_ip IN (${placeholders})) OR (action = 'ip_unban' AND path IN (${placeholders})))`,
        [windowStart, ...variants, ...variants]
      ),
    ]);
    const existingRows = banRes.rows || [];
    const existing =
      existingRows.find((r) => Number(r.banned_until) === -1) ||
      existingRows.reduce((best, r) => {
        if (!best) return r;
        const sDiff = Number(r.strike_level || 0) - Number(best.strike_level || 0);
        if (sDiff !== 0) return sDiff > 0 ? r : best;
        return Number(r.updated_at || 0) > Number(best.updated_at || 0) ? r : best;
      }, null);
    const lastReset = Number(resetRes.rows?.[0]?.last_reset || 0);
    const lastBanAt = existing && Number(existing.banned_until) > 0 ? Number(existing.updated_at || 0) : 0;
    const sinceMs = Math.max(windowStart, lastReset, lastBanAt);

    const cntRes = await xsqldQuery(
      env,
      `SELECT COUNT(*) AS cnt FROM audit_logs
       WHERE protocol = 'admin' AND username = 'admin' AND remote_ip IN (${placeholders}) AND status = 'denied'
         AND action IN ('login', 'bearer_auth', 'cookie_auth') AND created_at > ?`,
      [...variants, sinceMs]
    );
    const recentFails = Number(cntRes.rows?.[0]?.cnt || 0);
    if (recentFails >= 5) {
      const nextStrike = Math.max(0, Number(existing?.strike_level || 0)) + 1;
      const banMs = ADMIN_BAN_LADDER_MS[Math.min(nextStrike - 1, ADMIN_BAN_LADDER_MS.length - 1)];
      const bannedUntil = now + banMs;
      const totalFails = Math.max(0, Number(existing?.fail_count || 0)) + recentFails;
      await xsqldQuery(
        env,
        `INSERT INTO ip_bans (id, ip, fail_count, strike_level, banned_until, reason, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(ip) DO UPDATE SET
           fail_count = excluded.fail_count,
           strike_level = excluded.strike_level,
           banned_until = CASE WHEN ip_bans.banned_until = -1 THEN -1 ELSE excluded.banned_until END,
           reason = CASE WHEN ip_bans.banned_until = -1 THEN ip_bans.reason ELSE excluded.reason END,
           updated_at = excluded.updated_at`,
        [uuidBlob(newId()), ip, totalFails, nextStrike, bannedUntil, reasonLabel, now, now]
      );
      const legacyTwins = variants.filter((v) => v !== ip);
      if (legacyTwins.length) {
        const twinPh = legacyTwins.map(() => "?").join(", ");
        await xsqldQuery(env, `DELETE FROM ip_bans WHERE ip IN (${twinPh})`, legacyTwins);
      }
      notifyGatewayReload(ctx, env);
    }
  } catch {
    // Non-fatal if failure counter update hits a transient error
  }
}

async function getCookieSigningKey(env, override) {
  if (override?.cookie_secret) {
    if (env.APP_MASTER_KEY) {
      return deriveCookieKey(env.APP_MASTER_KEY, override.cookie_secret);
    }
    if (env.ADMIN_TOKEN) {
      return deriveCookieKey("", override.cookie_secret, env.ADMIN_TOKEN);
    }
    return null;
  }
  // Once custom admin credentials are active, never fall back to raw ADMIN_TOKEN
  if (override?.password_hash) {
    return null;
  }
  return env.ADMIN_TOKEN || null;
}

async function ensureCookieSecret(env, override) {
  if (override?.cookie_secret) return override;
  if (!env.APP_MASTER_KEY) return override;
  const now = Date.now();
  const existing = override || {};
  const next = {
    username: existing.username ?? env.ADMIN_USERNAME ?? "",
    password_hash: existing.password_hash ?? null,
    session_version: getSessionVersion(existing),
    cookie_secret: randomHex(32),
    updated_at: existing.updated_at ?? now,
  };
  await saveAdminAuth(env, next, now);
  return next;
}

async function isAuthenticatedCookie(request, env, url, preloadedOverride) {
  // Fail-closed: never allow access if ADMIN_TOKEN is missing
  if (!env.ADMIN_TOKEN) return false;
  const val = parseCookie(request, cookieNameFor(url));
  if (!val) return false;
  const override = preloadedOverride !== undefined ? preloadedOverride : await loadAdminAuth(env);
  const signingKey = await getCookieSigningKey(env, override);
  if (!signingKey) return false;
  const expectedVersion = getSessionVersion(override);
  return verifySessionCookie(val, signingKey, expectedVersion);
}

async function checkApiAuth(request, env, url, ctx) {
  if (!env.ADMIN_TOKEN) {
    return { ok: false, status: 503, error: "server_misconfigured: ADMIN_TOKEN is not set" };
  }

  let override;
  try {
    override = await loadAdminAuth(env);
  } catch {
    return { ok: false, status: 503, error: "auth_state_unavailable" };
  }

  // 1. Bearer token (for scripts / CLI)
  const auth = request.headers.get("authorization") || "";
  if (auth.startsWith("Bearer ")) {
    const ip = clientIpOf(request);
    try {
      const ban = await getActiveIpBan(env, ip);
      if (ban) {
        return { ok: false, status: 429, error: "当前 IP 已被临时封禁，请稍后再试" };
      }
    } catch {
      return { ok: false, status: 503, error: "auth_state_unavailable" };
    }

    if (override?.password_hash) {
      await writeAdminAudit(env, request, {
        action: "bearer_auth",
        path: url.pathname,
        status: "denied",
        detail: "custom admin credentials active; legacy ADMIN_TOKEN bearer disabled",
      });
      await recordAdminAuthFailure(env, ctx, request, "后台 Bearer 认证连续失败自动封禁");
      return {
        ok: false,
        status: 401,
        error: "custom admin credentials active; legacy ADMIN_TOKEN bearer disabled",
      };
    }

    const token = auth.slice(7).trim();
    if (constantTimeEqual(token, env.ADMIN_TOKEN)) {
      return { ok: true };
    }
    await writeAdminAudit(env, request, {
      action: "bearer_auth",
      path: url.pathname,
      status: "denied",
      detail: "invalid bearer token",
    });
    await recordAdminAuthFailure(env, ctx, request, "后台 Bearer 认证连续失败自动封禁");
    return { ok: false, status: 401, error: "unauthorized" };
  }

  // 2. Signed HttpOnly session cookie (for browser UI)
  const cookieVal = parseCookie(request, cookieNameFor(url));
  if (!cookieVal) {
    return { ok: false, status: 401, error: "unauthorized" };
  }

  // Enforce active ip_bans EVEN for already-logged-in sessions so emergency IP bans take effect immediately
  const cookieIp = clientIpOf(request);
  try {
    const activeBan = await getActiveIpBan(env, cookieIp);
    if (activeBan) {
      return {
        ok: false,
        status: 429,
        error: "当前 IP 已被临时封禁，请稍后再试",
        clearCookie: true,
      };
    }
  } catch {
    return { ok: false, status: 503, error: "auth_state_unavailable" };
  }

  const signingKey = await getCookieSigningKey(env, override);
  const validCookie = signingKey
    ? await verifySessionCookie(cookieVal, signingKey, getSessionVersion(override))
    : false;
  if (!validCookie) {
    await writeAdminAudit(env, request, {
      action: "cookie_auth",
      path: url.pathname,
      status: "denied",
      detail: "invalid or expired session cookie",
    });
    await recordAdminAuthFailure(env, ctx, request, "后台会话 Cookie 连续校验失败自动封禁");
    return { ok: false, status: 401, error: "unauthorized", clearCookie: true };
  }

  // CSRF protection: non-GET/HEAD requests using cookie must match Origin
  const method = request.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD" && !isSameOrigin(request, url)) {
    return { ok: false, status: 403, error: "bad_origin" };
  }

  return { ok: true };
}

async function deriveReloadToken(masterKeyHex) {
  const data = new TextEncoder().encode("sftp-gateway-reload-v1:" + String(masterKeyHex || "").trim());
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function loadGatewayPorts(env) {
  try {
    const { rows } = await xsqldQuery(
      env,
      "SELECT value FROM gateway_settings WHERE key = 'ports' LIMIT 1"
    );
    if (rows?.[0]?.value) {
      return { ...DEFAULT_PORTS, ...JSON.parse(rows[0].value), reload_port: LOCKED_RELOAD_PORT };
    }
  } catch {
    // Fall back to defaults if table/row missing
  }
  return { ...DEFAULT_PORTS, reload_port: LOCKED_RELOAD_PORT };
}

async function loadGatewayPortsStrict(env) {
  const { rows } = await xsqldQuery(
    env,
    "SELECT value, updated_at FROM gateway_settings WHERE key = 'ports' LIMIT 1"
  );
  if (!rows || rows.length === 0) {
    return {
      ports: { ...DEFAULT_PORTS, reload_port: LOCKED_RELOAD_PORT },
      updatedAt: null,
      exists: false,
    };
  }
  const raw = rows[0]?.value;
  if (!raw) {
    throw new Error("gateway_settings['ports'] row is corrupted (empty value)");
  }
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("gateway_settings['ports'] payload is not a valid JSON object");
  }
  return {
    ports: { ...DEFAULT_PORTS, ...parsed, reload_port: LOCKED_RELOAD_PORT },
    updatedAt: rows[0]?.updated_at ?? null,
    exists: true,
  };
}

async function isXshippingManagedUser(env, userId) {
  const { rows } = await xsqldQuery(
    env,
    "SELECT managed_by FROM users WHERE id = ? LIMIT 1",
    [uuidBlob(userId)]
  );
  return rows?.[0]?.managed_by === "xshipping";
}

async function isXshippingManagedPathRule(env, ruleId) {
  const { rows } = await xsqldQuery(
    env,
    `SELECT u.managed_by
     FROM path_rules pr
     JOIN users u ON u.id = pr.user_id
     WHERE pr.id = ? LIMIT 1`,
    [uuidBlob(ruleId)]
  );
  return rows?.[0]?.managed_by === "xshipping";
}

async function loadAdminAuth(env) {
  const { rows } = await xsqldQuery(
    env,
    "SELECT ciphertext FROM app_secrets WHERE key = 'admin_auth' LIMIT 1"
  );
  if (!rows || rows.length === 0) return null;
  const ct = rows[0]?.ciphertext;
  if (!ct) {
    throw new Error("admin_auth secret row is corrupted (empty ciphertext)");
  }
  const plain = await decryptAes256Gcm(ct, env.APP_MASTER_KEY, "app_secrets:admin_auth", {
    allowLegacy: true,
  });
  const parsed = JSON.parse(plain);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("admin_auth payload is not a valid JSON object");
  }
  return parsed;
}

async function saveAdminAuth(env, payloadObj, now) {
  const ciphertext = await encryptAes256Gcm(
    JSON.stringify(payloadObj),
    env.APP_MASTER_KEY,
    "app_secrets:admin_auth"
  );
  await xsqldQuery(
    env,
    `INSERT INTO app_secrets (key, ciphertext, updated_at) VALUES ('admin_auth', ?, ?)
     ON CONFLICT(key) DO UPDATE SET ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`,
    [ciphertext, now]
  );
}

async function loadUpcloudFirewallCred(env) {
  if (!env.APP_MASTER_KEY) return null;
  const { rows } = await xsqldQuery(
    env,
    "SELECT ciphertext FROM app_secrets WHERE key = 'upcloud_firewall' LIMIT 1"
  ).catch(() => ({ rows: [] }));
  const ct = rows?.[0]?.ciphertext;
  if (!ct) return null;
  const plain = await decryptAes256Gcm(ct, env.APP_MASTER_KEY, "app_secrets:upcloud_firewall", {
    allowLegacy: true,
  });
  const parsed = JSON.parse(plain);
  if (!parsed?.server_uuid || !parsed?.auth_header) return null;
  return parsed;
}

async function loadUpcloudFirewallCredStrict(env) {
  if (!env.APP_MASTER_KEY) return null;
  const { rows } = await xsqldQuery(
    env,
    "SELECT ciphertext FROM app_secrets WHERE key = 'upcloud_firewall' LIMIT 1"
  );
  if (!rows || rows.length === 0) return null;
  const ct = rows[0]?.ciphertext;
  if (!ct) {
    throw new Error("upcloud_firewall secret row is corrupted (empty ciphertext)");
  }
  const plain = await decryptAes256Gcm(ct, env.APP_MASTER_KEY, "app_secrets:upcloud_firewall", {
    allowLegacy: true,
  });
  const parsed = JSON.parse(plain);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || !parsed.server_uuid || !parsed.auth_header) {
    throw new Error("upcloud_firewall payload is invalid");
  }
  return parsed;
}

async function callGatewayWebhook(env, port, path = "/internal/reload", method = "POST") {
  const host = env.GATEWAY_HOST;
  if (!host || host === "your-gateway-host" || !env.APP_MASTER_KEY) {
    return { ok: false, status: 0, data: null };
  }
  let url = `https://${host}:${port}${path}`;
  if (env.GATEWAY_RELOAD_URL && port === DEFAULT_PORTS.reload_port) {
    if (path === "/internal/reload") {
      url = env.GATEWAY_RELOAD_URL;
    } else {
      try {
        const base = new URL(env.GATEWAY_RELOAD_URL);
        url = `${base.origin}${path}`;
      } catch {
        // fall back to host:port
      }
    }
  }
  const token = await deriveReloadToken(env.APP_MASTER_KEY);
  const res = await fetch(url, {
    method,
    headers: { authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(5000),
  });
  const data = await res.json().catch(() => null);
  return { ok: res.ok, status: res.status, data };
}

function csvCell(val) {
  let s = String(val ?? "").replace(/\r\n|\r|\n/g, " ");
  // Neutralize spreadsheet formula injection (=, +, -, @, tab), including after leading whitespace
  if (/^\s*[=+\-@]|^\t/.test(s)) {
    s = "'" + s;
  }
  if (/[",]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function portsMatch(actual, expected) {
  if (!actual || typeof actual !== "object") return false;
  return (
    Boolean(actual.sftp_enabled) === Boolean(expected.sftp_enabled) &&
    Number(actual.sftp_port) === Number(expected.sftp_port) &&
    Boolean(actual.ftp_enabled) === Boolean(expected.ftp_enabled) &&
    Number(actual.ftp_port) === Number(expected.ftp_port) &&
    Number(actual.pasv_start) === Number(expected.pasv_start) &&
    Number(actual.pasv_end) === Number(expected.pasv_end) &&
    Number(actual.reload_port) === Number(expected.reload_port)
  );
}

function parseStrictIpv4(s) {
  const parts = String(s || "").split(".");
  if (parts.length !== 4) return "";
  if (!parts.every((p) => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255)) return "";
  return parts.join(".");
}

export function normalizeIp(ip) {
  const s = String(ip || "").trim();
  if (!s || s.length > 45) return "";
  // Strict IPv4: 4 decimal octets 0-255 without leading zeros (except "0")
  if (s.includes(".") && !s.includes(":")) {
    return parseStrictIpv4(s);
  }
  // Strict IPv6 (including all RFC 4291 IPv4-mapped IPv6 forms: dotted-decimal & hex)
  if (s.includes(":")) {
    let lower = s.toLowerCase();
    // Convert trailing dotted-decimal IPv4 (e.g. ::ffff:203.0.113.5, 0::ffff:203.0.113.5) into 2 hex groups
    if (lower.includes(".")) {
      const lastColon = lower.lastIndexOf(":");
      const v4Part = lower.slice(lastColon + 1);
      const validV4 = parseStrictIpv4(v4Part);
      if (!validV4) return "";
      const [a, b, c, d] = validV4.split(".").map(Number);
      const hi = ((a << 8) | b).toString(16);
      const lo = ((c << 8) | d).toString(16);
      lower = lower.slice(0, lastColon + 1) + hi + ":" + lo;
    }
    const halves = lower.split("::");
    if (halves.length > 2) return "";
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves[1] ? halves[1].split(":") : [];
    const validGroup = (g) => /^[0-9a-f]{1,4}$/.test(g);
    if (!left.every(validGroup) || !right.every(validGroup)) return "";
    if (halves.length === 1 && left.length !== 8) return "";
    if (halves.length === 2 && left.length + right.length >= 8) return "";
    const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
    const groups = [
      ...left.map((g) => parseInt(g, 16)),
      ...Array(missing).fill(0),
      ...right.map((g) => parseInt(g, 16)),
    ];
    // Canonicalize any IPv4-mapped IPv6 (::ffff:0:0/96, both hex and dotted forms) to IPv4
    if (
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff
    ) {
      return `${groups[6] >> 8}.${groups[6] & 0xff}.${groups[7] >> 8}.${groups[7] & 0xff}`;
    }
    // Find longest run of >= 2 zero groups (first wins per RFC 5952 §4.2.3)
    let bestStart = -1;
    let bestLen = 0;
    let curStart = -1;
    let curLen = 0;
    for (let i = 0; i < 8; i++) {
      if (groups[i] === 0) {
        if (curStart === -1) curStart = i;
        curLen++;
        if (curLen > bestLen) {
          bestStart = curStart;
          bestLen = curLen;
        }
      } else {
        curStart = -1;
        curLen = 0;
      }
    }
    const hexGroups = groups.map((n) => n.toString(16));
    if (bestLen >= 2) {
      const before = hexGroups.slice(0, bestStart).join(":");
      const after = hexGroups.slice(bestStart + bestLen).join(":");
      return `${before}::${after}`;
    }
    return hexGroups.join(":");
  }
  return "";
}

function isValidIp(ip) {
  return Boolean(normalizeIp(ip));
}

function isValidTargetHost(host) {
  const s = String(host || "").trim();
  if (!s || s.length > 253) return false;
  return /^[a-zA-Z0-9\[][a-zA-Z0-9._:\-\[\]]*$/.test(s);
}

function notifyGatewayReload(ctx, env) {
  if (!env.APP_MASTER_KEY) return;
  const task = (async () => {
    try {
      const ports = await loadGatewayPorts(env);
      await callGatewayWebhook(env, ports.reload_port, "/internal/reload");
    } catch {
      // Non-fatal: gateway also performs 1-hour fallback sync
    }
  })();
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(task);
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method.toUpperCase();

    // Server-side gated HTML entry: zero flash, unauthenticated users never receive dashboard HTML
    if ((pathname === "/" || pathname === "/index.html") && method === "GET") {
      const hasCookie = Boolean(parseCookie(request, cookieNameFor(url)));
      let authed = false;
      try {
        authed = hasCookie ? await isAuthenticatedCookie(request, env, url) : false;
      } catch {
        return new Response("Service Unavailable: 无法校验管理员认证状态，请稍后重试", {
          status: 503,
          headers: {
            "content-type": "text/plain; charset=utf-8",
            "cache-control": "no-store",
          },
        });
      }
      if (authed) {
        const ip = clientIpOf(request);
        try {
          const ban = await getActiveIpBan(env, ip);
          if (ban) {
            return new Response("Too Many Requests: 当前 IP 已被临时封禁，请稍后再试", {
              status: 429,
              headers: {
                "content-type": "text/plain; charset=utf-8",
                "cache-control": "no-store",
                "set-cookie": buildSetCookie(url, "", 0),
              },
            });
          }
        } catch {
          return new Response("Service Unavailable: 无法校验管理员认证状态，请稍后重试", {
            status: 503,
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "cache-control": "no-store",
            },
          });
        }
        const ports = await loadGatewayPorts(env);
        const nonce = newCspNonce();
        return htmlResp(
          renderAppHtml({
            gatewayHost: env.GATEWAY_HOST || "your-gateway-host",
            bucketLabel: env.S3_BUCKET_LABEL || "your-bucket/sftp/",
            ports,
            nonce,
          }),
          200,
          {},
          nonce
        );
      }
      const extraHeaders = {};
      if (hasCookie) {
        const ip = clientIpOf(request);
        try {
          const ban = await getActiveIpBan(env, ip);
          if (ban) {
            return new Response("Too Many Requests: 当前 IP 已被临时封禁，请稍后再试", {
              status: 429,
              headers: {
                "content-type": "text/plain; charset=utf-8",
                "cache-control": "no-store",
                "set-cookie": buildSetCookie(url, "", 0),
              },
            });
          }
        } catch {
          return new Response("Service Unavailable: 无法校验管理员认证状态，请稍后重试", {
            status: 503,
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "cache-control": "no-store",
            },
          });
        }
        await writeAdminAudit(env, request, {
          action: "cookie_auth",
          path: pathname,
          status: "denied",
          detail: "invalid or expired session cookie",
        });
        await recordAdminAuthFailure(env, ctx, request, "后台会话 Cookie 连续校验失败自动封禁");
        extraHeaders["set-cookie"] = buildSetCookie(url, "", 0);
      }
      const { rows } = await xsqldQuery(env, "SELECT COUNT(*) AS cnt FROM admin_passkeys").catch(
        () => ({ rows: [{ cnt: 0 }] })
      );
      const hasPasskeys = Number(rows?.[0]?.cnt || 0) > 0;
      const nonce = newCspNonce();
      return htmlResp(
        renderLoginHtml({
          hasPasskeys,
          gatewayHost: env.GATEWAY_HOST || "your-gateway-host",
          nonce,
        }),
        200,
        extraHeaders,
        nonce
      );
    }

    // Passkey login options (public)
    if (pathname === "/api/login/passkey/options" && method === "POST") {
      if (request.headers.get("origin") && !isSameOrigin(request, url)) {
        return json({ error: "bad_origin" }, 403);
      }
      const { rows } = await xsqldQuery(
        env,
        "SELECT credential_id, transports FROM admin_passkeys"
      );
      if (!rows.length) {
        return json({ error: "尚未绑定任何 Passkey，请先使用口令登录后绑定" }, 400);
      }
      const challenge = await issueChallenge(env, "login");
      return json({
        challenge,
        rpId: url.hostname,
        timeout: 60000,
        userVerification: "preferred",
        allowCredentials: rows.map((r) => ({
          id: r.credential_id,
          type: "public-key",
          transports: r.transports ? r.transports.split(",").filter(Boolean) : undefined,
        })),
      });
    }

    // Passkey login verify (public) -> issues signed HttpOnly Cookie
    if (pathname === "/api/login/passkey/verify" && method === "POST") {
      if (request.headers.get("origin") && !isSameOrigin(request, url)) {
        return json({ error: "bad_origin" }, 403);
      }
      if (!env.ADMIN_TOKEN) {
        return json({ error: "服务未配置管理员口令" }, 503);
      }
      let override;
      try {
        const ban = await getActiveIpBan(env, clientIpOf(request));
        if (ban) {
          return json({ error: "当前 IP 已被临时封禁，请稍后再试" }, 429);
        }
        override = await loadAdminAuth(env);
      } catch {
        return json({ error: "认证状态加载失败，请稍后重试" }, 503);
      }
      let keyInfo;
      try {
        const body = await request.json().catch(() => ({}));
        keyInfo = await verifyAuthentication(env, url, body);
      } catch (err) {
        const msg = err?.message || "Passkey 验证失败";
        await writeAdminAudit(env, request, {
          action: "login",
          path: "/api/login/passkey/verify",
          status: "denied",
          detail: `method=passkey, ${msg}`,
        });
        await recordAdminAuthFailure(env, ctx, request, "Passkey 登录连续失败自动封禁");
        return json({ error: msg }, 401);
      }
      try {
        override = await ensureCookieSecret(env, override);
        const signingKey = await getCookieSigningKey(env, override);
        if (!signingKey) {
          return json({ error: "会话签名密钥不可用，请检查服务端配置" }, 503);
        }
        const cookieVal = await signSessionCookie(
          signingKey,
          SESSION_TTL_SECS,
          getSessionVersion(override)
        );
        await writeAdminAudit(env, request, {
          action: "login",
          path: "/api/login/passkey/verify",
          status: "ok",
          detail: `method=passkey, device=${keyInfo.name}, uv=${keyInfo.userVerified}`,
        });
        return json(
          { ok: true, passkey: keyInfo.name, expires_in_s: SESSION_TTL_SECS },
          200,
          { "set-cookie": buildSetCookie(url, cookieVal, SESSION_TTL_SECS) }
        );
      } catch {
        return json({ error: "签发管理员会话失败，请稍后重试" }, 503);
      }
    }

    // Login: two-stage check (1. HMAC checksum on username, 2. constant-time username + ADMIN_TOKEN/PBKDF2)
    if (pathname === "/api/login" && method === "POST") {
      if (request.headers.get("origin") && !isSameOrigin(request, url)) {
        return json({ error: "bad_origin" }, 403);
      }
      const body = await request.json().catch(() => ({}));
      const username = String(body.username || "").trim();
      const token = String(body.token || "").trim();

      if (!env.ADMIN_TOKEN) {
        return json({ error: "服务未配置管理员口令" }, 503);
      }

      let override;
      try {
        const ban = await getActiveIpBan(env, clientIpOf(request));
        if (ban) {
          return json({ error: "当前 IP 已被临时封禁，请稍后再试" }, 429);
        }
        override = await loadAdminAuth(env);
      } catch {
        return json({ error: "认证状态加载失败，请稍后重试" }, 503);
      }
      const expectedUsername = override?.username || env.ADMIN_USERNAME || "";

      // Stage 1: if an admin username is configured, verify embedded HMAC checksum FIRST
      if (expectedUsername) {
        const checksumOk = await verifyChecksummedUsername(username, "admin-user-v1", env.APP_MASTER_KEY);
        if (!checksumOk) {
          await writeAdminAudit(env, request, {
            action: "login",
            path: "/api/login",
            status: "denied",
            detail: `method=password, invalid username checksum (len=${username.length})`,
          });
          await recordAdminAuthFailure(env, ctx, request, "后台登录连续失败自动封禁");
          return json({ error: "用户名或口令无效" }, 401);
        }
        if (!constantTimeEqual(username, expectedUsername)) {
          await writeAdminAudit(env, request, {
            action: "login",
            path: "/api/login",
            status: "denied",
            detail: "method=password, unknown checksummed username",
          });
          await recordAdminAuthFailure(env, ctx, request, "后台登录连续失败自动封禁");
          return json({ error: "用户名或口令无效" }, 401);
        }
      }

      // Stage 2: password verification (encrypted DB PBKDF2 hash if customized, else ADMIN_TOKEN)
      const passOk = override?.password_hash
        ? await verifyPasswordHash(token, override.password_hash)
        : constantTimeEqual(token, env.ADMIN_TOKEN);
      if (!passOk) {
        await writeAdminAudit(env, request, {
          action: "login",
          path: "/api/login",
          status: "denied",
          detail: "method=password, invalid token",
        });
        await recordAdminAuthFailure(env, ctx, request, "后台登录连续失败自动封禁");
        return json({ error: "用户名或口令无效" }, 401);
      }
      let cookieVal;
      try {
        override = await ensureCookieSecret(env, override);
        const signingKey = await getCookieSigningKey(env, override);
        if (!signingKey) {
          return json({ error: "会话签名密钥不可用，请检查服务端配置" }, 503);
        }
        cookieVal = await signSessionCookie(
          signingKey,
          SESSION_TTL_SECS,
          getSessionVersion(override)
        );
      } catch {
        return json({ error: "签发管理员会话失败，请稍后重试" }, 503);
      }
      await writeAdminAudit(env, request, {
        action: "login",
        path: "/api/login",
        status: "ok",
        detail: "method=password",
      });
      return json(
        { ok: true, expires_in_s: SESSION_TTL_SECS },
        200,
        { "set-cookie": buildSetCookie(url, cookieVal, SESSION_TTL_SECS) }
      );
    }

    // Logout: clear HttpOnly Cookie and revoke server-side session version
    if (pathname === "/api/logout" && method === "POST") {
      if (request.headers.get("origin") && !isSameOrigin(request, url)) {
        return json({ error: "bad_origin" }, 403);
      }
      let revoked = false;
      try {
        const override = await loadAdminAuth(env);
        const authed = await isAuthenticatedCookie(request, env, url, override);
        if (authed && env.APP_MASTER_KEY) {
          const existing = override || {};
          const nextSessionVersion = getSessionVersion(existing) + 1;
          const now = Date.now();
          await saveAdminAuth(
            env,
            {
              username: existing.username ?? env.ADMIN_USERNAME ?? "",
              password_hash: existing.password_hash ?? null,
              session_version: nextSessionVersion,
              cookie_secret: randomHex(32),
              updated_at: now,
            },
            now
          );
          revoked = true;
        }
      } catch {
        return json({ error: "登出时吊销服务端会话失败，请稍后重试" }, 503);
      }
      await writeAdminAudit(env, request, {
        action: "logout",
        path: "/api/logout",
        status: "ok",
        detail: revoked ? "session cleared & version revoked" : "session cleared",
      });
      return json(
        { ok: true },
        200,
        { "set-cookie": buildSetCookie(url, "", 0) }
      );
    }

    if (!pathname.startsWith("/api/")) {
      return json({ error: "not found" }, 404);
    }

    const authCheck = await checkApiAuth(request, env, url, ctx);
    if (!authCheck.ok) {
      const extraHeaders = authCheck.clearCookie
        ? { "set-cookie": buildSetCookie(url, "", 0) }
        : {};
      return json({ error: authCheck.error }, authCheck.status, extraHeaders);
    }

    try {
      const now = Date.now();

      // ---------------- Users ----------------
      if (pathname === "/api/users/generate-username" && method === "POST") {
        const username = await generateChecksummedUsername("sftp-user-v1", env.APP_MASTER_KEY);
        return json({ username });
      }

      if (pathname === "/api/users" && method === "GET") {
        const { rows } = await xsqldQuery(
          env,
          `SELECT id, username, enabled, allowed_protocols,
                  CASE WHEN password_hash IS NOT NULL AND password_hash != '' THEN 1 ELSE 0 END AS has_password,
                  ssh_public_keys, allowed_ips, note,
                  managed_by, managed_env, external_binding_id, fencing_revision,
                  created_at, updated_at
           FROM users ORDER BY created_at DESC`
        );
        const activityMap = new Map();
        try {
          const since90d = Date.now() - 90 * 86_400_000;
          const actRes = await xsqldQuery(
            env,
            `SELECT username, MAX(created_at) AS last_activity_at
             FROM audit_logs
             WHERE created_at >= ? AND status = 'ok' AND protocol IN ('sftp', 'ftp', 'ftps')
             GROUP BY username`,
            [since90d]
          );
          for (const a of actRes.rows || []) {
            if (a.username) {
              activityMap.set(String(a.username), Number(a.last_activity_at || 0) || null);
            }
          }
        } catch {
          // Best-effort activity enrichment; never block users listing
        }
        const enriched = (rows || []).map((u) => ({
          ...u,
          last_activity_at: activityMap.get(String(u.username || "")) ?? null,
        }));
        return json({ users: enriched });
      }

      if (pathname === "/api/users" && method === "POST") {
        const body = await request.json();
        const username = String(body.username || "").trim();
        if (!username) return json({ error: "username is required" }, 400);
        if (!USERNAME_RE.test(username)) {
          return json(
            { error: "用户名仅允许字母、数字、点(.)、下划线(_)和短横线(-)，长度 1-64 位" },
            400
          );
        }
        if (username.startsWith("xs_stg_") || username.startsWith("xs_prd_")) {
          return json(
            { error: "xs_stg_ / xs_prd_ 前缀为 Xshipping 托管账号保留，不可手工创建" },
            400
          );
        }

        const id = newId();
        const enabled = parseBoolFlag(body.enabled, 1);
        const allowed_protocols = String(body.allowed_protocols || "sftp,ftps").trim();
        const password_hash = body.password ? await hashPassword(String(body.password)) : null;
        const ssh_public_keys = String(body.ssh_public_keys || "").trim();
        const allowed_ips = String(body.allowed_ips || "").trim();
        const note = String(body.note || "").trim();

        await xsqldQuery(
          env,
          `INSERT INTO users (id, username, enabled, allowed_protocols, password_hash, ssh_public_keys, allowed_ips, note, managed_by, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'manual', ?, ?)`,
          [uuidBlob(id), username, enabled, allowed_protocols, password_hash, ssh_public_keys, allowed_ips, note, now, now]
        );
        notifyGatewayReload(ctx, env);
        return json({ id, username }, 201);
      }

      const userMatch = pathname.match(/^\/api\/users\/([^/]+)$/);
      if (userMatch && method === "PUT") {
        const id = userMatch[1];
        if (await isXshippingManagedUser(env, id)) {
          return json(
            { error: "该账号由 Xshipping 托管，在此后台为只读，请前往 Xshipping 管理台修改" },
            403
          );
        }
        const body = await request.json();
        const enabled = parseBoolFlag(body.enabled, 1);
        const allowed_protocols = String(body.allowed_protocols || "sftp,ftps").trim();
        const ssh_public_keys = String(body.ssh_public_keys || "").trim();
        const allowed_ips = String(body.allowed_ips || "").trim();
        const note = String(body.note || "").trim();

        if (body.password && String(body.password).length > 0) {
          const password_hash = await hashPassword(String(body.password));
          await xsqldQuery(
            env,
            `UPDATE users SET enabled = ?, allowed_protocols = ?, password_hash = ?, ssh_public_keys = ?, allowed_ips = ?, note = ?, updated_at = ? WHERE id = ? AND managed_by = 'manual'`,
            [enabled, allowed_protocols, password_hash, ssh_public_keys, allowed_ips, note, now, uuidBlob(id)]
          );
        } else {
          await xsqldQuery(
            env,
            `UPDATE users SET enabled = ?, allowed_protocols = ?, ssh_public_keys = ?, allowed_ips = ?, note = ?, updated_at = ? WHERE id = ? AND managed_by = 'manual'`,
            [enabled, allowed_protocols, ssh_public_keys, allowed_ips, note, now, uuidBlob(id)]
          );
        }
        notifyGatewayReload(ctx, env);
        return json({ ok: true });
      }

      if (userMatch && method === "DELETE") {
        const id = userMatch[1];
        if (await isXshippingManagedUser(env, id)) {
          return json(
            { error: "该账号由 Xshipping 托管，在此后台为只读，禁止手工删除" },
            403
          );
        }
        const refRoutes = await xsqldQuery(
          env,
          "SELECT COUNT(*) AS c FROM delivery_routes WHERE source_user_id = ?",
          [uuidBlob(id)]
        );
        if (Number(refRoutes.rows?.[0]?.c || 0) > 0) {
          return json(
            { error: "该合作方账号仍被自动转发规则引用，请先修改或删除对应转发规则后再删除账号" },
            409
          );
        }
        await xsqldQuery(
          env,
          "DELETE FROM path_rules WHERE user_id = ? AND EXISTS (SELECT 1 FROM users WHERE id = ? AND managed_by = 'manual')",
          [uuidBlob(id), uuidBlob(id)]
        );
        await xsqldQuery(env, "DELETE FROM users WHERE id = ? AND managed_by = 'manual'", [uuidBlob(id)]);
        notifyGatewayReload(ctx, env);
        return json({ ok: true });
      }

      // ---------------- Path Rules ----------------
      if (pathname === "/api/path-rules" && method === "GET") {
        const userId = url.searchParams.get("user_id");
        const sql = userId
          ? "SELECT id, user_id, virtual_path, s3_prefix, permissions, created_at FROM path_rules WHERE user_id = ? ORDER BY virtual_path ASC"
          : "SELECT id, user_id, virtual_path, s3_prefix, permissions, created_at FROM path_rules ORDER BY user_id, virtual_path ASC";
        const { rows } = await xsqldQuery(env, sql, userId ? [uuidBlob(userId)] : []);
        return json({ path_rules: rows });
      }

      if (pathname === "/api/path-rules" && method === "POST") {
        const body = await request.json();
        const user_id = String(body.user_id || "").trim();
        const virtual_path = String(body.virtual_path || "").trim();
        const s3Check = validateS3Prefix(body.s3_prefix);
        const permissions = String(body.permissions || "list,read,write").trim();
        if (!user_id || !virtual_path) {
          return json({ error: "user_id and virtual_path are required" }, 400);
        }
        if (await isXshippingManagedUser(env, user_id)) {
          return json(
            { error: "Xshipping 托管账号的路径与权限由系统锁定，禁止手工新增" },
            403
          );
        }
        if (!s3Check.ok) {
          return json({ error: s3Check.error }, 400);
        }
        const s3_prefix = s3Check.value;
        const id = newId();
        await xsqldQuery(
          env,
          `INSERT INTO path_rules (id, user_id, virtual_path, s3_prefix, permissions, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          [uuidBlob(id), uuidBlob(user_id), virtual_path, s3_prefix, permissions, now, now]
        );
        notifyGatewayReload(ctx, env);
        return json({ id }, 201);
      }

      const ruleMatch = pathname.match(/^\/api\/path-rules\/([^/]+)$/);
      if (ruleMatch && method === "PUT") {
        if (await isXshippingManagedPathRule(env, ruleMatch[1])) {
          return json(
            { error: "Xshipping 托管账号的路径规则为只读，禁止手工修改" },
            403
          );
        }
        const body = await request.json();
        const virtual_path = String(body.virtual_path || "").trim();
        const s3Check = validateS3Prefix(body.s3_prefix);
        const permissions = String(body.permissions || "list,read,write").trim();
        if (!virtual_path) return json({ error: "virtual_path is required" }, 400);
        if (!s3Check.ok) return json({ error: s3Check.error }, 400);
        const s3_prefix = s3Check.value;
        await xsqldQuery(
          env,
          "UPDATE path_rules SET virtual_path = ?, s3_prefix = ?, permissions = ?, updated_at = ? WHERE id = ?",
          [virtual_path, s3_prefix, permissions, now, uuidBlob(ruleMatch[1])]
        );
        notifyGatewayReload(ctx, env);
        return json({ ok: true });
      }

      if (ruleMatch && method === "DELETE") {
        if (await isXshippingManagedPathRule(env, ruleMatch[1])) {
          return json(
            { error: "Xshipping 托管账号的路径规则为只读，禁止手工删除" },
            403
          );
        }
        await xsqldQuery(env, "DELETE FROM path_rules WHERE id = ?", [uuidBlob(ruleMatch[1])]);
        notifyGatewayReload(ctx, env);
        return json({ ok: true });
      }

      // ---------------- Delivery Targets ----------------
      if (pathname === "/api/targets" && method === "GET") {
        const { rows } = await xsqldQuery(
          env,
          `SELECT id, name, protocol, host, port, username,
                  CASE WHEN password IS NOT NULL AND password != '' THEN 1 ELSE 0 END AS has_password,
                  CASE WHEN ssh_private_key IS NOT NULL AND ssh_private_key != '' THEN 1 ELSE 0 END AS has_ssh_key,
                  ssh_host_key_fingerprint, remote_dir, use_temp_suffix, enabled, created_at
           FROM delivery_targets ORDER BY created_at DESC`
        );
        return json({ targets: rows });
      }

      if (pathname === "/api/targets" && method === "POST") {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const protocol = String(body.protocol || "sftp").trim().toLowerCase();
        const host = String(body.host || "").trim();
        const rawPort =
          body.port === undefined || body.port === null || body.port === ""
            ? (protocol === "sftp" ? 22 : 21)
            : Number(body.port);
        const username = String(body.username || "").trim();
        if (!name || !host || !username) {
          return json({ error: "name, host, username are required" }, 400);
        }
        if (!isValidTargetHost(host)) {
          return json({ error: "目标主机地址包含非法字符，请仅填写域名或 IP" }, 400);
        }
        if (!["sftp", "ftps", "ftp"].includes(protocol)) {
          return json({ error: "protocol must be sftp, ftps, or ftp" }, 400);
        }
        if (!Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535) {
          return json({ error: "port 必须是 1-65535 之间的有效整数" }, 400);
        }
        if (env.ALLOW_PRIVATE_TARGETS !== "true" && isBlockedTargetHost(host)) {
          return json({ error: "不允许将回环地址或云元数据地址设为外部投递目标" }, 400);
        }
        const fingerprint = String(body.ssh_host_key_fingerprint || "").trim();
        if (protocol === "sftp" && !fingerprint && env.ALLOW_UNVERIFIED_SFTP_HOST_KEY !== "true") {
          return json(
            { error: "SFTP 目标必须填写 SSH Host Key 指纹（SHA256:...）以防中间人攻击" },
            400
          );
        }
        const id = newId();
        const encPassword = body.password
          ? await encryptAes256Gcm(
              String(body.password),
              env.APP_MASTER_KEY,
              `delivery_targets:${id}:password`
            )
          : null;
        const encKey = body.ssh_private_key
          ? await encryptAes256Gcm(
              String(body.ssh_private_key),
              env.APP_MASTER_KEY,
              `delivery_targets:${id}:ssh_private_key`
            )
          : null;
        await xsqldQuery(
          env,
          `INSERT INTO delivery_targets
           (id, name, protocol, host, port, username, password, ssh_private_key, ssh_host_key_fingerprint, remote_dir, use_temp_suffix, enabled, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            uuidBlob(id),
            name,
            protocol,
            host,
            rawPort,
            username,
            encPassword,
            encKey,
            fingerprint,
            String(body.remote_dir || "/").trim(),
            parseBoolFlag(body.use_temp_suffix, 1),
            parseBoolFlag(body.enabled, 1),
            now,
            now,
          ]
        );
        return json({ id }, 201);
      }

      const targetMatch = pathname.match(/^\/api\/targets\/([^/]+)$/);
      if (targetMatch && method === "PUT") {
        const id = canonicalizeUuid(targetMatch[1]);
        const body = await request.json();
        const name = String(body.name || "").trim();
        const protocol = String(body.protocol || "sftp").trim().toLowerCase();
        const host = String(body.host || "").trim();
        const rawPort =
          body.port === undefined || body.port === null || body.port === ""
            ? (protocol === "sftp" ? 22 : 21)
            : Number(body.port);
        const username = String(body.username || "").trim();
        const remote_dir = String(body.remote_dir || "/").trim();
        const fingerprint = String(body.ssh_host_key_fingerprint || "").trim();
        if (!name || !host || !username) {
          return json({ error: "name, host, username are required" }, 400);
        }
        if (!isValidTargetHost(host)) {
          return json({ error: "目标主机地址包含非法字符，请仅填写域名或 IP" }, 400);
        }
        if (!["sftp", "ftps", "ftp"].includes(protocol)) {
          return json({ error: "protocol must be sftp, ftps, or ftp" }, 400);
        }
        if (!Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535) {
          return json({ error: "port 必须是 1-65535 之间的有效整数" }, 400);
        }
        const enabled = parseBoolFlag(body.enabled, 1);
        if (enabled === 1) {
          if (env.ALLOW_PRIVATE_TARGETS !== "true" && isBlockedTargetHost(host)) {
            return json({ error: "不允许将回环地址或云元数据地址设为外部投递目标" }, 400);
          }
          if (protocol === "sftp" && !fingerprint && env.ALLOW_UNVERIFIED_SFTP_HOST_KEY !== "true") {
            return json(
              { error: "SFTP 目标必须填写 SSH Host Key 指纹（SHA256:...）以防中间人攻击" },
              400
            );
          }
        }

        const sets = [
          "name = ?", "protocol = ?", "host = ?", "port = ?", "username = ?",
          "ssh_host_key_fingerprint = ?", "remote_dir = ?", "enabled = ?", "updated_at = ?"
        ];
        const args = [name, protocol, host, rawPort, username, fingerprint, remote_dir, enabled, now];

        if (body.use_temp_suffix !== undefined && body.use_temp_suffix !== null) {
          sets.push("use_temp_suffix = ?");
          args.push(parseBoolFlag(body.use_temp_suffix, 1));
        }

        if (body.password && String(body.password).length > 0) {
          sets.push("password = ?");
          args.push(
            await encryptAes256Gcm(
              String(body.password),
              env.APP_MASTER_KEY,
              `delivery_targets:${id}:password`
            )
          );
        }
        if (body.ssh_private_key && String(body.ssh_private_key).length > 0) {
          sets.push("ssh_private_key = ?");
          args.push(
            await encryptAes256Gcm(
              String(body.ssh_private_key),
              env.APP_MASTER_KEY,
              `delivery_targets:${id}:ssh_private_key`
            )
          );
        }
        args.push(uuidBlob(id));

        await xsqldQuery(env, `UPDATE delivery_targets SET ${sets.join(", ")} WHERE id = ?`, args);
        return json({ ok: true });
      }

      if (targetMatch && method === "DELETE") {
        const tid = uuidBlob(targetMatch[1]);
        const [rRef, pRef, jRef] = await Promise.all([
          xsqldQuery(env, "SELECT COUNT(*) AS cnt FROM delivery_routes WHERE target_id = ?", [tid]),
          xsqldQuery(env, "SELECT COUNT(*) AS cnt FROM pull_schedules WHERE target_id = ?", [tid]),
          xsqldQuery(
            env,
            "SELECT COUNT(*) AS cnt FROM delivery_jobs WHERE target_id = ? AND status IN ('pending', 'running')",
            [tid]
          ),
        ]);
        const rCnt = Number(rRef.rows?.[0]?.cnt || 0);
        const pCnt = Number(pRef.rows?.[0]?.cnt || 0);
        const jCnt = Number(jRef.rows?.[0]?.cnt || 0);
        if (rCnt > 0 || pCnt > 0 || jCnt > 0) {
          return json(
            {
              error: `该目标正被 ${rCnt} 条自动路由、${pCnt} 个定时拉取任务和 ${jCnt} 个待执行/运行中投递任务引用，请先处理后再删除`,
            },
            409
          );
        }
        await xsqldQuery(env, "DELETE FROM delivery_targets WHERE id = ?", [tid]);
        return json({ ok: true });
      }

      // ---------------- Delivery Routes ----------------
      if (pathname === "/api/routes" && method === "GET") {
        const { rows } = await xsqldQuery(
          env,
          `SELECT id, name, source_user_id, source_path_prefix, filename_glob, target_id, target_subpath, enabled, created_at
           FROM delivery_routes ORDER BY created_at DESC`
        );
        const normalized = rows.map((r) => ({ ...r, source_user_id: r.source_user_id || "*" }));
        return json({ routes: normalized });
      }

      if (pathname === "/api/routes" && method === "POST") {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const source_user_id = String(body.source_user_id || "*").trim();
        const rawPrefix =
          body.source_path_prefix === undefined || body.source_path_prefix === null
            ? "/inbox"
            : String(body.source_path_prefix).trim();
        const source_path_prefix = rawPrefix === "" ? "/" : rawPrefix;
        const filename_glob = String(body.filename_glob || "*").trim();
        const target_id = String(body.target_id || "").trim();
        if (!name || !target_id) {
          return json({ error: "name and target_id are required" }, 400);
        }
        const subCheck = validateRelativePath(body.target_subpath ?? "", { allowEmpty: true });
        if (!subCheck.ok) {
          return json({ error: `target_subpath 无效：${subCheck.error}` }, 400);
        }
        const target_subpath = subCheck.value;
        const id = newId();
        const enabled = parseBoolFlag(body.enabled, 1);
        await xsqldQuery(
          env,
          `INSERT INTO delivery_routes
           (id, name, source_user_id, source_path_prefix, filename_glob, target_id, target_subpath, enabled, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [uuidBlob(id), name, uuidBlob(source_user_id), source_path_prefix, filename_glob, uuidBlob(target_id), target_subpath, enabled, now, now]
        );
        return json({ id }, 201);
      }

      const routeMatch = pathname.match(/^\/api\/routes\/([^/]+)$/);
      if (routeMatch && method === "PUT") {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const source_user_id = String(body.source_user_id || "*").trim();
        const rawPrefix =
          body.source_path_prefix === undefined || body.source_path_prefix === null
            ? "/inbox"
            : String(body.source_path_prefix).trim();
        const source_path_prefix = rawPrefix === "" ? "/" : rawPrefix;
        const filename_glob = String(body.filename_glob || "*").trim();
        const target_id = String(body.target_id || "").trim();
        if (!name || !target_id) {
          return json({ error: "name and target_id are required" }, 400);
        }
        const subCheck = validateRelativePath(body.target_subpath ?? "", { allowEmpty: true });
        if (!subCheck.ok) {
          return json({ error: `target_subpath 无效：${subCheck.error}` }, 400);
        }
        const target_subpath = subCheck.value;
        const enabled = parseBoolFlag(body.enabled, 1);
        await xsqldQuery(
          env,
          `UPDATE delivery_routes
           SET name = ?, source_user_id = ?, source_path_prefix = ?, filename_glob = ?, target_id = ?, target_subpath = ?, enabled = ?, updated_at = ?
           WHERE id = ?`,
          [name, uuidBlob(source_user_id), source_path_prefix, filename_glob, uuidBlob(target_id), target_subpath, enabled, now, uuidBlob(routeMatch[1])]
        );
        return json({ ok: true });
      }

      if (routeMatch && method === "DELETE") {
        await xsqldQuery(env, "DELETE FROM delivery_routes WHERE id = ?", [uuidBlob(routeMatch[1])]);
        return json({ ok: true });
      }

      // ---------------- Pull Schedules ----------------
      if (pathname === "/api/pulls" && method === "GET") {
        const { rows } = await xsqldQuery(
          env,
          `SELECT id, name, target_id, remote_dir, filename_glob, s3_prefix, interval_secs,
                  delete_after_pull, enabled, last_run_at, next_run_at, last_error, created_at
           FROM pull_schedules ORDER BY created_at DESC`
        );
        return json({ pulls: rows });
      }

      if (pathname === "/api/pulls" && method === "POST") {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const target_id = String(body.target_id || "").trim();
        const remote_dir = String(body.remote_dir || "/").trim();
        const filename_glob = String(body.filename_glob || "*").trim();
        const rawInterval =
          body.interval_secs === undefined || body.interval_secs === null || body.interval_secs === ""
            ? 300
            : Number(body.interval_secs);
        if (!name || !target_id) {
          return json({ error: "name, target_id, and s3_prefix are required" }, 400);
        }
        const s3Check = validateS3Prefix(body.s3_prefix);
        if (!s3Check.ok) {
          return json({ error: s3Check.error }, 400);
        }
        const s3_prefix = s3Check.value;
        if (!Number.isFinite(rawInterval) || rawInterval < 30) {
          return json({ error: "interval_secs 必须是不少于 30 的有效数字" }, 400);
        }
        const interval_secs = Math.floor(rawInterval);
        const delete_after_pull = parseBoolFlag(body.delete_after_pull, 0);
        const enabled = parseBoolFlag(body.enabled, 1);
        const id = newId();
        await xsqldQuery(
          env,
          `INSERT INTO pull_schedules
           (id, name, target_id, remote_dir, filename_glob, s3_prefix, interval_secs, delete_after_pull, enabled, next_run_at, last_error, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)`,
          [uuidBlob(id), name, uuidBlob(target_id), remote_dir, filename_glob, s3_prefix, interval_secs, delete_after_pull, enabled, now, now, now]
        );
        return json({ id }, 201);
      }

      const pullHistMatch = pathname.match(/^\/api\/pulls\/([^/]+)\/history$/);
      if (pullHistMatch && method === "GET") {
        const rawLimit = parseInt(url.searchParams.get("limit") || "100", 10);
        const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(200, rawLimit) : 100;
        let sid;
        try {
          sid = uuidBlob(pullHistMatch[1]);
        } catch {
          return json({ error: "无效的拉取计划 ID" }, 400);
        }
        const [cntRes, listRes] = await Promise.all([
          xsqldQuery(env, "SELECT COUNT(*) AS total FROM pull_history WHERE schedule_id = ?", [sid]),
          xsqldQuery(
            env,
            `SELECT id, schedule_id, remote_path, size_bytes, s3_key, pulled_at
             FROM pull_history
             WHERE schedule_id = ?
             ORDER BY pulled_at DESC
             LIMIT ?`,
            [sid, limit]
          ),
        ]);
        return json({
          history: listRes.rows || [],
          total: Number(cntRes.rows?.[0]?.total || 0),
          limit,
        });
      }

      const pullRunMatch = pathname.match(/^\/api\/pulls\/([^/]+)\/run$/);
      if (pullRunMatch && method === "POST") {
        const { affected } = await xsqldQuery(
          env,
          "UPDATE pull_schedules SET next_run_at = ?, updated_at = ? WHERE id = ? AND enabled = 1",
          [now, now, uuidBlob(pullRunMatch[1])]
        );
        if (affected === 0) {
          return json({ error: "定时拉取任务不存在或已停用，无法立即拉取" }, 409);
        }
        return json({ ok: true });
      }

      const pullMatch = pathname.match(/^\/api\/pulls\/([^/]+)$/);
      if (pullMatch && method === "PUT") {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const target_id = String(body.target_id || "").trim();
        const remote_dir = String(body.remote_dir || "/").trim();
        const filename_glob = String(body.filename_glob || "*").trim();
        const rawInterval =
          body.interval_secs === undefined || body.interval_secs === null || body.interval_secs === ""
            ? 300
            : Number(body.interval_secs);
        if (!name || !target_id) {
          return json({ error: "name, target_id, and s3_prefix are required" }, 400);
        }
        const s3Check = validateS3Prefix(body.s3_prefix);
        if (!s3Check.ok) {
          return json({ error: s3Check.error }, 400);
        }
        const s3_prefix = s3Check.value;
        if (!Number.isFinite(rawInterval) || rawInterval < 30) {
          return json({ error: "interval_secs 必须是不少于 30 的有效数字" }, 400);
        }
        const interval_secs = Math.floor(rawInterval);
        const delete_after_pull = parseBoolFlag(body.delete_after_pull, 0);
        const enabled = parseBoolFlag(body.enabled, 1);
        await xsqldQuery(
          env,
          `UPDATE pull_schedules
           SET name = ?, target_id = ?, remote_dir = ?, filename_glob = ?, s3_prefix = ?, interval_secs = ?, delete_after_pull = ?, enabled = ?, updated_at = ?
           WHERE id = ?`,
          [name, uuidBlob(target_id), remote_dir, filename_glob, s3_prefix, interval_secs, delete_after_pull, enabled, now, uuidBlob(pullMatch[1])]
        );
        return json({ ok: true });
      }

      if (pullMatch && method === "DELETE") {
        await xsqldQuery(env, "DELETE FROM pull_history WHERE schedule_id = ?", [uuidBlob(pullMatch[1])]);
        await xsqldQuery(env, "DELETE FROM pull_schedules WHERE id = ?", [uuidBlob(pullMatch[1])]);
        return json({ ok: true });
      }

      // ---------------- Delivery Jobs ----------------
      if (pathname === "/api/jobs" && method === "GET") {
        const { rows } = await xsqldQuery(
          env,
          `SELECT id, route_id, target_id, source_s3_key, remote_filename, remote_subpath,
                  status, retry_count, max_retries, next_retry_at, last_error, created_at, finished_at
           FROM delivery_jobs ORDER BY id DESC LIMIT 100`
        );
        return json({ jobs: rows });
      }

      if (pathname === "/api/jobs" && method === "POST") {
        const body = await request.json();
        const target_id = String(body.target_id || "").trim();
        const rawSourceKey = String(body.source_s3_key ?? "");
        const rawRemoteFilename = String(body.remote_filename ?? "");
        const rawRemoteSubpath = String(body.remote_subpath ?? "");
        if (!target_id || !rawSourceKey.trim()) {
          return json({ error: "target_id and source_s3_key are required" }, 400);
        }
        const srcCheck = validateRelativePath(rawSourceKey, { allowEmpty: false });
        if (!srcCheck.ok) {
          return json({ error: `source_s3_key 无效：${srcCheck.error}` }, 400);
        }
        if (isReservedXshippingS3Path(srcCheck.value)) {
          return json({ error: "source_s3_key 不能使用系统保留的 xshipping/ 命名空间" }, 400);
        }
        const source_s3_key = srcCheck.value;
        const derivedFilename = source_s3_key.split("/").pop() || "";
        const candidateFilename = rawRemoteFilename.length > 0 ? rawRemoteFilename : derivedFilename;
        const fnCheck = validateSafeFilename(candidateFilename);
        if (!fnCheck.ok) {
          return json({ error: `remote_filename 无效：${fnCheck.error}` }, 400);
        }
        const remote_filename = fnCheck.value;
        const subCheck = validateRelativePath(rawRemoteSubpath, { allowEmpty: true });
        if (!subCheck.ok) {
          return json({ error: `remote_subpath 无效：${subCheck.error}` }, 400);
        }
        const remote_subpath = subCheck.value;
        const id = newId();
        await xsqldQuery(
          env,
          `INSERT INTO delivery_jobs
           (id, route_id, target_id, source_s3_key, remote_filename, remote_subpath, status, retry_count, max_retries, next_retry_at, last_error, created_at, updated_at)
           VALUES (?, NULL, ?, ?, ?, ?, 'pending', 0, 5, ?, '', ?, ?)`,
          [uuidBlob(id), uuidBlob(target_id), source_s3_key, remote_filename, remote_subpath, now, now, now]
        );
        return json({ id }, 201);
      }

      const retryMatch = pathname.match(/^\/api\/jobs\/([^/]+)\/retry$/);
      if (retryMatch && method === "POST") {
        const { affected } = await xsqldQuery(
          env,
          "UPDATE delivery_jobs SET status = 'pending', retry_count = 0, next_retry_at = ?, last_error = '', finished_at = NULL, updated_at = ? WHERE id = ? AND status IN ('failed', 'pending')",
          [now, now, uuidBlob(retryMatch[1])]
        );
        if (affected === 0) {
          return json({ error: "任务正在运行或已完成，无法直接重置重试" }, 409);
        }
        return json({ ok: true });
      }

      // ---------------- Passkeys (Authenticated Management) ----------------
      if (pathname === "/api/passkeys" && method === "GET") {
        const { rows } = await xsqldQuery(
          env,
          "SELECT id, name, alg, sign_count, transports, created_at, last_used_at FROM admin_passkeys ORDER BY created_at DESC"
        );
        return json({ passkeys: rows });
      }

      if (pathname === "/api/passkeys/register/options" && method === "POST") {
        const { rows } = await xsqldQuery(env, "SELECT credential_id FROM admin_passkeys");
        const challenge = await issueChallenge(env, "register");
        let override;
        try {
          override = await loadAdminAuth(env);
        } catch {
          return json({ error: "认证状态加载失败，请稍后重试" }, 503);
        }
        const rpUser = override?.username || env.ADMIN_USERNAME || "admin";
        return json({
          challenge,
          rp: { id: url.hostname, name: "SFTP Gateway Admin" },
          user: {
            id: "YWRtaW4", // base64url("admin")
            name: rpUser + "@" + url.hostname,
            displayName: rpUser,
          },
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -257 },
          ],
          authenticatorSelection: {
            residentKey: "preferred",
            userVerification: "preferred",
          },
          timeout: 60000,
          attestation: "none",
          excludeCredentials: rows.map((r) => ({ id: r.credential_id, type: "public-key" })),
        });
      }

      if (pathname === "/api/passkeys/register/verify" && method === "POST") {
        const body = await request.json();
        const created = await verifyRegistration(env, url, body);
        await writeAdminAudit(env, request, {
          action: "passkey_register",
          path: created.id,
          status: "ok",
          detail: `device=${created.name}, alg=${created.alg}`,
        });
        return json(created, 201);
      }

      const pkMatch = pathname.match(/^\/api\/passkeys\/([^/]+)$/);
      if (pkMatch && method === "DELETE") {
        await xsqldQuery(env, "DELETE FROM admin_passkeys WHERE id = ?", [uuidBlob(pkMatch[1])]);
        await writeAdminAudit(env, request, {
          action: "passkey_delete",
          path: pkMatch[1],
          status: "ok",
          detail: "passkey unbound",
        });
        return json({ ok: true });
      }

      // ---------------- Admin Account (Encrypted in app_secrets) ----------------
      if (pathname === "/api/admin-auth" && method === "GET") {
        let override;
        try {
          override = await loadAdminAuth(env);
        } catch {
          return json({ error: "认证状态加载失败，请稍后重试" }, 503);
        }
        const username = override?.username || env.ADMIN_USERNAME || "";
        return json({
          username,
          source: override ? "db_encrypted" : "worker_secret",
          has_custom_password: Boolean(override?.password_hash),
          updated_at: override?.updated_at || null,
        });
      }

      if (pathname === "/api/admin-auth/generate-username" && method === "POST") {
        const username = await generateChecksummedUsername("admin-user-v1", env.APP_MASTER_KEY);
        return json({ username });
      }

      if (pathname === "/api/admin-auth" && method === "PUT") {
        const body = await request.json();
        let loaded;
        try {
          loaded = await loadAdminAuth(env);
        } catch {
          return json({ error: "认证状态加载失败，拒绝覆盖凭据" }, 503);
        }
        const existing = loaded || {};
        const nextUsername = String(body.username ?? existing.username ?? env.ADMIN_USERNAME ?? "").trim();
        const newPassword = String(body.new_password ?? "");

        if (!nextUsername) {
          return json({ error: "管理员用户名不能为空" }, 400);
        }
        const checksumOk = await verifyChecksummedUsername(nextUsername, "admin-user-v1", env.APP_MASTER_KEY);
        if (!checksumOk) {
          return json({ error: "管理员用户名必须通过本系统生成并包含合法 HMAC 校验位" }, 400);
        }

        let password_hash = existing.password_hash || null;
        if (newPassword.length > 0) {
          if (newPassword !== newPassword.trim()) {
            return json({ error: "管理员新密码不能包含首尾空格" }, 400);
          }
          if (newPassword.length < 10) {
            return json({ error: "管理员新密码长度不能少于 10 位" }, 400);
          }
          password_hash = await hashPassword(newPassword);
        }

        const nextSessionVersion = getSessionVersion(existing) + 1;
        const nextCookieSecret = randomHex(32);
        const nextAuth = {
          username: nextUsername,
          password_hash,
          session_version: nextSessionVersion,
          cookie_secret: nextCookieSecret,
          updated_at: now,
        };
        await saveAdminAuth(env, nextAuth, now);
        const signingKey = await getCookieSigningKey(env, nextAuth);
        const freshCookie = await signSessionCookie(
          signingKey,
          SESSION_TTL_SECS,
          nextSessionVersion
        );
        await writeAdminAudit(env, request, {
          action: "admin_auth_update",
          path: "/api/admin-auth",
          status: "ok",
          detail: `username_changed=${nextUsername !== (existing.username || env.ADMIN_USERNAME || "")}, password_changed=${newPassword.length > 0}, session_version=${nextSessionVersion}`,
        });
        return json(
          { ok: true, username: nextUsername, updated_at: now, session_version: nextSessionVersion },
          200,
          { "set-cookie": buildSetCookie(url, freshCookie, SESSION_TTL_SECS) }
        );
      }

      // ---------------- IP Bans ----------------
      if (pathname === "/api/ip-bans" && method === "GET") {
        const rawLimit = parseInt(url.searchParams.get("limit") || "200", 10);
        const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(500, rawLimit) : 200;
        const [cntRes, listRes] = await Promise.all([
          xsqldQuery(
            env,
            "SELECT COUNT(*) AS total FROM ip_bans WHERE banned_until = -1 OR banned_until > ?",
            [now]
          ),
          xsqldQuery(
            env,
            `SELECT id, ip, fail_count, strike_level, banned_until, reason, created_at, updated_at
             FROM ip_bans
             WHERE banned_until = -1 OR banned_until > ?
             ORDER BY updated_at DESC
             LIMIT ?`,
            [now, limit]
          ),
        ]);
        const total = Number(cntRes.rows?.[0]?.total || 0);
        const bans = listRes.rows || [];
        return json({
          bans,
          total,
          truncated: total > bans.length,
          limit,
          viewer_ip: normalizeIp(clientIpOf(request)) || clientIpOf(request),
        });
      }

      if (pathname === "/api/ip-bans" && method === "POST") {
        const body = await request.json();
        const ip = normalizeIp(body.ip);
        if (!ip) {
          return json({ error: "请输入合法的 IPv4 或 IPv6 地址" }, 400);
        }
        const callerIp = normalizeIp(clientIpOf(request));
        if (callerIp && ip === callerIp) {
          return json({ error: "不能封禁当前正在使用的本机 IP，以免将自己锁在后台门外" }, 400);
        }
        const durRaw = Number(body.duration_secs);
        let banned_until;
        let durLabel;
        if (durRaw === -1) {
          banned_until = -1;
          durLabel = "permanent";
        } else {
          const secs = Math.max(60, Number.isFinite(durRaw) && durRaw > 0 ? Math.floor(durRaw) : 2592000);
          banned_until = now + secs * 1000;
          durLabel = secs + "s";
        }
        const reason = String(body.reason || "手动封禁").trim() || "手动封禁";
        const allowShorten = parseBoolFlag(body.allow_shorten, 0) === 1;
        const ipVariants = ipLookupVariants(ip);
        const variantPh = ipVariants.map(() => "?").join(", ");
        const checkStrongerBan = (rows) => {
          let strongestUntil = 0;
          for (const row of rows || []) {
            const u = Number(row.banned_until);
            if (u === -1) return -1;
            if (u > strongestUntil) strongestUntil = u;
          }
          return strongestUntil;
        };
        if (!allowShorten) {
          const existingRes = await xsqldQuery(
            env,
            `SELECT banned_until, reason FROM ip_bans WHERE ip IN (${variantPh})`,
            ipVariants
          );
          const existingUntil = checkStrongerBan(existingRes.rows);
          if (existingUntil === -1 && banned_until !== -1) {
            return json(
              {
                error: "该 IP 当前为永久拦截状态，已阻止静默缩短为临时拦截；如需缩短请先解封后再重新配置",
                code: "ban_shorten_blocked",
                existing_banned_until: -1,
              },
              409
            );
          }
          if (existingUntil > now && banned_until !== -1 && banned_until < existingUntil) {
            return json(
              {
                error: "该 IP 当前已有更长的拦截期限，已阻止静默缩短；如需调整请先解封后再重新配置",
                code: "ban_shorten_blocked",
                existing_banned_until: existingUntil,
              },
              409
            );
          }
        }
        const id = newId();
        const upsertSql = allowShorten
          ? `INSERT INTO ip_bans (id, ip, fail_count, strike_level, banned_until, reason, created_at, updated_at)
             VALUES (?, ?, 0, 0, ?, ?, ?, ?)
             ON CONFLICT(ip) DO UPDATE SET
               banned_until = excluded.banned_until,
               reason = excluded.reason,
               updated_at = excluded.updated_at`
          : `INSERT INTO ip_bans (id, ip, fail_count, strike_level, banned_until, reason, created_at, updated_at)
             VALUES (?, ?, 0, 0, ?, ?, ?, ?)
             ON CONFLICT(ip) DO UPDATE SET
               banned_until = excluded.banned_until,
               reason = excluded.reason,
               updated_at = excluded.updated_at
             WHERE excluded.banned_until = -1
                OR (ip_bans.banned_until != -1
                    AND (ip_bans.banned_until <= ? OR excluded.banned_until >= ip_bans.banned_until))`;
        const upsertArgs = allowShorten
          ? [uuidBlob(id), ip, banned_until, reason, now, now]
          : [uuidBlob(id), ip, banned_until, reason, now, now, now];
        const upsertRes = await xsqldQuery(env, upsertSql, upsertArgs);
        if (!allowShorten && upsertRes.affected === 0) {
          const raceRes = await xsqldQuery(
            env,
            `SELECT banned_until FROM ip_bans WHERE ip IN (${variantPh})`,
            ipVariants
          );
          const raceUntil = checkStrongerBan(raceRes.rows);
          if (raceUntil === -1 && banned_until !== -1) {
            return json(
              {
                error: "该 IP 当前为永久拦截状态，已阻止静默缩短为临时拦截；如需缩短请先解封后再重新配置",
                code: "ban_shorten_blocked",
                existing_banned_until: -1,
              },
              409
            );
          }
          if (raceUntil > now && banned_until !== -1 && banned_until < raceUntil) {
            return json(
              {
                error: "该 IP 当前已有更长的拦截期限，已阻止静默缩短；如需调整请先解封后再重新配置",
                code: "ban_shorten_blocked",
                existing_banned_until: raceUntil,
              },
              409
            );
          }
          return json(
            {
              error: "该 IP 封禁状态在并发写入时发生变更，请刷新后重试",
              code: "ban_concurrent_conflict",
            },
            409
          );
        }
        // Clean up any legacy ::ffff: twin row so DB stays single-row canonical
        const legacyTwins = ipVariants.filter((v) => v !== ip);
        if (legacyTwins.length) {
          const twinPh = legacyTwins.map(() => "?").join(", ");
          await xsqldQuery(env, `DELETE FROM ip_bans WHERE ip IN (${twinPh})`, legacyTwins);
        }
        await writeAdminAudit(env, request, {
          action: "ip_ban",
          path: ip,
          status: "ok",
          detail: `manual, duration=${durLabel}, reason=${reason}`,
        });
        notifyGatewayReload(ctx, env);
        return json({ id, ip, banned_until }, 201);
      }

      const banMatch = pathname.match(/^\/api\/ip-bans\/([^/]+)$/);
      if (banMatch && method === "DELETE") {
        const bid = uuidBlob(banMatch[1]);
        const { rows } = await xsqldQuery(env, "SELECT ip FROM ip_bans WHERE id = ?", [bid]);
        const ip = rows?.[0]?.ip || banMatch[1];
        const delVariants = ipLookupVariants(ip);
        if (delVariants.length > 1) {
          const ph = delVariants.map(() => "?").join(", ");
          await xsqldQuery(env, `DELETE FROM ip_bans WHERE id = ? OR ip IN (${ph})`, [bid, ...delVariants]);
        } else {
          await xsqldQuery(env, "DELETE FROM ip_bans WHERE id = ?", [bid]);
        }
        const auditPathIp = normalizeIp(ip) || ip;
        await writeAdminAudit(env, request, {
          action: "ip_unban",
          path: auditPathIp,
          status: "ok",
          detail: "manual unban",
        });
        notifyGatewayReload(ctx, env);
        return json({ ok: true });
      }

      // ---------------- Gateway Live Status (Zero-XSQLD-I/O on Rust Gateway) ----------------
      if (pathname === "/api/gateway-status" && method === "GET") {
        const ports = await loadGatewayPorts(env);
        let reachable = false;
        let live_status = "unreachable";
        let ready = false;
        let draining = false;
        let live_ports = null;
        let live_verified = false;
        let live_users = null;
        let live_bans = null;
        let xqueued = null;
        let security = null;
        let xshipping = null;
        let connections = null;
        let passive_host = "";
        let started_at_ms = null;
        let uptime_secs = null;
        let drain_timeout_secs = null;

        try {
          let r = await callGatewayWebhook(env, ports.reload_port, "/internal/status", "GET");
          // Rolling-upgrade fallback: if gateway binary predates /internal/status, fall back to /internal/reload
          if (r.status === 404 || r.status === 405) {
            r = await callGatewayWebhook(env, ports.reload_port, "/internal/reload", "POST");
            if (r.ok && r.data) {
              reachable = true;
              ready = true;
              draining = false;
              live_ports = r.data.ports || null;
              live_verified = Boolean(portsMatch(live_ports, ports));
              live_status = live_verified ? "ready" : "mismatch";
              if (typeof r.data.users === "number") live_users = r.data.users;
              if (typeof r.data.bans === "number") live_bans = r.data.bans;
              xqueued = r.data.xqueued || null;
            } else if (r.status === 404) {
              reachable = false;
              live_status = "auth_mismatch";
            } else if (r.data?.error) {
              reachable = true;
              live_status = String(r.data.error);
              draining = live_status === "gateway_draining";
            }
          } else if (r.ok && r.data) {
            reachable = true;
            ready = Boolean(r.data.ready);
            draining = Boolean(r.data.draining);
            live_ports = r.data.ports || null;
            live_verified = Boolean(portsMatch(live_ports, ports));
            if (draining) {
              live_status = "gateway_draining";
            } else if (!ready) {
              live_status = "service_not_ready";
            } else {
              live_status = live_verified ? "ready" : "mismatch";
            }
            if (typeof r.data.cache?.users === "number") live_users = r.data.cache.users;
            if (typeof r.data.cache?.bans === "number") live_bans = r.data.cache.bans;
            xqueued = r.data.xqueued || null;
            security = r.data.security || null;
            xshipping = r.data.xshipping || null;
            connections = r.data.connections || null;
            passive_host = String(r.data.passive_host || "");
            started_at_ms = typeof r.data.started_at_ms === "number" ? r.data.started_at_ms : null;
            uptime_secs = typeof r.data.uptime_secs === "number" ? r.data.uptime_secs : null;
            drain_timeout_secs =
              typeof r.data.drain_timeout_secs === "number" ? r.data.drain_timeout_secs : null;
          } else if (r.data?.error) {
            reachable = true;
            live_status = String(r.data.error);
          }
        } catch {
          reachable = false;
          live_status = "unreachable";
        }

        return json({
          ok: true,
          reachable,
          ready,
          draining,
          ports,
          live_ports,
          live_verified,
          live_status,
          live_users,
          live_bans,
          passive_host,
          started_at_ms,
          uptime_secs,
          drain_timeout_secs,
          connections,
          security,
          xshipping,
          xqueued,
          checked_at: now,
        });
      }

      // ---------------- Gateway Ports & UpCloud Firewall ----------------
      if (pathname === "/api/gateway-ports" && method === "GET") {
        const includeFirewall = url.searchParams.get("include_firewall") === "1";
        const probeLive = url.searchParams.get("probe_live") === "1";
        const ports = await loadGatewayPorts(env);
        const cred = await loadUpcloudFirewallCred(env).catch(() => null);
        let managed_rules = null;
        let firewall_error = "";
        if (cred && includeFirewall) {
          try {
            managed_rules = await listManagedFirewallRules(cred);
          } catch (e) {
            firewall_error = e?.message || String(e);
            managed_rules = [];
          }
        }
        const payload = {
          ports,
          firewall_linked: Boolean(cred),
          managed_rules,
          firewall_error,
        };
        if (probeLive) {
          let live_ports = null;
          let live_verified = false;
          let live_status = "unreachable";
          let live_users = null;
          let live_bans = null;
          let xqueued = null;
          try {
            const r = await callGatewayWebhook(env, ports.reload_port, "/internal/reload");
            if (r.ok) {
              live_ports = r.data?.ports || null;
              live_verified = Boolean(portsMatch(live_ports, ports));
              live_status = live_verified ? "ready" : "mismatch";
              if (typeof r.data?.users === "number") live_users = r.data.users;
              if (typeof r.data?.bans === "number") live_bans = r.data.bans;
              xqueued = r.data?.xqueued || null;
            } else if (r.data?.error) {
              live_status = String(r.data.error);
            }
          } catch {
            live_status = "unreachable";
          }
          payload.live_ports = live_ports;
          payload.live_verified = live_verified;
          payload.live_status = live_status;
          payload.live_users = live_users;
          payload.live_bans = live_bans;
          payload.xqueued = xqueued;
          payload.checked_at = now;
        }
        return json(payload);
      }

      if (pathname === "/api/gateway-ports/reload" && method === "POST") {
        const ports = await loadGatewayPorts(env);
        let live_ports = null;
        let live_verified = false;
        let live_status = "unreachable";
        let live_users = null;
        let live_bans = null;
        let xqueued = null;
        try {
          const r = await callGatewayWebhook(env, ports.reload_port, "/internal/reload");
          if (r.ok) {
            live_ports = r.data?.ports || null;
            live_verified = Boolean(portsMatch(live_ports, ports));
            live_status = live_verified ? "ready" : "mismatch";
            if (typeof r.data?.users === "number") live_users = r.data.users;
            if (typeof r.data?.bans === "number") live_bans = r.data.bans;
            xqueued = r.data?.xqueued || null;
          } else if (r.data?.error) {
            live_status = String(r.data.error);
          }
        } catch {
          live_status = "unreachable";
        }
        return json({
          ok: true,
          ports,
          live_ports,
          live_verified,
          live_status,
          live_users,
          live_bans,
          xqueued,
          checked_at: now,
        });
      }

      if (pathname === "/api/gateway-ports/verify" && method === "POST") {
        const ports = await loadGatewayPorts(env);
        const cred = await loadUpcloudFirewallCred(env).catch(() => null);
        let live_ports = null;
        let live_verified = false;
        let live_status = "unreachable";
        let live_users = null;
        let live_bans = null;
        let xqueued = null;
        try {
          const r = await callGatewayWebhook(env, ports.reload_port, "/internal/reload");
          if (r.ok) {
            live_ports = r.data?.ports || null;
            live_verified = Boolean(portsMatch(live_ports, ports));
            live_status = live_verified ? "ready" : "mismatch";
            if (typeof r.data?.users === "number") live_users = r.data.users;
            if (typeof r.data?.bans === "number") live_bans = r.data.bans;
            xqueued = r.data?.xqueued || null;
          } else if (r.data?.error) {
            live_status = String(r.data.error);
          }
        } catch {
          live_status = "unreachable";
        }
        let firewall_pruned = false;
        let firewall_error = "";
        let managed_rules = null;
        if (cred) {
          if (live_verified) {
            try {
              const desired = buildDesiredManagedRules(ports);
              await pruneObsoleteManagedRules(cred, desired);
              firewall_pruned = true;
            } catch (e) {
              firewall_error = e?.message || String(e);
            }
          }
          try {
            managed_rules = await listManagedFirewallRules(cred);
          } catch (e) {
            if (!firewall_error) firewall_error = e?.message || String(e);
            managed_rules = [];
          }
        }
        if (live_verified) {
          await writeAdminAudit(env, request, {
            action: "ports_verify",
            path: `sftp:${ports.sftp_enabled ? ports.sftp_port : "off"},ftp:${ports.ftp_enabled ? ports.ftp_port : "off"}`,
            status: "ok",
            detail: `live_verified=true, firewall_pruned=${firewall_pruned}`,
          });
        }
        return json({
          ok: true,
          ports,
          live_ports,
          live_verified,
          live_status,
          live_users,
          live_bans,
          xqueued,
          checked_at: now,
          firewall_linked: Boolean(cred),
          firewall_pruned,
          managed_rules,
          firewall_error,
        });
      }

      if (pathname === "/api/gateway-ports" && method === "PUT") {
        const body = await request.json();
        let nextPorts;
        try {
          nextPorts = validatePortConfig(body);
        } catch (e) {
          return json({ error: e.message }, 400);
        }

        let oldState;
        try {
          oldState = await loadGatewayPortsStrict(env);
        } catch {
          return json({ error: "当前端口配置读取失败，拒绝覆盖修改，请稍后重试" }, 503);
        }
        const oldPorts = oldState.ports;

        let cred;
        try {
          cred = await loadUpcloudFirewallCredStrict(env);
        } catch {
          return json({ error: "UpCloud 防火墙凭据读取失败，拒绝在未同步防火墙的情况下修改端口" }, 503);
        }
        const desired = buildDesiredManagedRules(nextPorts);

        // 1. Persist new ports to XSQLD gateway_settings with optimistic concurrency check FIRST
        // (avoids mutating UpCloud firewall rules on 409 conflicts or DB errors; gateway does not switch ports until step 3)
        const writeNow =
          oldState.updatedAt !== null && Number.isFinite(Number(oldState.updatedAt))
            ? Math.max(now, Number(oldState.updatedAt) + 1)
            : now;
        let writeRes;
        if (oldState.exists) {
          if (oldState.updatedAt !== null && oldState.updatedAt !== undefined) {
            writeRes = await xsqldQuery(
              env,
              "UPDATE gateway_settings SET value = ?, updated_at = ? WHERE key = 'ports' AND updated_at = ?",
              [JSON.stringify(nextPorts), writeNow, oldState.updatedAt]
            );
          } else {
            writeRes = await xsqldQuery(
              env,
              "UPDATE gateway_settings SET value = ?, updated_at = ? WHERE key = 'ports' AND updated_at IS NULL",
              [JSON.stringify(nextPorts), writeNow]
            );
          }
        } else {
          writeRes = await xsqldQuery(
            env,
            "INSERT INTO gateway_settings (id, key, value, updated_at) VALUES (?, 'ports', ?, ?) ON CONFLICT(key) DO NOTHING",
            [uuidBlob(newId()), JSON.stringify(nextPorts), writeNow]
          );
        }
        if (writeRes.affected === 0) {
          return json(
            {
              error: "端口配置已被其他操作并发修改，请刷新后重试",
              code: "ports_concurrent_update",
            },
            409
          );
        }

        // 2. Add new UpCloud firewall rules BEFORE triggering gateway restart (safe add-before-delete).
        // If UpCloud API fails, conditionally roll back our DB write so DB stays aligned.
        if (cred) {
          try {
            await addMissingManagedRules(cred, desired);
          } catch (e) {
            let fwFailRolledBack = false;
            try {
              const rbRes = oldState.exists
                ? await xsqldQuery(
                    env,
                    "UPDATE gateway_settings SET value = ?, updated_at = ? WHERE key = 'ports' AND updated_at = ?",
                    [JSON.stringify(oldPorts), Math.max(Date.now(), writeNow + 1), writeNow]
                  )
                : await xsqldQuery(
                    env,
                    "DELETE FROM gateway_settings WHERE key = 'ports' AND updated_at = ?",
                    [writeNow]
                  );
              fwFailRolledBack = rbRes.affected > 0;
            } catch {
              fwFailRolledBack = false;
            }
            const fwErr = e?.message || String(e);
            await writeAdminAudit(env, request, {
              action: "ports_update",
              path: `sftp:${nextPorts.sftp_enabled ? nextPorts.sftp_port : "off"},ftp:${nextPorts.ftp_enabled ? nextPorts.ftp_port : "off"}`,
              status: "error",
              detail: `upcloud_add_failed=${fwErr}, rolled_back=${fwFailRolledBack}`,
            });
            return json(
              {
                ok: false,
                rolled_back: fwFailRolledBack,
                error: `UpCloud 防火墙放行新端口失败，已中止重启${fwFailRolledBack ? "并回滚端口配置" : "（DB 回滚未覆盖更新变更）"}：${fwErr}`,
              },
              502
            );
          }
        }

        // 3. Trigger graceful gateway restart via old reload port
        let restarted = false;
        let restartDraining = false;
        let drainTimeoutSecs = 55;
        try {
          const r = await callGatewayWebhook(env, oldPorts.reload_port, "/internal/restart");
          restarted = Boolean(r.ok && r.data?.restarting);
          restartDraining = Boolean(r.data?.draining);
          if (Number.isFinite(Number(r.data?.drain_timeout_secs)) && Number(r.data.drain_timeout_secs) > 0) {
            drainTimeoutSecs = Number(r.data.drain_timeout_secs);
          }
        } catch {
          restarted = false;
        }

        // 4. Verify NEW gateway process came back up with EXACT matching runtime ports
        // 10 attempts x 1500ms = ~15s fast-path polling (within CF Worker wall-clock budget)
        let verified = false;
        let sawServiceNotReady = false;
        let sawWrongPortsLive = false;
        if (restarted) {
          for (let i = 0; i < 10; i++) {
            await new Promise((r) => setTimeout(r, 1500));
            try {
              const r = await callGatewayWebhook(env, nextPorts.reload_port, "/internal/reload");
              if (r.ok && portsMatch(r.data?.ports, nextPorts)) {
                verified = true;
                break;
              }
              // Only treat NEW process startup (`service_not_ready`) as pending; ignore old-process
              // soft-drain (`gateway_draining`) so a crashed new process still triggers DB rollback!
              if (r.status === 503 && r.data?.error === "service_not_ready") {
                sawServiceNotReady = true;
              } else if (r.ok && r.data?.ports && !portsMatch(r.data.ports, nextPorts)) {
                sawWrongPortsLive = true;
              }
            } catch {
              // Retry while systemd restarts gateway or drains active connections
            }
          }
        }

        // 4b. If gateway accepted restart while actively draining in-flight connections (up to 55s),
        // DO NOT roll back DB or prune newly added firewall rules — return 202 pending instead.
        if (restarted && !verified && (restartDraining || sawServiceNotReady) && !sawWrongPortsLive) {
          const pendingMsg = `网关正在优雅排空活跃连接后重启（最长 ${drainTimeoutSecs} 秒），新端口与防火墙规则已就绪，请稍后刷新页面核验`;
          await writeAdminAudit(env, request, {
            action: "ports_update",
            path: `sftp:${nextPorts.sftp_enabled ? nextPorts.sftp_port : "off"},ftp:${nextPorts.ftp_enabled ? nextPorts.ftp_port : "off"}`,
            status: "ok",
            detail: `pasv=${nextPorts.pasv_start}-${nextPorts.pasv_end}, reload=${nextPorts.reload_port}, fw_synced=${Boolean(cred)}, restarted=true, verified=false, pending_drain=true, drain_timeout_secs=${drainTimeoutSecs}`,
          });
          return json(
            {
              ok: true,
              pending: true,
              restarted: true,
              verified: false,
              firewall_synced: Boolean(cred),
              firewall_pruned: false,
              drain_timeout_secs: drainTimeoutSecs,
              ports: nextPorts,
              message: pendingMsg,
            },
            202
          );
        }

        // 5. Roll back gateway_settings['ports'], late-starting gateway, and newly added firewall rules
        if (!restarted || !verified) {
          let rolledBack = false;
          let lateRestartSent = false;
          let fwPrunedOnRollback = false;
          const rollbackErrs = [];

          // 5a. Conditionally roll back gateway_settings['ports'] ONLY if our write is still latest
          try {
            let rbRes;
            if (oldState.exists) {
              const rbNow = Math.max(Date.now(), writeNow + 1);
              rbRes = await xsqldQuery(
                env,
                "UPDATE gateway_settings SET value = ?, updated_at = ? WHERE key = 'ports' AND updated_at = ?",
                [JSON.stringify(oldPorts), rbNow, writeNow]
              );
            } else {
              rbRes = await xsqldQuery(
                env,
                "DELETE FROM gateway_settings WHERE key = 'ports' AND updated_at = ?",
                [writeNow]
              );
            }
            if (rbRes.affected === 0) {
              rollbackErrs.push("检测到更新的并发端口变更，已跳过回滚覆盖");
            } else {
              rolledBack = true;
            }
          } catch (e) {
            rollbackErrs.push(`DB回滚失败: ${e?.message || String(e)}`);
          }

          // 5b. Guard against split-brain: if restart was accepted and the gateway came up late on nextPorts,
          // instruct it to restart so it reloads the rolled-back oldPorts (while nextPorts firewall rule is still open)
          if (restarted && rolledBack) {
            try {
              const probe = await callGatewayWebhook(env, nextPorts.reload_port, "/internal/reload");
              if (probe.ok && !portsMatch(probe.data?.ports, oldPorts)) {
                const rr = await callGatewayWebhook(env, nextPorts.reload_port, "/internal/restart");
                lateRestartSent = Boolean(rr.ok && rr.data?.restarting);
              }
            } catch {
              // Gateway did not come up on nextPorts.reload_port
            }
          }

          // 5c. Clean up newly added UpCloud firewall rules from step 1 that did not take effect
          if (cred && rolledBack) {
            try {
              await pruneObsoleteManagedRules(cred, buildDesiredManagedRules(oldPorts));
              fwPrunedOnRollback = true;
            } catch (e) {
              rollbackErrs.push(`防火墙回滚清理失败: ${e?.message || String(e)}`);
            }
          }

          const baseErr = !restarted
            ? "网关重启指令未成功送达，已回滚端口配置"
            : "新端口启动校验超时，已回滚端口配置";
          const rollbackErr = rollbackErrs.join("；");
          const errorMsg = rollbackErr ? `${baseErr}（${rollbackErr}）` : baseErr;

          await writeAdminAudit(env, request, {
            action: "ports_update",
            path: `sftp:${nextPorts.sftp_enabled ? nextPorts.sftp_port : "off"},ftp:${nextPorts.ftp_enabled ? nextPorts.ftp_port : "off"}`,
            status: "error",
            detail: `pasv=${nextPorts.pasv_start}-${nextPorts.pasv_end}, reload=${nextPorts.reload_port}, fw_synced=${Boolean(cred)}, restarted=${restarted}, verified=${verified}, rolled_back=${rolledBack}, late_restart=${lateRestartSent}, fw_pruned_rb=${fwPrunedOnRollback}${rollbackErr ? `, rollback_err=${rollbackErr}` : ""}`,
          });

          return json(
            {
              ok: false,
              rolled_back: rolledBack,
              late_restart_sent: lateRestartSent,
              firewall_rolled_back: fwPrunedOnRollback,
              restarted,
              verified,
              error: errorMsg,
            },
            502
          );
        }

        // 6. ONLY prune obsolete [sftp-gw-managed] firewall rules after verifying new runtime ports are live
        let pruned = false;
        if (cred && verified) {
          await pruneObsoleteManagedRules(cred, desired);
          pruned = true;
        }

        await writeAdminAudit(env, request, {
          action: "ports_update",
          path: `sftp:${nextPorts.sftp_enabled ? nextPorts.sftp_port : "off"},ftp:${nextPorts.ftp_enabled ? nextPorts.ftp_port : "off"}`,
          status: "ok",
          detail: `pasv=${nextPorts.pasv_start}-${nextPorts.pasv_end}, reload=${nextPorts.reload_port}, fw_synced=${Boolean(cred)}, restarted=${restarted}, verified=${verified}, pruned=${pruned}`,
        });

        return json({
          ok: true,
          ports: nextPorts,
          firewall_synced: Boolean(cred),
          restarted,
          verified,
          pruned,
        });
      }

      // ---------------- Audit Logs (Server-Side Pagination, Ops Filters, Scanner Suppression & CSV Export) ----------------
      if (pathname === "/api/audit-logs" && method === "GET") {
        const page = Math.max(1, parseInt(url.searchParams.get("page") || "1", 10) || 1);
        const rawSize = parseInt(url.searchParams.get("page_size") || "50", 10) || 50;
        const page_size = Math.min(100, Math.max(10, rawSize));
        const q = (url.searchParams.get("q") || "").trim().slice(0, 120);
        const exactUsername = (url.searchParams.get("username") || "").trim().slice(0, 120);
        const exactRemoteIp = (url.searchParams.get("remote_ip") || "").trim().slice(0, 64);
        const statusFilter = (url.searchParams.get("status") || "").trim().toLowerCase();
        const protocolFilter = (url.searchParams.get("protocol") || "").trim().toLowerCase();
        const categoryFilter = (url.searchParams.get("category") || "").trim().toLowerCase();
        const actionFilter = (url.searchParams.get("action") || "").trim().toLowerCase().slice(0, 64);
        const excludeScanner =
          url.searchParams.get("exclude_scanner") === "1" ||
          url.searchParams.get("exclude_scanner") === "true";
        const sinceMsRaw = Number(url.searchParams.get("since_ms") || "0");
        const untilMsRaw = Number(url.searchParams.get("until_ms") || "0");
        const format = (url.searchParams.get("format") || "").trim().toLowerCase();

        const TRANSFER_ACTIONS_SQL =
          "('upload','download','rename','delete','deliver','pull','outbound_push','outbound_pull_ack','outbound_ack_remote','inbound_download','inbound_ack','inbound_quarantine')";

        const clauses = [];
        const whereArgs = [];
        if (q) {
          const like = `%${q}%`;
          clauses.push(
            "(protocol LIKE ? OR username LIKE ? OR action LIKE ? OR remote_ip LIKE ? OR path LIKE ? OR status LIKE ? OR detail LIKE ?)"
          );
          whereArgs.push(like, like, like, like, like, like, like);
        }
        if (exactUsername) {
          clauses.push("username = ?");
          whereArgs.push(exactUsername);
        }
        if (exactRemoteIp) {
          const ipSet = ipLookupVariants(exactRemoteIp);
          if (ipSet.length > 1) {
            const ph = ipSet.map(() => "?").join(", ");
            clauses.push(`remote_ip IN (${ph})`);
            whereArgs.push(...ipSet);
          } else {
            clauses.push("remote_ip = ?");
            whereArgs.push(ipSet[0] || exactRemoteIp);
          }
        }
        if (statusFilter === "ok") {
          clauses.push("status = ?");
          whereArgs.push("ok");
        } else if (statusFilter === "error" || statusFilter === "fail") {
          clauses.push("status != ?");
          whereArgs.push("ok");
        }
        if (protocolFilter === "admin") {
          clauses.push("protocol = ?");
          whereArgs.push("admin");
        } else if (protocolFilter === "partner") {
          clauses.push("protocol != ?");
          whereArgs.push("admin");
        } else if (["sftp", "ftps", "ftp", "xshipping", "delivery", "pull"].includes(protocolFilter)) {
          clauses.push("protocol = ?");
          whereArgs.push(protocolFilter);
        }
        if (categoryFilter === "transfers") {
          clauses.push(`action IN ${TRANSFER_ACTIONS_SQL}`);
        } else if (categoryFilter === "xshipping") {
          clauses.push("protocol = ?");
          whereArgs.push("xshipping");
        } else if (categoryFilter === "auth") {
          clauses.push("action IN ('login','ip_ban','ip_unban')");
        } else if (categoryFilter === "admin") {
          clauses.push("protocol = ?");
          whereArgs.push("admin");
        }
        if (actionFilter && /^[a-z0-9_]+$/.test(actionFilter)) {
          clauses.push("action = ?");
          whereArgs.push(actionFilter);
        }
        if (excludeScanner) {
          clauses.push("NOT (action = 'login' AND status != 'ok' AND detail LIKE '%user not found%')");
        }
        if (Number.isFinite(sinceMsRaw) && sinceMsRaw > 0) {
          clauses.push("created_at >= ?");
          whereArgs.push(Math.floor(sinceMsRaw));
        }
        if (Number.isFinite(untilMsRaw) && untilMsRaw > 0) {
          clauses.push("created_at <= ?");
          whereArgs.push(Math.floor(untilMsRaw));
        }
        const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";

        if (format === "csv") {
          const exportLimit = Math.min(1000, Math.max(1, parseInt(url.searchParams.get("limit") || "1000", 10) || 1000));
          const listRes = await xsqldQuery(
            env,
            `SELECT id, protocol, username, action, path, size_bytes, status, detail, remote_ip, created_at
             FROM audit_logs ${whereSql}
             ORDER BY created_at DESC LIMIT ?`,
            [...whereArgs, exportLimit]
          );
          const header = ["timestamp_utc", "protocol", "username", "action", "status", "size_bytes", "remote_ip", "path", "detail", "id"].join(",");
          const lines = (listRes.rows || []).map((r) =>
            [
              r.created_at ? new Date(Number(r.created_at)).toISOString() : "",
              r.protocol,
              r.username,
              r.action,
              r.status,
              r.size_bytes ?? 0,
              r.remote_ip,
              r.path,
              r.detail,
              r.id,
            ]
              .map(csvCell)
              .join(",")
          );
          const csvBody = "\uFEFF" + [header, ...lines].join("\r\n") + "\r\n";
          return new Response(csvBody, {
            status: 200,
            headers: {
              "content-type": "text/csv; charset=utf-8",
              "content-disposition": `attachment; filename="sftp-audit-logs-${new Date(now).toISOString().slice(0, 10)}.csv"`,
              "cache-control": "no-store",
              "x-content-type-options": "nosniff",
            },
          });
        }

        const cntRes = await xsqldQuery(
          env,
          `SELECT COUNT(*) AS total FROM audit_logs ${whereSql}`,
          whereArgs
        );
        const total = Number(cntRes.rows?.[0]?.total || 0);
        const total_pages = Math.max(1, Math.ceil(total / page_size));
        const effectivePage = Math.min(page, total_pages);
        const offset = (effectivePage - 1) * page_size;
        const listRes = await xsqldQuery(
          env,
          `SELECT id, protocol, username, action, path, size_bytes, status, detail, remote_ip, created_at
           FROM audit_logs ${whereSql}
           ORDER BY created_at DESC LIMIT ? OFFSET ?`,
          [...whereArgs, page_size, offset]
        );
        let grand_total = clauses.length === 0 ? total : null;
        let summary_24h = null;
        if (url.searchParams.get("include_summary") === "1") {
          try {
            const since24h = now - 86_400_000;
            const [grandRes, sumRes] = await Promise.all([
              clauses.length === 0
                ? Promise.resolve(null)
                : xsqldQuery(env, `SELECT COUNT(*) AS grand_total FROM audit_logs`),
              xsqldQuery(
                env,
                `SELECT
                   SUM(CASE WHEN action IN ${TRANSFER_ACTIONS_SQL} AND status = 'ok' THEN 1 ELSE 0 END) AS transfers_ok,
                   SUM(CASE WHEN action IN ${TRANSFER_ACTIONS_SQL} AND status != 'ok' THEN 1 ELSE 0 END) AS transfers_fail,
                   SUM(CASE WHEN protocol = 'xshipping' AND status = 'ok' THEN 1 ELSE 0 END) AS xshipping_ok,
                   SUM(CASE WHEN protocol = 'xshipping' AND status != 'ok' THEN 1 ELSE 0 END) AS xshipping_fail,
                   SUM(CASE WHEN action = 'login' AND status != 'ok' AND detail LIKE '%user not found%' THEN 1 ELSE 0 END) AS scanner_denied
                 FROM audit_logs
                 WHERE created_at >= ?`,
                [since24h]
              ),
            ]);
            if (grandRes) {
              grand_total = Number(grandRes.rows?.[0]?.grand_total ?? total);
            }
            const row = sumRes.rows?.[0] || {};
            summary_24h = {
              transfers_ok: Number(row.transfers_ok || 0),
              transfers_fail: Number(row.transfers_fail || 0),
              xshipping_ok: Number(row.xshipping_ok || 0),
              xshipping_fail: Number(row.xshipping_fail || 0),
              scanner_denied: Number(row.scanner_denied || 0),
            };
          } catch {
            summary_24h = null;
          }
        }
        return json({
          logs: listRes.rows,
          total,
          grand_total,
          page: effectivePage,
          page_size,
          total_pages,
          summary_24h,
        });
      }

      return json({ error: "not found" }, 404);
    } catch (err) {
      return json({ error: err?.message || String(err) }, 500);
    }
  },
};
