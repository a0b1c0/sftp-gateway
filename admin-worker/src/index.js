import {
  constantTimeEqual,
  decryptAes256Gcm,
  encryptAes256Gcm,
  generateChecksummedUsername,
  hashPassword,
  newId,
  signSessionCookie,
  verifyChecksummedUsername,
  verifyPasswordHash,
  verifySessionCookie,
} from "./crypto.js";
import { uuidBlob, xsqldQuery } from "./xsqld.js";
import { renderAppHtml, renderLoginHtml } from "./ui.js";
import {
  DEFAULT_PORTS,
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

function htmlResp(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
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
    await xsqldQuery(
      env,
      `INSERT INTO audit_logs (id, protocol, username, action, path, size_bytes, status, detail, remote_ip, created_at)
       VALUES (?, 'admin', 'admin', ?, ?, 0, ?, ?, ?, ?)`,
      [uuidBlob(id), action, path, status, detail, clientIpOf(request), now]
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

async function isAuthenticatedCookie(request, env, url) {
  // Fail-closed: never allow access if ADMIN_TOKEN is missing
  if (!env.ADMIN_TOKEN) return false;
  const val = parseCookie(request, cookieNameFor(url));
  if (!val) return false;
  return verifySessionCookie(val, env.ADMIN_TOKEN);
}

async function checkApiAuth(request, env, url) {
  if (!env.ADMIN_TOKEN) {
    return { ok: false, status: 503, error: "server_misconfigured: ADMIN_TOKEN is not set" };
  }

  // 1. Bearer token (for scripts / CLI)
  const auth = request.headers.get("authorization") || "";
  if (auth.startsWith("Bearer ")) {
    const token = auth.slice(7).trim();
    if (constantTimeEqual(token, env.ADMIN_TOKEN)) {
      return { ok: true };
    }
    return { ok: false, status: 401, error: "unauthorized" };
  }

  // 2. Signed HttpOnly session cookie (for browser UI)
  const validCookie = await isAuthenticatedCookie(request, env, url);
  if (!validCookie) {
    return { ok: false, status: 401, error: "unauthorized" };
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
      return { ...DEFAULT_PORTS, ...JSON.parse(rows[0].value) };
    }
  } catch {
    // Fall back to defaults if table/row missing
  }
  return { ...DEFAULT_PORTS };
}

async function loadAdminAuth(env) {
  if (!env.APP_MASTER_KEY) return null;
  try {
    const { rows } = await xsqldQuery(
      env,
      "SELECT ciphertext FROM app_secrets WHERE key = 'admin_auth' LIMIT 1"
    );
    const ct = rows?.[0]?.ciphertext;
    if (!ct) return null;
    const plain = await decryptAes256Gcm(ct, env.APP_MASTER_KEY);
    const parsed = JSON.parse(plain);
    if (!parsed || typeof parsed !== "object") return null;
    return parsed;
  } catch {
    return null;
  }
}

async function loadUpcloudFirewallCred(env) {
  if (!env.APP_MASTER_KEY) return null;
  const { rows } = await xsqldQuery(
    env,
    "SELECT ciphertext FROM app_secrets WHERE key = 'upcloud_firewall' LIMIT 1"
  ).catch(() => ({ rows: [] }));
  const ct = rows?.[0]?.ciphertext;
  if (!ct) return null;
  const plain = await decryptAes256Gcm(ct, env.APP_MASTER_KEY);
  const parsed = JSON.parse(plain);
  if (!parsed?.server_uuid || !parsed?.auth_header) return null;
  return parsed;
}

async function callGatewayWebhook(env, port, path = "/internal/reload") {
  const host = env.GATEWAY_HOST;
  if (!host || host === "your-gateway-host" || !env.APP_MASTER_KEY) return { ok: false, data: null };
  const url = env.GATEWAY_RELOAD_URL && path === "/internal/reload" && port === DEFAULT_PORTS.reload_port
    ? env.GATEWAY_RELOAD_URL
    : `https://${host}:${port}${path}`;
  const token = await deriveReloadToken(env.APP_MASTER_KEY);
  const res = await fetch(url, {
    method: "POST",
    headers: { authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(5000),
  });
  const data = await res.json().catch(() => null);
  return { ok: res.ok, data };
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

function isValidIp(ip) {
  const s = String(ip || "").trim();
  if (!s || s.length > 45) return false;
  // Strict IPv4: 4 decimal octets 0-255 without leading zeros (except "0")
  if (s.includes(".") && !s.includes(":")) {
    const parts = s.split(".");
    if (parts.length !== 4) return false;
    return parts.every((p) => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255);
  }
  // Strict IPv6: valid hex groups, at most one "::"
  if (s.includes(":")) {
    const halves = s.split("::");
    if (halves.length > 2) return false;
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves[1] ? halves[1].split(":") : [];
    const validGroup = (g) => /^[0-9a-fA-F]{1,4}$/.test(g);
    if (!left.every(validGroup) || !right.every(validGroup)) return false;
    if (halves.length === 1) return left.length === 8;
    return left.length + right.length < 8;
  }
  return false;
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
      const authed = await isAuthenticatedCookie(request, env, url);
      if (authed) {
        const ports = await loadGatewayPorts(env);
        return htmlResp(
          renderAppHtml({
            gatewayHost: env.GATEWAY_HOST || "your-gateway-host",
            bucketLabel: env.S3_BUCKET_LABEL || "your-bucket/sftp/",
            ports,
          })
        );
      }
      const { rows } = await xsqldQuery(env, "SELECT COUNT(*) AS cnt FROM admin_passkeys").catch(
        () => ({ rows: [{ cnt: 0 }] })
      );
      const hasPasskeys = Number(rows?.[0]?.cnt || 0) > 0;
      return htmlResp(renderLoginHtml({ hasPasskeys }));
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
      try {
        const body = await request.json().catch(() => ({}));
        const keyInfo = await verifyAuthentication(env, url, body);
        const cookieVal = await signSessionCookie(env.ADMIN_TOKEN, SESSION_TTL_SECS);
        await writeAdminAudit(env, request, {
          action: "login",
          path: "/api/login/passkey/verify",
          status: "ok",
          detail: `method=passkey, device=${keyInfo.name}`,
        });
        return json(
          { ok: true, passkey: keyInfo.name, expires_in_s: SESSION_TTL_SECS },
          200,
          { "set-cookie": buildSetCookie(url, cookieVal, SESSION_TTL_SECS) }
        );
      } catch (err) {
        const msg = err?.message || "Passkey 验证失败";
        await writeAdminAudit(env, request, {
          action: "login",
          path: "/api/login/passkey/verify",
          status: "denied",
          detail: `method=passkey, ${msg}`,
        });
        return json({ error: msg }, 401);
      }
    }

    // Login: two-stage check (1. HMAC checksum on username, 2. constant-time username + ADMIN_TOKEN)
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

      const override = await loadAdminAuth(env);
      const expectedUsername = override?.username || env.ADMIN_USERNAME || "";

      // Stage 1: if an admin username is configured, verify embedded HMAC checksum FIRST
      if (expectedUsername) {
        const checksumOk = await verifyChecksummedUsername(username, "admin-user-v1", env.APP_MASTER_KEY);
        if (!checksumOk) {
          await writeAdminAudit(env, request, {
            action: "login",
            path: "/api/login",
            status: "denied",
            detail: `method=password, invalid username checksum (input=${username.slice(0, 24)})`,
          });
          return json({ error: "用户名或口令无效" }, 401);
        }
        if (!constantTimeEqual(username, expectedUsername)) {
          await writeAdminAudit(env, request, {
            action: "login",
            path: "/api/login",
            status: "denied",
            detail: "method=password, unknown checksummed username",
          });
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
        return json({ error: "用户名或口令无效" }, 401);
      }
      const cookieVal = await signSessionCookie(env.ADMIN_TOKEN, SESSION_TTL_SECS);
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

    // Logout: clear HttpOnly Cookie
    if (pathname === "/api/logout" && method === "POST") {
      if (request.headers.get("origin") && !isSameOrigin(request, url)) {
        return json({ error: "bad_origin" }, 403);
      }
      await writeAdminAudit(env, request, {
        action: "logout",
        path: "/api/logout",
        status: "ok",
        detail: "session cleared",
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

    const authCheck = await checkApiAuth(request, env, url);
    if (!authCheck.ok) {
      return json({ error: authCheck.error }, authCheck.status);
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
                  ssh_public_keys, allowed_ips, note, created_at, updated_at
           FROM users ORDER BY created_at DESC`
        );
        return json({ users: rows });
      }

      if (pathname === "/api/users" && method === "POST") {
        const body = await request.json();
        const username = String(body.username || "").trim();
        if (!username) return json({ error: "username is required" }, 400);

        const id = newId();
        const enabled = body.enabled === false ? 0 : 1;
        const allowed_protocols = String(body.allowed_protocols || "sftp,ftps").trim();
        const password_hash = body.password ? await hashPassword(String(body.password)) : null;
        const ssh_public_keys = String(body.ssh_public_keys || "").trim();
        const allowed_ips = String(body.allowed_ips || "").trim();
        const note = String(body.note || "").trim();

        await xsqldQuery(
          env,
          `INSERT INTO users (id, username, enabled, allowed_protocols, password_hash, ssh_public_keys, allowed_ips, note, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [uuidBlob(id), username, enabled, allowed_protocols, password_hash, ssh_public_keys, allowed_ips, note, now, now]
        );
        notifyGatewayReload(ctx, env);
        return json({ id, username }, 201);
      }

      const userMatch = pathname.match(/^\/api\/users\/([^/]+)$/);
      if (userMatch && method === "PUT") {
        const id = userMatch[1];
        const body = await request.json();
        const enabled = body.enabled === false ? 0 : 1;
        const allowed_protocols = String(body.allowed_protocols || "sftp,ftps").trim();
        const ssh_public_keys = String(body.ssh_public_keys || "").trim();
        const allowed_ips = String(body.allowed_ips || "").trim();
        const note = String(body.note || "").trim();

        if (body.password && String(body.password).length > 0) {
          const password_hash = await hashPassword(String(body.password));
          await xsqldQuery(
            env,
            `UPDATE users SET enabled = ?, allowed_protocols = ?, password_hash = ?, ssh_public_keys = ?, allowed_ips = ?, note = ?, updated_at = ? WHERE id = ?`,
            [enabled, allowed_protocols, password_hash, ssh_public_keys, allowed_ips, note, now, uuidBlob(id)]
          );
        } else {
          await xsqldQuery(
            env,
            `UPDATE users SET enabled = ?, allowed_protocols = ?, ssh_public_keys = ?, allowed_ips = ?, note = ?, updated_at = ? WHERE id = ?`,
            [enabled, allowed_protocols, ssh_public_keys, allowed_ips, note, now, uuidBlob(id)]
          );
        }
        notifyGatewayReload(ctx, env);
        return json({ ok: true });
      }

      if (userMatch && method === "DELETE") {
        const id = userMatch[1];
        await xsqldQuery(env, "DELETE FROM path_rules WHERE user_id = ?", [uuidBlob(id)]);
        await xsqldQuery(env, "DELETE FROM users WHERE id = ?", [uuidBlob(id)]);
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
        const s3_prefix = String(body.s3_prefix || "").trim();
        const permissions = String(body.permissions || "list,read,write").trim();
        if (!user_id || !virtual_path) {
          return json({ error: "user_id and virtual_path are required" }, 400);
        }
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
        const body = await request.json();
        const virtual_path = String(body.virtual_path || "").trim();
        const s3_prefix = String(body.s3_prefix || "").trim();
        const permissions = String(body.permissions || "list,read,write").trim();
        if (!virtual_path) return json({ error: "virtual_path is required" }, 400);
        await xsqldQuery(
          env,
          "UPDATE path_rules SET virtual_path = ?, s3_prefix = ?, permissions = ?, updated_at = ? WHERE id = ?",
          [virtual_path, s3_prefix, permissions, now, uuidBlob(ruleMatch[1])]
        );
        notifyGatewayReload(ctx, env);
        return json({ ok: true });
      }

      if (ruleMatch && method === "DELETE") {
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
        const port = Number(body.port || (protocol === "sftp" ? 22 : 21));
        const username = String(body.username || "").trim();
        if (!name || !host || !username) {
          return json({ error: "name, host, username are required" }, 400);
        }
        const encPassword = body.password
          ? await encryptAes256Gcm(String(body.password), env.APP_MASTER_KEY)
          : null;
        const encKey = body.ssh_private_key
          ? await encryptAes256Gcm(String(body.ssh_private_key), env.APP_MASTER_KEY)
          : null;
        const fingerprint = String(body.ssh_host_key_fingerprint || "").trim();
        const id = newId();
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
            port,
            username,
            encPassword,
            encKey,
            fingerprint,
            String(body.remote_dir || "/").trim(),
            body.use_temp_suffix === false ? 0 : 1,
            body.enabled === false ? 0 : 1,
            now,
            now,
          ]
        );
        return json({ id }, 201);
      }

      const targetMatch = pathname.match(/^\/api\/targets\/([^/]+)$/);
      if (targetMatch && method === "PUT") {
        const id = targetMatch[1];
        const body = await request.json();
        const name = String(body.name || "").trim();
        const protocol = String(body.protocol || "sftp").trim().toLowerCase();
        const host = String(body.host || "").trim();
        const port = Number(body.port || (protocol === "sftp" ? 22 : 21));
        const username = String(body.username || "").trim();
        const remote_dir = String(body.remote_dir || "/").trim();
        const fingerprint = String(body.ssh_host_key_fingerprint || "").trim();
        const use_temp_suffix = body.use_temp_suffix === false ? 0 : 1;
        const enabled = body.enabled === false ? 0 : 1;

        const sets = [
          "name = ?", "protocol = ?", "host = ?", "port = ?", "username = ?",
          "ssh_host_key_fingerprint = ?", "remote_dir = ?", "use_temp_suffix = ?", "enabled = ?", "updated_at = ?"
        ];
        const args = [name, protocol, host, port, username, fingerprint, remote_dir, use_temp_suffix, enabled, now];

        if (body.password && String(body.password).length > 0) {
          sets.push("password = ?");
          args.push(await encryptAes256Gcm(String(body.password), env.APP_MASTER_KEY));
        }
        if (body.ssh_private_key && String(body.ssh_private_key).length > 0) {
          sets.push("ssh_private_key = ?");
          args.push(await encryptAes256Gcm(String(body.ssh_private_key), env.APP_MASTER_KEY));
        }
        args.push(uuidBlob(id));

        await xsqldQuery(env, `UPDATE delivery_targets SET ${sets.join(", ")} WHERE id = ?`, args);
        return json({ ok: true });
      }

      if (targetMatch && method === "DELETE") {
        const tid = uuidBlob(targetMatch[1]);
        const [rRef, pRef] = await Promise.all([
          xsqldQuery(env, "SELECT COUNT(*) AS cnt FROM delivery_routes WHERE target_id = ?", [tid]),
          xsqldQuery(env, "SELECT COUNT(*) AS cnt FROM pull_schedules WHERE target_id = ?", [tid]),
        ]);
        const rCnt = Number(rRef.rows?.[0]?.cnt || 0);
        const pCnt = Number(pRef.rows?.[0]?.cnt || 0);
        if (rCnt > 0 || pCnt > 0) {
          return json(
            { error: `该目标正被 ${rCnt} 条自动路由和 ${pCnt} 个定时拉取任务引用，请先删除关联配置` },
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
        const source_path_prefix = String(body.source_path_prefix || "/inbox").trim();
        const filename_glob = String(body.filename_glob || "*").trim();
        const target_id = String(body.target_id || "").trim();
        const target_subpath = String(body.target_subpath || "").trim();
        if (!name || !target_id) {
          return json({ error: "name and target_id are required" }, 400);
        }
        const id = newId();
        await xsqldQuery(
          env,
          `INSERT INTO delivery_routes
           (id, name, source_user_id, source_path_prefix, filename_glob, target_id, target_subpath, enabled, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
          [uuidBlob(id), name, uuidBlob(source_user_id), source_path_prefix, filename_glob, uuidBlob(target_id), target_subpath, now, now]
        );
        return json({ id }, 201);
      }

      const routeMatch = pathname.match(/^\/api\/routes\/([^/]+)$/);
      if (routeMatch && method === "PUT") {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const source_user_id = String(body.source_user_id || "*").trim();
        const source_path_prefix = String(body.source_path_prefix || "/inbox").trim();
        const filename_glob = String(body.filename_glob || "*").trim();
        const target_id = String(body.target_id || "").trim();
        const target_subpath = String(body.target_subpath || "").trim();
        const enabled = body.enabled === false ? 0 : 1;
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
        const s3_prefix = String(body.s3_prefix || "").trim();
        const interval_secs = Math.max(30, Number(body.interval_secs || 300));
        const delete_after_pull = body.delete_after_pull ? 1 : 0;
        const enabled = body.enabled === false ? 0 : 1;
        if (!name || !target_id || !s3_prefix) {
          return json({ error: "name, target_id, and s3_prefix are required" }, 400);
        }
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

      const pullRunMatch = pathname.match(/^\/api\/pulls\/([^/]+)\/run$/);
      if (pullRunMatch && method === "POST") {
        await xsqldQuery(
          env,
          "UPDATE pull_schedules SET next_run_at = ?, updated_at = ? WHERE id = ?",
          [now, now, uuidBlob(pullRunMatch[1])]
        );
        return json({ ok: true });
      }

      const pullMatch = pathname.match(/^\/api\/pulls\/([^/]+)$/);
      if (pullMatch && method === "PUT") {
        const body = await request.json();
        const name = String(body.name || "").trim();
        const target_id = String(body.target_id || "").trim();
        const remote_dir = String(body.remote_dir || "/").trim();
        const filename_glob = String(body.filename_glob || "*").trim();
        const s3_prefix = String(body.s3_prefix || "").trim();
        const interval_secs = Math.max(30, Number(body.interval_secs || 300));
        const delete_after_pull = body.delete_after_pull ? 1 : 0;
        const enabled = body.enabled === false ? 0 : 1;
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
        const source_s3_key = String(body.source_s3_key || "").trim();
        const remote_filename =
          String(body.remote_filename || "").trim() || source_s3_key.split("/").pop();
        const remote_subpath = String(body.remote_subpath || "").trim();
        if (!target_id || !source_s3_key) {
          return json({ error: "target_id and source_s3_key are required" }, 400);
        }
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
        await xsqldQuery(
          env,
          "UPDATE delivery_jobs SET status = 'pending', retry_count = 0, next_retry_at = ?, last_error = '', updated_at = ? WHERE id = ?",
          [now, now, uuidBlob(retryMatch[1])]
        );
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
        const override = await loadAdminAuth(env);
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
        const override = await loadAdminAuth(env);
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
        const existing = (await loadAdminAuth(env)) || {};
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
          if (newPassword.length < 10) {
            return json({ error: "管理员新密码长度不能少于 10 位" }, 400);
          }
          password_hash = await hashPassword(newPassword);
        }

        const payload = JSON.stringify({
          username: nextUsername,
          password_hash,
          updated_at: now,
        });
        const ciphertext = await encryptAes256Gcm(payload, env.APP_MASTER_KEY);
        await xsqldQuery(
          env,
          `INSERT INTO app_secrets (key, ciphertext, updated_at) VALUES ('admin_auth', ?, ?)
           ON CONFLICT(key) DO UPDATE SET ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`,
          [ciphertext, now]
        );
        await writeAdminAudit(env, request, {
          action: "admin_auth_update",
          path: "/api/admin-auth",
          status: "ok",
          detail: `username_changed=${nextUsername !== (existing.username || env.ADMIN_USERNAME || "")}, password_changed=${newPassword.length > 0}`,
        });
        return json({ ok: true, username: nextUsername, updated_at: now });
      }

      // ---------------- IP Bans ----------------
      if (pathname === "/api/ip-bans" && method === "GET") {
        const { rows } = await xsqldQuery(
          env,
          `SELECT id, ip, fail_count, strike_level, banned_until, reason, created_at, updated_at
           FROM ip_bans
           WHERE banned_until = -1 OR banned_until > ?
           ORDER BY updated_at DESC`,
          [now]
        );
        return json({ bans: rows });
      }

      if (pathname === "/api/ip-bans" && method === "POST") {
        const body = await request.json();
        const ip = String(body.ip || "").trim();
        if (!isValidIp(ip)) {
          return json({ error: "请输入合法的 IPv4 或 IPv6 地址" }, 400);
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
        const id = newId();
        await xsqldQuery(
          env,
          `INSERT INTO ip_bans (id, ip, fail_count, strike_level, banned_until, reason, created_at, updated_at)
           VALUES (?, ?, 0, 0, ?, ?, ?, ?)
           ON CONFLICT(ip) DO UPDATE SET
             banned_until = excluded.banned_until,
             reason = excluded.reason,
             updated_at = excluded.updated_at`,
          [uuidBlob(id), ip, banned_until, reason, now, now]
        );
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
        await xsqldQuery(env, "DELETE FROM ip_bans WHERE id = ?", [bid]);
        await writeAdminAudit(env, request, {
          action: "ip_unban",
          path: ip,
          status: "ok",
          detail: "manual unban",
        });
        notifyGatewayReload(ctx, env);
        return json({ ok: true });
      }

      // ---------------- Gateway Ports & UpCloud Firewall ----------------
      if (pathname === "/api/gateway-ports" && method === "GET") {
        const includeFirewall = url.searchParams.get("include_firewall") === "1";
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
        return json({
          ports,
          firewall_linked: Boolean(cred),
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

        const oldPorts = await loadGatewayPorts(env);
        const cred = await loadUpcloudFirewallCred(env).catch(() => null);
        const desired = buildDesiredManagedRules(nextPorts);

        // 1. Add new UpCloud firewall rules FIRST (safe add-before-delete)
        if (cred) {
          await addMissingManagedRules(cred, desired);
        }

        // 2. Persist new ports to XSQLD gateway_settings
        const id = newId();
        await xsqldQuery(
          env,
          `INSERT INTO gateway_settings (id, key, value, updated_at) VALUES (?, 'ports', ?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
          [uuidBlob(id), JSON.stringify(nextPorts), now]
        );

        // 3. Trigger graceful gateway restart via old reload port
        let restarted = false;
        try {
          const r = await callGatewayWebhook(env, oldPorts.reload_port, "/internal/restart");
          restarted = Boolean(r.ok && r.data?.restarting);
        } catch {
          restarted = false;
        }

        // 4. Verify NEW gateway process came back up with EXACT matching runtime ports
        let verified = false;
        if (restarted) {
          for (let i = 0; i < 4; i++) {
            await new Promise((r) => setTimeout(r, i === 0 ? 2200 : 1200));
            try {
              const r = await callGatewayWebhook(env, nextPorts.reload_port, "/internal/reload");
              if (r.ok && portsMatch(r.data?.ports, nextPorts)) {
                verified = true;
                break;
              }
            } catch {
              // Retry while systemd restarts gateway
            }
          }
        }

        // 5. ONLY prune obsolete [sftp-gw-managed] firewall rules after verifying new runtime ports are live
        let pruned = false;
        if (cred && verified) {
          await pruneObsoleteManagedRules(cred, desired);
          pruned = true;
        }

        await writeAdminAudit(env, request, {
          action: "ports_update",
          path: `sftp:${nextPorts.sftp_enabled ? nextPorts.sftp_port : "off"},ftp:${nextPorts.ftp_enabled ? nextPorts.ftp_port : "off"}`,
          status: verified ? "ok" : "warn",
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

      // ---------------- Audit Logs (Server-Side Pagination & Search) ----------------
      if (pathname === "/api/audit-logs" && method === "GET") {
        const page = Math.max(1, parseInt(url.searchParams.get("page") || "1", 10) || 1);
        const rawSize = parseInt(url.searchParams.get("page_size") || "50", 10) || 50;
        const page_size = Math.min(100, Math.max(10, rawSize));
        const q = (url.searchParams.get("q") || "").trim();

        let whereSql = "";
        let whereArgs = [];
        if (q) {
          const like = `%${q}%`;
          whereSql = `WHERE protocol LIKE ? OR username LIKE ? OR action LIKE ? OR remote_ip LIKE ? OR path LIKE ? OR status LIKE ? OR detail LIKE ?`;
          whereArgs = [like, like, like, like, like, like, like];
        }

        const offset = (page - 1) * page_size;
        const [cntRes, listRes] = await Promise.all([
          xsqldQuery(env, `SELECT COUNT(*) AS total FROM audit_logs ${whereSql}`, whereArgs),
          xsqldQuery(
            env,
            `SELECT id, protocol, username, action, path, size_bytes, status, detail, remote_ip, created_at
             FROM audit_logs ${whereSql}
             ORDER BY created_at DESC LIMIT ? OFFSET ?`,
            [...whereArgs, page_size, offset]
          ),
        ]);
        const total = Number(cntRes.rows?.[0]?.total || 0);
        const total_pages = Math.max(1, Math.ceil(total / page_size));
        return json({
          logs: listRes.rows,
          total,
          page: Math.min(page, total_pages),
          page_size,
          total_pages,
        });
      }

      return json({ error: "not found" }, 404);
    } catch (err) {
      return json({ error: err?.message || String(err) }, 500);
    }
  },
};
