import test from "node:test";
import assert from "node:assert/strict";
import {
  LOCKED_RELOAD_PORT,
  MANAGED_PREFIX,
  buildDesiredManagedRules,
  isProtectedReloadPortRule,
  pruneObsoleteManagedRules,
  validatePortConfig,
} from "../src/upcloud.js";
import worker, { validateS3Prefix, isReservedXshippingS3Path, normalizeIp } from "../src/index.js";
import { encryptAes256Gcm, generateChecksummedUsername, signSessionCookie } from "../src/crypto.js";
import { renderAppHtml, renderLoginHtml } from "../src/ui.js";
import { getI18nClientSource, I18N_DICT } from "../src/ui-i18n.js";
import { getAppClientScript, getLoginClientScript } from "../src/ui-client.js";
import { getAppStyles } from "../src/ui-styles.js";

test("validatePortConfig locks reload_port to 8443 and rejects changes", () => {
  const ok = validatePortConfig({
    sftp_enabled: true,
    sftp_port: 2222,
    ftp_enabled: true,
    ftp_port: 21,
    pasv_start: 50000,
    pasv_end: 50009,
    reload_port: 8443,
  });
  assert.equal(ok.reload_port, LOCKED_RELOAD_PORT);

  const okOmitted = validatePortConfig({
    sftp_enabled: true,
    sftp_port: 2222,
    ftp_enabled: false,
    pasv_start: 50000,
    pasv_end: 50009,
  });
  assert.equal(okOmitted.reload_port, 8443);

  assert.throws(
    () =>
      validatePortConfig({
        sftp_enabled: true,
        sftp_port: 2222,
        ftp_enabled: true,
        ftp_port: 21,
        pasv_start: 50000,
        pasv_end: 50009,
        reload_port: 9443,
      }),
    /8443/
  );

  // SFTP port cannot collide with locked 8443
  assert.throws(
    () =>
      validatePortConfig({
        sftp_enabled: true,
        sftp_port: 8443,
        ftp_enabled: false,
        pasv_start: 50000,
        pasv_end: 50009,
      }),
    /8443/
  );
});

test("buildDesiredManagedRules always emits :8443 and pruneObsoleteManagedRules never deletes :8443", async () => {
  const desired = buildDesiredManagedRules({
    sftp_enabled: true,
    sftp_port: 2222,
    ftp_enabled: false,
    ftp_port: 21,
    pasv_start: 50000,
    pasv_end: 50009,
    reload_port: 9999, // even if caller passes bogus reload_port, output is locked to 8443
  });
  assert.ok(
    desired.some((r) => r.start === "8443" && r.end === "8443" && r.comment === `${MANAGED_PREFIX}reload-webhook`)
  );
  assert.equal(isProtectedReloadPortRule({ destination_port_start: "8443", destination_port_end: "8443" }), true);
  assert.equal(isProtectedReloadPortRule({ destination_port_start: "8440", destination_port_end: "8445" }), true);
  assert.equal(isProtectedReloadPortRule({ destination_port_start: "2222", destination_port_end: "2222" }), false);

  const deletedPositions = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    if (init.method === "GET") {
      return new Response(
        JSON.stringify({
          firewall_rules: {
            firewall_rule: [
              {
                position: "1",
                destination_port_start: "8443",
                destination_port_end: "8443",
                comment: `${MANAGED_PREFIX}reload-webhook`,
              },
              {
                position: "2",
                destination_port_start: "2223",
                destination_port_end: "2223",
                comment: `${MANAGED_PREFIX}sftp`,
              },
            ],
          },
        }),
        { status: 200 }
      );
    }
    if (init.method === "DELETE") {
      deletedPositions.push(String(url).split("/").pop());
      return new Response(null, { status: 204 });
    }
    throw new Error(`unexpected fetch: ${init.method} ${url}`);
  };
  try {
    // Even if desired is empty, :8443 MUST NOT be pruned!
    await pruneObsoleteManagedRules({ server_uuid: "srv-1", auth_header: "Basic test" }, []);
    assert.deepEqual(deletedPositions, ["2"]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("admin-worker enforces read-only xshipping users, reserved prefixes, and locked UI port", async () => {
  const html = renderAppHtml({ gatewayHost: "gw.example.com", bucketLabel: "b/sftp/" });
  assert.match(html, /id="p_reload"[^>]*readonly disabled/);

  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const sql = body.requests[0].stmt.sql;
    if (sql.includes("FROM app_secrets WHERE key = 'admin_auth'")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    if (sql.includes("FROM ip_bans")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    if (sql.includes("SELECT managed_by FROM users") || sql.includes("SELECT u.managed_by")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: {
                result: {
                  cols: [{ name: "managed_by" }],
                  rows: [[{ type: "text", value: "xshipping" }]],
                },
              },
            },
          ],
        }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected SQL: ${sql}`);
  };

  try {
    const headers = {
      authorization: `Bearer ${env.ADMIN_TOKEN}`,
      "content-type": "application/json",
    };

    // Reject reserved prefix on manual user creation
    const resPrefix = await worker.fetch(
      new Request("https://admin.example.com/api/users", {
        method: "POST",
        headers,
        body: JSON.stringify({ username: "xs_stg_yodel" }),
      }),
      env,
      {}
    );
    assert.equal(resPrefix.status, 400);

    // Reject PUT on xshipping-managed user
    const uid = "01950000-0000-7000-8000-000000000001";
    const resPut = await worker.fetch(
      new Request(`https://admin.example.com/api/users/${uid}`, {
        method: "PUT",
        headers,
        body: JSON.stringify({ enabled: false }),
      }),
      env,
      {}
    );
    assert.equal(resPut.status, 403);

    // Reject DELETE on xshipping-managed user
    const resDel = await worker.fetch(
      new Request(`https://admin.example.com/api/users/${uid}`, {
        method: "DELETE",
        headers,
      }),
      env,
      {}
    );
    assert.equal(resDel.status, 403);

    // Reject POST / PUT / DELETE on path-rules belonging to xshipping-managed user
    const resRulePost = await worker.fetch(
      new Request("https://admin.example.com/api/path-rules", {
        method: "POST",
        headers,
        body: JSON.stringify({ user_id: uid, virtual_path: "/inbox", s3_prefix: "a/b" }),
      }),
      env,
      {}
    );
    assert.equal(resRulePost.status, 403);

    const resRulePut = await worker.fetch(
      new Request(`https://admin.example.com/api/path-rules/${uid}`, {
        method: "PUT",
        headers,
        body: JSON.stringify({ virtual_path: "/inbox", s3_prefix: "a/b" }),
      }),
      env,
      {}
    );
    assert.equal(resRulePut.status, 403);

    const resRuleDel = await worker.fetch(
      new Request(`https://admin.example.com/api/path-rules/${uid}`, {
        method: "DELETE",
        headers,
      }),
      env,
      {}
    );
    assert.equal(resRuleDel.status, 403);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("admin-worker blocks xshipping/ reserved prefix across path-rules, pulls, jobs and guards manual user delete SQL", async () => {
  // Unit checks for validateS3Prefix & isReservedXshippingS3Path
  for (const bad of ["xshipping", "xshipping/", "/xshipping/prod/live/bind/inbox", "XShipping/test"]) {
    assert.equal(isReservedXshippingS3Path(bad), true, `expected reserved: ${bad}`);
    assert.equal(validateS3Prefix(bad).ok, false, `expected validateS3Prefix reject: ${bad}`);
  }
  assert.equal(isReservedXshippingS3Path("partners/a/inbox"), false);
  assert.equal(isReservedXshippingS3Path("xshipping2/inbox"), false);
  assert.equal(validateS3Prefix("partners/a/inbox").ok, true);

  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  const executedSqls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const sql = body.requests[0].stmt.sql;
    executedSqls.push(sql);
    if (sql.includes("FROM app_secrets WHERE key = 'admin_auth'") || sql.includes("FROM ip_bans")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    if (sql.includes("SELECT managed_by FROM users")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: {
                result: {
                  cols: [{ name: "managed_by" }],
                  rows: [[{ type: "text", value: "manual" }]],
                },
              },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (sql.includes("FROM delivery_routes WHERE source_user_id")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: {
                result: {
                  cols: [{ name: "c" }],
                  rows: [[{ type: "integer", value: "0" }]],
                },
              },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (sql.startsWith("DELETE FROM path_rules") || sql.startsWith("DELETE FROM users")) {
      return new Response(
        JSON.stringify({
          results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 1 } } }],
        }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected SQL: ${sql}`);
  };

  try {
    const headers = {
      authorization: `Bearer ${env.ADMIN_TOKEN}`,
      "content-type": "application/json",
    };
    const uid = "01950000-0000-7000-8000-000000000099";

    // 1. POST /api/path-rules rejects xshipping/ prefix for manual users
    const resPathRule = await worker.fetch(
      new Request("https://admin.example.com/api/path-rules", {
        method: "POST",
        headers,
        body: JSON.stringify({ user_id: uid, virtual_path: "/inbox", s3_prefix: "xshipping/prod/live/" }),
      }),
      env,
      {}
    );
    assert.equal(resPathRule.status, 400);

    // 2. POST /api/pulls and PUT /api/pulls/:id reject xshipping/ prefix
    const resPullPost = await worker.fetch(
      new Request("https://admin.example.com/api/pulls", {
        method: "POST",
        headers,
        body: JSON.stringify({ name: "p1", target_id: uid, s3_prefix: "xshipping/staging/test/" }),
      }),
      env,
      {}
    );
    assert.equal(resPullPost.status, 400);

    const resPullPut = await worker.fetch(
      new Request(`https://admin.example.com/api/pulls/${uid}`, {
        method: "PUT",
        headers,
        body: JSON.stringify({ name: "p1", target_id: uid, s3_prefix: "/XShipping/prod" }),
      }),
      env,
      {}
    );
    assert.equal(resPullPut.status, 400);

    // 3. POST /api/jobs rejects source_s3_key under xshipping/
    const resJobPost = await worker.fetch(
      new Request("https://admin.example.com/api/jobs", {
        method: "POST",
        headers,
        body: JSON.stringify({ target_id: uid, source_s3_key: "xshipping/prod/live/bind/inbox/ack.xml" }),
      }),
      env,
      {}
    );
    assert.equal(resJobPost.status, 400);

    // 4. DELETE /api/users/:id guards DELETE FROM path_rules with managed_by = 'manual'
    const resUserDel = await worker.fetch(
      new Request(`https://admin.example.com/api/users/${uid}`, {
        method: "DELETE",
        headers,
      }),
      env,
      { waitUntil() {} }
    );
    assert.equal(resUserDel.status, 200);
    const delRuleSql = executedSqls.find((s) => s.startsWith("DELETE FROM path_rules"));
    assert.ok(
      delRuleSql && delRuleSql.includes("EXISTS (SELECT 1 FROM users WHERE id = ? AND managed_by = 'manual')"),
      `DELETE FROM path_rules must guard managed_by='manual', got: ${delRuleSql}`
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("PUT /api/gateway-ports returns 202 pending without false rollback during 55s graceful drain", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    GATEWAY_HOST: "sftp.example.test",
  };
  const persistedPortPayloads = [];
  const origFetch = globalThis.fetch;
  const origSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = (fn, _ms, ...args) => origSetTimeout(fn, 0, ...args);
  globalThis.fetch = async (url, init) => {
    const urlStr = String(url);
    if (urlStr.startsWith("https://mock.xsqld.local")) {
      const body = JSON.parse(init.body);
      const sql = body.requests[0].stmt.sql;
      if (
        sql.includes("FROM app_secrets WHERE key = 'admin_auth'") ||
        sql.includes("FROM app_secrets WHERE key = 'upcloud_firewall'") ||
        sql.includes("FROM ip_bans")
      ) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
          { status: 200 }
        );
      }
      if (sql.includes("FROM gateway_settings WHERE key = 'ports'")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "ok",
                response: {
                  result: {
                    cols: [{ name: "value" }, { name: "updated_at" }],
                    rows: [
                      [
                        {
                          type: "text",
                          value: JSON.stringify({
                            sftp_enabled: true,
                            sftp_port: 2222,
                            ftp_enabled: true,
                            ftp_port: 21,
                            pasv_start: 50000,
                            pasv_end: 50009,
                            reload_port: 8443,
                          }),
                        },
                        { type: "integer", value: "1700000000000" },
                      ],
                    ],
                  },
                },
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("UPDATE gateway_settings SET value = ?")) {
        const valArg = body.requests[0].stmt.args[0]?.value;
        persistedPortPayloads.push(JSON.parse(valArg));
        return new Response(
          JSON.stringify({
            results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 1 } } }],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("INSERT INTO audit_logs")) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
          { status: 200 }
        );
      }
      throw new Error(`unexpected SQL: ${sql}`);
    }
    if (urlStr.endsWith("/internal/restart")) {
      return new Response(
        JSON.stringify({ ok: true, restarting: true, draining: true, active_conns: 2, drain_timeout_secs: 55 }),
        { status: 200 }
      );
    }
    if (urlStr.endsWith("/internal/reload")) {
      return new Response(JSON.stringify({ error: "service_not_ready" }), { status: 503 });
    }
    throw new Error(`unexpected fetch: ${urlStr}`);
  };

  try {
    const res = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports", {
        method: "PUT",
        headers: {
          authorization: `Bearer ${env.ADMIN_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          sftp_enabled: true,
          sftp_port: 2223,
          ftp_enabled: true,
          ftp_port: 21,
          pasv_start: 50000,
          pasv_end: 50009,
          reload_port: 8443,
        }),
      }),
      env,
      {}
    );
    assert.equal(res.status, 202);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.equal(data.pending, true);
    assert.equal(data.restarted, true);
    assert.equal(data.verified, false);
    assert.equal(data.drain_timeout_secs, 55);
    // Must only write nextPorts (2223) once — NEVER roll back to oldPorts (2222)
    assert.equal(persistedPortPayloads.length, 1);
    assert.equal(persistedPortPayloads[0].sftp_port, 2223);
  } finally {
    globalThis.fetch = origFetch;
    globalThis.setTimeout = origSetTimeout;
  }
});

test("PUT /api/gateway-ports still rolls back DB when old process returns 503 gateway_draining and new process fails to start", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    GATEWAY_HOST: "sftp.example.test",
  };
  const persistedPortPayloads = [];
  let reloadAttempt = 0;
  const origFetch = globalThis.fetch;
  const origSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = (fn, _ms, ...args) => origSetTimeout(fn, 0, ...args);
  globalThis.fetch = async (url, init) => {
    const urlStr = String(url);
    if (urlStr.startsWith("https://mock.xsqld.local")) {
      const body = JSON.parse(init.body);
      const sql = body.requests[0].stmt.sql;
      if (
        sql.includes("FROM app_secrets WHERE key = 'admin_auth'") ||
        sql.includes("FROM app_secrets WHERE key = 'upcloud_firewall'") ||
        sql.includes("FROM ip_bans")
      ) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
          { status: 200 }
        );
      }
      if (sql.includes("FROM gateway_settings WHERE key = 'ports'")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "ok",
                response: {
                  result: {
                    cols: [{ name: "value" }, { name: "updated_at" }],
                    rows: [
                      [
                        {
                          type: "text",
                          value: JSON.stringify({
                            sftp_enabled: true,
                            sftp_port: 2222,
                            ftp_enabled: true,
                            ftp_port: 21,
                            pasv_start: 50000,
                            pasv_end: 50009,
                            reload_port: 8443,
                          }),
                        },
                        { type: "integer", value: "1700000000000" },
                      ],
                    ],
                  },
                },
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("UPDATE gateway_settings SET value = ?")) {
        const valArg = body.requests[0].stmt.args[0]?.value;
        persistedPortPayloads.push(JSON.parse(valArg));
        return new Response(
          JSON.stringify({
            results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 1 } } }],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("INSERT INTO audit_logs")) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
          { status: 200 }
        );
      }
      throw new Error(`unexpected SQL: ${sql}`);
    }
    if (urlStr.endsWith("/internal/restart")) {
      return new Response(
        JSON.stringify({ ok: true, restarting: true, draining: false, active_conns: 0, drain_timeout_secs: 55 }),
        { status: 200 }
      );
    }
    if (urlStr.endsWith("/internal/reload")) {
      reloadAttempt++;
      if (reloadAttempt === 1) {
        // Old process in 3s soft-drain window returns gateway_draining — MUST NOT suppress rollback!
        return new Response(JSON.stringify({ error: "gateway_draining" }), { status: 503 });
      }
      throw new Error("ECONNREFUSED: new gateway failed to bind port");
    }
    throw new Error(`unexpected fetch: ${urlStr}`);
  };

  try {
    const res = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports", {
        method: "PUT",
        headers: {
          authorization: `Bearer ${env.ADMIN_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          sftp_enabled: true,
          sftp_port: 2223,
          ftp_enabled: true,
          ftp_port: 21,
          pasv_start: 50000,
          pasv_end: 50009,
          reload_port: 8443,
        }),
      }),
      env,
      {}
    );
    assert.equal(res.status, 502);
    // Must write nextPorts (2223) then roll back to oldPorts (2222)
    assert.equal(persistedPortPayloads.length, 2);
    assert.equal(persistedPortPayloads[0].sftp_port, 2223);
    assert.equal(persistedPortPayloads[1].sftp_port, 2222);
  } finally {
    globalThis.fetch = origFetch;
    globalThis.setTimeout = origSetTimeout;
  }
});

test("GET / emits strict per-request nonce CSP and zero inline event handlers for login and app pages", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    GATEWAY_HOST: "sftp.example.test",
    S3_BUCKET_LABEL: "bucket/sftp/",
  };
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const sql = body.requests[0].stmt.sql;
    if (sql.includes("FROM admin_passkeys")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: { result: { cols: [{ name: "cnt" }], rows: [[{ type: "integer", value: "1" }]] } },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (
      sql.includes("FROM app_secrets WHERE key = 'admin_auth'") ||
      sql.includes("FROM gateway_settings WHERE key = 'ports'")
    ) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected SQL: ${sql}`);
  };

  function assertStrictCspAndMarkup(res, html, label) {
    assert.equal(res.status, 200, `${label}: expected 200`);
    const csp = res.headers.get("content-security-policy") || "";
    const match = csp.match(
      /^default-src 'none'; script-src 'nonce-([A-Za-z0-9+/=]+)'; style-src 'nonce-([A-Za-z0-9+/=]+)'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'$/
    );
    assert.ok(match, `${label}: CSP header did not match strict policy, got: ${csp}`);
    assert.equal(match[1], match[2], `${label}: script-src and style-src nonces must match`);
    const nonce = match[1];
    assert.equal(Buffer.from(nonce, "base64").length, 16, `${label}: nonce must be 128-bit`);

    const styleTags = [...html.matchAll(/<style\b[^>]*>/gi)].map((m) => m[0]);
    const scriptTags = [...html.matchAll(/<script\b[^>]*>/gi)].map((m) => m[0]);
    assert.ok(styleTags.length > 0, `${label}: expected at least one <style> tag`);
    assert.ok(scriptTags.length > 0, `${label}: expected at least one <script> tag`);
    for (const tag of [...styleTags, ...scriptTags]) {
      assert.ok(
        tag.includes(`nonce="${nonce}"`),
        `${label}: tag missing matching CSP nonce="${nonce}": ${tag}`
      );
    }

    const markupOnly = html
      .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
      .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, "");
    assert.doesNotMatch(markupOnly, /\son[a-z]+\s*=/i, `${label}: inline event handler found in HTML markup`);
    assert.doesNotMatch(html, /<[a-z][^>]*\son[a-z]+\s*=/i, `${label}: inline event handler found in HTML tag`);
    return nonce;
  }

  try {
    // 1. Unauthenticated GET / (login page) twice -> unique per-request nonces
    const loginRes1 = await worker.fetch(new Request("https://admin.example.com/"), env, {});
    const loginHtml1 = await loginRes1.text();
    const loginNonce1 = assertStrictCspAndMarkup(loginRes1, loginHtml1, "login#1");

    const loginRes2 = await worker.fetch(new Request("https://admin.example.com/"), env, {});
    const loginHtml2 = await loginRes2.text();
    const loginNonce2 = assertStrictCspAndMarkup(loginRes2, loginHtml2, "login#2");
    assert.notEqual(loginNonce1, loginNonce2, "CSP nonce must be freshly generated per request");

    // 2. Authenticated GET / (app shell)
    const cookieVal = await signSessionCookie(env.ADMIN_TOKEN, 3600, 1);
    const appRes = await worker.fetch(
      new Request("https://admin.example.com/", {
        headers: { cookie: `__Host-sftp_admin=${encodeURIComponent(cookieVal)}` },
      }),
      env,
      {}
    );
    const appHtml = await appRes.text();
    const appNonce = assertStrictCspAndMarkup(appRes, appHtml, "app");
    assert.notEqual(appNonce, loginNonce1);
    assert.notEqual(appNonce, loginNonce2);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("GET /api/ip-bans returns viewer_ip extracted from request headers", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const sql = body.requests[0].stmt.sql;
    if (sql.includes("FROM app_secrets WHERE key = 'admin_auth'")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    if (sql.includes("SELECT COUNT(*) AS total FROM ip_bans")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: { result: { cols: [{ name: "total" }], rows: [[{ type: "integer", value: "0" }]] } },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (sql.includes("FROM ip_bans")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected SQL: ${sql}`);
  };

  try {
    const resCf = await worker.fetch(
      new Request("https://admin.example.com/api/ip-bans?limit=50", {
        headers: {
          authorization: `Bearer ${env.ADMIN_TOKEN}`,
          "cf-connecting-ip": "203.0.113.42",
        },
      }),
      env,
      {}
    );
    assert.equal(resCf.status, 200);
    const dataCf = await resCf.json();
    assert.deepEqual(dataCf.bans, []);
    assert.equal(dataCf.total, 0);
    assert.equal(dataCf.truncated, false);
    assert.equal(dataCf.limit, 50);
    assert.equal(dataCf.viewer_ip, "203.0.113.42");

    const resXff = await worker.fetch(
      new Request("https://admin.example.com/api/ip-bans", {
        headers: {
          authorization: `Bearer ${env.ADMIN_TOKEN}`,
          "x-forwarded-for": "198.51.100.7, 10.0.0.1",
        },
      }),
      env,
      {}
    );
    assert.equal(resXff.status, 200);
    const dataXff = await resXff.json();
    assert.equal(dataXff.limit, 200);
    assert.equal(dataXff.viewer_ip, "198.51.100.7");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("GET /api/audit-logs supports parameterized status and protocol filters alongside q search", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  const auditQueries = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const stmt = body.requests[0].stmt;
    const sql = stmt.sql;
    if (sql.includes("FROM app_secrets WHERE key = 'admin_auth'") || sql.includes("FROM ip_bans")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    if (sql.includes("FROM audit_logs")) {
      auditQueries.push({
        sql,
        args: (stmt.args || []).map((a) => a.value),
      });
      if (sql.includes("SELECT COUNT(*)")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "ok",
                response: { result: { cols: [{ name: "total" }], rows: [[{ type: "integer", value: "0" }]] } },
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected SQL: ${sql}`);
  };

  try {
    const headers = { authorization: `Bearer ${env.ADMIN_TOKEN}` };

    // 1. status=fail & protocol=partner -> status != ? ('ok') AND protocol != ? ('admin')
    const res1 = await worker.fetch(
      new Request("https://admin.example.com/api/audit-logs?status=fail&protocol=partner", { headers }),
      env,
      {}
    );
    assert.equal(res1.status, 200);
    assert.equal(auditQueries.length, 2);
    assert.match(auditQueries[0].sql, /WHERE status != \? AND protocol != \?/);
    assert.deepEqual(auditQueries[0].args, ["ok", "admin"]);
    assert.match(auditQueries[1].sql, /WHERE status != \? AND protocol != \?/);
    assert.deepEqual(auditQueries[1].args, ["ok", "admin", "50", "0"]);

    // 2. status=ok & protocol=admin & q=login -> parenthesized OR group + parameterized filters
    auditQueries.length = 0;
    const res2 = await worker.fetch(
      new Request("https://admin.example.com/api/audit-logs?status=ok&protocol=admin&q=login&page_size=20", {
        headers,
      }),
      env,
      {}
    );
    assert.equal(res2.status, 200);
    assert.equal(auditQueries.length, 2);
    assert.match(auditQueries[0].sql, /WHERE \(protocol LIKE \? .* detail LIKE \?\) AND status = \? AND protocol = \?/);
    assert.deepEqual(auditQueries[0].args, [
      "%login%",
      "%login%",
      "%login%",
      "%login%",
      "%login%",
      "%login%",
      "%login%",
      "ok",
      "admin",
    ]);
    assert.deepEqual(auditQueries[1].args.slice(-4), ["ok", "admin", "20", "0"]);

    // 3. status=error alias behaves identically to status=fail
    auditQueries.length = 0;
    const res3 = await worker.fetch(
      new Request("https://admin.example.com/api/audit-logs?status=error", { headers }),
      env,
      {}
    );
    assert.equal(res3.status, 200);
    assert.match(auditQueries[0].sql, /WHERE status != \?/);
    assert.deepEqual(auditQueries[0].args, ["ok"]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("GET /api/gateway-ports?probe_live=1 verifies live gateway ports across drain, mismatch, unreachable, and ready", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    GATEWAY_HOST: "sftp.example.test",
  };
  const dbPorts = {
    sftp_enabled: true,
    sftp_port: 2223,
    ftp_enabled: true,
    ftp_port: 21,
    pasv_start: 50000,
    pasv_end: 50009,
    reload_port: 8443,
  };
  let liveMode = "not_ready";
  let reloadCalls = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const urlStr = String(url);
    if (urlStr.startsWith("https://mock.xsqld.local")) {
      const body = JSON.parse(init.body);
      const sql = body.requests[0].stmt.sql;
      if (
        sql.includes("FROM app_secrets WHERE key = 'admin_auth'") ||
        sql.includes("FROM app_secrets WHERE key = 'upcloud_firewall'") ||
        sql.includes("FROM ip_bans")
      ) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
          { status: 200 }
        );
      }
      if (sql.includes("FROM gateway_settings WHERE key = 'ports'")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "ok",
                response: {
                  result: {
                    cols: [{ name: "value" }],
                    rows: [[{ type: "text", value: JSON.stringify(dbPorts) }]],
                  },
                },
              },
            ],
          }),
          { status: 200 }
        );
      }
      throw new Error(`unexpected SQL: ${sql}`);
    }
    if (urlStr.endsWith("/internal/reload")) {
      reloadCalls++;
      if (liveMode === "not_ready") {
        return new Response(JSON.stringify({ error: "service_not_ready" }), { status: 503 });
      }
      if (liveMode === "unreachable") {
        throw new Error("ECONNREFUSED");
      }
      if (liveMode === "mismatch") {
        return new Response(
          JSON.stringify({ ok: true, ports: { ...dbPorts, sftp_port: 2222 } }),
          { status: 200 }
        );
      }
      if (liveMode === "ready") {
        return new Response(JSON.stringify({ ok: true, ports: dbPorts }), { status: 200 });
      }
    }
    throw new Error(`unexpected fetch: ${urlStr}`);
  };

  try {
    const headers = { authorization: `Bearer ${env.ADMIN_TOKEN}` };

    // 0. Default GET without probe_live must NOT probe gateway webhook
    const resDefault = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports", { headers }),
      env,
      {}
    );
    assert.equal(resDefault.status, 200);
    const dataDefault = await resDefault.json();
    assert.equal(reloadCalls, 0);
    assert.equal("live_verified" in dataDefault, false);

    // 1. probe_live=1 during 503 service_not_ready
    liveMode = "not_ready";
    const resNotReady = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports?probe_live=1", { headers }),
      env,
      {}
    );
    assert.equal(resNotReady.status, 200);
    const dataNotReady = await resNotReady.json();
    assert.equal(dataNotReady.live_verified, false);
    assert.equal(dataNotReady.live_ports, null);
    assert.equal(dataNotReady.live_status, "service_not_ready");

    // 2. probe_live=1 when gateway is unreachable
    liveMode = "unreachable";
    const resUnreach = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports?probe_live=1", { headers }),
      env,
      {}
    );
    assert.equal(resUnreach.status, 200);
    const dataUnreach = await resUnreach.json();
    assert.equal(dataUnreach.live_verified, false);
    assert.equal(dataUnreach.live_ports, null);
    assert.equal(dataUnreach.live_status, "unreachable");

    // 3. probe_live=1 when live ports mismatch DB ports
    liveMode = "mismatch";
    const resMismatch = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports?probe_live=1", { headers }),
      env,
      {}
    );
    assert.equal(resMismatch.status, 200);
    const dataMismatch = await resMismatch.json();
    assert.equal(dataMismatch.live_verified, false);
    assert.equal(dataMismatch.live_ports.sftp_port, 2222);
    assert.equal(dataMismatch.live_status, "mismatch");

    // 4. probe_live=1 after new gateway matches DB ports
    liveMode = "ready";
    const resReady = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports?probe_live=1", { headers }),
      env,
      {}
    );
    assert.equal(resReady.status, 200);
    const dataReady = await resReady.json();
    assert.equal(dataReady.live_verified, true);
    assert.deepEqual(dataReady.live_ports, dbPorts);
    assert.equal(dataReady.live_status, "ready");
    assert.equal(reloadCalls, 4);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("DELETE /api/users/:id returns 409 when referenced by delivery_routes", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  let deleteCalled = false;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const sql = JSON.parse(init.body).requests[0].stmt.sql;
    if (sql.includes("FROM app_secrets WHERE key = 'admin_auth'") || sql.includes("FROM ip_bans")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    if (sql.includes("SELECT managed_by FROM users")) {
      return new Response(
        JSON.stringify({
          results: [{ type: "ok", response: { result: { cols: [{ name: "managed_by" }], rows: [[{ type: "text", value: "manual" }]] } } }],
        }),
        { status: 200 }
      );
    }
    if (sql.includes("FROM delivery_routes WHERE source_user_id")) {
      return new Response(
        JSON.stringify({
          results: [{ type: "ok", response: { result: { cols: [{ name: "c" }], rows: [[{ type: "integer", value: "2" }]] } } }],
        }),
        { status: 200 }
      );
    }
    if (sql.startsWith("DELETE FROM")) {
      deleteCalled = true;
    }
    throw new Error(`unexpected SQL: ${sql}`);
  };
  try {
    const uid = "01950000-0000-7000-8000-000000000055";
    const res = await worker.fetch(
      new Request(`https://admin.example.com/api/users/${uid}`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(res.status, 409);
    assert.equal(deleteCalled, false);
    const data = await res.json();
    assert.match(data.error, /仍被自动转发规则引用/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("IP ban enforces self-ban protection (IPv6 canonicalization) and blocks valid admin Cookie with 429 + cleared cookie", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
  };
  const validCookie = await signSessionCookie(env.ADMIN_TOKEN, 43200, 1);

  let ipBanned = false;
  let storedBanIp = null;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const stmt = JSON.parse(init.body).requests[0].stmt;
    const sql = stmt.sql;
    if (sql.includes("FROM app_secrets WHERE key = 'admin_auth'")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    if (sql.includes("FROM ip_bans") && sql.includes("banned_until")) {
      if (ipBanned) {
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "ok",
                response: {
                  result: {
                    cols: [{ name: "id" }, { name: "ip" }, { name: "fail_count" }, { name: "strike_level" }, { name: "banned_until" }, { name: "reason" }],
                    rows: [[
                      { type: "text", value: "ban-1" },
                      { type: "text", value: "2001:db8::1" },
                      { type: "integer", value: "0" },
                      { type: "integer", value: "0" },
                      { type: "integer", value: "-1" },
                      { type: "text", value: "manual" },
                    ]],
                  },
                },
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    if (sql.includes("INSERT INTO ip_bans")) {
      storedBanIp = stmt.args[1].value;
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 1 } } }] }),
        { status: 200 }
      );
    }
    if (sql.includes("INSERT INTO audit_logs")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 1 } } }] }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected SQL: ${sql}`);
  };

  try {
    // 1. Self-ban via non-canonical IPv6 form is rejected with 400
    const selfRes = await worker.fetch(
      new Request("https://admin.example.com/api/ip-bans", {
        method: "POST",
        headers: {
          authorization: `Bearer ${env.ADMIN_TOKEN}`,
          "content-type": "application/json",
          "cf-connecting-ip": "2001:db8::1",
        },
        body: JSON.stringify({ ip: "2001:0DB8:0000:0000:0000:0000:0000:0001", duration_secs: 3600 }),
      }),
      env,
      { waitUntil() {} }
    );
    assert.equal(selfRes.status, 400);

    // 2. Banning a different IPv6 normalizes the stored address
    const otherRes = await worker.fetch(
      new Request("https://admin.example.com/api/ip-bans", {
        method: "POST",
        headers: {
          authorization: `Bearer ${env.ADMIN_TOKEN}`,
          "content-type": "application/json",
          "cf-connecting-ip": "2001:db8::1",
        },
        body: JSON.stringify({ ip: "2001:0DB8:0:0:0:0:0:0002", duration_secs: -1 }),
      }),
      env,
      { waitUntil() {} }
    );
    assert.equal(otherRes.status, 201);
    assert.equal(storedBanIp, "2001:db8::2");

    // 3. Valid signed Cookie from banned IP is immediately rejected with 429 + Max-Age=0 on /api/users and GET /
    ipBanned = true;
    const apiBanned = await worker.fetch(
      new Request("https://admin.example.com/api/users", {
        headers: {
          cookie: `__Host-sftp_admin=${encodeURIComponent(validCookie)}`,
          "cf-connecting-ip": "2001:0db8::1",
        },
      }),
      env,
      {}
    );
    assert.equal(apiBanned.status, 429);
    assert.match(apiBanned.headers.get("set-cookie") || "", /Max-Age=0/);

    const pageBanned = await worker.fetch(
      new Request("https://admin.example.com/", {
        headers: {
          cookie: `__Host-sftp_admin=${encodeURIComponent(validCookie)}`,
          "cf-connecting-ip": "2001:0db8::1",
        },
      }),
      env,
      {}
    );
    assert.equal(pageBanned.status, 429);
    assert.match(pageBanned.headers.get("set-cookie") || "", /Max-Age=0/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("POST /api/routes preserves empty source_path_prefix as '/' and POST /api/targets blocks unsafe host chars", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  const savedPrefixes = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const stmt = JSON.parse(init.body).requests[0].stmt;
    const sql = stmt.sql;
    if (sql.includes("FROM app_secrets WHERE key = 'admin_auth'") || sql.includes("FROM ip_bans")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    }
    if (sql.startsWith("INSERT INTO delivery_routes")) {
      savedPrefixes.push(stmt.args[3].value);
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 1 } } }] }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected SQL: ${sql}`);
  };
  try {
    const headers = { authorization: `Bearer ${env.ADMIN_TOKEN}`, "content-type": "application/json" };
    const tid = "01950000-0000-7000-8000-000000000088";

    // Empty source_path_prefix saves "/" instead of forcing "/inbox"
    const resEmpty = await worker.fetch(
      new Request("https://admin.example.com/api/routes", {
        method: "POST",
        headers,
        body: JSON.stringify({ name: "all-dirs", target_id: tid, source_path_prefix: "" }),
      }),
      env,
      { waitUntil() {} }
    );
    assert.equal(resEmpty.status, 201);

    // Omitted source_path_prefix still defaults to "/inbox"
    const resOmit = await worker.fetch(
      new Request("https://admin.example.com/api/routes", {
        method: "POST",
        headers,
        body: JSON.stringify({ name: "default-dir", target_id: tid }),
      }),
      env,
      { waitUntil() {} }
    );
    assert.equal(resOmit.status, 201);
    assert.deepEqual(savedPrefixes, ["/", "/inbox"]);

    // Unsafe target host (shell metacharacters or leading dash) is rejected with 400
    for (const badHost of ["evil.com; id", "a$(whoami).com", "-oProxyCommand=id"]) {
      const resBad = await worker.fetch(
        new Request("https://admin.example.com/api/targets", {
          method: "POST",
          headers,
          body: JSON.stringify({
            name: "bad",
            protocol: "sftp",
            host: badHost,
            username: "u",
            ssh_host_key_fingerprint: "SHA256:abcdef",
          }),
        }),
        env,
        { waitUntil() {} }
      );
      assert.equal(resBad.status, 400, `expected 400 for host: ${badHost}`);
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("POST /api/gateway-ports/verify prunes obsolete UpCloud firewall rules only after live_verified === true", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    GATEWAY_HOST: "sftp.example.test",
  };
  const dbPorts = {
    sftp_enabled: true,
    sftp_port: 2223,
    ftp_enabled: false,
    ftp_port: 21,
    pasv_start: 50000,
    pasv_end: 50009,
    reload_port: 8443,
  };
  const encUpcloud = await encryptAes256Gcm(
    JSON.stringify({ server_uuid: "srv-1", auth_header: "Bearer tok-1" }),
    env.APP_MASTER_KEY,
    "app_secrets:upcloud_firewall"
  );

  let liveReady = false;
  let deletedPositions = [];
  let currentRules = [
    { position: 1, direction: "in", family: "IPv4", protocol: "tcp", destination_port_start: "2222", destination_port_end: "2222", comment: `${MANAGED_PREFIX}sftp` },
    { position: 2, direction: "in", family: "IPv4", protocol: "tcp", destination_port_start: "2223", destination_port_end: "2223", comment: `${MANAGED_PREFIX}sftp` },
    { position: 3, direction: "in", family: "IPv4", protocol: "tcp", destination_port_start: "8443", destination_port_end: "8443", comment: `${MANAGED_PREFIX}reload-webhook` },
  ];

  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const urlStr = String(url);
    if (urlStr.startsWith("https://mock.xsqld.local")) {
      const sql = JSON.parse(init.body).requests[0].stmt.sql;
      if (sql.includes("FROM app_secrets WHERE key = 'admin_auth'") || sql.includes("FROM ip_bans")) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
          { status: 200 }
        );
      }
      if (sql.includes("FROM app_secrets WHERE key = 'upcloud_firewall'")) {
        return new Response(
          JSON.stringify({
            results: [{ type: "ok", response: { result: { cols: [{ name: "ciphertext" }], rows: [[{ type: "text", value: encUpcloud }]] } } }],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("FROM gateway_settings WHERE key = 'ports'")) {
        return new Response(
          JSON.stringify({
            results: [{ type: "ok", response: { result: { cols: [{ name: "value" }], rows: [[{ type: "text", value: JSON.stringify(dbPorts) }]] } } }],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("INSERT INTO audit_logs")) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 1 } } }] }),
          { status: 200 }
        );
      }
      throw new Error(`unexpected SQL: ${sql}`);
    }
    if (urlStr.endsWith("/internal/reload")) {
      if (!liveReady) {
        return new Response(JSON.stringify({ error: "service_not_ready" }), { status: 503 });
      }
      return new Response(JSON.stringify({ ok: true, ports: dbPorts }), { status: 200 });
    }
    if (urlStr === "https://api.upcloud.com/1.3/server/srv-1/firewall_rule" && (!init?.method || init.method === "GET")) {
      return new Response(JSON.stringify({ firewall_rules: { firewall_rule: currentRules } }), { status: 200 });
    }
    const delMatch = urlStr.match(/^https:\/\/api\.upcloud\.com\/1\.3\/server\/srv-1\/firewall_rule\/(\d+)$/);
    if (delMatch && init?.method === "DELETE") {
      const pos = Number(delMatch[1]);
      deletedPositions.push(pos);
      currentRules = currentRules.filter((r) => Number(r.position) !== pos);
      return new Response(null, { status: 204 });
    }
    throw new Error(`unexpected fetch: ${init?.method || "GET"} ${urlStr}`);
  };

  try {
    const headers = { authorization: `Bearer ${env.ADMIN_TOKEN}` };

    // 1. While gateway is 503 service_not_ready, verify must NOT prune old firewall rule #1
    const resPending = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports/verify", { method: "POST", headers }),
      env,
      {}
    );
    assert.equal(resPending.status, 200);
    const dataPending = await resPending.json();
    assert.equal(dataPending.live_verified, false);
    assert.equal(dataPending.firewall_pruned, false);
    assert.deepEqual(deletedPositions, []);

    // 2. Once gateway is live on 2223, verify prunes obsolete rule #1 (port 2222) and keeps 2223 + 8443
    liveReady = true;
    const resReady = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports/verify", { method: "POST", headers }),
      env,
      {}
    );
    assert.equal(resReady.status, 200);
    const dataReady = await resReady.json();
    assert.equal(dataReady.live_verified, true);
    assert.equal(dataReady.firewall_pruned, true);
    assert.deepEqual(deletedPositions, [1]);
    assert.equal(dataReady.managed_rules.length, 2);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Client scripts parse cleanly, shellQuote escapes quotes safely, and zh/en i18n keys match 100%", () => {
  const i18nSrc = getI18nClientSource();
  const loginSrc = getLoginClientScript();
  const appSrc = getAppClientScript({ gatewayHost: "sftp.example.com", ports: { sftp_enabled: true, sftp_port: 2222 } });

  // Verify zero syntax errors in emitted JS bundles
  assert.doesNotThrow(() => new Function(i18nSrc));
  assert.doesNotThrow(() => new Function(loginSrc));
  assert.doesNotThrow(() => new Function(appSrc));

  // Verify shellQuote and zh/en dictionary parity by evaluating i18n helper in isolation
  const mockStore = new Map();
  const mockLocalStorage = {
    getItem: (k) => (mockStore.has(k) ? mockStore.get(k) : null),
    setItem: (k, v) => mockStore.set(k, String(v)),
  };
  const mockDocument = { documentElement: { lang: "" }, querySelectorAll: () => [] };
  const probe = new Function(
    "window",
    "document",
    "localStorage",
    i18nSrc +
      "\nreturn { zhKeys: Object.keys(I18N_DICT.zh).sort(), enKeys: Object.keys(I18N_DICT.en).sort(), q: shellQuote, fp: buildFingerprintRequest };"
  )({}, mockDocument, mockLocalStorage);
  assert.deepEqual(probe.zhKeys, probe.enKeys);
  assert.equal(probe.q("evil'host;id"), "'evil'\\''host;id'");
  const fpCmd = probe.fp("en", "bad host;id", "99999");
  assert.match(fpCmd, /ssh-keyscan -p 22 'bad host;id'/);

  // Verify login HTML uses nonce and has zero inline on* handlers
  const loginHtml = renderLoginHtml({ hasPasskeys: true, nonce: "nonce-test-123" });
  assert.ok(loginHtml.includes('nonce="nonce-test-123"'));
  assert.equal(/\son[a-z]+\s*=/i.test(loginHtml), false);

  // Verify bundled esbuild `__name` shim is present in both scripts AND login runtime executes cleanly
  assert.ok(loginSrc.includes("var __name="));
  assert.ok(appSrc.includes("var __name="));
  const listeners = new Map();
  const makeEl = (id) => ({
    id,
    value: "",
    textContent: "",
    disabled: false,
    dataset: {},
    classList: { add() {}, remove() {}, toggle() {} },
    setAttribute() {},
    addEventListener(type, fn) {
      listeners.set(`${id}:${type}`, fn);
    },
    focus() {},
  });
  const elMap = new Map(
    ["loginErr", "loginSubtitle", "loginLangBtn", "passkeyBtn", "loginBtn", "loginForm", "loginUser", "loginToken"].map(
      (id) => [id, makeEl(id)]
    )
  );
  const execDoc = {
    title: "",
    body: { dataset: { hasPasskeys: "1" } },
    documentElement: { lang: "" },
    getElementById: (id) => elMap.get(id) || null,
    querySelectorAll: () => [],
  };
  // Simulate esbuild injecting `__name(handleLoginSubmit, "handleLoginSubmit")`
  const simulatedBundledLogin = loginSrc.replace(
    "syncLoginI18n();",
    '__name(handleLoginSubmit, "handleLoginSubmit"); syncLoginI18n();'
  );
  assert.doesNotThrow(() => {
    new Function("window", "document", "localStorage", "navigator", "location", i18nSrc + "\n" + simulatedBundledLogin)(
      {},
      execDoc,
      mockLocalStorage,
      { language: "zh-CN" },
      { reload() {} }
    );
  });
  assert.equal(typeof listeners.get("loginForm:submit"), "function");
  assert.equal(typeof listeners.get("passkeyBtn:click"), "function");
});

test("App UI enforces strict system-vs-business separation, grouped sidebar, compact endpoint bar, and zero non-token hex colors", () => {
  const html = renderAppHtml({ gatewayHost: "sftp.example.com", nonce: "nonce-app-1" });
  const topbarMatch = html.match(/<header class="topbar">([\s\S]*?)<\/header>/);
  assert.ok(topbarMatch, "topbar must exist");
  const topbarHtml = topbarMatch[1];

  // Topbar holds ONLY system controls — never business primary CTA or table refresh
  assert.ok(topbarHtml.includes('id="connStatusPill"'));
  assert.ok(topbarHtml.includes('id="langToggleBtn"'));
  assert.ok(topbarHtml.includes('id="logoutBtn"'));
  assert.equal(topbarHtml.includes('id="primaryActionBtn"'), false);
  assert.equal(topbarHtml.includes('id="refreshBtn"'), false);

  // Business cards hold their own refresh & primary CTA buttons
  for (const act of [
    "open-new-partner",
    "open-new-rule",
    "open-new-target",
    "open-new-route",
    "open-new-pull",
    "open-new-job",
    "open-new-ban",
  ]) {
    assert.ok(html.includes(`data-action="${act}"`), `missing card-head action ${act}`);
  }
  assert.equal((html.match(/<button[^>]+data-action="refresh"/g) || []).length, 9);

  // Sidebar groups & inline linear SVG icons
  assert.ok(html.includes('data-i18n="nav.groupBusiness"'));
  assert.ok(html.includes('data-i18n="nav.groupSystem"'));
  assert.equal((html.match(/class="nav-icon"/g) || []).length, 4);

  // Compact endpoint bar + default-hidden collapsible quick guide
  assert.ok(html.includes('id="endpointBar"'));
  assert.ok(html.includes('id="quickGuidePanel" class="quick-guide-panel hidden"'));

  // Zero hardcoded hex literals outside :root in app stylesheet
  const css = getAppStyles();
  const afterRoot = css.slice(css.indexOf("}") + 1);
  assert.equal(/#[0-9a-fA-F]{3,8}\b/.test(afterRoot), false, "hardcoded hex found outside :root");

  // Diagnostic switch lives in sidebar footer, never in topbar; live strip & exact filter bar exist
  assert.equal(topbarHtml.includes('id="diagModeBtn"'), false);
  const footerMatch = html.match(/<div class="sidebar-footer">([\s\S]*?)<\/div>\s*<\/aside>/);
  assert.ok(footerMatch && footerMatch[1].includes('id="diagModeBtn"'), "diagModeBtn must live in sidebar footer");
  assert.ok(html.includes('id="logActiveFilters"'));
  assert.ok(html.includes('id="reloadGatewayBtn"'));
  assert.ok(html.includes('id="gatewayLiveStrip"'));
});

test("POST /api/gateway-ports/reload probes & reloads gateway without touching UpCloud or writing ports_verify audit", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    GATEWAY_HOST: "sftp.example.test",
  };
  const dbPorts = {
    sftp_enabled: true,
    sftp_port: 2222,
    ftp_enabled: true,
    ftp_port: 21,
    pasv_start: 50000,
    pasv_end: 50009,
    reload_port: 8443,
  };
  let upcloudCalls = 0;
  let auditInserts = 0;
  let reloadCalls = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const urlStr = String(url);
    if (urlStr.includes("api.upcloud.com")) {
      upcloudCalls++;
      return new Response("{}", { status: 200 });
    }
    if (urlStr.startsWith("https://mock.xsqld.local")) {
      const body = JSON.parse(init.body);
      const sql = body.requests[0].stmt.sql;
      if (sql.includes("INSERT INTO audit_logs")) {
        auditInserts++;
        return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), { status: 200 });
      }
      if (sql.includes("FROM gateway_settings WHERE key = 'ports'")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "ok",
                response: {
                  result: {
                    cols: [{ name: "value" }],
                    rows: [[{ type: "text", value: JSON.stringify(dbPorts) }]],
                  },
                },
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), { status: 200 });
    }
    if (urlStr.endsWith("/internal/reload")) {
      reloadCalls++;
      return new Response(
        JSON.stringify({
          ok: true,
          users: 7,
          bans: 3,
          ports: { ...dbPorts },
        }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected fetch URL: ${urlStr}`);
  };
  try {
    const res = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports/reload", {
        method: "POST",
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.equal(data.live_verified, true);
    assert.equal(data.live_status, "ready");
    assert.equal(data.live_users, 7);
    assert.equal(data.live_bans, 3);
    assert.equal(typeof data.checked_at, "number");
    assert.equal(reloadCalls, 1);
    assert.equal(upcloudCalls, 0, "reload must NEVER touch UpCloud firewall API");
    assert.equal(auditInserts, 0, "reload must NEVER spam ports_verify audit logs");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("normalizeIp unwraps IPv4-mapped IPv6 and POST /api/ip-bans blocks silent ban shortening", async () => {
  assert.equal(normalizeIp("::ffff:203.0.113.5"), "203.0.113.5");
  assert.equal(normalizeIp("0:0:0:0:0:ffff:198.51.100.9"), "198.51.100.9");
  assert.equal(normalizeIp("0::ffff:203.0.113.5"), "203.0.113.5");
  assert.equal(normalizeIp("::0:ffff:203.0.113.5"), "203.0.113.5");
  assert.equal(normalizeIp("::ffff:cb00:7105"), "203.0.113.5");
  assert.equal(normalizeIp("0:0:0:0:0:ffff:cb00:7105"), "203.0.113.5");
  assert.equal(normalizeIp("::ffff:999.0.0.1"), "");
  assert.equal(normalizeIp("2001:0db8:0000:0000::1"), "2001:db8::1");

  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  let existingUntil = -1;
  let wroteBan = false;
  let upsertSqlSeen = "";
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const sql = body.requests[0].stmt.sql;
    if (sql.includes("SELECT banned_until") && sql.includes("FROM ip_bans WHERE ip IN")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: {
                result: {
                  cols: [{ name: "banned_until" }, { name: "reason" }],
                  rows: [[{ type: "integer", value: String(existingUntil) }, { type: "text", value: "permanent block" }]],
                },
              },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (sql.includes("INSERT INTO ip_bans")) {
      wroteBan = true;
      upsertSqlSeen = sql;
      return new Response(
        JSON.stringify({
          results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 1 } } }],
        }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), { status: 200 });
  };

  try {
    // Attempt to overwrite permanent ban (-1) with 1h (3600s) + allow_shorten: "false" (string!) -> 409 blocked
    const res1 = await worker.fetch(
      new Request("https://admin.example.com/api/ip-bans", {
        method: "POST",
        headers: {
          authorization: `Bearer ${env.ADMIN_TOKEN}`,
          "content-type": "application/json",
          "cf-connecting-ip": "198.51.100.1",
        },
        body: JSON.stringify({
          ip: "::ffff:cb00:7105",
          duration_secs: 3600,
          reason: "from log",
          allow_shorten: "false",
        }),
      }),
      env,
      { waitUntil() {} }
    );
    assert.equal(res1.status, 409);
    const d1 = await res1.json();
    assert.equal(d1.code, "ban_shorten_blocked");
    assert.equal(wroteBan, false);

    // Attempt to overwrite 7-day ban with 1h -> 409 blocked
    existingUntil = Date.now() + 7 * 86400 * 1000;
    const res2 = await worker.fetch(
      new Request("https://admin.example.com/api/ip-bans", {
        method: "POST",
        headers: {
          authorization: `Bearer ${env.ADMIN_TOKEN}`,
          "content-type": "application/json",
          "cf-connecting-ip": "198.51.100.1",
        },
        body: JSON.stringify({ ip: "203.0.113.5", duration_secs: 3600 }),
      }),
      env,
      { waitUntil() {} }
    );
    assert.equal(res2.status, 409);
    assert.equal(wroteBan, false);

    // Extending to permanent (-1) succeeds with atomic WHERE guard on upsert
    const res3 = await worker.fetch(
      new Request("https://admin.example.com/api/ip-bans", {
        method: "POST",
        headers: {
          authorization: `Bearer ${env.ADMIN_TOKEN}`,
          "content-type": "application/json",
          "cf-connecting-ip": "198.51.100.1",
        },
        body: JSON.stringify({ ip: "::ffff:203.0.113.5", duration_secs: -1 }),
      }),
      env,
      { waitUntil() {} }
    );
    assert.equal(res3.status, 201);
    const d3 = await res3.json();
    assert.equal(d3.ip, "203.0.113.5");
    assert.equal(wroteBan, true);
    assert.match(upsertSqlSeen, /WHERE excluded\.banned_until = -1/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("DELETE /api/ip-bans/:id normalizes ::ffff: audit path and POST /api/ip-bans never returns fake 201 on affected=0", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  let unbanAuditPath = "";
  let banAuditWritten = false;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const stmt = JSON.parse(init.body).requests[0].stmt;
    const sql = stmt.sql;
    if (sql.includes("SELECT ip FROM ip_bans WHERE id = ?")) {
      return new Response(
        JSON.stringify({
          results: [{ type: "ok", response: { result: { cols: [{ name: "ip" }], rows: [[{ type: "text", value: "::ffff:203.0.113.5" }]] } } }],
        }),
        { status: 200 }
      );
    }
    if (sql.includes("INSERT INTO audit_logs")) {
      const action = stmt.args?.[1]?.value;
      if (action === "ip_unban") unbanAuditPath = stmt.args?.[2]?.value || "";
      if (action === "ip_ban") banAuditWritten = true;
      return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 1 } } }] }), { status: 200 });
    }
    if (sql.includes("INSERT INTO ip_bans")) {
      return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 0 } } }] }), { status: 200 });
    }
    return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), { status: 200 });
  };
  try {
    const delRes = await worker.fetch(
      new Request("https://admin.example.com/api/ip-bans/01950000-0000-7000-8000-000000000001", {
        method: "DELETE",
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      { waitUntil() {} }
    );
    assert.equal(delRes.status, 200);
    assert.equal(unbanAuditPath, "203.0.113.5", "ip_unban audit path must be canonical IPv4");

    const raceRes = await worker.fetch(
      new Request("https://admin.example.com/api/ip-bans", {
        method: "POST",
        headers: {
          authorization: `Bearer ${env.ADMIN_TOKEN}`,
          "content-type": "application/json",
          "cf-connecting-ip": "198.51.100.1",
        },
        body: JSON.stringify({ ip: "203.0.113.5", duration_secs: 3600 }),
      }),
      env,
      { waitUntil() {} }
    );
    assert.equal(raceRes.status, 409, "affected=0 must never return fake 201");
    assert.equal(banAuditWritten, false, "affected=0 must never write fake ip_ban audit log");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("GET /api/audit-logs supports exact username and remote_ip filters without LIKE crosstalk", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  const queries = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const stmt = body.requests[0].stmt;
    const sql = stmt.sql;
    if (sql.includes("FROM audit_logs")) {
      queries.push({ sql, args: (stmt.args || []).map((a) => a.value) });
      if (sql.includes("SELECT COUNT(*)")) {
        return new Response(
          JSON.stringify({
            results: [{ type: "ok", response: { result: { cols: [{ name: "total" }], rows: [[{ type: "integer", value: "0" }]] } } }],
          }),
          { status: 200 }
        );
      }
    }
    return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), { status: 200 });
  };
  try {
    const res = await worker.fetch(
      new Request("https://admin.example.com/api/audit-logs?username=partner_a&remote_ip=::FFFF:10.0.0.1&status=fail", {
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(res.status, 200);
    assert.equal(queries.length, 2);
    assert.match(queries[0].sql, /WHERE username = \? AND remote_ip IN \(\?, \?, \?\) AND status != \?/);
    assert.deepEqual(queries[0].args, ["partner_a", "10.0.0.1", "::FFFF:10.0.0.1", "::ffff:10.0.0.1", "ok"]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("POST /api/login invalid username checksum does not leak raw input prefix into audit_logs", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    ADMIN_USERNAME: "adm_valid_user",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  const auditDetails = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const stmt = body.requests[0].stmt;
    if (stmt.sql.includes("INSERT INTO audit_logs")) {
      auditDetails.push((stmt.args || []).map((a) => a.value));
    }
    return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), { status: 200 });
  };
  try {
    const res = await worker.fetch(
      new Request("https://admin.example.com/api/login", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://admin.example.com",
          "cf-connecting-ip": "203.0.113.99",
        },
        body: JSON.stringify({ username: "MySecretPassword123!", token: "wrongpass" }),
      }),
      env,
      { waitUntil() {} }
    );
    assert.equal(res.status, 401);
    assert.equal(auditDetails.length, 1);
    const detailArg = String(auditDetails[0][4] || "");
    assert.equal(detailArg.includes("MySecretPassword"), false, "audit detail must NOT contain raw input");
    assert.match(detailArg, /len=20/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("PUT /api/gateway-ports fails closed (503) on ports DB/JSON error or UpCloud secret error", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    GATEWAY_HOST: "sftp.example.test",
  };
  const payload = {
    sftp_enabled: true,
    sftp_port: 2223,
    ftp_enabled: true,
    ftp_port: 21,
    pasv_start: 50000,
    pasv_end: 50009,
    reload_port: 8443,
  };
  const origFetch = globalThis.fetch;

  // Case 1: malformed gateway_settings JSON -> 503
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    const sql = body.requests[0].stmt.sql;
    if (sql.includes("FROM gateway_settings WHERE key = 'ports'")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: {
                result: {
                  cols: [{ name: "value" }, { name: "updated_at" }],
                  rows: [[{ type: "text", value: "{bad-json" }, { type: "integer", value: "100" }]],
                },
              },
            },
          ],
        }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), {
      status: 200,
    });
  };
  try {
    const res1 = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports", {
        method: "PUT",
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}`, "content-type": "application/json" },
        body: JSON.stringify(payload),
      }),
      env,
      {}
    );
    assert.equal(res1.status, 503);

    // Case 2: UpCloud secret query fails -> 503 (never silently skip firewall)
    globalThis.fetch = async (url, init) => {
      const body = JSON.parse(init.body);
      const sql = body.requests[0].stmt.sql;
      if (sql.includes("FROM gateway_settings WHERE key = 'ports'")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "ok",
                response: {
                  result: {
                    cols: [{ name: "value" }, { name: "updated_at" }],
                    rows: [
                      [
                        {
                          type: "text",
                          value: JSON.stringify({ ...payload, sftp_port: 2222 }),
                        },
                        { type: "integer", value: "100" },
                      ],
                    ],
                  },
                },
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("FROM app_secrets WHERE key = 'upcloud_firewall'")) {
        return new Response("upstream timeout", { status: 500 });
      }
      return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), {
        status: 200,
      });
    };
    const res2 = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports", {
        method: "PUT",
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}`, "content-type": "application/json" },
        body: JSON.stringify(payload),
      }),
      env,
      {}
    );
    assert.equal(res2.status, 503);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("PUT /api/gateway-ports returns 409 on concurrent update and skips clobbering rollback", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    GATEWAY_HOST: "sftp.example.test",
  };
  const payload = {
    sftp_enabled: true,
    sftp_port: 2224,
    ftp_enabled: true,
    ftp_port: 21,
    pasv_start: 50000,
    pasv_end: 50009,
    reload_port: 8443,
  };
  const origFetch = globalThis.fetch;
  const origSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = (fn, _ms, ...args) => origSetTimeout(fn, 0, ...args);

  let restartCalled = false;
  // Case 1: optimistic lock UPDATE affects 0 rows -> 409 and never restarts
  globalThis.fetch = async (url, init) => {
    const urlStr = String(url);
    if (urlStr.endsWith("/internal/restart")) {
      restartCalled = true;
      return new Response("{}", { status: 200 });
    }
    const body = JSON.parse(init.body);
    const sql = body.requests[0].stmt.sql;
    if (sql.includes("FROM gateway_settings WHERE key = 'ports'")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: {
                result: {
                  cols: [{ name: "value" }, { name: "updated_at" }],
                  rows: [[{ type: "text", value: JSON.stringify({ ...payload, sftp_port: 2222 }) }, { type: "integer", value: "500" }]],
                },
              },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (sql.includes("UPDATE gateway_settings SET value = ?")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 0 } } }] }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), {
      status: 200,
    });
  };
  try {
    const res409 = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports", {
        method: "PUT",
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}`, "content-type": "application/json" },
        body: JSON.stringify(payload),
      }),
      env,
      {}
    );
    assert.equal(res409.status, 409);
    const j409 = await res409.json();
    assert.equal(j409.code, "ports_concurrent_update");
    assert.equal(restartCalled, false);

    // Case 2: initial write succeeds, restart fails, rollback hits affected=0 (newer concurrent write won) -> rolled_back=false
    let updateCalls = 0;
    globalThis.fetch = async (url, init) => {
      const urlStr = String(url);
      if (urlStr.endsWith("/internal/restart")) {
        throw new Error("gateway unreachable");
      }
      const body = JSON.parse(init.body);
      const sql = body.requests[0].stmt.sql;
      if (sql.includes("FROM gateway_settings WHERE key = 'ports'")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "ok",
                response: {
                  result: {
                    cols: [{ name: "value" }, { name: "updated_at" }],
                    rows: [[{ type: "text", value: JSON.stringify({ ...payload, sftp_port: 2222 }) }, { type: "integer", value: "500" }]],
                  },
                },
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("UPDATE gateway_settings SET value = ?")) {
        updateCalls++;
        const affected = updateCalls === 1 ? 1 : 0;
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: affected } } }] }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), {
        status: 200,
      });
    };
    const resRbSkip = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports", {
        method: "PUT",
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}`, "content-type": "application/json" },
        body: JSON.stringify(payload),
      }),
      env,
      {}
    );
    assert.equal(resRbSkip.status, 502);
    const jRb = await resRbSkip.json();
    assert.equal(jRb.rolled_back, false);
    assert.match(jRb.error, /跳过回滚覆盖/);
  } finally {
    globalThis.fetch = origFetch;
    globalThis.setTimeout = origSetTimeout;
  }
});

test("PUT /api/admin-auth rejects new_password with leading or trailing whitespace", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  const validAdminUser = await generateChecksummedUsername("admin-user-v1", env.APP_MASTER_KEY);
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), {
      status: 200,
    });
  try {
    for (const badPw of [" StrongPass123!", "StrongPass123! ", "\tStrongPass123!"]) {
      const res = await worker.fetch(
        new Request("https://admin.example.com/api/admin-auth", {
          method: "PUT",
          headers: {
            authorization: `Bearer ${env.ADMIN_TOKEN}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ username: validAdminUser, new_password: badPw }),
        }),
        env,
        {}
      );
      assert.equal(res.status, 400);
      const data = await res.json();
      assert.match(data.error, /首尾空格/);
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("DELETE /api/targets/:id blocks active jobs and POST /api/jobs/:id/retry clears finished_at", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
  };
  const targetId = "01950000-0000-7000-8000-000000000001";
  const jobId = "01950000-0000-7000-8000-000000000002";
  const retrySqls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    const sql = body.requests[0].stmt.sql;
    if (sql.includes("FROM delivery_jobs WHERE target_id = ? AND status IN ('pending', 'running')")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: { result: { cols: [{ name: "cnt" }], rows: [[{ type: "integer", value: "2" }]] } },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (sql.includes("FROM delivery_routes WHERE target_id") || sql.includes("FROM pull_schedules WHERE target_id")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: { result: { cols: [{ name: "cnt" }], rows: [[{ type: "integer", value: "0" }]] } },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (sql.startsWith("UPDATE delivery_jobs SET")) {
      retrySqls.push(sql);
      return new Response(
        JSON.stringify({
          results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 1 } } }],
        }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), {
      status: 200,
    });
  };
  try {
    const delRes = await worker.fetch(
      new Request(`https://admin.example.com/api/targets/${targetId}`, {
        method: "DELETE",
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(delRes.status, 409);
    const delJson = await delRes.json();
    assert.match(delJson.error, /2 个待执行\/运行中投递任务/);

    const retryRes = await worker.fetch(
      new Request(`https://admin.example.com/api/jobs/${jobId}/retry`, {
        method: "POST",
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(retryRes.status, 200);
    assert.equal(retrySqls.length, 1);
    assert.match(retrySqls[0], /finished_at = NULL/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("PUT /api/gateway-ports never touches UpCloud on 409 conflict and rolls back DB if UpCloud add fails", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    GATEWAY_HOST: "sftp.example.test",
  };
  const upcloudCt = await encryptAes256Gcm(
    JSON.stringify({ server_uuid: "srv-uuid-1", auth_header: "Basic Zm9vOmJhcg==" }),
    env.APP_MASTER_KEY,
    "app_secrets:upcloud_firewall"
  );
  const payload = {
    sftp_enabled: true,
    sftp_port: 2225,
    ftp_enabled: true,
    ftp_port: 21,
    pasv_start: 50000,
    pasv_end: 50009,
    reload_port: 8443,
  };
  const origFetch = globalThis.fetch;

  // Case 1: DB optimistic lock hits affected=0 (409) -> UpCloud API must NEVER be called
  let upcloudCalls = 0;
  globalThis.fetch = async (url, init) => {
    const urlStr = String(url);
    if (urlStr.includes("api.upcloud.com")) {
      upcloudCalls++;
      return new Response("{}", { status: 200 });
    }
    const body = JSON.parse(init.body);
    const sql = body.requests[0].stmt.sql;
    if (sql.includes("FROM gateway_settings WHERE key = 'ports'")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: {
                result: {
                  cols: [{ name: "value" }, { name: "updated_at" }],
                  rows: [[{ type: "text", value: JSON.stringify({ ...payload, sftp_port: 2222 }) }, { type: "integer", value: "900" }]],
                },
              },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (sql.includes("FROM app_secrets WHERE key = 'upcloud_firewall'")) {
      return new Response(
        JSON.stringify({
          results: [
            {
              type: "ok",
              response: { result: { cols: [{ name: "ciphertext" }], rows: [[{ type: "text", value: upcloudCt }]] } },
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (sql.includes("UPDATE gateway_settings SET value = ?")) {
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 0 } } }] }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), {
      status: 200,
    });
  };
  try {
    const res409 = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports", {
        method: "PUT",
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}`, "content-type": "application/json" },
        body: JSON.stringify(payload),
      }),
      env,
      {}
    );
    assert.equal(res409.status, 409);
    assert.equal(upcloudCalls, 0, "UpCloud firewall must NOT be called when DB optimistic lock loses");

    // Case 2: DB write wins, UpCloud addMissingManagedRules fails -> DB is conditionally rolled back and 502 returned
    const updatedPortValues = [];
    globalThis.fetch = async (url, init) => {
      const urlStr = String(url);
      if (urlStr.includes("api.upcloud.com")) {
        return new Response("upcloud error", { status: 500 });
      }
      const body = JSON.parse(init.body);
      const sql = body.requests[0].stmt.sql;
      if (sql.includes("FROM gateway_settings WHERE key = 'ports'")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "ok",
                response: {
                  result: {
                    cols: [{ name: "value" }, { name: "updated_at" }],
                    rows: [[{ type: "text", value: JSON.stringify({ ...payload, sftp_port: 2222 }) }, { type: "integer", value: "900" }]],
                  },
                },
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("FROM app_secrets WHERE key = 'upcloud_firewall'")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "ok",
                response: { result: { cols: [{ name: "ciphertext" }], rows: [[{ type: "text", value: upcloudCt }]] } },
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("UPDATE gateway_settings SET value = ?")) {
        updatedPortValues.push(JSON.parse(body.requests[0].stmt.args[0].value).sftp_port);
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [], affected_row_count: 1 } } }] }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), {
        status: 200,
      });
    };
    const res502 = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-ports", {
        method: "PUT",
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}`, "content-type": "application/json" },
        body: JSON.stringify(payload),
      }),
      env,
      {}
    );
    assert.equal(res502.status, 502);
    const j502 = await res502.json();
    assert.equal(j502.rolled_back, true);
    assert.deepEqual(updatedPortValues, [2225, 2222]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("ui-i18n translateError accurately handles 409 concurrent/active-jobs and 503 UpCloud cred errors in zh/en", () => {
  const i18nSrc = getI18nClientSource();
  const mockWindow = {};
  const mockDocument = { documentElement: { lang: "zh-CN" }, querySelectorAll: () => [] };
  const store = { sftp_gw_lang: "zh" };
  const mockStorage = {
    getItem: (k) => store[k] || null,
    setItem: (k, v) => {
      store[k] = String(v);
    },
  };
  const fn = new Function(
    "window",
    "document",
    "localStorage",
    `${i18nSrc}; return { translateError, setLang };`
  );
  const { translateError, setLang } = fn(mockWindow, mockDocument, mockStorage);

  setLang("zh");
  const zh409 = translateError(409, "端口配置已被其他操作并发修改，请刷新后重试");
  assert.match(zh409, /并发修改/);

  setLang("en");
  const en409 = translateError(409, "端口配置已被其他操作并发修改，请刷新后重试");
  assert.match(en409, /concurrently/i);

  const enTarget409 = translateError(
    409,
    "该目标正被 0 条自动路由、0 个定时拉取任务和 2 个待执行/运行中投递任务引用，请先处理后再删除"
  );
  assert.match(enTarget409, /pending\/running delivery jobs/i);

  const en503Upcloud = translateError(
    503,
    "UpCloud 防火墙凭据读取失败，拒绝在未同步防火墙的情况下修改端口"
  );
  assert.match(en503Upcloud, /UpCloud firewall credentials/i);
  assert.equal(/防火墙/.test(en503Upcloud), false, "English 503 UpCloud message must not mix raw Chinese");

  const en400Ws = translateError(400, "管理员新密码不能包含首尾空格");
  assert.match(en400Ws, /start or end with spaces/i);
});

test("GET /api/gateway-status returns full zero-IO telemetry and falls back to /internal/reload on 404", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    GATEWAY_HOST: "sftp.example.test",
  };
  const ports = {
    sftp_enabled: true,
    sftp_port: 2222,
    ftp_enabled: true,
    ftp_port: 21,
    pasv_start: 50000,
    pasv_end: 50009,
    reload_port: 8443,
  };
  const origFetch = globalThis.fetch;
  try {
    // Case 1: New gateway supporting GET /internal/status
    globalThis.fetch = async (url, init) => {
      const u = String(url);
      if (u.includes("/internal/status")) {
        assert.equal(init.method, "GET");
        return new Response(
          JSON.stringify({
            ok: true,
            ready: true,
            draining: false,
            started_at_ms: 1798000000000,
            uptime_secs: 7200,
            drain_timeout_secs: 55,
            ports,
            passive_host: "152.44.45.211",
            cache: { users: 4, bans: 2 },
            connections: { https_active: 1, protocol_active: 3 },
            security: {
              sftp_host_key_sha256: "SHA256:abc123",
              ftps_cert_subject: "sftp.xsqld.dev",
              ftps_cert_not_after_ms: 1804699143000,
              self_ips_count: 2,
              self_tls_cert_guard: true,
            },
            xshipping: { memory_used_bytes: 1024, memory_budget_bytes: 100663296, pools: { prod: { in_use: 1, capacity: 6 } } },
            xqueued: { queue: "sftp-inbound", staging: { configured: true, enabled: true, published_ok: 9 }, prod: { configured: false, enabled: false } },
          }),
          { status: 200 }
        );
      }
      const body = init && init.body ? JSON.parse(init.body) : {};
      const sql = body.requests?.[0]?.stmt?.sql || "";
      if (sql.includes("gateway_settings")) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [{ name: "value" }], rows: [[{ type: "text", value: JSON.stringify(ports) }]] } } }] }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    };
    const r1 = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-status", {
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(r1.status, 200);
    const j1 = await r1.json();
    assert.equal(j1.reachable, true);
    assert.equal(j1.live_verified, true);
    assert.equal(j1.live_users, 4);
    assert.equal(j1.passive_host, "152.44.45.211");
    assert.equal(j1.security.sftp_host_key_sha256, "SHA256:abc123");
    assert.equal(j1.xqueued.staging.published_ok, 9);

    // Case 2: Older gateway returns 404 on /internal/status -> falls back to POST /internal/reload
    let sawFallbackReload = false;
    globalThis.fetch = async (url, init) => {
      const u = String(url);
      if (u.includes("/internal/status")) {
        return new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
      }
      if (u.includes("/internal/reload")) {
        sawFallbackReload = init.method === "POST";
        return new Response(
          JSON.stringify({
            ok: true,
            users: 2,
            bans: 1,
            ports,
            xqueued: { queue: "sftp-inbound", staging: { configured: true, enabled: true }, prod: { configured: false, enabled: false } },
          }),
          { status: 200 }
        );
      }
      const body = init && init.body ? JSON.parse(init.body) : {};
      const sql = body.requests?.[0]?.stmt?.sql || "";
      if (sql.includes("gateway_settings")) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [{ name: "value" }], rows: [[{ type: "text", value: JSON.stringify(ports) }]] } } }] }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    };
    const r2 = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-status", {
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(r2.status, 200);
    assert.equal(sawFallbackReload, true);
    const j2 = await r2.json();
    assert.equal(j2.reachable, true);
    assert.equal(j2.live_users, 2);
    assert.equal(j2.xqueued.staging.enabled, true);

    // Case 3: Auth key mismatch (both /internal/status and /internal/reload return 404) -> reachable: false
    globalThis.fetch = async (url, init) => {
      const u = String(url);
      if (u.includes("/internal/status") || u.includes("/internal/reload")) {
        return new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
      }
      const body = init && init.body ? JSON.parse(init.body) : {};
      const sql = body.requests?.[0]?.stmt?.sql || "";
      if (sql.includes("gateway_settings")) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [{ name: "value" }], rows: [[{ type: "text", value: JSON.stringify(ports) }]] } } }] }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
        { status: 200 }
      );
    };
    const r3 = await worker.fetch(
      new Request("https://admin.example.com/api/gateway-status", {
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(r3.status, 200);
    const j3 = await r3.json();
    assert.equal(j3.reachable, false);
    assert.equal(j3.live_status, "auth_mismatch");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("GET /api/pulls/:id/history returns pull_history rows and GET /api/audit-logs supports ops filters, summary_24h, and safe CSV export", async () => {
  const env = {
    ADMIN_TOKEN: "test-admin-token-1234567890",
    XSQLD_DB_URL: "https://mock.xsqld.local",
    XSQLD_KEY: "mock-key",
    APP_MASTER_KEY: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
  };
  const seenSqls = [];
  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url, init) => {
      const body = JSON.parse(init.body);
      const sql = body.requests[0].stmt.sql;
      seenSqls.push(sql);
      if (sql.includes("FROM pull_history") && sql.includes("COUNT(*)")) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [{ name: "total" }], rows: [[{ type: "integer", value: "1" }]] } } }] }),
          { status: 200 }
        );
      }
      if (sql.includes("FROM pull_history")) {
        return new Response(
          JSON.stringify({
            results: [
              {
                type: "ok",
                response: {
                  result: {
                    cols: [{ name: "id" }, { name: "schedule_id" }, { name: "remote_path" }, { name: "size_bytes" }, { name: "s3_key" }, { name: "pulled_at" }],
                    rows: [[
                      { type: "text", value: "hist-1" },
                      { type: "text", value: "01a25a67-ee30-7277-9840-b8c321dda385" },
                      { type: "text", value: "/out/ack_01.xml" },
                      { type: "integer", value: "2048" },
                      { type: "text", value: "sftp/pulls/ack_01.xml" },
                      { type: "integer", value: "1798000001000" },
                    ]],
                  },
                },
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("AS grand_total")) {
        return new Response(
          JSON.stringify({
            results: [{
              type: "ok",
              response: {
                result: {
                  cols: [{ name: "grand_total" }],
                  rows: [[{ type: "integer", value: "5682" }]],
                },
              },
            }],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("AS transfers_ok")) {
        return new Response(
          JSON.stringify({
            results: [{
              type: "ok",
              response: {
                result: {
                  cols: [{ name: "transfers_ok" }, { name: "transfers_fail" }, { name: "xshipping_ok" }, { name: "xshipping_fail" }, { name: "scanner_denied" }],
                  rows: [[
                    { type: "integer", value: "18" },
                    { type: "integer", value: "1" },
                    { type: "integer", value: "18" },
                    { type: "integer", value: "0" },
                    { type: "integer", value: "320" },
                  ]],
                },
              },
            }],
          }),
          { status: 200 }
        );
      }
      if (sql.includes("COUNT(*) AS total FROM audit_logs")) {
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [{ name: "total" }], rows: [[{ type: "integer", value: "1" }]] } } }] }),
          { status: 200 }
        );
      }
      if (sql.includes("FROM audit_logs")) {
        return new Response(
          JSON.stringify({
            results: [{
              type: "ok",
              response: {
                result: {
                  cols: [
                    { name: "id" }, { name: "protocol" }, { name: "username" }, { name: "action" },
                    { name: "path" }, { name: "size_bytes" }, { name: "status" }, { name: "detail" },
                    { name: "remote_ip" }, { name: "created_at" },
                  ],
                  rows: [[
                    { type: "text", value: "log-1" },
                    { type: "text", value: "xshipping" },
                    { type: "text", value: "xs:staging" },
                    { type: "text", value: "outbound_push" },
                    { type: "text", value: "\n=HYPERLINK(\"http://evil\")" },
                    { type: "integer", value: "579" },
                    { type: "text", value: "ok" },
                    { type: "text", value: " =CMD|' /C calc'!A0" },
                    { type: "text", value: "" },
                    { type: "integer", value: "1798000000000" },
                  ]],
                },
              },
            }],
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }), { status: 200 });
    };

    // 1. Pull history
    const hRes = await worker.fetch(
      new Request("https://admin.example.com/api/pulls/01a25a67-ee30-7277-9840-b8c321dda385/history", {
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(hRes.status, 200);
    const hJson = await hRes.json();
    assert.equal(hJson.total, 1);
    assert.equal(hJson.history[0].remote_path, "/out/ack_01.xml");

    // 1b. Invalid pull schedule UUID returns 400
    const badHRes = await worker.fetch(
      new Request("https://admin.example.com/api/pulls/not-a-valid-uuid/history", {
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(badHRes.status, 400);

    // 2. Audit logs with category=transfers + exclude_scanner=1 + include_summary=1
    const aRes = await worker.fetch(
      new Request("https://admin.example.com/api/audit-logs?category=transfers&exclude_scanner=1&since_ms=1797900000000&include_summary=1", {
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(aRes.status, 200);
    const aJson = await aRes.json();
    assert.equal(aJson.total, 1);
    assert.equal(aJson.grand_total, 5682);
    assert.equal(aJson.summary_24h.transfers_ok, 18);
    assert.equal(aJson.summary_24h.scanner_denied, 320);
    assert.ok(seenSqls.some((s) => s.includes("NOT (action = 'login'") && s.includes("outbound_push")));
    assert.ok(
      seenSqls.some((s) => s.includes("AS transfers_ok") && s.includes("WHERE created_at >= ?")),
      "24h summary aggregation must bound audit_logs scan via WHERE created_at >= ?"
    );

    // 3. CSV export neutralizes spreadsheet formula injection (=, +, -, @) even after leading whitespace/newlines
    const cRes = await worker.fetch(
      new Request("https://admin.example.com/api/audit-logs?category=xshipping&format=csv", {
        headers: { authorization: `Bearer ${env.ADMIN_TOKEN}` },
      }),
      env,
      {}
    );
    assert.equal(cRes.status, 200);
    assert.match(cRes.headers.get("content-type") || "", /text\/csv/);
    const csvText = await cRes.text();
    assert.ok(csvText.includes(`"' =HYPERLINK(""http://evil"")"`), "CSV export must neutralize newline + '=' formula injection");
    assert.ok(csvText.includes(`' =CMD|' /C calc'!A0`), "CSV export must neutralize leading space + '=' formula injection");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("ui-client has zero undefined escapeHtml calls and every static t(...) key exists in ui-i18n", () => {
  const clientSrc = getAppClientScript();
  assert.equal(/escapeHtml\s*\(/.test(clientSrc), false, "ui-client.js must use esc(), never undefined escapeHtml()");

  const missing = [];
  for (const m of clientSrc.matchAll(/\bt\(\s*"([a-zA-Z0-9_.-]+)"\s*[,)]/g)) {
    const key = m[1];
    if (!(key in I18N_DICT.zh) || !(key in I18N_DICT.en)) {
      missing.push(key);
    }
  }
  assert.deepEqual(missing, [], `Missing i18n keys referenced in ui-client.js: ${missing.join(", ")}`);
});
