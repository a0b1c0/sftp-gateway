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
import worker, { validateS3Prefix, isReservedXshippingS3Path } from "../src/index.js";
import { renderAppHtml } from "../src/ui.js";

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
                    cols: [{ name: "value" }],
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
      if (sql.includes("INSERT INTO gateway_settings")) {
        const valArg = body.requests[0].stmt.args[1]?.value;
        persistedPortPayloads.push(JSON.parse(valArg));
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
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
                    cols: [{ name: "value" }],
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
      if (sql.includes("INSERT INTO gateway_settings")) {
        const valArg = body.requests[0].stmt.args[1]?.value;
        persistedPortPayloads.push(JSON.parse(valArg));
        return new Response(
          JSON.stringify({ results: [{ type: "ok", response: { result: { cols: [], rows: [] } } }] }),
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
