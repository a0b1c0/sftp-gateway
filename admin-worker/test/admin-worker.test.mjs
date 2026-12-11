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
import worker from "../src/index.js";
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
