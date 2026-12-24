/**
 * Client-side runtime scripts for SFTP Gateway Admin Console (Login & App).
 *
 * Strict-CSP safe: ZERO inline event handlers (`on*=`), ZERO external CDNs,
 * ZERO hardcoded colors. Uses native `<dialog>`, delegated `[data-action]`
 * handlers, and the bilingual helpers from `ui-i18n.js`.
 */

function safeJsonForScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

// Wrangler's esbuild injects `__name(fn, "...")` inside serialized functions when
// `keep_names` is enabled. Define a safe shim in the browser script header so
// `fn.toString()` runtimes never throw `ReferenceError: __name is not defined`.
const BUNDLER_SHIM =
  'var __defProp=Object.defineProperty;var __name=function(t,v){try{return __defProp(t,"name",{value:v,configurable:true});}catch{return t;}};\n';

function serializeRuntime(fn, argsExpr) {
  return (
    BUNDLER_SHIM +
    "(" +
    fn.toString() +
    ")(" +
    (argsExpr || "") +
    ");"
  ).replace(/<\/script/gi, "<\\/script");
}

/* ============================================================================
 * Login Page Runtime (serialized into <script nonce="..."> by renderLoginHtml)
 * ============================================================================ */
function loginClientRuntime() {
  try {
    localStorage.removeItem("sftp_gw_admin_token");
  } catch {}

  let lastErrState = null; // { kind: "login"|"passkey"|"key", status, raw, key }
  let isBusy = false;

  function b64uToBuf(s) {
    const str = String(s || "");
    const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function bufToB64u(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function renderLoginError() {
    const errBox = document.getElementById("loginErr");
    if (!errBox) return;
    if (!lastErrState) {
      errBox.textContent = "";
      errBox.classList.add("hidden");
      return;
    }
    let msg = "";
    if (lastErrState.kind === "key") {
      msg = t(lastErrState.key);
    } else if (lastErrState.kind === "passkey") {
      msg = t("login.passkeyFailed", { reason: translateError(lastErrState.status, lastErrState.raw) });
    } else {
      msg = t("login.failed", { reason: translateError(lastErrState.status, lastErrState.raw) });
    }
    errBox.textContent = msg;
    errBox.classList.remove("hidden");
  }

  function syncLoginI18n() {
    setLang(getLang());
    applyI18nDom(document);
    document.title = t("app.loginTitle");

    const hasPasskeys = document.body?.dataset?.hasPasskeys === "1";
    const sub = document.getElementById("loginSubtitle");
    if (sub) sub.textContent = hasPasskeys ? t("login.subPasskey") : t("login.subPassword");

    const langBtn = document.getElementById("loginLangBtn");
    if (langBtn) {
      langBtn.textContent = t("lang.switchLabel");
      langBtn.setAttribute("aria-label", t("lang.switchAria"));
    }

    if (!isBusy) {
      const pkBtn = document.getElementById("passkeyBtn");
      if (pkBtn) pkBtn.textContent = t("login.passkeyBtn");
      const submitBtn = document.getElementById("loginBtn");
      if (submitBtn) submitBtn.textContent = t("login.submitBtn");
    }
    renderLoginError();
  }

  async function handlePasskeyLogin() {
    const btn = document.getElementById("passkeyBtn");
    if (!btn || isBusy) return;
    lastErrState = null;
    renderLoginError();

    if (!window.PublicKeyCredential || !navigator.credentials) {
      lastErrState = { kind: "key", key: "login.passkeyUnsupported" };
      renderLoginError();
      return;
    }

    isBusy = true;
    btn.disabled = true;
    btn.textContent = t("login.passkeyWaiting");
    try {
      const optRes = await fetch("/api/login/passkey/options", {
        method: "POST",
        credentials: "same-origin",
      });
      const opts = await optRes.json().catch(() => ({}));
      if (!optRes.ok) {
        const err = new Error(opts.error || "HTTP " + optRes.status);
        err.status = optRes.status;
        throw err;
      }

      const publicKey = {
        challenge: b64uToBuf(opts.challenge),
        rpId: opts.rpId,
        timeout: opts.timeout || 60000,
        userVerification: opts.userVerification || "preferred",
        allowCredentials: (opts.allowCredentials || []).map((c) => ({
          type: "public-key",
          id: b64uToBuf(c.id),
          ...(c.transports ? { transports: c.transports } : {}),
        })),
      };

      const cred = await navigator.credentials.get({ publicKey });
      if (!cred) {
        lastErrState = { kind: "key", key: "login.passkeyNoCred" };
        renderLoginError();
        return;
      }

      const verRes = await fetch("/api/login/passkey/verify", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          credential_id: cred.id,
          client_data_json: bufToB64u(cred.response.clientDataJSON),
          authenticator_data: bufToB64u(cred.response.authenticatorData),
          signature: bufToB64u(cred.response.signature),
        }),
      });
      const verData = await verRes.json().catch(() => ({}));
      if (!verRes.ok) {
        const err = new Error(verData.error || "HTTP " + verRes.status);
        err.status = verRes.status;
        throw err;
      }
      location.reload();
    } catch (e) {
      lastErrState = { kind: "passkey", status: e?.status || 0, raw: e?.name === "NotAllowedError" ? "NotAllowedError" : (e?.message || String(e)) };
      renderLoginError();
    } finally {
      isBusy = false;
      btn.disabled = false;
      btn.textContent = t("login.passkeyBtn");
    }
  }

  async function handleLoginSubmit(ev) {
    ev.preventDefault();
    if (isBusy) return;
    const userInput = document.getElementById("loginUser");
    const tokenInput = document.getElementById("loginToken");
    const btn = document.getElementById("loginBtn");
    const username = String(userInput?.value || "").trim();
    const token = String(tokenInput?.value || "").trim();
    lastErrState = null;
    renderLoginError();
    if (!username && !token) {
      lastErrState = { kind: "key", key: "login.errMissing" };
      renderLoginError();
      if (userInput) userInput.focus();
      return;
    }
    if (!token) {
      lastErrState = { kind: "key", key: "login.errMissingPass" };
      renderLoginError();
      if (tokenInput) tokenInput.focus();
      return;
    }

    isBusy = true;
    if (btn) {
      btn.disabled = true;
      btn.textContent = t("login.submitting");
    }
    try {
      const res = await fetch("/api/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ username, token }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const err = new Error(data.error || "HTTP " + res.status);
        err.status = res.status;
        throw err;
      }
      if (tokenInput) tokenInput.value = "";
      location.reload();
    } catch (e) {
      lastErrState = { kind: "login", status: e?.status || 0, raw: e?.message || String(e) };
      renderLoginError();
    } finally {
      isBusy = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = t("login.submitBtn");
      }
    }
  }

  const loginLangBtn = document.getElementById("loginLangBtn");
  if (loginLangBtn) {
    loginLangBtn.addEventListener("click", () => {
      setLang(getLang() === "zh" ? "en" : "zh");
      syncLoginI18n();
    });
  }

  const passkeyBtn = document.getElementById("passkeyBtn");
  if (passkeyBtn) {
    passkeyBtn.addEventListener("click", handlePasskeyLogin);
  }

  const loginForm = document.getElementById("loginForm");
  if (loginForm) {
    loginForm.addEventListener("submit", handleLoginSubmit);
  }

  syncLoginI18n();
}

/* ============================================================================
 * Main Dashboard Runtime (serialized into <script nonce="..."> by renderAppHtml)
 * ============================================================================ */
function appClientRuntime(GATEWAY_HOST, INITIAL_PORTS) {
  try {
    localStorage.removeItem("sftp_gw_admin_token");
  } catch {}

  let GATEWAY_PORTS = {
    sftp_enabled: Boolean(INITIAL_PORTS.sftp_enabled),
    sftp_port: Number(INITIAL_PORTS.sftp_port || 2222),
    ftp_enabled: Boolean(INITIAL_PORTS.ftp_enabled),
    ftp_port: Number(INITIAL_PORTS.ftp_port || 21),
    pasv_start: Number(INITIAL_PORTS.pasv_start || 50000),
    pasv_end: Number(INITIAL_PORTS.pasv_end || 50009),
    reload_port: Number(INITIAL_PORTS.reload_port || 8443),
  };

  let CURRENT_TAB = "partners";
  const ACTIVE_SUBTAB = {
    partners: "partners-accounts",
    transfers: "transfers-mft",
    security: "security-logs",
    settings: "settings-admin",
  };

  const ALL_SUBTABS = [
    "partners-accounts",
    "partners-rules",
    "transfers-mft",
    "transfers-targets",
    "transfers-routes",
    "transfers-pulls",
    "transfers-jobs",
    "security-logs",
    "security-bans",
    "settings-admin",
    "settings-ports",
  ];
  const GUIDE_STORAGE_KEY = "sftp_gw_guide_open";
  const DIAG_STORAGE_KEY = "sftp_gw_diag_mode";
  let DIAG_MODE = false;
  try {
    DIAG_MODE = localStorage.getItem(DIAG_STORAGE_KEY) === "1";
  } catch {}
  let LAST_DRAWER_JSON = "";
  let GATEWAY_LIVE = null; // live /api/gateway-status & /reload snapshot (ports, xqueued, security, xshipping, connections)

  let STATE = {
    users: [],
    rules: [],
    targets: [],
    routes: [],
    pulls: [],
    jobs: [],
    logs: [],
    mftLogs: [],
    mftTotal: 0,
    logsSummary24h: null,
    bans: [],
    bansTotal: 0,
    bansTruncated: false,
    viewerIp: "",
    portsInfo: null,
    adminAuth: null,
    passkeys: [],
  };

  const FILTERS = {
    usersSearch: "",
    usersType: "all",
    rulesSearch: "",
    mftSearch: "",
    targetsSearch: "",
    routesSearch: "",
    pullsSearch: "",
    jobsSearch: "",
    jobsStatus: "all",
    logsChip: "clean",
    bansSearch: "",
  };

  const USERS_SORT = {
    field: "created_at",
    dir: "desc",
  };

  const LOG_PAGER = {
    page: 1,
    page_size: 50,
    total: 0,
    grand_total: 0,
    total_pages: 1,
    q: "",
    username: "",
    remote_ip: "",
    status: "",
    protocol: "",
    category: "",
    exclude_scanner: true,
    range: "",
    loading: false,
  };

  let connMode = "connecting"; // connecting | ok | warn | error
  let sessionExpiredHandled = false;
  let logReqSeq = 0;
  let logAbortCtrl = null;
  let logFilterTimer = null;
  let toastTimer = null;

  let EDIT_CONTEXT = null; // { kind, mode, id?, preselectUserId? }
  let PENDING_CREATED_USER = null; // { id, username, note, password, allowed_protocols, rulesCreated: { inbox, outbox } }
  let HANDOFF_DATA = null;
  let SELECTED_ROLE_PRESET = "receiver";
  let usernameUserEdited = false;
  let DIALOG_SESSION_ID = 0;
  let DIALOG_SUBMITTING = false;
  let FW_LOADED = false;

  let dialogTriggerEl = null;
  let confirmTriggerEl = null;
  let confirmResolver = null;
  let drawerTriggerEl = null;
  let DRAWER_CONTEXT = null; // { kind: "partner"|"log"|"job", id }

  let PORTS_EDITING = false;
  let PORTS_RELOADING = false;
  let PORTS_DRAIN = null; // { targetPorts, totalSecs, startedAt, tickId, pollId, checking }
  let PORTS_BANNER = null; // { kind: "drain"|"ready"|"timeout"|"error", ... }

  /* ---------------- Utilities ---------------- */

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[c]));
  }

  function fmtTime(ms) {
    if (!ms) return "-";
    try {
      const locale = getLang() === "en" ? "en-US" : "zh-CN";
      return new Date(Number(ms)).toLocaleString(locale, { hour12: false });
    } catch {
      return String(ms);
    }
  }

  function fmtBytes(n) {
    const v0 = Number(n || 0);
    if (!v0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let i = 0;
    let v = v0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return (i === 0 ? v : v.toFixed(1)) + " " + units[i];
  }

  function pad2(n) {
    return String(n).padStart(2, "0");
  }

  function fmtTimeCompact(ms) {
    const num = Number(ms || 0);
    if (!num || !Number.isFinite(num)) return "-";
    try {
      const d = new Date(num);
      if (Number.isNaN(d.getTime())) return String(ms);
      const nowD = new Date();
      const sameDay =
        d.getFullYear() === nowD.getFullYear() &&
        d.getMonth() === nowD.getMonth() &&
        d.getDate() === nowD.getDate();
      const hms = pad2(d.getHours()) + ":" + pad2(d.getMinutes()) + ":" + pad2(d.getSeconds());
      if (sameDay) return hms;
      return pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + " " + hms;
    } catch {
      return String(ms);
    }
  }

  function fmtIsoAndMs(ms) {
    const num = Number(ms || 0);
    if (!num) return "-";
    try {
      return new Date(num).toISOString() + " (" + num + ")";
    } catch {
      return String(ms);
    }
  }

  function shortId(id) {
    const s = String(id || "").trim();
    if (!s) return "";
    return "#" + s.slice(0, 8);
  }

  function renderShortIdPill(id) {
    if (!DIAG_MODE || !id) return "";
    return (
      '<button type="button" class="id-pill" data-action="copy-id" data-id="' +
      esc(id) +
      '" title="' +
      esc(id) +
      '">' +
      esc(shortId(id)) +
      "</button>"
    );
  }

  function renderClampedText(text, isErr) {
    const raw = String(text || "").trim();
    if (!raw) return "";
    const needToggle = raw.length > 72 || raw.includes("\n");
    return (
      '<div class="cell-clamp-wrap">' +
      '<div class="cell-clamp-3' + (isErr ? " is-err" : "") + '">' + esc(raw) + "</div>" +
      (needToggle
        ? '<button type="button" class="clamp-toggle-btn" data-action="toggle-clamp" aria-expanded="false">' + esc(t("diag.expandText")) + "</button>"
        : "") +
      "</div>"
    );
  }

  function parseStrictIpv4Client(s) {
    const parts = String(s || "").split(".");
    if (parts.length !== 4) return "";
    if (!parts.every((p) => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255)) return "";
    return parts.join(".");
  }

  function normalizeIpClient(ip) {
    const s = String(ip || "").trim();
    if (!s || s.length > 45) return "";
    if (s.includes(".") && !s.includes(":")) return parseStrictIpv4Client(s);
    if (s.includes(":")) {
      let lower = s.toLowerCase();
      if (lower.includes(".")) {
        const lastColon = lower.lastIndexOf(":");
        const v4Part = lower.slice(lastColon + 1);
        const validV4 = parseStrictIpv4Client(v4Part);
        if (!validV4) return "";
        const [a, b, c, d] = validV4.split(".").map(Number);
        lower = lower.slice(0, lastColon + 1) + ((a << 8) | b).toString(16) + ":" + ((c << 8) | d).toString(16);
      }
      const halves = lower.split("::");
      if (halves.length > 2) return "";
      const left = halves[0] ? halves[0].split(":") : [];
      const right = halves[1] ? halves[1].split(":") : [];
      const okG = (g) => /^[0-9a-f]{1,4}$/.test(g);
      if (!left.every(okG) || !right.every(okG)) return "";
      if (halves.length === 1 && left.length !== 8) return "";
      if (halves.length === 2 && left.length + right.length >= 8) return "";
      const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
      const groups = [
        ...left.map((g) => parseInt(g, 16)),
        ...Array(missing).fill(0),
        ...right.map((g) => parseInt(g, 16)),
      ];
      if (
        groups[0] === 0 &&
        groups[1] === 0 &&
        groups[2] === 0 &&
        groups[3] === 0 &&
        groups[4] === 0 &&
        groups[5] === 0xffff
      ) {
        return (groups[6] >> 8) + "." + (groups[6] & 0xff) + "." + (groups[7] >> 8) + "." + (groups[7] & 0xff);
      }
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
      const hex = groups.map((n) => n.toString(16));
      if (bestLen >= 2) {
        return hex.slice(0, bestStart).join(":") + "::" + hex.slice(bestStart + bestLen).join(":");
      }
      return hex.join(":");
    }
    return "";
  }

  function isPrivateOrLoopbackIp(normIp) {
    if (!normIp) return false;
    if (normIp.includes(".")) {
      const [a, b] = normIp.split(".").map(Number);
      if (a === 127 || a === 10 || a === 0) return true;
      if (a === 192 && b === 168) return true;
      if (a === 172 && b >= 16 && b <= 31) return true;
      if (a === 169 && b === 254) return true;
      if (a === 100 && b >= 64 && b <= 127) return true;
      return false;
    }
    const low = normIp.toLowerCase();
    return low === "::1" || low === "::" || /^f[cd][0-9a-f]{2}:/.test(low) || /^fe[89ab][0-9a-f]:/.test(low);
  }

  function summarizeSshKeys(raw) {
    const algoRe = /^(?:ssh-|ecdsa-sha2-|sk-ssh-|sk-ecdsa-)[a-z0-9@._-]+$/i;
    const b64Re = /^[A-Za-z0-9+/=]{16,}$/;
    const lines = String(raw || "")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => Boolean(l) && !l.startsWith("#"));
    const summaries = lines.map((line) => {
      const parts = line.split(/\s+/);
      let idx = -1;
      for (let i = 0; i < parts.length - 1; i++) {
        if (algoRe.test(parts[i]) && b64Re.test(parts[i + 1])) {
          idx = i;
          break;
        }
      }
      if (idx === -1) return "[unparsed-key-line]";
      const algo = parts[idx];
      const body = parts[idx + 1];
      return algo + " " + body.slice(0, 18) + (body.length > 18 ? "..." : "");
    });
    return { count: lines.length, summaries };
  }

  function buildSafeDrawerJson(kind, row, extra) {
    if (kind === "partner") {
      const keyInfo = summarizeSshKeys(row.ssh_public_keys);
      const rules = (extra?.rules || []).map((r) => ({
        id: r.id,
        virtual_path: r.virtual_path,
        s3_prefix: r.s3_prefix,
        permissions: r.permissions,
      }));
      return {
        id: row.id,
        username: row.username,
        note: row.note || "",
        enabled: Boolean(row.enabled),
        allowed_protocols: row.allowed_protocols || "",
        has_password: Boolean(row.has_password),
        ssh_public_keys_count: keyInfo.count,
        ssh_public_keys_summary: keyInfo.summaries,
        allowed_ips: row.allowed_ips || "",
        managed_by: row.managed_by || "manual",
        managed_env: row.managed_env || null,
        external_binding_id: row.external_binding_id || null,
        fencing_revision: Number(row.fencing_revision || 0),
        created_at: row.created_at || null,
        updated_at: row.updated_at || null,
        path_rules: rules,
      };
    }
    if (kind === "log") {
      return {
        id: row.id,
        created_at: row.created_at || null,
        protocol: row.protocol || "",
        username: row.username || "",
        action: row.action || "",
        status: row.status || "",
        remote_ip: row.remote_ip || "",
        path: row.path || "",
        size_bytes: Number(row.size_bytes || 0),
        detail: row.detail || "",
      };
    }
    if (kind === "job") {
      return {
        id: row.id,
        status: row.status || "",
        target_id: row.target_id || "",
        target_name: extra?.targetName || "",
        source_s3_key: row.source_s3_key || "",
        remote_filename: row.remote_filename || "",
        remote_subpath: row.remote_subpath || "",
        retry_count: Number(row.retry_count || 0),
        max_retries: Number(row.max_retries || 5),
        next_retry_at: row.status === "pending" ? (row.next_retry_at || null) : null,
        created_at: row.created_at || null,
        finished_at: row.finished_at || null,
        last_error: row.last_error || "",
      };
    }
    return {};
  }

  function renderDrawerTechSection(kind, row, extra) {
    const safeObj = buildSafeDrawerJson(kind, row, extra);
    const jsonText = JSON.stringify(safeObj, null, 2);
    LAST_DRAWER_JSON = jsonText;

    const kvRows = [];
    kvRows.push(
      '<div class="kv-row"><div class="kv-key">' + esc(t("diag.fieldId")) + '</div><div class="kv-val"><button type="button" class="id-pill" data-action="copy-id" data-id="' + esc(row.id || "") + '">' + esc(row.id || "-") + "</button></div></div>"
    );
    if (kind === "partner") {
      if (row.managed_env) {
        kvRows.push('<div class="kv-row"><div class="kv-key">' + esc(t("diag.fieldManagedEnv")) + '</div><div class="kv-val"><code>' + esc(row.managed_env) + "</code></div></div>");
      }
      if (row.external_binding_id) {
        kvRows.push('<div class="kv-row"><div class="kv-key">' + esc(t("diag.fieldBindingId")) + '</div><div class="kv-val"><code>' + esc(row.external_binding_id) + "</code></div></div>");
      }
      if (row.managed_by === "xshipping" || Number(row.fencing_revision || 0) > 0) {
        kvRows.push('<div class="kv-row"><div class="kv-key">' + esc(t("diag.fieldFencingRev")) + '</div><div class="kv-val num"><code>' + esc(row.fencing_revision || 0) + "</code></div></div>");
      }
    }
    if (row.created_at) {
      kvRows.push('<div class="kv-row"><div class="kv-key">' + esc(t("diag.fieldCreatedIso")) + '</div><div class="kv-val num"><code>' + esc(fmtIsoAndMs(row.created_at)) + "</code></div></div>");
    }
    if (row.updated_at) {
      kvRows.push('<div class="kv-row"><div class="kv-key">' + esc(t("diag.fieldUpdatedIso")) + '</div><div class="kv-val num"><code>' + esc(fmtIsoAndMs(row.updated_at)) + "</code></div></div>");
    }

    return (
      '<details class="advanced-box drawer-tech-box"' + (DIAG_MODE ? " open" : "") + ">" +
      "<summary>" + esc(t("diag.techSectionSummary")) + "</summary>" +
      '<div class="advanced-content">' +
      '<div class="kv-list">' + kvRows.join("") + "</div>" +
      '<div class="drawer-json-head">' +
      '<span class="drawer-json-title">' + esc(t("diag.jsonTitle")) + "</span>" +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="copy-drawer-json">' + esc(t("diag.copyJson")) + "</button>" +
      "</div>" +
      '<div class="drawer-json-warn">' + esc(t("diag.jsonSafeHint")) + "</div>" +
      '<pre class="code-block drawer-json-pre">' + esc(jsonText) + "</pre>" +
      "</div></details>"
    );
  }

  function syncDiagModeUi() {
    const btn = document.getElementById("diagModeBtn");
    if (btn) btn.setAttribute("aria-checked", DIAG_MODE ? "true" : "false");
    try {
      document.body.classList.toggle("diag-mode", DIAG_MODE);
    } catch {}
  }

  function mergeGatewayLive(payload) {
    if (!payload || payload.live_status === undefined) return;
    const prev = GATEWAY_LIVE || {};
    GATEWAY_LIVE = {
      reachable: payload.reachable !== undefined ? Boolean(payload.reachable) : payload.live_status !== "unreachable",
      ready: payload.ready !== undefined ? Boolean(payload.ready) : payload.live_status === "ready",
      draining: payload.draining !== undefined ? Boolean(payload.draining) : payload.live_status === "gateway_draining",
      live_status: String(payload.live_status || "unreachable"),
      live_verified: Boolean(payload.live_verified),
      live_users: typeof payload.live_users === "number" ? payload.live_users : (prev.live_users ?? null),
      live_bans: typeof payload.live_bans === "number" ? payload.live_bans : (prev.live_bans ?? null),
      passive_host: payload.passive_host !== undefined ? String(payload.passive_host || "") : (prev.passive_host || ""),
      started_at_ms: typeof payload.started_at_ms === "number" ? payload.started_at_ms : (prev.started_at_ms ?? null),
      uptime_secs: typeof payload.uptime_secs === "number" ? payload.uptime_secs : (prev.uptime_secs ?? null),
      drain_timeout_secs: typeof payload.drain_timeout_secs === "number" ? payload.drain_timeout_secs : (prev.drain_timeout_secs ?? null),
      connections: payload.connections || prev.connections || null,
      security: payload.security || prev.security || null,
      xshipping: payload.xshipping || prev.xshipping || null,
      xqueued: payload.xqueued !== undefined ? payload.xqueued : (prev.xqueued || null),
      checked_at: Number(payload.checked_at || Date.now()),
    };
  }

  function fmtUptime(secs) {
    const s = Math.max(0, Math.floor(Number(secs || 0)));
    if (s < 60) return s + "s";
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return d + "d " + h + "h";
    if (h > 0) return h + "h " + m + "m";
    return m + "m";
  }

  function evaluateGatewayHealthMode() {
    if (!GATEWAY_LIVE) return null;
    if (!GATEWAY_LIVE.reachable || GATEWAY_LIVE.live_status === "unreachable") return "error";
    if (GATEWAY_LIVE.draining || !GATEWAY_LIVE.ready || !GATEWAY_LIVE.live_verified) return "warn";
    const xq = GATEWAY_LIVE.xqueued;
    if (xq) {
      if ((xq.staging?.configured && !xq.staging?.enabled) || (xq.prod?.configured && !xq.prod?.enabled)) {
        return "warn";
      }
    }
    const notAfter = GATEWAY_LIVE.security?.ftps_cert_not_after_ms;
    if (typeof notAfter === "number" && notAfter > 0) {
      const daysLeft = Math.floor((notAfter - Date.now()) / 86_400_000);
      if (daysLeft <= 7) return "error";
      if (daysLeft <= 30) return "warn";
    }
    return "ok";
  }

  function syncUrlState() {
    try {
      const params = new URLSearchParams();
      if (CURRENT_TAB && CURRENT_TAB !== "partners") params.set("tab", CURRENT_TAB);
      const sub = ACTIVE_SUBTAB[CURRENT_TAB];
      if (sub) params.set("sub", sub);
      if (CURRENT_TAB === "security" && sub === "security-logs") {
        if (FILTERS.logsChip && FILTERS.logsChip !== "clean") params.set("lchip", FILTERS.logsChip);
        if (LOG_PAGER.protocol) params.set("lproto", LOG_PAGER.protocol);
        if (LOG_PAGER.range) params.set("lrange", LOG_PAGER.range);
        if (LOG_PAGER.q) params.set("lq", LOG_PAGER.q);
        if (LOG_PAGER.username) params.set("luser", LOG_PAGER.username);
        if (LOG_PAGER.remote_ip) params.set("lip", LOG_PAGER.remote_ip);
        if (LOG_PAGER.page > 1) params.set("lpage", String(LOG_PAGER.page));
      }
      const qs = params.toString();
      const nextUrl = location.pathname + (qs ? "?" + qs : "");
      if (typeof history !== "undefined" && typeof history.replaceState === "function") {
        history.replaceState(null, "", nextUrl);
      }
    } catch {}
  }

  function applyLogsChipState(chipVal) {
    const val = chipVal || "clean";
    FILTERS.logsChip = val;
    LOG_PAGER.status = "";
    LOG_PAGER.category = "";
    LOG_PAGER.exclude_scanner = false;
    if (val === "clean") {
      LOG_PAGER.exclude_scanner = true;
    } else if (val === "transfers") {
      LOG_PAGER.category = "transfers";
    } else if (val === "xshipping") {
      LOG_PAGER.category = "xshipping";
    } else if (val === "fail") {
      LOG_PAGER.status = "fail";
    } else if (val === "auth") {
      LOG_PAGER.category = "auth";
    } else if (val === "admin") {
      LOG_PAGER.category = "admin";
    }
  }

  function restoreUrlState() {
    try {
      const params = new URLSearchParams(location.search || "");
      const tab = params.get("tab");
      const sub = params.get("sub");
      if (tab && ["partners", "transfers", "security", "settings"].includes(tab)) {
        CURRENT_TAB = tab;
      }
      if (sub && ALL_SUBTABS.includes(sub)) {
        const ws = workspaceForSubtab(sub);
        CURRENT_TAB = ws;
        ACTIVE_SUBTAB[ws] = sub;
      }
      const lchip = params.get("lchip");
      if (lchip && ["clean", "transfers", "xshipping", "fail", "auth", "admin", "all"].includes(lchip)) {
        applyLogsChipState(lchip);
      } else {
        applyLogsChipState("clean");
      }
      const lproto = params.get("lproto") || "";
      if (["", "sftp", "ftps", "ftp", "xshipping", "delivery", "pull", "admin"].includes(lproto)) {
        LOG_PAGER.protocol = lproto;
      }
      const lrange = params.get("lrange") || "";
      if (["", "1h", "24h", "7d", "30d"].includes(lrange)) {
        LOG_PAGER.range = lrange;
      }
      LOG_PAGER.q = (params.get("lq") || "").trim().slice(0, 120);
      LOG_PAGER.username = (params.get("luser") || "").trim().slice(0, 120);
      LOG_PAGER.remote_ip = (params.get("lip") || "").trim().slice(0, 64);
      const lpage = parseInt(params.get("lpage") || "1", 10);
      if (Number.isFinite(lpage) && lpage > 1) LOG_PAGER.page = lpage;

      setActiveChip("logs", FILTERS.logsChip);
      const qEl = document.getElementById("logFilter");
      if (qEl) qEl.value = LOG_PAGER.q;
      const pEl = document.getElementById("logProtoFilter");
      if (pEl) pEl.value = LOG_PAGER.protocol;
      const rEl = document.getElementById("logRangeFilter");
      if (rEl) rEl.value = LOG_PAGER.range;
    } catch {}
  }

  function b64uToBuf(s) {
    const str = String(s || "");
    const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function bufToB64u(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function toast(text, type = "ok", durationMs) {
    const el = document.getElementById("toast");
    const txt = document.getElementById("toastText");
    if (!el || !txt) return;
    txt.textContent = String(text || "");
    el.className = "toast " + type;
    el.setAttribute("aria-hidden", "false");
    const closeBtn = document.getElementById("toastCloseBtn");
    if (closeBtn) closeBtn.tabIndex = 0;
    if (typeof el.showPopover === "function") {
      try {
        if (typeof el.hidePopover === "function") el.hidePopover();
      } catch {}
      try {
        el.showPopover();
      } catch {}
    }
    void el.offsetWidth;
    el.classList.add("show");
    clearTimeout(toastTimer);
    const ms = durationMs || (type === "err" ? 5500 : 3200);
    toastTimer = setTimeout(() => {
      hideToast();
    }, ms);
  }

  function hideToast() {
    clearTimeout(toastTimer);
    const el = document.getElementById("toast");
    if (!el) return;
    el.classList.remove("show");
    el.setAttribute("aria-hidden", "true");
    const closeBtn = document.getElementById("toastCloseBtn");
    if (closeBtn) closeBtn.tabIndex = -1;
    if (typeof el.hidePopover === "function") {
      try {
        el.hidePopover();
      } catch {}
    }
  }

  function copyText(text, successMsg) {
    const val = String(text ?? "");
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(val).then(
        () => toast(successMsg || t("common.copied"), "ok"),
        () => {
          toast(t("common.copyFailed"), "warn", 4500);
        }
      );
    } else {
      toast(t("common.copyFailed"), "warn", 4500);
    }
  }

  function setConnStatus(mode) {
    connMode = mode;
    const pill = document.getElementById("connStatusPill");
    const label = document.getElementById("connStatusText");
    if (!pill || !label) return;
    if (mode === "ok") {
      pill.className = "status-pill is-ok";
      label.textContent = t("conn.ok");
    } else if (mode === "error") {
      pill.className = "status-pill is-err";
      label.textContent = t("conn.error");
    } else if (mode === "warn") {
      pill.className = "status-pill is-warn";
      label.textContent = t("conn.retrying");
    } else {
      pill.className = "status-pill";
      label.textContent = t("conn.connecting");
    }
    pill.title = label.textContent;
  }

  function clearAdminPassField() {
    const el = document.getElementById("a_pass");
    if (el) {
      el.value = "";
      el.type = "password";
    }
    const tog = document.getElementById("toggleAdminPassBtn");
    if (tog) tog.textContent = t("btn.show");
  }

  async function withButtonBusy(btn, fn) {
    if (!btn) return fn();
    if (btn.disabled) return;
    btn.disabled = true;
    try {
      return await fn();
    } finally {
      if (btn.isConnected) btn.disabled = false;
    }
  }

  /* ---------------- Centralized API Layer & Safe Logout ---------------- */

  async function api(path, opts = {}) {
    let res;
    try {
      res = await fetch(path, {
        ...opts,
        credentials: "same-origin",
        headers: {
          "content-type": "application/json",
          ...(opts.headers || {}),
        },
      });
    } catch (e) {
      if (e && e.name === "AbortError") throw e;
      setConnStatus("error");
      const err = new Error(translateError(0, e?.message || "Failed to fetch"));
      err.status = 0;
      throw err;
    }

    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      setConnStatus("error");
      clearAdminPassField();
      wipeDialogMemory();
      if (!sessionExpiredHandled) {
        sessionExpiredHandled = true;
        toast(t("common.sessionExpired"), "warn", 4500);
        setTimeout(() => location.reload(), 650);
      }
      const err = new Error(translateError(401, data.error || "unauthorized"));
      err.status = 401;
      err.isAuthExpired = true;
      err.data = data;
      throw err;
    }

    if (!res.ok) {
      if (res.status === 429) {
        clearAdminPassField();
        wipeDialogMemory();
      }
      if (res.status >= 500) setConnStatus("error");
      const raw = data.error || ("HTTP " + res.status);
      const err = new Error(translateError(res.status, raw));
      err.status = res.status;
      err.raw = raw;
      err.data = data;
      throw err;
    }

    setConnStatus("ok");
    return data;
  }

  async function logout() {
    clearAdminPassField();
    wipeDialogMemory();
    const btn = document.getElementById("logoutBtn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = t("btn.loggingOut");
    }
    try {
      const res = await fetch("/api/logout", {
        method: "POST",
        credentials: "same-origin",
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        const reason = translateError(res.status, data.error || ("HTTP " + res.status));
        toast(t("common.logoutFailed", { reason }), "err", 6500);
        if (btn) {
          btn.disabled = false;
          btn.textContent = t("btn.logout");
        }
        return;
      }
      clearAdminPassField();
      location.reload();
    } catch (e) {
      const reason = translateError(0, e?.message || "Failed to fetch");
      toast(t("common.logoutFailed", { reason }), "err", 6500);
      if (btn) {
        btn.disabled = false;
        btn.textContent = t("btn.logout");
      }
    }
  }

  /* ---------------- Mobile Sidebar ---------------- */

  function openSidebar() {
    const sb = document.getElementById("sidebar");
    const bd = document.getElementById("sidebarBackdrop");
    const mb = document.getElementById("mobileMenuBtn");
    if (sb) sb.classList.add("open");
    if (bd) bd.classList.remove("hidden");
    if (mb) mb.setAttribute("aria-expanded", "true");
  }

  function closeSidebar() {
    const sb = document.getElementById("sidebar");
    const bd = document.getElementById("sidebarBackdrop");
    const mb = document.getElementById("mobileMenuBtn");
    if (sb) sb.classList.remove("open");
    if (bd) bd.classList.add("hidden");
    if (mb) mb.setAttribute("aria-expanded", "false");
  }

  /* ---------------- Native <dialog> Modals & Memory Hygiene ---------------- */

  function showModalError(msg) {
    const box = document.getElementById("modalError");
    if (!box) return;
    box.textContent = String(msg || "");
    box.classList.remove("hidden");
    try {
      box.scrollIntoView({ block: "nearest" });
    } catch {}
  }

  function clearModalError() {
    const box = document.getElementById("modalError");
    if (!box) return;
    box.textContent = "";
    box.classList.add("hidden");
  }

  function openDialog({ title, bodyHtml, submitLabel, cancelLabel, hideSubmit = false, hideCancel = false, triggerEl }) {
    const dlg = document.getElementById("appDialog");
    if (!dlg) return;
    DIALOG_SESSION_ID++;
    DIALOG_SUBMITTING = false;
    dialogTriggerEl = triggerEl || document.activeElement;
    const titleEl = document.getElementById("modalTitle");
    const bodyEl = document.getElementById("modalBody");
    const submitBtn = document.getElementById("modalSubmitBtn");
    const cancelBtn = document.getElementById("modalCancelBtn");
    const closeX = document.getElementById("modalCloseBtn");

    if (titleEl) titleEl.textContent = title || "";
    clearModalError();
    if (bodyEl) bodyEl.innerHTML = bodyHtml || "";
    if (submitBtn) {
      const label = submitLabel || t("btn.save");
      submitBtn.classList.toggle("hidden", Boolean(hideSubmit));
      submitBtn.disabled = false;
      submitBtn.textContent = label;
      submitBtn.dataset.defaultLabel = label;
    }
    if (cancelBtn) {
      cancelBtn.classList.toggle("hidden", Boolean(hideCancel));
      cancelBtn.disabled = false;
      cancelBtn.className = hideSubmit ? "btn btn-primary" : "btn btn-ghost";
      cancelBtn.textContent = cancelLabel || t("btn.cancel");
    }
    if (closeX) closeX.disabled = false;

    if (!dlg.open) {
      if (typeof dlg.showModal === "function") dlg.showModal();
      else dlg.setAttribute("open", "");
    }
  }

  function wipeDialogMemory() {
    const bodyEl = document.getElementById("modalBody");
    if (bodyEl) {
      bodyEl.querySelectorAll("input, textarea").forEach((el) => {
        el.value = "";
        if (el.tagName === "INPUT" && el.type === "text" && el.dataset.secret === "1") {
          el.type = "password";
        }
      });
      bodyEl.innerHTML = "";
    }
    clearModalError();
    EDIT_CONTEXT = null;
    PENDING_CREATED_USER = null;
    HANDOFF_DATA = null;
    usernameUserEdited = false;
  }

  function closeDialog(force = false) {
    if (DIALOG_SUBMITTING && !force) return;
    DIALOG_SESSION_ID++;
    DIALOG_SUBMITTING = false;
    const dlg = document.getElementById("appDialog");
    wipeDialogMemory();
    if (dlg && dlg.open) {
      if (typeof dlg.close === "function") dlg.close();
      else dlg.removeAttribute("open");
    }
    if (dialogTriggerEl && dialogTriggerEl.isConnected) {
      try {
        dialogTriggerEl.focus();
      } catch {}
    }
    dialogTriggerEl = null;
  }

  const ConfirmDialog = {
    open({ title, desc, extraHtml = "", confirmLabel, danger = true, triggerEl }) {
      const dlg = document.getElementById("confirmDialog");
      if (!dlg) return Promise.resolve(false);
      if (confirmResolver) {
        const prev = confirmResolver;
        confirmResolver = null;
        prev(false);
      }
      confirmTriggerEl = triggerEl || document.activeElement;
      const titleEl = document.getElementById("confirmTitle");
      const descEl = document.getElementById("confirmDesc");
      const extraEl = document.getElementById("confirmExtra");
      const okBtn = document.getElementById("confirmOkBtn");
      const cancelBtn = document.getElementById("confirmCancelBtn");

      if (titleEl) titleEl.textContent = title || t("btn.confirm");
      if (descEl) descEl.textContent = desc || "";
      if (extraEl) {
        extraEl.innerHTML = extraHtml || "";
        extraEl.classList.toggle("hidden", !extraHtml);
      }
      if (okBtn) {
        okBtn.textContent = confirmLabel || t("btn.confirm");
        okBtn.className = danger ? "btn btn-danger-solid" : "btn btn-primary";
      }
      if (cancelBtn) cancelBtn.textContent = t("btn.cancel");

      if (!dlg.open) {
        if (typeof dlg.showModal === "function") dlg.showModal();
        else dlg.setAttribute("open", "");
      }
      return new Promise((resolve) => {
        confirmResolver = resolve;
      });
    },

    resolve(result) {
      const dlg = document.getElementById("confirmDialog");
      const extraEl = document.getElementById("confirmExtra");
      if (extraEl) {
        extraEl.innerHTML = "";
        extraEl.classList.add("hidden");
      }
      if (dlg && dlg.open) {
        if (typeof dlg.close === "function") dlg.close();
        else dlg.removeAttribute("open");
      }
      const fn = confirmResolver;
      confirmResolver = null;
      if (confirmTriggerEl && confirmTriggerEl.isConnected) {
        try {
          confirmTriggerEl.focus();
        } catch {}
      }
      confirmTriggerEl = null;
      if (fn) fn(Boolean(result));
    },
  };

  function openConfirm(opts) {
    return ConfirmDialog.open(opts);
  }

  function resolveConfirm(result) {
    return ConfirmDialog.resolve(result);
  }

  function renderConfirmDeleteBtn({ action, id, extraAttrs = "", label, solid = false }) {
    const cls = solid ? "btn btn-danger-solid btn-sm" : "btn btn-danger btn-sm";
    return (
      '<button type="button" class="' + cls + '" aria-haspopup="dialog" data-confirm-dialog="ConfirmDialog" data-action="' +
      esc(action) + '" data-id="' + esc(id) + '"' + (extraAttrs ? " " + extraAttrs : "") + ">" +
      esc(label || t("btn.delete")) + "</button>"
    );
  }

  /* ---------------- Right-Side Detail Drawer ---------------- */

  function openDrawer({ title, sub, bodyHtml, footHtml = "", context, triggerEl, preserveFocus = false, preserveScroll = false }) {
    if (!preserveFocus || !drawerTriggerEl) {
      drawerTriggerEl = triggerEl || document.activeElement;
    }
    DRAWER_CONTEXT = context || null;
    const titleEl = document.getElementById("drawerTitle");
    const subEl = document.getElementById("drawerSub");
    const bodyEl = document.getElementById("drawerBody");
    const footEl = document.getElementById("drawerFoot");
    const bd = document.getElementById("drawerBackdrop");
    const dr = document.getElementById("detailDrawer");
    const prevScrollTop = preserveScroll && bodyEl ? bodyEl.scrollTop : 0;
    const activeEl = document.activeElement;
    const prevFocusKey =
      preserveFocus && dr && activeEl && dr.contains(activeEl) && activeEl.dataset?.action
        ? { action: activeEl.dataset.action, id: activeEl.dataset.id || "" }
        : null;

    if (titleEl) titleEl.textContent = title || "";
    if (subEl) {
      subEl.textContent = sub || "";
      subEl.classList.toggle("hidden", !sub);
    }
    if (bodyEl) {
      bodyEl.innerHTML = bodyHtml || "";
      if (preserveScroll) bodyEl.scrollTop = prevScrollTop;
    }
    if (footEl) {
      footEl.innerHTML = footHtml || "";
      footEl.classList.toggle("hidden", !footHtml);
    }
    if (bd) bd.classList.remove("hidden");
    const appRoot = document.getElementById("appRoot");
    if (appRoot) appRoot.inert = true;
    if (dr) {
      dr.classList.remove("hidden");
      void dr.offsetWidth;
      dr.classList.add("open");
      dr.setAttribute("aria-hidden", "false");
      const focusEscaped = !dr.contains(document.activeElement);
      if (!preserveFocus || focusEscaped) {
        let targetFocus = null;
        if (prevFocusKey) {
          const candidates = dr.querySelectorAll("[data-action]");
          for (const el of candidates) {
            if (el.dataset.action === prevFocusKey.action && (el.dataset.id || "") === prevFocusKey.id && !el.disabled) {
              targetFocus = el;
              break;
            }
          }
        }
        const fallbackBtn = targetFocus || document.getElementById("drawerCloseBtn");
        if (fallbackBtn) {
          try {
            fallbackBtn.focus();
          } catch {}
        }
      }
    }
  }

  function closeDrawer() {
    const bd = document.getElementById("drawerBackdrop");
    const dr = document.getElementById("detailDrawer");
    const subEl = document.getElementById("drawerSub");
    const bodyEl = document.getElementById("drawerBody");
    const footEl = document.getElementById("drawerFoot");
    const appRoot = document.getElementById("appRoot");
    if (appRoot) appRoot.inert = false;
    if (bd) bd.classList.add("hidden");
    if (dr) {
      dr.classList.remove("open");
      dr.classList.add("hidden");
      dr.setAttribute("aria-hidden", "true");
    }
    if (subEl) {
      subEl.textContent = "";
      subEl.classList.add("hidden");
    }
    if (bodyEl) bodyEl.innerHTML = "";
    if (footEl) {
      footEl.innerHTML = "";
      footEl.classList.add("hidden");
    }
    DRAWER_CONTEXT = null;
    if (drawerTriggerEl && drawerTriggerEl.isConnected) {
      try {
        drawerTriggerEl.focus();
      } catch {}
    }
    drawerTriggerEl = null;
  }

  function refreshOpenDrawer() {
    if (!DRAWER_CONTEXT) return;
    if (DRAWER_CONTEXT.kind === "partner") {
      const exists = STATE.users.find((x) => x.id === DRAWER_CONTEXT.id);
      if (exists) openPartnerDrawer(exists.id, drawerTriggerEl, { preserveFocus: true, preserveScroll: true });
      else closeDrawer();
    } else if (DRAWER_CONTEXT.kind === "log") {
      const exists =
        STATE.logs.find((x) => x.id === DRAWER_CONTEXT.id) ||
        STATE.mftLogs.find((x) => x.id === DRAWER_CONTEXT.id);
      if (exists) openLogDrawer(exists.id, drawerTriggerEl, { preserveFocus: true, preserveScroll: true });
      else closeDrawer();
    } else if (DRAWER_CONTEXT.kind === "job") {
      const exists = STATE.jobs.find((x) => x.id === DRAWER_CONTEXT.id);
      if (exists) openJobDrawer(exists.id, drawerTriggerEl, { preserveFocus: true, preserveScroll: true });
      else closeDrawer();
    } else if (DRAWER_CONTEXT.kind === "pull-history") {
      const exists = STATE.pulls.find((x) => x.id === DRAWER_CONTEXT.id);
      if (exists) openPullHistoryDrawer(exists.id, drawerTriggerEl, { preserveFocus: true, preserveScroll: true });
      else closeDrawer();
    }
  }

  /* ---------------- Navigation & Workspaces ---------------- */

  function workspaceForSubtab(subtab) {
    const s = String(subtab || "");
    if (s.startsWith("partners-")) return "partners";
    if (s.startsWith("transfers-")) return "transfers";
    if (s.startsWith("security-")) return "security";
    if (s.startsWith("settings-")) return "settings";
    return "partners";
  }

  function setQuickGuideOpen(isOpen, persist = false) {
    const panel = document.getElementById("quickGuidePanel");
    const btn = document.getElementById("guideToggleBtn");
    const openBool = Boolean(isOpen);
    if (panel) panel.classList.toggle("hidden", !openBool);
    if (btn) btn.setAttribute("aria-expanded", openBool ? "true" : "false");
    if (persist) {
      try {
        localStorage.setItem(GUIDE_STORAGE_KEY, openBool ? "1" : "0");
      } catch {}
    }
  }

  function syncQuickGuideDefault(usersLoaded = false) {
    let saved = null;
    try {
      saved = localStorage.getItem(GUIDE_STORAGE_KEY);
    } catch {}
    if (saved === "1") {
      setQuickGuideOpen(true, false);
    } else if (saved === "0") {
      setQuickGuideOpen(false, false);
    } else if (usersLoaded) {
      // Auto-expand only for true first-time onboarding (0 partners verified)
      setQuickGuideOpen(STATE.users.length === 0, false);
    }
  }

  function syncWorkspaceDom() {
    const tabs = ["partners", "transfers", "security", "settings"];
    document.querySelectorAll("[data-tab]").forEach((btn) => {
      const active = btn.dataset.tab === CURRENT_TAB;
      btn.classList.toggle("active", active);
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });

    tabs.forEach((ws) => {
      const el = document.getElementById("ws-" + ws);
      if (el) el.classList.toggle("hidden", ws !== CURRENT_TAB);
    });

    const activeSub = ACTIVE_SUBTAB[CURRENT_TAB];
    document.querySelectorAll("[data-subtab]").forEach((btn) => {
      const sub = btn.dataset.subtab;
      const ws = workspaceForSubtab(sub);
      const isSelected = sub === ACTIVE_SUBTAB[ws];
      btn.classList.toggle("active", isSelected);
      btn.setAttribute("aria-selected", isSelected ? "true" : "false");
    });

    ALL_SUBTABS.forEach((sub) => {
      const ws = workspaceForSubtab(sub);
      const sec = document.getElementById("sec-" + sub);
      if (sec) sec.classList.toggle("hidden", sub !== ACTIVE_SUBTAB[ws]);
    });

    const titleMap = {
      partners: t("ws.partners"),
      transfers: t("ws.transfers"),
      security: t("ws.security"),
      settings: t("ws.settings"),
    };
    const titleEl = document.getElementById("pageTitle");
    if (titleEl) titleEl.textContent = titleMap[CURRENT_TAB] || t("ws.partners");

    if (CURRENT_TAB === "settings" && activeSub === "settings-ports") {
      if (!FW_LOADED) {
        loadFirewallRules(false);
      }
    }
  }

  function switchWorkspace(tab, subtabOverride) {
    const prevTab = CURRENT_TAB;
    const prevSub = ACTIVE_SUBTAB[prevTab];
    const nextTab = ["partners", "transfers", "security", "settings"].includes(tab) ? tab : "partners";
    const nextSub = subtabOverride || ACTIVE_SUBTAB[nextTab];

    if (prevSub === "settings-admin" && (nextTab !== "settings" || nextSub !== "settings-admin")) {
      clearAdminPassField();
    }

    const enteringPorts =
      nextTab === "settings" &&
      nextSub === "settings-ports" &&
      !(prevTab === "settings" && prevSub === "settings-ports");

    CURRENT_TAB = nextTab;
    ACTIVE_SUBTAB[nextTab] = nextSub;
    syncWorkspaceDom();
    syncUrlState();
    if (enteringPorts && DIAG_MODE) {
      const fwDetails = document.getElementById("fwRulesDetails");
      if (fwDetails) fwDetails.open = true;
    }
    closeSidebar();
  }

  function switchSubtab(subtab) {
    const ws = workspaceForSubtab(subtab);
    switchWorkspace(ws, subtab);
  }

  /* ---------------- Data Fetching ---------------- */

  async function loadFirewallRules(showToast = false) {
    try {
      const gp = await api("/api/gateway-ports?include_firewall=1&probe_live=1");
      FW_LOADED = true;
      if (gp?.ports) GATEWAY_PORTS = gp.ports;
      STATE.portsInfo = gp || null;
      mergeGatewayLive(gp);
      renderPortsPanel();
      renderEndpoints();
      if (showToast) toast(t("ports.fwRefreshed"), "ok");
    } catch (e) {
      if (!e.isAuthExpired && showToast) {
        toast(t("common.actionFailed", { reason: e.message }), "err");
      }
    }
  }

  async function reloadGatewayNow(triggerBtn = null) {
    if (PORTS_DRAIN || PORTS_RELOADING) return;
    PORTS_RELOADING = true;
    const btn = triggerBtn || document.getElementById("reloadGatewayBtn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = t("ports.reloading");
    }
    try {
      const res = await api("/api/gateway-ports/reload", { method: "POST" });
      if (res?.ports) GATEWAY_PORTS = res.ports;
      mergeGatewayLive(res);
      renderPortsPanel();
      renderEndpoints();
      if (res?.live_verified === true) {
        toast(
          t("ports.reloadOk", {
            users: res.live_users ?? "-",
            bans: res.live_bans ?? "-",
          }),
          "ok",
          4800
        );
      } else if (res?.live_status === "mismatch") {
        toast(t("ports.reloadMismatch", { status: res.live_status }), "warn", 5200);
      } else {
        toast(t("ports.reloadUnreachable", { status: res?.live_status || "unreachable" }), "warn", 5200);
      }
    } catch (e) {
      if (!e.isAuthExpired) {
        toast(t("common.actionFailed", { reason: e.message }), "err");
      }
    } finally {
      PORTS_RELOADING = false;
      const curBtn = document.getElementById("reloadGatewayBtn") || btn;
      if (curBtn && curBtn.isConnected) {
        curBtn.disabled = Boolean(PORTS_DRAIN);
        curBtn.textContent = t("ports.reloadBtn");
      }
    }
  }

  async function refreshGatewayStatus(showToast = false) {
    try {
      const gs = await api("/api/gateway-status");
      if (gs?.ports) GATEWAY_PORTS = gs.ports;
      mergeGatewayLive(gs);
      renderOpsCockpit();
      renderPortsPanel();
      renderEndpoints();
      const gwMode = evaluateGatewayHealthMode();
      if (gwMode) setConnStatus(gwMode);
      if (showToast) toast(t("common.dataRefreshed"), "ok");
    } catch (e) {
      if (!e.isAuthExpired && showToast) {
        toast(t("common.loadFailed", { reason: e.message }), "err");
      }
    }
  }

  async function refreshAll(showToast = false) {
    setConnStatus("connecting");
    try {
      const logQs = buildLogQueryString({ includeSummary: true });
      // Probe auth first so an expired session never fires 12 concurrent invalid-cookie requests
      const aa = await api("/api/admin-auth");
      STATE.adminAuth = aa || null;
      const results = await Promise.allSettled([
        api("/api/users"),
        api("/api/path-rules"),
        api("/api/targets"),
        api("/api/routes"),
        api("/api/pulls"),
        api("/api/jobs"),
        api("/api/audit-logs?" + logQs),
        api("/api/ip-bans"),
        api("/api/gateway-ports"),
        api("/api/passkeys"),
        api("/api/gateway-status"),
        api("/api/audit-logs?category=xshipping&page=1&page_size=50"),
      ]);
      const authExpired = results.some((res) => res.status === "rejected" && res.reason?.isAuthExpired);
      if (authExpired) return;

      const [rU, rR, rTg, rRt, rP, rJ, rL, rB, rGp, rPk, rGs, rMft] = results;
      if (rU.status === "fulfilled") STATE.users = rU.value.users || [];
      if (rR.status === "fulfilled") STATE.rules = rR.value.path_rules || [];
      if (rTg.status === "fulfilled") STATE.targets = rTg.value.targets || [];
      if (rRt.status === "fulfilled") STATE.routes = rRt.value.routes || [];
      if (rP.status === "fulfilled") STATE.pulls = rP.value.pulls || [];
      if (rJ.status === "fulfilled") STATE.jobs = rJ.value.jobs || [];
      if (rL.status === "fulfilled") {
        const l = rL.value;
        STATE.logs = l.logs || [];
        LOG_PAGER.total = Number(l.total ?? STATE.logs.length);
        if (typeof l.grand_total === "number") LOG_PAGER.grand_total = l.grand_total;
        else if (!LOG_PAGER.grand_total) LOG_PAGER.grand_total = LOG_PAGER.total;
        LOG_PAGER.page = Number(l.page || 1);
        LOG_PAGER.total_pages = Number(l.total_pages || 1);
        if (l.summary_24h) STATE.logsSummary24h = l.summary_24h;
      }
      if (rB.status === "fulfilled") {
        const b = rB.value;
        STATE.bans = b.bans || [];
        STATE.bansTotal = Number(b.total ?? STATE.bans.length);
        STATE.bansTruncated = Boolean(b.truncated);
        STATE.viewerIp = String(b.viewer_ip || "");
      }
      if (rGp.status === "fulfilled") {
        const gp = rGp.value;
        if (gp?.ports) GATEWAY_PORTS = gp.ports;
        STATE.portsInfo = gp || null;
      }
      if (rPk.status === "fulfilled") STATE.passkeys = rPk.value.passkeys || [];
      if (rGs.status === "fulfilled") {
        if (rGs.value?.ports) GATEWAY_PORTS = rGs.value.ports;
        mergeGatewayLive(rGs.value);
      }
      if (rMft.status === "fulfilled") {
        STATE.mftLogs = rMft.value.logs || [];
        STATE.mftTotal = Number(rMft.value.total ?? STATE.mftLogs.length);
      }

      const failedCount = results.filter((res) => res.status === "rejected").length;
      renderAll();
      syncQuickGuideDefault(rU.status === "fulfilled");
      refreshOpenDrawer();
      const gwHealth = evaluateGatewayHealthMode();
      if (failedCount > 0) {
        setConnStatus("warn");
        toast(t("common.partialLoadWarn", { failed: failedCount, total: results.length }), "warn", 5500);
      } else if (gwHealth && gwHealth !== "ok") {
        setConnStatus(gwHealth);
        if (showToast) toast(t("common.dataRefreshed"), "ok");
      } else {
        setConnStatus("ok");
        if (showToast) toast(t("common.dataRefreshed"), "ok");
      }
    } catch (e) {
      if (!e.isAuthExpired) {
        toast(t("common.loadFailed", { reason: e.message }), "err");
      }
    }
  }

  async function refreshView(subtab, showToast = false, triggerBtn = null) {
    const target = subtab || ACTIVE_SUBTAB[CURRENT_TAB];
    const btn = triggerBtn || null;
    const btnLabel = btn ? btn.querySelector(".btn-label") : null;
    if (showToast && btn) {
      btn.disabled = true;
      if (btnLabel) btnLabel.textContent = t("btn.refreshing");
      else btn.textContent = t("btn.refreshing");
    }
    try {
      if (target === "partners-accounts" || target === "partners-rules") {
        const [u, r] = await Promise.all([api("/api/users"), api("/api/path-rules")]);
        STATE.users = u.users || [];
        STATE.rules = r.path_rules || [];
      } else if (target === "transfers-mft") {
        const mft = await api("/api/audit-logs?category=xshipping&page=1&page_size=50");
        STATE.mftLogs = mft.logs || [];
        STATE.mftTotal = Number(mft.total ?? STATE.mftLogs.length);
      } else if (target === "transfers-targets") {
        const tg = await api("/api/targets");
        STATE.targets = tg.targets || [];
      } else if (target === "transfers-routes") {
        const [rt, u, tg] = await Promise.all([api("/api/routes"), api("/api/users"), api("/api/targets")]);
        STATE.routes = rt.routes || [];
        STATE.users = u.users || [];
        STATE.targets = tg.targets || [];
      } else if (target === "transfers-pulls") {
        const [p, tg] = await Promise.all([api("/api/pulls"), api("/api/targets")]);
        STATE.pulls = p.pulls || [];
        STATE.targets = tg.targets || [];
      } else if (target === "transfers-jobs") {
        const [j, tg] = await Promise.all([api("/api/jobs"), api("/api/targets")]);
        STATE.jobs = j.jobs || [];
        STATE.targets = tg.targets || [];
      } else if (target === "security-logs") {
        const ok = await fetchLogsPage({ includeSummary: true });
        if (ok && showToast) toast(t("common.dataRefreshed"), "ok");
        return;
      } else if (target === "security-bans") {
        const b = await api("/api/ip-bans");
        STATE.bans = b.bans || [];
        STATE.bansTotal = Number(b.total ?? STATE.bans.length);
        STATE.bansTruncated = Boolean(b.truncated);
        STATE.viewerIp = String(b.viewer_ip || STATE.viewerIp || "");
      } else if (target === "settings-admin") {
        const [aa, pk] = await Promise.all([api("/api/admin-auth"), api("/api/passkeys")]);
        STATE.adminAuth = aa || null;
        STATE.passkeys = pk.passkeys || [];
      } else if (target === "settings-ports") {
        const gp = await api("/api/gateway-ports?include_firewall=1&probe_live=1");
        FW_LOADED = true;
        if (gp?.ports) GATEWAY_PORTS = gp.ports;
        STATE.portsInfo = gp || null;
        mergeGatewayLive(gp);
      } else {
        await refreshAll(showToast);
        return;
      }
      renderAll();
      refreshOpenDrawer();
      if (showToast) toast(t("common.dataRefreshed"), "ok");
    } catch (e) {
      if (!e.isAuthExpired) {
        toast(t("common.loadFailed", { reason: e.message }), "err");
      }
    } finally {
      if (showToast && btn && btn.isConnected) {
        btn.disabled = false;
        if (btnLabel) btnLabel.textContent = t("btn.refresh");
        else btn.textContent = t("btn.refresh");
      }
    }
  }

  function computeRangeSinceMs(rangeVal) {
    const now = Date.now();
    if (rangeVal === "1h") return now - 3_600_000;
    if (rangeVal === "24h") return now - 86_400_000;
    if (rangeVal === "7d") return now - 7 * 86_400_000;
    if (rangeVal === "30d") return now - 30 * 86_400_000;
    return 0;
  }

  function buildLogQueryString(opts = {}) {
    const params = new URLSearchParams({
      page: String(LOG_PAGER.page),
      page_size: String(LOG_PAGER.page_size),
    });
    if (LOG_PAGER.q) params.set("q", LOG_PAGER.q);
    if (LOG_PAGER.username) params.set("username", LOG_PAGER.username);
    if (LOG_PAGER.remote_ip) params.set("remote_ip", LOG_PAGER.remote_ip);
    if (LOG_PAGER.status) params.set("status", LOG_PAGER.status);
    if (LOG_PAGER.protocol) params.set("protocol", LOG_PAGER.protocol);
    if (LOG_PAGER.category) params.set("category", LOG_PAGER.category);
    if (LOG_PAGER.exclude_scanner) params.set("exclude_scanner", "1");
    const sinceMs = computeRangeSinceMs(LOG_PAGER.range);
    if (sinceMs > 0) params.set("since_ms", String(sinceMs));
    if (opts.includeSummary) params.set("include_summary", "1");
    if (opts.format) params.set("format", opts.format);
    return params.toString();
  }

  async function fetchLogsPage(opts = {}) {
    const seq = ++logReqSeq;
    if (logAbortCtrl) {
      try {
        logAbortCtrl.abort();
      } catch {}
    }
    const ctrl = typeof AbortController === "function" ? new AbortController() : null;
    logAbortCtrl = ctrl;
    LOG_PAGER.loading = true;
    syncUrlState();
    renderLogs();
    try {
      const wantSummary = Boolean(opts.includeSummary) || !STATE.logsSummary24h;
      const l = await api("/api/audit-logs?" + buildLogQueryString({ includeSummary: wantSummary }), ctrl ? { signal: ctrl.signal } : {});
      if (seq !== logReqSeq) return false; // Discard stale out-of-order response
      LOG_PAGER.loading = false;
      STATE.logs = l.logs || [];
      LOG_PAGER.total = Number(l.total || 0);
      if (typeof l.grand_total === "number") LOG_PAGER.grand_total = l.grand_total;
      LOG_PAGER.page = Number(l.page || 1);
      LOG_PAGER.total_pages = Number(l.total_pages || 1);
      if (l.summary_24h) STATE.logsSummary24h = l.summary_24h;
      renderCounts();
      renderLogs();
      renderOpsCockpit();
      if (DRAWER_CONTEXT?.kind === "log") refreshOpenDrawer();
      return true;
    } catch (e) {
      if (e && e.name === "AbortError") return false;
      if (seq !== logReqSeq) return false;
      LOG_PAGER.loading = false;
      renderLogs();
      if (!e.isAuthExpired) {
        toast(t("common.loadFailed", { reason: e.message }), "err");
      }
      return false;
    }
  }

  /* ---------------- Helpers for Protocols, Rules, Empty States ---------------- */

  function getUserRules(userId) {
    return STATE.rules.filter((r) => r.user_id === userId);
  }

  function buildProtocolLines(user) {
    const protos = String(user?.allowed_protocols || "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const lines = [];
    const uname = String(user?.username || "");
    if (protos.includes("sftp") && GATEWAY_PORTS.sftp_enabled) {
      lines.push("SFTP: " + GATEWAY_HOST + ":" + GATEWAY_PORTS.sftp_port + "  (sftp -P " + GATEWAY_PORTS.sftp_port + " " + uname + "@" + GATEWAY_HOST + ")");
    }
    if (protos.includes("ftps") && GATEWAY_PORTS.ftp_enabled) {
      lines.push("FTPS: ftps://" + GATEWAY_HOST + ":" + GATEWAY_PORTS.ftp_port);
    }
    if (protos.includes("ftp") && GATEWAY_PORTS.ftp_enabled) {
      lines.push("FTP: ftp://" + GATEWAY_HOST + ":" + GATEWAY_PORTS.ftp_port);
    }
    return lines;
  }

  function formatFoldersForHandoff(rules) {
    return (rules || []).map((r) => ({
      virtual_path: String(r.virtual_path || "/"),
      perms: String(r.permissions || "")
        .split(",")
        .map((p) => p.trim())
        .filter(Boolean),
    }));
  }

  function renderEmptyRow(colspan, titleKey, descKey, ctaAction, ctaKey, isFiltered, resetGroup) {
    if (isFiltered) {
      return (
        '<tr><td colspan="' + colspan + '" class="empty">' +
        '<div class="empty-title">' + esc(t(titleKey)) + "</div>" +
        (resetGroup
          ? '<div class="empty-actions"><button type="button" class="btn btn-ghost btn-sm" data-action="reset-filter" data-group="' + esc(resetGroup) + '">' + esc(t("btn.reset")) + "</button></div>"
          : "") +
        "</td></tr>"
      );
    }
    return (
      '<tr><td colspan="' + colspan + '" class="empty">' +
      '<div class="empty-title">' + esc(t(titleKey)) + "</div>" +
      (descKey ? '<div class="empty-desc">' + esc(t(descKey)) + "</div>" : "") +
      (ctaAction && ctaKey
        ? '<div class="empty-actions"><button type="button" class="btn btn-primary btn-sm" data-action="' + esc(ctaAction) + '">' + esc(t(ctaKey)) + "</button></div>"
        : "") +
      "</td></tr>"
    );
  }

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = String(val ?? "");
  }

  /* ---------------- Renderers ---------------- */

  function renderEndpoints() {
    setText(
      "epSftpCode",
      GATEWAY_PORTS.sftp_enabled ? GATEWAY_HOST + ":" + GATEWAY_PORTS.sftp_port : t("ports.serviceOff")
    );
    setText(
      "epFtpCode",
      GATEWAY_PORTS.ftp_enabled ? GATEWAY_HOST + ":" + GATEWAY_PORTS.ftp_port : t("ports.serviceOff")
    );
  }

  function renderCounts() {
    const activePartners = STATE.users.filter((x) => x.enabled).length;
    const attentionJobs = STATE.jobs.filter((x) => x.status === "failed" || x.status === "pending" || x.status === "running").length;
    const failedJobs = STATE.jobs.filter((x) => x.status === "failed").length;
    const activeBans = STATE.bansTotal || STATE.bans.length;

    setText("cnt-partners", STATE.users.length);
    setText("cnt-transfers", failedJobs > 0 ? failedJobs : STATE.targets.length);
    setText("cnt-security", activeBans);

    const cntTransfersEl = document.getElementById("cnt-transfers");
    if (cntTransfersEl) {
      cntTransfersEl.classList.toggle("nav-badge-danger", failedJobs > 0);
      cntTransfersEl.title = failedJobs > 0 ? t("jobs.chipFailed") + ": " + failedJobs : t("kpi.targets") + ": " + STATE.targets.length;
    }
    const cntSecEl = document.getElementById("cnt-security");
    if (cntSecEl) cntSecEl.classList.remove("nav-badge-danger");

    setText("cnt-users", STATE.users.length);
    setText("cnt-rules", STATE.rules.length);
    setText("cnt-mft", STATE.mftTotal || STATE.mftLogs.length);
    setText("cnt-targets", STATE.targets.length);
    setText("cnt-routes", STATE.routes.length);
    setText("cnt-pulls", STATE.pulls.length);
    setText("cnt-jobs", STATE.jobs.length);
    setText("cnt-logs", LOG_PAGER.grand_total || LOG_PAGER.total);
    setText("cnt-bans", activeBans);
    setText("cnt-passkeys", STATE.passkeys.length);
    setText("cnt-ports", STATE.portsInfo?.managed_rules ? STATE.portsInfo.managed_rules.length : "·");

    const failBadge = document.getElementById("cnt-jobs-fail");
    if (failBadge) {
      failBadge.textContent = String(failedJobs);
      failBadge.classList.toggle("hidden", failedJobs === 0);
    }

    setText("kpi-partners", activePartners + " / " + STATE.users.length);
    setText("kpi-transfers", STATE.targets.length);
    setText("kpi-jobs-fail", attentionJobs);
    setText("kpi-bans", activeBans);

    const kpiJobsEl = document.getElementById("kpi-jobs-fail");
    if (kpiJobsEl) kpiJobsEl.classList.toggle("is-danger", failedJobs > 0);
    const kpiBansEl = document.getElementById("kpi-bans");
    if (kpiBansEl) kpiBansEl.classList.remove("is-danger");
  }

  function renderXqueuedEnvSummaryBadge(envLabel, snap) {
    if (!snap) {
      return '<span class="badge badge-gray">' + esc(envLabel + ": " + t("ops.xqUnprobed")) + "</span>";
    }
    if (!snap.configured) {
      return '<span class="badge badge-gray">' + esc(envLabel + ": " + t("ops.xqUnconfigured")) + "</span>";
    }
    if (snap.enabled) {
      return '<span class="badge badge-ok">' + esc(envLabel + ": " + t("ops.xqEnabled")) + "</span>";
    }
    return '<span class="badge badge-warn">' + esc(envLabel + ": " + t("ops.xqDisabled", { reason: snap.disabled_reason || "disabled" })) + "</span>";
  }

  function renderOpsCockpit() {
    const el = document.getElementById("opsCockpit");
    if (!el) return;
    const gl = GATEWAY_LIVE;

    // Tile 1: Gateway Runtime
    let gwBadge = '<span class="badge badge-gray">' + esc(t("ports.liveUnchecked")) + "</span>";
    let gwSub = "";
    if (gl) {
      if (!gl.reachable || gl.live_status === "unreachable") {
        gwBadge = '<span class="badge badge-err">' + esc(t("ops.gwUnreachable")) + "</span>";
      } else if (gl.draining) {
        gwBadge = '<span class="badge badge-warn">' + esc(t("ops.gwDraining")) + "</span>";
      } else if (!gl.ready) {
        gwBadge = '<span class="badge badge-warn">' + esc(t("ops.gwNotReady")) + "</span>";
      } else if (!gl.live_verified) {
        gwBadge = '<span class="badge badge-warn">' + esc(t("ports.liveMismatch")) + "</span>";
      } else {
        gwBadge = '<span class="badge badge-ok">' + esc(t("ops.gwOnline")) + "</span>";
      }
      const parts = [];
      if (typeof gl.uptime_secs === "number") parts.push(esc(t("ops.gwUptime", { time: fmtUptime(gl.uptime_secs) })));
      if (gl.connections) {
        parts.push(esc(t("ops.gwConns", { proto: gl.connections.protocol_active ?? 0, https: gl.connections.https_active ?? 0 })));
      }
      if (gl.passive_host) parts.push(esc(t("ops.gwPassive", { host: gl.passive_host })));
      gwSub = parts.join(" · ");
    }

    // Tile 2: SSH Fingerprint + TLS Cert Expiry + Self-Loop Guard
    const fp = gl?.security?.sftp_host_key_sha256 || "";
    const fpShort = fp.length > 30 ? fp.slice(0, 27) + "..." : fp;
    const fpHtml = fp
      ? '<button type="button" class="ops-fp-btn" data-action="copy-self-ssh-fp" data-fp="' + esc(fp) + '" title="' + esc(t("ops.sshFpCopyTip") + " · " + fp) + '">' + esc(fpShort) + "</button>"
      : '<span class="badge badge-gray">' + esc(t("ops.sshFpMissing")) + "</span>";
    let certBadge = '<span class="badge badge-gray">' + esc(t("ops.certUnknown")) + "</span>";
    const notAfter = gl?.security?.ftps_cert_not_after_ms;
    const certCn = gl?.security?.ftps_cert_subject || GATEWAY_HOST;
    if (typeof notAfter === "number" && notAfter > 0) {
      const daysLeft = Math.floor((notAfter - Date.now()) / 86_400_000);
      if (daysLeft <= 0) {
        certBadge = '<span class="badge badge-err" title="' + esc(fmtTime(notAfter)) + '">' + esc(t("ops.certExpired", { cn: certCn })) + "</span>";
      } else {
        const cls = daysLeft <= 7 ? "badge-err" : (daysLeft <= 30 ? "badge-warn" : "badge-ok");
        certBadge = '<span class="badge ' + cls + '" title="' + esc(fmtTime(notAfter)) + '">' + esc(t("ops.certDays", { days: daysLeft, cn: certCn })) + "</span>";
      }
    }
    const selfGuardText = gl?.security
      ? t("ops.selfGuard", {
        ips: gl.security.self_ips_count ?? 0,
        tls: gl.security.self_tls_cert_guard ? t("ops.selfGuardTls") : "",
      })
      : "";

    // Tile 3: xqueued Dual-Env Status
    const xq = gl?.xqueued || null;
    const xqStg = xq?.staging || null;
    const xqPrd = xq?.prod || null;
    const xqQueueLine = xq?.queue ? esc(t("ops.xqQueueName", { name: xq.queue })) : "";
    const xqActiveSnap = xqStg?.enabled ? xqStg : (xqPrd?.enabled ? xqPrd : (xqStg || xqPrd));
    const xqCountsLine = xqActiveSnap
      ? esc(t("ops.xqCounts", {
        ok: xqActiveSnap.published_ok ?? 0,
        fail: xqActiveSnap.published_failed ?? 0,
        drop: xqActiveSnap.dropped_full ?? 0,
        inflight: xqActiveSnap.in_flight ?? 0,
      }))
      : "";

    // Tile 4: Xshipping Capacity + 24h Pulse
    const xs = gl?.xshipping || null;
    const memUsed = Number(xs?.memory_used_bytes || 0);
    const memLimit = Number(xs?.memory_budget_bytes || 0);
    const memPct = memLimit > 0 ? Math.min(100, Math.round((memUsed / memLimit) * 100)) : 0;
    const memCls = memPct >= 85 ? "is-danger" : (memPct >= 65 ? "is-warn" : "");
    const memLine = memLimit > 0
      ? esc(t("ops.memUsage", { used: fmtBytes(memUsed), limit: fmtBytes(memLimit) }))
      : esc(t("ports.liveUnchecked"));
    const sum24 = STATE.logsSummary24h;
    const pulseLine = sum24
      ? esc(t("ops.pulse24h", { ok: sum24.transfers_ok ?? 0, fail: sum24.transfers_fail ?? 0, scan: sum24.scanner_denied ?? 0 }))
      : "";

    el.innerHTML =
      '<div class="ops-tile">' +
      '<div class="ops-tile-head"><span>' + esc(t("ops.gwCardTitle")) + '</span><button type="button" class="btn btn-ghost btn-sm" data-action="probe-gateway-status">' + esc(t("ops.probeNow")) + "</button></div>" +
      '<div class="ops-tile-main">' + gwBadge + "</div>" +
      '<div class="ops-tile-sub num">' + (gwSub || esc(t("ports.liveUnchecked"))) + "</div>" +
      "</div>" +
      '<div class="ops-tile">' +
      '<div class="ops-tile-head"><span>' + esc(t("ops.secCardTitle")) + "</span></div>" +
      '<div class="ops-tile-main">' + fpHtml + "</div>" +
      '<div class="ops-tile-sub">' + certBadge + (selfGuardText ? "<span>" + esc(selfGuardText) + "</span>" : "") + "</div>" +
      "</div>" +
      '<div class="ops-tile">' +
      '<div class="ops-tile-head"><span>' + esc(t("ops.xqCardTitle")) + '</span><span class="mono">' + xqQueueLine + "</span></div>" +
      '<div class="ops-tile-main">' + renderXqueuedEnvSummaryBadge("Staging", xqStg) + renderXqueuedEnvSummaryBadge("Prod", xqPrd) + "</div>" +
      '<div class="ops-tile-sub num">' + (xqCountsLine || esc(t("ops.xqUnprobed"))) + "</div>" +
      "</div>" +
      '<div class="ops-tile">' +
      '<div class="ops-tile-head"><span>' + esc(t("ops.capCardTitle")) + "</span></div>" +
      '<div class="ops-tile-main num">' + memLine + "</div>" +
      (memLimit > 0 ? '<progress class="ops-meter ' + memCls + '" value="' + memPct + '" max="100" aria-label="' + esc(t("ops.capCardTitle")) + '"></progress>' : "") +
      '<div class="ops-tile-sub num">' + (pulseLine || "") + "</div>" +
      "</div>";
  }

  function renderUsers() {
    const tbody = document.getElementById("tb-users");
    if (!tbody) return;
    const q = FILTERS.usersSearch.trim().toLowerCase();
    const type = FILTERS.usersType;

    const rulesByUser = {};
    STATE.rules.forEach((r) => {
      if (!rulesByUser[r.user_id]) rulesByUser[r.user_id] = [];
      rulesByUser[r.user_id].push(r);
    });

    const list = STATE.users.filter((x) => {
      const isManaged = x.managed_by === "xshipping";
      if (type === "manual" && isManaged) return false;
      if (type === "xshipping" && !isManaged) return false;
      if (!q) return true;
      const folderText = (rulesByUser[x.id] || []).map((r) => String(r.virtual_path || "") + " " + String(r.s3_prefix || "")).join(" ");
      const hay = (String(x.username || "") + " " + String(x.note || "") + " " + String(x.allowed_protocols || "") + " " + String(x.external_binding_id || "") + " " + folderText).toLowerCase();
      return hay.includes(q);
    });

    // Apply column sorting
    const dirMul = USERS_SORT.dir === "asc" ? 1 : -1;
    list.sort((a, b) => {
      const f = USERS_SORT.field;
      if (f === "username") {
        return String(a.username || "").localeCompare(String(b.username || "")) * dirMul;
      }
      if (f === "enabled") {
        return (Number(Boolean(a.enabled)) - Number(Boolean(b.enabled))) * dirMul;
      }
      if (f === "last_activity_at") {
        return (Number(a.last_activity_at || 0) - Number(b.last_activity_at || 0)) * dirMul;
      }
      return (Number(a.created_at || 0) - Number(b.created_at || 0)) * dirMul;
    });
    ["username", "enabled", "last_activity_at"].forEach((col) => {
      const ind = document.getElementById("sort-users-" + col);
      if (ind) ind.textContent = USERS_SORT.field === col ? (USERS_SORT.dir === "asc" ? "↑" : "↓") : "";
    });

    if (!list.length) {
      const isFiltered = STATE.users.length > 0;
      tbody.innerHTML = renderEmptyRow(
        7,
        isFiltered ? "partners.emptyFiltered" : "partners.empty",
        isFiltered ? "" : "partners.emptyDesc",
        "open-new-partner",
        "cta.newPartner",
        isFiltered,
        "users"
      );
      return;
    }

    tbody.innerHTML = list
      .map((x) => {
        const isManaged = x.managed_by === "xshipping";
        const uRules = rulesByUser[x.id] || [];
        const protos = String(x.allowed_protocols || "")
          .split(",")
          .map((p) => p.trim())
          .filter(Boolean);
        const ips = String(x.allowed_ips || "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        const hasPass = Boolean(x.has_password);
        const hasKey = Boolean(String(x.ssh_public_keys || "").trim());
        const missingCredWarn = Boolean(x.enabled) && !hasPass && !hasKey;
        const authLabel = hasPass && hasKey
          ? t("partners.authBoth")
          : hasPass
            ? t("partners.authPass")
            : hasKey
              ? t("partners.authKey")
              : t("partners.authNone");
        const authHtml = missingCredWarn
          ? '<span class="badge badge-warn" title="' + esc(t("partners.credWarnTip")) + '">' + esc(t("partners.credWarnBadge")) + "</span>"
          : '<div class="cell-main">' + esc(authLabel) + "</div>";
        const ipsHtml = ips.length
          ? '<div class="meta-chip-row">' +
            ips
              .slice(0, 2)
              .map((ipVal) => '<button type="button" class="ip-pill" data-action="copy-ip" data-ip="' + esc(ipVal) + '" title="' + esc(ipVal) + '">' + esc(ipVal) + "</button>")
              .join("") +
            (ips.length > 2
              ? '<button type="button" class="ip-more-btn" data-action="open-partner-drawer" data-id="' + esc(x.id) + '" title="' + esc(ips.join(", ")) + '">' + esc(t("diag.moreIps", { n: ips.length - 2 })) + "</button>"
              : "") +
            "</div>"
          : '<div class="cell-sub">' + esc(t("partners.ipAny")) + "</div>";

        let foldersHtml = '<span class="cell-sub">' + esc(t("partners.noFolders")) + "</span>";
        if (uRules.length) {
          const pills = uRules.slice(0, 2).map((r) => {
            const rawPerms = String(r.permissions || "")
              .split(",")
              .map((p) => p.trim())
              .filter(Boolean);
            const pBadges = rawPerms.map((p) => '<span class="badge badge-gray">' + esc(humanPerm(p)) + "</span>").join("");
            const s3Clean = String(r.s3_prefix || "").replace(/^\/+/, "");
            return (
              '<div>' +
              '<span class="folder-pill"><code>' + esc(r.virtual_path || "/") + "</code></span>" +
              (pBadges ? '<div class="perm-chip-row">' + pBadges + "</div>" : "") +
              (s3Clean ? '<span class="s3-inline-path" title="sftp/' + esc(s3Clean) + '">→ sftp/' + esc(s3Clean) + "</span>" : "") +
              "</div>"
            );
          });
          if (uRules.length > 2) {
            pills.push('<span class="badge badge-gray">' + esc(t("partners.moreFolders", { n: uRules.length - 2 })) + "</span>");
          }
          foldersHtml = '<div class="folder-pill-list">' + pills.join("") + "</div>";
        }

        const primaryName = String(x.note || "").trim() || String(x.username || "");
        const managedBadge = isManaged
          ? ' <span class="badge badge-warn">' + esc(t("partners.xshippingBadge")) + (x.managed_env ? " · " + esc(x.managed_env) : "") + "</span>"
          : "";
        const diagMetaHtml =
          DIAG_MODE && (x.external_binding_id || Number(x.fencing_revision || 0) > 0)
            ? '<div class="diag-meta-line" title="' + esc((x.external_binding_id || "") + " rev=" + Number(x.fencing_revision || 0)) + '">' +
              (x.external_binding_id ? "bind:" + esc(x.external_binding_id) + " " : "") +
              "rev:" + esc(x.fencing_revision || 0) +
              "</div>"
            : "";
        const idPill = renderShortIdPill(x.id);
        const lastActiveHtml = x.last_activity_at
          ? '<div class="cell-main num" title="' + esc(fmtTime(x.last_activity_at)) + '">' + esc(fmtTimeCompact(x.last_activity_at)) + "</div>"
          : '<span class="cell-sub">' + esc(t("partners.neverActive")) + "</span>";

        return (
          "<tr>" +
          '<td><div class="cell-main">' + esc(primaryName) + managedBadge + '</div><div class="cell-sub"><code>' + esc(x.username || "") + "</code>" + (idPill ? " " + idPill : "") + "</div>" + diagMetaHtml + "</td>" +
          '<td class="nowrap"><span class="badge ' + (x.enabled ? "badge-ok" : "badge-err") + '">' + esc(x.enabled ? t("common.enabled") : t("common.disabled")) + "</span></td>" +
          '<td class="nowrap">' + (protos.length ? protos.map((p) => '<span class="badge badge-blue">' + esc(p.toUpperCase()) + "</span>").join(" ") : '<span class="cell-sub">-</span>') + "</td>" +
          "<td>" + foldersHtml + "</td>" +
          "<td>" + authHtml + ipsHtml + "</td>" +
          '<td class="nowrap">' + lastActiveHtml + "</td>" +
          '<td class="nowrap"><div class="row-actions">' +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="copy-conn" data-id="' + esc(x.id) + '">' + esc(t("btn.copyConn")) + "</button>" +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="open-partner-drawer" data-id="' + esc(x.id) + '">' + esc(isManaged ? t("btn.view") : t("btn.manage")) + "</button>" +
          "</div></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function renderMftLogs() {
    const tbody = document.getElementById("tb-mft");
    if (!tbody) return;
    const q = FILTERS.mftSearch.trim().toLowerCase();
    const list = STATE.mftLogs.filter((x) => {
      if (!q) return true;
      const hay = (String(x.username || "") + " " + String(x.action || "") + " " + String(x.path || "") + " " + String(x.detail || "") + " " + String(x.status || "")).toLowerCase();
      return hay.includes(q);
    });
    if (!list.length) {
      const isFiltered = STATE.mftLogs.length > 0;
      tbody.innerHTML = renderEmptyRow(7, "mft.empty", isFiltered ? "" : "mft.emptyDesc", null, null, isFiltered, isFiltered ? "mft" : null);
      return;
    }
    tbody.innerHTML = list
      .map((x) => {
        const isOk = x.status === "ok";
        const sizeNum = Number(x.size_bytes || 0);
        const sizeText = sizeNum > 0 ? fmtBytes(sizeNum) : "-";
        const actionLabel = humanAction(x.action) + (DIAG_MODE && x.action ? " · " + x.action : "");
        const statusLabel = humanStatus(x.status) + (DIAG_MODE && x.status ? " · " + x.status : "");
        return (
          "<tr>" +
          '<td class="nowrap num">' + esc(fmtTime(x.created_at)) + "</td>" +
          '<td class="nowrap"><span class="badge badge-warn">' + esc(x.username || "-") + "</span></td>" +
          '<td class="nowrap">' + esc(actionLabel) + "</td>" +
          '<td><div class="cell-main"><code>' + esc(x.path || "-") + "</code></div>" + (x.detail ? renderClampedText(x.detail, !isOk) : "") + "</td>" +
          '<td class="nowrap num">' + esc(sizeText) + "</td>" +
          '<td class="nowrap"><span class="badge ' + (isOk ? "badge-ok" : "badge-err") + '">' + esc(statusLabel) + "</span></td>" +
          '<td class="nowrap"><button type="button" class="btn btn-ghost btn-sm" data-action="open-log-drawer" data-id="' + esc(x.id) + '">' + esc(t("btn.view")) + "</button></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function renderRules() {
    const tbody = document.getElementById("tb-rules");
    if (!tbody) return;
    const userMap = {};
    STATE.users.forEach((u) => { userMap[u.id] = u; });
    const q = FILTERS.rulesSearch.trim().toLowerCase();

    const list = STATE.rules.filter((x) => {
      if (!q) return true;
      const u = userMap[x.user_id];
      const hay = (String(u?.username || "") + " " + String(u?.note || "") + " " + String(x.virtual_path || "") + " " + String(x.s3_prefix || "") + " " + String(x.permissions || "")).toLowerCase();
      return hay.includes(q);
    });

    if (!list.length) {
      const isFiltered = STATE.rules.length > 0;
      tbody.innerHTML = renderEmptyRow(
        5,
        "rules.empty",
        isFiltered ? "" : "rules.emptyDesc",
        "open-new-rule",
        "cta.newRule",
        isFiltered,
        "rules"
      );
      return;
    }

    tbody.innerHTML = list
      .map((x) => {
        const owner = userMap[x.user_id];
        const isManaged = owner && owner.managed_by === "xshipping";
        const perms = String(x.permissions || "")
          .split(",")
          .map((p) => p.trim())
          .filter(Boolean);
        const s3Clean = String(x.s3_prefix || "").replace(/^\/+/, "");
        const actionsHtml = isManaged
          ? '<button type="button" class="btn btn-ghost btn-sm" data-action="open-partner-drawer" data-id="' + esc(x.user_id) + '">' + esc(t("btn.view")) + "</button>"
          : '<button type="button" class="btn btn-ghost btn-sm" data-action="edit-rule" data-id="' + esc(x.id) + '">' + esc(t("btn.edit")) + "</button>" +
            renderConfirmDeleteBtn({ action: "del-rule", id: x.id });
        return (
          "<tr>" +
          '<td><div class="cell-main">' + esc(owner?.username || x.user_id) + (isManaged ? ' <span class="badge badge-warn">' + esc(t("partners.xshippingBadge")) + "</span>" : "") + "</div>" + (owner?.note ? '<div class="cell-sub">' + esc(owner.note) + "</div>" : "") + "</td>" +
          '<td class="nowrap"><code>' + esc(x.virtual_path || "") + "</code></td>" +
          '<td><code>sftp/' + esc(s3Clean) + "</code></td>" +
          "<td>" + perms.map((p) => '<span class="badge badge-gray">' + esc(humanPerm(p)) + "</span>").join(" ") + "</td>" +
          '<td class="nowrap"><div class="row-actions">' + actionsHtml + "</div></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function renderTargets() {
    const tbody = document.getElementById("tb-targets");
    if (!tbody) return;
    const q = FILTERS.targetsSearch.trim().toLowerCase();
    const list = STATE.targets.filter((x) => {
      if (!q) return true;
      const hay = (String(x.name || "") + " " + String(x.host || "") + " " + String(x.username || "") + " " + String(x.protocol || "")).toLowerCase();
      return hay.includes(q);
    });

    if (!list.length) {
      const isFiltered = STATE.targets.length > 0;
      tbody.innerHTML = renderEmptyRow(
        6,
        "targets.empty",
        isFiltered ? "" : "targets.emptyDesc",
        "open-new-target",
        "cta.newTarget",
        isFiltered,
        "targets"
      );
      return;
    }

    tbody.innerHTML = list
      .map((x) => {
        const protoLower = String(x.protocol || "sftp").toLowerCase();
        const proto = protoLower.toUpperCase();
        const hasPass = Boolean(x.has_password);
        const hasKey = Boolean(x.has_ssh_key);
        const authBadgeText = hasPass && hasKey
          ? t("targets.authBoth")
          : hasPass
            ? t("targets.authPass")
            : hasKey
              ? t("targets.authKey")
              : t("targets.authNone");
        const fpRaw = String(x.ssh_host_key_fingerprint || "").trim();
        const fpShort = fpRaw.length > 22 ? fpRaw.slice(0, 19) + "..." : fpRaw;
        const fpHtml =
          protoLower === "sftp"
            ? (fpRaw
              ? '<button type="button" class="fp-pill" data-action="copy-fp" data-fp="' + esc(fpRaw) + '" title="' + esc(t("targets.fpCopyTip") + " · " + fpRaw) + '">' + esc(fpShort) + "</button>"
              : '<span class="badge badge-warn">' + esc(t("targets.fpMissing")) + "</span>")
            : "";
        const tempBadge = x.use_temp_suffix
          ? '<span class="badge badge-gray">' + esc(t("targets.tempRename")) + "</span>"
          : "";
        const idPill = renderShortIdPill(x.id);
        return (
          "<tr>" +
          '<td><div class="cell-main">' + esc(x.name || "") + "</div>" + (idPill ? '<div class="meta-chip-row">' + idPill + "</div>" : "") + "</td>" +
          '<td class="nowrap"><span class="badge ' + (x.enabled ? "badge-ok" : "badge-err") + '">' + esc(x.enabled ? t("common.enabled") : t("common.disabled")) + "</span></td>" +
          '<td class="nowrap"><span class="badge badge-blue">' + esc(proto) + "</span>" + (tempBadge ? '<div class="meta-chip-row">' + tempBadge + "</div>" : "") + "</td>" +
          '<td><div class="nowrap num"><code>' + esc(x.host || "") + ":" + esc(x.port || "") + "</code></div>" + (fpHtml ? '<div class="meta-chip-row">' + fpHtml + "</div>" : "") + "</td>" +
          '<td><div class="cell-main">' + esc(x.username || "") + ' <span class="badge badge-gray">' + esc(authBadgeText) + '</span></div><div class="cell-sub"><code>' + esc(x.remote_dir || "/") + "</code></div></td>" +
          '<td class="nowrap"><div class="row-actions">' +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="edit-target" data-id="' + esc(x.id) + '">' + esc(t("btn.edit")) + "</button>" +
          '<button type="button" class="btn btn-ghost btn-sm"' + (x.enabled ? ' aria-haspopup="dialog"' : "") + ' data-action="toggle-target" data-id="' + esc(x.id) + '" data-next="' + (x.enabled ? "0" : "1") + '">' + esc(x.enabled ? t("btn.disable") : t("btn.enable")) + "</button>" +
          renderConfirmDeleteBtn({ action: "del-target", id: x.id }) +
          "</div></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function renderRoutes() {
    const tbody = document.getElementById("tb-routes");
    if (!tbody) return;
    const userMap = {};
    STATE.users.forEach((u) => { userMap[u.id] = u; });
    const targetMap = {};
    STATE.targets.forEach((tg) => { targetMap[tg.id] = tg; });
    const q = FILTERS.routesSearch.trim().toLowerCase();

    const list = STATE.routes.filter((x) => {
      if (!q) return true;
      const srcName = x.source_user_id === "*" ? t("routes.anyAccount") : String(userMap[x.source_user_id]?.username || x.source_user_id || "");
      const tgName = String(targetMap[x.target_id]?.name || x.target_id || "");
      const hay = (String(x.name || "") + " " + srcName + " " + String(x.source_path_prefix || "") + " " + String(x.filename_glob || "") + " " + tgName).toLowerCase();
      return hay.includes(q);
    });

    if (!list.length) {
      const isFiltered = STATE.routes.length > 0;
      tbody.innerHTML = renderEmptyRow(
        6,
        "routes.empty",
        isFiltered ? "" : "routes.emptyDesc",
        "open-new-route",
        "cta.newRoute",
        isFiltered,
        "routes"
      );
      return;
    }

    tbody.innerHTML = list
      .map((x) => {
        const srcUser = userMap[x.source_user_id];
        const srcLabel = x.source_user_id === "*"
          ? t("routes.anyAccount")
          : (srcUser && srcUser.managed_by === "xshipping"
            ? t("partners.xshippingTag", { username: srcUser.username })
            : String(srcUser?.username || x.source_user_id || ""));
        const tgName = targetMap[x.target_id]?.name || x.target_id;
        const globLabel = !x.filename_glob || x.filename_glob === "*" ? t("routes.allFiles") : x.filename_glob;
        return (
          "<tr>" +
          '<td><div class="cell-main">' + esc(x.name || "") + "</div></td>" +
          '<td class="nowrap"><span class="badge ' + (x.enabled ? "badge-ok" : "badge-err") + '">' + esc(x.enabled ? t("common.enabled") : t("common.disabled")) + "</span></td>" +
          "<td>" + esc(srcLabel) + "</td>" +
          '<td><div class="cell-main"><code>' + esc(x.source_path_prefix || "/") + '</code></div><div class="cell-sub">' + esc(globLabel) + "</div></td>" +
          '<td><span class="badge badge-blue">' + esc(tgName) + "</span>" + (x.target_subpath ? '<div class="cell-sub"><code>' + esc(x.target_subpath) + "</code></div>" : "") + "</td>" +
          '<td class="nowrap"><div class="row-actions">' +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="edit-route" data-id="' + esc(x.id) + '">' + esc(t("btn.edit")) + "</button>" +
          '<button type="button" class="btn btn-ghost btn-sm"' + (x.enabled ? ' aria-haspopup="dialog"' : "") + ' data-action="toggle-route" data-id="' + esc(x.id) + '" data-next="' + (x.enabled ? "0" : "1") + '">' + esc(x.enabled ? t("btn.disable") : t("btn.enable")) + "</button>" +
          renderConfirmDeleteBtn({ action: "del-route", id: x.id }) +
          "</div></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function renderPulls() {
    const tbody = document.getElementById("tb-pulls");
    if (!tbody) return;
    const targetMap = {};
    STATE.targets.forEach((tg) => { targetMap[tg.id] = tg; });
    const q = FILTERS.pullsSearch.trim().toLowerCase();

    const list = STATE.pulls.filter((x) => {
      if (!q) return true;
      const tgName = String(targetMap[x.target_id]?.name || x.target_id || "");
      const hay = (String(x.name || "") + " " + tgName + " " + String(x.remote_dir || "") + " " + String(x.s3_prefix || "")).toLowerCase();
      return hay.includes(q);
    });

    if (!list.length) {
      const isFiltered = STATE.pulls.length > 0;
      tbody.innerHTML = renderEmptyRow(
        6,
        "pulls.empty",
        isFiltered ? "" : "pulls.emptyDesc",
        "open-new-pull",
        "cta.newPull",
        isFiltered,
        "pulls"
      );
      return;
    }

    const nowMs = Date.now();
    tbody.innerHTML = list
      .map((x) => {
        const tgName = targetMap[x.target_id]?.name || x.target_id;
        const s3Clean = String(x.s3_prefix || "").replace(/^\/+/, "");
        const nextRunMs = Number(x.next_run_at || 0);
        let nextHtml = "";
        if (!x.enabled) {
          nextHtml = '<div class="cell-sub">' + esc(t("pulls.nextPaused")) + "</div>";
        } else if (nextRunMs > 0) {
          if (nextRunMs < nowMs - 60000) {
            nextHtml = '<div class="cell-sub next-run-overdue" title="' + esc(fmtTime(nextRunMs)) + '">' + esc(t("pulls.nextOverdue")) + "</div>";
          } else if (nextRunMs <= nowMs) {
            nextHtml = '<div class="cell-sub">' + esc(t("pulls.nextDue")) + "</div>";
          } else {
            nextHtml = '<div class="cell-sub num" title="' + esc(fmtTime(nextRunMs)) + '">' + esc(t("pulls.nextAt", { time: fmtTimeCompact(nextRunMs) })) + "</div>";
          }
        }
        const lastInfo = x.last_error
          ? renderClampedText(x.last_error, true)
          : '<div class="cell-sub">' + esc(x.last_run_at ? fmtTime(x.last_run_at) : t("pulls.neverRun")) + "</div>";
        const idPill = renderShortIdPill(x.id);
        return (
          "<tr>" +
          '<td><div class="cell-main">' + esc(x.name || "") + "</div>" + (x.delete_after_pull || idPill ? '<div class="meta-chip-row">' + (x.delete_after_pull ? '<span class="badge badge-warn">' + esc(t("pulls.deleteTag")) + "</span>" : "") + idPill + "</div>" : "") + "</td>" +
          '<td class="nowrap"><span class="badge ' + (x.enabled ? "badge-ok" : "badge-err") + '">' + esc(x.enabled ? t("common.enabled") : t("common.disabled")) + "</span></td>" +
          '<td><span class="badge badge-blue">' + esc(tgName) + "</span></td>" +
          '<td><div class="cell-main"><code>' + esc(x.remote_dir || "/") + "</code> → <code>sftp/" + esc(s3Clean) + '</code></div><div class="cell-sub">' + esc(x.filename_glob || "*") + "</div></td>" +
          '<td class="num"><div class="cell-main">' + esc(humanInterval(x.interval_secs)) + "</div>" + nextHtml + lastInfo + "</td>" +
          '<td class="nowrap"><div class="row-actions">' +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="open-pull-history" data-id="' + esc(x.id) + '">' + esc(t("pulls.historyBtn")) + "</button>" +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="run-pull" data-id="' + esc(x.id) + '">' + esc(t("pulls.runNow")) + "</button>" +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="edit-pull" data-id="' + esc(x.id) + '">' + esc(t("btn.edit")) + "</button>" +
          '<button type="button" class="btn btn-ghost btn-sm"' + (x.enabled ? ' aria-haspopup="dialog"' : "") + ' data-action="toggle-pull" data-id="' + esc(x.id) + '" data-next="' + (x.enabled ? "0" : "1") + '">' + esc(x.enabled ? t("btn.disable") : t("btn.enable")) + "</button>" +
          renderConfirmDeleteBtn({ action: "del-pull", id: x.id }) +
          "</div></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function renderJobs() {
    const tbody = document.getElementById("tb-jobs");
    if (!tbody) return;
    const targetMap = {};
    STATE.targets.forEach((tg) => { targetMap[tg.id] = tg; });
    const q = FILTERS.jobsSearch.trim().toLowerCase();
    const st = FILTERS.jobsStatus;

    const list = STATE.jobs.filter((x) => {
      if (st === "failed" && x.status !== "failed") return false;
      if (st === "pending" && x.status !== "pending" && x.status !== "running") return false;
      if (st === "success" && x.status !== "success") return false;
      if (!q) return true;
      const tgName = String(targetMap[x.target_id]?.name || x.target_id || "");
      const hay = (String(x.remote_filename || "") + " " + String(x.source_s3_key || "") + " " + tgName + " " + String(x.last_error || "")).toLowerCase();
      return hay.includes(q);
    });

    if (!list.length) {
      const isFiltered = STATE.jobs.length > 0;
      tbody.innerHTML = renderEmptyRow(
        6,
        "jobs.empty",
        isFiltered ? "" : "jobs.emptyDesc",
        "open-new-job",
        "cta.newJob",
        isFiltered,
        "jobs"
      );
      return;
    }

    const nowMs = Date.now();
    tbody.innerHTML = list
      .map((x) => {
        const cls = x.status === "success" ? "badge-ok" : (x.status === "failed" ? "badge-err" : "badge-warn");
        const tgName = targetMap[x.target_id]?.name || x.target_id;
        const canRetry = x.status === "failed" || x.status === "pending";
        const nextRetryMs = Number(x.next_retry_at || 0);
        const nextRetryHtml =
          x.status === "pending" && nextRetryMs > 0
            ? '<div class="cell-sub num" title="' + esc(fmtTime(nextRetryMs)) + '">' +
              esc(nextRetryMs <= nowMs ? t("jobs.nextRetryDue") : t("jobs.nextRetryAt", { time: fmtTimeCompact(nextRetryMs) })) +
              "</div>"
            : "";
        const subpathHtml = x.remote_subpath
          ? '<div class="cell-sub">' + esc(t("jobs.subpathLabel", { subpath: x.remote_subpath })) + "</div>"
          : "";
        const idPill = renderShortIdPill(x.id);
        const statusLabel = humanStatus(x.status) + (DIAG_MODE && x.status ? " · " + x.status : "");
        return (
          "<tr>" +
          '<td class="nowrap"><span class="badge ' + cls + '">' + esc(statusLabel) + "</span>" + (idPill ? '<div class="meta-chip-row">' + idPill + "</div>" : "") + "</td>" +
          '<td><div class="cell-main">' + esc(x.remote_filename || "-") + '</div><div class="cell-sub"><code>' + esc(x.source_s3_key || "") + "</code></div>" + subpathHtml + "</td>" +
          '<td><span class="badge badge-blue">' + esc(tgName) + "</span></td>" +
          '<td><div class="cell-main num">' + esc(t("jobs.retryCount", { n: x.retry_count || 0 })) + " (" + esc(x.retry_count || 0) + "/" + esc(x.max_retries || 5) + ")</div>" + nextRetryHtml + (x.last_error ? renderClampedText(x.last_error, true) : "") + "</td>" +
          '<td class="nowrap num">' + esc(fmtTime(x.created_at)) + "</td>" +
          '<td class="nowrap"><div class="row-actions">' +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="open-job-drawer" data-id="' + esc(x.id) + '">' + esc(t("btn.view")) + "</button>" +
          (canRetry ? '<button type="button" class="btn btn-ghost btn-sm" data-action="retry-job" data-id="' + esc(x.id) + '">' + esc(t("btn.retry")) + "</button>" : "") +
          "</div></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function renderLogActiveFilters() {
    const bar = document.getElementById("logActiveFilters");
    if (!bar) return;
    const pills = [];
    if (LOG_PAGER.username) {
      pills.push(
        '<span class="exact-filter-pill">' +
        esc(t("logs.exactUserTag", { val: LOG_PAGER.username })) +
        '<button type="button" class="exact-filter-clear" data-action="clear-log-exact" data-field="username" aria-label="' + esc(t("logs.clearExact")) + '">×</button>' +
        "</span>"
      );
    }
    if (LOG_PAGER.remote_ip) {
      pills.push(
        '<span class="exact-filter-pill">' +
        esc(t("logs.exactIpTag", { val: LOG_PAGER.remote_ip })) +
        '<button type="button" class="exact-filter-clear" data-action="clear-log-exact" data-field="remote_ip" aria-label="' + esc(t("logs.clearExact")) + '">×</button>' +
        "</span>"
      );
    }
    if (LOG_PAGER.protocol) {
      pills.push(
        '<span class="exact-filter-pill">' +
        esc("protocol=" + LOG_PAGER.protocol.toUpperCase()) +
        '<button type="button" class="exact-filter-clear" data-action="clear-log-exact" data-field="protocol" aria-label="' + esc(t("logs.clearExact")) + '">×</button>' +
        "</span>"
      );
    }
    if (LOG_PAGER.range) {
      pills.push(
        '<span class="exact-filter-pill">' +
        esc(t("logs.range" + LOG_PAGER.range)) +
        '<button type="button" class="exact-filter-clear" data-action="clear-log-exact" data-field="range" aria-label="' + esc(t("logs.clearExact")) + '">×</button>' +
        "</span>"
      );
    }
    const hasAnyFilter = Boolean(
      pills.length || LOG_PAGER.q || FILTERS.logsChip !== "all"
    );
    if (!pills.length && !LOG_PAGER.q) {
      bar.classList.add("hidden");
      bar.innerHTML = "";
      return;
    }
    bar.classList.remove("hidden");
    bar.innerHTML =
      "<span>" + esc(t("logs.exactFilterPrefix")) + "</span>" +
      pills.join("") +
      (hasAnyFilter ? ' <button type="button" class="btn btn-ghost btn-sm" data-action="reset-filter" data-group="logs">' + esc(t("logs.clearAllFilters")) + "</button>" : "");
  }

  function renderLogsSummaryStrip() {
    const strip = document.getElementById("logsSummaryStrip");
    if (!strip) return;
    const s = STATE.logsSummary24h;
    if (!s) {
      strip.classList.add("hidden");
      strip.innerHTML = "";
      return;
    }
    strip.classList.remove("hidden");
    strip.innerHTML =
      '<span class="logs-summary-item"><span class="badge ' + ((s.transfers_fail || 0) > 0 ? "badge-warn" : "badge-ok") + '">24h</span> ' +
      esc(t("logs.sumTransfers24h", { ok: s.transfers_ok ?? 0, fail: s.transfers_fail ?? 0 })) +
      "</span>" +
      '<span class="logs-summary-item">' +
      esc(t("logs.sumXshipping24h", { ok: s.xshipping_ok ?? 0, fail: s.xshipping_fail ?? 0 })) +
      "</span>" +
      '<span class="logs-summary-item">' +
      esc(t("logs.sumScanner24h", { n: s.scanner_denied ?? 0 })) +
      "</span>";
  }

  function renderLogs() {
    const tbody = document.getElementById("tb-logs");
    if (!tbody) return;
    renderLogActiveFilters();
    renderLogsSummaryStrip();
    const grand = LOG_PAGER.grand_total || LOG_PAGER.total;
    if (grand > LOG_PAGER.total) {
      setText("logsTotalHint", t("logs.filteredHint", { shown: LOG_PAGER.total, grand }));
    } else {
      setText("logsTotalHint", t("logs.totalHint", { total: LOG_PAGER.total }));
    }
    const expBtn = document.getElementById("exportLogsBtn");
    if (expBtn) {
      const capped = Math.min(1000, LOG_PAGER.total || 0);
      expBtn.textContent = t("logs.exportScoped", { n: capped });
      expBtn.disabled = LOG_PAGER.loading || LOG_PAGER.total === 0;
    }
    setText(
      "logPageInfo",
      t("pager.info", { page: LOG_PAGER.page, totalPages: LOG_PAGER.total_pages, total: LOG_PAGER.total })
    );
    const setDis = (id, dis) => {
      const el = document.getElementById(id);
      if (el) el.disabled = Boolean(dis);
    };
    setDis("logFirstBtn", LOG_PAGER.loading || LOG_PAGER.page <= 1);
    setDis("logPrevBtn", LOG_PAGER.loading || LOG_PAGER.page <= 1);
    setDis("logNextBtn", LOG_PAGER.loading || LOG_PAGER.page >= LOG_PAGER.total_pages);
    setDis("logLastBtn", LOG_PAGER.loading || LOG_PAGER.page >= LOG_PAGER.total_pages);

    if (LOG_PAGER.loading) {
      tbody.innerHTML = '<tr class="table-loading-row"><td colspan="7">' + esc(t("logs.loading")) + "</td></tr>";
      return;
    }

    if (!STATE.logs.length) {
      const hasFilter = Boolean(LOG_PAGER.q || LOG_PAGER.username || LOG_PAGER.remote_ip || LOG_PAGER.protocol || LOG_PAGER.range || FILTERS.logsChip !== "all");
      tbody.innerHTML = renderEmptyRow(7, "logs.empty", "logs.emptyDesc", null, null, hasFilter, hasFilter ? "logs" : null);
      return;
    }

    tbody.innerHTML = STATE.logs
      .map((x) => {
        const isOk = x.status === "ok";
        const protoBadge = x.protocol === "admin" ? "badge-warn" : (x.protocol === "xshipping" ? "badge-warn" : "badge-blue");
        const summaryPath = String(x.path || "").trim();
        const detailSub = String(x.detail || "").trim();
        const sizeNum = Number(x.size_bytes || 0);
        const isFileAction = ["upload", "download", "deliver", "pull", "outbound_push", "outbound_pull_ack", "inbound_download"].includes(String(x.action || "").toLowerCase());
        const sizeText = sizeNum > 0 ? fmtBytes(sizeNum) : (isFileAction ? "0 B" : "-");
        const userBtn = x.username
          ? '<button type="button" class="inline-filter-link" data-action="filter-log-exact" data-field="username" data-val="' + esc(x.username) + '" title="' + esc(t("logs.filterByUserTip")) + '">' + esc(x.username) + "</button>"
          : "-";
        const ipBtn = x.remote_ip
          ? ' <button type="button" class="inline-filter-link is-ip" data-action="filter-log-exact" data-field="remote_ip" data-val="' + esc(x.remote_ip) + '" title="' + esc(t("logs.filterByIpTip")) + '">' + esc(x.remote_ip) + "</button>"
          : "";
        const actionLabel = humanAction(x.action) + (DIAG_MODE && x.action ? " · " + x.action : "");
        const statusLabel = humanStatus(x.status) + (DIAG_MODE && x.status ? " · " + x.status : "");
        const idPill = renderShortIdPill(x.id);
        return (
          "<tr>" +
          '<td class="nowrap num"><div>' + esc(fmtTime(x.created_at)) + "</div>" + (idPill ? '<div class="meta-chip-row">' + idPill + "</div>" : "") + "</td>" +
          '<td><div class="cell-main">' + userBtn + '</div><div class="cell-sub"><span class="badge ' + protoBadge + '">' + esc(String(x.protocol || "-").toUpperCase()) + "</span>" + ipBtn + "</div></td>" +
          '<td class="nowrap">' + esc(actionLabel) + "</td>" +
          '<td><div class="cell-main">' + (summaryPath ? "<code>" + esc(summaryPath) + "</code>" : "-") + "</div>" + (detailSub ? renderClampedText(detailSub, !isOk) : "") + "</td>" +
          '<td class="nowrap num">' + esc(sizeText) + "</td>" +
          '<td class="nowrap"><span class="badge ' + (isOk ? "badge-ok" : "badge-err") + '">' + esc(statusLabel) + "</span></td>" +
          '<td class="nowrap"><button type="button" class="btn btn-ghost btn-sm" data-action="open-log-drawer" data-id="' + esc(x.id) + '">' + esc(t("btn.view")) + "</button></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function renderBans() {
    const tbody = document.getElementById("tb-bans");
    if (!tbody) return;

    const viewerEl = document.getElementById("viewerIpHint");
    if (viewerEl) {
      if (STATE.viewerIp) {
        viewerEl.textContent = t("bans.viewerIpBanner", { ip: STATE.viewerIp });
        viewerEl.classList.remove("hidden");
      } else {
        viewerEl.textContent = "";
        viewerEl.classList.add("hidden");
      }
    }

    const truncEl = document.getElementById("bansTruncBanner");
    if (truncEl) {
      if (STATE.bansTruncated) {
        truncEl.textContent = t("bans.truncated", { total: STATE.bansTotal, shown: STATE.bans.length });
        truncEl.classList.remove("hidden");
      } else {
        truncEl.textContent = "";
        truncEl.classList.add("hidden");
      }
    }

    const q = FILTERS.bansSearch.trim().toLowerCase();
    const list = STATE.bans.filter((x) => {
      if (!q) return true;
      const hay = (String(x.ip || "") + " " + String(x.reason || "")).toLowerCase();
      return hay.includes(q);
    });

    if (!list.length) {
      const isFiltered = STATE.bans.length > 0;
      tbody.innerHTML = renderEmptyRow(
        5,
        "bans.empty",
        isFiltered ? "" : "bans.emptyDesc",
        "open-new-ban",
        "cta.newBan",
        isFiltered,
        "bans"
      );
      return;
    }

    tbody.innerHTML = list
      .map((x) => {
        const isPerm = Number(x.banned_until) === -1;
        const isExpired = !isPerm && Number(x.banned_until) <= Date.now();
        const typeBadge = Number(x.strike_level) > 0
          ? '<span class="badge badge-warn">' + esc(t("bans.autoLevel", { level: x.strike_level })) + "</span>"
          : '<span class="badge badge-err">' + esc(t("bans.manualType")) + "</span>";
        const expHtml = isPerm
          ? '<span class="badge badge-err">' + esc(t("dur.perm")) + "</span>"
          : isExpired
            ? '<span class="badge badge-gray">' + esc(t("common.expired")) + "</span>"
            : '<div class="cell-main num">' + esc(fmtTime(x.banned_until)) + "</div>";
        return (
          "<tr>" +
          '<td class="nowrap"><code>' + esc(x.ip || "") + "</code></td>" +
          '<td><div class="cell-main">' + typeBadge + '</div><div class="cell-sub num">' + esc(t("bans.failCount", { n: x.fail_count || 0 })) + "</div></td>" +
          "<td>" + expHtml + "</td>" +
          "<td>" + esc(x.reason || "-") + "</td>" +
          '<td class="nowrap"><button type="button" class="btn btn-danger btn-sm" data-action="unban-ip" data-id="' + esc(x.id) + '" data-ip="' + esc(x.ip || "") + '">' + esc(t("bans.unban")) + "</button></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function renderAdminAuthPanel() {
    const a = STATE.adminAuth;
    const badge = document.getElementById("adminAuthBadge");
    if (a) {
      const uEl = document.getElementById("a_user");
      if (uEl && !uEl.dataset.dirty) uEl.value = a.username || "";
      setText(
        "adminUpdatedAt",
        t("admin.updatedAt", { time: a.updated_at ? fmtTime(a.updated_at) : t("admin.badgeDefault") })
      );
      if (badge) {
        badge.className = "badge badge-ok";
        badge.textContent = a.source === "db_encrypted" ? t("admin.badgeCustom") : t("admin.badgeDefault");
      }
    } else if (badge) {
      badge.className = "badge badge-gray";
      badge.textContent = t("admin.badgeChecking");
    }

    const tbody = document.getElementById("tb-passkeys");
    if (!tbody) return;
    if (!STATE.passkeys.length) {
      tbody.innerHTML = renderEmptyRow(5, "passkey.empty", "passkey.emptyDesc", "add-passkey", "cta.addPasskey", false, null);
      return;
    }

    tbody.innerHTML = STATE.passkeys
      .map((x) => {
        const algLabel = x.alg === -7 ? "ES256" : (x.alg === -257 ? "RS256" : String(x.alg || "-"));
        return (
          "<tr>" +
          '<td><div class="cell-main">' + esc(x.name || "") + "</div></td>" +
          '<td class="nowrap num">' + esc(fmtTime(x.created_at)) + "</td>" +
          '<td class="nowrap num">' + esc(x.last_used_at ? fmtTime(x.last_used_at) : t("passkey.neverUsed")) + "</td>" +
          '<td class="nowrap"><span class="badge badge-blue">' + esc(algLabel) + "</span></td>" +
          '<td class="nowrap">' + renderConfirmDeleteBtn({ action: "del-passkey", id: x.id, extraAttrs: 'data-name="' + esc(x.name || "") + '"' }) + "</td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function updatePasvHint() {
    const s = Number(document.getElementById("p_pasv_s")?.value || 0);
    const e = Number(document.getElementById("p_pasv_e")?.value || 0);
    const hint = document.getElementById("pasvCountHint");
    if (!hint) return;
    if (s > 0 && e >= s && e - s + 1 <= 10) {
      hint.textContent = t("ports.pasvCount", { n: e - s + 1 });
      hint.className = "field-hint";
    } else {
      hint.textContent = t("ports.pasvInvalid");
      hint.className = "field-err";
    }
  }

  function formatPortsErrorDetail(b) {
    const lines = [translateError(b.status || 500, b.raw || "")];
    const d = b.data;
    if (d && typeof d === "object") {
      const isEn = getLang() === "en";
      const flags = [];
      if (d.rolled_back !== undefined) {
        flags.push(isEn ? "Config rollback: " + (d.rolled_back ? "done" : "failed") : "配置回滚：" + (d.rolled_back ? "已回滚" : "未回滚"));
      }
      if (d.firewall_rolled_back !== undefined) {
        flags.push(isEn ? "Firewall cleanup: " + (d.firewall_rolled_back ? "done" : "skipped") : "防火墙回滚：" + (d.firewall_rolled_back ? "已清理" : "未清理"));
      }
      if (d.late_restart_sent !== undefined) {
        flags.push(isEn ? "Recovery restart: " + (d.late_restart_sent ? "sent" : "not needed") : "补偿重启：" + (d.late_restart_sent ? "已发送" : "无需触发"));
      }
      if (flags.length) lines.push(flags.join(" · "));
    }
    return lines.join("\n");
  }

  function renderPortsStatusBanner() {
    const el = document.getElementById("portsStatusBanner");
    if (!el) return;
    if (!PORTS_BANNER) {
      const fwErr = STATE.portsInfo?.firewall_error;
      if (fwErr) {
        el.className = "status-banner banner-err";
        el.innerHTML =
          '<div class="banner-head"><span>' + esc(t("ports.fwErrBadge")) + "</span></div>" +
          '<div class="banner-body">' + esc(translateError(502, fwErr)) + "</div>";
        return;
      }
      el.className = "status-banner hidden";
      el.innerHTML = "";
      return;
    }

    if (PORTS_BANNER.kind === "drain") {
      el.className = "status-banner banner-warn";
      el.innerHTML =
        '<div class="banner-head"><span>' + esc(t("ports.drainTitle")) + "</span></div>" +
        '<div class="banner-body" id="portsDrainDesc">' + esc(t("ports.drainDesc", { total: PORTS_BANNER.total, remain: PORTS_BANNER.remain })) + "</div>" +
        '<div class="banner-actions">' +
        '<button type="button" class="btn btn-ghost btn-sm" data-action="verify-ports-now">' + esc(t("ports.drainVerifyNow")) + "</button>" +
        "</div>";
    } else if (PORTS_BANNER.kind === "timeout") {
      el.className = "status-banner banner-warn";
      el.innerHTML =
        '<div class="banner-head"><span>' + esc(t("ports.drainTitle")) + "</span></div>" +
        '<div class="banner-body">' + esc(t("ports.drainTimeout")) + "</div>" +
        '<div class="banner-actions">' +
        '<button type="button" class="btn btn-primary btn-sm" data-action="verify-ports-now">' + esc(t("ports.drainVerifyNow")) + "</button>" +
        '<button type="button" class="btn btn-ghost btn-sm" data-action="dismiss-ports-banner">' + esc(t("btn.close")) + "</button>" +
        "</div>";
    } else if (PORTS_BANNER.kind === "ready") {
      if (PORTS_BANNER.pruneWarn) {
        el.className = "status-banner banner-warn";
        const extraErr = PORTS_BANNER.fwErr ? "\n" + translateError(502, PORTS_BANNER.fwErr) : "";
        el.innerHTML =
          '<div class="banner-head"><span>' + esc(t("ports.drainPrunedNoTitle")) + "</span></div>" +
          '<div class="banner-body">' + esc(t("ports.drainPrunedNo") + extraErr) + "</div>" +
          '<div class="banner-actions">' +
          '<button type="button" class="btn btn-primary btn-sm" data-action="verify-ports-now">' + esc(t("ports.drainVerifyNow")) + "</button>" +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="dismiss-ports-banner">' + esc(t("btn.close")) + "</button>" +
          "</div>";
      } else {
        el.className = "status-banner banner-ok";
        el.innerHTML =
          '<div class="banner-head"><span>' + esc(t("ports.drainReady")) + "</span></div>" +
          '<div class="banner-actions">' +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="dismiss-ports-banner">' + esc(t("btn.close")) + "</button>" +
          "</div>";
      }
    } else if (PORTS_BANNER.kind === "error") {
      el.className = "status-banner banner-err";
      el.innerHTML =
        '<div class="banner-head"><span>' + esc(t("ports.rollbackTitle")) + "</span></div>" +
        '<div class="banner-body">' + esc(formatPortsErrorDetail(PORTS_BANNER)) + "</div>" +
        '<div class="banner-actions">' +
        '<button type="button" class="btn btn-ghost btn-sm" data-action="verify-ports-now">' + esc(t("ports.drainVerifyNow")) + "</button>" +
        '<button type="button" class="btn btn-ghost btn-sm" data-action="dismiss-ports-banner">' + esc(t("btn.close")) + "</button>" +
        "</div>";
    }
  }

  function renderPortsPanel() {
    const info = STATE.portsInfo;
    const p = info?.ports || GATEWAY_PORTS;

    setText("sumSftp", p.sftp_enabled ? t("ports.serviceOn", { port: p.sftp_port }) : t("ports.serviceOff"));
    setText("sumFtp", p.ftp_enabled ? t("ports.serviceOn", { port: p.ftp_port }) : t("ports.serviceOff"));
    setText("sumPasv", String(p.pasv_start) + " - " + String(p.pasv_end));
    setText("sumReload", String(p.reload_port || 8443));

    const editPanel = document.getElementById("portsEditPanel");
    const unlockBtn = document.getElementById("unlockPortsBtn");
    const reloadBtn = document.getElementById("reloadGatewayBtn");
    if (editPanel) editPanel.classList.toggle("hidden", !PORTS_EDITING);
    if (unlockBtn) {
      unlockBtn.classList.toggle("hidden", PORTS_EDITING);
      unlockBtn.disabled = Boolean(PORTS_DRAIN);
    }
    if (reloadBtn) {
      reloadBtn.disabled = Boolean(PORTS_DRAIN || PORTS_RELOADING);
    }

    const liveStrip = document.getElementById("gatewayLiveStrip");
    if (liveStrip) {
      if (!GATEWAY_LIVE) {
        liveStrip.innerHTML =
          '<span class="live-strip-item"><span class="live-strip-label">' +
          esc(t("ports.liveStatusLabel")) +
          ':</span><span class="badge badge-gray">' +
          esc(t("ports.liveUnchecked")) +
          "</span></span>";
      } else {
        const stCls = GATEWAY_LIVE.live_verified
          ? "badge-ok"
          : (GATEWAY_LIVE.live_status === "mismatch" ? "badge-warn" : "badge-err");
        const stTxt = GATEWAY_LIVE.live_verified
          ? t("ports.liveReady")
          : (GATEWAY_LIVE.live_status === "mismatch" ? t("ports.liveMismatch") : t("ports.liveUnreachable"));
        liveStrip.innerHTML =
          '<span class="live-strip-item"><span class="live-strip-label">' + esc(t("ports.liveStatusLabel")) + ':</span><span class="badge ' + stCls + '">' + esc(stTxt) + "</span></span>" +
          '<span class="live-strip-item"><span class="live-strip-label">' + esc(t("ports.liveUsersLabel")) + ':</span><span class="live-strip-val num">' + esc(GATEWAY_LIVE.live_users ?? "-") + "</span></span>" +
          '<span class="live-strip-item"><span class="live-strip-label">' + esc(t("ports.liveBansLabel")) + ':</span><span class="live-strip-val num">' + esc(GATEWAY_LIVE.live_bans ?? "-") + "</span></span>" +
          '<span class="live-strip-item"><span class="live-strip-label">' + esc(t("ports.liveCheckedAt")) + ':</span><span class="live-strip-val num">' + esc(fmtTimeCompact(GATEWAY_LIVE.checked_at)) + "</span></span>";
      }
    }

    ["p_sftp_en", "p_sftp", "p_ftp_en", "p_ftp", "p_pasv_s", "p_pasv_e"].forEach((fid) => {
      const el = document.getElementById(fid);
      if (el) el.disabled = !PORTS_EDITING;
    });
    const reloadEl = document.getElementById("p_reload");
    if (reloadEl) {
      reloadEl.value = 8443;
      reloadEl.readOnly = true;
      reloadEl.disabled = true;
    }

    if (!PORTS_EDITING) {
      const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
      const setChk = (id, v) => { const el = document.getElementById(id); if (el) el.checked = Boolean(v); };
      setChk("p_sftp_en", p.sftp_enabled);
      setVal("p_sftp", p.sftp_port);
      setChk("p_ftp_en", p.ftp_enabled);
      setVal("p_ftp", p.ftp_port);
      setVal("p_pasv_s", p.pasv_start);
      setVal("p_pasv_e", p.pasv_end);
    }
    updatePasvHint();

    const badge = document.getElementById("fwLinkBadge");
    if (badge) {
      if (!info) {
        badge.className = "badge badge-gray";
        badge.textContent = t("ports.fwChecking");
      } else if (info.firewall_error) {
        badge.className = "badge badge-err";
        badge.textContent = t("ports.fwErrBadge");
      } else if (info.firewall_linked) {
        badge.className = "badge badge-ok";
        badge.textContent = t("ports.fwLinked");
      } else {
        badge.className = "badge badge-warn";
        badge.textContent = t("ports.fwUnlinked");
      }
    }

    renderGatewayOpsDetailPanel();
    renderPortsStatusBanner();

    const tbody = document.getElementById("tb-ports");
    if (!tbody) return;
    const rules = info ? info.managed_rules : null;
    if (!rules || !rules.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty">' + esc(t("ports.fwEmpty")) + "</td></tr>";
      return;
    }
    tbody.innerHTML = rules
      .map((r) => (
        "<tr>" +
        '<td class="nowrap num">#' + esc(r.position) + "</td>" +
        '<td class="nowrap"><span class="badge badge-blue">' + esc(String(r.protocol || "").toUpperCase()) + "</span></td>" +
        '<td class="nowrap num"><code>' + (r.start === r.end ? esc(r.start) : esc(r.start) + " - " + esc(r.end)) + "</code></td>" +
        "<td>" + esc(r.comment || "-") + "</td>" +
        "</tr>"
      ))
      .join("");
  }

  function renderXqueuedCardHtml(label, snap) {
    if (!snap) {
      return (
        '<div class="xqueued-card">' +
        '<div class="xqueued-card-head"><span class="xqueued-card-title">xqueued · ' + esc(label) + '</span><span class="badge badge-gray">' + esc(t("ops.xqUnprobed")) + "</span></div>" +
        "</div>"
      );
    }
    const badge = !snap.configured
      ? '<span class="badge badge-gray">' + esc(t("ops.xqUnconfigured")) + "</span>"
      : (snap.enabled
        ? '<span class="badge badge-ok">' + esc(t("ops.xqEnabled")) + "</span>"
        : '<span class="badge badge-warn">' + esc(t("ops.xqDisabled", { reason: snap.disabled_reason || "disabled" })) + "</span>");
    const lastOk = snap.last_ok_at_ms ? fmtTime(snap.last_ok_at_ms) : "-";
    const lastErr = snap.last_error_at_ms
      ? t("ops.xqLastErr", {
        status: snap.last_error_status ?? "-",
        code: snap.last_error_code || "-",
        reason: snap.last_error_reason || "",
      }).trim() + " (" + fmtTimeCompact(snap.last_error_at_ms) + ")"
      : "-";
    return (
      '<div class="xqueued-card">' +
      '<div class="xqueued-card-head"><span class="xqueued-card-title">xqueued · ' + esc(label) + " (" + esc(snap.queue || "-") + ")</span>" + badge + "</div>" +
      '<div class="ops-kv-grid num">' +
      '<div class="ops-kv-item"><div class="ops-kv-label">published_ok</div><div class="ops-kv-val">' + esc(snap.published_ok ?? 0) + "</div></div>" +
      '<div class="ops-kv-item"><div class="ops-kv-label">published_failed</div><div class="ops-kv-val">' + esc(snap.published_failed ?? 0) + "</div></div>" +
      '<div class="ops-kv-item"><div class="ops-kv-label">dropped_full</div><div class="ops-kv-val">' + esc(snap.dropped_full ?? 0) + "</div></div>" +
      '<div class="ops-kv-item"><div class="ops-kv-label">in_flight</div><div class="ops-kv-val">' + esc(snap.in_flight ?? 0) + "</div></div>" +
      "</div>" +
      '<div class="ops-tile-sub num"><span>' + esc(t("ops.xqLastOk", { time: lastOk })) + "</span></div>" +
      (snap.last_error_at_ms ? '<div class="ops-tile-sub text-err num">' + esc(lastErr) + "</div>" : "") +
      "</div>"
    );
  }

  function renderGatewayOpsDetailPanel() {
    const panel = document.getElementById("gatewayOpsDetailPanel");
    if (!panel) return;
    const gl = GATEWAY_LIVE;
    if (!gl || (!gl.xqueued && !gl.xshipping && !gl.security)) {
      panel.innerHTML = "";
      return;
    }
    const xq = gl.xqueued || null;
    const xs = gl.xshipping || null;
    const pools = xs?.pools || null;
    let capHtml = "";
    if (xs && pools) {
      capHtml =
        '<div class="xqueued-card">' +
        '<div class="xqueued-card-head"><span class="xqueued-card-title">' + esc(t("ops.capCardTitle")) + "</span>" +
        '<span class="num">' + esc(t("ops.memUsage", { used: fmtBytes(xs.memory_used_bytes || 0), limit: fmtBytes(xs.memory_budget_bytes || 0) })) + "</span></div>" +
        '<div class="ops-kv-grid num">' +
        '<div class="ops-kv-item"><div class="ops-kv-label">' + esc(t("ops.poolProd")) + '</div><div class="ops-kv-val">' + esc((pools.prod?.in_use ?? 0) + " / " + (pools.prod?.capacity ?? 0)) + "</div></div>" +
        '<div class="ops-kv-item"><div class="ops-kv-label">' + esc(t("ops.poolStg")) + '</div><div class="ops-kv-val">' + esc((pools.staging?.in_use ?? 0) + " / " + (pools.staging?.capacity ?? 0)) + "</div></div>" +
        '<div class="ops-kv-item"><div class="ops-kv-label">' + esc(t("ops.poolCtrl")) + '</div><div class="ops-kv-val">' + esc("P " + (pools.prod_ctrl?.in_use ?? 0) + "/" + (pools.prod_ctrl?.capacity ?? 0) + " · S " + (pools.staging_ctrl?.in_use ?? 0) + "/" + (pools.staging_ctrl?.capacity ?? 0)) + "</div></div>" +
        '<div class="ops-kv-item"><div class="ops-kv-label">' + esc(t("ops.poolCpu")) + '</div><div class="ops-kv-val">' + esc((pools.cpu?.in_use ?? 0) + " / " + (pools.cpu?.capacity ?? 0)) + "</div></div>" +
        "</div></div>";
    }
    panel.innerHTML =
      '<div class="xqueued-grid">' +
      renderXqueuedCardHtml("Staging", xq?.staging || null) +
      renderXqueuedCardHtml("Prod", xq?.prod || null) +
      capHtml +
      "</div>";
  }

  function renderAll() {
    renderEndpoints();
    renderOpsCockpit();
    renderCounts();
    renderUsers();
    renderRules();
    renderMftLogs();
    renderTargets();
    renderRoutes();
    renderPulls();
    renderJobs();
    renderLogs();
    renderBans();
    renderAdminAuthPanel();
    renderPortsPanel();
  }

  /* ---------------- Partner Connection Copy & Handoff Delivery Card ---------------- */

  function copyPartnerConn(userId) {
    const u = STATE.users.find((x) => x.id === userId);
    if (!u) return;
    const protocolLines = buildProtocolLines(u);
    const folders = formatFoldersForHandoff(getUserRules(u.id));
    const text = buildHandoffText(getLang(), {
      note: u.note || "",
      host: GATEWAY_HOST,
      protocolLines,
      username: u.username,
      password: "",
      folders,
    });
    copyText(text, t("handoff.copiedConn", { username: u.username }));
  }

  function showHandoffDeliveryCard(handoff) {
    HANDOFF_DATA = handoff;
    const protosHtml = handoff.protocolLines.length
      ? handoff.protocolLines.map((l) => "<div><code>" + esc(l) + "</code></div>").join("")
      : '<span class="badge badge-warn">' + esc(t("handoff.noProtocol")) + "</span>";
    const foldersHtml = handoff.folders.length
      ? handoff.folders
          .map((f) => {
            const pText = (f.perms || []).map((p) => humanPerm(p)).join(" / ");
            return '<div><code>' + esc(f.virtual_path) + "</code>" + (pText ? " (" + esc(pText) + ")" : "") + "</div>";
          })
          .join("")
      : '<span class="cell-sub">' + esc(t("partners.noFolders")) + "</span>";

    const bodyHtml =
      '<div class="handoff-card">' +
      '<div class="cell-sub">' + esc(t("handoff.subtitle")) + "</div>" +
      '<div class="callout callout-warn">' + esc(t("handoff.warn")) + "</div>" +
      '<div class="handoff-grid">' +
      '<div class="handoff-row"><div class="handoff-label">' + esc(t("handoff.host")) + '</div><div class="handoff-val"><code>' + esc(handoff.host) + "</code></div></div>" +
      '<div class="handoff-row"><div class="handoff-label">' + esc(t("handoff.protocols")) + '</div><div class="handoff-val">' + protosHtml + "</div></div>" +
      '<div class="handoff-row"><div class="handoff-label">' + esc(t("handoff.username")) + '</div><div class="handoff-val"><code>' + esc(handoff.username) + "</code></div></div>" +
      '<div class="handoff-row"><div class="handoff-label">' + esc(t("handoff.password")) + '</div><div class="handoff-val"><code>' + esc(handoff.password || t("tpl.handoffPassOmitted")) + "</code></div></div>" +
      '<div class="handoff-row"><div class="handoff-label">' + esc(t("handoff.folders")) + '</div><div class="handoff-val">' + foldersHtml + "</div></div>" +
      "</div>" +
      '<div class="handoff-actions">' +
      '<button type="button" class="btn btn-primary" data-action="copy-handoff-zh">' + esc(t("handoff.copyZh")) + "</button>" +
      '<button type="button" class="btn btn-ghost" data-action="copy-handoff-en">' + esc(t("handoff.copyEn")) + "</button>" +
      "</div>" +
      "</div>";

    openDialog({
      title: t("handoff.title"),
      bodyHtml,
      hideSubmit: true,
      cancelLabel: t("handoff.closeDone"),
      triggerEl: dialogTriggerEl,
    });
  }

  /* ---------------- Detail Drawers (Partner / Log / Job) ---------------- */

  function openPartnerDrawer(userId, triggerEl, opts = {}) {
    const u = STATE.users.find((x) => x.id === userId);
    if (!u) return;
    const isManaged = u.managed_by === "xshipping";
    const uRules = getUserRules(u.id);
    const protos = String(u.allowed_protocols || "")
      .split(",")
      .map((p) => p.trim())
      .filter(Boolean);
    const hasPass = Boolean(u.has_password);
    const hasKey = Boolean(String(u.ssh_public_keys || "").trim());
    const authLabel = hasPass && hasKey
      ? t("partners.authBoth")
      : hasPass
        ? t("partners.authPass")
        : hasKey
          ? t("partners.authKey")
          : t("partners.authNone");

    const xshippingBanner = isManaged
      ? '<div class="callout callout-info"><strong>' + esc(t("drawer.xshippingTitle")) + "</strong>" + esc(t("drawer.xshippingDesc")) + "</div>"
      : "";

    const rulesHtml = uRules.length
      ? uRules
          .map((r) => {
            const perms = String(r.permissions || "")
              .split(",")
              .map((p) => p.trim())
              .filter(Boolean);
            const s3Clean = String(r.s3_prefix || "").replace(/^\/+/, "");
            return (
              '<div class="drawer-rule-item">' +
              '<div class="drawer-rule-top">' +
              "<strong><code>" + esc(r.virtual_path || "/") + "</code></strong>" +
              (isManaged
                ? ""
                : '<div class="row-actions">' +
                  '<button type="button" class="btn btn-ghost btn-sm" data-action="edit-rule" data-id="' + esc(r.id) + '">' + esc(t("btn.edit")) + "</button>" +
                  renderConfirmDeleteBtn({ action: "del-rule", id: r.id }) +
                  "</div>") +
              "</div>" +
              '<div class="cell-sub"><code>' + esc(s3Clean || "-") + "</code></div>" +
              "<div>" + perms.map((p) => '<span class="badge badge-gray">' + esc(humanPerm(p) + (DIAG_MODE ? " · " + p : "")) + "</span>").join(" ") + "</div>" +
              "</div>"
            );
          })
          .join("")
      : '<div class="cell-sub">' + esc(t("partners.noFolders")) + "</div>";

    const actionsHtml =
      '<div class="drawer-section">' +
      '<h3 class="drawer-section-title">' + esc(t("drawer.sectionActions")) + "</h3>" +
      '<div class="handoff-actions">' +
      '<button type="button" class="btn btn-primary btn-sm" data-action="jump-user-logs" data-username="' + esc(u.username || "") + '">' + esc(t("drawer.viewLogs")) + "</button>" +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="copy-conn" data-id="' + esc(u.id) + '">' + esc(t("btn.copyConn")) + "</button>" +
      (isManaged
        ? ""
        : '<button type="button" class="btn btn-ghost btn-sm" data-action="edit-user" data-id="' + esc(u.id) + '">' + esc(t("drawer.editAccount")) + "</button>" +
          '<button type="button" class="btn btn-ghost btn-sm" data-action="toggle-user" data-id="' + esc(u.id) + '" data-next="' + (u.enabled ? "0" : "1") + '">' + esc(u.enabled ? t("btn.disable") : t("btn.enable")) + "</button>") +
      "</div>" +
      "</div>";

    const dangerHtml = isManaged
      ? ""
      : '<div class="drawer-section">' +
        '<h3 class="drawer-section-title">' + esc(t("drawer.sectionDanger")) + "</h3>" +
        '<div class="danger-zone">' +
        '<span>' + esc(t("confirm.deleteDesc", { name: u.username })) + "</span>" +
        renderConfirmDeleteBtn({ action: "del-user", id: u.id, label: t("drawer.deleteAccount"), solid: true }) +
        "</div>" +
        "</div>";

    const techHtml = renderDrawerTechSection("partner", u, { rules: uRules });

    const bodyHtml =
      xshippingBanner +
      '<div class="drawer-section">' +
      '<h3 class="drawer-section-title">' + esc(t("drawer.sectionOverview")) + "</h3>" +
      '<div class="kv-list">' +
      '<div class="kv-row"><div class="kv-key">' + esc(t("partners.colStatus")) + '</div><div class="kv-val"><span class="badge ' + (u.enabled ? "badge-ok" : "badge-err") + '">' + esc(u.enabled ? t("common.enabled") : t("common.disabled")) + "</span></div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("form.username")) + '</div><div class="kv-val"><code>' + esc(u.username || "") + "</code></div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("form.partnerNote")) + '</div><div class="kv-val">' + esc(u.note || "-") + "</div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("partners.colProtocols")) + '</div><div class="kv-val">' + (protos.length ? protos.map((p) => '<span class="badge badge-blue">' + esc(p.toUpperCase()) + "</span>").join(" ") : "-") + "</div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("partners.colAuth")) + '</div><div class="kv-val">' + esc(authLabel) + "</div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("form.allowedIps")) + '</div><div class="kv-val">' + (u.allowed_ips ? "<code>" + esc(u.allowed_ips) + "</code>" : esc(t("partners.ipAny"))) + "</div></div>" +
      "</div>" +
      "</div>" +
      '<div class="drawer-section">' +
      '<div class="drawer-section-head">' +
      '<h3 class="drawer-section-title">' + esc(t("drawer.sectionFolders")) + "</h3>" +
      (isManaged ? "" : '<button type="button" class="btn btn-ghost btn-sm" data-action="drawer-add-rule" data-user-id="' + esc(u.id) + '">' + esc(t("drawer.addFolder")) + "</button>") +
      "</div>" +
      rulesHtml +
      "</div>" +
      actionsHtml +
      dangerHtml +
      techHtml;

    openDrawer({
      title: u.note ? u.note + " (" + u.username + ")" : String(u.username || ""),
      sub: t("drawer.partnerTitle"),
      bodyHtml,
      footHtml: '<button type="button" class="btn btn-ghost btn-sm" data-action="close-drawer">' + esc(t("btn.close")) + "</button>",
      context: { kind: "partner", id: u.id },
      triggerEl,
      preserveFocus: Boolean(opts.preserveFocus),
      preserveScroll: Boolean(opts.preserveScroll),
    });
  }

  function openLogDrawer(logId, triggerEl, opts = {}) {
    const x = STATE.logs.find((item) => item.id === logId) || STATE.mftLogs.find((item) => item.id === logId);
    if (!x) return;
    const isOk = x.status === "ok";
    const normRemoteIp = normalizeIpClient(x.remote_ip);
    const normViewerIp = normalizeIpClient(STATE.viewerIp);
    const isSelfIp = Boolean(normRemoteIp && normViewerIp && normRemoteIp === normViewerIp);
    const alreadyBanned = Boolean(
      normRemoteIp &&
      STATE.bans.some((b) => {
        const bNorm = normalizeIpClient(b.ip);
        const until = Number(b.banned_until);
        return bNorm === normRemoteIp && (until === -1 || until > Date.now());
      })
    );

    let banActionHtml = "";
    if (normRemoteIp) {
      if (isSelfIp) {
        banActionHtml = '<button type="button" class="btn btn-ghost btn-sm" disabled>' + esc(t("logs.selfIpDisabled")) + "</button>";
      } else if (alreadyBanned) {
        banActionHtml = '<button type="button" class="btn btn-ghost btn-sm" data-action="view-banned-ip" data-ip="' + esc(normRemoteIp) + '">' + esc(t("logs.alreadyBanned")) + "</button>";
      } else {
        banActionHtml =
          '<button type="button" class="btn btn-danger btn-sm" aria-haspopup="dialog" data-action="ban-from-log" data-ip="' +
          esc(normRemoteIp) +
          '" data-id="' +
          esc(x.id) +
          '">' +
          esc(t("logs.banThisIp")) +
          "</button>";
      }
    }

    const techHtml = renderDrawerTechSection("log", x, {});
    const bodyHtml =
      '<div class="drawer-section">' +
      '<div class="kv-list">' +
      '<div class="kv-row"><div class="kv-key">' + esc(t("logs.colTime")) + '</div><div class="kv-val num">' + esc(fmtTime(x.created_at)) + "</div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("logs.colResult")) + '</div><div class="kv-val"><span class="badge ' + (isOk ? "badge-ok" : "badge-err") + '">' + esc(humanStatus(x.status) + (DIAG_MODE && x.status ? " · " + x.status : "")) + "</span></div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("logs.detailProtocol")) + '</div><div class="kv-val"><span class="badge ' + (x.protocol === "admin" ? "badge-warn" : "badge-blue") + '">' + esc(String(x.protocol || "-").toUpperCase()) + "</span></div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("form.username")) + '</div><div class="kv-val"><code>' + esc(x.username || "-") + "</code></div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("logs.colAction")) + '</div><div class="kv-val">' + esc(humanAction(x.action) + (DIAG_MODE && x.action ? " · " + x.action : "")) + "</div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("logs.detailIp")) + '</div><div class="kv-val">' + (x.remote_ip ? "<code>" + esc(x.remote_ip) + "</code>" : "-") + "</div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("logs.colPath")) + '</div><div class="kv-val">' + (x.path ? "<code>" + esc(x.path) + "</code>" : "-") + "</div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("logs.detailSize")) + '</div><div class="kv-val num">' + esc(x.size_bytes ? fmtBytes(x.size_bytes) : "-") + "</div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("logs.detailMsg")) + '</div><div class="kv-val">' + esc(x.detail || "-") + "</div></div>" +
      "</div>" +
      "</div>" +
      '<div class="handoff-actions">' +
      banActionHtml +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="jump-bans">' + esc(t("logs.jumpBanIp")) + "</button>" +
      "</div>" +
      techHtml;

    openDrawer({
      title: humanAction(x.action),
      sub: t("drawer.logTitle"),
      bodyHtml,
      footHtml: '<button type="button" class="btn btn-ghost btn-sm" data-action="close-drawer">' + esc(t("btn.close")) + "</button>",
      context: { kind: "log", id: x.id },
      triggerEl,
      preserveFocus: Boolean(opts.preserveFocus),
      preserveScroll: Boolean(opts.preserveScroll),
    });
  }

  function openJobDrawer(jobId, triggerEl, opts = {}) {
    const x = STATE.jobs.find((item) => item.id === jobId);
    if (!x) return;
    const target = STATE.targets.find((tg) => tg.id === x.target_id);
    const cls = x.status === "success" ? "badge-ok" : (x.status === "failed" ? "badge-err" : "badge-warn");
    const canRetry = x.status === "failed" || x.status === "pending";
    const nextRetryRow =
      x.status === "pending" && Number(x.next_retry_at || 0) > 0
        ? '<div class="kv-row"><div class="kv-key">' + esc(t("jobs.nextRetryAt", { time: "" }).replace(/[:：]\s*$/, "")) + '</div><div class="kv-val num">' + esc(fmtTime(x.next_retry_at)) + "</div></div>"
        : "";
    const techHtml = renderDrawerTechSection("job", x, { targetName: target?.name || "" });
    const bodyHtml =
      '<div class="drawer-section">' +
      '<div class="kv-list">' +
      '<div class="kv-row"><div class="kv-key">' + esc(t("jobs.colStatus")) + '</div><div class="kv-val"><span class="badge ' + cls + '">' + esc(humanStatus(x.status) + (DIAG_MODE && x.status ? " · " + x.status : "")) + "</span></div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("jobs.colTarget")) + '</div><div class="kv-val">' + esc(target?.name || x.target_id || "-") + "</div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("form.jobSourceKey")) + '</div><div class="kv-val"><code>' + esc(x.source_s3_key || "-") + "</code></div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("form.jobRemoteName")) + '</div><div class="kv-val"><code>' + esc(x.remote_filename || "-") + "</code></div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("form.jobRemoteSubpath")) + '</div><div class="kv-val">' + (x.remote_subpath ? "<code>" + esc(x.remote_subpath) + "</code>" : "-") + "</div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("jobs.colRetry")) + '</div><div class="kv-val num">' + esc(x.retry_count || 0) + " / " + esc(x.max_retries || 5) + "</div></div>" +
      nextRetryRow +
      '<div class="kv-row"><div class="kv-key">' + esc(t("jobs.colTime")) + '</div><div class="kv-val num">' + esc(fmtTime(x.created_at)) + "</div></div>" +
      '<div class="kv-row"><div class="kv-key">' + esc(t("logs.detailMsg")) + '</div><div class="kv-val">' + esc(x.last_error || "-") + "</div></div>" +
      "</div>" +
      "</div>" +
      techHtml;

    const footHtml =
      (canRetry ? '<button type="button" class="btn btn-primary btn-sm" data-action="retry-job" data-id="' + esc(x.id) + '">' + esc(t("btn.retry")) + "</button>" : "") +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="close-drawer">' + esc(t("btn.close")) + "</button>";

    openDrawer({
      title: String(x.remote_filename || x.source_s3_key || ""),
      sub: t("drawer.jobTitle"),
      bodyHtml,
      footHtml,
      context: { kind: "job", id: x.id },
      triggerEl,
      preserveFocus: Boolean(opts.preserveFocus),
      preserveScroll: Boolean(opts.preserveScroll),
    });
  }

  /* ---------------- Password & Username Generators ---------------- */

  function genPass(inputId) {
    const el = document.getElementById(inputId);
    if (!el) return;
    const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const lower = "abcdefghijkmnpqrstuvwxyz";
    const digits = "23456789";
    const symbols = "!@#$%^&*-_+=?";
    const all = upper + lower + digits + symbols;
    const pick = (pool, count) => {
      const buf = crypto.getRandomValues(new Uint8Array(count));
      return [...buf].map((b) => pool[b % pool.length]);
    };
    const arr = [
      ...pick(upper, 2),
      ...pick(lower, 2),
      ...pick(digits, 2),
      ...pick(symbols, 3),
      ...pick(all, 9),
    ];
    const rand = crypto.getRandomValues(new Uint8Array(arr.length));
    for (let i = arr.length - 1; i > 0; i--) {
      const j = rand[i] % (i + 1);
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    const pw = arr.join("");
    el.type = "text";
    el.value = pw;
    const togBtn = document.querySelector('[data-action="toggle-pass"][data-target="' + inputId + '"]');
    if (togBtn) togBtn.textContent = t("btn.hide");
    copyText(pw, t("common.copied"));
  }

  function togglePassVis(inputId, btn) {
    const el = document.getElementById(inputId);
    if (!el) return;
    const nextText = el.type === "password";
    el.type = nextText ? "text" : "password";
    if (btn) btn.textContent = nextText ? t("btn.hide") : t("btn.show");
  }

  async function genSafeUsername(inputId, autoSilent = false) {
    const el = document.getElementById(inputId);
    if (!el) return;
    if (!autoSilent) usernameUserEdited = false;
    try {
      const data = await api("/api/users/generate-username", { method: "POST" });
      if (!data?.username) return;
      // Race guard: never overwrite if user already started typing
      if (autoSilent && (usernameUserEdited || el.value.trim() !== "")) return;
      if (!el.isConnected) return;
      el.value = data.username;
      if (!autoSilent) copyText(data.username, t("common.copied"));
    } catch (e) {
      if (!autoSilent && !e.isAuthExpired) {
        toast(t("common.actionFailed", { reason: e.message }), "err");
      }
    }
  }

  /* ---------------- Modal Openers (Create & Edit) ---------------- */

  function syncFtpPlainWarning() {
    const ftpCb = document.querySelector('#modalBody input[name="f_proto"][value="ftp"]');
    const warn = document.getElementById("ftpPlainWarn");
    if (ftpCb && warn) {
      warn.classList.toggle("hidden", !ftpCb.checked);
    }
  }

  function syncTargetProtocolFields(isCreate) {
    const protoEl = document.getElementById("f_tproto");
    const sftpWrap = document.getElementById("targetSftpOnly");
    const portEl = document.getElementById("f_tport");
    if (!protoEl || !sftpWrap) return;
    const proto = String(protoEl.value || "sftp").toLowerCase();
    sftpWrap.classList.toggle("hidden", proto !== "sftp");
    if (isCreate && portEl) {
      const cur = portEl.value.trim();
      if (cur === "" || cur === "22" || cur === "21") {
        portEl.value = proto === "sftp" ? "22" : "21";
      }
    }
    updateKeyscanPreview();
  }

  function updateKeyscanPreview() {
    const pre = document.getElementById("keyscanCmdPreview");
    if (!pre) return;
    const rawHost = (document.getElementById("f_thost")?.value || "").trim() || "sftp.partner.com";
    const safeHost = /^[a-zA-Z0-9\[][a-zA-Z0-9._:\-\[\]]{0,252}$/.test(rawHost) ? rawHost : shellQuote(rawHost);
    const portNum = parseInt((document.getElementById("f_tport")?.value || "22").trim(), 10);
    const safePort = Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535 ? String(portNum) : "22";
    pre.textContent = "ssh-keyscan -p " + safePort + " " + safeHost + " | ssh-keygen -lf -";
  }

  function updatePullIntervalPreview() {
    const val = Number(document.getElementById("f_pinterval")?.value || 300);
    const el = document.getElementById("pullIntervalPreview");
    if (el) el.textContent = t("form.pullIntervalPreview", { human: humanInterval(Math.max(1, val)) });
  }

  function syncPullDeleteWarn() {
    const cb = document.getElementById("f_pdel");
    const warn = document.getElementById("pullDeleteWarn");
    if (cb && warn) warn.classList.toggle("hidden", !cb.checked);
  }

  function openNewPartnerModal(triggerEl) {
    EDIT_CONTEXT = { kind: "user", mode: "create" };
    PENDING_CREATED_USER = null;
    SELECTED_ROLE_PRESET = "receiver";
    usernameUserEdited = false;

    const bodyHtml =
      '<div class="field"><label>' + esc(t("form.presetLabel")) + "</label>" +
      '<div class="preset-row">' +
      '<button type="button" class="preset-btn active" data-action="select-role-preset" data-preset="receiver">' + esc(t("form.presetReceive")) + "</button>" +
      '<button type="button" class="preset-btn" data-action="select-role-preset" data-preset="sender">' + esc(t("form.presetSend")) + "</button>" +
      '<button type="button" class="preset-btn" data-action="select-role-preset" data-preset="both">' + esc(t("form.presetBoth")) + "</button>" +
      '<button type="button" class="preset-btn" data-action="select-role-preset" data-preset="none">' + esc(t("form.presetNone")) + "</button>" +
      "</div></div>" +
      '<div class="field"><label for="f_note">' + esc(t("form.partnerNote")) + "</label>" +
      '<input id="f_note" type="text" placeholder="' + esc(t("form.partnerNotePh")) + '" /></div>' +
      '<div class="field"><label for="f_name">' + esc(t("form.username")) + " *</label>" +
      '<div class="pass-row">' +
      '<input id="f_name" type="text" placeholder="' + esc(t("form.usernamePh")) + '" autocomplete="off" required />' +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="gen-username">' + esc(t("btn.generate")) + "</button>" +
      '</div><div class="field-hint">' + esc(t("form.usernameHint")) + "</div></div>" +
      '<div class="field"><label for="f_pass">' + esc(t("form.password")) + "</label>" +
      '<div class="pass-row">' +
      '<input id="f_pass" type="password" data-secret="1" placeholder="' + esc(t("form.passwordPh")) + '" autocomplete="new-password" />' +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="toggle-pass" data-target="f_pass">' + esc(t("btn.show")) + "</button>" +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="gen-pass" data-target="f_pass">' + esc(t("btn.genPass")) + "</button>" +
      "</div></div>" +
      '<details class="advanced-box" id="partnerAdvBox">' +
      "<summary>" + esc(t("common.advanced")) + "</summary>" +
      '<div class="advanced-content">' +
      '<div id="f_preset_s3_wrap" class="field"><label for="f_preset_s3">' + esc(t("form.storageFolder")) + "</label>" +
      '<input id="f_preset_s3" type="text" placeholder="' + esc(t("form.storageFolderPh")) + '" />' +
      '<div class="field-hint">' + esc(t("form.storageFolderHint")) + "</div></div>" +
      '<div class="field"><label>' + esc(t("form.protocols")) + "</label>" +
      '<div class="checks">' +
      '<label class="check-item"><input type="checkbox" name="f_proto" value="sftp" checked /> SFTP</label>' +
      '<label class="check-item"><input type="checkbox" name="f_proto" value="ftps" checked /> FTPS</label>' +
      '<label class="check-item"><input type="checkbox" name="f_proto" value="ftp" /> FTP</label>' +
      '</div><div id="ftpPlainWarn" class="callout callout-warn hidden">' + esc(t("form.ftpWarn")) + "</div></div>" +
      '<div class="field"><label for="f_ips">' + esc(t("form.allowedIps")) + "</label>" +
      '<input id="f_ips" type="text" placeholder="' + esc(t("form.allowedIpsPh")) + '" /></div>' +
      '<div class="field"><label for="f_keys">' + esc(t("form.sshPubKeys")) + "</label>" +
      '<textarea id="f_keys" rows="2" placeholder="' + esc(t("form.sshPubKeysPh")) + '"></textarea></div>' +
      "</div></details>";

    openDialog({
      title: t("form.partnerNewTitle"),
      bodyHtml,
      submitLabel: t("btn.save"),
      triggerEl,
    });

    const nameEl = document.getElementById("f_name");
    if (nameEl) {
      nameEl.addEventListener("input", () => {
        usernameUserEdited = true;
      });
    }
    genSafeUsername("f_name", true);
  }

  function openEditUserModal(id, triggerEl) {
    const u = STATE.users.find((x) => x.id === id);
    if (!u) return;
    if (u.managed_by === "xshipping") {
      openPartnerDrawer(u.id, triggerEl);
      return;
    }
    EDIT_CONTEXT = { kind: "user", mode: "edit", id: u.id };
    const protos = String(u.allowed_protocols || "")
      .split(",")
      .map((s) => s.trim().toLowerCase());

    const bodyHtml =
      '<div class="field"><label for="f_note">' + esc(t("form.partnerNote")) + "</label>" +
      '<input id="f_note" type="text" value="' + esc(u.note || "") + '" placeholder="' + esc(t("form.partnerNotePh")) + '" /></div>' +
      '<div class="field"><label for="f_pass">' + esc(t("form.password")) + "</label>" +
      '<div class="pass-row">' +
      '<input id="f_pass" type="password" data-secret="1" placeholder="' + esc(t("form.passwordEditPh")) + '" autocomplete="new-password" />' +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="toggle-pass" data-target="f_pass">' + esc(t("btn.show")) + "</button>" +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="gen-pass" data-target="f_pass">' + esc(t("btn.genPass")) + "</button>" +
      "</div></div>" +
      '<div class="field"><label>' + esc(t("form.protocols")) + "</label>" +
      '<div class="checks">' +
      '<label class="check-item"><input type="checkbox" name="f_proto" value="sftp"' + (protos.includes("sftp") ? " checked" : "") + " /> SFTP</label>" +
      '<label class="check-item"><input type="checkbox" name="f_proto" value="ftps"' + (protos.includes("ftps") ? " checked" : "") + " /> FTPS</label>" +
      '<label class="check-item"><input type="checkbox" name="f_proto" value="ftp"' + (protos.includes("ftp") ? " checked" : "") + " /> FTP</label>" +
      '</div><div id="ftpPlainWarn" class="callout callout-warn' + (protos.includes("ftp") ? "" : " hidden") + '">' + esc(t("form.ftpWarn")) + "</div></div>" +
      '<div class="field"><label for="f_ips">' + esc(t("form.allowedIps")) + "</label>" +
      '<input id="f_ips" type="text" value="' + esc(u.allowed_ips || "") + '" placeholder="' + esc(t("form.allowedIpsPh")) + '" /></div>' +
      '<div class="field"><label for="f_keys">' + esc(t("form.sshPubKeys")) + "</label>" +
      '<textarea id="f_keys" rows="3" placeholder="' + esc(t("form.sshPubKeysPh")) + '">' + esc(u.ssh_public_keys || "") + "</textarea></div>";

    openDialog({
      title: t("form.partnerEditTitle", { username: u.username }),
      bodyHtml,
      submitLabel: t("btn.save"),
      triggerEl,
    });
  }

  function openRuleModal(ruleOrNull, preselectUserId, triggerEl) {
    const isEdit = Boolean(ruleOrNull);
    const manualUsers = STATE.users.filter((x) => x.managed_by !== "xshipping");
    if (!isEdit && !manualUsers.length) {
      toast(t("partners.emptyDesc"), "warn");
      return;
    }
    if (isEdit) {
      const owner = STATE.users.find((x) => x.id === ruleOrNull.user_id);
      if (owner && owner.managed_by === "xshipping") {
        toast(t("drawer.xshippingDesc"), "warn");
        return;
      }
    }

    EDIT_CONTEXT = isEdit
      ? { kind: "rule", mode: "edit", id: ruleOrNull.id }
      : { kind: "rule", mode: "create", preselectUserId: preselectUserId || "" };

    const perms = isEdit
      ? String(ruleOrNull.permissions || "").split(",").map((p) => p.trim())
      : ["list", "write", "rename"];

    const userFieldHtml = isEdit
      ? ""
      : '<div class="field"><label for="f_user">' + esc(t("form.ruleAccount")) + " *</label>" +
        '<select id="f_user">' +
        manualUsers
          .map((u) => '<option value="' + esc(u.id) + '"' + (preselectUserId === u.id ? " selected" : "") + ">" + esc(u.note ? u.note + " (" + u.username + ")" : u.username) + "</option>")
          .join("") +
        "</select></div>";

    const allPerms = ["list", "read", "write", "mkdir", "rename", "delete"];
    const bodyHtml =
      userFieldHtml +
      '<div class="form-row">' +
      '<div class="field"><label for="f_vpath">' + esc(t("form.ruleVirtualPath")) + " *</label>" +
      '<input id="f_vpath" type="text" value="' + esc(isEdit ? ruleOrNull.virtual_path : "") + '" placeholder="' + esc(t("form.ruleVirtualPathPh")) + '" required />' +
      '<div class="field-hint">' + esc(t("form.ruleVirtualPathHint")) + "</div></div>" +
      '<div class="field"><label for="f_s3">' + esc(t("form.ruleS3Prefix")) + " *</label>" +
      '<input id="f_s3" type="text" value="' + esc(isEdit ? ruleOrNull.s3_prefix : "") + '" placeholder="' + esc(t("form.ruleS3PrefixPh")) + '" required />' +
      '<div class="field-hint">' + esc(t("form.ruleS3PrefixHint")) + "</div></div>" +
      "</div>" +
      '<div class="field"><label>' + esc(t("form.presetLabel")) + "</label>" +
      '<div class="preset-row">' +
      '<button type="button" class="preset-btn" data-action="apply-perm-preset" data-perms="list,write,rename">' + esc(t("form.presetReceive")) + "</button>" +
      '<button type="button" class="preset-btn" data-action="apply-perm-preset" data-perms="list,read">' + esc(t("form.presetSend")) + "</button>" +
      '<button type="button" class="preset-btn" data-action="apply-perm-preset" data-perms="list,read,write,mkdir,rename,delete">' + esc(t("common.all")) + "</button>" +
      "</div></div>" +
      '<div class="field"><label>' + esc(t("form.rulePerms")) + "</label>" +
      '<div class="checks">' +
      allPerms
        .map((p) => '<label class="check-item"><input type="checkbox" name="f_perm" value="' + p + '"' + (perms.includes(p) ? " checked" : "") + " /> " + esc(humanPerm(p)) + "</label>")
        .join("") +
      "</div></div>";

    openDialog({
      title: isEdit ? t("form.ruleEditTitle") : t("form.ruleNewTitle"),
      bodyHtml,
      submitLabel: t("btn.save"),
      triggerEl,
    });
  }

  function openTargetModal(targetOrNull, triggerEl) {
    const isEdit = Boolean(targetOrNull);
    const tg = targetOrNull || {};
    const proto = String(tg.protocol || "sftp").toLowerCase();
    EDIT_CONTEXT = isEdit ? { kind: "target", mode: "edit", id: tg.id } : { kind: "target", mode: "create" };

    const bodyHtml =
      '<div class="form-row">' +
      '<div class="field"><label for="f_tname">' + esc(t("form.targetName")) + " *</label>" +
      '<input id="f_tname" type="text" value="' + esc(tg.name || "") + '" placeholder="' + esc(t("form.targetNamePh")) + '" required /></div>' +
      '<div class="field"><label for="f_tproto">' + esc(t("form.targetProto")) + " *</label>" +
      '<select id="f_tproto">' +
      '<option value="sftp"' + (proto === "sftp" ? " selected" : "") + ">SFTP</option>" +
      '<option value="ftps"' + (proto === "ftps" ? " selected" : "") + ">FTPS</option>" +
      '<option value="ftp"' + (proto === "ftp" ? " selected" : "") + ">FTP</option>" +
      "</select></div>" +
      "</div>" +
      '<div class="form-row">' +
      '<div class="field"><label for="f_thost">' + esc(t("form.targetHost")) + " *</label>" +
      '<input id="f_thost" type="text" value="' + esc(tg.host || "") + '" placeholder="' + esc(t("form.targetHostPh")) + '" required /></div>' +
      '<div class="field"><label for="f_tport">' + esc(t("form.targetPort")) + "</label>" +
      '<input id="f_tport" type="number" min="1" max="65535" value="' + esc(isEdit ? (tg.port ?? "") : "22") + '" placeholder="' + esc(t("form.targetPortPh")) + '" /></div>' +
      "</div>" +
      '<div class="form-row">' +
      '<div class="field"><label for="f_tuser">' + esc(t("form.targetUser")) + " *</label>" +
      '<input id="f_tuser" type="text" value="' + esc(tg.username || "") + '" placeholder="' + esc(t("form.targetUserPh")) + '" required /></div>' +
      '<div class="field"><label for="f_tpass">' + esc(t("form.targetPass")) + "</label>" +
      '<input id="f_tpass" type="password" data-secret="1" placeholder="' + esc(isEdit ? t("form.targetPassEditPh") : t("form.targetPassPh")) + '" autocomplete="new-password" /></div>' +
      "</div>" +
      '<div class="field"><label for="f_tdir">' + esc(t("form.targetRemotePath")) + "</label>" +
      '<input id="f_tdir" type="text" value="' + esc(isEdit ? (tg.remote_dir || "/") : "/") + '" placeholder="' + esc(t("form.targetRemotePathPh")) + '" /></div>' +
      '<div id="targetSftpOnly"' + (proto === "sftp" ? "" : ' class="hidden"') + ">" +
      '<div class="field"><label for="f_tfp">' + esc(t("form.targetFingerprint")) + " *</label>" +
      '<input id="f_tfp" type="text" value="' + esc(tg.ssh_host_key_fingerprint || "") + '" placeholder="' + esc(t("form.targetFingerprintPh")) + '" /></div>' +
      '<details class="advanced-box">' +
      "<summary>" + esc(t("form.targetFingerprintHelp")) + "</summary>" +
      '<div class="advanced-content">' +
      "<div>" + esc(t("form.targetFingerprintGuide")) + "</div>" +
      '<pre class="code-block" id="keyscanCmdPreview"></pre>' +
      '<div class="handoff-actions">' +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="copy-fp-zh">' + esc(t("form.targetCopyAskZh")) + "</button>" +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="copy-fp-en">' + esc(t("form.targetCopyAskEn")) + "</button>" +
      '<button type="button" class="btn btn-ghost btn-sm" data-action="copy-keyscan">' + esc(t("form.targetCopyKeyscan")) + "</button>" +
      "</div></div></details>" +
      '<div class="field"><label for="f_tkey">' + esc(t("form.targetSshKey")) + "</label>" +
      '<textarea id="f_tkey" rows="3" autocomplete="off" spellcheck="false" placeholder="' + esc(isEdit ? t("form.targetSshKeyEditPh") : t("form.targetSshKeyPh")) + '"></textarea></div>' +
      "</div>" +
      '<details class="advanced-box">' +
      "<summary>" + esc(t("common.advanced")) + "</summary>" +
      '<div class="advanced-content">' +
      '<label class="check-item"><input id="f_ttmp" type="checkbox"' + ((isEdit ? tg.use_temp_suffix : true) ? " checked" : "") + " /> " + esc(getLang() === "en" ? "Upload via .part temp file then rename (prevents partial reads)" : "先传 .part 临时文件再改名（防对方读到半截文件）") + "</label>" +
      "</div></details>";

    openDialog({
      title: isEdit ? t("form.targetEditTitle", { name: tg.name }) : t("form.targetNewTitle"),
      bodyHtml,
      submitLabel: t("btn.save"),
      triggerEl,
    });
    updateKeyscanPreview();
  }

  function openRouteModal(routeOrNull, triggerEl) {
    const isEdit = Boolean(routeOrNull);
    if (!STATE.targets.length) {
      toast(t("targets.emptyDesc"), "warn");
      return;
    }
    const r = routeOrNull || {};
    EDIT_CONTEXT = isEdit ? { kind: "route", mode: "edit", id: r.id } : { kind: "route", mode: "create" };

    const hasOrphanUser = Boolean(
      isEdit &&
      r.source_user_id &&
      r.source_user_id !== "*" &&
      !STATE.users.some((u) => u.id === r.source_user_id)
    );
    const orphanOpt = hasOrphanUser
      ? '<option value="__orphan__" selected>' + esc(t("form.routeOrphan", { id: r.source_user_id })) + "</option>"
      : "";
    const userOpts = STATE.users
      .map((u) => {
        const label = u.managed_by === "xshipping"
          ? t("partners.xshippingTag", { username: u.username })
          : (u.note ? u.note + " (" + u.username + ")" : u.username);
        return '<option value="' + esc(u.id) + '"' + (r.source_user_id === u.id ? " selected" : "") + ">" + esc(label) + "</option>";
      })
      .join("");

    const targetOpts = STATE.targets
      .map((tg) => '<option value="' + esc(tg.id) + '"' + (r.target_id === tg.id ? " selected" : "") + ">" + esc(tg.name) + " (" + esc(String(tg.protocol || "").toUpperCase()) + ")</option>")
      .join("");

    const bodyHtml =
      '<div class="field"><label for="f_rname">' + esc(t("form.routeName")) + " *</label>" +
      '<input id="f_rname" type="text" value="' + esc(r.name || "") + '" placeholder="' + esc(t("form.routeNamePh")) + '" required /></div>' +
      '<div class="form-row">' +
      '<div class="field"><label for="f_ruser">' + esc(t("form.routeSource")) + "</label>" +
      '<select id="f_ruser">' + orphanOpt + '<option value="*"' + (!hasOrphanUser && (!r.source_user_id || r.source_user_id === "*") ? " selected" : "") + ">" + esc(t("routes.anyAccount")) + "</option>" + userOpts + "</select></div>" +
      '<div class="field"><label for="f_rtarget">' + esc(t("form.routeTarget")) + " *</label>" +
      '<select id="f_rtarget">' + targetOpts + "</select></div>" +
      "</div>" +
      '<div class="form-row">' +
      '<div class="field"><label for="f_rprefix">' + esc(t("form.routePathPrefix")) + "</label>" +
      '<input id="f_rprefix" type="text" value="' + esc(isEdit ? (r.source_path_prefix || "") : "/inbox") + '" placeholder="' + esc(t("form.routePathPrefixPh")) + '" /></div>' +
      '<div class="field"><label for="f_rglob">' + esc(t("form.routeGlob")) + "</label>" +
      '<input id="f_rglob" type="text" value="' + esc(isEdit ? (r.filename_glob || "*") : "*") + '" placeholder="' + esc(t("form.routeGlobPh")) + '" /></div>' +
      "</div>" +
      '<div class="field"><label for="f_rsub">' + esc(t("form.routeSubpath")) + "</label>" +
      '<input id="f_rsub" type="text" value="' + esc(r.target_subpath || "") + '" placeholder="' + esc(t("form.routeSubpathPh")) + '" /></div>';

    openDialog({
      title: isEdit ? t("form.routeEditTitle", { name: r.name }) : t("form.routeNewTitle"),
      bodyHtml,
      submitLabel: t("btn.save"),
      triggerEl,
    });
  }

  function openPullModal(pullOrNull, triggerEl) {
    const isEdit = Boolean(pullOrNull);
    if (!STATE.targets.length) {
      toast(t("targets.emptyDesc"), "warn");
      return;
    }
    const p = pullOrNull || {};
    EDIT_CONTEXT = isEdit ? { kind: "pull", mode: "edit", id: p.id } : { kind: "pull", mode: "create" };
    const intervalVal = isEdit ? Number(p.interval_secs || 300) : 300;
    const delChecked = Boolean(p.delete_after_pull);

    const targetOpts = STATE.targets
      .map((tg) => '<option value="' + esc(tg.id) + '"' + (p.target_id === tg.id ? " selected" : "") + ">" + esc(tg.name) + " (" + esc(String(tg.protocol || "").toUpperCase()) + ")</option>")
      .join("");

    const bodyHtml =
      '<div class="form-row">' +
      '<div class="field"><label for="f_pname">' + esc(t("form.pullName")) + " *</label>" +
      '<input id="f_pname" type="text" value="' + esc(p.name || "") + '" placeholder="' + esc(t("form.pullNamePh")) + '" required /></div>' +
      '<div class="field"><label for="f_ptarget">' + esc(t("form.pullTarget")) + " *</label>" +
      '<select id="f_ptarget">' + targetOpts + "</select></div>" +
      "</div>" +
      '<div class="form-row">' +
      '<div class="field"><label for="f_pdir">' + esc(t("form.pullRemotePath")) + "</label>" +
      '<input id="f_pdir" type="text" value="' + esc(isEdit ? (p.remote_dir || "/") : "/") + '" placeholder="' + esc(t("form.pullRemotePathPh")) + '" /></div>' +
      '<div class="field"><label for="f_pglob">' + esc(t("form.pullGlob")) + "</label>" +
      '<input id="f_pglob" type="text" value="' + esc(isEdit ? (p.filename_glob || "*") : "*") + '" placeholder="' + esc(t("form.pullGlobPh")) + '" /></div>' +
      "</div>" +
      '<div class="form-row">' +
      '<div class="field"><label for="f_ps3">' + esc(t("form.pullS3Prefix")) + " *</label>" +
      '<input id="f_ps3" type="text" value="' + esc(p.s3_prefix || "") + '" placeholder="' + esc(t("form.pullS3PrefixPh")) + '" required /></div>' +
      '<div class="field"><label for="f_pinterval">' + esc(t("form.pullInterval")) + "</label>" +
      '<input id="f_pinterval" type="number" min="30" value="' + esc(intervalVal) + '" />' +
      '<div class="field-hint" id="pullIntervalPreview">' + esc(t("form.pullIntervalPreview", { human: humanInterval(intervalVal) })) + "</div></div>" +
      "</div>" +
      '<div class="field"><label class="check-item"><input id="f_pdel" type="checkbox"' + (delChecked ? " checked" : "") + " /> " + esc(t("form.pullDeleteAfter")) + "</label></div>" +
      '<div id="pullDeleteWarn" class="callout callout-warn' + (delChecked ? "" : " hidden") + '">' + esc(t("form.pullDeleteWarn")) + "</div>";

    openDialog({
      title: isEdit ? t("form.pullEditTitle", { name: p.name }) : t("form.pullNewTitle"),
      bodyHtml,
      submitLabel: t("btn.save"),
      triggerEl,
    });
  }

  function openNewJobModal(triggerEl) {
    if (!STATE.targets.length) {
      toast(t("targets.emptyDesc"), "warn");
      return;
    }
    EDIT_CONTEXT = { kind: "job", mode: "create" };
    const targetOpts = STATE.targets
      .map((tg) => '<option value="' + esc(tg.id) + '">' + esc(tg.name) + " (" + esc(String(tg.protocol || "").toUpperCase()) + ")</option>")
      .join("");

    const bodyHtml =
      '<div class="field"><label for="f_jtarget">' + esc(t("form.jobTarget")) + " *</label>" +
      '<select id="f_jtarget">' + targetOpts + "</select></div>" +
      '<div class="field"><label for="f_jkey">' + esc(t("form.jobSourceKey")) + " *</label>" +
      '<input id="f_jkey" type="text" placeholder="' + esc(t("form.jobSourceKeyPh")) + '" required /></div>' +
      '<div class="form-row">' +
      '<div class="field"><label for="f_jname">' + esc(t("form.jobRemoteName")) + "</label>" +
      '<input id="f_jname" type="text" placeholder="' + esc(t("form.jobRemoteNamePh")) + '" /></div>' +
      '<div class="field"><label for="f_jsub">' + esc(t("form.jobRemoteSubpath")) + "</label>" +
      '<input id="f_jsub" type="text" placeholder="' + esc(t("form.jobRemoteSubpathPh")) + '" /></div>' +
      "</div>";

    openDialog({
      title: t("form.jobNewTitle"),
      bodyHtml,
      submitLabel: t("btn.confirm"),
      triggerEl,
    });
  }

  function openNewBanModal(triggerEl, prefill = {}) {
    EDIT_CONTEXT = { kind: "ban", mode: "create" };
    const selfIp = STATE.viewerIp || t("common.unknown");
    const preIp = String(prefill?.ip || "").trim();
    const preReason = String(prefill?.reason || "").trim() || t("form.banDefaultReason");
    const normPreIp = normalizeIpClient(preIp);
    const privWarnHtml =
      '<div id="banPrivateWarn" class="callout callout-warn' + (isPrivateOrLoopbackIp(normPreIp) ? "" : " hidden") + '">' +
      (isPrivateOrLoopbackIp(normPreIp) ? esc(t("form.banPrivateWarn", { ip: normPreIp })) : "") +
      "</div>";

    const bodyHtml =
      '<div class="callout callout-warn">' + esc(t("form.banSelfWarn", { ip: selfIp })) + "</div>" +
      privWarnHtml +
      '<div class="field"><label for="f_bip">' + esc(t("form.banIp")) + " *</label>" +
      '<input id="f_bip" type="text" value="' + esc(preIp) + '" placeholder="' + esc(t("form.banIpPh")) + '" required /></div>' +
      '<div class="field"><label for="f_bdur">' + esc(t("form.banDuration")) + " *</label>" +
      '<select id="f_bdur">' +
      '<option value="600">' + esc(t("dur.10m")) + "</option>" +
      '<option value="3600" selected>' + esc(t("dur.1h")) + "</option>" +
      '<option value="86400">' + esc(t("dur.24h")) + "</option>" +
      '<option value="604800">' + esc(t("dur.7d")) + "</option>" +
      '<option value="2592000">' + esc(t("dur.30d")) + "</option>" +
      '<option value="-1">' + esc(t("dur.perm")) + "</option>" +
      "</select></div>" +
      '<div class="field"><label for="f_breason">' + esc(t("form.banReason")) + "</label>" +
      '<input id="f_breason" type="text" value="' + esc(preReason) + '" placeholder="' + esc(t("form.banReasonPh")) + '" /></div>';

    openDialog({
      title: t("form.banNewTitle"),
      bodyHtml,
      submitLabel: t("btn.confirm"),
      triggerEl,
    });
  }

  function openAddPasskeyModal(triggerEl) {
    EDIT_CONTEXT = { kind: "passkey", mode: "create" };
    const bodyHtml =
      '<div class="field"><label for="f_pkname">' + esc(t("form.passkeyName")) + " *</label>" +
      '<input id="f_pkname" type="text" value="' + esc(t("form.passkeyDefaultName")) + '" placeholder="' + esc(t("form.passkeyNamePh")) + '" required /></div>' +
      '<div class="field-hint">' + esc(t("passkey.subHint")) + "</div>";

    openDialog({
      title: t("form.passkeyNewTitle"),
      bodyHtml,
      submitLabel: t("btn.confirm"),
      triggerEl,
    });
  }

  /* ---------------- Modal Form Submission ---------------- */

  async function submitModal() {
    if (!EDIT_CONTEXT) return;
    const btn = document.getElementById("modalSubmitBtn");
    const cancelBtn = document.getElementById("modalCancelBtn");
    const closeX = document.getElementById("modalCloseBtn");
    if ((btn && btn.disabled) || DIALOG_SUBMITTING) return;
    clearModalError();

    const sessionId = DIALOG_SESSION_ID;
    const { kind, mode, id } = EDIT_CONTEXT;
    DIALOG_SUBMITTING = true;
    if (btn) {
      btn.disabled = true;
      btn.textContent = t("btn.saving");
    }
    if (cancelBtn) cancelBtn.disabled = true;
    if (closeX) closeX.disabled = true;

    try {
      if (kind === "user" && mode === "create") {
        const username = String(document.getElementById("f_name")?.value || "").trim();
        const password = String(document.getElementById("f_pass")?.value || "");
        const note = String(document.getElementById("f_note")?.value || "").trim();
        const protos = [...document.querySelectorAll('#modalBody input[name="f_proto"]:checked')]
          .map((x) => x.value)
          .join(",");
        const allowedProtocols = protos || "sftp";
        const allowedIps = String(document.getElementById("f_ips")?.value || "").trim();
        const sshKeys = String(document.getElementById("f_keys")?.value || "").trim();
        const rawPresetS3 = String(document.getElementById("f_preset_s3")?.value || "")
          .trim()
          .replace(/^\/+|\/+$/g, "");
        const rolePreset = SELECTED_ROLE_PRESET;

        let createdUser = PENDING_CREATED_USER;

        // Step 1: Create user once; skip if retrying after partial path-rule failure
        if (!createdUser) {
          const created = await api("/api/users", {
            method: "POST",
            body: JSON.stringify({
              username,
              password,
              allowed_protocols: allowedProtocols,
              allowed_ips: allowedIps,
              ssh_public_keys: sshKeys,
              note,
            }),
          });
          createdUser = {
            id: created.id,
            username: created.username || username,
            note,
            password,
            allowed_protocols: allowedProtocols,
            rulesCreated: { inbox: false, outbox: false },
          };
          if (sessionId === DIALOG_SESSION_ID) {
            PENDING_CREATED_USER = createdUser;
          }
          // Immediately refresh users so newly created account is visible in state
          try {
            const uRes = await api("/api/users");
            STATE.users = uRes.users || [];
            renderCounts();
            renderUsers();
          } catch {}
          if (sessionId !== DIALOG_SESSION_ID) return;
        }

        // Step 2: Create preset folder rules (idempotent retry on partial failure)
        const baseDir = rawPresetS3 || createdUser.username;

        try {
          if (rolePreset === "receiver" || rolePreset === "both") {
            if (!createdUser.rulesCreated.inbox) {
              await api("/api/path-rules", {
                method: "POST",
                body: JSON.stringify({
                  user_id: createdUser.id,
                  virtual_path: "/inbox",
                  s3_prefix: baseDir + "/inbox/",
                  permissions: "list,write,rename",
                }),
              });
              createdUser.rulesCreated.inbox = true;
            }
          }
          if (sessionId !== DIALOG_SESSION_ID) return;
          if (rolePreset === "sender" || rolePreset === "both") {
            if (!createdUser.rulesCreated.outbox) {
              await api("/api/path-rules", {
                method: "POST",
                body: JSON.stringify({
                  user_id: createdUser.id,
                  virtual_path: "/outbox",
                  s3_prefix: baseDir + "/outbox/",
                  permissions: "list,read",
                }),
              });
              createdUser.rulesCreated.outbox = true;
            }
          }
        } catch (ruleErr) {
          if (sessionId !== DIALOG_SESSION_ID) return;
          // Partial failure: keep PENDING_CREATED_USER, lock ALL already-committed Step-1 account controls, open advanced box
          ["f_name", "f_pass", "f_note", "f_ips", "f_keys"].forEach((fid) => {
            const el = document.getElementById(fid);
            if (el) el.disabled = true;
          });
          document
            .querySelectorAll('#modalBody input[name="f_proto"], #modalBody [data-action="gen-username"], #modalBody [data-action="gen-pass"]')
            .forEach((el) => {
              el.disabled = true;
            });
          const advBox = document.getElementById("partnerAdvBox");
          if (advBox) advBox.open = true;
          showModalError(
            t("form.partialRuleNotice", { username: createdUser.username }) + " — " + ruleErr.message
          );
          await refreshView("partners-accounts", false);
          return;
        }

        if (sessionId !== DIALOG_SESSION_ID) return;

        // Build handoff folders strictly from actually created rules
        const createdFolders = [];
        if (createdUser.rulesCreated.inbox) {
          createdFolders.push({ virtual_path: "/inbox", perms: ["list", "write", "rename"] });
        }
        if (createdUser.rulesCreated.outbox) {
          createdFolders.push({ virtual_path: "/outbox", perms: ["list", "read"] });
        }

        // Step 3: Refresh and flip dialog into Handoff Delivery Card (do NOT close!)
        const snapshot = {
          note: createdUser.note,
          host: GATEWAY_HOST,
          protocolLines: buildProtocolLines({
            username: createdUser.username,
            allowed_protocols: createdUser.allowed_protocols,
          }),
          username: createdUser.username,
          password: createdUser.password,
          folders: createdFolders,
        };
        PENDING_CREATED_USER = null;
        EDIT_CONTEXT = null;
        await refreshView("partners-accounts", false);
        if (sessionId !== DIALOG_SESSION_ID) return;
        toast(t("common.saved"), "ok");
        showHandoffDeliveryCard(snapshot);
        return;
      }

      if (kind === "user" && mode === "edit") {
        const u = STATE.users.find((x) => x.id === id);
        const protos = [...document.querySelectorAll('#modalBody input[name="f_proto"]:checked')]
          .map((x) => x.value)
          .join(",");
        await api("/api/users/" + id, {
          method: "PUT",
          body: JSON.stringify({
            enabled: u ? Boolean(u.enabled) : true,
            password: String(document.getElementById("f_pass")?.value || ""),
            allowed_protocols: protos || "sftp",
            allowed_ips: String(document.getElementById("f_ips")?.value || ""),
            ssh_public_keys: String(document.getElementById("f_keys")?.value || ""),
            note: String(document.getElementById("f_note")?.value || ""),
          }),
        });
        toast(t("common.updated"), "ok");
        if (sessionId === DIALOG_SESSION_ID) closeDialog(true);
        await refreshView("partners-accounts", false);
        return;
      }

      if (kind === "rule") {
        const perms = [...document.querySelectorAll('#modalBody input[name="f_perm"]:checked')]
          .map((x) => x.value)
          .join(",");
        const vpath = String(document.getElementById("f_vpath")?.value || "").trim();
        const s3 = String(document.getElementById("f_s3")?.value || "").trim();
        if (mode === "edit") {
          await api("/api/path-rules/" + id, {
            method: "PUT",
            body: JSON.stringify({
              virtual_path: vpath,
              s3_prefix: s3,
              permissions: perms || "list",
            }),
          });
          toast(t("common.updated"), "ok");
        } else {
          await api("/api/path-rules", {
            method: "POST",
            body: JSON.stringify({
              user_id: String(document.getElementById("f_user")?.value || ""),
              virtual_path: vpath,
              s3_prefix: s3,
              permissions: perms || "list",
            }),
          });
          toast(t("common.saved"), "ok");
        }
        if (sessionId === DIALOG_SESSION_ID) closeDialog(true);
        await refreshView("partners-rules", false);
        return;
      }

      if (kind === "target") {
        const protocol = String(document.getElementById("f_tproto")?.value || "sftp").toLowerCase();
        const portRaw = String(document.getElementById("f_tport")?.value || "").trim();
        const portVal = portRaw === "" ? undefined : Number(portRaw);
        const payload = {
          name: String(document.getElementById("f_tname")?.value || "").trim(),
          protocol,
          host: String(document.getElementById("f_thost")?.value || "").trim(),
          ...(portVal !== undefined ? { port: portVal } : {}),
          username: String(document.getElementById("f_tuser")?.value || "").trim(),
          password: String(document.getElementById("f_tpass")?.value || ""),
          remote_dir: String(document.getElementById("f_tdir")?.value || "/").trim(),
          ssh_host_key_fingerprint: protocol === "sftp" ? String(document.getElementById("f_tfp")?.value || "").trim() : "",
          ssh_private_key: protocol === "sftp" ? String(document.getElementById("f_tkey")?.value || "") : "",
          use_temp_suffix: Boolean(document.getElementById("f_ttmp")?.checked),
        };
        if (mode === "edit") {
          const prev = STATE.targets.find((x) => x.id === id);
          payload.enabled = prev ? Boolean(prev.enabled) : true;
          await api("/api/targets/" + id, { method: "PUT", body: JSON.stringify(payload) });
          toast(t("common.updated"), "ok");
        } else {
          await api("/api/targets", { method: "POST", body: JSON.stringify(payload) });
          toast(t("common.saved"), "ok");
        }
        if (sessionId === DIALOG_SESSION_ID) closeDialog(true);
        await refreshView("transfers-targets", false);
        return;
      }

      if (kind === "route") {
        const srcUserId = String(document.getElementById("f_ruser")?.value || "*");
        if (srcUserId === "__orphan__") {
          showModalError(t("form.routeOrphanErr"));
          return;
        }
        const rawPrefix = String(document.getElementById("f_rprefix")?.value || "").trim();
        const payload = {
          name: String(document.getElementById("f_rname")?.value || "").trim(),
          source_user_id: srcUserId,
          target_id: String(document.getElementById("f_rtarget")?.value || ""),
          source_path_prefix: rawPrefix || "/",
          filename_glob: String(document.getElementById("f_rglob")?.value || "*").trim() || "*",
          target_subpath: String(document.getElementById("f_rsub")?.value || "").trim(),
        };
        if (mode === "edit") {
          const prev = STATE.routes.find((x) => x.id === id);
          payload.enabled = prev ? Boolean(prev.enabled) : true;
          await api("/api/routes/" + id, { method: "PUT", body: JSON.stringify(payload) });
          toast(t("common.updated"), "ok");
        } else {
          await api("/api/routes", { method: "POST", body: JSON.stringify(payload) });
          toast(t("common.saved"), "ok");
        }
        if (sessionId === DIALOG_SESSION_ID) closeDialog(true);
        await refreshView("transfers-routes", false);
        return;
      }

      if (kind === "pull") {
        const payload = {
          name: String(document.getElementById("f_pname")?.value || "").trim(),
          target_id: String(document.getElementById("f_ptarget")?.value || ""),
          remote_dir: String(document.getElementById("f_pdir")?.value || "/").trim(),
          filename_glob: String(document.getElementById("f_pglob")?.value || "*").trim() || "*",
          s3_prefix: String(document.getElementById("f_ps3")?.value || "").trim(),
          interval_secs: Number(document.getElementById("f_pinterval")?.value || 300),
          delete_after_pull: Boolean(document.getElementById("f_pdel")?.checked),
        };
        if (mode === "edit") {
          const prev = STATE.pulls.find((x) => x.id === id);
          payload.enabled = prev ? Boolean(prev.enabled) : true;
          await api("/api/pulls/" + id, { method: "PUT", body: JSON.stringify(payload) });
          toast(t("common.updated"), "ok");
        } else {
          await api("/api/pulls", { method: "POST", body: JSON.stringify(payload) });
          toast(t("common.saved"), "ok");
        }
        if (sessionId === DIALOG_SESSION_ID) closeDialog(true);
        await refreshView("transfers-pulls", false);
        return;
      }

      if (kind === "job") {
        await api("/api/jobs", {
          method: "POST",
          body: JSON.stringify({
            target_id: String(document.getElementById("f_jtarget")?.value || ""),
            source_s3_key: String(document.getElementById("f_jkey")?.value || "").trim(),
            remote_filename: String(document.getElementById("f_jname")?.value || "").trim(),
            remote_subpath: String(document.getElementById("f_jsub")?.value || "").trim(),
          }),
        });
        toast(t("common.saved"), "ok");
        if (sessionId === DIALOG_SESSION_ID) closeDialog(true);
        await refreshView("transfers-jobs", false);
        return;
      }

      if (kind === "ban") {
        const ip = String(document.getElementById("f_bip")?.value || "").trim();
        const normInputIp = normalizeIpClient(ip);
        const normViewerIp = normalizeIpClient(STATE.viewerIp);
        if (normViewerIp && normInputIp && normInputIp === normViewerIp) {
          showModalError(t("bans.selfBanError", { ip: STATE.viewerIp }));
          return;
        }
        await api("/api/ip-bans", {
          method: "POST",
          body: JSON.stringify({
            ip,
            duration_secs: Number(document.getElementById("f_bdur")?.value || 3600),
            reason: String(document.getElementById("f_breason")?.value || "").trim() || t("form.banDefaultReason"),
          }),
        });
        toast(t("common.saved"), "ok");
        if (sessionId === DIALOG_SESSION_ID) closeDialog(true);
        await refreshView("security-bans", false);
        return;
      }

      if (kind === "passkey") {
        if (!window.PublicKeyCredential || !navigator.credentials) {
          throw new Error(t("login.passkeyUnsupported"));
        }
        const pkName = String(document.getElementById("f_pkname")?.value || "").trim() || t("form.passkeyDefaultName");
        const opts = await api("/api/passkeys/register/options", { method: "POST" });
        if (sessionId !== DIALOG_SESSION_ID) return;
        const publicKey = {
          challenge: b64uToBuf(opts.challenge),
          rp: opts.rp,
          user: {
            id: b64uToBuf(opts.user.id),
            name: opts.user.name,
            displayName: opts.user.displayName,
          },
          pubKeyCredParams: opts.pubKeyCredParams,
          authenticatorSelection: opts.authenticatorSelection,
          timeout: opts.timeout || 60000,
          attestation: opts.attestation || "none",
          excludeCredentials: (opts.excludeCredentials || []).map((c) => ({
            type: "public-key",
            id: b64uToBuf(c.id),
          })),
        };
        const cred = await navigator.credentials.create({ publicKey });
        if (sessionId !== DIALOG_SESSION_ID) return;
        if (!cred) throw new Error(t("login.passkeyNoCred"));
        const spki = cred.response.getPublicKey?.();
        const authData = cred.response.getAuthenticatorData?.();
        const alg = cred.response.getPublicKeyAlgorithm?.() ?? -7;
        if (!spki || !authData) {
          throw new Error(t("login.passkeyUnsupported"));
        }
        await api("/api/passkeys/register/verify", {
          method: "POST",
          body: JSON.stringify({
            name: pkName,
            credential_id: cred.id,
            client_data_json: bufToB64u(cred.response.clientDataJSON),
            authenticator_data: bufToB64u(authData),
            public_key_spki: bufToB64u(spki),
            alg,
            transports: cred.response.getTransports?.() || [],
          }),
        });
        toast(t("passkey.registerOk"), "ok");
        if (sessionId === DIALOG_SESSION_ID) closeDialog(true);
        await refreshView("settings-admin", false);
        return;
      }
    } catch (e) {
      if (sessionId === DIALOG_SESSION_ID && !e.isAuthExpired) {
        const msg = e?.name === "NotAllowedError" || e?.name === "InvalidStateError"
          ? translateError(0, e.name)
          : (e?.message || String(e));
        showModalError(msg);
      }
    } finally {
      if (sessionId === DIALOG_SESSION_ID) {
        DIALOG_SUBMITTING = false;
        if (btn && btn.isConnected) {
          btn.disabled = false;
          btn.textContent = btn.dataset.defaultLabel || t("btn.save");
        }
        if (cancelBtn && cancelBtn.isConnected) cancelBtn.disabled = false;
        if (closeX && closeX.isConnected) closeX.disabled = false;
      }
    }
  }

  /* ---------------- Safe Destructive Actions & Toggles ---------------- */

  async function toggleUser(id, nextEnabled, triggerEl) {
    const u = STATE.users.find((x) => x.id === id);
    if (!u) return;
    if (!nextEnabled) {
      const ok = await openConfirm({
        title: t("confirm.disableTitle"),
        desc: t("confirm.disableDesc", { name: u.note ? u.note + " (" + u.username + ")" : u.username }),
        confirmLabel: t("confirm.disableBtn"),
        danger: true,
        triggerEl,
      });
      if (!ok) return;
    }
    await withButtonBusy(triggerEl, async () => {
      try {
        await api("/api/users/" + id, {
          method: "PUT",
          body: JSON.stringify({
            enabled: Boolean(nextEnabled),
            allowed_protocols: u.allowed_protocols,
            ssh_public_keys: u.ssh_public_keys,
            allowed_ips: u.allowed_ips,
            note: u.note,
          }),
        });
        toast(t("common.updated"), "ok");
        await refreshView("partners-accounts", false);
      } catch (e) {
        if (!e.isAuthExpired) toast(t("common.actionFailed", { reason: e.message }), "err");
      }
    });
  }

  async function toggleTarget(id, nextEnabled, triggerEl) {
    const tg = STATE.targets.find((x) => x.id === id);
    if (!tg) return;
    if (!nextEnabled) {
      const ok = await openConfirm({
        title: t("confirm.disableTitle"),
        desc: t("confirm.disableDesc", { name: tg.name }),
        confirmLabel: t("confirm.disableBtn"),
        danger: true,
        triggerEl,
      });
      if (!ok) return;
    }
    await withButtonBusy(triggerEl, async () => {
      try {
        await api("/api/targets/" + id, {
          method: "PUT",
          body: JSON.stringify({
            name: tg.name,
            protocol: tg.protocol,
            host: tg.host,
            port: Number(tg.port),
            username: tg.username,
            password: "",
            ssh_private_key: "",
            ssh_host_key_fingerprint: tg.ssh_host_key_fingerprint || "",
            remote_dir: tg.remote_dir || "/",
            use_temp_suffix: Boolean(tg.use_temp_suffix),
            enabled: Boolean(nextEnabled),
          }),
        });
        toast(t("common.updated"), "ok");
        await refreshView("transfers-targets", false);
      } catch (e) {
        if (!e.isAuthExpired) toast(t("common.actionFailed", { reason: e.message }), "err");
      }
    });
  }

  async function toggleRoute(id, nextEnabled, triggerEl) {
    const r = STATE.routes.find((x) => x.id === id);
    if (!r) return;
    if (!nextEnabled) {
      const ok = await openConfirm({
        title: t("confirm.disableTitle"),
        desc: t("confirm.disableDesc", { name: r.name }),
        confirmLabel: t("confirm.disableBtn"),
        danger: true,
        triggerEl,
      });
      if (!ok) return;
    }
    await withButtonBusy(triggerEl, async () => {
      try {
        await api("/api/routes/" + id, {
          method: "PUT",
          body: JSON.stringify({ ...r, enabled: Boolean(nextEnabled) }),
        });
        toast(t("common.updated"), "ok");
        await refreshView("transfers-routes", false);
      } catch (e) {
        if (!e.isAuthExpired) toast(t("common.actionFailed", { reason: e.message }), "err");
      }
    });
  }

  async function togglePull(id, nextEnabled, triggerEl) {
    const p = STATE.pulls.find((x) => x.id === id);
    if (!p) return;
    if (!nextEnabled) {
      const ok = await openConfirm({
        title: t("confirm.disableTitle"),
        desc: t("confirm.disableDesc", { name: p.name }),
        confirmLabel: t("confirm.disableBtn"),
        danger: true,
        triggerEl,
      });
      if (!ok) return;
    }
    await withButtonBusy(triggerEl, async () => {
      try {
        await api("/api/pulls/" + id, {
          method: "PUT",
          body: JSON.stringify({ ...p, enabled: Boolean(nextEnabled) }),
        });
        toast(t("common.updated"), "ok");
        await refreshView("transfers-pulls", false);
      } catch (e) {
        if (!e.isAuthExpired) toast(t("common.actionFailed", { reason: e.message }), "err");
      }
    });
  }

  async function deleteResource({ url, name, subtab, titleKey, descKey, descVars, confirmBtnKey, successToast, closeDrawerAfter, triggerEl }) {
    const ok = await openConfirm({
      title: t(titleKey || "confirm.deleteTitle"),
      desc: t(descKey || "confirm.deleteDesc", descVars || { name }),
      confirmLabel: t(confirmBtnKey || "confirm.deleteBtn"),
      danger: true,
      triggerEl,
    });
    if (!ok) return;
    await withButtonBusy(triggerEl, async () => {
      try {
        await api(url, { method: "DELETE" });
        toast(successToast || t("common.deleted"), "ok");
        if (closeDrawerAfter) closeDrawer();
        await refreshView(subtab, false);
      } catch (e) {
        if (!e.isAuthExpired) toast(t("common.actionFailed", { reason: e.message }), "err");
      }
    });
  }

  /* ---------------- Admin Credentials ---------------- */

  async function genAdminUsername() {
    try {
      const res = await api("/api/admin-auth/generate-username", { method: "POST" });
      const el = document.getElementById("a_user");
      if (el && res?.username) {
        el.value = res.username;
        el.dataset.dirty = "1";
        copyText(res.username, t("admin.userRegenOk"));
      }
    } catch (e) {
      if (!e.isAuthExpired) toast(t("common.actionFailed", { reason: e.message }), "err");
    }
  }

  async function saveAdminAuth(triggerEl) {
    const username = String(document.getElementById("a_user")?.value || "").trim();
    const new_password = String(document.getElementById("a_pass")?.value || "");
    if (!username) {
      toast(translateError(400, "username is required"), "err");
      return;
    }
    const ok = await openConfirm({
      title: t("admin.saveBtn"),
      desc: t("admin.userLabel") + ": " + username,
      confirmLabel: t("btn.confirm"),
      danger: false,
      triggerEl,
    });
    if (!ok) return;

    const btn = document.getElementById("saveAdminAuthBtn");
    if (btn) btn.disabled = true;
    try {
      await api("/api/admin-auth", {
        method: "PUT",
        body: JSON.stringify({ username, new_password }),
      });
      const uEl = document.getElementById("a_user");
      if (uEl) delete uEl.dataset.dirty;
      clearAdminPassField();
      toast(t("admin.saved"), "ok");
      await refreshView("settings-admin", false);
    } catch (e) {
      if (!e.isAuthExpired) toast(t("common.actionFailed", { reason: e.message }), "err");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  /* ---------------- Gateway Ports Read-Only, Red Confirm & 202 Drain Poll ---------------- */

  function portsEqual(a, b) {
    if (!a || !b) return false;
    return (
      Boolean(a.sftp_enabled) === Boolean(b.sftp_enabled) &&
      Number(a.sftp_port) === Number(b.sftp_port) &&
      Boolean(a.ftp_enabled) === Boolean(b.ftp_enabled) &&
      Number(a.ftp_port) === Number(b.ftp_port) &&
      Number(a.pasv_start) === Number(b.pasv_start) &&
      Number(a.pasv_end) === Number(b.pasv_end) &&
      Number(a.reload_port || 8443) === Number(b.reload_port || 8443)
    );
  }

  function stopPortsDrain() {
    if (!PORTS_DRAIN) return;
    clearInterval(PORTS_DRAIN.tickId);
    clearInterval(PORTS_DRAIN.pollId);
    PORTS_DRAIN = null;
  }

  function validatePortsClient(p) {
    if (!p.sftp_enabled && !p.ftp_enabled) {
      return t("ports.errNoneEnabled");
    }
    const reserved = [22, 25, 53, 80, 443, 26379];
    const isPort = (v) => Number.isInteger(v) && v >= 1 && v <= 65535;
    if (!isPort(p.sftp_port) || !isPort(p.ftp_port) || !isPort(p.pasv_start) || !isPort(p.pasv_end)) {
      return translateError(400, "port must be 1-65535");
    }
    if (p.pasv_start < 1024 || p.pasv_end < 1024 || p.pasv_end < p.pasv_start || p.pasv_end - p.pasv_start + 1 > 10) {
      return t("ports.errPasvRange");
    }
    if (p.sftp_enabled && reserved.includes(p.sftp_port)) return t("ports.errReservedPort");
    if (p.ftp_enabled && reserved.includes(p.ftp_port)) return t("ports.errReservedPort");
    if (p.ftp_enabled && reserved.some((rp) => rp >= p.pasv_start && rp <= p.pasv_end)) {
      return t("ports.errReservedPort");
    }
    if (p.sftp_enabled && p.sftp_port === 8443) return t("ports.errPortConflict");
    if (p.ftp_enabled && p.ftp_port === 8443) return t("ports.errPortConflict");
    if (p.ftp_enabled && 8443 >= p.pasv_start && 8443 <= p.pasv_end) return t("ports.errPortConflict");
    if (p.sftp_enabled && p.ftp_enabled) {
      if (p.sftp_port === p.ftp_port) return t("ports.errPortConflict");
      if (p.sftp_port >= p.pasv_start && p.sftp_port <= p.pasv_end) return t("ports.errPortConflict");
    }
    if (p.ftp_enabled && p.ftp_port >= p.pasv_start && p.ftp_port <= p.pasv_end) {
      return t("ports.errPortConflict");
    }
    return "";
  }

  async function verifyPortsNow(manual = false) {
    if (PORTS_DRAIN && PORTS_DRAIN.checking) return;
    if (PORTS_DRAIN) PORTS_DRAIN.checking = true;
    try {
      const gp = await api("/api/gateway-ports/verify", { method: "POST" });
      FW_LOADED = true;
      if (gp?.ports) GATEWAY_PORTS = gp.ports;
      STATE.portsInfo = gp || null;
      mergeGatewayLive(gp);
      const pruneWarn = Boolean(gp?.firewall_linked && gp?.firewall_pruned === false);
      const liveStatus = gp?.live_status || "unreachable";

      if (PORTS_DRAIN) {
        if (gp?.live_verified === true && portsEqual(gp.live_ports, PORTS_DRAIN.targetPorts)) {
          stopPortsDrain();
          PORTS_BANNER = { kind: "ready", pruneWarn, fwErr: gp?.firewall_error || "" };
          toast(pruneWarn ? t("ports.drainPrunedNo") : t("ports.drainReady"), pruneWarn ? "warn" : "ok", pruneWarn ? 6500 : undefined);
        } else if (manual) {
          toast(t("ports.verifyNotReady", { status: liveStatus }), "warn");
        }
      } else if (PORTS_BANNER?.kind === "timeout" || PORTS_BANNER?.kind === "error" || (PORTS_BANNER?.kind === "ready" && PORTS_BANNER.pruneWarn)) {
        if (gp?.live_verified === true) {
          PORTS_BANNER = { kind: "ready", pruneWarn, fwErr: gp?.firewall_error || "" };
          toast(pruneWarn ? t("ports.drainPrunedNo") : t("ports.drainReady"), pruneWarn ? "warn" : "ok", pruneWarn ? 6500 : undefined);
        } else if (manual) {
          toast(t("ports.verifyNotReady", { status: liveStatus }), "warn");
        }
      } else if (manual) {
        if (gp?.live_verified === true) {
          toast(pruneWarn ? t("ports.drainPrunedNo") : t("ports.drainReady"), pruneWarn ? "warn" : "ok", pruneWarn ? 6500 : undefined);
        } else {
          toast(t("ports.verifyNotReady", { status: liveStatus }), "warn");
        }
      }
      renderPortsPanel();
      renderEndpoints();
    } catch (e) {
      if (manual && !e.isAuthExpired) {
        toast(t("common.actionFailed", { reason: e.message }), "err");
      }
    } finally {
      if (PORTS_DRAIN) PORTS_DRAIN.checking = false;
    }
  }

  function startPortsDrainPoll(targetPorts, drainSecs) {
    stopPortsDrain();
    const totalSecs = Math.max(10, Number(drainSecs || 55));
    const startedAt = Date.now();
    PORTS_BANNER = { kind: "drain", total: totalSecs, remain: totalSecs };
    renderGatewayOpsDetailPanel();
    renderPortsStatusBanner();

    const tickId = setInterval(() => {
      if (!PORTS_DRAIN) return;
      const elapsed = Math.floor((Date.now() - PORTS_DRAIN.startedAt) / 1000);
      const remain = Math.max(0, PORTS_DRAIN.totalSecs - elapsed);
      PORTS_BANNER = { kind: "drain", total: PORTS_DRAIN.totalSecs, remain };
      const descEl = document.getElementById("portsDrainDesc");
      if (descEl) {
        descEl.textContent = t("ports.drainDesc", { total: PORTS_DRAIN.totalSecs, remain });
      } else {
        renderGatewayOpsDetailPanel();
    renderPortsStatusBanner();
      }
      if (remain <= 0) {
        stopPortsDrain();
        PORTS_BANNER = { kind: "timeout" };
        renderPortsPanel();
      }
    }, 1000);

    const pollId = setInterval(() => {
      verifyPortsNow(false);
    }, 5000);

    PORTS_DRAIN = { targetPorts, totalSecs, startedAt, tickId, pollId, checking: false };
    renderPortsPanel();
  }

  async function saveGatewayPorts(triggerEl) {
    if (PORTS_DRAIN) {
      toast(t("ports.drainTitle"), "warn");
      return;
    }
    const cur = STATE.portsInfo?.ports || GATEWAY_PORTS;
    const nextPayload = {
      sftp_enabled: Boolean(document.getElementById("p_sftp_en")?.checked),
      sftp_port: Number(document.getElementById("p_sftp")?.value),
      ftp_enabled: Boolean(document.getElementById("p_ftp_en")?.checked),
      ftp_port: Number(document.getElementById("p_ftp")?.value),
      pasv_start: Number(document.getElementById("p_pasv_s")?.value),
      pasv_end: Number(document.getElementById("p_pasv_e")?.value),
      reload_port: 8443,
    };

    const clientErr = validatePortsClient(nextPayload);
    if (clientErr) {
      toast(clientErr, "err", 5500);
      return;
    }

    const diffs = [];
    const fmtSvc = (en, port) => (en ? t("ports.serviceOn", { port }) : t("ports.serviceOff"));
    if (Boolean(cur.sftp_enabled) !== nextPayload.sftp_enabled || Number(cur.sftp_port) !== nextPayload.sftp_port) {
      diffs.push([t("ports.sftpService"), fmtSvc(cur.sftp_enabled, cur.sftp_port) + " → " + fmtSvc(nextPayload.sftp_enabled, nextPayload.sftp_port)]);
    }
    if (Boolean(cur.ftp_enabled) !== nextPayload.ftp_enabled || Number(cur.ftp_port) !== nextPayload.ftp_port) {
      diffs.push([t("ports.ftpService"), fmtSvc(cur.ftp_enabled, cur.ftp_port) + " → " + fmtSvc(nextPayload.ftp_enabled, nextPayload.ftp_port)]);
    }
    if (Number(cur.pasv_start) !== nextPayload.pasv_start || Number(cur.pasv_end) !== nextPayload.pasv_end) {
      diffs.push([t("ports.pasvRange"), cur.pasv_start + "-" + cur.pasv_end + " → " + nextPayload.pasv_start + "-" + nextPayload.pasv_end]);
    }

    if (!diffs.length) {
      toast(t("ports.confirmNoChange"), "warn");
      return;
    }

    const extraHtml =
      '<div class="confirm-diff">' +
      diffs
        .map((d) => '<div class="confirm-diff-row"><span>' + esc(d[0]) + "</span><strong>" + esc(d[1]) + "</strong></div>")
        .join("") +
      "</div>";

    const ok = await openConfirm({
      title: t("ports.confirmTitle"),
      desc: t("ports.confirmDesc"),
      extraHtml,
      confirmLabel: t("ports.confirmBtn"),
      danger: true,
      triggerEl,
    });
    if (!ok) return;

    const btn = document.getElementById("savePortsBtn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = t("btn.saving");
    }

    try {
      const res = await api("/api/gateway-ports", {
        method: "PUT",
        body: JSON.stringify(nextPayload),
      });
      PORTS_EDITING = false;
      if (res.pending) {
        startPortsDrainPoll(nextPayload, res.drain_timeout_secs || 55);
      } else {
        stopPortsDrain();
        if (res.ports) GATEWAY_PORTS = res.ports;
        PORTS_BANNER = { kind: "ready", pruneWarn: false };
        toast(t("ports.drainReady"), "ok");
      }
      await refreshView("settings-ports", false);
    } catch (e) {
      if (!e.isAuthExpired) {
        if (e.status === 400) {
          toast(e.message, "err", 5500);
          return;
        }
        stopPortsDrain();
        PORTS_BANNER = { kind: "error", status: e.status || 500, raw: e.raw || e.message, data: e.data || null };
        renderPortsPanel();
        await refreshView("settings-ports", false);
      }
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = t("ports.saveBtn");
      }
    }
  }

  /* ---------------- Language Switcher ---------------- */

  function syncAppI18n() {
    setLang(getLang());
    applyI18nDom(document);
    document.title = t("app.title");

    const langBtn = document.getElementById("langToggleBtn");
    if (langBtn) {
      langBtn.textContent = t("lang.switchLabel");
      langBtn.setAttribute("aria-label", t("lang.switchAria"));
    }

    const aPass = document.getElementById("a_pass");
    const aPassBtn = document.getElementById("toggleAdminPassBtn");
    if (aPass && aPassBtn) {
      aPassBtn.textContent = aPass.type === "text" ? t("btn.hide") : t("btn.show");
    }
    document.querySelectorAll('button[data-action="refresh"]:disabled .btn-label').forEach((el) => {
      el.textContent = t("btn.refreshing");
    });
    if (PORTS_RELOADING) {
      const rb = document.getElementById("reloadGatewayBtn");
      if (rb) rb.textContent = t("ports.reloading");
    }

    setConnStatus(connMode);
    syncWorkspaceDom();
    renderAll();
    refreshOpenDrawer();
  }

  /* ---------------- Filter Chip Helpers ---------------- */

  function setActiveChip(group, value) {
    document.querySelectorAll('[data-filter-group="' + group + '"] .chip').forEach((chip) => {
      const active = chip.dataset.filter === value;
      chip.classList.toggle("active", active);
      chip.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  async function openPullHistoryDrawer(pullId, triggerEl, opts = {}) {
    const p = STATE.pulls.find((item) => item.id === pullId);
    if (!p) return;
    openDrawer({
      title: t("pulls.historyTitle", { name: p.name || p.id }),
      sub: (p.remote_dir || "/") + " → sftp/" + String(p.s3_prefix || "").replace(/^\/+/, ""),
      bodyHtml: '<div class="empty-desc">' + esc(t("logs.loading")) + "</div>",
      footHtml: '<button type="button" class="btn btn-ghost btn-sm" data-action="close-drawer">' + esc(t("btn.close")) + "</button>",
      triggerEl,
      context: { kind: "pull-history", id: pullId },
      preserveFocus: Boolean(opts.preserveFocus),
      preserveScroll: Boolean(opts.preserveScroll),
    });
    try {
      const res = await api("/api/pulls/" + encodeURIComponent(pullId) + "/history?limit=100");
      if (DRAWER_CONTEXT?.kind !== "pull-history" || DRAWER_CONTEXT?.id !== pullId) return;
      const rows = res?.history || [];
      const total = Number(res?.total || rows.length);
      const bodyEl = document.getElementById("drawerBody");
      if (!bodyEl) return;
      if (!rows.length) {
        bodyEl.innerHTML = '<div class="empty-title">' + esc(t("pulls.historyEmpty")) + "</div>";
        return;
      }
      bodyEl.innerHTML =
        '<p class="field-hint num">' + esc(t("pulls.historyTotal", { total, shown: rows.length })) + "</p>" +
        '<div class="pull-hist-list">' +
        rows
          .map((h) => (
            '<div class="pull-hist-item">' +
            '<div class="cell-main"><code>' + esc(h.remote_path || "-") + '</code> <span class="badge badge-gray num">' + esc(fmtBytes(h.size_bytes)) + "</span></div>" +
            '<div class="cell-sub"><code>' + esc(h.s3_key || "-") + "</code></div>" +
            '<div class="cell-sub num">' + esc(fmtTime(h.pulled_at)) + "</div>" +
            "</div>"
          ))
          .join("") +
        "</div>";
    } catch (e) {
      if (!e.isAuthExpired) {
        const bodyEl = document.getElementById("drawerBody");
        if (bodyEl) bodyEl.innerHTML = '<div class="callout callout-err">' + esc(e.message) + "</div>";
      }
    }
  }

  function resetFilterGroup(group) {
    if (group === "users") {
      FILTERS.usersSearch = "";
      FILTERS.usersType = "all";
      const el = document.getElementById("partnerSearch");
      if (el) el.value = "";
      setActiveChip("users", "all");
      renderUsers();
    } else if (group === "rules") {
      FILTERS.rulesSearch = "";
      const el = document.getElementById("ruleSearch");
      if (el) el.value = "";
      renderRules();
    } else if (group === "mft") {
      FILTERS.mftSearch = "";
      const el = document.getElementById("mftSearch");
      if (el) el.value = "";
      renderMftLogs();
    } else if (group === "targets") {
      FILTERS.targetsSearch = "";
      const el = document.getElementById("targetSearch");
      if (el) el.value = "";
      renderTargets();
    } else if (group === "routes") {
      FILTERS.routesSearch = "";
      const el = document.getElementById("routeSearch");
      if (el) el.value = "";
      renderRoutes();
    } else if (group === "pulls") {
      FILTERS.pullsSearch = "";
      const el = document.getElementById("pullSearch");
      if (el) el.value = "";
      renderPulls();
    } else if (group === "jobs") {
      FILTERS.jobsSearch = "";
      FILTERS.jobsStatus = "all";
      const el = document.getElementById("jobSearch");
      if (el) el.value = "";
      setActiveChip("jobs", "all");
      renderJobs();
    } else if (group === "logs") {
      clearTimeout(logFilterTimer);
      applyLogsChipState("all");
      LOG_PAGER.q = "";
      LOG_PAGER.username = "";
      LOG_PAGER.remote_ip = "";
      LOG_PAGER.protocol = "";
      LOG_PAGER.range = "";
      LOG_PAGER.page = 1;
      const el = document.getElementById("logFilter");
      if (el) el.value = "";
      const pEl = document.getElementById("logProtoFilter");
      if (pEl) pEl.value = "";
      const rEl = document.getElementById("logRangeFilter");
      if (rEl) rEl.value = "";
      setActiveChip("logs", "all");
      fetchLogsPage();
    } else if (group === "bans") {
      FILTERS.bansSearch = "";
      const el = document.getElementById("banSearch");
      if (el) el.value = "";
      renderBans();
    }
  }

  /* ---------------- Event Delegation (Zero Inline Handlers) ---------------- */

  document.addEventListener("click", (ev) => {
    // 1. Workspace nav click
    const tabBtn = ev.target.closest("[data-tab]");
    if (tabBtn && tabBtn.dataset.tab) {
      switchWorkspace(tabBtn.dataset.tab);
      return;
    }

    // 2. Sub-tab click
    const subBtn = ev.target.closest("[data-subtab]");
    if (subBtn && subBtn.dataset.subtab) {
      switchSubtab(subBtn.dataset.subtab);
      return;
    }

    // 3. KPI Jump click
    const jumpBtn = ev.target.closest("[data-jump]");
    if (jumpBtn && jumpBtn.dataset.jump) {
      const j = jumpBtn.dataset.jump;
      if (j === "partners") switchWorkspace("partners", "partners-accounts");
      else if (j === "transfers") switchWorkspace("transfers", "transfers-targets");
      else if (j === "jobs-fail") {
        const failedCount = STATE.jobs.filter((x) => x.status === "failed").length;
        const pendingCount = STATE.jobs.filter((x) => x.status === "pending" || x.status === "running").length;
        const nextFilter = failedCount > 0 ? "failed" : (pendingCount > 0 ? "pending" : "all");
        FILTERS.jobsStatus = nextFilter;
        setActiveChip("jobs", nextFilter);
        switchWorkspace("transfers", "transfers-jobs");
        renderJobs();
      } else if (j === "bans") {
        switchWorkspace("security", "security-bans");
      }
      return;
    }

    // 4. Filter chips
    const chip = ev.target.closest("[data-filter-group] .chip[data-filter]");
    if (chip) {
      const grpEl = chip.closest("[data-filter-group]");
      const group = grpEl?.dataset.filterGroup;
      const val = chip.dataset.filter || "all";
      setActiveChip(group, val);
      if (group === "users") {
        FILTERS.usersType = val;
        renderUsers();
      } else if (group === "jobs") {
        FILTERS.jobsStatus = val;
        renderJobs();
      } else if (group === "logs") {
        clearTimeout(logFilterTimer);
        LOG_PAGER.q = String(document.getElementById("logFilter")?.value || "").trim();
        applyLogsChipState(val);
        LOG_PAGER.page = 1;
        fetchLogsPage();
      }
      return;
    }

    // 5. Delegated data-action handlers
    const btn = ev.target.closest("[data-action]");
    if (!btn) return;
    const { action, id, username, next, ep, target, preset, perms, group, page, ip, name, userId, fp, field, val } = btn.dataset;

    if (action === "toggle-lang") {
      setLang(getLang() === "zh" ? "en" : "zh");
      syncAppI18n();
    } else if (action === "toggle-diag-mode") {
      DIAG_MODE = !DIAG_MODE;
      try {
        localStorage.setItem(DIAG_STORAGE_KEY, DIAG_MODE ? "1" : "0");
      } catch {}
      syncDiagModeUi();
      if (DIAG_MODE && CURRENT_TAB === "settings" && ACTIVE_SUBTAB.settings === "settings-ports") {
        const fwDetails = document.getElementById("fwRulesDetails");
        if (fwDetails) fwDetails.open = true;
        if (!FW_LOADED) loadFirewallRules(false);
      }
      renderAll();
      refreshOpenDrawer();
      toast(t(DIAG_MODE ? "diag.enabledToast" : "diag.disabledToast"), "ok", 2400);
    } else if (action === "copy-id" && id) {
      copyText(id, t("diag.copiedId", { id }));
    } else if (action === "copy-ip" && ip) {
      copyText(ip, t("diag.copiedIp", { ip }));
    } else if (action === "copy-fp" && fp) {
      copyText(fp, t("diag.copiedFp"));
    } else if (action === "copy-drawer-json" && LAST_DRAWER_JSON) {
      copyText(LAST_DRAWER_JSON, t("diag.copiedJson"));
    } else if (action === "toggle-clamp") {
      const wrap = btn.closest(".cell-clamp-wrap");
      const textEl = wrap ? wrap.querySelector(".cell-clamp-3") : null;
      if (textEl) {
        const nextExp = !textEl.classList.contains("expanded");
        textEl.classList.toggle("expanded", nextExp);
        btn.setAttribute("aria-expanded", nextExp ? "true" : "false");
        btn.textContent = t(nextExp ? "diag.collapseText" : "diag.expandText");
      }
    } else if (action === "filter-log-exact" && field && val) {
      clearTimeout(logFilterTimer);
      LOG_PAGER.q = String(document.getElementById("logFilter")?.value || "").trim();
      if (field === "username") LOG_PAGER.username = String(val);
      else if (field === "remote_ip") LOG_PAGER.remote_ip = String(val);
      LOG_PAGER.page = 1;
      fetchLogsPage();
      const logInput = document.getElementById("logFilter");
      if (logInput) {
        try {
          logInput.focus();
        } catch {}
      }
    } else if (action === "clear-log-exact" && field) {
      clearTimeout(logFilterTimer);
      LOG_PAGER.q = String(document.getElementById("logFilter")?.value || "").trim();
      if (field === "username") LOG_PAGER.username = "";
      else if (field === "remote_ip") LOG_PAGER.remote_ip = "";
      else if (field === "protocol") {
        LOG_PAGER.protocol = "";
        const pEl = document.getElementById("logProtoFilter");
        if (pEl) pEl.value = "";
      } else if (field === "range") {
        LOG_PAGER.range = "";
        const rEl = document.getElementById("logRangeFilter");
        if (rEl) rEl.value = "";
      }
      LOG_PAGER.page = 1;
      fetchLogsPage();
    } else if (action === "ban-from-log" && ip) {
      const logItem = STATE.logs.find((item) => item.id === id);
      const reason = logItem
        ? t("logs.banFromLogReason", { action: humanAction(logItem.action), user: logItem.username || "-" })
        : t("form.banDefaultReason");
      const savedTrigger = drawerTriggerEl;
      closeDrawer();
      openNewBanModal(savedTrigger, { ip, reason });
    } else if (action === "view-banned-ip" && ip) {
      closeDrawer();
      FILTERS.bansSearch = String(ip);
      const banInput = document.getElementById("banSearch");
      if (banInput) banInput.value = String(ip);
      switchWorkspace("security", "security-bans");
      renderBans();
    } else if (action === "reload-gateway") {
      reloadGatewayNow(btn);
    } else if (action === "open-sidebar") {
      openSidebar();
    } else if (action === "close-sidebar") {
      closeSidebar();
    } else if (action === "refresh") {
      refreshView(btn.dataset.refreshSubtab || ACTIVE_SUBTAB[CURRENT_TAB], true, btn);
    } else if (action === "toggle-guide") {
      const panel = document.getElementById("quickGuidePanel");
      const nextOpen = panel ? panel.classList.contains("hidden") : true;
      setQuickGuideOpen(nextOpen, true);
    } else if (action === "logout") {
      logout();
    } else if (action === "close-dialog") {
      closeDialog();
    } else if (action === "close-confirm") {
      resolveConfirm(false);
    } else if (action === "close-drawer") {
      closeDrawer();
    } else if (action === "close-toast") {
      hideToast();
    } else if (action === "copy-ep") {
      if (ep === "sftp" && GATEWAY_PORTS.sftp_enabled) {
        const v = GATEWAY_HOST + ":" + GATEWAY_PORTS.sftp_port;
        copyText(v, t("guide.copiedEp", { value: v }));
      } else if (ep === "ftp" && GATEWAY_PORTS.ftp_enabled) {
        const v = GATEWAY_HOST + ":" + GATEWAY_PORTS.ftp_port;
        copyText(v, t("guide.copiedEp", { value: v }));
      }
    } else if (action === "copy-conn") {
      copyPartnerConn(id);
    } else if (action === "open-partner-drawer") {
      openPartnerDrawer(id, btn);
    } else if (action === "open-log-drawer") {
      openLogDrawer(id, btn);
    } else if (action === "open-job-drawer") {
      openJobDrawer(id, btn);
    } else if (action === "jump-user-logs") {
      clearTimeout(logFilterTimer);
      const uname = String(username || "");
      closeDrawer();
      applyLogsChipState("all");
      setActiveChip("logs", "all");
      LOG_PAGER.q = "";
      LOG_PAGER.username = uname;
      LOG_PAGER.remote_ip = "";
      LOG_PAGER.protocol = "";
      LOG_PAGER.range = "";
      LOG_PAGER.page = 1;
      const logInput = document.getElementById("logFilter");
      if (logInput) logInput.value = "";
      const protoSel = document.getElementById("logProtoFilter");
      if (protoSel) protoSel.value = "";
      const rangeSel = document.getElementById("logRangeFilter");
      if (rangeSel) rangeSel.value = "";
      switchWorkspace("security", "security-logs");
      fetchLogsPage();
    } else if (action === "jump-bans") {
      closeDrawer();
      switchWorkspace("security", "security-bans");
    } else if (action === "open-new-partner") {
      openNewPartnerModal(btn);
    } else if (action === "open-new-rule") {
      openRuleModal(null, "", btn);
    } else if (action === "drawer-add-rule") {
      openRuleModal(null, userId || "", btn);
    } else if (action === "open-new-target") {
      openTargetModal(null, btn);
    } else if (action === "open-new-route") {
      openRouteModal(null, btn);
    } else if (action === "open-new-pull") {
      openPullModal(null, btn);
    } else if (action === "open-new-job") {
      openNewJobModal(btn);
    } else if (action === "open-new-ban") {
      openNewBanModal(btn);
    } else if (action === "add-passkey") {
      openAddPasskeyModal(btn);
    } else if (action === "edit-user") {
      openEditUserModal(id, btn);
    } else if (action === "toggle-user") {
      toggleUser(id, Number(next), btn);
    } else if (action === "del-user") {
      const u = STATE.users.find((x) => x.id === id);
      if (u) {
        deleteResource({
          url: "/api/users/" + id,
          name: u.username,
          subtab: "partners-accounts",
          closeDrawerAfter: true,
          triggerEl: btn,
        });
      }
    } else if (action === "edit-rule") {
      const r = STATE.rules.find((x) => x.id === id);
      if (r) openRuleModal(r, "", btn);
    } else if (action === "del-rule") {
      const r = STATE.rules.find((x) => x.id === id);
      if (r) {
        deleteResource({
          url: "/api/path-rules/" + id,
          name: r.virtual_path,
          subtab: "partners-rules",
          triggerEl: btn,
        });
      }
    } else if (action === "edit-target") {
      const tg = STATE.targets.find((x) => x.id === id);
      if (tg) openTargetModal(tg, btn);
    } else if (action === "toggle-target") {
      toggleTarget(id, Number(next), btn);
    } else if (action === "del-target") {
      const tg = STATE.targets.find((x) => x.id === id);
      if (tg) {
        deleteResource({
          url: "/api/targets/" + id,
          name: tg.name,
          subtab: "transfers-targets",
          triggerEl: btn,
        });
      }
    } else if (action === "edit-route") {
      const r = STATE.routes.find((x) => x.id === id);
      if (r) openRouteModal(r, btn);
    } else if (action === "toggle-route") {
      toggleRoute(id, Number(next), btn);
    } else if (action === "del-route") {
      const r = STATE.routes.find((x) => x.id === id);
      if (r) {
        deleteResource({
          url: "/api/routes/" + id,
          name: r.name,
          subtab: "transfers-routes",
          triggerEl: btn,
        });
      }
    } else if (action === "edit-pull") {
      const p = STATE.pulls.find((x) => x.id === id);
      if (p) openPullModal(p, btn);
    } else if (action === "toggle-pull") {
      togglePull(id, Number(next), btn);
    } else if (action === "del-pull") {
      const p = STATE.pulls.find((x) => x.id === id);
      if (p) {
        deleteResource({
          url: "/api/pulls/" + id,
          name: p.name,
          subtab: "transfers-pulls",
          triggerEl: btn,
        });
      }
    } else if (action === "run-pull") {
      withButtonBusy(btn, async () => {
        try {
          await api("/api/pulls/" + id + "/run", { method: "POST" });
          toast(t("pulls.runQueued"), "ok");
          await refreshView("transfers-pulls", false);
        } catch (e) {
          if (!e.isAuthExpired) toast(t("common.actionFailed", { reason: e.message }), "err");
        }
      });
    } else if (action === "retry-job") {
      withButtonBusy(btn, async () => {
        try {
          await api("/api/jobs/" + id + "/retry", { method: "POST" });
          toast(t("jobs.retrySuccess"), "ok");
          await refreshView("transfers-jobs", false);
        } catch (e) {
          if (!e.isAuthExpired) toast(t("common.actionFailed", { reason: e.message }), "err");
        }
      });
    } else if (action === "unban-ip") {
      deleteResource({
        url: "/api/ip-bans/" + id,
        name: ip || "",
        subtab: "security-bans",
        titleKey: "confirm.unbanTitle",
        descKey: "confirm.unbanDesc",
        descVars: { ip: ip || "" },
        confirmBtnKey: "confirm.unbanBtn",
        successToast: t("bans.unbanned", { ip: ip || "" }),
        triggerEl: btn,
      });
    } else if (action === "del-passkey") {
      deleteResource({
        url: "/api/passkeys/" + id,
        name: name || "",
        subtab: "settings-admin",
        titleKey: "confirm.deleteTitle",
        descKey: "confirm.passkeyDeleteDesc",
        descVars: { name: name || "" },
        confirmBtnKey: "confirm.deleteBtn",
        successToast: t("passkey.deleteOk"),
        triggerEl: btn,
      });
    } else if (action === "toggle-pass") {
      togglePassVis(target, btn);
    } else if (action === "gen-pass") {
      genPass(target);
    } else if (action === "gen-username") {
      withButtonBusy(btn, () => genSafeUsername("f_name", false));
    } else if (action === "select-role-preset") {
      SELECTED_ROLE_PRESET = preset || "none";
      document.querySelectorAll('#modalBody [data-action="select-role-preset"]').forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      const subWrap = document.getElementById("f_preset_s3_wrap");
      if (subWrap) subWrap.classList.toggle("hidden", SELECTED_ROLE_PRESET === "none");
    } else if (action === "apply-perm-preset") {
      const list = String(perms || "").split(",").filter(Boolean);
      document.querySelectorAll('#modalBody input[name="f_perm"]').forEach((cb) => {
        cb.checked = list.includes(cb.value);
      });
    } else if (action === "copy-handoff-zh" && HANDOFF_DATA) {
      copyText(buildHandoffText("zh", HANDOFF_DATA), t("handoff.copiedZh"));
    } else if (action === "copy-handoff-en" && HANDOFF_DATA) {
      copyText(buildHandoffText("en", HANDOFF_DATA), t("handoff.copiedEn"));
    } else if (action === "copy-fp-zh") {
      const host = (document.getElementById("f_thost")?.value || "").trim();
      const port = (document.getElementById("f_tport")?.value || "").trim();
      copyText(buildFingerprintRequest("zh", host, port), t("common.copied"));
    } else if (action === "copy-fp-en") {
      const host = (document.getElementById("f_thost")?.value || "").trim();
      const port = (document.getElementById("f_tport")?.value || "").trim();
      copyText(buildFingerprintRequest("en", host, port), t("common.copied"));
    } else if (action === "copy-keyscan") {
      const pre = document.getElementById("keyscanCmdPreview");
      if (pre) copyText(pre.textContent, t("common.copied"));
    } else if (action === "copy-admin-user") {
      const val = document.getElementById("a_user")?.value || "";
      if (val) copyText(val, t("admin.userCopied"));
    } else if (action === "gen-admin-user") {
      withButtonBusy(btn, () => genAdminUsername());
    } else if (action === "save-admin-auth") {
      saveAdminAuth(btn);
    } else if (action === "refresh-firewall") {
      withButtonBusy(btn, () => loadFirewallRules(true));
    } else if (action === "unlock-ports") {
      PORTS_EDITING = true;
      renderPortsPanel();
    } else if (action === "cancel-ports") {
      PORTS_EDITING = false;
      renderPortsPanel();
    } else if (action === "save-ports") {
      saveGatewayPorts(btn);
    } else if (action === "verify-ports-now") {
      withButtonBusy(btn, () => verifyPortsNow(true));
    } else if (action === "dismiss-ports-banner") {
      stopPortsDrain();
      PORTS_BANNER = null;
      renderPortsPanel();
    } else if (action === "log-page") {
      let targetPage = LOG_PAGER.page;
      if (page === "first") targetPage = 1;
      else if (page === "prev") targetPage = Math.max(1, LOG_PAGER.page - 1);
      else if (page === "next") targetPage = Math.min(LOG_PAGER.total_pages, LOG_PAGER.page + 1);
      else if (page === "last") targetPage = LOG_PAGER.total_pages;
      if (targetPage !== LOG_PAGER.page) {
        LOG_PAGER.page = targetPage;
        fetchLogsPage();
      }
    } else if (action === "reset-filter") {
      resetFilterGroup(group);
    } else if (action === "probe-gateway-status") {
      withButtonBusy(btn, () => refreshGatewayStatus(true));
    } else if (action === "copy-self-ssh-fp" && fp) {
      copyText(fp, t("ops.sshFpCopied"));
    } else if (action === "sort-users" && field) {
      if (USERS_SORT.field === field) {
        USERS_SORT.dir = USERS_SORT.dir === "asc" ? "desc" : "asc";
      } else {
        USERS_SORT.field = field;
        USERS_SORT.dir = field === "username" ? "asc" : "desc";
      }
      renderUsers();
    } else if (action === "open-pull-history" && id) {
      openPullHistoryDrawer(id, btn);
    } else if (action === "open-mft-in-logs") {
      clearTimeout(logFilterTimer);
      applyLogsChipState("xshipping");
      setActiveChip("logs", "xshipping");
      LOG_PAGER.q = "";
      LOG_PAGER.username = "";
      LOG_PAGER.remote_ip = "";
      LOG_PAGER.protocol = "";
      LOG_PAGER.range = "";
      LOG_PAGER.page = 1;
      const logInput = document.getElementById("logFilter");
      if (logInput) logInput.value = "";
      const protoSel = document.getElementById("logProtoFilter");
      if (protoSel) protoSel.value = "";
      const rangeSel = document.getElementById("logRangeFilter");
      if (rangeSel) rangeSel.value = "";
      switchWorkspace("security", "security-logs");
      fetchLogsPage();
    } else if (action === "export-logs-csv") {
      (async () => {
        try {
          const qs = buildLogQueryString({ format: "csv" });
          const res = await fetch("/api/audit-logs?" + qs + "&limit=1000", {
            credentials: "same-origin",
          });
          if (res.status === 401) {
            toast(t("common.sessionExpired"), "err");
            setTimeout(() => {
              location.href = "/";
            }, 600);
            return;
          }
          if (!res.ok) {
            const errBody = await res.json().catch(() => null);
            toast(translateError(res.status, errBody?.error || "HTTP " + res.status), "err");
            return;
          }
          const blob = await res.blob();
          const objUrl = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = objUrl;
          a.download = "sftp-audit-logs.csv";
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
          toast(t("logs.exportStarted"), "ok");
        } catch (e) {
          toast(t("common.loadFailed", { reason: e?.message || "network" }), "err");
        }
      })();
    }
  });

  // Delegated input listeners (search boxes, dynamic modal fields, ports PASV hint)
  document.addEventListener("input", (ev) => {
    const id = ev.target?.id;
    if (!id) return;
    if (id === "partnerSearch") {
      FILTERS.usersSearch = ev.target.value;
      renderUsers();
    } else if (id === "ruleSearch") {
      FILTERS.rulesSearch = ev.target.value;
      renderRules();
    } else if (id === "mftSearch") {
      FILTERS.mftSearch = ev.target.value;
      renderMftLogs();
    } else if (id === "targetSearch") {
      FILTERS.targetsSearch = ev.target.value;
      renderTargets();
    } else if (id === "routeSearch") {
      FILTERS.routesSearch = ev.target.value;
      renderRoutes();
    } else if (id === "pullSearch") {
      FILTERS.pullsSearch = ev.target.value;
      renderPulls();
    } else if (id === "jobSearch") {
      FILTERS.jobsSearch = ev.target.value;
      renderJobs();
    } else if (id === "banSearch") {
      FILTERS.bansSearch = ev.target.value;
      renderBans();
    } else if (id === "logFilter") {
      clearTimeout(logFilterTimer);
      const val = ev.target.value;
      logFilterTimer = setTimeout(() => {
        LOG_PAGER.q = String(val || "").trim();
        LOG_PAGER.page = 1;
        fetchLogsPage();
      }, 280);
    } else if (id === "a_user") {
      ev.target.dataset.dirty = "1";
    } else if (id === "p_pasv_s" || id === "p_pasv_e") {
      updatePasvHint();
    } else if (id === "f_thost" || id === "f_tport") {
      updateKeyscanPreview();
    } else if (id === "f_pinterval") {
      updatePullIntervalPreview();
    } else if (id === "f_bip") {
      const warnEl = document.getElementById("banPrivateWarn");
      if (warnEl) {
        const normVal = normalizeIpClient(ev.target.value);
        const isPriv = isPrivateOrLoopbackIp(normVal);
        warnEl.textContent = isPriv ? t("form.banPrivateWarn", { ip: normVal }) : "";
        warnEl.classList.toggle("hidden", !isPriv);
      }
    }
  });

  // Delegated change listeners (protocol toggles, checkboxes, log page size)
  document.addEventListener("change", (ev) => {
    const el = ev.target;
    if (!el) return;
    if (el.id === "logPageSize") {
      LOG_PAGER.page_size = Number(el.value) || 50;
      LOG_PAGER.page = 1;
      fetchLogsPage();
    } else if (el.id === "logProtoFilter") {
      LOG_PAGER.protocol = String(el.value || "").trim().toLowerCase();
      LOG_PAGER.page = 1;
      fetchLogsPage();
    } else if (el.id === "logRangeFilter") {
      LOG_PAGER.range = String(el.value || "").trim();
      LOG_PAGER.page = 1;
      fetchLogsPage();
    } else if (el.id === "f_tproto") {
      syncTargetProtocolFields(EDIT_CONTEXT?.mode === "create");
    } else if (el.id === "f_pdel") {
      syncPullDeleteWarn();
    } else if (el.name === "f_proto") {
      syncFtpPlainWarning();
    }
  });

  // Native <dialog> form submit & Escape cancel handlers
  const modalForm = document.getElementById("modalForm");
  if (modalForm) {
    modalForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      if (HANDOFF_DATA) {
        closeDialog();
        return;
      }
      submitModal();
    });
  }

  const appDialog = document.getElementById("appDialog");
  if (appDialog) {
    appDialog.addEventListener("cancel", (ev) => {
      ev.preventDefault();
      if (!DIALOG_SUBMITTING) closeDialog();
    });
  }

  window.addEventListener("pagehide", () => {
    clearAdminPassField();
    wipeDialogMemory();
  });

  const confirmForm = document.getElementById("confirmForm");
  if (confirmForm) {
    confirmForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      resolveConfirm(true);
    });
  }

  const confirmDialog = document.getElementById("confirmDialog");
  if (confirmDialog) {
    confirmDialog.addEventListener("cancel", (ev) => {
      ev.preventDefault();
      resolveConfirm(false);
    });
  }

  // Escape closes Drawer or Mobile Sidebar when no <dialog> is open
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape") return;
    if (appDialog?.open || confirmDialog?.open) return;
    const dr = document.getElementById("detailDrawer");
    if (dr && dr.classList.contains("open")) {
      ev.preventDefault();
      closeDrawer();
      return;
    }
    const sb = document.getElementById("sidebar");
    if (sb && sb.classList.contains("open")) {
      ev.preventDefault();
      closeSidebar();
    }
  });

  // Boot
  restoreUrlState();
  syncDiagModeUi();
  syncQuickGuideDefault(false);
  syncAppI18n();
  refreshAll(false);
}

let _cachedLoginScript = null;
let _cachedAppRuntimeSrc = null;

export function getLoginClientScript() {
  if (!_cachedLoginScript) {
    _cachedLoginScript = serializeRuntime(loginClientRuntime);
  }
  return _cachedLoginScript;
}

export function getAppClientScript({ gatewayHost = "", ports = {} } = {}) {
  const safeHost = String(gatewayHost || "your-gateway-host");
  const initialPorts = {
    sftp_enabled: ports.sftp_enabled !== undefined ? Boolean(ports.sftp_enabled) : true,
    sftp_port: Number(ports.sftp_port || 2222),
    ftp_enabled: ports.ftp_enabled !== undefined ? Boolean(ports.ftp_enabled) : true,
    ftp_port: Number(ports.ftp_port || 21),
    pasv_start: Number(ports.pasv_start || 50000),
    pasv_end: Number(ports.pasv_end || 50009),
    reload_port: Number(ports.reload_port || 8443),
  };
  if (!_cachedAppRuntimeSrc) {
    _cachedAppRuntimeSrc = appClientRuntime.toString().replace(/<\/script/gi, "<\\/script");
  }
  return (
    BUNDLER_SHIM +
    "(" +
    _cachedAppRuntimeSrc +
    ")(" +
    safeJsonForScript(safeHost) +
    ", " +
    safeJsonForScript(initialPorts) +
    ");"
  );
}
