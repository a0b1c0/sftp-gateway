const COMMON_STYLES = `
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --surface-2: #f1f5f9;
    --border: #e2e8f0;
    --border-strong: #cbd5e1;
    --text: #0f172a;
    --text-secondary: #475569;
    --muted: #64748b;
    --primary: #2563eb;
    --primary-hover: #1d4ed8;
    --primary-soft: #eff6ff;
    --danger: #dc2626;
    --danger-soft: #fef2f2;
    --success: #16a34a;
    --success-soft: #f0fdf4;
    --warn: #d97706;
    --warn-soft: #fffbeb;
    --radius: 10px;
    --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
    --shadow-md: 0 10px 30px rgba(15, 23, 42, 0.08);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "PingFang SC", "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    -webkit-font-smoothing: antialiased;
  }
  .hidden { display: none !important; }
  .field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 14px; min-width: 0; }
  .field label { font-size: 12px; font-weight: 600; color: var(--text-secondary); }
  input, select, textarea {
    width: 100%;
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border-strong);
    border-radius: 8px;
    padding: 9px 12px;
    font-size: 13px;
    transition: border-color 0.15s, box-shadow 0.15s;
    font-family: inherit;
  }
  input:focus, select:focus, textarea:focus {
    outline: none;
    border-color: var(--primary);
    box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.12);
  }
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    border-radius: 8px;
    padding: 8px 14px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    border: 1px solid transparent;
    transition: all 0.15s;
    white-space: nowrap;
  }
  .btn:disabled { opacity: 0.6; cursor: not-allowed; }
  .btn-primary { background: var(--primary); color: #fff; }
  .btn-primary:hover:not(:disabled) { background: var(--primary-hover); }
  .btn-ghost { background: var(--surface); border-color: var(--border-strong); color: var(--text-secondary); }
  .btn-ghost:hover:not(:disabled) { background: var(--surface-2); color: var(--text); }
  .btn-danger { background: var(--danger-soft); color: var(--danger); border-color: #fecaca; }
  .btn-danger:hover:not(:disabled) { background: #fee2e2; }
  .btn-sm { padding: 5px 10px; font-size: 12px; border-radius: 6px; }
  .btn-full { width: 100%; padding: 10px 16px; }
`;

export function renderLoginHtml(opts = {}) {
  const hasPasskeys = Boolean(opts.hasPasskeys);
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>登录 · SFTP / FTP 网关控制台</title>
  <style>
    ${COMMON_STYLES}
    .login-wrap {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: radial-gradient(circle at 20% 20%, #e0f2fe 0%, transparent 45%),
                  radial-gradient(circle at 80% 80%, #ede9fe 0%, transparent 45%),
                  var(--bg);
    }
    .login-card {
      width: 100%;
      max-width: 400px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 36px 32px;
      box-shadow: var(--shadow-md);
    }
    .login-logo {
      width: 44px;
      height: 44px;
      border-radius: 12px;
      background: linear-gradient(135deg, #2563eb, #0ea5e9);
      color: #fff;
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 700;
      font-size: 18px;
      margin-bottom: 18px;
      box-shadow: 0 6px 16px rgba(37, 99, 235, 0.25);
    }
    .login-card h1 { margin: 0 0 6px; font-size: 20px; font-weight: 700; letter-spacing: -0.02em; }
    .login-card p { margin: 0 0 24px; font-size: 13px; color: var(--muted); line-height: 1.5; }
    .login-error {
      background: var(--danger-soft);
      color: var(--danger);
      border: 1px solid #fecaca;
      border-radius: 8px;
      padding: 9px 12px;
      font-size: 12px;
      margin-bottom: 14px;
    }
    .hint { margin-top: 16px; font-size: 11px; color: var(--muted); text-align: center; }
    .divider { display: flex; align-items: center; gap: 10px; margin: 18px 0; color: var(--muted); font-size: 12px; }
    .divider::before, .divider::after { content: ""; flex: 1; height: 1px; background: var(--border); }
    .btn-passkey {
      background: linear-gradient(135deg, #0f172a, #1e293b);
      color: #fff;
      border: 1px solid #334155;
      box-shadow: 0 6px 16px rgba(15, 23, 42, 0.18);
    }
    .btn-passkey:hover:not(:disabled) { background: #020617; }
  </style>
</head>
<body>
  <div class="login-wrap">
    <div class="login-card">
      <div class="login-logo">SF</div>
      <h1>SFTP / FTP 网关控制台</h1>
      <p>${hasPasskeys ? "推荐使用已绑定的 Passkey / 生物识别快速登录，或使用管理员口令。" : "输入管理员口令建立安全会话，登录后可在「Passkey 安全」中绑定本机生物识别。"}</p>
      <div id="loginErr" class="login-error hidden"></div>
      ${
        hasPasskeys
          ? `<button id="passkeyBtn" type="button" class="btn btn-passkey btn-full" onclick="handlePasskeyLogin()">使用 Passkey / Touch ID 登录</button>
             <div class="divider">或使用管理员口令</div>`
          : ""
      }
      <form onsubmit="handleLogin(event)">
        <div class="field">
          <label for="loginUser">管理员用户名</label>
          <input id="loginUser" type="text" placeholder="输入带校验位的管理员用户名" autocomplete="username" ${hasPasskeys ? "" : "autofocus"} required />
        </div>
        <div class="field">
          <label for="loginToken">管理员口令</label>
          <input id="loginToken" type="password" placeholder="粘贴管理员口令" autocomplete="current-password" required />
        </div>
        <button id="loginBtn" type="submit" class="btn ${hasPasskeys ? "btn-ghost" : "btn-primary"} btn-full">口令登录</button>
      </form>
      <div class="hint">会话使用 __Host- HttpOnly · Secure · SameSite=Strict Cookie 保护</div>
    </div>
  </div>
  <script>
    try { localStorage.removeItem("sftp_gw_admin_token"); } catch {}

    function b64uToBuf(s) {
      const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
      const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out.buffer;
    }

    function bufToB64u(buf) {
      const bytes = new Uint8Array(buf);
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
    }

    async function handlePasskeyLogin() {
      const errBox = document.getElementById("loginErr");
      const btn = document.getElementById("passkeyBtn");
      errBox.classList.add("hidden");
      if (!window.PublicKeyCredential) {
        errBox.textContent = "当前浏览器不支持 WebAuthn Passkey";
        errBox.classList.remove("hidden");
        return;
      }
      btn.disabled = true;
      btn.textContent = "等待 Passkey 验证...";
      try {
        const optRes = await fetch("/api/login/passkey/options", {
          method: "POST",
          credentials: "same-origin",
        });
        const opts = await optRes.json().catch(() => ({}));
        if (!optRes.ok) throw new Error(opts.error || ("HTTP " + optRes.status));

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
        if (!cred) throw new Error("未获取到 Passkey 凭证");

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
        if (!verRes.ok) throw new Error(verData.error || ("HTTP " + verRes.status));
        location.reload();
      } catch (e) {
        errBox.textContent = "Passkey 登录失败：" + (e.message || e);
        errBox.classList.remove("hidden");
        btn.disabled = false;
        btn.textContent = "使用 Passkey / Touch ID 登录";
      }
    }

    async function handleLogin(ev) {
      ev.preventDefault();
      const userInput = document.getElementById("loginUser");
      const input = document.getElementById("loginToken");
      const errBox = document.getElementById("loginErr");
      const btn = document.getElementById("loginBtn");
      const username = userInput.value.trim();
      const token = input.value.trim();
      errBox.classList.add("hidden");
      if (!username || !token) return;

      btn.disabled = true;
      btn.textContent = "正在验证...";
      try {
        const res = await fetch("/api/login", {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ username, token }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.error || ("HTTP " + res.status));
        }
        location.reload();
      } catch (e) {
        errBox.textContent = "登录失败：" + e.message;
        errBox.classList.remove("hidden");
        btn.disabled = false;
        btn.textContent = "口令登录";
      }
    }
  </script>
</body>
</html>`;
}

export function renderAppHtml(opts = {}) {
  const gatewayHost = String(opts.gatewayHost || "your-gateway-host").replace(/["'\\<>]/g, "");
  const bucketLabel = String(opts.bucketLabel || "your-bucket/sftp/").replace(/["'\\<>]/g, "");
  const ports = opts.ports || { sftp_enabled: true, sftp_port: 2222, ftp_enabled: true, ftp_port: 21, pasv_start: 50000, pasv_end: 50009, reload_port: 8443 };
  const sftpPort = Number(ports.sftp_port || 2222);
  const ftpPort = Number(ports.ftp_port || 21);
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SFTP / FTP 网关控制台</title>
  <style>
    ${COMMON_STYLES}
    .app { display: flex; min-height: 100vh; }
    .sidebar {
      width: 224px;
      flex-shrink: 0;
      background: var(--surface);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      padding: 16px 12px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 4px 8px 16px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 14px;
    }
    .brand-icon {
      width: 32px;
      height: 32px;
      border-radius: 8px;
      background: linear-gradient(135deg, #2563eb, #0ea5e9);
      color: #fff;
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 700;
      font-size: 14px;
    }
    .brand-title { font-size: 14px; font-weight: 700; line-height: 1.2; }
    .brand-sub { font-size: 11px; color: var(--muted); }
    .nav-list { display: flex; flex-direction: column; gap: 4px; flex: 1; }
    .nav-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 9px 12px;
      border-radius: 8px;
      border: none;
      background: transparent;
      color: var(--text-secondary);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      text-align: left;
      transition: all 0.12s;
    }
    .nav-item:hover { background: var(--surface-2); color: var(--text); }
    .nav-item.active { background: var(--primary-soft); color: var(--primary); font-weight: 600; }
    .nav-badge {
      font-size: 11px;
      background: var(--surface-2);
      color: var(--muted);
      padding: 1px 7px;
      border-radius: 999px;
      font-weight: 600;
    }
    .nav-item.active .nav-badge { background: #dbeafe; color: var(--primary); }
    .sidebar-footer {
      border-top: 1px solid var(--border);
      padding-top: 12px;
      font-size: 11px;
      color: var(--muted);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      color: var(--success);
      font-weight: 600;
    }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--success); }

    .main-col { flex: 1; display: flex; flex-direction: column; min-width: 0; }
    .topbar {
      min-height: 56px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      padding: 10px clamp(14px, 2.5vw, 28px);
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
    }
    .topbar h2 { margin: 0; font-size: 16px; font-weight: 700; }
    .topbar-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }

    .content { padding: clamp(14px, 2vw, 24px) clamp(14px, 2.5vw, 28px); width: 100%; }

    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 18px;
    }
    @media (max-width: 1024px) {
      .app { flex-direction: column; }
      .sidebar {
        width: 100%;
        border-right: none;
        border-bottom: 1px solid var(--border);
        padding: 10px 14px;
        gap: 10px;
      }
      .brand { padding: 0 0 8px; margin-bottom: 0; }
      .nav-list { flex-direction: row; flex-wrap: wrap; gap: 6px; }
      .nav-item { padding: 6px 10px; gap: 6px; }
      .sidebar-footer { flex-direction: row; justify-content: space-between; align-items: center; padding-top: 8px; }
    }
    .kpi {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 16px 18px;
      box-shadow: var(--shadow-sm);
    }
    .kpi-label { font-size: 12px; color: var(--muted); margin-bottom: 6px; font-weight: 500; }
    .kpi-val { font-size: 24px; font-weight: 700; letter-spacing: -0.02em; }
    .guide-banner {
      background: linear-gradient(135deg, #f8fafc 0%, #eff6ff 100%);
      border: 1px solid #bfdbfe;
      border-radius: var(--radius);
      padding: 14px 18px;
      margin-bottom: 16px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .guide-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
    }
    .guide-endpoints {
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      font-size: 13px;
    }
    .ep-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: #ffffff;
      border: 1px solid var(--border-strong);
      border-radius: 7px;
      padding: 4px 10px;
      font-size: 12px;
      cursor: pointer;
    }
    .ep-pill:hover { border-color: var(--primary); color: var(--primary); }
    .guide-flows {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 8px;
      font-size: 12px;
      color: var(--text-secondary);
      line-height: 1.5;
    }
    .guide-flows div {
      background: rgba(255, 255, 255, 0.78);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 8px 10px;
    }
    .guide-flows strong { color: var(--text); }
    .sub-hint { font-size: 12px; color: var(--muted); font-weight: 400; margin-left: 8px; }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      box-shadow: var(--shadow-sm);
      overflow: hidden;
    }
    .card-head {
      padding: 14px 18px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .card-head h3 { margin: 0; font-size: 14px; font-weight: 600; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td {
      text-align: left;
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }
    th {
      background: #f8fafc;
      color: var(--muted);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      font-weight: 600;
      white-space: nowrap;
    }
    td.nowrap { white-space: nowrap; }
    .filter-bar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
    .filter-bar input { width: 220px; padding: 6px 10px; font-size: 12px; }
    .pager {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
      padding: 12px 16px;
      border-top: 1px solid var(--border);
      background: #f8fafc;
      font-size: 12px;
      color: var(--text-secondary);
    }
    .pager-controls { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .pager select { width: auto; padding: 4px 8px; font-size: 12px; }
    .pass-row { display: flex; gap: 6px; align-items: center; }
    .pass-row input { flex: 1; min-width: 0; }
    .preset-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 2px; }
    .preset-btn {
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--text-secondary);
      border-radius: 6px;
      padding: 5px 10px;
      font-size: 12px;
      cursor: pointer;
    }
    .preset-btn.active { border-color: var(--primary); background: var(--primary-soft); color: var(--primary); font-weight: 600; }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: #fafcff; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      background: var(--surface-2);
      padding: 2px 6px;
      border-radius: 5px;
      color: #0f172a;
    }
    .badge {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      margin-right: 4px;
    }
    .badge-ok { background: var(--success-soft); color: var(--success); }
    .badge-err { background: var(--danger-soft); color: var(--danger); }
    .badge-warn { background: var(--warn-soft); color: var(--warn); }
    .badge-blue { background: var(--primary-soft); color: var(--primary); }
    .badge-gray { background: var(--surface-2); color: var(--text-secondary); }
    .empty { text-align: center; padding: 44px 20px; color: var(--muted); font-size: 13px; }

    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(15, 23, 42, 0.45);
      backdrop-filter: blur(2px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      z-index: 50;
    }
    .modal {
      width: 100%;
      max-width: 560px;
      background: var(--surface);
      border-radius: 14px;
      box-shadow: var(--shadow-md);
      border: 1px solid var(--border);
      overflow: hidden;
    }
    .modal-head {
      padding: 16px 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .modal-head h3 { margin: 0; font-size: 15px; font-weight: 700; }
    .modal-body { padding: 18px 20px; max-height: 75vh; overflow-y: auto; }
    .modal-foot {
      padding: 12px 20px;
      border-top: 1px solid var(--border);
      background: var(--bg);
      display: flex;
      justify-content: flex-end;
      gap: 8px;
    }
    .form-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; align-items: end; }
    .checks { display: flex; flex-wrap: wrap; gap: 10px; padding-top: 4px; }
    .checks label {
      display: inline-flex;
      flex-direction: row;
      align-items: center;
      gap: 5px;
      font-size: 12px;
      font-weight: 500;
      color: var(--text);
      cursor: pointer;
    }
    .checks input { width: auto; }

    .toast {
      position: fixed;
      top: 12px;
      left: 50%;
      transform: translateX(-50%) translateY(-16px) scale(0.86);
      opacity: 0;
      pointer-events: none;
      display: inline-flex;
      align-items: center;
      gap: 9px;
      padding: 9px 18px 9px 14px;
      border-radius: 999px;
      font-size: 13px;
      font-weight: 500;
      letter-spacing: 0.01em;
      color: #f8fafc;
      background: rgba(10, 15, 28, 0.92);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      border: 1px solid rgba(255, 255, 255, 0.12);
      box-shadow: 0 12px 32px rgba(15, 23, 42, 0.28), inset 0 1px 0 rgba(255, 255, 255, 0.08);
      z-index: 120;
      transition: transform 0.34s cubic-bezier(0.34, 1.56, 0.64, 1), opacity 0.22s ease;
      max-width: calc(100vw - 32px);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .toast.show {
      transform: translateX(-50%) translateY(0) scale(1);
      opacity: 1;
    }
    .toast-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      flex-shrink: 0;
      background: #38bdf8;
      box-shadow: 0 0 10px rgba(56, 189, 248, 0.8);
    }
    .toast.ok .toast-dot {
      background: #22c55e;
      box-shadow: 0 0 10px rgba(34, 197, 94, 0.85);
    }
    .toast.err .toast-dot {
      background: #ef4444;
      box-shadow: 0 0 10px rgba(239, 68, 68, 0.85);
    }
  </style>
</head>
<body>
  <div class="app">
    <aside class="sidebar">
      <div class="brand">
        <div class="brand-icon">SF</div>
        <div>
          <div class="brand-title">File Gateway</div>
          <div class="brand-sub">SFTP · FTP · FTPS</div>
        </div>
      </div>
      <nav class="nav-list">
        <button class="nav-item active" data-tab="users" onclick="switchTab('users')">
          <span>登录账号</span><span id="cnt-users" class="nav-badge">0</span>
        </button>
        <button class="nav-item" data-tab="rules" onclick="switchTab('rules')">
          <span>路径与权限</span><span id="cnt-rules" class="nav-badge">0</span>
        </button>
        <button class="nav-item" data-tab="targets" onclick="switchTab('targets')">
          <span>外部投递目标</span><span id="cnt-targets" class="nav-badge">0</span>
        </button>
        <button class="nav-item" data-tab="routes" onclick="switchTab('routes')">
          <span>自动投递路由</span><span id="cnt-routes" class="nav-badge">0</span>
        </button>
        <button class="nav-item" data-tab="pulls" onclick="switchTab('pulls')">
          <span>定时拉取</span><span id="cnt-pulls" class="nav-badge">0</span>
        </button>
        <button class="nav-item" data-tab="jobs" onclick="switchTab('jobs')">
          <span>投递任务</span><span id="cnt-jobs" class="nav-badge">0</span>
        </button>
        <button class="nav-item" data-tab="logs" onclick="switchTab('logs')">
          <span>审计日志</span><span id="cnt-logs" class="nav-badge">0</span>
        </button>
        <button class="nav-item" data-tab="bans" onclick="switchTab('bans')">
          <span>IP 封禁</span><span id="cnt-bans" class="nav-badge">0</span>
        </button>
        <button class="nav-item" data-tab="ports" onclick="switchTab('ports')">
          <span>端口与防火墙</span><span id="cnt-ports" class="nav-badge">0</span>
        </button>
        <button class="nav-item" data-tab="admin" onclick="switchTab('admin')">
          <span>管理员账号</span><span id="cnt-admin" class="nav-badge">1</span>
        </button>
        <button class="nav-item" data-tab="passkeys" onclick="switchTab('passkeys')">
          <span>Passkey 安全</span><span id="cnt-passkeys" class="nav-badge">0</span>
        </button>
      </nav>
      <div class="sidebar-footer">
        <div class="status-pill"><span class="dot"></span>XSQLD 已连接</div>
        <div>桶前缀：<code>${bucketLabel}</code></div>
      </div>
    </aside>

    <div class="main-col">
      <header class="topbar">
        <h2 id="pageTitle">登录账号</h2>
        <div class="topbar-actions">
          <button class="btn btn-ghost btn-sm" onclick="refreshAll(true)">刷新</button>
          <button id="primaryActionBtn" class="btn btn-primary btn-sm" onclick="openCurrentModal()">+ 新建账号</button>
          <button class="btn btn-ghost btn-sm" onclick="logout()">退出登录</button>
        </div>
      </header>

      <div class="content">
        <div id="guideBanner" class="guide-banner">
          <div class="guide-top">
            <div class="guide-endpoints">
              <strong style="font-size:13px">对外传输入口（给合作方连接）</strong>
              <span id="epSftpPill" class="ep-pill" data-action="copy-ep" data-ep="sftp" title="点击复制">SFTP：<code id="epSftpCode">${gatewayHost}:${sftpPort}</code></span>
              <span id="epFtpPill" class="ep-pill" data-action="copy-ep" data-ep="ftp" title="点击复制">FTPS / FTP：<code id="epFtpCode">${gatewayHost}:${ftpPort}</code></span>
            </div>
            <span style="font-size:11px;color:var(--muted)">当前后台仅限内部管理，与外部传输入口隔离</span>
          </div>
          <div class="guide-flows">
            <div><strong>1. 接收（外部上传给我）</strong>：在「登录账号」建<b>仅接收</b>账号，合作方连 <code>${gatewayHost}</code> 上传到 <code>/inbox</code>，文件直存对象存储。</div>
            <div><strong>2. 被动发送（外部来拉取）</strong>：在「登录账号」建<b>仅发送</b>账号，合作方连 <code>${gatewayHost}</code> 从 <code>/outbox</code> 只读下载。</div>
            <div><strong>3. 主动推送 / 定时拉取</strong>：在「外部投递目标」填写<b>对方服务器地址</b>，再到「自动投递路由 / 投递任务 / 定时拉取」配置收发。</div>
          </div>
        </div>

        <div id="kpiGrid" class="kpi-grid">
          <div class="kpi"><div class="kpi-label">启用账号</div><div id="kpi-users" class="kpi-val">0</div></div>
          <div class="kpi"><div class="kpi-label">路径权限规则</div><div id="kpi-rules" class="kpi-val">0</div></div>
          <div class="kpi"><div class="kpi-label">外部投递目标</div><div id="kpi-targets" class="kpi-val">0</div></div>
          <div class="kpi"><div class="kpi-label">待处理 / 失败任务</div><div id="kpi-jobs" class="kpi-val">0</div></div>
        </div>

        <section id="sec-users" class="card">
          <div class="card-head"><h3>SFTP / FTP 登录账号</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>用户名</th><th>状态</th><th>允许协议</th><th>认证方式</th><th>IP 白名单</th><th>备注</th><th>操作</th></tr></thead>
              <tbody id="tb-users"></tbody>
            </table>
          </div>
        </section>

        <section id="sec-rules" class="card hidden">
          <div class="card-head"><h3>虚拟路径映射与权限（实际存储于对象存储 sftp/ 下）</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>账号</th><th>虚拟路径</th><th>S3 子前缀</th><th>权限</th><th>操作</th></tr></thead>
              <tbody id="tb-rules"></tbody>
            </table>
          </div>
        </section>

        <section id="sec-targets" class="card hidden">
          <div class="card-head"><h3>外部投递目标服务器 <span class="sub-hint">填写外部合作方提供的 SFTP / FTP 地址（用于我方主动推送或定时拉取），密钥加密存库</span></h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>目标名称</th><th>状态</th><th>协议</th><th>地址</th><th>登录账号</th><th>远端目录</th><th>操作</th></tr></thead>
              <tbody id="tb-targets"></tbody>
            </table>
          </div>
        </section>

        <section id="sec-routes" class="card hidden">
          <div class="card-head"><h3>上传完成自动投递路由</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>规则名称</th><th>状态</th><th>来源账号</th><th>虚拟路径前缀</th><th>文件名匹配</th><th>目标服务器</th><th>操作</th></tr></thead>
              <tbody id="tb-routes"></tbody>
            </table>
          </div>
        </section>

        <section id="sec-pulls" class="card hidden">
          <div class="card-head"><h3>定时主动拉取（从外部 SFTP / FTP 拉取文件写入 S3）</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>任务名称</th><th>状态</th><th>外部目标</th><th>远端目录 / 匹配</th><th>写入 S3 前缀</th><th>周期</th><th>上次执行 / 错误</th><th>操作</th></tr></thead>
              <tbody id="tb-pulls"></tbody>
            </table>
          </div>
        </section>

        <section id="sec-jobs" class="card hidden">
          <div class="card-head"><h3>投递任务队列（最近 100 条）</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>状态</th><th>源对象 Key</th><th>目标文件名</th><th>重试</th><th>错误信息</th><th>创建时间</th><th>操作</th></tr></thead>
              <tbody id="tb-jobs"></tbody>
            </table>
          </div>
        </section>

        <section id="sec-logs" class="card hidden">
          <div class="card-head">
            <h3>系统审计日志<span id="logsTotalHint" class="sub-hint"></span></h3>
            <div class="filter-bar">
              <input id="logFilter" placeholder="搜索全量历史（用户 / 协议 / IP / 路径）..." oninput="onLogFilterInput()" />
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>时间</th><th>协议</th><th>用户</th><th>动作</th><th>来源 IP</th><th>路径</th><th>大小</th><th>结果</th><th>详情</th></tr></thead>
              <tbody id="tb-logs"></tbody>
            </table>
          </div>
          <div class="pager">
            <div class="pager-controls">
              <span>每页</span>
              <select id="logPageSize" onchange="changeLogPageSize(this.value)">
                <option value="20">20 条</option>
                <option value="50" selected>50 条</option>
                <option value="100">100 条</option>
              </select>
              <span id="logPageInfo">第 1 / 1 页 · 共 0 条</span>
            </div>
            <div class="pager-controls">
              <button id="logFirstBtn" class="btn btn-ghost btn-sm" onclick="goLogPage(1)">首页</button>
              <button id="logPrevBtn" class="btn btn-ghost btn-sm" onclick="goLogPage(LOG_PAGER.page - 1)">上一页</button>
              <button id="logNextBtn" class="btn btn-ghost btn-sm" onclick="goLogPage(LOG_PAGER.page + 1)">下一页</button>
              <button id="logLastBtn" class="btn btn-ghost btn-sm" onclick="goLogPage(LOG_PAGER.total_pages)">末页</button>
            </div>
          </div>
        </section>

        <section id="sec-bans" class="card hidden">
          <div class="card-head">
            <h3>IP 封禁列表 <span class="sub-hint">连续 5 次认证失败自动递进封禁（10m → 1h → 24h → 7d → 30d），手动封禁/解封实时通知网关生效</span></h3>
          </div>
          <div id="bansTruncBanner" class="hidden" style="padding:10px 18px;background:var(--warn-soft);color:var(--warn);border-bottom:1px solid var(--border);font-size:12px"></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>IP 地址</th><th>类型 / 递进等级</th><th>失败次数</th><th>解封时间 / 剩余</th><th>封禁原因</th><th>更新时间</th><th>操作</th></tr></thead>
              <tbody id="tb-bans"></tbody>
            </table>
          </div>
        </section>

        <section id="sec-ports" class="card hidden">
          <div class="card-head">
            <h3>端口配置与 UpCloud 防火墙自动联动 <span id="fwLinkBadge" class="badge badge-gray">检测中</span></h3>
            <div style="display:flex;gap:8px">
              <button class="btn btn-ghost btn-sm" onclick="loadFirewallRules(true)">刷新防火墙</button>
              <button id="savePortsBtn" class="btn btn-primary btn-sm" onclick="saveGatewayPorts()">保存并同步防火墙</button>
            </div>
          </div>
          <div style="padding:18px 20px">
            <p style="margin:0 0 16px;font-size:12px;color:var(--muted);line-height:1.6">
              修改后将自动执行：<b>先放行新单端口 → 平滑重启网关绑定新端口 → 校验新端口实际生效后再移除旧规则</b>（仅管理带 <code>[sftp-gw-managed]</code> 标记的规则，绝不触碰 SSH/80 等系统规则；PASV 连续端口硬限制最多 10 个）。<br/>
              注意：切换端口会平滑重启网关并中断当前活跃连接，请在无大文件传输时操作。
            </p>
            <div class="form-row">
              <div class="field">
                <label><input id="p_sftp_en" type="checkbox" style="width:auto;margin-right:6px" />启用 SFTP 服务</label>
                <input id="p_sftp" type="number" min="1" max="65535" placeholder="2222" />
              </div>
              <div class="field">
                <label><input id="p_ftp_en" type="checkbox" style="width:auto;margin-right:6px" />启用 FTP / FTPS 服务</label>
                <input id="p_ftp" type="number" min="1" max="65535" placeholder="21" />
              </div>
              <div class="field">
                <label>内部 HTTPS 管理 / Xshipping API 端口（已锁定 8443）</label>
                <input id="p_reload" type="number" value="8443" readonly disabled style="background:var(--bg);color:var(--muted);cursor:not-allowed" />
              </div>
            </div>
            <div class="form-row">
              <div class="field">
                <label>FTP PASV 起始端口（仅启用 FTP 时放行）</label>
                <input id="p_pasv_s" type="number" min="1024" max="65535" placeholder="50000" oninput="updatePasvHint()" />
              </div>
              <div class="field">
                <label>FTP PASV 结束端口 <span id="pasvCountHint" style="color:var(--primary);font-weight:600"></span></label>
                <input id="p_pasv_e" type="number" min="1024" max="65535" placeholder="50009" oninput="updatePasvHint()" />
              </div>
            </div>
          </div>
          <div class="card-head" style="border-top:1px solid var(--border)"><h3>当前 UpCloud 防火墙受管规则（仅显示 <code>[sftp-gw-managed]</code>）</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>位置</th><th>协议</th><th>放行端口</th><th>规则标识</th></tr></thead>
              <tbody id="tb-ports"></tbody>
            </table>
          </div>
        </section>

        <section id="sec-admin" class="card hidden">
          <div class="card-head">
            <h3>后台管理员登录账号与密码 <span id="adminAuthBadge" class="badge badge-gray">检测中</span></h3>
            <button id="saveAdminAuthBtn" class="btn btn-primary btn-sm" onclick="saveAdminAuth()">保存管理员凭据</button>
          </div>
          <div style="padding:18px 20px;max-width:640px">
            <p style="margin:0 0 16px;font-size:12px;color:var(--muted);line-height:1.6">
              管理员用户名采用 <b>14 位纯字母+数字 + 6 位 HMAC-SHA256 校验位</b>，登录时先验校验位再核对口令，防止撞库扫描。修改后密码经 PBKDF2-SHA256 哈希并 AES-256-GCM 加密存入 XSQLD <code>app_secrets</code>，仅在内存解密校验。
            </p>
            <div class="field">
              <label>当前生效的管理员用户名（更新于 <span id="adminUpdatedAt">-</span>）</label>
              <div class="pass-row">
                <input id="a_user" type="text" readonly />
                <button type="button" class="btn btn-ghost btn-sm" onclick="copyText(document.getElementById('a_user').value, '已复制管理员用户名')">复制</button>
                <button type="button" class="btn btn-ghost btn-sm" onclick="genAdminUsername()">重生成用户名</button>
              </div>
            </div>
            <div class="field">
              <label>修改后台登录密码（至少 10 位，留空则保持当前密码不变）</label>
              <div class="pass-row">
                <input id="a_pass" type="password" placeholder="留空不修改密码" autocomplete="new-password" />
                <button type="button" class="btn btn-ghost btn-sm" onclick="togglePassVis('a_pass')">显隐</button>
                <button type="button" class="btn btn-ghost btn-sm" onclick="genPass('a_pass')">随机强密码</button>
              </div>
            </div>
          </div>
        </section>

        <section id="sec-passkeys" class="card hidden">
          <div class="card-head"><h3>已绑定的 Passkey / 生物识别设备（当前域名专属）</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>设备名称</th><th>算法</th><th>签名计数</th><th>绑定时间</th><th>最近登录</th><th>操作</th></tr></thead>
              <tbody id="tb-passkeys"></tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  </div>

  <div id="modalBackdrop" class="modal-backdrop hidden" onclick="if(event.target===this) closeModal()">
    <div class="modal">
      <div class="modal-head">
        <h3 id="modalTitle">新建</h3>
        <button class="btn btn-ghost btn-sm" onclick="closeModal()">关闭</button>
      </div>
      <div id="modalBody" class="modal-body"></div>
      <div class="modal-foot">
        <button class="btn btn-ghost" onclick="closeModal()">取消</button>
        <button id="modalSubmitBtn" class="btn btn-primary" onclick="submitModal()">保存</button>
      </div>
    </div>
  </div>

  <div id="toast" class="toast"><span class="toast-dot"></span><span id="toastText"></span></div>

  <script>
    try { localStorage.removeItem("sftp_gw_admin_token"); } catch {}

    let CURRENT_TAB = "users";
    let EDIT_CONTEXT = null; // { kind: "user"|"rule"|"target"|"route"|"pull", id }
    let SELECTED_ROLE_PRESET = "none";
    const GATEWAY_HOST = ${JSON.stringify(gatewayHost)};
    let GATEWAY_PORTS = { sftp_enabled: ${Boolean(ports.sftp_enabled)}, sftp_port: ${sftpPort}, ftp_enabled: ${Boolean(ports.ftp_enabled)}, ftp_port: ${ftpPort}, pasv_start: ${Number(ports.pasv_start || 50000)}, pasv_end: ${Number(ports.pasv_end || 50009)}, reload_port: ${Number(ports.reload_port || 8443)} };
    let LOG_PAGER = { page: 1, page_size: 50, total: 0, total_pages: 1, q: "" };
    let STATE = { users: [], rules: [], targets: [], routes: [], pulls: [], jobs: [], logs: [], bans: [], bansTotal: 0, bansTruncated: false, portsInfo: null, adminAuth: null, passkeys: [] };

    const TAB_META = {
      users:    { title: "登录账号",     action: "+ 新建账号" },
      rules:    { title: "路径与权限",   action: "+ 添加路径规则" },
      targets:  { title: "外部投递目标", action: "+ 新增投递目标" },
      routes:   { title: "自动投递路由", action: "+ 新增自动路由" },
      pulls:    { title: "定时拉取",     action: "+ 新增拉取任务" },
      jobs:     { title: "投递任务",     action: "+ 手动触发投递" },
      logs:     { title: "审计日志",     action: null },
      bans:     { title: "IP 封禁",      action: "+ 手动封禁 IP" },
      ports:    { title: "端口与防火墙", action: null },
      admin:    { title: "管理员账号",   action: null },
      passkeys: { title: "Passkey 安全", action: "+ 绑定本机 Passkey" },
    };

    function toast(text, type = "ok") {
      const el = document.getElementById("toast");
      const txt = document.getElementById("toastText");
      txt.textContent = text;
      el.className = "toast " + type;
      void el.offsetWidth;
      el.classList.add("show");
      clearTimeout(window._toastTimer);
      window._toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
    }

    function esc(s) {
      return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
    }

    function fmtTime(ms) {
      return ms ? new Date(ms).toLocaleString("zh-CN", { hour12: false }) : "-";
    }

    function fmtBytes(n) {
      if (!n) return "0 B";
      const units = ["B", "KB", "MB", "GB"];
      let i = 0, v = Number(n);
      while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
      return (i === 0 ? v : v.toFixed(1)) + " " + units[i];
    }

    async function api(path, opts = {}) {
      const res = await fetch(path, {
        ...opts,
        credentials: "same-origin",
        headers: {
          "content-type": "application/json",
          ...(opts.headers || {}),
        },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const err = new Error(data.error || ("HTTP " + res.status));
        err.status = res.status;
        throw err;
      }
      return data;
    }

    async function logout() {
      await fetch("/api/logout", { method: "POST", credentials: "same-origin" });
      location.reload();
    }

    function switchTab(tab) {
      CURRENT_TAB = tab;
      document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
      Object.keys(TAB_META).forEach((k) => document.getElementById("sec-" + k).classList.toggle("hidden", k !== tab));
      document.getElementById("kpiGrid").classList.toggle("hidden", tab !== "users");
      document.getElementById("guideBanner").classList.toggle("hidden", tab !== "users");
      document.getElementById("pageTitle").textContent = TAB_META[tab].title;
      const actBtn = document.getElementById("primaryActionBtn");
      if (TAB_META[tab].action) {
        actBtn.textContent = TAB_META[tab].action;
        actBtn.classList.remove("hidden");
      } else {
        actBtn.classList.add("hidden");
      }
      if (tab === "ports" && (!STATE.portsInfo || STATE.portsInfo.managed_rules === null)) {
        loadFirewallRules(false);
      }
    }

    async function loadFirewallRules(showToast = false) {
      try {
        const gp = await api("/api/gateway-ports?include_firewall=1");
        if (gp?.ports) GATEWAY_PORTS = gp.ports;
        STATE.portsInfo = gp;
        document.getElementById("cnt-ports").textContent = (gp.managed_rules || []).length;
        renderPortsPanel();
        if (showToast) toast("已刷新 UpCloud 防火墙规则");
      } catch (e) {
        if (showToast) toast("刷新防火墙失败：" + e.message, "err");
      }
    }

    async function refreshAll(showToast = false) {
      try {
        const logQs = new URLSearchParams({
          page: String(LOG_PAGER.page),
          page_size: String(LOG_PAGER.page_size),
          ...(LOG_PAGER.q ? { q: LOG_PAGER.q } : {}),
        }).toString();
        const aa = await api("/api/admin-auth");
        const [u, r, t, rt, p, j, l, b, gp, pk] = await Promise.all([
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
        ]);
        if (gp?.ports) GATEWAY_PORTS = gp.ports;
        LOG_PAGER.total = Number(l.total ?? (l.logs || []).length);
        LOG_PAGER.page = Number(l.page || 1);
        LOG_PAGER.total_pages = Number(l.total_pages || 1);
        STATE = {
          users: u.users || [],
          rules: r.path_rules || [],
          targets: t.targets || [],
          routes: rt.routes || [],
          pulls: p.pulls || [],
          jobs: j.jobs || [],
          logs: l.logs || [],
          bans: b.bans || [],
          bansTotal: Number(b.total ?? (b.bans || []).length),
          bansTruncated: Boolean(b.truncated),
          portsInfo: gp || null,
          adminAuth: aa || null,
          passkeys: pk.passkeys || [],
        };
        renderAll();
        if (showToast) toast("数据已刷新");
      } catch (e) {
        if (e.status === 401) {
          location.reload();
        } else {
          toast("加载失败：" + e.message, "err");
        }
      }
    }

    async function refreshTab(tab) {
      try {
        if (tab === "users") {
          const [u, r] = await Promise.all([api("/api/users"), api("/api/path-rules")]);
          STATE.users = u.users || [];
          STATE.rules = r.path_rules || [];
        } else if (tab === "rules") {
          const r = await api("/api/path-rules");
          STATE.rules = r.path_rules || [];
        } else if (tab === "targets") {
          const t = await api("/api/targets");
          STATE.targets = t.targets || [];
        } else if (tab === "routes") {
          const rt = await api("/api/routes");
          STATE.routes = rt.routes || [];
        } else if (tab === "pulls") {
          const p = await api("/api/pulls");
          STATE.pulls = p.pulls || [];
        } else if (tab === "jobs") {
          const j = await api("/api/jobs");
          STATE.jobs = j.jobs || [];
        } else if (tab === "logs") {
          await fetchLogsPage();
          return;
        } else if (tab === "bans") {
          const b = await api("/api/ip-bans");
          STATE.bans = b.bans || [];
          STATE.bansTotal = Number(b.total ?? STATE.bans.length);
          STATE.bansTruncated = Boolean(b.truncated);
        } else if (tab === "ports") {
          const gp = await api("/api/gateway-ports?include_firewall=1");
          if (gp?.ports) GATEWAY_PORTS = gp.ports;
          STATE.portsInfo = gp || null;
        } else if (tab === "admin") {
          STATE.adminAuth = await api("/api/admin-auth");
        } else if (tab === "passkeys") {
          const pk = await api("/api/passkeys");
          STATE.passkeys = pk.passkeys || [];
        } else {
          await refreshAll(false);
          return;
        }
        renderAll();
      } catch (e) {
        if (e.status === 401) {
          location.reload();
        } else {
          toast("刷新失败：" + e.message, "err");
        }
      }
    }

    function renderAll() {
      const userMap = Object.fromEntries(STATE.users.map((x) => [x.id, x.username]));
      const userObjMap = Object.fromEntries(STATE.users.map((x) => [x.id, x]));
      const targetMap = Object.fromEntries(STATE.targets.map((x) => [x.id, x.name]));

      document.getElementById("cnt-users").textContent = STATE.users.length;
      document.getElementById("cnt-rules").textContent = STATE.rules.length;
      document.getElementById("cnt-targets").textContent = STATE.targets.length;
      document.getElementById("cnt-routes").textContent = STATE.routes.length;
      document.getElementById("cnt-pulls").textContent = STATE.pulls.length;
      document.getElementById("cnt-jobs").textContent = STATE.jobs.length;
      document.getElementById("cnt-logs").textContent = LOG_PAGER.total;
      document.getElementById("cnt-bans").textContent = STATE.bansTotal || STATE.bans.length;
      document.getElementById("cnt-ports").textContent = STATE.portsInfo?.managed_rules ? STATE.portsInfo.managed_rules.length : "·";
      document.getElementById("cnt-passkeys").textContent = STATE.passkeys.length;

      const sftpCode = document.getElementById("epSftpCode");
      const ftpCode = document.getElementById("epFtpCode");
      if (sftpCode) sftpCode.textContent = GATEWAY_PORTS.sftp_enabled ? (GATEWAY_HOST + ":" + GATEWAY_PORTS.sftp_port) : "已停用";
      if (ftpCode) ftpCode.textContent = GATEWAY_PORTS.ftp_enabled ? (GATEWAY_HOST + ":" + GATEWAY_PORTS.ftp_port) : "已停用";

      document.getElementById("kpi-users").textContent = STATE.users.filter((x) => x.enabled).length + " / " + STATE.users.length;
      document.getElementById("kpi-rules").textContent = STATE.rules.length;
      document.getElementById("kpi-targets").textContent = STATE.targets.length;
      document.getElementById("kpi-jobs").textContent = STATE.jobs.filter((x) => x.status === "pending" || x.status === "failed").length;

      document.getElementById("tb-users").innerHTML = STATE.users.length
        ? STATE.users.map((x) => {
            const isManaged = x.managed_by === "xshipping";
            const managedTag = isManaged
              ? \` <span class="badge badge-warn" title="由 Xshipping 自动托管，请前往 Xshipping 管理台维护">Xshipping 托管\${x.managed_env ? ' · ' + esc(x.managed_env) : ''}</span>\`
              : "";
            const actionsHtml = isManaged
              ? \`<button class="btn btn-ghost btn-sm" data-action="copy-conn" data-username="\${esc(x.username)}">连接</button>
                 <span class="badge badge-gray">只读</span>\`
              : \`<button class="btn btn-ghost btn-sm" data-action="copy-conn" data-username="\${esc(x.username)}">连接</button>
                 <button class="btn btn-ghost btn-sm" data-action="edit-user" data-id="\${esc(x.id)}">编辑</button>
                 <button class="btn btn-ghost btn-sm" data-action="toggle-user" data-id="\${esc(x.id)}" data-next="\${x.enabled ? '0' : '1'}">\${x.enabled ? '停用' : '启用'}</button>
                 <button class="btn btn-danger btn-sm" data-action="del-item" data-url="/api/users/\${esc(x.id)}" data-tab="users" data-confirm="删除账号及关联路径规则？">删除</button>\`;
            return \`<tr>
            <td><strong>\${esc(x.username)}</strong>\${managedTag}</td>
            <td><span class="badge \${x.enabled ? 'badge-ok' : 'badge-err'}">\${x.enabled ? '启用' : '停用'}</span></td>
            <td>\${x.allowed_protocols.split(',').filter(Boolean).map((p) => \`<span class="badge badge-blue">\${esc(p)}</span>\`).join('')}</td>
            <td>\${x.has_password ? '<span class="badge badge-gray">密码</span>' : ''}\${x.ssh_public_keys ? '<span class="badge badge-gray">SSH公钥</span>' : ''}</td>
            <td>\${x.allowed_ips ? \`<code>\${esc(x.allowed_ips)}</code>\` : '<span style="color:var(--muted)">不限</span>'}</td>
            <td>\${esc(x.note || '-')}</td>
            <td class="nowrap">\${actionsHtml}</td>
          </tr>\`;
          }).join("")
        : '<tr><td colspan="7" class="empty">暂无登录账号，点击右上角「+ 新建账号」创建第一个 SFTP/FTP 账号</td></tr>';

      document.getElementById("tb-rules").innerHTML = STATE.rules.length
        ? STATE.rules.map((x) => {
            const owner = userObjMap[x.user_id];
            const isManaged = owner && owner.managed_by === "xshipping";
            const actionsHtml = isManaged
              ? '<span class="badge badge-gray">Xshipping 只读</span>'
              : \`<button class="btn btn-ghost btn-sm" data-action="edit-rule" data-id="\${esc(x.id)}">编辑</button>
                 <button class="btn btn-danger btn-sm" data-action="del-item" data-url="/api/path-rules/\${esc(x.id)}" data-tab="rules" data-confirm="确认删除该路径规则？">删除</button>\`;
            return \`<tr>
            <td><strong>\${esc(userMap[x.user_id] || x.user_id)}</strong>\${isManaged ? ' <span class="badge badge-warn">托管</span>' : ''}</td>
            <td><code>\${esc(x.virtual_path)}</code></td>
            <td><code>sftp/\${esc(x.s3_prefix.replace(/^\\/+/, ''))}</code></td>
            <td>\${x.permissions.split(',').filter(Boolean).map((p) => \`<span class="badge badge-gray">\${esc(p)}</span>\`).join('')}</td>
            <td class="nowrap">\${actionsHtml}</td>
          </tr>\`;
          }).join("")
        : '<tr><td colspan="5" class="empty">暂无路径映射规则，请先创建账号再配置虚拟路径与权限</td></tr>';

      document.getElementById("tb-targets").innerHTML = STATE.targets.length
        ? STATE.targets.map((x) => \`<tr>
            <td><strong>\${esc(x.name)}</strong>\${x.ssh_host_key_fingerprint ? ' <span class="badge badge-ok" title="已绑定 Host Key 指纹">指纹校验</span>' : ''}</td>
            <td><span class="badge \${x.enabled ? 'badge-ok' : 'badge-err'}">\${x.enabled ? '启用' : '停用'}</span></td>
            <td><span class="badge badge-blue">\${esc(x.protocol)}</span></td>
            <td><code>\${esc(x.host)}:\${esc(x.port)}</code></td>
            <td>\${esc(x.username)}</td>
            <td><code>\${esc(x.remote_dir)}</code></td>
            <td class="nowrap">
              <button class="btn btn-ghost btn-sm" data-action="edit-target" data-id="\${esc(x.id)}">编辑</button>
              <button class="btn btn-ghost btn-sm" data-action="toggle-target" data-id="\${esc(x.id)}" data-next="\${x.enabled ? '0' : '1'}">\${x.enabled ? '停用' : '启用'}</button>
              <button class="btn btn-danger btn-sm" data-action="del-item" data-url="/api/targets/\${esc(x.id)}" data-tab="targets" data-confirm="确认删除该外部投递目标？">删除</button>
            </td>
          </tr>\`).join("")
        : '<tr><td colspan="7" class="empty">暂无外部投递目标，点击右上角「+ 新增投递目标」配置</td></tr>';

      document.getElementById("tb-routes").innerHTML = STATE.routes.length
        ? STATE.routes.map((x) => \`<tr>
            <td><strong>\${esc(x.name)}</strong></td>
            <td><span class="badge \${x.enabled ? 'badge-ok' : 'badge-err'}">\${x.enabled ? '启用' : '停用'}</span></td>
            <td>\${esc(x.source_user_id === '*' ? '全部账号 (*)' : (userMap[x.source_user_id] || x.source_user_id))}</td>
            <td><code>\${esc(x.source_path_prefix)}</code></td>
            <td><code>\${esc(x.filename_glob)}</code></td>
            <td><span class="badge badge-blue">\${esc(targetMap[x.target_id] || x.target_id)}</span></td>
            <td class="nowrap">
              <button class="btn btn-ghost btn-sm" data-action="edit-route" data-id="\${esc(x.id)}">编辑</button>
              <button class="btn btn-ghost btn-sm" data-action="toggle-route" data-id="\${esc(x.id)}" data-next="\${x.enabled ? '0' : '1'}">\${x.enabled ? '停用' : '启用'}</button>
              <button class="btn btn-danger btn-sm" data-action="del-item" data-url="/api/routes/\${esc(x.id)}" data-tab="routes" data-confirm="确认删除该自动路由？">删除</button>
            </td>
          </tr>\`).join("")
        : '<tr><td colspan="7" class="empty">暂无自动投递路由，配置后收到文件将自动推送到外部目标</td></tr>';

      document.getElementById("tb-pulls").innerHTML = STATE.pulls.length
        ? STATE.pulls.map((x) => \`<tr>
            <td><strong>\${esc(x.name)}</strong></td>
            <td><span class="badge \${x.enabled ? 'badge-ok' : 'badge-err'}">\${x.enabled ? '启用' : '停用'}</span></td>
            <td><span class="badge badge-blue">\${esc(targetMap[x.target_id] || x.target_id)}</span></td>
            <td><code>\${esc(x.remote_dir)}</code> · <code>\${esc(x.filename_glob)}</code></td>
            <td><code>sftp/\${esc(x.s3_prefix.replace(/^\\/+/, ''))}</code></td>
            <td class="nowrap">每 \${esc(x.interval_secs)}s\${x.delete_after_pull ? ' · 拉后删' : ''}</td>
            <td style="max-width:220px;word-break:break-word">\${x.last_error ? \`<span style="color:var(--danger)">\${esc(x.last_error)}</span>\` : fmtTime(x.last_run_at)}</td>
            <td class="nowrap">
              <button class="btn btn-ghost btn-sm" data-action="run-pull" data-id="\${esc(x.id)}">立即拉取</button>
              <button class="btn btn-ghost btn-sm" data-action="edit-pull" data-id="\${esc(x.id)}">编辑</button>
              <button class="btn btn-ghost btn-sm" data-action="toggle-pull" data-id="\${esc(x.id)}" data-next="\${x.enabled ? '0' : '1'}">\${x.enabled ? '停用' : '启用'}</button>
              <button class="btn btn-danger btn-sm" data-action="del-item" data-url="/api/pulls/\${esc(x.id)}" data-tab="pulls" data-confirm="确认删除该定时拉取任务？">删除</button>
            </td>
          </tr>\`).join("")
        : '<tr><td colspan="8" class="empty">暂无定时拉取任务，可配置定期从外部 SFTP/FTP 拉取文件存入 S3</td></tr>';

      document.getElementById("tb-jobs").innerHTML = STATE.jobs.length
        ? STATE.jobs.map((x) => {
            const cls = x.status === "success" ? "badge-ok" : (x.status === "failed" ? "badge-err" : "badge-warn");
            return \`<tr>
              <td><span class="badge \${cls}">\${esc(x.status)}</span></td>
              <td><code>\${esc(x.source_s3_key)}</code></td>
              <td>\${esc(x.remote_filename)}</td>
              <td>\${esc(x.retry_count)} / \${esc(x.max_retries)}</td>
              <td style="color:var(--danger);max-width:260px;word-break:break-word">\${esc(x.last_error || '-')}</td>
              <td>\${fmtTime(x.created_at)}</td>
              <td><button class="btn btn-ghost btn-sm" data-action="retry-job" data-id="\${esc(x.id)}">重试</button></td>
            </tr>\`;
          }).join("")
        : '<tr><td colspan="7" class="empty">暂无投递任务</td></tr>';

      const truncBanner = document.getElementById("bansTruncBanner");
      if (truncBanner) {
        if (STATE.bansTruncated) {
          truncBanner.textContent = "当前生效封禁共 " + STATE.bansTotal + " 条，仅展示最近更新的 " + STATE.bans.length + " 条。";
          truncBanner.classList.remove("hidden");
        } else {
          truncBanner.classList.add("hidden");
        }
      }

      document.getElementById("tb-bans").innerHTML = STATE.bans.length
        ? STATE.bans.map((x) => {
            const isPerm = Number(x.banned_until) === -1;
            const remMs = isPerm ? -1 : Number(x.banned_until) - Date.now();
            let remText = "";
            if (isPerm) {
              remText = '<span class="badge badge-err">永久封禁</span>';
            } else if (remMs <= 0) {
              remText = '<span class="badge badge-gray">即将过期</span>';
            } else {
              const mins = Math.ceil(remMs / 60000);
              const label = mins >= 1440
                ? Math.floor(mins / 1440) + " 天 " + Math.floor((mins % 1440) / 60) + " 小时"
                : mins >= 60
                  ? Math.floor(mins / 60) + " 小时 " + (mins % 60) + " 分"
                  : mins + " 分钟";
              remText = \`<span class="badge badge-warn">剩余 \${label}</span> <span style="color:var(--muted);font-size:12px">(\${fmtTime(x.banned_until)})</span>\`;
            }
            const levelBadge = Number(x.strike_level) > 0
              ? \`<span class="badge badge-warn">自动 · 第 \${esc(x.strike_level)} 级</span>\`
              : '<span class="badge badge-err">手动封禁</span>';
            return \`<tr>
              <td class="nowrap"><code>\${esc(x.ip)}</code></td>
              <td class="nowrap">\${levelBadge}</td>
              <td class="nowrap">\${esc(x.fail_count)}</td>
              <td class="nowrap">\${remText}</td>
              <td>\${esc(x.reason || '-')}</td>
              <td class="nowrap">\${fmtTime(x.updated_at)}</td>
              <td class="nowrap"><button class="btn btn-danger btn-sm" data-action="del-item" data-url="/api/ip-bans/\${esc(x.id)}" data-tab="bans" data-confirm="确认解除 IP \${esc(x.ip)} 的封禁？">解除封禁</button></td>
            </tr>\`;
          }).join("")
        : '<tr><td colspan="7" class="empty">当前没有生效中的 IP 封禁记录</td></tr>';

      document.getElementById("tb-passkeys").innerHTML = STATE.passkeys.length
        ? STATE.passkeys.map((x) => \`<tr>
            <td><strong>\${esc(x.name)}</strong></td>
            <td><span class="badge badge-blue">\${x.alg === -7 ? 'ES256 (P-256)' : (x.alg === -257 ? 'RS256' : esc(x.alg))}</span></td>
            <td>\${esc(x.sign_count)}</td>
            <td class="nowrap">\${fmtTime(x.created_at)}</td>
            <td class="nowrap">\${fmtTime(x.last_used_at)}</td>
            <td class="nowrap"><button class="btn btn-danger btn-sm" data-action="del-item" data-url="/api/passkeys/\${esc(x.id)}" data-tab="passkeys" data-confirm="确认解绑该 Passkey 设备？">解绑</button></td>
          </tr>\`).join("")
        : '<tr><td colspan="6" class="empty">尚未绑定 Passkey，点击右上角「+ 绑定本机 Passkey」开启 Touch ID / 面容 / 硬件密钥登录</td></tr>';

      renderPortsPanel();
      renderAdminAuthPanel();
      renderLogs();
    }

    function renderAdminAuthPanel() {
      const a = STATE.adminAuth;
      if (!a) return;
      const uEl = document.getElementById("a_user");
      if (uEl && !uEl.dataset.dirty) uEl.value = a.username || "";
      const tEl = document.getElementById("adminUpdatedAt");
      if (tEl) tEl.textContent = a.updated_at ? fmtTime(a.updated_at) : "初始密钥";
      const badge = document.getElementById("adminAuthBadge");
      if (badge) {
        badge.className = "badge badge-ok";
        badge.textContent = a.source === "db_encrypted" ? "已加密存储于 XSQLD" : "使用 Worker Secret";
      }
    }

    async function genAdminUsername() {
      try {
        const res = await api("/api/admin-auth/generate-username", { method: "POST" });
        const el = document.getElementById("a_user");
        if (el && res?.username) {
          el.value = res.username;
          el.dataset.dirty = "1";
          navigator.clipboard?.writeText(res.username).catch(() => {});
          toast("已生成新管理员用户名并复制（点击右上角保存生效）");
        }
      } catch (e) {
        toast("生成失败：" + e.message, "err");
      }
    }

    async function saveAdminAuth() {
      const username = (document.getElementById("a_user")?.value || "").trim();
      const new_password = document.getElementById("a_pass")?.value || "";
      if (!username) return toast("用户名不能为空", "err");
      if (!confirm("确认更新后台管理员凭据？请确保已保存新用户名与密码。")) return;
      const btn = document.getElementById("saveAdminAuthBtn");
      btn.disabled = true;
      try {
        await api("/api/admin-auth", {
          method: "PUT",
          body: JSON.stringify({ username, new_password }),
        });
        const uEl = document.getElementById("a_user");
        if (uEl) delete uEl.dataset.dirty;
        const pEl = document.getElementById("a_pass");
        if (pEl) { pEl.value = ""; pEl.type = "password"; }
        toast("管理员凭据已加密保存，其他旧会话已立即失效");
        await refreshTab("admin");
      } catch (e) {
        toast("保存失败：" + e.message, "err");
      } finally {
        btn.disabled = false;
      }
    }

    function updatePasvHint() {
      const s = Number(document.getElementById("p_pasv_s")?.value || 0);
      const e = Number(document.getElementById("p_pasv_e")?.value || 0);
      const hint = document.getElementById("pasvCountHint");
      if (!hint) return;
      if (s > 0 && e >= s) {
        const cnt = e - s + 1;
        hint.textContent = "（共 " + cnt + " 个端口，上限 10）";
        hint.style.color = cnt > 10 ? "var(--danger)" : "var(--primary)";
      } else {
        hint.textContent = "（区间无效）";
        hint.style.color = "var(--danger)";
      }
    }

    function renderPortsPanel() {
      const info = STATE.portsInfo;
      if (!info) return;
      const p = info.ports || GATEWAY_PORTS;
      const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
      const setChk = (id, v) => { const el = document.getElementById(id); if (el) el.checked = Boolean(v); };
      setChk("p_sftp_en", p.sftp_enabled);
      setVal("p_sftp", p.sftp_port);
      setChk("p_ftp_en", p.ftp_enabled);
      setVal("p_ftp", p.ftp_port);
      setVal("p_pasv_s", p.pasv_start);
      setVal("p_pasv_e", p.pasv_end);
      setVal("p_reload", 8443);
      updatePasvHint();

      const badge = document.getElementById("fwLinkBadge");
      if (badge) {
        if (info.firewall_linked && !info.firewall_error) {
          badge.className = "badge badge-ok";
          badge.textContent = "单机专属 UpCloud Key 已加密关联";
        } else if (info.firewall_error) {
          badge.className = "badge badge-err";
          badge.textContent = "防火墙读取异常：" + info.firewall_error;
        } else {
          badge.className = "badge badge-warn";
          badge.textContent = "未配置 UpCloud 密钥（仅保存端口）";
        }
      }

      const rules = info.managed_rules;
      document.getElementById("tb-ports").innerHTML = rules === null
        ? '<tr><td colspan="4" class="empty">点击右上角「刷新防火墙」或重新进入本页加载实时规则</td></tr>'
        : rules.length
          ? rules.map((r) => \`<tr>
              <td class="nowrap">#\${esc(r.position)}</td>
              <td class="nowrap"><span class="badge badge-blue">\${esc(r.protocol)}</span></td>
              <td class="nowrap"><code>\${r.start === r.end ? esc(r.start) : (esc(r.start) + ' - ' + esc(r.end))}</code></td>
              <td>\${esc(r.comment)}</td>
            </tr>\`).join("")
          : '<tr><td colspan="4" class="empty">暂无受管的 UpCloud 防火墙规则</td></tr>';
    }

    async function saveGatewayPorts() {
      const btn = document.getElementById("savePortsBtn");
      btn.disabled = true;
      btn.textContent = "同步防火墙并重启网关...";
      try {
        const payload = {
          sftp_enabled: document.getElementById("p_sftp_en").checked,
          sftp_port: Number(document.getElementById("p_sftp").value),
          ftp_enabled: document.getElementById("p_ftp_en").checked,
          ftp_port: Number(document.getElementById("p_ftp").value),
          pasv_start: Number(document.getElementById("p_pasv_s").value),
          pasv_end: Number(document.getElementById("p_pasv_e").value),
          reload_port: 8443,
        };
        const res = await api("/api/gateway-ports", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        if (res.pending) {
          toast(res.message || "网关正在优雅排空活跃连接后重启，请约 30-45 秒后刷新核验");
        } else {
          toast(res.firewall_synced ? "端口已切换，UpCloud 防火墙已自动同步" : "端口已切换生效");
        }
        await refreshTab("ports");
      } catch (e) {
        toast("端口切换失败：" + e.message, "err");
        await refreshTab("ports");
      } finally {
        btn.disabled = false;
        btn.textContent = "保存并同步防火墙";
      }
    }

    function b64uToBuf(s) {
      const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
      const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out.buffer;
    }

    function bufToB64u(buf) {
      const bytes = new Uint8Array(buf);
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
    }

    function onLogFilterInput() {
      clearTimeout(window._logFilterTimer);
      window._logFilterTimer = setTimeout(() => {
        LOG_PAGER.q = (document.getElementById("logFilter")?.value || "").trim();
        LOG_PAGER.page = 1;
        fetchLogsPage();
      }, 300);
    }

    function changeLogPageSize(val) {
      LOG_PAGER.page_size = Number(val) || 50;
      LOG_PAGER.page = 1;
      fetchLogsPage();
    }

    function goLogPage(nextPage) {
      const target = Math.max(1, Math.min(LOG_PAGER.total_pages, Number(nextPage) || 1));
      if (target === LOG_PAGER.page) return;
      LOG_PAGER.page = target;
      fetchLogsPage();
    }

    async function fetchLogsPage() {
      try {
        const qs = new URLSearchParams({
          page: String(LOG_PAGER.page),
          page_size: String(LOG_PAGER.page_size),
          ...(LOG_PAGER.q ? { q: LOG_PAGER.q } : {}),
        }).toString();
        const l = await api("/api/audit-logs?" + qs);
        STATE.logs = l.logs || [];
        LOG_PAGER.total = Number(l.total || 0);
        LOG_PAGER.page = Number(l.page || 1);
        LOG_PAGER.total_pages = Number(l.total_pages || 1);
        document.getElementById("cnt-logs").textContent = LOG_PAGER.total;
        renderLogs();
      } catch (e) {
        toast("加载审计日志失败：" + e.message, "err");
      }
    }

    function renderLogs() {
      const list = STATE.logs;
      const hint = document.getElementById("logsTotalHint");
      if (hint) hint.textContent = "（共 " + LOG_PAGER.total + " 条，保留 90 天）";
      const info = document.getElementById("logPageInfo");
      if (info) info.textContent = "第 " + LOG_PAGER.page + " / " + LOG_PAGER.total_pages + " 页 · 共 " + LOG_PAGER.total + " 条";
      const setDis = (id, dis) => { const el = document.getElementById(id); if (el) el.disabled = dis; };
      setDis("logFirstBtn", LOG_PAGER.page <= 1);
      setDis("logPrevBtn", LOG_PAGER.page <= 1);
      setDis("logNextBtn", LOG_PAGER.page >= LOG_PAGER.total_pages);
      setDis("logLastBtn", LOG_PAGER.page >= LOG_PAGER.total_pages);

      document.getElementById("tb-logs").innerHTML = list.length
        ? list.map((x) => \`<tr>
            <td class="nowrap">\${fmtTime(x.created_at)}</td>
            <td class="nowrap"><span class="badge \${x.protocol === 'admin' ? 'badge-warn' : 'badge-blue'}">\${esc(x.protocol)}</span></td>
            <td class="nowrap"><strong>\${esc(x.username)}</strong></td>
            <td class="nowrap">\${esc(x.action)}</td>
            <td class="nowrap">\${x.remote_ip ? \`<code>\${esc(x.remote_ip)}</code>\` : '-'}</td>
            <td><code>\${esc(x.path || '-')}</code></td>
            <td class="nowrap">\${x.size_bytes ? fmtBytes(x.size_bytes) : '-'}</td>
            <td class="nowrap"><span class="badge \${x.status === 'ok' ? 'badge-ok' : 'badge-err'}">\${esc(x.status)}</span></td>
            <td style="color:var(--muted);max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="\${esc(x.detail || '')}">\${esc(x.detail || '-')}</td>
          </tr>\`).join("")
        : '<tr><td colspan="9" class="empty">暂无匹配的审计日志</td></tr>';
    }

    function copyText(text, msg) {
      navigator.clipboard?.writeText(text).then(
        () => toast(msg || "已复制"),
        () => prompt("复制内容：", text)
      );
    }

    function copyConn(username) {
      const parts = [];
      if (GATEWAY_PORTS.sftp_enabled) parts.push("SFTP: sftp -P " + GATEWAY_PORTS.sftp_port + " " + username + "@" + GATEWAY_HOST);
      if (GATEWAY_PORTS.ftp_enabled) parts.push("FTP: ftp://" + username + "@" + GATEWAY_HOST + ":" + GATEWAY_PORTS.ftp_port);
      const text = parts.join(" | ");
      navigator.clipboard?.writeText(text).then(
        () => toast("已复制连接信息：" + username + "@" + GATEWAY_HOST),
        () => prompt("复制连接信息：", text)
      );
    }

    function genPass(inputId) {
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
      // Fisher-Yates shuffle with CSPRNG
      const rand = crypto.getRandomValues(new Uint8Array(arr.length));
      for (let i = arr.length - 1; i > 0; i--) {
        const j = rand[i] % (i + 1);
        [arr[i], arr[j]] = [arr[j], arr[i]];
      }
      const pw = arr.join("");
      const el = document.getElementById(inputId);
      el.type = "text";
      el.value = pw;
      navigator.clipboard?.writeText(pw).catch(() => {});
      toast("已生成 18 位强密码（含符号）并复制到剪贴板");
    }

    function togglePassVis(inputId) {
      const el = document.getElementById(inputId);
      el.type = el.type === "password" ? "text" : "password";
    }

    function selectRolePreset(preset, btn) {
      SELECTED_ROLE_PRESET = preset;
      document.querySelectorAll(".preset-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const subWrap = document.getElementById("f_preset_s3_wrap");
      if (subWrap) subWrap.classList.toggle("hidden", preset === "none");
    }

    function applyPermPreset(perms) {
      document.querySelectorAll('input[name="f_perm"]').forEach((cb) => {
        cb.checked = perms.includes(cb.value);
      });
    }

    function openEditUser(id) {
      const u = STATE.users.find((x) => x.id === id);
      if (!u) return;
      if (u.managed_by === "xshipping") {
        toast("该账号由 Xshipping 托管，在此后台为只读", "err");
        return;
      }
      EDIT_CONTEXT = { kind: "user", id };
      const protos = u.allowed_protocols.split(",").map((s) => s.trim());
      document.getElementById("modalTitle").textContent = "编辑账号 · " + u.username;
      document.getElementById("modalBody").innerHTML = \`
        <div class="field"><label>重置登录密码（留空则保持原密码不变）</label>
          <div class="pass-row">
            <input id="f_pass" type="password" placeholder="留空不修改密码" />
            <button type="button" class="btn btn-ghost btn-sm" onclick="togglePassVis('f_pass')">显隐</button>
            <button type="button" class="btn btn-ghost btn-sm" onclick="genPass('f_pass')">随机</button>
          </div>
        </div>
        <div class="field"><label>允许协议</label>
          <div class="checks">
            <label><input type="checkbox" name="f_proto" value="sftp" \${protos.includes('sftp') ? 'checked' : ''} /> SFTP</label>
            <label><input type="checkbox" name="f_proto" value="ftps" \${protos.includes('ftps') ? 'checked' : ''} /> FTPS</label>
            <label><input type="checkbox" name="f_proto" value="ftp" \${protos.includes('ftp') ? 'checked' : ''} /> FTP（明文）</label>
          </div>
        </div>
        <div class="form-row">
          <div class="field"><label>IP 白名单（可选 CIDR）</label><input id="f_ips" value="\${esc(u.allowed_ips)}" placeholder="203.0.113.0/24" /></div>
          <div class="field"><label>备注</label><input id="f_note" value="\${esc(u.note)}" /></div>
        </div>
        <div class="field"><label>SSH 公钥（多行）</label><textarea id="f_keys" rows="3">\${esc(u.ssh_public_keys)}</textarea></div>\`;
      document.getElementById("modalBackdrop").classList.remove("hidden");
    }

    function openEditRule(id) {
      const r = STATE.rules.find((x) => x.id === id);
      if (!r) return;
      const owner = STATE.users.find((x) => x.id === r.user_id);
      if (owner && owner.managed_by === "xshipping") {
        toast("Xshipping 托管账号的路径规则为只读", "err");
        return;
      }
      EDIT_CONTEXT = { kind: "rule", id };
      const perms = r.permissions.split(",").map((s) => s.trim());
      document.getElementById("modalTitle").textContent = "编辑路径规则";
      document.getElementById("modalBody").innerHTML = \`
        <div class="form-row">
          <div class="field"><label>虚拟路径 *</label><input id="f_vpath" value="\${esc(r.virtual_path)}" /></div>
          <div class="field"><label>S3 子前缀（相对 sftp/）*</label><input id="f_s3" value="\${esc(r.s3_prefix)}" /></div>
        </div>
        <div class="field"><label>快捷权限模板</label>
          <div class="preset-row">
            <button type="button" class="preset-btn" onclick="applyPermPreset(['list','write','rename'])">仅接收</button>
            <button type="button" class="preset-btn" onclick="applyPermPreset(['list','read'])">仅发送</button>
            <button type="button" class="preset-btn" onclick="applyPermPreset(['list','read','write','mkdir','rename','delete'])">全部权限</button>
          </div>
        </div>
        <div class="field"><label>允许操作权限</label>
          <div class="checks">
            \${['list','read','write','mkdir','rename','delete'].map((p) => \`<label><input type="checkbox" name="f_perm" value="\${p}" \${perms.includes(p) ? 'checked' : ''} /> \${p}</label>\`).join('')}
          </div>
        </div>\`;
      document.getElementById("modalBackdrop").classList.remove("hidden");
    }

    function openEditTarget(id) {
      const t = STATE.targets.find((x) => x.id === id);
      if (!t) return;
      EDIT_CONTEXT = { kind: "target", id };
      document.getElementById("modalTitle").textContent = "编辑外部投递目标 · " + t.name;
      document.getElementById("modalBody").innerHTML = \`
        <div class="form-row">
          <div class="field"><label>目标名称 *</label><input id="f_tname" value="\${esc(t.name)}" /></div>
          <div class="field"><label>协议 *</label><select id="f_tproto"><option value="sftp" \${t.protocol==='sftp'?'selected':''}>SFTP</option><option value="ftps" \${t.protocol==='ftps'?'selected':''}>FTPS</option><option value="ftp" \${t.protocol==='ftp'?'selected':''}>FTP</option></select></div>
        </div>
        <div class="form-row">
          <div class="field"><label>服务器地址 (Host) *</label><input id="f_thost" value="\${esc(t.host)}" /></div>
          <div class="field"><label>端口 *</label><input id="f_tport" type="number" value="\${esc(t.port)}" /></div>
        </div>
        <div class="form-row">
          <div class="field"><label>用户名 *</label><input id="f_tuser" value="\${esc(t.username)}" /></div>
          <div class="field"><label>重置密码（留空保持不变）</label><input id="f_tpass" type="password" placeholder="留空不修改" /></div>
        </div>
        <div class="form-row">
          <div class="field"><label>远端基础目录</label><input id="f_tdir" value="\${esc(t.remote_dir)}" /></div>
          <div class="field"><label>SSH Host Key 指纹（SFTP 必填，FTP/FTPS 留空）</label><input id="f_tfp" value="\${esc(t.ssh_host_key_fingerprint || '')}" placeholder="SFTP 必填，例如 SHA256:..." /></div>
        </div>
        <div class="checks" style="margin-bottom:14px"><label><input id="f_ttmp" type="checkbox" \${t.use_temp_suffix ? 'checked' : ''} /> 先传 .part 临时文件再改名（防对方读到半截文件）</label></div>
        <div class="field"><label>重置 SSH 私钥 PEM（留空保持不变）</label><textarea id="f_tkey" rows="2" placeholder="留空不修改"></textarea></div>\`;
      document.getElementById("modalBackdrop").classList.remove("hidden");
    }

    function openEditRoute(id) {
      const r = STATE.routes.find((x) => x.id === id);
      if (!r) return;
      EDIT_CONTEXT = { kind: "route", id };
      const userOpts = STATE.users.map((x) => \`<option value="\${esc(x.id)}" \${r.source_user_id===x.id?'selected':''}>\${esc(x.username)}</option>\`).join("");
      const targetOpts = STATE.targets.map((x) => \`<option value="\${esc(x.id)}" \${r.target_id===x.id?'selected':''}>\${esc(x.name)} (\${esc(x.protocol)})</option>\`).join("");
      document.getElementById("modalTitle").textContent = "编辑自动投递路由";
      document.getElementById("modalBody").innerHTML = \`
        <div class="field"><label>规则名称 *</label><input id="f_rname" value="\${esc(r.name)}" /></div>
        <div class="form-row">
          <div class="field"><label>来源账号</label><select id="f_ruser"><option value="*" \${r.source_user_id==='*'?'selected':''}>全部账号 (*)</option>\${userOpts}</select></div>
          <div class="field"><label>投递目标 *</label><select id="f_rtarget">\${targetOpts}</select></div>
        </div>
        <div class="form-row">
          <div class="field"><label>虚拟路径前缀</label><input id="f_rprefix" value="\${esc(r.source_path_prefix)}" /></div>
          <div class="field"><label>文件名匹配 (Glob)</label><input id="f_rglob" value="\${esc(r.filename_glob)}" /></div>
        </div>
        <div class="field"><label>远端子目录（可选）</label><input id="f_rsub" value="\${esc(r.target_subpath)}" /></div>\`;
      document.getElementById("modalBackdrop").classList.remove("hidden");
    }

    function openEditPull(id) {
      const p = STATE.pulls.find((x) => x.id === id);
      if (!p) return;
      EDIT_CONTEXT = { kind: "pull", id };
      const targetOpts = STATE.targets.map((x) => \`<option value="\${esc(x.id)}" \${p.target_id===x.id?'selected':''}>\${esc(x.name)} (\${esc(x.protocol)})</option>\`).join("");
      document.getElementById("modalTitle").textContent = "编辑定时拉取任务";
      document.getElementById("modalBody").innerHTML = \`
        <div class="form-row">
          <div class="field"><label>任务名称 *</label><input id="f_pname" value="\${esc(p.name)}" /></div>
          <div class="field"><label>外部目标 *</label><select id="f_ptarget">\${targetOpts}</select></div>
        </div>
        <div class="form-row">
          <div class="field"><label>远端目录</label><input id="f_pdir" value="\${esc(p.remote_dir)}" /></div>
          <div class="field"><label>文件名匹配 (Glob)</label><input id="f_pglob" value="\${esc(p.filename_glob)}" /></div>
        </div>
        <div class="form-row">
          <div class="field"><label>写入 S3 子前缀（相对 sftp/）*</label><input id="f_ps3" value="\${esc(p.s3_prefix)}" /></div>
          <div class="field"><label>拉取间隔（秒，最小 30）</label><input id="f_pinterval" type="number" min="30" value="\${esc(p.interval_secs)}" /></div>
        </div>
        <div class="checks"><label><input id="f_pdel" type="checkbox" \${p.delete_after_pull ? 'checked' : ''} /> 拉取成功后删除远端文件</label></div>\`;
      document.getElementById("modalBackdrop").classList.remove("hidden");
    }

    function openCurrentModal() {
      EDIT_CONTEXT = null;
      SELECTED_ROLE_PRESET = "receiver";
      const title = document.getElementById("modalTitle");
      const body = document.getElementById("modalBody");
      const manualUsers = STATE.users.filter((x) => x.managed_by !== "xshipping");
      const manualUserOpts = manualUsers.map((x) => \`<option value="\${esc(x.id)}">\${esc(x.username)}</option>\`).join("");
      const userOpts = STATE.users.map((x) => \`<option value="\${esc(x.id)}">\${esc(x.username)}</option>\`).join("");
      const targetOpts = STATE.targets.map((x) => \`<option value="\${esc(x.id)}">\${esc(x.name)} (\${esc(x.protocol)})</option>\`).join("");

      if (CURRENT_TAB === "users") {
        title.textContent = "新建 SFTP / FTP 账号";
        body.innerHTML = \`
          <div class="field"><label>角色预设（一步自动配好路径与最小权限）</label>
            <div class="preset-row">
              <button type="button" class="preset-btn active" onclick="selectRolePreset('receiver', this)">仅接收 (/inbox 只写)</button>
              <button type="button" class="preset-btn" onclick="selectRolePreset('sender', this)">仅发送 (/outbox 只读)</button>
              <button type="button" class="preset-btn" onclick="selectRolePreset('both', this)">双向 (/inbox + /outbox)</button>
              <button type="button" class="preset-btn" onclick="selectRolePreset('none', this)">仅建账号（稍后配路径）</button>
            </div>
          </div>
          <div class="field"><label>用户名 *（默认自动生成 14 位带校验位账号）</label>
            <div class="pass-row">
              <input id="f_name" placeholder="正在生成..." />
              <button type="button" class="btn btn-ghost btn-sm" onclick="genSafeUsername('f_name')">重生成</button>
            </div>
          </div>
          <div class="field"><label>登录密码（仅公钥登录可留空）</label>
            <div class="pass-row">
              <input id="f_pass" type="password" placeholder="设置密码或点击右侧生成" />
              <button type="button" class="btn btn-ghost btn-sm" onclick="togglePassVis('f_pass')">显隐</button>
              <button type="button" class="btn btn-ghost btn-sm" onclick="genPass('f_pass')">随机强密码</button>
            </div>
          </div>
          <div id="f_preset_s3_wrap" class="field"><label>S3 业务目录名（留空默认同用户名，最终落在 sftp/&lt;目录&gt;/ 下）</label>
            <input id="f_preset_s3" placeholder="留空自动使用用户名" />
          </div>
          <div class="field"><label>允许协议</label>
            <div class="checks">
              <label><input type="checkbox" name="f_proto" value="sftp" checked /> SFTP</label>
              <label><input type="checkbox" name="f_proto" value="ftps" checked /> FTPS</label>
              <label><input type="checkbox" name="f_proto" value="ftp" /> FTP（明文）</label>
            </div>
          </div>
          <div class="form-row">
            <div class="field"><label>IP 白名单（可选 CIDR，逗号分隔）</label><input id="f_ips" placeholder="203.0.113.0/24" /></div>
            <div class="field"><label>备注</label><input id="f_note" placeholder="合作方说明" /></div>
          </div>
          <div class="field"><label>SSH 公钥（可选，多行）</label><textarea id="f_keys" rows="2" placeholder="ssh-ed25519 AAAA..."></textarea></div>\`;
      } else if (CURRENT_TAB === "rules") {
        if (!manualUsers.length) return toast("请先创建至少一个手工登录账号（Xshipping 托管账号路径不可修改）", "err");
        title.textContent = "添加路径映射与权限";
        body.innerHTML = \`
          <div class="field"><label>所属账号 *</label><select id="f_user">\${manualUserOpts}</select></div>
          <div class="form-row">
            <div class="field"><label>虚拟路径 *</label><input id="f_vpath" placeholder="/inbox 或 /outbox" /></div>
            <div class="field"><label>S3 子前缀（相对 sftp/）*</label><input id="f_s3" placeholder="partners/a/inbox/" /></div>
          </div>
          <div class="field"><label>快捷权限模板</label>
            <div class="preset-row">
              <button type="button" class="preset-btn" onclick="applyPermPreset(['list','write','rename'])">仅接收 (list+write+rename)</button>
              <button type="button" class="preset-btn" onclick="applyPermPreset(['list','read'])">仅发送/拉取 (list+read)</button>
              <button type="button" class="preset-btn" onclick="applyPermPreset(['list','read','write','mkdir','rename','delete'])">全部权限</button>
            </div>
          </div>
          <div class="field"><label>允许操作权限</label>
            <div class="checks">
              <label><input type="checkbox" name="f_perm" value="list" checked /> 列目录 (list)</label>
              <label><input type="checkbox" name="f_perm" value="read" /> 下载 (read)</label>
              <label><input type="checkbox" name="f_perm" value="write" checked /> 上传 (write)</label>
              <label><input type="checkbox" name="f_perm" value="mkdir" /> 建目录 (mkdir)</label>
              <label><input type="checkbox" name="f_perm" value="rename" checked /> 重命名 (rename)</label>
              <label><input type="checkbox" name="f_perm" value="delete" /> 删除 (delete)</label>
            </div>
          </div>\`;
      } else if (CURRENT_TAB === "targets") {
        title.textContent = "新增外部投递目标";
        body.innerHTML = \`
          <div class="form-row">
            <div class="field"><label>目标名称 *</label><input id="f_tname" placeholder="partner_sftp" /></div>
            <div class="field"><label>协议 *</label><select id="f_tproto" onchange="document.getElementById('f_tport').value=this.value==='sftp'?22:21"><option value="sftp">SFTP</option><option value="ftps">FTPS</option><option value="ftp">FTP</option></select></div>
          </div>
          <div class="form-row">
            <div class="field"><label>服务器地址 (Host) *</label><input id="f_thost" placeholder="sftp.example.com" /></div>
            <div class="field"><label>端口 *</label><input id="f_tport" type="number" value="22" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label>用户名 *</label><input id="f_tuser" /></div>
            <div class="field"><label>密码（可选）</label><input id="f_tpass" type="password" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label>远端基础目录</label><input id="f_tdir" value="/" /></div>
            <div class="field"><label>SSH Host Key 指纹（SFTP 必填，FTP/FTPS 留空）</label><input id="f_tfp" placeholder="SFTP 必填，例如 SHA256:..." /></div>
          </div>
          <div class="checks" style="margin-bottom:14px"><label><input id="f_ttmp" type="checkbox" checked /> 先传 .part 临时文件再改名（防对方读到半截文件）</label></div>
          <div class="field"><label>SSH 私钥 PEM（仅 SFTP 公钥登录需要，将加密存库）</label><textarea id="f_tkey" rows="3"></textarea></div>\`;
      } else if (CURRENT_TAB === "routes") {
        if (!STATE.targets.length) return toast("请先创建至少一个外部投递目标", "err");
        title.textContent = "新增自动投递路由";
        body.innerHTML = \`
          <div class="field"><label>规则名称 *</label><input id="f_rname" placeholder="收到订单自动转发" /></div>
          <div class="form-row">
            <div class="field"><label>来源账号</label><select id="f_ruser"><option value="*">全部账号 (*)</option>\${userOpts}</select></div>
            <div class="field"><label>投递目标 *</label><select id="f_rtarget">\${targetOpts}</select></div>
          </div>
          <div class="form-row">
            <div class="field"><label>虚拟路径前缀</label><input id="f_rprefix" value="/inbox" /></div>
            <div class="field"><label>文件名匹配 (Glob)</label><input id="f_rglob" value="*" placeholder="*.csv" /></div>
          </div>
          <div class="field"><label>远端子目录（可选）</label><input id="f_rsub" placeholder="incoming" /></div>\`;
      } else if (CURRENT_TAB === "pulls") {
        if (!STATE.targets.length) return toast("请先创建至少一个外部投递目标", "err");
        title.textContent = "新增定时拉取任务";
        body.innerHTML = \`
          <div class="form-row">
            <div class="field"><label>任务名称 *</label><input id="f_pname" placeholder="拉取银行对账单" /></div>
            <div class="field"><label>外部目标 *</label><select id="f_ptarget">\${targetOpts}</select></div>
          </div>
          <div class="form-row">
            <div class="field"><label>远端目录</label><input id="f_pdir" value="/" /></div>
            <div class="field"><label>文件名匹配 (Glob)</label><input id="f_pglob" value="*" placeholder="*.csv" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label>写入 S3 子前缀（相对 sftp/）*</label><input id="f_ps3" placeholder="pulled/bank/" /></div>
            <div class="field"><label>拉取间隔（秒，最小 30）</label><input id="f_pinterval" type="number" min="30" value="300" /></div>
          </div>
          <div class="checks"><label><input id="f_pdel" type="checkbox" /> 拉取成功后删除远端文件</label></div>\`;
      } else if (CURRENT_TAB === "jobs") {
        if (!STATE.targets.length) return toast("请先创建至少一个外部投递目标", "err");
        title.textContent = "手动触发投递任务";
        body.innerHTML = \`
          <div class="field"><label>投递目标 *</label><select id="f_jtarget">\${targetOpts}</select></div>
          <div class="field"><label>源 S3 对象 Key（相对 sftp/）*</label><input id="f_jkey" placeholder="partners/a/outbox/report.csv" /></div>
          <div class="form-row">
            <div class="field"><label>远端文件名（留空同源名）</label><input id="f_jname" /></div>
            <div class="field"><label>远端子目录（可选）</label><input id="f_jsub" /></div>
          </div>\`;
      } else if (CURRENT_TAB === "bans") {
        title.textContent = "手动封禁 IP";
        body.innerHTML = \`
          <div class="field"><label>IP 地址 *</label><input id="f_bip" placeholder="例如 203.0.113.10 或 2001:db8::1" /></div>
          <div class="field"><label>封禁时长 *</label>
            <select id="f_bdur">
              <option value="3600">1 小时</option>
              <option value="86400">24 小时（1 天）</option>
              <option value="604800">7 天</option>
              <option value="2592000" selected>30 天</option>
              <option value="-1">永久封禁</option>
            </select>
          </div>
          <div class="field"><label>封禁原因</label><input id="f_breason" value="手动封禁" placeholder="例如 恶意扫描 / 暴力破解" /></div>\`;
      } else if (CURRENT_TAB === "passkeys") {
        title.textContent = "绑定本机 Passkey";
        body.innerHTML = \`
          <div class="field"><label>设备名称 *</label><input id="f_pkname" placeholder="例如 MacBook Touch ID / iPhone / YubiKey" value="MacBook Passkey" /></div>
          <p style="font-size:12px;color:var(--muted);margin:0">点击保存后将唤起浏览器生物识别或安全密钥窗口，凭证绑定到当前域名（<code>\${esc(location.hostname)}</code>）。</p>\`;
      }

      document.getElementById("modalBackdrop").classList.remove("hidden");
      if (CURRENT_TAB === "users") {
        genSafeUsername("f_name", true);
      }
    }

    async function genSafeUsername(inputId, silent = false) {
      const el = document.getElementById(inputId);
      if (!el) return;
      try {
        const data = await api("/api/users/generate-username", { method: "POST" });
        if (data?.username) {
          el.value = data.username;
          if (!silent) toast("已生成带校验位用户名");
        }
      } catch (e) {
        if (!silent) toast("生成失败：" + e.message, "err");
      }
    }

    function closeModal() {
      document.getElementById("modalBackdrop").classList.add("hidden");
    }

    async function submitModal() {
      const btn = document.getElementById("modalSubmitBtn");
      const tabToRefresh = EDIT_CONTEXT ? (
        { user: "users", rule: "rules", target: "targets", route: "routes", pull: "pulls" }[EDIT_CONTEXT.kind] || CURRENT_TAB
      ) : CURRENT_TAB;
      btn.disabled = true;
      try {
        if (EDIT_CONTEXT) {
          const { kind, id } = EDIT_CONTEXT;
          if (kind === "user") {
            const u = STATE.users.find((x) => x.id === id);
            const protos = [...document.querySelectorAll('input[name="f_proto"]:checked')].map((x) => x.value).join(",");
            await api("/api/users/" + id, {
              method: "PUT",
              body: JSON.stringify({
                enabled: u ? Boolean(u.enabled) : true,
                password: document.getElementById("f_pass").value,
                allowed_protocols: protos || "sftp",
                allowed_ips: document.getElementById("f_ips").value,
                ssh_public_keys: document.getElementById("f_keys").value,
                note: document.getElementById("f_note").value,
              }),
            });
            toast("账号已更新");
          } else if (kind === "rule") {
            const perms = [...document.querySelectorAll('input[name="f_perm"]:checked')].map((x) => x.value).join(",");
            await api("/api/path-rules/" + id, {
              method: "PUT",
              body: JSON.stringify({
                virtual_path: document.getElementById("f_vpath").value,
                s3_prefix: document.getElementById("f_s3").value,
                permissions: perms || "list",
              }),
            });
            toast("路径规则已更新");
          } else if (kind === "target") {
            const t = STATE.targets.find((x) => x.id === id);
            await api("/api/targets/" + id, {
              method: "PUT",
              body: JSON.stringify({
                name: document.getElementById("f_tname").value,
                protocol: document.getElementById("f_tproto").value,
                host: document.getElementById("f_thost").value,
                port: Number(document.getElementById("f_tport").value),
                username: document.getElementById("f_tuser").value,
                password: document.getElementById("f_tpass").value,
                remote_dir: document.getElementById("f_tdir").value,
                ssh_host_key_fingerprint: document.getElementById("f_tfp").value,
                ssh_private_key: document.getElementById("f_tkey").value,
                use_temp_suffix: document.getElementById("f_ttmp").checked,
                enabled: t ? Boolean(t.enabled) : true,
              }),
            });
            toast("外部目标已更新");
          } else if (kind === "route") {
            const r = STATE.routes.find((x) => x.id === id);
            await api("/api/routes/" + id, {
              method: "PUT",
              body: JSON.stringify({
                name: document.getElementById("f_rname").value,
                source_user_id: document.getElementById("f_ruser").value,
                target_id: document.getElementById("f_rtarget").value,
                source_path_prefix: document.getElementById("f_rprefix").value,
                filename_glob: document.getElementById("f_rglob").value,
                target_subpath: document.getElementById("f_rsub").value,
                enabled: r ? Boolean(r.enabled) : true,
              }),
            });
            toast("自动路由已更新");
          } else if (kind === "pull") {
            const p = STATE.pulls.find((x) => x.id === id);
            await api("/api/pulls/" + id, {
              method: "PUT",
              body: JSON.stringify({
                name: document.getElementById("f_pname").value,
                target_id: document.getElementById("f_ptarget").value,
                remote_dir: document.getElementById("f_pdir").value,
                filename_glob: document.getElementById("f_pglob").value,
                s3_prefix: document.getElementById("f_ps3").value,
                interval_secs: Number(document.getElementById("f_pinterval").value),
                delete_after_pull: document.getElementById("f_pdel").checked,
                enabled: p ? Boolean(p.enabled) : true,
              }),
            });
            toast("定时拉取任务已更新");
          }
          EDIT_CONTEXT = null;
        } else if (CURRENT_TAB === "users") {
          const username = document.getElementById("f_name").value.trim();
          const protos = [...document.querySelectorAll('input[name="f_proto"]:checked')].map((x) => x.value).join(",");
          const created = await api("/api/users", {
            method: "POST",
            body: JSON.stringify({
              username,
              password: document.getElementById("f_pass").value,
              allowed_protocols: protos || "sftp",
              allowed_ips: document.getElementById("f_ips").value,
              ssh_public_keys: document.getElementById("f_keys").value,
              note: document.getElementById("f_note").value,
            }),
          });
          const baseDir = (document.getElementById("f_preset_s3")?.value || "").trim().replace(/^\\/+|\\/+$/g, "") || username;
          if (SELECTED_ROLE_PRESET === "receiver" || SELECTED_ROLE_PRESET === "both") {
            await api("/api/path-rules", {
              method: "POST",
              body: JSON.stringify({
                user_id: created.id,
                virtual_path: "/inbox",
                s3_prefix: baseDir + "/inbox/",
                permissions: "list,write,rename",
              }),
            });
          }
          if (SELECTED_ROLE_PRESET === "sender" || SELECTED_ROLE_PRESET === "both") {
            await api("/api/path-rules", {
              method: "POST",
              body: JSON.stringify({
                user_id: created.id,
                virtual_path: "/outbox",
                s3_prefix: baseDir + "/outbox/",
                permissions: "list,read",
              }),
            });
          }
          toast(SELECTED_ROLE_PRESET === "none" ? "账号已创建" : "账号与路径权限已一步创建完成");
        } else if (CURRENT_TAB === "rules") {
          const perms = [...document.querySelectorAll('input[name="f_perm"]:checked')].map((x) => x.value).join(",");
          await api("/api/path-rules", {
            method: "POST",
            body: JSON.stringify({
              user_id: document.getElementById("f_user").value,
              virtual_path: document.getElementById("f_vpath").value,
              s3_prefix: document.getElementById("f_s3").value,
              permissions: perms || "list",
            }),
          });
          toast("路径规则已添加");
        } else if (CURRENT_TAB === "targets") {
          await api("/api/targets", {
            method: "POST",
            body: JSON.stringify({
              name: document.getElementById("f_tname").value,
              protocol: document.getElementById("f_tproto").value,
              host: document.getElementById("f_thost").value,
              port: Number(document.getElementById("f_tport").value),
              username: document.getElementById("f_tuser").value,
              password: document.getElementById("f_tpass").value,
              remote_dir: document.getElementById("f_tdir").value,
              ssh_host_key_fingerprint: document.getElementById("f_tfp").value,
              ssh_private_key: document.getElementById("f_tkey").value,
              use_temp_suffix: document.getElementById("f_ttmp").checked,
            }),
          });
          toast("投递目标已加密保存");
        } else if (CURRENT_TAB === "routes") {
          await api("/api/routes", {
            method: "POST",
            body: JSON.stringify({
              name: document.getElementById("f_rname").value,
              source_user_id: document.getElementById("f_ruser").value,
              target_id: document.getElementById("f_rtarget").value,
              source_path_prefix: document.getElementById("f_rprefix").value,
              filename_glob: document.getElementById("f_rglob").value,
              target_subpath: document.getElementById("f_rsub").value,
            }),
          });
          toast("自动路由已创建");
        } else if (CURRENT_TAB === "pulls") {
          await api("/api/pulls", {
            method: "POST",
            body: JSON.stringify({
              name: document.getElementById("f_pname").value,
              target_id: document.getElementById("f_ptarget").value,
              remote_dir: document.getElementById("f_pdir").value,
              filename_glob: document.getElementById("f_pglob").value,
              s3_prefix: document.getElementById("f_ps3").value,
              interval_secs: Number(document.getElementById("f_pinterval").value),
              delete_after_pull: document.getElementById("f_pdel").checked,
            }),
          });
          toast("定时拉取任务已创建");
        } else if (CURRENT_TAB === "jobs") {
          await api("/api/jobs", {
            method: "POST",
            body: JSON.stringify({
              target_id: document.getElementById("f_jtarget").value,
              source_s3_key: document.getElementById("f_jkey").value,
              remote_filename: document.getElementById("f_jname").value,
              remote_subpath: document.getElementById("f_jsub").value,
            }),
          });
          toast("投递任务已入队");
        } else if (CURRENT_TAB === "bans") {
          await api("/api/ip-bans", {
            method: "POST",
            body: JSON.stringify({
              ip: document.getElementById("f_bip").value.trim(),
              duration_secs: Number(document.getElementById("f_bdur").value),
              reason: document.getElementById("f_breason").value.trim(),
            }),
          });
          toast("已封禁 IP 并实时通知网关生效");
        } else if (CURRENT_TAB === "passkeys") {
          if (!window.PublicKeyCredential) throw new Error("当前浏览器不支持 Passkey");
          const pkName = (document.getElementById("f_pkname").value || "").trim() || "Passkey 设备";
          const opts = await api("/api/passkeys/register/options", { method: "POST" });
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
          if (!cred) throw new Error("已取消 Passkey 注册");
          const spki = cred.response.getPublicKey?.();
          const authData = cred.response.getAuthenticatorData?.();
          const alg = cred.response.getPublicKeyAlgorithm?.() ?? -7;
          if (!spki || !authData) {
            throw new Error("浏览器未提供 SPKI 公钥接口，请升级至现代 Chrome/Safari/Edge");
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
          toast("Passkey 绑定成功：" + pkName);
        }
        closeModal();
        await refreshTab(tabToRefresh);
      } catch (e) {
        toast("保存失败：" + e.message, "err");
      } finally {
        btn.disabled = false;
      }
    }

    async function toggleUser(id, nextEnabled) {
      const u = STATE.users.find((x) => x.id === id);
      if (!u) return;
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
        toast(nextEnabled ? "账号已启用" : "账号已停用");
        await refreshTab("users");
      } catch (e) {
        toast("操作失败：" + e.message, "err");
      }
    }

    async function toggleTarget(id, nextEnabled) {
      const t = STATE.targets.find((x) => x.id === id);
      if (!t) return;
      try {
        await api("/api/targets/" + id, {
          method: "PUT",
          body: JSON.stringify({
            name: t.name,
            protocol: t.protocol,
            host: t.host,
            port: Number(t.port),
            username: t.username,
            password: "",
            ssh_private_key: "",
            ssh_host_key_fingerprint: t.ssh_host_key_fingerprint || "",
            remote_dir: t.remote_dir || "/",
            use_temp_suffix: Boolean(t.use_temp_suffix),
            enabled: Boolean(nextEnabled),
          }),
        });
        toast(nextEnabled ? "目标已启用" : "目标已停用");
        await refreshTab("targets");
      } catch (e) { toast("操作失败：" + e.message, "err"); }
    }

    async function toggleRoute(id, nextEnabled) {
      const r = STATE.routes.find((x) => x.id === id);
      if (!r) return;
      try {
        await api("/api/routes/" + id, {
          method: "PUT",
          body: JSON.stringify({ ...r, enabled: Boolean(nextEnabled) }),
        });
        toast(nextEnabled ? "路由已启用" : "路由已停用");
        await refreshTab("routes");
      } catch (e) { toast("操作失败：" + e.message, "err"); }
    }

    async function togglePull(id, nextEnabled) {
      const p = STATE.pulls.find((x) => x.id === id);
      if (!p) return;
      try {
        await api("/api/pulls/" + id, {
          method: "PUT",
          body: JSON.stringify({ ...p, enabled: Boolean(nextEnabled) }),
        });
        toast(nextEnabled ? "拉取任务已启用" : "拉取任务已停用");
        await refreshTab("pulls");
      } catch (e) { toast("操作失败：" + e.message, "err"); }
    }

    async function runPullNow(id) {
      try {
        await api("/api/pulls/" + id + "/run", { method: "POST" });
        toast("已触发立即拉取");
        await refreshTab("pulls");
      } catch (e) { toast("触发失败：" + e.message, "err"); }
    }

    async function retryJob(id) {
      try {
        await api("/api/jobs/" + id + "/retry", { method: "POST" });
        toast("任务已重新入队");
        await refreshTab("jobs");
      } catch (e) {
        toast("重试失败：" + e.message, "err");
      }
    }

    async function delItem(url, msg, tab) {
      if (!confirm(msg)) return;
      try {
        await api(url, { method: "DELETE" });
        toast("已删除");
        await refreshTab(tab || CURRENT_TAB);
      } catch (e) {
        toast("删除失败：" + e.message, "err");
      }
    }

    document.addEventListener("click", (ev) => {
      const btn = ev.target.closest("[data-action]");
      if (!btn) return;
      const { action, id, username, url, confirm: confirmMsg, next, tab, ep } = btn.dataset;
      if (action === "copy-ep") {
        if (ep === "sftp") copyText(GATEWAY_HOST + ":" + GATEWAY_PORTS.sftp_port, "已复制 SFTP 地址");
        else if (ep === "ftp") copyText(GATEWAY_HOST + ":" + GATEWAY_PORTS.ftp_port, "已复制 FTPS/FTP 地址");
      } else if (action === "copy-conn") {
        copyConn(username || "");
      } else if (action === "edit-user") {
        openEditUser(id);
      } else if (action === "toggle-user") {
        toggleUser(id, Number(next));
      } else if (action === "edit-rule") {
        openEditRule(id);
      } else if (action === "edit-target") {
        openEditTarget(id);
      } else if (action === "toggle-target") {
        toggleTarget(id, Number(next));
      } else if (action === "edit-route") {
        openEditRoute(id);
      } else if (action === "toggle-route") {
        toggleRoute(id, Number(next));
      } else if (action === "run-pull") {
        runPullNow(id);
      } else if (action === "edit-pull") {
        openEditPull(id);
      } else if (action === "toggle-pull") {
        togglePull(id, Number(next));
      } else if (action === "retry-job") {
        retryJob(id);
      } else if (action === "del-item") {
        delItem(url, confirmMsg || "确认删除？", tab || CURRENT_TAB);
      }
    });

    refreshAll(false);
  </script>
</body>
</html>`;
}
