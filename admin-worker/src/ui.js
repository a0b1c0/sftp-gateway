import { getLoginStyles, getAppStyles } from "./ui-styles.js";
import { getI18nClientSource } from "./ui-i18n.js";
import { getLoginClientScript, getAppClientScript } from "./ui-client.js";

function escHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escAttr(s) {
  return escHtml(s);
}

function sanitizeLabel(s, fallback) {
  const cleaned = String(s || fallback || "").replace(/["'\\<>]/g, "").trim();
  return cleaned || fallback;
}

export function renderLoginHtml({ hasPasskeys = false, gatewayHost = "", nonce = "" } = {}) {
  const passkeysReady = Boolean(hasPasskeys);
  const nonceAttr = nonce ? ` nonce="${escAttr(nonce)}"` : "";
  const safeHost = sanitizeLabel(gatewayHost, "");
  const subtitleKey = passkeysReady ? "login.subPasskey" : "login.subPassword";
  const subtitleFallback = passkeysReady
    ? "推荐使用本机指纹 / 面容一键登录，也可使用管理员账号密码。"
    : "请输入管理员账号与密码登录，进入后可在「系统设置」绑定免密指纹登录。";

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title id="loginPageTitle" data-i18n="app.loginTitle">登录 · SFTP / FTP 网关控制台</title>
  <style${nonceAttr}>
${getLoginStyles()}
  </style>
</head>
<body data-page="login" data-has-passkeys="${passkeysReady ? "1" : "0"}" data-gateway-host="${escAttr(safeHost)}">
  <main class="login-wrap">
    <div class="login-card">
      <div class="login-head">
        <div class="login-logo" aria-hidden="true">SF</div>
        <button id="loginLangBtn" type="button" class="btn btn-ghost btn-sm" data-action="toggle-lang" data-i18n="lang.switchLabel" data-i18n-aria="lang.switchAria" aria-label="切换为英文界面">EN</button>
      </div>
      <h1 id="loginTitle" data-i18n="login.heading">文件传输网关控制台</h1>
      <p id="loginSubtitle" class="login-subtitle" data-i18n="${subtitleKey}">${subtitleFallback}</p>
      <div id="loginErr" class="login-error hidden" role="alert" aria-live="assertive"></div>
      ${
        passkeysReady
          ? `<button id="passkeyBtn" type="button" class="btn btn-passkey btn-full" data-i18n="login.passkeyBtn">使用指纹 / 面容免密登录</button>
      <div id="loginDivider" class="divider" data-i18n="login.orDivider">或使用管理员账号密码</div>`
          : ""
      }
      <form id="loginForm" novalidate>
        <div class="field">
          <label for="loginUser" data-i18n="login.userLabel">管理员账号</label>
          <input id="loginUser" name="username" type="text" placeholder="请输入管理员账号" data-i18n-placeholder="login.userPh" autocomplete="username" ${passkeysReady ? "" : "autofocus"} required />
        </div>
        <div class="field">
          <label for="loginToken" data-i18n="login.passLabel">管理员密码</label>
          <input id="loginToken" name="password" type="password" placeholder="请输入管理员密码" data-i18n-placeholder="login.passPh" autocomplete="current-password" required />
        </div>
        <button id="loginBtn" type="submit" class="btn ${passkeysReady ? "btn-ghost" : "btn-primary"} btn-full" data-i18n="login.submitBtn">登录控制台</button>
      </form>
      <details class="advanced-box login-security-box">
        <summary data-i18n="login.securitySummary">登录安全保护说明</summary>
        <div class="advanced-content" data-i18n="login.securityDetail">本后台采用加密安全会话保护并仅限同源访问，连续多次输错密码将触发临时访问保护，防止暴力破解。</div>
      </details>
    </div>
  </main>
  <script${nonceAttr}>
${getI18nClientSource()}
${getLoginClientScript()}
  </script>
</body>
</html>`;
}

const ICON_REFRESH =
  '<svg class="btn-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>';

function renderRefreshBtn(subtab) {
  return `<button type="button" class="btn btn-subtle btn-sm" data-action="refresh" data-refresh-subtab="${escAttr(subtab)}">${ICON_REFRESH}<span class="btn-label" data-i18n="btn.refresh">刷新</span></button>`;
}

export function renderAppHtml({ gatewayHost = "", bucketLabel = "sftp/", ports = {}, nonce = "" } = {}) {
  const hostRaw = sanitizeLabel(gatewayHost, "your-gateway-host");
  const bucketRaw = sanitizeLabel(bucketLabel, "sftp/");
  const safeHost = escHtml(hostRaw);
  const safeBucket = escHtml(bucketRaw);
  const nonceAttr = nonce ? ` nonce="${escAttr(nonce)}"` : "";

  const p = ports && typeof ports === "object" ? ports : {};
  const normalizedPorts = {
    sftp_enabled: p.sftp_enabled !== undefined ? Boolean(p.sftp_enabled) : true,
    sftp_port: Number(p.sftp_port || 2222),
    ftp_enabled: p.ftp_enabled !== undefined ? Boolean(p.ftp_enabled) : true,
    ftp_port: Number(p.ftp_port || 21),
    pasv_start: Number(p.pasv_start || 50000),
    pasv_end: Number(p.pasv_end || 50009),
    reload_port: 8443,
  };

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title id="appPageTitle" data-i18n="app.title">SFTP / FTP 网关控制台</title>
  <style${nonceAttr}>
${getAppStyles()}
  </style>
</head>
<body data-page="app">
  <div id="appRoot" class="app">
    <div id="sidebarBackdrop" class="sidebar-backdrop hidden" data-action="close-sidebar"></div>

    <aside id="sidebar" class="sidebar" data-i18n-aria="nav.aria" aria-label="主工作区导航">
      <div class="brand">
        <div class="brand-left">
          <div class="brand-icon" aria-hidden="true">SF</div>
          <div>
            <div class="brand-title" data-i18n="brand.title">File Gateway</div>
            <div class="brand-sub" data-i18n="brand.sub">合作方文件传输平台</div>
          </div>
        </div>
        <button id="sidebarCloseBtn" type="button" class="btn btn-ghost btn-sm btn-icon sidebar-close-btn" data-action="close-sidebar" data-i18n-aria="nav.menuClose" aria-label="关闭导航菜单">×</button>
      </div>

      <nav class="nav-list" data-i18n-aria="nav.aria" aria-label="主工作区导航">
        <div class="nav-group-label" data-i18n="nav.groupBusiness">业务运营</div>
        <button type="button" class="nav-item active" data-tab="partners" aria-current="page">
          <span class="nav-item-main">
            <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
            <span data-i18n="ws.partners">合作方接入</span>
          </span>
          <span id="cnt-partners" class="nav-badge">0</span>
        </button>
        <button type="button" class="nav-item" data-tab="transfers">
          <span class="nav-item-main">
            <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="17 1 21 5 17 9"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><polyline points="7 23 3 19 7 15"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/></svg>
            <span data-i18n="ws.transfers">自动收发</span>
          </span>
          <span id="cnt-transfers" class="nav-badge">0</span>
        </button>

        <div class="nav-group-label nav-group-gap" data-i18n="nav.groupSystem">安全与系统</div>
        <button type="button" class="nav-item" data-tab="security">
          <span class="nav-item-main">
            <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            <span data-i18n="ws.security">安全与记录</span>
          </span>
          <span id="cnt-security" class="nav-badge">0</span>
        </button>
        <button type="button" class="nav-item" data-tab="settings">
          <span class="nav-item-main">
            <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>
            <span data-i18n="ws.settings">系统设置</span>
          </span>
        </button>
      </nav>

      <div class="sidebar-footer">
        <button id="diagModeBtn" type="button" class="diag-switch-btn" role="switch" aria-checked="false" data-action="toggle-diag-mode" data-i18n-title="diag.toggleTip" title="开启后显示短 ID、原始状态码、Xshipping 元信息，并默认展开技术详情与原始 JSON">
          <span class="diag-switch-left">
            <svg class="nav-icon diag-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
            <span data-i18n="diag.toggleLabel">排障详情</span>
          </span>
          <span class="diag-switch-track" aria-hidden="true"><span class="diag-switch-thumb"></span></span>
        </button>
        <div class="sidebar-note" data-i18n="guide.isolatedHint">内部管理后台 · 与外部文件传输入口隔离</div>
      </div>
    </aside>

    <div class="main-col">
      <header class="topbar">
        <div class="topbar-left">
          <button id="mobileMenuBtn" type="button" class="btn btn-subtle btn-sm btn-icon mobile-menu-btn" data-action="open-sidebar" data-i18n-aria="nav.menuOpen" aria-label="打开导航菜单" aria-expanded="false">☰</button>
          <h1 id="pageTitle" data-i18n="ws.partners">合作方接入</h1>
        </div>
        <div class="topbar-actions" role="group" data-i18n-aria="nav.systemControls" aria-label="系统控制">
          <div id="connStatusPill" class="status-pill" role="status" aria-live="polite">
            <span class="dot" aria-hidden="true"></span>
            <span id="connStatusText" data-i18n="conn.connecting">正在连接后台...</span>
          </div>
          <button id="langToggleBtn" type="button" class="btn btn-subtle btn-sm" data-action="toggle-lang" data-i18n="lang.switchLabel" data-i18n-aria="lang.switchAria" aria-label="切换为英文界面">EN</button>
          <span class="topbar-sep" aria-hidden="true"></span>
          <button id="logoutBtn" type="button" class="btn btn-subtle btn-subtle-danger btn-sm" data-action="logout" data-i18n="btn.logout">退出登录</button>
        </div>
      </header>

      <main id="mainContent" class="content">
        <!-- Workspace 1: Partners -->
        <div id="ws-partners" class="workspace">
          <div id="endpointBar" class="endpoint-bar">
            <div class="endpoint-bar-left">
              <span class="endpoint-bar-label" data-i18n="guide.endpointsLabel">对外连接地址</span>
              <button id="epSftpPill" type="button" class="ep-pill" data-action="copy-ep" data-ep="sftp" data-i18n-title="guide.copyTip" title="点击复制地址">
                <span class="ep-proto" data-i18n="guide.sftpLabel">SFTP</span>
                <code id="epSftpCode" class="mono">${safeHost}:${normalizedPorts.sftp_port}</code>
              </button>
              <button id="epFtpPill" type="button" class="ep-pill" data-action="copy-ep" data-ep="ftp" data-i18n-title="guide.copyTip" title="点击复制地址">
                <span class="ep-proto" data-i18n="guide.ftpLabel">FTPS / FTP</span>
                <code id="epFtpCode" class="mono">${safeHost}:${normalizedPorts.ftp_port}</code>
              </button>
            </div>
            <button id="guideToggleBtn" type="button" class="btn btn-subtle btn-sm guide-toggle-btn" data-action="toggle-guide" aria-expanded="false" aria-controls="quickGuidePanel">
              <span data-i18n="guide.toggleLabel">使用指引</span>
              <span class="guide-caret" aria-hidden="true">▾</span>
            </button>
          </div>

          <div id="quickGuidePanel" class="quick-guide-panel hidden">
            <div class="guide-flows">
              <div class="guide-flow-item">
                <strong data-i18n="guide.step1Title">1. 接收对方文件</strong>
                <span data-i18n="guide.step1Desc">新建合作方时选「仅接收文件」，对方上传到 /inbox，系统自动归档。</span>
              </div>
              <div class="guide-flow-item">
                <strong data-i18n="guide.step2Title">2. 给对方下载文件</strong>
                <span data-i18n="guide.step2Desc">新建合作方时选「仅发送文件」，对方从 /outbox 只读拉取。</span>
              </div>
              <div class="guide-flow-item">
                <strong data-i18n="guide.step3Title">3. 主动推送或定时拉取</strong>
                <span data-i18n="guide.step3Desc">前往「自动收发」先添加对方服务器，再配置自动转发或定时拉取。</span>
              </div>
            </div>
          </div>

          <div id="opsCockpit" class="ops-cockpit" role="region" data-i18n-aria="ops.cockpitAria" aria-label="网关实时运行与队列状态"></div>

          <div id="kpiGrid" class="kpi-grid">
            <button type="button" class="kpi-btn" data-jump="partners" data-i18n-title="kpi.partnersSub" title="点击查看合作方账号">
              <span class="kpi-top">
                <span class="kpi-label" data-i18n="kpi.partners">启用合作方</span>
                <span class="kpi-arrow" aria-hidden="true">›</span>
              </span>
              <span id="kpi-partners" class="kpi-val">0</span>
            </button>
            <button type="button" class="kpi-btn" data-jump="transfers" data-i18n-title="kpi.targetsSub" title="点击管理外部对接">
              <span class="kpi-top">
                <span class="kpi-label" data-i18n="kpi.targets">外部服务器</span>
                <span class="kpi-arrow" aria-hidden="true">›</span>
              </span>
              <span id="kpi-transfers" class="kpi-val">0</span>
            </button>
            <button type="button" class="kpi-btn" data-jump="jobs-fail" data-i18n-title="kpi.jobsFailSub" title="点击排查传输任务">
              <span class="kpi-top">
                <span class="kpi-label" data-i18n="kpi.jobsFail">待处理 / 失败任务</span>
                <span class="kpi-arrow" aria-hidden="true">›</span>
              </span>
              <span id="kpi-jobs-fail" class="kpi-val">0</span>
            </button>
            <button type="button" class="kpi-btn" data-jump="bans" data-i18n-title="kpi.bansSub" title="点击查看拦截列表">
              <span class="kpi-top">
                <span class="kpi-label" data-i18n="kpi.bans">当前拦截 IP</span>
                <span class="kpi-arrow" aria-hidden="true">›</span>
              </span>
              <span id="kpi-bans" class="kpi-val">0</span>
            </button>
          </div>

          <div class="subtabs" role="tablist">
            <button type="button" role="tab" aria-selected="true" class="subtab-btn active" data-subtab="partners-accounts">
              <span data-i18n="sub.partners-accounts">合作方账号</span>
              <span id="cnt-users" class="subtab-badge">0</span>
            </button>
            <button type="button" role="tab" aria-selected="false" class="subtab-btn" data-subtab="partners-rules">
              <span data-i18n="sub.partners-rules">全部文件夹规则</span>
              <span id="cnt-rules" class="subtab-badge">0</span>
            </button>
          </div>

          <section id="sec-partners-accounts" class="card">
            <div class="card-head">
              <div class="card-head-left">
                <h2 data-i18n="partners.title">合作方登录账号</h2>
              </div>
              <div class="card-head-actions">
                ${renderRefreshBtn("partners-accounts")}
                <button type="button" class="btn btn-primary btn-sm" data-action="open-new-partner" data-i18n="cta.newPartner">+ 新建合作方</button>
              </div>
            </div>
            <div class="card-toolbar">
              <div class="chip-bar" data-filter-group="users">
                <button type="button" class="chip active" data-filter="all" data-i18n="partners.chipAll">全部</button>
                <button type="button" class="chip" data-filter="manual" data-i18n="partners.chipManual">自建账号</button>
                <button type="button" class="chip" data-filter="xshipping" data-i18n="partners.chipXshipping">Xshipping 自动同步</button>
              </div>
              <div class="filter-bar">
                <input id="partnerSearch" type="search" class="search-input" placeholder="搜索合作方名称、账号或文件夹..." data-i18n-placeholder="partners.searchPh" data-i18n-aria="partners.searchAria" aria-label="搜索合作方账号" />
              </div>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th><button type="button" class="th-sort-btn" data-action="sort-users" data-field="username"><span data-i18n="partners.colAccount">合作方 / 账号</span><span id="sort-users-username" aria-hidden="true"></span></button></th>
                    <th><button type="button" class="th-sort-btn" data-action="sort-users" data-field="enabled"><span data-i18n="partners.colStatus">状态</span><span id="sort-users-enabled" aria-hidden="true"></span></button></th>
                    <th data-i18n="partners.colProtocols">允许方式</th>
                    <th data-i18n="partners.colFolders">授权文件夹与存储目录</th>
                    <th data-i18n="partners.colAuth">认证与限制</th>
                    <th><button type="button" class="th-sort-btn" data-action="sort-users" data-field="last_activity_at"><span data-i18n="partners.colLastActive">最近活跃</span><span id="sort-users-last_activity_at" aria-hidden="true"></span></button></th>
                    <th data-i18n="partners.colActions">操作</th>
                  </tr>
                </thead>
                <tbody id="tb-users"></tbody>
              </table>
            </div>
          </section>

          <section id="sec-partners-rules" class="card hidden">
            <div class="card-head">
              <div class="card-head-left">
                <h2 data-i18n="rules.title">全部文件夹规则</h2>
                <span class="sub-hint" data-i18n="rules.subHint">查看或调整合作方看到的文件夹及其读写权限</span>
              </div>
              <div class="card-head-actions">
                <input id="ruleSearch" type="search" class="search-input search-input-inline" placeholder="搜索账号、文件夹路径或存储目录..." data-i18n-placeholder="rules.searchPh" data-i18n-aria="rules.searchAria" aria-label="搜索文件夹规则" />
                ${renderRefreshBtn("partners-rules")}
                <button type="button" class="btn btn-primary btn-sm" data-action="open-new-rule" data-i18n="cta.newRule">+ 添加文件夹规则</button>
              </div>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th data-i18n="rules.colAccount">合作方账号</th>
                    <th data-i18n="rules.colFolder">合作方文件夹</th>
                    <th data-i18n="rules.colStorage">内部存储目录</th>
                    <th data-i18n="rules.colPerms">操作权限</th>
                    <th data-i18n="rules.colActions">操作</th>
                  </tr>
                </thead>
                <tbody id="tb-rules"></tbody>
              </table>
            </div>
          </section>
        </div>

        <!-- Workspace 2: Automated Transfers -->
        <div id="ws-transfers" class="workspace hidden">
          <div id="transferFlowBar" class="flow-bar">
            <span class="flow-step" data-i18n="transfers.flow1">① 添加对方外部服务器</span>
            <span class="flow-arrow" aria-hidden="true">→</span>
            <span class="flow-step" data-i18n="transfers.flow2">② 设置收到后转发或定时拉取</span>
            <span class="flow-arrow" aria-hidden="true">→</span>
            <span class="flow-step" data-i18n="transfers.flow3">③ 在任务记录里跟踪送达状态</span>
          </div>

          <div class="subtabs" role="tablist">
            <button type="button" role="tab" aria-selected="true" class="subtab-btn active" data-subtab="transfers-mft">
              <span data-i18n="sub.transfers-mft">Xshipping 通道流水</span>
              <span id="cnt-mft" class="subtab-badge">0</span>
            </button>
            <button type="button" role="tab" aria-selected="false" class="subtab-btn" data-subtab="transfers-targets">
              <span data-i18n="sub.transfers-targets">外部服务器</span>
              <span id="cnt-targets" class="subtab-badge">0</span>
            </button>
            <button type="button" role="tab" aria-selected="false" class="subtab-btn" data-subtab="transfers-routes">
              <span data-i18n="sub.transfers-routes">收到后自动转发</span>
              <span id="cnt-routes" class="subtab-badge">0</span>
            </button>
            <button type="button" role="tab" aria-selected="false" class="subtab-btn" data-subtab="transfers-pulls">
              <span data-i18n="sub.transfers-pulls">定时拉取</span>
              <span id="cnt-pulls" class="subtab-badge">0</span>
            </button>
            <button type="button" role="tab" aria-selected="false" class="subtab-btn" data-subtab="transfers-jobs">
              <span data-i18n="sub.transfers-jobs">传输任务记录</span>
              <span id="cnt-jobs" class="subtab-badge">0</span>
              <span id="cnt-jobs-fail" class="subtab-badge is-danger hidden">0</span>
            </button>
          </div>

          <section id="sec-transfers-mft" class="card">
            <div class="card-head">
              <div class="card-head-left">
                <h2 data-i18n="mft.title">Xshipping 托管通道流水</h2>
                <span class="sub-hint" data-i18n="mft.subHint">实时追踪 Xshipping 物流商外发预报、主动拉回执、远端确认、入站归档与防自环拦截</span>
              </div>
              <div class="card-head-actions">
                <input id="mftSearch" type="search" class="search-input search-input-inline" placeholder="搜索承运商主机、文件名、绑定 ID 或错误码..." data-i18n-placeholder="mft.searchPh" data-i18n-aria="mft.searchAria" aria-label="搜索 Xshipping 通道流水" />
                ${renderRefreshBtn("transfers-mft")}
                <button type="button" class="btn btn-ghost btn-sm" data-action="open-mft-in-logs" data-i18n="mft.viewAllLogs">在完整日志中筛选</button>
              </div>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th data-i18n="logs.colTime">时间</th>
                    <th data-i18n="mft.colActor">环境 / 绑定</th>
                    <th data-i18n="logs.colAction">操作</th>
                    <th data-i18n="mft.colTarget">目标 / 文件路径</th>
                    <th data-i18n="logs.colSize">大小</th>
                    <th data-i18n="logs.colResult">结果</th>
                    <th data-i18n="logs.colActions">详情</th>
                  </tr>
                </thead>
                <tbody id="tb-mft"></tbody>
              </table>
            </div>
          </section>

          <section id="sec-transfers-targets" class="card hidden">
            <div class="card-head">
              <div class="card-head-left">
                <h2 data-i18n="targets.title">外部合作方服务器</h2>
                <span class="sub-hint" data-i18n="targets.subHint">用于我方主动推送文件或定时从对方服务器拉取文件</span>
              </div>
              <div class="card-head-actions">
                <input id="targetSearch" type="search" class="search-input search-input-inline" placeholder="搜索服务器名称、地址或账号..." data-i18n-placeholder="targets.searchPh" data-i18n-aria="targets.searchAria" aria-label="搜索外部服务器" />
                ${renderRefreshBtn("transfers-targets")}
                <button type="button" class="btn btn-primary btn-sm" data-action="open-new-target" data-i18n="cta.newTarget">+ 新增外部服务器</button>
              </div>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th data-i18n="targets.colName">服务器名称</th>
                    <th data-i18n="targets.colStatus">状态</th>
                    <th data-i18n="targets.colProto">协议</th>
                    <th data-i18n="targets.colAddr">地址与端口</th>
                    <th data-i18n="targets.colAccount">账号 / 远端目录</th>
                    <th data-i18n="targets.colActions">操作</th>
                  </tr>
                </thead>
                <tbody id="tb-targets"></tbody>
              </table>
            </div>
          </section>

          <section id="sec-transfers-routes" class="card hidden">
            <div class="card-head">
              <div class="card-head-left">
                <h2 data-i18n="routes.title">收到文件后自动转发</h2>
                <span class="sub-hint" data-i18n="routes.subHint">合作方上传文件后，自动转发到指定的外部服务器</span>
              </div>
              <div class="card-head-actions">
                <input id="routeSearch" type="search" class="search-input search-input-inline" placeholder="搜索规则名称、来源账号或文件名..." data-i18n-placeholder="routes.searchPh" data-i18n-aria="routes.searchAria" aria-label="搜索自动转发规则" />
                ${renderRefreshBtn("transfers-routes")}
                <button type="button" class="btn btn-primary btn-sm" data-action="open-new-route" data-i18n="cta.newRoute">+ 新增转发规则</button>
              </div>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th data-i18n="routes.colName">规则名称</th>
                    <th data-i18n="routes.colStatus">状态</th>
                    <th data-i18n="routes.colSource">来源账号</th>
                    <th data-i18n="routes.colMatch">监听目录 / 文件名</th>
                    <th data-i18n="routes.colTarget">转发目标</th>
                    <th data-i18n="routes.colActions">操作</th>
                  </tr>
                </thead>
                <tbody id="tb-routes"></tbody>
              </table>
            </div>
          </section>

          <section id="sec-transfers-pulls" class="card hidden">
            <div class="card-head">
              <div class="card-head-left">
                <h2 data-i18n="pulls.title">定时自动拉取</h2>
                <span class="sub-hint" data-i18n="pulls.subHint">按固定周期从外部服务器拉取新文件并归档到内部存储</span>
              </div>
              <div class="card-head-actions">
                <input id="pullSearch" type="search" class="search-input search-input-inline" placeholder="搜索任务名称、服务器或目录..." data-i18n-placeholder="pulls.searchPh" data-i18n-aria="pulls.searchAria" aria-label="搜索定时拉取任务" />
                ${renderRefreshBtn("transfers-pulls")}
                <button type="button" class="btn btn-primary btn-sm" data-action="open-new-pull" data-i18n="cta.newPull">+ 新增定时拉取</button>
              </div>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th data-i18n="pulls.colName">任务名称</th>
                    <th data-i18n="pulls.colStatus">状态</th>
                    <th data-i18n="pulls.colTarget">来源服务器</th>
                    <th data-i18n="pulls.colPaths">远端目录 → 内部目录</th>
                    <th data-i18n="pulls.colSchedule">拉取频率 / 最近执行</th>
                    <th data-i18n="pulls.colActions">操作</th>
                  </tr>
                </thead>
                <tbody id="tb-pulls"></tbody>
              </table>
            </div>
          </section>

          <section id="sec-transfers-jobs" class="card hidden">
            <div class="card-head">
              <div class="card-head-left">
                <h2 data-i18n="jobs.title">传输任务记录</h2>
                <span class="sub-hint" data-i18n="jobs.subHint">展示最近 100 条主动发送 / 自动转发任务的送达结果</span>
              </div>
              <div class="card-head-actions">
                ${renderRefreshBtn("transfers-jobs")}
                <button type="button" class="btn btn-primary btn-sm" data-action="open-new-job" data-i18n="cta.newJob">+ 手动发送文件</button>
              </div>
            </div>
            <div class="card-toolbar">
              <div class="chip-bar" data-filter-group="jobs">
                <button type="button" class="chip active" data-filter="all" data-i18n="jobs.chipAll">全部</button>
                <button type="button" class="chip" data-filter="failed" data-i18n="jobs.chipFailed">发送失败</button>
                <button type="button" class="chip" data-filter="pending" data-i18n="jobs.chipPending">排队 / 发送中</button>
                <button type="button" class="chip" data-filter="success" data-i18n="jobs.chipSuccess">已送达</button>
              </div>
              <div class="filter-bar">
                <input id="jobSearch" type="search" class="search-input" placeholder="搜索文件名、服务器或错误信息..." data-i18n-placeholder="jobs.searchPh" data-i18n-aria="jobs.searchAria" aria-label="搜索传输任务" />
              </div>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th data-i18n="jobs.colStatus">状态</th>
                    <th data-i18n="jobs.colFile">文件信息</th>
                    <th data-i18n="jobs.colTarget">目标服务器</th>
                    <th data-i18n="jobs.colRetry">重试 / 说明</th>
                    <th data-i18n="jobs.colTime">创建时间</th>
                    <th data-i18n="jobs.colActions">操作</th>
                  </tr>
                </thead>
                <tbody id="tb-jobs"></tbody>
              </table>
            </div>
          </section>
        </div>

        <!-- Workspace 3: Security & Logs -->
        <div id="ws-security" class="workspace hidden">
          <div class="subtabs" role="tablist">
            <button type="button" role="tab" aria-selected="true" class="subtab-btn active" data-subtab="security-logs">
              <span data-i18n="sub.security-logs">操作与传输记录</span>
              <span id="cnt-logs" class="subtab-badge">0</span>
            </button>
            <button type="button" role="tab" aria-selected="false" class="subtab-btn" data-subtab="security-bans">
              <span data-i18n="sub.security-bans">访问拦截 / IP 封禁</span>
              <span id="cnt-bans" class="subtab-badge">0</span>
            </button>
          </div>

          <section id="sec-security-logs" class="card">
            <div class="card-head">
              <div class="card-head-left">
                <h2 data-i18n="logs.title">操作与传输记录</h2>
                <span id="logsTotalHint" class="sub-hint num"></span>
              </div>
              <div class="card-head-actions">
                <button id="exportLogsBtn" type="button" class="btn btn-ghost btn-sm" data-action="export-logs-csv" data-i18n="logs.exportBtn">导出 CSV</button>
                ${renderRefreshBtn("security-logs")}
              </div>
            </div>
            <div id="logsSummaryStrip" class="logs-summary-strip hidden" role="status"></div>
            <div class="card-toolbar">
              <div class="chip-bar" data-filter-group="logs">
                <button type="button" class="chip active" data-filter="clean" data-i18n="logs.chipClean">全部（已去扫库噪音）</button>
                <button type="button" class="chip" data-filter="transfers" data-i18n="logs.chipTransfers">仅文件传输</button>
                <button type="button" class="chip" data-filter="xshipping" data-i18n="logs.chipXshipping">Xshipping MFT</button>
                <button type="button" class="chip" data-filter="fail" data-i18n="logs.chipFail">仅看失败</button>
                <button type="button" class="chip" data-filter="auth" data-i18n="logs.chipAuth">登录与扫库</button>
                <button type="button" class="chip" data-filter="admin" data-i18n="logs.chipAdmin">后台管理</button>
                <button type="button" class="chip" data-filter="all" data-i18n="logs.chipAllRaw">全部原始</button>
              </div>
              <div class="filter-bar">
                <select id="logProtoFilter" class="filter-select" data-i18n-aria="logs.protoAria" aria-label="按协议筛选">
                  <option value="" data-i18n="logs.protoAll">全部协议</option>
                  <option value="sftp">SFTP</option>
                  <option value="ftps">FTPS</option>
                  <option value="ftp">FTP</option>
                  <option value="xshipping">XSHIPPING</option>
                  <option value="delivery">DELIVERY</option>
                  <option value="pull">PULL</option>
                  <option value="admin">ADMIN</option>
                </select>
                <select id="logRangeFilter" class="filter-select" data-i18n-aria="logs.rangeAria" aria-label="按时间范围筛选">
                  <option value="" data-i18n="logs.rangeAll">全部时间</option>
                  <option value="1h" data-i18n="logs.range1h">近 1 小时</option>
                  <option value="24h" data-i18n="logs.range24h">近 24 小时</option>
                  <option value="7d" data-i18n="logs.range7d">近 7 天</option>
                  <option value="30d" data-i18n="logs.range30d">近 30 天</option>
                </select>
                <input id="logFilter" type="search" class="search-input" placeholder="搜索账号、来源 IP、路径或关键词..." data-i18n-placeholder="logs.searchPh" data-i18n-aria="logs.searchAria" aria-label="搜索操作与传输记录" />
              </div>
            </div>
            <div id="logActiveFilters" class="exact-filter-bar hidden" role="region" data-i18n-aria="logs.exactFilterAria" aria-label="当前精确筛选条件"></div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th data-i18n="logs.colTime">时间</th>
                    <th data-i18n="logs.colActor">账号 / 方式</th>
                    <th data-i18n="logs.colAction">操作</th>
                    <th data-i18n="logs.colPath">路径 / 摘要</th>
                    <th data-i18n="logs.colSize">大小</th>
                    <th data-i18n="logs.colResult">结果</th>
                    <th data-i18n="logs.colActions">详情</th>
                  </tr>
                </thead>
                <tbody id="tb-logs"></tbody>
              </table>
            </div>
            <div class="pager">
              <div class="pager-controls">
                <label for="logPageSize" data-i18n="pager.perPage">每页</label>
                <select id="logPageSize">
                  <option value="20">20</option>
                  <option value="50" selected>50</option>
                  <option value="100">100</option>
                </select>
                <span id="logPageInfo" class="num">1 / 1</span>
              </div>
              <div class="pager-controls">
                <button id="logFirstBtn" type="button" class="btn btn-ghost btn-sm" data-action="log-page" data-page="first" data-i18n="pager.first">首页</button>
                <button id="logPrevBtn" type="button" class="btn btn-ghost btn-sm" data-action="log-page" data-page="prev" data-i18n="pager.prev">上一页</button>
                <button id="logNextBtn" type="button" class="btn btn-ghost btn-sm" data-action="log-page" data-page="next" data-i18n="pager.next">下一页</button>
                <button id="logLastBtn" type="button" class="btn btn-ghost btn-sm" data-action="log-page" data-page="last" data-i18n="pager.last">末页</button>
              </div>
            </div>
          </section>

          <section id="sec-security-bans" class="card hidden">
            <div class="card-head">
              <div class="card-head-left">
                <h2 data-i18n="bans.title">访问拦截 / IP 封禁</h2>
                <span class="sub-hint" data-i18n="bans.subHint">连续 5 次密码错误自动临时拦截，手动拦截或解封会立即生效</span>
              </div>
              <div class="card-head-actions">
                <input id="banSearch" type="search" class="search-input search-input-inline" placeholder="搜索被拦截的 IP 或原因..." data-i18n-placeholder="bans.searchPh" data-i18n-aria="bans.searchAria" aria-label="搜索拦截 IP" />
                ${renderRefreshBtn("security-bans")}
                <button type="button" class="btn btn-primary btn-sm" data-action="open-new-ban" data-i18n="cta.newBan">+ 手动拦截 IP</button>
              </div>
            </div>
            <div id="bansTruncBanner" class="status-banner banner-warn hidden" role="status"></div>
            <div id="viewerIpHint" class="status-banner banner-info hidden" role="status"></div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th data-i18n="bans.colIp">IP 地址</th>
                    <th data-i18n="bans.colType">拦截类型 / 失败次数</th>
                    <th data-i18n="bans.colExpire">解封时间</th>
                    <th data-i18n="bans.colReason">拦截原因</th>
                    <th data-i18n="bans.colActions">操作</th>
                  </tr>
                </thead>
                <tbody id="tb-bans"></tbody>
              </table>
            </div>
          </section>
        </div>

        <!-- Workspace 4: System Settings -->
        <div id="ws-settings" class="workspace hidden">
          <div class="subtabs" role="tablist">
            <button type="button" role="tab" aria-selected="true" class="subtab-btn active" data-subtab="settings-admin">
              <span data-i18n="sub.settings-admin">管理员与免密登录</span>
            </button>
            <button type="button" role="tab" aria-selected="false" class="subtab-btn" data-subtab="settings-ports">
              <span data-i18n="sub.settings-ports">网关端口与网络</span>
              <span id="cnt-ports" class="subtab-badge">0</span>
            </button>
          </div>

          <div id="sec-settings-admin">
            <section class="card">
              <div class="card-head">
                <div class="card-head-left">
                  <h2 data-i18n="admin.title">管理员登录凭据</h2>
                  <span id="adminAuthBadge" class="badge badge-gray" data-i18n="admin.badgeChecking">检测中</span>
                </div>
                <div class="card-head-actions">
                  <button id="saveAdminAuthBtn" type="button" class="btn btn-primary btn-sm" data-action="save-admin-auth" data-i18n="admin.saveBtn">保存管理员凭据</button>
                </div>
              </div>
              <div class="card-body settings-narrow">
                <p id="adminUpdatedAt" class="field-hint"></p>
                <div class="field">
                  <label for="a_user" data-i18n="admin.userLabel">当前管理员账号</label>
                  <div class="pass-row">
                    <input id="a_user" type="text" readonly placeholder="尚未生成，请先点击右侧「重新生成」" data-i18n-placeholder="admin.userUnconfiguredPh" />
                    <button id="copyAdminUserBtn" type="button" class="btn btn-ghost btn-sm" data-action="copy-admin-user" data-i18n="btn.copy">复制</button>
                    <button id="genAdminUserBtn" type="button" class="btn btn-ghost btn-sm" data-action="gen-admin-user" data-i18n="btn.generate">重新生成</button>
                  </div>
                </div>
                <div class="field">
                  <label for="a_pass" data-i18n="admin.passLabel">设置新登录密码（至少 10 位，留空保持不变）</label>
                  <div class="pass-row">
                    <input id="a_pass" type="password" placeholder="留空则不修改当前密码" data-i18n-placeholder="admin.passPh" autocomplete="new-password" />
                    <button id="toggleAdminPassBtn" type="button" class="btn btn-ghost btn-sm" data-action="toggle-pass" data-target="a_pass" data-i18n="btn.show">显示</button>
                    <button id="genAdminPassBtn" type="button" class="btn btn-ghost btn-sm" data-action="gen-pass" data-target="a_pass" data-i18n="btn.genPass">随机强密码</button>
                  </div>
                </div>
                <details class="advanced-box">
                  <summary data-i18n="admin.securitySummary">安全原理说明（可选查看）</summary>
                  <div class="advanced-content">
                    <p data-i18n="admin.securityDetail">管理员账号带有防撞库校验位，登录密码在服务端经加盐哈希与加密保存，退出或切换页面时浏览器会主动清除输入缓存。</p>
                    <div>
                      <span data-i18n="conn.storagePrefix">内部存储根路径</span>：
                      <code class="mono">${safeBucket}</code>
                    </div>
                  </div>
                </details>
              </div>
            </section>

            <section class="card">
              <div class="card-head">
                <div class="card-head-left">
                  <h2 data-i18n="passkey.title">免密生物识别设备（指纹 / 面容）</h2>
                  <span id="cnt-passkeys" class="subtab-badge">0</span>
                  <span class="sub-hint" data-i18n="passkey.subHint">绑定本机 Touch ID、Face ID、Windows Hello 或安全密钥，免输密码快速登录</span>
                </div>
                <div class="card-head-actions">
                  <button id="addPasskeyBtn" type="button" class="btn btn-primary btn-sm" data-action="add-passkey" data-i18n="cta.addPasskey">+ 绑定免密设备</button>
                </div>
              </div>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th data-i18n="passkey.colName">设备名称</th>
                      <th data-i18n="passkey.colCreated">绑定时间</th>
                      <th data-i18n="passkey.colLastUsed">最近登录</th>
                      <th data-i18n="passkey.colTech">设备标识</th>
                      <th data-i18n="passkey.colActions">操作</th>
                    </tr>
                  </thead>
                  <tbody id="tb-passkeys"></tbody>
                </table>
              </div>
            </section>
          </div>

          <section id="sec-settings-ports" class="card hidden">
            <div class="card-head">
              <div class="card-head-left">
                <h2 data-i18n="ports.title">网关端口与网络配置</h2>
                <span class="badge badge-warn" data-i18n="ports.opsBadge">运维高级</span>
                <span id="fwLinkBadge" class="badge badge-gray" data-i18n="ports.fwChecking">检测中</span>
              </div>
              <div class="card-head-actions">
                <button id="reloadGatewayBtn" type="button" class="btn btn-ghost btn-sm" data-action="reload-gateway" data-i18n="ports.reloadBtn">探活并重载网关</button>
                <button id="refreshFwBtn" type="button" class="btn btn-ghost btn-sm" data-action="refresh-firewall" data-i18n="ports.refreshFwBtn">核验防火墙</button>
                <button id="unlockPortsBtn" type="button" class="btn btn-ghost btn-sm" data-action="unlock-ports" data-i18n="ports.unlockBtn">修改端口</button>
              </div>
            </div>

            <div id="portsStatusBanner" class="status-banner hidden" role="status" aria-live="polite"></div>

            <div class="card-body">
              <div id="portsSummaryCard">
                <p class="field-hint" data-i18n="ports.summaryDesc">当前端口处于只读保护状态，防止误操作中断生产传输。仅在确认无大文件传输时点击右侧「修改端口」。</p>
                <div class="readonly-grid">
                  <div class="readonly-item">
                    <div class="readonly-label" data-i18n="ports.sftpService">SFTP 加密服务</div>
                    <div id="sumSftp" class="readonly-val">${normalizedPorts.sftp_enabled ? `${normalizedPorts.sftp_port}` : "-"}</div>
                  </div>
                  <div class="readonly-item">
                    <div class="readonly-label" data-i18n="ports.ftpService">FTP / FTPS 服务</div>
                    <div id="sumFtp" class="readonly-val">${normalizedPorts.ftp_enabled ? `${normalizedPorts.ftp_port}` : "-"}</div>
                  </div>
                  <div class="readonly-item">
                    <div class="readonly-label" data-i18n="ports.pasvRange">FTP 被动数据端口段</div>
                    <div id="sumPasv" class="readonly-val">${normalizedPorts.pasv_start} - ${normalizedPorts.pasv_end}</div>
                  </div>
                  <div class="readonly-item">
                    <div class="readonly-label" data-i18n="ports.reloadPort">内部同步端口（已锁定）</div>
                    <div id="sumReload" class="readonly-val">8443</div>
                  </div>
                </div>
                <div id="gatewayLiveStrip" class="live-strip" role="status" aria-live="polite"></div>
                <div id="gatewayOpsDetailPanel"></div>
              </div>

              <div id="portsEditPanel" class="hidden">
                <div class="callout callout-warn">
                  <strong data-i18n="ports.confirmTitle">确认修改生产网关端口？</strong>
                  <span data-i18n="ports.confirmDesc">此操作会更新云防火墙规则并平滑重启生产网关，当前正在进行的文件传输可能会被中断。请仔细核对变更前后对比：</span>
                </div>
                <div class="form-row">
                  <div class="field">
                    <label for="p_sftp_en" class="check-item">
                      <input id="p_sftp_en" type="checkbox" disabled />
                      <span data-i18n="ports.enableSftp">启用 SFTP 加密服务</span>
                    </label>
                    <label for="p_sftp" class="sr-only" data-i18n="ports.sftpPortLabel">SFTP 端口</label>
                    <input id="p_sftp" type="number" min="1" max="65535" placeholder="2222" disabled />
                  </div>
                  <div class="field">
                    <label for="p_ftp_en" class="check-item">
                      <input id="p_ftp_en" type="checkbox" disabled />
                      <span data-i18n="ports.enableFtp">启用 FTP / FTPS 服务</span>
                    </label>
                    <label for="p_ftp" class="sr-only" data-i18n="ports.ftpPortLabel">FTP / FTPS 端口</label>
                    <input id="p_ftp" type="number" min="1" max="65535" placeholder="21" disabled />
                  </div>
                  <div class="field">
                    <label for="p_reload" data-i18n="ports.reloadLockedLabel">内部管理与同步端口（已锁定 8443）</label>
                    <input id="p_reload" type="number" value="8443" readonly disabled />
                  </div>
                </div>
                <div class="form-row">
                  <div class="field">
                    <label for="p_pasv_s" data-i18n="ports.pasvStart">被动数据起始端口</label>
                    <input id="p_pasv_s" type="number" min="1024" max="65535" placeholder="50000" disabled />
                  </div>
                  <div class="field">
                    <label for="p_pasv_e"><span data-i18n="ports.pasvEnd">被动数据结束端口</span> <span id="pasvCountHint" class="sub-hint num"></span></label>
                    <input id="p_pasv_e" type="number" min="1024" max="65535" placeholder="50009" data-i18n-aria="ports.pasvEnd" aria-label="被动数据结束端口" disabled />
                  </div>
                </div>
                <div class="card-head-actions">
                  <button id="cancelPortsBtn" type="button" class="btn btn-ghost btn-sm" data-action="cancel-ports" data-i18n="ports.cancelEditBtn">退出修改</button>
                  <button id="savePortsBtn" type="button" class="btn btn-danger-solid btn-sm" data-action="save-ports" data-i18n="ports.saveBtn">保存并生效</button>
                </div>
              </div>

              <details id="fwRulesDetails" class="advanced-box">
                <summary data-i18n="ports.fwRulesSummary">查看云防火墙受管放行规则（运维参考）</summary>
                <div class="advanced-content">
                  <div class="table-wrap">
                    <table class="table-narrow">
                      <thead>
                        <tr>
                          <th data-i18n="ports.fwColPos">序号</th>
                          <th data-i18n="ports.fwColProto">协议</th>
                          <th data-i18n="ports.fwColPort">放行端口</th>
                          <th data-i18n="ports.fwColComment">规则标记</th>
                        </tr>
                      </thead>
                      <tbody id="tb-ports"></tbody>
                    </table>
                  </div>
                </div>
              </details>
            </div>
          </section>
        </div>
      </main>
    </div>
  </div>

  <!-- Primary Modal Dialog -->
  <dialog id="appDialog" class="app-dialog" aria-labelledby="modalTitle">
    <form id="modalForm" method="dialog" class="dialog-form">
      <div class="dialog-head">
        <h2 id="modalTitle" data-i18n="btn.save">保存</h2>
        <button id="modalCloseBtn" type="button" class="btn btn-ghost btn-sm btn-icon" data-action="close-dialog" data-i18n-aria="btn.close" aria-label="关闭">×</button>
      </div>
      <div id="modalError" class="modal-error hidden" role="alert" aria-live="assertive"></div>
      <div id="modalBody" class="dialog-body"></div>
      <div id="modalFoot" class="dialog-foot">
        <button id="modalCancelBtn" type="button" class="btn btn-ghost" data-action="close-dialog" data-i18n="btn.cancel">取消</button>
        <button id="modalSubmitBtn" type="submit" class="btn btn-primary" data-i18n="btn.save">保存</button>
      </div>
    </form>
  </dialog>

  <!-- High-Risk Confirmation Dialog -->
  <dialog id="confirmDialog" class="app-dialog confirm-dialog" aria-labelledby="confirmTitle" aria-describedby="confirmDesc">
    <form id="confirmForm" method="dialog" class="dialog-form">
      <div class="dialog-head">
        <h2 id="confirmTitle" data-i18n="btn.confirm">确认</h2>
        <button id="confirmCloseBtn" type="button" class="btn btn-ghost btn-sm btn-icon" data-action="close-confirm" data-i18n-aria="btn.close" aria-label="关闭">×</button>
      </div>
      <div class="dialog-body">
        <p id="confirmDesc"></p>
        <div id="confirmExtra" class="hidden"></div>
      </div>
      <div class="dialog-foot">
        <button id="confirmCancelBtn" type="button" class="btn btn-ghost" data-action="close-confirm" data-i18n="btn.cancel">取消</button>
        <button id="confirmOkBtn" type="submit" class="btn btn-danger-solid" data-i18n="btn.confirm">确认</button>
      </div>
    </form>
  </dialog>

  <!-- Slide-over Detail Drawer -->
  <div id="drawerBackdrop" class="drawer-backdrop hidden" data-action="close-drawer"></div>
  <aside id="detailDrawer" class="drawer hidden" role="dialog" aria-modal="true" aria-labelledby="drawerTitle">
    <div class="drawer-head">
      <div>
        <h2 id="drawerTitle" data-i18n="drawer.partnerTitle">合作方账号管理</h2>
        <div id="drawerSub" class="drawer-sub hidden"></div>
      </div>
      <button id="drawerCloseBtn" type="button" class="btn btn-ghost btn-sm btn-icon" data-action="close-drawer" data-i18n-aria="btn.close" aria-label="关闭">×</button>
    </div>
    <div id="drawerBody" class="drawer-body"></div>
    <div id="drawerFoot" class="drawer-foot hidden"></div>
  </aside>

  <!-- Accessible Multi-line Toast -->
  <div id="toast" popover="manual" class="toast" role="status" aria-live="polite" aria-hidden="true">
    <span class="toast-dot" aria-hidden="true"></span>
    <span id="toastText" class="toast-text"></span>
    <button type="button" id="toastCloseBtn" class="toast-close" tabindex="-1" data-action="close-toast" data-i18n-aria="btn.dismiss" aria-label="关闭提示">×</button>
  </div>

  <script${nonceAttr}>
${getI18nClientSource()}
${getAppClientScript({ gatewayHost: hostRaw, ports: normalizedPorts })}
  </script>
</body>
</html>`;
}
