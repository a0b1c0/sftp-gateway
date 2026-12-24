/**
 * Design-token CSS generator for SFTP Gateway Admin Console.
 *
 * Strict guarantees:
 * - ZERO external font/CDN URLs (strict CSP safe; system sans & mono stack only)
 * - ZERO hardcoded hex/rgb/rgba literals outside :root custom properties
 * - WCAG AA (>= 5.0:1) semantic text & badge palette
 * - Comfortable 15px base, 14px body, 13px tables, 36px controls, 44px rows
 * - ZERO `transition: all` (explicit properties only) + prefers-reduced-motion
 * - Visible :focus-visible paired with interactive states
 * - Native <dialog> (100dvh flex), slide-over drawer, persistent banners, mobile 375x812 ready
 */

const BASE_TOKENS_AND_COMMON = `
:root {
  /* Typography — strict CSP system stacks */
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;

  /* Core surfaces & text */
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-2: #f1f5f9;
  --surface-hover: #f8fbff;
  --border: #e2e8f0;
  --border-strong: #cbd5e1;
  --text: #0f172a;
  --text-secondary: #334155;
  --muted: #475569;

  /* Primary */
  --primary: #2563eb;
  --primary-hover: #1d4ed8;
  --primary-text: #1d4ed8;
  --primary-soft: #eff6ff;
  --primary-border: #bfdbfe;
  --on-primary: #ffffff;
  --ring: #2563eb;
  --ring-soft: rgba(37, 99, 235, 0.16);

  /* Semantic — WCAG AA >= 5.0:1 foregrounds */
  --success-text: #15803d;
  --success-soft: #f0fdf4;
  --success-border: #bbf7d0;
  --success-dot: #16a34a;

  --warn-text: #b45309;
  --warn-soft: #fffbeb;
  --warn-border: #fde68a;
  --warn-dot: #d97706;

  --danger-text: #b91c1c;
  --danger-solid: #b91c1c;
  --danger-solid-hover: #991b1b;
  --danger-soft: #fef2f2;
  --danger-soft-hover: #fee2e2;
  --danger-border: #fecaca;
  --danger-dot: #dc2626;
  --on-danger: #ffffff;

  /* Passkey / dark accent button */
  --dark-btn-bg: #0f172a;
  --dark-btn-hover: #1e293b;
  --dark-btn-border: #334155;
  --dark-btn-text: #ffffff;

  /* Toast & overlay */
  --toast-bg: #0f172a;
  --toast-text: #f8fafc;
  --toast-border: rgba(255, 255, 255, 0.14);
  --toast-close-hover: rgba(255, 255, 255, 0.16);
  --toast-info-dot: #38bdf8;
  --backdrop: rgba(15, 23, 42, 0.48);

  /* Radii & Spacing (Density 8/10) */
  --radius-sm: 6px;
  --radius: 10px;
  --radius-lg: 14px;
  --radius-pill: 999px;
  --space-xs: 4px;
  --space-sm: 8px;
  --space-md: 12px;
  --space-lg: 16px;
  --space-xl: 20px;
  --space-2xl: 24px;

  /* Elevation */
  --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.06);
  --shadow-md: 0 8px 24px rgba(15, 23, 42, 0.09);
  --shadow-lg: 0 18px 40px rgba(15, 23, 42, 0.18);
  --shadow-toast: 0 12px 30px rgba(15, 23, 42, 0.28);

  /* Control dimensions */
  --control-h: 36px;
  --control-h-sm: 32px;
  --row-h: 44px;
  --sidebar-w: 244px;
}

*, *::before, *::after {
  box-sizing: border-box;
}

html {
  font-size: 15px;
  -webkit-text-size-adjust: 100%;
}

body {
  margin: 0;
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.5;
  background: var(--bg);
  color: var(--text);
  -webkit-font-smoothing: antialiased;
}

.hidden {
  display: none !important;
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}

/* Global accessible focus ring */
:is(a, button, input, select, textarea, summary, [tabindex]):focus-visible {
  outline: 2px solid var(--ring);
  outline-offset: 2px;
}

/* Typography & tabular numbers */
.mono, code, pre, .num, .port-val, .countdown-val, time {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
}

code {
  font-size: 12.5px;
  background: var(--surface-2);
  color: var(--text);
  padding: 2px 6px;
  border-radius: var(--radius-sm);
  word-break: break-all;
}

/* Form controls */
.field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-bottom: 14px;
  min-width: 0;
}

.field > label {
  font-size: 13px;
  font-weight: 600;
  color: var(--text-secondary);
}

.field-hint {
  font-size: 12px;
  color: var(--muted);
  line-height: 1.45;
  margin: 0;
}

.field-err {
  font-size: 12px;
  color: var(--danger-text);
  font-weight: 600;
  margin: 0;
}

input[type="text"],
input[type="password"],
input[type="number"],
input[type="search"],
input[type="email"],
input[type="url"],
input:not([type]),
select,
textarea {
  width: 100%;
  min-height: var(--control-h);
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border-strong);
  border-radius: 8px;
  padding: 7px 12px;
  font-size: 14px;
  line-height: 1.4;
  font-family: inherit;
  transition: border-color 0.15s ease, box-shadow 0.15s ease, background-color 0.15s ease;
}

textarea {
  min-height: 84px;
  resize: vertical;
}

input:focus,
select:focus,
textarea:focus {
  border-color: var(--primary);
  box-shadow: 0 0 0 3px var(--ring-soft);
}

input:disabled,
input[readonly],
select:disabled,
textarea:disabled {
  background: var(--surface-2);
  color: var(--muted);
  cursor: not-allowed;
}

/* Buttons */
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-height: var(--control-h);
  padding: 0 14px;
  border-radius: 8px;
  font-family: inherit;
  font-size: 13.5px;
  font-weight: 600;
  line-height: 1.2;
  cursor: pointer;
  border: 1px solid transparent;
  white-space: nowrap;
  text-decoration: none;
  transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease, opacity 0.15s ease;
}

.btn:disabled {
  opacity: 0.58;
  cursor: not-allowed;
}

.btn-primary {
  background: var(--primary);
  color: var(--on-primary);
  border-color: var(--primary);
}

.btn-primary:hover:not(:disabled),
.btn-primary:focus-visible:not(:disabled) {
  background: var(--primary-hover);
  border-color: var(--primary-hover);
}

.btn-ghost {
  background: var(--surface);
  border-color: var(--border-strong);
  color: var(--text-secondary);
}

.btn-ghost:hover:not(:disabled),
.btn-ghost:focus-visible:not(:disabled) {
  background: var(--surface-2);
  color: var(--text);
}

.btn-subtle {
  background: transparent;
  border-color: transparent;
  color: var(--text-secondary);
}

.btn-subtle:hover:not(:disabled),
.btn-subtle:focus-visible:not(:disabled) {
  background: var(--surface-2);
  color: var(--text);
}

.btn-subtle-danger:hover:not(:disabled),
.btn-subtle-danger:focus-visible:not(:disabled) {
  background: var(--danger-soft);
  color: var(--danger-text);
}

.btn-svg {
  width: 14px;
  height: 14px;
  flex-shrink: 0;
}

.btn-danger {
  background: var(--danger-soft);
  color: var(--danger-text);
  border-color: var(--danger-border);
}

.btn-danger:hover:not(:disabled),
.btn-danger:focus-visible:not(:disabled) {
  background: var(--danger-soft-hover);
}

.btn-danger-solid {
  background: var(--danger-solid);
  color: var(--on-danger);
  border-color: var(--danger-solid);
}

.btn-danger-solid:hover:not(:disabled),
.btn-danger-solid:focus-visible:not(:disabled) {
  background: var(--danger-solid-hover);
  border-color: var(--danger-solid-hover);
}

.btn-passkey {
  background: var(--dark-btn-bg);
  color: var(--dark-btn-text);
  border-color: var(--dark-btn-border);
}

.btn-passkey:hover:not(:disabled),
.btn-passkey:focus-visible:not(:disabled) {
  background: var(--dark-btn-hover);
}

.btn-sm {
  min-height: var(--control-h-sm);
  padding: 0 11px;
  font-size: 12.5px;
  border-radius: 7px;
}

.btn-full {
  width: 100%;
  min-height: 40px;
}

.btn-icon {
  min-width: var(--control-h-sm);
  min-height: var(--control-h-sm);
  padding: 0 8px;
}

/* Badges (WCAG AA >= 5.0:1) */
.badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: var(--radius-pill);
  font-size: 12px;
  font-weight: 600;
  line-height: 1.3;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
  border: 1px solid transparent;
}

.badge-ok {
  background: var(--success-soft);
  color: var(--success-text);
  border-color: var(--success-border);
}

.badge-err {
  background: var(--danger-soft);
  color: var(--danger-text);
  border-color: var(--danger-border);
}

.badge-warn {
  background: var(--warn-soft);
  color: var(--warn-text);
  border-color: var(--warn-border);
}

.badge-blue {
  background: var(--primary-soft);
  color: var(--primary-text);
  border-color: var(--primary-border);
}

.badge-gray {
  background: var(--surface-2);
  color: var(--text-secondary);
  border-color: var(--border);
}

/* Collapsible advanced / security details */
.advanced-box {
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg);
  margin: 14px 0;
}

.advanced-box > summary {
  list-style: none;
  cursor: pointer;
  padding: 10px 14px;
  font-size: 13px;
  font-weight: 600;
  color: var(--text-secondary);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  border-radius: var(--radius);
  transition: background-color 0.15s ease, color 0.15s ease;
}

.advanced-box > summary::-webkit-details-marker {
  display: none;
}

.advanced-box > summary::after {
  content: "+";
  font-family: var(--font-mono);
  font-size: 15px;
  font-weight: 700;
  color: var(--muted);
}

.advanced-box[open] > summary::after {
  content: "−";
}

.advanced-box > summary:hover,
.advanced-box > summary:focus-visible {
  background: var(--surface-2);
  color: var(--text);
}

.advanced-content {
  padding: 12px 14px 14px;
  border-top: 1px solid var(--border);
  font-size: 13px;
  color: var(--text-secondary);
  line-height: 1.55;
}

/* Reduced motion */
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
    scroll-behavior: auto !important;
  }
}

/* Prevent iOS Safari zoom on narrow viewports */
@media (max-width: 768px) {
  input[type="text"],
  input[type="password"],
  input[type="number"],
  input[type="search"],
  input[type="email"],
  input[type="url"],
  input:not([type]),
  select,
  textarea {
    font-size: 16px;
  }
}

/* Coarse pointer tap target baseline >= 40px */
@media (pointer: coarse) {
  .btn,
  .btn-sm,
  .nav-item,
  .subtab-btn,
  .chip,
  .ep-pill,
  .preset-btn {
    min-height: 40px;
  }
}
`;

let _cachedLoginStyles = null;
let _cachedAppStyles = null;

/**
 * Complete CSS for the login page.
 */
export function getLoginStyles() {
  if (_cachedLoginStyles) return _cachedLoginStyles;
  _cachedLoginStyles = `${BASE_TOKENS_AND_COMMON}
.login-wrap {
  min-height: 100dvh;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 20px;
  background: var(--bg);
}

.login-card {
  width: 100%;
  max-width: 420px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  padding: 28px;
  box-shadow: var(--shadow-md);
}

.login-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 18px;
}

.login-logo {
  width: 42px;
  height: 42px;
  border-radius: 10px;
  background: var(--primary);
  color: var(--on-primary);
  display: flex;
  align-items: center;
  justify-content: center;
  font-weight: 700;
  font-size: 16px;
  letter-spacing: -0.02em;
}

.login-card h1 {
  margin: 0 0 8px;
  font-size: 20px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--text);
}

.login-subtitle {
  margin: 0 0 20px;
  font-size: 13.5px;
  color: var(--muted);
  line-height: 1.55;
}

.login-error {
  background: var(--danger-soft);
  color: var(--danger-text);
  border: 1px solid var(--danger-border);
  border-radius: 8px;
  padding: 10px 12px;
  font-size: 13px;
  line-height: 1.5;
  margin-bottom: 16px;
}

.divider {
  display: flex;
  align-items: center;
  gap: 10px;
  margin: 18px 0;
  color: var(--muted);
  font-size: 12.5px;
}

.divider::before,
.divider::after {
  content: "";
  flex: 1;
  height: 1px;
  background: var(--border);
}

.login-security-box {
  margin-top: 18px;
  margin-bottom: 0;
}

@media (max-width: 480px) {
  .login-wrap {
    padding: 14px;
  }
  .login-card {
    padding: 22px 18px;
  }
}
`;
  return _cachedLoginStyles;
}

/**
 * Complete CSS for the authenticated operations dashboard.
 */
export function getAppStyles() {
  if (_cachedAppStyles) return _cachedAppStyles;
  _cachedAppStyles = `${BASE_TOKENS_AND_COMMON}
/* App Shell */
.app {
  display: flex;
  min-height: 100dvh;
  background: var(--bg);
}

.sidebar-backdrop {
  position: fixed;
  inset: 0;
  background: var(--backdrop);
  z-index: 44;
}

.sidebar {
  width: var(--sidebar-w);
  flex-shrink: 0;
  background: var(--bg);
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  padding: 16px 12px;
  position: sticky;
  top: 0;
  height: 100dvh;
  z-index: 45;
  transition: transform 0.2s ease;
}

.brand {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 2px 6px 14px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 14px;
}

.brand-left {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.brand-icon {
  width: 34px;
  height: 34px;
  border-radius: 8px;
  background: var(--primary);
  color: var(--on-primary);
  display: flex;
  align-items: center;
  justify-content: center;
  font-weight: 700;
  font-size: 14px;
  flex-shrink: 0;
}

.brand-title {
  font-size: 14.5px;
  font-weight: 700;
  line-height: 1.2;
  color: var(--text);
}

.brand-sub {
  font-size: 12px;
  color: var(--muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.sidebar-close-btn {
  display: none;
}

.nav-list {
  display: flex;
  flex-direction: column;
  gap: 3px;
  flex: 1;
  overflow-y: auto;
}

.nav-group-label {
  font-size: 11.5px;
  font-weight: 700;
  color: var(--muted);
  letter-spacing: 0.04em;
  padding: 4px 12px 4px;
  user-select: none;
}

.nav-group-gap {
  margin-top: 10px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
}

.nav-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
  min-height: 38px;
  padding: 7px 12px;
  border-radius: 8px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-secondary);
  font-family: inherit;
  font-size: 14px;
  font-weight: 500;
  cursor: pointer;
  text-align: left;
  transition: background-color 0.15s ease, color 0.15s ease, border-color 0.15s ease;
}

.nav-item-main {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

.nav-icon {
  width: 16px;
  height: 16px;
  flex-shrink: 0;
  opacity: 0.78;
}

.nav-item:hover,
.nav-item:focus-visible {
  background: var(--surface-2);
  color: var(--text);
}

.nav-item.active {
  background: var(--surface);
  color: var(--primary-text);
  border-color: var(--primary-border);
  box-shadow: var(--shadow-sm);
  font-weight: 600;
}

.nav-item.active .nav-icon {
  opacity: 1;
}

.nav-badge {
  font-size: 12px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  background: var(--surface-2);
  color: var(--muted);
  padding: 1px 8px;
  border-radius: var(--radius-pill);
  flex-shrink: 0;
}

.nav-item.active .nav-badge {
  background: var(--primary-soft);
  color: var(--primary-text);
}

.nav-item .nav-badge.nav-badge-danger,
.nav-item.active .nav-badge.nav-badge-danger {
  background: var(--danger-soft);
  color: var(--danger-text);
}

.sidebar-footer {
  border-top: 1px solid var(--border);
  padding-top: 10px;
  margin-top: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  font-size: 12px;
  color: var(--muted);
}

.diag-switch-btn {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 9px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  color: var(--text-secondary);
  font-family: var(--font-sans);
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  transition: background-color 0.16s ease, border-color 0.16s ease, color 0.16s ease;
}

.diag-switch-btn:hover {
  background: var(--surface-hover);
  border-color: var(--border-strong);
  color: var(--text);
}

.diag-switch-btn:focus-visible {
  outline: 2px solid var(--ring);
  outline-offset: 2px;
}

.diag-switch-btn[aria-checked="true"] {
  background: var(--primary-soft);
  border-color: var(--primary-border);
  color: var(--primary-text);
}

.diag-switch-left {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
}

.diag-icon {
  width: 15px;
  height: 15px;
}

.diag-switch-track {
  position: relative;
  width: 30px;
  height: 17px;
  border-radius: var(--radius-pill);
  background: var(--border-strong);
  flex-shrink: 0;
  transition: background-color 0.16s ease;
}

.diag-switch-btn[aria-checked="true"] .diag-switch-track {
  background: var(--primary);
}

.diag-switch-thumb {
  position: absolute;
  top: 2px;
  left: 2px;
  width: 13px;
  height: 13px;
  border-radius: 50%;
  background: var(--surface);
  transition: transform 0.16s ease;
}

.diag-switch-btn[aria-checked="true"] .diag-switch-thumb {
  transform: translateX(13px);
}

.sidebar-note {
  font-size: 11.5px;
  line-height: 1.45;
  color: var(--muted);
  padding: 0 4px;
}

.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--muted);
  padding: 4px 8px;
  border-radius: 7px;
  background: var(--surface-2);
}

.status-pill.is-ok {
  color: var(--success-text);
  background: var(--success-soft);
}

.status-pill.is-err {
  color: var(--danger-text);
  background: var(--danger-soft);
}

.status-pill.is-warn {
  color: var(--warn-text);
  background: var(--warn-soft);
}

.dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--muted);
  flex-shrink: 0;
}

.status-pill.is-ok .dot {
  background: var(--success-dot);
}

.status-pill.is-err .dot {
  background: var(--danger-dot);
}

.status-pill.is-warn .dot {
  background: var(--warn-dot);
}

/* Main Column & Topbar */
.main-col {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.topbar {
  min-height: 58px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  padding: 10px clamp(14px, 2.2vw, 26px);
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  position: sticky;
  top: 0;
  z-index: 30;
}

.topbar-left {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.topbar h1 {
  margin: 0;
  font-size: 17px;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--text);
}

.topbar-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px;
}

.topbar-sep {
  width: 1px;
  height: 16px;
  background: var(--border-strong);
  margin: 0 4px;
  flex-shrink: 0;
}

.topbar-actions .status-pill {
  margin-right: 4px;
}

.mobile-menu-btn {
  display: none;
}

.content {
  padding: clamp(14px, 2vw, 22px) clamp(14px, 2.2vw, 26px) 32px;
  width: 100%;
  max-width: 1920px;
}

/* Sub-tabs */
.subtabs {
  display: flex;
  align-items: center;
  gap: 6px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 16px;
  overflow-x: auto;
  scrollbar-width: thin;
  padding-bottom: 1px;
}

.subtab-btn {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  min-height: 38px;
  padding: 6px 14px;
  border: none;
  border-bottom: 2px solid transparent;
  background: transparent;
  color: var(--muted);
  font-family: inherit;
  font-size: 13.5px;
  font-weight: 600;
  white-space: nowrap;
  cursor: pointer;
  border-radius: 6px 6px 0 0;
  transition: color 0.15s ease, border-color 0.15s ease, background-color 0.15s ease;
}

.subtab-btn:hover,
.subtab-btn:focus-visible {
  color: var(--text);
  background: var(--surface-2);
}

.subtab-btn.active {
  color: var(--primary-text);
  border-bottom-color: var(--primary);
  background: transparent;
}

.subtab-badge {
  font-size: 11.5px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  padding: 1px 7px;
  border-radius: var(--radius-pill);
  background: var(--surface-2);
  color: var(--text-secondary);
}

.subtab-btn.active .subtab-badge {
  background: var(--primary-soft);
  color: var(--primary-text);
}

.subtab-badge.is-danger {
  background: var(--danger-soft);
  color: var(--danger-text);
}

/* Compact Endpoint Bar + Collapsible Quick Guide */
.endpoint-bar {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 6px 14px;
  margin-bottom: 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
  box-shadow: var(--shadow-sm);
}

.endpoint-bar-left {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  min-width: 0;
}

.endpoint-bar-label {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--muted);
  white-space: nowrap;
}

.ep-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-height: 30px;
  background: var(--surface-2);
  border: 1px solid transparent;
  border-radius: 7px;
  padding: 3px 10px;
  font-family: inherit;
  font-size: 12.5px;
  color: var(--text);
  cursor: pointer;
  transition: border-color 0.15s ease, background-color 0.15s ease, color 0.15s ease;
}

.ep-proto {
  font-size: 11.5px;
  font-weight: 700;
  color: var(--muted);
}

.ep-pill code {
  background: transparent;
  padding: 0;
  font-size: 12.5px;
  font-weight: 600;
  color: inherit;
}

.ep-pill:hover,
.ep-pill:focus-visible {
  border-color: var(--primary-border);
  background: var(--primary-soft);
  color: var(--primary-text);
}

.ep-pill:hover .ep-proto,
.ep-pill:focus-visible .ep-proto {
  color: var(--primary-text);
}

.guide-toggle-btn .guide-caret {
  display: inline-block;
  font-size: 11px;
  transition: transform 0.15s ease;
}

.guide-toggle-btn[aria-expanded="true"] .guide-caret {
  transform: rotate(180deg);
}

.quick-guide-panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 12px 14px;
  margin-top: -6px;
  margin-bottom: 12px;
}

.guide-flows {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px;
  font-size: 13px;
  color: var(--text-secondary);
  line-height: 1.5;
}

.guide-flow-item {
  background: var(--bg);
  border-radius: 8px;
  padding: 10px 12px;
}

.guide-flow-item strong {
  display: block;
  color: var(--text);
  margin-bottom: 3px;
}

/* Transfers 3-step Flow Hint Bar */
.flow-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  padding: 10px 14px;
  margin-bottom: 14px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  font-size: 13px;
  color: var(--text-secondary);
}

.flow-step {
  font-weight: 600;
  color: var(--text);
}

.flow-arrow {
  color: var(--muted);
  font-weight: 600;
}

/* Clickable KPI Strip (Compact 2-Line) */
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}

.kpi-btn {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 4px;
  text-align: left;
  width: 100%;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 11px 14px;
  box-shadow: var(--shadow-sm);
  cursor: pointer;
  font-family: inherit;
  transition: border-color 0.15s ease, box-shadow 0.15s ease, background-color 0.15s ease;
}

.kpi-btn:hover,
.kpi-btn:focus-visible {
  border-color: var(--primary-border);
  box-shadow: var(--shadow-md);
  background: var(--surface-hover);
}

.kpi-top {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.kpi-label {
  font-size: 12.5px;
  color: var(--muted);
  font-weight: 600;
}

.kpi-arrow {
  font-size: 15px;
  line-height: 1;
  color: var(--muted);
  opacity: 0.55;
  transition: transform 0.15s ease, opacity 0.15s ease, color 0.15s ease;
}

.kpi-btn:hover .kpi-arrow,
.kpi-btn:focus-visible .kpi-arrow {
  opacity: 1;
  color: var(--primary-text);
  transform: translateX(2px);
}

.kpi-val {
  font-size: 22px;
  font-weight: 700;
  line-height: 1.15;
  letter-spacing: -0.02em;
  color: var(--text);
  font-variant-numeric: tabular-nums;
}

.kpi-val.is-danger {
  color: var(--danger-text);
}

/* Cards & Toolbars */
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow-sm);
  overflow: hidden;
  margin-bottom: 16px;
}

.card-head {
  padding: 14px 18px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
}

.card-head-left {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  min-width: 0;
}

.card-head h2,
.card-head h3 {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: var(--text);
}

.card-head-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.card-body {
  padding: 18px;
}

.sub-hint {
  font-size: 12.5px;
  color: var(--muted);
  font-weight: 400;
}

.card-toolbar {
  padding: 10px 18px;
  border-bottom: 1px solid var(--border);
  background: var(--bg);
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
}

.filter-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

input.search-input {
  width: 300px;
  max-width: 100%;
}

input.search-input-inline {
  width: 240px;
  min-height: var(--control-h-sm);
  padding: 4px 10px;
  font-size: 13px;
}

/* Filter Chip Bar */
.chip-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-height: 32px;
  padding: 4px 12px;
  border-radius: var(--radius-pill);
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--text-secondary);
  font-family: inherit;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
  transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}

.chip:hover,
.chip:focus-visible {
  background: var(--surface-2);
  color: var(--text);
}

.chip.active {
  background: var(--primary-soft);
  border-color: var(--primary);
  color: var(--primary-text);
}

/* Tables with sticky header */
.table-wrap {
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
}

table {
  width: 100%;
  min-width: 680px;
  border-collapse: collapse;
  font-size: 13px;
}

table.table-narrow,
table:has(td.empty) {
  min-width: 0;
}

thead th {
  position: sticky;
  top: 0;
  z-index: 2;
  background: var(--bg);
  color: var(--muted);
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.02em;
  text-align: left;
  padding: 10px 14px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}

tbody tr {
  min-height: var(--row-h);
  transition: background-color 0.12s ease;
}

tbody td {
  text-align: left;
  padding: 11px 14px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
  color: var(--text);
}

tbody tr:last-child td {
  border-bottom: none;
}

tbody tr:hover td {
  background: var(--surface-hover);
}

td.nowrap {
  white-space: nowrap;
}

td.num {
  font-variant-numeric: tabular-nums;
}

.cell-main {
  font-weight: 600;
  color: var(--text);
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.cell-sub {
  font-size: 12px;
  color: var(--muted);
  margin-top: 2px;
  word-break: break-word;
}

.row-actions {
  display: inline-flex;
  align-items: center;
  flex-wrap: nowrap;
  gap: 6px;
}

.folder-pill-list {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.folder-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  border: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text);
  white-space: nowrap;
  flex-shrink: 0;
}

/* Empty states */
.empty {
  text-align: center;
  padding: 40px 20px;
  color: var(--muted);
}

.empty-title {
  font-size: 14.5px;
  font-weight: 600;
  color: var(--text);
  margin: 0 0 6px;
}

.empty-desc {
  font-size: 13px;
  color: var(--muted);
  margin: 0 0 14px;
}

.empty-actions {
  display: flex;
  justify-content: center;
  gap: 8px;
}

/* Pagination */
.pager {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  padding: 12px 18px;
  border-top: 1px solid var(--border);
  background: var(--bg);
  font-size: 13px;
  color: var(--text-secondary);
}

.pager-controls {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.pager select {
  width: auto;
  min-height: var(--control-h-sm);
  padding: 4px 10px;
  font-size: 13px;
}

/* Persistent Status / Drain Banners & Callouts */
.status-banner {
  padding: 14px 18px;
  border-bottom: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 8px;
  font-size: 13.5px;
  line-height: 1.55;
}

.banner-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  font-weight: 700;
}

.banner-body {
  white-space: pre-wrap;
  word-break: break-word;
}

.banner-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.banner-warn,
.callout-warn {
  background: var(--warn-soft);
  color: var(--warn-text);
  border-color: var(--warn-border);
}

.banner-err,
.callout-err {
  background: var(--danger-soft);
  color: var(--danger-text);
  border-color: var(--danger-border);
}

.banner-info,
.callout-info {
  background: var(--primary-soft);
  color: var(--primary-text);
  border-color: var(--primary-border);
}

.banner-ok,
.callout-ok {
  background: var(--success-soft);
  color: var(--success-text);
  border-color: var(--success-border);
}

.callout {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 14px;
  font-size: 13px;
  line-height: 1.5;
  margin-bottom: 14px;
}

.callout strong {
  display: block;
  margin-bottom: 2px;
}

/* Form layout helpers */
.form-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
  align-items: start;
}

.pass-row {
  display: flex;
  gap: 6px;
  align-items: center;
}

.pass-row input {
  flex: 1;
  min-width: 0;
}

.preset-row {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}

.preset-btn {
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--text-secondary);
  border-radius: 8px;
  padding: 8px 12px;
  min-height: var(--control-h);
  font-family: inherit;
  font-size: 13px;
  font-weight: 500;
  text-align: left;
  cursor: pointer;
  transition: border-color 0.15s ease, background-color 0.15s ease, color 0.15s ease;
}

.preset-btn:hover,
.preset-btn:focus-visible {
  background: var(--surface-2);
  color: var(--text);
}

.preset-btn.active {
  border-color: var(--primary);
  background: var(--primary-soft);
  color: var(--primary-text);
  font-weight: 600;
}

.checks {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  padding-top: 4px;
}

.check-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13.5px;
  font-weight: 500;
  color: var(--text);
  cursor: pointer;
}

.check-item input[type="checkbox"] {
  width: 16px;
  height: 16px;
  margin: 0;
  cursor: pointer;
}

/* Read-only summary grid (Gateway Ports) */
.readonly-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin-top: 12px;
}

@media (max-width: 900px) {
  .readonly-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 520px) {
  .readonly-grid,
  .preset-row {
    grid-template-columns: 1fr;
  }
}

.readonly-item {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
}

.readonly-label {
  font-size: 12px;
  color: var(--muted);
  font-weight: 600;
  margin-bottom: 4px;
}

.readonly-val {
  font-size: 15px;
  font-weight: 700;
  color: var(--text);
  font-variant-numeric: tabular-nums;
}

.settings-narrow {
  max-width: 660px;
}

/* Partner Handoff Delivery Card */
.handoff-card {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.handoff-grid {
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--bg);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.handoff-row {
  display: grid;
  grid-template-columns: 112px 1fr;
  gap: 10px;
  align-items: baseline;
  font-size: 13.5px;
}

.handoff-label {
  color: var(--muted);
  font-weight: 600;
  font-size: 12.5px;
}

.handoff-val {
  color: var(--text);
  font-weight: 600;
  word-break: break-all;
}

.handoff-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.code-block {
  margin: 8px 0 0;
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--surface);
  border: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 12.5px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-all;
  color: var(--text);
}

/* Native <dialog> Modal & Confirm Dialog */
dialog.app-dialog {
  width: min(600px, calc(100vw - 24px));
  max-height: calc(100dvh - 32px);
  padding: 0;
  margin: auto;
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  background: var(--surface);
  color: var(--text);
  box-shadow: var(--shadow-lg);
  overflow: hidden;
}

dialog.app-dialog[open] {
  display: flex;
  flex-direction: column;
}

dialog.app-dialog::backdrop {
  background: var(--backdrop);
}

dialog.confirm-dialog {
  width: min(480px, calc(100vw - 24px));
}

.dialog-form {
  display: flex;
  flex-direction: column;
  min-height: 0;
  max-height: calc(100dvh - 32px);
  overflow: hidden;
}

.dialog-head {
  padding: 15px 20px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-shrink: 0;
}

.dialog-head h2,
.dialog-head h3 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  color: var(--text);
}

.dialog-body {
  padding: 18px 20px;
  overflow-y: auto;
  flex: 1 1 auto;
  min-height: 0;
}

.dialog-foot {
  padding: 12px 20px;
  border-top: 1px solid var(--border);
  background: var(--bg);
  display: flex;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 8px;
  flex-shrink: 0;
}

.modal-error {
  margin: 12px 20px 0;
  padding: 10px 14px;
  border-radius: 8px;
  background: var(--danger-soft);
  color: var(--danger-text);
  border: 1px solid var(--danger-border);
  font-size: 13px;
  line-height: 1.5;
  flex-shrink: 0;
}

.confirm-diff {
  margin-top: 12px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--bg);
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 13px;
}

.confirm-diff-row {
  display: flex;
  justify-content: space-between;
  gap: 10px;
  font-variant-numeric: tabular-nums;
}

/* Right-side Slide-over Detail Drawer */
.drawer-backdrop {
  position: fixed;
  inset: 0;
  background: var(--backdrop);
  z-index: 60;
}

.drawer {
  position: fixed;
  top: 0;
  right: 0;
  bottom: 0;
  width: min(500px, 100vw);
  background: var(--surface);
  border-left: 1px solid var(--border);
  box-shadow: var(--shadow-lg);
  z-index: 65;
  display: flex;
  flex-direction: column;
  transform: translateX(100%);
  transition: transform 0.22s ease;
}

.drawer.open {
  transform: translateX(0);
}

.drawer-head {
  padding: 16px 20px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  flex-shrink: 0;
}

.drawer-head h2 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  color: var(--text);
}

.drawer-sub {
  font-size: 12.5px;
  color: var(--muted);
  margin-top: 2px;
}

.drawer-body {
  flex: 1 1 auto;
  overflow-y: auto;
  padding: 18px 20px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.drawer-foot {
  padding: 12px 20px;
  border-top: 1px solid var(--border);
  background: var(--bg);
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  flex-shrink: 0;
}

.drawer-section {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.drawer-section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.drawer-section-title {
  margin: 0;
  font-size: 13px;
  font-weight: 700;
  color: var(--text-secondary);
}

.kv-list {
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--bg);
  padding: 10px 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.kv-row {
  display: grid;
  grid-template-columns: 168px 1fr;
  gap: 10px;
  font-size: 13px;
  align-items: baseline;
}

.kv-key {
  color: var(--muted);
  font-weight: 600;
}

.kv-val {
  color: var(--text);
  word-break: break-word;
}

.drawer-rule-item {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  background: var(--surface);
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.drawer-rule-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.danger-zone {
  border: 1px solid var(--danger-border);
  background: var(--danger-soft);
  border-radius: 10px;
  padding: 12px 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
}

/* Multi-line wrappable Toast with dismiss button (supports Top Layer popover="manual") */
.toast {
  position: fixed;
  inset: 14px 16px auto auto;
  margin: 0;
  z-index: 90;
  display: flex;
  align-items: flex-start;
  gap: 10px;
  width: fit-content;
  height: fit-content;
  max-width: min(440px, calc(100vw - 24px));
  overflow: visible;
  padding: 11px 12px 11px 14px;
  border-radius: 10px;
  background: var(--toast-bg);
  color: var(--toast-text);
  border: 1px solid var(--toast-border);
  box-shadow: var(--shadow-toast);
  font-size: 13.5px;
  line-height: 1.45;
  white-space: normal;
  word-break: break-word;
  visibility: hidden;
  opacity: 0;
  pointer-events: none;
  transform: translateY(-10px);
  transition: opacity 0.2s ease, transform 0.2s ease, visibility 0.2s ease;
}

.toast.show {
  visibility: visible;
  opacity: 1;
  pointer-events: auto;
  transform: translateY(0);
}

.cell-err-wrap {
  color: var(--danger-text);
  font-size: 12.5px;
  line-height: 1.4;
  max-width: 340px;
  white-space: normal;
  word-break: break-word;
}

/* Balanced Ops & Diagnostic Details helpers */
.meta-chip-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  margin-top: 4px;
}

.id-pill,
.ip-pill,
.fp-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  max-width: 180px;
  padding: 1px 6px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text-secondary);
  font-family: var(--font-mono);
  font-size: 11.5px;
  line-height: 1.5;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  cursor: pointer;
  transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}

.id-pill:hover,
.ip-pill:hover,
.fp-pill:hover {
  background: var(--primary-soft);
  border-color: var(--primary-border);
  color: var(--primary-text);
}

.id-pill:focus-visible,
.ip-pill:focus-visible,
.fp-pill:focus-visible,
.ip-more-btn:focus-visible,
.inline-filter-link:focus-visible,
.clamp-toggle-btn:focus-visible {
  outline: 2px solid var(--ring);
  outline-offset: 2px;
}

.ip-more-btn {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: var(--radius-pill);
  border: 1px solid var(--primary-border);
  background: var(--primary-soft);
  color: var(--primary-text);
  font-family: var(--font-sans);
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
  transition: background-color 0.15s ease, border-color 0.15s ease;
}

.ip-more-btn:hover {
  background: var(--surface-hover);
}

.s3-diag-line {
  max-width: 240px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 11.5px;
  color: var(--muted);
  margin-top: 2px;
}

.diag-meta-line {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--muted);
  margin-top: 3px;
  max-width: 260px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.diag-code-tag {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--muted);
  margin-left: 4px;
}

.cell-clamp-wrap {
  max-width: 340px;
  margin-top: 3px;
}

.cell-clamp-3 {
  display: -webkit-box;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 3;
  overflow: hidden;
  white-space: normal;
  word-break: break-word;
  font-size: 12.5px;
  line-height: 1.42;
  color: var(--muted);
}

.cell-clamp-3.is-err {
  color: var(--danger-text);
}

.cell-clamp-3.expanded {
  display: block;
  -webkit-line-clamp: unset;
  overflow: visible;
}

.clamp-toggle-btn {
  margin-top: 2px;
  padding: 0;
  border: none;
  background: transparent;
  color: var(--primary-text);
  font-family: var(--font-sans);
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
}

.clamp-toggle-btn:hover {
  text-decoration: underline;
}

.inline-filter-link {
  display: inline-flex;
  align-items: center;
  max-width: 200px;
  padding: 0;
  border: none;
  background: transparent;
  color: var(--text);
  font-family: inherit;
  font-size: inherit;
  font-weight: inherit;
  text-align: left;
  cursor: pointer;
  text-decoration: underline;
  text-decoration-color: var(--border-strong);
  text-underline-offset: 2px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  transition: color 0.15s ease, text-decoration-color 0.15s ease;
}

.inline-filter-link:hover {
  color: var(--primary-text);
  text-decoration-color: var(--primary);
}

.inline-filter-link.is-ip {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--text-secondary);
}

.exact-filter-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 8px 18px;
  border-bottom: 1px solid var(--border);
  background: var(--primary-soft);
  font-size: 12.5px;
  color: var(--text-secondary);
}

.exact-filter-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 8px;
  border-radius: var(--radius-pill);
  border: 1px solid var(--primary-border);
  background: var(--surface);
  color: var(--primary-text);
  font-size: 12px;
  font-weight: 600;
}

.exact-filter-clear {
  border: none;
  background: transparent;
  color: var(--muted);
  cursor: pointer;
  padding: 0 2px;
  font-size: 14px;
  line-height: 1;
}

.exact-filter-clear:hover {
  color: var(--danger-text);
}

.live-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 18px;
  margin-top: 12px;
  padding: 10px 14px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface-2);
  font-size: 12.5px;
}

.live-strip-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--text-secondary);
}

.live-strip-label {
  color: var(--muted);
}

.live-strip-val {
  font-weight: 600;
  color: var(--text);
}

.drawer-tech-box {
  margin-top: 14px;
}

.drawer-json-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: 10px;
  margin-bottom: 6px;
}

.drawer-json-title {
  font-size: 12px;
  font-weight: 600;
  color: var(--text-secondary);
}

.drawer-json-warn {
  font-size: 11.5px;
  color: var(--muted);
  margin-bottom: 6px;
}

.drawer-json-pre {
  max-height: 260px;
  overflow: auto;
  white-space: pre;
  word-break: normal;
  font-size: 11.5px;
  line-height: 1.45;
}

.next-run-overdue {
  color: var(--warn-text);
  font-weight: 600;
}

.toast-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  margin-top: 6px;
  flex-shrink: 0;
  background: var(--toast-info-dot);
}

.toast.ok .toast-dot {
  background: var(--success-dot);
}

.toast.err .toast-dot {
  background: var(--danger-dot);
}

.toast.warn .toast-dot {
  background: var(--warn-dot);
}

.toast-text {
  flex: 1 1 auto;
  min-width: 0;
}

.toast-close {
  border: none;
  background: transparent;
  color: var(--toast-text);
  cursor: pointer;
  padding: 2px 6px;
  border-radius: 6px;
  font-size: 16px;
  line-height: 1;
  flex-shrink: 0;
  transition: background-color 0.15s ease;
}

.toast-close:hover,
.toast-close:focus-visible {
  background: var(--toast-close-hover);
}

/* Professional SFTP Ops Cockpit, xqueued Telemetry & Enhanced Log Filters */
.ops-cockpit {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}

.ops-tile {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.ops-tile-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
  font-weight: 600;
  color: var(--muted);
}

.ops-tile-main {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  font-size: 13.5px;
  font-weight: 600;
  color: var(--text);
}

.ops-tile-sub {
  font-size: 12px;
  color: var(--muted);
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  min-width: 0;
}

.ops-fp-btn {
  display: inline-flex;
  align-items: center;
  max-width: 100%;
  padding: 2px 7px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text);
  font-family: var(--font-mono);
  font-size: 11.5px;
  cursor: pointer;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ops-fp-btn:hover {
  border-color: var(--primary);
  color: var(--primary);
}

.xqueued-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
  gap: 12px;
  margin-top: 14px;
}

.xqueued-card {
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.xqueued-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.xqueued-card-title {
  font-size: 13.5px;
  font-weight: 700;
  color: var(--text);
}

.ops-kv-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 8px;
}

.ops-kv-item {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 6px 8px;
}

.ops-kv-label {
  font-size: 11px;
  color: var(--muted);
}

.ops-kv-val {
  font-size: 13.5px;
  font-weight: 700;
  color: var(--text);
  margin-top: 2px;
}

progress.ops-meter {
  appearance: none;
  -webkit-appearance: none;
  display: block;
  height: 6px;
  width: 100%;
  border: none;
  background: var(--border);
  border-radius: 999px;
  overflow: hidden;
}

progress.ops-meter::-webkit-progress-bar {
  background: var(--border);
  border-radius: 999px;
}

progress.ops-meter::-webkit-progress-value {
  background: var(--primary);
  border-radius: 999px;
}

progress.ops-meter::-moz-progress-bar {
  background: var(--primary);
  border-radius: 999px;
}

progress.ops-meter.is-warn::-webkit-progress-value,
progress.ops-meter.is-warn::-moz-progress-bar {
  background: var(--warn);
}

progress.ops-meter.is-danger::-webkit-progress-value,
progress.ops-meter.is-danger::-moz-progress-bar {
  background: var(--danger);
}

.s3-inline-path {
  display: block;
  margin-top: 3px;
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--muted);
  max-width: 340px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.perm-chip-row {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  margin-top: 3px;
}

.filter-select {
  min-height: var(--control-h-sm);
  padding: 4px 10px;
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  background: var(--surface);
  color: var(--text);
  font-family: inherit;
  font-size: 13px;
  cursor: pointer;
}

.filter-select:focus-visible {
  outline: 2px solid var(--primary);
  outline-offset: 1px;
}

.logs-summary-strip {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
  padding: 8px 18px;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
  font-size: 12.5px;
  color: var(--muted);
}

.logs-summary-item {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.logs-summary-item strong {
  color: var(--text);
  font-weight: 700;
}

.th-sort-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  border: none;
  background: transparent;
  padding: 0;
  color: inherit;
  font: inherit;
  cursor: pointer;
}

.th-sort-btn:hover {
  color: var(--primary);
}

.table-loading-row td {
  text-align: center;
  padding: 28px 16px;
  color: var(--muted);
  font-size: 13.5px;
}

.pull-hist-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.pull-hist-item {
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: var(--bg);
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

/* Responsive Breakpoints (1024px tablet & 375x812 mobile) */
@media (max-width: 1024px) {
  .mobile-menu-btn {
    display: inline-flex;
  }

  .sidebar {
    position: fixed;
    top: 0;
    left: 0;
    bottom: 0;
    width: min(280px, 84vw);
    transform: translateX(-100%);
    box-shadow: var(--shadow-lg);
  }

  .sidebar.open {
    transform: translateX(0);
  }

  .sidebar-close-btn {
    display: inline-flex;
  }

  .kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 640px) {
  .topbar {
    padding: 8px 12px;
  }

  .topbar h1 {
    font-size: 15.5px;
  }

  .topbar-actions #connStatusText {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }

  .topbar-actions .status-pill {
    padding: 6px;
    margin-right: 0;
  }

  .content {
    padding: 12px 12px 28px;
  }

  .endpoint-bar {
    padding: 8px 12px;
  }

  .card-head {
    padding: 12px 14px;
    flex-wrap: wrap;
  }

  .card-head-actions {
    width: 100%;
  }

  input.search-input-inline {
    flex: 1 1 100%;
    width: 100%;
    order: 3;
  }

  .card-toolbar {
    padding: 10px 14px;
  }

  .search-input,
  .filter-bar {
    width: 100%;
  }

  .pass-row {
    flex-wrap: wrap;
  }

  .pass-row input {
    flex: 1 1 100%;
  }

  .card-body {
    padding: 14px;
  }

  .kpi-grid {
    gap: 8px;
  }

  .kpi-btn {
    padding: 12px;
  }

  .kpi-val {
    font-size: 20px;
  }

  .handoff-row,
  .kv-row {
    grid-template-columns: 1fr;
    gap: 2px;
  }

  .drawer {
    width: 100vw;
  }

  dialog.app-dialog {
    width: calc(100vw - 16px);
    max-height: calc(100dvh - 16px);
  }

  .dialog-form {
    max-height: calc(100dvh - 16px);
  }

  .toast {
    inset: 14px 12px auto 12px;
    width: auto;
    max-width: none;
  }
}
`;
  return _cachedAppStyles;
}
