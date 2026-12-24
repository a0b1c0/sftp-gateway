use crate::auth::acl::{
    glob_match, is_reserved_xshipping_s3_prefix, normalize_virtual_path, resolve_path,
    virtual_mount_children, AclError,
};
use crate::config::XshippingConfig;
use crate::db::models::{AuditEvent, Permission, Protocol, UserAccount};
use crate::db::XsqldClient;
use crate::server::xshipping_api::normalize_etag;
use chrono::{DateTime, Utc};
use opendal::{EntryMode, Operator};
use reqwest::StatusCode;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tokio::sync::{mpsc, watch, Notify};
use zeroize::Zeroizing;

pub const MAX_XSHIPPING_INBOUND_FILE_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB
const XQUEUED_NOTIFY_CHANNEL_CAP_PER_ENV: usize = 512;
const XQUEUED_MAX_IN_FLIGHT_PER_ENV: usize = 4;
const XQUEUED_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const XQUEUED_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
const XQUEUED_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60); // < 120s server idle close
const XQUEUED_TCP_KEEPALIVE: Duration = Duration::from_secs(30);
const XQUEUED_MAX_ATTEMPTS: usize = 3; // initial + 2 retries
const XQUEUED_RETRY_BACKOFF_BASE_MS: [u64; 2] = [250, 750];
const XQUEUED_RETRY_AFTER_MIN: Duration = Duration::from_millis(50);
const XQUEUED_RETRY_AFTER_CAP: Duration = Duration::from_secs(5);
const XQUEUED_ERROR_BODY_MAX_BYTES: usize = 4096;
const XQUEUED_ERROR_BODY_LOG_CHARS: usize = 300;

#[derive(Debug, Clone)]
pub struct InboundNotifyJob {
    pub runtime_env: String,
    pub api_env: String,
    pub binding_id: String,
    pub key: String,
    pub filename: String,
    pub s3_key: String,
    pub size_bytes: u64,
}

#[derive(Clone)]
pub struct XqueuedInboundNotifier {
    inner: Arc<XqueuedNotifierInner>,
}

struct XqueuedNotifierInner {
    staging: XqueuedEnvSlot,
    prod: XqueuedEnvSlot,
    draining_tx: watch::Sender<bool>,
    health: XqueuedHealthHandle,
}

struct XqueuedEnvSlot {
    tx: std::sync::Mutex<Option<mpsc::Sender<InboundNotifyJob>>>,
    worker_handle: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    metrics: Arc<XqueuedEnvMetrics>,
}

#[derive(Debug, Clone)]
struct LastErrorSnapshot {
    at_ms: i64,
    status: Option<u16>,
    code: String,
    reason: String,
}

struct XqueuedEnvMetrics {
    configured: bool,
    enabled: bool,
    disabled_reason: Option<&'static str>,
    queue: String,
    published_ok: AtomicU64,
    published_failed: AtomicU64,
    dropped_full: AtomicU64,
    in_flight: AtomicUsize,
    last_ok_at_ms: AtomicI64,
    last_error: std::sync::Mutex<Option<LastErrorSnapshot>>,
}

impl XqueuedEnvMetrics {
    fn new(
        configured: bool,
        enabled: bool,
        disabled_reason: Option<&'static str>,
        queue: String,
    ) -> Arc<Self> {
        Arc::new(Self {
            configured,
            enabled,
            disabled_reason,
            queue,
            published_ok: AtomicU64::new(0),
            published_failed: AtomicU64::new(0),
            dropped_full: AtomicU64::new(0),
            in_flight: AtomicUsize::new(0),
            last_ok_at_ms: AtomicI64::new(0),
            last_error: std::sync::Mutex::new(None),
        })
    }

    fn record_ok(&self) {
        self.published_ok.fetch_add(1, Ordering::Relaxed);
        self.last_ok_at_ms
            .store(Utc::now().timestamp_millis(), Ordering::Release);
    }

    fn record_terminal_failure(&self, status: Option<u16>, code: &str, reason: &str) {
        self.published_failed.fetch_add(1, Ordering::Relaxed);
        let safe_code = if code.trim().is_empty() {
            String::new()
        } else {
            sanitize_telemetry_token(code).unwrap_or_else(|| "unclassified".to_string())
        };
        let safe_reason = sanitize_telemetry_token(reason).unwrap_or_default();
        let snap = LastErrorSnapshot {
            at_ms: Utc::now().timestamp_millis(),
            status,
            code: safe_code,
            reason: safe_reason,
        };
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = Some(snap);
        }
    }

    fn snapshot(&self) -> XqueuedEnvHealthSnapshot {
        let last_ok = self.last_ok_at_ms.load(Ordering::Acquire);
        let err = self.last_error.lock().ok().and_then(|g| g.clone());
        XqueuedEnvHealthSnapshot {
            configured: self.configured,
            enabled: self.enabled,
            disabled_reason: self.disabled_reason,
            queue: self.queue.clone(),
            published_ok: self.published_ok.load(Ordering::Relaxed),
            published_failed: self.published_failed.load(Ordering::Relaxed),
            dropped_full: self.dropped_full.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Acquire),
            last_ok_at_ms: (last_ok > 0).then_some(last_ok),
            last_error_at_ms: err.as_ref().map(|e| e.at_ms),
            last_error_status: err.as_ref().and_then(|e| e.status),
            last_error_code: err
                .as_ref()
                .map(|e| e.code.clone())
                .filter(|s| !s.is_empty()),
            last_error_reason: err
                .as_ref()
                .map(|e| e.reason.clone())
                .filter(|s| !s.is_empty()),
        }
    }
}

struct InFlightGuard(Arc<XqueuedEnvMetrics>);

impl InFlightGuard {
    fn new(metrics: Arc<XqueuedEnvMetrics>) -> Self {
        metrics.in_flight.fetch_add(1, Ordering::AcqRel);
        Self(metrics)
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Read-only zero-I/O handle to xqueued inbound notification health metrics.
/// Completely decoupled from `mpsc::Sender` so HTTP states never keep channels alive on shutdown.
#[derive(Clone)]
pub struct XqueuedHealthHandle {
    state: Arc<XqueuedHealthState>,
}

struct XqueuedHealthState {
    queue: String,
    staging: Arc<XqueuedEnvMetrics>,
    prod: Arc<XqueuedEnvMetrics>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct XqueuedEnvHealthSnapshot {
    pub configured: bool,
    pub enabled: bool,
    pub disabled_reason: Option<&'static str>,
    pub queue: String,
    pub published_ok: u64,
    pub published_failed: u64,
    pub dropped_full: u64,
    pub in_flight: usize,
    pub last_ok_at_ms: Option<i64>,
    pub last_error_at_ms: Option<i64>,
    pub last_error_status: Option<u16>,
    pub last_error_code: Option<String>,
    pub last_error_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct XqueuedAllHealthSnapshot {
    pub queue: String,
    pub staging: XqueuedEnvHealthSnapshot,
    pub prod: XqueuedEnvHealthSnapshot,
}

impl XqueuedHealthHandle {
    pub fn unconfigured() -> Self {
        let queue = "sftp-inbound".to_string();
        Self {
            state: Arc::new(XqueuedHealthState {
                staging: XqueuedEnvMetrics::new(false, false, None, queue.clone()),
                prod: XqueuedEnvMetrics::new(false, false, None, queue.clone()),
                queue,
            }),
        }
    }

    pub fn snapshot_for_env(&self, runtime_env: &str) -> XqueuedEnvHealthSnapshot {
        let env = runtime_env.trim();
        if env.eq_ignore_ascii_case("prod")
            || env.eq_ignore_ascii_case("prd")
            || env.eq_ignore_ascii_case("production")
        {
            self.state.prod.snapshot()
        } else {
            self.state.staging.snapshot()
        }
    }

    pub fn snapshot_all(&self) -> XqueuedAllHealthSnapshot {
        XqueuedAllHealthSnapshot {
            queue: self.state.queue.clone(),
            staging: self.state.staging.snapshot(),
            prod: self.state.prod.snapshot(),
        }
    }
}

#[derive(Clone)]
struct XqueuedTarget {
    env_label: &'static str,
    url: String,
    token: Zeroizing<String>,
}

impl std::fmt::Debug for XqueuedTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XqueuedTarget")
            .field("env_label", &self.env_label)
            .field("url", &sanitize_url_for_log(&self.url))
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XqueuedErrorInfo {
    pub code: Option<String>,
    pub reason: Option<String>,
    pub field: Option<String>,
    pub message: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum XqueuedFailureKind {
    /// Transient error safe to retry with backoff (429/500/503 non-schema_version/504/5xx/network).
    Retryable,
    /// Permanent misconfiguration or non-retryable 4xx / 503 schema_version.
    Permanent,
}

/// Strictly validate a single ASCII identifier token for telemetry JSON output:
/// returns `Some` only if the entire trimmed string is 1..=64 chars matching `[A-Za-z0-9_.-]`.
/// Never strips/concatenates arbitrary upstream text (preventing secret or prose leakage).
fn sanitize_telemetry_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn log_xqueued_task_outcome(env_label: &'static str, outcome: Result<(), tokio::task::JoinError>) {
    if let Err(e) = outcome {
        if e.is_panic() {
            tracing::error!(
                runtime_env = env_label,
                error = %e,
                "xqueued inbound notification task panicked"
            );
        }
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0 && a.len() == b.len()
}

/// Normalize an xqueued URL for cross-env collision detection (RFC 3986 lowercase scheme/host,
/// strips FQDN trailing dot, strips default ports 443/80 and trailing `/`).
/// Falls back to lowercase trimmed string without trailing `/` if unparseable.
fn normalize_url_for_collision(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(parsed) = reqwest::Url::parse(trimmed) {
        if let Some(host) = parsed.host_str() {
            let scheme = parsed.scheme().to_ascii_lowercase();
            let host_norm = host.to_ascii_lowercase();
            let host_norm = host_norm.trim_end_matches('.');
            let port_part = match (scheme.as_str(), parsed.port_or_known_default()) {
                ("https", Some(443)) | ("http", Some(80)) | (_, None) => String::new(),
                (_, Some(p)) => format!(":{p}"),
            };
            let path = parsed.path().trim_end_matches('/');
            return if path.is_empty() {
                format!("{scheme}://{host_norm}{port_part}")
            } else {
                format!("{scheme}://{host_norm}{port_part}{path}")
            };
        }
    }
    trimmed
        .to_ascii_lowercase()
        .trim_end_matches('/')
        .to_string()
}

/// Strict production URL validator for `XQUEUED_{STAGING,PROD}_URL`.
/// - Production (`allow_loopback_http = false`): strict allowlist matching Xshipping:
///   `https://<32-lowercase-hex>.queues.xsqld.dev` (optional single trailing `/` stripped),
///   standard port 443 only, zero userinfo/path/query/fragment/trailing-dot/IP-literal/3rd-party host.
/// - Local unit-test mock servers (`allow_loopback_http = true`): additionally allows
///   `http(s)://127.0.0.1:<port>`, `http(s)://[::1]:<port>`, `http(s)://localhost:<port>`.
pub fn validate_xqueued_url(
    raw_url: &str,
    allow_loopback_http: bool,
) -> std::result::Result<String, &'static str> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("empty_url");
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| "invalid_url_format")?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("url_has_userinfo");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("url_has_query_or_fragment");
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err("url_has_path");
    }
    let Some(raw_host) = parsed.host_str() else {
        return Err("missing_host");
    };
    let host = raw_host.to_ascii_lowercase();
    if host.ends_with('.') {
        return Err("url_trailing_dot");
    }

    let is_loopback =
        host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]";
    if allow_loopback_http && is_loopback {
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err("non_https_url");
        }
        return Ok(match parsed.port() {
            Some(p) => format!("{}://{}:{}", parsed.scheme(), host, p),
            None => format!("{}://{}", parsed.scheme(), host),
        });
    }

    if parsed.scheme() != "https" {
        return Err("non_https_url");
    }
    if host.starts_with('[') || host.parse::<std::net::IpAddr>().is_ok() || is_loopback {
        return Err("ip_literal_or_loopback_forbidden");
    }
    if host == "queues.xsqld.dev" || host == "queues.ln.xsqld.dev" {
        return Err("bare_xqueued_host");
    }
    if let Some(prefix) = host.strip_suffix(".queues.xsqld.dev") {
        if prefix.is_empty() || prefix.contains('.') {
            return Err("legacy_regional_url");
        }
        if prefix.len() != 32
            || !prefix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("invalid_project_id");
        }
        if parsed.port_or_known_default() != Some(443) {
            return Err("non_standard_port");
        }
        return Ok(format!("https://{host}"));
    }
    if host == "xsqld.dev" || host.ends_with(".xsqld.dev") {
        return Err("non_queue_xsqld_host");
    }
    Err("untrusted_xqueued_host")
}

/// Fail-open diagnostic wrapper around `validate_xqueued_url(..., false)`.
#[cfg(test)]
pub fn inspect_xqueued_url_warning(raw_url: &str) -> Option<&'static str> {
    validate_xqueued_url(raw_url, false).err()
}

/// Sanitize a URL for safe logging: retain only `scheme://host[:port]` and strip any
/// embedded userinfo, path, query, or fragment so secrets never leak into logs.
pub(crate) fn sanitize_url_for_log(raw_url: &str) -> String {
    let Ok(parsed) = reqwest::Url::parse(raw_url.trim()) else {
        return "<invalid-url>".to_string();
    };
    let Some(host) = parsed.host_str() else {
        return "<invalid-url>".to_string();
    };
    match parsed.port() {
        Some(port) => format!("{}://{}:{}", parsed.scheme(), host, port),
        None => format!("{}://{}", parsed.scheme(), host),
    }
}

/// Validate queue name per xqueued spec: 1..=63 chars, `[a-z0-9][a-z0-9_-]*`.
pub fn is_valid_xqueued_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

pub(crate) fn parse_xqueued_error_body(body: &str) -> XqueuedErrorInfo {
    let parsed: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            return XqueuedErrorInfo {
                code: None,
                reason: None,
                field: None,
                message: None,
                request_id: None,
            }
        }
    };
    let err = parsed.get("error").unwrap_or(&parsed);
    let details = err.get("details");
    XqueuedErrorInfo {
        code: err.get("code").and_then(|v| v.as_str()).map(String::from),
        reason: details
            .and_then(|d| d.get("reason"))
            .and_then(|v| v.as_str())
            .map(String::from),
        field: details
            .and_then(|d| d.get("field"))
            .and_then(|v| v.as_str())
            .map(String::from),
        message: err
            .get("message")
            .and_then(|v| v.as_str())
            .map(String::from),
        request_id: err
            .get("request_id")
            .and_then(|v| v.as_str())
            .map(String::from),
    }
}

pub(crate) fn classify_xqueued_http_failure(
    status: StatusCode,
    err_info: &XqueuedErrorInfo,
) -> XqueuedFailureKind {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return XqueuedFailureKind::Retryable;
    }
    if status == StatusCode::SERVICE_UNAVAILABLE {
        if err_info.reason.as_deref() == Some("schema_version") {
            return XqueuedFailureKind::Permanent;
        }
        return XqueuedFailureKind::Retryable;
    }
    if status == StatusCode::INTERNAL_SERVER_ERROR
        || status == StatusCode::BAD_GATEWAY
        || status == StatusCode::GATEWAY_TIMEOUT
        || status.is_server_error()
    {
        return XqueuedFailureKind::Retryable;
    }
    // 400 bad_host / invalid_request, 401 unauthenticated, 403 wrong_project / forbidden,
    // 404 no_such_project / queue_not_found, 405/409/413/415/422 -> never retry as-is.
    XqueuedFailureKind::Permanent
}

pub(crate) fn parse_retry_after(header_val: &str, now: DateTime<Utc>) -> Option<Duration> {
    let trimmed = header_val.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        let clamped = Duration::from_secs(secs)
            .min(XQUEUED_RETRY_AFTER_CAP)
            .max(XQUEUED_RETRY_AFTER_MIN);
        return Some(clamped);
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
        let diff = dt.with_timezone(&Utc).signed_duration_since(now);
        let dur = diff.to_std().unwrap_or(Duration::ZERO);
        let clamped = dur
            .min(XQUEUED_RETRY_AFTER_CAP)
            .max(XQUEUED_RETRY_AFTER_MIN);
        return Some(clamped);
    }
    None
}

fn jittered_backoff(retry_idx: usize) -> Duration {
    let base_ms = XQUEUED_RETRY_BACKOFF_BASE_MS
        .get(retry_idx)
        .copied()
        .unwrap_or(750);
    // ±25% jitter using rand::random::<u64>()
    let span = (base_ms / 2).max(1);
    let offset = rand::random::<u64>() % (span + 1);
    let min_ms = base_ms.saturating_sub(base_ms / 4);
    Duration::from_millis((min_ms + offset).max(50))
}

fn build_xqueued_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .connect_timeout(XQUEUED_CONNECT_TIMEOUT)
        .timeout(XQUEUED_ATTEMPT_TIMEOUT)
        .pool_idle_timeout(XQUEUED_POOL_IDLE_TIMEOUT)
        .pool_max_idle_per_host(XQUEUED_MAX_IN_FLIGHT_PER_ENV)
        .tcp_keepalive(XQUEUED_TCP_KEEPALIVE)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

enum ResolvedEnvConfig {
    Unconfigured,
    Disabled { reason: &'static str },
    Ready(XqueuedTarget),
}

fn resolve_env_config(
    env_label: &'static str,
    url_opt: Option<&str>,
    token_opt: Option<&str>,
    queue_valid: bool,
    allow_loopback_http: bool,
) -> ResolvedEnvConfig {
    let url = url_opt.map(str::trim).filter(|s| !s.is_empty());
    let token = token_opt.map(str::trim).filter(|s| !s.is_empty());
    match (url, token) {
        (None, None) => ResolvedEnvConfig::Unconfigured,
        (None, Some(_)) => {
            tracing::error!(
                runtime_env = env_label,
                disabled_reason = "missing_url",
                "xqueued token is set but URL is missing; disabling inbound notifications for this env"
            );
            ResolvedEnvConfig::Disabled {
                reason: "missing_url",
            }
        }
        (Some(u), None) => {
            tracing::error!(
                runtime_env = env_label,
                url = %sanitize_url_for_log(u),
                disabled_reason = "missing_token",
                "xqueued URL is set but token is missing; disabling inbound notifications for this env"
            );
            ResolvedEnvConfig::Disabled {
                reason: "missing_token",
            }
        }
        (Some(u), Some(t)) => {
            let normalized_url = match validate_xqueued_url(u, allow_loopback_http) {
                Ok(valid) => valid,
                Err(reason) => {
                    tracing::error!(
                        runtime_env = env_label,
                        url = %sanitize_url_for_log(u),
                        disabled_reason = reason,
                        "invalid xqueued URL; disabling inbound notifications for this env (15m stale-files sweep will recover)"
                    );
                    return ResolvedEnvConfig::Disabled { reason };
                }
            };
            if !queue_valid {
                tracing::error!(
                    runtime_env = env_label,
                    disabled_reason = "invalid_queue_name",
                    "XQUEUED_INBOUND_QUEUE violates xqueued naming rule (1..=63 [a-z0-9][a-z0-9_-]*); disabling inbound notifications for this env"
                );
                return ResolvedEnvConfig::Disabled {
                    reason: "invalid_queue_name",
                };
            }
            ResolvedEnvConfig::Ready(XqueuedTarget {
                env_label,
                url: normalized_url,
                token: Zeroizing::new(t.to_string()),
            })
        }
    }
}

fn init_env_slot(
    resolved: ResolvedEnvConfig,
    queue_display: &str,
    queue_arc: Arc<String>,
    op: Operator,
    draining_rx: watch::Receiver<bool>,
) -> XqueuedEnvSlot {
    match resolved {
        ResolvedEnvConfig::Unconfigured => XqueuedEnvSlot {
            tx: std::sync::Mutex::new(None),
            worker_handle: tokio::sync::Mutex::new(None),
            metrics: XqueuedEnvMetrics::new(false, false, None, queue_display.to_string()),
        },
        ResolvedEnvConfig::Disabled { reason } => XqueuedEnvSlot {
            tx: std::sync::Mutex::new(None),
            worker_handle: tokio::sync::Mutex::new(None),
            metrics: XqueuedEnvMetrics::new(true, false, Some(reason), queue_display.to_string()),
        },
        ResolvedEnvConfig::Ready(target) => {
            let http = match build_xqueued_http_client() {
                Ok(client) => client,
                Err(e) => {
                    tracing::error!(
                        runtime_env = target.env_label,
                        error = %e.without_url(),
                        disabled_reason = "http_client_init_failed",
                        "failed to build hardened xqueued HTTP client; disabling async notifications for this env (15m stale-files sweep will recover)"
                    );
                    return XqueuedEnvSlot {
                        tx: std::sync::Mutex::new(None),
                        worker_handle: tokio::sync::Mutex::new(None),
                        metrics: XqueuedEnvMetrics::new(
                            true,
                            false,
                            Some("http_client_init_failed"),
                            queue_display.to_string(),
                        ),
                    };
                }
            };
            let metrics = XqueuedEnvMetrics::new(true, true, None, queue_display.to_string());
            let (tx, mut rx) =
                mpsc::channel::<InboundNotifyJob>(XQUEUED_NOTIFY_CHANNEL_CAP_PER_ENV);
            let target = Arc::new(target);
            let metrics_c = metrics.clone();

            let worker_handle = tokio::spawn(async move {
                let mut join_set = tokio::task::JoinSet::new();
                let mut rx_closed = false;

                loop {
                    // Continuously reap finished tasks so JoinSet never accumulates handles
                    while let Some(outcome) = join_set.try_join_next() {
                        log_xqueued_task_outcome(target.env_label, outcome);
                    }
                    if rx_closed && join_set.is_empty() {
                        break;
                    }
                    tokio::select! {
                        maybe_job = rx.recv(), if !rx_closed && join_set.len() < XQUEUED_MAX_IN_FLIGHT_PER_ENV => {
                            match maybe_job {
                                Some(job) => {
                                    let http = http.clone();
                                    let target = target.clone();
                                    let queue = queue_arc.clone();
                                    let op = op.clone();
                                    let metrics = metrics_c.clone();
                                    let draining_rx = draining_rx.clone();
                                    join_set.spawn(async move {
                                        let _in_flight = InFlightGuard::new(metrics.clone());
                                        // Yield so the caller's SFTP OK / FTP 226 response flushes first (O1)
                                        tokio::task::yield_now().await;
                                        dispatch_xqueued_inbound_notification(
                                            &http,
                                            &target,
                                            &queue,
                                            &op,
                                            &job,
                                            &metrics,
                                            &draining_rx,
                                        )
                                        .await;
                                    });
                                }
                                None => {
                                    rx_closed = true;
                                }
                            }
                        }
                        Some(outcome) = join_set.join_next(), if !join_set.is_empty() => {
                            log_xqueued_task_outcome(target.env_label, outcome);
                        }
                    }
                }
            });

            XqueuedEnvSlot {
                tx: std::sync::Mutex::new(Some(tx)),
                worker_handle: tokio::sync::Mutex::new(Some(worker_handle)),
                metrics,
            }
        }
    }
}

impl XqueuedInboundNotifier {
    /// Spawn xqueued inbound notification workers for configured environments.
    /// - **Fail-Closed cross-env collision**: returns `Err` if both staging and prod have
    ///   identical normalized URLs or identical tokens (checked BEFORE any per-env degradation).
    /// - **Per-env graceful degradation**: invalid single-env URL/token/queue disables only that
    ///   env's publisher, logs `ERROR`, and preserves `disabled_reason` in `health_handle()`.
    pub fn spawn(cfg: &XshippingConfig, op: Operator) -> anyhow::Result<Self> {
        Self::spawn_with_options(cfg, op, false)
    }

    pub(crate) fn spawn_with_options(
        cfg: &XshippingConfig,
        op: Operator,
        allow_loopback_http: bool,
    ) -> anyhow::Result<Self> {
        let stg_url = cfg
            .xqueued_staging_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let stg_tok = cfg
            .xqueued_staging_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let prd_url = cfg
            .xqueued_prod_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let prd_tok = cfg
            .xqueued_prod_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // Hard startup assertion BEFORE any per-env degradation: staging & prod xqueued must be strictly disjoint
        if let (Some(st), Some(pt)) = (stg_tok, prd_tok) {
            if constant_time_str_eq(st, pt) {
                anyhow::bail!(
                    "FATAL SECURITY VIOLATION: XQUEUED_STAGING_TOKEN and XQUEUED_PROD_TOKEN must be strictly distinct"
                );
            }
        }
        if let (Some(su), Some(pu)) = (stg_url, prd_url) {
            if normalize_url_for_collision(su) == normalize_url_for_collision(pu) {
                anyhow::bail!(
                    "FATAL SECURITY VIOLATION: XQUEUED_STAGING_URL and XQUEUED_PROD_URL must point to distinct xqueued projects"
                );
            }
        }

        let queue_raw = cfg.xqueued_inbound_queue.trim();
        let (queue_display, queue_valid) = if queue_raw.is_empty() {
            ("sftp-inbound".to_string(), true)
        } else if is_valid_xqueued_name(queue_raw) {
            (queue_raw.to_string(), true)
        } else {
            // Never reflect arbitrary invalid XQUEUED_INBOUND_QUEUE text into telemetry JSON
            // (protects against accidental token/URL paste leaking across envs).
            ("<invalid>".to_string(), false)
        };
        let queue_arc = Arc::new(queue_display.clone());

        let (draining_tx, draining_rx) = watch::channel(false);

        let stg_resolved = resolve_env_config(
            "staging",
            stg_url,
            stg_tok,
            queue_valid,
            allow_loopback_http,
        );
        let prd_resolved =
            resolve_env_config("prod", prd_url, prd_tok, queue_valid, allow_loopback_http);

        let staging = init_env_slot(
            stg_resolved,
            &queue_display,
            queue_arc.clone(),
            op.clone(),
            draining_rx.clone(),
        );
        let prod = init_env_slot(prd_resolved, &queue_display, queue_arc, op, draining_rx);

        let health = XqueuedHealthHandle {
            state: Arc::new(XqueuedHealthState {
                queue: queue_display,
                staging: staging.metrics.clone(),
                prod: prod.metrics.clone(),
            }),
        };

        Ok(Self {
            inner: Arc::new(XqueuedNotifierInner {
                staging,
                prod,
                draining_tx,
                health,
            }),
        })
    }

    pub fn health_handle(&self) -> XqueuedHealthHandle {
        self.inner.health.clone()
    }

    pub fn try_enqueue(&self, job: InboundNotifyJob) {
        let slot = match job.runtime_env.as_str() {
            "staging" => &self.inner.staging,
            "prod" => &self.inner.prod,
            _ => {
                tracing::debug!(
                    runtime_env = %job.runtime_env,
                    binding_id = %job.binding_id,
                    "unknown runtime_env for xqueued notification; skipping"
                );
                return;
            }
        };
        let Ok(guard) = slot.tx.lock() else {
            return;
        };
        let Some(ref tx) = *guard else {
            tracing::debug!(
                runtime_env = %job.runtime_env,
                binding_id = %job.binding_id,
                "xqueued target disabled, unconfigured, or draining; skipping push (stale-files sweep will recover)"
            );
            return;
        };
        match tx.try_send(job) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                slot.metrics.dropped_full.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    "xqueued inbound notification channel full; dropping (15m sweep will recover)"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::debug!(
                    "xqueued inbound notification channel closed during shutdown (15m sweep will recover)"
                );
            }
        }
    }

    /// Close both env channels, signal workers to skip retry backoff sleeps, and drain
    /// buffered/in-flight notifications concurrently within `max_wait`.
    pub async fn drain(&self, max_wait: Duration) {
        let _ = self.inner.draining_tx.send(true);

        // Immediately drop the single shared Sender for each env so `rx.recv()` closes cleanly
        if let Ok(mut g) = self.inner.staging.tx.lock() {
            let _ = g.take();
        }
        if let Ok(mut g) = self.inner.prod.tx.lock() {
            let _ = g.take();
        }

        let mut stg_handle = self.inner.staging.worker_handle.lock().await.take();
        let mut prd_handle = self.inner.prod.worker_handle.lock().await.take();
        if stg_handle.is_none() && prd_handle.is_none() {
            return;
        }

        if max_wait.is_zero() {
            abort_and_settle_workers(stg_handle.take(), prd_handle.take()).await;
            return;
        }

        let drain_fut = async {
            let stg_fut = async {
                if let Some(h) = stg_handle.as_mut() {
                    let _ = h.await;
                }
            };
            let prd_fut = async {
                if let Some(h) = prd_handle.as_mut() {
                    let _ = h.await;
                }
            };
            tokio::join!(stg_fut, prd_fut);
        };

        if tokio::time::timeout(max_wait, drain_fut).await.is_err() {
            tracing::warn!(
                wait_ms = max_wait.as_millis() as u64,
                "xqueued shutdown drain window elapsed; aborting remaining notification tasks"
            );
            abort_and_settle_workers(stg_handle.take(), prd_handle.take()).await;
        } else {
            tracing::info!("xqueued inbound notification workers drained cleanly");
        }
    }
}

async fn abort_and_settle_workers(
    stg_handle: Option<tokio::task::JoinHandle<()>>,
    prd_handle: Option<tokio::task::JoinHandle<()>>,
) {
    if let Some(ref h) = stg_handle {
        h.abort();
    }
    if let Some(ref h) = prd_handle {
        h.abort();
    }
    let _ = tokio::time::timeout(Duration::from_millis(50), async {
        let s = async {
            if let Some(h) = stg_handle {
                let _ = h.await;
            }
        };
        let p = async {
            if let Some(h) = prd_handle {
                let _ = h.await;
            }
        };
        tokio::join!(s, p);
    })
    .await;
}

async fn drain_capped_body(mut resp: reqwest::Response, max_bytes: usize) {
    let mut drained = 0usize;
    let drain_fut = async {
        while let Ok(Some(chunk)) = resp.chunk().await {
            drained = drained.saturating_add(chunk.len());
            if drained >= max_bytes {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_millis(500), drain_fut).await;
}

async fn read_capped_body(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::with_capacity(max_bytes.min(1024));
    let read_fut = async {
        while let Ok(Some(chunk)) = resp.chunk().await {
            let remaining = max_bytes.saturating_sub(buf.len());
            if remaining == 0 {
                break;
            }
            let take = remaining.min(chunk.len());
            buf.extend_from_slice(&chunk[..take]);
            if buf.len() >= max_bytes {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_millis(500), read_fut).await;
    String::from_utf8_lossy(&buf).into_owned()
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

async fn sleep_or_drain(delay: Duration, draining_rx: &watch::Receiver<bool>) -> bool {
    if *draining_rx.borrow() {
        return true;
    }
    let mut rx = draining_rx.clone();
    tokio::select! {
        biased;
        _ = async {
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        } => true,
        _ = tokio::time::sleep(delay) => false,
    }
}

async fn dispatch_xqueued_inbound_notification(
    http: &reqwest::Client,
    target: &XqueuedTarget,
    queue: &str,
    op: &Operator,
    job: &InboundNotifyJob,
    metrics: &XqueuedEnvMetrics,
    draining_rx: &watch::Receiver<bool>,
) {
    // Stat once so all retries reuse the exact same payload and deterministic dedup_id
    let real_etag: Option<String> =
        match tokio::time::timeout(Duration::from_millis(800), op.stat(&job.s3_key)).await {
            Ok(Ok(meta)) => meta.etag().map(normalize_etag).filter(|s| !s.is_empty()),
            _ => None,
        };
    let payload = build_xqueued_inbound_envelope(job, real_etag.as_deref());
    let url = format!("{}/v1/queues/{}/messages", target.url, queue);

    for attempt in 1..=XQUEUED_MAX_ATTEMPTS {
        let send_res = tokio::time::timeout(
            XQUEUED_ATTEMPT_TIMEOUT,
            http.post(&url)
                .bearer_auth(target.token.as_str())
                .header("accept", "application/json")
                .json(&payload)
                .send(),
        )
        .await;

        let resp = match send_res {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let is_builder = e.is_builder();
                let is_timeout = e.is_timeout();
                let is_connect = e.is_connect();
                let safe_err = e.without_url();
                let synth_code = if is_builder {
                    "request_build_error"
                } else if is_timeout {
                    "request_timeout"
                } else if is_connect {
                    "connect_error"
                } else {
                    "transport_error"
                };
                if is_builder {
                    metrics.record_terminal_failure(None, synth_code, "permanent");
                    tracing::error!(
                        runtime_env = target.env_label,
                        binding_id = %job.binding_id,
                        key = %job.key,
                        attempt,
                        error = %safe_err,
                        "xqueued publish request build error (permanent; skipping retries)"
                    );
                    return;
                }
                if attempt < XQUEUED_MAX_ATTEMPTS && !*draining_rx.borrow() {
                    let delay = jittered_backoff(attempt - 1);
                    tracing::warn!(
                        runtime_env = target.env_label,
                        binding_id = %job.binding_id,
                        key = %job.key,
                        attempt,
                        max_attempts = XQUEUED_MAX_ATTEMPTS,
                        retry_in_ms = delay.as_millis() as u64,
                        error = %safe_err,
                        "xqueued publish transport error; retrying with same dedup_id"
                    );
                    if !sleep_or_drain(delay, draining_rx).await {
                        continue;
                    }
                    tracing::warn!(
                        runtime_env = target.env_label,
                        binding_id = %job.binding_id,
                        key = %job.key,
                        attempt,
                        "xqueued transport retry cancelled by shutdown drain (15m stale-files sweep will recover)"
                    );
                    metrics.record_terminal_failure(None, synth_code, "shutdown_draining");
                    return;
                }
                let reason = if *draining_rx.borrow() {
                    "shutdown_draining"
                } else {
                    "retries_exhausted"
                };
                metrics.record_terminal_failure(None, synth_code, reason);
                tracing::warn!(
                    runtime_env = target.env_label,
                    binding_id = %job.binding_id,
                    key = %job.key,
                    attempt,
                    error = %safe_err,
                    "async xqueued inbound notification failed after retries (15m stale-files sweep will recover)"
                );
                return;
            }
            Err(_) => {
                if attempt < XQUEUED_MAX_ATTEMPTS && !*draining_rx.borrow() {
                    let delay = jittered_backoff(attempt - 1);
                    tracing::warn!(
                        runtime_env = target.env_label,
                        binding_id = %job.binding_id,
                        key = %job.key,
                        attempt,
                        max_attempts = XQUEUED_MAX_ATTEMPTS,
                        retry_in_ms = delay.as_millis() as u64,
                        "xqueued publish timed out; retrying with same dedup_id"
                    );
                    if !sleep_or_drain(delay, draining_rx).await {
                        continue;
                    }
                    tracing::warn!(
                        runtime_env = target.env_label,
                        binding_id = %job.binding_id,
                        key = %job.key,
                        attempt,
                        "xqueued timeout retry cancelled by shutdown drain (15m stale-files sweep will recover)"
                    );
                    metrics.record_terminal_failure(None, "request_timeout", "shutdown_draining");
                    return;
                }
                let reason = if *draining_rx.borrow() {
                    "shutdown_draining"
                } else {
                    "retries_exhausted"
                };
                metrics.record_terminal_failure(None, "request_timeout", reason);
                tracing::warn!(
                    runtime_env = target.env_label,
                    binding_id = %job.binding_id,
                    key = %job.key,
                    attempt,
                    "async xqueued inbound notification timed out after retries (15m stale-files sweep will recover)"
                );
                return;
            }
        };

        let status = resp.status();
        if status.is_success() {
            // Drain small HTTP/1.1 JSON response body to EOF so hyper returns the connection to the keep-alive pool
            drain_capped_body(resp, XQUEUED_ERROR_BODY_MAX_BYTES).await;
            metrics.record_ok();
            return;
        }

        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| parse_retry_after(s, Utc::now()));
        let body = read_capped_body(resp, XQUEUED_ERROR_BODY_MAX_BYTES).await;
        let err_info = parse_xqueued_error_body(&body);
        let failure_kind = classify_xqueued_http_failure(status, &err_info);
        let err_code = err_info.code.as_deref().unwrap_or("http_error");
        let err_reason = err_info.reason.as_deref().unwrap_or("");

        match failure_kind {
            XqueuedFailureKind::Permanent => {
                metrics.record_terminal_failure(Some(status.as_u16()), err_code, err_reason);
                tracing::error!(
                    runtime_env = target.env_label,
                    binding_id = %job.binding_id,
                    key = %job.key,
                    status = status.as_u16(),
                    error_code = err_info.code.as_deref().unwrap_or("unknown"),
                    error_reason = err_reason,
                    error_field = err_info.field.as_deref().unwrap_or(""),
                    request_id = err_info.request_id.as_deref().unwrap_or(""),
                    error_message = err_info.message.as_deref().unwrap_or(""),
                    body_preview = %truncate_preview(&body, XQUEUED_ERROR_BODY_LOG_CHARS),
                    "xqueued publish rejected with non-retryable error (check XQUEUED_*_URL / token / queue config)"
                );
                return;
            }
            XqueuedFailureKind::Retryable => {
                if attempt < XQUEUED_MAX_ATTEMPTS && !*draining_rx.borrow() {
                    let delay = retry_after.unwrap_or_else(|| jittered_backoff(attempt - 1));
                    tracing::warn!(
                        runtime_env = target.env_label,
                        binding_id = %job.binding_id,
                        key = %job.key,
                        attempt,
                        max_attempts = XQUEUED_MAX_ATTEMPTS,
                        status = status.as_u16(),
                        error_code = err_info.code.as_deref().unwrap_or("unknown"),
                        error_reason = err_reason,
                        request_id = err_info.request_id.as_deref().unwrap_or(""),
                        retry_in_ms = delay.as_millis() as u64,
                        "xqueued publish transient failure; retrying with same dedup_id"
                    );
                    if !sleep_or_drain(delay, draining_rx).await {
                        continue;
                    }
                    tracing::warn!(
                        runtime_env = target.env_label,
                        binding_id = %job.binding_id,
                        key = %job.key,
                        attempt,
                        status = status.as_u16(),
                        "xqueued HTTP retry cancelled by shutdown drain (15m stale-files sweep will recover)"
                    );
                    metrics.record_terminal_failure(
                        Some(status.as_u16()),
                        err_code,
                        if err_reason.is_empty() {
                            "shutdown_draining"
                        } else {
                            err_reason
                        },
                    );
                    return;
                }
                metrics.record_terminal_failure(
                    Some(status.as_u16()),
                    err_code,
                    if err_reason.is_empty() {
                        if *draining_rx.borrow() {
                            "shutdown_draining"
                        } else {
                            "retries_exhausted"
                        }
                    } else {
                        err_reason
                    },
                );
                tracing::warn!(
                    runtime_env = target.env_label,
                    binding_id = %job.binding_id,
                    key = %job.key,
                    attempt,
                    status = status.as_u16(),
                    error_code = err_info.code.as_deref().unwrap_or("unknown"),
                    error_reason = err_reason,
                    request_id = err_info.request_id.as_deref().unwrap_or(""),
                    body_preview = %truncate_preview(&body, XQUEUED_ERROR_BODY_LOG_CHARS),
                    "async xqueued inbound notification failed after retries (15m stale-files sweep will recover)"
                );
                return;
            }
        }
    }
}

/// Map internal `sftp-gateway` runtime env names (`"prod"` / `"staging"`) to Xshipping's
/// canonical `SG_RUNTIME_ENV` values (`"production"` / `"staging"`).
fn canonical_xshipping_runtime_env(raw: &str) -> &str {
    match raw.trim() {
        "prod" | "prd" => "production",
        other => other,
    }
}

pub fn build_xqueued_inbound_envelope(
    job: &InboundNotifyJob,
    etag: Option<&str>,
) -> serde_json::Value {
    let clean_etag = etag.map(normalize_etag).filter(|s| !s.is_empty());
    let key_hash = hex::encode(&Sha256::digest(job.key.as_bytes())[..8]);
    let etag_short_or_sz = clean_etag
        .as_deref()
        .map(|et| {
            et.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .take(16)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("sz{}", job.size_bytes));
    serde_json::json!({
        "messages": [{
            "body": {
                "kind": "sftp_inbound_ack",
                "runtime_env": canonical_xshipping_runtime_env(&job.runtime_env),
                "binding_id": job.binding_id,
                "env": job.api_env,
                "key": job.key,
                "filename": job.filename,
                "etag": clean_etag,
                "size_bytes": job.size_bytes,
            },
            "headers": {
                "content-type": "application/json",
            },
            "dedup_id": format!("sftp_in:{}:{}:{}", job.binding_id, key_hash, etag_short_or_sz),
            "rate_key": format!("{}:{}", job.api_env, job.binding_id),
        }]
    })
}

/// Uniformly skip dotfiles, hidden directories (including `/.staging/`), 0-byte probe files,
/// and temp upload suffixes in both `on_file_uploaded` and `rename` hooks (O1).
pub fn is_ignorable_inbound_file(virtual_path: &str, size_bytes: u64) -> bool {
    if size_bytes == 0 {
        return true;
    }
    let norm = normalize_virtual_path(virtual_path);
    for seg in norm.split('/').filter(|s| !s.is_empty()) {
        if seg.starts_with('.') {
            return true;
        }
    }
    let filename = norm.rsplit('/').next().unwrap_or("");
    if filename.is_empty() {
        return true;
    }
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".tmp") || lower.ends_with(".part") || lower.ends_with(".filepart")
}

/// Parse `xshipping/{runtime_env}/{api_env}/{binding_id}/inbox/{key}` from an S3 key.
pub fn parse_xshipping_inbox_s3_key(s3_key: &str) -> Option<(String, String, String, String)> {
    let rel = s3_key.strip_prefix("xshipping/")?;
    let mut parts = rel.splitn(5, '/');
    let runtime_env = parts.next()?;
    let api_env = parts.next()?;
    let binding_id = parts.next()?;
    let stage = parts.next()?;
    let key = parts.next()?;
    if (runtime_env != "staging" && runtime_env != "prod")
        || (api_env != "test" && api_env != "live")
        || binding_id.is_empty()
        || stage != "inbox"
        || key.is_empty()
    {
        return None;
    }
    Some((
        runtime_env.to_string(),
        api_env.to_string(),
        binding_id.to_string(),
        key.to_string(),
    ))
}

#[derive(Debug, Error)]
pub enum VfsError {
    #[error(transparent)]
    Acl(#[from] AclError),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("directory not empty: {0}")]
    DirectoryNotEmpty(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<opendal::Error> for VfsError {
    fn from(e: opendal::Error) -> Self {
        if e.kind() == opendal::ErrorKind::NotFound {
            VfsError::NotFound(e.to_string())
        } else {
            VfsError::Storage(e.to_string())
        }
    }
}

#[derive(Debug, Clone)]
pub struct VfsMetadata {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<SystemTime>,
}

#[derive(Clone)]
pub struct VirtualFs {
    op: Operator,
    db: XsqldClient,
    delivery_notify: Arc<Notify>,
    xqueued_notifier: Option<XqueuedInboundNotifier>,
}

impl VirtualFs {
    pub fn new(op: Operator, db: XsqldClient, delivery_notify: Arc<Notify>) -> Self {
        Self {
            op,
            db,
            delivery_notify,
            xqueued_notifier: None,
        }
    }

    pub fn with_xqueued_notifier(mut self, notifier: Option<XqueuedInboundNotifier>) -> Self {
        self.xqueued_notifier = notifier;
        self
    }

    fn schedule_xshipping_inbound_notify(
        &self,
        user: &UserAccount,
        virtual_path: &str,
        s3_key: &str,
        size_bytes: u64,
    ) {
        if is_ignorable_inbound_file(virtual_path, size_bytes) {
            return;
        }
        let Some(ref notifier) = self.xqueued_notifier else {
            return;
        };
        let Some((runtime_env, api_env, binding_id, key)) = parse_xshipping_inbox_s3_key(s3_key)
        else {
            tracing::warn!(
                username = %user.username,
                s3_key = %s3_key,
                "xshipping managed upload s3_key did not match expected xshipping/{{runtime_env}}/{{env}}/{{binding_id}}/inbox/ layout"
            );
            return;
        };
        if user.managed_env.as_deref() != Some(runtime_env.as_str())
            || user.external_binding_id.as_deref() != Some(binding_id.as_str())
        {
            tracing::error!(
                username = %user.username,
                s3_key = %s3_key,
                "managed_env/binding_id mismatch on xshipping inbound upload; refusing to emit notification"
            );
            return;
        }
        let filename = key.rsplit('/').next().unwrap_or(&key).to_string();
        let job = InboundNotifyJob {
            runtime_env,
            api_env,
            binding_id,
            key,
            filename,
            s3_key: s3_key.to_string(),
            size_bytes,
        };
        // Non-blocking O(1) channel enqueue (synchronous happens-before SFTP OK / FTP 226;
        // worker yields before HTTP send so the protocol reply flushes first without shutdown races).
        notifier.try_enqueue(job);
    }

    pub fn db(&self) -> &XsqldClient {
        &self.db
    }

    async fn peek_dir_entries(
        &self,
        dir_key: &str,
        max_entries: usize,
    ) -> Result<Vec<opendal::Entry>, VfsError> {
        use futures::TryStreamExt;

        let mut lister = match self.op.lister_with(dir_key).limit(2).await {
            Ok(l) => l,
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };

        let mut entries = Vec::with_capacity(max_entries);
        for _ in 0..max_entries {
            match lister.try_next().await {
                Ok(Some(entry)) => entries.push(entry),
                Ok(None) => break,
                Err(e) if e.kind() == opendal::ErrorKind::NotFound => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(entries)
    }

    pub async fn stat(&self, user: &UserAccount, raw_path: &str) -> Result<VfsMetadata, VfsError> {
        let norm = normalize_virtual_path(raw_path);
        let name = norm
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_string();

        // Virtual root or mount ancestor directory
        if norm == "/" || !virtual_mount_children(user, &norm).is_empty() {
            return Ok(VfsMetadata {
                name,
                is_dir: true,
                size: 0,
                modified: None,
            });
        }

        // Exact mount point itself is always a directory
        for rule in &user.path_rules {
            if normalize_virtual_path(&rule.virtual_path) == norm {
                return Ok(VfsMetadata {
                    name,
                    is_dir: true,
                    size: 0,
                    modified: None,
                });
            }
        }

        let resolved = resolve_path(user, &norm, Permission::List)
            .or_else(|_| resolve_path(user, &norm, Permission::Read))?;

        match self.op.stat(&resolved.s3_key).await {
            Ok(meta) => Ok(VfsMetadata {
                name,
                is_dir: meta.mode() == EntryMode::DIR,
                size: meta.content_length(),
                modified: meta.last_modified().map(|t| t.into()),
            }),
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => {
                // Check if it is a virtual S3 directory prefix (bounded to at most 2 entries)
                let dir_key = if resolved.s3_key.ends_with('/') {
                    resolved.s3_key.clone()
                } else {
                    format!("{}/", resolved.s3_key)
                };
                let entries = self.peek_dir_entries(&dir_key, 2).await?;
                if !entries.is_empty() {
                    Ok(VfsMetadata {
                        name,
                        is_dir: true,
                        size: 0,
                        modified: None,
                    })
                } else {
                    Err(VfsError::NotFound(norm))
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    pub async fn list_dir(
        &self,
        user: &UserAccount,
        raw_dir: &str,
    ) -> Result<Vec<VfsMetadata>, VfsError> {
        let norm = normalize_virtual_path(raw_dir);
        let mut items: BTreeMap<String, VfsMetadata> = BTreeMap::new();

        // 1. Add virtual child mount directories
        for child in virtual_mount_children(user, &norm) {
            items.insert(
                child.clone(),
                VfsMetadata {
                    name: child,
                    is_dir: true,
                    size: 0,
                    modified: None,
                },
            );
        }

        // 2. If `norm` itself matches a rule with List permission, list S3 objects under it
        if let Ok(resolved) = resolve_path(user, &norm, Permission::List) {
            let prefix = if resolved.s3_key.is_empty() || resolved.s3_key.ends_with('/') {
                resolved.s3_key.clone()
            } else {
                format!("{}/", resolved.s3_key)
            };

            match self.op.list(&prefix).await {
                Ok(entries) => {
                    for entry in entries {
                        let path = entry.path();
                        if path == prefix {
                            continue;
                        }
                        let rel = path.strip_prefix(&prefix).unwrap_or(path);
                        let rel_trimmed = rel.trim_end_matches('/');
                        if rel_trimmed.is_empty() || rel_trimmed.contains('/') {
                            continue;
                        }
                        let meta = entry.metadata();
                        let is_dir = meta.mode() == EntryMode::DIR || path.ends_with('/');
                        items.insert(
                            rel_trimmed.to_string(),
                            VfsMetadata {
                                name: rel_trimmed.to_string(),
                                is_dir,
                                size: if is_dir { 0 } else { meta.content_length() },
                                modified: meta.last_modified().map(|t| t.into()),
                            },
                        );
                    }
                }
                Err(e) if e.kind() == opendal::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        } else if items.is_empty() && norm != "/" {
            return Err(AclError::PermissionDenied(norm).into());
        }

        Ok(items.into_values().collect())
    }

    pub async fn open_streaming_reader(
        &self,
        user: &UserAccount,
        raw_path: &str,
        start_pos: u64,
        protocol: Protocol,
        remote_ip: &str,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Sync + Unpin>, VfsError> {
        use tokio_util::compat::FuturesAsyncReadCompatExt;

        let resolved = resolve_path(user, raw_path, Permission::Read)?;
        let meta = self.op.stat(&resolved.s3_key).await?;
        let size = meta.content_length();
        let start = start_pos.min(size);
        let reader = self.op.reader(&resolved.s3_key).await?;
        let stream = reader.into_futures_async_read(start..size).await?;

        self.db
            .write_audit(AuditEvent {
                protocol: protocol.as_str().to_string(),
                username: user.username.clone(),
                action: "download".to_string(),
                path: resolved.virtual_path,
                size_bytes: size.saturating_sub(start),
                status: "ok".to_string(),
                detail: resolved.s3_key,
                remote_ip: remote_ip.to_string(),
            })
            .await;

        Ok(Box::new(stream.compat()))
    }

    pub async fn open_reader(
        &self,
        user: &UserAccount,
        raw_path: &str,
    ) -> Result<(opendal::Reader, u64, String), VfsError> {
        let resolved = resolve_path(user, raw_path, Permission::Read)?;
        let meta = self.op.stat(&resolved.s3_key).await?;
        let reader = self.op.reader(&resolved.s3_key).await?;
        Ok((reader, meta.content_length(), resolved.s3_key))
    }

    pub async fn open_writer(
        &self,
        user: &UserAccount,
        raw_path: &str,
    ) -> Result<(opendal::Writer, String, String), VfsError> {
        let resolved = resolve_path(user, raw_path, Permission::Write)?;
        let writer = self.op.writer(&resolved.s3_key).await?;
        Ok((writer, resolved.virtual_path, resolved.s3_key))
    }

    pub async fn delete(
        &self,
        user: &UserAccount,
        raw_path: &str,
        protocol: Protocol,
        remote_ip: &str,
    ) -> Result<(), VfsError> {
        let resolved = resolve_path(user, raw_path, Permission::Delete)?;
        self.op.delete(&resolved.s3_key).await?;
        self.db
            .write_audit(AuditEvent {
                protocol: protocol.as_str().to_string(),
                username: user.username.clone(),
                action: "delete".to_string(),
                path: resolved.virtual_path,
                size_bytes: 0,
                status: "ok".to_string(),
                detail: resolved.s3_key,
                remote_ip: remote_ip.to_string(),
            })
            .await;
        Ok(())
    }

    pub async fn mkdir(&self, user: &UserAccount, raw_path: &str) -> Result<(), VfsError> {
        let resolved = resolve_path(user, raw_path, Permission::Mkdir)?;
        let dir_key = if resolved.s3_key.ends_with('/') {
            resolved.s3_key
        } else {
            format!("{}/", resolved.s3_key)
        };
        self.op.create_dir(&dir_key).await?;
        Ok(())
    }

    pub async fn rmdir(
        &self,
        user: &UserAccount,
        raw_path: &str,
        protocol: Protocol,
        remote_ip: &str,
    ) -> Result<(), VfsError> {
        let norm = normalize_virtual_path(raw_path);
        if norm == "/" {
            return Err(AclError::PermissionDenied("cannot remove root directory".into()).into());
        }

        let resolved = resolve_path(user, &norm, Permission::Delete)?;
        if resolved.virtual_path == resolved.mount_path
            || resolved.s3_key.is_empty()
            || resolved.s3_key.ends_with('/')
            || !virtual_mount_children(user, &norm).is_empty()
        {
            return Err(AclError::PermissionDenied(format!(
                "cannot remove mount point: {}",
                resolved.virtual_path
            ))
            .into());
        }

        let dir_key = format!("{}/", resolved.s3_key);
        let entries = self.peek_dir_entries(&dir_key, 2).await?;

        if entries.is_empty() {
            return Err(VfsError::NotFound(norm));
        }

        if entries.iter().any(|e| e.path() != dir_key) {
            return Err(VfsError::DirectoryNotEmpty(resolved.virtual_path));
        }

        self.op.delete(&dir_key).await?;
        self.db
            .write_audit(AuditEvent {
                protocol: protocol.as_str().to_string(),
                username: user.username.clone(),
                action: "rmdir".to_string(),
                path: resolved.virtual_path,
                size_bytes: 0,
                status: "ok".to_string(),
                detail: dir_key,
                remote_ip: remote_ip.to_string(),
            })
            .await;
        Ok(())
    }

    pub async fn rename(
        &self,
        user: &UserAccount,
        old_raw: &str,
        new_raw: &str,
        protocol: Protocol,
        remote_ip: &str,
    ) -> Result<(), VfsError> {
        let old_res = resolve_path(user, old_raw, Permission::Rename)?;
        let new_res = resolve_path(user, new_raw, Permission::Write)?;
        if old_res.mount_path != new_res.mount_path {
            return Err(AclError::PermissionDenied(format!(
                "cross-mount rename from {} to {} is not allowed",
                old_res.mount_path, new_res.mount_path
            ))
            .into());
        }

        let meta = self.op.stat(&old_res.s3_key).await?;
        if old_res.s3_key == new_res.s3_key {
            return Ok(());
        }

        let size = meta.content_length();
        if let Err(e) = self.op.copy(&old_res.s3_key, &new_res.s3_key).await {
            if e.kind() == opendal::ErrorKind::Unsupported {
                let data = self.op.read(&old_res.s3_key).await?;
                self.op.write(&new_res.s3_key, data).await?;
            } else {
                return Err(e.into());
            }
        }
        self.op.delete(&old_res.s3_key).await?;

        self.db
            .write_audit(AuditEvent {
                protocol: protocol.as_str().to_string(),
                username: user.username.clone(),
                action: "rename".to_string(),
                path: format!("{} -> {}", old_res.virtual_path, new_res.virtual_path),
                size_bytes: size,
                status: "ok".to_string(),
                detail: new_res.s3_key.clone(),
                remote_ip: remote_ip.to_string(),
            })
            .await;

        // Uniformly skip dotfiles, /.staging/, 0-byte probes, and temp suffixes (O1)
        if user.is_xshipping_managed() {
            // Hard-skip trigger_delivery_routes for managed_by='xshipping' (I1)
            self.schedule_xshipping_inbound_notify(
                user,
                &new_res.virtual_path,
                &new_res.s3_key,
                size,
            );
        } else if !is_ignorable_inbound_file(&new_res.virtual_path, size) {
            self.trigger_delivery_routes(user, &new_res.virtual_path, &new_res.s3_key)
                .await;
        }
        Ok(())
    }

    pub async fn on_file_uploaded(
        &self,
        user: &UserAccount,
        virtual_path: &str,
        s3_key: &str,
        size_bytes: u64,
        protocol: Protocol,
        remote_ip: &str,
    ) {
        self.db
            .write_audit(AuditEvent {
                protocol: protocol.as_str().to_string(),
                username: user.username.clone(),
                action: "upload".to_string(),
                path: virtual_path.to_string(),
                size_bytes,
                status: "ok".to_string(),
                detail: s3_key.to_string(),
                remote_ip: remote_ip.to_string(),
            })
            .await;

        if is_ignorable_inbound_file(virtual_path, size_bytes) {
            return;
        }

        if user.is_xshipping_managed() {
            // Hard-skip trigger_delivery_routes for managed_by='xshipping' (I1)
            self.schedule_xshipping_inbound_notify(user, virtual_path, s3_key, size_bytes);
            return;
        }

        self.trigger_delivery_routes(user, virtual_path, s3_key)
            .await;
    }

    async fn trigger_delivery_routes(&self, user: &UserAccount, virtual_path: &str, s3_key: &str) {
        if user.is_xshipping_managed() || is_reserved_xshipping_s3_prefix(s3_key) {
            return;
        }
        let filename = virtual_path
            .rsplit('/')
            .next()
            .unwrap_or(virtual_path)
            .to_string();

        let routes = match self.db.list_enabled_routes_for_user(&user.id).await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "failed to load delivery routes");
                return;
            }
        };

        let mut enqueued = false;
        for route in routes {
            let prefix = normalize_virtual_path(&route.source_path_prefix);
            let path_matches = prefix == "/"
                || virtual_path == prefix
                || virtual_path.starts_with(&format!("{prefix}/"));

            if !path_matches {
                continue;
            }
            if !glob_match(&route.filename_glob, &filename) {
                continue;
            }

            match self
                .db
                .enqueue_delivery_job(
                    Some(route.id.clone()),
                    &route.target_id,
                    s3_key,
                    &filename,
                    &route.target_subpath,
                )
                .await
            {
                Ok(job_id) => {
                    tracing::info!(
                        job_id,
                        route = %route.name,
                        s3_key,
                        "enqueued auto-delivery job"
                    );
                    enqueued = true;
                }
                Err(e) => {
                    tracing::error!(error = %e, route = %route.name, "failed to enqueue delivery job");
                }
            }
        }

        if enqueued {
            self.delivery_notify.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::models::PathRule;
    use std::collections::HashSet;

    fn test_vfs() -> (VirtualFs, UserAccount) {
        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let db = XsqldClient::new("http://127.0.0.1:1", "test-key", None).unwrap();
        let vfs = VirtualFs::new(op, db, Arc::new(Notify::new()));
        let user = UserAccount {
            id: "u1".into(),
            username: "alice".into(),
            enabled: true,
            allowed_protocols: HashSet::from([Protocol::Sftp, Protocol::Ftps]),
            password_hash: None,
            ssh_public_keys: vec![],
            allowed_ips: vec![],
            path_rules: vec![PathRule {
                virtual_path: "/inbox".into(),
                s3_prefix: "partners/alice/inbox".into(),
                permissions: HashSet::from([
                    Permission::List,
                    Permission::Read,
                    Permission::Write,
                    Permission::Delete,
                    Permission::Mkdir,
                ]),
            }],
            managed_by: "manual".into(),
            managed_env: None,
            external_binding_id: None,
            fencing_revision: 0,
        };
        (vfs, user)
    }

    #[tokio::test]
    async fn test_stat_and_rmdir_bounded_listing() {
        let (vfs, user) = test_vfs();

        // Missing directory -> stat and rmdir both return NotFound
        assert!(matches!(
            vfs.stat(&user, "/inbox/does_not_exist").await,
            Err(VfsError::NotFound(_))
        ));
        assert!(matches!(
            vfs.rmdir(&user, "/inbox/does_not_exist", Protocol::Sftp, "127.0.0.1")
                .await,
            Err(VfsError::NotFound(_))
        ));

        // Create empty directory -> stat sees dir, rmdir deletes it
        vfs.mkdir(&user, "/inbox/empty_dir").await.unwrap();
        let meta = vfs.stat(&user, "/inbox/empty_dir").await.unwrap();
        assert!(meta.is_dir);

        vfs.rmdir(&user, "/inbox/empty_dir", Protocol::Sftp, "127.0.0.1")
            .await
            .unwrap();
        assert!(matches!(
            vfs.stat(&user, "/inbox/empty_dir").await,
            Err(VfsError::NotFound(_))
        ));

        // Non-empty directory -> stat sees dir, rmdir returns DirectoryNotEmpty
        vfs.op
            .write("partners/alice/inbox/nonempty/a.txt", "hello")
            .await
            .unwrap();
        vfs.op
            .write("partners/alice/inbox/nonempty/b.txt", "world")
            .await
            .unwrap();
        let meta = vfs.stat(&user, "/inbox/nonempty").await.unwrap();
        assert!(meta.is_dir);
        assert!(matches!(
            vfs.rmdir(&user, "/inbox/nonempty", Protocol::Sftp, "127.0.0.1")
                .await,
            Err(VfsError::DirectoryNotEmpty(_))
        ));
    }

    #[test]
    fn test_is_ignorable_inbound_file_and_xshipping_key_parsing() {
        assert!(is_ignorable_inbound_file("/ack.xml", 0));
        assert!(is_ignorable_inbound_file("/.hidden.xml", 128));
        assert!(is_ignorable_inbound_file("/.staging/ack.xml", 128));
        assert!(is_ignorable_inbound_file("/sub/.staging/ack.xml", 128));
        assert!(is_ignorable_inbound_file("/.work/ack.xml", 128));
        assert!(is_ignorable_inbound_file("/sub/.hidden_dir/ack.xml", 128));
        assert!(is_ignorable_inbound_file("/ack.xml.tmp", 128));
        assert!(is_ignorable_inbound_file("/ack.xml.part", 128));
        assert!(is_ignorable_inbound_file("/ack.xml.filepart", 128));
        assert!(!is_ignorable_inbound_file("/ack_001.xml", 128));

        let parsed =
            parse_xshipping_inbox_s3_key("xshipping/staging/test/bind_1/inbox/ack_001.xml")
                .unwrap();
        assert_eq!(
            parsed,
            (
                "staging".to_string(),
                "test".to_string(),
                "bind_1".to_string(),
                "ack_001.xml".to_string()
            )
        );
        assert!(
            parse_xshipping_inbox_s3_key("xshipping/staging/test/bind_1/archive/a.xml").is_none()
        );
        assert!(parse_xshipping_inbox_s3_key("partners/alice/inbox/a.xml").is_none());
    }

    #[tokio::test]
    async fn test_xshipping_inbound_hook_skips_delivery_routes_and_notifies_xqueued() {
        use axum::{routing::post, Json, Router};
        use std::sync::Mutex;

        let captured: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_c = captured.clone();
        let app = Router::new().route(
            "/v1/queues/sftp-inbound/messages",
            post(move |Json(body): Json<serde_json::Value>| {
                let c = captured_c.clone();
                async move {
                    c.lock().unwrap().push(body);
                    Json(serde_json::json!({"messages": [{"id": "msg_1", "deduplicated": false}]}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        op.write(
            "xshipping/staging/test/bind_yodel/inbox/.ack.tmp",
            "<ack>OK</ack>",
        )
        .await
        .unwrap();
        let db = XsqldClient::new("http://127.0.0.1:1", "k", None).unwrap();
        let xs_cfg = XshippingConfig {
            xqueued_staging_url: Some(format!("http://{addr}")),
            xqueued_staging_token: Some("xq_stg_token_123456".into()),
            ..Default::default()
        };
        let notifier =
            XqueuedInboundNotifier::spawn_with_options(&xs_cfg, op.clone(), true).unwrap();
        let delivery_notify = Arc::new(Notify::new());
        let vfs = VirtualFs::new(op, db, delivery_notify).with_xqueued_notifier(Some(notifier));

        let managed_user = UserAccount {
            id: "u-xs".into(),
            username: "xs_stg_yodel".into(),
            enabled: true,
            allowed_protocols: HashSet::from([Protocol::Sftp, Protocol::Ftps]),
            password_hash: None,
            ssh_public_keys: vec![],
            allowed_ips: vec![],
            path_rules: vec![PathRule {
                virtual_path: "/".into(),
                s3_prefix: "xshipping/staging/test/bind_yodel/inbox/".into(),
                permissions: HashSet::from([
                    Permission::List,
                    Permission::Write,
                    Permission::Rename,
                ]),
            }],
            managed_by: "xshipping".into(),
            managed_env: Some("staging".into()),
            external_binding_id: Some("bind_yodel".into()),
            fencing_revision: 1,
        };

        // 1. Dotfile / temp upload must NOT notify xqueued
        vfs.on_file_uploaded(
            &managed_user,
            "/.ack.tmp",
            "xshipping/staging/test/bind_yodel/inbox/.ack.tmp",
            13,
            Protocol::Sftp,
            "1.2.3.4",
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(captured.lock().unwrap().is_empty());

        // 2. Rename to final file MUST notify xqueued with exact sftp_inbound_ack payload
        vfs.rename(
            &managed_user,
            "/.ack.tmp",
            "/ack_final.xml",
            Protocol::Sftp,
            "1.2.3.4",
        )
        .await
        .unwrap();

        for _ in 0..20 {
            if !captured.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let msgs = captured.lock().unwrap();
        assert_eq!(msgs.len(), 1);
        let msg_body = &msgs[0]["messages"][0]["body"];
        assert_eq!(msg_body["kind"], "sftp_inbound_ack");
        assert_eq!(msg_body["binding_id"], "bind_yodel");
        assert_eq!(msg_body["runtime_env"], "staging");
        assert_eq!(msg_body["env"], "test");
        assert_eq!(msg_body["key"], "ack_final.xml");
        assert_eq!(msg_body["filename"], "ack_final.xml");
        assert_eq!(msg_body["size_bytes"], 13);
        // Memory backend returns no S3 ETag -> must emit null (never synthetic sz...)
        assert!(msg_body["etag"].is_null());
        let dedup = msgs[0]["messages"][0]["dedup_id"].as_str().unwrap();
        let expected_kh = hex::encode(&Sha256::digest(b"ack_final.xml")[..8]);
        assert_eq!(dedup, format!("sftp_in:bind_yodel:{expected_kh}:sz13"));

        srv.abort();
    }

    #[test]
    fn test_build_xqueued_inbound_envelope_etag_null_and_key_hash_dedup_collision_free() {
        let job_a = InboundNotifyJob {
            runtime_env: "staging".into(),
            api_env: "test".into(),
            binding_id: "bind_yodel".into(),
            key: "ack_a.xml".into(),
            filename: "ack_a.xml".into(),
            s3_key: "xshipping/staging/test/bind_yodel/inbox/ack_a.xml".into(),
            size_bytes: 128,
        };
        let job_b = InboundNotifyJob {
            key: "ack_b.xml".into(),
            filename: "ack_b.xml".into(),
            s3_key: "xshipping/staging/test/bind_yodel/inbox/ack_b.xml".into(),
            ..job_a.clone()
        };

        // Identical real ETag on two different filenames must yield distinct dedup_ids
        let env_a = build_xqueued_inbound_envelope(&job_a, Some("\"deadbeef1234567890\""));
        let env_b = build_xqueued_inbound_envelope(&job_b, Some("\"deadbeef1234567890\""));
        assert_eq!(env_a["messages"][0]["body"]["etag"], "deadbeef1234567890");
        assert_ne!(
            env_a["messages"][0]["dedup_id"],
            env_b["messages"][0]["dedup_id"]
        );
        let kh_a = hex::encode(&Sha256::digest(b"ack_a.xml")[..8]);
        assert_eq!(
            env_a["messages"][0]["dedup_id"],
            format!("sftp_in:bind_yodel:{kh_a}:deadbeef12345678")
        );

        // Missing ETag must emit JSON null (not synthetic sz...) and still distinct dedup_ids
        let env_null_a = build_xqueued_inbound_envelope(&job_a, None);
        let env_null_b = build_xqueued_inbound_envelope(&job_b, None);
        assert!(env_null_a["messages"][0]["body"]["etag"].is_null());
        assert!(env_null_b["messages"][0]["body"]["etag"].is_null());
        assert_ne!(
            env_null_a["messages"][0]["dedup_id"],
            env_null_b["messages"][0]["dedup_id"]
        );
    }

    #[test]
    fn test_xqueued_url_and_queue_name_validation() {
        // Production allowlist (`allow_loopback_http = false`): strict region-less 32-hex project URL
        assert_eq!(
            validate_xqueued_url(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev",
                false
            ),
            Ok("https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev".to_string())
        );
        // Optional single trailing slash & explicit :443 & uppercase host normalize cleanly
        assert_eq!(
            validate_xqueued_url(
                "HTTPS://01A26047B84479899E3D02FD6F5B849F.QUEUES.XSQLD.DEV:443/",
                false
            ),
            Ok("https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev".to_string())
        );

        // Production MUST reject loopback & IP literals (no #[cfg(test)] bypass!)
        assert_eq!(
            validate_xqueued_url("http://127.0.0.1:18080", false),
            Err("non_https_url")
        );
        assert_eq!(
            validate_xqueued_url("https://127.0.0.1:443", false),
            Err("ip_literal_or_loopback_forbidden")
        );
        assert_eq!(
            validate_xqueued_url("https://localhost", false),
            Err("ip_literal_or_loopback_forbidden")
        );
        assert_eq!(
            validate_xqueued_url("https://[::1]", false),
            Err("ip_literal_or_loopback_forbidden")
        );
        // Explicit loopback test mode allows local mock servers
        assert_eq!(
            validate_xqueued_url("http://127.0.0.1:18080", true),
            Ok("http://127.0.0.1:18080".to_string())
        );

        // Legacy regional URL, bare host, non-queue xsqld.dev, untrusted 3rd-party host
        assert_eq!(
            validate_xqueued_url(
                "https://01a2521731ee7f76bf5613554d423dd0.eucentral.queues.xsqld.dev",
                false
            ),
            Err("legacy_regional_url")
        );
        assert_eq!(
            validate_xqueued_url("https://queues.xsqld.dev", false),
            Err("bare_xqueued_host")
        );
        assert_eq!(
            validate_xqueued_url("https://queues.ln.xsqld.dev", false),
            Err("bare_xqueued_host")
        );
        assert_eq!(
            validate_xqueued_url("https://01a26047b84479899e3d02fd6f5b849f.xsqld.dev", false),
            Err("non_queue_xsqld_host")
        );
        assert_eq!(
            validate_xqueued_url("https://console.xsqld.dev", false),
            Err("non_queue_xsqld_host")
        );
        assert_eq!(
            validate_xqueued_url("https://evil.example.com", false),
            Err("untrusted_xqueued_host")
        );

        // Non-32-hex project id, non-443 port, trailing dot, non-HTTPS, userinfo, path, double slash
        assert_eq!(
            validate_xqueued_url("https://shortid.queues.xsqld.dev", false),
            Err("invalid_project_id")
        );
        assert_eq!(
            validate_xqueued_url(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev:8443",
                false
            ),
            Err("non_standard_port")
        );
        assert_eq!(
            validate_xqueued_url(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev.",
                false
            ),
            Err("url_trailing_dot")
        );
        assert_eq!(
            validate_xqueued_url(
                "http://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev",
                false
            ),
            Err("non_https_url")
        );
        assert_eq!(
            validate_xqueued_url("ftp://127.0.0.1:8080", true),
            Err("non_https_url")
        );
        assert_eq!(
            validate_xqueued_url(
                "https://user:secret_pass@01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev",
                false
            ),
            Err("url_has_userinfo")
        );
        assert_eq!(
            validate_xqueued_url(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev/v1",
                false
            ),
            Err("url_has_path")
        );
        assert_eq!(
            validate_xqueued_url(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev//",
                false
            ),
            Err("url_has_path")
        );
        assert_eq!(
            inspect_xqueued_url_warning(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev"
            ),
            None
        );

        // Sanitized URL for logs must strip userinfo, path, query, fragment
        assert_eq!(
            sanitize_url_for_log(
                "https://user:secret_pass@01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev:8443/v1?token=abc#frag"
            ),
            "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev:8443"
        );
        assert_eq!(sanitize_url_for_log("not-a-valid-url"), "<invalid-url>");

        // Queue name spec: 1..=63 [a-z0-9][a-z0-9_-]*
        assert!(is_valid_xqueued_name("sftp-inbound"));
        assert!(is_valid_xqueued_name("0_queue-1"));
        assert!(!is_valid_xqueued_name(""));
        assert!(!is_valid_xqueued_name("-bad"));
        assert!(!is_valid_xqueued_name("Sftp-Inbound"));
        assert!(!is_valid_xqueued_name(&"a".repeat(64)));
    }

    #[test]
    fn test_xqueued_error_classification_and_retry_after() {
        let busy = parse_xqueued_error_body(
            r#"{"error":{"code":"unavailable","details":{"reason":"database_busy"},"message":"busy","request_id":"req_1"}}"#,
        );
        assert_eq!(busy.code.as_deref(), Some("unavailable"));
        assert_eq!(busy.reason.as_deref(), Some("database_busy"));
        assert_eq!(busy.request_id.as_deref(), Some("req_1"));
        assert_eq!(
            classify_xqueued_http_failure(StatusCode::SERVICE_UNAVAILABLE, &busy),
            XqueuedFailureKind::Retryable
        );

        // 503 schema_version must NOT retry
        let schema_v = parse_xqueued_error_body(
            r#"{"error":{"code":"unavailable","details":{"reason":"schema_version"},"message":"upgrade","request_id":"req_2"}}"#,
        );
        assert_eq!(
            classify_xqueued_http_failure(StatusCode::SERVICE_UNAVAILABLE, &schema_v),
            XqueuedFailureKind::Permanent
        );

        // 429 / 500 / 504 -> Retryable
        assert_eq!(
            classify_xqueued_http_failure(
                StatusCode::TOO_MANY_REQUESTS,
                &parse_xqueued_error_body("")
            ),
            XqueuedFailureKind::Retryable
        );
        assert_eq!(
            classify_xqueued_http_failure(
                StatusCode::INTERNAL_SERVER_ERROR,
                &parse_xqueued_error_body("")
            ),
            XqueuedFailureKind::Retryable
        );
        assert_eq!(
            classify_xqueued_http_failure(
                StatusCode::GATEWAY_TIMEOUT,
                &parse_xqueued_error_body("")
            ),
            XqueuedFailureKind::Retryable
        );

        // 400 bad_host / 401 / 403 wrong_project / 404 queue_not_found -> Permanent
        for st in [
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::PAYLOAD_TOO_LARGE,
        ] {
            assert_eq!(
                classify_xqueued_http_failure(st, &parse_xqueued_error_body("")),
                XqueuedFailureKind::Permanent
            );
        }

        // Retry-After parsing (seconds + RFC2822 + bounds)
        let now = DateTime::parse_from_rfc2822("Mon, 14 Dec 2026 05:00:00 GMT")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(parse_retry_after("0", now), Some(Duration::from_millis(50)));
        assert_eq!(parse_retry_after("2", now), Some(Duration::from_secs(2)));
        assert_eq!(parse_retry_after("120", now), Some(Duration::from_secs(5)));
        assert_eq!(
            parse_retry_after("Mon, 14 Dec 2026 05:00:03 GMT", now),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            parse_retry_after("Mon, 14 Dec 2026 05:05:00 GMT", now),
            Some(Duration::from_secs(5))
        );
        assert_eq!(parse_retry_after("not-a-date", now), None);
    }

    #[tokio::test]
    async fn test_xqueued_retries_transient_503_and_429_with_identical_dedup_id() {
        use axum::{http::HeaderValue, response::IntoResponse, routing::post, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;

        let attempts = Arc::new(AtomicUsize::new(0));
        let dedup_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let attempts_c = attempts.clone();
        let dedup_c = dedup_ids.clone();

        let app = Router::new().route(
            "/v1/queues/sftp-inbound/messages",
            post(move |Json(body): Json<serde_json::Value>| {
                let a = attempts_c.clone();
                let d = dedup_c.clone();
                async move {
                    let n = a.fetch_add(1, Ordering::SeqCst) + 1;
                    if let Some(did) = body["messages"][0]["dedup_id"].as_str() {
                        d.lock().unwrap().push(did.to_string());
                    }
                    if n == 1 {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({
                                "error": { "code": "unavailable", "details": { "reason": "database_busy" }, "request_id": "req_a1" }
                            })),
                        )
                            .into_response();
                    }
                    if n == 2 {
                        let mut resp = (
                            StatusCode::TOO_MANY_REQUESTS,
                            Json(serde_json::json!({
                                "error": { "code": "rate_limited", "request_id": "req_a2" }
                            })),
                        )
                            .into_response();
                        resp.headers_mut()
                            .insert(reqwest::header::RETRY_AFTER, HeaderValue::from_static("0"));
                        return resp;
                    }
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({"messages": [{"id": "msg_ok", "deduplicated": false}]})),
                    )
                        .into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let xs_cfg = XshippingConfig {
            xqueued_staging_url: Some(format!("http://{addr}")),
            xqueued_staging_token: Some("xq_stg_tok".into()),
            ..Default::default()
        };
        let notifier = XqueuedInboundNotifier::spawn_with_options(&xs_cfg, op, true).unwrap();
        notifier.try_enqueue(InboundNotifyJob {
            runtime_env: "staging".into(),
            api_env: "test".into(),
            binding_id: "bind_retry".into(),
            key: "ack_retry.xml".into(),
            filename: "ack_retry.xml".into(),
            s3_key: "xshipping/staging/test/bind_retry/inbox/ack_retry.xml".into(),
            size_bytes: 42,
        });

        for _ in 0..80 {
            if attempts.load(Ordering::SeqCst) >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        notifier.drain(Duration::from_secs(2)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        let ids = dedup_ids.lock().unwrap();
        assert_eq!(ids.len(), 3);
        assert_eq!(ids[0], ids[1]);
        assert_eq!(ids[1], ids[2]);

        // Retry intermediate failures MUST NOT pollute published_failed when final attempt succeeds!
        let snap = notifier.health_handle().snapshot_for_env("staging");
        assert_eq!(snap.published_ok, 1);
        assert_eq!(snap.published_failed, 0);
        assert_eq!(snap.in_flight, 0);
        assert!(snap.last_ok_at_ms.is_some());
        assert!(snap.last_error_at_ms.is_none());

        srv.abort();
    }

    #[tokio::test]
    async fn test_xqueued_does_not_retry_bad_host_or_schema_version() {
        use axum::{response::IntoResponse, routing::post, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let stg_hits = Arc::new(AtomicUsize::new(0));
        let prd_hits = Arc::new(AtomicUsize::new(0));
        let stg_c = stg_hits.clone();
        let prd_c = prd_hits.clone();

        let stg_app = Router::new().route(
            "/v1/queues/sftp-inbound/messages",
            post(move || {
                let c = stg_c.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": { "code": "bad_host", "message": "wrong host", "request_id": "req_bh" }
                        })),
                    )
                        .into_response()
                }
            }),
        );
        let prd_app = Router::new().route(
            "/v1/queues/sftp-inbound/messages",
            post(move || {
                let c = prd_c.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(serde_json::json!({
                            "error": { "code": "unavailable", "details": { "reason": "schema_version" }, "request_id": "req_sv" }
                        })),
                    )
                        .into_response()
                }
            }),
        );
        let l_stg = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_stg = l_stg.local_addr().unwrap();
        let l_prd = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_prd = l_prd.local_addr().unwrap();
        let s1 = tokio::spawn(async move {
            let _ = axum::serve(l_stg, stg_app).await;
        });
        let s2 = tokio::spawn(async move {
            let _ = axum::serve(l_prd, prd_app).await;
        });

        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let xs_cfg = XshippingConfig {
            xqueued_staging_url: Some(format!("http://{a_stg}")),
            xqueued_staging_token: Some("tok_s".into()),
            xqueued_prod_url: Some(format!("http://{a_prd}")),
            xqueued_prod_token: Some("tok_p".into()),
            ..Default::default()
        };
        let notifier = XqueuedInboundNotifier::spawn_with_options(&xs_cfg, op, true).unwrap();
        notifier.try_enqueue(InboundNotifyJob {
            runtime_env: "staging".into(),
            api_env: "test".into(),
            binding_id: "b1".into(),
            key: "a.xml".into(),
            filename: "a.xml".into(),
            s3_key: "xshipping/staging/test/b1/inbox/a.xml".into(),
            size_bytes: 10,
        });
        notifier.try_enqueue(InboundNotifyJob {
            runtime_env: "prod".into(),
            api_env: "live".into(),
            binding_id: "b2".into(),
            key: "b.xml".into(),
            filename: "b.xml".into(),
            s3_key: "xshipping/prod/live/b2/inbox/b.xml".into(),
            size_bytes: 10,
        });

        tokio::time::sleep(Duration::from_millis(600)).await;
        notifier.drain(Duration::from_secs(2)).await;
        assert_eq!(
            stg_hits.load(Ordering::SeqCst),
            1,
            "400 bad_host must not retry"
        );
        assert_eq!(
            prd_hits.load(Ordering::SeqCst),
            1,
            "503 schema_version must not retry"
        );
        let all_health = notifier.health_handle().snapshot_all();
        assert_eq!(all_health.staging.published_failed, 1);
        assert_eq!(all_health.staging.last_error_status, Some(400));
        assert_eq!(
            all_health.staging.last_error_code.as_deref(),
            Some("bad_host")
        );
        assert_eq!(all_health.prod.published_failed, 1);
        assert_eq!(all_health.prod.last_error_status, Some(503));
        assert_eq!(
            all_health.prod.last_error_code.as_deref(),
            Some("unavailable")
        );
        assert_eq!(
            all_health.prod.last_error_reason.as_deref(),
            Some("schema_version")
        );

        s1.abort();
        s2.abort();
    }

    #[tokio::test]
    async fn test_xqueued_slow_staging_does_not_block_prod() {
        use axum::{routing::post, Json, Router};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let prod_done = Arc::new(AtomicBool::new(false));
        let prod_done_c = prod_done.clone();
        let stg_entered = Arc::new(AtomicUsize::new(0));
        let stg_entered_c = stg_entered.clone();
        let stg_all_entered = Arc::new(Notify::new());
        let stg_all_entered_c = stg_all_entered.clone();
        let release_stg = Arc::new(Notify::new());
        let release_stg_c = release_stg.clone();

        let slow_stg = Router::new().route(
            "/v1/queues/sftp-inbound/messages",
            post(move || {
                let entered = stg_entered_c.clone();
                let all_entered = stg_all_entered_c.clone();
                let release = release_stg_c.clone();
                async move {
                    let count = entered.fetch_add(1, Ordering::SeqCst) + 1;
                    if count >= XQUEUED_MAX_IN_FLIGHT_PER_ENV {
                        all_entered.notify_waiters();
                    }
                    release.notified().await;
                    Json(serde_json::json!({"messages": [{"id": "m_stg", "deduplicated": false}]}))
                }
            }),
        );
        let fast_prd = Router::new().route(
            "/v1/queues/sftp-inbound/messages",
            post(move || {
                let done = prod_done_c.clone();
                async move {
                    done.store(true, Ordering::SeqCst);
                    Json(serde_json::json!({"messages": [{"id": "m_prd", "deduplicated": false}]}))
                }
            }),
        );

        let l_stg = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_stg = l_stg.local_addr().unwrap();
        let l_prd = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_prd = l_prd.local_addr().unwrap();
        let s1 = tokio::spawn(async move {
            let _ = axum::serve(l_stg, slow_stg).await;
        });
        let s2 = tokio::spawn(async move {
            let _ = axum::serve(l_prd, fast_prd).await;
        });

        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let xs_cfg = XshippingConfig {
            xqueued_staging_url: Some(format!("http://{a_stg}")),
            xqueued_staging_token: Some("tok_s".into()),
            xqueued_prod_url: Some(format!("http://{a_prd}")),
            xqueued_prod_token: Some("tok_p".into()),
            ..Default::default()
        };
        let notifier = XqueuedInboundNotifier::spawn_with_options(&xs_cfg, op, true).unwrap();

        // Saturate ALL staging worker permits (4 in-flight + 1 queued) before enqueuing prod
        for i in 0..=XQUEUED_MAX_IN_FLIGHT_PER_ENV {
            notifier.try_enqueue(InboundNotifyJob {
                runtime_env: "staging".into(),
                api_env: "test".into(),
                binding_id: "b_stg".into(),
                key: format!("slow_{i}.xml"),
                filename: format!("slow_{i}.xml"),
                s3_key: format!("xshipping/staging/test/b_stg/inbox/slow_{i}.xml"),
                size_bytes: 10,
            });
        }

        // Wait until all 4 staging permits are actively blocked in-flight
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let notified = stg_all_entered.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if stg_entered.load(Ordering::SeqCst) >= XQUEUED_MAX_IN_FLIGHT_PER_ENV {
                    break;
                }
                notified.await;
            }
        })
        .await
        .expect("staging workers should saturate all 4 in-flight permits");

        let started = std::time::Instant::now();
        notifier.try_enqueue(InboundNotifyJob {
            runtime_env: "prod".into(),
            api_env: "live".into(),
            binding_id: "b_prd".into(),
            key: "fast.xml".into(),
            filename: "fast.xml".into(),
            s3_key: "xshipping/prod/live/b_prd/inbox/fast.xml".into(),
            size_bytes: 10,
        });

        for _ in 0..30 {
            if prod_done.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            prod_done.load(Ordering::SeqCst),
            "prod must complete immediately even when staging is 100% saturated"
        );
        assert_eq!(
            stg_entered.load(Ordering::SeqCst),
            XQUEUED_MAX_IN_FLIGHT_PER_ENV,
            "all 4 staging permits should still be saturated while prod finishes"
        );
        assert!(
            started.elapsed() < Duration::from_millis(600),
            "prod notification was blocked by saturated staging (elapsed={:?})",
            started.elapsed()
        );

        release_stg.notify_waiters();
        s1.abort();
        s2.abort();
    }

    #[test]
    fn test_parse_retry_after_http_date_preserves_subsecond_precision() {
        let now = DateTime::parse_from_rfc3339("2026-12-14T00:00:00.250Z")
            .unwrap()
            .with_timezone(&Utc);
        let parsed = parse_retry_after("Mon, 14 Dec 2026 00:00:02 GMT", now).unwrap();
        assert_eq!(parsed, Duration::from_millis(1750));

        // Slightly in the future (< 1s) should preserve exact sub-second value (>= 100ms floor)
        let now_close = DateTime::parse_from_rfc3339("2026-12-14T00:00:01.400Z")
            .unwrap()
            .with_timezone(&Utc);
        let parsed_close = parse_retry_after("Mon, 14 Dec 2026 00:00:02 GMT", now_close).unwrap();
        assert_eq!(parsed_close, Duration::from_millis(600));

        // Past HTTP-date clamps to 100ms minimum floor
        let now_past = DateTime::parse_from_rfc3339("2026-12-14T00:00:05.000Z")
            .unwrap()
            .with_timezone(&Utc);
        let parsed_past = parse_retry_after("Mon, 14 Dec 2026 00:00:02 GMT", now_past).unwrap();
        assert_eq!(parsed_past, XQUEUED_RETRY_AFTER_MIN);
    }

    #[tokio::test]
    async fn test_xqueued_cross_env_collision_fails_closed_before_per_env_degradation() {
        let op = Operator::new(opendal::services::Memory::default()).unwrap();

        // 1. Token collision MUST fail closed even when staging URL is invalid or missing!
        let cfg_tok = XshippingConfig {
            xqueued_staging_url: Some("https://invalid-legacy.eucentral.queues.xsqld.dev".into()),
            xqueued_staging_token: Some("shared_secret_token_xyz".into()),
            xqueued_prod_url: Some(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev".into(),
            ),
            xqueued_prod_token: Some("shared_secret_token_xyz".into()),
            ..Default::default()
        };
        assert!(
            XqueuedInboundNotifier::spawn(&cfg_tok, op.clone()).is_err(),
            "identical staging/prod tokens must fail closed before per-env degradation"
        );

        let cfg_tok_missing_url = XshippingConfig {
            xqueued_staging_url: None,
            xqueued_staging_token: Some("shared_secret_token_xyz".into()),
            xqueued_prod_url: Some(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev".into(),
            ),
            xqueued_prod_token: Some("shared_secret_token_xyz".into()),
            ..Default::default()
        };
        assert!(XqueuedInboundNotifier::spawn(&cfg_tok_missing_url, op.clone()).is_err());

        // 2. Normalized URL collision (case + :443 + trailing slash) MUST fail closed
        let cfg_url = XshippingConfig {
            xqueued_staging_url: Some(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev".into(),
            ),
            xqueued_staging_token: Some("tok_staging_unique".into()),
            xqueued_prod_url: Some(
                "HTTPS://01A26047B84479899E3D02FD6F5B849F.QUEUES.XSQLD.DEV:443/".into(),
            ),
            xqueued_prod_token: Some("tok_prod_unique".into()),
            ..Default::default()
        };
        assert!(
            XqueuedInboundNotifier::spawn(&cfg_url, op).is_err(),
            "equivalent staging/prod URLs must fail closed"
        );
    }

    #[tokio::test]
    async fn test_xqueued_single_env_invalid_preserves_disabled_reason_and_priority() {
        let op = Operator::new(opendal::services::Memory::default()).unwrap();

        // Single-env staging with legacy URL + invalid queue -> invalid_url wins over invalid_queue_name,
        // and prod remains unconfigured (configured=false, disabled_reason=None).
        let cfg = XshippingConfig {
            xqueued_staging_url: Some(
                "https://01a2521731ee7f76bf5613554d423dd0.eucentral.queues.xsqld.dev".into(),
            ),
            xqueued_staging_token: Some("tok_stg".into()),
            xqueued_inbound_queue: "Bad Queue!".into(),
            ..Default::default()
        };
        let notifier = XqueuedInboundNotifier::spawn(&cfg, op.clone()).unwrap();
        let all = notifier.health_handle().snapshot_all();
        assert!(all.staging.configured);
        assert!(!all.staging.enabled);
        assert_eq!(all.staging.disabled_reason, Some("legacy_regional_url"));
        assert!(!all.prod.configured);
        assert!(!all.prod.enabled);
        assert_eq!(all.prod.disabled_reason, None);

        // Valid URL + invalid queue containing secret-like string -> disabled_reason = invalid_queue_name
        // and queue display MUST be strictly "<invalid>" (never reflecting any bytes of raw queue string!)
        let cfg_q = XshippingConfig {
            xqueued_staging_url: Some(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev".into(),
            ),
            xqueued_staging_token: Some("tok_stg".into()),
            xqueued_inbound_queue: "https://user:super_secret_paste@evil.example/q".into(),
            ..Default::default()
        };
        let n_q = XqueuedInboundNotifier::spawn(&cfg_q, op.clone()).unwrap();
        let all_q = n_q.health_handle().snapshot_all();
        assert_eq!(all_q.queue, "<invalid>");
        assert_eq!(all_q.staging.queue, "<invalid>");
        assert_eq!(all_q.prod.queue, "<invalid>");
        assert!(all_q.staging.configured);
        assert!(!all_q.staging.enabled);
        assert_eq!(all_q.staging.disabled_reason, Some("invalid_queue_name"));

        // Missing token -> missing_token
        let cfg_mt = XshippingConfig {
            xqueued_prod_url: Some(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev".into(),
            ),
            ..Default::default()
        };
        let n_mt = XqueuedInboundNotifier::spawn(&cfg_mt, op).unwrap();
        let prd_mt = n_mt.health_handle().snapshot_for_env("production");
        assert!(prd_mt.configured);
        assert!(!prd_mt.enabled);
        assert_eq!(prd_mt.disabled_reason, Some("missing_token"));
    }

    #[test]
    fn test_xqueued_target_debug_redacts_token_and_config_zeroize() {
        let target = XqueuedTarget {
            env_label: "staging",
            url: "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev".into(),
            token: Zeroizing::new("super_secret_token_999".into()),
        };
        let dbg = format!("{target:?}");
        assert!(!dbg.contains("super_secret_token_999"));
        assert!(dbg.contains("<redacted>"));

        let mut cfg = XshippingConfig {
            staging_token: Some("stg_secret".into()),
            staging_token_next: Some("stg_next_secret".into()),
            prod_token: Some("prd_secret".into()),
            prod_token_next: Some("prd_next_secret".into()),
            xqueued_staging_token: Some("xq_stg_secret".into()),
            xqueued_prod_token: Some("xq_prd_secret".into()),
            ..Default::default()
        };
        let cfg_dbg = format!("{cfg:?}");
        for leak in [
            "stg_secret",
            "stg_next_secret",
            "prd_secret",
            "prd_next_secret",
            "xq_stg_secret",
            "xq_prd_secret",
        ] {
            assert!(
                !cfg_dbg.contains(leak),
                "XshippingConfig Debug leaked {leak}"
            );
        }
        assert!(cfg_dbg.contains("<redacted>"));

        cfg.zeroize_secrets();
        assert!(cfg.staging_token.is_none());
        assert!(cfg.staging_token_next.is_none());
        assert!(cfg.prod_token.is_none());
        assert!(cfg.prod_token_next.is_none());
        assert!(cfg.xqueued_staging_token.is_none());
        assert!(cfg.xqueued_prod_token.is_none());
    }

    #[tokio::test]
    async fn test_xqueued_drain_flushes_buffered_cancels_retry_sleep_and_sanitizes_telemetry() {
        use axum::{http::HeaderValue, response::IntoResponse, routing::post, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let ok_hits = Arc::new(AtomicUsize::new(0));
        let ok_hits_c = ok_hits.clone();
        let retry_hits = Arc::new(AtomicUsize::new(0));
        let retry_hits_c = retry_hits.clone();
        let retry_entered = Arc::new(Notify::new());
        let retry_entered_c = retry_entered.clone();

        // Staging returns 429 Retry-After: 5s with unsanitized reason containing spaces/quotes
        let stg_app = Router::new().route(
            "/v1/queues/sftp-inbound/messages",
            post(move || {
                let hits = retry_hits_c.clone();
                let entered = retry_entered_c.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    // notify_one stores a permit even if called before notified().await (zero lost-wakeup flake)
                    entered.notify_one();
                    let mut resp = (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(serde_json::json!({
                            "error": {
                                "code": "rate_limited!!bad",
                                "details": { "reason": "burst limit; secret=abc" }
                            }
                        })),
                    )
                        .into_response();
                    resp.headers_mut()
                        .insert(reqwest::header::RETRY_AFTER, HeaderValue::from_static("5"));
                    resp
                }
            }),
        );
        // Prod accepts cleanly after 40ms
        let prd_app = Router::new().route(
            "/v1/queues/sftp-inbound/messages",
            post(move || {
                let hits = ok_hits_c.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    hits.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({"messages": [{"id": "m_ok", "deduplicated": false}]}))
                }
            }),
        );

        let l_stg = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_stg = l_stg.local_addr().unwrap();
        let l_prd = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_prd = l_prd.local_addr().unwrap();
        let s1 = tokio::spawn(async move {
            let _ = axum::serve(l_stg, stg_app).await;
        });
        let s2 = tokio::spawn(async move {
            let _ = axum::serve(l_prd, prd_app).await;
        });

        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let xs_cfg = XshippingConfig {
            xqueued_staging_url: Some(format!("http://{a_stg}")),
            xqueued_staging_token: Some("tok_s".into()),
            xqueued_prod_url: Some(format!("http://{a_prd}")),
            xqueued_prod_token: Some("tok_p".into()),
            ..Default::default()
        };
        let notifier = XqueuedInboundNotifier::spawn_with_options(&xs_cfg, op, true).unwrap();
        // Clone notifier (simulating VirtualFs clones) to prove drain() still closes channel cleanly!
        let _cloned_notifier = notifier.clone();

        notifier.try_enqueue(InboundNotifyJob {
            runtime_env: "staging".into(),
            api_env: "test".into(),
            binding_id: "b_stg".into(),
            key: "retry_sleep.xml".into(),
            filename: "retry_sleep.xml".into(),
            s3_key: "xshipping/staging/test/b_stg/inbox/retry_sleep.xml".into(),
            size_bytes: 10,
        });
        tokio::time::timeout(Duration::from_secs(2), retry_entered.notified())
            .await
            .unwrap();
        // Give staging worker a moment to read response and enter the 5s Retry-After sleep_or_drain
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Enqueue 6 prod notifications (> XQUEUED_MAX_IN_FLIGHT_PER_ENV=4) to exercise full JoinSet
        // concurrency + buffered queue flushing during drain().
        for i in 0..6 {
            notifier.try_enqueue(InboundNotifyJob {
                runtime_env: "prod".into(),
                api_env: "live".into(),
                binding_id: "b_prd".into(),
                key: format!("ack_{i}.xml"),
                filename: format!("ack_{i}.xml"),
                s3_key: format!("xshipping/prod/live/b_prd/inbox/ack_{i}.xml"),
                size_bytes: 10,
            });
        }

        let t0 = std::time::Instant::now();
        notifier.drain(Duration::from_secs(3)).await;
        let elapsed = t0.elapsed();

        assert!(
            elapsed < Duration::from_secs(1),
            "drain must cancel 5s retry sleep immediately and flush prod cleanly (elapsed={elapsed:?})"
        );
        assert_eq!(
            ok_hits.load(Ordering::SeqCst),
            6,
            "all 6 buffered prod jobs (>4 concurrency) must flush during drain"
        );
        assert_eq!(
            retry_hits.load(Ordering::SeqCst),
            1,
            "staging retry sleep must be cancelled during drain"
        );

        let all = notifier.health_handle().snapshot_all();
        assert_eq!(all.prod.published_ok, 6);
        assert_eq!(all.prod.published_failed, 0);
        assert_eq!(all.prod.in_flight, 0);
        assert_eq!(all.staging.published_failed, 1);
        assert_eq!(all.staging.in_flight, 0);
        assert_eq!(all.staging.last_error_status, Some(429));
        // Strict whole-string allowlist: malformed upstream code becomes "unclassified", arbitrary reason dropped
        assert_eq!(all.staging.last_error_code.as_deref(), Some("unclassified"));
        assert_eq!(all.staging.last_error_reason, None);

        // Enqueueing after drain closes channel must NOT increment dropped_full
        notifier.try_enqueue(InboundNotifyJob {
            runtime_env: "prod".into(),
            api_env: "live".into(),
            binding_id: "b_prd".into(),
            key: "late.xml".into(),
            filename: "late.xml".into(),
            s3_key: "xshipping/prod/live/b_prd/inbox/late.xml".into(),
            size_bytes: 10,
        });
        assert_eq!(
            notifier
                .health_handle()
                .snapshot_for_env("prod")
                .dropped_full,
            0
        );

        s1.abort();
        s2.abort();
    }

    #[tokio::test]
    async fn test_xqueued_drain_timeout_aborts_slow_worker_and_resets_in_flight() {
        use axum::{routing::post, Json, Router};

        let entered = Arc::new(Notify::new());
        let entered_c = entered.clone();
        let slow_app = Router::new().route(
            "/v1/queues/sftp-inbound/messages",
            post(move || {
                let n = entered_c.clone();
                async move {
                    n.notify_one();
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Json(serde_json::json!({"messages": [{"id": "m_slow", "deduplicated": false}]}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, slow_app).await;
        });

        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let xs_cfg = XshippingConfig {
            xqueued_staging_url: Some(format!("http://{addr}")),
            xqueued_staging_token: Some("tok_slow".into()),
            ..Default::default()
        };
        let notifier = XqueuedInboundNotifier::spawn_with_options(&xs_cfg, op, true).unwrap();
        notifier.try_enqueue(InboundNotifyJob {
            runtime_env: "staging".into(),
            api_env: "test".into(),
            binding_id: "b_slow".into(),
            key: "slow.xml".into(),
            filename: "slow.xml".into(),
            s3_key: "xshipping/staging/test/b_slow/inbox/slow.xml".into(),
            size_bytes: 10,
        });
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        assert_eq!(
            notifier
                .health_handle()
                .snapshot_for_env("staging")
                .in_flight,
            1
        );

        let t0 = std::time::Instant::now();
        notifier.drain(Duration::from_millis(120)).await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "drain timeout must abort slow worker promptly (elapsed={elapsed:?})"
        );
        assert_eq!(
            notifier
                .health_handle()
                .snapshot_for_env("staging")
                .in_flight,
            0,
            "InFlightGuard must drop and reset in_flight to 0 after drain abort"
        );

        srv.abort();
    }
}
