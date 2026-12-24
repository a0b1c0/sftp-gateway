use crate::auth::AuthService;
use crate::server::xshipping_api::{build_xshipping_router, XshippingApiState};
use crate::storage::vfs::XqueuedHealthHandle;
use anyhow::{anyhow, Context, Result};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{AUTHORIZATION, CONNECTION};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Version};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::{NaiveDate, TimeZone, Utc};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use rustls::ServerConfig;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::{timeout, Duration, Instant};
use tokio_rustls::TlsAcceptor;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_INTERNAL_HTTPS_CONNS: usize = 128;
const MAX_OVERLOAD_CONNS: usize = 32;
const OVERLOAD_TLS_TIMEOUT: Duration = Duration::from_secs(3);
const OVERLOAD_CONN_TIMEOUT: Duration = Duration::from_secs(5);
const SOFT_DRAIN_WINDOW: Duration = Duration::from_secs(3);
const SOFT_DRAIN_CONN_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_RELOAD_BODY_BYTES: usize = 4 * 1024;
pub const DEFAULT_GRACEFUL_DRAIN_SECS: u64 = 55;
pub const MAX_GRACEFUL_DRAIN_SECS: u64 = 55;

/// Extension injected on connections accepted via the 32-slot overload responder pool
/// so auth middleware still runs first (404/401 for unauth, pass-through for admin reload/restart,
/// and retryable 503 GATEWAY_DRAINING for authenticated Xshipping traffic).
#[derive(Clone, Copy, Debug)]
pub struct ConnectionOverloaded(pub bool);

/// Extension injected on short-lived soft-drain / overload connections so the middleware can
/// trigger `conn.graceful_shutdown()` right after returning a 503 JSON response (clean H2 GOAWAY
/// without prematurely cutting off stream 1 before headers are read).
#[derive(Clone)]
pub struct CloseAfterReply(pub Arc<Notify>);

#[derive(Debug, Clone, Serialize)]
pub struct RuntimePorts {
    pub sftp_enabled: bool,
    pub sftp_port: u16,
    pub ftp_enabled: bool,
    pub ftp_port: u16,
    pub pasv_start: u16,
    pub pasv_end: u16,
    pub reload_port: u16,
}

/// Derive a deterministic reload bearer token from APP_MASTER_KEY.
/// Matches the Cloudflare Worker side: SHA-256("sftp-gateway-reload-v1:" + APP_MASTER_KEY).
pub fn derive_reload_token(master_key_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sftp-gateway-reload-v1:");
    hasher.update(master_key_hex.trim().as_bytes());
    hex::encode(hasher.finalize())
}

pub(crate) fn parse_pem_blocks(pem_text: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut current_label: Option<String> = None;
    let mut b64_buf = String::new();

    for raw_line in pem_text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                current_label = Some(label.trim().to_string());
                b64_buf.clear();
            }
        } else if line.starts_with("-----END ") {
            if let Some(label) = current_label.take() {
                let der = B64
                    .decode(b64_buf.as_bytes())
                    .with_context(|| format!("invalid base64 in PEM block {label}"))?;
                out.push((label, der));
                b64_buf.clear();
            }
        } else if current_label.is_some() && !line.is_empty() {
            b64_buf.push_str(line);
        }
    }
    Ok(out)
}

fn load_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor> {
    let cert_pem = fs::read_to_string(Path::new(cert_path))
        .with_context(|| format!("failed to read reload TLS cert: {cert_path}"))?;
    let key_pem = fs::read_to_string(Path::new(key_path))
        .with_context(|| format!("failed to read reload TLS key: {key_path}"))?;

    let certs: Vec<CertificateDer<'static>> = parse_pem_blocks(&cert_pem)?
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        return Err(anyhow!("no CERTIFICATE blocks found in {cert_path}"));
    }

    let key = parse_pem_blocks(&key_pem)?
        .into_iter()
        .find_map(|(label, der)| match label.as_str() {
            "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
            _ => None,
        })
        .ok_or_else(|| anyhow!("no supported private key found in {key_path}"))?;

    let mut tls_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("failed to build rustls ServerConfig for :8443 server")?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(TlsAcceptor::from(Arc::new(tls_cfg)))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug, Clone, Default)]
pub struct GatewayRuntimeMeta {
    pub started_at_ms: i64,
    pub passive_host: String,
    pub ftps_cert_subject: Option<String>,
    pub ftps_cert_not_after_ms: Option<i64>,
}

/// Minimal, bounds-checked ASN.1 DER TLV reader (no unsafe, no external crates).
fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = data.first()?;
    let &len_byte = data.get(1)?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..num_octets {
            let b = *data.get(2 + i)?;
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_octets)
    };
    let end = header_len.checked_add(len)?;
    let value = data.get(header_len..end)?;
    let rest = data.get(end..)?;
    Some((tag, value, rest))
}

fn parse_asn1_time_ms(tag: u8, bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || *bytes.last()? != b'Z' {
        return None;
    }
    if !bytes[..bytes.len() - 1].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let (year, rest) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280: 00-49 -> 2000-2049, 50-99 -> 1950-1999)
        0x17 => {
            if s.len() != 13 {
                return None;
            }
            let yy: i32 = s.get(0..2)?.parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, s.get(2..12)?)
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 => {
            if s.len() != 15 {
                return None;
            }
            let year: i32 = s.get(0..4)?.parse().ok()?;
            (year, s.get(4..14)?)
        }
        _ => return None,
    };
    let month: u32 = rest.get(0..2)?.parse().ok()?;
    let day: u32 = rest.get(2..4)?.parse().ok()?;
    let hour: u32 = rest.get(4..6)?.parse().ok()?;
    let min: u32 = rest.get(6..8)?.parse().ok()?;
    let sec: u32 = rest.get(8..10)?.parse().ok()?;
    let naive = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, min, sec)?;
    Some(Utc.from_utc_datetime(&naive).timestamp_millis())
}

fn extract_cn_from_name(mut name_der: &[u8]) -> Option<String> {
    // OID 2.5.4.3 (commonName) = 55 04 03
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    while !name_der.is_empty() {
        let (rdn_tag, mut rdn_val, rest) = read_der_tlv(name_der)?;
        name_der = rest;
        if rdn_tag != 0x31 {
            continue;
        }
        while !rdn_val.is_empty() {
            let (atv_tag, atv_val, rdn_rest) = read_der_tlv(rdn_val)?;
            rdn_val = rdn_rest;
            if atv_tag != 0x30 {
                continue;
            }
            let (oid_tag, oid_val, after_oid) = read_der_tlv(atv_val)?;
            if oid_tag == 0x06 && oid_val == OID_CN {
                let (str_tag, str_val, _) = read_der_tlv(after_oid)?;
                // UTF8String (0x0C), PrintableString (0x13), IA5String (0x16), TeletexString (0x14)
                if matches!(str_tag, 0x0C | 0x13 | 0x14 | 0x16) {
                    if let Ok(cn) = std::str::from_utf8(str_val) {
                        let trimmed = cn.trim();
                        if !trimmed.is_empty() {
                            return Some(trimmed.chars().take(128).collect());
                        }
                    }
                }
            }
        }
    }
    None
}

/// Extract `(subject_cn, not_after_ms)` from an X.509 certificate DER payload.
/// Returns `(None, None)` cleanly on malformed DER without panicking.
pub fn parse_leaf_cert_meta(der: &[u8]) -> (Option<String>, Option<i64>) {
    let Some((0x30, cert_seq, _)) = read_der_tlv(der) else {
        return (None, None);
    };
    let Some((0x30, mut tbs, _)) = read_der_tlv(cert_seq) else {
        return (None, None);
    };
    // Optional [0] EXPLICIT version (tag 0xA0)
    if let Some((0xA0, _, rest)) = read_der_tlv(tbs) {
        tbs = rest;
    }
    // Skip serialNumber, signature AlgorithmIdentifier, issuer Name
    for _ in 0..3 {
        let Some((_, _, rest)) = read_der_tlv(tbs) else {
            return (None, None);
        };
        tbs = rest;
    }
    // Validity SEQUENCE { notBefore, notAfter }
    let Some((0x30, validity_seq, after_validity)) = read_der_tlv(tbs) else {
        return (None, None);
    };
    let not_after_ms = read_der_tlv(validity_seq)
        .and_then(|(_, _, after_nb)| read_der_tlv(after_nb))
        .and_then(|(tag, val, _)| parse_asn1_time_ms(tag, val));

    // Subject Name SEQUENCE
    let subject_cn = read_der_tlv(after_validity)
        .filter(|(tag, _, _)| *tag == 0x30)
        .and_then(|(_, subj_val, _)| extract_cn_from_name(subj_val));

    (subject_cn, not_after_ms)
}

#[derive(Clone)]
struct ReloadState {
    expected_token: Arc<String>,
    auth: AuthService,
    shutdown_tx: watch::Sender<bool>,
    ports: Arc<RuntimePorts>,
    ready: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    protocol_active_conns: Arc<AtomicUsize>,
    drain_timeout_secs: u64,
    xqueued_health: XqueuedHealthHandle,
    xshipping_state: Arc<XshippingApiState>,
    runtime_meta: Arc<GatewayRuntimeMeta>,
}

impl ReloadState {
    fn verify_bearer(&self, headers: &HeaderMap) -> bool {
        let token = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| raw.strip_prefix("Bearer "))
            .map(str::trim)
            .unwrap_or("");
        !token.is_empty() && constant_time_eq(token.as_bytes(), self.expected_token.as_bytes())
    }
}

/// Pre-body authentication middleware for `/internal/reload` and `/internal/restart`.
/// Rejects unauthenticated requests at header stage without reading any body bytes
/// and without ever mutating `ip_bans`.
async fn require_reload_bearer_pre_body(
    State(state): State<ReloadState>,
    req: Request,
    next: Next,
) -> Response {
    if !state.verify_bearer(req.headers()) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not_found" })),
        )
            .into_response();
    }
    next.run(req).await
}

/// Zero-I/O, zero-secret operational status snapshot for the Admin Console (`GET /internal/status`).
/// Does NOT hit XSQLD or S3; safe for periodic UI polling. Always returns HTTP 200 when authenticated
/// (surfacing `ready` and `draining` booleans explicitly).
async fn handle_status(State(state): State<ReloadState>, headers: HeaderMap) -> Response {
    if !state.verify_bearer(&headers) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not_found" })),
        )
            .into_response();
    }
    let now_ms = Utc::now().timestamp_millis();
    let started_at_ms = state.runtime_meta.started_at_ms;
    let uptime_secs = if started_at_ms > 0 && now_ms >= started_at_ms {
        ((now_ms - started_at_ms) / 1000) as u64
    } else {
        0
    };
    let (cached_users, cached_bans) = state.auth.cache_counts();
    let https_active = state.active_conns.load(Ordering::Acquire);
    let protocol_active = state.protocol_active_conns.load(Ordering::Acquire);
    let xs = state.xshipping_state.runtime_snapshot();
    let primary_ssh_fp = xs.self_host_key_fingerprints.first().cloned();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "ready": state.ready.load(Ordering::Acquire),
            "draining": state.draining.load(Ordering::Acquire),
            "started_at_ms": started_at_ms,
            "uptime_secs": uptime_secs,
            "drain_timeout_secs": state.drain_timeout_secs,
            "ports": *state.ports,
            "passive_host": state.runtime_meta.passive_host,
            "cache": {
                "users": cached_users,
                "bans": cached_bans,
            },
            "connections": {
                "https_active": https_active,
                "protocol_active": protocol_active,
            },
            "security": {
                "sftp_host_key_sha256": primary_ssh_fp,
                "ftps_cert_subject": state.runtime_meta.ftps_cert_subject,
                "ftps_cert_not_after_ms": state.runtime_meta.ftps_cert_not_after_ms,
                "self_ips_count": xs.self_ips_count,
                "self_tls_cert_guard": xs.self_tls_cert_guard,
                "sandbox_hosts_count": xs.sandbox_hosts_count,
                "plaintext_ftp_allowlist_count": xs.plaintext_ftp_allowlist_count,
                "egress_proxy_allowlist_count": xs.egress_proxy_allowlist_count,
            },
            "xshipping": {
                "staging_enabled": xs.staging_enabled,
                "prod_enabled": xs.prod_enabled,
                "memory_used_bytes": xs.memory_used_bytes,
                "memory_budget_bytes": xs.memory_budget_bytes,
                "pools": {
                    "prod": { "in_use": xs.prod_in_use, "capacity": xs.prod_capacity },
                    "staging": { "in_use": xs.staging_in_use, "capacity": xs.staging_capacity },
                    "prod_ctrl": { "in_use": xs.prod_ctrl_in_use, "capacity": xs.prod_ctrl_capacity },
                    "staging_ctrl": { "in_use": xs.staging_ctrl_in_use, "capacity": xs.staging_ctrl_capacity },
                    "cpu": { "in_use": xs.cpu_in_use, "capacity": xs.cpu_capacity },
                },
            },
            "xqueued": state.xqueued_health.snapshot_all(),
        })),
    )
        .into_response()
}

async fn handle_reload(State(state): State<ReloadState>, headers: HeaderMap) -> Response {
    // Authenticate BEFORE exposing endpoint existence; NEVER touch ip_bans on :8443 (F2)
    if !state.verify_bearer(&headers) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not_found" })),
        )
            .into_response();
    }
    if state.draining.load(Ordering::Acquire) {
        tracing::warn!("rejected /internal/reload because old gateway process is draining");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "gateway_draining" })),
        )
            .into_response();
    }
    if !state.ready.load(Ordering::Acquire) {
        tracing::warn!("rejected /internal/reload because gateway is not ready yet");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "service_not_ready" })),
        )
            .into_response();
    }
    match state.auth.reload_from_db().await {
        Ok((users, bans)) => {
            tracing::info!(users, bans, "reloaded auth cache via webhook");
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "users": users,
                    "bans": bans,
                    "ports": *state.ports,
                    "xqueued": state.xqueued_health.snapshot_all(),
                })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "reload webhook failed to refresh from xsqld");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "reload_failed" })),
            )
                .into_response()
        }
    }
}

async fn handle_restart(State(state): State<ReloadState>, headers: HeaderMap) -> Response {
    if !state.verify_bearer(&headers) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not_found" })),
        )
            .into_response();
    }
    let https_active = state.active_conns.load(Ordering::Acquire);
    let protocol_active = state.protocol_active_conns.load(Ordering::Acquire);
    let total_active = https_active.saturating_add(protocol_active);
    let draining = https_active > 1 || protocol_active > 0;
    tracing::info!(
        active_conns = total_active,
        https_active_conns = https_active,
        protocol_active_conns = protocol_active,
        draining,
        drain_timeout_secs = state.drain_timeout_secs,
        "accepted graceful restart request via /internal/restart"
    );
    state.draining.store(true, Ordering::Release);
    state.ready.store(false, Ordering::Release);
    let tx = state.shutdown_tx.clone();
    // Signal graceful drain immediately after response is queued (in-flight requests get up to drain_timeout_secs)
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = tx.send(true);
    });
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "restarting": true,
            "draining": draining,
            "active_conns": total_active,
            "https_active_conns": https_active,
            "protocol_active_conns": protocol_active,
            "drain_timeout_secs": state.drain_timeout_secs,
        })),
    )
        .into_response()
}

#[cfg(test)]
pub fn build_internal_https_router(
    expected_token: String,
    auth: AuthService,
    shutdown_tx: watch::Sender<bool>,
    runtime_ports: RuntimePorts,
    ready: Arc<AtomicBool>,
    xshipping_state: Arc<XshippingApiState>,
) -> Router {
    build_internal_https_router_with_metrics(
        expected_token,
        auth,
        shutdown_tx,
        runtime_ports,
        ready,
        Arc::new(AtomicBool::new(false)),
        xshipping_state,
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        DEFAULT_GRACEFUL_DRAIN_SECS,
        GatewayRuntimeMeta::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_internal_https_router_with_metrics(
    expected_token: String,
    auth: AuthService,
    shutdown_tx: watch::Sender<bool>,
    runtime_ports: RuntimePorts,
    ready: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    xshipping_state: Arc<XshippingApiState>,
    active_conns: Arc<AtomicUsize>,
    protocol_active_conns: Arc<AtomicUsize>,
    drain_timeout_secs: u64,
    runtime_meta: GatewayRuntimeMeta,
) -> Router {
    let reload_state = ReloadState {
        expected_token: Arc::new(expected_token),
        auth,
        shutdown_tx,
        ports: Arc::new(runtime_ports),
        ready,
        draining,
        active_conns,
        protocol_active_conns,
        drain_timeout_secs,
        xqueued_health: xshipping_state.xqueued_health(),
        xshipping_state: xshipping_state.clone(),
        runtime_meta: Arc::new(runtime_meta),
    };

    let reload_router = Router::new()
        .route("/internal/status", get(handle_status))
        .route("/internal/reload", post(handle_reload))
        .route("/internal/restart", post(handle_restart))
        .layer(DefaultBodyLimit::max(MAX_RELOAD_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            reload_state.clone(),
            require_reload_bearer_pre_body,
        ))
        .with_state(reload_state);

    reload_router
        .merge(build_xshipping_router(xshipping_state))
        .fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "not_found" })),
            )
        })
}

struct ActiveConnGuard {
    active: Arc<AtomicUsize>,
    drained: Arc<Notify>,
}

impl ActiveConnGuard {
    fn new(active: Arc<AtomicUsize>, drained: Arc<Notify>) -> Self {
        active.fetch_add(1, Ordering::AcqRel);
        Self { active, drained }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drained.notify_waiters();
        }
    }
}

async fn wait_for_active_conns_drain(active_conns: &AtomicUsize, drained_notify: &Notify) {
    loop {
        let notified = drained_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if active_conns.load(Ordering::Acquire) == 0 {
            break;
        }
        notified.await;
    }
}

fn wrap_short_lived_router(router: Router, overloaded: bool, close_notify: Arc<Notify>) -> Router {
    let close_notify_mw = close_notify.clone();
    router
        .layer(Extension(ConnectionOverloaded(overloaded)))
        .layer(Extension(CloseAfterReply(close_notify)))
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let notify = close_notify_mw.clone();
            async move {
                let version = req.version();
                let mut resp = next.run(req).await;
                // Strict RFC 9113 §8.2.2: NEVER attach `Connection: close` on HTTP/2 responses
                if version < Version::HTTP_2 {
                    resp.headers_mut()
                        .insert(CONNECTION, HeaderValue::from_static("close"));
                }
                notify.notify_one();
                resp
            }
        }))
}

/// Helper to serve a short-lived overload or soft-drain connection:
/// - Does NOT call `graceful_shutdown()` before the first request arrives (preventing H2 GOAWAY(0) / EOF);
/// - Still runs full auth middleware first (404/401 for unauth, pass-through for admin reload/restart);
/// - Gracefully closes right after ANY reply (200/401/404/503) via outer middleware notification
///   (or when `conn_timeout` expires).
async fn serve_short_lived_tls_conn(
    tcp: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    acceptor: TlsAcceptor,
    router: Router,
    overloaded: bool,
    conn_timeout: Duration,
) {
    let close_notify = Arc::new(Notify::new());
    let tagged_router = wrap_short_lived_router(router, overloaded, close_notify.clone());

    let fut = async move {
        let tls_stream = match timeout(OVERLOAD_TLS_TIMEOUT, acceptor.accept(tcp)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                tracing::debug!(%peer, error = %e, ":8443 short-lived TLS handshake failed");
                return;
            }
            Err(_) => {
                tracing::debug!(%peer, ":8443 short-lived TLS handshake timed out");
                return;
            }
        };

        let io = TokioIo::new(tls_stream);
        let service = TowerToHyperService::new(tagged_router);
        let mut builder = AutoConnBuilder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(2));
        builder
            .http2()
            .timer(TokioTimer::new())
            .keep_alive_interval(None);
        let conn = builder.serve_connection(io, service);
        tokio::pin!(conn);

        tokio::select! {
            _ = conn.as_mut() => {}
            _ = close_notify.notified() => {
                conn.as_mut().graceful_shutdown();
                let _ = conn.await;
            }
        }
    };

    let _ = timeout(conn_timeout, fut).await;
}

/// Serves an Axum `Router` over `TcpListener` + `TlsAcceptor` with zero per-IP bans,
/// global connection cap (128 main + 32 auth-preserving overload responder slots),
/// HTTP/1 header-read timeout, HTTP/2 keepalive, a 3s soft-drain 503 window carved OUT of
/// `drain_timeout`, and a bounded graceful shutdown drain window (default 55s).
#[allow(clippy::too_many_arguments)]
pub async fn serve_tls_with_graceful_drain(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: Router,
    mut shutdown_rx: watch::Receiver<bool>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
) -> Result<()> {
    let drained_notify = Arc::new(Notify::new());
    let conn_sem = Arc::new(Semaphore::new(MAX_INTERNAL_HTTPS_CONNS));
    let overload_sem = Arc::new(Semaphore::new(MAX_OVERLOAD_CONNS));

    loop {
        let accepted = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (tcp, peer) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %e, ":8443 accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };

        let _ = tcp.set_nodelay(true);

        let Ok(conn_permit) = conn_sem.clone().try_acquire_owned() else {
            if let Ok(overload_permit) = overload_sem.clone().try_acquire_owned() {
                tracing::warn!(
                    %peer,
                    max_conns = MAX_INTERNAL_HTTPS_CONNS,
                    ":8443 main connection cap reached; serving auth-preserving 503 via overload slot"
                );
                let acceptor_c = acceptor.clone();
                let router_c = router.clone();
                tokio::spawn(async move {
                    let _overload_permit = overload_permit;
                    serve_short_lived_tls_conn(
                        tcp,
                        peer,
                        acceptor_c,
                        router_c,
                        true,
                        OVERLOAD_CONN_TIMEOUT,
                    )
                    .await;
                });
            } else {
                tracing::warn!(
                    %peer,
                    max_conns = MAX_INTERNAL_HTTPS_CONNS + MAX_OVERLOAD_CONNS,
                    ":8443 main + overload connection caps saturated; dropping incoming TCP"
                );
                drop(tcp);
            }
            continue;
        };

        let acceptor_c = acceptor.clone();
        let router_c = router.clone();
        let mut conn_shutdown = shutdown_rx.clone();
        let guard = ActiveConnGuard::new(active_conns.clone(), drained_notify.clone());

        tokio::spawn(async move {
            let _conn_permit = conn_permit;
            let _guard = guard;
            let tls_stream = match timeout(TLS_HANDSHAKE_TIMEOUT, acceptor_c.accept(tcp)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!(%peer, error = %e, ":8443 TLS handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, ":8443 TLS handshake timed out");
                    return;
                }
            };

            let io = TokioIo::new(tls_stream);
            let service = TowerToHyperService::new(router_c);
            let mut builder = AutoConnBuilder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
            builder
                .http2()
                .timer(TokioTimer::new())
                .keep_alive_interval(Some(HTTP2_KEEP_ALIVE_INTERVAL))
                .keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT);
            let conn = builder.serve_connection(io, service);
            tokio::pin!(conn);

            tokio::select! {
                res = conn.as_mut() => {
                    if let Err(e) = res {
                        tracing::debug!(%peer, error = %e, ":8443 HTTP connection ended");
                    }
                }
                _ = async {
                    while !*conn_shutdown.borrow() {
                        if conn_shutdown.changed().await.is_err() {
                            break;
                        }
                    }
                } => {
                    conn.as_mut().graceful_shutdown();
                    if let Err(e) = conn.await {
                        tracing::debug!(%peer, error = %e, ":8443 HTTP connection ended during drain");
                    }
                }
            }
        });
    }

    // Single shared drain deadline: 3s soft-drain window is carved OUT of `drain_timeout`
    let drain_deadline = Instant::now() + drain_timeout;
    draining.store(true, Ordering::Release);
    ready.store(false, Ordering::Release);

    let soft_drain_until = (Instant::now() + SOFT_DRAIN_WINDOW).min(drain_deadline);
    tracing::info!(
        soft_drain_secs = SOFT_DRAIN_WINDOW.as_secs(),
        total_drain_secs = drain_timeout.as_secs(),
        ":8443 entering soft-drain window (returning retryable 503 JSON to new Xshipping requests)"
    );
    let mut soft_drain_tasks = tokio::task::JoinSet::new();
    loop {
        while soft_drain_tasks.try_join_next().is_some() {}
        let accepted = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(soft_drain_until) => break,
            res = listener.accept() => res,
        };
        let (tcp, peer) = match accepted {
            Ok(pair) => pair,
            Err(_) => continue,
        };
        let _ = tcp.set_nodelay(true);
        if let Ok(overload_permit) = overload_sem.clone().try_acquire_owned() {
            let acceptor_c = acceptor.clone();
            let router_c = router.clone();
            soft_drain_tasks.spawn(async move {
                let _overload_permit = overload_permit;
                serve_short_lived_tls_conn(
                    tcp,
                    peer,
                    acceptor_c,
                    router_c,
                    false,
                    SOFT_DRAIN_CONN_TIMEOUT,
                )
                .await;
            });
        } else {
            drop(tcp);
        }
    }

    // Stop accepting new connections after soft-drain window
    drop(listener);

    let remaining = active_conns.load(Ordering::Acquire);
    let remaining_wait = drain_deadline.saturating_duration_since(Instant::now());
    let soft_drain_wait = remaining_wait.min(SOFT_DRAIN_CONN_TIMEOUT);
    let drain_soft = async {
        if !soft_drain_tasks.is_empty() {
            let _ = timeout(soft_drain_wait, async {
                while soft_drain_tasks.join_next().await.is_some() {}
            })
            .await;
        }
    };
    let drain_active = async {
        if remaining > 0 {
            tracing::info!(
                active_conns = remaining,
                remaining_drain_secs = remaining_wait.as_secs(),
                "draining active :8443 connections before shutdown"
            );
            let drain_wait = wait_for_active_conns_drain(&active_conns, &drained_notify);
            if timeout(remaining_wait, drain_wait).await.is_err() {
                tracing::warn!(
                    remaining = active_conns.load(Ordering::Acquire),
                    drain_secs = drain_timeout.as_secs(),
                    ":8443 graceful drain window elapsed; forcing exit"
                );
            } else {
                tracing::info!(":8443 graceful drain completed cleanly");
            }
        }
    };
    tokio::join!(drain_soft, drain_active);

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_reload_server(
    listen_addr: String,
    cert_path: String,
    key_path: String,
    expected_token: String,
    auth: AuthService,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    runtime_ports: RuntimePorts,
    ready: Arc<AtomicBool>,
    xshipping_state: Arc<XshippingApiState>,
    drain_timeout: Duration,
    protocol_active_conns: Arc<AtomicUsize>,
    runtime_meta: GatewayRuntimeMeta,
) -> Result<()> {
    let acceptor = load_tls_acceptor(&cert_path, &key_path)?;
    let listener = TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("failed to bind :8443 HTTPS server on {listen_addr}"))?;

    let active_conns = Arc::new(AtomicUsize::new(0));
    let draining = Arc::new(AtomicBool::new(false));
    let router = build_internal_https_router_with_metrics(
        expected_token,
        auth,
        shutdown_tx,
        runtime_ports,
        ready.clone(),
        draining.clone(),
        xshipping_state,
        active_conns.clone(),
        protocol_active_conns,
        drain_timeout.as_secs(),
        runtime_meta,
    );

    tracing::info!(
        addr = %listen_addr,
        drain_secs = drain_timeout.as_secs(),
        max_conns = MAX_INTERNAL_HTTPS_CONNS,
        overload_conns = MAX_OVERLOAD_CONNS,
        "internal Axum HTTPS server (:8443 reload + /internal/v1/xshipping/*) listening"
    );

    serve_tls_with_graceful_drain(
        listener,
        acceptor,
        router,
        shutdown_rx,
        drain_timeout,
        ready,
        draining,
        active_conns,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::XshippingConfig;
    use crate::db::XsqldClient;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::get;
    use std::net::IpAddr;
    use tower::ServiceExt;

    #[test]
    fn test_derive_reload_token_deterministic() {
        let t1 = derive_reload_token("00112233445566778899aabbccddeeff");
        let t2 = derive_reload_token("00112233445566778899aabbccddeeff");
        let t3 = derive_reload_token("ffeeddccbbaa99887766554433221100");
        assert_eq!(t1.len(), 64);
        assert_eq!(t1, t2);
        assert_ne!(t1, t3);
    }

    #[test]
    fn test_parse_pem_blocks() {
        let pem = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        let blocks = parse_pem_blocks(pem).unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].0, "CERTIFICATE");
        assert_eq!(blocks[0].1, vec![1, 2, 3]);
    }

    #[tokio::test]
    async fn test_reload_restart_auth_and_no_ip_ban_coupling() {
        let db = XsqldClient::new("http://127.0.0.1:1", "k", None).unwrap();
        let auth = AuthService::new(db.clone());
        let op = opendal::Operator::new(opendal::services::Memory::default()).unwrap();
        let xs = Arc::new(
            XshippingApiState::from_config(&XshippingConfig::default(), db, auth.clone(), op)
                .unwrap(),
        );
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let ready = Arc::new(AtomicBool::new(true));
        let ports = RuntimePorts {
            sftp_enabled: true,
            sftp_port: 2222,
            ftp_enabled: true,
            ftp_port: 21,
            pasv_start: 50000,
            pasv_end: 50009,
            reload_port: 8443,
        };
        let app = build_internal_https_router(
            "expected-secret-token".into(),
            auth.clone(),
            shutdown_tx,
            ports,
            ready.clone(),
            xs,
        );

        // 10 failed auth attempts must return 404 and NEVER trigger ip_bans
        let ip: IpAddr = "203.0.113.99".parse().unwrap();
        for _ in 0..10 {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/internal/reload")
                        .header(AUTHORIZATION, "Bearer wrong-token")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND);
        }
        assert!(!auth.is_ip_banned(ip));

        // Valid /internal/restart returns 200 and flips ready=false + signals shutdown_rx
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/restart")
                    .header(AUTHORIZATION, "Bearer expected-secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(!ready.load(Ordering::Acquire));
        tokio::time::timeout(Duration::from_secs(2), shutdown_rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(*shutdown_rx.borrow());

        // Subsequent /internal/reload returns 503 gateway_draining (distinct from startup service_not_ready!)
        let res2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/reload")
                    .header(AUTHORIZATION, "Bearer expected-secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res2.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body2: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res2.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(body2["error"], "gateway_draining");

        // Distinct check: a newly started (non-draining) process with ready=false MUST return service_not_ready
        let (stx2, _srx2) = watch::channel(false);
        let not_ready = Arc::new(AtomicBool::new(false));
        let xs2 = Arc::new(
            XshippingApiState::from_config(
                &XshippingConfig::default(),
                XsqldClient::new("http://127.0.0.1:1", "k", None).unwrap(),
                auth.clone(),
                opendal::Operator::new(opendal::services::Memory::default()).unwrap(),
            )
            .unwrap(),
        );
        let app_starting = build_internal_https_router(
            "expected-secret-token".into(),
            auth.clone(),
            stx2,
            RuntimePorts {
                sftp_enabled: true,
                sftp_port: 2222,
                ftp_enabled: true,
                ftp_port: 21,
                pasv_start: 50000,
                pasv_end: 50009,
                reload_port: 8443,
            },
            not_ready,
            xs2,
        );
        let res_starting = app_starting
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/reload")
                    .header(AUTHORIZATION, "Bearer expected-secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_starting.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body_starting: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(res_starting.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body_starting["error"], "service_not_ready");

        // ConnectionOverloaded(true) MUST still enforce auth (404 when unauth) on /internal/reload
        let mut overload_unauth_req = Request::builder()
            .method("POST")
            .uri("/internal/reload")
            .header(AUTHORIZATION, "Bearer wrong-token")
            .body(Body::empty())
            .unwrap();
        overload_unauth_req
            .extensions_mut()
            .insert(ConnectionOverloaded(true));
        let res_ov_unauth = app_starting
            .clone()
            .oneshot(overload_unauth_req)
            .await
            .unwrap();
        assert_eq!(res_ov_unauth.status(), StatusCode::NOT_FOUND);

        // Short-lived wrapper MUST notify close AND set Connection: close on HTTP/1.1 (never HTTP/2)
        // for fallback 404, unauth 404, and admin /internal/reload alike!
        let close_notify = Arc::new(Notify::new());
        let wrapped = wrap_short_lived_router(app_starting, true, close_notify.clone());

        let r_fallback_h1 = wrapped
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/unknown-scanner-probe")
                    .version(Version::HTTP_11)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_fallback_h1.status(), StatusCode::NOT_FOUND);
        assert_eq!(r_fallback_h1.headers().get(CONNECTION).unwrap(), "close");
        tokio::time::timeout(Duration::from_millis(100), close_notify.notified())
            .await
            .expect("fallback 404 on short-lived conn must immediately trigger close_notify");

        let r_reload_h2 = wrapped
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/reload")
                    .version(Version::HTTP_2)
                    .header(AUTHORIZATION, "Bearer expected-secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_reload_h2.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            r_reload_h2.headers().get(CONNECTION).is_none(),
            "HTTP/2 short-lived response must NEVER attach Connection: close (RFC 9113)"
        );
        tokio::time::timeout(Duration::from_millis(100), close_notify.notified())
            .await
            .expect("/internal/reload on short-lived conn must immediately trigger close_notify");

        // Pre-body auth guard: unauthenticated oversized POST must return 404/401
        // BEFORE reading a single byte from the body stream.
        let unpolled_body = |uri: &str| {
            let polled = Arc::new(AtomicBool::new(false));
            let polled_c = polled.clone();
            let stream = futures::stream::poll_fn(move |_cx| {
                polled_c.store(true, Ordering::SeqCst);
                std::task::Poll::Ready(Some(Ok::<_, std::io::Error>(bytes::Bytes::from_static(
                    b"should-never-be-read",
                ))))
            });
            let req = Request::builder()
                .method("POST")
                .uri(uri)
                .body(Body::from_stream(stream))
                .unwrap();
            (req, polled)
        };

        let (reload_req, reload_polled) = unpolled_body("/internal/reload");
        let reload_res = app.clone().oneshot(reload_req).await.unwrap();
        assert_eq!(reload_res.status(), StatusCode::NOT_FOUND);
        assert!(
            !reload_polled.load(Ordering::SeqCst),
            "/internal/reload must reject unauthenticated requests before reading body"
        );

        let (push_req, push_polled) = unpolled_body("/internal/v1/xshipping/outbound/push");
        let push_res = app.oneshot(push_req).await.unwrap();
        assert_eq!(push_res.status(), StatusCode::UNAUTHORIZED);
        assert!(
            !push_polled.load(Ordering::SeqCst),
            "/internal/v1/xshipping/outbound/push must reject unauthenticated requests before reading body"
        );
    }

    #[tokio::test]
    async fn test_graceful_drain_waits_for_inflight_request() {
        // Test the plain-HTTP equivalent of our graceful drain coordinator:
        // start an in-flight request taking 200ms, trigger shutdown at 40ms,
        // verify the in-flight request finishes cleanly before server task exits.
        let started = Arc::new(Notify::new());
        let started_c = started.clone();
        let router = Router::new().route(
            "/slow",
            get(move || {
                let s = started_c.clone();
                async move {
                    s.notify_one();
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    "completed-cleanly"
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let active_conns = Arc::new(AtomicUsize::new(0));
        let drained_notify = Arc::new(Notify::new());
        let active_c = active_conns.clone();
        let drained_c = drained_notify.clone();

        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() { break; }
                        continue;
                    }
                    res = listener.accept() => res,
                };
                let (tcp, _) = accepted.unwrap();
                let router_c = router.clone();
                let mut conn_shutdown = shutdown_rx.clone();
                let guard = ActiveConnGuard::new(active_c.clone(), drained_c.clone());
                tokio::spawn(async move {
                    let _guard = guard;
                    let io = TokioIo::new(tcp);
                    let service = TowerToHyperService::new(router_c);
                    let builder = AutoConnBuilder::new(TokioExecutor::new());
                    let conn = builder.serve_connection(io, service);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = async {
                            while !*conn_shutdown.borrow() {
                                if conn_shutdown.changed().await.is_err() { break; }
                            }
                        } => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
            }
            drop(listener);
            wait_for_active_conns_drain(&active_c, &drained_c).await;
        });

        let client = reqwest::Client::new();
        let req_fut = tokio::spawn(async move {
            client
                .get(format!("http://{addr}/slow"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        });

        started.notified().await;
        shutdown_tx.send(true).unwrap();

        let body = req_fut.await.unwrap();
        assert_eq!(body, "completed-cleanly");
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn test_wait_for_active_conns_drain_no_lost_wakeup() {
        for _ in 0..50 {
            let active = Arc::new(AtomicUsize::new(0));
            let drained = Arc::new(Notify::new());
            let guard = ActiveConnGuard::new(active.clone(), drained.clone());

            let active_c = active.clone();
            let drained_c = drained.clone();
            let waiter = tokio::spawn(async move {
                wait_for_active_conns_drain(&active_c, &drained_c).await;
            });

            // Drop guard concurrently with waiter registration — must NEVER hang
            drop(guard);
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("wait_for_active_conns_drain lost wakeup!")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn test_restart_reports_draining_when_protocol_sessions_active() {
        let db = XsqldClient::new("http://127.0.0.1:1", "test-key", None).unwrap();
        let auth = AuthService::new(db.clone());
        let op = opendal::Operator::new(opendal::services::Memory::default()).unwrap();
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let ready = Arc::new(AtomicBool::new(true));
        let draining_flag = Arc::new(AtomicBool::new(false));
        let xs_state = Arc::new(
            XshippingApiState::from_config(&XshippingConfig::default(), db, auth.clone(), op)
                .unwrap(),
        );
        let https_active = Arc::new(AtomicUsize::new(1));
        let proto_active = Arc::new(AtomicUsize::new(2));

        let app = build_internal_https_router_with_metrics(
            "secret-reload-tok".into(),
            auth,
            shutdown_tx,
            RuntimePorts {
                sftp_enabled: true,
                sftp_port: 2222,
                ftp_enabled: true,
                ftp_port: 21,
                pasv_start: 50000,
                pasv_end: 50009,
                reload_port: 8443,
            },
            ready,
            draining_flag,
            xs_state,
            https_active,
            proto_active,
            55,
            GatewayRuntimeMeta::default(),
        );

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/restart")
                    .header("authorization", "Bearer secret-reload-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["draining"], true);
        assert_eq!(json["active_conns"], 3);
        assert_eq!(json["https_active_conns"], 1);
        assert_eq!(json["protocol_active_conns"], 2);
    }

    #[tokio::test]
    async fn test_ready_and_reload_expose_env_scoped_xqueued_telemetry_without_degrading_ready() {
        use crate::storage::vfs::XqueuedInboundNotifier;
        use axum::routing::post as axum_post;

        let mock_xsqld = Router::new().route(
            "/v2/pipeline",
            axum_post(|| async {
                Json(serde_json::json!({
                    "results": [{
                        "type": "ok",
                        "response": { "result": { "cols": [], "rows": [], "affected_row_count": 0 } }
                    }]
                }))
            }),
        );
        let l_db = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_db = l_db.local_addr().unwrap();
        let db_srv = tokio::spawn(async move {
            let _ = axum::serve(l_db, mock_xsqld).await;
        });

        let db = XsqldClient::new(&format!("http://{a_db}"), "test-key", None).unwrap();
        let auth = AuthService::new(db.clone());
        let op = opendal::Operator::new(opendal::services::Memory::default()).unwrap();
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let ready = Arc::new(AtomicBool::new(true));
        let draining_flag = Arc::new(AtomicBool::new(false));

        let xs_cfg = XshippingConfig {
            staging_token: Some("stg_bearer_token_12345678".into()),
            prod_token: Some("prd_bearer_token_87654321".into()),
            // Staging xqueued intentionally invalid -> disabled_reason preserved, ready MUST stay 200!
            xqueued_staging_url: Some(
                "https://01a2521731ee7f76bf5613554d423dd0.eucentral.queues.xsqld.dev".into(),
            ),
            xqueued_staging_token: Some("xq_stg_tok".into()),
            // Prod xqueued valid
            xqueued_prod_url: Some(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev".into(),
            ),
            xqueued_prod_token: Some("xq_prd_tok".into()),
            ..Default::default()
        };
        let notifier = XqueuedInboundNotifier::spawn(&xs_cfg, op.clone()).unwrap();
        let xs_state = Arc::new(
            XshippingApiState::from_config(&xs_cfg, db, auth.clone(), op)
                .unwrap()
                .with_ready_flag(ready.clone())
                .with_xqueued_health(notifier.health_handle()),
        );

        let app = build_internal_https_router_with_metrics(
            "secret-reload-tok".into(),
            auth,
            shutdown_tx,
            RuntimePorts {
                sftp_enabled: true,
                sftp_port: 2222,
                ftp_enabled: true,
                ftp_port: 21,
                pasv_start: 50000,
                pasv_end: 50009,
                reload_port: 8443,
            },
            ready,
            draining_flag,
            xs_state,
            Arc::new(AtomicUsize::new(1)),
            Arc::new(AtomicUsize::new(0)),
            55,
            GatewayRuntimeMeta::default(),
        );

        // 1. Staging /ready returns 200 + ready:true + ONLY staging xqueued telemetry
        let resp_stg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/internal/v1/xshipping/ready")
                    .header("authorization", "Bearer stg_bearer_token_12345678")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_stg.status(), StatusCode::OK);
        let j_stg: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp_stg.into_body(), 8192)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(j_stg["ready"], true);
        assert_eq!(j_stg["runtime_env"], "staging");
        assert_eq!(j_stg["xqueued"]["configured"], true);
        assert_eq!(j_stg["xqueued"]["enabled"], false);
        assert_eq!(j_stg["xqueued"]["disabled_reason"], "legacy_regional_url");
        assert!(j_stg["xqueued"].get("prod").is_none());

        // 2. Prod /ready returns 200 + ONLY prod xqueued telemetry
        let resp_prd = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/internal/v1/xshipping/ready")
                    .header("authorization", "Bearer prd_bearer_token_87654321")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_prd.status(), StatusCode::OK);
        let j_prd: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp_prd.into_body(), 8192)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(j_prd["ready"], true);
        assert_eq!(j_prd["runtime_env"], "production");
        assert_eq!(j_prd["xqueued"]["configured"], true);
        assert_eq!(j_prd["xqueued"]["enabled"], true);
        assert!(j_prd["xqueued"]["disabled_reason"].is_null());

        // 3. POST /internal/reload returns both environments under `xqueued`
        let resp_reload = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/reload")
                    .header("authorization", "Bearer secret-reload-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_reload.status(), StatusCode::OK);
        let j_rel: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp_reload.into_body(), 8192)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(j_rel["xqueued"]["queue"], "sftp-inbound");
        assert_eq!(
            j_rel["xqueued"]["staging"]["disabled_reason"],
            "legacy_regional_url"
        );
        assert_eq!(j_rel["xqueued"]["prod"]["enabled"], true);

        notifier.drain(Duration::from_secs(1)).await;
        db_srv.abort();
    }

    #[test]
    fn test_parse_leaf_cert_meta_extracts_cn_and_expiry_and_handles_corrupt_der() {
        fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if content.len() < 128 {
                out.push(content.len() as u8);
            } else {
                out.push(0x82);
                out.push((content.len() >> 8) as u8);
                out.push((content.len() & 0xff) as u8);
            }
            out.extend_from_slice(content);
            out
        }

        // Build minimal synthetic X.509 v3 DER certificate with UTCTime notAfter and CN=sftp.xsqld.dev
        let version = der_tlv(0xA0, &der_tlv(0x02, &[2]));
        let serial = der_tlv(0x02, &[1]);
        let sig_alg = der_tlv(0x30, &[]);
        let issuer = der_tlv(0x30, &[]);
        let nb = der_tlv(0x17, b"261210173903Z");
        let na = der_tlv(0x17, b"270310173903Z");
        let validity = der_tlv(0x30, &[nb, na].concat());
        let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let cn_val = der_tlv(0x0C, b"sftp.xsqld.dev");
        let atv = der_tlv(0x30, &[cn_oid, cn_val].concat());
        let rdn = der_tlv(0x31, &atv);
        let subject = der_tlv(0x30, &rdn);
        let tbs = der_tlv(
            0x30,
            &[version, serial, sig_alg, issuer, validity, subject.clone()].concat(),
        );
        let cert = der_tlv(0x30, &tbs);

        let (cn, not_after_ms) = parse_leaf_cert_meta(&cert);
        assert_eq!(cn.as_deref(), Some("sftp.xsqld.dev"));
        assert_eq!(
            not_after_ms,
            Some(
                Utc.with_ymd_and_hms(2027, 3, 10, 17, 39, 3)
                    .unwrap()
                    .timestamp_millis()
            )
        );

        // GeneralizedTime (2036)
        let na_gen = der_tlv(0x18, b"20361207173937Z");
        let val_gen = der_tlv(0x30, &[der_tlv(0x17, b"261210173903Z"), na_gen].concat());
        let tbs_gen = der_tlv(
            0x30,
            &[der_tlv(0x02, &[1]), der_tlv(0x30, &[]), der_tlv(0x30, &[]), val_gen, subject].concat(),
        );
        let cert_gen = der_tlv(0x30, &tbs_gen);
        let (cn2, na2) = parse_leaf_cert_meta(&cert_gen);
        assert_eq!(cn2.as_deref(), Some("sftp.xsqld.dev"));
        assert_eq!(
            na2,
            Some(
                Utc.with_ymd_and_hms(2036, 12, 7, 17, 39, 37)
                    .unwrap()
                    .timestamp_millis()
            )
        );

        // Malformed DER never panics
        assert_eq!(parse_leaf_cert_meta(b""), (None, None));
        assert_eq!(parse_leaf_cert_meta(b"\x30\x85\x01\x02"), (None, None));
    }

    #[tokio::test]
    async fn test_internal_status_endpoint_is_zero_io_and_auth_protected() {
        // Point DB to an unreachable port to prove GET /internal/status performs ZERO XSQLD I/O
        let db = XsqldClient::new("http://127.0.0.1:1", "unused", None).unwrap();
        let auth = AuthService::new(db.clone());
        let op = opendal::Operator::new(opendal::services::Memory::default()).unwrap();
        let xs_cfg = XshippingConfig {
            staging_token: Some("stg_bearer_token_12345678".into()),
            prod_token: Some("prd_bearer_token_87654321".into()),
            xqueued_staging_url: Some(
                "https://01a26047b84479899e3d02fd6f5b849f.queues.xsqld.dev".into(),
            ),
            xqueued_staging_token: Some("xq_stg_tok_valid".into()),
            ..Default::default()
        };
        let notifier =
            crate::storage::vfs::XqueuedInboundNotifier::spawn(&xs_cfg, op.clone()).unwrap();
        let mut fps = std::collections::BTreeSet::new();
        fps.insert("SHA256:testGatewayHostKeyFp1234567890".to_string());
        let mut self_ips = std::collections::BTreeSet::new();
        self_ips.insert("152.44.45.211".parse::<IpAddr>().unwrap());
        let xs_state = Arc::new(
            XshippingApiState::from_config(&xs_cfg, db, auth.clone(), op)
                .unwrap()
                .with_xqueued_health(notifier.health_handle())
                .with_self_guard(fps, self_ips),
        );
        let (tx, _rx) = watch::channel(false);
        let meta = GatewayRuntimeMeta {
            started_at_ms: Utc::now().timestamp_millis() - 12_000,
            passive_host: "152.44.45.211".to_string(),
            ftps_cert_subject: Some("sftp.xsqld.dev".to_string()),
            ftps_cert_not_after_ms: Some(1_804_699_143_000),
        };
        let app = build_internal_https_router_with_metrics(
            "secret-reload-tok".into(),
            auth,
            tx,
            RuntimePorts {
                sftp_enabled: true,
                sftp_port: 2222,
                ftp_enabled: true,
                ftp_port: 21,
                pasv_start: 50000,
                pasv_end: 50009,
                reload_port: 8443,
            },
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
            xs_state,
            Arc::new(AtomicUsize::new(2)),
            Arc::new(AtomicUsize::new(1)),
            55,
            meta,
        );

        // 1. Unauthenticated returns 404
        let resp_unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/internal/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_unauth.status(), StatusCode::NOT_FOUND);

        // 2. Authenticated returns 200 with zero DB I/O and full telemetry
        let resp_ok = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/internal/status")
                    .header("authorization", "Bearer secret-reload-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_ok.status(), StatusCode::OK);
        let j: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp_ok.into_body(), 16384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(j["ok"], true);
        assert_eq!(j["ready"], true);
        assert_eq!(j["draining"], false);
        assert_eq!(j["passive_host"], "152.44.45.211");
        assert_eq!(j["connections"]["https_active"], 2);
        assert_eq!(j["connections"]["protocol_active"], 1);
        assert_eq!(
            j["security"]["sftp_host_key_sha256"],
            "SHA256:testGatewayHostKeyFp1234567890"
        );
        assert_eq!(j["security"]["ftps_cert_subject"], "sftp.xsqld.dev");
        assert_eq!(j["security"]["ftps_cert_not_after_ms"], 1_804_699_143_000i64);
        assert_eq!(j["security"]["self_ips_count"], 1);
        assert_eq!(j["xshipping"]["staging_enabled"], true);
        assert_eq!(j["xshipping"]["prod_enabled"], true);
        assert_eq!(j["xshipping"]["pools"]["prod"]["capacity"], 6);
        assert_eq!(j["xqueued"]["staging"]["enabled"], true);
        assert_eq!(j["xqueued"]["prod"]["configured"], false);

        notifier.drain(Duration::from_secs(1)).await;
    }
}
