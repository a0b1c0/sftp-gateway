use crate::auth::AuthService;
use crate::server::xshipping_api::{build_xshipping_router, XshippingApiState};
use anyhow::{anyhow, Context, Result};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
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
use tokio::time::{timeout, Duration};
use tokio_rustls::TlsAcceptor;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_INTERNAL_HTTPS_CONNS: usize = 128;
const MAX_RELOAD_BODY_BYTES: usize = 4 * 1024;
pub const DEFAULT_GRACEFUL_DRAIN_SECS: u64 = 40;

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

fn parse_pem_blocks(pem_text: &str) -> Result<Vec<(String, Vec<u8>)>> {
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

#[derive(Clone)]
struct ReloadState {
    expected_token: Arc<String>,
    auth: AuthService,
    shutdown_tx: watch::Sender<bool>,
    ports: Arc<RuntimePorts>,
    ready: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    drain_timeout_secs: u64,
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

async fn handle_reload(State(state): State<ReloadState>, headers: HeaderMap) -> Response {
    // Authenticate BEFORE exposing endpoint existence; NEVER touch ip_bans on :8443 (F2)
    if !state.verify_bearer(&headers) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not_found" })),
        )
            .into_response();
    }
    if !state.ready.load(Ordering::Acquire) {
        tracing::warn!("rejected /internal/reload because gateway is not ready or shutting down");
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
    let active = state.active_conns.load(Ordering::Acquire);
    let draining = active > 1;
    tracing::info!(
        active_conns = active,
        draining,
        drain_timeout_secs = state.drain_timeout_secs,
        "accepted graceful restart request via /internal/restart"
    );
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
            "active_conns": active,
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
        xshipping_state,
        Arc::new(AtomicUsize::new(0)),
        DEFAULT_GRACEFUL_DRAIN_SECS,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_internal_https_router_with_metrics(
    expected_token: String,
    auth: AuthService,
    shutdown_tx: watch::Sender<bool>,
    runtime_ports: RuntimePorts,
    ready: Arc<AtomicBool>,
    xshipping_state: Arc<XshippingApiState>,
    active_conns: Arc<AtomicUsize>,
    drain_timeout_secs: u64,
) -> Router {
    let reload_state = ReloadState {
        expected_token: Arc::new(expected_token),
        auth,
        shutdown_tx,
        ports: Arc::new(runtime_ports),
        ready,
        active_conns,
        drain_timeout_secs,
    };

    let reload_router = Router::new()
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

/// Serves an Axum `Router` over `TcpListener` + `TlsAcceptor` with zero per-IP bans,
/// global connection cap, HTTP/1 header-read timeout, HTTP/2 keepalive, and a bounded
/// graceful shutdown drain window (default 40s).
pub async fn serve_tls_with_graceful_drain(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: Router,
    mut shutdown_rx: watch::Receiver<bool>,
    drain_timeout: Duration,
    active_conns: Arc<AtomicUsize>,
) -> Result<()> {
    let drained_notify = Arc::new(Notify::new());
    let conn_sem = Arc::new(Semaphore::new(MAX_INTERNAL_HTTPS_CONNS));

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

        let Ok(conn_permit) = conn_sem.clone().try_acquire_owned() else {
            tracing::warn!(
                %peer,
                max_conns = MAX_INTERNAL_HTTPS_CONNS,
                ":8443 global connection cap reached; rejecting incoming connection"
            );
            drop(tcp);
            continue;
        };

        let _ = tcp.set_nodelay(true);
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

    // Stop accepting new connections immediately
    drop(listener);

    let remaining = active_conns.load(Ordering::Acquire);
    if remaining > 0 {
        tracing::info!(
            active_conns = remaining,
            drain_secs = drain_timeout.as_secs(),
            "draining active :8443 connections before shutdown"
        );
        let drain_wait = wait_for_active_conns_drain(&active_conns, &drained_notify);
        if timeout(drain_timeout, drain_wait).await.is_err() {
            tracing::warn!(
                remaining = active_conns.load(Ordering::Acquire),
                drain_secs = drain_timeout.as_secs(),
                ":8443 graceful drain window elapsed; forcing exit"
            );
        } else {
            tracing::info!(":8443 graceful drain completed cleanly");
        }
    }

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
) -> Result<()> {
    let acceptor = load_tls_acceptor(&cert_path, &key_path)?;
    let listener = TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("failed to bind :8443 HTTPS server on {listen_addr}"))?;

    let active_conns = Arc::new(AtomicUsize::new(0));
    let router = build_internal_https_router_with_metrics(
        expected_token,
        auth,
        shutdown_tx,
        runtime_ports,
        ready,
        xshipping_state,
        active_conns.clone(),
        drain_timeout.as_secs(),
    );

    tracing::info!(
        addr = %listen_addr,
        drain_secs = drain_timeout.as_secs(),
        max_conns = MAX_INTERNAL_HTTPS_CONNS,
        "internal Axum HTTPS server (:8443 reload + /internal/v1/xshipping/*) listening"
    );

    serve_tls_with_graceful_drain(
        listener,
        acceptor,
        router,
        shutdown_rx,
        drain_timeout,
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

        // Subsequent /internal/reload returns 503 service_not_ready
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
}
