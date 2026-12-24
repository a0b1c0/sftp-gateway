mod auth;
mod config;
mod db;
mod delivery;
mod pull;
mod server;
mod storage;

use crate::auth::AuthService;
use crate::config::AppConfig;
use crate::db::XsqldClient;
use crate::server::reload::MAX_GRACEFUL_DRAIN_SECS;
use crate::server::xshipping_api::XshippingApiState;
use crate::storage::build_s3_operator;
use crate::storage::vfs::{VirtualFs, XqueuedInboundNotifier};
use anyhow::Result;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinSet;

const LOCKED_RELOAD_PORT: u16 = 8443;

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "sftp_gateway=info,russh=warn,libunftp=info".into()),
        )
        .init();

    let cfg_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "config.toml".to_string());
    let mut cfg = AppConfig::load(&cfg_path)?;
    let master_key = std::env::var("APP_MASTER_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let db = XsqldClient::new(&cfg.xsqld.db_url, &cfg.xsqld.api_key, master_key.clone())?;

    // Load encrypted S3 credentials from XSQLD into memory if not provided via env/config
    if cfg.s3.access_key_id.is_empty() || cfg.s3.secret_access_key.is_empty() {
        let mk = master_key.as_deref().ok_or_else(|| {
            anyhow::anyhow!("S3 credentials missing and APP_MASTER_KEY env is not set")
        })?;
        let secret_json = db
            .get_encrypted_secret("s3_credentials", mk)
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("encrypted secret 's3_credentials' not found in XSQLD")
            })?;
        let s3_creds: serde_json::Value = serde_json::from_str(&secret_json)?;
        if let Some(v) = s3_creds.get("endpoint").and_then(|v| v.as_str()) {
            if !v.is_empty() {
                cfg.s3.endpoint = v.to_string();
            }
        }
        if let Some(v) = s3_creds.get("region").and_then(|v| v.as_str()) {
            if !v.is_empty() {
                cfg.s3.region = v.to_string();
            }
        }
        if let Some(v) = s3_creds.get("bucket").and_then(|v| v.as_str()) {
            if !v.is_empty() {
                cfg.s3.bucket = v.to_string();
            }
        }
        if let Some(v) = s3_creds.get("root_prefix").and_then(|v| v.as_str()) {
            if !v.is_empty() {
                cfg.s3.root_prefix = v.to_string();
            }
        }
        cfg.s3.access_key_id = s3_creds
            .get("access_key_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        cfg.s3.secret_access_key = s3_creds
            .get("secret_access_key")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        tracing::info!(
            bucket = %cfg.s3.bucket,
            root_prefix = %cfg.s3.root_prefix,
            "loaded encrypted S3 credentials from XSQLD into memory"
        );
    }

    // Load dynamic port settings from XSQLD `gateway_settings` if present
    match db.get_setting("ports").await {
        Ok(Some(raw)) => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(b) = v.get("sftp_enabled").and_then(|x| x.as_bool()) {
                    cfg.sftp.enabled = b;
                }
                if let Some(p) = v
                    .get("sftp_port")
                    .and_then(|x| x.as_u64())
                    .and_then(|x| u16::try_from(x).ok())
                {
                    if p > 0 {
                        cfg.sftp.listen_addr = replace_addr_port(&cfg.sftp.listen_addr, p);
                    }
                }
                if let Some(b) = v.get("ftp_enabled").and_then(|x| x.as_bool()) {
                    cfg.ftp.enabled = b;
                }
                if let Some(p) = v
                    .get("ftp_port")
                    .and_then(|x| x.as_u64())
                    .and_then(|x| u16::try_from(x).ok())
                {
                    if p > 0 {
                        cfg.ftp.listen_addr = replace_addr_port(&cfg.ftp.listen_addr, p);
                    }
                }
                if let (Some(ps), Some(pe)) = (
                    v.get("pasv_start")
                        .and_then(|x| x.as_u64())
                        .and_then(|x| u16::try_from(x).ok()),
                    v.get("pasv_end")
                        .and_then(|x| x.as_u64())
                        .and_then(|x| u16::try_from(x).ok()),
                ) {
                    if ps >= 1024 && pe >= ps && pe - ps <= 9 {
                        cfg.ftp.passive_port_start = ps;
                        cfg.ftp.passive_port_end = pe;
                    }
                }
                if let Some(p) = v
                    .get("reload_port")
                    .and_then(|x| x.as_u64())
                    .and_then(|x| u16::try_from(x).ok())
                {
                    if p != LOCKED_RELOAD_PORT {
                        tracing::warn!(
                            requested = p,
                            locked = LOCKED_RELOAD_PORT,
                            "ignoring non-8443 reload_port from XSQLD gateway_settings (port is locked to 8443)"
                        );
                    }
                }
                cfg.reload.listen_addr =
                    replace_addr_port(&cfg.reload.listen_addr, LOCKED_RELOAD_PORT);
                tracing::info!(
                    sftp = %cfg.sftp.listen_addr,
                    sftp_enabled = cfg.sftp.enabled,
                    ftp = %cfg.ftp.listen_addr,
                    ftp_enabled = cfg.ftp.enabled,
                    pasv_start = cfg.ftp.passive_port_start,
                    pasv_end = cfg.ftp.passive_port_end,
                    reload = %cfg.reload.listen_addr,
                    "applied dynamic port settings from XSQLD"
                );
            }
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(error = %e, "failed to load gateway_settings[ports] from XSQLD, using config.toml");
        }
    }

    // Normalize root_prefix and validate S3 config AFTER XSQLD s3_credentials hydration
    if !cfg.s3.root_prefix.is_empty() && !cfg.s3.root_prefix.ends_with('/') {
        cfg.s3.root_prefix.push('/');
    }
    anyhow::ensure!(
        !cfg.s3.endpoint.is_empty(),
        "s3.endpoint is required (set in config.toml, S3_ENDPOINT, or XSQLD s3_credentials)"
    );
    anyhow::ensure!(
        !cfg.s3.bucket.is_empty(),
        "s3.bucket is required (set in config.toml, S3_BUCKET, or XSQLD s3_credentials)"
    );

    let op = build_s3_operator(&cfg.s3)?;
    let delivery_notify = Arc::new(Notify::new());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let startup_ready = Arc::new(AtomicBool::new(false));
    let auth = AuthService::new(db.clone());

    // Initialize xqueued inbound notifier FIRST (Fail-Closed on cross-env URL/token collision;
    // preserves per-env disabled_reason in read-only health_handle decoupled from mpsc::Sender).
    let xqueued_notifier = XqueuedInboundNotifier::spawn(&cfg.xshipping, op.clone())?;
    let xqueued_health = xqueued_notifier.health_handle();

    // Fail-Closed startup validation of disjoint StagingKeyRing & ProdKeyRing (F3),
    // plus zero-config self-loop guard (own SSH host key fingerprint + local/passive/configured IPs).
    let mut self_host_key_fps = std::collections::BTreeSet::new();
    if cfg.sftp.enabled {
        let host_key =
            server::sftp::load_or_generate_host_key(std::path::Path::new(&cfg.sftp.host_key_path))?;
        let fp = host_key
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        tracing::info!(fingerprint = %fp, "registered self SSH host key fingerprint for anti-self-loop guard");
        self_host_key_fps.insert(fp);
    }
    let self_ips = collect_self_ips(&cfg).await;
    if !self_ips.is_empty() {
        tracing::info!(
            count = self_ips.len(),
            "registered self IPs for anti-self-loop guard"
        );
    }
    let mut self_tls_cert_sha256 = std::collections::BTreeSet::new();
    let mut ftps_cert_subject: Option<String> = None;
    let mut ftps_cert_not_after_ms: Option<i64> = None;
    if cfg.ftp.enabled && !cfg.ftp.ftps_cert_path.trim().is_empty() {
        match std::fs::read_to_string(&cfg.ftp.ftps_cert_path)
            .ok()
            .and_then(|pem| server::reload::parse_pem_blocks(&pem).ok())
            .and_then(|blocks| {
                blocks
                    .into_iter()
                    .find(|(label, _)| label == "CERTIFICATE")
                    .map(|(_, der)| der)
            }) {
            Some(leaf_der) => {
                use sha2::Digest as _;
                let fp = hex::encode(sha2::Sha256::digest(&leaf_der));
                let (subj, not_after) = server::reload::parse_leaf_cert_meta(&leaf_der);
                ftps_cert_subject = subj;
                ftps_cert_not_after_ms = not_after;
                tracing::info!(fingerprint = %fp, "registered self FTPS TLS cert SHA-256 for anti-self-loop guard");
                self_tls_cert_sha256.insert(fp);
            }
            None => {
                tracing::warn!(
                    path = %cfg.ftp.ftps_cert_path,
                    "could not parse leaf certificate from ftps_cert_path for FTPS anti-self-loop guard"
                );
            }
        }
    }

    let xshipping_state = Arc::new(
        XshippingApiState::from_config(&cfg.xshipping, db.clone(), auth.clone(), op.clone())?
            .with_ready_flag(startup_ready.clone())
            .with_xqueued_health(xqueued_health)
            .with_self_guard(self_host_key_fps, self_ips)
            .with_self_tls_cert_guard(self_tls_cert_sha256),
    );
    // Wipe plaintext xshipping/xqueued token copies immediately once KeyRing & notifier are built
    cfg.xshipping.zeroize_secrets();

    let vfs = VirtualFs::new(op.clone(), db.clone(), delivery_notify.clone())
        .with_xqueued_notifier(Some(xqueued_notifier.clone()));

    // Preload all users, path rules, and active IP bans into memory on boot with bounded retry.
    // Fail fast to systemd Restart=always rather than serving with an empty user cache for 1 hour.
    let mut preloaded = false;
    let mut last_err = None;
    for (attempt, delay_secs) in [0u64, 1, 2, 4].into_iter().enumerate() {
        if delay_secs > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
        }
        match auth.reload_from_db().await {
            Ok((users, bans)) => {
                tracing::info!(
                    users,
                    bans,
                    attempt = attempt + 1,
                    "preloaded users and active IP bans into memory"
                );
                preloaded = true;
                break;
            }
            Err(e) => {
                tracing::warn!(error = %e, attempt = attempt + 1, "failed to preload auth cache from XSQLD");
                last_err = Some(e);
            }
        }
    }
    if !preloaded {
        return Err(
            last_err.unwrap_or_else(|| anyhow::anyhow!("failed to preload auth cache from XSQLD"))
        );
    }

    let (fatal_tx, mut fatal_rx) = mpsc::channel::<String>(8);
    let mut critical_tasks: JoinSet<(&'static str, Result<()>)> = JoinSet::new();
    let mut handles = Vec::new();

    // Start core SFTP and FTP servers FIRST so startup bind/cert failures are caught
    // before the internal reload webhook ever reports runtime_ports as live.
    let drain_secs = cfg
        .xshipping
        .graceful_shutdown_secs
        .clamp(5, MAX_GRACEFUL_DRAIN_SECS);
    let drain_timeout = Duration::from_secs(drain_secs);
    let protocol_active_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    if cfg.sftp.enabled {
        let sftp_cfg = cfg.sftp.clone();
        let sftp_auth = auth.clone();
        let sftp_vfs = vfs.clone();
        let sftp_shutdown = shutdown_rx.clone();
        let sftp_shutdown_check = shutdown_rx.clone();
        let sftp_active_conns = protocol_active_conns.clone();
        let tx = fatal_tx.clone();
        critical_tasks.spawn(async move {
            let res = server::sftp::run_sftp_server(
                sftp_cfg,
                sftp_auth,
                sftp_vfs,
                sftp_shutdown,
                sftp_active_conns,
            )
            .await;
            let reason = match &res {
                Err(e) => format!("SFTP server failed: {e:#}"),
                Ok(()) => "SFTP server exited unexpectedly".to_string(),
            };
            if !*sftp_shutdown_check.borrow() {
                tracing::error!("{reason}");
                let _ = tx.send(reason).await;
            }
            ("sftp", res)
        });
    }

    if cfg.ftp.enabled {
        let ftp_cfg = cfg.ftp.clone();
        let ftp_auth = auth.clone();
        let ftp_vfs = vfs.clone();
        let ftp_shutdown = shutdown_rx.clone();
        let ftp_shutdown_check = shutdown_rx.clone();
        let ftp_active_conns = protocol_active_conns.clone();
        let ftp_drain_timeout = drain_timeout;
        let tx = fatal_tx.clone();
        critical_tasks.spawn(async move {
            let res = server::ftp::run_ftp_server(
                ftp_cfg,
                ftp_auth,
                ftp_vfs,
                ftp_shutdown,
                ftp_active_conns,
                ftp_drain_timeout,
            )
            .await;
            let reason = match &res {
                Err(e) => format!("FTP server failed: {e:#}"),
                Ok(()) => "FTP server exited unexpectedly".to_string(),
            };
            if !*ftp_shutdown_check.borrow() {
                tracing::error!("{reason}");
                let _ = tx.send(reason).await;
            }
            ("ftp", res)
        });
    }

    // Brief startup health gate: ensure enabled SFTP/FTP tasks did not immediately fail
    // to bind ports or load TLS/SSH keys before exposing the reload webhook.
    if !critical_tasks.is_empty() {
        let startup_check = tokio::select! {
            Some(reason) = fatal_rx.recv() => {
                Err(anyhow::anyhow!("startup failed: {reason}"))
            }
            Some(joined) = critical_tasks.join_next() => {
                Err(format_critical_exit(joined))
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => Ok(()),
        };
        if let Err(err) = startup_check {
            tracing::error!(error = %err, "core protocol server failed during startup; aborting before starting reload webhook");
            critical_tasks.abort_all();
            return Err(err);
        }
    }

    startup_ready.store(true, Ordering::Release);

    // Optional internal HTTPS server (:8443 locked) hosting /internal/reload, /internal/restart,
    // and /internal/v1/xshipping/* with 55s default/max graceful drain (leaving >= 5s for xqueued).
    let mut reload_handle: Option<tokio::task::JoinHandle<Result<()>>> = None;
    if cfg.reload.enabled {
        let cert_path = if !cfg.reload.tls_cert_path.is_empty() {
            cfg.reload.tls_cert_path.clone()
        } else {
            cfg.ftp.ftps_cert_path.clone()
        };
        let key_path = if !cfg.reload.tls_key_path.is_empty() {
            cfg.reload.tls_key_path.clone()
        } else {
            cfg.ftp.ftps_key_path.clone()
        };
        if let Some(mk) = master_key.as_deref() {
            if !cert_path.is_empty() && !key_path.is_empty() {
                let token = server::reload::derive_reload_token(mk);
                let listen_addr = replace_addr_port(&cfg.reload.listen_addr, LOCKED_RELOAD_PORT);
                let r_auth = auth.clone();
                let r_shutdown_tx = shutdown_tx.clone();
                let r_shutdown_rx = shutdown_rx.clone();
                let r_shutdown_check = shutdown_rx.clone();
                let r_ready = startup_ready.clone();
                let r_xs = xshipping_state.clone();
                let r_proto_active = protocol_active_conns.clone();
                let tx = fatal_tx.clone();
                let runtime_ports = server::reload::RuntimePorts {
                    sftp_enabled: cfg.sftp.enabled,
                    sftp_port: parse_addr_port(&cfg.sftp.listen_addr, 2222),
                    ftp_enabled: cfg.ftp.enabled,
                    ftp_port: parse_addr_port(&cfg.ftp.listen_addr, 21),
                    pasv_start: cfg.ftp.passive_port_start,
                    pasv_end: cfg.ftp.passive_port_end,
                    reload_port: LOCKED_RELOAD_PORT,
                };
                if ftps_cert_not_after_ms.is_none() && !cert_path.is_empty() {
                    if let Some(leaf_der) = std::fs::read_to_string(&cert_path)
                        .ok()
                        .and_then(|pem| server::reload::parse_pem_blocks(&pem).ok())
                        .and_then(|blocks| {
                            blocks
                                .into_iter()
                                .find(|(label, _)| label == "CERTIFICATE")
                                .map(|(_, der)| der)
                        })
                    {
                        let (subj, not_after) = server::reload::parse_leaf_cert_meta(&leaf_der);
                        ftps_cert_subject = subj;
                        ftps_cert_not_after_ms = not_after;
                    }
                }
                let runtime_meta = server::reload::GatewayRuntimeMeta {
                    started_at_ms: chrono::Utc::now().timestamp_millis(),
                    passive_host: cfg.ftp.passive_host.clone(),
                    ftps_cert_subject: ftps_cert_subject.clone(),
                    ftps_cert_not_after_ms,
                };
                reload_handle = Some(tokio::spawn(async move {
                    let res = server::reload::run_reload_server(
                        listen_addr,
                        cert_path,
                        key_path,
                        token,
                        r_auth,
                        r_shutdown_tx,
                        r_shutdown_rx,
                        runtime_ports,
                        r_ready,
                        r_xs,
                        drain_timeout,
                        r_proto_active,
                        runtime_meta,
                    )
                    .await;
                    if !*r_shutdown_check.borrow() {
                        let reason = match &res {
                            Err(e) => format!("internal :8443 server failed: {e:#}"),
                            Ok(()) => "internal :8443 server exited unexpectedly".to_string(),
                        };
                        tracing::error!("{reason}");
                        let _ = tx.send(reason).await;
                    }
                    res
                }));
            } else {
                tracing::warn!("reload webhook enabled but TLS cert/key paths are empty; skipping");
            }
        } else {
            tracing::warn!("reload webhook enabled but APP_MASTER_KEY is not set; skipping");
        }
    }

    // Periodic fallback sync from XSQLD (default: every 1 hour)
    {
        let fallback_secs = cfg.reload.fallback_sync_secs.max(60);
        let sync_auth = auth.clone();
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(fallback_secs));
            interval.tick().await; // skip immediate first tick
            loop {
                interval.tick().await;
                match sync_auth.reload_from_db().await {
                    Ok((users, bans)) => {
                        tracing::info!(users, bans, "periodic fallback auth cache sync completed");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "periodic fallback auth cache sync failed");
                    }
                }
            }
        }));
    }

    if cfg.delivery.enabled {
        let d_cfg = cfg.delivery.clone();
        let d_db = db.clone();
        let d_op = op.clone();
        let d_notify = delivery_notify.clone();
        handles.push(tokio::spawn(async move {
            delivery::run_delivery_worker(d_cfg, d_db, d_op, d_notify).await;
        }));

        let p_cfg = cfg.delivery.clone();
        let p_db = db.clone();
        let p_op = op.clone();
        handles.push(tokio::spawn(async move {
            pull::run_pull_and_maintenance_worker(p_cfg, p_db, p_op).await;
        }));
    }

    // Drop AppConfig before entering main select loop (AppConfig::Drop also zeroizes secrets)
    drop(cfg);

    let mut main_shutdown_rx = shutdown_rx.clone();
    let exit_res = tokio::select! {
        _ = wait_for_os_shutdown_signal() => {
            tracing::info!("received SIGINT/SIGTERM, starting graceful drain (<= {}s)", drain_timeout.as_secs());
            Ok(())
        }
        _ = async {
            while !*main_shutdown_rx.borrow() {
                if main_shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        } => {
            tracing::info!("received /internal/restart signal, starting graceful drain (<= {}s)", drain_timeout.as_secs());
            Ok(())
        }
        Some(reason) = fatal_rx.recv() => {
            Err(anyhow::anyhow!("critical server failed: {reason}"))
        }
        Some(joined) = critical_tasks.join_next(), if !critical_tasks.is_empty() => {
            Err(format_critical_exit(joined))
        }
    };

    // Single shared shutdown deadline (62s = 3s headroom below systemd TimeoutStopSec=65s).
    // Cap protocol server drain at 57s so xqueued always gets a guaranteed <=5s tail drain window.
    const HARD_SHUTDOWN_BUDGET_SECS: u64 = 62;
    const XQUEUED_SHUTDOWN_DRAIN_CAP_SECS: u64 = 5;
    let hard_shutdown_deadline =
        tokio::time::Instant::now() + Duration::from_secs(HARD_SHUTDOWN_BUDGET_SECS);

    startup_ready.store(false, Ordering::Release);
    let _ = shutdown_tx.send(true);

    let protocol_wait = (drain_timeout + Duration::from_secs(2)).min(Duration::from_secs(
        HARD_SHUTDOWN_BUDGET_SECS - XQUEUED_SHUTDOWN_DRAIN_CAP_SECS,
    ));
    drain_servers_on_shutdown(&mut reload_handle, &mut critical_tasks, protocol_wait).await;

    let xqueued_wait = hard_shutdown_deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(Duration::from_secs(XQUEUED_SHUTDOWN_DRAIN_CAP_SECS));
    xqueued_notifier.drain(xqueued_wait).await;

    if let Some(rh) = reload_handle.take() {
        rh.abort();
    }
    critical_tasks.abort_all();
    for h in handles {
        h.abort();
    }
    exit_res
}

async fn drain_servers_on_shutdown(
    reload_handle: &mut Option<tokio::task::JoinHandle<Result<()>>>,
    critical_tasks: &mut JoinSet<(&'static str, Result<()>)>,
    wait_window: Duration,
) {
    let timed_out = {
        let reload_fut = async {
            if let Some(rh) = reload_handle.as_mut() {
                match rh.await {
                    Ok(Ok(())) => {
                        tracing::info!(":8443 server drained cleanly");
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, ":8443 server returned error during shutdown");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, ":8443 server task join error during shutdown");
                    }
                }
            }
        };
        let critical_fut = async {
            while let Some(joined) = critical_tasks.join_next().await {
                match joined {
                    Ok((name, Ok(()))) => {
                        tracing::info!(server = name, "protocol server drained cleanly");
                    }
                    Ok((name, Err(e))) => {
                        tracing::warn!(
                            server = name,
                            error = %e,
                            "protocol server returned error during shutdown"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "protocol server task join error during shutdown");
                    }
                }
            }
        };

        tokio::time::timeout(wait_window, async {
            tokio::join!(reload_fut, critical_fut);
        })
        .await
        .is_err()
    };

    if timed_out {
        tracing::warn!(
            wait_secs = wait_window.as_secs(),
            remaining_critical = critical_tasks.len(),
            reload_pending = reload_handle.is_some(),
            "shutdown drain window elapsed; aborting protocol and :8443 tasks before xqueued drain"
        );
        if let Some(rh) = reload_handle.take() {
            rh.abort();
        }
        critical_tasks.abort_all();
    } else {
        *reload_handle = None;
    }
}

async fn wait_for_os_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

fn format_critical_exit(
    joined: std::result::Result<(&'static str, Result<()>), tokio::task::JoinError>,
) -> anyhow::Error {
    match joined {
        Ok((name, Err(e))) => anyhow::anyhow!("critical server '{name}' failed: {e:#}"),
        Ok((name, Ok(()))) => anyhow::anyhow!("critical server '{name}' exited unexpectedly"),
        Err(join_err) => {
            anyhow::anyhow!("critical server task panicked or was cancelled: {join_err}")
        }
    }
}

async fn collect_self_ips(cfg: &AppConfig) -> std::collections::BTreeSet<std::net::IpAddr> {
    use crate::delivery::net_guard::canonical_ip;
    let mut ips = std::collections::BTreeSet::new();
    let mut push_ip = |ip: std::net::IpAddr| {
        let c = canonical_ip(ip);
        if !c.is_unspecified() && !c.is_loopback() {
            ips.insert(c);
        }
    };
    for addr_str in [
        &cfg.sftp.listen_addr,
        &cfg.ftp.listen_addr,
        &cfg.reload.listen_addr,
    ] {
        if let Ok(sa) = addr_str.parse::<std::net::SocketAddr>() {
            push_ip(sa.ip());
        }
    }
    let passive_host = cfg.ftp.passive_host.trim();
    if !passive_host.is_empty() {
        if let Ok(ip) = passive_host.parse::<std::net::IpAddr>() {
            push_ip(ip);
        } else if let Ok(Ok(addrs)) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::net::lookup_host((passive_host, 0u16)),
        )
        .await
        {
            for sa in addrs {
                push_ip(sa.ip());
            }
        }
    }
    for raw in &cfg.xshipping.self_ips {
        if let Ok(ip) = raw.trim().parse::<std::net::IpAddr>() {
            push_ip(ip);
        }
    }
    // Zero-config discovery of primary outbound interface IPv4 & IPv6 (no packets sent over UDP connect)
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("1.1.1.1:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                push_ip(local.ip());
            }
        }
    }
    if let Ok(sock6) = std::net::UdpSocket::bind("[::]:0") {
        if sock6.connect("[2606:4700:4700::1111]:80").is_ok() {
            if let Ok(local) = sock6.local_addr() {
                push_ip(local.ip());
            }
        }
    }
    ips
}

fn replace_addr_port(addr: &str, new_port: u16) -> String {
    if let Some((host, _)) = addr.rsplit_once(':') {
        format!("{host}:{new_port}")
    } else {
        format!("0.0.0.0:{new_port}")
    }
}

fn parse_addr_port(addr: &str, default_port: u16) -> u16 {
    addr.rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(default_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_drain_servers_on_shutdown_waits_for_reload_and_critical_concurrently() {
        let reload_done = Arc::new(AtomicBool::new(false));
        let sftp_done = Arc::new(AtomicBool::new(false));
        let ftp_done = Arc::new(AtomicBool::new(false));

        let rd = reload_done.clone();
        let mut reload_handle = Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            rd.store(true, Ordering::Release);
            Ok(())
        }));

        let mut critical: JoinSet<(&'static str, Result<()>)> = JoinSet::new();
        let sd = sftp_done.clone();
        critical.spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            sd.store(true, Ordering::Release);
            ("sftp", Ok(()))
        });
        let fd = ftp_done.clone();
        critical.spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            fd.store(true, Ordering::Release);
            ("ftp", Ok(()))
        });

        let t0 = std::time::Instant::now();
        drain_servers_on_shutdown(&mut reload_handle, &mut critical, Duration::from_secs(2)).await;
        assert!(reload_done.load(Ordering::Acquire));
        assert!(sftp_done.load(Ordering::Acquire));
        assert!(ftp_done.load(Ordering::Acquire));
        assert!(reload_handle.is_none());
        assert!(critical.is_empty());
        // Concurrent wait must finish in ~120ms, not sequentially (~300ms)
        assert!(t0.elapsed() < Duration::from_millis(260));
    }

    #[tokio::test]
    async fn test_drain_servers_on_shutdown_aborts_reload_and_critical_immediately_on_timeout() {
        let reload_finished = Arc::new(AtomicBool::new(false));
        let proto_finished = Arc::new(AtomicBool::new(false));

        let rf = reload_finished.clone();
        let mut reload_handle = Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            rf.store(true, Ordering::Release);
            Ok(())
        }));

        let mut critical: JoinSet<(&'static str, Result<()>)> = JoinSet::new();
        let pf = proto_finished.clone();
        critical.spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            pf.store(true, Ordering::Release);
            ("sftp", Ok(()))
        });

        let t0 = std::time::Instant::now();
        drain_servers_on_shutdown(&mut reload_handle, &mut critical, Duration::from_millis(80))
            .await;
        assert!(t0.elapsed() < Duration::from_millis(400));
        assert!(
            reload_handle.is_none(),
            "reload_handle must be taken and aborted immediately on drain timeout"
        );
        // Drain aborted JoinSet entries to confirm critical tasks were aborted before returning
        while let Some(res) = critical.join_next().await {
            assert!(res.is_err(), "timed-out protocol task must be cancelled");
        }
        assert!(!reload_finished.load(Ordering::Acquire));
        assert!(!proto_finished.load(Ordering::Acquire));
    }
}
