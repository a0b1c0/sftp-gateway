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
use crate::storage::build_s3_operator;
use crate::storage::vfs::VirtualFs;
use anyhow::Result;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinSet;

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
    let master_key = std::env::var("APP_MASTER_KEY").ok().filter(|s| !s.trim().is_empty());

    let db = XsqldClient::new(&cfg.xsqld.db_url, &cfg.xsqld.api_key, master_key.clone())?;

    // Load encrypted S3 credentials from XSQLD into memory if not provided via env/config
    if cfg.s3.access_key_id.is_empty() || cfg.s3.secret_access_key.is_empty() {
        let mk = master_key
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("S3 credentials missing and APP_MASTER_KEY env is not set"))?;
        let secret_json = db
            .get_encrypted_secret("s3_credentials", mk)
            .await?
            .ok_or_else(|| anyhow::anyhow!("encrypted secret 's3_credentials' not found in XSQLD"))?;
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
                if let Some(p) = v.get("sftp_port").and_then(|x| x.as_u64()).and_then(|x| u16::try_from(x).ok()) {
                    if p > 0 {
                        cfg.sftp.listen_addr = replace_addr_port(&cfg.sftp.listen_addr, p);
                    }
                }
                if let Some(b) = v.get("ftp_enabled").and_then(|x| x.as_bool()) {
                    cfg.ftp.enabled = b;
                }
                if let Some(p) = v.get("ftp_port").and_then(|x| x.as_u64()).and_then(|x| u16::try_from(x).ok()) {
                    if p > 0 {
                        cfg.ftp.listen_addr = replace_addr_port(&cfg.ftp.listen_addr, p);
                    }
                }
                if let (Some(ps), Some(pe)) = (
                    v.get("pasv_start").and_then(|x| x.as_u64()).and_then(|x| u16::try_from(x).ok()),
                    v.get("pasv_end").and_then(|x| x.as_u64()).and_then(|x| u16::try_from(x).ok()),
                ) {
                    if ps >= 1024 && pe >= ps && pe - ps <= 9 {
                        cfg.ftp.passive_port_start = ps;
                        cfg.ftp.passive_port_end = pe;
                    }
                }
                if let Some(p) = v.get("reload_port").and_then(|x| x.as_u64()).and_then(|x| u16::try_from(x).ok()) {
                    if p >= 1024 {
                        cfg.reload.listen_addr = replace_addr_port(&cfg.reload.listen_addr, p);
                    }
                }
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
    let shutdown_notify = Arc::new(Notify::new());
    let startup_ready = Arc::new(AtomicBool::new(false));
    let auth = AuthService::new(db.clone());
    let vfs = VirtualFs::new(op.clone(), db.clone(), delivery_notify.clone());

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
                tracing::info!(users, bans, attempt = attempt + 1, "preloaded users and active IP bans into memory");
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
        return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to preload auth cache from XSQLD")));
    }

    let (fatal_tx, mut fatal_rx) = mpsc::channel::<String>(8);
    let mut critical_tasks: JoinSet<(&'static str, Result<()>)> = JoinSet::new();
    let mut handles = Vec::new();

    // Start core SFTP and FTP servers FIRST so startup bind/cert failures are caught
    // before the internal reload webhook ever reports runtime_ports as live.
    if cfg.sftp.enabled {
        let sftp_cfg = cfg.sftp.clone();
        let sftp_auth = auth.clone();
        let sftp_vfs = vfs.clone();
        let tx = fatal_tx.clone();
        critical_tasks.spawn(async move {
            let res = server::sftp::run_sftp_server(sftp_cfg, sftp_auth, sftp_vfs).await;
            let reason = match &res {
                Err(e) => format!("SFTP server failed: {e:#}"),
                Ok(()) => "SFTP server exited unexpectedly".to_string(),
            };
            tracing::error!("{reason}");
            let _ = tx.send(reason).await;
            ("sftp", res)
        });
    }

    if cfg.ftp.enabled {
        let ftp_cfg = cfg.ftp.clone();
        let ftp_auth = auth.clone();
        let ftp_vfs = vfs.clone();
        let tx = fatal_tx.clone();
        critical_tasks.spawn(async move {
            let res = server::ftp::run_ftp_server(ftp_cfg, ftp_auth, ftp_vfs).await;
            let reason = match &res {
                Err(e) => format!("FTP server failed: {e:#}"),
                Ok(()) => "FTP server exited unexpectedly".to_string(),
            };
            tracing::error!("{reason}");
            let _ = tx.send(reason).await;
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

    // Optional internal HTTPS reload webhook for instant cache invalidation from admin-worker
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
                let listen_addr = cfg.reload.listen_addr.clone();
                let r_auth = auth.clone();
                let r_shutdown = shutdown_notify.clone();
                let r_ready = startup_ready.clone();
                let tx = fatal_tx.clone();
                let runtime_ports = server::reload::RuntimePorts {
                    sftp_enabled: cfg.sftp.enabled,
                    sftp_port: parse_addr_port(&cfg.sftp.listen_addr, 2222),
                    ftp_enabled: cfg.ftp.enabled,
                    ftp_port: parse_addr_port(&cfg.ftp.listen_addr, 21),
                    pasv_start: cfg.ftp.passive_port_start,
                    pasv_end: cfg.ftp.passive_port_end,
                    reload_port: parse_addr_port(&cfg.reload.listen_addr, 8443),
                };
                critical_tasks.spawn(async move {
                    let res = server::reload::run_reload_server(
                        listen_addr,
                        cert_path,
                        key_path,
                        token,
                        r_auth,
                        r_shutdown,
                        runtime_ports,
                        r_ready,
                    )
                    .await;
                    let reason = match &res {
                        Err(e) => format!("internal reload webhook failed: {e:#}"),
                        Ok(()) => "internal reload webhook exited unexpectedly".to_string(),
                    };
                    tracing::error!("{reason}");
                    let _ = tx.send(reason).await;
                    ("reload", res)
                });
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

    let exit_res = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("received ctrl-c, shutting down sftp-gateway");
            Ok(())
        }
        _ = shutdown_notify.notified() => {
            tracing::info!("received restart signal via webhook, exiting cleanly for systemd restart");
            Ok(())
        }
        Some(reason) = fatal_rx.recv() => {
            Err(anyhow::anyhow!("critical server failed: {reason}"))
        }
        Some(joined) = critical_tasks.join_next(), if !critical_tasks.is_empty() => {
            Err(format_critical_exit(joined))
        }
    };

    startup_ready.store(false, Ordering::Release);
    critical_tasks.abort_all();
    for h in handles {
        h.abort();
    }
    exit_res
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
