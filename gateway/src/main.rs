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
use std::sync::Arc;
use tokio::sync::Notify;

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

    let op = build_s3_operator(&cfg.s3)?;
    let delivery_notify = Arc::new(Notify::new());
    let auth = AuthService::new(db.clone());
    let vfs = VirtualFs::new(op.clone(), db.clone(), delivery_notify.clone());

    // Initial load of active IP bans from XSQLD into memory
    match db.list_active_ip_bans().await {
        Ok(bans) => {
            let count = bans.len();
            auth.ban_guard().sync_from_db(bans);
            tracing::info!(count, "loaded active IP bans from XSQLD");
        }
        Err(e) => {
            tracing::warn!(error = %e, "failed to load initial IP bans from XSQLD");
        }
    }

    let mut handles = Vec::new();

    // Sync IP bans from XSQLD every 15s so admin manual bans/unbans take effect without restart
    {
        let sync_db = db.clone();
        let sync_guard = auth.ban_guard().clone();
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
            interval.tick().await; // skip immediate first tick
            loop {
                interval.tick().await;
                match sync_db.list_active_ip_bans().await {
                    Ok(bans) => sync_guard.sync_from_db(bans),
                    Err(e) => tracing::warn!(error = %e, "failed to sync IP bans from XSQLD"),
                }
            }
        }));
    }

    if cfg.sftp.enabled {
        let sftp_cfg = cfg.sftp.clone();
        let sftp_auth = auth.clone();
        let sftp_vfs = vfs.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = server::sftp::run_sftp_server(sftp_cfg, sftp_auth, sftp_vfs).await {
                tracing::error!(error = %e, "SFTP server failed");
            }
        }));
    }

    if cfg.ftp.enabled {
        let ftp_cfg = cfg.ftp.clone();
        let ftp_auth = auth.clone();
        let ftp_vfs = vfs.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = server::ftp::run_ftp_server(ftp_cfg, ftp_auth, ftp_vfs).await {
                tracing::error!(error = %e, "FTP server failed");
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

        let p_db = db.clone();
        let p_op = op.clone();
        handles.push(tokio::spawn(async move {
            pull::run_pull_and_maintenance_worker(p_db, p_op).await;
        }));
    }

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down sftp-gateway");
    for h in handles {
        h.abort();
    }
    Ok(())
}
