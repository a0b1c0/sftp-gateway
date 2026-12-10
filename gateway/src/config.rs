use anyhow::{Context, Result};
use serde::Deserialize;
use std::env;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub xsqld: XsqldConfig,
    pub s3: S3Config,
    #[serde(default)]
    pub sftp: SftpConfig,
    #[serde(default)]
    pub ftp: FtpConfig,
    #[serde(default)]
    pub delivery: DeliveryConfig,
    #[serde(default)]
    pub reload: ReloadConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct XsqldConfig {
    pub db_url: String,
    #[serde(default)]
    pub api_key: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    #[serde(default = "default_root_prefix")]
    pub root_prefix: String,
    #[serde(default)]
    pub access_key_id: String,
    #[serde(default)]
    pub secret_access_key: String,
}

fn default_root_prefix() -> String {
    "sftp/".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct SftpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_sftp_listen")]
    pub listen_addr: String,
    #[serde(default = "default_host_key_path")]
    pub host_key_path: String,
}

impl Default for SftpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: default_sftp_listen(),
            host_key_path: default_host_key_path(),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_sftp_listen() -> String {
    "0.0.0.0:2222".to_string()
}
fn default_host_key_path() -> String {
    "./sftp_host_key.pem".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct FtpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_ftp_listen")]
    pub listen_addr: String,
    #[serde(default = "default_passive_host")]
    pub passive_host: String,
    #[serde(default = "default_passive_start")]
    pub passive_port_start: u16,
    #[serde(default = "default_passive_end")]
    pub passive_port_end: u16,
    #[serde(default)]
    pub ftps_cert_path: String,
    #[serde(default)]
    pub ftps_key_path: String,
    #[serde(default)]
    pub ftps_required: bool,
}

impl Default for FtpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: default_ftp_listen(),
            passive_host: default_passive_host(),
            passive_port_start: default_passive_start(),
            passive_port_end: default_passive_end(),
            ftps_cert_path: String::new(),
            ftps_key_path: String::new(),
            ftps_required: false,
        }
    }
}

fn default_ftp_listen() -> String {
    "0.0.0.0:2121".to_string()
}
fn default_passive_host() -> String {
    "127.0.0.1".to_string()
}
fn default_passive_start() -> u16 {
    50000
}
fn default_passive_end() -> u16 {
    50100
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeliveryConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            poll_interval_secs: default_poll_interval(),
            max_concurrency: default_max_concurrency(),
        }
    }
}

fn default_poll_interval() -> u64 {
    15
}
fn default_max_concurrency() -> usize {
    3
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReloadConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_reload_listen")]
    pub listen_addr: String,
    #[serde(default)]
    pub tls_cert_path: String,
    #[serde(default)]
    pub tls_key_path: String,
    #[serde(default = "default_fallback_sync_secs")]
    pub fallback_sync_secs: u64,
}

impl Default for ReloadConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: default_reload_listen(),
            tls_cert_path: String::new(),
            tls_key_path: String::new(),
            fallback_sync_secs: default_fallback_sync_secs(),
        }
    }
}

fn default_reload_listen() -> String {
    "0.0.0.0:8443".to_string()
}
fn default_fallback_sync_secs() -> u64 {
    3600
}

impl AppConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let raw = fs::read_to_string(path.as_ref())
            .with_context(|| format!("failed to read config file: {}", path.as_ref().display()))?;
        let mut cfg: AppConfig = toml::from_str(&raw).context("failed to parse config TOML")?;

        if let Ok(v) = env::var("XSQLD_DB_URL") {
            if !v.is_empty() {
                cfg.xsqld.db_url = v;
            }
        }
        if let Ok(v) = env::var("XSQLD_KEY") {
            if !v.is_empty() {
                cfg.xsqld.api_key = v;
            }
        }
        if let Ok(v) = env::var("S3_ENDPOINT") {
            if !v.is_empty() {
                cfg.s3.endpoint = v;
            }
        }
        if let Ok(v) = env::var("S3_REGION") {
            if !v.is_empty() {
                cfg.s3.region = v;
            }
        }
        if let Ok(v) = env::var("S3_BUCKET") {
            if !v.is_empty() {
                cfg.s3.bucket = v;
            }
        }
        if let Ok(v) = env::var("S3_ROOT_PREFIX") {
            if !v.is_empty() {
                cfg.s3.root_prefix = v;
            }
        }
        if let Ok(v) = env::var("S3_ACCESS_KEY_ID") {
            if !v.is_empty() {
                cfg.s3.access_key_id = v;
            }
        }
        if let Ok(v) = env::var("S3_SECRET_ACCESS_KEY") {
            if !v.is_empty() {
                cfg.s3.secret_access_key = v;
            }
        }
        if let Ok(v) = env::var("FTP_PASSIVE_HOST") {
            if !v.is_empty() {
                cfg.ftp.passive_host = v;
            }
        }
        if let Ok(v) = env::var("RELOAD_ENABLED") {
            if !v.is_empty() {
                cfg.reload.enabled = matches!(v.as_str(), "1" | "true" | "TRUE" | "yes");
            }
        }
        if let Ok(v) = env::var("RELOAD_LISTEN_ADDR") {
            if !v.is_empty() {
                cfg.reload.listen_addr = v;
            }
        }

        // Ensure root_prefix ends with '/' if non-empty
        if !cfg.s3.root_prefix.is_empty() && !cfg.s3.root_prefix.ends_with('/') {
            cfg.s3.root_prefix.push('/');
        }

        anyhow::ensure!(!cfg.xsqld.db_url.is_empty(), "xsqld.db_url is required");
        anyhow::ensure!(!cfg.xsqld.api_key.is_empty(), "xsqld.api_key / XSQLD_KEY is required");
        anyhow::ensure!(!cfg.s3.bucket.is_empty(), "s3.bucket is required");

        Ok(cfg)
    }
}
