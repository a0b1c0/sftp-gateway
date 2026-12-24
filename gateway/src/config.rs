use anyhow::{Context, Result};
use serde::Deserialize;
use std::env;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub xsqld: XsqldConfig,
    #[serde(default)]
    pub s3: S3Config,
    #[serde(default)]
    pub sftp: SftpConfig,
    #[serde(default)]
    pub ftp: FtpConfig,
    #[serde(default)]
    pub delivery: DeliveryConfig,
    #[serde(default)]
    pub reload: ReloadConfig,
    #[serde(default)]
    pub xshipping: XshippingConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct XsqldConfig {
    pub db_url: String,
    #[serde(default)]
    pub api_key: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct S3Config {
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default = "default_root_prefix")]
    pub root_prefix: String,
    #[serde(default)]
    pub access_key_id: String,
    #[serde(default)]
    pub secret_access_key: String,
}

impl Default for S3Config {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            region: String::new(),
            bucket: String::new(),
            root_prefix: default_root_prefix(),
            access_key_id: String::new(),
            secret_access_key: String::new(),
        }
    }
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
    #[serde(default = "default_true")]
    pub ftps_required: bool,
    #[serde(default = "default_ftp_max_connections")]
    pub max_connections: usize,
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
            ftps_required: true,
            max_connections: default_ftp_max_connections(),
        }
    }
}

fn default_ftp_max_connections() -> usize {
    128
}

fn default_ftp_listen() -> String {
    "0.0.0.0:21".to_string()
}
fn default_passive_host() -> String {
    "127.0.0.1".to_string()
}
fn default_passive_start() -> u16 {
    50000
}
fn default_passive_end() -> u16 {
    50009
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeliveryConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    #[serde(default)]
    pub allow_private_targets: bool,
    #[serde(default)]
    pub allowed_private_cidrs: Vec<String>,
    #[serde(default)]
    pub allow_unverified_sftp_host_key: bool,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            poll_interval_secs: default_poll_interval(),
            max_concurrency: default_max_concurrency(),
            allow_private_targets: false,
            allowed_private_cidrs: Vec::new(),
            allow_unverified_sftp_host_key: false,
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

#[derive(Clone, Deserialize)]
pub struct XshippingConfig {
    #[serde(default)]
    pub staging_token: Option<String>,
    #[serde(default)]
    pub staging_token_next: Option<String>,
    #[serde(default)]
    pub prod_token: Option<String>,
    #[serde(default)]
    pub prod_token_next: Option<String>,
    #[serde(default)]
    pub sandbox_hosts: Vec<String>,
    #[serde(default)]
    pub plaintext_ftp_allowlist: Vec<String>,
    #[serde(default)]
    pub egress_proxy_allowlist: Vec<String>,
    #[serde(default)]
    pub self_ips: Vec<String>,
    #[serde(default = "default_prod_concurrency")]
    pub prod_concurrency: usize,
    #[serde(default = "default_staging_concurrency")]
    pub staging_concurrency: usize,
    #[serde(default = "default_per_account_concurrency")]
    pub per_account_concurrency: usize,
    #[serde(default = "default_memory_budget_mib")]
    pub memory_budget_mib: usize,
    #[serde(default = "default_graceful_shutdown_secs")]
    pub graceful_shutdown_secs: u64,
    #[serde(default)]
    pub xqueued_staging_url: Option<String>,
    #[serde(default)]
    pub xqueued_staging_token: Option<String>,
    #[serde(default)]
    pub xqueued_prod_url: Option<String>,
    #[serde(default)]
    pub xqueued_prod_token: Option<String>,
    #[serde(default = "default_xqueued_inbound_queue")]
    pub xqueued_inbound_queue: String,
}

impl std::fmt::Debug for XshippingConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn redact(opt: &Option<String>) -> &'static str {
            if opt.is_some() {
                "Some(<redacted>)"
            } else {
                "None"
            }
        }
        f.debug_struct("XshippingConfig")
            .field("staging_token", &redact(&self.staging_token))
            .field("staging_token_next", &redact(&self.staging_token_next))
            .field("prod_token", &redact(&self.prod_token))
            .field("prod_token_next", &redact(&self.prod_token_next))
            .field("sandbox_hosts", &self.sandbox_hosts)
            .field("plaintext_ftp_allowlist", &self.plaintext_ftp_allowlist)
            .field("egress_proxy_allowlist", &self.egress_proxy_allowlist)
            .field("self_ips", &self.self_ips)
            .field("prod_concurrency", &self.prod_concurrency)
            .field("staging_concurrency", &self.staging_concurrency)
            .field("per_account_concurrency", &self.per_account_concurrency)
            .field("memory_budget_mib", &self.memory_budget_mib)
            .field("graceful_shutdown_secs", &self.graceful_shutdown_secs)
            .field("xqueued_staging_url", &self.xqueued_staging_url)
            .field(
                "xqueued_staging_token",
                &redact(&self.xqueued_staging_token),
            )
            .field("xqueued_prod_url", &self.xqueued_prod_url)
            .field("xqueued_prod_token", &redact(&self.xqueued_prod_token))
            .field("xqueued_inbound_queue", &self.xqueued_inbound_queue)
            .finish()
    }
}

impl Drop for AppConfig {
    fn drop(&mut self) {
        self.xshipping.zeroize_secrets();
    }
}

impl XshippingConfig {
    /// Zeroize all plaintext bearer/xqueued secret tokens in memory after runtime components
    /// (KeyRing, XqueuedInboundNotifier) have been initialized.
    pub fn zeroize_secrets(&mut self) {
        use zeroize::Zeroize;
        for opt in [
            &mut self.staging_token,
            &mut self.staging_token_next,
            &mut self.prod_token,
            &mut self.prod_token_next,
            &mut self.xqueued_staging_token,
            &mut self.xqueued_prod_token,
        ] {
            if let Some(mut s) = opt.take() {
                s.zeroize();
            }
        }
    }
}

impl Default for XshippingConfig {
    fn default() -> Self {
        Self {
            staging_token: None,
            staging_token_next: None,
            prod_token: None,
            prod_token_next: None,
            sandbox_hosts: Vec::new(),
            plaintext_ftp_allowlist: Vec::new(),
            egress_proxy_allowlist: Vec::new(),
            self_ips: Vec::new(),
            prod_concurrency: default_prod_concurrency(),
            staging_concurrency: default_staging_concurrency(),
            per_account_concurrency: default_per_account_concurrency(),
            memory_budget_mib: default_memory_budget_mib(),
            graceful_shutdown_secs: default_graceful_shutdown_secs(),
            xqueued_staging_url: None,
            xqueued_staging_token: None,
            xqueued_prod_url: None,
            xqueued_prod_token: None,
            xqueued_inbound_queue: default_xqueued_inbound_queue(),
        }
    }
}

fn default_prod_concurrency() -> usize {
    6
}
fn default_staging_concurrency() -> usize {
    2
}
fn default_per_account_concurrency() -> usize {
    2
}
fn default_memory_budget_mib() -> usize {
    96
}
fn default_graceful_shutdown_secs() -> u64 {
    55
}
fn default_xqueued_inbound_queue() -> String {
    "sftp-inbound".to_string()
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
        if let Ok(v) = env::var("FTPS_REQUIRED") {
            if !v.trim().is_empty() {
                cfg.ftp.ftps_required = parse_bool_env(&v);
            }
        }
        if let Ok(v) = env::var("FTP_MAX_CONNECTIONS") {
            if let Ok(n) = v.trim().parse::<usize>() {
                if n > 0 {
                    cfg.ftp.max_connections = n;
                }
            }
        }
        if let Ok(v) = env::var("DELIVERY_ALLOW_PRIVATE_TARGETS") {
            if !v.trim().is_empty() {
                cfg.delivery.allow_private_targets = parse_bool_env(&v);
            }
        }
        if let Ok(v) = env::var("DELIVERY_ALLOWED_PRIVATE_CIDRS") {
            if !v.trim().is_empty() {
                cfg.delivery.allowed_private_cidrs = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
        if let Ok(v) = env::var("DELIVERY_ALLOW_UNVERIFIED_SFTP_HOST_KEY") {
            if !v.trim().is_empty() {
                cfg.delivery.allow_unverified_sftp_host_key = parse_bool_env(&v);
            }
        }
        if let Ok(v) = env::var("RELOAD_ENABLED") {
            if !v.trim().is_empty() {
                cfg.reload.enabled = parse_bool_env(&v);
            }
        }
        if let Ok(v) = env::var("RELOAD_LISTEN_ADDR") {
            if !v.is_empty() {
                cfg.reload.listen_addr = v;
            }
        }
        if let Ok(v) = env::var("XSHIPPING_STAGING_TOKEN") {
            if !v.trim().is_empty() {
                cfg.xshipping.staging_token = Some(v);
            }
        }
        if let Ok(v) = env::var("XSHIPPING_STAGING_TOKEN_NEXT") {
            if !v.trim().is_empty() {
                cfg.xshipping.staging_token_next = Some(v);
            }
        }
        if let Ok(v) = env::var("XSHIPPING_PROD_TOKEN") {
            if !v.trim().is_empty() {
                cfg.xshipping.prod_token = Some(v);
            }
        }
        if let Ok(v) = env::var("XSHIPPING_PROD_TOKEN_NEXT") {
            if !v.trim().is_empty() {
                cfg.xshipping.prod_token_next = Some(v);
            }
        }
        if let Ok(v) = env::var("XSHIPPING_SANDBOX_HOSTS")
            .or_else(|_| env::var("SG_MANIFEST_RUNNER_SANDBOX_HOSTS"))
        {
            if !v.trim().is_empty() {
                cfg.xshipping.sandbox_hosts = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
        if let Ok(v) = env::var("XSHIPPING_PLAINTEXT_FTP_ALLOWLIST") {
            if !v.trim().is_empty() {
                cfg.xshipping.plaintext_ftp_allowlist = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
        if let Ok(v) = env::var("XSHIPPING_EGRESS_PROXY_ALLOWLIST") {
            if !v.trim().is_empty() {
                cfg.xshipping.egress_proxy_allowlist = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
        if let Ok(v) = env::var("XSHIPPING_SELF_IPS") {
            if !v.trim().is_empty() {
                cfg.xshipping.self_ips = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
        if let Ok(v) = env::var("XSHIPPING_PROD_CONCURRENCY") {
            if let Ok(n) = v.trim().parse::<usize>() {
                if n > 0 {
                    cfg.xshipping.prod_concurrency = n;
                }
            }
        }
        if let Ok(v) = env::var("XSHIPPING_STAGING_CONCURRENCY") {
            if let Ok(n) = v.trim().parse::<usize>() {
                if n > 0 {
                    cfg.xshipping.staging_concurrency = n;
                }
            }
        }
        if let Ok(v) = env::var("XSHIPPING_PER_ACCOUNT_CONCURRENCY") {
            if let Ok(n) = v.trim().parse::<usize>() {
                if n > 0 {
                    cfg.xshipping.per_account_concurrency = n;
                }
            }
        }
        if let Ok(v) = env::var("XSHIPPING_MEMORY_BUDGET_MIB") {
            if let Ok(n) = v.trim().parse::<usize>() {
                if n > 0 {
                    cfg.xshipping.memory_budget_mib = n;
                }
            }
        }
        if let Ok(v) = env::var("XSHIPPING_GRACEFUL_SHUTDOWN_SECS") {
            if let Ok(n) = v.trim().parse::<u64>() {
                if n > 0 {
                    cfg.xshipping.graceful_shutdown_secs = n;
                }
            }
        }
        if let Ok(v) = env::var("XQUEUED_STAGING_URL") {
            if !v.trim().is_empty() {
                cfg.xshipping.xqueued_staging_url = Some(v);
            }
        }
        if let Ok(v) = env::var("XQUEUED_STAGING_TOKEN") {
            if !v.trim().is_empty() {
                cfg.xshipping.xqueued_staging_token = Some(v);
            }
        }
        if let Ok(v) = env::var("XQUEUED_PROD_URL") {
            if !v.trim().is_empty() {
                cfg.xshipping.xqueued_prod_url = Some(v);
            }
        }
        if let Ok(v) = env::var("XQUEUED_PROD_TOKEN") {
            if !v.trim().is_empty() {
                cfg.xshipping.xqueued_prod_token = Some(v);
            }
        }
        if let Ok(v) = env::var("XQUEUED_INBOUND_QUEUE") {
            if !v.trim().is_empty() {
                cfg.xshipping.xqueued_inbound_queue = v.trim().to_string();
            }
        }

        // Ensure root_prefix ends with '/' if non-empty
        if !cfg.s3.root_prefix.is_empty() && !cfg.s3.root_prefix.ends_with('/') {
            cfg.s3.root_prefix.push('/');
        }

        anyhow::ensure!(!cfg.xsqld.db_url.is_empty(), "xsqld.db_url is required");
        anyhow::ensure!(
            !cfg.xsqld.api_key.is_empty(),
            "xsqld.api_key / XSQLD_KEY is required"
        );

        Ok(cfg)
    }
}

fn parse_bool_env(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_minimal_config_without_s3_section() {
        let toml_str = r#"
[xsqld]
db_url = "https://example.xsqld.dev"
api_key = "secret"
"#;
        let cfg: AppConfig = toml::from_str(toml_str).expect("minimal config should parse");
        assert!(cfg.s3.endpoint.is_empty());
        assert!(cfg.s3.region.is_empty());
        assert!(cfg.s3.bucket.is_empty());
        assert_eq!(cfg.s3.root_prefix, "sftp/");

        assert_eq!(cfg.ftp.listen_addr, "0.0.0.0:21");
        assert_eq!(cfg.ftp.passive_port_start, 50000);
        assert_eq!(cfg.ftp.passive_port_end, 50009);
        assert!(cfg.ftp.ftps_required);

        assert!(!cfg.delivery.allow_private_targets);
        assert!(cfg.delivery.allowed_private_cidrs.is_empty());
        assert!(!cfg.delivery.allow_unverified_sftp_host_key);
    }

    #[test]
    fn test_delivery_security_flags_and_ftps_override() {
        let toml_str = r#"
[xsqld]
db_url = "https://example.xsqld.dev"
api_key = "secret"

[ftp]
ftps_required = false

[delivery]
allow_private_targets = true
allowed_private_cidrs = ["10.0.0.0/8", "192.168.1.5"]
allow_unverified_sftp_host_key = true
"#;
        let cfg: AppConfig = toml::from_str(toml_str).expect("explicit config should parse");
        assert!(!cfg.ftp.ftps_required);
        assert!(cfg.delivery.allow_private_targets);
        assert_eq!(
            cfg.delivery.allowed_private_cidrs,
            vec!["10.0.0.0/8".to_string(), "192.168.1.5".to_string()]
        );
        assert!(cfg.delivery.allow_unverified_sftp_host_key);
    }

    #[test]
    fn test_parse_bool_env() {
        assert!(parse_bool_env("1"));
        assert!(parse_bool_env("true"));
        assert!(parse_bool_env("TRUE"));
        assert!(parse_bool_env(" yes "));
        assert!(!parse_bool_env("0"));
        assert!(!parse_bool_env("false"));
        assert!(!parse_bool_env("FALSE"));
        assert!(!parse_bool_env("no"));
    }
}
