use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Sftp,
    Ftp,
    Ftps,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Sftp => "sftp",
            Protocol::Ftp => "ftp",
            Protocol::Ftps => "ftps",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sftp" => Some(Protocol::Sftp),
            "ftp" => Some(Protocol::Ftp),
            "ftps" => Some(Protocol::Ftps),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    List,
    Read,
    Write,
    Delete,
    Mkdir,
    Rename,
}

impl Permission {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "list" => Some(Permission::List),
            "read" => Some(Permission::Read),
            "write" => Some(Permission::Write),
            "delete" => Some(Permission::Delete),
            "mkdir" => Some(Permission::Mkdir),
            "rename" => Some(Permission::Rename),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PathRule {
    pub virtual_path: String,
    pub s3_prefix: String,
    pub permissions: HashSet<Permission>,
}

#[derive(Debug, Clone)]
pub struct UserAccount {
    pub id: String,
    pub username: String,
    pub enabled: bool,
    pub allowed_protocols: HashSet<Protocol>,
    pub password_hash: Option<String>,
    pub ssh_public_keys: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub path_rules: Vec<PathRule>,
    pub managed_by: String,
    pub managed_env: Option<String>,
    pub external_binding_id: Option<String>,
    #[allow(dead_code)]
    pub fencing_revision: i64,
}

impl UserAccount {
    pub fn is_xshipping_managed(&self) -> bool {
        self.managed_by == "xshipping"
    }
}

#[derive(Debug, Clone)]
pub struct DeliveryTarget {
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub ssh_private_key: Option<String>,
    pub ssh_host_key_fingerprint: String,
    pub remote_dir: String,
    pub use_temp_suffix: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct DeliveryRoute {
    pub id: String,
    pub name: String,
    pub source_path_prefix: String,
    pub filename_glob: String,
    pub target_id: String,
    pub target_subpath: String,
}

#[derive(Debug, Clone)]
pub struct DeliveryJob {
    pub id: String,
    pub target_id: String,
    pub source_s3_key: String,
    pub remote_filename: String,
    pub remote_subpath: String,
    pub retry_count: i64,
    pub max_retries: i64,
    pub lease_updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct PullSchedule {
    pub id: String,
    pub name: String,
    pub target_id: String,
    pub remote_dir: String,
    pub filename_glob: String,
    pub s3_prefix: String,
    pub interval_secs: i64,
    pub delete_after_pull: bool,
    pub claimed_lease_until: i64,
}

#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub protocol: String,
    pub username: String,
    pub action: String,
    pub path: String,
    pub size_bytes: u64,
    pub status: String,
    pub detail: String,
    pub remote_ip: String,
}

#[derive(Debug, Clone)]
pub struct IpBanRecord {
    pub ip: String,
    pub fail_count: i64,
    pub strike_level: i64,
    pub banned_until: i64,
}
