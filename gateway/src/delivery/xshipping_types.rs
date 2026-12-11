use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::Instant;
use zeroize::Zeroize;

pub const MAX_OUTBOUND_PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ACK_PLAINTEXT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_HARD_OUTBOUND_TIMEOUT_MS: u64 = 35_000;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeenRemoteFile {
    pub remote_path: String,
    pub size_bytes: u64,
    pub mtime_ms: i64,
}

pub fn build_seen_set(seen: &[SeenRemoteFile]) -> HashSet<(String, u64, i64)> {
    seen.iter()
        .map(|s| (s.remote_path.clone(), s.size_bytes, s.mtime_ms))
        .collect()
}

pub struct OutboundConnCreds {
    pub host: String,
    pub port: u16,
    pub host_key_sha256: String,
    pub ftps_implicit: bool,
    pub tls_max_version: Option<String>,
    pub username: String,
    pub password: Option<String>,
    pub ssh_private_key_pem: Option<String>,
    pub egress_proxy_url: Option<String>,
    pub egress_proxy_username: Option<String>,
    pub egress_proxy_password: Option<String>,
}

impl Drop for OutboundConnCreds {
    fn drop(&mut self) {
        self.username.zeroize();
        if let Some(ref mut p) = self.password {
            p.zeroize();
        }
        if let Some(ref mut k) = self.ssh_private_key_pem {
            k.zeroize();
        }
        if let Some(ref mut u) = self.egress_proxy_username {
            u.zeroize();
        }
        if let Some(ref mut p) = self.egress_proxy_password {
            p.zeroize();
        }
    }
}

pub struct OutboundPushOptions {
    pub remote_dir: String,
    pub filename: String,
    pub temp_naming_mode: String,
    pub atomic_rename: bool,
    pub allow_posix_overwrite: bool,
    pub attempt_token: String,
    pub attempt_no: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundPushReply {
    pub ok: bool,
    pub phase: String, // "completed" | "before_rename" | "during_or_after_rename"
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_bytes_written: Option<u64>,
    pub latency_ms: u64,
}

impl OutboundPushReply {
    pub fn err(
        phase: &'static str,
        retryable: bool,
        outcome: Option<&str>,
        code: &str,
        msg: impl Into<String>,
        t0: Instant,
    ) -> Self {
        Self {
            ok: false,
            phase: phase.to_string(),
            retryable,
            outcome: outcome.map(String::from),
            error_code: Some(code.to_string()),
            error_message: Some(msg.into()),
            remote_bytes_written: None,
            latency_ms: t0.elapsed().as_millis() as u64,
        }
    }

    pub fn ok(written: u64, t0: Instant) -> Self {
        Self {
            ok: true,
            phase: "completed".to_string(),
            retryable: false,
            outcome: Some("uploaded".to_string()),
            error_code: None,
            error_message: None,
            remote_bytes_written: Some(written),
            latency_ms: t0.elapsed().as_millis() as u64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PulledAckFile {
    pub remote_path: String,
    pub filename: String,
    pub size_bytes: u64,
    pub mtime_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<String>,
    pub raw_size_bytes: u64,
    pub raw_sha256: String,
    pub too_large: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundPullAckReply {
    pub ok: bool,
    pub files: Vec<PulledAckFile>,
    pub skipped_seen: usize,
    pub skipped_fresh: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl OutboundPullAckReply {
    pub fn err(code: &str, msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            files: Vec::new(),
            skipped_seen: 0,
            skipped_fresh: 0,
            error_code: Some(code.to_string()),
            error_message: Some(msg.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundAckRemoteReply {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl OutboundAckRemoteReply {
    pub fn err(code: &str, msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            action: None,
            error_code: Some(code.to_string()),
            error_message: Some(msg.into()),
        }
    }
}

pub fn validate_manifest_filename(raw: &str) -> Result<&str, &'static str> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 || s.starts_with('.') || s.contains("..") {
        return Err("invalid manifest filename");
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("manifest filename contains forbidden characters");
    }
    Ok(s)
}

pub fn validate_manifest_remote_dir(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim();
    if !s.starts_with('/') || s.len() > 512 || s.contains('\\') {
        return Err("invalid remote_dir");
    }
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok("/".to_string());
    }
    let mut out = String::with_capacity(trimmed.len());
    for seg in trimmed.split('/').skip(1) {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.len() > 64
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err("invalid remote_dir segment");
        }
        out.push('/');
        out.push_str(seg);
    }
    Ok(out)
}

/// Validate a remote full file path for `ack-remote` (must start with `/`, no traversal/control chars).
pub fn validate_remote_file_path(raw: &str) -> Result<(String, String), &'static str> {
    let s = raw.trim();
    if !s.starts_with('/') || s.len() > 640 || s.contains('\\') || s.chars().any(|c| c.is_control())
    {
        return Err("invalid remote_path");
    }
    let (dir_raw, name_raw) = s.rsplit_once('/').ok_or("invalid remote_path")?;
    if name_raw.is_empty() || name_raw == "." || name_raw == ".." || name_raw.starts_with('.') {
        return Err("invalid remote_path filename");
    }
    let dir = if dir_raw.is_empty() {
        "/".to_string()
    } else {
        validate_manifest_remote_dir(dir_raw)?
    };
    let full = if dir == "/" {
        format!("/{name_raw}")
    } else {
        format!("{dir}/{name_raw}")
    };
    Ok((full, name_raw.to_string()))
}

/// Build the temporary relative upload filename for the 3 supported temp naming modes:
/// `dot_prefix` (default), `tmp_suffix_no_dot`, and `staging_subdir`.
pub fn build_temp_rel_path(
    temp_naming_mode: &str,
    filename: &str,
    attempt_no: i64,
    attempt_token: &str,
) -> String {
    // Use LAST 12 alphanumeric chars (random entropy tail of UUID v7, never ms timestamp prefix)
    let tok_short: String = attempt_token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .rev()
        .take(12)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let tok = if tok_short.is_empty() {
        hex::encode(rand::random::<[u8; 6]>())
    } else {
        tok_short
    };
    match temp_naming_mode {
        "tmp_suffix_no_dot" => format!("{filename}.a{attempt_no}.{tok}.tmp"),
        "staging_subdir" => format!(".staging/{filename}.a{attempt_no}.{tok}.tmp"),
        _ => format!(".{filename}.a{attempt_no}.{tok}.tmp"),
    }
}

pub fn join_validated_remote(dir: &str, rel: &str) -> String {
    let rel_clean = rel.trim_start_matches('/');
    if dir == "/" {
        format!("/{rel_clean}")
    } else {
        format!("{}/{rel_clean}", dir.trim_end_matches('/'))
    }
}

pub fn is_ignorable_remote_ack_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || lower.ends_with(".tmp")
        || lower.ends_with(".part")
        || lower.ends_with(".filepart")
}

pub fn guess_content_type(filename: &str) -> &'static str {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".xml") {
        "application/xml"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".csv") {
        "text/csv"
    } else if lower.ends_with(".txt") || lower.ends_with(".ack") || lower.ends_with(".edi") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_temp_naming_modes() {
        let tok = "01950000-0000-7000-8000-abcdef123456";
        assert_eq!(
            build_temp_rel_path("dot_prefix", "PAN_001.txt", 1, tok),
            ".PAN_001.txt.a1.abcdef123456.tmp"
        );
        assert_eq!(
            build_temp_rel_path("tmp_suffix_no_dot", "PAN_001.txt", 2, tok),
            "PAN_001.txt.a2.abcdef123456.tmp"
        );
        assert_eq!(
            build_temp_rel_path("staging_subdir", "PAN_001.txt", 3, tok),
            ".staging/PAN_001.txt.a3.abcdef123456.tmp"
        );
    }

    #[test]
    fn test_validate_manifest_filename_and_remote_dir() {
        assert_eq!(validate_manifest_filename("PAN_2026-01.csv"), Ok("PAN_2026-01.csv"));
        assert!(validate_manifest_filename(".hidden").is_err());
        assert!(validate_manifest_filename("../evil").is_err());
        assert!(validate_manifest_filename("a/b.csv").is_err());

        assert_eq!(validate_manifest_remote_dir("/"), Ok("/".to_string()));
        assert_eq!(
            validate_manifest_remote_dir("/in/yodel/"),
            Ok("/in/yodel".to_string())
        );
        assert!(validate_manifest_remote_dir("relative/path").is_err());
        assert!(validate_manifest_remote_dir("/in/../out").is_err());
    }
}
