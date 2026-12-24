use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

pub const MAX_OUTBOUND_PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ACK_PLAINTEXT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_HARD_OUTBOUND_TIMEOUT_MS: u64 = 35_000;
pub const XSHIPPING_CONNECT_STEP_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_PULL_ACK_MAX_AGE_SECS: u64 = 15 * 86_400;
pub const MIN_PULL_ACK_MAX_AGE_SECS: u64 = 3_600;
pub const MAX_PULL_ACK_MAX_AGE_SECS: u64 = 90 * 86_400;
pub const MAX_PULL_ACK_RESPONSE_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteAckCandidate {
    pub remote_path: String,
    pub filename: String,
    pub size_bytes: u64,
    pub mtime_ms: i64,
}

/// Filter discovered remote ACK candidates by `min_age_secs` (freshness), `max_age_secs`
/// (ignore ancient files when `mtime_ms > 0`), and `seen_set`, then sort newest-first
/// (`mtime_ms DESC`, tie-broken by `remote_path ASC`) before downloading.
pub fn filter_and_sort_remote_ack_candidates(
    candidates: Vec<RemoteAckCandidate>,
    seen_set: &HashSet<(String, u64, i64)>,
    now_ms: i64,
    min_age_secs: u64,
    max_age_secs: u64,
) -> (Vec<RemoteAckCandidate>, usize, usize) {
    let min_age_ms = (min_age_secs.max(30) as i64).saturating_mul(1000);
    let max_age_ms = (max_age_secs.clamp(MIN_PULL_ACK_MAX_AGE_SECS, MAX_PULL_ACK_MAX_AGE_SECS)
        as i64)
        .saturating_mul(1000);

    let mut eligible = Vec::new();
    let mut skipped_seen = 0usize;
    let mut skipped_fresh = 0usize;

    for c in candidates {
        if c.size_bytes == 0 {
            continue;
        }
        if c.mtime_ms > 0 {
            let age_ms = now_ms.saturating_sub(c.mtime_ms);
            if age_ms < min_age_ms {
                skipped_fresh += 1;
                continue;
            }
            if age_ms > max_age_ms {
                continue;
            }
        }
        if seen_set.contains(&(c.remote_path.clone(), c.size_bytes, c.mtime_ms)) {
            skipped_seen += 1;
            continue;
        }
        eligible.push(c);
    }

    eligible.sort_by(|a, b| {
        b.mtime_ms
            .cmp(&a.mtime_ms)
            .then_with(|| a.remote_path.cmp(&b.remote_path))
    });

    (eligible, skipped_seen, skipped_fresh)
}

/// Estimate the serialized JSON byte footprint of a `PulledAckFile` entry so `pull-ack`
/// stays well below Xshipping's 16 MiB response cap (`MAX_PULL_ACK_RESPONSE_BYTES = 10 MiB`).
pub fn estimate_pulled_ack_entry_json_bytes(file: &PulledAckFile) -> usize {
    const JSON_FIELD_OVERHEAD: usize = 320;
    JSON_FIELD_OVERHEAD
        .saturating_add(file.remote_path.len())
        .saturating_add(file.filename.len())
        .saturating_add(file.raw_sha256.len())
        .saturating_add(file.content_type.as_deref().map_or(0, str::len))
        .saturating_add(file.content_base64.as_deref().map_or(0, str::len))
        .saturating_add(file.error_code.as_deref().map_or(0, str::len))
}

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
    pub resolved_target_addrs: Option<Vec<SocketAddr>>,
    pub host_key_sha256: String,
    pub forbidden_self_fingerprints: Vec<String>,
    pub forbidden_self_tls_cert_sha256: Vec<String>,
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub corrupt_archive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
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
        assert_eq!(
            validate_manifest_filename("PAN_2026-01.csv"),
            Ok("PAN_2026-01.csv")
        );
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

    #[test]
    fn test_filter_sort_remote_ack_candidates_and_response_byte_budget() {
        let now_ms: i64 = 1_800_000_000_000;
        let seen = build_seen_set(&[SeenRemoteFile {
            remote_path: "/out/seen.xml".into(),
            size_bytes: 100,
            mtime_ms: now_ms - 120_000,
        }]);
        let candidates = vec![
            // Older than 15 days -> filtered out
            RemoteAckCandidate {
                remote_path: "/out/ancient.xml".into(),
                filename: "ancient.xml".into(),
                size_bytes: 100,
                mtime_ms: now_ms - (16 * 86_400 * 1000),
            },
            // Too fresh (< 30s) -> skipped_fresh
            RemoteAckCandidate {
                remote_path: "/out/fresh.xml".into(),
                filename: "fresh.xml".into(),
                size_bytes: 100,
                mtime_ms: now_ms - 10_000,
            },
            // Already seen -> skipped_seen
            RemoteAckCandidate {
                remote_path: "/out/seen.xml".into(),
                filename: "seen.xml".into(),
                size_bytes: 100,
                mtime_ms: now_ms - 120_000,
            },
            // Eligible older
            RemoteAckCandidate {
                remote_path: "/out/mid.xml".into(),
                filename: "mid.xml".into(),
                size_bytes: 100,
                mtime_ms: now_ms - 600_000,
            },
            // Eligible newest tie B
            RemoteAckCandidate {
                remote_path: "/out/new_b.xml".into(),
                filename: "new_b.xml".into(),
                size_bytes: 100,
                mtime_ms: now_ms - 60_000,
            },
            // Eligible newest tie A (must sort before B)
            RemoteAckCandidate {
                remote_path: "/out/new_a.xml".into(),
                filename: "new_a.xml".into(),
                size_bytes: 100,
                mtime_ms: now_ms - 60_000,
            },
            // Unknown mtime (0) -> not filtered by age, sorts after positive mtimes
            RemoteAckCandidate {
                remote_path: "/out/unknown_mtime.xml".into(),
                filename: "unknown_mtime.xml".into(),
                size_bytes: 100,
                mtime_ms: 0,
            },
        ];

        let (sorted, skipped_seen, skipped_fresh) = filter_and_sort_remote_ack_candidates(
            candidates,
            &seen,
            now_ms,
            30,
            DEFAULT_PULL_ACK_MAX_AGE_SECS,
        );
        assert_eq!(skipped_seen, 1);
        assert_eq!(skipped_fresh, 1);
        let paths: Vec<&str> = sorted.iter().map(|c| c.remote_path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/out/new_a.xml",
                "/out/new_b.xml",
                "/out/mid.xml",
                "/out/unknown_mtime.xml"
            ]
        );

        // Verify cumulative 10 MiB budget caps 2 MiB base64 (~2.67 MiB) files at 3 files (< 10 MiB)
        let b64_2mib = "A".repeat((MAX_ACK_PLAINTEXT_BYTES / 3 + 1) * 4);
        let sample = PulledAckFile {
            remote_path: "/out/big.xml".into(),
            filename: "big.xml".into(),
            size_bytes: MAX_ACK_PLAINTEXT_BYTES as u64,
            mtime_ms: now_ms - 60_000,
            content_type: Some("application/xml".into()),
            content_base64: Some(b64_2mib),
            raw_size_bytes: MAX_ACK_PLAINTEXT_BYTES as u64,
            raw_sha256: "0".repeat(64),
            too_large: false,
            corrupt_archive: false,
            error_code: None,
        };
        let entry_bytes = estimate_pulled_ack_entry_json_bytes(&sample);
        assert!(entry_bytes > 2_700_000 && entry_bytes < 3_000_000);
        let mut total = 256usize;
        let mut accepted = 0usize;
        for _ in 0..20 {
            if accepted > 0 && total.saturating_add(entry_bytes) > MAX_PULL_ACK_RESPONSE_BYTES {
                break;
            }
            total = total.saturating_add(entry_bytes);
            accepted += 1;
        }
        assert_eq!(accepted, 3);
        assert!(total <= MAX_PULL_ACK_RESPONSE_BYTES);
    }
}
