use crate::auth::acl::glob_match;
use crate::db::models::DeliveryTarget;
use crate::delivery::archive::{
    maybe_decompress_by_filename_with_permit, DecompressError, MAX_DECOMPRESSED_BYTES,
};
use crate::delivery::net_guard::{
    connect_via_socks5h, connect_via_socks5h_pinned, is_safe_remote_filename,
    resolve_and_validate_strict_ssrf, resolve_and_validate_target, select_pinned_addr,
    validate_remote_path_segment_list, OutboundPolicy, SsrfConnectError,
};
use crate::delivery::xshipping_types::{
    build_seen_set, build_temp_rel_path, estimate_pulled_ack_entry_json_bytes,
    filter_and_sort_remote_ack_candidates, guess_content_type, is_ignorable_remote_ack_filename,
    join_validated_remote, validate_manifest_remote_dir, validate_remote_file_path,
    OutboundAckRemoteReply, OutboundConnCreds, OutboundPullAckReply, OutboundPushOptions,
    OutboundPushReply, PulledAckFile, RemoteAckCandidate, SeenRemoteFile,
    MAX_PULL_ACK_RESPONSE_BYTES, XSHIPPING_CONNECT_STEP_TIMEOUT,
};
use crate::server::xshipping_api::{GlobalMemoryBudget, MemoryBudgetGuard};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use opendal::Operator;
use russh::keys::{decode_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::error::Error as SftpClientError;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{OpenFlags, StatusCode as SftpStatusCode};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const OP_TIMEOUT: Duration = Duration::from_secs(30);
const CHUNK_TIMEOUT: Duration = Duration::from_secs(60);
const PUSH_TRANSFER_TIMEOUT: Duration = Duration::from_secs(25 * 60);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
const XSHIPPING_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

async fn close_sftp_session_bounded(
    handle: russh::client::Handle<ClientHandler>,
    sftp: SftpSession,
) {
    let _ = timeout(XSHIPPING_CLOSE_TIMEOUT, sftp.close()).await;
    let _ = timeout(
        XSHIPPING_CLOSE_TIMEOUT,
        handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
    )
    .await;
}

pub fn is_sftp_deterministic_open_error(err: &SftpClientError) -> bool {
    matches!(
        err,
        SftpClientError::Status(s)
            if matches!(
                s.status_code,
                SftpStatusCode::NoSuchFile | SftpStatusCode::PermissionDenied
            )
    )
}

pub fn is_sftp_stat_unsupported_or_denied(err: &SftpClientError) -> bool {
    matches!(
        err,
        SftpClientError::Status(s)
            if matches!(
                s.status_code,
                SftpStatusCode::PermissionDenied | SftpStatusCode::OpUnsupported
            )
    )
}

pub fn is_sftp_not_found(err: &SftpClientError) -> bool {
    matches!(
        err,
        SftpClientError::Status(s) if s.status_code == SftpStatusCode::NoSuchFile
    )
}

pub fn fingerprint_matches_any(actual_raw: &str, candidates: &[String]) -> bool {
    candidates
        .iter()
        .any(|cand| fingerprint_matches(cand, actual_raw))
}

#[derive(Debug)]
pub struct PulledFileRecord {
    pub remote_path: String,
    pub s3_key: String,
    pub size_bytes: u64,
}

struct ClientHandler {
    expected_fingerprint: String,
    allow_unverified_host_key: bool,
    forbidden_self_fingerprints: Vec<String>,
    self_loop_detected: Arc<AtomicBool>,
}

fn normalize_sha256_fp(raw: &str) -> &str {
    let trimmed = raw.trim();
    let body = match trimmed.get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case("sha256:") => &trimmed[7..],
        _ => trimmed,
    };
    body.trim().trim_end_matches('=')
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn fingerprint_matches(expected_raw: &str, actual_raw: &str) -> bool {
    let expected = normalize_sha256_fp(expected_raw);
    let actual = normalize_sha256_fp(actual_raw);
    if expected.is_empty() || actual.is_empty() {
        return false;
    }
    constant_time_eq(expected.as_bytes(), actual.as_bytes())
}

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fp = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        if !self.forbidden_self_fingerprints.is_empty()
            && fingerprint_matches_any(&fp, &self.forbidden_self_fingerprints)
        {
            self.self_loop_detected.store(true, Ordering::Release);
            tracing::error!(
                actual = %fp,
                "refusing SFTP connection: remote server presented this gateway's own SSH host key (self-loop forbidden)"
            );
            return Ok(false);
        }
        let expected = self.expected_fingerprint.trim();
        if expected.is_empty() {
            if self.allow_unverified_host_key {
                tracing::warn!(
                    "SFTP target has empty ssh_host_key_fingerprint; allowing connection because allow_unverified_sftp_host_key=true"
                );
                return Ok(true);
            }
            tracing::error!(
                "refusing SFTP connection: ssh_host_key_fingerprint is empty and allow_unverified_sftp_host_key is false"
            );
            return Ok(false);
        }
        let matched = fingerprint_matches(expected, &fp);
        if !matched {
            tracing::error!(
                expected = %expected,
                actual = %fp,
                "SFTP target host key fingerprint mismatch (possible MITM)"
            );
        }
        Ok(matched)
    }
}

/// SFTP client tuning for WAN / cross-region / rate-limited MFT links:
/// `russh-sftp` 4.0 defaults to `max_concurrent_writes = 16` (512 KiB in-flight) with
/// `request_timeout_secs = 10` counted from stream enqueue. Over ~200ms RTT WAN links a
/// 336 KiB+ batch drains slower than 10s across 16 queued packets and fails with
/// `SFTP_FLUSH_TMP_FAILED: Timeout` well before the 35s outer deadline.
/// Lowering write concurrency to 8 (256 KiB window) and aligning per-request timeout to 30s
/// eliminates premature `Error::Timeout` while preserving pipelined throughput.
fn sftp_client_config() -> russh_sftp::client::Config {
    russh_sftp::client::Config {
        max_concurrent_writes: 8,
        request_timeout_secs: 30,
        ..russh_sftp::client::Config::default()
    }
}

async fn connect_sftp(target: &DeliveryTarget, policy: &OutboundPolicy) -> Result<SftpSession> {
    let validated_addrs = resolve_and_validate_target(&target.host, target.port, policy).await?;

    let client_cfg = russh::client::Config {
        inactivity_timeout: Some(Duration::from_secs(60)),
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
        ..Default::default()
    };
    let config = Arc::new(client_cfg);

    let mut connected_session = None;
    let mut last_err = None;
    for addr in validated_addrs {
        let handler = ClientHandler {
            expected_fingerprint: target.ssh_host_key_fingerprint.clone(),
            allow_unverified_host_key: policy.allow_unverified_sftp_host_key,
            forbidden_self_fingerprints: Vec::new(),
            self_loop_detected: Arc::new(AtomicBool::new(false)),
        };
        match timeout(
            CONNECT_TIMEOUT,
            russh::client::connect(config.clone(), addr, handler),
        )
        .await
        {
            Ok(Ok(sess)) => {
                connected_session = Some(sess);
                break;
            }
            Ok(Err(e)) => {
                tracing::debug!(
                    host = %target.host,
                    port = target.port,
                    addr = %addr,
                    error = %e,
                    "SFTP connect attempt failed, trying next resolved address if available"
                );
                last_err = Some(anyhow!(
                    "failed to connect SFTP target {}:{} ({addr}): {e}",
                    target.host,
                    target.port
                ));
            }
            Err(_) => {
                tracing::debug!(
                    host = %target.host,
                    port = target.port,
                    addr = %addr,
                    "SFTP connect attempt timed out, trying next resolved address if available"
                );
                last_err = Some(anyhow!(
                    "SFTP TCP/SSH connect timed out for {}:{} ({addr})",
                    target.host,
                    target.port
                ));
            }
        }
    }

    let mut session = connected_session.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            anyhow!(
                "failed to connect SFTP target {}:{}",
                target.host,
                target.port
            )
        })
    })?;

    timeout(OP_TIMEOUT, async {
        let authed = if let Some(ref pem) = target.ssh_private_key {
            let key = decode_secret_key(pem, None).context("invalid target SSH private key")?;
            let hash_alg = session
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten();
            let res = session
                .authenticate_publickey(
                    &target.username,
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                )
                .await
                .context("SFTP publickey auth failed")?;
            res.success()
        } else if let Some(ref pw) = target.password {
            let res = session
                .authenticate_password(&target.username, pw)
                .await
                .context("SFTP password auth failed")?;
            res.success()
        } else {
            return Err(anyhow!(
                "SFTP target '{}' has neither password nor ssh_private_key",
                target.name
            ));
        };

        if !authed {
            return Err(anyhow!("SFTP authentication rejected by {}", target.host));
        }

        let channel = session
            .channel_open_session()
            .await
            .context("failed to open SSH session channel")?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .context("failed to request sftp subsystem")?;

        SftpSession::new_with_config(channel.into_stream(), sftp_client_config())
            .await
            .context("failed to initialize SFTP client session")
    })
    .await
    .with_context(|| format!("SFTP auth/subsystem init timed out for {}", target.host))?
}

async fn copy_to_sftp<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
) -> Result<u64> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = timeout(CHUNK_TIMEOUT, reader.read(&mut buf))
            .await
            .context("timed out reading source stream for SFTP upload")?
            .context("failed reading source stream for SFTP upload")?;
        if n == 0 {
            break;
        }
        timeout(CHUNK_TIMEOUT, writer.write_all(&buf[..n]))
            .await
            .context("timed out writing chunk to remote SFTP file")?
            .context("failed writing chunk to remote SFTP file")?;
        total += n as u64;
    }
    Ok(total)
}

pub async fn push_sftp<R: AsyncRead + Unpin>(
    target: &DeliveryTarget,
    policy: &OutboundPolicy,
    remote_subpath: &str,
    remote_filename: &str,
    mut reader: R,
) -> Result<()> {
    if !is_safe_remote_filename(remote_filename) {
        return Err(anyhow!(
            "unsafe remote filename rejected for SFTP push: {remote_filename:?}"
        ));
    }
    validate_remote_path_segment_list(&target.remote_dir)
        .with_context(|| format!("invalid target remote_dir '{}'", target.remote_dir))?;
    validate_remote_path_segment_list(remote_subpath)
        .with_context(|| format!("invalid remote_subpath '{remote_subpath}'"))?;

    let sftp = connect_sftp(target, policy).await?;

    let dir = join_remote_dir(&target.remote_dir, remote_subpath);
    ensure_remote_dir(&sftp, &dir).await;

    let final_path = if dir == "/" {
        format!("/{remote_filename}")
    } else {
        format!("{dir}/{remote_filename}")
    };

    if target.use_temp_suffix {
        let attempt_hex = hex::encode(rand::random::<[u8; 4]>());
        let tmp_path = format!("{final_path}.{attempt_hex}.part");
        let mut f = timeout(OP_TIMEOUT, sftp.create(&tmp_path))
            .await
            .with_context(|| format!("timed out creating remote temp file {tmp_path}"))?
            .with_context(|| format!("failed to create remote temp file {tmp_path}"))?;
        let upload_res: Result<()> = async {
            timeout(PUSH_TRANSFER_TIMEOUT, copy_to_sftp(&mut reader, &mut f))
                .await
                .with_context(|| format!("SFTP upload timed out for {tmp_path}"))??;
            timeout(OP_TIMEOUT, f.shutdown())
                .await
                .with_context(|| format!("timed out closing remote temp file {tmp_path}"))?
                .with_context(|| format!("failed closing remote temp file {tmp_path}"))?;
            drop(f);
            let posix_ok = timeout(OP_TIMEOUT, sftp.posix_rename(&tmp_path, &final_path))
                .await
                .with_context(|| format!("timed out posix-renaming {tmp_path} -> {final_path}"))?
                .with_context(|| format!("failed posix-renaming {tmp_path} -> {final_path}"))?;
            if !posix_ok {
                let _ = timeout(OP_TIMEOUT, sftp.remove_file(&final_path)).await;
                timeout(OP_TIMEOUT, sftp.rename(&tmp_path, &final_path))
                    .await
                    .with_context(|| format!("timed out renaming {tmp_path} -> {final_path}"))?
                    .with_context(|| format!("failed to rename {tmp_path} -> {final_path}"))?;
            }
            Ok(())
        }
        .await;
        if let Err(e) = upload_res {
            let _ = timeout(OP_TIMEOUT, sftp.remove_file(&tmp_path)).await;
            let _ = timeout(CLOSE_TIMEOUT, sftp.close()).await;
            return Err(e);
        }
    } else {
        let mut f = timeout(OP_TIMEOUT, sftp.create(&final_path))
            .await
            .with_context(|| format!("timed out creating remote file {final_path}"))?
            .with_context(|| format!("failed to create remote file {final_path}"))?;
        timeout(PUSH_TRANSFER_TIMEOUT, copy_to_sftp(&mut reader, &mut f))
            .await
            .with_context(|| format!("SFTP upload timed out for {final_path}"))??;
        timeout(OP_TIMEOUT, f.shutdown())
            .await
            .with_context(|| format!("timed out closing remote file {final_path}"))?
            .with_context(|| format!("failed closing remote file {final_path}"))?;
    }

    let _ = timeout(CLOSE_TIMEOUT, sftp.close()).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn pull_sftp_files<F, Fut, G, GFut>(
    target: &DeliveryTarget,
    policy: &OutboundPolicy,
    remote_dir: &str,
    filename_glob: &str,
    s3_prefix: &str,
    delete_after_pull: bool,
    op: &Operator,
    already_pulled: F,
    on_pulled: G,
) -> Result<usize>
where
    F: Fn(String, u64) -> Fut,
    Fut: Future<Output = Result<bool>>,
    G: Fn(PulledFileRecord) -> GFut,
    GFut: Future<Output = Result<()>>,
{
    let sftp = connect_sftp(target, policy).await?;
    let dir = join_remote_dir(&target.remote_dir, remote_dir);
    let entries = timeout(OP_TIMEOUT, sftp.read_dir(&dir))
        .await
        .with_context(|| format!("timed out reading remote SFTP dir {dir}"))?
        .with_context(|| format!("failed to read remote SFTP dir {dir}"))?;

    let mut pulled_count = 0usize;
    let mut chunk = vec![0u8; 64 * 1024];

    for entry in entries {
        let name = entry.file_name();
        if name == "." || name == ".." || entry.file_type().is_dir() {
            continue;
        }
        if !is_safe_remote_filename(&name) {
            tracing::warn!(
                target = %target.name,
                remote_dir = %dir,
                filename = %name,
                "skipping unsafe remote SFTP filename"
            );
            continue;
        }
        if name.ends_with(".tmp") || name.ends_with(".part") || !glob_match(filename_glob, &name) {
            continue;
        }
        let remote_path = if dir == "/" {
            format!("/{name}")
        } else {
            format!("{dir}/{name}")
        };

        let size = match entry.metadata().size {
            Some(s) => s,
            None => match timeout(OP_TIMEOUT, sftp.metadata(&remote_path))
                .await
                .with_context(|| format!("timed out fetching SFTP metadata for {remote_path}"))?
            {
                Ok(meta) => match meta.size {
                    Some(s) => s,
                    None => {
                        tracing::warn!(
                            target = %target.name,
                            remote_path = %remote_path,
                            "skipping remote SFTP file without size metadata"
                        );
                        continue;
                    }
                },
                Err(e) => {
                    tracing::warn!(
                        target = %target.name,
                        remote_path = %remote_path,
                        error = %e,
                        "failed to stat remote SFTP file for size; skipping"
                    );
                    continue;
                }
            },
        };

        if already_pulled(remote_path.clone(), size).await? {
            continue;
        }

        let s3_key = format!("{s3_prefix}{name}");
        let mut f = timeout(OP_TIMEOUT, sftp.open(&remote_path))
            .await
            .with_context(|| format!("timed out opening remote SFTP file {remote_path}"))?
            .with_context(|| format!("failed to open remote file {remote_path}"))?;
        let mut writer = op.writer(&s3_key).await?;
        let transfer_res: Result<u64> = async {
            let mut total = 0u64;
            loop {
                let n = timeout(CHUNK_TIMEOUT, f.read(&mut chunk))
                    .await
                    .with_context(|| format!("timed out reading remote SFTP file {remote_path}"))?
                    .with_context(|| format!("failed reading remote SFTP file {remote_path}"))?;
                if n == 0 {
                    break;
                }
                timeout(CHUNK_TIMEOUT, writer.write(chunk[..n].to_vec()))
                    .await
                    .with_context(|| format!("timed out writing pulled S3 object {s3_key}"))?
                    .with_context(|| format!("failed writing pulled S3 object {s3_key}"))?;
                total += n as u64;
            }
            if total != size {
                return Err(anyhow!(
                    "SFTP transfer size mismatch for {remote_path}: expected {size} bytes, got {total} bytes"
                ));
            }
            Ok(total)
        }
        .await;

        let total = match transfer_res {
            Ok(total) => total,
            Err(e) => {
                let _ = timeout(OP_TIMEOUT, writer.abort()).await;
                return Err(e);
            }
        };

        if let Err(e) = timeout(CHUNK_TIMEOUT, writer.close())
            .await
            .with_context(|| format!("timed out finalizing pulled S3 object {s3_key}"))
            .and_then(|r| r.with_context(|| format!("failed finalizing pulled S3 object {s3_key}")))
        {
            let _ = timeout(OP_TIMEOUT, writer.abort()).await;
            return Err(e);
        }

        on_pulled(PulledFileRecord {
            remote_path: remote_path.clone(),
            s3_key,
            size_bytes: total,
        })
        .await?;

        if delete_after_pull {
            match timeout(OP_TIMEOUT, sftp.remove_file(&remote_path)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(
                        target = %target.name,
                        remote_path = %remote_path,
                        error = %e,
                        "failed to delete remote SFTP file after pull"
                    );
                }
                Err(_) => {
                    tracing::warn!(
                        target = %target.name,
                        remote_path = %remote_path,
                        "timed out deleting remote SFTP file after pull"
                    );
                }
            }
        }

        pulled_count += 1;
    }

    let _ = timeout(CLOSE_TIMEOUT, sftp.close()).await;
    Ok(pulled_count)
}

fn join_remote_dir(base: &str, sub: &str) -> String {
    let b = base.trim().trim_matches('/');
    let s = sub.trim().trim_matches('/');
    match (b.is_empty(), s.is_empty()) {
        (true, true) => "/".to_string(),
        (false, true) => format!("/{b}"),
        (true, false) => format!("/{s}"),
        (false, false) => format!("/{b}/{s}"),
    }
}

async fn ensure_remote_dir(sftp: &SftpSession, dir: &str) {
    let mut cur = String::new();
    for seg in dir.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        let exists = matches!(timeout(OP_TIMEOUT, sftp.metadata(&cur)).await, Ok(Ok(_)));
        if !exists {
            let _ = timeout(OP_TIMEOUT, sftp.create_dir(&cur)).await;
        }
    }
}

// ---------------- Stateless Xshipping SFTP Operations (F7) ----------------

async fn connect_xshipping_sftp_tcp(
    creds: &OutboundConnCreds,
) -> std::result::Result<TcpStream, SsrfConnectError> {
    if let Some(ref proxy_url) = creds.egress_proxy_url {
        if !proxy_url.trim().is_empty() {
            let fut = async {
                if let Some(ref pre_addrs) = creds.resolved_target_addrs {
                    let pinned = select_pinned_addr(pre_addrs, "target")?;
                    connect_via_socks5h_pinned(
                        proxy_url,
                        creds.egress_proxy_username.as_deref(),
                        creds.egress_proxy_password.as_deref(),
                        pinned,
                    )
                    .await
                } else {
                    connect_via_socks5h(
                        proxy_url,
                        creds.egress_proxy_username.as_deref(),
                        creds.egress_proxy_password.as_deref(),
                        &creds.host,
                        creds.port,
                    )
                    .await
                }
            };
            let (stream, _) = timeout(XSHIPPING_CONNECT_STEP_TIMEOUT, fut)
                .await
                .map_err(|_| SsrfConnectError {
                    retryable: true,
                    code: "SOCKS5_CONNECT_TIMEOUT",
                    message: format!(
                        "SOCKS5h connect exceeded {}s timeout",
                        XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
                    ),
                })??;
            return Ok(stream);
        }
    }
    let addr = if let Some(ref pre_addrs) = creds.resolved_target_addrs {
        select_pinned_addr(pre_addrs, "target")?
    } else {
        let addrs = timeout(
            XSHIPPING_CONNECT_STEP_TIMEOUT,
            resolve_and_validate_strict_ssrf(&creds.host, creds.port, "target"),
        )
        .await
        .map_err(|_| SsrfConnectError {
            retryable: true,
            code: "DNS_RESOLVE_TIMEOUT",
            message: format!(
                "DNS resolve exceeded {}s timeout",
                XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
            ),
        })??;
        select_pinned_addr(&addrs, "target")?
    };
    timeout(XSHIPPING_CONNECT_STEP_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| SsrfConnectError {
            retryable: true,
            code: "TCP_CONNECT_TIMEOUT",
            message: format!(
                "TCP connect exceeded {}s timeout",
                XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
            ),
        })?
        .map_err(|e| SsrfConnectError {
            retryable: true,
            code: "TCP_CONNECT_FAILED",
            message: format!("TCP connect failed: {e}"),
        })
}

async fn open_xshipping_sftp_session(
    creds: &OutboundConnCreds,
) -> std::result::Result<
    (russh::client::Handle<ClientHandler>, SftpSession),
    (bool, &'static str, String),
> {
    if creds.host_key_sha256.trim().is_empty() {
        return Err((
            false,
            "SSH_HOST_KEY_MISSING",
            "host_key_sha256 is required for SFTP (zero TOFU)".to_string(),
        ));
    }

    let stream = connect_xshipping_sftp_tcp(creds)
        .await
        .map_err(|e| (e.retryable, e.code, e.message))?;

    let ssh_cfg = Arc::new(russh::client::Config {
        inactivity_timeout: Some(Duration::from_secs(30)),
        ..russh::client::Config::default()
    });
    let self_loop_detected = Arc::new(AtomicBool::new(false));
    let handler = ClientHandler {
        expected_fingerprint: creds.host_key_sha256.clone(),
        allow_unverified_host_key: false,
        forbidden_self_fingerprints: creds.forbidden_self_fingerprints.clone(),
        self_loop_detected: self_loop_detected.clone(),
    };

    let mut handle = timeout(
        XSHIPPING_CONNECT_STEP_TIMEOUT,
        russh::client::connect_stream(ssh_cfg, stream, handler),
    )
    .await
    .map_err(|_| {
        (
            true,
            "SSH_HANDSHAKE_TIMEOUT",
            format!(
                "SSH handshake exceeded {}s timeout",
                XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
            ),
        )
    })?
    .map_err(|e| {
        if self_loop_detected.load(Ordering::Acquire) {
            return (
                false,
                "SELF_LOOP_FORBIDDEN",
                "refusing outbound SFTP connection to self gateway host key".to_string(),
            );
        }
        let msg = e.to_string();
        let lower = msg.to_ascii_lowercase();
        let is_host_key = lower.contains("unknown key") || lower.contains("server key");
        (
            !is_host_key,
            if is_host_key {
                "SSH_HOST_KEY_MISMATCH"
            } else {
                "SSH_HANDSHAKE_FAILED"
            },
            msg,
        )
    })?;

    let authed = if let Some(ref pem) = creds.ssh_private_key_pem {
        let key = decode_secret_key(pem, None)
            .map_err(|e| (false, "SSH_PRIVATE_KEY_INVALID", e.to_string()))?;
        let hash_alg = timeout(
            XSHIPPING_CONNECT_STEP_TIMEOUT,
            handle.best_supported_rsa_hash(),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .flatten()
        .flatten();
        let res = timeout(
            XSHIPPING_CONNECT_STEP_TIMEOUT,
            handle.authenticate_publickey(
                &creds.username,
                PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
            ),
        )
        .await
        .map_err(|_| {
            (
                true,
                "SSH_AUTH_TIMEOUT",
                format!(
                    "SSH authentication exceeded {}s timeout",
                    XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
                ),
            )
        })?
        .map_err(|e| (false, "SSH_AUTH_FAILED", e.to_string()))?;
        res.success()
    } else if let Some(ref pw) = creds.password {
        let res = timeout(
            XSHIPPING_CONNECT_STEP_TIMEOUT,
            handle.authenticate_password(&creds.username, pw),
        )
        .await
        .map_err(|_| {
            (
                true,
                "SSH_AUTH_TIMEOUT",
                format!(
                    "SSH authentication exceeded {}s timeout",
                    XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
                ),
            )
        })?
        .map_err(|e| (false, "SSH_AUTH_FAILED", e.to_string()))?;
        res.success()
    } else {
        false
    };

    if !authed {
        return Err((
            false,
            "SSH_AUTH_REJECTED",
            "SFTP server rejected credentials".to_string(),
        ));
    }

    let channel = timeout(
        XSHIPPING_CONNECT_STEP_TIMEOUT,
        handle.channel_open_session(),
    )
    .await
    .map_err(|_| {
        (
            true,
            "SFTP_CHANNEL_OPEN_TIMEOUT",
            format!(
                "SFTP channel open exceeded {}s timeout",
                XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
            ),
        )
    })?
    .map_err(|e| (true, "SFTP_CHANNEL_OPEN_FAILED", e.to_string()))?;
    timeout(
        XSHIPPING_CONNECT_STEP_TIMEOUT,
        channel.request_subsystem(true, "sftp"),
    )
    .await
    .map_err(|_| {
        (
            true,
            "SFTP_SUBSYSTEM_TIMEOUT",
            format!(
                "SFTP subsystem request exceeded {}s timeout",
                XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
            ),
        )
    })?
    .map_err(|e| (true, "SFTP_SUBSYSTEM_FAILED", e.to_string()))?;
    let sftp = timeout(
        XSHIPPING_CONNECT_STEP_TIMEOUT,
        SftpSession::new_with_config(channel.into_stream(), sftp_client_config()),
    )
    .await
    .map_err(|_| {
        (
            true,
            "SFTP_INIT_TIMEOUT",
            format!(
                "SFTP session init exceeded {}s timeout",
                XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
            ),
        )
    })?
    .map_err(|e| (true, "SFTP_INIT_FAILED", e.to_string()))?;

    Ok((handle, sftp))
}

pub async fn xshipping_push_sftp(
    creds: &OutboundConnCreds,
    opts: &OutboundPushOptions,
    plain_bytes: &[u8],
    t0: Instant,
    entered_uncertain_phase: Arc<AtomicBool>,
) -> OutboundPushReply {
    let (handle, sftp) = match open_xshipping_sftp_session(creds).await {
        Ok(pair) => pair,
        Err((retryable, code, msg)) => {
            return OutboundPushReply::err("before_rename", retryable, None, code, msg, t0);
        }
    };

    let final_path = join_validated_remote(&opts.remote_dir, &opts.filename);

    // 1. Pre-upload stat check (never blind delete when allow_posix_overwrite=false)
    if sftp.metadata(&final_path).await.is_ok() && !opts.allow_posix_overwrite {
        close_sftp_session_bounded(handle, sftp).await;
        return OutboundPushReply::err(
            "before_rename",
            false,
            Some("remote_exists"),
            "REMOTE_FILE_EXISTS",
            format!("remote file '{final_path}' already exists and allow_posix_overwrite=false"),
            t0,
        );
    }

    let tmp_rel = build_temp_rel_path(
        &opts.temp_naming_mode,
        &opts.filename,
        opts.attempt_no,
        &opts.attempt_token,
    );
    if opts.atomic_rename && opts.temp_naming_mode == "staging_subdir" {
        let staging_dir = join_validated_remote(&opts.remote_dir, ".staging");
        if sftp.metadata(&staging_dir).await.is_err() {
            let _ = sftp.create_dir(&staging_dir).await;
        }
    }
    let tmp_path = if opts.atomic_rename {
        join_validated_remote(&opts.remote_dir, &tmp_rel)
    } else {
        final_path.clone()
    };

    // 2. Upload bytes to temporary file (or directly to final_path if atomic_rename == false)
    if !opts.atomic_rename {
        // Non-atomic direct write touches the final target immediately upon open
        entered_uncertain_phase.store(true, Ordering::Release);
    }
    let mut file = match sftp
        .open_with_flags(
            &tmp_path,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
    {
        Ok(f) => f,
        Err(e) => {
            close_sftp_session_bounded(handle, sftp).await;
            // Deterministic server rejection (NoSuchFile / PermissionDenied) means 0 bytes were written.
            if is_sftp_deterministic_open_error(&e) {
                return OutboundPushReply::err(
                    "before_rename",
                    false,
                    None,
                    "SFTP_OPEN_TMP_FAILED",
                    e.to_string(),
                    t0,
                );
            }
            let open_phase = if opts.atomic_rename {
                "before_rename"
            } else {
                "during_or_after_rename"
            };
            let open_retryable = opts.atomic_rename;
            let open_outcome = if opts.atomic_rename {
                None
            } else {
                Some("direct_write_uncertain")
            };
            return OutboundPushReply::err(
                open_phase,
                open_retryable,
                open_outcome,
                "SFTP_OPEN_TMP_FAILED",
                e.to_string(),
                t0,
            );
        }
    };

    let write_fail_phase = if opts.atomic_rename {
        "before_rename"
    } else {
        "during_or_after_rename"
    };
    let write_fail_retryable = opts.atomic_rename;
    let write_fail_outcome = if opts.atomic_rename {
        None
    } else {
        Some("direct_write_uncertain")
    };

    if let Err(e) = file.write_all(plain_bytes).await {
        if opts.atomic_rename {
            let _ = timeout(Duration::from_secs(2), sftp.remove_file(&tmp_path)).await;
        }
        return OutboundPushReply::err(
            write_fail_phase,
            write_fail_retryable,
            write_fail_outcome,
            "SFTP_WRITE_TMP_FAILED",
            e.to_string(),
            t0,
        );
    }
    if let Err(e) = file.shutdown().await {
        if opts.atomic_rename {
            let _ = timeout(Duration::from_secs(2), sftp.remove_file(&tmp_path)).await;
        }
        return OutboundPushReply::err(
            write_fail_phase,
            write_fail_retryable,
            write_fail_outcome,
            "SFTP_FLUSH_TMP_FAILED",
            e.to_string(),
            t0,
        );
    }
    drop(file);

    match sftp.metadata(&tmp_path).await {
        Ok(st) if st.size == Some(plain_bytes.len() as u64) => {}
        Ok(st) => {
            if opts.atomic_rename {
                let _ = timeout(Duration::from_secs(2), sftp.remove_file(&tmp_path)).await;
            }
            return OutboundPushReply::err(
                write_fail_phase,
                write_fail_retryable,
                write_fail_outcome,
                "SFTP_SIZE_MISMATCH",
                format!(
                    "remote tmp size {:?} != expected {}",
                    st.size,
                    plain_bytes.len()
                ),
                t0,
            );
        }
        Err(e) if is_sftp_stat_unsupported_or_denied(&e) => {
            tracing::debug!(
                path = %tmp_path,
                error = %e,
                written = plain_bytes.len(),
                "SFTP STAT returned PermissionDenied/OpUnsupported on write-only dropbox; trusting write_all + shutdown"
            );
        }
        Err(e) => {
            if opts.atomic_rename {
                let _ = timeout(Duration::from_secs(2), sftp.remove_file(&tmp_path)).await;
            }
            close_sftp_session_bounded(handle, sftp).await;
            return OutboundPushReply::err(
                write_fail_phase,
                write_fail_retryable,
                write_fail_outcome,
                "SFTP_STAT_TMP_FAILED",
                e.to_string(),
                t0,
            );
        }
    }

    // 3. Atomic rename (CRITICAL BOUNDARY: flip uncertain flag ONLY right before rename/remove!)
    if opts.atomic_rename {
        entered_uncertain_phase.store(true, Ordering::Release);
        let rename_res = if opts.allow_posix_overwrite {
            match sftp.posix_rename(&tmp_path, &final_path).await {
                Ok(true) => Ok(()),
                Ok(false) => {
                    // Server does not advertise posix-rename@openssh.com extension
                    let _ = timeout(Duration::from_secs(2), sftp.remove_file(&final_path)).await;
                    sftp.rename(&tmp_path, &final_path).await
                }
                Err(e) => Err(e),
            }
        } else {
            sftp.rename(&tmp_path, &final_path).await
        };
        if let Err(e) = rename_res {
            close_sftp_session_bounded(handle, sftp).await;
            return OutboundPushReply::err(
                "during_or_after_rename",
                false,
                Some("rename_uncertain"),
                "SFTP_RENAME_FAILED",
                e.to_string(),
                t0,
            );
        }
    }

    // Rename/write has already succeeded; bound teardown so a stalled CLOSE/DISCONNECT
    // never trips the outer transfer timeout and misclassifies success as upload_uncertain.
    close_sftp_session_bounded(handle, sftp).await;

    OutboundPushReply::ok(plain_bytes.len() as u64, t0)
}

#[allow(clippy::too_many_arguments)]
pub async fn xshipping_pull_ack_sftp(
    creds: &OutboundConnCreds,
    remote_dir: &str,
    seen_files: &[SeenRemoteFile],
    min_age_secs: u64,
    max_age_secs: u64,
    max_files: usize,
    max_file_bytes: usize,
    cpu_sem: &Arc<tokio::sync::Semaphore>,
    memory_budget: &Arc<GlobalMemoryBudget>,
) -> (OutboundPullAckReply, Vec<MemoryBudgetGuard>) {
    let mut mem_guards: Vec<MemoryBudgetGuard> = Vec::new();
    let dir = match validate_manifest_remote_dir(remote_dir) {
        Ok(d) => d,
        Err(msg) => {
            return (
                OutboundPullAckReply::err("INVALID_REMOTE_DIR", msg),
                mem_guards,
            )
        }
    };

    let (handle, sftp) = match open_xshipping_sftp_session(creds).await {
        Ok(pair) => pair,
        Err((_, code, msg)) => return (OutboundPullAckReply::err(code, msg), mem_guards),
    };

    let entries = match sftp.read_dir(&dir).await {
        Ok(e) => e,
        Err(e) => {
            close_sftp_session_bounded(handle, sftp).await;
            return (
                OutboundPullAckReply::err("SFTP_READ_DIR_FAILED", e.to_string()),
                mem_guards,
            );
        }
    };

    let mut discovered = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        if entry.file_type().is_dir()
            || !is_safe_remote_filename(&name)
            || is_ignorable_remote_ack_filename(&name)
        {
            continue;
        }
        let remote_path = join_validated_remote(&dir, &name);
        let meta = entry.metadata();
        let (size, mtime_secs) = match (meta.size, meta.mtime) {
            (Some(sz), Some(mt)) => (sz, mt as i64),
            _ => match sftp.metadata(&remote_path).await {
                Ok(st) => (
                    st.size.unwrap_or(0),
                    st.mtime.map(|m| m as i64).unwrap_or(0),
                ),
                Err(_) => continue,
            },
        };
        if size == 0 {
            continue;
        }
        discovered.push(RemoteAckCandidate {
            remote_path,
            filename: name,
            size_bytes: size,
            mtime_ms: mtime_secs.saturating_mul(1000),
        });
    }

    let seen_set = build_seen_set(seen_files);
    let now_ms = Utc::now().timestamp_millis();
    let (candidates, skipped_seen, skipped_fresh) = filter_and_sort_remote_ack_candidates(
        discovered,
        &seen_set,
        now_ms,
        min_age_secs,
        max_age_secs,
    );

    let mut files = Vec::new();
    let mut cumulative_response_bytes = 256usize;
    let mut chunk = vec![0u8; 64 * 1024];

    for cand in candidates {
        if files.len() >= max_files {
            break;
        }
        if !files.is_empty() && cumulative_response_bytes >= MAX_PULL_ACK_RESPONSE_BYTES {
            break;
        }
        let RemoteAckCandidate {
            remote_path,
            filename: name,
            size_bytes: size,
            mtime_ms,
        } = cand;

        let lower_name = name.to_ascii_lowercase();
        let is_archive = lower_name.ends_with(".gz") || lower_name.ends_with(".zip");
        let download_cap = if is_archive {
            MAX_DECOMPRESSED_BYTES
        } else {
            max_file_bytes.min(MAX_DECOMPRESSED_BYTES)
        };

        if size as usize > download_cap {
            let item = PulledAckFile {
                remote_path,
                filename: name,
                size_bytes: size,
                mtime_ms,
                content_type: None,
                content_base64: None,
                raw_size_bytes: size,
                raw_sha256: String::new(),
                too_large: true,
                corrupt_archive: false,
                error_code: Some("ACK_FILE_TOO_LARGE".to_string()),
            };
            let item_bytes = estimate_pulled_ack_entry_json_bytes(&item);
            if !files.is_empty()
                && cumulative_response_bytes.saturating_add(item_bytes)
                    > MAX_PULL_ACK_RESPONSE_BYTES
            {
                break;
            }
            let Some(resp_guard) = memory_budget.try_reserve(item_bytes) else {
                if files.is_empty() {
                    close_sftp_session_bounded(handle, sftp).await;
                    return (
                        OutboundPullAckReply::err(
                            "GATEWAY_OVERLOADED",
                            "sftp-gateway memory budget exhausted encoding pull-ack response; safe to retry",
                        ),
                        mem_guards,
                    );
                }
                break;
            };
            mem_guards.push(resp_guard);
            cumulative_response_bytes = cumulative_response_bytes.saturating_add(item_bytes);
            files.push(item);
            continue;
        }

        // Dynamic working-set reservation per downloaded file (raw + decompression output if archive).
        let decomp_work = if is_archive {
            max_file_bytes.min(MAX_DECOMPRESSED_BYTES)
        } else {
            0
        };
        let file_work_reserve = (size as usize)
            .min(download_cap)
            .saturating_add(decomp_work)
            .max(4096);
        let Some(dl_mem_guard) = memory_budget.try_reserve(file_work_reserve) else {
            if files.is_empty() {
                close_sftp_session_bounded(handle, sftp).await;
                return (
                    OutboundPullAckReply::err(
                        "GATEWAY_OVERLOADED",
                        "sftp-gateway memory budget exhausted during pull-ack; safe to retry",
                    ),
                    mem_guards,
                );
            }
            break;
        };

        let mut f = match sftp.open(&remote_path).await {
            Ok(f) => f,
            Err(_) => continue,
        };
        let mut raw_bytes = Vec::with_capacity((size as usize).min(256 * 1024));
        let mut exceeded_download_cap = false;
        let mut io_error = false;
        loop {
            match f.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    if raw_bytes.len().saturating_add(n) > download_cap {
                        exceeded_download_cap = true;
                        break;
                    }
                    raw_bytes.extend_from_slice(&chunk[..n]);
                }
                Err(e) => {
                    tracing::warn!(
                        remote_path = %remote_path,
                        error = %e,
                        "transient SFTP read error during pull-ack; skipping file so next poll retries"
                    );
                    io_error = true;
                    break;
                }
            }
        }
        drop(f);

        if io_error {
            continue;
        }
        if !exceeded_download_cap && raw_bytes.len() as u64 != size {
            tracing::warn!(
                remote_path = %remote_path,
                expected_size = size,
                actual_size = raw_bytes.len(),
                "SFTP pull-ack read length mismatch against scanned size; skipping file for next poll"
            );
            continue;
        }
        let item = if exceeded_download_cap {
            PulledAckFile {
                remote_path,
                filename: name,
                size_bytes: size,
                mtime_ms,
                content_type: None,
                content_base64: None,
                raw_size_bytes: size,
                raw_sha256: String::new(),
                too_large: true,
                corrupt_archive: false,
                error_code: Some("ACK_FILE_TOO_LARGE".to_string()),
            }
        } else {
            let cpu_permit = if is_archive {
                match tokio::time::timeout(Duration::from_secs(5), cpu_sem.clone().acquire_owned())
                    .await
                {
                    Ok(Ok(p)) => Some(p),
                    _ => {
                        tracing::warn!(
                            remote_path = %remote_path,
                            "cpu_sem busy/closed during SFTP pull-ack decompress; skipping file for next poll"
                        );
                        continue;
                    }
                }
            } else {
                None
            };
            match maybe_decompress_by_filename_with_permit(
                name.clone(),
                raw_bytes,
                true,
                max_file_bytes,
                cpu_permit,
            )
            .await
            {
                Ok((effective_name, plain)) => {
                    let raw_size_bytes = plain.len() as u64;
                    let raw_sha256 = hex::encode(Sha256::digest(&plain));
                    let content_type = Some(guess_content_type(&effective_name).to_string());
                    if plain.len() > max_file_bytes {
                        PulledAckFile {
                            remote_path,
                            filename: effective_name,
                            size_bytes: size,
                            mtime_ms,
                            content_type,
                            content_base64: None,
                            raw_size_bytes,
                            raw_sha256,
                            too_large: true,
                            corrupt_archive: false,
                            error_code: Some("ACK_PLAINTEXT_TOO_LARGE".to_string()),
                        }
                    } else {
                        PulledAckFile {
                            remote_path,
                            filename: effective_name,
                            size_bytes: size,
                            mtime_ms,
                            content_type,
                            content_base64: Some(B64.encode(&plain)),
                            raw_size_bytes,
                            raw_sha256,
                            too_large: false,
                            corrupt_archive: false,
                            error_code: None,
                        }
                    }
                }
                Err(DecompressError::BombExceeded) => PulledAckFile {
                    remote_path,
                    filename: name,
                    size_bytes: size,
                    mtime_ms,
                    content_type: None,
                    content_base64: None,
                    raw_size_bytes: size,
                    raw_sha256: String::new(),
                    too_large: true,
                    corrupt_archive: false,
                    error_code: Some("ARCHIVE_BOMB_EXCEEDED".to_string()),
                },
                Err(DecompressError::InvalidArchive(_)) => PulledAckFile {
                    remote_path,
                    filename: name,
                    size_bytes: size,
                    mtime_ms,
                    content_type: None,
                    content_base64: None,
                    raw_size_bytes: size,
                    raw_sha256: String::new(),
                    too_large: false,
                    corrupt_archive: true,
                    error_code: Some("CORRUPT_ARCHIVE".to_string()),
                },
            }
        };

        // Release download/decompress working-set guard before reserving final serialized response
        // bytes so large plaintext files are never double-charged against `GlobalMemoryBudget`.
        drop(dl_mem_guard);

        let item_bytes = estimate_pulled_ack_entry_json_bytes(&item);
        if !files.is_empty()
            && cumulative_response_bytes.saturating_add(item_bytes) > MAX_PULL_ACK_RESPONSE_BYTES
        {
            break;
        }
        let Some(resp_guard) = memory_budget.try_reserve(item_bytes) else {
            if files.is_empty() {
                close_sftp_session_bounded(handle, sftp).await;
                return (
                    OutboundPullAckReply::err(
                        "GATEWAY_OVERLOADED",
                        "sftp-gateway memory budget exhausted encoding pull-ack response; safe to retry",
                    ),
                    mem_guards,
                );
            }
            break;
        };
        mem_guards.push(resp_guard);
        cumulative_response_bytes = cumulative_response_bytes.saturating_add(item_bytes);
        files.push(item);
    }

    close_sftp_session_bounded(handle, sftp).await;

    (
        OutboundPullAckReply {
            ok: true,
            files,
            skipped_seen,
            skipped_fresh,
            error_code: None,
            error_message: None,
        },
        mem_guards,
    )
}

pub async fn xshipping_ack_remote_sftp(
    creds: &OutboundConnCreds,
    remote_path: &str,
    policy: &str,
    archive_dir: Option<&str>,
) -> OutboundAckRemoteReply {
    if policy == "none" {
        return OutboundAckRemoteReply {
            ok: true,
            action: Some("none".to_string()),
            error_code: None,
            error_message: None,
        };
    }

    let (full_path, filename) = match validate_remote_file_path(remote_path) {
        Ok(v) => v,
        Err(msg) => return OutboundAckRemoteReply::err("INVALID_REMOTE_PATH", msg),
    };

    let (handle, sftp) = match open_xshipping_sftp_session(creds).await {
        Ok(pair) => pair,
        Err((_, code, msg)) => return OutboundAckRemoteReply::err(code, msg),
    };

    let reply = match policy {
        "delete" => match sftp.remove_file(&full_path).await {
            Ok(()) => OutboundAckRemoteReply {
                ok: true,
                action: Some("deleted".to_string()),
                error_code: None,
                error_message: None,
            },
            Err(e) if is_sftp_not_found(&e) => OutboundAckRemoteReply {
                ok: true,
                action: Some("already_deleted".to_string()),
                error_code: None,
                error_message: None,
            },
            Err(e) => OutboundAckRemoteReply::err("SFTP_DELETE_FAILED", e.to_string()),
        },
        "move_archive" => {
            let Some(raw_arch) = archive_dir.filter(|s| !s.trim().is_empty()) else {
                close_sftp_session_bounded(handle, sftp).await;
                return OutboundAckRemoteReply::err(
                    "ARCHIVE_DIR_REQUIRED",
                    "archive_dir is required when policy=move_archive",
                );
            };
            let arch_dir = match validate_manifest_remote_dir(raw_arch) {
                Ok(d) => d,
                Err(msg) => {
                    close_sftp_session_bounded(handle, sftp).await;
                    return OutboundAckRemoteReply::err("INVALID_ARCHIVE_DIR", msg);
                }
            };
            ensure_remote_dir(&sftp, &arch_dir).await;
            let dest = join_validated_remote(&arch_dir, &filename);
            let res = match sftp.posix_rename(&full_path, &dest).await {
                Ok(true) => Ok(()),
                Ok(false) => sftp.rename(&full_path, &dest).await,
                Err(e) => Err(e),
            };
            match res {
                Ok(()) => OutboundAckRemoteReply {
                    ok: true,
                    action: Some("moved_archive".to_string()),
                    error_code: None,
                    error_message: None,
                },
                Err(e) => OutboundAckRemoteReply::err("SFTP_MOVE_ARCHIVE_FAILED", e.to_string()),
            }
        }
        other => OutboundAckRemoteReply::err(
            "INVALID_ACK_POLICY",
            format!("unsupported remote ack policy '{other}'"),
        ),
    };

    close_sftp_session_bounded(handle, sftp).await;
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fingerprint_matches_prefix_and_padding() {
        let actual = "SHA256:AbCdEf0123456789+/_xYzAbCdEf0123456789+/_xY";
        assert!(fingerprint_matches(actual, actual));
        assert!(fingerprint_matches(
            "sha256:AbCdEf0123456789+/_xYzAbCdEf0123456789+/_xY",
            actual
        ));
        assert!(fingerprint_matches(
            "Sha256:AbCdEf0123456789+/_xYzAbCdEf0123456789+/_xY=",
            actual
        ));
        assert!(fingerprint_matches(
            "AbCdEf0123456789+/_xYzAbCdEf0123456789+/_xY==",
            actual
        ));
        assert!(fingerprint_matches(
            "  SHA256:AbCdEf0123456789+/_xYzAbCdEf0123456789+/_xY  ",
            "SHA256:AbCdEf0123456789+/_xYzAbCdEf0123456789+/_xY="
        ));
    }

    #[test]
    fn test_fingerprint_rejects_wrong_case_base64() {
        let actual = "SHA256:AbCdEf0123456789+/_xYzAbCdEf0123456789+/_xY";
        assert!(!fingerprint_matches(
            "SHA256:abcdef0123456789+/_xyzabcdef0123456789+/_xy",
            actual
        ));
        assert!(!fingerprint_matches(
            "sha256:abCdEf0123456789+/_xYzAbCdEf0123456789+/_xY",
            actual
        ));
        assert!(!fingerprint_matches(
            "ABCDEF0123456789+/_XYZABCDEF0123456789+/_XY",
            actual
        ));
    }

    #[test]
    fn test_fingerprint_rejects_empty_and_mismatched_lengths() {
        let actual = "SHA256:AbCdEf0123456789+/_xYzAbCdEf0123456789+/_xY";
        assert!(!fingerprint_matches("", actual));
        assert!(!fingerprint_matches("SHA256:", actual));
        assert!(!fingerprint_matches("SHA256:===", actual));
        assert!(!fingerprint_matches("SHA256:AbCd", actual));
        assert!(!fingerprint_matches("中文前缀", actual));
    }

    #[test]
    fn test_decode_secret_key_supports_openssh_and_pkcs8_pem() {
        use russh::keys::{Algorithm, PrivateKey};

        // OpenSSH Ed25519 key
        let ed_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let openssh_pem = ed_key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        assert!(decode_secret_key(&openssh_pem, None).is_ok());

        // Traditional PKCS#8 PEM key (RFC 8410 Ed25519)
        let pkcs8_pem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----\n";
        assert!(decode_secret_key(pkcs8_pem, None).is_ok());
    }

    #[test]
    fn test_sftp_client_config_avoids_10s_default_write_timeout() {
        let cfg = sftp_client_config();
        assert_eq!(cfg.request_timeout_secs, 30);
        assert_eq!(cfg.max_concurrent_writes, 8);
    }

    #[test]
    fn test_sftp_status_error_classifiers() {
        use russh_sftp::protocol::Status;
        let mk = |code: SftpStatusCode| {
            SftpClientError::Status(Status {
                id: 1,
                status_code: code,
                error_message: "err".to_string(),
                language_tag: "en".to_string(),
            })
        };
        assert!(is_sftp_deterministic_open_error(&mk(
            SftpStatusCode::NoSuchFile
        )));
        assert!(is_sftp_deterministic_open_error(&mk(
            SftpStatusCode::PermissionDenied
        )));
        assert!(!is_sftp_deterministic_open_error(&mk(
            SftpStatusCode::Failure
        )));
        assert!(!is_sftp_deterministic_open_error(&SftpClientError::Timeout));

        assert!(is_sftp_stat_unsupported_or_denied(&mk(
            SftpStatusCode::PermissionDenied
        )));
        assert!(is_sftp_stat_unsupported_or_denied(&mk(
            SftpStatusCode::OpUnsupported
        )));
        assert!(!is_sftp_stat_unsupported_or_denied(&mk(
            SftpStatusCode::NoSuchFile
        )));

        assert!(is_sftp_not_found(&mk(SftpStatusCode::NoSuchFile)));
        assert!(!is_sftp_not_found(&mk(SftpStatusCode::PermissionDenied)));
    }

    #[tokio::test]
    async fn test_client_handler_blocks_self_host_key_even_when_expected_matches() {
        use russh::client::Handler;
        use russh::keys::{Algorithm, PrivateKey};

        let self_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let self_pub = self_key.public_key().clone();
        let self_fp = self_pub.fingerprint(HashAlg::Sha256).to_string();

        let self_loop = Arc::new(AtomicBool::new(false));
        let mut handler = ClientHandler {
            expected_fingerprint: self_fp.clone(),
            allow_unverified_host_key: true,
            forbidden_self_fingerprints: vec![self_fp],
            self_loop_detected: self_loop.clone(),
        };
        let res = handler
            .check_server_key(&PublicKeyOrCertificate::PublicKey {
                key: self_pub,
                hash_alg: None,
            })
            .await
            .unwrap();
        assert!(!res);
        assert!(self_loop.load(Ordering::Acquire));
    }
}
