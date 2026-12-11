use crate::auth::acl::glob_match;
use crate::db::models::DeliveryTarget;
use crate::delivery::net_guard::{
    is_safe_remote_filename, resolve_and_validate_target, validate_remote_path_segment_list,
    OutboundPolicy,
};
use anyhow::{anyhow, Context, Result};
use opendal::Operator;
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::SftpSession;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const OP_TIMEOUT: Duration = Duration::from_secs(30);
const CHUNK_TIMEOUT: Duration = Duration::from_secs(60);
const PUSH_TRANSFER_TIMEOUT: Duration = Duration::from_secs(25 * 60);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct PulledFileRecord {
    pub remote_path: String,
    pub s3_key: String,
    pub size_bytes: u64,
}

struct ClientHandler {
    expected_fingerprint: String,
    allow_unverified_host_key: bool,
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
        let fp = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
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

async fn connect_sftp(target: &DeliveryTarget, policy: &OutboundPolicy) -> Result<SftpSession> {
    let validated_addrs = resolve_and_validate_target(&target.host, target.port, policy).await?;

    let mut client_cfg = russh::client::Config::default();
    client_cfg.inactivity_timeout = Some(Duration::from_secs(60));
    client_cfg.keepalive_interval = Some(Duration::from_secs(15));
    client_cfg.keepalive_max = 3;
    let config = Arc::new(client_cfg);

    let mut connected_session = None;
    let mut last_err = None;
    for addr in validated_addrs {
        let handler = ClientHandler {
            expected_fingerprint: target.ssh_host_key_fingerprint.clone(),
            allow_unverified_host_key: policy.allow_unverified_sftp_host_key,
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
            let key = PrivateKey::from_openssh(pem).context("invalid target SSH private key")?;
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

        SftpSession::new(channel.into_stream())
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
            let _ = timeout(OP_TIMEOUT, sftp.remove_file(&final_path)).await;
            timeout(OP_TIMEOUT, sftp.rename(&tmp_path, &final_path))
                .await
                .with_context(|| format!("timed out renaming {tmp_path} -> {final_path}"))?
                .with_context(|| format!("failed to rename {tmp_path} -> {final_path}"))?;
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
}
