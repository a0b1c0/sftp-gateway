use crate::auth::acl::glob_match;
use crate::db::models::{DeliveryTarget, Protocol};
use crate::delivery::net_guard::{
    is_safe_remote_filename, resolve_and_validate_target, validate_remote_path_segment_list,
    OutboundPolicy,
};
use crate::delivery::sftp_client::PulledFileRecord;
use anyhow::{anyhow, Context, Result};
use opendal::Operator;
use rustls::{ClientConfig, RootCertStore};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsFtpStream};
use suppaftp::types::FileType;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const OP_TIMEOUT: Duration = Duration::from_secs(30);
const CHUNK_TIMEOUT: Duration = Duration::from_secs(60);
const PUT_FILE_TIMEOUT: Duration = Duration::from_secs(25 * 60);
const QUIT_TIMEOUT: Duration = Duration::from_secs(10);

async fn connect_ftp(
    target: &DeliveryTarget,
    policy: &OutboundPolicy,
) -> Result<AsyncRustlsFtpStream> {
    let validated_addrs = resolve_and_validate_target(&target.host, target.port, policy).await?;
    let mut connected_ftp = None;
    let mut last_err = None;
    for addr in validated_addrs {
        match timeout(CONNECT_TIMEOUT, AsyncRustlsFtpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                connected_ftp = Some(stream);
                break;
            }
            Ok(Err(e)) => {
                tracing::debug!(
                    host = %target.host,
                    port = target.port,
                    addr = %addr,
                    error = %e,
                    "FTP connect attempt failed, trying next resolved address if available"
                );
                last_err = Some(anyhow!(
                    "failed to connect FTP target {}:{} ({addr}): {e}",
                    target.host,
                    target.port
                ));
            }
            Err(_) => {
                tracing::debug!(
                    host = %target.host,
                    port = target.port,
                    addr = %addr,
                    "FTP connect attempt timed out, trying next resolved address if available"
                );
                last_err = Some(anyhow!(
                    "FTP connect timed out for {}:{} ({addr})",
                    target.host,
                    target.port
                ));
            }
        }
    }

    let mut ftp = connected_ftp.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            anyhow!(
                "failed to connect FTP target {}:{}",
                target.host,
                target.port
            )
        })
    })?;

    // Always reuse the validated control-channel IP for PASV data connections instead of
    // trusting arbitrary IPs returned in 227 PASV responses (prevents PASV SSRF).
    ftp.set_passive_nat_workaround(true);

    if target.protocol == Protocol::Ftps {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = AsyncRustlsConnector::from(TlsConnector::from(Arc::new(tls_cfg)));
        let sni_host = target
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        ftp = timeout(CONNECT_TIMEOUT, ftp.into_secure(connector, sni_host))
            .await
            .context("FTPS TLS handshake timed out")?
            .context("FTPS TLS handshake failed")?;
    }

    let password = target
        .password
        .as_deref()
        .ok_or_else(|| anyhow!("FTP/FTPS target '{}' missing password", target.name))?;

    timeout(OP_TIMEOUT, ftp.login(target.username.as_str(), password))
        .await
        .with_context(|| format!("FTP login timed out for {}", target.username))?
        .with_context(|| format!("FTP login failed for {}", target.username))?;
    timeout(OP_TIMEOUT, ftp.transfer_type(FileType::Binary))
        .await
        .context("FTP TYPE I command timed out")?
        .context("failed to set FTP binary transfer mode")?;
    Ok(ftp)
}

pub async fn push_ftp<R: AsyncRead + Unpin>(
    target: &DeliveryTarget,
    policy: &OutboundPolicy,
    remote_subpath: &str,
    remote_filename: &str,
    mut reader: R,
) -> Result<()> {
    if !is_safe_remote_filename(remote_filename) {
        return Err(anyhow!(
            "unsafe remote filename rejected for FTP push: {remote_filename:?}"
        ));
    }
    validate_remote_path_segment_list(&target.remote_dir)
        .with_context(|| format!("invalid target remote_dir '{}'", target.remote_dir))?;
    validate_remote_path_segment_list(remote_subpath)
        .with_context(|| format!("invalid remote_subpath '{remote_subpath}'"))?;

    let mut ftp = connect_ftp(target, policy).await?;

    let dir = join_remote_dir(&target.remote_dir, remote_subpath);
    if dir != "/" {
        let mut cur = String::new();
        for seg in dir.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            let cwd_ok = match timeout(OP_TIMEOUT, ftp.cwd(&cur)).await {
                Ok(Ok(())) => true,
                Ok(Err(_)) => false,
                Err(_) => return Err(anyhow!("FTP CWD timed out for {cur}")),
            };
            if !cwd_ok {
                let _ = timeout(OP_TIMEOUT, ftp.mkdir(&cur)).await;
                timeout(OP_TIMEOUT, ftp.cwd(&cur))
                    .await
                    .with_context(|| format!("FTP CWD timed out for {cur}"))?
                    .with_context(|| format!("failed to cwd to {cur}"))?;
            }
        }
    }

    if target.use_temp_suffix {
        let attempt_hex = hex::encode(rand::random::<[u8; 4]>());
        let tmp_name = format!("{remote_filename}.{attempt_hex}.part");
        let upload_res: Result<()> = async {
            timeout(PUT_FILE_TIMEOUT, ftp.put_file(&tmp_name, &mut reader))
                .await
                .with_context(|| format!("FTP upload timed out for {tmp_name}"))?
                .with_context(|| format!("FTP upload failed for {tmp_name}"))?;
            let _ = timeout(OP_TIMEOUT, ftp.rm(remote_filename)).await;
            timeout(OP_TIMEOUT, ftp.rename(tmp_name.as_str(), remote_filename))
                .await
                .with_context(|| format!("FTP rename timed out for {tmp_name} -> {remote_filename}"))?
                .with_context(|| format!("FTP rename {tmp_name} -> {remote_filename} failed"))?;
            Ok(())
        }
        .await;
        if let Err(e) = upload_res {
            let _ = timeout(OP_TIMEOUT, ftp.rm(&tmp_name)).await;
            let _ = timeout(QUIT_TIMEOUT, ftp.quit()).await;
            return Err(e);
        }
    } else {
        timeout(PUT_FILE_TIMEOUT, ftp.put_file(remote_filename, &mut reader))
            .await
            .with_context(|| format!("FTP upload timed out for {remote_filename}"))?
            .with_context(|| format!("FTP upload failed for {remote_filename}"))?;
    }

    let _ = timeout(QUIT_TIMEOUT, ftp.quit()).await;
    Ok(())
}

pub async fn pull_ftp_files<F, Fut, G, GFut>(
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
    let mut ftp = connect_ftp(target, policy).await?;
    let dir = join_remote_dir(&target.remote_dir, remote_dir);
    if dir != "/" {
        timeout(OP_TIMEOUT, ftp.cwd(&dir))
            .await
            .with_context(|| format!("FTP CWD timed out for {dir}"))?
            .with_context(|| format!("failed to cwd remote FTP dir {dir}"))?;
    }

    let names = timeout(OP_TIMEOUT, ftp.nlst(None))
        .await
        .context("FTP NLST timed out")?
        .context("FTP NLST failed")?;
    let mut pulled_count = 0usize;
    let mut chunk = vec![0u8; 64 * 1024];

    for raw_name in names {
        let trimmed_raw = raw_name.trim_end_matches(['\r', '\n']);
        if trimmed_raw.contains('\\') || trimmed_raw.split('/').any(|seg| seg == "..") {
            tracing::warn!(
                target = %target.name,
                remote_dir = %dir,
                raw_name = %trimmed_raw,
                "skipping unsafe remote FTP NLST entry"
            );
            continue;
        }
        let name = trimmed_raw
            .rsplit('/')
            .next()
            .unwrap_or(trimmed_raw)
            .trim()
            .to_string();
        if name == "." || name == ".." {
            continue;
        }
        if !is_safe_remote_filename(&name) {
            tracing::warn!(
                target = %target.name,
                remote_dir = %dir,
                filename = %name,
                "skipping unsafe remote FTP filename"
            );
            continue;
        }
        if name.ends_with(".tmp") || name.ends_with(".part") || !glob_match(filename_glob, &name) {
            continue;
        }
        let size = match timeout(OP_TIMEOUT, ftp.size(&name))
            .await
            .with_context(|| format!("FTP SIZE timed out for {name}"))?
        {
            Ok(s) => s as u64,
            Err(_) => continue,
        };
        let remote_path = if dir == "/" {
            format!("/{name}")
        } else {
            format!("{dir}/{name}")
        };
        if already_pulled(remote_path.clone(), size).await? {
            continue;
        }

        let s3_key = format!("{s3_prefix}{name}");
        let mut stream = timeout(OP_TIMEOUT, ftp.retr_as_stream(&name))
            .await
            .with_context(|| format!("FTP RETR timed out for {remote_path}"))?
            .with_context(|| format!("FTP download failed for {remote_path}"))?;
        let mut writer = op.writer(&s3_key).await?;
        let transfer_res: Result<u64> = async {
            let mut total = 0u64;
            loop {
                let n = timeout(CHUNK_TIMEOUT, stream.read(&mut chunk))
                    .await
                    .with_context(|| format!("timed out reading FTP data stream for {remote_path}"))?
                    .with_context(|| format!("failed reading FTP data stream for {remote_path}"))?;
                if n == 0 {
                    break;
                }
                timeout(CHUNK_TIMEOUT, writer.write(chunk[..n].to_vec()))
                    .await
                    .with_context(|| format!("timed out writing pulled S3 object {s3_key}"))?
                    .with_context(|| format!("failed writing pulled S3 object {s3_key}"))?;
                total += n as u64;
            }
            // Verify FTP control channel 226/250 completion and byte count BEFORE committing to S3.
            timeout(OP_TIMEOUT, stream.finish())
                .await
                .with_context(|| format!("FTP finish stream timed out for {remote_path}"))?
                .with_context(|| format!("FTP finish stream failed for {remote_path}"))?;
            if total != size {
                return Err(anyhow!(
                    "FTP transfer size mismatch for {remote_path}: expected {size} bytes, got {total} bytes"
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
            match timeout(OP_TIMEOUT, ftp.rm(&name)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(
                        target = %target.name,
                        remote_path = %remote_path,
                        error = %e,
                        "failed to delete remote FTP file after pull"
                    );
                }
                Err(_) => {
                    tracing::warn!(
                        target = %target.name,
                        remote_path = %remote_path,
                        "timed out deleting remote FTP file after pull"
                    );
                }
            }
        }

        pulled_count += 1;
    }

    let _ = timeout(QUIT_TIMEOUT, ftp.quit()).await;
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
