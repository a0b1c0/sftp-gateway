use crate::auth::acl::glob_match;
use crate::db::models::{DeliveryTarget, Protocol};
use crate::delivery::archive::{
    maybe_decompress_by_filename_with_permit, DecompressError, MAX_DECOMPRESSED_BYTES,
};
use crate::delivery::net_guard::{
    is_safe_remote_filename, resolve_and_validate_strict_ssrf, resolve_and_validate_target,
    select_pinned_addr, validate_remote_path_segment_list, OutboundPolicy,
};
use crate::delivery::sftp_client::PulledFileRecord;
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
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsFtpStream};
use suppaftp::types::{FileType, FtpError, Mode};
use suppaftp::Status;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const OP_TIMEOUT: Duration = Duration::from_secs(30);
const CHUNK_TIMEOUT: Duration = Duration::from_secs(60);
const PUT_FILE_TIMEOUT: Duration = Duration::from_secs(25 * 60);
const QUIT_TIMEOUT: Duration = Duration::from_secs(10);

pub fn preferred_ftp_mode_for_addr(addr: SocketAddr) -> Mode {
    if addr.is_ipv6() {
        Mode::ExtendedPassive
    } else {
        Mode::Passive
    }
}

#[derive(Debug)]
struct SelfLoopGuardingCertVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    forbidden_cert_sha256: Vec<String>,
}

impl rustls::client::danger::ServerCertVerifier for SelfLoopGuardingCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if !self.forbidden_cert_sha256.is_empty() {
            let fp = hex::encode(Sha256::digest(end_entity.as_ref()));
            if self
                .forbidden_cert_sha256
                .iter()
                .any(|f| f.eq_ignore_ascii_case(&fp))
            {
                return Err(rustls::Error::General(
                    "SELF_LOOP_FORBIDDEN: outbound FTPS certificate matches gateway's own TLS certificate"
                        .to_string(),
                ));
            }
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn build_ftps_tls_config(tls_max_version: Option<&str>) -> Result<Arc<ClientConfig>> {
    build_ftps_tls_config_with_self_guard(tls_max_version, &[])
}

pub fn build_ftps_tls_config_with_self_guard(
    tls_max_version: Option<&str>,
    forbidden_self_tls_cert_sha256: &[String],
) -> Result<Arc<ClientConfig>> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let root_store = Arc::new(root_store);
    let builder = match tls_max_version.map(str::trim).filter(|s| !s.is_empty()) {
        Some("1.2") => ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12]),
        Some("1.3") | None => ClientConfig::builder(),
        Some(other) => {
            return Err(anyhow!(
                "unsupported tls_max_version '{other}'; allowed values are '1.2' or '1.3'"
            ));
        }
    };
    let cfg = if forbidden_self_tls_cert_sha256.is_empty() {
        builder
            .with_root_certificates((*root_store).clone())
            .with_no_client_auth()
    } else {
        let webpki = rustls::client::WebPkiServerVerifier::builder(root_store)
            .build()
            .map_err(|e| anyhow!("build WebPkiServerVerifier failed: {e}"))?;
        let verifier = Arc::new(SelfLoopGuardingCertVerifier {
            inner: webpki,
            forbidden_cert_sha256: forbidden_self_tls_cert_sha256.to_vec(),
        });
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

pub fn is_size_unsupported_error(err: &FtpError) -> bool {
    match err {
        FtpError::UnexpectedResponse(resp) => matches!(resp.status.code(), 500 | 502 | 550),
        _ => false,
    }
}

pub fn is_ftp_550_not_found_hint(err: &FtpError) -> bool {
    match err {
        FtpError::UnexpectedResponse(resp) if resp.status.code() == 550 => {
            let body = String::from_utf8_lossy(&resp.body).to_ascii_lowercase();
            // RFC 959 §4.2.2 overloads 550 for both missing files AND permission/read-only/lock errors.
            !body.contains("permission")
                && !body.contains("denied")
                && !body.contains("access")
                && !body.contains("read-only")
                && !body.contains("readonly")
                && !body.contains("forbidden")
                && !body.contains("not permitted")
                && !body.contains("locked")
                && !body.contains("busy")
        }
        _ => false,
    }
}

/// Positive Fail-Closed check for FTP `550` responses (especially from `SIZE`) that
/// explicitly confirm a file does not exist. Ambiguous responses such as `550 Delete operation failed.`
/// or `550 SIZE not supported` / `550 Could not get file size.` return `false`.
pub fn is_ftp_550_confirmed_not_found(err: &FtpError) -> bool {
    if !is_ftp_550_not_found_hint(err) {
        return false;
    }
    match err {
        FtpError::UnexpectedResponse(resp) => {
            let body = String::from_utf8_lossy(&resp.body).to_ascii_lowercase();
            body.contains("no such file")
                || body.contains("not found")
                || body.contains("does not exist")
                || body.contains("doesn't exist")
                || body.contains("cannot find")
                || body.contains("can't find")
                || body.contains("cannot open")
                || body.contains("no such ")
        }
        _ => false,
    }
}

const XSHIPPING_FTP_QUIT_TIMEOUT: Duration = Duration::from_millis(500);
const XSHIPPING_FTP_CLEANUP_RM_TIMEOUT: Duration = Duration::from_secs(2);

async fn quit_ftp_bounded(ftp: &mut AsyncRustlsFtpStream) {
    let _ = timeout(XSHIPPING_FTP_QUIT_TIMEOUT, ftp.quit()).await;
}

async fn rm_ftp_bounded(ftp: &mut AsyncRustlsFtpStream, path: &str) {
    let _ = timeout(XSHIPPING_FTP_CLEANUP_RM_TIMEOUT, ftp.rm(path)).await;
}

async fn connect_ftp(
    target: &DeliveryTarget,
    policy: &OutboundPolicy,
) -> Result<AsyncRustlsFtpStream> {
    let validated_addrs = resolve_and_validate_target(&target.host, target.port, policy).await?;
    let mut connected_ftp = None;
    let mut connected_addr = None;
    let mut last_err = None;
    for addr in validated_addrs {
        match timeout(CONNECT_TIMEOUT, AsyncRustlsFtpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                connected_ftp = Some(stream);
                connected_addr = Some(addr);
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

    // Guard I2(1): IPv6 auto-switches to ExtendedPassive (EPSV); IPv4 keeps PASV + NAT workaround.
    if let Some(addr) = connected_addr {
        ftp.set_mode(preferred_ftp_mode_for_addr(addr));
    }
    // Always reuse the validated control-channel IP for PASV data connections instead of
    // trusting arbitrary IPs returned in 227 PASV responses (prevents PASV SSRF).
    ftp.set_passive_nat_workaround(true);

    if target.protocol == Protocol::Ftps {
        let tls_cfg = build_ftps_tls_config(None)?;
        let connector = AsyncRustlsConnector::from(TlsConnector::from(tls_cfg));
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
                .with_context(|| {
                    format!("FTP rename timed out for {tmp_name} -> {remote_filename}")
                })?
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

#[allow(clippy::too_many_arguments)]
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

// ---------------- Stateless Xshipping FTPS / FTP Operations (F7 + I2) ----------------

async fn open_xshipping_ftp_session(
    creds: &OutboundConnCreds,
    use_tls: bool,
) -> std::result::Result<AsyncRustlsFtpStream, (bool, &'static str, String)> {
    // Guard F7(1): Fail-Closed if egress proxy is configured on FTPS/FTP (dual-channel proxy unsupported)
    if creds
        .egress_proxy_url
        .as_deref()
        .is_some_and(|u| !u.trim().is_empty())
    {
        return Err((
            false,
            "PROXY_UNSUPPORTED_FOR_FTPS",
            "egress_proxy_url is not supported for FTPS/FTP (fail-closed; refusing silent direct bypass)"
                .to_string(),
        ));
    }

    let addr = if let Some(ref pre_addrs) = creds.resolved_target_addrs {
        select_pinned_addr(pre_addrs, "target").map_err(|e| (e.retryable, e.code, e.message))?
    } else {
        let addrs = timeout(
            XSHIPPING_CONNECT_STEP_TIMEOUT,
            resolve_and_validate_strict_ssrf(&creds.host, creds.port, "target"),
        )
        .await
        .map_err(|_| {
            (
                true,
                "DNS_RESOLVE_TIMEOUT",
                format!(
                    "DNS resolve exceeded {}s timeout",
                    XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
                ),
            )
        })?
        .map_err(|e| (e.retryable, e.code, e.message))?;
        select_pinned_addr(&addrs, "target").map_err(|e| (e.retryable, e.code, e.message))?
    };

    let sni_host = creds
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');

    let mut ftp = if use_tls && creds.ftps_implicit {
        let tls_cfg = build_ftps_tls_config_with_self_guard(
            creds.tls_max_version.as_deref(),
            &creds.forbidden_self_tls_cert_sha256,
        )
        .map_err(|e| (false, "FTPS_TLS_CONFIG_INVALID", e.to_string()))?;
        let connector = AsyncRustlsConnector::from(TlsConnector::from(tls_cfg));
        let tcp = timeout(XSHIPPING_CONNECT_STEP_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                (
                    true,
                    "TCP_CONNECT_TIMEOUT",
                    format!(
                        "TCP connect exceeded {}s timeout",
                        XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
                    ),
                )
            })?
            .map_err(|e| {
                (
                    true,
                    "TCP_CONNECT_FAILED",
                    format!("TCP connect failed: {e}"),
                )
            })?;
        timeout(
            XSHIPPING_CONNECT_STEP_TIMEOUT,
            AsyncRustlsFtpStream::connect_secure_implicit_with_stream(tcp, connector, sni_host),
        )
        .await
        .map_err(|_| {
            (
                true,
                "FTPS_IMPLICIT_HANDSHAKE_TIMEOUT",
                format!(
                    "FTPS implicit TLS handshake exceeded {}s timeout",
                    XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
                ),
            )
        })?
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("SELF_LOOP_FORBIDDEN") {
                (
                    false,
                    "SELF_LOOP_FORBIDDEN",
                    "refusing outbound FTPS connection matching gateway's own TLS certificate"
                        .to_string(),
                )
            } else {
                (
                    true,
                    "FTPS_IMPLICIT_HANDSHAKE_FAILED",
                    format!("FTPS implicit TLS handshake failed: {msg}"),
                )
            }
        })?
    } else {
        let tcp = timeout(XSHIPPING_CONNECT_STEP_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                (
                    true,
                    "TCP_CONNECT_TIMEOUT",
                    format!(
                        "TCP connect exceeded {}s timeout",
                        XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
                    ),
                )
            })?
            .map_err(|e| {
                (
                    true,
                    "TCP_CONNECT_FAILED",
                    format!("TCP connect failed: {e}"),
                )
            })?;
        let stream = timeout(
            XSHIPPING_CONNECT_STEP_TIMEOUT,
            AsyncRustlsFtpStream::connect_with_stream(tcp),
        )
        .await
        .map_err(|_| {
            (
                true,
                "FTP_CONNECT_TIMEOUT",
                format!(
                    "FTP connect banner exceeded {}s timeout",
                    XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
                ),
            )
        })?
        .map_err(|e| {
            (
                true,
                "FTP_CONNECT_FAILED",
                format!("FTP connect failed: {e}"),
            )
        })?;
        if use_tls {
            let tls_cfg = build_ftps_tls_config_with_self_guard(
                creds.tls_max_version.as_deref(),
                &creds.forbidden_self_tls_cert_sha256,
            )
            .map_err(|e| (false, "FTPS_TLS_CONFIG_INVALID", e.to_string()))?;
            let connector = AsyncRustlsConnector::from(TlsConnector::from(tls_cfg));
            timeout(
                XSHIPPING_CONNECT_STEP_TIMEOUT,
                stream.into_secure(connector, sni_host),
            )
            .await
            .map_err(|_| {
                (
                    true,
                    "FTPS_HANDSHAKE_TIMEOUT",
                    format!(
                        "FTPS explicit TLS handshake exceeded {}s timeout",
                        XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
                    ),
                )
            })?
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("SELF_LOOP_FORBIDDEN") {
                    (
                        false,
                        "SELF_LOOP_FORBIDDEN",
                        "refusing outbound FTPS connection matching gateway's own TLS certificate"
                            .to_string(),
                    )
                } else {
                    (
                        true,
                        "FTPS_HANDSHAKE_FAILED",
                        format!("FTPS explicit TLS handshake failed: {msg}"),
                    )
                }
            })?
        } else {
            stream
        }
    };

    // Guard I2(1): IPv6 auto-switches to ExtendedPassive (EPSV); IPv4 keeps PASV + NAT workaround
    ftp.set_mode(preferred_ftp_mode_for_addr(addr));
    ftp.set_passive_nat_workaround(true);

    let password = creds.password.as_deref().ok_or_else(|| {
        (
            false,
            "FTP_PASSWORD_MISSING",
            "password is required for FTPS/FTP authentication".to_string(),
        )
    })?;
    timeout(
        XSHIPPING_CONNECT_STEP_TIMEOUT,
        ftp.login(creds.username.as_str(), password),
    )
    .await
    .map_err(|_| {
        (
            true,
            "FTP_AUTH_TIMEOUT",
            format!(
                "FTP login exceeded {}s timeout",
                XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
            ),
        )
    })?
    .map_err(|e| (false, "FTP_AUTH_REJECTED", format!("FTP login failed: {e}")))?;
    timeout(
        XSHIPPING_CONNECT_STEP_TIMEOUT,
        ftp.transfer_type(FileType::Binary),
    )
    .await
    .map_err(|_| {
        (
            true,
            "FTP_TYPE_TIMEOUT",
            format!(
                "FTP TYPE I exceeded {}s timeout",
                XSHIPPING_CONNECT_STEP_TIMEOUT.as_secs()
            ),
        )
    })?
    .map_err(|e| (true, "FTP_TYPE_FAILED", format!("FTP TYPE I failed: {e}")))?;
    Ok(ftp)
}

async fn ensure_ftp_dir(
    ftp: &mut AsyncRustlsFtpStream,
    dir: &str,
) -> std::result::Result<(), String> {
    if dir == "/" {
        ftp.cwd("/")
            .await
            .map_err(|e| format!("FTP CWD failed for /: {e}"))?;
        return Ok(());
    }
    let mut cur = String::new();
    for seg in dir.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        if ftp.cwd(&cur).await.is_err() {
            let _ = ftp.mkdir(&cur).await;
            ftp.cwd(&cur)
                .await
                .map_err(|e| format!("FTP CWD failed for {cur}: {e}"))?;
        }
    }
    Ok(())
}

/// Split RNFR (`before_rename`) and RNTO (`during_or_after_rename`) for precise FTP phase reporting.
pub async fn ftp_split_rename(
    ftp: &mut AsyncRustlsFtpStream,
    from: &str,
    to: &str,
    entered_uncertain_phase: Option<&AtomicBool>,
) -> std::result::Result<
    (),
    (
        &'static str,
        bool,
        Option<&'static str>,
        &'static str,
        String,
    ),
> {
    if let Err(e) = ftp
        .custom_command(format!("RNFR {from}"), &[Status::RequestFilePending])
        .await
    {
        return Err((
            "before_rename",
            true,
            None,
            "FTP_RNFR_FAILED",
            format!("FTP RNFR '{from}' failed: {e}"),
        ));
    }
    if let Some(flag) = entered_uncertain_phase {
        flag.store(true, Ordering::Release);
    }
    if let Err(e) = ftp
        .custom_command(
            format!("RNTO {to}"),
            &[Status::RequestedFileActionOk, Status::CommandOk],
        )
        .await
    {
        return Err((
            "during_or_after_rename",
            false,
            Some("rename_uncertain"),
            "FTP_RNTO_FAILED",
            format!("FTP RNTO '{to}' failed: {e}"),
        ));
    }
    Ok(())
}

pub async fn xshipping_push_ftp(
    creds: &OutboundConnCreds,
    use_tls: bool,
    opts: &OutboundPushOptions,
    plain_bytes: &[u8],
    t0: Instant,
    entered_uncertain_phase: Arc<AtomicBool>,
) -> OutboundPushReply {
    let mut ftp = match open_xshipping_ftp_session(creds, use_tls).await {
        Ok(s) => s,
        Err((retryable, code, msg)) => {
            return OutboundPushReply::err("before_rename", retryable, None, code, msg, t0);
        }
    };

    if let Err(msg) = ensure_ftp_dir(&mut ftp, &opts.remote_dir).await {
        quit_ftp_bounded(&mut ftp).await;
        return OutboundPushReply::err("before_rename", true, None, "FTP_CWD_FAILED", msg, t0);
    }

    // 1. Pre-upload probe when allow_posix_overwrite=false (never blind delete!)
    if !opts.allow_posix_overwrite && ftp.size(&opts.filename).await.is_ok() {
        quit_ftp_bounded(&mut ftp).await;
        return OutboundPushReply::err(
            "before_rename",
            false,
            Some("remote_exists"),
            "REMOTE_FILE_EXISTS",
            format!(
                "remote file '{}' already exists and allow_overwrite=false",
                join_validated_remote(&opts.remote_dir, &opts.filename)
            ),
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
        let _ = ftp.mkdir(".staging").await;
    }
    let upload_name = if opts.atomic_rename {
        tmp_rel.clone()
    } else {
        opts.filename.clone()
    };

    // 2. Upload bytes (suppaftp put_file verifies 226/250 transfer completion and returns written bytes)
    if !opts.atomic_rename {
        // Non-atomic direct write touches the final target immediately upon STOR
        entered_uncertain_phase.store(true, Ordering::Release);
    }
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

    let mut cursor = std::io::Cursor::new(plain_bytes);
    let written = match ftp.put_file(&upload_name, &mut cursor).await {
        Ok(n) => n,
        Err(e) => {
            if opts.atomic_rename {
                rm_ftp_bounded(&mut ftp, &upload_name).await;
            }
            quit_ftp_bounded(&mut ftp).await;
            return OutboundPushReply::err(
                write_fail_phase,
                write_fail_retryable,
                write_fail_outcome,
                "FTP_PUT_FAILED",
                e.to_string(),
                t0,
            );
        }
    };

    if written != plain_bytes.len() as u64 {
        if opts.atomic_rename {
            rm_ftp_bounded(&mut ftp, &upload_name).await;
        }
        quit_ftp_bounded(&mut ftp).await;
        return OutboundPushReply::err(
            write_fail_phase,
            write_fail_retryable,
            write_fail_outcome,
            "FTP_SIZE_MISMATCH",
            format!(
                "FTP written bytes {written} != expected {}",
                plain_bytes.len()
            ),
            t0,
        );
    }

    // Guard I2(2): Blind dropbox SIZE 500/502/550 fallback to written bytes + 226
    match ftp.size(&upload_name).await {
        Ok(remote_sz) if remote_sz == plain_bytes.len() => {}
        Ok(remote_sz) => {
            if opts.atomic_rename {
                rm_ftp_bounded(&mut ftp, &upload_name).await;
            }
            quit_ftp_bounded(&mut ftp).await;
            return OutboundPushReply::err(
                write_fail_phase,
                write_fail_retryable,
                write_fail_outcome,
                "FTP_SIZE_MISMATCH",
                format!(
                    "FTP remote SIZE {remote_sz} != expected {}",
                    plain_bytes.len()
                ),
                t0,
            );
        }
        Err(e) if is_size_unsupported_error(&e) => {
            tracing::debug!(
                file = %upload_name,
                error = %e,
                written,
                "FTP SIZE returned 500/502/550 on write-only dropbox; trusting written bytes + 226"
            );
        }
        Err(e) => {
            if opts.atomic_rename {
                rm_ftp_bounded(&mut ftp, &upload_name).await;
            }
            quit_ftp_bounded(&mut ftp).await;
            return OutboundPushReply::err(
                write_fail_phase,
                write_fail_retryable,
                write_fail_outcome,
                "FTP_SIZE_CHECK_FAILED",
                e.to_string(),
                t0,
            );
        }
    }

    // 3. Guard I2(3): Split RNFR (`before_rename`) vs RNTO (`during_or_after_rename`)
    if opts.atomic_rename {
        if opts.allow_posix_overwrite {
            // FTP RNTO on many servers refuses existing destination; remove target only when
            // overwrite is explicitly allowed, marking uncertain first. NEVER swallow a DELE
            // timeout and reuse the control channel (RFC 959 lockstep framing would desync).
            entered_uncertain_phase.store(true, Ordering::Release);
            match timeout(XSHIPPING_FTP_CLEANUP_RM_TIMEOUT, ftp.rm(&opts.filename)).await {
                Ok(Ok(())) | Ok(Err(_)) => {}
                Err(_) => {
                    return OutboundPushReply::err(
                        "during_or_after_rename",
                        false,
                        Some("rename_uncertain"),
                        "FTP_OVERWRITE_DELETE_TIMEOUT",
                        format!("FTP pre-rename DELE '{}' timed out", opts.filename),
                        t0,
                    );
                }
            }
        }
        if let Err((phase, retryable, outcome, code, msg)) = ftp_split_rename(
            &mut ftp,
            &upload_name,
            &opts.filename,
            Some(entered_uncertain_phase.as_ref()),
        )
        .await
        {
            // Once `allow_posix_overwrite` entered the uncertain phase (target may have been deleted),
            // never downgrade back to `before_rename + retryable=true` or delete the uploaded temp file.
            if opts.allow_posix_overwrite {
                quit_ftp_bounded(&mut ftp).await;
                return OutboundPushReply::err(
                    "during_or_after_rename",
                    false,
                    Some("rename_uncertain"),
                    code,
                    msg,
                    t0,
                );
            }
            if phase == "before_rename" {
                rm_ftp_bounded(&mut ftp, &upload_name).await;
            }
            quit_ftp_bounded(&mut ftp).await;
            return OutboundPushReply::err(phase, retryable, outcome, code, msg, t0);
        }
    }

    // Rename/write has already succeeded; bound QUIT to 500ms so slow teardown never
    // flips a completed transfer into upload_uncertain.
    quit_ftp_bounded(&mut ftp).await;
    OutboundPushReply::ok(plain_bytes.len() as u64, t0)
}

#[allow(clippy::too_many_arguments)]
pub async fn xshipping_pull_ack_ftp(
    creds: &OutboundConnCreds,
    use_tls: bool,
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

    let mut ftp = match open_xshipping_ftp_session(creds, use_tls).await {
        Ok(s) => s,
        Err((_, code, msg)) => return (OutboundPullAckReply::err(code, msg), mem_guards),
    };

    if let Err(e) = ftp.cwd(&dir).await {
        quit_ftp_bounded(&mut ftp).await;
        return (
            OutboundPullAckReply::err("FTP_CWD_FAILED", e.to_string()),
            mem_guards,
        );
    }

    let names = match ftp.nlst(None).await {
        Ok(n) => n,
        Err(e) => {
            quit_ftp_bounded(&mut ftp).await;
            return (
                OutboundPullAckReply::err("FTP_NLST_FAILED", e.to_string()),
                mem_guards,
            );
        }
    };

    let mut discovered = Vec::new();
    for raw_name in names {
        let trimmed_raw = raw_name.trim_end_matches(['\r', '\n']);
        if trimmed_raw.contains('\\') || trimmed_raw.split('/').any(|seg| seg == "..") {
            continue;
        }
        let name = trimmed_raw
            .rsplit('/')
            .next()
            .unwrap_or(trimmed_raw)
            .trim()
            .to_string();
        if !is_safe_remote_filename(&name) || is_ignorable_remote_ack_filename(&name) {
            continue;
        }

        let size = match ftp.size(&name).await {
            Ok(s) if s > 0 => s as u64,
            _ => continue,
        };
        let mtime_ms = match ftp.mdtm(&name).await {
            Ok(dt) => chrono::NaiveDate::from_ymd_opt(
                dt.year() as i32,
                dt.month() as u32,
                dt.day() as u32,
            )
            .and_then(|d| d.and_hms_opt(dt.hour() as u32, dt.minute() as u32, dt.second() as u32))
            .map(|ndt| ndt.and_utc().timestamp_millis())
            .unwrap_or(0),
            Err(_) => 0,
        };

        let remote_path = join_validated_remote(&dir, &name);
        discovered.push(RemoteAckCandidate {
            remote_path,
            filename: name,
            size_bytes: size,
            mtime_ms,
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
                    quit_ftp_bounded(&mut ftp).await;
                    return (
                        OutboundPullAckReply::err(
                            "GATEWAY_OVERLOADED",
                            "sftp-gateway memory budget exhausted encoding FTP pull-ack response; safe to retry",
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
                quit_ftp_bounded(&mut ftp).await;
                return (
                    OutboundPullAckReply::err(
                        "GATEWAY_OVERLOADED",
                        "sftp-gateway memory budget exhausted during FTP pull-ack; safe to retry",
                    ),
                    mem_guards,
                );
            }
            break;
        };

        let mut stream = match ftp.retr_as_stream(&name).await {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mut raw_bytes = Vec::with_capacity((size as usize).min(256 * 1024));
        let mut exceeded_download_cap = false;
        let mut io_error = false;
        loop {
            match stream.read(&mut chunk).await {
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
                        "transient FTP read error during pull-ack; skipping file so next poll retries"
                    );
                    io_error = true;
                    break;
                }
            }
        }
        let finish_err = if exceeded_download_cap || io_error {
            // Do not await full RETR completion on an oversized or broken stream; drop and stop reusing this control channel.
            drop(stream);
            false
        } else {
            match timeout(Duration::from_secs(3), stream.finish()).await {
                Ok(Ok(())) => false,
                Ok(Err(_)) | Err(_) => true,
            }
        };
        if io_error || (!exceeded_download_cap && finish_err) {
            tracing::warn!(
                remote_path = %remote_path,
                "transient FTP stream error during pull-ack; stopping poll on this session so next poll retries cleanly"
            );
            break;
        }
        if !exceeded_download_cap && raw_bytes.len() as u64 != size {
            tracing::warn!(
                remote_path = %remote_path,
                expected = size,
                actual = raw_bytes.len(),
                "FTP pull-ack size mismatch (concurrent write or truncated stream); skipping for next poll"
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
                            "cpu_sem busy/closed during FTP pull-ack decompress; skipping file for next poll"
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
                quit_ftp_bounded(&mut ftp).await;
                return (
                    OutboundPullAckReply::err(
                        "GATEWAY_OVERLOADED",
                        "sftp-gateway memory budget exhausted encoding FTP pull-ack response; safe to retry",
                    ),
                    mem_guards,
                );
            }
            break;
        };
        mem_guards.push(resp_guard);
        cumulative_response_bytes = cumulative_response_bytes.saturating_add(item_bytes);
        files.push(item);
        if exceeded_download_cap {
            // Aborted RETR stream may leave FTP control channel out of sync; end session cleanly here.
            break;
        }
    }

    quit_ftp_bounded(&mut ftp).await;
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

pub async fn xshipping_ack_remote_ftp(
    creds: &OutboundConnCreds,
    use_tls: bool,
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

    let mut ftp = match open_xshipping_ftp_session(creds, use_tls).await {
        Ok(s) => s,
        Err((_, code, msg)) => return OutboundAckRemoteReply::err(code, msg),
    };

    let reply = match policy {
        "delete" => match ftp.rm(&full_path).await {
            Ok(()) => OutboundAckRemoteReply {
                ok: true,
                action: Some("deleted".to_string()),
                error_code: None,
                error_message: None,
            },
            Err(e) if is_ftp_550_not_found_hint(&e) => {
                // RFC 959 §4.2.2 reuses 550 for permission/lock/unsupported-SIZE errors;
                // require SIZE to affirmatively confirm file absence (Fail-Closed otherwise).
                match timeout(Duration::from_secs(3), ftp.size(&full_path)).await {
                    Ok(Ok(_)) => OutboundAckRemoteReply::err("FTP_DELETE_FAILED", e.to_string()),
                    Ok(Err(se)) if is_ftp_550_confirmed_not_found(&se) => OutboundAckRemoteReply {
                        ok: true,
                        action: Some("already_deleted".to_string()),
                        error_code: None,
                        error_message: None,
                    },
                    _ => OutboundAckRemoteReply::err("FTP_DELETE_FAILED", e.to_string()),
                }
            }
            Err(e) => OutboundAckRemoteReply::err("FTP_DELETE_FAILED", e.to_string()),
        },
        "move_archive" => {
            let Some(raw_arch) = archive_dir.filter(|s| !s.trim().is_empty()) else {
                quit_ftp_bounded(&mut ftp).await;
                return OutboundAckRemoteReply::err(
                    "ARCHIVE_DIR_REQUIRED",
                    "archive_dir is required when policy=move_archive",
                );
            };
            let arch_dir = match validate_manifest_remote_dir(raw_arch) {
                Ok(d) => d,
                Err(msg) => {
                    quit_ftp_bounded(&mut ftp).await;
                    return OutboundAckRemoteReply::err("INVALID_ARCHIVE_DIR", msg);
                }
            };
            if let Err(msg) = ensure_ftp_dir(&mut ftp, &arch_dir).await {
                quit_ftp_bounded(&mut ftp).await;
                return OutboundAckRemoteReply::err("FTP_CWD_FAILED", msg);
            }
            let dest = join_validated_remote(&arch_dir, &filename);
            match ftp_split_rename(&mut ftp, &full_path, &dest, None).await {
                Ok(()) => OutboundAckRemoteReply {
                    ok: true,
                    action: Some("moved_archive".to_string()),
                    error_code: None,
                    error_message: None,
                },
                Err((_, _, _, code, msg)) => OutboundAckRemoteReply::err(code, msg),
            }
        }
        other => OutboundAckRemoteReply::err(
            "INVALID_ACK_POLICY",
            format!("unsupported remote ack policy '{other}'"),
        ),
    };

    quit_ftp_bounded(&mut ftp).await;
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn test_preferred_ftp_mode_ipv6_uses_epsv() {
        assert_eq!(
            preferred_ftp_mode_for_addr("93.184.216.34:21".parse().unwrap()),
            Mode::Passive
        );
        assert_eq!(
            preferred_ftp_mode_for_addr("[2606:4700:4700::1111]:21".parse().unwrap()),
            Mode::ExtendedPassive
        );
    }

    #[test]
    fn test_build_ftps_tls_config_supports_tls12_and_rejects_invalid() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        assert!(build_ftps_tls_config(None).is_ok());
        assert!(build_ftps_tls_config(Some("1.2")).is_ok());
        assert!(build_ftps_tls_config(Some("1.3")).is_ok());
        assert!(build_ftps_tls_config(Some("1.0")).is_err());
    }

    #[test]
    fn test_size_unsupported_error_matches_500_502_550() {
        use suppaftp::types::Response;
        assert!(is_size_unsupported_error(&FtpError::UnexpectedResponse(
            Response::new(Status::BadCommand, vec![])
        )));
        assert!(is_size_unsupported_error(&FtpError::UnexpectedResponse(
            Response::new(Status::NotImplemented, vec![])
        )));
        assert!(is_size_unsupported_error(&FtpError::UnexpectedResponse(
            Response::new(Status::FileUnavailable, vec![])
        )));
        assert!(!is_size_unsupported_error(&FtpError::UnexpectedResponse(
            Response::new(Status::ActionAborted, vec![])
        )));
    }

    #[tokio::test]
    async fn test_ftps_proxy_fail_closed() {
        let creds = OutboundConnCreds {
            host: "1.1.1.1".into(),
            port: 21,
            resolved_target_addrs: None,
            host_key_sha256: String::new(),
            forbidden_self_fingerprints: Vec::new(),
            forbidden_self_tls_cert_sha256: Vec::new(),
            ftps_implicit: false,
            tls_max_version: None,
            username: "u".into(),
            password: Some("p".into()),
            ssh_private_key_pem: None,
            egress_proxy_url: Some("socks5h://proxy.example.com:1080".into()),
            egress_proxy_username: None,
            egress_proxy_password: None,
        };
        let opts = OutboundPushOptions {
            remote_dir: "/in".into(),
            filename: "a.txt".into(),
            temp_naming_mode: "dot_prefix".into(),
            atomic_rename: true,
            allow_posix_overwrite: false,
            attempt_token: "tok".into(),
            attempt_no: 1,
        };
        let uncertain = Arc::new(AtomicBool::new(false));
        let reply = xshipping_push_ftp(
            &creds,
            true,
            &opts,
            b"hi",
            Instant::now(),
            uncertain.clone(),
        )
        .await;
        assert!(!reply.ok);
        assert!(!uncertain.load(Ordering::Acquire));
        assert_eq!(reply.phase, "before_rename");
        assert!(!reply.retryable);
        assert_eq!(
            reply.error_code.as_deref(),
            Some("PROXY_UNSUPPORTED_FOR_FTPS")
        );
    }

    #[tokio::test]
    async fn test_ftp_split_rename_rnfr_vs_rnto_phases() {
        // Case 1: RNFR fails -> must report `before_rename` and retryable=true
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_rnfr_fail = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (r, mut w) = sock.into_split();
            let mut lines = BufReader::new(r).lines();
            w.write_all(b"220 ready\r\n").await.unwrap();
            if let Ok(Some(cmd)) = lines.next_line().await {
                assert!(cmd.starts_with("RNFR "));
                w.write_all(b"550 file not found\r\n").await.unwrap();
            }
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut ftp = AsyncRustlsFtpStream::connect_with_stream(tcp)
            .await
            .unwrap();
        let uncertain1 = AtomicBool::new(false);
        let err = ftp_split_rename(&mut ftp, ".tmp", "final.txt", Some(&uncertain1))
            .await
            .unwrap_err();
        assert_eq!(err.0, "before_rename");
        assert!(err.1);
        assert_eq!(err.3, "FTP_RNFR_FAILED");
        assert!(!uncertain1.load(Ordering::Acquire));
        server_rnfr_fail.await.unwrap();

        // Case 2: RNFR succeeds (350) then RNTO fails (550) -> must report `during_or_after_rename` & retryable=false
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server_rnto_fail = tokio::spawn(async move {
            let (sock, _) = listener2.accept().await.unwrap();
            let (r, mut w) = sock.into_split();
            let mut lines = BufReader::new(r).lines();
            w.write_all(b"220 ready\r\n").await.unwrap();
            if let Ok(Some(cmd)) = lines.next_line().await {
                assert!(cmd.starts_with("RNFR "));
                w.write_all(b"350 ready for RNTO\r\n").await.unwrap();
            }
            if let Ok(Some(cmd)) = lines.next_line().await {
                assert!(cmd.starts_with("RNTO "));
                w.write_all(b"550 rename failed\r\n").await.unwrap();
            }
        });
        let tcp2 = TcpStream::connect(addr2).await.unwrap();
        let mut ftp2 = AsyncRustlsFtpStream::connect_with_stream(tcp2)
            .await
            .unwrap();
        let uncertain2 = AtomicBool::new(false);
        let err2 = ftp_split_rename(&mut ftp2, ".tmp", "final.txt", Some(&uncertain2))
            .await
            .unwrap_err();
        assert_eq!(err2.0, "during_or_after_rename");
        assert!(!err2.1);
        assert_eq!(err2.2, Some("rename_uncertain"));
        assert_eq!(err2.3, "FTP_RNTO_FAILED");
        assert!(uncertain2.load(Ordering::Acquire));
        server_rnto_fail.await.unwrap();
    }

    #[test]
    fn test_is_ftp_550_not_found_hint_distinguishes_permission_denied() {
        let mk = |code: Status, body: &[u8]| {
            FtpError::UnexpectedResponse(suppaftp::types::Response::new(code, body.to_vec()))
        };
        assert!(is_ftp_550_not_found_hint(&mk(
            Status::FileUnavailable,
            b"550 No such file or directory\r\n"
        )));
        assert!(!is_ftp_550_not_found_hint(&mk(
            Status::FileUnavailable,
            b"550 Permission denied.\r\n"
        )));
        assert!(!is_ftp_550_not_found_hint(&mk(
            Status::FileUnavailable,
            b"550 Access is denied.\r\n"
        )));
        assert!(!is_ftp_550_not_found_hint(&mk(
            Status::FileUnavailable,
            b"550 Read-only file system\r\n"
        )));
        assert!(!is_ftp_550_not_found_hint(&mk(
            Status::CommandNotImplemented,
            b"502 Command not implemented\r\n"
        )));

        // Positive Fail-Closed matcher for SIZE verification
        assert!(is_ftp_550_confirmed_not_found(&mk(
            Status::FileUnavailable,
            b"550 No such file or directory\r\n"
        )));
        assert!(is_ftp_550_confirmed_not_found(&mk(
            Status::FileUnavailable,
            b"550 File not found.\r\n"
        )));
        assert!(is_ftp_550_confirmed_not_found(&mk(
            Status::FileUnavailable,
            b"550 The system cannot find the file specified.\r\n"
        )));
        assert!(!is_ftp_550_confirmed_not_found(&mk(
            Status::FileUnavailable,
            b"550 SIZE not supported\r\n"
        )));
        assert!(!is_ftp_550_confirmed_not_found(&mk(
            Status::FileUnavailable,
            b"550 Could not get file size.\r\n"
        )));
        assert!(!is_ftp_550_confirmed_not_found(&mk(
            Status::FileUnavailable,
            b"550 Delete operation failed.\r\n"
        )));
        assert!(!is_ftp_550_confirmed_not_found(&mk(
            Status::FileUnavailable,
            b"550 Permission denied.\r\n"
        )));
    }

    #[test]
    fn test_ftps_self_cert_verifier_blocks_own_certificate() {
        use rustls::client::danger::ServerCertVerifier as _;
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let webpki = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .expect("webpki");
        let fake_der = b"synthetic-self-ftps-cert-der";
        let fp = hex::encode(Sha256::digest(fake_der));
        let verifier = SelfLoopGuardingCertVerifier {
            inner: webpki,
            forbidden_cert_sha256: vec![fp],
        };
        let cert = rustls::pki_types::CertificateDer::from(fake_der.as_slice());
        let sname = rustls::pki_types::ServerName::try_from("sftp.example.com").unwrap();
        let err = verifier
            .verify_server_cert(&cert, &[], &sname, &[], rustls::pki_types::UnixTime::now())
            .unwrap_err();
        assert!(err.to_string().contains("SELF_LOOP_FORBIDDEN"));
    }
}
