use crate::auth::AuthService;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use rustls::ServerConfig;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio::time::{timeout, Duration};
use tokio_rustls::TlsAcceptor;

const MAX_CONCURRENT_WEBHOOK_CONNS: usize = 16;

#[derive(Debug, Clone, Serialize)]
pub struct RuntimePorts {
    pub sftp_enabled: bool,
    pub sftp_port: u16,
    pub ftp_enabled: bool,
    pub ftp_port: u16,
    pub pasv_start: u16,
    pub pasv_end: u16,
    pub reload_port: u16,
}

/// Derive a deterministic reload bearer token from APP_MASTER_KEY.
/// Matches the Cloudflare Worker side: SHA-256("sftp-gateway-reload-v1:" + APP_MASTER_KEY).
pub fn derive_reload_token(master_key_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sftp-gateway-reload-v1:");
    hasher.update(master_key_hex.trim().as_bytes());
    hex::encode(hasher.finalize())
}

fn parse_pem_blocks(pem_text: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut current_label: Option<String> = None;
    let mut b64_buf = String::new();

    for raw_line in pem_text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                current_label = Some(label.trim().to_string());
                b64_buf.clear();
            }
        } else if line.starts_with("-----END ") {
            if let Some(label) = current_label.take() {
                let der = B64
                    .decode(b64_buf.as_bytes())
                    .with_context(|| format!("invalid base64 in PEM block {label}"))?;
                out.push((label, der));
                b64_buf.clear();
            }
        } else if current_label.is_some() && !line.is_empty() {
            b64_buf.push_str(line);
        }
    }
    Ok(out)
}

fn load_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor> {
    let cert_pem = fs::read_to_string(Path::new(cert_path))
        .with_context(|| format!("failed to read reload TLS cert: {cert_path}"))?;
    let key_pem = fs::read_to_string(Path::new(key_path))
        .with_context(|| format!("failed to read reload TLS key: {key_path}"))?;

    let certs: Vec<CertificateDer<'static>> = parse_pem_blocks(&cert_pem)?
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        return Err(anyhow!("no CERTIFICATE blocks found in {cert_path}"));
    }

    let key = parse_pem_blocks(&key_pem)?
        .into_iter()
        .find_map(|(label, der)| match label.as_str() {
            "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
            _ => None,
        })
        .ok_or_else(|| anyhow!("no supported private key found in {key_path}"))?;

    let tls_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("failed to build rustls ServerConfig for reload webhook")?;

    Ok(TlsAcceptor::from(Arc::new(tls_cfg)))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub async fn run_reload_server(
    listen_addr: String,
    cert_path: String,
    key_path: String,
    expected_token: String,
    auth: AuthService,
    shutdown: Arc<Notify>,
    runtime_ports: RuntimePorts,
    ready: Arc<AtomicBool>,
) -> Result<()> {
    let acceptor = load_tls_acceptor(&cert_path, &key_path)?;
    let listener = TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("failed to bind reload webhook on {listen_addr}"))?;
    let expected = Arc::new(expected_token);
    let ports = Arc::new(runtime_ports);
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_WEBHOOK_CONNS));

    tracing::info!(addr = %listen_addr, "internal HTTPS reload webhook listening");

    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "reload webhook accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };

        if auth.is_ip_banned(peer.ip()) {
            tracing::debug!(%peer, "dropped reload webhook connection from banned IP");
            continue;
        }

        let Ok(permit) = sem.clone().try_acquire_owned() else {
            tracing::warn!(%peer, "reload webhook concurrency limit reached, dropping connection");
            continue;
        };

        let acceptor = acceptor.clone();
        let expected = expected.clone();
        let auth = auth.clone();
        let shutdown = shutdown.clone();
        let ports = ports.clone();
        let ready = ready.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let fut = handle_conn(
                tcp,
                peer.ip(),
                acceptor,
                &expected,
                auth,
                shutdown,
                &ports,
                &ready,
            );
            if let Err(e) = timeout(Duration::from_secs(10), fut).await {
                tracing::debug!(%peer, error = %e, "reload webhook connection timed out");
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_conn(
    tcp: tokio::net::TcpStream,
    peer_ip: IpAddr,
    acceptor: TlsAcceptor,
    expected_token: &str,
    auth: AuthService,
    shutdown: Arc<Notify>,
    ports: &RuntimePorts,
    ready: &AtomicBool,
) {
    let Ok(mut stream) = acceptor.accept(tcp).await else {
        return;
    };

    let mut buf = vec![0u8; 4096];
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let Ok(n) = stream.read(&mut buf[read_total..]).await else {
            return;
        };
        if n == 0 {
            break;
        }
        read_total += n;
        if buf[..read_total].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }

    let req = String::from_utf8_lossy(&buf[..read_total]);
    let mut lines = req.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut auth_header = "";
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth_header = v.trim();
            }
        }
    }

    let mut trigger_restart = false;
    let token = auth_header.strip_prefix("Bearer ").unwrap_or("").trim();
    // Authenticate BEFORE path routing to avoid leaking internal endpoint paths
    let (status, body) = if !constant_time_eq(token.as_bytes(), expected_token.as_bytes()) {
        auth.record_webhook_unauthorized(peer_ip);
        ("404 Not Found", r#"{"error":"not_found"}"#.to_string())
    } else if method != "POST" || (path != "/internal/reload" && path != "/internal/restart") {
        ("404 Not Found", r#"{"error":"not_found"}"#.to_string())
    } else if path == "/internal/restart" {
        tracing::info!("accepted graceful restart request via webhook");
        ready.store(false, Ordering::Release);
        trigger_restart = true;
        ("200 OK", r#"{"ok":true,"restarting":true}"#.to_string())
    } else if !ready.load(Ordering::Acquire) {
        tracing::warn!("rejected /internal/reload because gateway is not ready or shutting down");
        (
            "503 Service Unavailable",
            r#"{"error":"service_not_ready"}"#.to_string(),
        )
    } else {
        match auth.reload_from_db().await {
            Ok((users, bans)) => {
                tracing::info!(users, bans, "reloaded auth cache via webhook");
                let ports_json = serde_json::to_string(ports).unwrap_or_else(|_| "{}".to_string());
                (
                    "200 OK",
                    format!(r#"{{"ok":true,"users":{users},"bans":{bans},"ports":{ports_json}}}"#),
                )
            }
            Err(e) => {
                tracing::warn!(error = %e, "reload webhook failed to refresh from xsqld");
                (
                    "500 Internal Server Error",
                    r#"{"error":"reload_failed"}"#.to_string(),
                )
            }
        }
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;

    if trigger_restart {
        tokio::time::sleep(Duration::from_millis(150)).await;
        shutdown.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_reload_token_deterministic() {
        let t1 = derive_reload_token("00112233445566778899aabbccddeeff");
        let t2 = derive_reload_token("00112233445566778899aabbccddeeff");
        let t3 = derive_reload_token("ffeeddccbbaa99887766554433221100");
        assert_eq!(t1.len(), 64);
        assert_eq!(t1, t2);
        assert_ne!(t1, t3);
    }

    #[test]
    fn test_parse_pem_blocks() {
        let pem = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        let blocks = parse_pem_blocks(pem).unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].0, "CERTIFICATE");
        assert_eq!(blocks[0].1, vec![1, 2, 3]);
    }
}
