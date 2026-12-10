use crate::auth::acl::glob_match;
use crate::db::models::DeliveryTarget;
use anyhow::{anyhow, Context, Result};
use opendal::Operator;
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::SftpSession;
use std::future::Future;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
pub struct PulledFileRecord {
    pub remote_path: String,
    pub s3_key: String,
    pub size_bytes: u64,
}

struct ClientHandler {
    expected_fingerprint: String,
}

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let expected = self.expected_fingerprint.trim();
        if expected.is_empty() {
            return Ok(true);
        }
        let fp = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        let matched = fp.eq_ignore_ascii_case(expected)
            || fp
                .strip_prefix("SHA256:")
                .map(|s| s.eq_ignore_ascii_case(expected))
                .unwrap_or(false);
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

async fn connect_sftp(target: &DeliveryTarget) -> Result<SftpSession> {
    let config = Arc::new(russh::client::Config::default());
    let addr = format!("{}:{}", target.host, target.port);
    let handler = ClientHandler {
        expected_fingerprint: target.ssh_host_key_fingerprint.clone(),
    };
    let mut session = russh::client::connect(config, addr.as_str(), handler)
        .await
        .with_context(|| format!("failed to connect SFTP target {addr}"))?;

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
}

pub async fn push_sftp<R: AsyncRead + Unpin>(
    target: &DeliveryTarget,
    remote_subpath: &str,
    remote_filename: &str,
    mut reader: R,
) -> Result<()> {
    let sftp = connect_sftp(target).await?;

    let dir = join_remote_dir(&target.remote_dir, remote_subpath);
    ensure_remote_dir(&sftp, &dir).await;

    let final_path = if dir == "/" {
        format!("/{remote_filename}")
    } else {
        format!("{dir}/{remote_filename}")
    };

    if target.use_temp_suffix {
        let tmp_path = format!("{final_path}.part");
        let mut f = sftp
            .create(&tmp_path)
            .await
            .with_context(|| format!("failed to create remote temp file {tmp_path}"))?;
        tokio::io::copy(&mut reader, &mut f).await?;
        f.shutdown().await?;
        let _ = sftp.remove_file(&final_path).await;
        sftp.rename(&tmp_path, &final_path)
            .await
            .with_context(|| format!("failed to rename {tmp_path} -> {final_path}"))?;
    } else {
        let mut f = sftp
            .create(&final_path)
            .await
            .with_context(|| format!("failed to create remote file {final_path}"))?;
        tokio::io::copy(&mut reader, &mut f).await?;
        f.shutdown().await?;
    }

    let _ = sftp.close().await;
    Ok(())
}

pub async fn pull_sftp_files<F, Fut>(
    target: &DeliveryTarget,
    remote_dir: &str,
    filename_glob: &str,
    s3_prefix: &str,
    delete_after_pull: bool,
    op: &Operator,
    already_pulled: F,
) -> Result<Vec<PulledFileRecord>>
where
    F: Fn(String, u64) -> Fut,
    Fut: Future<Output = bool>,
{
    let sftp = connect_sftp(target).await?;
    let dir = join_remote_dir(&target.remote_dir, remote_dir);
    let entries = sftp
        .read_dir(&dir)
        .await
        .with_context(|| format!("failed to read remote SFTP dir {dir}"))?;

    let mut out = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];

    for entry in entries {
        let name = entry.file_name();
        if name == "." || name == ".." || entry.file_type().is_dir() {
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
        let size = entry.metadata().size.unwrap_or(0);
        if already_pulled(remote_path.clone(), size).await {
            continue;
        }

        let s3_key = format!("{s3_prefix}{name}");
        let mut f = sftp
            .open(&remote_path)
            .await
            .with_context(|| format!("failed to open remote file {remote_path}"))?;
        let mut writer = op.writer(&s3_key).await?;
        let mut total = 0u64;
        loop {
            let n = f.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            writer.write(chunk[..n].to_vec()).await?;
            total += n as u64;
        }
        writer.close().await?;

        if delete_after_pull {
            let _ = sftp.remove_file(&remote_path).await;
        }

        out.push(PulledFileRecord {
            remote_path,
            s3_key,
            size_bytes: total,
        });
    }

    let _ = sftp.close().await;
    Ok(out)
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
        if sftp.metadata(&cur).await.is_err() {
            let _ = sftp.create_dir(&cur).await;
        }
    }
}
