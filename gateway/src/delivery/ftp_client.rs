use crate::auth::acl::glob_match;
use crate::db::models::{DeliveryTarget, Protocol};
use crate::delivery::sftp_client::PulledFileRecord;
use anyhow::{anyhow, Context, Result};
use opendal::Operator;
use rustls::{ClientConfig, RootCertStore};
use std::future::Future;
use std::sync::Arc;
use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsFtpStream};
use suppaftp::types::FileType;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_rustls::TlsConnector;

async fn connect_ftp(target: &DeliveryTarget) -> Result<AsyncRustlsFtpStream> {
    let addr = format!("{}:{}", target.host, target.port);
    let mut ftp = AsyncRustlsFtpStream::connect(&addr)
        .await
        .with_context(|| format!("failed to connect FTP target {addr}"))?;

    if target.protocol == Protocol::Ftps {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = AsyncRustlsConnector::from(TlsConnector::from(Arc::new(tls_cfg)));
        ftp = ftp
            .into_secure(connector, &target.host)
            .await
            .context("FTPS TLS handshake failed")?;
    }

    let password = target
        .password
        .as_deref()
        .ok_or_else(|| anyhow!("FTP/FTPS target '{}' missing password", target.name))?;

    ftp.login(target.username.as_str(), password)
        .await
        .with_context(|| format!("FTP login failed for {}", target.username))?;
    ftp.transfer_type(FileType::Binary)
        .await
        .context("failed to set FTP binary transfer mode")?;
    Ok(ftp)
}

pub async fn push_ftp<R: AsyncRead + Unpin>(
    target: &DeliveryTarget,
    remote_subpath: &str,
    remote_filename: &str,
    mut reader: R,
) -> Result<()> {
    let mut ftp = connect_ftp(target).await?;

    let dir = join_remote_dir(&target.remote_dir, remote_subpath);
    if dir != "/" {
        let mut cur = String::new();
        for seg in dir.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            if ftp.cwd(&cur).await.is_err() {
                let _ = ftp.mkdir(&cur).await;
                ftp.cwd(&cur)
                    .await
                    .with_context(|| format!("failed to cwd to {cur}"))?;
            }
        }
    }

    if target.use_temp_suffix {
        let tmp_name = format!("{remote_filename}.part");
        ftp.put_file(&tmp_name, &mut reader)
            .await
            .with_context(|| format!("FTP upload failed for {tmp_name}"))?;
        let _ = ftp.rm(remote_filename).await;
        ftp.rename(tmp_name.as_str(), remote_filename)
            .await
            .with_context(|| format!("FTP rename {tmp_name} -> {remote_filename} failed"))?;
    } else {
        ftp.put_file(remote_filename, &mut reader)
            .await
            .with_context(|| format!("FTP upload failed for {remote_filename}"))?;
    }

    let _ = ftp.quit().await;
    Ok(())
}

pub async fn pull_ftp_files<F, Fut>(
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
    let mut ftp = connect_ftp(target).await?;
    let dir = join_remote_dir(&target.remote_dir, remote_dir);
    if dir != "/" {
        ftp.cwd(&dir)
            .await
            .with_context(|| format!("failed to cwd remote FTP dir {dir}"))?;
    }

    let names = ftp.nlst(None).await.context("FTP NLST failed")?;
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];

    for raw_name in names {
        let name = raw_name.rsplit('/').next().unwrap_or(&raw_name).trim().to_string();
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.ends_with(".tmp")
            || name.ends_with(".part")
            || !glob_match(filename_glob, &name)
        {
            continue;
        }
        let size = match ftp.size(&name).await {
            Ok(s) => s as u64,
            Err(_) => continue,
        };
        let remote_path = if dir == "/" {
            format!("/{name}")
        } else {
            format!("{dir}/{name}")
        };
        if already_pulled(remote_path.clone(), size).await {
            continue;
        }

        let s3_key = format!("{s3_prefix}{name}");
        let mut stream = ftp
            .retr_as_stream(&name)
            .await
            .with_context(|| format!("FTP download failed for {remote_path}"))?;
        let mut writer = op.writer(&s3_key).await?;
        let mut total = 0u64;
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            writer.write(chunk[..n].to_vec()).await?;
            total += n as u64;
        }
        writer.close().await?;
        stream
            .finish()
            .await
            .with_context(|| format!("FTP finish stream failed for {remote_path}"))?;

        if delete_after_pull {
            let _ = ftp.rm(&name).await;
        }

        out.push(PulledFileRecord {
            remote_path,
            s3_key,
            size_bytes: total,
        });
    }

    let _ = ftp.quit().await;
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
