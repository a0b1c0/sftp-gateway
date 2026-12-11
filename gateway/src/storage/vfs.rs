use crate::auth::acl::{
    glob_match, is_reserved_xshipping_s3_prefix, normalize_virtual_path, resolve_path,
    virtual_mount_children, AclError,
};
use crate::config::XshippingConfig;
use crate::db::models::{AuditEvent, Permission, Protocol, UserAccount};
use crate::db::XsqldClient;
use crate::server::xshipping_api::normalize_etag;
use opendal::{EntryMode, Operator};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tokio::sync::{mpsc, Notify};

pub const MAX_XSHIPPING_INBOUND_FILE_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB
const XQUEUED_NOTIFY_CHANNEL_CAP: usize = 1024;
const XQUEUED_NOTIFY_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct InboundNotifyJob {
    pub runtime_env: String,
    pub api_env: String,
    pub binding_id: String,
    pub key: String,
    pub filename: String,
    pub s3_key: String,
    pub size_bytes: u64,
}

#[derive(Clone)]
pub struct XqueuedInboundNotifier {
    tx: mpsc::Sender<InboundNotifyJob>,
}

#[derive(Clone)]
struct XqueuedTarget {
    url: String,
    token: String,
}

impl XqueuedInboundNotifier {
    pub fn spawn(cfg: &XshippingConfig, op: Operator) -> Option<Self> {
        let staging = cfg
            .xqueued_staging_url
            .as_deref()
            .zip(cfg.xqueued_staging_token.as_deref())
            .filter(|(u, t)| !u.trim().is_empty() && !t.trim().is_empty())
            .map(|(u, t)| XqueuedTarget {
                url: u.trim().trim_end_matches('/').to_string(),
                token: t.trim().to_string(),
            });
        let prod = cfg
            .xqueued_prod_url
            .as_deref()
            .zip(cfg.xqueued_prod_token.as_deref())
            .filter(|(u, t)| !u.trim().is_empty() && !t.trim().is_empty())
            .map(|(u, t)| XqueuedTarget {
                url: u.trim().trim_end_matches('/').to_string(),
                token: t.trim().to_string(),
            });
        if staging.is_none() && prod.is_none() {
            return None;
        }
        let queue = if cfg.xqueued_inbound_queue.trim().is_empty() {
            "sftp-inbound".to_string()
        } else {
            cfg.xqueued_inbound_queue.trim().to_string()
        };
        let (tx, mut rx) = mpsc::channel::<InboundNotifyJob>(XQUEUED_NOTIFY_CHANNEL_CAP);
        let http = reqwest::Client::builder()
            .timeout(XQUEUED_NOTIFY_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                // Yield so the caller's SFTP OK / FTP 226 response flushes first (O1)
                tokio::task::yield_now().await;
                let target = match job.runtime_env.as_str() {
                    "staging" => staging.as_ref(),
                    "prod" => prod.as_ref(),
                    _ => None,
                };
                let Some(target) = target else {
                    tracing::debug!(
                        runtime_env = %job.runtime_env,
                        binding_id = %job.binding_id,
                        "xqueued target not configured for runtime_env; skipping push (stale-files sweep will recover)"
                    );
                    continue;
                };
                if let Err(e) =
                    dispatch_xqueued_inbound_notification(&http, target, &queue, &op, &job).await
                {
                    tracing::warn!(
                        error = %e,
                        runtime_env = %job.runtime_env,
                        binding_id = %job.binding_id,
                        key = %job.key,
                        "async xqueued inbound notification failed (15m stale-files sweep will recover)"
                    );
                }
            }
        });

        Some(Self { tx })
    }

    pub fn try_enqueue(&self, job: InboundNotifyJob) {
        if let Err(e) = self.tx.try_send(job) {
            tracing::warn!(
                error = %e,
                "xqueued inbound notification channel full or closed; dropping (15m sweep will recover)"
            );
        }
    }
}

async fn dispatch_xqueued_inbound_notification(
    http: &reqwest::Client,
    target: &XqueuedTarget,
    queue: &str,
    op: &Operator,
    job: &InboundNotifyJob,
) -> anyhow::Result<()> {
    let real_etag: Option<String> =
        match tokio::time::timeout(Duration::from_millis(800), op.stat(&job.s3_key)).await {
            Ok(Ok(meta)) => meta.etag().map(normalize_etag).filter(|s| !s.is_empty()),
            _ => None,
        };
    let payload = build_xqueued_inbound_envelope(job, real_etag.as_deref());
    let url = format!("{}/v1/queues/{}/messages", target.url, queue);

    let resp = tokio::time::timeout(
        XQUEUED_NOTIFY_TIMEOUT,
        http.post(&url)
            .bearer_auth(&target.token)
            .header("accept", "application/json")
            .json(&payload)
            .send(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("xqueued publish timed out (> 2s)"))??;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow::anyhow!("xqueued HTTP {status}: {body}"));
    }
    Ok(())
}

pub fn build_xqueued_inbound_envelope(
    job: &InboundNotifyJob,
    etag: Option<&str>,
) -> serde_json::Value {
    let clean_etag = etag.map(normalize_etag).filter(|s| !s.is_empty());
    let key_hash = hex::encode(&Sha256::digest(job.key.as_bytes())[..8]);
    let etag_short_or_sz = clean_etag
        .as_deref()
        .map(|et| {
            et.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .take(16)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("sz{}", job.size_bytes));
    serde_json::json!({
        "messages": [{
            "body": {
                "kind": "sftp_inbound_ack",
                "binding_id": job.binding_id,
                "env": job.api_env,
                "key": job.key,
                "filename": job.filename,
                "etag": clean_etag,
                "size_bytes": job.size_bytes,
            },
            "headers": {
                "content-type": "application/json",
            },
            "dedup_id": format!("sftp_in:{}:{}:{}", job.binding_id, key_hash, etag_short_or_sz),
            "rate_key": format!("{}:{}", job.api_env, job.binding_id),
        }]
    })
}

/// Uniformly skip dotfiles, hidden directories (including `/.staging/`), 0-byte probe files,
/// and temp upload suffixes in both `on_file_uploaded` and `rename` hooks (O1).
pub fn is_ignorable_inbound_file(virtual_path: &str, size_bytes: u64) -> bool {
    if size_bytes == 0 {
        return true;
    }
    let norm = normalize_virtual_path(virtual_path);
    for seg in norm.split('/').filter(|s| !s.is_empty()) {
        if seg.starts_with('.') {
            return true;
        }
    }
    let filename = norm.rsplit('/').next().unwrap_or("");
    if filename.is_empty() {
        return true;
    }
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".tmp") || lower.ends_with(".part") || lower.ends_with(".filepart")
}

/// Parse `xshipping/{runtime_env}/{api_env}/{binding_id}/inbox/{key}` from an S3 key.
pub fn parse_xshipping_inbox_s3_key(s3_key: &str) -> Option<(String, String, String, String)> {
    let rel = s3_key.strip_prefix("xshipping/")?;
    let mut parts = rel.splitn(5, '/');
    let runtime_env = parts.next()?;
    let api_env = parts.next()?;
    let binding_id = parts.next()?;
    let stage = parts.next()?;
    let key = parts.next()?;
    if (runtime_env != "staging" && runtime_env != "prod")
        || (api_env != "test" && api_env != "live")
        || binding_id.is_empty()
        || stage != "inbox"
        || key.is_empty()
    {
        return None;
    }
    Some((
        runtime_env.to_string(),
        api_env.to_string(),
        binding_id.to_string(),
        key.to_string(),
    ))
}

#[derive(Debug, Error)]
pub enum VfsError {
    #[error(transparent)]
    Acl(#[from] AclError),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("directory not empty: {0}")]
    DirectoryNotEmpty(String),
    #[error("storage error: {0}")]
    Storage(String),
}

impl From<opendal::Error> for VfsError {
    fn from(e: opendal::Error) -> Self {
        if e.kind() == opendal::ErrorKind::NotFound {
            VfsError::NotFound(e.to_string())
        } else {
            VfsError::Storage(e.to_string())
        }
    }
}

#[derive(Debug, Clone)]
pub struct VfsMetadata {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<SystemTime>,
}

#[derive(Clone)]
pub struct VirtualFs {
    op: Operator,
    db: XsqldClient,
    delivery_notify: Arc<Notify>,
    xqueued_notifier: Option<XqueuedInboundNotifier>,
}

impl VirtualFs {
    pub fn new(op: Operator, db: XsqldClient, delivery_notify: Arc<Notify>) -> Self {
        Self {
            op,
            db,
            delivery_notify,
            xqueued_notifier: None,
        }
    }

    pub fn with_xqueued_notifier(mut self, notifier: Option<XqueuedInboundNotifier>) -> Self {
        self.xqueued_notifier = notifier;
        self
    }

    fn schedule_xshipping_inbound_notify(
        &self,
        user: &UserAccount,
        virtual_path: &str,
        s3_key: &str,
        size_bytes: u64,
    ) {
        if is_ignorable_inbound_file(virtual_path, size_bytes) {
            return;
        }
        let Some(ref notifier) = self.xqueued_notifier else {
            return;
        };
        let Some((runtime_env, api_env, binding_id, key)) = parse_xshipping_inbox_s3_key(s3_key)
        else {
            tracing::warn!(
                username = %user.username,
                s3_key = %s3_key,
                "xshipping managed upload s3_key did not match expected xshipping/{{runtime_env}}/{{env}}/{{binding_id}}/inbox/ layout"
            );
            return;
        };
        if user.managed_env.as_deref() != Some(runtime_env.as_str())
            || user.external_binding_id.as_deref() != Some(binding_id.as_str())
        {
            tracing::error!(
                username = %user.username,
                s3_key = %s3_key,
                "managed_env/binding_id mismatch on xshipping inbound upload; refusing to emit notification"
            );
            return;
        }
        let filename = key.rsplit('/').next().unwrap_or(&key).to_string();
        let notifier = notifier.clone();
        let job = InboundNotifyJob {
            runtime_env,
            api_env,
            binding_id,
            key,
            filename,
            s3_key: s3_key.to_string(),
            size_bytes,
        };
        // Spawn enqueue so caller returns SFTP OK / FTP 226 without awaiting xqueued
        tokio::spawn(async move {
            notifier.try_enqueue(job);
        });
    }

    pub fn db(&self) -> &XsqldClient {
        &self.db
    }

    async fn peek_dir_entries(
        &self,
        dir_key: &str,
        max_entries: usize,
    ) -> Result<Vec<opendal::Entry>, VfsError> {
        use futures::TryStreamExt;

        let mut lister = match self.op.lister_with(dir_key).limit(2).await {
            Ok(l) => l,
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };

        let mut entries = Vec::with_capacity(max_entries);
        for _ in 0..max_entries {
            match lister.try_next().await {
                Ok(Some(entry)) => entries.push(entry),
                Ok(None) => break,
                Err(e) if e.kind() == opendal::ErrorKind::NotFound => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(entries)
    }

    pub async fn stat(&self, user: &UserAccount, raw_path: &str) -> Result<VfsMetadata, VfsError> {
        let norm = normalize_virtual_path(raw_path);
        let name = norm
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .to_string();

        // Virtual root or mount ancestor directory
        if norm == "/" || !virtual_mount_children(user, &norm).is_empty() {
            return Ok(VfsMetadata {
                name,
                is_dir: true,
                size: 0,
                modified: None,
            });
        }

        // Exact mount point itself is always a directory
        for rule in &user.path_rules {
            if normalize_virtual_path(&rule.virtual_path) == norm {
                return Ok(VfsMetadata {
                    name,
                    is_dir: true,
                    size: 0,
                    modified: None,
                });
            }
        }

        let resolved = resolve_path(user, &norm, Permission::List)
            .or_else(|_| resolve_path(user, &norm, Permission::Read))?;

        match self.op.stat(&resolved.s3_key).await {
            Ok(meta) => Ok(VfsMetadata {
                name,
                is_dir: meta.mode() == EntryMode::DIR,
                size: meta.content_length(),
                modified: meta.last_modified().map(|t| t.into()),
            }),
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => {
                // Check if it is a virtual S3 directory prefix (bounded to at most 2 entries)
                let dir_key = if resolved.s3_key.ends_with('/') {
                    resolved.s3_key.clone()
                } else {
                    format!("{}/", resolved.s3_key)
                };
                let entries = self.peek_dir_entries(&dir_key, 2).await?;
                if !entries.is_empty() {
                    Ok(VfsMetadata {
                        name,
                        is_dir: true,
                        size: 0,
                        modified: None,
                    })
                } else {
                    Err(VfsError::NotFound(norm))
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    pub async fn list_dir(
        &self,
        user: &UserAccount,
        raw_dir: &str,
    ) -> Result<Vec<VfsMetadata>, VfsError> {
        let norm = normalize_virtual_path(raw_dir);
        let mut items: BTreeMap<String, VfsMetadata> = BTreeMap::new();

        // 1. Add virtual child mount directories
        for child in virtual_mount_children(user, &norm) {
            items.insert(
                child.clone(),
                VfsMetadata {
                    name: child,
                    is_dir: true,
                    size: 0,
                    modified: None,
                },
            );
        }

        // 2. If `norm` itself matches a rule with List permission, list S3 objects under it
        if let Ok(resolved) = resolve_path(user, &norm, Permission::List) {
            let prefix = if resolved.s3_key.is_empty() || resolved.s3_key.ends_with('/') {
                resolved.s3_key.clone()
            } else {
                format!("{}/", resolved.s3_key)
            };

            match self.op.list(&prefix).await {
                Ok(entries) => {
                    for entry in entries {
                        let path = entry.path();
                        if path == prefix {
                            continue;
                        }
                        let rel = path.strip_prefix(&prefix).unwrap_or(path);
                        let rel_trimmed = rel.trim_end_matches('/');
                        if rel_trimmed.is_empty() || rel_trimmed.contains('/') {
                            continue;
                        }
                        let meta = entry.metadata();
                        let is_dir = meta.mode() == EntryMode::DIR || path.ends_with('/');
                        items.insert(
                            rel_trimmed.to_string(),
                            VfsMetadata {
                                name: rel_trimmed.to_string(),
                                is_dir,
                                size: if is_dir { 0 } else { meta.content_length() },
                                modified: meta.last_modified().map(|t| t.into()),
                            },
                        );
                    }
                }
                Err(e) if e.kind() == opendal::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        } else if items.is_empty() && norm != "/" {
            return Err(AclError::PermissionDenied(norm).into());
        }

        Ok(items.into_values().collect())
    }

    pub async fn open_streaming_reader(
        &self,
        user: &UserAccount,
        raw_path: &str,
        start_pos: u64,
        protocol: Protocol,
        remote_ip: &str,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Sync + Unpin>, VfsError> {
        use tokio_util::compat::FuturesAsyncReadCompatExt;

        let resolved = resolve_path(user, raw_path, Permission::Read)?;
        let meta = self.op.stat(&resolved.s3_key).await?;
        let size = meta.content_length();
        let start = start_pos.min(size);
        let reader = self.op.reader(&resolved.s3_key).await?;
        let stream = reader.into_futures_async_read(start..size).await?;

        self.db
            .write_audit(AuditEvent {
                protocol: protocol.as_str().to_string(),
                username: user.username.clone(),
                action: "download".to_string(),
                path: resolved.virtual_path,
                size_bytes: size.saturating_sub(start),
                status: "ok".to_string(),
                detail: resolved.s3_key,
                remote_ip: remote_ip.to_string(),
            })
            .await;

        Ok(Box::new(stream.compat()))
    }

    pub async fn open_reader(
        &self,
        user: &UserAccount,
        raw_path: &str,
    ) -> Result<(opendal::Reader, u64, String), VfsError> {
        let resolved = resolve_path(user, raw_path, Permission::Read)?;
        let meta = self.op.stat(&resolved.s3_key).await?;
        let reader = self.op.reader(&resolved.s3_key).await?;
        Ok((reader, meta.content_length(), resolved.s3_key))
    }

    pub async fn open_writer(
        &self,
        user: &UserAccount,
        raw_path: &str,
    ) -> Result<(opendal::Writer, String, String), VfsError> {
        let resolved = resolve_path(user, raw_path, Permission::Write)?;
        let writer = self.op.writer(&resolved.s3_key).await?;
        Ok((writer, resolved.virtual_path, resolved.s3_key))
    }

    pub async fn delete(
        &self,
        user: &UserAccount,
        raw_path: &str,
        protocol: Protocol,
        remote_ip: &str,
    ) -> Result<(), VfsError> {
        let resolved = resolve_path(user, raw_path, Permission::Delete)?;
        self.op.delete(&resolved.s3_key).await?;
        self.db
            .write_audit(AuditEvent {
                protocol: protocol.as_str().to_string(),
                username: user.username.clone(),
                action: "delete".to_string(),
                path: resolved.virtual_path,
                size_bytes: 0,
                status: "ok".to_string(),
                detail: resolved.s3_key,
                remote_ip: remote_ip.to_string(),
            })
            .await;
        Ok(())
    }

    pub async fn mkdir(&self, user: &UserAccount, raw_path: &str) -> Result<(), VfsError> {
        let resolved = resolve_path(user, raw_path, Permission::Mkdir)?;
        let dir_key = if resolved.s3_key.ends_with('/') {
            resolved.s3_key
        } else {
            format!("{}/", resolved.s3_key)
        };
        self.op.create_dir(&dir_key).await?;
        Ok(())
    }

    pub async fn rmdir(
        &self,
        user: &UserAccount,
        raw_path: &str,
        protocol: Protocol,
        remote_ip: &str,
    ) -> Result<(), VfsError> {
        let norm = normalize_virtual_path(raw_path);
        if norm == "/" {
            return Err(AclError::PermissionDenied("cannot remove root directory".into()).into());
        }

        let resolved = resolve_path(user, &norm, Permission::Delete)?;
        if resolved.virtual_path == resolved.mount_path
            || resolved.s3_key.is_empty()
            || resolved.s3_key.ends_with('/')
            || !virtual_mount_children(user, &norm).is_empty()
        {
            return Err(AclError::PermissionDenied(format!(
                "cannot remove mount point: {}",
                resolved.virtual_path
            ))
            .into());
        }

        let dir_key = format!("{}/", resolved.s3_key);
        let entries = self.peek_dir_entries(&dir_key, 2).await?;

        if entries.is_empty() {
            return Err(VfsError::NotFound(norm));
        }

        if entries.iter().any(|e| e.path() != dir_key) {
            return Err(VfsError::DirectoryNotEmpty(resolved.virtual_path));
        }

        self.op.delete(&dir_key).await?;
        self.db
            .write_audit(AuditEvent {
                protocol: protocol.as_str().to_string(),
                username: user.username.clone(),
                action: "rmdir".to_string(),
                path: resolved.virtual_path,
                size_bytes: 0,
                status: "ok".to_string(),
                detail: dir_key,
                remote_ip: remote_ip.to_string(),
            })
            .await;
        Ok(())
    }

    pub async fn rename(
        &self,
        user: &UserAccount,
        old_raw: &str,
        new_raw: &str,
        protocol: Protocol,
        remote_ip: &str,
    ) -> Result<(), VfsError> {
        let old_res = resolve_path(user, old_raw, Permission::Rename)?;
        let new_res = resolve_path(user, new_raw, Permission::Write)?;
        if old_res.mount_path != new_res.mount_path {
            return Err(AclError::PermissionDenied(format!(
                "cross-mount rename from {} to {} is not allowed",
                old_res.mount_path, new_res.mount_path
            ))
            .into());
        }

        let meta = self.op.stat(&old_res.s3_key).await?;
        if old_res.s3_key == new_res.s3_key {
            return Ok(());
        }

        let size = meta.content_length();
        if let Err(e) = self.op.copy(&old_res.s3_key, &new_res.s3_key).await {
            if e.kind() == opendal::ErrorKind::Unsupported {
                let data = self.op.read(&old_res.s3_key).await?;
                self.op.write(&new_res.s3_key, data).await?;
            } else {
                return Err(e.into());
            }
        }
        self.op.delete(&old_res.s3_key).await?;

        self.db
            .write_audit(AuditEvent {
                protocol: protocol.as_str().to_string(),
                username: user.username.clone(),
                action: "rename".to_string(),
                path: format!("{} -> {}", old_res.virtual_path, new_res.virtual_path),
                size_bytes: size,
                status: "ok".to_string(),
                detail: new_res.s3_key.clone(),
                remote_ip: remote_ip.to_string(),
            })
            .await;

        // Uniformly skip dotfiles, /.staging/, 0-byte probes, and temp suffixes (O1)
        if user.is_xshipping_managed() {
            // Hard-skip trigger_delivery_routes for managed_by='xshipping' (I1)
            self.schedule_xshipping_inbound_notify(user, &new_res.virtual_path, &new_res.s3_key, size);
        } else if !is_ignorable_inbound_file(&new_res.virtual_path, size) {
            self.trigger_delivery_routes(user, &new_res.virtual_path, &new_res.s3_key)
                .await;
        }
        Ok(())
    }

    pub async fn on_file_uploaded(
        &self,
        user: &UserAccount,
        virtual_path: &str,
        s3_key: &str,
        size_bytes: u64,
        protocol: Protocol,
        remote_ip: &str,
    ) {
        self.db
            .write_audit(AuditEvent {
                protocol: protocol.as_str().to_string(),
                username: user.username.clone(),
                action: "upload".to_string(),
                path: virtual_path.to_string(),
                size_bytes,
                status: "ok".to_string(),
                detail: s3_key.to_string(),
                remote_ip: remote_ip.to_string(),
            })
            .await;

        if is_ignorable_inbound_file(virtual_path, size_bytes) {
            return;
        }

        if user.is_xshipping_managed() {
            // Hard-skip trigger_delivery_routes for managed_by='xshipping' (I1)
            self.schedule_xshipping_inbound_notify(user, virtual_path, s3_key, size_bytes);
            return;
        }

        self.trigger_delivery_routes(user, virtual_path, s3_key)
            .await;
    }

    async fn trigger_delivery_routes(&self, user: &UserAccount, virtual_path: &str, s3_key: &str) {
        if user.is_xshipping_managed() || is_reserved_xshipping_s3_prefix(s3_key) {
            return;
        }
        let filename = virtual_path
            .rsplit('/')
            .next()
            .unwrap_or(virtual_path)
            .to_string();

        let routes = match self.db.list_enabled_routes_for_user(&user.id).await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "failed to load delivery routes");
                return;
            }
        };

        let mut enqueued = false;
        for route in routes {
            let prefix = normalize_virtual_path(&route.source_path_prefix);
            let path_matches = prefix == "/"
                || virtual_path == prefix
                || virtual_path.starts_with(&format!("{prefix}/"));

            if !path_matches {
                continue;
            }
            if !glob_match(&route.filename_glob, &filename) {
                continue;
            }

            match self
                .db
                .enqueue_delivery_job(
                    Some(route.id.clone()),
                    &route.target_id,
                    s3_key,
                    &filename,
                    &route.target_subpath,
                )
                .await
            {
                Ok(job_id) => {
                    tracing::info!(
                        job_id,
                        route = %route.name,
                        s3_key,
                        "enqueued auto-delivery job"
                    );
                    enqueued = true;
                }
                Err(e) => {
                    tracing::error!(error = %e, route = %route.name, "failed to enqueue delivery job");
                }
            }
        }

        if enqueued {
            self.delivery_notify.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::models::PathRule;
    use std::collections::HashSet;

    fn test_vfs() -> (VirtualFs, UserAccount) {
        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let db = XsqldClient::new("http://127.0.0.1:1", "test-key", None).unwrap();
        let vfs = VirtualFs::new(op, db, Arc::new(Notify::new()));
        let user = UserAccount {
            id: "u1".into(),
            username: "alice".into(),
            enabled: true,
            allowed_protocols: HashSet::from([Protocol::Sftp, Protocol::Ftps]),
            password_hash: None,
            ssh_public_keys: vec![],
            allowed_ips: vec![],
            path_rules: vec![PathRule {
                virtual_path: "/inbox".into(),
                s3_prefix: "partners/alice/inbox".into(),
                permissions: HashSet::from([
                    Permission::List,
                    Permission::Read,
                    Permission::Write,
                    Permission::Delete,
                    Permission::Mkdir,
                ]),
            }],
            managed_by: "manual".into(),
            managed_env: None,
            external_binding_id: None,
            fencing_revision: 0,
        };
        (vfs, user)
    }

    #[tokio::test]
    async fn test_stat_and_rmdir_bounded_listing() {
        let (vfs, user) = test_vfs();

        // Missing directory -> stat and rmdir both return NotFound
        assert!(matches!(
            vfs.stat(&user, "/inbox/does_not_exist").await,
            Err(VfsError::NotFound(_))
        ));
        assert!(matches!(
            vfs.rmdir(&user, "/inbox/does_not_exist", Protocol::Sftp, "127.0.0.1")
                .await,
            Err(VfsError::NotFound(_))
        ));

        // Create empty directory -> stat sees dir, rmdir deletes it
        vfs.mkdir(&user, "/inbox/empty_dir").await.unwrap();
        let meta = vfs.stat(&user, "/inbox/empty_dir").await.unwrap();
        assert!(meta.is_dir);

        vfs.rmdir(&user, "/inbox/empty_dir", Protocol::Sftp, "127.0.0.1")
            .await
            .unwrap();
        assert!(matches!(
            vfs.stat(&user, "/inbox/empty_dir").await,
            Err(VfsError::NotFound(_))
        ));

        // Non-empty directory -> stat sees dir, rmdir returns DirectoryNotEmpty
        vfs.op
            .write("partners/alice/inbox/nonempty/a.txt", "hello")
            .await
            .unwrap();
        vfs.op
            .write("partners/alice/inbox/nonempty/b.txt", "world")
            .await
            .unwrap();
        let meta = vfs.stat(&user, "/inbox/nonempty").await.unwrap();
        assert!(meta.is_dir);
        assert!(matches!(
            vfs.rmdir(&user, "/inbox/nonempty", Protocol::Sftp, "127.0.0.1")
                .await,
            Err(VfsError::DirectoryNotEmpty(_))
        ));
    }

    #[test]
    fn test_is_ignorable_inbound_file_and_xshipping_key_parsing() {
        assert!(is_ignorable_inbound_file("/ack.xml", 0));
        assert!(is_ignorable_inbound_file("/.hidden.xml", 128));
        assert!(is_ignorable_inbound_file("/.staging/ack.xml", 128));
        assert!(is_ignorable_inbound_file("/sub/.staging/ack.xml", 128));
        assert!(is_ignorable_inbound_file("/.work/ack.xml", 128));
        assert!(is_ignorable_inbound_file("/sub/.hidden_dir/ack.xml", 128));
        assert!(is_ignorable_inbound_file("/ack.xml.tmp", 128));
        assert!(is_ignorable_inbound_file("/ack.xml.part", 128));
        assert!(is_ignorable_inbound_file("/ack.xml.filepart", 128));
        assert!(!is_ignorable_inbound_file("/ack_001.xml", 128));

        let parsed =
            parse_xshipping_inbox_s3_key("xshipping/staging/test/bind_1/inbox/ack_001.xml")
                .unwrap();
        assert_eq!(
            parsed,
            (
                "staging".to_string(),
                "test".to_string(),
                "bind_1".to_string(),
                "ack_001.xml".to_string()
            )
        );
        assert!(parse_xshipping_inbox_s3_key("xshipping/staging/test/bind_1/archive/a.xml").is_none());
        assert!(parse_xshipping_inbox_s3_key("partners/alice/inbox/a.xml").is_none());
    }

    #[tokio::test]
    async fn test_xshipping_inbound_hook_skips_delivery_routes_and_notifies_xqueued() {
        use axum::{routing::post, Json, Router};
        use std::sync::Mutex;

        let captured: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_c = captured.clone();
        let app = Router::new().route(
            "/v1/queues/sftp-inbound/messages",
            post(move |Json(body): Json<serde_json::Value>| {
                let c = captured_c.clone();
                async move {
                    c.lock().unwrap().push(body);
                    Json(serde_json::json!({"messages": [{"id": "msg_1", "deduplicated": false}]}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        op.write(
            "xshipping/staging/test/bind_yodel/inbox/.ack.tmp",
            "<ack>OK</ack>",
        )
        .await
        .unwrap();
        let db = XsqldClient::new("http://127.0.0.1:1", "k", None).unwrap();
        let xs_cfg = XshippingConfig {
            xqueued_staging_url: Some(format!("http://{addr}")),
            xqueued_staging_token: Some("xq_stg_token_123456".into()),
            ..Default::default()
        };
        let notifier = XqueuedInboundNotifier::spawn(&xs_cfg, op.clone());
        let delivery_notify = Arc::new(Notify::new());
        let vfs = VirtualFs::new(op, db, delivery_notify).with_xqueued_notifier(notifier);

        let managed_user = UserAccount {
            id: "u-xs".into(),
            username: "xs_stg_yodel".into(),
            enabled: true,
            allowed_protocols: HashSet::from([Protocol::Sftp, Protocol::Ftps]),
            password_hash: None,
            ssh_public_keys: vec![],
            allowed_ips: vec![],
            path_rules: vec![PathRule {
                virtual_path: "/".into(),
                s3_prefix: "xshipping/staging/test/bind_yodel/inbox/".into(),
                permissions: HashSet::from([
                    Permission::List,
                    Permission::Write,
                    Permission::Rename,
                ]),
            }],
            managed_by: "xshipping".into(),
            managed_env: Some("staging".into()),
            external_binding_id: Some("bind_yodel".into()),
            fencing_revision: 1,
        };

        // 1. Dotfile / temp upload must NOT notify xqueued
        vfs.on_file_uploaded(
            &managed_user,
            "/.ack.tmp",
            "xshipping/staging/test/bind_yodel/inbox/.ack.tmp",
            13,
            Protocol::Sftp,
            "1.2.3.4",
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(captured.lock().unwrap().is_empty());

        // 2. Rename to final file MUST notify xqueued with exact sftp_inbound_ack payload
        vfs.rename(
            &managed_user,
            "/.ack.tmp",
            "/ack_final.xml",
            Protocol::Sftp,
            "1.2.3.4",
        )
        .await
        .unwrap();

        for _ in 0..20 {
            if !captured.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let msgs = captured.lock().unwrap();
        assert_eq!(msgs.len(), 1);
        let msg_body = &msgs[0]["messages"][0]["body"];
        assert_eq!(msg_body["kind"], "sftp_inbound_ack");
        assert_eq!(msg_body["binding_id"], "bind_yodel");
        assert_eq!(msg_body["env"], "test");
        assert_eq!(msg_body["key"], "ack_final.xml");
        assert_eq!(msg_body["filename"], "ack_final.xml");
        assert_eq!(msg_body["size_bytes"], 13);
        // Memory backend returns no S3 ETag -> must emit null (never synthetic sz...)
        assert!(msg_body["etag"].is_null());
        let dedup = msgs[0]["messages"][0]["dedup_id"].as_str().unwrap();
        let expected_kh = hex::encode(&Sha256::digest(b"ack_final.xml")[..8]);
        assert_eq!(dedup, format!("sftp_in:bind_yodel:{expected_kh}:sz13"));

        srv.abort();
    }

    #[test]
    fn test_build_xqueued_inbound_envelope_etag_null_and_key_hash_dedup_collision_free() {
        let job_a = InboundNotifyJob {
            runtime_env: "staging".into(),
            api_env: "test".into(),
            binding_id: "bind_yodel".into(),
            key: "ack_a.xml".into(),
            filename: "ack_a.xml".into(),
            s3_key: "xshipping/staging/test/bind_yodel/inbox/ack_a.xml".into(),
            size_bytes: 128,
        };
        let job_b = InboundNotifyJob {
            key: "ack_b.xml".into(),
            filename: "ack_b.xml".into(),
            s3_key: "xshipping/staging/test/bind_yodel/inbox/ack_b.xml".into(),
            ..job_a.clone()
        };

        // Identical real ETag on two different filenames must yield distinct dedup_ids
        let env_a = build_xqueued_inbound_envelope(&job_a, Some("\"deadbeef1234567890\""));
        let env_b = build_xqueued_inbound_envelope(&job_b, Some("\"deadbeef1234567890\""));
        assert_eq!(env_a["messages"][0]["body"]["etag"], "deadbeef1234567890");
        assert_ne!(
            env_a["messages"][0]["dedup_id"],
            env_b["messages"][0]["dedup_id"]
        );
        let kh_a = hex::encode(&Sha256::digest(b"ack_a.xml")[..8]);
        assert_eq!(
            env_a["messages"][0]["dedup_id"],
            format!("sftp_in:bind_yodel:{kh_a}:deadbeef12345678")
        );

        // Missing ETag must emit JSON null (not synthetic sz...) and still distinct dedup_ids
        let env_null_a = build_xqueued_inbound_envelope(&job_a, None);
        let env_null_b = build_xqueued_inbound_envelope(&job_b, None);
        assert!(env_null_a["messages"][0]["body"]["etag"].is_null());
        assert!(env_null_b["messages"][0]["body"]["etag"].is_null());
        assert_ne!(
            env_null_a["messages"][0]["dedup_id"],
            env_null_b["messages"][0]["dedup_id"]
        );
    }
}
