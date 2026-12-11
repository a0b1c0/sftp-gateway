use crate::auth::acl::{
    glob_match, normalize_virtual_path, resolve_path, virtual_mount_children, AclError,
};
use crate::db::models::{AuditEvent, Permission, Protocol, UserAccount};
use crate::db::XsqldClient;
use opendal::{EntryMode, Operator};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;
use thiserror::Error;
use tokio::sync::Notify;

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
}

impl VirtualFs {
    pub fn new(op: Operator, db: XsqldClient, delivery_notify: Arc<Notify>) -> Self {
        Self {
            op,
            db,
            delivery_notify,
        }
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
        self.op.copy(&old_res.s3_key, &new_res.s3_key).await?;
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

        // If renamed from a temp upload file (e.g. .tmp/.part) to final name, trigger delivery routes
        self.trigger_delivery_routes(user, &new_res.virtual_path, &new_res.s3_key)
            .await;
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

        // Skip auto-delivery for common in-progress temporary suffixes
        if virtual_path.ends_with(".tmp")
            || virtual_path.ends_with(".part")
            || virtual_path.ends_with(".filepart")
        {
            return;
        }

        self.trigger_delivery_routes(user, virtual_path, s3_key)
            .await;
    }

    async fn trigger_delivery_routes(&self, user: &UserAccount, virtual_path: &str, s3_key: &str) {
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
}
