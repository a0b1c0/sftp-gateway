use crate::auth::acl::normalize_virtual_path;
use crate::auth::AuthService;
use crate::config::SftpConfig;
use crate::db::models::{Protocol, UserAccount};
use crate::storage::vfs::{VfsError, VfsMetadata, VirtualFs};
use anyhow::{Context, Result};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
    Version,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub async fn run_sftp_server(
    cfg: SftpConfig,
    auth: AuthService,
    vfs: VirtualFs,
) -> Result<()> {
    let key = load_or_generate_host_key(Path::new(&cfg.host_key_path))?;

    let russh_cfg = Arc::new(russh::server::Config {
        auth_rejection_time: std::time::Duration::from_secs(1),
        auth_rejection_time_initial: Some(std::time::Duration::from_secs(0)),
        keys: vec![key],
        ..Default::default()
    });

    let mut server = SshServer { auth, vfs };
    tracing::info!(addr = %cfg.listen_addr, "starting SFTP server");
    server
        .run_on_address(russh_cfg, cfg.listen_addr.as_str())
        .await
        .context("SFTP server exited with error")?;
    Ok(())
}

fn load_or_generate_host_key(path: &Path) -> Result<PrivateKey> {
    if path.exists() {
        let pem = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read SSH host key: {}", path.display()))?;
        return PrivateKey::from_openssh(&pem).context("invalid OpenSSH host key");
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .context("failed to generate Ed25519 host key")?;
    let pem = key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .context("failed to encode Ed25519 host key")?;
    std::fs::write(path, pem.as_bytes())
        .with_context(|| format!("failed to save SSH host key: {}", path.display()))?;
    tracing::info!(path = %path.display(), "generated new Ed25519 SFTP host key");
    Ok(key)
}

#[derive(Clone)]
struct SshServer {
    auth: AuthService,
    vfs: VirtualFs,
}

impl russh::server::Server for SshServer {
    type Handler = SshSessionHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        SshSessionHandler {
            auth: self.auth.clone(),
            vfs: self.vfs.clone(),
            peer_addr,
            user: None,
            channels: HashMap::new(),
        }
    }
}

struct SshSessionHandler {
    auth: AuthService,
    vfs: VirtualFs,
    peer_addr: Option<SocketAddr>,
    user: Option<UserAccount>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl russh::server::Handler for SshSessionHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let ip = self.peer_addr.map(|a| a.ip());
        if let Some(account) = self
            .auth
            .authenticate_password(user, password, Protocol::Sftp, ip)
            .await
        {
            self.user = Some(account);
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let ip = self.peer_addr.map(|a| a.ip());
        if let Some(account) = self
            .auth
            .authenticate_public_key(user, public_key.public_key, ip)
            .await
        {
            self.user = Some(account);
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(channel_id)?;
            return Ok(());
        }

        let Some(user) = self.user.clone() else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };

        let Some(channel) = self.channels.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };

        session.channel_success(channel_id)?;
        let remote_ip = self
            .peer_addr
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        let sftp_handler = SftpSessionHandler::new(user, self.vfs.clone(), remote_ip);
        russh_sftp::server::run(channel.into_stream(), sftp_handler).await;
        Ok(())
    }
}

enum OpenHandle {
    Dir {
        entries: Vec<VfsMetadata>,
        read_done: bool,
    },
    Reader {
        reader: opendal::Reader,
        size: u64,
        virtual_path: String,
        s3_key: String,
        bytes_read: u64,
    },
    Writer {
        writer: opendal::Writer,
        virtual_path: String,
        s3_key: String,
        bytes_written: u64,
    },
}

const MAX_OPEN_HANDLES: usize = 64;

struct SftpSessionHandler {
    user: UserAccount,
    vfs: VirtualFs,
    remote_ip: String,
    next_handle_id: u64,
    handles: HashMap<SftpHandle, OpenHandle>,
}

impl SftpSessionHandler {
    fn new(user: UserAccount, vfs: VirtualFs, remote_ip: String) -> Self {
        Self {
            user,
            vfs,
            remote_ip,
            next_handle_id: 1,
            handles: HashMap::new(),
        }
    }

    fn alloc_handle(&mut self, handle: OpenHandle) -> Result<SftpHandle, StatusCode> {
        if self.handles.len() >= MAX_OPEN_HANDLES {
            tracing::warn!(
                username = %self.user.username,
                limit = MAX_OPEN_HANDLES,
                "SFTP session exceeded max open handles"
            );
            return Err(StatusCode::Failure);
        }
        let id: SftpHandle = format!("h{}", self.next_handle_id).into();
        self.next_handle_id += 1;
        self.handles.insert(id.clone(), handle);
        Ok(id)
    }
}

fn map_vfs_err(e: VfsError) -> StatusCode {
    match e {
        VfsError::Acl(crate::auth::acl::AclError::PermissionDenied(_)) => {
            StatusCode::PermissionDenied
        }
        VfsError::Acl(crate::auth::acl::AclError::NotFound(_)) | VfsError::NotFound(_) => {
            StatusCode::NoSuchFile
        }
        VfsError::Storage(_) => StatusCode::Failure,
    }
}

fn to_file_attrs(meta: &VfsMetadata) -> FileAttributes {
    let mtime = meta
        .modified
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0)
        });

    let perms = if meta.is_dir {
        0o040755u32
    } else {
        0o100644u32
    };

    FileAttributes {
        size: Some(meta.size),
        uid: Some(1000),
        user: Some("sftp".to_string()),
        gid: Some(1000),
        group: Some("sftp".to_string()),
        permissions: Some(perms),
        atime: Some(mtime),
        mtime: Some(mtime),
    }
}

impl russh_sftp::server::Handler for SftpSessionHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let _ = version;
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let norm = normalize_virtual_path(&path);
        Ok(Name {
            id,
            files: vec![File::dummy(norm)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let meta = self.vfs.stat(&self.user, &path).await.map_err(map_vfs_err)?;
        Ok(Attrs {
            id,
            attrs: to_file_attrs(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let Some(h) = self.handles.get(&handle) else {
            return Err(StatusCode::NoSuchFile);
        };
        let meta = match h {
            OpenHandle::Dir { .. } => VfsMetadata {
                name: String::new(),
                is_dir: true,
                size: 0,
                modified: None,
            },
            OpenHandle::Reader { size, .. } => VfsMetadata {
                name: String::new(),
                is_dir: false,
                size: *size,
                modified: None,
            },
            OpenHandle::Writer { bytes_written, .. } => VfsMetadata {
                name: String::new(),
                is_dir: false,
                size: *bytes_written,
                modified: None,
            },
        };
        Ok(Attrs {
            id,
            attrs: to_file_attrs(&meta),
        })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let entries = self
            .vfs
            .list_dir(&self.user, &path)
            .await
            .map_err(map_vfs_err)?;
        let handle = self.alloc_handle(OpenHandle::Dir {
            entries,
            read_done: false,
        })?;
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let Some(OpenHandle::Dir { entries, read_done }) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::Failure);
        };
        if *read_done {
            return Err(StatusCode::Eof);
        }
        *read_done = true;
        let files = entries
            .iter()
            .map(|m| File::new(m.name.clone(), to_file_attrs(m)))
            .collect();
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let is_write = pflags.contains(OpenFlags::WRITE)
            || pflags.contains(OpenFlags::CREATE)
            || pflags.contains(OpenFlags::TRUNCATE);

        if is_write {
            let (writer, virtual_path, s3_key) = self
                .vfs
                .open_writer(&self.user, &filename)
                .await
                .map_err(map_vfs_err)?;
            let handle = self.alloc_handle(OpenHandle::Writer {
                writer,
                virtual_path,
                s3_key,
                bytes_written: 0,
            })?;
            Ok(Handle { id, handle })
        } else {
            let (reader, size, s3_key) = self
                .vfs
                .open_reader(&self.user, &filename)
                .await
                .map_err(map_vfs_err)?;
            let handle = self.alloc_handle(OpenHandle::Reader {
                reader,
                size,
                virtual_path: normalize_virtual_path(&filename),
                s3_key,
                bytes_read: 0,
            })?;
            Ok(Handle { id, handle })
        }
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let Some(OpenHandle::Reader {
            reader,
            size,
            bytes_read,
            ..
        }) = self.handles.get_mut(&handle)
        else {
            return Err(StatusCode::Failure);
        };

        if offset >= *size {
            return Err(StatusCode::Eof);
        }
        let end = (offset + len as u64).min(*size);
        let buf = reader
            .read(offset..end)
            .await
            .map_err(|_| StatusCode::Failure)?;
        let data = buf.to_vec();
        if data.is_empty() {
            return Err(StatusCode::Eof);
        }
        *bytes_read += data.len() as u64;
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let Some(OpenHandle::Writer {
            writer,
            bytes_written,
            ..
        }) = self.handles.get_mut(&handle)
        else {
            return Err(StatusCode::Failure);
        };

        if offset != *bytes_written {
            tracing::warn!(
                expected = *bytes_written,
                got = offset,
                "non-sequential SFTP write rejected (S3 requires sequential streaming)"
            );
            return Err(StatusCode::OpUnsupported);
        }

        let n = data.len() as u64;
        writer.write(data).await.map_err(|_| StatusCode::Failure)?;
        *bytes_written += n;

        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        if let Some(h) = self.handles.remove(&handle) {
            match h {
                OpenHandle::Writer {
                    mut writer,
                    virtual_path,
                    s3_key,
                    bytes_written,
                } => {
                    writer.close().await.map_err(|_| StatusCode::Failure)?;
                    self.vfs
                        .on_file_uploaded(
                            &self.user,
                            &virtual_path,
                            &s3_key,
                            bytes_written,
                            Protocol::Sftp,
                            &self.remote_ip,
                        )
                        .await;
                }
                OpenHandle::Reader {
                    virtual_path,
                    s3_key,
                    bytes_read,
                    ..
                } => {
                    self.vfs
                        .db()
                        .write_audit(crate::db::models::AuditEvent {
                            protocol: Protocol::Sftp.as_str().to_string(),
                            username: self.user.username.clone(),
                            action: "download".to_string(),
                            path: virtual_path,
                            size_bytes: bytes_read,
                            status: "ok".to_string(),
                            detail: s3_key,
                            remote_ip: self.remote_ip.clone(),
                        })
                        .await;
                }
                OpenHandle::Dir { .. } => {}
            }
        }
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        self.vfs
            .delete(&self.user, &filename, Protocol::Sftp, &self.remote_ip)
            .await
            .map_err(map_vfs_err)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        })
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.vfs
            .mkdir(&self.user, &path)
            .await
            .map_err(map_vfs_err)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        })
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        self.remove(id, path).await
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        self.vfs
            .rename(&self.user, &oldpath, &newpath, Protocol::Sftp, &self.remote_ip)
            .await
            .map_err(map_vfs_err)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        _path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        // S3 does not support chmod/chown; accept silently for client compatibility
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        })
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        })
    }
}
