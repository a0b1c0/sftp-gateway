use crate::auth::acl::{normalize_virtual_path, resolve_path, virtual_mount_children};
use crate::auth::{check_active_session_policy, AuthService};
use crate::config::SftpConfig;
use crate::db::models::{Permission, Protocol, UserAccount};
use crate::storage::vfs::{VfsError, VfsMetadata, VirtualFs, MAX_XSHIPPING_INBOUND_FILE_BYTES};
use anyhow::{Context, Result};
use bytes::Bytes;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelOpenFailure};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
    Version,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify, OwnedSemaphorePermit, Semaphore};

const MAX_SFTP_CONNS: usize = 256;
const MAX_SFTP_CONNS_PER_IP: usize = 32;
const MAX_CHANNELS_PER_SESSION: usize = 4;

#[derive(Clone)]
struct ConnectionLimiter {
    global: Arc<Semaphore>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
}

struct ConnectionGuard {
    _global_permit: OwnedSemaphorePermit,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.per_ip.lock() {
            if let Some(count) = map.get_mut(&self.ip) {
                if *count <= 1 {
                    map.remove(&self.ip);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

impl ConnectionLimiter {
    fn new(max_global: usize, max_per_ip: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_global)),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip,
        }
    }

    fn try_acquire(&self, ip: IpAddr) -> Option<ConnectionGuard> {
        let global_permit = self.global.clone().try_acquire_owned().ok()?;
        let mut map = self.per_ip.lock().ok()?;
        let current = map.get(&ip).copied().unwrap_or(0);
        if current >= self.max_per_ip {
            return None;
        }
        map.insert(ip, current + 1);
        Some(ConnectionGuard {
            _global_permit: global_permit,
            per_ip: self.per_ip.clone(),
            ip,
        })
    }
}

struct SubsystemPermit(Arc<AtomicUsize>);

impl SubsystemPermit {
    fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        counter
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                (cur < max).then_some(cur + 1)
            })
            .ok()
            .map(|_| Self(counter.clone()))
    }
}

impl Drop for SubsystemPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub async fn run_sftp_server(
    cfg: SftpConfig,
    auth: AuthService,
    vfs: VirtualFs,
    mut shutdown_rx: watch::Receiver<bool>,
    protocol_active_conns: Arc<AtomicUsize>,
) -> Result<()> {
    let key = load_or_generate_host_key(Path::new(&cfg.host_key_path))?;

    let russh_cfg = Arc::new(russh::server::Config {
        inactivity_timeout: Some(std::time::Duration::from_secs(1800)),
        auth_rejection_time: std::time::Duration::from_secs(1),
        auth_rejection_time_initial: Some(std::time::Duration::from_secs(0)),
        keys: vec![key],
        ..Default::default()
    });

    let listener = TcpListener::bind(&cfg.listen_addr)
        .await
        .with_context(|| format!("failed to bind SFTP listener on {}", cfg.listen_addr))?;
    let limiter = ConnectionLimiter::new(MAX_SFTP_CONNS, MAX_SFTP_CONNS_PER_IP);
    let read_ahead_budget = SftpReadAheadBudget::new(MAX_GLOBAL_READ_AHEAD_BYTES);
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let drained_notify = Arc::new(Notify::new());

    tracing::info!(
        addr = %cfg.listen_addr,
        max_conns = MAX_SFTP_CONNS,
        max_conns_per_ip = MAX_SFTP_CONNS_PER_IP,
        "starting SFTP server"
    );

    loop {
        let accepted = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    tracing::info!("SFTP server stopping listener for graceful shutdown");
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };
        let (stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %e, "SFTP accept error");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };

        let peer_ip = peer_addr.ip();
        if auth.is_ip_banned(peer_ip) {
            tracing::debug!(%peer_ip, "rejected banned IP before SSH handshake");
            drop(stream);
            continue;
        }

        let Some(conn_guard) = limiter.try_acquire(peer_ip) else {
            tracing::warn!(%peer_ip, "rejected SFTP connection: connection limit reached");
            drop(stream);
            continue;
        };

        let russh_cfg = russh_cfg.clone();
        let handler = SshSessionHandler::new(
            auth.clone(),
            vfs.clone(),
            Some(peer_addr),
            read_ahead_budget.clone(),
        );
        active_sessions.fetch_add(1, Ordering::AcqRel);
        protocol_active_conns.fetch_add(1, Ordering::AcqRel);
        let active_c = active_sessions.clone();
        let proto_active_c = protocol_active_conns.clone();
        let drained_c = drained_notify.clone();

        tokio::spawn(async move {
            struct SessionDrainGuard {
                active: Arc<AtomicUsize>,
                protocol_active: Arc<AtomicUsize>,
                drained: Arc<Notify>,
            }
            impl Drop for SessionDrainGuard {
                fn drop(&mut self) {
                    self.protocol_active.fetch_sub(1, Ordering::AcqRel);
                    if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
                        self.drained.notify_waiters();
                    }
                }
            }
            let _session_guard = SessionDrainGuard {
                active: active_c,
                protocol_active: proto_active_c,
                drained: drained_c,
            };
            let _guard = conn_guard;
            if russh_cfg.nodelay {
                let _ = stream.set_nodelay(true);
            }
            match russh::server::run_stream(russh_cfg, stream, handler).await {
                Ok(session) => {
                    if let Err(e) = session.await {
                        tracing::debug!(error = %e, %peer_addr, "SFTP session ended with error");
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, %peer_addr, "SFTP handshake failed");
                }
            }
        });
    }

    drop(listener);
    let remaining = active_sessions.load(Ordering::Acquire);
    if remaining > 0 {
        tracing::info!(
            active_sessions = remaining,
            "waiting for in-flight SFTP sessions to drain before exit"
        );
        loop {
            let notified = drained_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if active_sessions.load(Ordering::Acquire) == 0 {
                break;
            }
            notified.await;
        }
        tracing::info!("in-flight SFTP sessions drained cleanly");
    }
    Ok(())
}

pub fn load_or_generate_host_key(path: &Path) -> Result<PrivateKey> {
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

struct SshSessionHandler {
    auth: AuthService,
    vfs: VirtualFs,
    peer_addr: Option<SocketAddr>,
    user: Option<UserAccount>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    active_subsystems: Arc<AtomicUsize>,
    read_ahead_budget: SftpReadAheadBudget,
}

impl SshSessionHandler {
    fn new(
        auth: AuthService,
        vfs: VirtualFs,
        peer_addr: Option<SocketAddr>,
        read_ahead_budget: SftpReadAheadBudget,
    ) -> Self {
        Self {
            auth,
            vfs,
            peer_addr,
            user: None,
            channels: HashMap::new(),
            active_subsystems: Arc::new(AtomicUsize::new(0)),
            read_ahead_budget,
        }
    }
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

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        let ip = self.peer_addr.map(|a| a.ip());
        if self
            .auth
            .check_public_key_offered(user, offer.public_key, ip)
        {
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
        let open_count = self.channels.len() + self.active_subsystems.load(Ordering::SeqCst);
        if open_count >= MAX_CHANNELS_PER_SESSION {
            tracing::warn!(
                peer = ?self.peer_addr,
                limit = MAX_CHANNELS_PER_SESSION,
                "SFTP SSH session exceeded max concurrent channels"
            );
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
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

        if !self.channels.contains_key(&channel_id) {
            session.channel_failure(channel_id)?;
            return Ok(());
        }

        let Some(subsystem_permit) =
            SubsystemPermit::try_acquire(&self.active_subsystems, MAX_CHANNELS_PER_SESSION)
        else {
            tracing::warn!(
                username = %user.username,
                limit = MAX_CHANNELS_PER_SESSION,
                "SFTP SSH session exceeded max active SFTP subsystems"
            );
            session.channel_failure(channel_id)?;
            return Ok(());
        };

        let Some(channel) = self.channels.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };

        session.channel_success(channel_id)?;
        let peer_ip = self.peer_addr.map(|a| a.ip());
        let sftp_handler = SftpSessionHandler::new(
            self.auth.clone(),
            user.username,
            peer_ip,
            self.vfs.clone(),
            subsystem_permit,
            self.read_ahead_budget.clone(),
        );
        russh_sftp::server::run(channel.into_stream(), sftp_handler).await;
        Ok(())
    }
}

enum OpenHandle {
    Dir {
        virtual_path: String,
        entries: Vec<VfsMetadata>,
        offset: usize,
    },
    Reader {
        reader: opendal::Reader,
        size: u64,
        virtual_path: String,
        s3_key: String,
        bytes_read: u64,
        buf_start: u64,
        buf: Bytes,
        buf_permit: Option<OwnedSemaphorePermit>,
    },
    Writer {
        writer: Option<opendal::Writer>,
        virtual_path: String,
        s3_key: String,
        bytes_written: u64,
        failed: bool,
    },
}

const MAX_OPEN_HANDLES: usize = 64;
const READDIR_PAGE_SIZE: usize = 128;
const MAX_SFTP_READ_LEN: u64 = 256 * 1024;
const READ_AHEAD_CHUNK_SIZE: u64 = 512 * 1024;
const READ_AHEAD_BUDGET_UNIT_BYTES: usize = 64 * 1024;
const MAX_GLOBAL_READ_AHEAD_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone)]
struct SftpReadAheadBudget {
    permits: Arc<Semaphore>,
}

impl SftpReadAheadBudget {
    fn new(max_bytes: usize) -> Self {
        let total_permits = max_bytes / READ_AHEAD_BUDGET_UNIT_BYTES;
        Self {
            permits: Arc::new(Semaphore::new(total_permits)),
        }
    }

    fn permits_for_bytes(bytes: usize) -> u32 {
        bytes
            .div_ceil(READ_AHEAD_BUDGET_UNIT_BYTES)
            .min(u32::MAX as usize) as u32
    }

    fn try_acquire(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        if bytes == 0 {
            return None;
        }
        let needed = Self::permits_for_bytes(bytes);
        self.permits.clone().try_acquire_many_owned(needed).ok()
    }

    #[cfg(test)]
    fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }
}

struct SftpSessionHandler {
    auth: AuthService,
    username: String,
    peer_ip: Option<IpAddr>,
    remote_ip: String,
    vfs: VirtualFs,
    next_handle_id: u64,
    handles: HashMap<SftpHandle, OpenHandle>,
    _subsystem_permit: SubsystemPermit,
    read_ahead_budget: SftpReadAheadBudget,
}

impl Drop for SftpSessionHandler {
    fn drop(&mut self) {
        for (_, handle) in self.handles.drain() {
            if let OpenHandle::Writer {
                writer: Some(mut w),
                virtual_path,
                ..
            } = handle
            {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(async move {
                        if let Err(e) = w.abort().await {
                            tracing::warn!(
                                error = %e,
                                path = %virtual_path,
                                "failed to abort orphaned SFTP multipart upload on disconnect"
                            );
                        }
                    });
                }
            }
        }
    }
}

impl SftpSessionHandler {
    fn new(
        auth: AuthService,
        username: String,
        peer_ip: Option<IpAddr>,
        vfs: VirtualFs,
        subsystem_permit: SubsystemPermit,
        read_ahead_budget: SftpReadAheadBudget,
    ) -> Self {
        let remote_ip = peer_ip.map(|ip| ip.to_string()).unwrap_or_default();
        Self {
            auth,
            username,
            peer_ip,
            remote_ip,
            vfs,
            next_handle_id: 1,
            handles: HashMap::new(),
            _subsystem_permit: subsystem_permit,
            read_ahead_budget,
        }
    }

    fn active_user(&self) -> Result<UserAccount, StatusCode> {
        if let Some(ip) = self.peer_ip {
            if self.auth.is_ip_banned(ip) {
                return Err(StatusCode::PermissionDenied);
            }
        }
        let Some(user) = self.auth.get_cached_user(&self.username) else {
            return Err(StatusCode::PermissionDenied);
        };
        if check_active_session_policy(&user, Protocol::Sftp, self.peer_ip).is_err() {
            return Err(StatusCode::PermissionDenied);
        }
        Ok(user)
    }

    fn alloc_handle(&mut self, handle: OpenHandle) -> Result<SftpHandle, StatusCode> {
        if self.handles.len() >= MAX_OPEN_HANDLES {
            tracing::warn!(
                username = %self.username,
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
        VfsError::DirectoryNotEmpty(_) | VfsError::Storage(_) => StatusCode::Failure,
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
        let user = self.active_user()?;
        let meta = self.vfs.stat(&user, &path).await.map_err(map_vfs_err)?;
        Ok(Attrs {
            id,
            attrs: to_file_attrs(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let _ = self.active_user()?;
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
        let user = self.active_user()?;
        let entries = self.vfs.list_dir(&user, &path).await.map_err(map_vfs_err)?;
        let handle = self.alloc_handle(OpenHandle::Dir {
            virtual_path: normalize_virtual_path(&path),
            entries,
            offset: 0,
        })?;
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let user = self.active_user()?;
        let Some(OpenHandle::Dir {
            virtual_path,
            entries,
            offset,
        }) = self.handles.get_mut(&handle)
        else {
            return Err(StatusCode::Failure);
        };
        let dir_allowed = virtual_path.as_str() == "/"
            || !virtual_mount_children(&user, virtual_path.as_str()).is_empty()
            || resolve_path(&user, virtual_path.as_str(), Permission::List).is_ok();
        if !dir_allowed {
            return Err(StatusCode::PermissionDenied);
        }
        if *offset >= entries.len() {
            return Err(StatusCode::Eof);
        }
        let end = (*offset + READDIR_PAGE_SIZE).min(entries.len());
        let files = entries[*offset..end]
            .iter()
            .map(|m| File::new(m.name.clone(), to_file_attrs(m)))
            .collect();
        *offset = end;
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let user = self.active_user()?;

        if pflags.contains(OpenFlags::APPEND) {
            return Err(StatusCode::OpUnsupported);
        }

        let is_read = pflags.contains(OpenFlags::READ);
        let is_write = pflags.contains(OpenFlags::WRITE)
            || pflags.contains(OpenFlags::CREATE)
            || pflags.contains(OpenFlags::TRUNCATE);

        if is_read && is_write {
            return Err(StatusCode::OpUnsupported);
        }

        if is_write {
            let (writer, virtual_path, s3_key) = self
                .vfs
                .open_writer(&user, &filename)
                .await
                .map_err(map_vfs_err)?;
            let handle = self.alloc_handle(OpenHandle::Writer {
                writer: Some(writer),
                virtual_path,
                s3_key,
                bytes_written: 0,
                failed: false,
            })?;
            Ok(Handle { id, handle })
        } else {
            let (reader, size, s3_key) = self
                .vfs
                .open_reader(&user, &filename)
                .await
                .map_err(map_vfs_err)?;
            let handle = self.alloc_handle(OpenHandle::Reader {
                reader,
                size,
                virtual_path: normalize_virtual_path(&filename),
                s3_key,
                bytes_read: 0,
                buf_start: 0,
                buf: Bytes::new(),
                buf_permit: None,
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
        let user = self.active_user()?;
        let Some(OpenHandle::Reader {
            reader,
            size,
            virtual_path,
            bytes_read,
            buf_start,
            buf,
            buf_permit,
            ..
        }) = self.handles.get_mut(&handle)
        else {
            return Err(StatusCode::Failure);
        };

        if resolve_path(&user, virtual_path, Permission::Read).is_err() {
            return Err(StatusCode::PermissionDenied);
        }

        if offset >= *size {
            return Err(StatusCode::Eof);
        }
        if len == 0 {
            return Ok(Data {
                id,
                data: Vec::new(),
            });
        }

        let req_len = (len as u64).min(MAX_SFTP_READ_LEN);
        let end = offset.saturating_add(req_len).min(*size);
        let buf_end = buf_start.saturating_add(buf.len() as u64);

        if offset < *buf_start || end > buf_end {
            // Release any previous cached buffer & permits before requesting new budget
            *buf = Bytes::new();
            *buf_permit = None;

            let fetch_end = offset.saturating_add(READ_AHEAD_CHUNK_SIZE).min(*size);
            let fetch_len = (fetch_end - offset) as usize;

            if let Some(permit) = self.read_ahead_budget.try_acquire(fetch_len) {
                let fetched = reader
                    .read(offset..fetch_end)
                    .await
                    .map_err(|_| StatusCode::Failure)?;
                let data = fetched.to_bytes();
                if data.is_empty() {
                    drop(permit);
                    return Err(StatusCode::Eof);
                }
                *buf_start = offset;
                *buf = data;
                *buf_permit = Some(permit);
            } else {
                // Global read-ahead budget exhausted: fall back cleanly to an unbuffered exact read
                let fetched = reader
                    .read(offset..end)
                    .await
                    .map_err(|_| StatusCode::Failure)?;
                let data = fetched.to_bytes().to_vec();
                if data.is_empty() {
                    return Err(StatusCode::Eof);
                }
                *bytes_read += data.len() as u64;
                return Ok(Data { id, data });
            }
        }

        let rel_start = (offset - *buf_start) as usize;
        let rel_end = ((end - *buf_start) as usize).min(buf.len());
        if rel_start >= rel_end {
            return Err(StatusCode::Eof);
        }

        let data = buf[rel_start..rel_end].to_vec();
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
        let user = match self.active_user() {
            Ok(u) => u,
            Err(code) => {
                if let Some(OpenHandle::Writer { writer, failed, .. }) =
                    self.handles.get_mut(&handle)
                {
                    *failed = true;
                    if let Some(mut w) = writer.take() {
                        let _ = w.abort().await;
                    }
                }
                return Err(code);
            }
        };

        let Some(OpenHandle::Writer {
            writer,
            virtual_path,
            bytes_written,
            failed,
            ..
        }) = self.handles.get_mut(&handle)
        else {
            return Err(StatusCode::Failure);
        };

        if *failed {
            return Err(StatusCode::Failure);
        }

        if resolve_path(&user, virtual_path, Permission::Write).is_err() {
            *failed = true;
            if let Some(mut w) = writer.take() {
                let _ = w.abort().await;
            }
            return Err(StatusCode::PermissionDenied);
        }

        if offset != *bytes_written {
            tracing::warn!(
                expected = *bytes_written,
                got = offset,
                "non-sequential SFTP write rejected (S3 requires sequential streaming)"
            );
            *failed = true;
            if let Some(mut w) = writer.take() {
                let _ = w.abort().await;
            }
            return Err(StatusCode::OpUnsupported);
        }

        let n = data.len() as u64;
        if user.is_xshipping_managed()
            && bytes_written.saturating_add(n) > MAX_XSHIPPING_INBOUND_FILE_BYTES
        {
            tracing::warn!(
                username = %user.username,
                path = %virtual_path,
                limit = MAX_XSHIPPING_INBOUND_FILE_BYTES,
                "xshipping managed SFTP upload exceeded 32 MiB cap; aborting multipart"
            );
            *failed = true;
            if let Some(mut w) = writer.take() {
                let _ = w.abort().await;
            }
            return Err(StatusCode::Failure);
        }
        let write_res = match writer.as_mut() {
            Some(w) => w.write(data).await,
            None => {
                *failed = true;
                return Err(StatusCode::Failure);
            }
        };
        if let Err(e) = write_res {
            tracing::warn!(error = %e, "SFTP write to S3 failed; aborting upload");
            *failed = true;
            if let Some(mut w) = writer.take() {
                let _ = w.abort().await;
            }
            return Err(StatusCode::Failure);
        }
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
                    failed,
                } => {
                    if failed || writer.is_none() {
                        if let Some(mut w) = writer.take() {
                            let _ = w.abort().await;
                        }
                    } else {
                        let user = match self.active_user() {
                            Ok(u) => u,
                            Err(code) => {
                                if let Some(mut w) = writer.take() {
                                    let _ = w.abort().await;
                                }
                                return Err(code);
                            }
                        };
                        if resolve_path(&user, &virtual_path, Permission::Write).is_err() {
                            if let Some(mut w) = writer.take() {
                                let _ = w.abort().await;
                            }
                            return Err(StatusCode::PermissionDenied);
                        }
                        let mut w = writer.take().expect("writer presence verified above");
                        if let Err(e) = w.close().await {
                            tracing::warn!(
                                error = %e,
                                path = %virtual_path,
                                "SFTP writer close failed; aborting upload"
                            );
                            let _ = w.abort().await;
                            return Err(StatusCode::Failure);
                        }
                        self.vfs
                            .on_file_uploaded(
                                &user,
                                &virtual_path,
                                &s3_key,
                                bytes_written,
                                Protocol::Sftp,
                                &self.remote_ip,
                            )
                            .await;
                    }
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
                            username: self.username.clone(),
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
        let user = self.active_user()?;
        self.vfs
            .delete(&user, &filename, Protocol::Sftp, &self.remote_ip)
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
        let user = self.active_user()?;
        self.vfs.mkdir(&user, &path).await.map_err(map_vfs_err)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        })
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let user = self.active_user()?;
        self.vfs
            .rmdir(&user, &path, Protocol::Sftp, &self.remote_ip)
            .await
            .map_err(map_vfs_err)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_string(),
            language_tag: "en-US".to_string(),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        let user = self.active_user()?;
        self.vfs
            .rename(&user, &oldpath, &newpath, Protocol::Sftp, &self.remote_ip)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::models::PathRule;
    use crate::db::XsqldClient;
    use opendal::Operator;
    use russh_sftp::server::Handler as SftpHandler;
    use std::collections::HashSet;
    use tokio::sync::Notify;

    #[test]
    fn test_connection_limiter_global_and_per_ip_caps() {
        let limiter = ConnectionLimiter::new(3, 2);
        let ip_a: IpAddr = "192.0.2.1".parse().unwrap();
        let ip_b: IpAddr = "192.0.2.2".parse().unwrap();

        let g1 = limiter.try_acquire(ip_a).expect("1st from ip_a");
        let g2 = limiter.try_acquire(ip_a).expect("2nd from ip_a");
        assert!(
            limiter.try_acquire(ip_a).is_none(),
            "3rd from ip_a hits per-IP cap"
        );

        let g3 = limiter.try_acquire(ip_b).expect("1st from ip_b");
        assert!(
            limiter.try_acquire(ip_b).is_none(),
            "4th total hits global cap"
        );

        drop(g1);
        let g4 = limiter.try_acquire(ip_b).expect("slot freed after drop");
        drop(g2);
        drop(g3);
        drop(g4);

        assert!(limiter.per_ip.lock().unwrap().is_empty());
    }

    #[test]
    fn test_subsystem_permit_cap_and_drop() {
        let counter = Arc::new(AtomicUsize::new(0));
        let mut permits = Vec::new();
        for _ in 0..MAX_CHANNELS_PER_SESSION {
            permits.push(
                SubsystemPermit::try_acquire(&counter, MAX_CHANNELS_PER_SESSION)
                    .expect("within cap"),
            );
        }
        assert!(SubsystemPermit::try_acquire(&counter, MAX_CHANNELS_PER_SESSION).is_none());
        assert_eq!(counter.load(Ordering::SeqCst), MAX_CHANNELS_PER_SESSION);

        permits.pop();
        assert_eq!(counter.load(Ordering::SeqCst), MAX_CHANNELS_PER_SESSION - 1);
        let p = SubsystemPermit::try_acquire(&counter, MAX_CHANNELS_PER_SESSION)
            .expect("slot freed on drop");
        drop(p);
        drop(permits);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_sftp_read_clamps_huge_length_and_drop_aborts_writer() {
        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        // Store a 3 MiB object (> READ_AHEAD_CHUNK_SIZE of 2 MiB)
        let payload = vec![b'Z'; 3 * 1024 * 1024];
        op.write("partners/a/outbox/big.bin", payload)
            .await
            .unwrap();

        let db = XsqldClient::new("http://127.0.0.1:1", "test-key", None).unwrap();
        let auth = AuthService::new(db.clone());
        let user = UserAccount {
            id: "u-sftp-1".into(),
            username: "partner_a".into(),
            enabled: true,
            allowed_protocols: HashSet::from([Protocol::Sftp]),
            password_hash: None,
            ssh_public_keys: vec![],
            allowed_ips: vec![],
            path_rules: vec![PathRule {
                virtual_path: "/outbox".into(),
                s3_prefix: "partners/a/outbox".into(),
                permissions: HashSet::from([Permission::List, Permission::Read, Permission::Write]),
            }],
            managed_by: "manual".into(),
            managed_env: None,
            external_binding_id: None,
            fencing_revision: 0,
        };
        auth.insert_test_user(user);

        let vfs = VirtualFs::new(op, db, Arc::new(Notify::new()));
        let active_subsystems = Arc::new(AtomicUsize::new(0));
        let permit = SubsystemPermit::try_acquire(&active_subsystems, MAX_CHANNELS_PER_SESSION)
            .expect("acquire permit");

        let budget = SftpReadAheadBudget::new(MAX_GLOBAL_READ_AHEAD_BYTES);
        let initial_permits = budget.available_permits();
        let mut handler = SftpSessionHandler::new(
            auth,
            "partner_a".into(),
            Some("198.51.100.10".parse().unwrap()),
            vfs,
            permit,
            budget.clone(),
        );

        let open_res = handler
            .open(
                1,
                "/outbox/big.bin".into(),
                OpenFlags::READ,
                FileAttributes::default(),
            )
            .await
            .unwrap();
        let read_res = handler
            .read(2, open_res.handle.clone(), 0, u32::MAX)
            .await
            .unwrap();

        assert_eq!(read_res.data.len(), MAX_SFTP_READ_LEN as usize);
        if let Some(OpenHandle::Reader {
            buf, buf_permit, ..
        }) = handler.handles.get(&open_res.handle)
        {
            assert_eq!(buf.len(), READ_AHEAD_CHUNK_SIZE as usize);
            assert!(buf_permit.is_some());
        } else {
            panic!("expected Reader handle");
        }
        assert_eq!(
            budget.available_permits(),
            initial_permits - (READ_AHEAD_CHUNK_SIZE as usize / READ_AHEAD_BUDGET_UNIT_BYTES)
        );

        // Open a writer handle and drop the handler abruptly without closing
        let write_handle = handler
            .open(
                3,
                "/outbox/aborted.bin".into(),
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
                FileAttributes::default(),
            )
            .await
            .unwrap();
        handler
            .write(4, write_handle.handle, 0, vec![1, 2, 3, 4])
            .await
            .unwrap();

        drop(handler);
        assert_eq!(active_subsystems.load(Ordering::SeqCst), 0);
        assert_eq!(
            budget.available_permits(),
            initial_permits,
            "dropping SftpSessionHandler must release all read-ahead permits"
        );
        // Yield briefly so the spawned abort task executes cleanly
        tokio::task::yield_now().await;
    }

    #[tokio::test]
    async fn test_sftp_read_ahead_budget_exhaustion_falls_back_unbuffered_and_releases_on_close() {
        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let payload = vec![b'R'; 1024 * 1024]; // 1 MiB
        op.write("partners/a/outbox/sample.bin", payload)
            .await
            .unwrap();

        let db = XsqldClient::new("http://127.0.0.1:1", "test-key", None).unwrap();
        let auth = AuthService::new(db.clone());
        auth.insert_test_user(UserAccount {
            id: "u-sftp-budget".into(),
            username: "partner_a".into(),
            enabled: true,
            allowed_protocols: HashSet::from([Protocol::Sftp]),
            password_hash: None,
            ssh_public_keys: vec![],
            allowed_ips: vec![],
            path_rules: vec![PathRule {
                virtual_path: "/outbox".into(),
                s3_prefix: "partners/a/outbox".into(),
                permissions: HashSet::from([Permission::List, Permission::Read]),
            }],
            managed_by: "manual".into(),
            managed_env: None,
            external_binding_id: None,
            fencing_revision: 0,
        });

        let vfs = VirtualFs::new(op, db, Arc::new(Notify::new()));
        // Budget allows only ONE 512 KiB read-ahead buffer across all handles
        let budget = SftpReadAheadBudget::new(READ_AHEAD_CHUNK_SIZE as usize);
        let active_subsystems = Arc::new(AtomicUsize::new(0));
        let permit = SubsystemPermit::try_acquire(&active_subsystems, MAX_CHANNELS_PER_SESSION)
            .expect("acquire permit");

        let mut handler = SftpSessionHandler::new(
            auth,
            "partner_a".into(),
            Some("198.51.100.10".parse().unwrap()),
            vfs,
            permit,
            budget.clone(),
        );

        let h1 = handler
            .open(
                1,
                "/outbox/sample.bin".into(),
                OpenFlags::READ,
                FileAttributes::default(),
            )
            .await
            .unwrap();
        let h2 = handler
            .open(
                2,
                "/outbox/sample.bin".into(),
                OpenFlags::READ,
                FileAttributes::default(),
            )
            .await
            .unwrap();

        // First handle consumes the full 512 KiB read-ahead budget
        let r1 = handler
            .read(3, h1.handle.clone(), 0, 64 * 1024)
            .await
            .unwrap();
        assert_eq!(r1.data.len(), 64 * 1024);
        assert_eq!(budget.available_permits(), 0);

        // Second handle must still succeed via unbuffered fallback without retaining a cached buffer
        let r2 = handler
            .read(4, h2.handle.clone(), 0, 128 * 1024)
            .await
            .unwrap();
        assert_eq!(r2.data.len(), 128 * 1024);
        if let Some(OpenHandle::Reader {
            buf, buf_permit, ..
        }) = handler.handles.get(&h2.handle)
        {
            assert!(
                buf.is_empty(),
                "exhausted budget fallback must not cache buffer"
            );
            assert!(buf_permit.is_none());
        } else {
            panic!("expected Reader handle for h2");
        }

        // Closing h1 returns all permits so h2 can now cache read-ahead normally
        handler.close(5, h1.handle).await.unwrap();
        assert_eq!(
            budget.available_permits(),
            READ_AHEAD_CHUNK_SIZE as usize / READ_AHEAD_BUDGET_UNIT_BYTES
        );
        let r2_next = handler
            .read(6, h2.handle.clone(), 128 * 1024, 64 * 1024)
            .await
            .unwrap();
        assert_eq!(r2_next.data.len(), 64 * 1024);
        assert_eq!(budget.available_permits(), 0);
        handler.close(7, h2.handle).await.unwrap();
        assert_eq!(
            budget.available_permits(),
            READ_AHEAD_CHUNK_SIZE as usize / READ_AHEAD_BUDGET_UNIT_BYTES
        );
    }

    #[tokio::test]
    async fn test_xshipping_managed_sftp_write_enforces_32mib_cap() {
        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let db = XsqldClient::new("http://127.0.0.1:1", "test-key", None).unwrap();
        let auth = AuthService::new(db.clone());
        let managed = UserAccount {
            id: "u-xs-1".into(),
            username: "xs_stg_yodel".into(),
            enabled: true,
            allowed_protocols: HashSet::from([Protocol::Sftp]),
            password_hash: None,
            ssh_public_keys: vec![],
            allowed_ips: vec![],
            path_rules: vec![PathRule {
                virtual_path: "/".into(),
                s3_prefix: "xshipping/staging/test/bind_1/inbox/".into(),
                permissions: HashSet::from([
                    Permission::List,
                    Permission::Write,
                    Permission::Rename,
                ]),
            }],
            managed_by: "xshipping".into(),
            managed_env: Some("staging".into()),
            external_binding_id: Some("bind_1".into()),
            fencing_revision: 1,
        };
        auth.insert_test_user(managed);

        let vfs = VirtualFs::new(op.clone(), db, Arc::new(Notify::new()));
        let active_subsystems = Arc::new(AtomicUsize::new(0));
        let permit =
            SubsystemPermit::try_acquire(&active_subsystems, MAX_CHANNELS_PER_SESSION).unwrap();
        let mut handler = SftpSessionHandler::new(
            auth,
            "xs_stg_yodel".into(),
            Some("198.51.100.10".parse().unwrap()),
            vfs,
            permit,
            SftpReadAheadBudget::new(MAX_GLOBAL_READ_AHEAD_BYTES),
        );

        let h = handler
            .open(
                1,
                "/huge.bin".into(),
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
                FileAttributes::default(),
            )
            .await
            .unwrap();

        let chunk = vec![b'X'; 4 * 1024 * 1024];
        let mut offset = 0u64;
        for i in 0..8 {
            handler
                .write(10 + i, h.handle.clone(), offset, chunk.clone())
                .await
                .unwrap();
            offset += chunk.len() as u64;
        }
        // 32 MiB + 1 byte must be rejected and abort the writer
        let err = handler
            .write(20, h.handle.clone(), offset, vec![b'Y'])
            .await
            .unwrap_err();
        assert_eq!(err, StatusCode::Failure);
        handler.close(21, h.handle).await.unwrap();
        assert!(op
            .stat("xshipping/staging/test/bind_1/inbox/huge.bin")
            .await
            .is_err());
    }
}
