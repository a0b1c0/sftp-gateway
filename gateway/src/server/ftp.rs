use crate::auth::acl::resolve_path;
use crate::auth::{check_active_session_policy, AuthService};
use crate::config::FtpConfig;
use crate::db::models::{Permission, Protocol, UserAccount};
use crate::storage::vfs::{VfsError, VfsMetadata, VirtualFs};
use anyhow::{Context, Result};
use async_trait::async_trait;
use libunftp::options::{FailedLoginsBlock, FailedLoginsPolicy, FtpsRequired, PassiveHost};
use std::collections::{HashMap, VecDeque};
use std::fmt::{Debug, Display, Formatter};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt};
use unftp_core::auth::{
    AuthenticationError, Authenticator, ChannelEncryptionState, Credentials, Principal, UserDetail,
    UserDetailError, UserDetailProvider,
};
use unftp_core::storage::{Error, ErrorKind, Fileinfo, Metadata, StorageBackend};

#[derive(Debug, Clone)]
struct PendingSession {
    source_ip: IpAddr,
    protocol: Protocol,
    created_at: Instant,
}

type PendingSessions = Arc<Mutex<HashMap<String, VecDeque<PendingSession>>>>;

const PENDING_SESSION_TTL: Duration = Duration::from_secs(30);

pub async fn run_ftp_server(
    cfg: FtpConfig,
    auth: AuthService,
    vfs: VirtualFs,
) -> Result<()> {
    let ftps_enabled = !cfg.ftps_cert_path.is_empty() && !cfg.ftps_key_path.is_empty();
    let require_ftps = ftps_enabled && cfg.ftps_required;
    let default_protocol = if require_ftps {
        Protocol::Ftps
    } else {
        Protocol::Ftp
    };

    let pending_sessions: PendingSessions = Arc::new(Mutex::new(HashMap::new()));

    let authenticator = Arc::new(FtpAuthenticator {
        auth: auth.clone(),
        require_ftps,
        pending_sessions: pending_sessions.clone(),
    });
    let user_provider = Arc::new(FtpUserProvider {
        auth: auth.clone(),
        default_protocol,
        pending_sessions,
    });

    let vfs_clone = vfs.clone();
    let auth_clone = auth.clone();
    let mut builder = libunftp::ServerBuilder::with_user_detail_provider(
        Box::new(move || FtpVfsBackend {
            vfs: vfs_clone.clone(),
            auth: auth_clone.clone(),
        }),
        user_provider,
    )
    .authenticator(authenticator)
    .greeting("Welcome to sftp-gateway FTP/FTPS")
    .failed_logins_policy(FailedLoginsPolicy::new(
        5,
        Duration::from_secs(300),
        FailedLoginsBlock::IP,
    ))
    .passive_ports(cfg.passive_port_start..=cfg.passive_port_end);

    if let Ok(ip) = cfg.passive_host.parse::<Ipv4Addr>() {
        builder = builder.passive_host(PassiveHost::Ip(ip));
    } else if !cfg.passive_host.is_empty() {
        builder = builder.passive_host(PassiveHost::Dns(cfg.passive_host.clone()));
    }

    if ftps_enabled {
        builder = builder.ftps(cfg.ftps_cert_path.clone(), cfg.ftps_key_path.clone());
        if cfg.ftps_required {
            builder = builder.ftps_required(FtpsRequired::All, FtpsRequired::All);
        }
    }

    let server = builder.build().context("failed to build libunftp server")?;
    tracing::info!(
        addr = %cfg.listen_addr,
        ftps = ftps_enabled,
        ftps_required = require_ftps,
        pasv = %format!("{}:{}-{}", cfg.passive_host, cfg.passive_port_start, cfg.passive_port_end),
        "starting FTP/FTPS server (anti-bruteforce enabled)"
    );
    server
        .listen(cfg.listen_addr)
        .await
        .context("FTP/FTPS server exited with error")?;
    Ok(())
}

#[derive(Clone)]
struct FtpUser {
    account: UserAccount,
    peer_ip: Option<IpAddr>,
    remote_ip: String,
    protocol: Protocol,
}

impl Debug for FtpUser {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpUser")
            .field("username", &self.account.username)
            .field("protocol", &self.protocol)
            .field("remote_ip", &self.remote_ip)
            .finish()
    }
}

impl Display for FtpUser {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.account.username)
    }
}

impl UserDetail for FtpUser {
    fn account_enabled(&self) -> bool {
        self.account.enabled
    }
}

struct FtpAuthenticator {
    auth: AuthService,
    require_ftps: bool,
    pending_sessions: PendingSessions,
}

impl Debug for FtpAuthenticator {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("FtpAuthenticator")
    }
}

#[async_trait]
impl Authenticator for FtpAuthenticator {
    async fn authenticate(
        &self,
        username: &str,
        creds: &Credentials,
    ) -> Result<Principal, AuthenticationError> {
        let Some(ref password) = creds.password else {
            return Err(AuthenticationError::BadPassword);
        };

        let proto = match creds.command_channel_security {
            ChannelEncryptionState::Tls => Protocol::Ftps,
            ChannelEncryptionState::Plaintext => {
                if self.require_ftps {
                    return Err(AuthenticationError::BadPassword);
                }
                Protocol::Ftp
            }
        };

        if self
            .auth
            .authenticate_password(username, password, proto, Some(creds.source_ip))
            .await
            .is_some()
        {
            if let Ok(mut map) = self.pending_sessions.lock() {
                let now = Instant::now();
                map.retain(|_, q| {
                    while let Some(front) = q.front() {
                        if now.saturating_duration_since(front.created_at) > PENDING_SESSION_TTL {
                            q.pop_front();
                        } else {
                            break;
                        }
                    }
                    !q.is_empty()
                });
                map.entry(username.to_string())
                    .or_default()
                    .push_back(PendingSession {
                        source_ip: creds.source_ip,
                        protocol: proto,
                        created_at: now,
                    });
            }
            Ok(Principal {
                username: username.to_string(),
            })
        } else {
            Err(AuthenticationError::BadPassword)
        }
    }
}

struct FtpUserProvider {
    auth: AuthService,
    default_protocol: Protocol,
    pending_sessions: PendingSessions,
}

impl Debug for FtpUserProvider {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("FtpUserProvider")
    }
}

#[async_trait]
impl UserDetailProvider for FtpUserProvider {
    type User = FtpUser;

    async fn provide_user_detail(
        &self,
        principal: &Principal,
    ) -> Result<Self::User, UserDetailError> {
        let session_meta = self.pending_sessions.lock().ok().and_then(|mut map| {
            let now = Instant::now();
            let meta = if let Some(q) = map.get_mut(&principal.username) {
                while let Some(front) = q.front() {
                    if now.saturating_duration_since(front.created_at) > PENDING_SESSION_TTL {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                q.pop_front()
            } else {
                None
            };
            if map
                .get(&principal.username)
                .map(|q| q.is_empty())
                .unwrap_or(false)
            {
                map.remove(&principal.username);
            }
            meta
        });

        let (peer_ip, remote_ip, protocol) = match session_meta {
            Some(m) => (Some(m.source_ip), m.source_ip.to_string(), m.protocol),
            None => (None, String::new(), self.default_protocol),
        };

        match self.auth.get_cached_user(&principal.username) {
            Some(account) => Ok(FtpUser {
                account,
                peer_ip,
                remote_ip,
                protocol,
            }),
            None => Err(UserDetailError::UserNotFound {
                username: principal.username.clone(),
            }),
        }
    }
}

#[derive(Clone)]
struct FtpMeta {
    inner: VfsMetadata,
}

impl Metadata for FtpMeta {
    fn len(&self) -> u64 {
        self.inner.size
    }

    fn is_dir(&self) -> bool {
        self.inner.is_dir
    }

    fn is_file(&self) -> bool {
        !self.inner.is_dir
    }

    fn is_symlink(&self) -> bool {
        false
    }

    fn modified(&self) -> unftp_core::storage::Result<SystemTime> {
        Ok(self.inner.modified.unwrap_or_else(SystemTime::now))
    }

    fn gid(&self) -> u32 {
        1000
    }

    fn uid(&self) -> u32 {
        1000
    }
}

struct FtpVfsBackend {
    vfs: VirtualFs,
    auth: AuthService,
}

impl FtpVfsBackend {
    fn active_user(&self, user: &FtpUser) -> unftp_core::storage::Result<UserAccount> {
        if let Some(ip) = user.peer_ip {
            if self.auth.is_ip_banned(ip) {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, "ip banned"),
                ));
            }
        }
        let Some(fresh) = self.auth.get_cached_user(&user.account.username) else {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "account revoked"),
            ));
        };
        if let Err(reason) = check_active_session_policy(&fresh, user.protocol, user.peer_ip) {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, reason),
            ));
        }
        Ok(fresh)
    }
}

impl Debug for FtpVfsBackend {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("FtpVfsBackend")
    }
}

fn map_err(e: VfsError) -> Error {
    match e {
        VfsError::Acl(crate::auth::acl::AclError::PermissionDenied(m)) => Error::new(
            ErrorKind::PermissionDenied,
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, m),
        ),
        VfsError::Acl(crate::auth::acl::AclError::NotFound(m)) | VfsError::NotFound(m) => {
            Error::new(
                ErrorKind::PermanentFileNotAvailable,
                std::io::Error::new(std::io::ErrorKind::NotFound, m),
            )
        }
        VfsError::DirectoryNotEmpty(m) => Error::new(
            ErrorKind::PermanentDirectoryNotAvailable,
            std::io::Error::other(m),
        ),
        VfsError::Storage(m) => Error::new(ErrorKind::LocalError, std::io::Error::other(m)),
    }
}

fn path_to_str(p: impl AsRef<Path>) -> String {
    p.as_ref().to_string_lossy().replace('\\', "/")
}

#[async_trait]
impl StorageBackend<FtpUser> for FtpVfsBackend {
    type Metadata = FtpMeta;

    async fn metadata<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> unftp_core::storage::Result<Self::Metadata> {
        let active = self.active_user(user)?;
        let meta = self
            .vfs
            .stat(&active, &path_to_str(path))
            .await
            .map_err(map_err)?;
        Ok(FtpMeta { inner: meta })
    }

    async fn list<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> unftp_core::storage::Result<Vec<Fileinfo<PathBuf, Self::Metadata>>> {
        let active = self.active_user(user)?;
        let entries = self
            .vfs
            .list_dir(&active, &path_to_str(path))
            .await
            .map_err(map_err)?;
        Ok(entries
            .into_iter()
            .map(|m| Fileinfo {
                path: PathBuf::from(&m.name),
                metadata: FtpMeta { inner: m },
            })
            .collect())
    }

    async fn get<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
        start_pos: u64,
    ) -> unftp_core::storage::Result<Box<dyn AsyncRead + Send + Sync + Unpin>> {
        let active = self.active_user(user)?;
        self.vfs
            .open_streaming_reader(
                &active,
                &path_to_str(path),
                start_pos,
                user.protocol,
                &user.remote_ip,
            )
            .await
            .map_err(map_err)
    }

    async fn put<P: AsRef<Path> + Send + Debug, R: AsyncRead + Send + Sync + Unpin + 'static>(
        &self,
        user: &FtpUser,
        mut input: R,
        path: P,
        start_pos: u64,
    ) -> unftp_core::storage::Result<u64> {
        let active = self.active_user(user)?;
        if start_pos != 0 {
            return Err(Error::from(ErrorKind::CommandNotImplemented));
        }

        let (mut writer, virtual_path, s3_key) = self
            .vfs
            .open_writer(&active, &path_to_str(path))
            .await
            .map_err(map_err)?;

        let mut total = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match input.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    let _ = writer.abort().await;
                    return Err(Error::from(e));
                }
            };
            if n == 0 {
                break;
            }
            let fresh = match self.active_user(user) {
                Ok(u) => u,
                Err(e) => {
                    let _ = writer.abort().await;
                    return Err(e);
                }
            };
            if resolve_path(&fresh, &virtual_path, Permission::Write).is_err() {
                let _ = writer.abort().await;
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "write permission revoked",
                    ),
                ));
            }
            if let Err(e) = writer.write(buf[..n].to_vec()).await {
                let _ = writer.abort().await;
                return Err(Error::new(ErrorKind::LocalError, e));
            }
            total += n as u64;
        }

        let active = match self.active_user(user) {
            Ok(u) => u,
            Err(e) => {
                let _ = writer.abort().await;
                return Err(e);
            }
        };
        if resolve_path(&active, &virtual_path, Permission::Write).is_err() {
            let _ = writer.abort().await;
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "write permission revoked",
                ),
            ));
        }

        if let Err(e) = writer.close().await {
            let _ = writer.abort().await;
            return Err(Error::new(ErrorKind::LocalError, e));
        }

        self.vfs
            .on_file_uploaded(
                &active,
                &virtual_path,
                &s3_key,
                total,
                user.protocol,
                &user.remote_ip,
            )
            .await;

        Ok(total)
    }

    async fn del<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> unftp_core::storage::Result<()> {
        let active = self.active_user(user)?;
        self.vfs
            .delete(&active, &path_to_str(path), user.protocol, &user.remote_ip)
            .await
            .map_err(map_err)
    }

    async fn mkd<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> unftp_core::storage::Result<()> {
        let active = self.active_user(user)?;
        self.vfs
            .mkdir(&active, &path_to_str(path))
            .await
            .map_err(map_err)
    }

    async fn rename<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        from: P,
        to: P,
    ) -> unftp_core::storage::Result<()> {
        let active = self.active_user(user)?;
        self.vfs
            .rename(
                &active,
                &path_to_str(from),
                &path_to_str(to),
                user.protocol,
                &user.remote_ip,
            )
            .await
            .map_err(map_err)
    }

    async fn rmd<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> unftp_core::storage::Result<()> {
        let active = self.active_user(user)?;
        self.vfs
            .rmdir(&active, &path_to_str(path), user.protocol, &user.remote_ip)
            .await
            .map_err(map_err)
    }

    async fn cwd<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> unftp_core::storage::Result<()> {
        let active = self.active_user(user)?;
        let meta = self
            .vfs
            .stat(&active, &path_to_str(path))
            .await
            .map_err(map_err)?;
        if meta.is_dir {
            Ok(())
        } else {
            Err(Error::from(ErrorKind::PermanentDirectoryNotAvailable))
        }
    }
}
