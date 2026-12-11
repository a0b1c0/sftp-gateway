use crate::auth::acl::{normalize_virtual_path, resolve_path};
use crate::auth::{check_active_session_policy, AuthService};
use crate::config::FtpConfig;
use crate::db::models::{Permission, Protocol, UserAccount};
use crate::storage::vfs::{VfsError, VfsMetadata, VirtualFs};
use anyhow::{Context, Result};
use async_trait::async_trait;
use libunftp::options::{FailedLoginsBlock, FailedLoginsPolicy, FtpsRequired, PassiveHost};
use std::collections::HashMap;
use std::fmt::{Debug, Display, Formatter};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use unftp_core::auth::{
    AuthenticationError, Authenticator, ChannelEncryptionState, Credentials, Principal, UserDetail,
    UserDetailError, UserDetailProvider,
};
use unftp_core::storage::{Error, ErrorKind, Fileinfo, Metadata, StorageBackend};

#[derive(Debug, Clone)]
struct PendingSession {
    username: String,
    source_ip: IpAddr,
    protocol: Protocol,
    created_at: Instant,
}

type PendingSessions = Arc<Mutex<HashMap<String, PendingSession>>>;

const PENDING_SESSION_TTL: Duration = Duration::from_secs(30);
const MAX_PENDING_SESSIONS: usize = 4096;
const POLICY_RECHECK_BYTES: u64 = 256 * 1024;
const POLICY_RECHECK_INTERVAL: Duration = Duration::from_secs(1);

pub async fn run_ftp_server(
    cfg: FtpConfig,
    auth: AuthService,
    vfs: VirtualFs,
) -> Result<()> {
    let ftps_enabled = !cfg.ftps_cert_path.is_empty() && !cfg.ftps_key_path.is_empty();
    let require_ftps = ftps_enabled && cfg.ftps_required;

    let pending_sessions: PendingSessions = Arc::new(Mutex::new(HashMap::new()));

    let authenticator = Arc::new(FtpAuthenticator {
        auth: auth.clone(),
        require_ftps,
        pending_sessions: pending_sessions.clone(),
    });
    let user_provider = Arc::new(FtpUserProvider {
        auth: auth.clone(),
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
            let token = uuid::Uuid::now_v7().to_string();
            let mut map = self
                .pending_sessions
                .lock()
                .map_err(|_| AuthenticationError::new("pending sessions unavailable"))?;
            let now = Instant::now();
            map.retain(|_, s| now.saturating_duration_since(s.created_at) <= PENDING_SESSION_TTL);
            if map.len() >= MAX_PENDING_SESSIONS {
                return Err(AuthenticationError::new(
                    "too many pending FTP login sessions",
                ));
            }
            map.insert(
                token.clone(),
                PendingSession {
                    username: username.to_string(),
                    source_ip: creds.source_ip,
                    protocol: proto,
                    created_at: now,
                },
            );
            Ok(Principal { username: token })
        } else {
            Err(AuthenticationError::BadPassword)
        }
    }
}

struct FtpUserProvider {
    auth: AuthService,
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
        let session = self
            .pending_sessions
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&principal.username));

        let Some(session) = session else {
            return Err(UserDetailError::Generic(
                "missing or expired session metadata".into(),
            ));
        };

        if Instant::now().saturating_duration_since(session.created_at) > PENDING_SESSION_TTL {
            return Err(UserDetailError::Generic(
                "missing or expired session metadata".into(),
            ));
        }

        match self.auth.get_cached_user(&session.username) {
            Some(account) => Ok(FtpUser {
                account,
                peer_ip: Some(session.source_ip),
                remote_ip: session.source_ip.to_string(),
                protocol: session.protocol,
            }),
            None => Err(UserDetailError::UserNotFound {
                username: session.username,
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

struct PolicyGuardedReader<R> {
    inner: R,
    auth: AuthService,
    username: String,
    virtual_path: String,
    peer_ip: Option<IpAddr>,
    protocol: Protocol,
    bytes_since_check: u64,
    last_check: Instant,
}

impl<R> PolicyGuardedReader<R> {
    fn new(
        inner: R,
        auth: AuthService,
        username: String,
        virtual_path: String,
        peer_ip: Option<IpAddr>,
        protocol: Protocol,
    ) -> Self {
        Self {
            inner,
            auth,
            username,
            virtual_path,
            peer_ip,
            protocol,
            bytes_since_check: 0,
            last_check: Instant::now(),
        }
    }

    fn check_policy(&self) -> std::io::Result<()> {
        if let Some(ip) = self.peer_ip {
            if self.auth.is_ip_banned(ip) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "ip banned",
                ));
            }
        }
        let Some(fresh) = self.auth.get_cached_user(&self.username) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "account revoked",
            ));
        };
        if let Err(reason) = check_active_session_policy(&fresh, self.protocol, self.peer_ip) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                reason,
            ));
        }
        if resolve_path(&fresh, &self.virtual_path, Permission::Read).is_err() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "read permission revoked",
            ));
        }
        Ok(())
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PolicyGuardedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        let now = Instant::now();
        if this.bytes_since_check >= POLICY_RECHECK_BYTES
            || now.saturating_duration_since(this.last_check) >= POLICY_RECHECK_INTERVAL
        {
            if let Err(e) = this.check_policy() {
                return Poll::Ready(Err(e));
            }
            this.bytes_since_check = 0;
            this.last_check = now;
        }

        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let n = buf.filled().len().saturating_sub(before) as u64;
            this.bytes_since_check = this.bytes_since_check.saturating_add(n);
        }
        poll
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
        let raw_path = path_to_str(path);
        let virtual_path = normalize_virtual_path(&raw_path);
        let reader = self
            .vfs
            .open_streaming_reader(
                &active,
                &raw_path,
                start_pos,
                user.protocol,
                &user.remote_ip,
            )
            .await
            .map_err(map_err)?;
        Ok(Box::new(PolicyGuardedReader::new(
            reader,
            self.auth.clone(),
            user.account.username.clone(),
            virtual_path,
            user.peer_ip,
            user.protocol,
        )))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::models::PathRule;
    use crate::db::XsqldClient;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use pbkdf2::pbkdf2_hmac;
    use sha2::Sha256;
    use std::collections::HashSet;

    fn make_password_hash(password: &str) -> String {
        let salt = b"0123456789abcdef";
        let mut hash = [0u8; 32];
        pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, 1_000, &mut hash);
        format!("pbkdf2_sha256$1000${}${}", B64.encode(salt), B64.encode(hash))
    }

    fn make_test_user(username: &str, password: &str) -> UserAccount {
        UserAccount {
            id: "u-ftp-1".into(),
            username: username.into(),
            enabled: true,
            allowed_protocols: HashSet::from([Protocol::Ftp, Protocol::Ftps]),
            password_hash: Some(make_password_hash(password)),
            ssh_public_keys: vec![],
            allowed_ips: vec![],
            path_rules: vec![PathRule {
                virtual_path: "/outbox".into(),
                s3_prefix: "partners/a/outbox".into(),
                permissions: HashSet::from([Permission::List, Permission::Read]),
            }],
        }
    }

    fn assert_reader_bounds<T: AsyncRead + Send + Sync + Unpin>() {}

    #[tokio::test]
    async fn test_pending_sessions_one_time_token_and_fail_closed() {
        let db = XsqldClient::new("http://127.0.0.1:1", "test-key", None).unwrap();
        let auth = AuthService::new(db);
        auth.insert_test_user(make_test_user("alice", "pw123"));

        let pending_sessions: PendingSessions = Arc::new(Mutex::new(HashMap::new()));
        let authenticator = FtpAuthenticator {
            auth: auth.clone(),
            require_ftps: false,
            pending_sessions: pending_sessions.clone(),
        };
        let provider = FtpUserProvider {
            auth: auth.clone(),
            pending_sessions: pending_sessions.clone(),
        };

        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "203.0.113.2".parse().unwrap();

        let p1 = authenticator
            .authenticate(
                "alice",
                &Credentials {
                    password: Some("pw123".into()),
                    certificate_chain: None,
                    source_ip: ip1,
                    command_channel_security: ChannelEncryptionState::Plaintext,
                },
            )
            .await
            .unwrap();
        let p2 = authenticator
            .authenticate(
                "alice",
                &Credentials {
                    password: Some("pw123".into()),
                    certificate_chain: None,
                    source_ip: ip2,
                    command_channel_security: ChannelEncryptionState::Tls,
                },
            )
            .await
            .unwrap();

        // Tokens must be unique and not expose raw username as key
        assert_ne!(p1.username, p2.username);
        assert_ne!(p1.username, "alice");

        // Resolve out-of-order: each token maps strictly to its own IP & protocol
        let u2 = provider.provide_user_detail(&p2).await.unwrap();
        assert_eq!(u2.account.username, "alice");
        assert_eq!(u2.peer_ip, Some(ip2));
        assert_eq!(u2.protocol, Protocol::Ftps);

        let u1 = provider.provide_user_detail(&p1).await.unwrap();
        assert_eq!(u1.account.username, "alice");
        assert_eq!(u1.peer_ip, Some(ip1));
        assert_eq!(u1.protocol, Protocol::Ftp);

        // Replaying a consumed token must Fail-Closed
        assert!(matches!(
            provider.provide_user_detail(&p1).await,
            Err(UserDetailError::Generic(_))
        ));

        // Unknown / forged token must Fail-Closed (never fall back to peer_ip: None)
        assert!(matches!(
            provider
                .provide_user_detail(&Principal {
                    username: "alice".into(),
                })
                .await,
            Err(UserDetailError::Generic(_))
        ));

        // Expired token must Fail-Closed
        let expired_token = uuid::Uuid::now_v7().to_string();
        pending_sessions.lock().unwrap().insert(
            expired_token.clone(),
            PendingSession {
                username: "alice".into(),
                source_ip: ip1,
                protocol: Protocol::Ftp,
                created_at: Instant::now() - PENDING_SESSION_TTL - Duration::from_secs(1),
            },
        );
        assert!(matches!(
            provider
                .provide_user_detail(&Principal {
                    username: expired_token,
                })
                .await,
            Err(UserDetailError::Generic(_))
        ));
    }

    #[tokio::test]
    async fn test_policy_guarded_reader_revocation_and_ip_ban() {
        assert_reader_bounds::<PolicyGuardedReader<Box<dyn AsyncRead + Send + Sync + Unpin>>>();

        let db = XsqldClient::new("http://127.0.0.1:1", "test-key", None).unwrap();
        let auth = AuthService::new(db);
        let peer_ip: IpAddr = "198.51.100.55".parse().unwrap();

        // 1. Happy path: read > 512 KiB while authorized
        auth.insert_test_user(make_test_user("alice", "pw"));
        let data = vec![b'A'; 600 * 1024];
        let mut reader = PolicyGuardedReader::new(
            std::io::Cursor::new(data.clone()),
            auth.clone(),
            "alice".into(),
            "/outbox/report.bin".into(),
            Some(peer_ip),
            Protocol::Ftps,
        );
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out.len(), data.len());

        // 2. Mid-stream ACL read revocation triggers PermissionDenied after 256 KiB
        let mut reader = PolicyGuardedReader::new(
            std::io::Cursor::new(data.clone()),
            auth.clone(),
            "alice".into(),
            "/outbox/report.bin".into(),
            Some(peer_ip),
            Protocol::Ftps,
        );
        let mut chunk = vec![0u8; 256 * 1024];
        reader.read_exact(&mut chunk).await.unwrap();
        let mut revoked_acl_user = make_test_user("alice", "pw");
        revoked_acl_user.path_rules[0]
            .permissions
            .remove(&Permission::Read);
        auth.insert_test_user(revoked_acl_user);
        let err = reader.read(&mut chunk).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        // 3. Mid-stream account disable triggers PermissionDenied
        auth.insert_test_user(make_test_user("alice", "pw"));
        let mut reader = PolicyGuardedReader::new(
            std::io::Cursor::new(data.clone()),
            auth.clone(),
            "alice".into(),
            "/outbox/report.bin".into(),
            Some(peer_ip),
            Protocol::Ftps,
        );
        reader.read_exact(&mut chunk).await.unwrap();
        let mut disabled_user = make_test_user("alice", "pw");
        disabled_user.enabled = false;
        auth.insert_test_user(disabled_user);
        let err = reader.read(&mut chunk).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        // 4. Mid-stream IP ban triggers PermissionDenied (also testing time-based recheck)
        auth.insert_test_user(make_test_user("alice", "pw"));
        let mut reader = PolicyGuardedReader::new(
            std::io::Cursor::new(data),
            auth.clone(),
            "alice".into(),
            "/outbox/report.bin".into(),
            Some(peer_ip),
            Protocol::Ftps,
        );
        reader.last_check = Instant::now() - POLICY_RECHECK_INTERVAL - Duration::from_millis(50);
        auth.ban_test_ip(peer_ip);
        let err = reader.read(&mut chunk).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }
}
