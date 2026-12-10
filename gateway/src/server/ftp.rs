use crate::auth::AuthService;
use crate::config::FtpConfig;
use crate::db::models::{Protocol, UserAccount};
use crate::storage::vfs::{VfsError, VfsMetadata, VirtualFs};
use anyhow::{Context, Result};
use async_trait::async_trait;
use libunftp::options::{FailedLoginsBlock, FailedLoginsPolicy, FtpsRequired, PassiveHost};
use std::fmt::{Debug, Display, Formatter};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt};
use unftp_core::auth::{
    AuthenticationError, Authenticator, ChannelEncryptionState, Credentials, Principal, UserDetail,
    UserDetailError, UserDetailProvider,
};
use unftp_core::storage::{Error, ErrorKind, Fileinfo, Metadata, StorageBackend};

pub async fn run_ftp_server(
    cfg: FtpConfig,
    auth: AuthService,
    vfs: VirtualFs,
) -> Result<()> {
    let ftps_enabled = !cfg.ftps_cert_path.is_empty() && !cfg.ftps_key_path.is_empty();
    let protocol = if ftps_enabled && cfg.ftps_required {
        Protocol::Ftps
    } else {
        Protocol::Ftp
    };

    let authenticator = Arc::new(FtpAuthenticator {
        auth: auth.clone(),
        require_ftps: ftps_enabled && cfg.ftps_required,
    });
    let user_provider = Arc::new(FtpUserProvider { auth });

    let vfs_clone = vfs.clone();
    let mut builder = libunftp::ServerBuilder::with_user_detail_provider(
        Box::new(move || FtpVfsBackend {
            vfs: vfs_clone.clone(),
            protocol,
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
}

impl Debug for FtpUser {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpUser")
            .field("username", &self.account.username)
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
        match self.auth.db().find_user_by_username(&principal.username).await {
            Ok(Some(account)) => Ok(FtpUser { account }),
            Ok(None) => Err(UserDetailError::UserNotFound {
                username: principal.username.clone(),
            }),
            Err(e) => Err(UserDetailError::Generic(e.to_string())),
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
    protocol: Protocol,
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
        let meta = self
            .vfs
            .stat(&user.account, &path_to_str(path))
            .await
            .map_err(map_err)?;
        Ok(FtpMeta { inner: meta })
    }

    async fn list<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> unftp_core::storage::Result<Vec<Fileinfo<PathBuf, Self::Metadata>>> {
        let entries = self
            .vfs
            .list_dir(&user.account, &path_to_str(path))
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
        let data = self
            .vfs
            .read_all(&user.account, &path_to_str(path), self.protocol, "")
            .await
            .map_err(map_err)?;
        let start = (start_pos as usize).min(data.len());
        Ok(Box::new(std::io::Cursor::new(data.slice(start..))))
    }

    async fn put<P: AsRef<Path> + Send + Debug, R: AsyncRead + Send + Sync + Unpin + 'static>(
        &self,
        user: &FtpUser,
        mut input: R,
        path: P,
        start_pos: u64,
    ) -> unftp_core::storage::Result<u64> {
        if start_pos != 0 {
            return Err(Error::from(ErrorKind::CommandNotImplemented));
        }

        let (mut writer, virtual_path, s3_key) = self
            .vfs
            .open_writer(&user.account, &path_to_str(path))
            .await
            .map_err(map_err)?;

        let mut total = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = input.read(&mut buf).await.map_err(Error::from)?;
            if n == 0 {
                break;
            }
            writer
                .write(buf[..n].to_vec())
                .await
                .map_err(|e| Error::new(ErrorKind::LocalError, e))?;
            total += n as u64;
        }

        writer
            .close()
            .await
            .map_err(|e| Error::new(ErrorKind::LocalError, e))?;

        self.vfs
            .on_file_uploaded(&user.account, &virtual_path, &s3_key, total, self.protocol, "")
            .await;

        Ok(total)
    }

    async fn del<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> unftp_core::storage::Result<()> {
        self.vfs
            .delete(&user.account, &path_to_str(path), self.protocol, "")
            .await
            .map_err(map_err)
    }

    async fn mkd<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> unftp_core::storage::Result<()> {
        self.vfs
            .mkdir(&user.account, &path_to_str(path))
            .await
            .map_err(map_err)
    }

    async fn rename<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        from: P,
        to: P,
    ) -> unftp_core::storage::Result<()> {
        self.vfs
            .rename(
                &user.account,
                &path_to_str(from),
                &path_to_str(to),
                self.protocol,
                "",
            )
            .await
            .map_err(map_err)
    }

    async fn rmd<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> unftp_core::storage::Result<()> {
        self.del(user, path).await
    }

    async fn cwd<P: AsRef<Path> + Send + Debug>(
        &self,
        user: &FtpUser,
        path: P,
    ) -> unftp_core::storage::Result<()> {
        let meta = self
            .vfs
            .stat(&user.account, &path_to_str(path))
            .await
            .map_err(map_err)?;
        if meta.is_dir {
            Ok(())
        } else {
            Err(Error::from(ErrorKind::PermanentDirectoryNotAvailable))
        }
    }
}
