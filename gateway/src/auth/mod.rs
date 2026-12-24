pub mod acl;
pub mod ban;

use crate::auth::ban::IpBanGuard;
use crate::db::models::{AuditEvent, Protocol, UserAccount};
use crate::db::XsqldClient;
use anyhow::Result;
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ipnet::IpNet;
use pbkdf2::pbkdf2_hmac;
use russh::keys::PublicKey;
use sha2::Sha256;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

const AUTH_PASSWORD_CPU_CONCURRENCY: usize = 2;
const AUTH_PASSWORD_SEMAPHORE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub enum PasswordAuthOutcome {
    Accepted(UserAccount),
    Rejected,
    Overloaded,
}

#[derive(Clone)]
pub struct AuthService {
    db: XsqldClient,
    users: Arc<RwLock<HashMap<String, UserAccount>>>,
    ban_guard: IpBanGuard,
    reload_lock: Arc<tokio::sync::Mutex<()>>,
    password_verify_sem: Arc<tokio::sync::Semaphore>,
}

impl AuthService {
    pub fn new(db: XsqldClient) -> Self {
        Self {
            db,
            users: Arc::new(RwLock::new(HashMap::new())),
            ban_guard: IpBanGuard::new(),
            reload_lock: Arc::new(tokio::sync::Mutex::new(())),
            password_verify_sem: Arc::new(tokio::sync::Semaphore::new(
                AUTH_PASSWORD_CPU_CONCURRENCY,
            )),
        }
    }

    /// Reload all users, path rules, and active IP bans from XSQLD into memory.
    /// Serialized by `reload_lock` so a slow periodic sync can never overwrite a newer
    /// immediate revocation/upsert reload. On error, the previous in-memory snapshot is preserved.
    pub async fn reload_from_db(&self) -> Result<(usize, usize)> {
        let _reload_guard = self.reload_lock.lock().await;
        let (user_list, bans) = tokio::try_join!(
            self.db.list_all_users_with_rules(),
            self.db.list_active_ip_bans()
        )?;

        let user_count = user_list.len();
        let ban_count = bans.len();

        let mut map = HashMap::with_capacity(user_count);
        for u in user_list {
            map.insert(u.username.clone(), u);
        }
        if let Ok(mut guard) = self.users.write() {
            *guard = map;
        }
        self.ban_guard.sync_from_db(bans);

        Ok((user_count, ban_count))
    }

    pub fn get_cached_user(&self, username: &str) -> Option<UserAccount> {
        self.users
            .read()
            .ok()
            .and_then(|g| g.get(username).cloned())
    }

    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        self.ban_guard.is_banned(ip)
    }

    /// Zero-I/O snapshot of in-memory cached user count and active IP ban count.
    pub fn cache_counts(&self) -> (usize, usize) {
        let users = self.users.read().map(|g| g.len()).unwrap_or(0);
        let bans = self.ban_guard.active_ban_count();
        (users, bans)
    }

    #[cfg(test)]
    pub(crate) fn insert_test_user(&self, user: UserAccount) {
        if let Ok(mut guard) = self.users.write() {
            guard.insert(user.username.clone(), user);
        }
    }

    #[cfg(test)]
    pub(crate) fn ban_test_ip(&self, ip: IpAddr) {
        self.ban_guard
            .sync_from_db(vec![crate::db::models::IpBanRecord {
                ip: ip.to_string(),
                fail_count: 5,
                strike_level: 1,
                banned_until: -1,
            }]);
    }

    pub async fn authenticate_password(
        &self,
        username: &str,
        password: &str,
        protocol: Protocol,
        remote_ip: Option<IpAddr>,
    ) -> Option<UserAccount> {
        match self
            .authenticate_password_outcome(username, password, protocol, remote_ip)
            .await
        {
            PasswordAuthOutcome::Accepted(user) => Some(user),
            PasswordAuthOutcome::Rejected | PasswordAuthOutcome::Overloaded => None,
        }
    }

    pub async fn authenticate_password_outcome(
        &self,
        username: &str,
        password: &str,
        protocol: Protocol,
        remote_ip: Option<IpAddr>,
    ) -> PasswordAuthOutcome {
        if let Some(ip) = remote_ip {
            if self.ban_guard.is_banned(ip) {
                tracing::debug!(%ip, username, "rejected password auth from banned IP");
                return PasswordAuthOutcome::Rejected;
            }
        }

        let ip_str = remote_ip.map(|ip| ip.to_string()).unwrap_or_default();
        let Some(user) = self.get_cached_user(username) else {
            self.record_auth_failure(protocol, username, "user not found", remote_ip);
            return PasswordAuthOutcome::Rejected;
        };

        if let Err(reason) = check_common_policy(&user, protocol, remote_ip) {
            self.record_auth_failure(protocol, username, reason, remote_ip);
            return PasswordAuthOutcome::Rejected;
        }

        let Some(ref stored_hash) = user.password_hash else {
            self.record_auth_failure(protocol, username, "password login disabled", remote_ip);
            return PasswordAuthOutcome::Rejected;
        };

        let verify_permit = match tokio::time::timeout(
            AUTH_PASSWORD_SEMAPHORE_TIMEOUT,
            self.password_verify_sem.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            _ => {
                tracing::warn!(
                    username,
                    "password verification concurrency queue saturated; rejecting auth without IP penalty"
                );
                return PasswordAuthOutcome::Overloaded;
            }
        };

        let password_owned = password.to_string();
        let hash_owned = stored_hash.clone();
        // Keep `verify_permit` owned inside the blocking task so client disconnect / future drop
        // CANNOT prematurely release the semaphore slot while CPU-heavy hashing is still running.
        let verified = tokio::task::spawn_blocking(move || {
            let _permit = verify_permit;
            verify_password(&password_owned, &hash_owned)
        })
        .await
        .unwrap_or(false);

        if verified {
            if let Some(ip) = remote_ip {
                self.ban_guard.record_success(ip);
            }
            self.spawn_audit_login(protocol, username, "ok", "password auth", &ip_str);
            PasswordAuthOutcome::Accepted(user)
        } else {
            self.record_auth_failure(protocol, username, "bad password", remote_ip);
            PasswordAuthOutcome::Rejected
        }
    }

    /// Pre-check for SSH public key offer probes (`auth_publickey_offered`).
    /// - If IP is already banned: reject silently.
    /// - If user does not exist or fails `check_common_policy` (account disabled, SFTP disallowed,
    ///   or IP not in allowlist): record an auth failure (audit + IP auto-ban) and reject.
    /// - If user exists and passes policy, simply check whether the offered key matches:
    ///   a non-matching key returns `false` without penalizing the IP, preventing legitimate
    ///   clients with multiple keys in `ssh-agent` from banning themselves while probing.
    pub fn check_public_key_offered(
        &self,
        username: &str,
        key: &PublicKey,
        remote_ip: Option<IpAddr>,
    ) -> bool {
        if let Some(ip) = remote_ip {
            if self.ban_guard.is_banned(ip) {
                tracing::debug!(%ip, username, "rejected pubkey offer from banned IP");
                return false;
            }
        }
        let Some(user) = self.get_cached_user(username) else {
            self.record_auth_failure(Protocol::Sftp, username, "user not found", remote_ip);
            return false;
        };
        if let Err(reason) = check_common_policy(&user, Protocol::Sftp, remote_ip) {
            self.record_auth_failure(Protocol::Sftp, username, reason, remote_ip);
            return false;
        }
        public_key_matches(&user, key)
    }

    pub async fn authenticate_public_key(
        &self,
        username: &str,
        key: &PublicKey,
        remote_ip: Option<IpAddr>,
    ) -> Option<UserAccount> {
        if let Some(ip) = remote_ip {
            if self.ban_guard.is_banned(ip) {
                tracing::debug!(%ip, username, "rejected pubkey auth from banned IP");
                return None;
            }
        }

        let ip_str = remote_ip.map(|ip| ip.to_string()).unwrap_or_default();
        let Some(user) = self.get_cached_user(username) else {
            self.record_auth_failure(Protocol::Sftp, username, "user not found", remote_ip);
            return None;
        };

        if let Err(reason) = check_common_policy(&user, Protocol::Sftp, remote_ip) {
            self.record_auth_failure(Protocol::Sftp, username, reason, remote_ip);
            return None;
        }

        let matched = public_key_matches(&user, key);

        if matched {
            if let Some(ip) = remote_ip {
                self.ban_guard.record_success(ip);
            }
            self.spawn_audit_login(Protocol::Sftp, username, "ok", "pubkey auth", &ip_str);
            Some(user)
        } else {
            self.record_auth_failure(Protocol::Sftp, username, "unknown public key", remote_ip);
            None
        }
    }

    fn record_auth_failure(
        &self,
        protocol: Protocol,
        username: &str,
        detail: &str,
        remote_ip: Option<IpAddr>,
    ) {
        let ip_str = remote_ip.map(|ip| ip.to_string()).unwrap_or_default();
        self.spawn_audit_login(protocol, username, "denied", detail, &ip_str);

        if let Some(ip) = remote_ip {
            if let Some(trig) = self.ban_guard.record_failure(ip) {
                let reason = format!("auto: {detail}");
                tracing::warn!(
                    %ip,
                    strike_level = trig.strike_level,
                    duration_secs = trig.duration_secs,
                    "IP auto-banned after repeated auth failures"
                );
                let db = self.db.clone();
                let proto_str = protocol.as_str().to_string();
                let user_owned = username.to_string();
                let detail_owned = detail.to_string();
                tokio::spawn(async move {
                    if let Err(e) = db
                        .upsert_ip_ban(
                            &ip_str,
                            trig.fail_count,
                            trig.strike_level,
                            trig.banned_until,
                            &reason,
                        )
                        .await
                    {
                        tracing::warn!(error = %e, %ip, "failed to persist IP ban to xsqld");
                    }
                    db.write_audit(AuditEvent {
                        protocol: proto_str,
                        username: user_owned,
                        action: "ip_ban".to_string(),
                        path: ip_str.clone(),
                        size_bytes: 0,
                        status: "denied".to_string(),
                        detail: format!(
                            "strike={}, duration={}s, reason={}",
                            trig.strike_level, trig.duration_secs, detail_owned
                        ),
                        remote_ip: ip_str,
                    })
                    .await;
                });
            }
        }
    }

    fn spawn_audit_login(
        &self,
        protocol: Protocol,
        username: &str,
        status: &str,
        detail: &str,
        remote_ip: &str,
    ) {
        let db = self.db.clone();
        let ev = AuditEvent {
            protocol: protocol.as_str().to_string(),
            username: username.to_string(),
            action: "login".to_string(),
            path: String::new(),
            size_bytes: 0,
            status: status.to_string(),
            detail: detail.to_string(),
            remote_ip: remote_ip.to_string(),
        };
        tokio::spawn(async move {
            db.write_audit(ev).await;
        });
    }
}

fn public_key_matches(user: &UserAccount, key: &PublicKey) -> bool {
    user.ssh_public_keys.iter().any(|raw| {
        PublicKey::from_openssh(raw.trim())
            .map(|parsed| parsed.key_data() == key.key_data())
            .unwrap_or(false)
    })
}

/// Shared session policy check used both at login and before every active SFTP/FTP operation
/// so disabled accounts, protocol revocations, and IP allowlist changes take effect immediately.
pub fn check_active_session_policy(
    user: &UserAccount,
    protocol: Protocol,
    remote_ip: Option<IpAddr>,
) -> Result<(), &'static str> {
    check_common_policy(user, protocol, remote_ip)
}

fn check_common_policy(
    user: &UserAccount,
    protocol: Protocol,
    remote_ip: Option<IpAddr>,
) -> Result<(), &'static str> {
    if !user.enabled {
        return Err("account disabled");
    }
    if !user.allowed_protocols.contains(&protocol) {
        return Err("protocol not allowed");
    }
    if !user.allowed_ips.is_empty() {
        let Some(raw_ip) = remote_ip else {
            return Err("missing client ip");
        };
        let ip = crate::delivery::net_guard::canonical_ip(raw_ip);
        let ip_ok = user.allowed_ips.iter().any(|entry| {
            let trimmed = entry.trim();
            if let Ok(net) = trimmed.parse::<IpNet>() {
                match (net, ip) {
                    (IpNet::V4(v4_net), IpAddr::V4(v4_ip)) => v4_net.contains(&v4_ip),
                    (IpNet::V6(v6_net), IpAddr::V6(v6_ip)) => v6_net.contains(&v6_ip),
                    (IpNet::V6(v6_net), IpAddr::V4(v4_ip)) => {
                        v6_net.contains(&v4_ip.to_ipv6_mapped())
                    }
                    _ => false,
                }
            } else if let Ok(exact) = trimmed.parse::<IpAddr>() {
                crate::delivery::net_guard::canonical_ip(exact) == ip
            } else {
                false
            }
        });
        if !ip_ok {
            return Err("ip not in allowlist");
        }
    }
    Ok(())
}

/// Hash a password in `pbkdf2_sha256$<iterations>$<base64_salt>$<base64_hash>` format
/// compatible with `verify_password` and `admin-worker`.
pub fn hash_password_pbkdf2(password: &str) -> String {
    let salt: [u8; 16] = rand::random();
    let mut hash = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, 100_000, &mut hash);
    format!(
        "pbkdf2_sha256$100000${}${}",
        B64.encode(salt),
        B64.encode(hash)
    )
}

/// Supports both:
/// 1) Argon2 PHC strings (`$argon2id$...`)
/// 2) PBKDF2-SHA256 strings generated by Cloudflare Worker WebCrypto:
///    `pbkdf2_sha256$<iterations>$<base64_salt>$<base64_hash>`
pub fn verify_password(password: &str, stored: &str) -> bool {
    if stored.starts_with("$argon2") {
        let Ok(parsed) = PasswordHash::new(stored) else {
            return false;
        };
        return Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok();
    }

    if let Some(rest) = stored.strip_prefix("pbkdf2_sha256$") {
        let parts: Vec<&str> = rest.split('$').collect();
        if parts.len() != 3 {
            return false;
        }
        let Ok(iters) = parts[0].parse::<u32>() else {
            return false;
        };
        let Ok(salt) = B64.decode(parts[1]) else {
            return false;
        };
        let Ok(expected) = B64.decode(parts[2]) else {
            return false;
        };
        if expected.is_empty() || iters == 0 {
            return false;
        }
        let mut derived = vec![0u8; expected.len()];
        pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iters, &mut derived);
        return constant_time_eq(&derived, &expected);
    }

    false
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

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};
    use std::collections::HashSet;

    fn sample_user() -> UserAccount {
        UserAccount {
            id: "u1".into(),
            username: "alice".into(),
            enabled: true,
            allowed_protocols: [Protocol::Sftp, Protocol::Ftps].into_iter().collect(),
            password_hash: None,
            ssh_public_keys: vec![],
            allowed_ips: vec!["10.0.0.0/24".into(), "203.0.113.5".into()],
            path_rules: vec![],
            managed_by: "manual".into(),
            managed_env: None,
            external_binding_id: None,
            fencing_revision: 0,
        }
    }

    #[test]
    fn test_pbkdf2_verify() {
        let salt = b"0123456789abcdef";
        let mut hash = [0u8; 32];
        pbkdf2_hmac::<Sha256>(b"secret-pass", salt, 100_000, &mut hash);
        let stored = format!(
            "pbkdf2_sha256$100000${}${}",
            B64.encode(salt),
            B64.encode(hash)
        );
        assert!(verify_password("secret-pass", &stored));
        assert!(!verify_password("wrong-pass", &stored));
    }

    #[test]
    fn test_check_active_session_policy() {
        let mut user = sample_user();
        let allowed_cidr: IpAddr = "10.0.0.42".parse().unwrap();
        let allowed_exact: IpAddr = "203.0.113.5".parse().unwrap();
        let denied_ip: IpAddr = "198.51.100.9".parse().unwrap();

        assert!(check_active_session_policy(&user, Protocol::Sftp, Some(allowed_cidr)).is_ok());
        assert!(check_active_session_policy(&user, Protocol::Ftps, Some(allowed_exact)).is_ok());
        assert_eq!(
            check_active_session_policy(&user, Protocol::Ftp, Some(allowed_cidr)),
            Err("protocol not allowed")
        );
        assert_eq!(
            check_active_session_policy(&user, Protocol::Sftp, Some(denied_ip)),
            Err("ip not in allowlist")
        );
        assert_eq!(
            check_active_session_policy(&user, Protocol::Sftp, None),
            Err("missing client ip")
        );

        user.enabled = false;
        assert_eq!(
            check_active_session_policy(&user, Protocol::Sftp, Some(allowed_cidr)),
            Err("account disabled")
        );

        user.enabled = true;
        user.allowed_ips.clear();
        user.allowed_protocols = HashSet::from([Protocol::Sftp]);
        assert!(check_active_session_policy(&user, Protocol::Sftp, None).is_ok());
    }

    #[test]
    fn test_public_key_matches() {
        let priv_a = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let priv_b = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let pub_a = priv_a.public_key().clone();
        let pub_b = priv_b.public_key().clone();

        // Standard OpenSSH format with trailing comment and whitespace (e.g. from ssh-keygen)
        let raw_a_base = pub_a.to_openssh().unwrap();
        let raw_a_with_comment = format!("  {raw_a_base} carrier@prod\r\n");

        let mut user = sample_user();
        user.ssh_public_keys = vec![raw_a_with_comment];

        // SSH handshake presents comment-free key -> must still match via key_data()
        let handshake_a = PublicKey::from_openssh(&raw_a_base).unwrap();
        assert!(public_key_matches(&user, &handshake_a));
        assert!(public_key_matches(&user, &pub_a));
        assert!(!public_key_matches(&user, &pub_b));
    }

    #[tokio::test]
    async fn test_check_public_key_offered_ban_vs_agent_probe() {
        let priv_good = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let priv_other = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let pub_good = priv_good.public_key().clone();
        let pub_other = priv_other.public_key().clone();

        let mut active_user = sample_user();
        active_user.ssh_public_keys = vec![pub_good.to_openssh().unwrap()];

        let mut disabled_user = sample_user();
        disabled_user.username = "bob_disabled".into();
        disabled_user.enabled = false;
        disabled_user.ssh_public_keys = vec![pub_good.to_openssh().unwrap()];

        let db = XsqldClient::new("http://127.0.0.1:1", "test-key", None).unwrap();
        let auth = AuthService::new(db);
        {
            let mut guard = auth.users.write().unwrap();
            guard.insert(active_user.username.clone(), active_user);
            guard.insert(disabled_user.username.clone(), disabled_user);
        }

        // 1. Legitimate user probing multiple non-matching ssh-agent keys must NOT be banned
        let legit_ip: IpAddr = "10.0.0.42".parse().unwrap();
        for _ in 0..(crate::auth::ban::FAIL_THRESHOLD * 2) {
            assert!(!auth.check_public_key_offered("alice", &pub_other, Some(legit_ip)));
        }
        assert!(!auth.is_ip_banned(legit_ip));
        assert!(auth.check_public_key_offered("alice", &pub_good, Some(legit_ip)));

        // 2. Probing an unknown username must count toward auto-ban
        let unknown_attacker: IpAddr = "198.51.100.10".parse().unwrap();
        for _ in 0..crate::auth::ban::FAIL_THRESHOLD {
            assert!(!auth.check_public_key_offered("ghost", &pub_other, Some(unknown_attacker)));
        }
        assert!(auth.is_ip_banned(unknown_attacker));

        // 3. Probing a disabled account must count toward auto-ban
        let disabled_attacker: IpAddr = "10.0.0.99".parse().unwrap();
        for _ in 0..crate::auth::ban::FAIL_THRESHOLD {
            assert!(!auth.check_public_key_offered(
                "bob_disabled",
                &pub_good,
                Some(disabled_attacker)
            ));
        }
        assert!(auth.is_ip_banned(disabled_attacker));

        // 4. Probing from a non-allowlisted IP must count toward auto-ban
        let disallowed_ip: IpAddr = "198.51.100.20".parse().unwrap();
        for _ in 0..crate::auth::ban::FAIL_THRESHOLD {
            assert!(!auth.check_public_key_offered("alice", &pub_good, Some(disallowed_ip)));
        }
        assert!(auth.is_ip_banned(disallowed_ip));
    }

    #[tokio::test]
    async fn test_reload_from_db_mutex_serializes_slow_sync_and_revocation() {
        use axum::{routing::post, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use uuid::Uuid;

        let uid_b64 = B64.encode(Uuid::now_v7().as_bytes());
        let user_queries = Arc::new(AtomicUsize::new(0));
        let user_queries_c = user_queries.clone();
        let app = Router::new().route(
            "/v2/pipeline",
            post(move |Json(req): Json<serde_json::Value>| {
                let uid_b64 = uid_b64.clone();
                let uq = user_queries_c.clone();
                async move {
                    let sql = req["requests"][0]["stmt"]["sql"]
                        .as_str()
                        .unwrap_or_default();
                    if sql.contains("FROM users") {
                        let call_no = uq.fetch_add(1, Ordering::SeqCst);
                        if call_no == 0 {
                            // Slow periodic sync snapshot: user is still enabled
                            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                        }
                        let enabled = if call_no == 0 { "1" } else { "0" };
                        Json(serde_json::json!({
                            "results": [{
                                "type": "ok",
                                "response": {
                                    "result": {
                                        "cols": [
                                            {"name": "id"},
                                            {"name": "username"},
                                            {"name": "enabled"},
                                            {"name": "allowed_protocols"},
                                            {"name": "password_hash"},
                                            {"name": "ssh_public_keys"},
                                            {"name": "allowed_ips"},
                                            {"name": "managed_by"},
                                            {"name": "managed_env"},
                                            {"name": "external_binding_id"},
                                            {"name": "fencing_revision"}
                                        ],
                                        "rows": [[
                                            {"type": "blob", "base64": uid_b64},
                                            {"type": "text", "value": "xs_stg_yodel"},
                                            {"type": "integer", "value": enabled},
                                            {"type": "text", "value": "sftp,ftps"},
                                            {"type": "null"},
                                            {"type": "text", "value": ""},
                                            {"type": "text", "value": ""},
                                            {"type": "text", "value": "xshipping"},
                                            {"type": "text", "value": "staging"},
                                            {"type": "text", "value": "bind_1"},
                                            {"type": "integer", "value": "2"}
                                        ]],
                                        "affected_row_count": 0
                                    }
                                }
                            }]
                        }))
                    } else {
                        Json(serde_json::json!({
                            "results": [{
                                "type": "ok",
                                "response": {
                                    "result": {
                                        "cols": [],
                                        "rows": [],
                                        "affected_row_count": 0
                                    }
                                }
                            }]
                        }))
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let db = XsqldClient::new(&format!("http://{addr}"), "k", None).unwrap();
        let auth = AuthService::new(db);

        let a1 = auth.clone();
        let slow_sync = tokio::spawn(async move { a1.reload_from_db().await.unwrap() });
        // Give slow_sync a moment to acquire reload_lock and start its DB fetch
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let a2 = auth.clone();
        let revocation_reload = tokio::spawn(async move { a2.reload_from_db().await.unwrap() });

        let _ = slow_sync.await.unwrap();
        let _ = revocation_reload.await.unwrap();

        // Revocation reload MUST have serialized after slow_sync, leaving user disabled!
        let cached = auth.get_cached_user("xs_stg_yodel").unwrap();
        assert!(!cached.enabled);

        srv.abort();
    }

    #[tokio::test]
    async fn test_password_auth_outcome_distinguishes_overloaded_without_ip_ban() {
        let db = XsqldClient::new("http://127.0.0.1:1", "k", None).unwrap();
        let auth = AuthService::new(db);
        let hash = hash_password_pbkdf2("correct-pass-123");
        auth.insert_test_user(UserAccount {
            id: "u-auth-1".into(),
            username: "alice".into(),
            enabled: true,
            allowed_protocols: HashSet::from([Protocol::Ftp, Protocol::Ftps, Protocol::Sftp]),
            password_hash: Some(hash),
            ssh_public_keys: vec![],
            allowed_ips: vec![],
            path_rules: vec![],
            managed_by: "manual".into(),
            managed_env: None,
            external_binding_id: None,
            fencing_revision: 0,
        });
        let ip: IpAddr = "198.51.100.77".parse().unwrap();

        // 1. Valid password returns Accepted and permit returns to full capacity
        let ok = auth
            .authenticate_password_outcome("alice", "correct-pass-123", Protocol::Ftps, Some(ip))
            .await;
        assert!(matches!(ok, PasswordAuthOutcome::Accepted(_)));
        assert_eq!(
            auth.password_verify_sem.available_permits(),
            AUTH_PASSWORD_CPU_CONCURRENCY
        );

        // 2. Wrong password returns Rejected
        let bad = auth
            .authenticate_password_outcome("alice", "wrong-pass", Protocol::Ftps, Some(ip))
            .await;
        assert!(matches!(bad, PasswordAuthOutcome::Rejected));

        // 3. When password verification queue is unavailable/saturated -> Overloaded (must NOT ban IP)
        auth.password_verify_sem.close();
        for _ in 0..6 {
            let res = auth
                .authenticate_password_outcome(
                    "alice",
                    "correct-pass-123",
                    Protocol::Ftps,
                    Some(ip),
                )
                .await;
            assert!(matches!(res, PasswordAuthOutcome::Overloaded));
        }
        assert!(
            !auth.is_ip_banned(ip),
            "Overloaded password verification must never trigger IP ban"
        );
    }

    #[test]
    fn test_allowed_ips_matches_ipv4_mapped_ipv6_clients() {
        let user = UserAccount {
            id: "u-v4mapped-1".into(),
            username: "mapped_user".into(),
            enabled: true,
            allowed_protocols: HashSet::from([Protocol::Sftp, Protocol::Ftps]),
            password_hash: None,
            ssh_public_keys: vec![],
            allowed_ips: vec!["203.0.113.0/24".into(), "198.51.100.42".into()],
            path_rules: vec![],
            managed_by: "xshipping".into(),
            managed_env: Some("test".into()),
            external_binding_id: Some("bind_mapped".into()),
            fencing_revision: 1,
        };
        let mapped_in_cidr: IpAddr = "::ffff:203.0.113.10".parse().unwrap();
        let mapped_exact: IpAddr = "::ffff:198.51.100.42".parse().unwrap();
        let mapped_outside: IpAddr = "::ffff:192.0.2.9".parse().unwrap();

        assert!(check_common_policy(&user, Protocol::Sftp, Some(mapped_in_cidr)).is_ok());
        assert!(check_common_policy(&user, Protocol::Ftps, Some(mapped_exact)).is_ok());
        assert!(check_common_policy(&user, Protocol::Sftp, Some(mapped_outside)).is_err());
    }
}
