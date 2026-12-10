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

#[derive(Clone)]
pub struct AuthService {
    db: XsqldClient,
    users: Arc<RwLock<HashMap<String, UserAccount>>>,
    ban_guard: IpBanGuard,
}

impl AuthService {
    pub fn new(db: XsqldClient) -> Self {
        Self {
            db,
            users: Arc::new(RwLock::new(HashMap::new())),
            ban_guard: IpBanGuard::new(),
        }
    }

    /// Reload all users, path rules, and active IP bans from XSQLD into memory.
    /// On error, the previous in-memory snapshot is preserved untouched.
    pub async fn reload_from_db(&self) -> Result<(usize, usize)> {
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

    pub fn record_webhook_unauthorized(&self, ip: IpAddr) {
        self.record_auth_failure(Protocol::Sftp, "webhook", "unauthorized reload attempt", Some(ip));
    }

    pub async fn authenticate_password(
        &self,
        username: &str,
        password: &str,
        protocol: Protocol,
        remote_ip: Option<IpAddr>,
    ) -> Option<UserAccount> {
        if let Some(ip) = remote_ip {
            if self.ban_guard.is_banned(ip) {
                tracing::debug!(%ip, username, "rejected password auth from banned IP");
                return None;
            }
        }

        let ip_str = remote_ip.map(|ip| ip.to_string()).unwrap_or_default();
        let Some(user) = self.get_cached_user(username) else {
            self.record_auth_failure(protocol, username, "user not found", remote_ip);
            return None;
        };

        if let Err(reason) = check_common_policy(&user, protocol, remote_ip) {
            self.record_auth_failure(protocol, username, reason, remote_ip);
            return None;
        }

        let Some(ref stored_hash) = user.password_hash else {
            self.record_auth_failure(protocol, username, "password login disabled", remote_ip);
            return None;
        };

        if verify_password(password, stored_hash) {
            if let Some(ip) = remote_ip {
                self.ban_guard.record_success(ip);
            }
            self.spawn_audit_login(protocol, username, "ok", "password auth", &ip_str);
            Some(user)
        } else {
            self.record_auth_failure(protocol, username, "bad password", remote_ip);
            None
        }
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

        let matched = user.ssh_public_keys.iter().any(|raw| {
            PublicKey::from_openssh(raw)
                .map(|parsed| parsed == *key)
                .unwrap_or(false)
        });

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
        let Some(ip) = remote_ip else {
            return Err("missing client ip");
        };
        let ip_ok = user.allowed_ips.iter().any(|entry| {
            if let Ok(net) = entry.parse::<IpNet>() {
                net.contains(&ip)
            } else if let Ok(exact) = entry.parse::<IpAddr>() {
                exact == ip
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

    #[test]
    fn test_pbkdf2_verify() {
        let salt = b"0123456789abcdef";
        let mut hash = [0u8; 32];
        pbkdf2_hmac::<Sha256>(b"secret-pass", salt, 100_000, &mut hash);
        let stored = format!("pbkdf2_sha256$100000${}${}", B64.encode(salt), B64.encode(hash));
        assert!(verify_password("secret-pass", &stored));
        assert!(!verify_password("wrong-pass", &stored));
    }
}
