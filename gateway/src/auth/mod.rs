pub mod acl;

use crate::db::models::{AuditEvent, Protocol, UserAccount};
use crate::db::XsqldClient;
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ipnet::IpNet;
use pbkdf2::pbkdf2_hmac;
use russh::keys::PublicKey;
use sha2::Sha256;
use std::net::IpAddr;

#[derive(Clone)]
pub struct AuthService {
    db: XsqldClient,
}

impl AuthService {
    pub fn new(db: XsqldClient) -> Self {
        Self { db }
    }

    pub fn db(&self) -> &XsqldClient {
        &self.db
    }

    pub async fn authenticate_password(
        &self,
        username: &str,
        password: &str,
        protocol: Protocol,
        remote_ip: Option<IpAddr>,
    ) -> Option<UserAccount> {
        let ip_str = remote_ip.map(|ip| ip.to_string()).unwrap_or_default();
        let user = match self.db.find_user_by_username(username).await {
            Ok(Some(u)) => u,
            Ok(None) => {
                self.audit_login(protocol, username, "denied", "user not found", &ip_str)
                    .await;
                return None;
            }
            Err(e) => {
                tracing::error!(error = %e, username, "xsqld lookup failed during auth");
                return None;
            }
        };

        if let Err(reason) = check_common_policy(&user, protocol, remote_ip) {
            self.audit_login(protocol, username, "denied", reason, &ip_str)
                .await;
            return None;
        }

        let Some(ref stored_hash) = user.password_hash else {
            self.audit_login(protocol, username, "denied", "password login disabled", &ip_str)
                .await;
            return None;
        };

        if verify_password(password, stored_hash) {
            self.audit_login(protocol, username, "ok", "password auth", &ip_str)
                .await;
            Some(user)
        } else {
            self.audit_login(protocol, username, "denied", "bad password", &ip_str)
                .await;
            None
        }
    }

    pub async fn authenticate_public_key(
        &self,
        username: &str,
        key: &PublicKey,
        remote_ip: Option<IpAddr>,
    ) -> Option<UserAccount> {
        let ip_str = remote_ip.map(|ip| ip.to_string()).unwrap_or_default();
        let user = match self.db.find_user_by_username(username).await {
            Ok(Some(u)) => u,
            Ok(None) => {
                self.audit_login(Protocol::Sftp, username, "denied", "user not found", &ip_str)
                    .await;
                return None;
            }
            Err(e) => {
                tracing::error!(error = %e, username, "xsqld lookup failed during pubkey auth");
                return None;
            }
        };

        if let Err(reason) = check_common_policy(&user, Protocol::Sftp, remote_ip) {
            self.audit_login(Protocol::Sftp, username, "denied", reason, &ip_str)
                .await;
            return None;
        }

        let matched = user.ssh_public_keys.iter().any(|raw| {
            PublicKey::from_openssh(raw)
                .map(|parsed| parsed == *key)
                .unwrap_or(false)
        });

        if matched {
            self.audit_login(Protocol::Sftp, username, "ok", "pubkey auth", &ip_str)
                .await;
            Some(user)
        } else {
            self.audit_login(Protocol::Sftp, username, "denied", "unknown public key", &ip_str)
                .await;
            None
        }
    }

    async fn audit_login(
        &self,
        protocol: Protocol,
        username: &str,
        status: &str,
        detail: &str,
        remote_ip: &str,
    ) {
        self.db
            .write_audit(AuditEvent {
                protocol: protocol.as_str().to_string(),
                username: username.to_string(),
                action: "login".to_string(),
                path: String::new(),
                size_bytes: 0,
                status: status.to_string(),
                detail: detail.to_string(),
                remote_ip: remote_ip.to_string(),
            })
            .await;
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
