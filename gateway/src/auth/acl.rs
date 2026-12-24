use crate::db::models::{PathRule, Permission, UserAccount};
use std::collections::BTreeSet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AclError {
    #[error("permission denied for {0}")]
    PermissionDenied(String),
    #[error("no mount rule matches path: {0}")]
    NotFound(String),
}

/// Normalize a virtual path to canonical Unix form starting with `/`,
/// resolving `.` and `..` safely without ever escaping `/`.
pub fn normalize_virtual_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Normalize an S3 relative prefix (no leading `/`, ends with `/` if non-empty).
pub fn normalize_s3_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

/// Returns `true` when `raw` (prefix or object key) falls inside the reserved
/// `xshipping/` namespace (`xshipping`, `xshipping/`, `xshipping/...`, case-insensitive).
pub fn is_reserved_xshipping_s3_prefix(raw: &str) -> bool {
    let norm = normalize_s3_prefix(raw);
    let lower = norm.to_ascii_lowercase();
    lower == "xshipping/" || lower.starts_with("xshipping/")
}

#[derive(Debug, Clone)]
pub struct ResolvedPath {
    pub virtual_path: String,
    /// Canonical normalized mount path of the matched `PathRule`.
    pub mount_path: String,
    /// Relative key under the configured S3 root_prefix (no leading `/`).
    pub s3_key: String,
}

/// Validate an S3 prefix against path traversal (`..` segment), backslashes,
/// control characters, or empty/root normalization.
fn is_valid_s3_prefix(raw: &str) -> bool {
    if raw.contains('\\') || raw.chars().any(|c| c.is_control()) {
        return false;
    }
    if raw.trim().split('/').any(|seg| seg == "..") {
        return false;
    }
    !normalize_s3_prefix(raw).is_empty()
}

/// Find the longest matching PathRule for `virtual_path` and verify `required` permission.
pub fn resolve_path(
    user: &UserAccount,
    raw_path: &str,
    required: Permission,
) -> Result<ResolvedPath, AclError> {
    if raw_path.chars().any(|c| c.is_control()) {
        return Err(AclError::PermissionDenied(
            "path contains control characters".to_string(),
        ));
    }

    let norm = normalize_virtual_path(raw_path);

    let mut best: Option<(&PathRule, String, String)> = None;
    let mut best_len = 0usize;

    for rule in &user.path_rules {
        let mount = normalize_virtual_path(&rule.virtual_path);
        let matched_rel = if mount == "/" {
            Some(norm.trim_start_matches('/').to_string())
        } else if norm == mount {
            Some(String::new())
        } else {
            norm.strip_prefix(&format!("{mount}/"))
                .map(ToString::to_string)
        };

        if let Some(rel) = matched_rel {
            let mlen = mount.len();
            if best.is_none() || mlen > best_len {
                best = Some((rule, mount, rel));
                best_len = mlen;
            }
        }
    }

    let (rule, mount_path, rel) = best.ok_or_else(|| AclError::NotFound(norm.clone()))?;

    if !rule.permissions.contains(&required) {
        return Err(AclError::PermissionDenied(format!(
            "{} requires {:?}",
            norm, required
        )));
    }

    if !is_valid_s3_prefix(&rule.s3_prefix) {
        return Err(AclError::PermissionDenied("invalid s3_prefix".to_string()));
    }

    let prefix = normalize_s3_prefix(&rule.s3_prefix);
    if !user.is_xshipping_managed() && is_reserved_xshipping_s3_prefix(&prefix) {
        return Err(AclError::PermissionDenied(
            "s3_prefix is in reserved xshipping/ namespace".to_string(),
        ));
    }
    let s3_key = if rel.is_empty() {
        prefix
    } else {
        format!("{prefix}{rel}")
    };
    if !user.is_xshipping_managed() && is_reserved_xshipping_s3_prefix(&s3_key) {
        return Err(AclError::PermissionDenied(
            "s3_key is in reserved xshipping/ namespace".to_string(),
        ));
    }

    Ok(ResolvedPath {
        virtual_path: norm,
        mount_path,
        s3_key,
    })
}

/// Returns virtual child directory names that exist as mount ancestors under `dir_path`.
/// For example, if user has mounts `/inbox` and `/partner/outbox`, listing `/` returns
/// `["inbox", "partner"]`, and listing `/partner` returns `["outbox"]`.
pub fn virtual_mount_children(user: &UserAccount, raw_dir: &str) -> Vec<String> {
    let dir = normalize_virtual_path(raw_dir);
    let mut children = BTreeSet::new();

    for rule in &user.path_rules {
        let mount = normalize_virtual_path(&rule.virtual_path);
        if mount == "/" || mount == dir {
            continue;
        }
        let rest = if dir == "/" {
            mount.strip_prefix('/')
        } else {
            mount.strip_prefix(&format!("{dir}/"))
        };
        if let Some(rest) = rest {
            if let Some(first) = rest.split('/').next() {
                if !first.is_empty() {
                    children.insert(first.to_string());
                }
            }
        }
    }

    children.into_iter().collect()
}

/// Simple wildcard glob matcher supporting `*` and `?` (case-sensitive).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star_idx, mut match_idx) = (None, 0);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn sample_user() -> UserAccount {
        UserAccount {
            id: "u1".into(),
            username: "partner_a".into(),
            enabled: true,
            allowed_protocols: HashSet::new(),
            password_hash: None,
            ssh_public_keys: vec![],
            allowed_ips: vec![],
            path_rules: vec![
                PathRule {
                    virtual_path: "/inbox".into(),
                    s3_prefix: "partners/a/inbox".into(),
                    permissions: [Permission::List, Permission::Write].into_iter().collect(),
                },
                PathRule {
                    virtual_path: "/outbox".into(),
                    s3_prefix: "partners/a/outbox/".into(),
                    permissions: [Permission::List, Permission::Read].into_iter().collect(),
                },
            ],
            managed_by: "manual".into(),
            managed_env: None,
            external_binding_id: None,
            fencing_revision: 0,
        }
    }

    #[test]
    fn test_normalize_prevents_traversal() {
        assert_eq!(
            normalize_virtual_path("/inbox/../../etc/passwd"),
            "/etc/passwd"
        );
        assert_eq!(
            normalize_virtual_path("///inbox//./sub/file.csv"),
            "/inbox/sub/file.csv"
        );
        assert_eq!(normalize_virtual_path(".."), "/");
    }

    #[test]
    fn test_resolve_permissions_and_mapping() {
        let user = sample_user();
        let res = resolve_path(&user, "/inbox/order.csv", Permission::Write).unwrap();
        assert_eq!(res.virtual_path, "/inbox/order.csv");
        assert_eq!(res.mount_path, "/inbox");
        assert_eq!(res.s3_key, "partners/a/inbox/order.csv");

        // Exact mount point carries canonical mount_path and trailing-slash prefix
        let mount_res = resolve_path(&user, "/inbox/", Permission::List).unwrap();
        assert_eq!(mount_res.virtual_path, "/inbox");
        assert_eq!(mount_res.mount_path, "/inbox");
        assert_eq!(mount_res.s3_key, "partners/a/inbox/");

        // Reading from write-only inbox must fail
        assert!(matches!(
            resolve_path(&user, "/inbox/order.csv", Permission::Read),
            Err(AclError::PermissionDenied(_))
        ));

        // Writing to read-only outbox must fail
        assert!(matches!(
            resolve_path(&user, "/outbox/report.csv", Permission::Write),
            Err(AclError::PermissionDenied(_))
        ));

        // Unmounted path must fail
        assert!(matches!(
            resolve_path(&user, "/secret/data.txt", Permission::Read),
            Err(AclError::NotFound(_))
        ));
    }

    #[test]
    fn test_resolve_longest_mount_path() {
        let mut user = sample_user();
        user.path_rules.push(PathRule {
            virtual_path: "/".into(),
            s3_prefix: "partners/a/root".into(),
            permissions: [Permission::List, Permission::Read].into_iter().collect(),
        });
        user.path_rules.push(PathRule {
            virtual_path: "/inbox/special/".into(),
            s3_prefix: "partners/a/special".into(),
            permissions: [Permission::List, Permission::Read, Permission::Write]
                .into_iter()
                .collect(),
        });

        let root_file = resolve_path(&user, "/readme.txt", Permission::Read).unwrap();
        assert_eq!(root_file.mount_path, "/");
        assert_eq!(root_file.s3_key, "partners/a/root/readme.txt");

        let nested = resolve_path(&user, "/inbox/special/item.csv", Permission::Read).unwrap();
        assert_eq!(nested.mount_path, "/inbox/special");
        assert_eq!(nested.s3_key, "partners/a/special/item.csv");
    }

    #[test]
    fn test_virtual_mount_children() {
        let user = sample_user();
        assert_eq!(virtual_mount_children(&user, "/"), vec!["inbox", "outbox"]);
    }

    #[test]
    fn test_glob_match() {
        assert!(glob_match("*", "anything.csv"));
        assert!(glob_match("*.csv", "orders_2026.csv"));
        assert!(!glob_match("*.csv", "orders.tmp"));
        assert!(glob_match("order_??.txt", "order_01.txt"));
    }

    #[test]
    fn test_rejects_invalid_s3_prefix() {
        for bad_prefix in [
            "",
            "   ",
            "/",
            "///",
            "..",
            "partners/../other",
            "partners\\a\\inbox",
        ] {
            let mut user = sample_user();
            user.path_rules = vec![PathRule {
                virtual_path: "/inbox".into(),
                s3_prefix: bad_prefix.into(),
                permissions: [Permission::List, Permission::Read, Permission::Write]
                    .into_iter()
                    .collect(),
            }];
            let err = resolve_path(&user, "/inbox/order.csv", Permission::Read)
                .expect_err(&format!("s3_prefix {:?} must be rejected", bad_prefix));
            assert!(
                matches!(err, AclError::PermissionDenied(ref m) if m == "invalid s3_prefix"),
                "unexpected error for {:?}: {:?}",
                bad_prefix,
                err
            );
        }

        // Prefix containing ".." inside a normal segment name (not a ".." path segment) is valid
        let mut user = sample_user();
        user.path_rules = vec![PathRule {
            virtual_path: "/inbox".into(),
            s3_prefix: "partners/v1..v2/inbox".into(),
            permissions: [Permission::Read].into_iter().collect(),
        }];
        let res = resolve_path(&user, "/inbox/file.txt", Permission::Read).unwrap();
        assert_eq!(res.s3_key, "partners/v1..v2/inbox/file.txt");
    }

    #[test]
    fn test_rejects_control_characters_in_raw_path() {
        let user = sample_user();
        for bad_path in [
            "/inbox/file\0.csv",
            "/inbox/file\r.csv",
            "/inbox/file\n.csv",
            "/inbox/\x1b[31mred.csv",
            "/inbox/\x7f.csv",
        ] {
            let err = resolve_path(&user, bad_path, Permission::Write)
                .expect_err(&format!("path {:?} must be rejected", bad_path));
            assert!(
                matches!(err, AclError::PermissionDenied(_)),
                "unexpected error for {:?}: {:?}",
                bad_path,
                err
            );
        }
    }

    #[test]
    fn test_non_managed_user_blocked_from_xshipping_reserved_prefix() {
        for reserved in [
            "xshipping",
            "xshipping/",
            "/xshipping/",
            "xshipping/prod/live/bind_1/inbox",
            "xshipping/staging/test/bind_1/archive/",
            "XShipping/prod/live/bind_1/inbox",
        ] {
            let mut manual_user = sample_user();
            manual_user.path_rules = vec![PathRule {
                virtual_path: "/".into(),
                s3_prefix: reserved.into(),
                permissions: [
                    Permission::List,
                    Permission::Read,
                    Permission::Write,
                    Permission::Delete,
                ]
                .into_iter()
                .collect(),
            }];
            let err = resolve_path(&manual_user, "/ack.xml", Permission::Read)
                .expect_err(&format!("manual user must be blocked from {:?}", reserved));
            assert!(
                matches!(err, AclError::PermissionDenied(_)),
                "expected PermissionDenied for {:?}, got {:?}",
                reserved,
                err
            );
        }

        // Non-reserved prefixes containing "xshipping" as part of a different segment stay allowed
        for allowed in ["xshipping2/inbox", "partners/xshipping/inbox"] {
            let mut manual_user = sample_user();
            manual_user.path_rules = vec![PathRule {
                virtual_path: "/inbox".into(),
                s3_prefix: allowed.into(),
                permissions: [Permission::Read].into_iter().collect(),
            }];
            assert!(resolve_path(&manual_user, "/inbox/a.xml", Permission::Read).is_ok());
        }

        // Managed xshipping user IS allowed under xshipping/
        let mut managed_user = sample_user();
        managed_user.managed_by = "xshipping".into();
        managed_user.managed_env = Some("staging".into());
        managed_user.external_binding_id = Some("bind_1".into());
        managed_user.path_rules = vec![PathRule {
            virtual_path: "/".into(),
            s3_prefix: "xshipping/staging/test/bind_1/inbox/".into(),
            permissions: [Permission::List, Permission::Write, Permission::Rename]
                .into_iter()
                .collect(),
        }];
        let resolved = resolve_path(&managed_user, "/ack.xml", Permission::Write).unwrap();
        assert_eq!(
            resolved.s3_key,
            "xshipping/staging/test/bind_1/inbox/ack.xml"
        );
    }
}
