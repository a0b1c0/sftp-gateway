pub mod models;

use crate::db::models::*;
use anyhow::{anyhow, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD as B64, STANDARD_NO_PAD as B64_NO_PAD},
    Engine,
};
use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(Clone)]
pub struct XsqldClient {
    http: Client,
    pipeline_url: String,
    api_key: String,
    master_key: Option<String>,
}

#[derive(Debug, Serialize)]
struct PipelineRequest {
    requests: Vec<HranaReq>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum HranaReq {
    Execute { stmt: HranaStmt },
    Close,
}

#[derive(Debug, Serialize)]
struct HranaStmt {
    sql: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    args: Vec<HranaArg>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HranaArg {
    Null,
    Integer { value: String },
    Text { value: String },
    Blob { base64: String },
}

impl HranaArg {
    pub fn text(s: impl Into<String>) -> Self {
        Self::Text { value: s.into() }
    }
    pub fn int(n: i64) -> Self {
        Self::Integer {
            value: n.to_string(),
        }
    }
    pub fn uuid_blob(uuid_str: &str) -> Result<Self> {
        let parsed = Uuid::parse_str(uuid_str.trim())
            .with_context(|| format!("invalid UUID string: {uuid_str}"))?;
        Ok(Self::Blob {
            base64: B64.encode(parsed.as_bytes()),
        })
    }
    pub fn opt_uuid_blob(uuid_str: Option<&str>) -> Result<Self> {
        match uuid_str {
            Some(s) if !s.trim().is_empty() && s.trim() != "*" => Self::uuid_blob(s),
            _ => Ok(Self::Null),
        }
    }
}

#[derive(Debug, Deserialize)]
struct PipelineResponse {
    results: Vec<HranaResItem>,
}

#[derive(Debug, Deserialize)]
struct HranaResItem {
    #[serde(rename = "type")]
    kind: String,
    response: Option<HranaOkResp>,
    error: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct HranaOkResp {
    result: Option<HranaExecResult>,
}

#[derive(Debug, Deserialize)]
struct HranaExecResult {
    #[serde(default)]
    cols: Vec<HranaCol>,
    #[serde(default)]
    rows: Vec<Vec<HranaCell>>,
    #[serde(default)]
    affected_row_count: u64,
}

#[derive(Debug, Deserialize)]
struct HranaCol {
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HranaCell {
    #[serde(rename = "type")]
    kind: String,
    value: Option<Value>,
    base64: Option<String>,
}

pub type Row = HashMap<String, Option<String>>;

fn cell_to_opt_string(cell: &HranaCell) -> Option<String> {
    if cell.kind == "null" {
        return None;
    }
    if cell.kind == "blob" {
        let b64 = cell.base64.as_deref()?;
        let bytes = B64_NO_PAD.decode(b64.trim_end_matches('=')).ok()?;
        if bytes.len() == 16 {
            return Uuid::from_slice(&bytes).ok().map(|u| u.to_string());
        }
        return Some(b64.to_string());
    }
    match &cell.value {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => Some(b.to_string()),
        Some(v) => Some(v.to_string()),
        None => None,
    }
}

fn col_str(row: &Row, key: &str) -> String {
    row.get(key)
        .and_then(|v| v.as_ref())
        .cloned()
        .unwrap_or_default()
}

fn col_opt_str(row: &Row, key: &str) -> Option<String> {
    row.get(key).and_then(|v| v.as_ref()).cloned()
}

fn col_i64(row: &Row, key: &str) -> i64 {
    row.get(key)
        .and_then(|v| v.as_ref())
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0)
}

const SQLITE_BUSY_BACKOFF_MS: [u64; 4] = [25, 60, 150, 350];

fn is_sqlite_busy_or_locked(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("sqlite_busy")
        || lower.contains("sqlite_locked")
        || lower.contains("database is locked")
        || lower.contains("database table is locked")
}

#[derive(Debug, Clone)]
pub struct ManagedUserUpsertInput {
    pub managed_env: String,
    pub api_env: String,
    pub external_binding_id: String,
    pub username: String,
    pub fencing_revision: i64,
    pub enabled: bool,
    pub password_hash: Option<String>,
    pub clear_password: bool,
    pub ssh_public_keys: String,
    pub allowed_ips: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpsertManagedUserOutcome {
    Upserted {
        user_id: String,
        username: String,
        fencing_revision: i64,
    },
    StaleRevision {
        current_fencing_revision: i64,
    },
    UsernameConflict,
}

impl XsqldClient {
    pub fn new(db_url: &str, api_key: &str, master_key: Option<String>) -> Result<Self> {
        let base = db_url.trim_end_matches('/');
        let pipeline_url = format!("{base}/v2/pipeline");
        let http = Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .context("failed to build reqwest client")?;
        Ok(Self {
            http,
            pipeline_url,
            api_key: api_key.to_string(),
            master_key,
        })
    }

    fn decrypt_target_secret(&self, val: Option<String>, aad: &str) -> Result<Option<String>> {
        match val {
            Some(s) if s.starts_with("aes256gcm$") => Err(anyhow!(
                "legacy unscoped secret format rejected; re-save target credentials in Admin Console to upgrade to AAD-bound encryption"
            )),
            Some(s) if s.starts_with("aes256gcm2$") => {
                let mk = self.master_key.as_deref().ok_or_else(|| {
                    anyhow!("encrypted target secret found but APP_MASTER_KEY is not set")
                })?;
                Ok(Some(decrypt_aes256gcm_scoped(&s, mk, aad, false)?))
            }
            other => Ok(other),
        }
    }

    pub async fn pipeline_exec(
        &self,
        stmts: Vec<(String, Vec<HranaArg>)>,
        primary: bool,
    ) -> Result<Vec<(Vec<Row>, u64)>> {
        for attempt in 0..=SQLITE_BUSY_BACKOFF_MS.len() {
            if attempt > 0 {
                let delay = SQLITE_BUSY_BACKOFF_MS[attempt - 1];
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }

            let mut requests: Vec<HranaReq> = stmts
                .iter()
                .map(|(sql, args)| HranaReq::Execute {
                    stmt: HranaStmt {
                        sql: sql.clone(),
                        args: args.clone(),
                    },
                })
                .collect();
            requests.push(HranaReq::Close);

            let body = PipelineRequest { requests };
            let mut req = self
                .http
                .post(&self.pipeline_url)
                .bearer_auth(&self.api_key)
                .json(&body);
            if primary {
                req = req.header("x-xsqld-read", "primary");
            }

            let resp = req.send().await.context("xsqld HTTP request failed")?;
            let status = resp.status();
            if !status.is_success() {
                let txt = resp.text().await.unwrap_or_default();
                let err_msg = format!("xsqld HTTP {}: {}", status, txt);
                if (status.as_u16() == 503 || status.as_u16() == 429)
                    && is_sqlite_busy_or_locked(&txt)
                    && attempt < SQLITE_BUSY_BACKOFF_MS.len()
                {
                    tracing::warn!(attempt = attempt + 1, status = %status, "xsqld busy/locked HTTP response, backing off");
                    continue;
                }
                return Err(anyhow!(err_msg));
            }

            let parsed: PipelineResponse = resp
                .json()
                .await
                .context("failed to decode xsqld pipeline response")?;

            let mut outputs = Vec::with_capacity(stmts.len());
            let mut retry_busy = false;
            for (idx, item) in parsed.results.into_iter().take(stmts.len()).enumerate() {
                if item.kind == "error" {
                    let err_txt = format!("{:?}", item.error);
                    if is_sqlite_busy_or_locked(&err_txt) && attempt < SQLITE_BUSY_BACKOFF_MS.len()
                    {
                        tracing::warn!(
                            attempt = attempt + 1,
                            stmt_idx = idx,
                            "xsqld SQLITE_BUSY/SQLITE_LOCKED error, retrying after backoff"
                        );
                        retry_busy = true;
                        break;
                    }
                    return Err(anyhow!("xsqld SQL error: {err_txt}"));
                }

                let exec = item
                    .response
                    .and_then(|r| r.result)
                    .ok_or_else(|| anyhow!("missing xsqld execute result at index {idx}"))?;

                let col_names: Vec<String> = exec
                    .cols
                    .iter()
                    .enumerate()
                    .map(|(i, c)| c.name.clone().unwrap_or_else(|| format!("col_{i}")))
                    .collect();

                let mut rows = Vec::with_capacity(exec.rows.len());
                for raw_row in exec.rows {
                    let mut map = HashMap::with_capacity(col_names.len());
                    for (cidx, cell) in raw_row.iter().enumerate() {
                        if let Some(name) = col_names.get(cidx) {
                            map.insert(name.clone(), cell_to_opt_string(cell));
                        }
                    }
                    rows.push(map);
                }
                outputs.push((rows, exec.affected_row_count));
            }

            if retry_busy {
                continue;
            }
            if outputs.len() != stmts.len() {
                return Err(anyhow!(
                    "incomplete xsqld pipeline response: expected {}, got {}",
                    stmts.len(),
                    outputs.len()
                ));
            }
            return Ok(outputs);
        }
        Err(anyhow!("xsqld SQLITE_BUSY/SQLITE_LOCKED retries exhausted"))
    }

    pub async fn query(
        &self,
        sql: &str,
        args: Vec<HranaArg>,
        primary: bool,
    ) -> Result<(Vec<Row>, u64)> {
        let mut results = self
            .pipeline_exec(vec![(sql.to_string(), args)], primary)
            .await?;
        results
            .pop()
            .ok_or_else(|| anyhow!("empty xsqld pipeline response"))
    }

    pub async fn list_all_users_with_rules(&self) -> Result<Vec<UserAccount>> {
        let (user_rows, _) = self
            .query(
                "SELECT id, username, enabled, allowed_protocols, password_hash, ssh_public_keys, allowed_ips,
                        COALESCE(managed_by, 'manual') AS managed_by, managed_env, external_binding_id,
                        COALESCE(fencing_revision, 0) AS fencing_revision
                 FROM users",
                vec![],
                true,
            )
            .await?;

        let (rule_rows, _) = self
            .query(
                "SELECT user_id, virtual_path, s3_prefix, permissions
                 FROM path_rules",
                vec![],
                true,
            )
            .await?;

        let mut rules_by_user: HashMap<String, Vec<PathRule>> = HashMap::new();
        for r in &rule_rows {
            let uid = col_str(r, "user_id");
            let perms: HashSet<Permission> = col_str(r, "permissions")
                .split(',')
                .filter_map(Permission::parse)
                .collect();
            rules_by_user.entry(uid).or_default().push(PathRule {
                virtual_path: col_str(r, "virtual_path"),
                s3_prefix: col_str(r, "s3_prefix"),
                permissions: perms,
            });
        }

        let mut users = Vec::with_capacity(user_rows.len());
        for row in &user_rows {
            let user_id = col_str(row, "id");
            let allowed_protocols: HashSet<Protocol> = col_str(row, "allowed_protocols")
                .split(',')
                .filter_map(Protocol::parse)
                .collect();
            let ssh_public_keys: Vec<String> = col_str(row, "ssh_public_keys")
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(ToString::to_string)
                .collect();
            let allowed_ips: Vec<String> = col_str(row, "allowed_ips")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            let path_rules = rules_by_user.remove(&user_id).unwrap_or_default();
            let managed_by = col_opt_str(row, "managed_by")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "manual".to_string());

            users.push(UserAccount {
                id: user_id,
                username: col_str(row, "username"),
                enabled: col_i64(row, "enabled") != 0,
                allowed_protocols,
                password_hash: col_opt_str(row, "password_hash").filter(|s| !s.is_empty()),
                ssh_public_keys,
                allowed_ips,
                path_rules,
                managed_by,
                managed_env: col_opt_str(row, "managed_env").filter(|s| !s.is_empty()),
                external_binding_id: col_opt_str(row, "external_binding_id")
                    .filter(|s| !s.is_empty()),
                fencing_revision: col_i64(row, "fencing_revision"),
            });
        }

        Ok(users)
    }

    pub async fn upsert_xshipping_managed_user(
        &self,
        input: &ManagedUserUpsertInput,
    ) -> Result<UpsertManagedUserOutcome> {
        let s3_prefix = format!(
            "xshipping/{}/{}/{}/inbox/",
            input.managed_env, input.api_env, input.external_binding_id
        );
        let now = Utc::now().timestamp_millis();

        let (existing_rows, _) = self
            .query(
                "SELECT id, username, fencing_revision, password_hash
                 FROM users
                 WHERE managed_by = 'xshipping' AND managed_env = ? AND external_binding_id = ?
                 LIMIT 1",
                vec![
                    HranaArg::text(&input.managed_env),
                    HranaArg::text(&input.external_binding_id),
                ],
                true,
            )
            .await?;

        let (by_name_rows, _) = self
            .query(
                "SELECT id FROM users WHERE username = ? LIMIT 1",
                vec![HranaArg::text(&input.username)],
                true,
            )
            .await?;

        if let Some(existing) = existing_rows.first() {
            let user_id = col_str(existing, "id");
            let current_rev = col_i64(existing, "fencing_revision");
            if input.fencing_revision < current_rev {
                return Ok(UpsertManagedUserOutcome::StaleRevision {
                    current_fencing_revision: current_rev,
                });
            }
            if let Some(other) = by_name_rows.first() {
                if col_str(other, "id") != user_id {
                    return Ok(UpsertManagedUserOutcome::UsernameConflict);
                }
            }

            let (update_sql, update_args) = if input.clear_password {
                (
                    "UPDATE users
                     SET username = ?, enabled = ?, allowed_protocols = 'sftp,ftps',
                         password_hash = NULL, ssh_public_keys = ?, allowed_ips = ?, note = ?,
                         fencing_revision = ?, updated_at = ?
                     WHERE id = ? AND managed_by = 'xshipping' AND fencing_revision <= ?"
                        .to_string(),
                    vec![
                        HranaArg::text(&input.username),
                        HranaArg::int(if input.enabled { 1 } else { 0 }),
                        HranaArg::text(&input.ssh_public_keys),
                        HranaArg::text(&input.allowed_ips),
                        HranaArg::text(&input.note),
                        HranaArg::int(input.fencing_revision),
                        HranaArg::int(now),
                        HranaArg::uuid_blob(&user_id)?,
                        HranaArg::int(input.fencing_revision),
                    ],
                )
            } else if let Some(ref pw_hash) = input.password_hash {
                (
                    "UPDATE users
                     SET username = ?, enabled = ?, allowed_protocols = 'sftp,ftps',
                         password_hash = ?, ssh_public_keys = ?, allowed_ips = ?, note = ?,
                         fencing_revision = ?, updated_at = ?
                     WHERE id = ? AND managed_by = 'xshipping' AND fencing_revision <= ?"
                        .to_string(),
                    vec![
                        HranaArg::text(&input.username),
                        HranaArg::int(if input.enabled { 1 } else { 0 }),
                        HranaArg::text(pw_hash),
                        HranaArg::text(&input.ssh_public_keys),
                        HranaArg::text(&input.allowed_ips),
                        HranaArg::text(&input.note),
                        HranaArg::int(input.fencing_revision),
                        HranaArg::int(now),
                        HranaArg::uuid_blob(&user_id)?,
                        HranaArg::int(input.fencing_revision),
                    ],
                )
            } else {
                (
                    "UPDATE users
                     SET username = ?, enabled = ?, allowed_protocols = 'sftp,ftps',
                         ssh_public_keys = ?, allowed_ips = ?, note = ?,
                         fencing_revision = ?, updated_at = ?
                     WHERE id = ? AND managed_by = 'xshipping' AND fencing_revision <= ?"
                        .to_string(),
                    vec![
                        HranaArg::text(&input.username),
                        HranaArg::int(if input.enabled { 1 } else { 0 }),
                        HranaArg::text(&input.ssh_public_keys),
                        HranaArg::text(&input.allowed_ips),
                        HranaArg::text(&input.note),
                        HranaArg::int(input.fencing_revision),
                        HranaArg::int(now),
                        HranaArg::uuid_blob(&user_id)?,
                        HranaArg::int(input.fencing_revision),
                    ],
                )
            };

            let rule_id = Uuid::now_v7().to_string();
            let uid_blob = HranaArg::uuid_blob(&user_id)?;
            let tx_res = self
                .pipeline_exec(
                    vec![
                        ("BEGIN IMMEDIATE".to_string(), vec![]),
                        (update_sql, update_args),
                        (
                            "DELETE FROM path_rules
                             WHERE user_id = ?
                               AND EXISTS (SELECT 1 FROM users WHERE id = ? AND managed_by = 'xshipping' AND fencing_revision = ?)"
                                .to_string(),
                            vec![
                                uid_blob.clone(),
                                uid_blob.clone(),
                                HranaArg::int(input.fencing_revision),
                            ],
                        ),
                        (
                            "INSERT INTO path_rules (id, user_id, virtual_path, s3_prefix, permissions, created_at, updated_at)
                             SELECT ?, ?, '/', ?, 'list,write,rename', ?, ?
                             WHERE EXISTS (SELECT 1 FROM users WHERE id = ? AND managed_by = 'xshipping' AND fencing_revision = ?)"
                                .to_string(),
                            vec![
                                HranaArg::uuid_blob(&rule_id)?,
                                uid_blob.clone(),
                                HranaArg::text(&s3_prefix),
                                HranaArg::int(now),
                                HranaArg::int(now),
                                uid_blob.clone(),
                                HranaArg::int(input.fencing_revision),
                            ],
                        ),
                        (
                            "SELECT fencing_revision FROM users WHERE id = ? LIMIT 1".to_string(),
                            vec![uid_blob],
                        ),
                        ("COMMIT".to_string(), vec![]),
                    ],
                    true,
                )
                .await;

            let results = match tx_res {
                Ok(r) => r,
                Err(e)
                    if e.to_string()
                        .contains("UNIQUE constraint failed: users.username") =>
                {
                    return Ok(UpsertManagedUserOutcome::UsernameConflict);
                }
                Err(e) => return Err(e),
            };

            let update_affected = results[1].1;
            if update_affected == 0 {
                let rev = results[4]
                    .0
                    .first()
                    .map(|r| col_i64(r, "fencing_revision"))
                    .unwrap_or(current_rev);
                return Ok(UpsertManagedUserOutcome::StaleRevision {
                    current_fencing_revision: rev,
                });
            }

            if results[3].1 == 0 {
                return Err(anyhow!(
                    "atomic managed user upsert updated users row but inserted 0 path_rules"
                ));
            }

            Ok(UpsertManagedUserOutcome::Upserted {
                user_id,
                username: input.username.clone(),
                fencing_revision: input.fencing_revision,
            })
        } else {
            if !by_name_rows.is_empty() {
                return Ok(UpsertManagedUserOutcome::UsernameConflict);
            }

            let user_id = Uuid::now_v7().to_string();
            let rule_id = Uuid::now_v7().to_string();
            let pw_arg = if input.clear_password {
                HranaArg::Null
            } else {
                match &input.password_hash {
                    Some(h) => HranaArg::text(h.clone()),
                    None => HranaArg::Null,
                }
            };

            let tx_res = self
                .pipeline_exec(
                    vec![
                        ("BEGIN IMMEDIATE".to_string(), vec![]),
                        (
                            "INSERT INTO users
                             (id, username, enabled, allowed_protocols, password_hash, ssh_public_keys, allowed_ips, note,
                              managed_by, managed_env, external_binding_id, fencing_revision, created_at, updated_at)
                             VALUES (?, ?, ?, 'sftp,ftps', ?, ?, ?, ?, 'xshipping', ?, ?, ?, ?, ?)"
                                .to_string(),
                            vec![
                                HranaArg::uuid_blob(&user_id)?,
                                HranaArg::text(&input.username),
                                HranaArg::int(if input.enabled { 1 } else { 0 }),
                                pw_arg,
                                HranaArg::text(&input.ssh_public_keys),
                                HranaArg::text(&input.allowed_ips),
                                HranaArg::text(&input.note),
                                HranaArg::text(&input.managed_env),
                                HranaArg::text(&input.external_binding_id),
                                HranaArg::int(input.fencing_revision),
                                HranaArg::int(now),
                                HranaArg::int(now),
                            ],
                        ),
                        (
                            "INSERT INTO path_rules (id, user_id, virtual_path, s3_prefix, permissions, created_at, updated_at)
                             VALUES (?, ?, '/', ?, 'list,write,rename', ?, ?)"
                                .to_string(),
                            vec![
                                HranaArg::uuid_blob(&rule_id)?,
                                HranaArg::uuid_blob(&user_id)?,
                                HranaArg::text(&s3_prefix),
                                HranaArg::int(now),
                                HranaArg::int(now),
                            ],
                        ),
                        ("COMMIT".to_string(), vec![]),
                    ],
                    true,
                )
                .await;

            match tx_res {
                Ok(_) => {}
                Err(e)
                    if e.to_string()
                        .contains("UNIQUE constraint failed: users.username") =>
                {
                    return Ok(UpsertManagedUserOutcome::UsernameConflict);
                }
                Err(e) => return Err(e),
            }

            Ok(UpsertManagedUserOutcome::Upserted {
                user_id,
                username: input.username.clone(),
                fencing_revision: input.fencing_revision,
            })
        }
    }

    pub async fn list_enabled_routes_for_user(&self, user_id: &str) -> Result<Vec<DeliveryRoute>> {
        let (rows, _) = self
            .query(
                "SELECT id, name, source_path_prefix, filename_glob, target_id, target_subpath
                 FROM delivery_routes
                 WHERE enabled = 1 AND (source_user_id = ? OR source_user_id IS NULL)",
                vec![HranaArg::uuid_blob(user_id)?],
                true,
            )
            .await?;

        Ok(rows
            .iter()
            .map(|r| DeliveryRoute {
                id: col_str(r, "id"),
                name: col_str(r, "name"),
                source_path_prefix: col_str(r, "source_path_prefix"),
                filename_glob: col_str(r, "filename_glob"),
                target_id: col_str(r, "target_id"),
                target_subpath: col_str(r, "target_subpath"),
            })
            .collect())
    }

    pub async fn enqueue_delivery_job(
        &self,
        route_id: Option<String>,
        target_id: &str,
        source_s3_key: &str,
        remote_filename: &str,
        remote_subpath: &str,
    ) -> Result<String> {
        let id = Uuid::now_v7().to_string();
        let now = Utc::now().timestamp_millis();
        self.query(
            "INSERT INTO delivery_jobs
             (id, route_id, target_id, source_s3_key, remote_filename, remote_subpath, status, retry_count, max_retries, next_retry_at, last_error, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, 5, ?, '', ?, ?)",
            vec![
                HranaArg::uuid_blob(&id)?,
                HranaArg::opt_uuid_blob(route_id.as_deref())?,
                HranaArg::uuid_blob(target_id)?,
                HranaArg::text(source_s3_key),
                HranaArg::text(remote_filename),
                HranaArg::text(remote_subpath),
                HranaArg::int(now),
                HranaArg::int(now),
                HranaArg::int(now),
            ],
            true,
        )
        .await?;
        Ok(id)
    }

    pub async fn reset_stale_running_jobs(&self, stale_after_ms: i64) -> Result<u64> {
        let now = Utc::now().timestamp_millis();
        let cutoff = now - stale_after_ms.max(0);
        let (_, affected) = self
            .query(
                "UPDATE delivery_jobs
                 SET status = 'pending', next_retry_at = ?, updated_at = ?
                 WHERE status = 'running' AND updated_at < ?",
                vec![
                    HranaArg::int(now),
                    HranaArg::int(now),
                    HranaArg::int(cutoff),
                ],
                true,
            )
            .await?;
        Ok(affected)
    }

    pub async fn touch_running_job(
        &self,
        job_id: &str,
        expected_updated_at: i64,
        new_updated_at: i64,
    ) -> Result<bool> {
        let (_, affected) = self
            .query(
                "UPDATE delivery_jobs SET updated_at = ? WHERE id = ? AND status = 'running' AND updated_at = ?",
                vec![
                    HranaArg::int(new_updated_at),
                    HranaArg::uuid_blob(job_id)?,
                    HranaArg::int(expected_updated_at),
                ],
                true,
            )
            .await?;
        Ok(affected == 1)
    }

    pub async fn claim_due_jobs(&self, limit: i64) -> Result<Vec<DeliveryJob>> {
        let now = Utc::now().timestamp_millis();
        let (rows, _) = self
            .query(
                "SELECT id, target_id, source_s3_key, remote_filename, remote_subpath, retry_count, max_retries, updated_at
                 FROM delivery_jobs
                 WHERE status = 'pending' AND next_retry_at <= ?
                 ORDER BY next_retry_at ASC
                 LIMIT ?",
                vec![HranaArg::int(now), HranaArg::int(limit)],
                true,
            )
            .await?;

        let mut claimed = Vec::new();
        for r in rows {
            let id = col_str(&r, "id");
            let prev_updated_at = col_i64(&r, "updated_at");
            let lease_ts = Utc::now().timestamp_millis().max(prev_updated_at + 1);
            let id_arg = match HranaArg::uuid_blob(&id) {
                Ok(a) => a,
                Err(e) => {
                    tracing::error!(job_id = %id, error = %e, "invalid delivery_jobs UUID while claiming; skipping");
                    continue;
                }
            };
            let affected = match self
                .query(
                    "UPDATE delivery_jobs SET status = 'running', updated_at = ? WHERE id = ? AND status = 'pending'",
                    vec![HranaArg::int(lease_ts), id_arg],
                    true,
                )
                .await
            {
                Ok((_, affected)) => affected,
                Err(e) => {
                    tracing::error!(
                        job_id = %id,
                        claimed_so_far = claimed.len(),
                        error = %e,
                        "failed to claim delivery job; returning already-claimed jobs"
                    );
                    break;
                }
            };
            if affected == 1 {
                claimed.push(DeliveryJob {
                    id,
                    target_id: col_str(&r, "target_id"),
                    source_s3_key: col_str(&r, "source_s3_key"),
                    remote_filename: col_str(&r, "remote_filename"),
                    remote_subpath: col_str(&r, "remote_subpath"),
                    retry_count: col_i64(&r, "retry_count"),
                    max_retries: col_i64(&r, "max_retries"),
                    lease_updated_at: lease_ts,
                });
            }
        }
        Ok(claimed)
    }

    pub async fn get_delivery_target(&self, target_id: &str) -> Result<Option<DeliveryTarget>> {
        let canonical_target_id = Uuid::parse_str(target_id.trim())
            .with_context(|| format!("invalid delivery target UUID: {target_id}"))?
            .to_string();
        let (rows, _) = self
            .query(
                "SELECT name, protocol, host, port, username, password, ssh_private_key, ssh_host_key_fingerprint, remote_dir, use_temp_suffix, enabled
                 FROM delivery_targets WHERE id = ? LIMIT 1",
                vec![HranaArg::uuid_blob(&canonical_target_id)?],
                true,
            )
            .await?;

        let Some(r) = rows.first() else {
            return Ok(None);
        };

        let proto = Protocol::parse(&col_str(r, "protocol")).unwrap_or(Protocol::Sftp);
        let password_aad = format!("delivery_targets:{canonical_target_id}:password");
        let ssh_key_aad = format!("delivery_targets:{canonical_target_id}:ssh_private_key");
        let password = self.decrypt_target_secret(
            col_opt_str(r, "password").filter(|s| !s.is_empty()),
            &password_aad,
        )?;
        let ssh_private_key = self.decrypt_target_secret(
            col_opt_str(r, "ssh_private_key").filter(|s| !s.is_empty()),
            &ssh_key_aad,
        )?;

        Ok(Some(DeliveryTarget {
            name: col_str(r, "name"),
            protocol: proto,
            host: col_str(r, "host"),
            port: col_i64(r, "port") as u16,
            username: col_str(r, "username"),
            password,
            ssh_private_key,
            ssh_host_key_fingerprint: col_str(r, "ssh_host_key_fingerprint"),
            remote_dir: col_str(r, "remote_dir"),
            use_temp_suffix: col_i64(r, "use_temp_suffix") != 0,
            enabled: col_i64(r, "enabled") != 0,
        }))
    }

    pub async fn mark_job_success(&self, job_id: &str, expected_updated_at: i64) -> Result<bool> {
        let now = Utc::now().timestamp_millis().max(expected_updated_at + 1);
        let (_, affected) = self
            .query(
                "UPDATE delivery_jobs SET status = 'success', last_error = '', updated_at = ?, finished_at = ? WHERE id = ? AND status = 'running' AND updated_at = ?",
                vec![
                    HranaArg::int(now),
                    HranaArg::int(now),
                    HranaArg::uuid_blob(job_id)?,
                    HranaArg::int(expected_updated_at),
                ],
                true,
            )
            .await?;
        Ok(affected == 1)
    }

    pub async fn mark_job_retry_or_failed(
        &self,
        job_id: &str,
        expected_updated_at: i64,
        retry_count: i64,
        max_retries: i64,
        err_msg: &str,
    ) -> Result<bool> {
        let now = Utc::now().timestamp_millis().max(expected_updated_at + 1);
        let next_retry = retry_count + 1;
        let (_, affected) = if next_retry >= max_retries {
            self.query(
                "UPDATE delivery_jobs SET status = 'failed', retry_count = ?, last_error = ?, updated_at = ?, finished_at = ? WHERE id = ? AND status = 'running' AND updated_at = ?",
                vec![
                    HranaArg::int(next_retry),
                    HranaArg::text(err_msg),
                    HranaArg::int(now),
                    HranaArg::int(now),
                    HranaArg::uuid_blob(job_id)?,
                    HranaArg::int(expected_updated_at),
                ],
                true,
            )
            .await?
        } else {
            let delay_secs = match next_retry {
                1 => 10,
                2 => 60,
                3 => 300,
                4 => 1800,
                _ => 3600,
            };
            let next_at = now + delay_secs * 1000;
            self.query(
                "UPDATE delivery_jobs SET status = 'pending', retry_count = ?, next_retry_at = ?, last_error = ?, updated_at = ? WHERE id = ? AND status = 'running' AND updated_at = ?",
                vec![
                    HranaArg::int(next_retry),
                    HranaArg::int(next_at),
                    HranaArg::text(err_msg),
                    HranaArg::int(now),
                    HranaArg::uuid_blob(job_id)?,
                    HranaArg::int(expected_updated_at),
                ],
                true,
            )
            .await?
        };
        Ok(affected == 1)
    }

    // ---------------- Pull Schedules ----------------

    pub async fn claim_due_pull_schedules(&self, limit: i64) -> Result<Vec<PullSchedule>> {
        let now = Utc::now().timestamp_millis();
        let effective_limit = limit.max(1);
        let (rows, _) = self
            .query(
                "SELECT id, name, target_id, remote_dir, filename_glob, s3_prefix, interval_secs, delete_after_pull
                 FROM pull_schedules
                 WHERE enabled = 1 AND next_run_at <= ?
                 ORDER BY next_run_at ASC LIMIT ?",
                vec![HranaArg::int(now), HranaArg::int(effective_limit)],
                true,
            )
            .await?;

        let mut claimed = Vec::new();
        for r in &rows {
            let id = col_str(r, "id");
            let interval_secs = col_i64(r, "interval_secs").max(30);
            let lease_until = now + interval_secs.max(960) * 1000;
            let id_arg = match HranaArg::uuid_blob(&id) {
                Ok(a) => a,
                Err(e) => {
                    tracing::error!(schedule_id = %id, error = %e, "invalid pull_schedules UUID while claiming; skipping");
                    continue;
                }
            };
            let affected = match self
                .query(
                    "UPDATE pull_schedules
                     SET next_run_at = ?, updated_at = ?
                     WHERE id = ? AND enabled = 1 AND next_run_at <= ?",
                    vec![
                        HranaArg::int(lease_until),
                        HranaArg::int(now),
                        id_arg,
                        HranaArg::int(now),
                    ],
                    true,
                )
                .await
            {
                Ok((_, affected)) => affected,
                Err(e) => {
                    tracing::error!(
                        schedule_id = %id,
                        claimed_so_far = claimed.len(),
                        error = %e,
                        "failed to claim pull schedule; returning already-claimed schedules"
                    );
                    break;
                }
            };
            if affected == 1 {
                claimed.push(PullSchedule {
                    id,
                    name: col_str(r, "name"),
                    target_id: col_str(r, "target_id"),
                    remote_dir: col_str(r, "remote_dir"),
                    filename_glob: col_str(r, "filename_glob"),
                    s3_prefix: col_str(r, "s3_prefix"),
                    interval_secs,
                    delete_after_pull: col_i64(r, "delete_after_pull") != 0,
                    claimed_lease_until: lease_until,
                });
            }
        }
        Ok(claimed)
    }

    pub async fn has_pulled_file(
        &self,
        schedule_id: &str,
        remote_path: &str,
        size_bytes: u64,
    ) -> Result<bool> {
        let (rows, _) = self
            .query(
                "SELECT 1 AS hit FROM pull_history WHERE schedule_id = ? AND remote_path = ? AND size_bytes = ? LIMIT 1",
                vec![
                    HranaArg::uuid_blob(schedule_id)?,
                    HranaArg::text(remote_path),
                    HranaArg::int(size_bytes as i64),
                ],
                true,
            )
            .await?;
        Ok(!rows.is_empty())
    }

    pub async fn record_pulled_file(
        &self,
        schedule_id: &str,
        remote_path: &str,
        size_bytes: u64,
        s3_key: &str,
    ) -> Result<()> {
        let id = Uuid::now_v7().to_string();
        let now = Utc::now().timestamp_millis();
        self.query(
            "INSERT OR IGNORE INTO pull_history (id, schedule_id, remote_path, size_bytes, s3_key, pulled_at)
             VALUES (?, ?, ?, ?, ?, ?)",
            vec![
                HranaArg::uuid_blob(&id)?,
                HranaArg::uuid_blob(schedule_id)?,
                HranaArg::text(remote_path),
                HranaArg::int(size_bytes as i64),
                HranaArg::text(s3_key),
                HranaArg::int(now),
            ],
            true,
        )
        .await?;
        Ok(())
    }

    pub async fn mark_pull_schedule_result(
        &self,
        schedule_id: &str,
        claimed_lease_until: i64,
        interval_secs: i64,
        last_error: &str,
    ) -> Result<()> {
        let now = Utc::now().timestamp_millis();
        let next_run = now + interval_secs.max(30) * 1000;
        self.query(
            "UPDATE pull_schedules SET last_run_at = ?, next_run_at = CASE WHEN next_run_at = ? THEN ? ELSE next_run_at END, last_error = ?, updated_at = ? WHERE id = ?",
            vec![
                HranaArg::int(now),
                HranaArg::int(claimed_lease_until),
                HranaArg::int(next_run),
                HranaArg::text(last_error),
                HranaArg::int(now),
                HranaArg::uuid_blob(schedule_id)?,
            ],
            true,
        )
        .await?;
        Ok(())
    }

    // ---------------- IP Bans ----------------

    pub async fn list_active_ip_bans(&self) -> Result<Vec<IpBanRecord>> {
        let now = Utc::now().timestamp_millis();
        let (rows, _) = self
            .query(
                "SELECT ip, fail_count, strike_level, banned_until
                 FROM ip_bans
                 WHERE banned_until = -1 OR banned_until > ?",
                vec![HranaArg::int(now)],
                true,
            )
            .await?;

        Ok(rows
            .iter()
            .map(|r| IpBanRecord {
                ip: col_str(r, "ip"),
                fail_count: col_i64(r, "fail_count"),
                strike_level: col_i64(r, "strike_level"),
                banned_until: col_i64(r, "banned_until"),
            })
            .collect())
    }

    pub async fn upsert_ip_ban(
        &self,
        ip: &str,
        fail_count: i64,
        strike_level: i64,
        banned_until: i64,
        reason: &str,
    ) -> Result<()> {
        let id = Uuid::now_v7().to_string();
        let now = Utc::now().timestamp_millis();
        self.query(
            "INSERT INTO ip_bans (id, ip, fail_count, strike_level, banned_until, reason, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(ip) DO UPDATE SET
               fail_count = excluded.fail_count,
               strike_level = excluded.strike_level,
               banned_until = CASE WHEN ip_bans.banned_until = -1 THEN -1 ELSE excluded.banned_until END,
               reason = excluded.reason,
               updated_at = excluded.updated_at",
            vec![
                HranaArg::uuid_blob(&id)?,
                HranaArg::text(ip),
                HranaArg::int(fail_count),
                HranaArg::int(strike_level),
                HranaArg::int(banned_until),
                HranaArg::text(reason),
                HranaArg::int(now),
                HranaArg::int(now),
            ],
            true,
        )
        .await?;
        Ok(())
    }

    // ---------------- Secrets & Maintenance ----------------

    pub async fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let (rows, _) = self
            .query(
                "SELECT value FROM gateway_settings WHERE key = ? LIMIT 1",
                vec![HranaArg::text(key)],
                true,
            )
            .await?;
        Ok(rows.first().map(|r| col_str(r, "value")))
    }

    pub async fn get_encrypted_secret(
        &self,
        key: &str,
        master_key_hex: &str,
    ) -> Result<Option<String>> {
        let (rows, _) = self
            .query(
                "SELECT ciphertext FROM app_secrets WHERE key = ? LIMIT 1",
                vec![HranaArg::text(key)],
                true,
            )
            .await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let ct = col_str(row, "ciphertext");
        let aad = format!("app_secrets:{key}");
        let plaintext = decrypt_aes256gcm_scoped(&ct, master_key_hex, &aad, true)?;
        Ok(Some(plaintext))
    }

    pub async fn prune_old_audit_logs(&self, retain_days: i64) -> Result<u64> {
        let cutoff = Utc::now().timestamp_millis() - retain_days * 86_400_000;
        let (_, affected) = self
            .query(
                "DELETE FROM audit_logs WHERE created_at < ?",
                vec![HranaArg::int(cutoff)],
                true,
            )
            .await?;
        Ok(affected)
    }

    pub async fn write_audit(&self, ev: AuditEvent) {
        let id = Uuid::now_v7().to_string();
        let Ok(id_arg) = HranaArg::uuid_blob(&id) else {
            return;
        };
        let now = Utc::now().timestamp_millis();
        let res = self
            .query(
                "INSERT INTO audit_logs (id, protocol, username, action, path, size_bytes, status, detail, remote_ip, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                vec![
                    id_arg,
                    HranaArg::text(&ev.protocol),
                    HranaArg::text(&ev.username),
                    HranaArg::text(&ev.action),
                    HranaArg::text(&ev.path),
                    HranaArg::int(ev.size_bytes as i64),
                    HranaArg::text(&ev.status),
                    HranaArg::text(&ev.detail),
                    HranaArg::text(&ev.remote_ip),
                    HranaArg::int(now),
                ],
                true,
            )
            .await;
        if let Err(e) = res {
            tracing::warn!(error = %e, "failed to write audit log to xsqld");
        }
    }
}

pub fn decrypt_aes256gcm_scoped(
    encoded: &str,
    master_key_hex: &str,
    aad: &str,
    allow_legacy: bool,
) -> Result<String> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    let (is_v2, rest) = if let Some(rest) = encoded.strip_prefix("aes256gcm2$") {
        (true, rest)
    } else if let Some(rest) = encoded.strip_prefix("aes256gcm$") {
        if !allow_legacy {
            return Err(anyhow!(
                "legacy unscoped secret format rejected; re-save target credentials in Admin Console to upgrade to AAD-bound encryption"
            ));
        }
        tracing::warn!(
            aad = %aad,
            "decrypting legacy unscoped aes256gcm$ secret; re-save in Admin Console to upgrade to AAD-bound aes256gcm2$ encryption"
        );
        (false, rest)
    } else {
        return Err(anyhow!("unsupported secret cipher format"));
    };

    let parts: Vec<&str> = rest.split('$').collect();
    if parts.len() != 2 {
        return Err(anyhow!("malformed aes256gcm payload"));
    }
    let key_bytes = hex::decode(master_key_hex.trim()).context("invalid APP_MASTER_KEY hex")?;
    if key_bytes.len() != 32 {
        return Err(anyhow!("APP_MASTER_KEY must be 32 bytes (64 hex chars)"));
    }
    let nonce_bytes = B64_NO_PAD
        .decode(parts[0].trim_end_matches('='))
        .context("invalid nonce base64")?;
    let ct_bytes = B64_NO_PAD
        .decode(parts[1].trim_end_matches('='))
        .context("invalid ciphertext base64")?;
    if nonce_bytes.len() != 12 {
        return Err(anyhow!("invalid AES-256-GCM nonce length"));
    }

    let cipher =
        Aes256Gcm::new_from_slice(&key_bytes).map_err(|e| anyhow!("invalid AES key: {e}"))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let pt = if is_v2 {
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct_bytes.as_ref(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                anyhow!(
                    "AES-256-GCM decryption failed (wrong APP_MASTER_KEY, mismatched AAD scope, or corrupted data)"
                )
            })?
    } else {
        cipher.decrypt(nonce, ct_bytes.as_ref()).map_err(|_| {
            anyhow!("AES-256-GCM decryption failed (wrong APP_MASTER_KEY or corrupted data)")
        })?
    };
    String::from_utf8(pt).context("decrypted secret is not valid UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn encrypt_v2(plaintext: &str, key_hex: &str, aad: &str, pad_b64: bool) -> String {
        let key_bytes = hex::decode(key_hex).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key_bytes).unwrap();
        let nonce_bytes = [7u8; 12];
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        if pad_b64 {
            format!("aes256gcm2${}${}", B64.encode(nonce_bytes), B64.encode(ct))
        } else {
            format!(
                "aes256gcm2${}${}",
                B64_NO_PAD.encode(nonce_bytes),
                B64_NO_PAD.encode(ct)
            )
        }
    }

    fn encrypt_legacy(plaintext: &str, key_hex: &str) -> String {
        let key_bytes = hex::decode(key_hex).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key_bytes).unwrap();
        let nonce_bytes = [9u8; 12];
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher.encrypt(nonce, plaintext.as_bytes()).unwrap();
        format!("aes256gcm${}${}", B64.encode(nonce_bytes), B64.encode(ct))
    }

    #[test]
    fn test_aes256gcm2_decrypts_with_matching_aad() {
        let aad = "delivery_targets:01950000-0000-7000-8000-000000000001:password";
        for padded in [true, false] {
            let ct = encrypt_v2("super-secret-password", TEST_KEY_HEX, aad, padded);
            let pt = decrypt_aes256gcm_scoped(&ct, TEST_KEY_HEX, aad, false).unwrap();
            assert_eq!(pt, "super-secret-password");
        }

        let secret_aad = "app_secrets:s3_credentials";
        let secret_ct = encrypt_v2("{\"access_key\":\"abc\"}", TEST_KEY_HEX, secret_aad, true);
        let secret_pt =
            decrypt_aes256gcm_scoped(&secret_ct, TEST_KEY_HEX, secret_aad, true).unwrap();
        assert_eq!(secret_pt, "{\"access_key\":\"abc\"}");
    }

    #[test]
    fn test_aes256gcm2_rejects_wrong_table_row_or_column_aad() {
        let app_ct = encrypt_v2(
            "s3-secret-json",
            TEST_KEY_HEX,
            "app_secrets:s3_credentials",
            true,
        );
        // Cross-table replay into delivery_targets must fail
        assert!(decrypt_aes256gcm_scoped(
            &app_ct,
            TEST_KEY_HEX,
            "delivery_targets:01950000-0000-7000-8000-000000000001:password",
            false
        )
        .is_err());

        let target_ct = encrypt_v2(
            "target-pw",
            TEST_KEY_HEX,
            "delivery_targets:01950000-0000-7000-8000-000000000001:password",
            true,
        );
        // Wrong row ID must fail
        assert!(decrypt_aes256gcm_scoped(
            &target_ct,
            TEST_KEY_HEX,
            "delivery_targets:01950000-0000-7000-8000-000000000002:password",
            false
        )
        .is_err());
        // Wrong column must fail
        assert!(decrypt_aes256gcm_scoped(
            &target_ct,
            TEST_KEY_HEX,
            "delivery_targets:01950000-0000-7000-8000-000000000001:ssh_private_key",
            false
        )
        .is_err());
        // Wrong app_secrets key must fail
        assert!(
            decrypt_aes256gcm_scoped(&app_ct, TEST_KEY_HEX, "app_secrets:admin_auth", true)
                .is_err()
        );
    }

    #[test]
    fn test_legacy_aes256gcm_rejected_when_disallowed_and_accepted_when_allowed() {
        let legacy_ct = encrypt_legacy("legacy-secret-value", TEST_KEY_HEX);

        let err = decrypt_aes256gcm_scoped(
            &legacy_ct,
            TEST_KEY_HEX,
            "delivery_targets:01950000-0000-7000-8000-000000000001:password",
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("legacy unscoped secret format rejected"),
            "unexpected error: {err}"
        );

        let pt =
            decrypt_aes256gcm_scoped(&legacy_ct, TEST_KEY_HEX, "app_secrets:s3_credentials", true)
                .unwrap();
        assert_eq!(pt, "legacy-secret-value");
    }

    #[tokio::test]
    async fn test_xsqld_client_retries_sqlite_busy_and_locked() {
        use axum::{routing::post, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_c = attempts.clone();
        let app = Router::new().route(
            "/v2/pipeline",
            post(move || {
                let c = attempts_c.clone();
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Json(serde_json::json!({
                            "results": [{
                                "type": "error",
                                "error": {"message": "SQLITE_BUSY: database is locked"}
                            }]
                        }))
                    } else if n == 1 {
                        Json(serde_json::json!({
                            "results": [{
                                "type": "error",
                                "error": {"message": "SQLITE_LOCKED: database table is locked"}
                            }]
                        }))
                    } else {
                        Json(serde_json::json!({
                            "results": [{
                                "type": "ok",
                                "response": {
                                    "result": {
                                        "cols": [{"name": "ok"}],
                                        "rows": [[{"type": "integer", "value": "1"}]],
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

        let client = XsqldClient::new(&format!("http://{addr}"), "k", None).unwrap();
        let (rows, _) = client.query("SELECT 1 AS ok", vec![], true).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        srv.abort();
    }

    #[tokio::test]
    async fn test_upsert_xshipping_managed_user_rejects_older_fencing_revision() {
        use axum::{routing::post, Json, Router};

        let existing_uid = Uuid::now_v7();
        let uid_b64 = B64.encode(existing_uid.as_bytes());
        let app = Router::new().route(
            "/v2/pipeline",
            post(move |Json(req): Json<serde_json::Value>| {
                let uid_b64 = uid_b64.clone();
                async move {
                    let sql = req["requests"][0]["stmt"]["sql"]
                        .as_str()
                        .unwrap_or_default();
                    if sql.contains("WHERE managed_by = 'xshipping'") {
                        Json(serde_json::json!({
                            "results": [{
                                "type": "ok",
                                "response": {
                                    "result": {
                                        "cols": [
                                            {"name": "id"},
                                            {"name": "username"},
                                            {"name": "fencing_revision"},
                                            {"name": "password_hash"}
                                        ],
                                        "rows": [[
                                            {"type": "blob", "base64": uid_b64},
                                            {"type": "text", "value": "xs_stg_yodel"},
                                            {"type": "integer", "value": "5"},
                                            {"type": "null"}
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

        let client = XsqldClient::new(&format!("http://{addr}"), "k", None).unwrap();
        let out = client
            .upsert_xshipping_managed_user(&ManagedUserUpsertInput {
                managed_env: "staging".into(),
                api_env: "test".into(),
                external_binding_id: "bind_1".into(),
                username: "xs_stg_yodel".into(),
                fencing_revision: 4, // older than current 5
                enabled: true,
                password_hash: None,
                clear_password: false,
                ssh_public_keys: String::new(),
                allowed_ips: String::new(),
                note: "test".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            out,
            UpsertManagedUserOutcome::StaleRevision {
                current_fencing_revision: 5
            }
        );

        srv.abort();
    }

    #[tokio::test]
    async fn test_upsert_xshipping_managed_user_atomic_tx_clear_password_and_concurrent_stale() {
        use axum::{routing::post, Json, Router};
        use std::sync::{Arc, Mutex};

        let existing_uid = Uuid::now_v7();
        let uid_b64 = B64.encode(existing_uid.as_bytes());
        let recorded_pipelines: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_c = recorded_pipelines.clone();
        let stale_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stale_c = stale_mode.clone();

        let app = Router::new().route(
            "/v2/pipeline",
            post(move |Json(req): Json<serde_json::Value>| {
                let uid_b64 = uid_b64.clone();
                let rec = rec_c.clone();
                let stale = stale_c.clone();
                async move {
                    let reqs = req["requests"].as_array().cloned().unwrap_or_default();
                    let sqls: Vec<String> = reqs
                        .iter()
                        .filter_map(|r| r.get("stmt")?.get("sql")?.as_str().map(String::from))
                        .collect();
                    rec.lock().unwrap().push(sqls.clone());

                    let first = sqls.first().map(String::as_str).unwrap_or("");
                    if first.contains("WHERE managed_by = 'xshipping'") {
                        return Json(serde_json::json!({
                            "results": [{
                                "type": "ok",
                                "response": {
                                    "result": {
                                        "cols": [
                                            {"name": "id"},
                                            {"name": "username"},
                                            {"name": "fencing_revision"},
                                            {"name": "password_hash"}
                                        ],
                                        "rows": [[
                                            {"type": "blob", "base64": uid_b64},
                                            {"type": "text", "value": "xs_stg_yodel"},
                                            {"type": "integer", "value": "5"},
                                            {"type": "text", "value": "pbkdf2_sha256$100000$old$hash"}
                                        ]],
                                        "affected_row_count": 0
                                    }
                                }
                            }]
                        }));
                    }
                    if first == "BEGIN IMMEDIATE" {
                        let is_stale = stale.load(std::sync::atomic::Ordering::Acquire);
                        let (upd_aff, ins_aff, cur_rev) = if is_stale {
                            (0, 0, "9")
                        } else {
                            (1, 1, "6")
                        };
                        return Json(serde_json::json!({
                            "results": [
                                {"type": "ok", "response": {"result": {"cols": [], "rows": [], "affected_row_count": 0}}},
                                {"type": "ok", "response": {"result": {"cols": [], "rows": [], "affected_row_count": upd_aff}}},
                                {"type": "ok", "response": {"result": {"cols": [], "rows": [], "affected_row_count": upd_aff}}},
                                {"type": "ok", "response": {"result": {"cols": [], "rows": [], "affected_row_count": ins_aff}}},
                                {"type": "ok", "response": {"result": {
                                    "cols": [{"name": "fencing_revision"}],
                                    "rows": [[{"type": "integer", "value": cur_rev}]],
                                    "affected_row_count": 0
                                }}},
                                {"type": "ok", "response": {"result": {"cols": [], "rows": [], "affected_row_count": 0}}}
                            ]
                        }));
                    }
                    Json(serde_json::json!({
                        "results": [{
                            "type": "ok",
                            "response": {
                                "result": {"cols": [], "rows": [], "affected_row_count": 0}
                            }
                        }]
                    }))
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = XsqldClient::new(&format!("http://{addr}"), "k", None).unwrap();

        // 1. clear_password=true executes ONE atomic BEGIN IMMEDIATE pipeline setting password_hash = NULL
        let out = client
            .upsert_xshipping_managed_user(&ManagedUserUpsertInput {
                managed_env: "staging".into(),
                api_env: "test".into(),
                external_binding_id: "bind_1".into(),
                username: "xs_stg_yodel".into(),
                fencing_revision: 6,
                enabled: true,
                password_hash: None,
                clear_password: true,
                ssh_public_keys: "ssh-ed25519 AAAA".into(),
                allowed_ips: String::new(),
                note: "clear pw".into(),
            })
            .await
            .unwrap();
        assert!(matches!(
            out,
            UpsertManagedUserOutcome::Upserted {
                fencing_revision: 6,
                ..
            }
        ));
        {
            let pipes = recorded_pipelines.lock().unwrap();
            let tx = pipes.last().unwrap();
            assert_eq!(tx.len(), 6);
            assert_eq!(tx[0], "BEGIN IMMEDIATE");
            assert!(tx[1].contains("password_hash = NULL"));
            assert!(
                tx[2].contains("DELETE FROM path_rules") && tx[2].contains("fencing_revision = ?")
            );
            assert!(
                tx[3].contains("INSERT INTO path_rules") && tx[3].contains("fencing_revision = ?")
            );
            assert_eq!(tx[5], "COMMIT");
        }

        // 2. password_hash=None & clear_password=false preserves existing password_hash (omits password_hash from SET)
        let out2 = client
            .upsert_xshipping_managed_user(&ManagedUserUpsertInput {
                managed_env: "staging".into(),
                api_env: "test".into(),
                external_binding_id: "bind_1".into(),
                username: "xs_stg_yodel".into(),
                fencing_revision: 6,
                enabled: true,
                password_hash: None,
                clear_password: false,
                ssh_public_keys: String::new(),
                allowed_ips: String::new(),
                note: "keep pw".into(),
            })
            .await
            .unwrap();
        assert!(matches!(out2, UpsertManagedUserOutcome::Upserted { .. }));
        {
            let pipes = recorded_pipelines.lock().unwrap();
            let tx = pipes.last().unwrap();
            assert!(!tx[1].contains("password_hash"));
        }

        // 3. Concurrent stale revision (UPDATE affects 0 rows) returns StaleRevision cleanly
        stale_mode.store(true, std::sync::atomic::Ordering::Release);
        let out3 = client
            .upsert_xshipping_managed_user(&ManagedUserUpsertInput {
                managed_env: "staging".into(),
                api_env: "test".into(),
                external_binding_id: "bind_1".into(),
                username: "xs_stg_yodel".into(),
                fencing_revision: 6,
                enabled: true,
                password_hash: Some("pbkdf2_sha256$100000$new$hash".into()),
                clear_password: false,
                ssh_public_keys: String::new(),
                allowed_ips: String::new(),
                note: "stale race".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            out3,
            UpsertManagedUserOutcome::StaleRevision {
                current_fencing_revision: 9
            }
        );

        srv.abort();
    }
}
