use crate::auth::acl::{is_reserved_xshipping_s3_prefix, normalize_s3_prefix};
use crate::config::DeliveryConfig;
use crate::db::models::{AuditEvent, Protocol, PullSchedule};
use crate::db::XsqldClient;
use crate::delivery::net_guard::OutboundPolicy;
use crate::delivery::{ftp_client, sftp_client};
use anyhow::{anyhow, Result};
use opendal::Operator;
use std::time::{Duration, Instant};

const PULL_EXECUTION_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const AUDIT_PRUNE_INTERVAL: Duration = Duration::from_secs(86_400);

pub async fn run_pull_and_maintenance_worker(cfg: DeliveryConfig, db: XsqldClient, op: Operator) {
    let policy = OutboundPolicy::from(&cfg);
    tracing::info!(
        allow_private_targets = policy.allow_private_targets,
        allow_unverified_sftp_host_key = policy.allow_unverified_sftp_host_key,
        "starting pull scheduler & 90-day audit retention worker"
    );

    // Run daily 90-day audit log pruning in an independent task so slow/hung pulls never starve it,
    // and use Option<Instant> to avoid Instant subtraction underflow on Linux systems with <24h uptime.
    let prune_db = db.clone();
    tokio::spawn(async move {
        let mut last_prune: Option<Instant> = None;
        loop {
            let should_prune = match last_prune {
                None => true,
                Some(t) => t.elapsed() >= AUDIT_PRUNE_INTERVAL,
            };
            if should_prune {
                last_prune = Some(Instant::now());
                match prune_db.prune_old_audit_logs(90).await {
                    Ok(n) if n > 0 => {
                        tracing::info!(pruned = n, "pruned audit_logs older than 90 days");
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to prune old audit_logs");
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });

    loop {
        let mut claimed_any = false;
        match db.claim_due_pull_schedules(1).await {
            Ok(schedules) => {
                claimed_any = !schedules.is_empty();
                for sched in schedules {
                    let res = match tokio::time::timeout(
                        PULL_EXECUTION_TIMEOUT,
                        execute_pull(&db, &op, &policy, &sched),
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => Err(anyhow!(
                            "pull schedule '{}' timed out after {} seconds",
                            sched.name,
                            PULL_EXECUTION_TIMEOUT.as_secs()
                        )),
                    };
                    match res {
                        Ok(pulled_count) => {
                            if pulled_count > 0 {
                                tracing::info!(
                                    schedule = %sched.name,
                                    pulled_count,
                                    "pull schedule completed"
                                );
                            }
                            if let Err(e) = db
                                .mark_pull_schedule_result(
                                    &sched.id,
                                    sched.claimed_lease_until,
                                    sched.interval_secs,
                                    "",
                                )
                                .await
                            {
                                tracing::error!(error = %e, "failed to update pull schedule");
                            }
                        }
                        Err(err) => {
                            let msg = format!("{err:#}");
                            tracing::warn!(
                                schedule = %sched.name,
                                error = %msg,
                                "pull schedule failed"
                            );
                            if let Err(e) = db
                                .mark_pull_schedule_result(
                                    &sched.id,
                                    sched.claimed_lease_until,
                                    sched.interval_secs,
                                    &msg,
                                )
                                .await
                            {
                                tracing::error!(
                                    schedule = %sched.name,
                                    error = %e,
                                    "failed to record pull schedule error"
                                );
                            }
                            db.write_audit(AuditEvent {
                                protocol: "pull".to_string(),
                                username: sched.name.clone(),
                                action: "pull".to_string(),
                                path: sched.remote_dir.clone(),
                                size_bytes: 0,
                                status: "error".to_string(),
                                detail: msg,
                                remote_ip: String::new(),
                            })
                            .await;
                        }
                    }
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to claim due pull_schedules");
            }
        }

        if !claimed_any {
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    }
}

pub(crate) fn validate_pull_s3_prefix(raw: &str, schedule_name: &str) -> Result<String> {
    if raw.contains('\\') || raw.chars().any(|c| c.is_control()) {
        return Err(anyhow!(
            "invalid s3_prefix '{}' for pull schedule '{}'",
            raw,
            schedule_name
        ));
    }
    let prefix = normalize_s3_prefix(raw);
    if prefix.is_empty() || prefix.split('/').any(|seg| seg == "..") {
        return Err(anyhow!(
            "invalid s3_prefix '{}' for pull schedule '{}'",
            raw,
            schedule_name
        ));
    }
    if is_reserved_xshipping_s3_prefix(&prefix) {
        return Err(anyhow!(
            "s3_prefix '{}' is in reserved xshipping/ namespace for pull schedule '{}'",
            raw,
            schedule_name
        ));
    }
    Ok(prefix)
}

async fn execute_pull(
    db: &XsqldClient,
    op: &Operator,
    policy: &OutboundPolicy,
    sched: &PullSchedule,
) -> Result<usize> {
    let prefix = validate_pull_s3_prefix(&sched.s3_prefix, &sched.name)?;

    let target = db
        .get_delivery_target(&sched.target_id)
        .await?
        .ok_or_else(|| anyhow!("pull target '{}' not found", sched.target_id))?;

    if !target.enabled {
        return Err(anyhow!("pull target '{}' is disabled", target.name));
    }

    let target_name = target.name.clone();
    let sched_id = sched.id.clone();
    let sched_name = sched.name.clone();

    let pulled = match target.protocol {
        Protocol::Sftp => {
            sftp_client::pull_sftp_files(
                &target,
                policy,
                &sched.remote_dir,
                &sched.filename_glob,
                &prefix,
                sched.delete_after_pull,
                op,
                |remote_path, size| {
                    let db_c = db.clone();
                    let sid = sched_id.clone();
                    async move { db_c.has_pulled_file(&sid, &remote_path, size).await }
                },
                |item| {
                    let db_c = db.clone();
                    let sid = sched_id.clone();
                    let sname = sched_name.clone();
                    let tname = target_name.clone();
                    async move {
                        db_c.record_pulled_file(
                            &sid,
                            &item.remote_path,
                            item.size_bytes,
                            &item.s3_key,
                        )
                        .await?;
                        db_c.write_audit(AuditEvent {
                            protocol: "pull".to_string(),
                            username: tname,
                            action: "pull".to_string(),
                            path: format!("{} -> {}", item.remote_path, item.s3_key),
                            size_bytes: item.size_bytes,
                            status: "ok".to_string(),
                            detail: format!("schedule={sname}"),
                            remote_ip: String::new(),
                        })
                        .await;
                        Ok(())
                    }
                },
            )
            .await?
        }
        Protocol::Ftp | Protocol::Ftps => {
            ftp_client::pull_ftp_files(
                &target,
                policy,
                &sched.remote_dir,
                &sched.filename_glob,
                &prefix,
                sched.delete_after_pull,
                op,
                |remote_path, size| {
                    let db_c = db.clone();
                    let sid = sched_id.clone();
                    async move { db_c.has_pulled_file(&sid, &remote_path, size).await }
                },
                |item| {
                    let db_c = db.clone();
                    let sid = sched_id.clone();
                    let sname = sched_name.clone();
                    let tname = target_name.clone();
                    async move {
                        db_c.record_pulled_file(
                            &sid,
                            &item.remote_path,
                            item.size_bytes,
                            &item.s3_key,
                        )
                        .await?;
                        db_c.write_audit(AuditEvent {
                            protocol: "pull".to_string(),
                            username: tname,
                            action: "pull".to_string(),
                            path: format!("{} -> {}", item.remote_path, item.s3_key),
                            size_bytes: item.size_bytes,
                            status: "ok".to_string(),
                            detail: format!("schedule={sname}"),
                            remote_ip: String::new(),
                        })
                        .await;
                        Ok(())
                    }
                },
            )
            .await?
        }
    };

    Ok(pulled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pull_schedule_rejects_reserved_xshipping_s3_prefix() {
        for bad in [
            "xshipping",
            "xshipping/",
            "/xshipping/prod/live/bind_1/inbox",
            "XShipping/staging/test",
            "partners/../other",
            "partners\\a",
            "",
        ] {
            assert!(
                validate_pull_s3_prefix(bad, "sched1").is_err(),
                "expected pull s3_prefix {:?} to be rejected",
                bad
            );
        }
        assert_eq!(
            validate_pull_s3_prefix("partners/a/in", "sched1").unwrap(),
            "partners/a/in/"
        );
        assert_eq!(
            validate_pull_s3_prefix("xshipping_archive/in", "sched1").unwrap(),
            "xshipping_archive/in/"
        );
    }
}
