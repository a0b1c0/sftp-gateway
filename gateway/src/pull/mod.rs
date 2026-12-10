use crate::auth::acl::normalize_s3_prefix;
use crate::db::models::{AuditEvent, Protocol, PullSchedule};
use crate::db::XsqldClient;
use crate::delivery::{ftp_client, sftp_client};
use anyhow::{anyhow, Result};
use opendal::Operator;
use std::time::{Duration, Instant};

pub async fn run_pull_and_maintenance_worker(db: XsqldClient, op: Operator) {
    tracing::info!("starting pull scheduler & 90-day audit retention worker");
    let mut last_prune = Instant::now() - Duration::from_secs(86_400);

    loop {
        match db.list_due_pull_schedules().await {
            Ok(schedules) => {
                for sched in schedules {
                    let res = execute_pull(&db, &op, &sched).await;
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
                                .mark_pull_schedule_result(&sched.id, sched.interval_secs, "")
                                .await
                            {
                                tracing::error!(error = %e, "failed to update pull schedule");
                            }
                        }
                        Err(err) => {
                            let msg = format!("{err:#}");
                            tracing::warn!(schedule = %sched.name, error = %msg, "pull schedule failed");
                            let _ = db
                                .mark_pull_schedule_result(&sched.id, sched.interval_secs, &msg)
                                .await;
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
                tracing::error!(error = %e, "failed to query due pull_schedules");
            }
        }

        // Daily audit log retention (keep last 90 days)
        if last_prune.elapsed() >= Duration::from_secs(86_400) {
            last_prune = Instant::now();
            match db.prune_old_audit_logs(90).await {
                Ok(n) if n > 0 => tracing::info!(pruned = n, "pruned audit_logs older than 90 days"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "failed to prune old audit_logs"),
            }
        }

        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

async fn execute_pull(db: &XsqldClient, op: &Operator, sched: &PullSchedule) -> Result<usize> {
    let target = db
        .get_delivery_target(&sched.target_id)
        .await?
        .ok_or_else(|| anyhow!("pull target '{}' not found", sched.target_id))?;

    if !target.enabled {
        return Err(anyhow!("pull target '{}' is disabled", target.name));
    }

    let files = match target.protocol {
        Protocol::Sftp => {
            sftp_client::pull_sftp_files(
                &target,
                &sched.remote_dir,
                &sched.filename_glob,
                sched.delete_after_pull,
                |remote_path, size| {
                    let db_c = db.clone();
                    let sid = sched.id.clone();
                    async move { db_c.has_pulled_file(&sid, &remote_path, size).await.unwrap_or(false) }
                },
            )
            .await?
        }
        Protocol::Ftp | Protocol::Ftps => {
            ftp_client::pull_ftp_files(
                &target,
                &sched.remote_dir,
                &sched.filename_glob,
                sched.delete_after_pull,
                |remote_path, size| {
                    let db_c = db.clone();
                    let sid = sched.id.clone();
                    async move { db_c.has_pulled_file(&sid, &remote_path, size).await.unwrap_or(false) }
                },
            )
            .await?
        }
    };

    let prefix = normalize_s3_prefix(&sched.s3_prefix);
    let mut pulled = 0usize;
    for item in files {
        let s3_key = format!("{prefix}{}", item.filename);
        let size = item.data.len() as u64;
        op.write(&s3_key, item.data).await?;
        db.record_pulled_file(&sched.id, &item.remote_path, size, &s3_key)
            .await?;
        db.write_audit(AuditEvent {
            protocol: "pull".to_string(),
            username: target.name.clone(),
            action: "pull".to_string(),
            path: format!("{} -> {}", item.remote_path, s3_key),
            size_bytes: size,
            status: "ok".to_string(),
            detail: format!("schedule={}", sched.name),
            remote_ip: String::new(),
        })
        .await;
        pulled += 1;
    }

    Ok(pulled)
}
