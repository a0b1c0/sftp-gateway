pub mod ftp_client;
pub mod sftp_client;

use crate::config::DeliveryConfig;
use crate::db::models::{AuditEvent, DeliveryJob, Protocol};
use crate::db::XsqldClient;
use anyhow::{anyhow, Result};
use opendal::Operator;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};

pub async fn run_delivery_worker(
    cfg: DeliveryConfig,
    db: XsqldClient,
    op: Operator,
    notify: Arc<Notify>,
) {
    if let Ok(reset_count) = db.reset_stale_running_jobs().await {
        if reset_count > 0 {
            tracing::info!(reset_count, "reset stale running delivery jobs on startup");
        }
    }

    let sem = Arc::new(Semaphore::new(cfg.max_concurrency.max(1)));
    let poll = Duration::from_secs(cfg.poll_interval_secs.max(3));
    tracing::info!(
        poll_secs = cfg.poll_interval_secs,
        max_concurrency = cfg.max_concurrency,
        "starting delivery worker"
    );

    loop {
        let available = sem.available_permits() as i64;
        if available > 0 {
            match db.claim_due_jobs(available).await {
                Ok(jobs) => {
                    for job in jobs {
                        let permit = match sem.clone().acquire_owned().await {
                            Ok(p) => p,
                            Err(_) => break,
                        };
                        let db_c = db.clone();
                        let op_c = op.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            process_job(db_c, op_c, job).await;
                        });
                    }
                }
                Err(e) => {
                    tracing::error!(error = %e, "failed to poll delivery_jobs from xsqld");
                }
            }
        }

        tokio::select! {
            _ = notify.notified() => {}
            _ = tokio::time::sleep(poll) => {}
        }
    }
}

async fn process_job(db: XsqldClient, op: Operator, job: DeliveryJob) {
    let result = execute_job(&db, &op, &job).await;
    match result {
        Ok((target_name, size)) => {
            if let Err(e) = db.mark_job_success(&job.id).await {
                tracing::error!(job_id = %job.id, error = %e, "failed to mark delivery job success");
            }
            db.write_audit(AuditEvent {
                protocol: "delivery".to_string(),
                username: target_name,
                action: "deliver".to_string(),
                path: format!("{} -> {}", job.source_s3_key, job.remote_filename),
                size_bytes: size,
                status: "ok".to_string(),
                detail: format!("job_id={}", job.id),
                remote_ip: String::new(),
            })
            .await;
            tracing::info!(job_id = %job.id, key = %job.source_s3_key, "delivery job succeeded");
        }
        Err(err) => {
            let msg = format!("{err:#}");
            tracing::warn!(
                job_id = %job.id,
                retry = job.retry_count + 1,
                max_retries = job.max_retries,
                error = %msg,
                "delivery job failed"
            );
            if let Err(e) = db
                .mark_job_retry_or_failed(&job.id, job.retry_count, job.max_retries, &msg)
                .await
            {
                tracing::error!(job_id = %job.id, error = %e, "failed to update delivery job failure");
            }
            db.write_audit(AuditEvent {
                protocol: "delivery".to_string(),
                username: job.target_id.clone(),
                action: "deliver".to_string(),
                path: job.source_s3_key.clone(),
                size_bytes: 0,
                status: "error".to_string(),
                detail: msg,
                remote_ip: String::new(),
            })
            .await;
        }
    }
}

async fn execute_job(db: &XsqldClient, op: &Operator, job: &DeliveryJob) -> Result<(String, u64)> {
    use tokio_util::compat::FuturesAsyncReadCompatExt;

    let target = db
        .get_delivery_target(&job.target_id)
        .await?
        .ok_or_else(|| anyhow!("delivery target '{}' not found", job.target_id))?;

    if !target.enabled {
        return Err(anyhow!("delivery target '{}' is disabled", target.name));
    }

    let meta = op.stat(&job.source_s3_key).await?;
    let size = meta.content_length();
    let reader = op
        .reader(&job.source_s3_key)
        .await?
        .into_futures_async_read(0..size)
        .await?
        .compat();

    match target.protocol {
        Protocol::Sftp => {
            sftp_client::push_sftp(&target, &job.remote_subpath, &job.remote_filename, reader)
                .await?;
        }
        Protocol::Ftp | Protocol::Ftps => {
            ftp_client::push_ftp(&target, &job.remote_subpath, &job.remote_filename, reader)
                .await?;
        }
    }

    Ok((target.name, size))
}
