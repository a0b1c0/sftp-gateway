pub mod ftp_client;
pub mod net_guard;
pub mod sftp_client;

use crate::config::DeliveryConfig;
use crate::db::models::{AuditEvent, DeliveryJob, Protocol};
use crate::db::XsqldClient;
use crate::delivery::net_guard::OutboundPolicy;
use anyhow::{anyhow, Result};
use opendal::Operator;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore};

const STALE_RUNNING_MS: i64 = 600_000;
const STALE_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);
const DELIVERY_JOB_TIMEOUT: Duration = Duration::from_secs(30 * 60);

pub async fn run_delivery_worker(
    cfg: DeliveryConfig,
    db: XsqldClient,
    op: Operator,
    notify: Arc<Notify>,
) {
    match db.reset_stale_running_jobs(STALE_RUNNING_MS).await {
        Ok(reset_count) if reset_count > 0 => {
            tracing::info!(reset_count, "reset stale running delivery jobs on startup");
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(error = %e, "failed to reset stale running delivery jobs on startup");
        }
    }

    let policy = Arc::new(OutboundPolicy::from(&cfg));
    let sem = Arc::new(Semaphore::new(cfg.max_concurrency.max(1)));
    let poll = Duration::from_secs(cfg.poll_interval_secs.max(3));
    let mut last_stale_sweep = Instant::now();

    tracing::info!(
        poll_secs = cfg.poll_interval_secs,
        max_concurrency = cfg.max_concurrency,
        allow_private_targets = policy.allow_private_targets,
        allow_unverified_sftp_host_key = policy.allow_unverified_sftp_host_key,
        "starting delivery worker"
    );

    loop {
        if last_stale_sweep.elapsed() >= STALE_SWEEP_INTERVAL {
            last_stale_sweep = Instant::now();
            match db.reset_stale_running_jobs(STALE_RUNNING_MS).await {
                Ok(reset_count) if reset_count > 0 => {
                    tracing::warn!(reset_count, "reset stale running delivery jobs");
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "failed periodic stale running delivery job sweep");
                }
            }
        }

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
                        let policy_c = policy.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            process_job(db_c, op_c, policy_c, job).await;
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

async fn process_job(
    db: XsqldClient,
    op: Operator,
    policy: Arc<OutboundPolicy>,
    job: DeliveryJob,
) {
    let hb_db = db.clone();
    let hb_job_id = job.id.clone();
    let heartbeat = tokio::spawn(async move {
        let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
        interval.tick().await; // skip immediate tick right after claim
        loop {
            interval.tick().await;
            if let Err(e) = hb_db.touch_running_job(&hb_job_id).await {
                tracing::warn!(
                    job_id = %hb_job_id,
                    error = %e,
                    "failed to renew running delivery job heartbeat"
                );
            }
        }
    });

    let result = match tokio::time::timeout(
        DELIVERY_JOB_TIMEOUT,
        execute_job(&db, &op, &policy, &job),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => Err(anyhow!(
            "delivery job timed out after {} seconds",
            DELIVERY_JOB_TIMEOUT.as_secs()
        )),
    };
    heartbeat.abort();

    match result {
        Ok((target_name, size)) => {
            let mut last_err = None;
            for (attempt, delay_secs) in [0u64, 1, 2].into_iter().enumerate() {
                if delay_secs > 0 {
                    tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                }
                match db.mark_job_success(&job.id).await {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(
                            job_id = %job.id,
                            attempt = attempt + 1,
                            error = %e,
                            "transient error marking delivery job success"
                        );
                        last_err = Some(e);
                    }
                }
            }
            if let Some(e) = last_err {
                tracing::error!(
                    job_id = %job.id,
                    error = %e,
                    "failed to mark delivery job success after 3 attempts"
                );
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
            let mut last_err = None;
            for (attempt, delay_secs) in [0u64, 1, 2].into_iter().enumerate() {
                if delay_secs > 0 {
                    tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                }
                match db
                    .mark_job_retry_or_failed(&job.id, job.retry_count, job.max_retries, &msg)
                    .await
                {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(
                            job_id = %job.id,
                            attempt = attempt + 1,
                            error = %e,
                            "transient error updating delivery job failure"
                        );
                        last_err = Some(e);
                    }
                }
            }
            if let Some(e) = last_err {
                tracing::error!(
                    job_id = %job.id,
                    error = %e,
                    "failed to update delivery job failure after 3 attempts"
                );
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

async fn execute_job(
    db: &XsqldClient,
    op: &Operator,
    policy: &OutboundPolicy,
    job: &DeliveryJob,
) -> Result<(String, u64)> {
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
            sftp_client::push_sftp(
                &target,
                policy,
                &job.remote_subpath,
                &job.remote_filename,
                reader,
            )
            .await?;
        }
        Protocol::Ftp | Protocol::Ftps => {
            ftp_client::push_ftp(
                &target,
                policy,
                &job.remote_subpath,
                &job.remote_filename,
                reader,
            )
            .await?;
        }
    }

    Ok((target.name, size))
}
