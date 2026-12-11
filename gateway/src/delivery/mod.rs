pub mod archive;
pub mod ftp_client;
pub mod net_guard;
pub mod sftp_client;
pub mod xshipping_types;

use crate::config::DeliveryConfig;
use crate::db::models::{AuditEvent, DeliveryJob, Protocol};
use crate::db::XsqldClient;
use crate::delivery::net_guard::OutboundPolicy;
use anyhow::{anyhow, Result};
use chrono::Utc;
use opendal::Operator;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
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
    let lease_ts = Arc::new(AtomicI64::new(job.lease_updated_at));
    let lease_lost = Arc::new(Notify::new());
    let lease_lost_flag = Arc::new(AtomicBool::new(false));
    let hb_stop = Arc::new(Notify::new());

    let hb_db = db.clone();
    let hb_job_id = job.id.clone();
    let hb_lease_ts = lease_ts.clone();
    let hb_lease_lost = lease_lost.clone();
    let hb_lease_lost_flag = lease_lost_flag.clone();
    let hb_stop_c = hb_stop.clone();
    let mut heartbeat = tokio::spawn(async move {
        let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
        interval.tick().await; // skip immediate tick right after claim
        loop {
            tokio::select! {
                biased;
                _ = hb_stop_c.notified() => break,
                _ = interval.tick() => {}
            }
            let cur = hb_lease_ts.load(Ordering::Acquire);
            let next_ts = Utc::now().timestamp_millis().max(cur + 1);
            match hb_db.touch_running_job(&hb_job_id, cur, next_ts).await {
                Ok(true) => {
                    hb_lease_ts.store(next_ts, Ordering::Release);
                }
                Ok(false) => {
                    tracing::error!(
                        job_id = %hb_job_id,
                        expected_updated_at = cur,
                        "lost delivery job lease during heartbeat; cancelling in-flight delivery"
                    );
                    hb_lease_lost_flag.store(true, Ordering::Release);
                    hb_lease_lost.notify_one();
                    break;
                }
                Err(e) => {
                    tracing::warn!(
                        job_id = %hb_job_id,
                        error = %e,
                        "failed to renew running delivery job heartbeat"
                    );
                }
            }
        }
    });

    enum ExecOutcome {
        Completed(Result<(String, u64)>),
        TimedOut,
        LeaseLost,
    }

    let outcome = tokio::select! {
        biased;
        _ = lease_lost.notified() => ExecOutcome::LeaseLost,
        res = execute_job(&db, &op, &policy, &job) => ExecOutcome::Completed(res),
        _ = tokio::time::sleep(DELIVERY_JOB_TIMEOUT) => ExecOutcome::TimedOut,
    };

    hb_stop.notify_one();
    if tokio::time::timeout(Duration::from_secs(5), &mut heartbeat)
        .await
        .is_err()
    {
        heartbeat.abort();
    }

    if matches!(outcome, ExecOutcome::LeaseLost) || lease_lost_flag.load(Ordering::Acquire) {
        tracing::error!(
            job_id = %job.id,
            "delivery job cancelled because lease was lost; skipping DB status update"
        );
        return;
    }

    let expected_ts = lease_ts.load(Ordering::Acquire);
    let result = match outcome {
        ExecOutcome::Completed(res) => res,
        ExecOutcome::TimedOut => Err(anyhow!(
            "delivery job timed out after {} seconds",
            DELIVERY_JOB_TIMEOUT.as_secs()
        )),
        ExecOutcome::LeaseLost => unreachable!(),
    };

    match result {
        Ok((target_name, size)) => {
            let mut marked = false;
            let mut last_err = None;
            for (attempt, delay_secs) in [0u64, 1, 2, 4, 8].into_iter().enumerate() {
                if delay_secs > 0 {
                    tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                }
                match db.mark_job_success(&job.id, expected_ts).await {
                    Ok(true) => {
                        marked = true;
                        last_err = None;
                        break;
                    }
                    Ok(false) => {
                        tracing::warn!(
                            job_id = %job.id,
                            expected_updated_at = expected_ts,
                            "delivery job lease lost or state changed before marking success; skipping overwrite"
                        );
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
                    "failed to mark delivery job success after 5 attempts"
                );
            }
            if marked {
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
            let mut marked = false;
            let mut last_err = None;
            for (attempt, delay_secs) in [0u64, 1, 2, 4, 8].into_iter().enumerate() {
                if delay_secs > 0 {
                    tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                }
                match db
                    .mark_job_retry_or_failed(
                        &job.id,
                        expected_ts,
                        job.retry_count,
                        job.max_retries,
                        &msg,
                    )
                    .await
                {
                    Ok(true) => {
                        marked = true;
                        last_err = None;
                        break;
                    }
                    Ok(false) => {
                        tracing::warn!(
                            job_id = %job.id,
                            expected_updated_at = expected_ts,
                            "delivery job lease lost or state changed before recording failure; skipping overwrite"
                        );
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
                    "failed to update delivery job failure after 5 attempts"
                );
            }
            if marked {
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
}

pub(crate) fn validate_manual_delivery_source_key(raw: &str) -> Result<()> {
    if raw.contains('\\') || raw.chars().any(|c| c.is_control()) {
        return Err(anyhow!(
            "invalid source_s3_key '{}': contains backslash or control characters",
            raw
        ));
    }
    if raw.trim().split('/').any(|seg| seg == "..") {
        return Err(anyhow!(
            "invalid source_s3_key '{}': path traversal is forbidden",
            raw
        ));
    }
    let norm = crate::auth::acl::normalize_s3_prefix(raw);
    if norm.is_empty() {
        return Err(anyhow!("invalid source_s3_key: empty"));
    }
    if crate::auth::acl::is_reserved_xshipping_s3_prefix(&norm) {
        return Err(anyhow!(
            "source_s3_key '{}' falls in reserved xshipping/ namespace and is forbidden for manual delivery",
            raw
        ));
    }
    Ok(())
}

async fn execute_job(
    db: &XsqldClient,
    op: &Operator,
    policy: &OutboundPolicy,
    job: &DeliveryJob,
) -> Result<(String, u64)> {
    use tokio_util::compat::FuturesAsyncReadCompatExt;

    validate_manual_delivery_source_key(&job.source_s3_key)?;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_manual_delivery_rejects_reserved_xshipping_s3_key() {
        for bad in [
            "xshipping",
            "xshipping/",
            "/xshipping/prod/live/bind_1/inbox/ack.xml",
            "XShipping/staging/test/bind_1/archive/a.xml",
            "partners/../xshipping/a.xml",
            "partners\\a.xml",
            "",
            "/",
        ] {
            assert!(
                validate_manual_delivery_source_key(bad).is_err(),
                "expected source_s3_key {:?} to be rejected",
                bad
            );
        }
        assert!(validate_manual_delivery_source_key("partners/a/order.csv").is_ok());
        assert!(validate_manual_delivery_source_key("xshipping_other/order.csv").is_ok());
    }
}
