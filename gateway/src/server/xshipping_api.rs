use crate::auth::{hash_password_pbkdf2, AuthService};
use crate::config::XshippingConfig;
use crate::db::models::AuditEvent;
use crate::db::{ManagedUserUpsertInput, UpsertManagedUserOutcome, XsqldClient};
use crate::delivery::archive::{
    decompress_gzip_bounded_with_permit, maybe_decompress_by_filename_with_permit, DecompressError,
};
use crate::delivery::ftp_client::{
    xshipping_ack_remote_ftp, xshipping_pull_ack_ftp, xshipping_push_ftp,
};
use crate::delivery::net_guard::{
    canonical_ip, normalize_host_for_allowlist, parse_host_port_allowlist, parse_proxy_host_port,
    resolve_and_validate_strict_ssrf,
};
use crate::delivery::sftp_client::{
    fingerprint_matches_any, xshipping_ack_remote_sftp, xshipping_pull_ack_sftp,
    xshipping_push_sftp,
};
use crate::delivery::xshipping_types::{
    guess_content_type, is_ignorable_remote_ack_filename, validate_manifest_filename,
    validate_manifest_remote_dir, OutboundAckRemoteReply, OutboundConnCreds, OutboundPullAckReply,
    OutboundPushOptions, OutboundPushReply, SeenRemoteFile, DEFAULT_PULL_ACK_MAX_AGE_SECS,
    MAX_ACK_PLAINTEXT_BYTES, MAX_HARD_OUTBOUND_TIMEOUT_MS, MAX_OUTBOUND_PLAINTEXT_BYTES,
    MAX_PULL_ACK_MAX_AGE_SECS, MIN_PULL_ACK_MAX_AGE_SECS, XSHIPPING_CONNECT_STEP_TIMEOUT,
};
use crate::server::reload::{CloseAfterReply, ConnectionOverloaded};
use crate::storage::vfs::XqueuedHealthHandle;
use anyhow::{anyhow, Result};
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, RETRY_AFTER,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Version};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use chrono::{DateTime, Utc};
use futures::{StreamExt, TryStreamExt};
use ipnet::IpNet;
use opendal::{EntryMode, Operator};
use russh::keys::PublicKey;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::compat::FuturesAsyncReadCompatExt;
use zeroize::Zeroize;

const MIN_RING_TOKEN_LEN: usize = 16;
const MAX_META_BYTES: usize = 64 * 1024;
const MAX_FRAMED_BODY_BYTES: usize = MAX_OUTBOUND_PLAINTEXT_BYTES + MAX_META_BYTES + 4;
const MAX_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_INBOUND_RAW_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_CPU_HEAVY_CONCURRENCY: usize = 2;
const CPU_SEM_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_OUTBOUND_TRANSFER_BUDGET: Duration = Duration::from_secs(3);
const STREAMING_ETAG_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_STREAMING_ETAG_BYTES: u64 = 64 * 1024 * 1024;
const CONTROL_PLANE_PROD_CONCURRENCY: usize = 16;
const CONTROL_PLANE_STAGING_CONCURRENCY: usize = 8;
const SANDBOX_DNS_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuntimeEnv {
    Staging,
    Prod,
}

impl RuntimeEnv {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuntimeEnv::Staging => "staging",
            RuntimeEnv::Prod => "prod",
        }
    }

    pub fn required_username_prefix(&self) -> &'static str {
        match self {
            RuntimeEnv::Staging => "xs_stg_",
            RuntimeEnv::Prod => "xs_prd_",
        }
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

#[derive(Default)]
struct KeyRing {
    hashes: Vec<[u8; 32]>,
}

impl KeyRing {
    fn from_tokens(label: &str, primary: Option<&str>, next: Option<&str>) -> Result<Self> {
        let mut hashes = Vec::new();
        for (slot, raw_opt) in [("primary", primary), ("next", next)] {
            if let Some(raw) = raw_opt {
                let mut trimmed = raw.trim().to_string();
                if !trimmed.is_empty() {
                    if trimmed.len() < MIN_RING_TOKEN_LEN {
                        trimmed.zeroize();
                        return Err(anyhow!(
                            "{label} {slot} token must be at least {MIN_RING_TOKEN_LEN} characters"
                        ));
                    }
                    hashes.push(sha256_bytes(trimmed.as_bytes()));
                    trimmed.zeroize();
                }
            }
        }
        Ok(Self { hashes })
    }

    fn matches(&self, candidate_hash: &[u8; 32]) -> bool {
        let mut hit = false;
        for expected in &self.hashes {
            if ct_eq_32(candidate_hash, expected) {
                hit = true;
            }
        }
        hit
    }

    fn intersects(&self, other: &Self) -> bool {
        for a in &self.hashes {
            for b in &other.hashes {
                if ct_eq_32(a, b) {
                    return true;
                }
            }
        }
        false
    }
}

/// Lock-free RAII working-set memory budget protecting constrained small-RAM hosts
/// (e.g. 848 MiB RAM with systemd `MemoryHigh=300M / MemoryMax=384M`).
pub struct GlobalMemoryBudget {
    used: AtomicUsize,
    limit: usize,
}

pub struct MemoryBudgetGuard {
    budget: Arc<GlobalMemoryBudget>,
    bytes: usize,
}

impl Drop for MemoryBudgetGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

impl GlobalMemoryBudget {
    pub fn new(limit_bytes: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit: limit_bytes.max(1024 * 1024),
        }
    }

    pub fn try_reserve(self: &Arc<Self>, bytes: usize) -> Option<MemoryBudgetGuard> {
        if bytes == 0 {
            return Some(MemoryBudgetGuard {
                budget: self.clone(),
                bytes: 0,
            });
        }
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(bytes)?;
            if next > self.limit {
                return None;
            }
            match self
                .used
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(MemoryBudgetGuard {
                        budget: self.clone(),
                        bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    pub fn limit_bytes(&self) -> usize {
        self.limit
    }
}

struct GuardedBody<G> {
    inner: Body,
    _guard: G,
}

impl<G: Send + Sync + Unpin + 'static> hyper::body::Body for GuardedBody<G> {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

fn attach_body_guard<G: Send + Sync + Unpin + 'static>(resp: Response, guard: G) -> Response {
    let (parts, body) = resp.into_parts();
    Response::from_parts(
        parts,
        Body::new(GuardedBody {
            inner: body,
            _guard: guard,
        }),
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct XshippingRuntimeSnapshot {
    pub staging_enabled: bool,
    pub prod_enabled: bool,
    pub memory_used_bytes: usize,
    pub memory_budget_bytes: usize,
    pub prod_in_use: usize,
    pub prod_capacity: usize,
    pub staging_in_use: usize,
    pub staging_capacity: usize,
    pub prod_ctrl_in_use: usize,
    pub prod_ctrl_capacity: usize,
    pub staging_ctrl_in_use: usize,
    pub staging_ctrl_capacity: usize,
    pub cpu_in_use: usize,
    pub cpu_capacity: usize,
    pub self_ips_count: usize,
    pub self_host_key_fingerprints: Vec<String>,
    pub self_tls_cert_guard: bool,
    pub sandbox_hosts_count: usize,
    pub plaintext_ftp_allowlist_count: usize,
    pub egress_proxy_allowlist_count: usize,
}

const XSHIPPING_AUDIT_MAX_INFLIGHT: usize = 16;
const XSHIPPING_AUDIT_TIMEOUT: Duration = Duration::from_secs(3);

fn sanitize_audit_segment(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

#[derive(Clone, Copy, Debug)]
struct XshippingAdmissionContext {
    runtime_env: RuntimeEnv,
    t0: Instant,
}

pub struct XshippingApiState {
    staging_ring: KeyRing,
    prod_ring: KeyRing,
    sandbox_hosts: BTreeSet<(String, u16)>,
    plaintext_ftp_allowlist: BTreeSet<(String, u16)>,
    egress_proxy_allowlist: BTreeSet<(String, u16)>,
    self_host_key_fingerprints: BTreeSet<String>,
    self_tls_cert_sha256: BTreeSet<String>,
    self_ips: BTreeSet<IpAddr>,
    /// Heavy data-plane pools (`outbound/push`, `outbound/pull-ack`, `inbound/files GET`).
    prod_sem: Arc<Semaphore>,
    prod_capacity: usize,
    staging_sem: Arc<Semaphore>,
    staging_capacity: usize,
    /// Lightweight control-plane pools (`inbound/accounts`, `ack`, `quarantine`, `stale-files`, `ack-remote`)
    /// isolated from slow 35s outbound transfers so control & ACK traffic is never starved.
    prod_ctrl_sem: Arc<Semaphore>,
    staging_ctrl_sem: Arc<Semaphore>,
    cpu_sem: Arc<Semaphore>,
    cpu_sem_timeout: Duration,
    memory_budget: Arc<GlobalMemoryBudget>,
    ready: Arc<AtomicBool>,
    max_concurrency_per_account: usize,
    account_sems: Mutex<HashMap<[u8; 32], Arc<Semaphore>>>,
    sandbox_ip_cache: Mutex<HashMap<(String, u16), (Instant, Vec<IpAddr>)>>,
    audit_sem: Arc<Semaphore>,
    db: XsqldClient,
    auth: AuthService,
    op: Operator,
    xqueued_health: XqueuedHealthHandle,
}

impl XshippingApiState {
    pub fn from_config(
        cfg: &XshippingConfig,
        db: XsqldClient,
        auth: AuthService,
        op: Operator,
    ) -> Result<Self> {
        let staging_ring = KeyRing::from_tokens(
            "XSHIPPING_STAGING_TOKEN",
            cfg.staging_token.as_deref(),
            cfg.staging_token_next.as_deref(),
        )?;
        let prod_ring = KeyRing::from_tokens(
            "XSHIPPING_PROD_TOKEN",
            cfg.prod_token.as_deref(),
            cfg.prod_token_next.as_deref(),
        )?;

        // Hard startup assertion (F3): StagingKeyRing ∩ ProdKeyRing == ∅ (Fail-Closed)
        if staging_ring.intersects(&prod_ring) {
            return Err(anyhow!(
                "FATAL SECURITY VIOLATION: StagingKeyRing and ProdKeyRing overlap (must be strictly disjoint)"
            ));
        }

        let sandbox_hosts = parse_host_port_allowlist(&cfg.sandbox_hosts, 22);
        let plaintext_ftp_allowlist = parse_host_port_allowlist(&cfg.plaintext_ftp_allowlist, 21);
        let egress_proxy_allowlist = parse_host_port_allowlist(&cfg.egress_proxy_allowlist, 1080);

        let prod_cap = cfg.prod_concurrency.clamp(1, 256);
        let staging_cap = cfg.staging_concurrency.clamp(1, 128);
        let acct_cap = cfg.per_account_concurrency.clamp(1, 16);
        let mem_budget_bytes = cfg.memory_budget_mib.clamp(32, 512) * 1024 * 1024;

        Ok(Self {
            staging_ring,
            prod_ring,
            sandbox_hosts,
            plaintext_ftp_allowlist,
            egress_proxy_allowlist,
            self_host_key_fingerprints: BTreeSet::new(),
            self_tls_cert_sha256: BTreeSet::new(),
            self_ips: cfg
                .self_ips
                .iter()
                .filter_map(|s| s.trim().parse::<IpAddr>().ok().map(canonical_ip))
                .collect(),
            prod_sem: Arc::new(Semaphore::new(prod_cap)),
            prod_capacity: prod_cap,
            staging_sem: Arc::new(Semaphore::new(staging_cap)),
            staging_capacity: staging_cap,
            prod_ctrl_sem: Arc::new(Semaphore::new(CONTROL_PLANE_PROD_CONCURRENCY)),
            staging_ctrl_sem: Arc::new(Semaphore::new(CONTROL_PLANE_STAGING_CONCURRENCY)),
            cpu_sem: Arc::new(Semaphore::new(MAX_CPU_HEAVY_CONCURRENCY)),
            cpu_sem_timeout: CPU_SEM_ACQUIRE_TIMEOUT,
            memory_budget: Arc::new(GlobalMemoryBudget::new(mem_budget_bytes)),
            ready: Arc::new(AtomicBool::new(true)),
            max_concurrency_per_account: acct_cap,
            account_sems: Mutex::new(HashMap::new()),
            sandbox_ip_cache: Mutex::new(HashMap::new()),
            audit_sem: Arc::new(Semaphore::new(XSHIPPING_AUDIT_MAX_INFLIGHT)),
            db,
            auth,
            op,
            xqueued_health: XqueuedHealthHandle::unconfigured(),
        })
    }

    pub fn with_ready_flag(mut self, ready: Arc<AtomicBool>) -> Self {
        self.ready = ready;
        self
    }

    pub fn with_xqueued_health(mut self, xqueued_health: XqueuedHealthHandle) -> Self {
        self.xqueued_health = xqueued_health;
        self
    }

    pub fn with_self_guard(
        mut self,
        self_host_key_fingerprints: BTreeSet<String>,
        self_ips: BTreeSet<IpAddr>,
    ) -> Self {
        self.self_host_key_fingerprints
            .extend(self_host_key_fingerprints);
        self.self_ips.extend(self_ips.into_iter().map(canonical_ip));
        self
    }

    pub fn with_self_tls_cert_guard(mut self, self_tls_cert_sha256: BTreeSet<String>) -> Self {
        self.self_tls_cert_sha256.extend(self_tls_cert_sha256);
        self
    }

    /// Bounded, timeout-capped fire-and-forget audit writer for Xshipping MFT events.
    /// Drops gracefully with a warning if all `XSHIPPING_AUDIT_MAX_INFLIGHT` slots are saturated
    /// so slow XSQLD responses can never cause unbounded task/memory pileup on 848 MiB hosts.
    fn spawn_audit(
        &self,
        actor: impl Into<String>,
        action: &str,
        path: String,
        size_bytes: u64,
        status: &str,
        detail: String,
    ) {
        let Ok(permit) = self.audit_sem.clone().try_acquire_owned() else {
            tracing::warn!(
                action = %action,
                status = %status,
                "xshipping audit queue saturated; dropping non-critical audit event"
            );
            return;
        };
        let db = self.db.clone();
        let username = sanitize_audit_segment(&actor.into(), 128);
        let action = action.to_string();
        let path = sanitize_audit_segment(&path, 512);
        let size_bytes = size_bytes.min(i64::MAX as u64);
        let status = status.to_string();
        let detail = sanitize_audit_segment(&detail, 280);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(
                XSHIPPING_AUDIT_TIMEOUT,
                db.write_audit(AuditEvent {
                    protocol: "xshipping".to_string(),
                    username,
                    action,
                    path,
                    size_bytes,
                    status,
                    detail,
                    remote_ip: String::new(),
                }),
            )
            .await;
        });
    }

    /// Unified audit logger for outbound 403 security policy blocks.
    /// Deliberately excludes `egress_proxy_url` so proxy credentials can never enter `audit_logs`.
    #[allow(clippy::too_many_arguments)]
    fn audit_policy_block(
        &self,
        runtime_env: RuntimeEnv,
        op: &str,
        protocol: &str,
        host: &str,
        port: u16,
        subpath: &str,
        size_bytes: u64,
        code: &str,
        msg: &str,
    ) {
        let clean_proto = protocol.trim().to_ascii_lowercase();
        let proto_label = if clean_proto.is_empty() {
            "unknown"
        } else {
            clean_proto.as_str()
        };
        let clean_sub = subpath.trim_start_matches('/');
        let path = if clean_sub.is_empty() {
            format!("{proto_label}://{}:{port}", host.trim())
        } else {
            format!("{proto_label}://{}:{port}/{clean_sub}", host.trim())
        };
        self.spawn_audit(
            format!("xs:{}", runtime_env.as_str()),
            "policy_block",
            path,
            size_bytes,
            "denied",
            format!("op={op}; code={code}; {msg}"),
        );
    }

    /// Zero-I/O, zero-secret runtime snapshot for `/internal/status`.
    pub fn runtime_snapshot(&self) -> XshippingRuntimeSnapshot {
        XshippingRuntimeSnapshot {
            staging_enabled: !self.staging_ring.hashes.is_empty(),
            prod_enabled: !self.prod_ring.hashes.is_empty(),
            memory_used_bytes: self.memory_budget.used_bytes(),
            memory_budget_bytes: self.memory_budget.limit_bytes(),
            prod_in_use: self
                .prod_capacity
                .saturating_sub(self.prod_sem.available_permits()),
            prod_capacity: self.prod_capacity,
            staging_in_use: self
                .staging_capacity
                .saturating_sub(self.staging_sem.available_permits()),
            staging_capacity: self.staging_capacity,
            prod_ctrl_in_use: CONTROL_PLANE_PROD_CONCURRENCY
                .saturating_sub(self.prod_ctrl_sem.available_permits()),
            prod_ctrl_capacity: CONTROL_PLANE_PROD_CONCURRENCY,
            staging_ctrl_in_use: CONTROL_PLANE_STAGING_CONCURRENCY
                .saturating_sub(self.staging_ctrl_sem.available_permits()),
            staging_ctrl_capacity: CONTROL_PLANE_STAGING_CONCURRENCY,
            cpu_in_use: MAX_CPU_HEAVY_CONCURRENCY
                .saturating_sub(self.cpu_sem.available_permits()),
            cpu_capacity: MAX_CPU_HEAVY_CONCURRENCY,
            self_ips_count: self.self_ips.len(),
            self_host_key_fingerprints: self.self_host_key_fingerprints.iter().cloned().collect(),
            self_tls_cert_guard: !self.self_tls_cert_sha256.is_empty(),
            sandbox_hosts_count: self.sandbox_hosts.len(),
            plaintext_ftp_allowlist_count: self.plaintext_ftp_allowlist.len(),
            egress_proxy_allowlist_count: self.egress_proxy_allowlist.len(),
        }
    }

    /// Server-side zero-config anti-self-loop guard:
    /// blocks outbound connections targeting this gateway's own IPs or own SSH host key fingerprint.
    pub fn check_self_loop_policy(
        &self,
        resolved_addrs: &[SocketAddr],
        declared_host_key_sha256: Option<&str>,
    ) -> std::result::Result<(), (&'static str, String)> {
        if !self.self_ips.is_empty() {
            for sa in resolved_addrs {
                let ip = canonical_ip(sa.ip());
                if self.self_ips.contains(&ip) {
                    return Err((
                        "SELF_LOOP_FORBIDDEN",
                        format!("refusing outbound connection to gateway's own IP address ({ip})"),
                    ));
                }
            }
        }
        if !self.self_host_key_fingerprints.is_empty() {
            if let Some(fp) = declared_host_key_sha256
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let self_fps: Vec<String> =
                    self.self_host_key_fingerprints.iter().cloned().collect();
                if fingerprint_matches_any(fp, &self_fps) {
                    return Err((
                        "SELF_LOOP_FORBIDDEN",
                        "refusing outbound connection matching gateway's own SSH host key fingerprint"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn self_host_key_fingerprints_vec(&self) -> Vec<String> {
        self.self_host_key_fingerprints.iter().cloned().collect()
    }

    fn self_tls_cert_sha256_vec(&self) -> Vec<String> {
        self.self_tls_cert_sha256.iter().cloned().collect()
    }

    pub fn xqueued_health(&self) -> XqueuedHealthHandle {
        self.xqueued_health.clone()
    }

    #[cfg(test)]
    pub fn with_cpu_sem_timeout(mut self, timeout: Duration) -> Self {
        self.cpu_sem_timeout = timeout;
        self
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn try_reserve_memory(&self, bytes: usize) -> Option<MemoryBudgetGuard> {
        self.memory_budget.try_reserve(bytes)
    }

    fn is_heavy_data_route(method: &Method, path: &str) -> bool {
        path == "/internal/v1/xshipping/outbound/push"
            || path == "/internal/v1/xshipping/outbound/pull-ack"
            || (*method == Method::GET && path.starts_with("/internal/v1/xshipping/inbound/files/"))
    }

    fn try_acquire_env_slot_for_path(
        &self,
        env: RuntimeEnv,
        method: &Method,
        path: &str,
    ) -> Option<OwnedSemaphorePermit> {
        let heavy = Self::is_heavy_data_route(method, path);
        match (env, heavy) {
            (RuntimeEnv::Prod, true) => self.prod_sem.clone().try_acquire_owned().ok(),
            (RuntimeEnv::Staging, true) => self.staging_sem.clone().try_acquire_owned().ok(),
            (RuntimeEnv::Prod, false) => self.prod_ctrl_sem.clone().try_acquire_owned().ok(),
            (RuntimeEnv::Staging, false) => self.staging_ctrl_sem.clone().try_acquire_owned().ok(),
        }
    }

    /// Derive `RuntimeEnv` strictly from the matched KeyRing (NEVER trust headers/body).
    pub fn authenticate_runtime_env(&self, headers: &HeaderMap) -> Option<RuntimeEnv> {
        let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
        let token = raw.strip_prefix("Bearer ")?.trim();
        if token.is_empty() {
            return None;
        }
        let candidate = sha256_bytes(token.as_bytes());
        let is_prod = self.prod_ring.matches(&candidate);
        let is_staging = self.staging_ring.matches(&candidate);
        match (is_prod, is_staging) {
            (true, false) => Some(RuntimeEnv::Prod),
            (false, true) => Some(RuntimeEnv::Staging),
            _ => None,
        }
    }

    fn try_acquire_account_slot(
        &self,
        env: RuntimeEnv,
        host: &str,
        port: u16,
        username: &str,
    ) -> Option<OwnedSemaphorePermit> {
        let key_str = format!(
            "{}:{}:{}:{}",
            env.as_str(),
            normalize_host_for_allowlist(host),
            port,
            username
        );
        let key = sha256_bytes(key_str.as_bytes());
        let sem = {
            let mut guard = self.account_sems.lock().unwrap_or_else(|p| p.into_inner());
            if guard.len() > 1024 {
                let cap = self.max_concurrency_per_account;
                guard.retain(|_, s| Arc::strong_count(s) > 1 || s.available_permits() < cap);
            }
            guard
                .entry(key)
                .or_insert_with(|| Arc::new(Semaphore::new(self.max_concurrency_per_account)))
                .clone()
        };
        sem.try_acquire_owned().ok()
    }

    /// Bidirectional sandbox_hosts enforcement (F3):
    /// - Staging MUST match `sandbox_hosts` (`403 SANDBOX_HOST_REQUIRED`)
    /// - Prod FORBIDDEN to match `sandbox_hosts` (`403 SANDBOX_HOST_FORBIDDEN_IN_PROD`)
    pub fn check_sandbox_policy(
        &self,
        env: RuntimeEnv,
        host: &str,
        port: u16,
    ) -> std::result::Result<(), (&'static str, String)> {
        let norm_host = normalize_host_for_allowlist(host);
        let in_sandbox = self.sandbox_hosts.contains(&(norm_host, port));
        match env {
            RuntimeEnv::Staging => {
                if !in_sandbox {
                    return Err((
                        "SANDBOX_HOST_REQUIRED",
                        "staging key may only connect to targets listed in sandbox_hosts"
                            .to_string(),
                    ));
                }
            }
            RuntimeEnv::Prod => {
                if in_sandbox {
                    return Err((
                        "SANDBOX_HOST_FORBIDDEN_IN_PROD",
                        "prod key is forbidden from connecting to sandbox_hosts targets"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Post-DNS sandbox_hosts enforcement for `RuntimeEnv::Prod` (M4):
    /// blocks hostname aliases that resolve to any IP literal or resolved IP in `sandbox_hosts`.
    /// Caches resolved sandbox IPs for 60s and fails closed in `prod` if a matching-port
    /// sandbox hostname cannot be resolved.
    pub async fn check_resolved_sandbox_policy(
        &self,
        env: RuntimeEnv,
        resolved_addrs: &[SocketAddr],
    ) -> std::result::Result<(), (&'static str, String)> {
        if env != RuntimeEnv::Prod || self.sandbox_hosts.is_empty() || resolved_addrs.is_empty() {
            return Ok(());
        }
        let target_ports: BTreeSet<u16> = resolved_addrs.iter().map(|a| a.port()).collect();
        let mut sandbox_endpoints: BTreeSet<(IpAddr, u16)> = BTreeSet::new();

        for (sb_host, sb_port) in &self.sandbox_hosts {
            if !target_ports.contains(sb_port) {
                continue;
            }
            if let Ok(ip) = sb_host.parse::<IpAddr>() {
                sandbox_endpoints.insert((canonical_ip(ip), *sb_port));
            } else {
                let cache_key = (sb_host.clone(), *sb_port);
                let cached = {
                    let guard = self
                        .sandbox_ip_cache
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    guard.get(&cache_key).and_then(|(ts, ips)| {
                        if ts.elapsed() < SANDBOX_DNS_CACHE_TTL && !ips.is_empty() {
                            Some(ips.clone())
                        } else {
                            None
                        }
                    })
                };
                if let Some(ips) = cached {
                    for ip in ips {
                        sandbox_endpoints.insert((ip, *sb_port));
                    }
                    continue;
                }

                match tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::net::lookup_host((sb_host.as_str(), *sb_port)),
                )
                .await
                {
                    Ok(Ok(addrs)) => {
                        let resolved: Vec<IpAddr> = addrs.map(|sa| canonical_ip(sa.ip())).collect();
                        if resolved.is_empty() {
                            return Err((
                                "SANDBOX_POLICY_UNVERIFIED",
                                format!(
                                    "sandbox_hosts hostname '{sb_host}:{sb_port}' resolved to empty set during prod safety check (fail-closed)"
                                ),
                            ));
                        }
                        for ip in &resolved {
                            sandbox_endpoints.insert((*ip, *sb_port));
                        }
                        let mut guard = self
                            .sandbox_ip_cache
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        guard.insert(cache_key, (Instant::now(), resolved));
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(
                            sandbox_host = %sb_host,
                            sandbox_port = sb_port,
                            error = %e,
                            "failed to resolve sandbox_hosts hostname during prod post-DNS check; failing closed"
                        );
                        return Err((
                            "SANDBOX_POLICY_UNVERIFIED",
                            format!(
                                "failed to resolve sandbox_hosts hostname '{sb_host}:{sb_port}' during prod safety check (fail-closed)"
                            ),
                        ));
                    }
                    Err(_) => {
                        tracing::warn!(
                            sandbox_host = %sb_host,
                            sandbox_port = sb_port,
                            "timed out resolving sandbox_hosts hostname during prod post-DNS check; failing closed"
                        );
                        return Err((
                            "SANDBOX_POLICY_UNVERIFIED",
                            format!(
                                "timed out resolving sandbox_hosts hostname '{sb_host}:{sb_port}' during prod safety check (fail-closed)"
                            ),
                        ));
                    }
                }
            }
        }

        check_resolved_addrs_against_sandbox_endpoints(env, resolved_addrs, &sandbox_endpoints)
    }

    /// Server-side SOCKS5 egress proxy allowlist (Fail-Closed).
    /// Rejects any `egress_proxy_url` unless its normalized `host:port` is explicitly listed
    /// in `XSHIPPING_EGRESS_PROXY_ALLOWLIST` / `xshipping.egress_proxy_allowlist`.
    pub fn check_egress_proxy_allowlist(
        &self,
        proxy_url: Option<&str>,
    ) -> std::result::Result<(), (&'static str, String)> {
        let Some(raw) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        let (host, port) =
            parse_proxy_host_port(raw).map_err(|msg| ("EGRESS_PROXY_INVALID", msg))?;
        let norm = normalize_host_for_allowlist(&host);
        if self.egress_proxy_allowlist.contains(&(norm, port)) {
            Ok(())
        } else {
            Err((
                "EGRESS_PROXY_FORBIDDEN",
                "egress_proxy_url is not in server egress_proxy_allowlist (fail-closed)"
                    .to_string(),
            ))
        }
    }

    /// Protocol guard (F7): only encrypted `sftp` / `ftps` allowed unless plaintext `ftp`
    /// explicitly matches server-side env `plaintext_ftp_allowlist`.
    pub fn check_outbound_protocol(
        &self,
        protocol: &str,
        host: &str,
        port: u16,
    ) -> std::result::Result<&'static str, (&'static str, String)> {
        match protocol.trim().to_ascii_lowercase().as_str() {
            "sftp" => Ok("sftp"),
            "ftps" => Ok("ftps"),
            "ftp" => {
                let norm = normalize_host_for_allowlist(host);
                if self.plaintext_ftp_allowlist.contains(&(norm, port)) {
                    Ok("ftp")
                } else {
                    Err((
                        "PLAINTEXT_FTP_FORBIDDEN",
                        "plaintext ftp is forbidden; use encrypted sftp or ftps".to_string(),
                    ))
                }
            }
            other => Err((
                "UNSUPPORTED_PROTOCOL",
                format!("unsupported outbound protocol '{other}'"),
            )),
        }
    }
}

fn route_body_cap(path: &str) -> usize {
    if path == "/internal/v1/xshipping/outbound/push" {
        MAX_FRAMED_BODY_BYTES
    } else {
        MAX_JSON_BODY_BYTES
    }
}

fn upfront_memory_reserve(path: &str, method: &Method, content_length: Option<usize>) -> usize {
    if path == "/internal/v1/xshipping/outbound/push" {
        content_length.unwrap_or(MAX_FRAMED_BODY_BYTES)
    } else if path == "/internal/v1/xshipping/outbound/pull-ack" {
        // Reserve request JSON only upfront; per-file working set & response memory are reserved dynamically
        // inside pull-ack so empty-directory polls do not pin 10 MiB.
        content_length.unwrap_or(64 * 1024).min(MAX_JSON_BODY_BYTES)
    } else if matches!(*method, Method::POST | Method::PUT | Method::PATCH) {
        content_length.unwrap_or(64 * 1024).min(MAX_JSON_BODY_BYTES)
    } else {
        // GET /inbound/files reserves exact raw + decompress working set after `stat`
        0
    }
}

fn build_retryable_503(
    path: &str,
    version: Version,
    code: &str,
    outcome: &str,
    message: &str,
    t0: Instant,
    close_conn: bool,
    close_after: Option<&CloseAfterReply>,
) -> Response {
    let mut resp = if path == "/internal/v1/xshipping/outbound/push" {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(OutboundPushReply::err(
                "before_rename",
                true,
                Some(outcome),
                code,
                message,
                t0,
            )),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "ok": false,
                "phase": "before_rename",
                "retryable": true,
                "error_code": code,
                "error_message": message,
            })),
        )
            .into_response()
    };
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("5"));
    // Strict RFC 9113 §8.2.2 compliance: NEVER attach `Connection: close` on HTTP/2 responses
    if (close_conn || close_after.is_some()) && version < Version::HTTP_2 {
        resp.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    if let Some(c) = close_after {
        c.0.notify_one();
    }
    resp
}

/// Pre-body admission control middleware for all `/internal/v1/xshipping/*` routes.
/// Enforces in strict order BEFORE reading a single byte of the request body:
/// 1. Bearer KeyRing authentication (`401 UNAUTHORIZED`);
/// 2. Draining / connection-overload guard (`503 GATEWAY_DRAINING` + `Retry-After: 5`);
/// 3. Pre-body `Content-Length` cap (`413 PAYLOAD_TOO_LARGE`);
/// 4. Dual-pool per-env concurrency permit (`503 GATEWAY_OVERLOADED` + `Retry-After: 5`);
/// 5. Lock-free RAII working-set memory budget reservation (`503 GATEWAY_OVERLOADED` + `Retry-After: 5`).
async fn xshipping_pre_body_admission(
    State(state): State<Arc<XshippingApiState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let t0 = Instant::now();
    let path = req.uri().path().to_string();
    let version = req.version();
    let close_after = req.extensions().get::<CloseAfterReply>().cloned();
    let conn_overloaded = req
        .extensions()
        .get::<ConnectionOverloaded>()
        .is_some_and(|v| v.0);

    let Some(runtime_env) = state.authenticate_runtime_env(req.headers()) else {
        if let Some(c) = close_after.as_ref() {
            c.0.notify_one();
        }
        if path == "/internal/v1/xshipping/outbound/push" {
            return (
                StatusCode::UNAUTHORIZED,
                Json(OutboundPushReply::err(
                    "before_rename",
                    true,
                    Some("unauthorized"),
                    "UNAUTHORIZED",
                    "invalid or missing xshipping bearer token",
                    t0,
                )),
            )
                .into_response();
        }
        return json_error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "invalid or missing xshipping bearer token",
        );
    };

    if !state.is_ready() || conn_overloaded {
        return build_retryable_503(
            &path,
            version,
            "GATEWAY_DRAINING",
            "gateway_draining",
            "sftp-gateway is draining or at capacity; safe to retry",
            t0,
            true,
            close_after.as_ref(),
        );
    }

    let content_length = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok());
    let body_cap = route_body_cap(&path);
    if content_length.is_some_and(|cl| cl > body_cap) {
        if path == "/internal/v1/xshipping/outbound/push" {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(OutboundPushReply::err(
                    "before_rename",
                    false,
                    None,
                    "PAYLOAD_TOO_LARGE",
                    "request frame exceeds maximum allowed size",
                    t0,
                )),
            )
                .into_response();
        }
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "PAYLOAD_TOO_LARGE",
            "request body exceeds maximum allowed size",
        );
    }

    let Some(env_permit) = state.try_acquire_env_slot_for_path(runtime_env, req.method(), &path)
    else {
        return build_retryable_503(
            &path,
            version,
            "GATEWAY_OVERLOADED",
            "gateway_overloaded",
            &format!(
                "{} concurrency cap reached; safe to retry",
                runtime_env.as_str()
            ),
            t0,
            false,
            close_after.as_ref(),
        );
    };

    let reserve_bytes = upfront_memory_reserve(&path, req.method(), content_length);
    let Some(mem_guard) = state.try_reserve_memory(reserve_bytes) else {
        return build_retryable_503(
            &path,
            version,
            "GATEWAY_OVERLOADED",
            "gateway_overloaded",
            "sftp-gateway memory budget exhausted; safe to retry",
            t0,
            false,
            close_after.as_ref(),
        );
    };

    req.extensions_mut()
        .insert(XshippingAdmissionContext { runtime_env, t0 });
    let resp = next.run(req).await;
    // Keep concurrency slot & memory reservation alive until the HTTP response body finishes streaming.
    attach_body_guard(resp, (env_permit, mem_guard))
}

pub fn build_xshipping_router(state: Arc<XshippingApiState>) -> Router {
    Router::new()
        .route(
            "/internal/v1/xshipping/outbound/push",
            post(handle_outbound_push).layer(DefaultBodyLimit::max(MAX_FRAMED_BODY_BYTES + 1024)),
        )
        .route(
            "/internal/v1/xshipping/outbound/pull-ack",
            post(handle_outbound_pull_ack),
        )
        .route(
            "/internal/v1/xshipping/outbound/ack-remote",
            post(handle_outbound_ack_remote),
        )
        .route(
            "/internal/v1/xshipping/inbound/accounts/{binding_id}",
            put(handle_upsert_inbound_account),
        )
        .route(
            "/internal/v1/xshipping/inbound/files/{binding_id}/ack",
            post(handle_inbound_ack),
        )
        .route(
            "/internal/v1/xshipping/inbound/files/{binding_id}/quarantine",
            post(handle_inbound_quarantine),
        )
        .route(
            "/internal/v1/xshipping/inbound/files/{binding_id}/{*key}",
            get(handle_inbound_get_file),
        )
        .route(
            "/internal/v1/xshipping/inbound/stale-files",
            get(handle_inbound_stale_files),
        )
        .route("/internal/v1/xshipping/ready", get(handle_xshipping_ready))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            xshipping_pre_body_admission,
        ))
        .with_state(state)
}

/// Zero-S3-I/O readiness probe for Xshipping `system/health`.
/// Auth, draining (`503 GATEWAY_DRAINING`), and control-plane admission are already enforced
/// by `xshipping_pre_body_admission`.
/// Hard contract: `xqueued` telemetry is strictly observational and scoped to the caller's
/// `runtime_env`; xqueued disabled/error states MUST NEVER degrade HTTP 200 or `ready: true`.
async fn handle_xshipping_ready(
    State(state): State<Arc<XshippingApiState>>,
    Extension(ctx): Extension<XshippingAdmissionContext>,
) -> impl IntoResponse {
    let runtime_env = match ctx.runtime_env {
        RuntimeEnv::Prod => "production",
        RuntimeEnv::Staging => "staging",
    };
    let xqueued = state.xqueued_health.snapshot_for_env(runtime_env);
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "ready": true,
            "runtime_env": runtime_env,
            "latency_ms": ctx.t0.elapsed().as_millis() as u64,
            "xqueued": xqueued,
        })),
    )
}

// ---------------- Wire DTOs ----------------

fn default_sftp_protocol() -> String {
    "sftp".to_string()
}
fn default_dot_prefix() -> String {
    "dot_prefix".to_string()
}
fn default_true() -> bool {
    true
}
fn default_timeout_ms() -> u64 {
    MAX_HARD_OUTBOUND_TIMEOUT_MS
}

#[derive(Deserialize)]
struct OutboundPushMeta {
    #[serde(default)]
    manifest_id: String,
    #[serde(default)]
    attempt_token: String,
    #[serde(default)]
    attempt_no: i64,
    #[serde(default)]
    #[allow(dead_code)]
    account_id: Option<String>,
    #[serde(default = "default_sftp_protocol")]
    protocol: String,
    #[serde(default)]
    ftps_implicit: bool,
    #[serde(default)]
    tls_max_version: Option<String>,
    host: String,
    port: u16,
    remote_dir: String,
    filename: String,
    #[serde(default)]
    host_key_sha256: Option<String>,
    #[serde(default = "default_dot_prefix")]
    temp_naming_mode: String,
    #[serde(default = "default_true")]
    atomic_rename: bool,
    #[serde(default, alias = "allow_overwrite")]
    allow_posix_overwrite: bool,
    username: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    ssh_private_key_pem: Option<String>,
    #[serde(default)]
    egress_proxy_url: Option<String>,
    #[serde(default)]
    egress_proxy_username: Option<String>,
    #[serde(default)]
    egress_proxy_password: Option<String>,
    storage_codec: String,
    raw_sha256: String,
    raw_size_bytes: usize,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
}

impl Drop for OutboundPushMeta {
    fn drop(&mut self) {
        self.username.zeroize();
        if let Some(ref mut p) = self.password {
            p.zeroize();
        }
        if let Some(ref mut k) = self.ssh_private_key_pem {
            k.zeroize();
        }
        if let Some(ref mut u) = self.egress_proxy_username {
            u.zeroize();
        }
        if let Some(ref mut p) = self.egress_proxy_password {
            p.zeroize();
        }
    }
}

#[derive(Deserialize)]
struct PullAckRequest {
    #[serde(default)]
    #[allow(dead_code)]
    account_id: Option<String>,
    #[serde(default = "default_sftp_protocol")]
    protocol: String,
    host: String,
    port: u16,
    remote_dir: String,
    #[serde(default)]
    host_key_sha256: Option<String>,
    #[serde(default)]
    ftps_implicit: bool,
    #[serde(default)]
    tls_max_version: Option<String>,
    username: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    ssh_private_key_pem: Option<String>,
    #[serde(default)]
    egress_proxy_url: Option<String>,
    #[serde(default)]
    egress_proxy_username: Option<String>,
    #[serde(default)]
    egress_proxy_password: Option<String>,
    #[serde(default)]
    seen_files: Vec<SeenRemoteFile>,
    #[serde(default)]
    min_age_secs: Option<u64>,
    #[serde(default)]
    max_age_secs: Option<u64>,
    #[serde(default)]
    max_files: Option<usize>,
    #[serde(default)]
    max_file_bytes: Option<usize>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
}

impl Drop for PullAckRequest {
    fn drop(&mut self) {
        self.username.zeroize();
        if let Some(ref mut p) = self.password {
            p.zeroize();
        }
        if let Some(ref mut k) = self.ssh_private_key_pem {
            k.zeroize();
        }
        if let Some(ref mut u) = self.egress_proxy_username {
            u.zeroize();
        }
        if let Some(ref mut p) = self.egress_proxy_password {
            p.zeroize();
        }
    }
}

#[derive(Deserialize)]
struct AckRemoteRequest {
    #[serde(default)]
    #[allow(dead_code)]
    account_id: Option<String>,
    #[serde(default = "default_sftp_protocol")]
    protocol: String,
    host: String,
    port: u16,
    #[serde(default)]
    host_key_sha256: Option<String>,
    #[serde(default)]
    ftps_implicit: bool,
    #[serde(default)]
    tls_max_version: Option<String>,
    username: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    ssh_private_key_pem: Option<String>,
    #[serde(default)]
    egress_proxy_url: Option<String>,
    #[serde(default)]
    egress_proxy_username: Option<String>,
    #[serde(default)]
    egress_proxy_password: Option<String>,
    remote_path: String,
    policy: String,
    #[serde(default)]
    archive_dir: Option<String>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
}

impl Drop for AckRemoteRequest {
    fn drop(&mut self) {
        self.username.zeroize();
        if let Some(ref mut p) = self.password {
            p.zeroize();
        }
        if let Some(ref mut k) = self.ssh_private_key_pem {
            k.zeroize();
        }
        if let Some(ref mut u) = self.egress_proxy_username {
            u.zeroize();
        }
        if let Some(ref mut p) = self.egress_proxy_password {
            p.zeroize();
        }
    }
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        Many(Vec<String>),
        One(String),
    }
    let opt = Option::<OneOrMany>::deserialize(deserializer)?;
    Ok(match opt {
        None => Vec::new(),
        Some(OneOrMany::Many(v)) => v.into_iter().map(|s| s.trim().to_string()).collect(),
        Some(OneOrMany::One(s)) => {
            if s.is_empty() {
                Vec::new()
            } else {
                let items: Vec<String> = s
                    .split(['\n', ','])
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect();
                if items.is_empty() {
                    // Preserve non-empty blank/comma-only input so validation rejects it Fail-Closed (400)
                    vec![String::new()]
                } else {
                    items
                }
            }
        }
    })
}

/// Newline-only deserializer for `ssh_public_keys` so valid OpenSSH comments containing commas
/// (e.g. `ssh-ed25519 AAAA... ops,carrier`) are never corrupted.
fn deserialize_ssh_keys_lines<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        Many(Vec<String>),
        One(String),
    }
    let opt = Option::<OneOrMany>::deserialize(deserializer)?;
    Ok(match opt {
        None => Vec::new(),
        Some(OneOrMany::Many(v)) => v
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(OneOrMany::One(s)) => s
            .lines()
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
    })
}

#[derive(Deserialize)]
struct UpsertInboundAccountRequest {
    env: String,
    username: String,
    fencing_revision: i64,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    clear_password: bool,
    #[serde(default, deserialize_with = "deserialize_ssh_keys_lines")]
    ssh_public_keys: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    ip_whitelist: Vec<String>,
}

impl Drop for UpsertInboundAccountRequest {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.password {
            p.zeroize();
        }
    }
}

#[derive(Deserialize)]
struct InboundGetQuery {
    env: String,
    #[serde(default)]
    decompress: bool,
    #[serde(default)]
    max_bytes: Option<usize>,
}

#[derive(Deserialize)]
struct InboundAckRequest {
    env: String,
    key: String,
    expected_etag: String,
}

#[derive(Deserialize)]
struct InboundQuarantineRequest {
    env: String,
    key: String,
    expected_etag: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct StaleFilesQuery {
    #[serde(default = "default_min_age_secs")]
    min_age_secs: u64,
    #[serde(default = "default_stale_limit")]
    limit: usize,
    #[serde(default)]
    env: Option<String>,
}

fn default_min_age_secs() -> u64 {
    900
}
fn default_stale_limit() -> usize {
    100
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StaleInboundFile {
    pub binding_id: String,
    pub env: String,
    pub key: String,
    pub filename: String,
    pub etag: String,
    pub size_bytes: u64,
    pub age_secs: u64,
}

// ---------------- Helpers ----------------

fn validate_api_env(env: &str) -> std::result::Result<&'static str, &'static str> {
    match env.trim() {
        "test" => Ok("test"),
        "live" => Ok("live"),
        _ => Err("env must be 'test' or 'live'"),
    }
}

fn validate_binding_id(id: &str) -> std::result::Result<&str, &'static str> {
    let s = id.trim();
    if s.is_empty() || s.len() > 128 || s.contains("..") {
        return Err("invalid binding_id");
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("binding_id contains forbidden characters");
    }
    Ok(s)
}

fn validate_inbound_key(raw: &str) -> std::result::Result<String, &'static str> {
    let s = raw.trim().trim_start_matches('/');
    if s.is_empty() || s.len() > 512 || s.contains('\\') || s.chars().any(|c| c.is_control()) {
        return Err("invalid inbound key");
    }
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("inbound key contains traversal or empty segment");
        }
    }
    Ok(s.to_string())
}

pub fn normalize_etag(raw: &str) -> String {
    let s = raw.trim();
    let s = s
        .strip_prefix("W/")
        .or_else(|| s.strip_prefix("w/"))
        .unwrap_or(s);
    s.trim_matches('"').trim().to_string()
}

fn etag_short_prefix(etag: &str) -> String {
    let norm = normalize_etag(etag);
    let cleaned: String = norm
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(16)
        .collect();
    if cleaned.is_empty() {
        hex::encode(rand::random::<[u8; 6]>())
    } else {
        cleaned
    }
}

pub(crate) fn check_resolved_addrs_against_sandbox_endpoints(
    env: RuntimeEnv,
    resolved_addrs: &[SocketAddr],
    sandbox_endpoints: &BTreeSet<(IpAddr, u16)>,
) -> std::result::Result<(), (&'static str, String)> {
    if env != RuntimeEnv::Prod {
        return Ok(());
    }
    for addr in resolved_addrs {
        let canon = canonical_ip(addr.ip());
        if sandbox_endpoints.contains(&(canon, addr.port())) {
            return Err((
                "SANDBOX_HOST_FORBIDDEN_IN_PROD",
                format!(
                    "prod key resolved target address {} which matches sandbox_hosts",
                    addr
                ),
            ));
        }
    }
    Ok(())
}

async fn compute_streaming_sha256_etag(
    op: &Operator,
    s3_key: &str,
    content_length: u64,
) -> std::result::Result<String, opendal::Error> {
    if content_length > MAX_STREAMING_ETAG_BYTES {
        return Err(opendal::Error::new(
            opendal::ErrorKind::RangeNotSatisfied,
            format!(
                "object size {} exceeds {} byte streaming ETag cap",
                content_length, MAX_STREAMING_ETAG_BYTES
            ),
        ));
    }
    let work = async {
        let reader = op.reader(s3_key).await?;
        let mut stream = reader
            .into_futures_async_read(0..content_length)
            .await?
            .compat();
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = stream.read(&mut buf).await.map_err(|e| {
                opendal::Error::new(opendal::ErrorKind::Unexpected, "streaming etag read failed")
                    .set_source(e)
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(format!("sha256-{}", hex::encode(hasher.finalize())))
    };
    match tokio::time::timeout(STREAMING_ETAG_TIMEOUT, work).await {
        Ok(res) => res,
        Err(_) => Err(opendal::Error::new(
            opendal::ErrorKind::Unexpected,
            format!(
                "streaming ETag computation exceeded {}s timeout",
                STREAMING_ETAG_TIMEOUT.as_secs()
            ),
        )),
    }
}

async fn resolve_object_etag(
    op: &Operator,
    s3_key: &str,
    content_length: u64,
    meta_etag: Option<&str>,
) -> std::result::Result<String, opendal::Error> {
    if let Some(et) = meta_etag.map(normalize_etag).filter(|s| !s.is_empty()) {
        return Ok(et);
    }
    compute_streaming_sha256_etag(op, s3_key, content_length).await
}

fn inbox_s3_key(runtime_env: RuntimeEnv, api_env: &str, binding_id: &str, key: &str) -> String {
    format!(
        "xshipping/{}/{}/{}/inbox/{}",
        runtime_env.as_str(),
        api_env,
        binding_id,
        key
    )
}

fn archive_or_quarantine_s3_key(
    runtime_env: RuntimeEnv,
    api_env: &str,
    binding_id: &str,
    bucket_dir: &str,
    etag: &str,
    key: &str,
) -> String {
    let yyyymmdd = Utc::now().format("%Y%m%d");
    let filename = key.rsplit('/').next().unwrap_or(key);
    let etag_short = etag_short_prefix(etag);
    format!(
        "xshipping/{}/{}/{}/{}/{}/{}_{}",
        runtime_env.as_str(),
        api_env,
        binding_id,
        bucket_dir,
        yyyymmdd,
        etag_short,
        filename
    )
}

fn build_outbound_timeout_reply(
    entered_uncertain_phase: &AtomicBool,
    hard_timeout: Duration,
    t0: Instant,
) -> OutboundPushReply {
    if entered_uncertain_phase.load(Ordering::Acquire) {
        OutboundPushReply::err(
            "during_or_after_rename",
            false,
            Some("session_timeout"),
            "OUTBOUND_SESSION_TIMEOUT",
            format!(
                "outbound session exceeded {}ms hard timeout during/after rename; manual verification required",
                hard_timeout.as_millis()
            ),
            t0,
        )
    } else {
        OutboundPushReply::err(
            "before_rename",
            true,
            Some("connect_or_upload_timeout"),
            "OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT",
            format!(
                "outbound session exceeded {}ms hard timeout before rename; safe to retry",
                hard_timeout.as_millis()
            ),
            t0,
        )
    }
}

fn remaining_budget(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn build_retryable_handler_503(
    is_push: bool,
    code: &str,
    outcome: &str,
    message: &str,
    t0: Instant,
) -> Response {
    let mut resp = if is_push {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(OutboundPushReply::err(
                "before_rename",
                true,
                Some(outcome),
                code,
                message,
                t0,
            )),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "ok": false,
                "phase": "before_rename",
                "retryable": true,
                "error_code": code,
                "error_message": message,
            })),
        )
            .into_response()
    };
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("5"));
    resp
}

fn json_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "error_code": code,
            "error_message": message.into(),
        })),
    )
        .into_response()
}

// ---------------- Handlers ----------------

async fn handle_outbound_push(
    State(state): State<Arc<XshippingApiState>>,
    Extension(ctx): Extension<XshippingAdmissionContext>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let runtime_env = ctx.runtime_env;
    let t0 = ctx.t0;

    let is_framed = headers
        .get("x-sg-delivery-format")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("framed-v1"));
    if !is_framed {
        return (
            StatusCode::BAD_REQUEST,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                None,
                "UNSUPPORTED_DELIVERY_FORMAT",
                "X-SG-Delivery-Format: framed-v1 is required",
                t0,
            )),
        )
            .into_response();
    }

    let body = match tokio::time::timeout(
        BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, MAX_FRAMED_BODY_BYTES + 1024),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            if e.to_string().contains("length limit exceeded") {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(OutboundPushReply::err(
                        "before_rename",
                        false,
                        None,
                        "PAYLOAD_TOO_LARGE",
                        "request frame exceeds maximum allowed size",
                        t0,
                    )),
                )
                    .into_response();
            }
            return (
                StatusCode::BAD_REQUEST,
                Json(OutboundPushReply::err(
                    "before_rename",
                    true,
                    Some("body_read_error"),
                    "BODY_READ_ERROR",
                    "failed to read request body",
                    t0,
                )),
            )
                .into_response();
        }
        Err(_) => {
            return build_retryable_handler_503(
                true,
                "BODY_READ_TIMEOUT",
                "body_read_timeout",
                "request body read exceeded 15s timeout; safe to retry",
                t0,
            );
        }
    };

    if body.len() > MAX_FRAMED_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                None,
                "PAYLOAD_TOO_LARGE",
                "request frame exceeds maximum allowed size",
                t0,
            )),
        )
            .into_response();
    }
    if body.len() < 4 {
        return (
            StatusCode::BAD_REQUEST,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                None,
                "INVALID_FRAME",
                "framed-v1 body shorter than 4-byte length prefix",
                t0,
            )),
        )
            .into_response();
    }
    let meta_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    if meta_len == 0 || meta_len > MAX_META_BYTES || 4 + meta_len > body.len() {
        return (
            StatusCode::BAD_REQUEST,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                None,
                "INVALID_FRAME",
                "framed-v1 metadata length out of bounds",
                t0,
            )),
        )
            .into_response();
    }
    let mut meta_buf = body[4..4 + meta_len].to_vec();
    let parsed = serde_json::from_slice::<OutboundPushMeta>(&meta_buf);
    meta_buf.zeroize();
    let meta = match parsed {
        Ok(m) => m,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(OutboundPushReply::err(
                    "before_rename",
                    false,
                    None,
                    "INVALID_DELIVERY_META_JSON",
                    "failed to parse delivery metadata JSON",
                    t0,
                )),
            )
                .into_response();
        }
    };
    let artifact = body.slice(4 + meta_len..);
    // Drop outer Bytes handle immediately; backing allocation is freed once artifact is consumed below.
    drop(body);

    let hard_timeout =
        Duration::from_millis(meta.timeout_ms.clamp(5_000, MAX_HARD_OUTBOUND_TIMEOUT_MS));
    let deadline = t0 + hard_timeout;

    if let Err((code, msg)) = state.check_sandbox_policy(runtime_env, &meta.host, meta.port) {
        state.audit_policy_block(
            runtime_env,
            "outbound_push",
            &meta.protocol,
            &meta.host,
            meta.port,
            &meta.filename,
            0,
            code,
            &msg,
        );
        return (
            StatusCode::FORBIDDEN,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                Some("sandbox_policy_rejected"),
                code,
                msg,
                t0,
            )),
        )
            .into_response();
    }

    let proto = match state.check_outbound_protocol(&meta.protocol, &meta.host, meta.port) {
        Ok(p) => p,
        Err((code, msg)) => {
            state.audit_policy_block(
                runtime_env,
                "outbound_push",
                &meta.protocol,
                &meta.host,
                meta.port,
                &meta.filename,
                0,
                code,
                &msg,
            );
            return (
                StatusCode::FORBIDDEN,
                Json(OutboundPushReply::err(
                    "before_rename",
                    false,
                    None,
                    code,
                    msg,
                    t0,
                )),
            )
                .into_response();
        }
    };

    if let Err((code, msg)) = state.check_egress_proxy_allowlist(meta.egress_proxy_url.as_deref()) {
        state.audit_policy_block(
            runtime_env,
            "outbound_push",
            proto,
            &meta.host,
            meta.port,
            &meta.filename,
            0,
            code,
            &msg,
        );
        return (
            StatusCode::FORBIDDEN,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                None,
                code,
                msg,
                t0,
            )),
        )
            .into_response();
    }

    let filename = match validate_manifest_filename(&meta.filename) {
        Ok(f) => f.to_string(),
        Err(msg) => {
            return (
                StatusCode::OK,
                Json(OutboundPushReply::err(
                    "before_rename",
                    false,
                    None,
                    "INVALID_FILENAME",
                    msg,
                    t0,
                )),
            )
                .into_response();
        }
    };
    let remote_dir = match validate_manifest_remote_dir(&meta.remote_dir) {
        Ok(d) => d,
        Err(msg) => {
            return (
                StatusCode::OK,
                Json(OutboundPushReply::err(
                    "before_rename",
                    false,
                    None,
                    "INVALID_REMOTE_DIR",
                    msg,
                    t0,
                )),
            )
                .into_response();
        }
    };

    // Extra working-set reservation for gzip decompression buffer (stays alive until plain_bytes drops).
    let mut _decompress_mem_guard: Option<MemoryBudgetGuard> = None;
    let plain_bytes: Bytes = match meta.storage_codec.as_str() {
        "gzip" => {
            if meta.raw_size_bytes > MAX_OUTBOUND_PLAINTEXT_BYTES {
                return (
                    StatusCode::OK,
                    Json(OutboundPushReply::err(
                        "before_rename",
                        false,
                        None,
                        "ARTIFACT_TOO_LARGE",
                        "declared raw_size_bytes exceeds 8 MiB cap",
                        t0,
                    )),
                )
                    .into_response();
            }
            let extra_reserve = meta
                .raw_size_bytes
                .max(artifact.len())
                .min(MAX_OUTBOUND_PLAINTEXT_BYTES);
            let Some(guard) = state.try_reserve_memory(extra_reserve) else {
                return build_retryable_handler_503(
                    true,
                    "GATEWAY_OVERLOADED",
                    "gateway_overloaded",
                    "sftp-gateway memory budget exhausted during gzip decompress; safe to retry",
                    t0,
                );
            };
            _decompress_mem_guard = Some(guard);

            let rem_cpu = remaining_budget(deadline);
            if rem_cpu.is_zero() {
                return (
                    StatusCode::OK,
                    Json(OutboundPushReply::err(
                        "before_rename",
                        true,
                        Some("connect_or_upload_timeout"),
                        "OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT",
                        format!(
                            "outbound request exceeded {}ms total timeout before gzip decompress; safe to retry",
                            hard_timeout.as_millis()
                        ),
                        t0,
                    )),
                )
                    .into_response();
            }
            let cpu_wait = rem_cpu.min(state.cpu_sem_timeout);
            let cpu_permit = match tokio::time::timeout(
                cpu_wait,
                state.cpu_sem.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(p)) => p,
                Ok(Err(_)) => {
                    return build_retryable_handler_503(
                        true,
                        "CPU_POOL_CLOSED",
                        "cpu_pool_closed",
                        "gateway shutting down",
                        t0,
                    );
                }
                Err(_) => {
                    if remaining_budget(deadline).is_zero() {
                        return (
                                StatusCode::OK,
                                Json(OutboundPushReply::err(
                                    "before_rename",
                                    true,
                                    Some("connect_or_upload_timeout"),
                                    "OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT",
                                    format!(
                                        "outbound request exceeded {}ms total timeout waiting for CPU pool; safe to retry",
                                        hard_timeout.as_millis()
                                    ),
                                    t0,
                                )),
                            )
                                .into_response();
                    }
                    return build_retryable_handler_503(
                        true,
                        "CPU_POOL_BUSY",
                        "cpu_pool_busy",
                        "gateway CPU pool busy; safe to retry",
                        t0,
                    );
                }
            };
            let rem_decomp = remaining_budget(deadline);
            if rem_decomp.is_zero() {
                drop(cpu_permit);
                return (
                    StatusCode::OK,
                    Json(OutboundPushReply::err(
                        "before_rename",
                        true,
                        Some("connect_or_upload_timeout"),
                        "OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT",
                        format!(
                            "outbound request exceeded {}ms total timeout before gzip decompress; safe to retry",
                            hard_timeout.as_millis()
                        ),
                        t0,
                    )),
                )
                    .into_response();
            }
            match tokio::time::timeout(
                rem_decomp,
                decompress_gzip_bounded_with_permit(
                    artifact,
                    MAX_OUTBOUND_PLAINTEXT_BYTES,
                    Some(cpu_permit),
                ),
            )
            .await
            {
                Ok(Ok(out)) => Bytes::from(out),
                Ok(Err(DecompressError::BombExceeded)) => {
                    return (
                        StatusCode::OK,
                        Json(OutboundPushReply::err(
                            "before_rename",
                            false,
                            None,
                            "ARTIFACT_TOO_LARGE",
                            "decompressed artifact exceeds 8 MiB cap",
                            t0,
                        )),
                    )
                        .into_response();
                }
                Ok(Err(DecompressError::InvalidArchive(e))) => {
                    return (
                        StatusCode::OK,
                        Json(OutboundPushReply::err(
                            "before_rename",
                            false,
                            None,
                            "INVALID_GZIP_ARTIFACT",
                            e,
                            t0,
                        )),
                    )
                        .into_response();
                }
                Err(_) => {
                    return (
                        StatusCode::OK,
                        Json(OutboundPushReply::err(
                            "before_rename",
                            true,
                            Some("connect_or_upload_timeout"),
                            "OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT",
                            format!(
                                "gzip decompression exceeded {}ms total request timeout; safe to retry",
                                hard_timeout.as_millis()
                            ),
                            t0,
                        )),
                    )
                        .into_response();
                }
            }
        }
        // Zero-copy raw artifact pass-through (avoids 8 MiB double allocation)
        "raw" => artifact,
        other => {
            return (
                StatusCode::OK,
                Json(OutboundPushReply::err(
                    "before_rename",
                    false,
                    None,
                    "INVALID_CODEC",
                    format!("unsupported storage_codec '{other}'"),
                    t0,
                )),
            )
                .into_response();
        }
    };

    if plain_bytes.len() > MAX_OUTBOUND_PLAINTEXT_BYTES {
        return (
            StatusCode::OK,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                None,
                "ARTIFACT_TOO_LARGE",
                "plaintext upload exceeds 8 MiB cap",
                t0,
            )),
        )
            .into_response();
    }
    if plain_bytes.len() != meta.raw_size_bytes {
        return (
            StatusCode::OK,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                None,
                "ARTIFACT_SIZE_MISMATCH",
                format!(
                    "decompressed size {} != raw_size_bytes {}",
                    plain_bytes.len(),
                    meta.raw_size_bytes
                ),
                t0,
            )),
        )
            .into_response();
    }
    let actual_sha = hex::encode(Sha256::digest(&plain_bytes));
    if actual_sha != meta.raw_sha256 {
        return (
            StatusCode::OK,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                None,
                "ARTIFACT_SHA_MISMATCH",
                "raw SHA-256 verification failed before outbound connect",
                t0,
            )),
        )
            .into_response();
    }

    let Some(_account_permit) =
        state.try_acquire_account_slot(runtime_env, &meta.host, meta.port, &meta.username)
    else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, HeaderValue::from_static("5"))],
            Json(OutboundPushReply::err(
                "before_rename",
                true,
                Some("account_concurrency_limited"),
                "MANIFEST_ACCOUNT_BUSY",
                "per-account concurrent outbound session cap reached; retry after backoff",
                t0,
            )),
        )
            .into_response();
    };

    if proto != "sftp"
        && meta
            .egress_proxy_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
    {
        return (
            StatusCode::OK,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                None,
                "PROXY_UNSUPPORTED_FOR_FTPS",
                "egress_proxy_url is not supported for FTPS/FTP (fail-closed; refusing silent direct bypass)",
                t0,
            )),
        )
            .into_response();
    }
    if proto == "sftp"
        && meta
            .host_key_sha256
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
    {
        return (
            StatusCode::OK,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                None,
                "SSH_HOST_KEY_MISSING",
                "host_key_sha256 is required for SFTP (zero TOFU)",
                t0,
            )),
        )
            .into_response();
    }

    // Resolve target DNS once (strict SSRF + post-DNS prod sandbox_hosts guard) under global t0 deadline
    let dns_wait = remaining_budget(deadline).min(XSHIPPING_CONNECT_STEP_TIMEOUT);
    if dns_wait.is_zero() {
        return (
            StatusCode::OK,
            Json(OutboundPushReply::err(
                "before_rename",
                true,
                Some("connect_or_upload_timeout"),
                "OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT",
                format!(
                    "outbound request exceeded {}ms total timeout before DNS resolve; safe to retry",
                    hard_timeout.as_millis()
                ),
                t0,
            )),
        )
            .into_response();
    }
    let resolved_target_addrs = match tokio::time::timeout(
        dns_wait,
        resolve_and_validate_strict_ssrf(&meta.host, meta.port, "target"),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(e)) => {
            return (
                StatusCode::OK,
                Json(OutboundPushReply::err(
                    "before_rename",
                    e.retryable,
                    None,
                    e.code,
                    e.message,
                    t0,
                )),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::OK,
                Json(OutboundPushReply::err(
                    "before_rename",
                    true,
                    Some("connect_or_upload_timeout"),
                    "OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT",
                    format!(
                        "target DNS resolve exceeded {}ms timeout before connect",
                        dns_wait.as_millis()
                    ),
                    t0,
                )),
            )
                .into_response();
        }
    };

    let sb_wait = remaining_budget(deadline);
    if sb_wait.is_zero() {
        return (
            StatusCode::OK,
            Json(OutboundPushReply::err(
                "before_rename",
                true,
                Some("connect_or_upload_timeout"),
                "OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT",
                format!(
                    "outbound request exceeded {}ms total timeout before sandbox verification; safe to retry",
                    hard_timeout.as_millis()
                ),
                t0,
            )),
        )
            .into_response();
    }
    if let Err((code, msg)) =
        state.check_self_loop_policy(&resolved_target_addrs, meta.host_key_sha256.as_deref())
    {
        state.audit_policy_block(
            runtime_env,
            "outbound_push",
            proto,
            &meta.host,
            meta.port,
            &filename,
            plain_bytes.len() as u64,
            code,
            &msg,
        );
        return (
            StatusCode::FORBIDDEN,
            Json(OutboundPushReply::err(
                "before_rename",
                false,
                Some("self_loop_rejected"),
                code,
                msg,
                t0,
            )),
        )
            .into_response();
    }
    match tokio::time::timeout(
        sb_wait,
        state.check_resolved_sandbox_policy(runtime_env, &resolved_target_addrs),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err((code, msg))) if code == "SANDBOX_POLICY_UNVERIFIED" => {
            return build_retryable_handler_503(true, code, "sandbox_policy_unverified", &msg, t0);
        }
        Ok(Err((code, msg))) => {
            state.audit_policy_block(
                runtime_env,
                "outbound_push",
                proto,
                &meta.host,
                meta.port,
                &filename,
                plain_bytes.len() as u64,
                code,
                &msg,
            );
            return (
                StatusCode::FORBIDDEN,
                Json(OutboundPushReply::err(
                    "before_rename",
                    false,
                    Some("sandbox_policy_rejected"),
                    code,
                    msg,
                    t0,
                )),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::OK,
                Json(OutboundPushReply::err(
                    "before_rename",
                    true,
                    Some("connect_or_upload_timeout"),
                    "OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT",
                    "sandbox DNS policy verification exceeded remaining outbound timeout; safe to retry",
                    t0,
                )),
            )
                .into_response();
        }
    }

    let transfer_budget = remaining_budget(deadline);
    if transfer_budget < MIN_OUTBOUND_TRANSFER_BUDGET {
        return (
            StatusCode::OK,
            Json(OutboundPushReply::err(
                "before_rename",
                true,
                Some("connect_or_upload_timeout"),
                "OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT",
                format!(
                    "remaining outbound budget ({}ms) below minimum {}ms before upstream connect; safe to retry",
                    transfer_budget.as_millis(),
                    MIN_OUTBOUND_TRANSFER_BUDGET.as_millis()
                ),
                t0,
            )),
        )
            .into_response();
    }

    let creds = OutboundConnCreds {
        host: meta.host.clone(),
        port: meta.port,
        resolved_target_addrs: Some(resolved_target_addrs),
        host_key_sha256: meta.host_key_sha256.clone().unwrap_or_default(),
        forbidden_self_fingerprints: state.self_host_key_fingerprints_vec(),
        forbidden_self_tls_cert_sha256: state.self_tls_cert_sha256_vec(),
        ftps_implicit: meta.ftps_implicit,
        tls_max_version: meta.tls_max_version.clone(),
        username: meta.username.clone(),
        password: meta.password.clone(),
        ssh_private_key_pem: meta.ssh_private_key_pem.clone(),
        egress_proxy_url: meta.egress_proxy_url.clone(),
        egress_proxy_username: meta.egress_proxy_username.clone(),
        egress_proxy_password: meta.egress_proxy_password.clone(),
    };
    let opts = OutboundPushOptions {
        remote_dir,
        filename,
        temp_naming_mode: meta.temp_naming_mode.clone(),
        atomic_rename: meta.atomic_rename,
        allow_posix_overwrite: meta.allow_posix_overwrite,
        attempt_token: meta.attempt_token.clone(),
        attempt_no: meta.attempt_no,
    };

    let manifest_id_log = meta.manifest_id.clone();
    let host_log = meta.host.clone();
    let port_log = meta.port;
    let remote_dir_log = opts.remote_dir.clone();
    let filename_log = opts.filename.clone();
    let payload_size_log = plain_bytes.len() as u64;
    // Zeroize & drop metadata copy (with plaintext password/key) before the up-to-35s network transfer.
    drop(meta);

    let entered_uncertain_phase = Arc::new(AtomicBool::new(false));
    let uncertain_flag = entered_uncertain_phase.clone();
    let fut = async move {
        match proto {
            "sftp" => xshipping_push_sftp(&creds, &opts, &plain_bytes, t0, uncertain_flag).await,
            "ftps" => {
                xshipping_push_ftp(&creds, true, &opts, &plain_bytes, t0, uncertain_flag).await
            }
            "ftp" => {
                xshipping_push_ftp(&creds, false, &opts, &plain_bytes, t0, uncertain_flag).await
            }
            _ => OutboundPushReply::err(
                "before_rename",
                false,
                None,
                "UNSUPPORTED_PROTOCOL",
                "unsupported protocol",
                t0,
            ),
        }
    };

    let mut reply = match tokio::time::timeout(transfer_budget, fut).await {
        Ok(res) => res,
        Err(_) => build_outbound_timeout_reply(&entered_uncertain_phase, hard_timeout, t0),
    };

    tracing::info!(
        runtime_env = runtime_env.as_str(),
        manifest_id = %manifest_id_log,
        protocol = proto,
        host = %host_log,
        port = port_log,
        ok = reply.ok,
        phase = %reply.phase,
        error_code = ?reply.error_code,
        latency_ms = reply.latency_ms,
        "xshipping outbound push finished"
    );

    let audit_path = format!(
        "{proto}://{host_log}:{port_log}/{}/{}",
        remote_dir_log.trim_matches('/'),
        filename_log
    );
    let is_self_loop = !reply.ok && reply.error_code.as_deref() == Some("SELF_LOOP_FORBIDDEN");
    let audit_status = if reply.ok {
        "ok"
    } else if is_self_loop {
        "denied"
    } else {
        "error"
    };
    let audit_detail = if reply.ok {
        format!(
            "manifest={manifest_id_log}; latency_ms={}",
            reply.latency_ms
        )
    } else {
        format!(
            "manifest={manifest_id_log}; phase={}; code={}; latency_ms={}",
            reply.phase,
            reply.error_code.as_deref().unwrap_or("UNKNOWN"),
            reply.latency_ms
        )
    };
    state.spawn_audit(
        format!("xs:{}", runtime_env.as_str()),
        if is_self_loop {
            "policy_block"
        } else {
            "outbound_push"
        },
        audit_path,
        payload_size_log,
        audit_status,
        audit_detail,
    );

    if is_self_loop {
        if reply.outcome.is_none() {
            reply.outcome = Some("self_loop_rejected".to_string());
        }
        return (StatusCode::FORBIDDEN, Json(reply)).into_response();
    }
    (StatusCode::OK, Json(reply)).into_response()
}

async fn handle_outbound_pull_ack(
    State(state): State<Arc<XshippingApiState>>,
    Extension(ctx): Extension<XshippingAdmissionContext>,
    body: Body,
) -> Response {
    let runtime_env = ctx.runtime_env;
    let t0 = ctx.t0;
    let raw_body = match tokio::time::timeout(
        BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, MAX_JSON_BODY_BYTES + 1024),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            if e.to_string().contains("length limit exceeded") {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(OutboundPullAckReply::err(
                        "PAYLOAD_TOO_LARGE",
                        "pull-ack request body exceeds maximum allowed size",
                    )),
                )
                    .into_response();
            }
            return (
                StatusCode::BAD_REQUEST,
                Json(OutboundPullAckReply::err(
                    "BODY_READ_ERROR",
                    "failed to read pull-ack request body",
                )),
            )
                .into_response();
        }
        Err(_) => {
            return build_retryable_handler_503(
                false,
                "BODY_READ_TIMEOUT",
                "body_read_timeout",
                "pull-ack request body read exceeded 15s timeout; safe to retry",
                t0,
            );
        }
    };
    let req: PullAckRequest = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(OutboundPullAckReply::err(
                    "INVALID_REQUEST_JSON",
                    "failed to parse pull-ack request JSON",
                )),
            )
                .into_response();
        }
    };
    drop(raw_body);

    let hard_timeout =
        Duration::from_millis(req.timeout_ms.clamp(5_000, MAX_HARD_OUTBOUND_TIMEOUT_MS));
    let deadline = t0 + hard_timeout;

    if let Err((code, msg)) = state.check_sandbox_policy(runtime_env, &req.host, req.port) {
        state.audit_policy_block(
            runtime_env,
            "outbound_pull_ack",
            &req.protocol,
            &req.host,
            req.port,
            &req.remote_dir,
            0,
            code,
            &msg,
        );
        return (
            StatusCode::FORBIDDEN,
            Json(OutboundPullAckReply::err(code, msg)),
        )
            .into_response();
    }
    let proto = match state.check_outbound_protocol(&req.protocol, &req.host, req.port) {
        Ok(p) => p,
        Err((code, msg)) => {
            state.audit_policy_block(
                runtime_env,
                "outbound_pull_ack",
                &req.protocol,
                &req.host,
                req.port,
                &req.remote_dir,
                0,
                code,
                &msg,
            );
            return (
                StatusCode::FORBIDDEN,
                Json(OutboundPullAckReply::err(code, msg)),
            )
                .into_response();
        }
    };
    if let Err((code, msg)) = state.check_egress_proxy_allowlist(req.egress_proxy_url.as_deref()) {
        state.audit_policy_block(
            runtime_env,
            "outbound_pull_ack",
            proto,
            &req.host,
            req.port,
            &req.remote_dir,
            0,
            code,
            &msg,
        );
        return (
            StatusCode::FORBIDDEN,
            Json(OutboundPullAckReply::err(code, msg)),
        )
            .into_response();
    }
    let Some(_account_permit) =
        state.try_acquire_account_slot(runtime_env, &req.host, req.port, &req.username)
    else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, HeaderValue::from_static("5"))],
            Json(OutboundPullAckReply::err(
                "MANIFEST_ACCOUNT_BUSY",
                "per-account concurrent outbound session cap reached",
            )),
        )
            .into_response();
    };

    if proto != "sftp"
        && req
            .egress_proxy_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
    {
        return (
            StatusCode::OK,
            Json(OutboundPullAckReply::err(
                "PROXY_UNSUPPORTED_FOR_FTPS",
                "egress_proxy_url is not supported for FTPS/FTP (fail-closed; refusing silent direct bypass)",
            )),
        )
            .into_response();
    }

    let dns_wait = remaining_budget(deadline).min(XSHIPPING_CONNECT_STEP_TIMEOUT);
    if dns_wait.is_zero() {
        return (
            StatusCode::OK,
            Json(OutboundPullAckReply::err(
                "OUTBOUND_SESSION_TIMEOUT",
                format!(
                    "pull-ack exceeded {}ms timeout before DNS",
                    hard_timeout.as_millis()
                ),
            )),
        )
            .into_response();
    }
    let resolved_target_addrs = match tokio::time::timeout(
        dns_wait,
        resolve_and_validate_strict_ssrf(&req.host, req.port, "target"),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(e)) => {
            return (
                StatusCode::OK,
                Json(OutboundPullAckReply::err(e.code, e.message)),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::OK,
                Json(OutboundPullAckReply::err(
                    "DNS_RESOLVE_TIMEOUT",
                    format!(
                        "target DNS resolve exceeded {}ms timeout",
                        dns_wait.as_millis()
                    ),
                )),
            )
                .into_response();
        }
    };
    let sb_wait = remaining_budget(deadline);
    if sb_wait.is_zero() {
        return (
            StatusCode::OK,
            Json(OutboundPullAckReply::err(
                "OUTBOUND_SESSION_TIMEOUT",
                format!(
                    "pull-ack exceeded {}ms timeout before sandbox check",
                    hard_timeout.as_millis()
                ),
            )),
        )
            .into_response();
    }
    if let Err((code, msg)) =
        state.check_self_loop_policy(&resolved_target_addrs, req.host_key_sha256.as_deref())
    {
        state.audit_policy_block(
            runtime_env,
            "outbound_pull_ack",
            proto,
            &req.host,
            req.port,
            &req.remote_dir,
            0,
            code,
            &msg,
        );
        return (
            StatusCode::FORBIDDEN,
            Json(OutboundPullAckReply::err(code, msg)),
        )
            .into_response();
    }
    match tokio::time::timeout(
        sb_wait,
        state.check_resolved_sandbox_policy(runtime_env, &resolved_target_addrs),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err((code, msg))) if code == "SANDBOX_POLICY_UNVERIFIED" => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(RETRY_AFTER, HeaderValue::from_static("5"))],
                Json(OutboundPullAckReply::err(code, msg)),
            )
                .into_response();
        }
        Ok(Err((code, msg))) => {
            state.audit_policy_block(
                runtime_env,
                "outbound_pull_ack",
                proto,
                &req.host,
                req.port,
                &req.remote_dir,
                0,
                code,
                &msg,
            );
            return (
                StatusCode::FORBIDDEN,
                Json(OutboundPullAckReply::err(code, msg)),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::OK,
                Json(OutboundPullAckReply::err(
                    "OUTBOUND_SESSION_TIMEOUT",
                    "sandbox DNS policy verification exceeded remaining pull-ack timeout",
                )),
            )
                .into_response();
        }
    }

    let transfer_budget = remaining_budget(deadline);
    if transfer_budget < Duration::from_secs(2) {
        return (
            StatusCode::OK,
            Json(OutboundPullAckReply::err(
                "OUTBOUND_SESSION_TIMEOUT",
                format!(
                    "remaining pull-ack budget ({}ms) insufficient before upstream connect",
                    transfer_budget.as_millis()
                ),
            )),
        )
            .into_response();
    }

    let creds = OutboundConnCreds {
        host: req.host.clone(),
        port: req.port,
        resolved_target_addrs: Some(resolved_target_addrs),
        host_key_sha256: req.host_key_sha256.clone().unwrap_or_default(),
        forbidden_self_fingerprints: state.self_host_key_fingerprints_vec(),
        forbidden_self_tls_cert_sha256: state.self_tls_cert_sha256_vec(),
        ftps_implicit: req.ftps_implicit,
        tls_max_version: req.tls_max_version.clone(),
        username: req.username.clone(),
        password: req.password.clone(),
        ssh_private_key_pem: req.ssh_private_key_pem.clone(),
        egress_proxy_url: req.egress_proxy_url.clone(),
        egress_proxy_username: req.egress_proxy_username.clone(),
        egress_proxy_password: req.egress_proxy_password.clone(),
    };
    let min_age_secs = req.min_age_secs.unwrap_or(30).max(30);
    let max_age_secs = req
        .max_age_secs
        .unwrap_or(DEFAULT_PULL_ACK_MAX_AGE_SECS)
        .clamp(MIN_PULL_ACK_MAX_AGE_SECS, MAX_PULL_ACK_MAX_AGE_SECS);
    let max_files = req.max_files.unwrap_or(20).clamp(1, 50);
    let max_file_bytes = req
        .max_file_bytes
        .unwrap_or(MAX_ACK_PLAINTEXT_BYTES)
        .clamp(1, MAX_ACK_PLAINTEXT_BYTES);

    let fut = async {
        match proto {
            "sftp" => {
                xshipping_pull_ack_sftp(
                    &creds,
                    &req.remote_dir,
                    &req.seen_files,
                    min_age_secs,
                    max_age_secs,
                    max_files,
                    max_file_bytes,
                    &state.cpu_sem,
                    &state.memory_budget,
                )
                .await
            }
            "ftps" => {
                xshipping_pull_ack_ftp(
                    &creds,
                    true,
                    &req.remote_dir,
                    &req.seen_files,
                    min_age_secs,
                    max_age_secs,
                    max_files,
                    max_file_bytes,
                    &state.cpu_sem,
                    &state.memory_budget,
                )
                .await
            }
            "ftp" => {
                xshipping_pull_ack_ftp(
                    &creds,
                    false,
                    &req.remote_dir,
                    &req.seen_files,
                    min_age_secs,
                    max_age_secs,
                    max_files,
                    max_file_bytes,
                    &state.cpu_sem,
                    &state.memory_budget,
                )
                .await
            }
            _ => (
                OutboundPullAckReply::err("UNSUPPORTED_PROTOCOL", "unsupported protocol"),
                Vec::new(),
            ),
        }
    };

    let (reply, mem_guards) = match tokio::time::timeout(transfer_budget, fut).await {
        Ok(pair) => pair,
        Err(_) => (
            OutboundPullAckReply::err(
                "OUTBOUND_SESSION_TIMEOUT",
                format!("pull-ack exceeded {}ms timeout", hard_timeout.as_millis()),
            ),
            Vec::new(),
        ),
    };
    let pulled_bytes: u64 = reply
        .files
        .iter()
        .filter(|f| !f.too_large)
        .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes));
    let corrupt_cnt = reply.files.iter().filter(|f| f.corrupt_archive).count();
    let too_large_cnt = reply.files.iter().filter(|f| f.too_large).count();
    let is_self_loop = !reply.ok && reply.error_code.as_deref() == Some("SELF_LOOP_FORBIDDEN");
    state.spawn_audit(
        format!("xs:{}", runtime_env.as_str()),
        if is_self_loop {
            "policy_block"
        } else {
            "outbound_pull_ack"
        },
        format!(
            "{proto}://{}:{}/{}",
            creds.host,
            creds.port,
            req.remote_dir.trim_start_matches('/')
        ),
        pulled_bytes,
        if reply.ok {
            "ok"
        } else if is_self_loop {
            "denied"
        } else {
            "error"
        },
        if reply.ok {
            format!(
                "files={}; corrupt={corrupt_cnt}; too_large={too_large_cnt}; skipped_seen={}; skipped_fresh={}",
                reply.files.len(),
                reply.skipped_seen,
                reply.skipped_fresh
            )
        } else {
            format!("code={}", reply.error_code.as_deref().unwrap_or("UNKNOWN"))
        },
    );

    if !reply.ok && reply.error_code.as_deref() == Some("GATEWAY_OVERLOADED") {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(RETRY_AFTER, HeaderValue::from_static("5"))],
            Json(reply),
        )
            .into_response();
    }
    if is_self_loop {
        return (StatusCode::FORBIDDEN, Json(reply)).into_response();
    }
    attach_body_guard((StatusCode::OK, Json(reply)).into_response(), mem_guards)
}

async fn handle_outbound_ack_remote(
    State(state): State<Arc<XshippingApiState>>,
    Extension(ctx): Extension<XshippingAdmissionContext>,
    Json(req): Json<AckRemoteRequest>,
) -> Response {
    let runtime_env = ctx.runtime_env;
    let t0 = ctx.t0;
    let hard_timeout =
        Duration::from_millis(req.timeout_ms.clamp(5_000, MAX_HARD_OUTBOUND_TIMEOUT_MS));
    let deadline = t0 + hard_timeout;

    if let Err((code, msg)) = state.check_sandbox_policy(runtime_env, &req.host, req.port) {
        state.audit_policy_block(
            runtime_env,
            "outbound_ack_remote",
            &req.protocol,
            &req.host,
            req.port,
            &req.remote_path,
            0,
            code,
            &msg,
        );
        return (
            StatusCode::FORBIDDEN,
            Json(OutboundAckRemoteReply::err(code, msg)),
        )
            .into_response();
    }
    let proto = match state.check_outbound_protocol(&req.protocol, &req.host, req.port) {
        Ok(p) => p,
        Err((code, msg)) => {
            state.audit_policy_block(
                runtime_env,
                "outbound_ack_remote",
                &req.protocol,
                &req.host,
                req.port,
                &req.remote_path,
                0,
                code,
                &msg,
            );
            return (
                StatusCode::FORBIDDEN,
                Json(OutboundAckRemoteReply::err(code, msg)),
            )
                .into_response();
        }
    };
    if let Err((code, msg)) = state.check_egress_proxy_allowlist(req.egress_proxy_url.as_deref()) {
        state.audit_policy_block(
            runtime_env,
            "outbound_ack_remote",
            proto,
            &req.host,
            req.port,
            &req.remote_path,
            0,
            code,
            &msg,
        );
        return (
            StatusCode::FORBIDDEN,
            Json(OutboundAckRemoteReply::err(code, msg)),
        )
            .into_response();
    }
    let Some(_account_permit) =
        state.try_acquire_account_slot(runtime_env, &req.host, req.port, &req.username)
    else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, HeaderValue::from_static("5"))],
            Json(OutboundAckRemoteReply::err(
                "MANIFEST_ACCOUNT_BUSY",
                "per-account concurrent outbound session cap reached",
            )),
        )
            .into_response();
    };

    let policy_str = req.policy.trim();
    let resolved_target_addrs = if policy_str == "none" {
        None
    } else {
        if proto != "sftp"
            && req
                .egress_proxy_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
        {
            return (
                StatusCode::OK,
                Json(OutboundAckRemoteReply::err(
                    "PROXY_UNSUPPORTED_FOR_FTPS",
                    "egress_proxy_url is not supported for FTPS/FTP (fail-closed; refusing silent direct bypass)",
                )),
            )
                .into_response();
        }
        let dns_wait = remaining_budget(deadline).min(XSHIPPING_CONNECT_STEP_TIMEOUT);
        if dns_wait.is_zero() {
            return (
                StatusCode::OK,
                Json(OutboundAckRemoteReply::err(
                    "OUTBOUND_SESSION_TIMEOUT",
                    format!(
                        "ack-remote exceeded {}ms timeout before DNS",
                        hard_timeout.as_millis()
                    ),
                )),
            )
                .into_response();
        }
        let addrs = match tokio::time::timeout(
            dns_wait,
            resolve_and_validate_strict_ssrf(&req.host, req.port, "target"),
        )
        .await
        {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => {
                return (
                    StatusCode::OK,
                    Json(OutboundAckRemoteReply::err(e.code, e.message)),
                )
                    .into_response();
            }
            Err(_) => {
                return (
                    StatusCode::OK,
                    Json(OutboundAckRemoteReply::err(
                        "DNS_RESOLVE_TIMEOUT",
                        format!(
                            "target DNS resolve exceeded {}ms timeout",
                            dns_wait.as_millis()
                        ),
                    )),
                )
                    .into_response();
            }
        };
        let sb_wait = remaining_budget(deadline);
        if sb_wait.is_zero() {
            return (
                StatusCode::OK,
                Json(OutboundAckRemoteReply::err(
                    "OUTBOUND_SESSION_TIMEOUT",
                    format!(
                        "ack-remote exceeded {}ms timeout before sandbox check",
                        hard_timeout.as_millis()
                    ),
                )),
            )
                .into_response();
        }
        if let Err((code, msg)) =
            state.check_self_loop_policy(&addrs, req.host_key_sha256.as_deref())
        {
            state.audit_policy_block(
                runtime_env,
                "outbound_ack_remote",
                proto,
                &req.host,
                req.port,
                &req.remote_path,
                0,
                code,
                &msg,
            );
            return (
                StatusCode::FORBIDDEN,
                Json(OutboundAckRemoteReply::err(code, msg)),
            )
                .into_response();
        }
        match tokio::time::timeout(
            sb_wait,
            state.check_resolved_sandbox_policy(runtime_env, &addrs),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err((code, msg))) if code == "SANDBOX_POLICY_UNVERIFIED" => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(RETRY_AFTER, HeaderValue::from_static("5"))],
                    Json(OutboundAckRemoteReply::err(code, msg)),
                )
                    .into_response();
            }
            Ok(Err((code, msg))) => {
                state.audit_policy_block(
                    runtime_env,
                    "outbound_ack_remote",
                    proto,
                    &req.host,
                    req.port,
                    &req.remote_path,
                    0,
                    code,
                    &msg,
                );
                return (
                    StatusCode::FORBIDDEN,
                    Json(OutboundAckRemoteReply::err(code, msg)),
                )
                    .into_response();
            }
            Err(_) => {
                return (
                    StatusCode::OK,
                    Json(OutboundAckRemoteReply::err(
                        "OUTBOUND_SESSION_TIMEOUT",
                        "sandbox DNS policy verification exceeded remaining ack-remote timeout",
                    )),
                )
                    .into_response();
            }
        }
        Some(addrs)
    };

    let transfer_budget = remaining_budget(deadline);
    if policy_str != "none" && transfer_budget < Duration::from_secs(2) {
        return (
            StatusCode::OK,
            Json(OutboundAckRemoteReply::err(
                "OUTBOUND_SESSION_TIMEOUT",
                format!(
                    "remaining ack-remote budget ({}ms) insufficient before upstream connect",
                    transfer_budget.as_millis()
                ),
            )),
        )
            .into_response();
    }

    let creds = OutboundConnCreds {
        host: req.host.clone(),
        port: req.port,
        resolved_target_addrs,
        host_key_sha256: req.host_key_sha256.clone().unwrap_or_default(),
        forbidden_self_fingerprints: state.self_host_key_fingerprints_vec(),
        forbidden_self_tls_cert_sha256: state.self_tls_cert_sha256_vec(),
        ftps_implicit: req.ftps_implicit,
        tls_max_version: req.tls_max_version.clone(),
        username: req.username.clone(),
        password: req.password.clone(),
        ssh_private_key_pem: req.ssh_private_key_pem.clone(),
        egress_proxy_url: req.egress_proxy_url.clone(),
        egress_proxy_username: req.egress_proxy_username.clone(),
        egress_proxy_password: req.egress_proxy_password.clone(),
    };

    let fut = async {
        match proto {
            "sftp" => {
                xshipping_ack_remote_sftp(
                    &creds,
                    &req.remote_path,
                    req.policy.trim(),
                    req.archive_dir.as_deref(),
                )
                .await
            }
            "ftps" => {
                xshipping_ack_remote_ftp(
                    &creds,
                    true,
                    &req.remote_path,
                    req.policy.trim(),
                    req.archive_dir.as_deref(),
                )
                .await
            }
            "ftp" => {
                xshipping_ack_remote_ftp(
                    &creds,
                    false,
                    &req.remote_path,
                    req.policy.trim(),
                    req.archive_dir.as_deref(),
                )
                .await
            }
            _ => OutboundAckRemoteReply::err("UNSUPPORTED_PROTOCOL", "unsupported protocol"),
        }
    };

    let reply = match tokio::time::timeout(transfer_budget, fut).await {
        Ok(r) => r,
        Err(_) => OutboundAckRemoteReply::err(
            "OUTBOUND_SESSION_TIMEOUT",
            format!("ack-remote exceeded {}ms timeout", hard_timeout.as_millis()),
        ),
    };
    let is_self_loop = !reply.ok && reply.error_code.as_deref() == Some("SELF_LOOP_FORBIDDEN");
    state.spawn_audit(
        format!("xs:{}", runtime_env.as_str()),
        if is_self_loop {
            "policy_block"
        } else {
            "outbound_ack_remote"
        },
        format!(
            "{proto}://{}:{}/{}",
            creds.host,
            creds.port,
            req.remote_path.trim_start_matches('/')
        ),
        0,
        if reply.ok {
            "ok"
        } else if is_self_loop {
            "denied"
        } else {
            "error"
        },
        if reply.ok {
            format!(
                "policy={}; result={}",
                req.policy.trim(),
                reply.action.as_deref().unwrap_or("ok")
            )
        } else {
            format!("code={}", reply.error_code.as_deref().unwrap_or("UNKNOWN"))
        },
    );
    if is_self_loop {
        return (StatusCode::FORBIDDEN, Json(reply)).into_response();
    }
    (StatusCode::OK, Json(reply)).into_response()
}

async fn handle_upsert_inbound_account(
    State(state): State<Arc<XshippingApiState>>,
    Extension(ctx): Extension<XshippingAdmissionContext>,
    Path(binding_id): Path<String>,
    Json(req): Json<UpsertInboundAccountRequest>,
) -> Response {
    let runtime_env = ctx.runtime_env;

    let binding_id = match validate_binding_id(&binding_id) {
        Ok(b) => b.to_string(),
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_BINDING_ID", msg),
    };
    let api_env = match validate_api_env(&req.env) {
        Ok(e) => e,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_ENV", msg),
    };
    if req.fencing_revision < 0 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "INVALID_FENCING_REVISION",
            "fencing_revision must be >= 0",
        );
    }

    let username = req.username.trim();
    let req_prefix = runtime_env.required_username_prefix();
    let valid_chars = !username.is_empty()
        && username.len() <= 64
        && username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid_chars || !username.starts_with(req_prefix) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "INVALID_MANAGED_USERNAME",
            format!(
                "managed username for {} must start with '{req_prefix}' and contain only [a-zA-Z0-9._-]",
                runtime_env.as_str()
            ),
        );
    }

    // Validate OpenSSH public keys upfront (S-1 hygiene: rejects malformed keys with 400 while allowing comments/commas)
    for (idx, raw_key) in req.ssh_public_keys.iter().enumerate() {
        if PublicKey::from_openssh(raw_key.trim()).is_err() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "INVALID_SSH_PUBLIC_KEY",
                format!("ssh_public_keys[{idx}] is not a valid OpenSSH public key"),
            );
        }
    }

    const MAX_INBOUND_IP_WHITELIST_ENTRIES: usize = 64;
    if req.ip_whitelist.len() > MAX_INBOUND_IP_WHITELIST_ENTRIES {
        return json_error(
            StatusCode::BAD_REQUEST,
            "INVALID_IP_WHITELIST",
            format!("ip_whitelist exceeds maximum {MAX_INBOUND_IP_WHITELIST_ENTRIES} entries"),
        );
    }
    let mut normalized_ips = Vec::with_capacity(req.ip_whitelist.len());
    for (idx, raw_ip) in req.ip_whitelist.iter().enumerate() {
        let trimmed = raw_ip.trim();
        if trimmed.is_empty() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "INVALID_IP_WHITELIST",
                format!("ip_whitelist[{idx}] must not be empty (use empty array [] for unrestricted access)"),
            );
        }
        if let Ok(net) = trimmed.parse::<IpNet>() {
            if net.prefix_len() == 0 {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "INVALID_IP_WHITELIST",
                    format!("ip_whitelist[{idx}] wildcard /0 CIDR is forbidden (use empty array [] if unrestricted)"),
                );
            }
            normalized_ips.push(net.to_string());
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            normalized_ips.push(canonical_ip(ip).to_string());
        } else {
            return json_error(
                StatusCode::BAD_REQUEST,
                "INVALID_IP_WHITELIST",
                format!("ip_whitelist[{idx}] is not a valid IP address or CIDR"),
            );
        }
    }

    let password_hash = if req.clear_password {
        None
    } else if let Some(raw_pw) = req
        .password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut pw_owned = raw_pw.to_string();
        let cpu_permit = match tokio::time::timeout(
            state.cpu_sem_timeout,
            state.cpu_sem.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => {
                pw_owned.zeroize();
                return build_retryable_handler_503(
                    false,
                    "CPU_POOL_CLOSED",
                    "cpu_pool_closed",
                    "gateway shutting down",
                    ctx.t0,
                );
            }
            Err(_) => {
                pw_owned.zeroize();
                return build_retryable_handler_503(
                    false,
                    "CPU_POOL_BUSY",
                    "cpu_pool_busy",
                    "gateway CPU pool busy; safe to retry",
                    ctx.t0,
                );
            }
        };
        let hashed = match tokio::task::spawn_blocking(move || {
            let _permit = cpu_permit;
            let h = hash_password_pbkdf2(&pw_owned);
            pw_owned.zeroize();
            h
        })
        .await
        {
            Ok(h) => h,
            Err(e) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "PASSWORD_HASH_FAILED",
                    format!("failed to hash password: {e}"),
                );
            }
        };
        Some(hashed)
    } else {
        None
    };

    let input = ManagedUserUpsertInput {
        managed_env: runtime_env.as_str().to_string(),
        api_env: api_env.to_string(),
        external_binding_id: binding_id.clone(),
        username: username.to_string(),
        fencing_revision: req.fencing_revision,
        enabled: req.enabled,
        password_hash,
        clear_password: req.clear_password,
        ssh_public_keys: req.ssh_public_keys.join("\n"),
        allowed_ips: normalized_ips.join(","),
        note: format!(
            "Xshipping managed inbound ({}/{}/{})",
            runtime_env.as_str(),
            api_env,
            binding_id
        ),
    };

    match state.db.upsert_xshipping_managed_user(&input).await {
        Ok(UpsertManagedUserOutcome::Upserted {
            username,
            fencing_revision,
            ..
        }) => {
            // Immediate in-request AuthService memory reload (I1) — zero 1h lag
            if let Err(e) = state.auth.reload_from_db().await {
                tracing::error!(
                    error = %e,
                    binding_id = %binding_id,
                    "managed user persisted but immediate AuthService reload failed"
                );
                return json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "AUTH_RELOAD_FAILED",
                    format!("account saved but memory reload failed: {e}"),
                );
            }
            state.spawn_audit(
                username.clone(),
                "inbound_account_sync",
                format!("{}/{}/{}", runtime_env.as_str(), api_env, binding_id),
                0,
                "ok",
                format!("enabled={}; rev={fencing_revision}", req.enabled),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "binding_id": binding_id,
                    "username": username,
                    "fencing_revision": fencing_revision,
                })),
            )
                .into_response()
        }
        Ok(UpsertManagedUserOutcome::StaleRevision {
            current_fencing_revision,
        }) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "STALE_FENCING_REVISION",
                "error_message": format!(
                    "fencing_revision {} is older than current {}",
                    req.fencing_revision, current_fencing_revision
                ),
                "current_fencing_revision": current_fencing_revision,
            })),
        )
            .into_response(),
        Ok(UpsertManagedUserOutcome::UsernameConflict) => json_error(
            StatusCode::CONFLICT,
            "USERNAME_CONFLICT",
            "username is already assigned to another account",
        ),
        Err(e) => {
            tracing::error!(error = %e, binding_id = %binding_id, "failed to upsert managed inbound account");
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "DB_UPSERT_FAILED",
                format!("failed to upsert managed account: {e}"),
            )
        }
    }
}

async fn handle_inbound_get_file(
    State(state): State<Arc<XshippingApiState>>,
    Extension(ctx): Extension<XshippingAdmissionContext>,
    Path((binding_id, raw_key)): Path<(String, String)>,
    Query(query): Query<InboundGetQuery>,
) -> Response {
    let runtime_env = ctx.runtime_env;

    let binding_id = match validate_binding_id(&binding_id) {
        Ok(b) => b,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_BINDING_ID", msg),
    };
    let api_env = match validate_api_env(&query.env) {
        Ok(e) => e,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_ENV", msg),
    };
    let key = match validate_inbound_key(&raw_key) {
        Ok(k) => k,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_KEY", msg),
    };

    let max_plain_bytes = query
        .max_bytes
        .map(|n| n.clamp(1, MAX_ACK_PLAINTEXT_BYTES))
        .unwrap_or(MAX_ACK_PLAINTEXT_BYTES);
    let base_filename = key.rsplit('/').next().unwrap_or(&key);
    let lower_name = base_filename.to_ascii_lowercase();
    let needs_cpu_decompress =
        query.decompress && (lower_name.ends_with(".gz") || lower_name.ends_with(".zip"));

    let s3_key = inbox_s3_key(runtime_env, api_env, binding_id, &key);
    let meta = match state.op.stat(&s3_key).await {
        Ok(m) => m,
        Err(e) if e.kind() == opendal::ErrorKind::NotFound => {
            return json_error(
                StatusCode::NOT_FOUND,
                "FILE_NOT_FOUND",
                "inbound file not found",
            );
        }
        Err(e) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                "STORAGE_ERROR",
                format!("failed to stat inbound file: {e}"),
            );
        }
    };

    let meta_etag = meta.etag().map(normalize_etag).filter(|s| !s.is_empty());
    let raw_len = meta.content_length() as usize;

    // Early stat-based size rejection BEFORE buffering object into RAM:
    // 1) Raw object exceeds 16 MiB cap; OR
    // 2) No decompression will occur (plain file or `decompress=false`) and raw object exceeds `max_bytes`.
    let oversized_raw = raw_len > MAX_INBOUND_RAW_READ_BYTES;
    let oversized_plain_pre_read = !needs_cpu_decompress && raw_len > max_plain_bytes;
    if oversized_raw || oversized_plain_pre_read {
        let etag_opt = match meta_etag {
            Some(et) => Some(et),
            None => match compute_streaming_sha256_etag(&state.op, &s3_key, meta.content_length())
                .await
            {
                Ok(et) => Some(et),
                Err(e) if e.kind() == opendal::ErrorKind::NotFound => {
                    return json_error(
                        StatusCode::NOT_FOUND,
                        "FILE_NOT_FOUND",
                        "inbound file not found",
                    );
                }
                Err(e) if e.kind() == opendal::ErrorKind::RangeNotSatisfied => {
                    // Object > 64 MiB and storage returned no ETag: still fail fast with 413 instead of hanging.
                    None
                }
                Err(e) => {
                    return json_error(
                        StatusCode::BAD_GATEWAY,
                        "STORAGE_ERROR",
                        format!("failed to compute oversized file ETag: {e}"),
                    );
                }
            },
        };
        let mut resp = if oversized_raw {
            json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "ACK_FILE_TOO_LARGE",
                "inbound file exceeds maximum readable size",
            )
        } else {
            json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "ACK_PLAINTEXT_TOO_LARGE",
                format!(
                    "inbound file exceeds requested {} byte limit (got {} bytes)",
                    max_plain_bytes, raw_len
                ),
            )
        };
        if let Some(etag_hdr) = etag_opt {
            if let Ok(v) = HeaderValue::from_str(&etag_hdr) {
                resp.headers_mut().insert(ETAG, v);
            }
        }
        return resp;
    }

    // Reserve working-set RAM (raw object + bounded decompression output if applicable) BEFORE `op.read()`
    let working_set_bytes = raw_len.saturating_add(if needs_cpu_decompress {
        max_plain_bytes
    } else {
        0
    });
    let Some(mem_guard) = state.try_reserve_memory(working_set_bytes) else {
        return build_retryable_handler_503(
            false,
            "GATEWAY_OVERLOADED",
            "gateway_overloaded",
            "sftp-gateway memory budget exhausted; safe to retry",
            ctx.t0,
        );
    };

    // Single S3 read for <= 16 MiB objects; reuse read bytes if meta.etag() is absent (zero double read!)
    let raw_bytes = match state.op.read(&s3_key).await {
        Ok(buf) => buf.to_bytes(),
        Err(e) if e.kind() == opendal::ErrorKind::NotFound => {
            return json_error(
                StatusCode::NOT_FOUND,
                "FILE_NOT_FOUND",
                "inbound file not found",
            );
        }
        Err(e) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                "STORAGE_ERROR",
                format!("failed to read inbound file: {e}"),
            );
        }
    };

    let etag_hdr =
        meta_etag.unwrap_or_else(|| format!("sha256-{}", hex::encode(Sha256::digest(&raw_bytes))));

    if raw_bytes.len() > MAX_INBOUND_RAW_READ_BYTES {
        let mut resp = json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "ACK_FILE_TOO_LARGE",
            "inbound file exceeds maximum readable size",
        );
        if let Ok(v) = HeaderValue::from_str(&etag_hdr) {
            resp.headers_mut().insert(ETAG, v);
        }
        return resp;
    }
    if !needs_cpu_decompress && raw_bytes.len() > max_plain_bytes {
        let mut resp = json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "ACK_PLAINTEXT_TOO_LARGE",
            format!(
                "inbound file exceeds requested {} byte limit (got {} bytes)",
                max_plain_bytes,
                raw_bytes.len()
            ),
        );
        if let Ok(v) = HeaderValue::from_str(&etag_hdr) {
            resp.headers_mut().insert(ETAG, v);
        }
        return resp;
    }

    let cpu_permit = if needs_cpu_decompress {
        match tokio::time::timeout(state.cpu_sem_timeout, state.cpu_sem.clone().acquire_owned())
            .await
        {
            Ok(Ok(p)) => Some(p),
            Ok(Err(_)) => {
                return build_retryable_handler_503(
                    false,
                    "CPU_POOL_CLOSED",
                    "cpu_pool_closed",
                    "gateway shutting down",
                    ctx.t0,
                );
            }
            Err(_) => {
                return build_retryable_handler_503(
                    false,
                    "CPU_POOL_BUSY",
                    "cpu_pool_busy",
                    "gateway CPU pool busy; safe to retry",
                    ctx.t0,
                );
            }
        }
    } else {
        None
    };
    let (effective_filename, plain) = match maybe_decompress_by_filename_with_permit(
        base_filename.to_string(),
        raw_bytes,
        query.decompress,
        max_plain_bytes,
        cpu_permit,
    )
    .await
    {
        Ok(pair) => pair,
        Err(DecompressError::BombExceeded) => {
            let mut resp = json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "ACK_PLAINTEXT_TOO_LARGE",
                format!("decompressed ACK exceeds {} byte limit", max_plain_bytes),
            );
            if let Ok(v) = HeaderValue::from_str(&etag_hdr) {
                resp.headers_mut().insert(ETAG, v);
            }
            return resp;
        }
        Err(DecompressError::InvalidArchive(msg)) => {
            let mut resp = json_error(StatusCode::UNPROCESSABLE_ENTITY, "DECOMPRESS_FAILED", msg);
            if let Ok(v) = HeaderValue::from_str(&etag_hdr) {
                resp.headers_mut().insert(ETAG, v);
            }
            return resp;
        }
    };

    if plain.len() > max_plain_bytes {
        let mut resp = json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "ACK_PLAINTEXT_TOO_LARGE",
            format!(
                "plaintext ACK exceeds {} byte limit (got {} bytes)",
                max_plain_bytes,
                plain.len()
            ),
        );
        if let Ok(v) = HeaderValue::from_str(&etag_hdr) {
            resp.headers_mut().insert(ETAG, v);
        }
        return resp;
    }

    let plain_len = plain.len() as u64;
    let mut resp = (StatusCode::OK, plain).into_response();
    if let Ok(v) = HeaderValue::from_str(&etag_hdr) {
        resp.headers_mut().insert(ETAG, v);
    }
    if let Ok(v) = HeaderValue::from_str(guess_content_type(&effective_filename)) {
        resp.headers_mut().insert(CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&effective_filename) {
        resp.headers_mut()
            .insert(axum::http::HeaderName::from_static("x-sg-filename"), v);
    }
    state.spawn_audit(
        binding_id.to_string(),
        "inbound_download",
        s3_key,
        plain_len,
        "ok",
        format!("env={}/{}; file={effective_filename}", runtime_env.as_str(), api_env),
    );
    attach_body_guard(resp, mem_guard)
}

async fn move_inbound_with_etag_cas(
    state: &XshippingApiState,
    runtime_env: RuntimeEnv,
    api_env: &str,
    binding_id: &str,
    key: &str,
    expected_etag: &str,
    dest_dir: &'static str,
) -> std::result::Result<String, Response> {
    let expected_norm = normalize_etag(expected_etag);
    if expected_norm.is_empty() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "EXPECTED_ETAG_REQUIRED",
            "expected_etag is required for CAS",
        ));
    }

    let src_key = inbox_s3_key(runtime_env, api_env, binding_id, key);
    let meta = match state.op.stat(&src_key).await {
        Ok(m) => m,
        Err(e) if e.kind() == opendal::ErrorKind::NotFound => {
            return Err(json_error(
                StatusCode::NOT_FOUND,
                "FILE_NOT_FOUND",
                "inbound file not found",
            ));
        }
        Err(e) => {
            return Err(json_error(
                StatusCode::BAD_GATEWAY,
                "STORAGE_ERROR",
                format!("failed to stat inbound file: {e}"),
            ));
        }
    };

    let actual_etag = resolve_object_etag(&state.op, &src_key, meta.content_length(), meta.etag())
        .await
        .map_err(|e| {
            if e.kind() == opendal::ErrorKind::NotFound {
                json_error(
                    StatusCode::NOT_FOUND,
                    "FILE_NOT_FOUND",
                    "inbound file not found",
                )
            } else {
                json_error(
                    StatusCode::BAD_GATEWAY,
                    "STORAGE_ERROR",
                    format!("failed to read file ETag: {e}"),
                )
            }
        })?;

    if actual_etag != expected_norm {
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ETAG_MISMATCH",
                "error_message": "inbound file was overwritten by a newer upload; refusing to delete unread version",
                "current_etag": actual_etag,
                "actual_etag": actual_etag,
            })),
        )
            .into_response());
    }

    let dest_key = archive_or_quarantine_s3_key(
        runtime_env,
        api_env,
        binding_id,
        dest_dir,
        &actual_etag,
        key,
    );
    if let Err(e) = state.op.copy(&src_key, &dest_key).await {
        if e.kind() == opendal::ErrorKind::NotFound {
            return Err(json_error(
                StatusCode::NOT_FOUND,
                "FILE_NOT_FOUND",
                "inbound file not found",
            ));
        }
        if e.kind() == opendal::ErrorKind::Unsupported {
            let data = state.op.read(&src_key).await.map_err(|re| {
                if re.kind() == opendal::ErrorKind::NotFound {
                    json_error(
                        StatusCode::NOT_FOUND,
                        "FILE_NOT_FOUND",
                        "inbound file not found",
                    )
                } else {
                    json_error(
                        StatusCode::BAD_GATEWAY,
                        "STORAGE_COPY_FAILED",
                        format!("failed to read inbound file for {dest_dir}: {re}"),
                    )
                }
            })?;
            state.op.write(&dest_key, data).await.map_err(|we| {
                json_error(
                    StatusCode::BAD_GATEWAY,
                    "STORAGE_COPY_FAILED",
                    format!("failed to write inbound file to {dest_dir}: {we}"),
                )
            })?;
        } else {
            return Err(json_error(
                StatusCode::BAD_GATEWAY,
                "STORAGE_COPY_FAILED",
                format!("failed to copy inbound file to {dest_dir}: {e}"),
            ));
        }
    }

    // Re-check ETag before deleting inbox object so a concurrent overwrite mid-copy is never deleted!
    // Map post-copy NotFound to 404 FILE_NOT_FOUND (another worker already moved/deleted it).
    let post_meta = state.op.stat(&src_key).await.map_err(|e| {
        if e.kind() == opendal::ErrorKind::NotFound {
            json_error(
                StatusCode::NOT_FOUND,
                "FILE_NOT_FOUND",
                "inbound file not found",
            )
        } else {
            json_error(
                StatusCode::BAD_GATEWAY,
                "STORAGE_ERROR",
                format!("failed to verify inbound file before delete: {e}"),
            )
        }
    })?;
    let post_etag = resolve_object_etag(
        &state.op,
        &src_key,
        post_meta.content_length(),
        post_meta.etag(),
    )
    .await
    .map_err(|e| {
        if e.kind() == opendal::ErrorKind::NotFound {
            json_error(
                StatusCode::NOT_FOUND,
                "FILE_NOT_FOUND",
                "inbound file not found",
            )
        } else {
            json_error(
                StatusCode::BAD_GATEWAY,
                "STORAGE_ERROR",
                format!("failed to re-check ETag: {e}"),
            )
        }
    })?;
    if post_etag != expected_norm {
        return Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "error_code": "ETAG_MISMATCH",
                "error_message": "inbound file changed during archival; keeping newer upload intact",
                "current_etag": post_etag,
                "actual_etag": post_etag,
            })),
        )
            .into_response());
    }

    if let Err(e) = state.op.delete(&src_key).await {
        if e.kind() != opendal::ErrorKind::NotFound {
            return Err(json_error(
                StatusCode::BAD_GATEWAY,
                "STORAGE_DELETE_FAILED",
                format!("failed to remove archived inbox file: {e}"),
            ));
        }
    }

    Ok(dest_key)
}

async fn handle_inbound_ack(
    State(state): State<Arc<XshippingApiState>>,
    Extension(ctx): Extension<XshippingAdmissionContext>,
    Path(binding_id): Path<String>,
    Json(req): Json<InboundAckRequest>,
) -> Response {
    let runtime_env = ctx.runtime_env;
    let binding_id = match validate_binding_id(&binding_id) {
        Ok(b) => b,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_BINDING_ID", msg),
    };
    let api_env = match validate_api_env(&req.env) {
        Ok(e) => e,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_ENV", msg),
    };
    let key = match validate_inbound_key(&req.key) {
        Ok(k) => k,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_KEY", msg),
    };

    match move_inbound_with_etag_cas(
        &state,
        runtime_env,
        api_env,
        binding_id,
        &key,
        &req.expected_etag,
        "archive",
    )
    .await
    {
        Ok(archive_key) => {
            state.spawn_audit(
                binding_id.to_string(),
                "inbound_ack",
                archive_key.clone(),
                0,
                "ok",
                format!("env={}/{}", runtime_env.as_str(), api_env),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "archive_key": archive_key,
                })),
            )
                .into_response()
        }
        Err(resp) => resp,
    }
}

async fn handle_inbound_quarantine(
    State(state): State<Arc<XshippingApiState>>,
    Extension(ctx): Extension<XshippingAdmissionContext>,
    Path(binding_id): Path<String>,
    Json(req): Json<InboundQuarantineRequest>,
) -> Response {
    let runtime_env = ctx.runtime_env;
    let binding_id = match validate_binding_id(&binding_id) {
        Ok(b) => b,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_BINDING_ID", msg),
    };
    let api_env = match validate_api_env(&req.env) {
        Ok(e) => e,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_ENV", msg),
    };
    let key = match validate_inbound_key(&req.key) {
        Ok(k) => k,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_KEY", msg),
    };

    match move_inbound_with_etag_cas(
        &state,
        runtime_env,
        api_env,
        binding_id,
        &key,
        &req.expected_etag,
        "quarantine",
    )
    .await
    {
        Ok(quarantine_key) => {
            let db = state.db.clone();
            let reason = req.reason.clone();
            let qkey_log = quarantine_key.clone();
            let b_log = binding_id.to_string();
            tokio::spawn(async move {
                db.write_audit(AuditEvent {
                    protocol: "xshipping".to_string(),
                    username: b_log,
                    action: "inbound_quarantine".to_string(),
                    path: qkey_log,
                    size_bytes: 0,
                    status: "ok".to_string(),
                    detail: reason,
                    remote_ip: String::new(),
                })
                .await;
            });
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "quarantine_key": quarantine_key,
                })),
            )
                .into_response()
        }
        Err(resp) => resp,
    }
}

async fn handle_inbound_stale_files(
    State(state): State<Arc<XshippingApiState>>,
    Extension(ctx): Extension<XshippingAdmissionContext>,
    Query(query): Query<StaleFilesQuery>,
) -> Response {
    let runtime_env = ctx.runtime_env;

    let api_envs: Vec<&'static str> = match query
        .env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match validate_api_env(raw) {
            Ok(e) => vec![e],
            Err(msg) => return json_error(StatusCode::BAD_REQUEST, "INVALID_API_ENV", msg),
        },
        // Production (`live`) ALWAYS prioritized ahead of `test` so test accounts can never starve live ACKs!
        None => vec!["live", "test"],
    };

    const STALE_FILES_SOFT_DEADLINE: Duration = Duration::from_secs(6);
    const MAX_SCANNED_PER_BINDING: usize = 500;
    let scan_deadline = Instant::now() + STALE_FILES_SOFT_DEADLINE;
    let limit = query.limit.clamp(1, 500);
    let min_age_secs = query.min_age_secs;
    let now_secs = Utc::now().timestamp();
    let mut files = Vec::new();
    let mut partial = false;
    let mut failed_bindings: usize = 0;

    // Walk non-recursively down `xshipping/{runtime_env}/{api_env}/` -> `{binding_id}/`
    // and list each `{binding_id}/inbox/` concurrently (bounded=8) using inline ListObjectsV2 metadata
    // under a 6s internal soft deadline (< Xshipping's 10s client timeout) and per-binding scan cap,
    // gracefully preserving healthy bindings if any single binding errors or times out.
    for api_env in api_envs {
        if files.len() >= limit || Instant::now() >= scan_deadline {
            if Instant::now() >= scan_deadline && files.len() < limit {
                partial = true;
            }
            break;
        }
        let env_prefix = format!("xshipping/{}/{api_env}/", runtime_env.as_str());
        let env_list_budget = scan_deadline.saturating_duration_since(Instant::now());
        let mut binding_lister = match tokio::time::timeout(
            env_list_budget,
            state.op.lister_with(&env_prefix),
        )
        .await
        {
            Ok(Ok(l)) => l,
            Ok(Err(e)) if e.kind() == opendal::ErrorKind::NotFound => continue,
            Ok(Err(e)) => {
                if !files.is_empty() {
                    tracing::warn!(api_env, error = %e, "stale-files top-level list failed after partial results; returning partial");
                    partial = true;
                    failed_bindings += 1;
                    break;
                }
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "STORAGE_LIST_FAILED",
                    format!("failed to list inbound bindings: {e}"),
                );
            }
            Err(_) => {
                partial = true;
                break;
            }
        };

        let mut binding_ids: BTreeSet<String> = BTreeSet::new();
        loop {
            let rem = scan_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                partial = true;
                break;
            }
            let next_entry = match tokio::time::timeout(rem, binding_lister.try_next()).await {
                Ok(Ok(Some(v))) => v,
                Ok(Ok(None)) => break,
                Ok(Err(e)) if e.kind() == opendal::ErrorKind::NotFound => break,
                Ok(Err(e)) => {
                    if !files.is_empty() || !binding_ids.is_empty() {
                        tracing::warn!(api_env, error = %e, "stale-files binding iteration failed; proceeding with partial bindings");
                        partial = true;
                        failed_bindings += 1;
                        break;
                    }
                    return json_error(
                        StatusCode::BAD_GATEWAY,
                        "STORAGE_LIST_FAILED",
                        format!("error reading binding listing: {e}"),
                    );
                }
                Err(_) => {
                    partial = true;
                    break;
                }
            };
            let p = next_entry.path();
            let Some(rel) = p.strip_prefix(&env_prefix) else {
                continue;
            };
            let trimmed = rel.trim_end_matches('/');
            if trimmed.is_empty() || trimmed.contains('/') {
                continue;
            }
            binding_ids.insert(trimmed.to_string());
        }

        if binding_ids.is_empty() {
            continue;
        }

        let remaining = limit - files.len();
        let binding_count = binding_ids.len();
        let per_binding_cap = if binding_count <= 2 {
            remaining
        } else {
            remaining
                .div_ceil(binding_count)
                .saturating_mul(2)
                .max(4)
                .min(remaining)
                .min(64)
        };
        let op = state.op.clone();
        let env_prefix_arc = Arc::new(env_prefix);
        let results: Vec<(
            String,
            std::result::Result<(VecDeque<StaleInboundFile>, bool), String>,
        )> = futures::stream::iter(binding_ids.into_iter().map(|binding_id| {
            let op = op.clone();
            let env_prefix = env_prefix_arc.clone();
            async move {
                let rem = scan_deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return (binding_id, Err("soft_deadline_exceeded".to_string()));
                }
                let scan_fut = async {
                    let inbox_prefix = format!("{env_prefix}{binding_id}/inbox/");
                    let mut inbox_lister = match op.lister_with(&inbox_prefix).recursive(true).await
                    {
                        Ok(l) => l,
                        Err(e) if e.kind() == opendal::ErrorKind::NotFound => {
                            return Ok((VecDeque::new(), false));
                        }
                        Err(e) => {
                            return Err(format!("failed to list stale inbound files: {e}"));
                        }
                    };

                    let mut queue = VecDeque::new();
                    let mut scanned = 0usize;
                    let mut hit_scan_cap = false;
                    while queue.len() < per_binding_cap {
                        if scanned >= MAX_SCANNED_PER_BINDING {
                            hit_scan_cap = true;
                            break;
                        }
                        let entry = match inbox_lister.try_next().await {
                            Ok(Some(e)) => e,
                            Ok(None) => break,
                            Err(e) if e.kind() == opendal::ErrorKind::NotFound => break,
                            Err(e) => {
                                return Err(format!("error reading inbound listing: {e}"));
                            }
                        };
                        scanned += 1;

                        let path = entry.path();
                        if path.ends_with('/') {
                            continue;
                        }
                        let Some(key) = path.strip_prefix(&inbox_prefix) else {
                            continue;
                        };
                        if key.is_empty() || key.split('/').any(|seg| seg.starts_with('.')) {
                            continue;
                        }
                        let filename = key.rsplit('/').next().unwrap_or(key);
                        if is_ignorable_remote_ack_filename(filename) {
                            continue;
                        }

                        // Prefer inline ListObjectsV2 metadata (0 extra HEAD RTTs); only fall back to
                        // `stat()` when a backend (e.g. in-memory test operator) omits `last_modified`.
                        let inline_meta = entry.metadata();
                        let owned_meta;
                        let meta = if inline_meta.last_modified().is_some() {
                            inline_meta
                        } else {
                            owned_meta = match op.stat(path).await {
                                Ok(m) => m,
                                Err(_) => continue,
                            };
                            &owned_meta
                        };
                        if meta.mode() == EntryMode::DIR || meta.content_length() == 0 {
                            continue;
                        }
                        let age_secs = meta
                            .last_modified()
                            .map(|t| {
                                let st: std::time::SystemTime = t.into();
                                let dt: DateTime<Utc> = st.into();
                                now_secs.saturating_sub(dt.timestamp()).max(0) as u64
                            })
                            .unwrap_or(0);
                        if age_secs < min_age_secs {
                            continue;
                        }
                        let etag = meta.etag().map(normalize_etag).unwrap_or_default();
                        queue.push_back(StaleInboundFile {
                            binding_id: binding_id.clone(),
                            env: api_env.to_string(),
                            key: key.to_string(),
                            filename: filename.to_string(),
                            etag,
                            size_bytes: meta.content_length(),
                            age_secs,
                        });
                    }
                    Ok((queue, hit_scan_cap))
                };
                match tokio::time::timeout(rem, scan_fut).await {
                    Ok(res) => (binding_id, res),
                    Err(_) => (binding_id, Err("soft_deadline_exceeded".to_string())),
                }
            }
        }))
        .buffer_unordered(8)
        .collect()
        .await;

        let mut per_binding: BTreeMap<String, VecDeque<StaleInboundFile>> = BTreeMap::new();
        for (bid, res) in results {
            match res {
                Ok((q, hit_cap)) => {
                    if hit_cap {
                        partial = true;
                    }
                    if !q.is_empty() {
                        per_binding.insert(bid, q);
                    }
                }
                Err(msg) => {
                    partial = true;
                    failed_bindings += 1;
                    tracing::warn!(
                        runtime_env = runtime_env.as_str(),
                        api_env,
                        binding_id = %bid,
                        error = %msg,
                        "stale-files binding scan failed or timed out; preserving healthy bindings"
                    );
                }
            }
        }

        // Fair round-robin drain across all bindings in this `api_env` so no single binding
        // can starve sibling accounts when total stale files exceed `limit`.
        while files.len() < limit && !per_binding.is_empty() {
            let mut empty_keys = Vec::new();
            for (bid, q) in per_binding.iter_mut() {
                if files.len() >= limit {
                    break;
                }
                if let Some(item) = q.pop_front() {
                    files.push(item);
                }
                if q.is_empty() {
                    empty_keys.push(bid.clone());
                }
            }
            for k in empty_keys {
                per_binding.remove(&k);
            }
        }
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "files": files,
            "partial": partial,
            "failed_bindings": failed_bindings,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn test_state_with_cfg(cfg: XshippingConfig) -> Result<Arc<XshippingApiState>> {
        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let db = XsqldClient::new("http://127.0.0.1:1", "k", None).unwrap();
        let auth = AuthService::new(db.clone());
        Ok(Arc::new(XshippingApiState::from_config(
            &cfg, db, auth, op,
        )?))
    }

    fn base_cfg() -> XshippingConfig {
        XshippingConfig {
            staging_token: Some("stg_token_aaaaaaaaaaaaaaaa".into()),
            staging_token_next: Some("stg_next_bbbbbbbbbbbbbbbb".into()),
            prod_token: Some("prd_token_cccccccccccccccc".into()),
            prod_token_next: None,
            sandbox_hosts: vec!["150.158.223.201:50122".into()],
            plaintext_ftp_allowlist: vec!["legacy.carrier.test:21".into()],
            prod_concurrency: 64,
            staging_concurrency: 16,
            per_account_concurrency: 2,
            ..Default::default()
        }
    }

    #[test]
    fn test_disjoint_keyrings_startup_assert_and_runtime_env_derivation() {
        // Overlapping Staging & Prod tokens MUST Fail-Closed at startup
        let mut overlap = base_cfg();
        overlap.prod_token_next = Some("stg_next_bbbbbbbbbbbbbbbb".into());
        assert!(test_state_with_cfg(overlap).is_err());

        let state = test_state_with_cfg(base_cfg()).unwrap();

        let mut stg_hdrs = HeaderMap::new();
        stg_hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer stg_token_aaaaaaaaaaaaaaaa"),
        );
        // Even if caller sends spoofed header claiming prod, KeyRing strictly wins!
        stg_hdrs.insert("x-sg-runtime-env", HeaderValue::from_static("prod"));
        assert_eq!(
            state.authenticate_runtime_env(&stg_hdrs),
            Some(RuntimeEnv::Staging)
        );

        let mut prd_hdrs = HeaderMap::new();
        prd_hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer prd_token_cccccccccccccccc"),
        );
        assert_eq!(
            state.authenticate_runtime_env(&prd_hdrs),
            Some(RuntimeEnv::Prod)
        );
    }

    #[test]
    fn test_bidirectional_sandbox_hosts_and_protocol_guards() {
        let state = test_state_with_cfg(base_cfg()).unwrap();

        // Staging MUST match sandbox_hosts
        assert!(state
            .check_sandbox_policy(RuntimeEnv::Staging, "150.158.223.201", 50122)
            .is_ok());
        assert_eq!(
            state
                .check_sandbox_policy(RuntimeEnv::Staging, "prod.carrier.com", 22)
                .unwrap_err()
                .0,
            "SANDBOX_HOST_REQUIRED"
        );

        // Prod FORBIDDEN to match sandbox_hosts
        assert_eq!(
            state
                .check_sandbox_policy(RuntimeEnv::Prod, "150.158.223.201", 50122)
                .unwrap_err()
                .0,
            "SANDBOX_HOST_FORBIDDEN_IN_PROD"
        );
        assert!(state
            .check_sandbox_policy(RuntimeEnv::Prod, "prod.carrier.com", 22)
            .is_ok());

        // Plaintext FTP rejected unless in server-side env allowlist
        assert_eq!(
            state
                .check_outbound_protocol("ftp", "prod.carrier.com", 21)
                .unwrap_err()
                .0,
            "PLAINTEXT_FTP_FORBIDDEN"
        );
        assert_eq!(
            state
                .check_outbound_protocol("ftp", "legacy.carrier.test", 21)
                .unwrap(),
            "ftp"
        );
        assert_eq!(
            state
                .check_outbound_protocol("ftps", "prod.carrier.com", 21)
                .unwrap(),
            "ftps"
        );
    }

    #[test]
    fn test_env_semaphores_and_per_account_semaphore() {
        let state = test_state_with_cfg(base_cfg()).unwrap();
        assert_eq!(state.prod_sem.available_permits(), 64);
        assert_eq!(state.staging_sem.available_permits(), 16);

        let p1 = state
            .try_acquire_account_slot(RuntimeEnv::Staging, "150.158.223.201", 50122, "u1")
            .unwrap();
        let p2 = state
            .try_acquire_account_slot(RuntimeEnv::Staging, "150.158.223.201", 50122, "u1")
            .unwrap();
        assert!(state
            .try_acquire_account_slot(RuntimeEnv::Staging, "150.158.223.201", 50122, "u1")
            .is_none());
        drop(p1);
        assert!(state
            .try_acquire_account_slot(RuntimeEnv::Staging, "150.158.223.201", 50122, "u1")
            .is_some());
        drop(p2);
    }

    #[tokio::test]
    async fn test_inbound_get_etag_cas_ack_quarantine_and_stale_files() {
        let state = test_state_with_cfg(base_cfg()).unwrap();
        let app = build_xshipping_router(state.clone());

        // Seed staging & prod files in S3
        state
            .op
            .write(
                "xshipping/staging/test/bind_yodel/inbox/ack_001.xml",
                "<ack>OK</ack>",
            )
            .await
            .unwrap();
        state
            .op
            .write(
                "xshipping/staging/test/bind_yodel/inbox/.hidden.tmp",
                "ignored",
            )
            .await
            .unwrap();
        state
            .op
            .write(
                "xshipping/prod/live/bind_yodel/inbox/prod_secret.xml",
                "<ack>PROD</ack>",
            )
            .await
            .unwrap();

        // 1. GET file with staging key returns plaintext + ETag
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/ack_001.xml?env=test&decompress=true")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let etag_v1 = res
            .headers()
            .get(ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(!etag_v1.is_empty());

        // 2. Simulate same-name overwrite (v2 uploaded before v1 ack) -> ack with v1 ETag MUST return 409!
        state
            .op
            .write(
                "xshipping/staging/test/bind_yodel/inbox/ack_001.xml",
                "<ack>V2_NEW_CONTENT</ack>",
            )
            .await
            .unwrap();
        let ack_conflict = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/ack")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "env": "test",
                            "key": "ack_001.xml",
                            "expected_etag": etag_v1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ack_conflict.status(), StatusCode::CONFLICT);
        let conflict_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ack_conflict.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            conflict_body["current_etag"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "409 conflict must expose current_etag"
        );
        // Verify unread v2 was NOT deleted!
        let still_there = state
            .op
            .read("xshipping/staging/test/bind_yodel/inbox/ack_001.xml")
            .await
            .unwrap();
        assert_eq!(
            still_there.to_bytes().as_ref(),
            b"<ack>V2_NEW_CONTENT</ack>"
        );

        // 3. Re-read v2 ETag and ACK succeeds -> moved to archive/{YYYYMMDD}/{etag_short}_ack_001.xml
        let res_v2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/ack_001.xml?env=test")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let etag_v2 = res_v2
            .headers()
            .get(ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_ne!(etag_v1, etag_v2);

        let ack_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/ack")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "env": "test",
                            "key": "ack_001.xml",
                            "expected_etag": etag_v2
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ack_ok.status(), StatusCode::OK);
        let ack_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ack_ok.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        let archive_key = ack_body["archive_key"].as_str().unwrap();
        assert!(archive_key.starts_with("xshipping/staging/test/bind_yodel/archive/"));
        assert!(state
            .op
            .stat("xshipping/staging/test/bind_yodel/inbox/ack_001.xml")
            .await
            .is_err());
        assert!(state.op.stat(archive_key).await.is_ok());

        // 4. Poison pill quarantine with ETag CAS
        state
            .op
            .write(
                "xshipping/staging/test/bind_yodel/inbox/bad.xml",
                "<<<corrupt",
            )
            .await
            .unwrap();
        let res_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/bad.xml?env=test")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let etag_bad = res_bad
            .headers()
            .get(ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let q_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/quarantine")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "env": "test",
                            "key": "bad.xml",
                            "expected_etag": etag_bad,
                            "reason": "xml parse error"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(q_ok.status(), StatusCode::OK);
        let q_body: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(q_ok.into_body(), 65536).await.unwrap())
                .unwrap();
        let q_key = q_body["quarantine_key"].as_str().unwrap();
        assert!(q_key.starts_with("xshipping/staging/test/bind_yodel/quarantine/"));
        assert!(state.op.stat(q_key).await.is_ok());

        // 5. Stale files are strictly isolated per runtime_env and skip hidden dirs / archive / quarantine
        state
            .op
            .write(
                "xshipping/staging/test/bind_yodel/inbox/stale_ack.csv",
                "id,status\n1,OK\n",
            )
            .await
            .unwrap();
        state
            .op
            .write(
                "xshipping/staging/test/bind_yodel/inbox/.work/hidden_ack.csv",
                "id,status\n2,SKIP\n",
            )
            .await
            .unwrap();
        let stale_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/stale-files?min_age_secs=0&limit=100")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_res.status(), StatusCode::OK);
        let stale_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(stale_res.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        let arr = stale_body["files"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["filename"], "stale_ack.csv");
        assert_eq!(arr[0]["env"], "test");

        // 6. Managed account username prefix enforcement (`xs_stg_` required for staging)
        let bad_user_res = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/internal/v1/xshipping/inbound/accounts/bind_yodel")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "env": "test",
                            "username": "xs_prd_wrong_prefix",
                            "fencing_revision": 1,
                            "enabled": true,
                            "ssh_public_keys": [],
                            "ip_whitelist": []
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_user_res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_outbound_push_framed_v1_guards_and_gzip_bomb() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let state = test_state_with_cfg(base_cfg()).unwrap();
        let app = build_xshipping_router(state);

        let build_frame = |meta: serde_json::Value, artifact: &[u8]| -> Vec<u8> {
            let meta_bytes = serde_json::to_vec(&meta).unwrap();
            let mut body = Vec::with_capacity(4 + meta_bytes.len() + artifact.len());
            body.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
            body.extend_from_slice(&meta_bytes);
            body.extend_from_slice(artifact);
            body
        };

        // 1. Staging token trying to push to non-sandbox host -> 403 SANDBOX_HOST_REQUIRED
        let meta_non_sandbox = serde_json::json!({
            "manifest_id": "m1",
            "attempt_token": "tok1",
            "attempt_no": 1,
            "protocol": "sftp",
            "host": "prod.carrier.example.com",
            "port": 22,
            "remote_dir": "/in",
            "filename": "PAN_001.txt",
            "host_key_sha256": "SHA256:test",
            "username": "u",
            "storage_codec": "raw",
            "raw_sha256": hex::encode(Sha256::digest(b"abc")),
            "raw_size_bytes": 3,
            "timeout_ms": 15000
        });
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/v1/xshipping/outbound/push")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .header("x-sg-delivery-format", "framed-v1")
                    .body(Body::from(build_frame(meta_non_sandbox, b"abc")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let j: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(j["error_code"], "SANDBOX_HOST_REQUIRED");

        // 2. Prod token trying to push to sandbox host -> 403 SANDBOX_HOST_FORBIDDEN_IN_PROD
        let meta_sandbox = serde_json::json!({
            "manifest_id": "m2",
            "attempt_token": "tok2",
            "attempt_no": 1,
            "protocol": "sftp",
            "host": "150.158.223.201",
            "port": 50122,
            "remote_dir": "/in",
            "filename": "PAN_001.txt",
            "host_key_sha256": "SHA256:test",
            "username": "u",
            "storage_codec": "raw",
            "raw_sha256": hex::encode(Sha256::digest(b"abc")),
            "raw_size_bytes": 3,
            "timeout_ms": 15000
        });
        let res2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/v1/xshipping/outbound/push")
                    .header(AUTHORIZATION, "Bearer prd_token_cccccccccccccccc")
                    .header("x-sg-delivery-format", "framed-v1")
                    .body(Body::from(build_frame(meta_sandbox.clone(), b"abc")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res2.status(), StatusCode::FORBIDDEN);
        let j2: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res2.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(j2["error_code"], "SANDBOX_HOST_FORBIDDEN_IN_PROD");

        // 3. Gzip decompression bomb (> 16 MiB) rejected cleanly before connecting
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        let zeros = vec![0u8; 1024 * 1024];
        for _ in 0..17 {
            enc.write_all(&zeros).unwrap();
        }
        let bomb = enc.finish().unwrap();
        let mut meta_bomb = meta_sandbox;
        meta_bomb["storage_codec"] = serde_json::json!("gzip");
        let res3 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/v1/xshipping/outbound/push")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .header("x-sg-delivery-format", "framed-v1")
                    .body(Body::from(build_frame(meta_bomb, &bomb)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res3.status(), StatusCode::OK);
        let j3: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res3.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(j3["ok"], false);
        assert_eq!(j3["error_code"], "ARTIFACT_TOO_LARGE");
    }

    #[tokio::test]
    async fn test_inbound_get_bomb_returns_413_corrupt_returns_422_and_null_host_key_deserializes()
    {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let state = test_state_with_cfg(base_cfg()).unwrap();
        let app = build_xshipping_router(state.clone());

        // 1. Gzip bomb stored in inbound inbox -> GET with decompress=true returns 413 + ETag
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        let zeros = vec![0u8; 1024 * 1024];
        for _ in 0..17 {
            enc.write_all(&zeros).unwrap();
        }
        let bomb = enc.finish().unwrap();
        state
            .op
            .write("xshipping/staging/test/bind_yodel/inbox/bomb.xml.gz", bomb)
            .await
            .unwrap();

        let res_bomb = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/bomb.xml.gz?env=test&decompress=true")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_bomb.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(res_bomb.headers().get(ETAG).is_some());

        // 2. Corrupt gzip stored in inbound inbox -> GET with decompress=true returns 422 + ETag
        state
            .op
            .write(
                "xshipping/staging/test/bind_yodel/inbox/corrupt.xml.gz",
                b"not-a-valid-gzip-stream".to_vec(),
            )
            .await
            .unwrap();
        let res_corrupt = app
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/corrupt.xml.gz?env=test&decompress=true")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_corrupt.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(res_corrupt.headers().get(ETAG).is_some());

        // 3. Explicit `"host_key_sha256": null` deserializes cleanly on PullAckRequest & AckRemoteRequest
        let pull_req: PullAckRequest = serde_json::from_value(serde_json::json!({
            "protocol": "ftps",
            "host": "150.158.223.201",
            "port": 21,
            "remote_dir": "/out",
            "host_key_sha256": null,
            "ftps_implicit": false,
            "username": "u",
            "password": "p",
            "seen_files": []
        }))
        .unwrap();
        assert!(pull_req.host_key_sha256.is_none());

        let ack_req: AckRemoteRequest = serde_json::from_value(serde_json::json!({
            "protocol": "ftps",
            "host": "150.158.223.201",
            "port": 21,
            "host_key_sha256": null,
            "ftps_implicit": false,
            "username": "u",
            "password": "p",
            "remote_path": "/out/ack.xml",
            "policy": "delete"
        }))
        .unwrap();
        assert!(ack_req.host_key_sha256.is_none());

        // 4. PullAckRequest max_age_secs & UpsertInboundAccountRequest clear_password wire fields
        assert!(pull_req.max_age_secs.is_none());
        let pull_req_with_age: PullAckRequest = serde_json::from_value(serde_json::json!({
            "protocol": "sftp",
            "host": "150.158.223.201",
            "port": 50122,
            "remote_dir": "/out",
            "username": "u",
            "max_age_secs": 1296000
        }))
        .unwrap();
        assert_eq!(pull_req_with_age.max_age_secs, Some(1_296_000));

        let upsert_clear: UpsertInboundAccountRequest = serde_json::from_value(serde_json::json!({
            "env": "test",
            "username": "xs_stg_yodel",
            "fencing_revision": 2,
            "clear_password": true
        }))
        .unwrap();
        assert!(upsert_clear.clear_password);
        let upsert_default: UpsertInboundAccountRequest =
            serde_json::from_value(serde_json::json!({
                "env": "test",
                "username": "xs_stg_yodel",
                "fencing_revision": 2
            }))
            .unwrap();
        assert!(!upsert_default.clear_password);
    }

    #[tokio::test]
    async fn test_inbound_oversized_raw_file_413_streaming_etag_quarantine_and_stale_files() {
        let state = test_state_with_cfg(base_cfg()).unwrap();
        let app = build_xshipping_router(state.clone());

        // 16 MiB + 1 KiB object (> MAX_INBOUND_RAW_READ_BYTES)
        let big = vec![b'X'; MAX_INBOUND_RAW_READ_BYTES + 1024];
        state
            .op
            .write("xshipping/staging/test/bind_yodel/inbox/huge.bin", big)
            .await
            .unwrap();

        // 1. GET must return 413 ACK_FILE_TOO_LARGE WITH streaming sha256-... ETag header
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/huge.bin?env=test&decompress=true")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let etag = res
            .headers()
            .get(ETAG)
            .expect("413 must carry authoritative ETag")
            .to_str()
            .unwrap()
            .to_string();
        assert!(etag.starts_with("sha256-"));

        // 2. stale-files must NOT download objects without meta.etag() (returns empty etag string)
        let stale_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/stale-files?min_age_secs=0&limit=10")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_res.status(), StatusCode::OK);
        let stale_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(stale_res.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(stale_json["files"][0]["filename"], "huge.bin");
        assert_eq!(stale_json["files"][0]["etag"], "");

        // 3. Quarantine using the streaming ETag from 413 succeeds (200 OK)
        let q_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/quarantine")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "env": "test",
                            "key": "huge.bin",
                            "expected_etag": etag,
                            "reason": "too_large"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(q_res.status(), StatusCode::OK);
        assert!(state
            .op
            .stat("xshipping/staging/test/bind_yodel/inbox/huge.bin")
            .await
            .is_err());
    }

    #[test]
    fn test_outbound_timeout_distinguishes_before_vs_after_rename_flag() {
        let flag = AtomicBool::new(false);
        let before = build_outbound_timeout_reply(&flag, Duration::from_secs(10), Instant::now());
        assert!(!before.ok);
        assert_eq!(before.phase, "before_rename");
        assert!(before.retryable);
        assert_eq!(
            before.error_code.as_deref(),
            Some("OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT")
        );

        flag.store(true, Ordering::Release);
        let after = build_outbound_timeout_reply(&flag, Duration::from_secs(10), Instant::now());
        assert!(!after.ok);
        assert_eq!(after.phase, "during_or_after_rename");
        assert!(!after.retryable);
        assert_eq!(
            after.error_code.as_deref(),
            Some("OUTBOUND_SESSION_TIMEOUT")
        );
    }

    #[tokio::test]
    async fn test_post_dns_resolved_sandbox_policy_blocks_prod_alias_ips() {
        let state = test_state_with_cfg(base_cfg()).unwrap();

        // Resolved IPv4 matching sandbox_hosts (150.158.223.201:50122) MUST be rejected in Prod
        let sandbox_addr: SocketAddr = "150.158.223.201:50122".parse().unwrap();
        let err = state
            .check_resolved_sandbox_policy(RuntimeEnv::Prod, &[sandbox_addr])
            .await
            .unwrap_err();
        assert_eq!(err.0, "SANDBOX_HOST_FORBIDDEN_IN_PROD");

        // IPv4-mapped IPv6 matching sandbox IPv4 MUST also be rejected in Prod
        let mapped_addr: SocketAddr = "[::ffff:150.158.223.201]:50122".parse().unwrap();
        let err_mapped = state
            .check_resolved_sandbox_policy(RuntimeEnv::Prod, &[mapped_addr])
            .await
            .unwrap_err();
        assert_eq!(err_mapped.0, "SANDBOX_HOST_FORBIDDEN_IN_PROD");

        // Different port or unrelated public IP is allowed in Prod
        let other_port: SocketAddr = "150.158.223.201:22".parse().unwrap();
        let other_ip: SocketAddr = "93.184.216.34:50122".parse().unwrap();
        assert!(state
            .check_resolved_sandbox_policy(RuntimeEnv::Prod, &[other_port, other_ip])
            .await
            .is_ok());

        // Staging is NOT blocked by post-DNS Prod check
        assert!(state
            .check_resolved_sandbox_policy(RuntimeEnv::Staging, &[sandbox_addr])
            .await
            .is_ok());

        // Pure helper also blocks resolved hostname-based sandbox endpoints
        let mut sb_endpoints = BTreeSet::new();
        sb_endpoints.insert(("198.51.100.77".parse().unwrap(), 22));
        let alias_target: SocketAddr = "198.51.100.77:22".parse().unwrap();
        assert_eq!(
            check_resolved_addrs_against_sandbox_endpoints(
                RuntimeEnv::Prod,
                &[alias_target],
                &sb_endpoints,
            )
            .unwrap_err()
            .0,
            "SANDBOX_HOST_FORBIDDEN_IN_PROD"
        );
    }

    #[tokio::test]
    async fn test_move_inbound_concurrent_ack_returns_404_never_502() {
        let state = test_state_with_cfg(base_cfg()).unwrap();
        let app = build_xshipping_router(state.clone());

        state
            .op
            .write(
                "xshipping/staging/test/bind_yodel/inbox/race.xml",
                "<ack>RACE</ack>",
            )
            .await
            .unwrap();
        let get_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/race.xml?env=test")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let etag = get_res
            .headers()
            .get(ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let mk_req = || {
            Request::builder()
                .method("POST")
                .uri("/internal/v1/xshipping/inbound/files/bind_yodel/ack")
                .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "env": "test",
                        "key": "race.xml",
                        "expected_etag": etag
                    })
                    .to_string(),
                ))
                .unwrap()
        };

        let (r1, r2) = tokio::join!(app.clone().oneshot(mk_req()), app.clone().oneshot(mk_req()));
        let s1 = r1.unwrap().status();
        let s2 = r2.unwrap().status();
        assert_ne!(s1, StatusCode::BAD_GATEWAY);
        assert_ne!(s2, StatusCode::BAD_GATEWAY);
        assert!(
            s1 == StatusCode::OK || s2 == StatusCode::OK,
            "at least one concurrent ack must succeed, got ({s1}, {s2})"
        );

        // Subsequent ACK on already-moved file returns 404 FILE_NOT_FOUND
        let r3 = app.oneshot(mk_req()).await.unwrap();
        assert_eq!(r3.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_egress_proxy_allowlist_and_prod_sandbox_dns_fail_closed() {
        // 1. Default empty egress_proxy_allowlist rejects any proxy URL (Fail-Closed)
        let state_default = test_state_with_cfg(base_cfg()).unwrap();
        assert!(state_default.check_egress_proxy_allowlist(None).is_ok());
        assert_eq!(
            state_default
                .check_egress_proxy_allowlist(Some("socks5h://proxy.example.com:1080"))
                .unwrap_err()
                .0,
            "EGRESS_PROXY_FORBIDDEN"
        );

        // 2. Explicit allowlist permits exact host:port match and rejects unlisted host or port
        let mut cfg = base_cfg();
        cfg.egress_proxy_allowlist = vec!["egress.internal.example:1080".into()];
        cfg.sandbox_hosts = vec!["nonexistent-sandbox-host.invalid:50122".into()];
        let state = test_state_with_cfg(cfg).unwrap();
        assert!(state
            .check_egress_proxy_allowlist(Some("socks5h://egress.internal.example:1080"))
            .is_ok());
        assert_eq!(
            state
                .check_egress_proxy_allowlist(Some("socks5h://egress.internal.example:1081"))
                .unwrap_err()
                .0,
            "EGRESS_PROXY_FORBIDDEN"
        );
        assert_eq!(
            state
                .check_egress_proxy_allowlist(Some("http://egress.internal.example:1080"))
                .unwrap_err()
                .0,
            "EGRESS_PROXY_INVALID"
        );

        // 3. Prod post-DNS sandbox check fails closed when matching-port sandbox hostname fails DNS
        let matching_port_addr: SocketAddr = "93.184.216.34:50122".parse().unwrap();
        let err = state
            .check_resolved_sandbox_policy(RuntimeEnv::Prod, &[matching_port_addr])
            .await
            .unwrap_err();
        assert_eq!(err.0, "SANDBOX_POLICY_UNVERIFIED");

        // Different port does not touch unrelated sandbox_hosts entry
        let unrelated_port_addr: SocketAddr = "93.184.216.34:22".parse().unwrap();
        assert!(state
            .check_resolved_sandbox_policy(RuntimeEnv::Prod, &[unrelated_port_addr])
            .await
            .is_ok());
    }

    #[test]
    fn test_hardened_xshipping_config_defaults() {
        let cfg = XshippingConfig::default();
        assert_eq!(cfg.prod_concurrency, 6);
        assert_eq!(cfg.staging_concurrency, 2);
        assert_eq!(cfg.memory_budget_mib, 96);
        assert_eq!(cfg.graceful_shutdown_secs, 55);
    }

    #[tokio::test]
    async fn test_s2_pre_body_draining_overload_zero_body_poll_and_http2_rfc9113() {
        let ready = Arc::new(AtomicBool::new(false));
        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let db = XsqldClient::new("http://127.0.0.1:1", "k", None).unwrap();
        let auth = AuthService::new(db.clone());
        let state = Arc::new(
            XshippingApiState::from_config(&base_cfg(), db, auth, op)
                .unwrap()
                .with_ready_flag(ready.clone()),
        );
        let app = build_xshipping_router(state);

        let mk_unpolled = |uri: &str, auth_hdr: Option<&str>, ver: Version, cl: Option<&str>| {
            let polled = Arc::new(AtomicBool::new(false));
            let polled_c = polled.clone();
            let stream = futures::stream::poll_fn(move |_cx| {
                polled_c.store(true, Ordering::SeqCst);
                std::task::Poll::Ready(Some(Ok::<_, std::io::Error>(bytes::Bytes::from_static(
                    b"must-not-be-read",
                ))))
            });
            let mut b = Request::builder().method("POST").uri(uri).version(ver);
            if let Some(a) = auth_hdr {
                b = b.header(AUTHORIZATION, a);
            }
            if let Some(c) = cl {
                b = b.header(CONTENT_LENGTH, c);
            }
            (b.body(Body::from_stream(stream)).unwrap(), polled)
        };

        // 1. Draining (!ready) on HTTP/1.1 -> 503 GATEWAY_DRAINING + Retry-After: 5 + Connection: close, zero body poll
        let (req1, p1) = mk_unpolled(
            "/internal/v1/xshipping/outbound/push",
            Some("Bearer stg_token_aaaaaaaaaaaaaaaa"),
            Version::HTTP_11,
            None,
        );
        let res1 = app.clone().oneshot(req1).await.unwrap();
        assert_eq!(res1.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(res1.headers().get(RETRY_AFTER).unwrap(), "5");
        assert_eq!(res1.headers().get(CONNECTION).unwrap(), "close");
        assert!(!p1.load(Ordering::SeqCst));
        let j1: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(res1.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(j1["error_code"], "GATEWAY_DRAINING");
        assert_eq!(j1["phase"], "before_rename");
        assert_eq!(j1["retryable"], true);

        // 2. Draining on HTTP/2 -> MUST NOT attach `Connection` header (RFC 9113 §8.2.2)
        let (req2, p2) = mk_unpolled(
            "/internal/v1/xshipping/outbound/push",
            Some("Bearer stg_token_aaaaaaaaaaaaaaaa"),
            Version::HTTP_2,
            None,
        );
        let res2 = app.clone().oneshot(req2).await.unwrap();
        assert_eq!(res2.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(res2.headers().get(RETRY_AFTER).unwrap(), "5");
        assert!(res2.headers().get(CONNECTION).is_none());
        assert!(!p2.load(Ordering::SeqCst));

        // 3. Ready=true + ConnectionOverloaded(true): unauth STILL returns 401, authed returns 503 GATEWAY_DRAINING
        ready.store(true, Ordering::Release);
        let (mut req_ov_unauth, p3) = mk_unpolled(
            "/internal/v1/xshipping/outbound/push",
            None,
            Version::HTTP_11,
            None,
        );
        req_ov_unauth
            .extensions_mut()
            .insert(ConnectionOverloaded(true));
        let res3 = app.clone().oneshot(req_ov_unauth).await.unwrap();
        assert_eq!(res3.status(), StatusCode::UNAUTHORIZED);
        assert!(!p3.load(Ordering::SeqCst));

        let (mut req_ov_auth, p4) = mk_unpolled(
            "/internal/v1/xshipping/outbound/push",
            Some("Bearer stg_token_aaaaaaaaaaaaaaaa"),
            Version::HTTP_11,
            None,
        );
        req_ov_auth
            .extensions_mut()
            .insert(ConnectionOverloaded(true));
        let res4 = app.clone().oneshot(req_ov_auth).await.unwrap();
        assert_eq!(res4.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(res4.headers().get(RETRY_AFTER).unwrap(), "5");
        assert!(!p4.load(Ordering::SeqCst));

        // 4. Pre-body Content-Length > MAX_FRAMED_BODY_BYTES returns 413 without polling body
        let huge_cl = (MAX_FRAMED_BODY_BYTES + 4096).to_string();
        let (req_cl, p5) = mk_unpolled(
            "/internal/v1/xshipping/outbound/push",
            Some("Bearer stg_token_aaaaaaaaaaaaaaaa"),
            Version::HTTP_11,
            Some(&huge_cl),
        );
        let res5 = app.oneshot(req_cl).await.unwrap();
        assert_eq!(res5.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!p5.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_s4_dual_pool_isolation_memory_budget_and_inbound_max_bytes() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let mut cfg = base_cfg();
        cfg.staging_concurrency = 1;
        cfg.memory_budget_mib = 32;
        let state = test_state_with_cfg(cfg).unwrap();
        let app = build_xshipping_router(state.clone());

        // 1. Saturate staging heavy pool: /outbound/push returns 503 GATEWAY_OVERLOADED,
        //    while control-plane /inbound/stale-files STILL succeeds (200 OK)!
        let _heavy_permit = state.staging_sem.clone().try_acquire_owned().unwrap();
        let push_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/v1/xshipping/outbound/push")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(push_res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(push_res.headers().get(RETRY_AFTER).unwrap(), "5");
        let push_j: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(push_res.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(push_j["error_code"], "GATEWAY_OVERLOADED");
        assert_eq!(push_j["phase"], "before_rename");
        assert_eq!(push_j["retryable"], true);

        let stale_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/stale-files?min_age_secs=0&limit=10")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_res.status(), StatusCode::OK);
        drop(_heavy_permit);

        // 2. Exhaust GlobalMemoryBudget (32 MiB) -> /outbound/push returns 503 GATEWAY_OVERLOADED
        let mem_guard = state.try_reserve_memory(31 * 1024 * 1024).unwrap();
        let mem_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/v1/xshipping/outbound/push")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .header(CONTENT_LENGTH, (2 * 1024 * 1024).to_string())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mem_res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(mem_res.headers().get(RETRY_AFTER).unwrap(), "5");
        drop(mem_guard);
        assert_eq!(state.memory_budget.used_bytes(), 0);

        // 3. GET /inbound/files?...&max_bytes=16 enforces bound for plain, gzip+decompress=true, and gzip+decompress=false
        state
            .op
            .write(
                "xshipping/staging/test/bind_yodel/inbox/plain.xml",
                b"0123456789abcdef0123456789".to_vec(),
            )
            .await
            .unwrap();
        let r_plain = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/plain.xml?env=test&max_bytes=16")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_plain.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(r_plain.headers().get(ETAG).is_some());
        drop(r_plain);

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&vec![b'A'; 4096]).unwrap();
        let gz_bytes = enc.finish().unwrap();
        state
            .op
            .write(
                "xshipping/staging/test/bind_yodel/inbox/ack.xml.gz",
                gz_bytes,
            )
            .await
            .unwrap();

        let r_gz_decomp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/ack.xml.gz?env=test&decompress=true&max_bytes=1024")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_gz_decomp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(r_gz_decomp.headers().get(ETAG).is_some());
        drop(r_gz_decomp);

        // decompress=false with max_bytes smaller than raw gzip size -> early stat 413 + ETag
        let r_gz_raw = app
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/ack.xml.gz?env=test&decompress=false&max_bytes=8")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_gz_raw.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(r_gz_raw.headers().get(ETAG).is_some());
    }

    #[tokio::test]
    async fn test_s3_cpu_sem_timeout_and_s1_ssh_key_validation() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let db = XsqldClient::new("http://127.0.0.1:1", "k", None).unwrap();
        let auth = AuthService::new(db.clone());
        let state = Arc::new(
            XshippingApiState::from_config(&base_cfg(), db, auth, op)
                .unwrap()
                .with_cpu_sem_timeout(Duration::from_millis(50)),
        );
        let app = build_xshipping_router(state.clone());

        // 1. S-1: newline-only SSH key parsing preserves comma in comment; invalid key returns 400
        let parsed_keys: UpsertInboundAccountRequest = serde_json::from_value(serde_json::json!({
            "env": "test",
            "username": "xs_stg_yodel",
            "fencing_revision": 1,
            "ssh_public_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMock ops,carrier@prod\n"
        }))
        .unwrap();
        assert_eq!(parsed_keys.ssh_public_keys.len(), 1);
        assert!(parsed_keys.ssh_public_keys[0].contains("ops,carrier@prod"));

        let bad_key_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/internal/v1/xshipping/inbound/accounts/bind_yodel")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "env": "test",
                            "username": "xs_stg_yodel",
                            "fencing_revision": 1,
                            "ssh_public_keys": ["not-a-valid-openssh-key"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_key_res.status(), StatusCode::BAD_REQUEST);
        let bad_j: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(bad_key_res.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(bad_j["error_code"], "INVALID_SSH_PUBLIC_KEY");

        // 2. S-3: Exhaust cpu_sem -> gzip outbound/push, .gz inbound/files, and password upsert return 503 CPU_POOL_BUSY
        let _c1 = state.cpu_sem.clone().acquire_owned().await.unwrap();
        let _c2 = state.cpu_sem.clone().acquire_owned().await.unwrap();

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"hello").unwrap();
        let gz = enc.finish().unwrap();
        let meta = serde_json::json!({
            "manifest_id": "m_cpu",
            "attempt_token": "tok_cpu",
            "attempt_no": 1,
            "protocol": "sftp",
            "host": "150.158.223.201",
            "port": 50122,
            "remote_dir": "/in",
            "filename": "PAN.txt",
            "host_key_sha256": "SHA256:test",
            "username": "u",
            "storage_codec": "gzip",
            "raw_sha256": hex::encode(Sha256::digest(b"hello")),
            "raw_size_bytes": 5,
            "timeout_ms": 15000
        });
        let meta_bytes = serde_json::to_vec(&meta).unwrap();
        let mut frame = Vec::with_capacity(4 + meta_bytes.len() + gz.len());
        frame.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(&meta_bytes);
        frame.extend_from_slice(&gz);

        let push_cpu = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/v1/xshipping/outbound/push")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .header("x-sg-delivery-format", "framed-v1")
                    .body(Body::from(frame))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(push_cpu.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(push_cpu.headers().get(RETRY_AFTER).unwrap(), "5");
        let push_cpu_j: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(push_cpu.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(push_cpu_j["error_code"], "CPU_POOL_BUSY");
        assert_eq!(push_cpu_j["phase"], "before_rename");
        assert_eq!(push_cpu_j["retryable"], true);

        state
            .op
            .write("xshipping/staging/test/bind_yodel/inbox/cpu.xml.gz", gz)
            .await
            .unwrap();
        let get_cpu = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/v1/xshipping/inbound/files/bind_yodel/cpu.xml.gz?env=test&decompress=true")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_cpu.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(get_cpu.headers().get(RETRY_AFTER).unwrap(), "5");

        let pw_cpu = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/internal/v1/xshipping/inbound/accounts/bind_yodel")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "env": "test",
                            "username": "xs_stg_yodel",
                            "fencing_revision": 1,
                            "password": "secret-password-123"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pw_cpu.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(pw_cpu.headers().get(RETRY_AFTER).unwrap(), "5");
    }

    #[tokio::test]
    async fn test_s3_pre_expired_t0_budget_rejects_before_upstream_connect() {
        let state = test_state_with_cfg(base_cfg()).unwrap();
        let meta = serde_json::json!({
            "manifest_id": "m_exp",
            "attempt_token": "tok_exp",
            "attempt_no": 1,
            "protocol": "sftp",
            "host": "150.158.223.201",
            "port": 50122,
            "remote_dir": "/in",
            "filename": "PAN.txt",
            "host_key_sha256": "SHA256:test",
            "username": "u",
            "storage_codec": "raw",
            "raw_sha256": hex::encode(Sha256::digest(b"abc")),
            "raw_size_bytes": 3,
            "timeout_ms": 5000
        });
        let meta_bytes = serde_json::to_vec(&meta).unwrap();
        let mut frame = Vec::with_capacity(4 + meta_bytes.len() + 3);
        frame.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(&meta_bytes);
        frame.extend_from_slice(b"abc");

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "x-sg-delivery-format",
            HeaderValue::from_static("framed-v1"),
        );
        // Simulate t0 aged 4 seconds into a 5s timeout -> remaining 1s < MIN_OUTBOUND_TRANSFER_BUDGET (3s)
        let ctx = XshippingAdmissionContext {
            runtime_env: RuntimeEnv::Staging,
            t0: Instant::now() - Duration::from_secs(4),
        };
        let resp =
            handle_outbound_push(State(state), Extension(ctx), hdrs, Body::from(frame)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let j: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(j["ok"], false);
        assert_eq!(j["phase"], "before_rename");
        assert_eq!(j["retryable"], true);
        assert_eq!(j["error_code"], "OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT");
    }

    #[tokio::test]
    async fn test_ready_endpoint_auth_ok_and_draining_zero_s3_io() {
        let state = test_state_with_cfg(base_cfg()).unwrap();
        let router = build_xshipping_router(state.clone());

        // 1. Missing bearer token -> 401
        let unauth = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/v1/xshipping/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Valid staging bearer token -> 200 ok=true ready=true
        let ok_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/v1/xshipping/ready")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let j: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ok_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(j["ok"], true);
        assert_eq!(j["ready"], true);
        assert_eq!(j["runtime_env"], "staging");

        // 2b. Valid prod bearer token -> 200 with canonical "production" runtime_env
        let prod_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/v1/xshipping/ready")
                    .header(AUTHORIZATION, "Bearer prd_token_cccccccccccccccc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prod_resp.status(), StatusCode::OK);
        let pj: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(prod_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(pj["runtime_env"], "production");

        // 3. Draining (!ready) -> 503 GATEWAY_DRAINING + Retry-After: 5
        state.ready.store(false, Ordering::SeqCst);
        let drain_resp = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/v1/xshipping/ready")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(drain_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(drain_resp.headers().get(RETRY_AFTER).unwrap(), "5");
    }

    #[tokio::test]
    async fn test_per_account_429_includes_retry_after_header() {
        let mut cfg = base_cfg();
        cfg.per_account_concurrency = 1;
        let state = test_state_with_cfg(cfg).unwrap();
        let _held = state
            .try_acquire_account_slot(RuntimeEnv::Staging, "150.158.223.201", 50122, "fuser")
            .unwrap();

        let meta = serde_json::json!({
            "manifest_id": "m_busy",
            "attempt_token": "tok_busy",
            "attempt_no": 1,
            "protocol": "sftp",
            "host": "150.158.223.201",
            "port": 50122,
            "remote_dir": "/in",
            "filename": "PAN.txt",
            "host_key_sha256": "SHA256:test",
            "username": "fuser",
            "storage_codec": "raw",
            "raw_sha256": hex::encode(Sha256::digest(b"abc")),
            "raw_size_bytes": 3,
            "timeout_ms": 15000
        });
        let meta_bytes = serde_json::to_vec(&meta).unwrap();
        let mut frame = Vec::with_capacity(4 + meta_bytes.len() + 3);
        frame.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(&meta_bytes);
        frame.extend_from_slice(b"abc");

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "x-sg-delivery-format",
            HeaderValue::from_static("framed-v1"),
        );
        let ctx = XshippingAdmissionContext {
            runtime_env: RuntimeEnv::Staging,
            t0: Instant::now(),
        };
        let resp =
            handle_outbound_push(State(state), Extension(ctx), hdrs, Body::from(frame)).await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(resp.headers().get(RETRY_AFTER).unwrap(), "5");
    }

    #[tokio::test]
    async fn test_stale_files_prioritizes_live_over_test_and_round_robins_bindings() {
        let state = test_state_with_cfg(base_cfg()).unwrap();
        // Seed 5 test files in binding_a, plus 2 live files in binding_b and 2 live files in binding_c
        for i in 1..=5 {
            state
                .op
                .write(
                    &format!("xshipping/staging/test/binding_a/inbox/t{i}.xml"),
                    "test-ack",
                )
                .await
                .unwrap();
        }
        for i in 1..=2 {
            state
                .op
                .write(
                    &format!("xshipping/staging/live/binding_b/inbox/b{i}.xml"),
                    "live-ack-b",
                )
                .await
                .unwrap();
            state
                .op
                .write(
                    &format!("xshipping/staging/live/binding_c/inbox/c{i}.xml"),
                    "live-ack-c",
                )
                .await
                .unwrap();
        }

        let router = build_xshipping_router(state.clone());
        // With limit=3, live MUST come first AND round-robin across binding_b & binding_c (never starved by test!)
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/v1/xshipping/inbound/stale-files?min_age_secs=0&limit=3")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 65536).await.unwrap())
                .unwrap();
        let files = body["files"].as_array().unwrap();
        assert_eq!(files.len(), 3);
        assert!(files.iter().all(|f| f["env"] == "live"));
        assert_eq!(files[0]["binding_id"], "binding_b");
        assert_eq!(files[1]["binding_id"], "binding_c");
        assert_eq!(files[2]["binding_id"], "binding_b");

        // Explicit env=test filter returns only test files
        let resp_test = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/v1/xshipping/inbound/stale-files?min_age_secs=0&limit=2&env=test")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_test.status(), StatusCode::OK);
        let body_test: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp_test.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        let test_files = body_test["files"].as_array().unwrap();
        assert_eq!(test_files.len(), 2);
        assert!(test_files.iter().all(|f| f["env"] == "test"));

        // Invalid env filter returns 400 INVALID_API_ENV
        let resp_bad = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/v1/xshipping/inbound/stale-files?env=invalid")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_bad.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_self_loop_policy_blocks_own_ip_and_host_key() {
        let mut self_fps = BTreeSet::new();
        self_fps.insert("SHA256:SelfHostKeyFingerprint1234567890abcdef123".to_string());
        let mut self_ips = BTreeSet::new();
        self_ips.insert("203.0.113.55".parse::<IpAddr>().unwrap());

        let state = XshippingApiState::from_config(
            &base_cfg(),
            XsqldClient::new("http://127.0.0.1:1", "k", None).unwrap(),
            AuthService::new(XsqldClient::new("http://127.0.0.1:1", "k", None).unwrap()),
            Operator::new(opendal::services::Memory::default()).unwrap(),
        )
        .unwrap()
        .with_self_guard(self_fps, self_ips);

        // Own IPv4 and IPv4-mapped IPv6 both rejected
        let self_v4: SocketAddr = "203.0.113.55:2222".parse().unwrap();
        let self_v6: SocketAddr = "[::ffff:203.0.113.55]:2222".parse().unwrap();
        let peer_v4: SocketAddr = "198.51.100.10:22".parse().unwrap();

        assert_eq!(
            state
                .check_self_loop_policy(&[self_v4], None)
                .unwrap_err()
                .0,
            "SELF_LOOP_FORBIDDEN"
        );
        assert_eq!(
            state
                .check_self_loop_policy(&[self_v6], None)
                .unwrap_err()
                .0,
            "SELF_LOOP_FORBIDDEN"
        );
        // Own host key fingerprint rejected (case-insensitive prefix + optional trailing '=')
        assert_eq!(
            state
                .check_self_loop_policy(
                    &[peer_v4],
                    Some("sha256:SelfHostKeyFingerprint1234567890abcdef123=")
                )
                .unwrap_err()
                .0,
            "SELF_LOOP_FORBIDDEN"
        );
        // Distinct peer IP & host key allowed
        assert!(state
            .check_self_loop_policy(&[peer_v4], Some("SHA256:DifferentPartnerKey1234567890"))
            .is_ok());
    }

    #[tokio::test]
    async fn test_upsert_inbound_account_rejects_invalid_ip_whitelist() {
        let state = test_state_with_cfg(base_cfg()).unwrap();
        for bad_list in [
            serde_json::json!(["1.2.3.4/32", "not-a-valid-ip"]),
            serde_json::json!([""]),
            serde_json::json!(["   "]),
            serde_json::json!(["0.0.0.0/0"]),
            serde_json::json!(["::/0"]),
        ] {
            let router = build_xshipping_router(state.clone());
            let payload = serde_json::json!({
                "env": "test",
                "username": "xs_stg_badip01",
                "fencing_revision": 1,
                "enabled": true,
                "ssh_public_keys": [],
                "ip_whitelist": bad_list
            });
            let resp = router
                .oneshot(
                    Request::builder()
                        .method(Method::PUT)
                        .uri("/internal/v1/xshipping/inbound/accounts/bind_ip_check")
                        .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 65536).await.unwrap(),
            )
            .unwrap();
            assert_eq!(body["error_code"], "INVALID_IP_WHITELIST");
        }
    }

    #[tokio::test]
    async fn test_pull_ack_upfront_memory_and_response_body_holds_guards() {
        // Pull-ack upfront reservation is small (request JSON only), NOT 10 MiB
        let reserve = upfront_memory_reserve(
            "/internal/v1/xshipping/outbound/pull-ack",
            &Method::POST,
            Some(512),
        );
        assert_eq!(reserve, 512);

        // Verify admission middleware holds env_permit + mem_guard until response body is dropped
        let mut cfg = base_cfg();
        cfg.staging_concurrency = 1;
        let state = test_state_with_cfg(cfg).unwrap();
        let router = build_xshipping_router(state.clone());

        let resp = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/v1/xshipping/inbound/stale-files?min_age_secs=0")
                    .header(AUTHORIZATION, "Bearer stg_token_aaaaaaaaaaaaaaaa")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // Control-plane permit stays acquired while Response body is still alive
        assert_eq!(
            state.staging_ctrl_sem.available_permits(),
            CONTROL_PLANE_STAGING_CONCURRENCY - 1
        );
        let _bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        assert_eq!(
            state.staging_ctrl_sem.available_permits(),
            CONTROL_PLANE_STAGING_CONCURRENCY
        );
    }
}
