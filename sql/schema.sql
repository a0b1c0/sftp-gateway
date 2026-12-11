-- sftp-gateway SQLite / XSQLD Schema
-- All UUID v7 primary/foreign keys are stored as 16-byte BLOBs.
-- All timestamps are UTC Unix epoch milliseconds (INTEGER).

CREATE TABLE IF NOT EXISTS app_secrets (
    key TEXT PRIMARY KEY NOT NULL,
    ciphertext TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id BLOB PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    allowed_protocols TEXT NOT NULL DEFAULT 'sftp,ftps',
    password_hash TEXT,
    ssh_public_keys TEXT NOT NULL DEFAULT '',
    allowed_ips TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    managed_by TEXT NOT NULL DEFAULT 'manual' CHECK (managed_by IN ('manual', 'xshipping')),
    managed_env TEXT NULL CHECK (managed_env IS NULL OR managed_env IN ('staging', 'prod')),
    external_binding_id TEXT NULL,
    fencing_revision INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_xshipping_binding
    ON users (managed_by, managed_env, external_binding_id)
    WHERE managed_by = 'xshipping';

CREATE TABLE IF NOT EXISTS path_rules (
    id BLOB PRIMARY KEY NOT NULL,
    user_id BLOB NOT NULL,
    virtual_path TEXT NOT NULL,
    s3_prefix TEXT NOT NULL,
    permissions TEXT NOT NULL DEFAULT 'list,read,write',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_path_rules_user_vpath ON path_rules (user_id, virtual_path);

CREATE TABLE IF NOT EXISTS delivery_targets (
    id BLOB PRIMARY KEY NOT NULL,
    name TEXT NOT NULL UNIQUE,
    protocol TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    username TEXT NOT NULL,
    password TEXT,
    ssh_private_key TEXT,
    ssh_host_key_fingerprint TEXT NOT NULL DEFAULT '',
    remote_dir TEXT NOT NULL DEFAULT '/',
    use_temp_suffix INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS delivery_routes (
    id BLOB PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    source_user_id BLOB,
    source_path_prefix TEXT NOT NULL,
    filename_glob TEXT NOT NULL DEFAULT '*',
    target_id BLOB NOT NULL,
    target_subpath TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_delivery_routes_lookup ON delivery_routes (enabled, source_user_id);

CREATE TABLE IF NOT EXISTS delivery_jobs (
    id BLOB PRIMARY KEY NOT NULL,
    route_id BLOB,
    target_id BLOB NOT NULL,
    source_s3_key TEXT NOT NULL,
    remote_filename TEXT NOT NULL,
    remote_subpath TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 5,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_delivery_jobs_poll ON delivery_jobs (status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_delivery_jobs_target ON delivery_jobs (target_id, created_at);

CREATE TABLE IF NOT EXISTS pull_schedules (
    id BLOB PRIMARY KEY NOT NULL,
    name TEXT NOT NULL UNIQUE,
    target_id BLOB NOT NULL,
    remote_dir TEXT NOT NULL DEFAULT '/',
    filename_glob TEXT NOT NULL DEFAULT '*',
    s3_prefix TEXT NOT NULL,
    interval_secs INTEGER NOT NULL DEFAULT 300,
    delete_after_pull INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at INTEGER,
    next_run_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pull_schedules_due ON pull_schedules (enabled, next_run_at);

CREATE TABLE IF NOT EXISTS pull_history (
    id BLOB PRIMARY KEY NOT NULL,
    schedule_id BLOB NOT NULL,
    remote_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    s3_key TEXT NOT NULL,
    pulled_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_pull_history_dedup ON pull_history (schedule_id, remote_path, size_bytes);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BLOB PRIMARY KEY NOT NULL,
    protocol TEXT NOT NULL,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    path TEXT NOT NULL DEFAULT '',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    remote_ip TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs (created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs (username, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_admin_ip ON audit_logs (protocol, remote_ip, created_at);

CREATE TABLE IF NOT EXISTS admin_passkeys (
    id BLOB PRIMARY KEY NOT NULL,
    credential_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    public_key_spki TEXT NOT NULL,
    alg INTEGER NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    transports TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id BLOB PRIMARY KEY NOT NULL,
    challenge TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_exp ON webauthn_challenges (expires_at);

CREATE TABLE IF NOT EXISTS ip_bans (
    id BLOB PRIMARY KEY NOT NULL,
    ip TEXT NOT NULL UNIQUE,
    fail_count INTEGER NOT NULL DEFAULT 0,
    strike_level INTEGER NOT NULL DEFAULT 0,
    banned_until INTEGER NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ip_bans_until ON ip_bans (banned_until);

CREATE TABLE IF NOT EXISTS gateway_settings (
    id BLOB PRIMARY KEY NOT NULL,
    key TEXT NOT NULL UNIQUE,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);


