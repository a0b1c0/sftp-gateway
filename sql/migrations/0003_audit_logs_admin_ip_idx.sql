-- Expand-only index for admin login rate-limit / failure count queries by (protocol, remote_ip, created_at)
CREATE INDEX IF NOT EXISTS idx_audit_logs_admin_ip
    ON audit_logs (protocol, remote_ip, created_at);
