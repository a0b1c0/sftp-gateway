-- Incremental expand-only migration for Xshipping managed inbound accounts (F3 / I1)
ALTER TABLE users ADD COLUMN managed_by TEXT NOT NULL DEFAULT 'manual'
    CHECK (managed_by IN ('manual', 'xshipping'));
ALTER TABLE users ADD COLUMN managed_env TEXT NULL
    CHECK (managed_env IS NULL OR managed_env IN ('staging', 'prod'));
ALTER TABLE users ADD COLUMN external_binding_id TEXT NULL;
ALTER TABLE users ADD COLUMN fencing_revision INTEGER NOT NULL DEFAULT 0;

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_xshipping_binding
    ON users (managed_by, managed_env, external_binding_id)
    WHERE managed_by = 'xshipping';
