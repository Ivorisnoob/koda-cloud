-- Run before every migration check. Idempotent. Never changes.
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    BIGINT PRIMARY KEY,
    applied_ms BIGINT NOT NULL
);
