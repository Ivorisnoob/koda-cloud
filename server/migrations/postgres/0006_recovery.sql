-- Koda Cloud schema, version 6 (PostgreSQL): recovery.
--
-- Keep in step with ../sqlite/0006_recovery.sql, which has the comments.
CREATE UNIQUE INDEX accounts_recovery_public ON accounts (recovery_public);

CREATE TABLE recovery_grants (
    token_hash BYTEA  PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    account_id BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_ms BIGINT NOT NULL,
    expires_ms BIGINT NOT NULL CHECK (expires_ms > created_ms)
);

CREATE INDEX recovery_grants_expires ON recovery_grants (expires_ms);
