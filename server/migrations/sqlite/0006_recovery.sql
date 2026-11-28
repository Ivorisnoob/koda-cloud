-- Koda Cloud schema, version 6 (SQLite): recovery.
--
-- Keep in step with ../postgres/0006_recovery.sql.
--
-- A recovering device finds its account by the recovery signing key's public
-- half (spec/v1/recovery.md), so that key is unique across accounts.
--
-- A recovery grant is what signing a recovery challenge earns: a short-lived
-- token, stored as its hash, that lets the device read the chain and add
-- itself with one add_device link.
CREATE UNIQUE INDEX accounts_recovery_public ON accounts (recovery_public);

CREATE TABLE recovery_grants (
    token_hash BLOB    PRIMARY KEY CHECK (length(token_hash) = 32),
    account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK (expires_ms > created_ms)
) STRICT;

CREATE INDEX recovery_grants_expires ON recovery_grants (expires_ms);
