-- Koda Cloud schema, version 3 (SQLite): pairing mailboxes.
--
-- Keep in step with ../postgres/0003_pairing.sql.
--
-- Replaces the placeholder tables of version 1, which no endpoint ever used,
-- so they hold no rows. Two changes (spec/v1/pairing.md):
--   - the size bounds fit the sealed account bundle (up to 64 KB, like the
--     wrapped recovery bundle) instead of 16 KB;
--   - every message carries its sender's own sequence number, so a retried
--     post is recognised instead of stored twice.
-- A mailbox holds only token and code hashes and opaque message bodies.
DROP TABLE pairing_messages;
DROP TABLE pairing_mailboxes;

CREATE TABLE pairing_mailboxes (
    id          BLOB    PRIMARY KEY CHECK (length(id) = 16),
    code_hash   BLOB    NOT NULL UNIQUE CHECK (length(code_hash) = 32),
    token1_hash BLOB    NOT NULL CHECK (length(token1_hash) = 32),
    token2_hash BLOB    CHECK (token2_hash IS NULL OR length(token2_hash) = 32),
    messages    INTEGER NOT NULL DEFAULT 0 CHECK (messages BETWEEN 0 AND 16),
    bytes_used  INTEGER NOT NULL DEFAULT 0 CHECK (bytes_used BETWEEN 0 AND 73728),
    created_ms  INTEGER NOT NULL,
    expires_ms  INTEGER NOT NULL
) STRICT;

CREATE INDEX pairing_mailboxes_expires ON pairing_mailboxes (expires_ms);

CREATE TABLE pairing_messages (
    mailbox_id BLOB    NOT NULL REFERENCES pairing_mailboxes (id) ON DELETE CASCADE,
    n          INTEGER NOT NULL CHECK (n BETWEEN 1 AND 16),
    sender     INTEGER NOT NULL CHECK (sender IN (1, 2)),
    sender_seq INTEGER NOT NULL CHECK (sender_seq BETWEEN 1 AND 16),
    body       BLOB    NOT NULL CHECK (length(body) BETWEEN 1 AND 69632),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, n),
    UNIQUE (mailbox_id, sender, sender_seq)
) STRICT;
