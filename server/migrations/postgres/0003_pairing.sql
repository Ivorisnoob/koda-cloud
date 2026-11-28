-- Koda Cloud schema, version 3 (PostgreSQL): pairing mailboxes.
--
-- Keep in step with ../sqlite/0003_pairing.sql, which has the comments.
DROP TABLE pairing_messages;
DROP TABLE pairing_mailboxes;

CREATE TABLE pairing_mailboxes (
    id          BYTEA  PRIMARY KEY CHECK (octet_length(id) = 16),
    code_hash   BYTEA  NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    token1_hash BYTEA  NOT NULL CHECK (octet_length(token1_hash) = 32),
    token2_hash BYTEA  CHECK (token2_hash IS NULL OR octet_length(token2_hash) = 32),
    messages    BIGINT NOT NULL DEFAULT 0 CHECK (messages BETWEEN 0 AND 16),
    bytes_used  BIGINT NOT NULL DEFAULT 0 CHECK (bytes_used BETWEEN 0 AND 73728),
    created_ms  BIGINT NOT NULL,
    expires_ms  BIGINT NOT NULL
);

CREATE INDEX pairing_mailboxes_expires ON pairing_mailboxes (expires_ms);

CREATE TABLE pairing_messages (
    mailbox_id BYTEA  NOT NULL REFERENCES pairing_mailboxes (id) ON DELETE CASCADE,
    n          BIGINT NOT NULL CHECK (n BETWEEN 1 AND 16),
    sender     BIGINT NOT NULL CHECK (sender IN (1, 2)),
    sender_seq BIGINT NOT NULL CHECK (sender_seq BETWEEN 1 AND 16),
    body       BYTEA  NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 69632),
    created_ms BIGINT NOT NULL,
    PRIMARY KEY (mailbox_id, n),
    UNIQUE (mailbox_id, sender, sender_seq)
);
