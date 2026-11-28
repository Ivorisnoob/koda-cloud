-- Koda Cloud schema, version 1 (PostgreSQL).
--
-- Keep in step with ../sqlite/0001_init.sql: the same tables, columns,
-- keys and checks. internal/store's parity test compares them.
-- See the SQLite file for the comments on each table.

CREATE TABLE server_secrets (
    name       TEXT   PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    value      BYTEA  NOT NULL CHECK (octet_length(value) BETWEEN 16 AND 64),
    created_ms BIGINT NOT NULL
);

CREATE TABLE accounts (
    id              BYTEA  PRIMARY KEY CHECK (octet_length(id) = 16),
    created_ms      BIGINT NOT NULL,
    plan            TEXT   CHECK (plan IS NULL OR length(plan) BETWEEN 1 AND 32),
    aik_public      BYTEA  NOT NULL CHECK (octet_length(aik_public) = 32),
    recovery_public BYTEA  NOT NULL CHECK (octet_length(recovery_public) = 32),
    recovery_bundle BYTEA  NOT NULL CHECK (octet_length(recovery_bundle) BETWEEN 1 AND 65536),
    chain_seq       BIGINT NOT NULL CHECK (chain_seq >= 0),
    chain_head_hash BYTEA  NOT NULL CHECK (octet_length(chain_head_hash) = 32),
    epoch           BIGINT NOT NULL CHECK (epoch >= 0),
    op_pos          BIGINT NOT NULL DEFAULT 0 CHECK (op_pos >= 0),
    blob_bytes      BIGINT NOT NULL DEFAULT 0 CHECK (blob_bytes >= 0)
);

CREATE TABLE chain_links (
    account_id     BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    seq            BIGINT NOT NULL CHECK (seq >= 0),
    link_hash      BYTEA  NOT NULL CHECK (octet_length(link_hash) = 32),
    signed_payload BYTEA  NOT NULL CHECK (octet_length(signed_payload) BETWEEN 1 AND 8192),
    signature      BYTEA  NOT NULL CHECK (octet_length(signature) = 64),
    received_ms    BIGINT NOT NULL,
    PRIMARY KEY (account_id, seq)
);

CREATE TABLE devices (
    device_id    BYTEA  PRIMARY KEY CHECK (octet_length(device_id) = 16),
    account_id   BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    dsk_public   BYTEA  NOT NULL UNIQUE CHECK (octet_length(dsk_public) = 32),
    dxk_public   BYTEA  NOT NULL UNIQUE CHECK (octet_length(dxk_public) = 32),
    added_seq    BIGINT NOT NULL CHECK (added_seq >= 0),
    removed_seq  BIGINT CHECK (removed_seq IS NULL OR removed_seq > added_seq),
    added_ms     BIGINT NOT NULL,
    removed_ms   BIGINT,
    last_seen_ms BIGINT,
    UNIQUE (account_id, device_id),
    FOREIGN KEY (account_id, added_seq) REFERENCES chain_links (account_id, seq) ON DELETE CASCADE,
    FOREIGN KEY (account_id, removed_seq) REFERENCES chain_links (account_id, seq) ON DELETE CASCADE,
    CHECK ((removed_seq IS NULL) = (removed_ms IS NULL))
);

CREATE INDEX devices_account ON devices (account_id, added_seq);

CREATE TABLE used_challenges (
    nonce_hash BYTEA  PRIMARY KEY CHECK (octet_length(nonce_hash) = 32),
    expires_ms BIGINT NOT NULL
);

CREATE INDEX used_challenges_expires ON used_challenges (expires_ms);

CREATE TABLE sessions (
    token_hash BYTEA  PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    account_id BYTEA  NOT NULL,
    device_id  BYTEA  NOT NULL,
    created_ms BIGINT NOT NULL,
    expires_ms BIGINT NOT NULL CHECK (expires_ms > created_ms),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
);

CREATE INDEX sessions_device ON sessions (device_id);
CREATE INDEX sessions_expires ON sessions (expires_ms);

CREATE TABLE registration_codes (
    code_hash  BYTEA  PRIMARY KEY CHECK (octet_length(code_hash) = 32),
    created_ms BIGINT NOT NULL,
    expires_ms BIGINT NOT NULL,
    used_ms    BIGINT
);

CREATE TABLE feeds (
    account_id BYTEA  NOT NULL,
    device_id  BYTEA  NOT NULL,
    collection TEXT   NOT NULL CHECK (length(collection) BETWEEN 1 AND 32),
    head_seq   BIGINT NOT NULL CHECK (head_seq >= 0),
    PRIMARY KEY (account_id, device_id, collection),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
);

CREATE TABLE ops (
    account_id  BYTEA  NOT NULL,
    pos         BIGINT NOT NULL CHECK (pos > 0),
    device_id   BYTEA  NOT NULL,
    collection  TEXT   NOT NULL,
    seq         BIGINT NOT NULL CHECK (seq > 0),
    epoch       BIGINT NOT NULL CHECK (epoch >= 0),
    ciphertext  BYTEA  NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 65536),
    received_ms BIGINT NOT NULL,
    PRIMARY KEY (account_id, pos),
    UNIQUE (account_id, device_id, collection, seq),
    FOREIGN KEY (account_id, device_id, collection) REFERENCES feeds (account_id, device_id, collection) ON DELETE CASCADE
);

CREATE TABLE snapshots (
    id         BYTEA  PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA  NOT NULL,
    device_id  BYTEA  NOT NULL,
    collection TEXT   NOT NULL CHECK (length(collection) BETWEEN 1 AND 32),
    epoch      BIGINT NOT NULL CHECK (epoch >= 0),
    heads      BYTEA  NOT NULL,
    ciphertext BYTEA  NOT NULL,
    created_ms BIGINT NOT NULL,
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
);

CREATE INDEX snapshots_collection ON snapshots (account_id, collection, created_ms);

CREATE TABLE sync_acks (
    account_id     BYTEA  NOT NULL,
    device_id      BYTEA  NOT NULL,
    feed_device_id BYTEA  NOT NULL,
    collection     TEXT   NOT NULL,
    seq            BIGINT NOT NULL CHECK (seq >= 0),
    updated_ms     BIGINT NOT NULL,
    PRIMARY KEY (account_id, device_id, feed_device_id, collection),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE,
    FOREIGN KEY (account_id, feed_device_id, collection) REFERENCES feeds (account_id, device_id, collection) ON DELETE CASCADE
);

CREATE TABLE blobs (
    account_id BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    sha256     BYTEA  NOT NULL CHECK (octet_length(sha256) = 32),
    size       BIGINT NOT NULL CHECK (size > 0),
    data       BYTEA,
    path       TEXT,
    created_ms BIGINT NOT NULL,
    PRIMARY KEY (account_id, sha256),
    CHECK ((data IS NULL) <> (path IS NULL))
);

CREATE TABLE pairing_mailboxes (
    id          BYTEA  PRIMARY KEY CHECK (octet_length(id) = 16),
    code_hash   BYTEA  UNIQUE CHECK (code_hash IS NULL OR octet_length(code_hash) = 32),
    token1_hash BYTEA  NOT NULL CHECK (octet_length(token1_hash) = 32),
    token2_hash BYTEA  CHECK (token2_hash IS NULL OR octet_length(token2_hash) = 32),
    bytes_used  BIGINT NOT NULL DEFAULT 0 CHECK (bytes_used BETWEEN 0 AND 16384),
    created_ms  BIGINT NOT NULL,
    expires_ms  BIGINT NOT NULL
);

CREATE INDEX pairing_mailboxes_expires ON pairing_mailboxes (expires_ms);

CREATE TABLE pairing_messages (
    mailbox_id BYTEA  NOT NULL REFERENCES pairing_mailboxes (id) ON DELETE CASCADE,
    n          BIGINT NOT NULL CHECK (n > 0),
    sender     BIGINT NOT NULL CHECK (sender IN (1, 2)),
    body       BYTEA  NOT NULL CHECK (octet_length(body) <= 16384),
    created_ms BIGINT NOT NULL,
    PRIMARY KEY (mailbox_id, n)
);

CREATE TABLE invites (
    id                 BYTEA  PRIMARY KEY CHECK (octet_length(id) = 16),
    inviter_account_id BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    secret_hash        BYTEA  NOT NULL CHECK (octet_length(secret_hash) = 32),
    created_ms         BIGINT NOT NULL,
    expires_ms         BIGINT NOT NULL,
    uses_left          BIGINT NOT NULL CHECK (uses_left BETWEEN 0 AND 20)
);

CREATE TABLE friend_exchanges (
    id              BYTEA  PRIMARY KEY CHECK (octet_length(id) = 16),
    to_account_id   BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    from_account_id BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    sealed          BYTEA  NOT NULL CHECK (octet_length(sealed) <= 16384),
    created_ms      BIGINT NOT NULL
);

CREATE TABLE friendships (
    account_a  BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    account_b  BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_ms BIGINT NOT NULL,
    PRIMARY KEY (account_a, account_b),
    CHECK (account_a < account_b)
);

CREATE TABLE blocks (
    blocker_account_id BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    blocked_account_id BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_ms         BIGINT NOT NULL,
    PRIMARY KEY (blocker_account_id, blocked_account_id)
);

CREATE TABLE mls_key_packages (
    id          BYTEA  PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id  BYTEA  NOT NULL,
    device_id   BYTEA  NOT NULL,
    key_package BYTEA  NOT NULL CHECK (octet_length(key_package) <= 16384),
    last_resort BIGINT NOT NULL CHECK (last_resort IN (0, 1)),
    created_ms  BIGINT NOT NULL,
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX mls_key_packages_last_resort ON mls_key_packages (device_id) WHERE last_resort = 1;

CREATE TABLE mls_groups (
    group_id   BYTEA  PRIMARY KEY CHECK (octet_length(group_id) BETWEEN 16 AND 64),
    epoch      BIGINT NOT NULL CHECK (epoch >= 0),
    created_ms BIGINT NOT NULL
);

CREATE TABLE mls_commits (
    group_id         BYTEA  NOT NULL REFERENCES mls_groups (group_id) ON DELETE CASCADE,
    epoch            BIGINT NOT NULL CHECK (epoch >= 0),
    sender_device_id BYTEA  NOT NULL REFERENCES devices (device_id) ON DELETE CASCADE,
    body             BYTEA  NOT NULL CHECK (octet_length(body) <= 65536),
    created_ms       BIGINT NOT NULL,
    PRIMARY KEY (group_id, epoch)
);

CREATE TABLE mls_group_members (
    group_id  BYTEA NOT NULL REFERENCES mls_groups (group_id) ON DELETE CASCADE,
    device_id BYTEA NOT NULL REFERENCES devices (device_id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, device_id)
);

CREATE TABLE mls_messages (
    id               BYTEA  PRIMARY KEY CHECK (octet_length(id) = 16),
    group_id         BYTEA  NOT NULL REFERENCES mls_groups (group_id) ON DELETE CASCADE,
    epoch            BIGINT NOT NULL CHECK (epoch >= 0),
    sender_device_id BYTEA  NOT NULL REFERENCES devices (device_id) ON DELETE CASCADE,
    kind             BIGINT NOT NULL CHECK (kind BETWEEN 1 AND 16),
    body             BYTEA  NOT NULL CHECK (octet_length(body) <= 65536),
    created_ms       BIGINT NOT NULL
);

CREATE INDEX mls_messages_created ON mls_messages (created_ms);

CREATE TABLE mls_queue (
    device_id  BYTEA NOT NULL REFERENCES devices (device_id) ON DELETE CASCADE,
    message_id BYTEA NOT NULL REFERENCES mls_messages (id) ON DELETE CASCADE,
    PRIMARY KEY (device_id, message_id)
);
