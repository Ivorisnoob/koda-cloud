-- Koda Cloud schema, version 1 (SQLite).
--
-- Keep in step with ../postgres/0001_init.sql: the same tables, columns,
-- keys and checks. internal/store's parity test compares them.
--
-- Stored: ciphertext, public keys, SHA-256 hashes of secrets, and the
-- routing metadata docs/security.md section 6 lists. Never stored: plaintext,
-- session tokens, invite secrets, mailbox codes, IP addresses, user agents.
-- Times are milliseconds since the Unix epoch. Ids are 16 random bytes.

-- Server-held secrets that are not account data: the key that MACs
-- authentication challenges (spec/v1/auth.md). Losing it only invalidates
-- outstanding challenges.
CREATE TABLE server_secrets (
    name       TEXT    PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    value      BLOB    NOT NULL CHECK (length(value) BETWEEN 16 AND 64),
    created_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE accounts (
    id              BLOB    PRIMARY KEY CHECK (length(id) = 16),
    created_ms      INTEGER NOT NULL,
    plan            TEXT    CHECK (plan IS NULL OR length(plan) BETWEEN 1 AND 32),
    aik_public      BLOB    NOT NULL CHECK (length(aik_public) = 32),
    recovery_public BLOB    NOT NULL CHECK (length(recovery_public) = 32),
    recovery_bundle BLOB    NOT NULL CHECK (length(recovery_bundle) BETWEEN 1 AND 65536),
    chain_seq       INTEGER NOT NULL CHECK (chain_seq >= 0),
    chain_head_hash BLOB    NOT NULL CHECK (length(chain_head_hash) = 32),
    epoch           INTEGER NOT NULL CHECK (epoch >= 0),
    op_pos          INTEGER NOT NULL DEFAULT 0 CHECK (op_pos >= 0),
    blob_bytes      INTEGER NOT NULL DEFAULT 0 CHECK (blob_bytes >= 0)
) STRICT;

CREATE TABLE chain_links (
    account_id     BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    seq            INTEGER NOT NULL CHECK (seq >= 0),
    link_hash      BLOB    NOT NULL CHECK (length(link_hash) = 32),
    signed_payload BLOB    NOT NULL CHECK (length(signed_payload) BETWEEN 1 AND 8192),
    signature      BLOB    NOT NULL CHECK (length(signature) = 64),
    received_ms    INTEGER NOT NULL,
    PRIMARY KEY (account_id, seq)
) STRICT;

-- One row per device ever admitted. Removed devices keep their row for the
-- account's lifetime, so a device id or key is never reused. The DXK is
-- unique too: a removed device must never share an exchange key with a
-- device that later epochs are sealed to.
CREATE TABLE devices (
    device_id    BLOB    PRIMARY KEY CHECK (length(device_id) = 16),
    account_id   BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    dsk_public   BLOB    NOT NULL UNIQUE CHECK (length(dsk_public) = 32),
    dxk_public   BLOB    NOT NULL UNIQUE CHECK (length(dxk_public) = 32),
    added_seq    INTEGER NOT NULL CHECK (added_seq >= 0),
    removed_seq  INTEGER CHECK (removed_seq IS NULL OR removed_seq > added_seq),
    added_ms     INTEGER NOT NULL,
    removed_ms   INTEGER,
    last_seen_ms INTEGER,
    UNIQUE (account_id, device_id),
    FOREIGN KEY (account_id, added_seq) REFERENCES chain_links (account_id, seq) ON DELETE CASCADE,
    FOREIGN KEY (account_id, removed_seq) REFERENCES chain_links (account_id, seq) ON DELETE CASCADE,
    CHECK ((removed_seq IS NULL) = (removed_ms IS NULL))
) STRICT;

CREATE INDEX devices_account ON devices (account_id, added_seq);

-- Nonces of challenges already used, kept until the challenge would have
-- expired anyway, so each is single use.
CREATE TABLE used_challenges (
    nonce_hash BLOB    PRIMARY KEY CHECK (length(nonce_hash) = 32),
    expires_ms INTEGER NOT NULL
) STRICT;

CREATE INDEX used_challenges_expires ON used_challenges (expires_ms);

-- Sessions, by the SHA-256 of the token. The token itself is never stored.
CREATE TABLE sessions (
    token_hash BLOB    PRIMARY KEY CHECK (length(token_hash) = 32),
    account_id BLOB    NOT NULL,
    device_id  BLOB    NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL CHECK (expires_ms > created_ms),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX sessions_device ON sessions (device_id);
CREATE INDEX sessions_expires ON sessions (expires_ms);

-- One-time codes for registration: invite mode, by SHA-256 of the code.
CREATE TABLE registration_codes (
    code_hash  BLOB    PRIMARY KEY CHECK (length(code_hash) = 32),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    used_ms    INTEGER
) STRICT;

-- Sync (endpoints in a later milestone).

CREATE TABLE feeds (
    account_id BLOB    NOT NULL,
    device_id  BLOB    NOT NULL,
    collection TEXT    NOT NULL CHECK (length(collection) BETWEEN 1 AND 32),
    head_seq   INTEGER NOT NULL CHECK (head_seq >= 0),
    PRIMARY KEY (account_id, device_id, collection),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE ops (
    account_id  BLOB    NOT NULL,
    pos         INTEGER NOT NULL CHECK (pos > 0),
    device_id   BLOB    NOT NULL,
    collection  TEXT    NOT NULL,
    seq         INTEGER NOT NULL CHECK (seq > 0),
    epoch       INTEGER NOT NULL CHECK (epoch >= 0),
    ciphertext  BLOB    NOT NULL CHECK (length(ciphertext) BETWEEN 1 AND 65536),
    received_ms INTEGER NOT NULL,
    PRIMARY KEY (account_id, pos),
    UNIQUE (account_id, device_id, collection, seq),
    FOREIGN KEY (account_id, device_id, collection) REFERENCES feeds (account_id, device_id, collection) ON DELETE CASCADE
) STRICT;

CREATE TABLE snapshots (
    id         BLOB    PRIMARY KEY CHECK (length(id) = 16),
    account_id BLOB    NOT NULL,
    device_id  BLOB    NOT NULL,
    collection TEXT    NOT NULL CHECK (length(collection) BETWEEN 1 AND 32),
    epoch      INTEGER NOT NULL CHECK (epoch >= 0),
    heads      BLOB    NOT NULL,
    ciphertext BLOB    NOT NULL,
    created_ms INTEGER NOT NULL,
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX snapshots_collection ON snapshots (account_id, collection, created_ms);

CREATE TABLE sync_acks (
    account_id     BLOB    NOT NULL,
    device_id      BLOB    NOT NULL,
    feed_device_id BLOB    NOT NULL,
    collection     TEXT    NOT NULL,
    seq            INTEGER NOT NULL CHECK (seq >= 0),
    updated_ms     INTEGER NOT NULL,
    PRIMARY KEY (account_id, device_id, feed_device_id, collection),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE,
    FOREIGN KEY (account_id, feed_device_id, collection) REFERENCES feeds (account_id, device_id, collection) ON DELETE CASCADE
) STRICT;

-- Blobs are per account: no cross-account deduplication, which would tell
-- the server two accounts hold the same ciphertext.
CREATE TABLE blobs (
    account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    sha256     BLOB    NOT NULL CHECK (length(sha256) = 32),
    size       INTEGER NOT NULL CHECK (size > 0),
    data       BLOB,
    path       TEXT,
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (account_id, sha256),
    CHECK ((data IS NULL) <> (path IS NULL))
) STRICT;

-- Pairing (endpoints in a later milestone).

CREATE TABLE pairing_mailboxes (
    id          BLOB    PRIMARY KEY CHECK (length(id) = 16),
    code_hash   BLOB    UNIQUE CHECK (code_hash IS NULL OR length(code_hash) = 32),
    token1_hash BLOB    NOT NULL CHECK (length(token1_hash) = 32),
    token2_hash BLOB    CHECK (token2_hash IS NULL OR length(token2_hash) = 32),
    bytes_used  INTEGER NOT NULL DEFAULT 0 CHECK (bytes_used BETWEEN 0 AND 16384),
    created_ms  INTEGER NOT NULL,
    expires_ms  INTEGER NOT NULL
) STRICT;

CREATE INDEX pairing_mailboxes_expires ON pairing_mailboxes (expires_ms);

CREATE TABLE pairing_messages (
    mailbox_id BLOB    NOT NULL REFERENCES pairing_mailboxes (id) ON DELETE CASCADE,
    n          INTEGER NOT NULL CHECK (n > 0),
    sender     INTEGER NOT NULL CHECK (sender IN (1, 2)),
    body       BLOB    NOT NULL CHECK (length(body) <= 16384),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, n)
) STRICT;

-- Friends (endpoints in a later milestone).

CREATE TABLE invites (
    id                 BLOB    PRIMARY KEY CHECK (length(id) = 16),
    inviter_account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    secret_hash        BLOB    NOT NULL CHECK (length(secret_hash) = 32),
    created_ms         INTEGER NOT NULL,
    expires_ms         INTEGER NOT NULL,
    uses_left          INTEGER NOT NULL CHECK (uses_left BETWEEN 0 AND 20)
) STRICT;

CREATE TABLE friend_exchanges (
    id              BLOB    PRIMARY KEY CHECK (length(id) = 16),
    to_account_id   BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    from_account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    sealed          BLOB    NOT NULL CHECK (length(sealed) <= 16384),
    created_ms      INTEGER NOT NULL
) STRICT;

CREATE TABLE friendships (
    account_a  BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    account_b  BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (account_a, account_b),
    CHECK (account_a < account_b)
) STRICT;

CREATE TABLE blocks (
    blocker_account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    blocked_account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_ms         INTEGER NOT NULL,
    PRIMARY KEY (blocker_account_id, blocked_account_id)
) STRICT;

-- MLS delivery (endpoints in a later milestone).

CREATE TABLE mls_key_packages (
    id          BLOB    PRIMARY KEY CHECK (length(id) = 16),
    account_id  BLOB    NOT NULL,
    device_id   BLOB    NOT NULL,
    key_package BLOB    NOT NULL CHECK (length(key_package) <= 16384),
    last_resort INTEGER NOT NULL CHECK (last_resort IN (0, 1)),
    created_ms  INTEGER NOT NULL,
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
) STRICT;

CREATE UNIQUE INDEX mls_key_packages_last_resort ON mls_key_packages (device_id) WHERE last_resort = 1;

CREATE TABLE mls_groups (
    group_id   BLOB    PRIMARY KEY CHECK (length(group_id) BETWEEN 16 AND 64),
    epoch      INTEGER NOT NULL CHECK (epoch >= 0),
    created_ms INTEGER NOT NULL
) STRICT;

-- One accepted commit per (group, epoch): the first wins.
CREATE TABLE mls_commits (
    group_id         BLOB    NOT NULL REFERENCES mls_groups (group_id) ON DELETE CASCADE,
    epoch            INTEGER NOT NULL CHECK (epoch >= 0),
    sender_device_id BLOB    NOT NULL REFERENCES devices (device_id) ON DELETE CASCADE,
    body             BLOB    NOT NULL CHECK (length(body) <= 65536),
    created_ms       INTEGER NOT NULL,
    PRIMARY KEY (group_id, epoch)
) STRICT;

CREATE TABLE mls_group_members (
    group_id  BLOB NOT NULL REFERENCES mls_groups (group_id) ON DELETE CASCADE,
    device_id BLOB NOT NULL REFERENCES devices (device_id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, device_id)
) STRICT;

CREATE TABLE mls_messages (
    id               BLOB    PRIMARY KEY CHECK (length(id) = 16),
    group_id         BLOB    NOT NULL REFERENCES mls_groups (group_id) ON DELETE CASCADE,
    epoch            INTEGER NOT NULL CHECK (epoch >= 0),
    sender_device_id BLOB    NOT NULL REFERENCES devices (device_id) ON DELETE CASCADE,
    kind             INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 16),
    body             BLOB    NOT NULL CHECK (length(body) <= 65536),
    created_ms       INTEGER NOT NULL
) STRICT;

CREATE INDEX mls_messages_created ON mls_messages (created_ms);

CREATE TABLE mls_queue (
    device_id  BLOB NOT NULL REFERENCES devices (device_id) ON DELETE CASCADE,
    message_id BLOB NOT NULL REFERENCES mls_messages (id) ON DELETE CASCADE,
    PRIMARY KEY (device_id, message_id)
) STRICT;
