-- Koda Cloud schema, version 8 (PostgreSQL): friends, mail and groups.
--
-- Keep in step with ../sqlite/0008_friends.sql, which has the comments.
DROP TABLE mls_queue;
DROP TABLE mls_messages;
DROP TABLE mls_group_members;
DROP TABLE mls_commits;
DROP TABLE mls_groups;
DROP TABLE mls_key_packages;
DROP TABLE friendships;
DROP TABLE friend_exchanges;

CREATE INDEX invites_inviter ON invites (inviter_account_id, expires_ms);
CREATE INDEX blocks_blocked ON blocks (blocked_account_id);

CREATE TABLE account_cards (
    account_id BYTEA  PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    card       BYTEA  NOT NULL CHECK (octet_length(card) BETWEEN 1 AND 256),
    signature  BYTEA  NOT NULL CHECK (octet_length(signature) = 64),
    aik_public BYTEA  NOT NULL CHECK (octet_length(aik_public) = 32),
    updated_ms BIGINT NOT NULL
);

CREATE TABLE usernames (
    username      TEXT   PRIMARY KEY CHECK (length(username) BETWEEN 3 AND 20),
    account_id    BYTEA  REFERENCES accounts (id) ON DELETE SET NULL,
    held_until_ms BIGINT,
    CHECK (account_id IS NOT NULL OR held_until_ms IS NOT NULL)
);

CREATE UNIQUE INDEX usernames_in_use ON usernames (account_id) WHERE held_until_ms IS NULL;
CREATE INDEX usernames_account ON usernames (account_id);

CREATE TABLE friend_requests (
    id              BYTEA  PRIMARY KEY CHECK (octet_length(id) = 16),
    from_account_id BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    to_account_id   BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    to_username     TEXT   NOT NULL CHECK (length(to_username) <= 20),
    sealed          BYTEA  NOT NULL CHECK (octet_length(sealed) BETWEEN 1 AND 65536),
    created_ms      BIGINT NOT NULL,
    declined_ms     BIGINT,
    withdrawn       BIGINT NOT NULL CHECK (withdrawn IN (0, 1)),
    UNIQUE (from_account_id, to_account_id),
    CHECK (from_account_id <> to_account_id),
    CHECK (withdrawn = 0 OR declined_ms IS NOT NULL)
);

CREATE INDEX friend_requests_to ON friend_requests (to_account_id, created_ms);

CREATE TABLE friendships (
    account_id        BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    friend_account_id BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_ms        BIGINT NOT NULL,
    request_id        BYTEA  CHECK (request_id IS NULL OR octet_length(request_id) = 16),
    hello             BYTEA  CHECK (hello IS NULL OR octet_length(hello) BETWEEN 1 AND 65536),
    PRIMARY KEY (account_id, friend_account_id),
    CHECK (account_id <> friend_account_id)
);

CREATE INDEX friendships_friend ON friendships (friend_account_id, request_id);

CREATE TABLE sent_letters (
    account_id BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    letter_id  BYTEA  NOT NULL CHECK (octet_length(letter_id) = 16),
    created_ms BIGINT NOT NULL,
    PRIMARY KEY (account_id, letter_id)
);

CREATE INDEX sent_letters_created ON sent_letters (created_ms);

CREATE TABLE mls_key_packages (
    device_id   BYTEA  NOT NULL,
    hash        BYTEA  NOT NULL CHECK (octet_length(hash) = 32),
    account_id  BYTEA  NOT NULL,
    key_package BYTEA  NOT NULL CHECK (octet_length(key_package) <= 4096),
    last_resort BIGINT NOT NULL CHECK (last_resort IN (0, 1)),
    created_ms  BIGINT NOT NULL,
    taken_ms    BIGINT,
    PRIMARY KEY (device_id, hash),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE,
    CHECK ((taken_ms IS NULL) = (octet_length(key_package) > 0)),
    CHECK (taken_ms IS NULL OR last_resort = 0)
);

CREATE UNIQUE INDEX mls_key_packages_last_resort ON mls_key_packages (device_id) WHERE last_resort = 1;
CREATE INDEX mls_key_packages_created ON mls_key_packages (created_ms);

CREATE TABLE mls_groups (
    group_id         BYTEA  PRIMARY KEY CHECK (octet_length(group_id) = 16),
    kind             BIGINT NOT NULL CHECK (kind BETWEEN 1 AND 3),
    owner_account_id BYTEA  NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    epoch            BIGINT NOT NULL CHECK (epoch >= 0),
    created_ms       BIGINT NOT NULL,
    active_ms        BIGINT NOT NULL,
    commit_hash      BYTEA  CHECK (commit_hash IS NULL OR octet_length(commit_hash) = 32),
    commit_device_id BYTEA  CHECK (commit_device_id IS NULL OR octet_length(commit_device_id) = 16)
);

CREATE INDEX mls_groups_owner ON mls_groups (owner_account_id, kind);
CREATE INDEX mls_groups_active ON mls_groups (kind, active_ms);

CREATE TABLE mls_group_members (
    group_id     BYTEA  NOT NULL REFERENCES mls_groups (group_id) ON DELETE CASCADE,
    device_id    BYTEA  NOT NULL,
    account_id   BYTEA  NOT NULL,
    message_hash BYTEA  CHECK (message_hash IS NULL OR octet_length(message_hash) = 32),
    PRIMARY KEY (group_id, device_id),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
);

CREATE INDEX mls_group_members_device ON mls_group_members (device_id);
CREATE INDEX mls_group_members_account ON mls_group_members (account_id, group_id);

CREATE TABLE mail_queues (
    device_id BYTEA  PRIMARY KEY REFERENCES devices (device_id) ON DELETE CASCADE,
    last_n    BIGINT NOT NULL CHECK (last_n >= 0),
    items     BIGINT NOT NULL CHECK (items >= 0),
    bytes     BIGINT NOT NULL CHECK (bytes >= 0)
);

CREATE TABLE mail_bodies (
    id         BYTEA  PRIMARY KEY CHECK (octet_length(id) = 16),
    body       BYTEA  NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 524288),
    created_ms BIGINT NOT NULL
);

CREATE TABLE mail (
    device_id       BYTEA  NOT NULL REFERENCES mail_queues (device_id) ON DELETE CASCADE,
    n               BIGINT NOT NULL CHECK (n > 0),
    kind            BIGINT NOT NULL CHECK (kind BETWEEN 1 AND 7),
    from_account_id BYTEA  REFERENCES accounts (id) ON DELETE CASCADE,
    from_device_id  BYTEA  CHECK (from_device_id IS NULL OR octet_length(from_device_id) = 16),
    letter_id       BYTEA  CHECK (letter_id IS NULL OR octet_length(letter_id) = 16),
    group_id        BYTEA  CHECK (group_id IS NULL OR octet_length(group_id) = 16),
    group_kind      BIGINT NOT NULL CHECK (group_kind BETWEEN 0 AND 3),
    epoch           BIGINT NOT NULL CHECK (epoch >= 0),
    slot            BIGINT NOT NULL CHECK (slot BETWEEN 0 AND 15),
    body_id         BYTEA  REFERENCES mail_bodies (id) ON DELETE CASCADE,
    size            BIGINT NOT NULL CHECK (size >= 0),
    received_ms     BIGINT NOT NULL,
    PRIMARY KEY (device_id, n)
);

CREATE INDEX mail_body ON mail (body_id);
CREATE INDEX mail_from ON mail (from_account_id);
CREATE INDEX mail_received ON mail (received_ms);
CREATE INDEX mail_slot ON mail (device_id, group_id, from_device_id, slot) WHERE slot > 0;
