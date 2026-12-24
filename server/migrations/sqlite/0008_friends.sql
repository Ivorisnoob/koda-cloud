-- Koda Cloud schema, version 8 (SQLite): friends, mail and groups.
--
-- Keep in step with ../postgres/0008_friends.sql.
--
-- Replaces the placeholder tables of version 1 for friend exchanges,
-- friendships and MLS delivery, which no endpoint ever wrote, so they hold no
-- rows (spec/v1/friends.md). invites and blocks keep their shape and only gain
-- indexes. Everything sealed here is opaque to the server.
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

-- How others reach an account: the signed card, exactly as received.
-- aik_public is the key that signed it; the card counts only while that is
-- the account's AIK in force.
CREATE TABLE account_cards (
    account_id BLOB    PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    card       BLOB    NOT NULL CHECK (length(card) BETWEEN 1 AND 256),
    signature  BLOB    NOT NULL CHECK (length(signature) = 64),
    aik_public BLOB    NOT NULL CHECK (length(aik_public) = 32),
    updated_ms INTEGER NOT NULL
) STRICT;

-- One name in use per account (held_until_ms is null), and the names it gave
-- up, each held for it until held_until_ms. A deleted account's names stay
-- held by a row that names no account: the check refuses a deletion that did
-- not hold them first.
CREATE TABLE usernames (
    username      TEXT    PRIMARY KEY CHECK (length(username) BETWEEN 3 AND 20),
    account_id    BLOB    REFERENCES accounts (id) ON DELETE SET NULL,
    held_until_ms INTEGER,
    CHECK (account_id IS NOT NULL OR held_until_ms IS NOT NULL)
) STRICT;

CREATE UNIQUE INDEX usernames_in_use ON usernames (account_id) WHERE held_until_ms IS NULL;
CREATE INDEX usernames_account ON usernames (account_id);

-- Requests waiting for an answer. declined_ms is set when the one asked
-- declined it, or had blocked the asker: they never see it, and the asker is
-- not told. withdrawn is a declined request its sender took back, kept so
-- that asking again does not bring it back.
CREATE TABLE friend_requests (
    id              BLOB    PRIMARY KEY CHECK (length(id) = 16),
    from_account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    to_account_id   BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    to_username     TEXT    NOT NULL CHECK (length(to_username) <= 20),
    sealed          BLOB    NOT NULL CHECK (length(sealed) BETWEEN 1 AND 65536),
    created_ms      INTEGER NOT NULL,
    declined_ms     INTEGER,
    withdrawn       INTEGER NOT NULL CHECK (withdrawn IN (0, 1)),
    UNIQUE (from_account_id, to_account_id),
    CHECK (from_account_id <> to_account_id),
    CHECK (withdrawn = 0 OR declined_ms IS NOT NULL)
) STRICT;

CREATE INDEX friend_requests_to ON friend_requests (to_account_id, created_ms);

-- A friendship is two rows, one for each side, written and deleted together.
-- hello is what friend_account_id sealed to account_id; request_id is the
-- request account_id sent, so a retry of it is recognised.
CREATE TABLE friendships (
    account_id        BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    friend_account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_ms        INTEGER NOT NULL,
    request_id        BLOB    CHECK (request_id IS NULL OR length(request_id) = 16),
    hello             BLOB    CHECK (hello IS NULL OR length(hello) BETWEEN 1 AND 65536),
    PRIMARY KEY (account_id, friend_account_id),
    CHECK (account_id <> friend_account_id)
) STRICT;

CREATE INDEX friendships_friend ON friendships (friend_account_id, request_id);

-- Letters taken lately, so a retry is not delivered twice.
CREATE TABLE sent_letters (
    account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    letter_id  BLOB    NOT NULL CHECK (length(letter_id) = 16),
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (account_id, letter_id)
) STRICT;

CREATE INDEX sent_letters_created ON sent_letters (created_ms);

-- MLS key packages, by their SHA-256. A one-time package that was handed out
-- keeps its row without its bytes for a while, so a late retry of its upload
-- does not offer it again.
CREATE TABLE mls_key_packages (
    device_id   BLOB    NOT NULL,
    hash        BLOB    NOT NULL CHECK (length(hash) = 32),
    account_id  BLOB    NOT NULL,
    key_package BLOB    NOT NULL CHECK (length(key_package) <= 4096),
    last_resort INTEGER NOT NULL CHECK (last_resort IN (0, 1)),
    created_ms  INTEGER NOT NULL,
    taken_ms    INTEGER,
    PRIMARY KEY (device_id, hash),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE,
    CHECK ((taken_ms IS NULL) = (length(key_package) > 0)),
    CHECK (taken_ms IS NULL OR last_resort = 0)
) STRICT;

CREATE UNIQUE INDEX mls_key_packages_last_resort ON mls_key_packages (device_id) WHERE last_resort = 1;
CREATE INDEX mls_key_packages_created ON mls_key_packages (created_ms);

-- commit_hash and commit_device_id name the commit that ended the last epoch,
-- so its sender's retry is told it won. active_ms is the last commit or kept
-- message.
CREATE TABLE mls_groups (
    group_id         BLOB    PRIMARY KEY CHECK (length(group_id) = 16),
    kind             INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 3),
    owner_account_id BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    epoch            INTEGER NOT NULL CHECK (epoch >= 0),
    created_ms       INTEGER NOT NULL,
    active_ms        INTEGER NOT NULL,
    commit_hash      BLOB    CHECK (commit_hash IS NULL OR length(commit_hash) = 32),
    commit_device_id BLOB    CHECK (commit_device_id IS NULL OR length(commit_device_id) = 16)
) STRICT;

CREATE INDEX mls_groups_owner ON mls_groups (owner_account_id, kind);
CREATE INDEX mls_groups_active ON mls_groups (kind, active_ms);

-- message_hash is the SHA-256 of the device's last kept message, so a retry
-- of it is not mailed twice.
CREATE TABLE mls_group_members (
    group_id     BLOB    NOT NULL REFERENCES mls_groups (group_id) ON DELETE CASCADE,
    device_id    BLOB    NOT NULL,
    account_id   BLOB    NOT NULL,
    message_hash BLOB    CHECK (message_hash IS NULL OR length(message_hash) = 32),
    PRIMARY KEY (group_id, device_id),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX mls_group_members_device ON mls_group_members (device_id);
CREATE INDEX mls_group_members_account ON mls_group_members (account_id, group_id);

-- One row per device that ever had mail: the last number given out, which
-- never goes back, and how much is waiting. items and bytes may count rows a
-- cascade deleted, never miss any; they are counted again when they reach a
-- limit. Its lock orders everything done to the device's mail.
CREATE TABLE mail_queues (
    device_id BLOB    PRIMARY KEY REFERENCES devices (device_id) ON DELETE CASCADE,
    last_n    INTEGER NOT NULL CHECK (last_n >= 0),
    items     INTEGER NOT NULL CHECK (items >= 0),
    bytes     INTEGER NOT NULL CHECK (bytes >= 0)
) STRICT;

-- Bodies are stored once however many devices they wait for, and go with the
-- last of them.
CREATE TABLE mail_bodies (
    id         BLOB    PRIMARY KEY CHECK (length(id) = 16),
    body       BLOB    NOT NULL CHECK (length(body) BETWEEN 1 AND 524288),
    created_ms INTEGER NOT NULL
) STRICT;

-- from_device_id has no foreign key: a notice that a device left may outlive
-- the device.
CREATE TABLE mail (
    device_id       BLOB    NOT NULL REFERENCES mail_queues (device_id) ON DELETE CASCADE,
    n               INTEGER NOT NULL CHECK (n > 0),
    kind            INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 7),
    from_account_id BLOB    REFERENCES accounts (id) ON DELETE CASCADE,
    from_device_id  BLOB    CHECK (from_device_id IS NULL OR length(from_device_id) = 16),
    letter_id       BLOB    CHECK (letter_id IS NULL OR length(letter_id) = 16),
    group_id        BLOB    CHECK (group_id IS NULL OR length(group_id) = 16),
    group_kind      INTEGER NOT NULL CHECK (group_kind BETWEEN 0 AND 3),
    epoch           INTEGER NOT NULL CHECK (epoch >= 0),
    slot            INTEGER NOT NULL CHECK (slot BETWEEN 0 AND 15),
    body_id         BLOB    REFERENCES mail_bodies (id) ON DELETE CASCADE,
    size            INTEGER NOT NULL CHECK (size >= 0),
    received_ms     INTEGER NOT NULL,
    PRIMARY KEY (device_id, n)
) STRICT;

CREATE INDEX mail_body ON mail (body_id);
CREATE INDEX mail_from ON mail (from_account_id);
CREATE INDEX mail_received ON mail (received_ms);
CREATE INDEX mail_slot ON mail (device_id, group_id, from_device_id, slot) WHERE slot > 0;
