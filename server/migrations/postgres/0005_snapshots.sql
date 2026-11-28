-- Koda Cloud schema, version 5 (PostgreSQL): snapshots in parts.
--
-- Keep in step with ../sqlite/0005_snapshots.sql, which has the comments.
DROP TABLE snapshots;

CREATE TABLE snapshots (
    id           BYTEA  PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id   BYTEA  NOT NULL,
    device_id    BYTEA  NOT NULL,
    collection   TEXT   NOT NULL CHECK (length(collection) BETWEEN 1 AND 32),
    epoch        BIGINT NOT NULL CHECK (epoch >= 0),
    size         BIGINT NOT NULL CHECK (size BETWEEN 1 AND 67108864),
    parts        BIGINT NOT NULL CHECK (parts BETWEEN 1 AND 64),
    parts_done   BIGINT NOT NULL DEFAULT 0 CHECK (parts_done BETWEEN 0 AND 64),
    bytes_done   BIGINT NOT NULL DEFAULT 0 CHECK (bytes_done >= 0),
    created_ms   BIGINT NOT NULL,
    expires_ms   BIGINT NOT NULL,
    completed_ms BIGINT,
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
);

CREATE INDEX snapshots_account ON snapshots (account_id, collection, completed_ms);

CREATE TABLE snapshot_heads (
    snapshot_id    BYTEA  NOT NULL REFERENCES snapshots (id) ON DELETE CASCADE,
    feed_device_id BYTEA  NOT NULL CHECK (octet_length(feed_device_id) = 16),
    seq            BIGINT NOT NULL CHECK (seq > 0),
    PRIMARY KEY (snapshot_id, feed_device_id)
);

CREATE TABLE snapshot_parts (
    snapshot_id BYTEA  NOT NULL REFERENCES snapshots (id) ON DELETE CASCADE,
    n           BIGINT NOT NULL CHECK (n BETWEEN 1 AND 64),
    data        BYTEA  NOT NULL CHECK (octet_length(data) BETWEEN 1 AND 1048576),
    PRIMARY KEY (snapshot_id, n)
);
