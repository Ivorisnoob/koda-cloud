-- Koda Cloud schema, version 5 (SQLite): snapshots in parts.
--
-- Keep in step with ../postgres/0005_snapshots.sql.
--
-- Replaces the placeholder snapshots table of version 1, which no endpoint
-- ever used (spec/v1/sync.md, "Snapshots"). A snapshot is uploaded in parts
-- of at most 1 MB, so one larger than a request body fits; it is pending
-- until its last part arrives. Its heads are rows, so compaction can query
-- what it covers. Ciphertext only.
DROP TABLE snapshots;

CREATE TABLE snapshots (
    id           BLOB    PRIMARY KEY CHECK (length(id) = 16),
    account_id   BLOB    NOT NULL,
    device_id    BLOB    NOT NULL,
    collection   TEXT    NOT NULL CHECK (length(collection) BETWEEN 1 AND 32),
    epoch        INTEGER NOT NULL CHECK (epoch >= 0),
    size         INTEGER NOT NULL CHECK (size BETWEEN 1 AND 67108864),
    parts        INTEGER NOT NULL CHECK (parts BETWEEN 1 AND 64),
    parts_done   INTEGER NOT NULL DEFAULT 0 CHECK (parts_done BETWEEN 0 AND 64),
    bytes_done   INTEGER NOT NULL DEFAULT 0 CHECK (bytes_done >= 0),
    created_ms   INTEGER NOT NULL,
    expires_ms   INTEGER NOT NULL,
    completed_ms INTEGER,
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX snapshots_account ON snapshots (account_id, collection, completed_ms);

CREATE TABLE snapshot_heads (
    snapshot_id    BLOB    NOT NULL REFERENCES snapshots (id) ON DELETE CASCADE,
    feed_device_id BLOB    NOT NULL CHECK (length(feed_device_id) = 16),
    seq            INTEGER NOT NULL CHECK (seq > 0),
    PRIMARY KEY (snapshot_id, feed_device_id)
) STRICT;

CREATE TABLE snapshot_parts (
    snapshot_id BLOB    NOT NULL REFERENCES snapshots (id) ON DELETE CASCADE,
    n           INTEGER NOT NULL CHECK (n BETWEEN 1 AND 64),
    data        BLOB    NOT NULL CHECK (length(data) BETWEEN 1 AND 1048576),
    PRIMARY KEY (snapshot_id, n)
) STRICT;
