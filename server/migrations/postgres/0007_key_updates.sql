-- Koda Cloud schema, version 7 (PostgreSQL): key updates.
--
-- Keep in step with ../sqlite/0007_key_updates.sql, which has the comments.
CREATE TABLE key_updates (
    account_id BYTEA  NOT NULL,
    seq        BIGINT NOT NULL CHECK (seq > 0),
    device_id  BYTEA  NOT NULL,
    sealed     BYTEA  NOT NULL CHECK (octet_length(sealed) BETWEEN 1 AND 512),
    PRIMARY KEY (device_id, seq),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE,
    FOREIGN KEY (account_id, seq) REFERENCES chain_links (account_id, seq) ON DELETE CASCADE
);
