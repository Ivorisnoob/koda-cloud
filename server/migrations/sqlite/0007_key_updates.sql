-- Koda Cloud schema, version 7 (SQLite): key updates.
--
-- Keep in step with ../postgres/0007_key_updates.sql.
--
-- Every remove_device and rotate_epoch link travels with one key update per
-- device active after it: the new epoch's ARK, and for a removal the new AIK,
-- sealed to that device's DXK (spec/v1/keys.md). The server stores them as
-- opaque bytes beside the link and hands each device its own. They are
-- deleted when their device is removed, and with the account.
CREATE TABLE key_updates (
    account_id BLOB    NOT NULL,
    seq        INTEGER NOT NULL CHECK (seq > 0),
    device_id  BLOB    NOT NULL,
    sealed     BLOB    NOT NULL CHECK (length(sealed) BETWEEN 1 AND 512),
    PRIMARY KEY (device_id, seq),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, device_id) ON DELETE CASCADE,
    FOREIGN KEY (account_id, seq) REFERENCES chain_links (account_id, seq) ON DELETE CASCADE
) STRICT;
