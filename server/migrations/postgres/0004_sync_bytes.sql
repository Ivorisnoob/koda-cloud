-- Koda Cloud schema, version 4 (PostgreSQL): sync storage accounting.
--
-- Keep in step with ../sqlite/0004_sync_bytes.sql, which has the comments.
ALTER TABLE accounts ADD COLUMN sync_bytes BIGINT NOT NULL DEFAULT 0 CHECK (sync_bytes >= 0);

UPDATE accounts SET sync_bytes =
    (SELECT COALESCE(SUM(octet_length(o.ciphertext)), 0) FROM ops o WHERE o.account_id = accounts.id)
  + (SELECT COALESCE(SUM(octet_length(s.ciphertext)), 0) FROM snapshots s WHERE s.account_id = accounts.id);
