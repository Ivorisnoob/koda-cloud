-- Koda Cloud schema, version 4 (SQLite): sync storage accounting.
--
-- Keep in step with ../postgres/0004_sync_bytes.sql.
--
-- sync_bytes is the op and snapshot ciphertext an account holds, kept in the
-- transactions that add or remove them, and checked against the plan's
-- sync_mb (spec/v1/sync.md). Back-filled from the ops already stored.
ALTER TABLE accounts ADD COLUMN sync_bytes INTEGER NOT NULL DEFAULT 0 CHECK (sync_bytes >= 0);

UPDATE accounts SET sync_bytes =
    (SELECT COALESCE(SUM(length(o.ciphertext)), 0) FROM ops o WHERE o.account_id = accounts.id)
  + (SELECT COALESCE(SUM(length(s.ciphertext)), 0) FROM snapshots s WHERE s.account_id = accounts.id);
