-- Queries for PostgreSQL. Keep the names and meaning in step with
-- ../sqlite/queries.sql; internal/store's parity test compares the names.

-- PostgreSQL only: SQLite's write transaction already excludes other
-- migrators.
-- name: MigrationLock :exec
SELECT pg_advisory_xact_lock(sqlc.arg(lock_key)::bigint);

-- name: SchemaVersion :one
SELECT CAST(COALESCE(MAX(version), 0) AS BIGINT) AS version FROM schema_migrations;

-- name: RecordMigration :exec
INSERT INTO schema_migrations (version, applied_ms) VALUES (sqlc.arg(version), sqlc.arg(applied_ms));

-- name: InsertSecretIfAbsent :exec
INSERT INTO server_secrets (name, value, created_ms) VALUES (sqlc.arg(name), sqlc.arg(value), sqlc.arg(created_ms))
ON CONFLICT (name) DO NOTHING;

-- name: GetSecret :one
SELECT value FROM server_secrets WHERE name = sqlc.arg(name);

-- name: InsertAccount :exec
INSERT INTO accounts (id, created_ms, plan, aik_public, recovery_public, recovery_bundle, chain_seq, chain_head_hash, epoch)
VALUES (sqlc.arg(id), sqlc.arg(created_ms), NULL, sqlc.arg(aik_public), sqlc.arg(recovery_public), sqlc.arg(recovery_bundle), 0, sqlc.arg(chain_head_hash), 0);

-- name: GetAccount :one
SELECT id, created_ms, plan, aik_public, chain_seq, chain_head_hash, epoch, blob_bytes, sync_bytes
FROM accounts WHERE id = sqlc.arg(id);

-- Serializes every transaction that changes an account's chain, devices or
-- sessions: chain appends, removals and session creation all take this lock
-- first.
-- name: LockAccount :one
SELECT id, created_ms, plan, aik_public, chain_seq, chain_head_hash, epoch, blob_bytes, sync_bytes
FROM accounts WHERE id = sqlc.arg(id)
FOR UPDATE;

-- name: UpdateAccountHead :execrows
UPDATE accounts SET chain_seq = sqlc.arg(new_seq), chain_head_hash = sqlc.arg(new_hash), epoch = sqlc.arg(new_epoch),
    aik_public = sqlc.arg(new_aik)
WHERE id = sqlc.arg(id) AND chain_seq = sqlc.arg(old_seq);

-- Replaces the wrapped recovery bundle; done in the transaction that stores a
-- link changing the secrets it holds.
-- name: UpdateRecoveryBundle :execrows
UPDATE accounts SET recovery_bundle = sqlc.arg(recovery_bundle) WHERE id = sqlc.arg(id);

-- name: GetRecoveryBundle :one
SELECT recovery_bundle FROM accounts WHERE id = sqlc.arg(id);

-- name: InsertAccountKey :exec
INSERT INTO account_keys (account_id, from_seq, aik_public)
VALUES (sqlc.arg(account_id), sqlc.arg(from_seq), sqlc.arg(aik_public));

-- name: CountAccountKeysWithAIK :one
SELECT COUNT(*) FROM account_keys WHERE account_id = sqlc.arg(account_id) AND aik_public = sqlc.arg(aik_public);

-- The AIK that signed the link at seq: the newest one in force by then.
-- name: GetSignerAIK :one
SELECT aik_public FROM account_keys
WHERE account_id = sqlc.arg(account_id) AND from_seq <= sqlc.arg(seq)
ORDER BY from_seq DESC
LIMIT 1;

-- name: InsertChainLink :exec
INSERT INTO chain_links (account_id, seq, link_hash, signed_payload, signature, received_ms)
VALUES (sqlc.arg(account_id), sqlc.arg(seq), sqlc.arg(link_hash), sqlc.arg(signed_payload), sqlc.arg(signature), sqlc.arg(received_ms));

-- name: GetLinkHash :one
SELECT link_hash FROM chain_links WHERE account_id = sqlc.arg(account_id) AND seq = sqlc.arg(seq);

-- name: ListChainLinks :many
SELECT seq, signed_payload, signature FROM chain_links
WHERE account_id = sqlc.arg(account_id) AND seq >= sqlc.arg(from_seq) AND seq <= sqlc.arg(to_seq)
ORDER BY seq
LIMIT sqlc.arg(max_rows);

-- name: InsertDevice :exec
INSERT INTO devices (device_id, account_id, dsk_public, dxk_public, added_seq, added_ms)
VALUES (sqlc.arg(device_id), sqlc.arg(account_id), sqlc.arg(dsk_public), sqlc.arg(dxk_public), sqlc.arg(added_seq), sqlc.arg(added_ms));

-- name: GetDevice :one
SELECT device_id, account_id, dsk_public, dxk_public, added_seq, removed_seq
FROM devices WHERE device_id = sqlc.arg(device_id);

-- name: CountDevicesWithDSK :one
SELECT COUNT(*) FROM devices WHERE dsk_public = sqlc.arg(dsk_public);

-- name: CountDevicesWithDXK :one
SELECT COUNT(*) FROM devices WHERE dxk_public = sqlc.arg(dxk_public);

-- name: ListActiveDevices :many
SELECT device_id FROM devices
WHERE account_id = sqlc.arg(account_id) AND removed_seq IS NULL
ORDER BY added_seq;

-- When each active device last opened a session, for GET /v1/account.
-- name: ListActiveDeviceSightings :many
SELECT device_id, last_seen_ms FROM devices
WHERE account_id = sqlc.arg(account_id) AND removed_seq IS NULL
ORDER BY added_seq;

-- name: MarkDeviceRemoved :execrows
UPDATE devices SET removed_seq = sqlc.arg(removed_seq), removed_ms = sqlc.arg(removed_ms)
WHERE device_id = sqlc.arg(device_id) AND account_id = sqlc.arg(account_id) AND removed_seq IS NULL;

-- name: TouchDevice :exec
UPDATE devices SET last_seen_ms = sqlc.arg(last_seen_ms) WHERE device_id = sqlc.arg(device_id);

-- name: InsertUsedChallenge :execrows
INSERT INTO used_challenges (nonce_hash, expires_ms) VALUES (sqlc.arg(nonce_hash), sqlc.arg(expires_ms))
ON CONFLICT (nonce_hash) DO NOTHING;

-- name: InsertSession :exec
INSERT INTO sessions (token_hash, account_id, device_id, created_ms, expires_ms)
VALUES (sqlc.arg(token_hash), sqlc.arg(account_id), sqlc.arg(device_id), sqlc.arg(created_ms), sqlc.arg(expires_ms));

-- name: GetSession :one
SELECT s.token_hash, s.account_id, s.device_id, s.expires_ms, d.removed_seq
FROM sessions s JOIN devices d ON d.device_id = s.device_id AND d.account_id = s.account_id
WHERE s.token_hash = sqlc.arg(token_hash);

-- name: DeleteSession :exec
DELETE FROM sessions WHERE token_hash = sqlc.arg(token_hash);

-- name: DeleteDeviceSessions :exec
DELETE FROM sessions WHERE device_id = sqlc.arg(device_id);

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions WHERE expires_ms <= sqlc.arg(now_ms);

-- name: DeleteExpiredChallenges :execrows
DELETE FROM used_challenges WHERE expires_ms <= sqlc.arg(now_ms);

-- name: InsertRegistrationCode :exec
INSERT INTO registration_codes (code_hash, created_ms, expires_ms) VALUES (sqlc.arg(code_hash), sqlc.arg(created_ms), sqlc.arg(expires_ms));

-- name: GetRegistrationCode :one
SELECT code_hash FROM registration_codes
WHERE code_hash = sqlc.arg(code_hash) AND used_ms IS NULL AND expires_ms > sqlc.arg(now_ms);

-- name: UseRegistrationCode :execrows
UPDATE registration_codes SET used_ms = sqlc.arg(now_ms)
WHERE code_hash = sqlc.arg(code_hash) AND used_ms IS NULL AND expires_ms > sqlc.arg(now_ms);

-- Pairing mailboxes (spec/v1/pairing.md).

-- name: InsertMailbox :exec
INSERT INTO pairing_mailboxes (id, code_hash, token1_hash, created_ms, expires_ms)
VALUES (sqlc.arg(id), sqlc.arg(code_hash), sqlc.arg(token1_hash), sqlc.arg(created_ms), sqlc.arg(expires_ms));

-- name: GetMailbox :one
SELECT id, token1_hash, token2_hash, messages, bytes_used, expires_ms
FROM pairing_mailboxes WHERE id = sqlc.arg(id) AND expires_ms > sqlc.arg(now_ms);

-- Takes the mailbox's row lock for the rest of the transaction.
-- name: LockMailbox :one
SELECT id, token1_hash, token2_hash, messages, bytes_used, expires_ms
FROM pairing_mailboxes WHERE id = sqlc.arg(id) AND expires_ms > sqlc.arg(now_ms)
FOR UPDATE;

-- name: GetMailboxByCode :one
SELECT id FROM pairing_mailboxes WHERE code_hash = sqlc.arg(code_hash) AND expires_ms > sqlc.arg(now_ms);

-- name: SetMailboxPeer :execrows
UPDATE pairing_mailboxes SET token2_hash = sqlc.arg(token2_hash)
WHERE id = sqlc.arg(id) AND token2_hash IS NULL AND expires_ms > sqlc.arg(now_ms);

-- name: AddMailboxMessage :execrows
UPDATE pairing_mailboxes SET messages = messages + 1, bytes_used = bytes_used + sqlc.arg(size)
WHERE id = sqlc.arg(id) AND messages = sqlc.arg(old_messages);

-- name: InsertMailboxMessage :exec
INSERT INTO pairing_messages (mailbox_id, n, sender, sender_seq, body, created_ms)
VALUES (sqlc.arg(mailbox_id), sqlc.arg(n), sqlc.arg(sender), sqlc.arg(sender_seq), sqlc.arg(body), sqlc.arg(created_ms));

-- name: CountSenderMessages :one
SELECT COUNT(*) FROM pairing_messages WHERE mailbox_id = sqlc.arg(mailbox_id) AND sender = sqlc.arg(sender);

-- name: GetSenderMessage :one
SELECT n, body FROM pairing_messages
WHERE mailbox_id = sqlc.arg(mailbox_id) AND sender = sqlc.arg(sender) AND sender_seq = sqlc.arg(sender_seq);

-- The other participant's messages after n, in order.
-- name: ListPeerMessages :many
SELECT n, body FROM pairing_messages
WHERE mailbox_id = sqlc.arg(mailbox_id) AND sender = sqlc.arg(sender) AND n > sqlc.arg(after_n)
ORDER BY n;

-- name: DeleteMailbox :execrows
DELETE FROM pairing_mailboxes WHERE id = sqlc.arg(id);

-- name: DeleteExpiredMailboxes :execrows
DELETE FROM pairing_mailboxes WHERE expires_ms <= sqlc.arg(now_ms);

-- Sync (spec/v1/sync.md). Pushes run under the account lock.

-- name: GetOpPos :one
SELECT op_pos FROM accounts WHERE id = sqlc.arg(id);

-- name: SetOpPos :execrows
UPDATE accounts SET op_pos = sqlc.arg(new_pos) WHERE id = sqlc.arg(id) AND op_pos = sqlc.arg(old_pos);

-- name: GetFeedHead :one
SELECT head_seq FROM feeds
WHERE account_id = sqlc.arg(account_id) AND device_id = sqlc.arg(device_id) AND collection = sqlc.arg(collection);

-- name: SetFeedHead :exec
INSERT INTO feeds (account_id, device_id, collection, head_seq)
VALUES (sqlc.arg(account_id), sqlc.arg(device_id), sqlc.arg(collection), sqlc.arg(head_seq))
ON CONFLICT (account_id, device_id, collection) DO UPDATE SET head_seq = excluded.head_seq;

-- name: InsertOp :exec
INSERT INTO ops (account_id, pos, device_id, collection, seq, epoch, ciphertext, received_ms)
VALUES (sqlc.arg(account_id), sqlc.arg(pos), sqlc.arg(device_id), sqlc.arg(collection), sqlc.arg(seq), sqlc.arg(epoch), sqlc.arg(ciphertext), sqlc.arg(received_ms));

-- name: GetOp :one
SELECT epoch, ciphertext FROM ops
WHERE account_id = sqlc.arg(account_id) AND device_id = sqlc.arg(device_id) AND collection = sqlc.arg(collection) AND seq = sqlc.arg(seq);

-- Other devices' ops after a position, up to one read first.
-- name: ListOpsAfter :many
SELECT pos, device_id, collection, seq, epoch, ciphertext, received_ms FROM ops
WHERE account_id = sqlc.arg(account_id) AND pos > sqlc.arg(after_pos) AND pos <= sqlc.arg(to_pos)
  AND device_id <> sqlc.arg(reader)
ORDER BY pos
LIMIT sqlc.arg(max_rows);

-- Acknowledgements only move forward.
-- name: UpsertAck :exec
INSERT INTO sync_acks (account_id, device_id, feed_device_id, collection, seq, updated_ms)
VALUES (sqlc.arg(account_id), sqlc.arg(device_id), sqlc.arg(feed_device_id), sqlc.arg(collection), sqlc.arg(seq), sqlc.arg(updated_ms))
ON CONFLICT (account_id, device_id, feed_device_id, collection)
DO UPDATE SET seq = GREATEST(sync_acks.seq, excluded.seq), updated_ms = excluded.updated_ms;

-- name: ListAcks :many
SELECT feed_device_id, collection, seq FROM sync_acks
WHERE account_id = sqlc.arg(account_id) AND device_id = sqlc.arg(device_id)
ORDER BY feed_device_id, collection;

-- name: AddSyncBytes :execrows
UPDATE accounts SET sync_bytes = sync_bytes + sqlc.arg(delta) WHERE id = sqlc.arg(id);

-- Snapshots and compaction (spec/v1/sync.md).

-- name: InsertSnapshot :exec
INSERT INTO snapshots (id, account_id, device_id, collection, epoch, size, parts, created_ms, expires_ms)
VALUES (sqlc.arg(id), sqlc.arg(account_id), sqlc.arg(device_id), sqlc.arg(collection), sqlc.arg(epoch), sqlc.arg(size), sqlc.arg(parts), sqlc.arg(created_ms), sqlc.arg(expires_ms));

-- name: InsertSnapshotHead :exec
INSERT INTO snapshot_heads (snapshot_id, feed_device_id, seq) VALUES (sqlc.arg(snapshot_id), sqlc.arg(feed_device_id), sqlc.arg(seq));

-- name: GetSnapshot :one
SELECT id, device_id, collection, epoch, size, parts, parts_done, bytes_done, created_ms, expires_ms, completed_ms
FROM snapshots WHERE id = sqlc.arg(id) AND account_id = sqlc.arg(account_id);

-- name: ListSnapshots :many
SELECT id, device_id, collection, epoch, size, parts, parts_done, bytes_done, created_ms, expires_ms, completed_ms
FROM snapshots WHERE account_id = sqlc.arg(account_id)
ORDER BY created_ms DESC, id;

-- name: ListSnapshotHeads :many
SELECT feed_device_id, seq FROM snapshot_heads WHERE snapshot_id = sqlc.arg(snapshot_id) ORDER BY feed_device_id;

-- name: InsertSnapshotPart :exec
INSERT INTO snapshot_parts (snapshot_id, n, data) VALUES (sqlc.arg(snapshot_id), sqlc.arg(n), sqlc.arg(data));

-- name: GetSnapshotPart :one
SELECT data FROM snapshot_parts WHERE snapshot_id = sqlc.arg(snapshot_id) AND n = sqlc.arg(n);

-- name: AdvanceSnapshot :execrows
UPDATE snapshots SET parts_done = parts_done + 1, bytes_done = bytes_done + sqlc.arg(size), completed_ms = sqlc.narg(completed_ms)
WHERE id = sqlc.arg(id) AND parts_done = sqlc.arg(old_parts_done) AND completed_ms IS NULL;

-- name: DeleteSnapshot :execrows
DELETE FROM snapshots WHERE id = sqlc.arg(id);

-- name: ListFeeds :many
SELECT device_id, collection, head_seq FROM feeds WHERE account_id = sqlc.arg(account_id) ORDER BY device_id, collection;

-- name: ListAccountAcks :many
SELECT device_id, feed_device_id, collection, seq FROM sync_acks WHERE account_id = sqlc.arg(account_id);

-- name: SumOpBytesUpTo :one
SELECT CAST(COALESCE(SUM(octet_length(ciphertext)), 0) AS BIGINT) AS bytes FROM ops
WHERE account_id = sqlc.arg(account_id) AND device_id = sqlc.arg(device_id) AND collection = sqlc.arg(collection) AND seq <= sqlc.arg(max_seq);

-- name: DeleteOpsUpTo :execrows
DELETE FROM ops
WHERE account_id = sqlc.arg(account_id) AND device_id = sqlc.arg(device_id) AND collection = sqlc.arg(collection) AND seq <= sqlc.arg(max_seq);

-- name: ListAccountIDs :many
SELECT id FROM accounts WHERE id > sqlc.arg(after) ORDER BY id LIMIT sqlc.arg(max_rows);

-- Recovery and account deletion (spec/v1/recovery.md).

-- name: GetAccountIDByRecoveryPublic :one
SELECT id FROM accounts WHERE recovery_public = sqlc.arg(recovery_public);

-- name: GetRecoveryPublic :one
SELECT recovery_public FROM accounts WHERE id = sqlc.arg(id);

-- Replaces the recovery key and its bundle, only from the key in force.
-- name: ReplaceRecovery :execrows
UPDATE accounts SET recovery_public = sqlc.arg(new_public), recovery_bundle = sqlc.arg(recovery_bundle)
WHERE id = sqlc.arg(id) AND recovery_public = sqlc.arg(old_public);

-- name: InsertRecoveryGrant :exec
INSERT INTO recovery_grants (token_hash, account_id, created_ms, expires_ms)
VALUES (sqlc.arg(token_hash), sqlc.arg(account_id), sqlc.arg(created_ms), sqlc.arg(expires_ms));

-- name: GetRecoveryGrant :one
SELECT token_hash, account_id, expires_ms FROM recovery_grants WHERE token_hash = sqlc.arg(token_hash);

-- name: DeleteRecoveryGrant :execrows
DELETE FROM recovery_grants WHERE token_hash = sqlc.arg(token_hash);

-- name: DeleteExpiredRecoveryGrants :execrows
DELETE FROM recovery_grants WHERE expires_ms <= sqlc.arg(now_ms);

-- Everything of an account goes with it: every table that holds account data
-- references accounts, directly or through devices, with ON DELETE CASCADE.
-- name: DeleteAccount :execrows
DELETE FROM accounts WHERE id = sqlc.arg(id);

-- Key updates (spec/v1/keys.md).

-- name: InsertKeyUpdate :exec
INSERT INTO key_updates (account_id, seq, device_id, sealed)
VALUES (sqlc.arg(account_id), sqlc.arg(seq), sqlc.arg(device_id), sqlc.arg(sealed));

-- name: ListKeyUpdates :many
SELECT seq, sealed FROM key_updates
WHERE account_id = sqlc.arg(account_id) AND device_id = sqlc.arg(device_id) AND seq > sqlc.arg(after_seq)
ORDER BY seq
LIMIT sqlc.arg(max_rows);

-- name: DeleteDeviceKeyUpdates :exec
DELETE FROM key_updates WHERE account_id = sqlc.arg(account_id) AND device_id = sqlc.arg(device_id);

-- The operator's console (`koda-cloud admin`, docs/server.md section 7). Counts, sizes and
-- times only: nothing here reads a ciphertext, a key or a label.

-- name: AdminCounts :one
SELECT
    (SELECT count(*) FROM accounts)::bigint AS accounts,
    (SELECT count(*) FROM devices d4 WHERE d4.removed_seq IS NULL)::bigint AS active_devices,
    (SELECT count(*) FROM devices d5 WHERE d5.removed_seq IS NOT NULL)::bigint AS removed_devices,
    (SELECT coalesce(sum(sync_bytes), 0) FROM accounts)::bigint AS sync_bytes,
    (SELECT coalesce(sum(blob_bytes), 0) FROM accounts)::bigint AS blob_bytes,
    (SELECT count(*) FROM ops)::bigint AS ops,
    (SELECT count(*) FROM snapshots)::bigint AS snapshots,
    (SELECT count(*) FROM sessions s WHERE s.expires_ms > sqlc.arg(now_ms))::bigint AS sessions,
    (SELECT count(*) FROM pairing_mailboxes m WHERE m.expires_ms > sqlc.arg(now_ms))::bigint AS mailboxes,
    (SELECT count(*) FROM registration_codes r WHERE r.used_ms IS NULL AND r.expires_ms > sqlc.arg(now_ms))::bigint AS open_codes,
    (SELECT count(*) FROM devices d1 WHERE d1.removed_seq IS NULL AND d1.last_seen_ms > sqlc.arg(day_ago))::bigint AS seen_day,
    (SELECT count(*) FROM devices d2 WHERE d2.removed_seq IS NULL AND d2.last_seen_ms > sqlc.arg(week_ago))::bigint AS seen_week,
    (SELECT count(*) FROM devices d3 WHERE d3.removed_seq IS NULL AND d3.last_seen_ms > sqlc.arg(month_ago))::bigint AS seen_month;

-- name: AdminDatabaseBytes :one
SELECT pg_database_size(current_database())::bigint AS bytes;

-- name: AdminListAccounts :many
SELECT a.id, a.created_ms, a.plan, a.sync_bytes, a.blob_bytes, a.epoch, a.chain_seq,
    (SELECT count(*) FROM devices d WHERE d.account_id = a.id AND d.removed_seq IS NULL)::bigint AS active_devices,
    (SELECT count(*) FROM devices d WHERE d.account_id = a.id)::bigint AS all_devices,
    (SELECT coalesce(max(d.last_seen_ms), 0) FROM devices d WHERE d.account_id = a.id)::bigint AS last_seen_ms
FROM accounts a
ORDER BY a.created_ms DESC, a.id DESC
LIMIT sqlc.arg(max_rows) OFFSET sqlc.arg(skip);

-- name: AdminAccountDevices :many
SELECT device_id, added_ms, removed_ms, last_seen_ms FROM devices
WHERE account_id = sqlc.arg(account_id)
ORDER BY added_ms, device_id
LIMIT sqlc.arg(max_rows);

-- name: AdminAccountUsage :one
SELECT
    (SELECT count(*) FROM ops o WHERE o.account_id = sqlc.arg(account_id))::bigint AS ops,
    (SELECT count(*) FROM snapshots n WHERE n.account_id = sqlc.arg(account_id))::bigint AS snapshots;

-- name: AdminSetPlan :execrows
UPDATE accounts SET plan = sqlc.narg(plan) WHERE id = sqlc.arg(id);

-- name: AdminListRegistrationCodes :many
SELECT code_hash, created_ms, expires_ms, used_ms FROM registration_codes
ORDER BY created_ms DESC, code_hash
LIMIT sqlc.arg(max_rows);

-- name: AdminDeleteRegistrationCode :execrows
DELETE FROM registration_codes WHERE code_hash = sqlc.arg(code_hash);

-- name: AdminOpsByDay :many
SELECT (received_ms / 86400000)::bigint AS day, count(*)::bigint AS n FROM ops
WHERE received_ms > sqlc.arg(since_ms)
GROUP BY 1 ORDER BY 1;

-- name: AdminAccountsByDay :many
SELECT (created_ms / 86400000)::bigint AS day, count(*)::bigint AS n FROM accounts
WHERE created_ms > sqlc.arg(since_ms)
GROUP BY 1 ORDER BY 1;

-- name: AdminDevicesByDay :many
SELECT (added_ms / 86400000)::bigint AS day, count(*)::bigint AS n FROM devices
WHERE added_ms > sqlc.arg(since_ms)
GROUP BY 1 ORDER BY 1;

-- Every active device's last sighting, grouped by account, for the overview's field.
-- name: AdminDeviceSightings :many
SELECT account_id, last_seen_ms FROM devices
WHERE removed_seq IS NULL
ORDER BY account_id, added_ms, device_id
LIMIT sqlc.arg(max_rows);
