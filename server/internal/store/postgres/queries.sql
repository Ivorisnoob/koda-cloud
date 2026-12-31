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

-- One statement for a whole push: the database may be a network away. The
-- arrays are read side by side, an op to each place.
-- name: InsertOps :exec
INSERT INTO ops (account_id, pos, device_id, collection, seq, epoch, ciphertext, received_ms)
SELECT sqlc.arg(account_id)::bytea, unnest(sqlc.arg(positions)::bigint[]), sqlc.arg(device_id)::bytea,
  unnest(sqlc.arg(collections)::text[]), unnest(sqlc.arg(seqs)::bigint[]), unnest(sqlc.arg(epochs)::bigint[]),
  unnest(sqlc.arg(ciphertexts)::bytea[]), sqlc.arg(received_ms)::bigint;

-- Which of the given ops are stored exactly so, by the numbers given with
-- them. LATERAL with its LIMIT looks each one up by the feed's index: joined
-- plainly, a cached plan can read the whole feed for every op instead.
-- name: SameOps :many
SELECT given.n::bigint FROM (
  SELECT unnest(sqlc.arg(numbers)::bigint[]) AS n, unnest(sqlc.arg(collections)::text[]) AS collection,
    unnest(sqlc.arg(seqs)::bigint[]) AS seq, unnest(sqlc.arg(epochs)::bigint[]) AS epoch,
    unnest(sqlc.arg(ciphertexts)::bytea[]) AS ciphertext
) AS given
CROSS JOIN LATERAL (
  SELECT ops.epoch, ops.ciphertext FROM ops
  WHERE ops.account_id = sqlc.arg(account_id) AND ops.device_id = sqlc.arg(device_id)
    AND ops.collection = given.collection AND ops.seq = given.seq
  LIMIT 1
) AS stored
WHERE stored.epoch = given.epoch AND stored.ciphertext = given.ciphertext;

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
    (SELECT coalesce(max(d.last_seen_ms), 0) FROM devices d WHERE d.account_id = a.id)::bigint AS last_seen_ms,
    coalesce((SELECT u.username FROM usernames u WHERE u.account_id = a.id AND u.held_until_ms IS NULL), '')::text AS username,
    (SELECT count(*) FROM friendships f WHERE f.account_id = a.id)::bigint AS friends
FROM accounts a
ORDER BY a.created_ms DESC, a.id DESC
LIMIT sqlc.arg(max_rows) OFFSET sqlc.arg(skip);

-- Accounts whose username starts with name_start, or whose id is between two
-- ids: the bounds of the ids that start with the same characters.
-- name: AdminFindAccounts :many
SELECT a.id, a.created_ms, a.plan, a.sync_bytes, a.blob_bytes, a.epoch, a.chain_seq,
    (SELECT count(*) FROM devices d WHERE d.account_id = a.id AND d.removed_seq IS NULL)::bigint AS active_devices,
    (SELECT count(*) FROM devices d WHERE d.account_id = a.id)::bigint AS all_devices,
    (SELECT coalesce(max(d.last_seen_ms), 0) FROM devices d WHERE d.account_id = a.id)::bigint AS last_seen_ms,
    coalesce((SELECT u.username FROM usernames u WHERE u.account_id = a.id AND u.held_until_ms IS NULL), '')::text AS username,
    (SELECT count(*) FROM friendships f WHERE f.account_id = a.id)::bigint AS friends
FROM accounts a
WHERE a.id BETWEEN sqlc.arg(id_from) AND sqlc.arg(id_to)
    OR EXISTS (SELECT 1 FROM usernames n WHERE n.account_id = a.id AND n.held_until_ms IS NULL
        AND substr(n.username, 1, length(sqlc.arg(name_start)::text)) = sqlc.arg(name_start)::text)
ORDER BY a.created_ms DESC, a.id DESC
LIMIT sqlc.arg(max_rows) OFFSET sqlc.arg(skip);

-- name: AdminAccountDevices :many
SELECT d.device_id, d.added_ms, d.removed_ms, d.last_seen_ms,
    (SELECT count(*) FROM mail m WHERE m.device_id = d.device_id)::bigint AS mail
FROM devices d
WHERE d.account_id = sqlc.arg(account_id)
ORDER BY d.added_ms, d.device_id
LIMIT sqlc.arg(max_rows);

-- name: AdminAccountUsage :one
SELECT
    (SELECT count(*) FROM ops o WHERE o.account_id = sqlc.arg(account_id))::bigint AS ops,
    (SELECT count(*) FROM snapshots n WHERE n.account_id = sqlc.arg(account_id))::bigint AS snapshots,
    coalesce((SELECT u.username FROM usernames u WHERE u.account_id = sqlc.arg(account_id) AND u.held_until_ms IS NULL), '')::text AS username,
    (SELECT count(*) FROM friendships f WHERE f.account_id = sqlc.arg(account_id))::bigint AS friends,
    (SELECT count(*) FROM friend_requests r WHERE r.to_account_id = sqlc.arg(account_id) AND r.declined_ms IS NULL)::bigint AS requests,
    (SELECT count(*) FROM mls_groups g1 WHERE g1.owner_account_id = sqlc.arg(account_id) AND g1.kind = 2)::bigint AS rooms,
    (SELECT count(*) FROM mls_groups g2 WHERE g2.owner_account_id = sqlc.arg(account_id) AND g2.kind = 3)::bigint AS shared_playlists;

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
SELECT d.account_id, d.last_seen_ms, coalesce(u.username, '')::text AS username
FROM devices d LEFT JOIN usernames u ON u.account_id = d.account_id AND u.held_until_ms IS NULL
WHERE d.removed_seq IS NULL
ORDER BY d.account_id, d.added_ms, d.device_id
LIMIT sqlc.arg(max_rows);

-- A friendship is two rows, one for each side: the caller halves the count.
-- name: AdminFriendshipsByDay :many
SELECT (created_ms / 86400000)::bigint AS day, count(*)::bigint AS n FROM friendships
WHERE created_ms > sqlc.arg(since_ms)
GROUP BY 1 ORDER BY 1;

-- What friends keep on the server, counted. friendship_rows holds two rows for
-- each friendship; friend_devices are the active devices that offered a key
-- package, which only a version of an app with friends does.
-- name: AdminFriends :one
SELECT
    (SELECT count(*) FROM usernames u1 WHERE u1.held_until_ms IS NULL)::bigint AS usernames,
    (SELECT count(*) FROM friendships f1)::bigint AS friendship_rows,
    (SELECT count(DISTINCT f2.account_id) FROM friendships f2)::bigint AS with_friends,
    (SELECT count(*) FROM friend_requests r WHERE r.declined_ms IS NULL)::bigint AS requests,
    (SELECT count(*) FROM invites i WHERE i.expires_ms > sqlc.arg(now_ms) AND i.uses_left > 0)::bigint AS invites,
    (SELECT count(*) FROM blocks b)::bigint AS blocks,
    (SELECT count(*) FROM mls_groups g1 WHERE g1.kind = 3)::bigint AS shared_playlists,
    (SELECT count(DISTINCT m.account_id) FROM mls_group_members m JOIN mls_groups g2 ON g2.group_id = m.group_id WHERE g2.kind = 3)::bigint AS playlist_accounts,
    (SELECT count(DISTINCT k.device_id) FROM mls_key_packages k JOIN devices d ON d.device_id = k.device_id WHERE d.removed_seq IS NULL)::bigint AS friend_devices,
    (SELECT count(*) FROM mail m1)::bigint AS mail,
    (SELECT coalesce(sum(m2.size), 0) FROM mail m2)::bigint AS mail_bytes,
    (SELECT count(DISTINCT m3.device_id) FROM mail m3)::bigint AS mail_devices,
    (SELECT coalesce(min(m4.received_ms), 0) FROM mail m4)::bigint AS oldest_mail_ms;

-- Rooms open now, oldest first: how many are in each, never who. plan is the
-- host's, which says how many fit.
-- name: AdminRooms :many
SELECT g.created_ms, a.plan,
    (SELECT count(*) FROM mls_group_members m WHERE m.group_id = g.group_id)::bigint AS members
FROM mls_groups g JOIN accounts a ON a.id = g.owner_account_id
WHERE g.kind = 2
ORDER BY g.created_ms, g.group_id
LIMIT sqlc.arg(max_rows);

-- Friends (spec/v1/friends.md). Whatever joins or parts two accounts runs
-- under both accounts' locks, taken in id order.

-- name: PutCard :exec
INSERT INTO account_cards (account_id, card, signature, aik_public, updated_ms)
VALUES (sqlc.arg(account_id), sqlc.arg(card), sqlc.arg(signature), sqlc.arg(aik_public), sqlc.arg(updated_ms))
ON CONFLICT (account_id) DO UPDATE SET card = excluded.card, signature = excluded.signature,
    aik_public = excluded.aik_public, updated_ms = excluded.updated_ms;

-- Only a card signed by the AIK in force.
-- name: GetCard :one
SELECT c.card, c.signature, c.aik_public FROM account_cards c
JOIN accounts a ON a.id = c.account_id AND a.aik_public = c.aik_public
WHERE c.account_id = sqlc.arg(account_id);

-- The removals that handed the account over to each AIK after the first.
-- name: ListHandoverLinks :many
SELECT l.seq, l.signed_payload FROM account_keys k
JOIN chain_links l ON l.account_id = k.account_id AND l.seq = k.from_seq - 1
WHERE k.account_id = sqlc.arg(account_id) AND k.from_seq > 0
ORDER BY l.seq
LIMIT sqlc.arg(max_rows);

-- name: GetUsernameOf :one
SELECT username FROM usernames WHERE account_id = sqlc.arg(account_id) AND held_until_ms IS NULL;

-- name: GetUsernameAccount :one
SELECT account_id FROM usernames WHERE username = sqlc.arg(username) AND held_until_ms IS NULL;

-- name: LockUsername :one
SELECT account_id, held_until_ms FROM usernames WHERE username = sqlc.arg(username)
FOR UPDATE;

-- name: InsertUsername :exec
INSERT INTO usernames (username, account_id) VALUES (sqlc.arg(username), sqlc.arg(account_id));

-- name: TakeUsername :execrows
UPDATE usernames SET account_id = sqlc.arg(account_id), held_until_ms = NULL WHERE username = sqlc.arg(username);

-- name: HoldUsername :execrows
UPDATE usernames SET held_until_ms = sqlc.arg(held_until_ms)
WHERE account_id = sqlc.arg(account_id) AND held_until_ms IS NULL;

-- name: DisownUsernames :exec
UPDATE usernames SET account_id = NULL WHERE account_id = sqlc.arg(account_id);

-- name: InsertInvite :exec
INSERT INTO invites (id, inviter_account_id, secret_hash, created_ms, expires_ms, uses_left)
VALUES (sqlc.arg(id), sqlc.arg(inviter_account_id), sqlc.arg(secret_hash), sqlc.arg(created_ms), sqlc.arg(expires_ms), sqlc.arg(uses_left));

-- name: GetInvite :one
SELECT id, inviter_account_id, secret_hash, created_ms, expires_ms, uses_left FROM invites WHERE id = sqlc.arg(id);

-- name: ListOpenInvites :many
SELECT id, inviter_account_id, secret_hash, created_ms, expires_ms, uses_left FROM invites
WHERE inviter_account_id = sqlc.arg(inviter_account_id) AND expires_ms > sqlc.arg(now_ms) AND uses_left > 0
ORDER BY created_ms, id;

-- name: UseInvite :execrows
UPDATE invites SET uses_left = uses_left - 1
WHERE id = sqlc.arg(id) AND uses_left > 0 AND expires_ms > sqlc.arg(now_ms);

-- name: DeleteInvite :execrows
DELETE FROM invites WHERE id = sqlc.arg(id) AND inviter_account_id = sqlc.arg(inviter_account_id);

-- name: InsertFriendRequest :exec
INSERT INTO friend_requests (id, from_account_id, to_account_id, to_username, sealed, created_ms, declined_ms, withdrawn)
VALUES (sqlc.arg(id), sqlc.arg(from_account_id), sqlc.arg(to_account_id), sqlc.arg(to_username), sqlc.arg(sealed), sqlc.arg(created_ms), sqlc.narg(declined_ms), 0);

-- name: GetFriendRequest :one
SELECT id, from_account_id, to_account_id, sealed, created_ms, declined_ms, withdrawn FROM friend_requests WHERE id = sqlc.arg(id);

-- name: GetFriendRequestBetween :one
SELECT id, from_account_id, to_account_id, sealed, created_ms, declined_ms, withdrawn FROM friend_requests
WHERE from_account_id = sqlc.arg(from_account_id) AND to_account_id = sqlc.arg(to_account_id);

-- name: DeleteFriendRequest :exec
DELETE FROM friend_requests WHERE id = sqlc.arg(id);

-- name: DeclineFriendRequest :exec
UPDATE friend_requests SET declined_ms = sqlc.arg(declined_ms) WHERE id = sqlc.arg(id) AND declined_ms IS NULL;

-- name: WithdrawFriendRequest :exec
UPDATE friend_requests SET withdrawn = 1 WHERE id = sqlc.arg(id) AND declined_ms IS NOT NULL;

-- name: ListOutgoingRequests :many
SELECT id, to_account_id, to_username, created_ms FROM friend_requests
WHERE from_account_id = sqlc.arg(from_account_id) AND withdrawn = 0 AND created_ms > sqlc.arg(since_ms)
ORDER BY created_ms, id;

-- name: ListIncomingRequests :many
SELECT r.id, r.from_account_id, r.sealed, r.created_ms, u.username FROM friend_requests r
LEFT JOIN usernames u ON u.account_id = r.from_account_id AND u.held_until_ms IS NULL
WHERE r.to_account_id = sqlc.arg(to_account_id) AND r.declined_ms IS NULL AND r.created_ms > sqlc.arg(since_ms)
ORDER BY r.created_ms DESC, r.id
LIMIT sqlc.arg(max_rows) OFFSET sqlc.arg(skip);

-- name: InsertFriendship :exec
INSERT INTO friendships (account_id, friend_account_id, created_ms, request_id, hello)
VALUES (sqlc.arg(account_id), sqlc.arg(friend_account_id), sqlc.arg(created_ms), sqlc.narg(request_id), sqlc.narg(hello));

-- name: GetFriendship :one
SELECT created_ms, request_id FROM friendships
WHERE account_id = sqlc.arg(account_id) AND friend_account_id = sqlc.arg(friend_account_id);

-- Finds the friend whose request, since accepted, had this id.
-- name: GetAcceptedRequest :one
SELECT account_id FROM friendships
WHERE friend_account_id = sqlc.arg(friend_account_id) AND request_id = sqlc.arg(request_id);

-- name: DeleteFriendship :execrows
DELETE FROM friendships
WHERE account_id = sqlc.arg(account_id) AND friend_account_id = sqlc.arg(friend_account_id);

-- name: SetFriendHello :execrows
UPDATE friendships SET hello = sqlc.arg(hello)
WHERE account_id = sqlc.arg(account_id) AND friend_account_id = sqlc.arg(friend_account_id);

-- name: CountFriends :one
SELECT COUNT(*) FROM friendships WHERE account_id = sqlc.arg(account_id);

-- name: ListFriendIDs :many
SELECT friend_account_id FROM friendships WHERE account_id = sqlc.arg(account_id) ORDER BY friend_account_id;

-- name: ListFriends :many
SELECT f.friend_account_id, f.created_ms, a.chain_seq, u.username FROM friendships f
JOIN accounts a ON a.id = f.friend_account_id
LEFT JOIN usernames u ON u.account_id = f.friend_account_id AND u.held_until_ms IS NULL
WHERE f.account_id = sqlc.arg(account_id)
ORDER BY f.created_ms DESC, f.friend_account_id;

-- In the order of ListFriends.
-- name: ListFriendHellos :many
SELECT friend_account_id, hello FROM friendships
WHERE account_id = sqlc.arg(account_id) AND hello IS NOT NULL
ORDER BY created_ms DESC, friend_account_id
LIMIT sqlc.arg(max_rows) OFFSET sqlc.arg(skip);

-- name: InsertBlock :exec
INSERT INTO blocks (blocker_account_id, blocked_account_id, created_ms)
VALUES (sqlc.arg(blocker_account_id), sqlc.arg(blocked_account_id), sqlc.arg(created_ms))
ON CONFLICT (blocker_account_id, blocked_account_id) DO NOTHING;

-- name: DeleteBlock :execrows
DELETE FROM blocks WHERE blocker_account_id = sqlc.arg(blocker_account_id) AND blocked_account_id = sqlc.arg(blocked_account_id);

-- name: CountBlock :one
SELECT COUNT(*) FROM blocks WHERE blocker_account_id = sqlc.arg(blocker_account_id) AND blocked_account_id = sqlc.arg(blocked_account_id);

-- name: ListBlocks :many
SELECT blocked_account_id FROM blocks WHERE blocker_account_id = sqlc.arg(blocker_account_id) ORDER BY created_ms, blocked_account_id;

-- Mail. Everything that adds or deletes a device's mail holds the lock of
-- its queue; a transaction takes those last and in device id order.

-- name: LockMailQueue :one
INSERT INTO mail_queues (device_id, last_n, items, bytes) VALUES (sqlc.arg(device_id), 0, 0, 0)
ON CONFLICT (device_id) DO UPDATE SET items = mail_queues.items
RETURNING last_n, items, bytes;

-- The same lock on a queue that is there already.
-- name: GetMailQueue :one
SELECT last_n, items, bytes FROM mail_queues WHERE device_id = sqlc.arg(device_id)
FOR UPDATE;

-- Its mail goes by cascade.
-- name: DeleteMailQueue :exec
DELETE FROM mail_queues WHERE device_id = sqlc.arg(device_id);

-- name: SetMailQueue :exec
UPDATE mail_queues SET last_n = sqlc.arg(last_n), items = sqlc.arg(items), bytes = sqlc.arg(bytes)
WHERE device_id = sqlc.arg(device_id);

-- name: InsertMailBody :exec
INSERT INTO mail_bodies (id, body, created_ms) VALUES (sqlc.arg(id), sqlc.arg(body), sqlc.arg(created_ms));

-- name: InsertMail :exec
INSERT INTO mail (device_id, n, kind, from_account_id, from_device_id, letter_id, group_id, group_kind, epoch, slot, body_id, size, received_ms)
VALUES (sqlc.arg(device_id), sqlc.arg(n), sqlc.arg(kind), sqlc.narg(from_account_id), sqlc.narg(from_device_id), sqlc.narg(letter_id),
    sqlc.narg(group_id), sqlc.arg(group_kind), sqlc.arg(epoch), sqlc.arg(slot), sqlc.narg(body_id), sqlc.arg(size), sqlc.arg(received_ms));

-- name: MeasureMail :one
SELECT COUNT(*) AS items, CAST(COALESCE(SUM(size), 0) AS BIGINT) AS bytes FROM mail WHERE device_id = sqlc.arg(device_id);

-- name: ListMailSizes :many
SELECT n, size FROM mail
WHERE device_id = sqlc.arg(device_id) AND n > sqlc.arg(after_n)
ORDER BY n
LIMIT sqlc.arg(max_rows);

-- name: ListMail :many
SELECT m.n, m.kind, m.from_account_id, m.from_device_id, m.letter_id, m.group_id, m.group_kind, m.epoch, m.received_ms, b.body
FROM mail m LEFT JOIN mail_bodies b ON b.id = m.body_id
WHERE m.device_id = sqlc.arg(device_id) AND m.n > sqlc.arg(after_n) AND m.n <= sqlc.arg(to_n)
ORDER BY m.n;

-- Deletes the bodies no mail but the device's up to n uses, and by cascade
-- that mail. DeleteMailUpTo deletes the rest of it.
-- name: DeleteMailBodiesUpTo :exec
DELETE FROM mail_bodies
WHERE id IN (SELECT m.body_id FROM mail m WHERE m.device_id = sqlc.arg(device_id) AND m.n <= sqlc.arg(to_n))
  AND NOT EXISTS (SELECT 1 FROM mail o WHERE o.body_id = mail_bodies.id AND (o.device_id <> sqlc.arg(device_id) OR o.n > sqlc.arg(to_n)));

-- name: DeleteMailUpTo :exec
DELETE FROM mail WHERE device_id = sqlc.arg(device_id) AND n <= sqlc.arg(to_n);

-- name: DeleteMailSlot :many
DELETE FROM mail
WHERE device_id = sqlc.arg(device_id) AND group_id = sqlc.arg(group_id) AND from_device_id = sqlc.arg(from_device_id)
  AND slot = sqlc.arg(slot) AND slot > 0
RETURNING body_id;

-- name: DeleteLettersFrom :many
DELETE FROM mail
WHERE device_id = sqlc.arg(device_id) AND from_account_id = sqlc.arg(from_account_id) AND kind = 1
RETURNING body_id;

-- name: DeleteMailFrom :many
DELETE FROM mail WHERE device_id = sqlc.arg(device_id) AND from_account_id = sqlc.arg(from_account_id)
RETURNING body_id;

-- name: DeleteUnusedMailBody :exec
DELETE FROM mail_bodies WHERE id = sqlc.arg(id) AND NOT EXISTS (SELECT 1 FROM mail m WHERE m.body_id = mail_bodies.id);

-- name: ListDevicesWithMailFrom :many
SELECT DISTINCT device_id FROM mail WHERE from_account_id = sqlc.arg(from_account_id) ORDER BY device_id;

-- The last number of each device's mail received by a time.
-- name: ListOldMail :many
SELECT device_id, CAST(MAX(n) AS BIGINT) AS to_n FROM mail
WHERE received_ms <= sqlc.arg(received_ms)
GROUP BY device_id
ORDER BY device_id
LIMIT sqlc.arg(max_rows);

-- name: InsertSentLetter :execrows
INSERT INTO sent_letters (account_id, letter_id, created_ms) VALUES (sqlc.arg(account_id), sqlc.arg(letter_id), sqlc.arg(created_ms))
ON CONFLICT (account_id, letter_id) DO NOTHING;

-- MLS key packages. Uploads and claims hold the owning account's lock.

-- name: InsertKeyPackage :exec
INSERT INTO mls_key_packages (device_id, hash, account_id, key_package, last_resort, created_ms)
VALUES (sqlc.arg(device_id), sqlc.arg(hash), sqlc.arg(account_id), sqlc.arg(key_package), sqlc.arg(last_resort), sqlc.arg(created_ms))
ON CONFLICT (device_id, hash) DO NOTHING;

-- name: DeleteLastResort :exec
DELETE FROM mls_key_packages WHERE device_id = sqlc.arg(device_id) AND last_resort = 1 AND hash <> sqlc.arg(keep_hash);

-- name: CountKeyPackages :one
SELECT COUNT(*) FROM mls_key_packages
WHERE device_id = sqlc.arg(device_id) AND last_resort = sqlc.arg(last_resort) AND taken_ms IS NULL AND created_ms > sqlc.arg(since_ms);

-- A one-time package when there is one, the oldest first.
-- name: NextKeyPackage :one
SELECT hash, key_package, last_resort FROM mls_key_packages
WHERE device_id = sqlc.arg(device_id) AND taken_ms IS NULL AND created_ms > sqlc.arg(since_ms)
ORDER BY last_resort, created_ms, hash
LIMIT 1;

-- name: TakeKeyPackage :execrows
UPDATE mls_key_packages SET taken_ms = sqlc.arg(taken_ms), key_package = sqlc.arg(no_bytes)
WHERE device_id = sqlc.arg(device_id) AND hash = sqlc.arg(hash) AND taken_ms IS NULL;

-- Keeps the newest one-time packages.
-- name: TrimKeyPackages :exec
DELETE FROM mls_key_packages
WHERE mls_key_packages.device_id = sqlc.arg(device_id) AND mls_key_packages.last_resort = 0
  AND mls_key_packages.taken_ms IS NULL AND mls_key_packages.hash NOT IN (
    SELECT k.hash FROM mls_key_packages k
    WHERE k.device_id = sqlc.arg(device_id) AND k.last_resort = 0 AND k.taken_ms IS NULL
    ORDER BY k.created_ms DESC, k.hash
    LIMIT sqlc.arg(keep));

-- name: DeleteDeviceKeyPackages :exec
DELETE FROM mls_key_packages WHERE device_id = sqlc.arg(device_id);

-- MLS groups. A group's row lock comes after the accounts' and before the
-- mail queues'; a transaction with several groups locks them in id order.

-- name: InsertGroup :exec
INSERT INTO mls_groups (group_id, kind, owner_account_id, epoch, created_ms, active_ms)
VALUES (sqlc.arg(group_id), sqlc.arg(kind), sqlc.arg(owner_account_id), 0, sqlc.arg(created_ms), sqlc.arg(created_ms));

-- name: LockGroup :one
SELECT group_id, kind, owner_account_id, epoch, created_ms, active_ms, commit_hash, commit_device_id FROM mls_groups
WHERE group_id = sqlc.arg(group_id)
FOR UPDATE;

-- name: AdvanceGroup :execrows
UPDATE mls_groups SET epoch = epoch + 1, active_ms = sqlc.arg(active_ms), commit_hash = sqlc.arg(commit_hash), commit_device_id = sqlc.arg(commit_device_id)
WHERE group_id = sqlc.arg(group_id) AND epoch = sqlc.arg(old_epoch);

-- name: TouchGroup :exec
UPDATE mls_groups SET active_ms = sqlc.arg(active_ms) WHERE group_id = sqlc.arg(group_id);

-- name: SetGroupOwner :exec
UPDATE mls_groups SET owner_account_id = sqlc.arg(owner_account_id) WHERE group_id = sqlc.arg(group_id);

-- name: DeleteGroup :exec
DELETE FROM mls_groups WHERE group_id = sqlc.arg(group_id);

-- name: CountOwnedGroups :one
SELECT COUNT(*) FROM mls_groups WHERE owner_account_id = sqlc.arg(owner_account_id) AND kind = sqlc.arg(kind);

-- name: InsertGroupMember :exec
INSERT INTO mls_group_members (group_id, device_id, account_id) VALUES (sqlc.arg(group_id), sqlc.arg(device_id), sqlc.arg(account_id));

-- name: DeleteGroupMember :execrows
DELETE FROM mls_group_members WHERE group_id = sqlc.arg(group_id) AND device_id = sqlc.arg(device_id);

-- name: ListGroupMembers :many
SELECT device_id, account_id, message_hash FROM mls_group_members WHERE group_id = sqlc.arg(group_id) ORDER BY device_id;

-- name: SetMemberMessage :exec
UPDATE mls_group_members SET message_hash = sqlc.arg(message_hash) WHERE group_id = sqlc.arg(group_id) AND device_id = sqlc.arg(device_id);

-- name: CountSharedGroups :one
SELECT COUNT(*) FROM mls_group_members a JOIN mls_group_members b ON b.group_id = a.group_id
WHERE a.account_id = sqlc.arg(account_id) AND b.account_id = sqlc.arg(other_account_id);

-- name: ListDeviceGroupIDs :many
SELECT group_id FROM mls_group_members WHERE device_id = sqlc.arg(device_id) ORDER BY group_id;

-- name: ListAccountGroupIDs :many
SELECT g.group_id FROM mls_groups g
WHERE g.owner_account_id = sqlc.arg(account_id)
   OR g.group_id IN (SELECT m.group_id FROM mls_group_members m WHERE m.account_id = sqlc.arg(account_id))
ORDER BY g.group_id;

-- Groups one of two accounts owns and the other has a device in.
-- name: ListGroupIDsBetween :many
SELECT g.group_id FROM mls_groups g
WHERE (g.owner_account_id = sqlc.arg(account_id) AND g.group_id IN (SELECT m.group_id FROM mls_group_members m WHERE m.account_id = sqlc.arg(other_account_id)))
   OR (g.owner_account_id = sqlc.arg(other_account_id) AND g.group_id IN (SELECT o.group_id FROM mls_group_members o WHERE o.account_id = sqlc.arg(account_id)))
ORDER BY g.group_id;

-- name: ListGroupsWith :many
SELECT g.group_id, g.kind, g.owner_account_id, g.epoch, g.created_ms, g.active_ms, g.commit_hash, g.commit_device_id FROM mls_groups g
WHERE g.group_id IN (SELECT m.group_id FROM mls_group_members m WHERE m.device_id = sqlc.arg(device_id))
ORDER BY g.created_ms, g.group_id;

-- name: ListMembersWith :many
SELECT x.group_id, x.device_id FROM mls_group_members x
WHERE x.group_id IN (SELECT m.group_id FROM mls_group_members m WHERE m.device_id = sqlc.arg(device_id))
ORDER BY x.group_id, x.device_id;

-- name: ListRoomOwners :many
SELECT DISTINCT owner_account_id FROM mls_groups WHERE kind = 2 ORDER BY owner_account_id;

-- name: ListRoomIDs :many
SELECT group_id FROM mls_groups WHERE owner_account_id = sqlc.arg(owner_account_id) AND kind = 2 ORDER BY group_id;

-- name: ListIdleGroupIDs :many
SELECT group_id FROM mls_groups WHERE kind = sqlc.arg(kind) AND active_ms <= sqlc.arg(active_ms)
ORDER BY group_id
LIMIT sqlc.arg(max_rows);

-- The janitor's deletions skip rows a request holds, so the janitor never
-- waits and cannot be part of a deadlock.

-- name: DeleteExpiredInvites :execrows
DELETE FROM invites WHERE id IN (
    SELECT x.id FROM invites x
    WHERE x.expires_ms <= sqlc.arg(now_ms)
    FOR UPDATE SKIP LOCKED);

-- name: DeleteExpiredUsernames :execrows
DELETE FROM usernames WHERE username IN (
    SELECT x.username FROM usernames x
    WHERE x.held_until_ms <= sqlc.arg(now_ms)
    FOR UPDATE SKIP LOCKED);

-- Requests past their life, unless declined later than that.
-- name: DeleteOldFriendRequests :execrows
DELETE FROM friend_requests
WHERE id IN (
    SELECT x.id FROM friend_requests x
    WHERE (x.withdrawn = 1 OR x.created_ms <= sqlc.arg(cutoff_ms)) AND (x.declined_ms IS NULL OR x.declined_ms <= sqlc.arg(cutoff_ms))
    FOR UPDATE SKIP LOCKED);

-- name: DeleteOldSentLetters :execrows
DELETE FROM sent_letters WHERE (account_id, letter_id) IN (
    SELECT x.account_id, x.letter_id FROM sent_letters x
    WHERE x.created_ms <= sqlc.arg(cutoff_ms)
    FOR UPDATE SKIP LOCKED);

-- name: DeleteOldKeyPackages :execrows
DELETE FROM mls_key_packages
WHERE (device_id, hash) IN (
    SELECT x.device_id, x.hash FROM mls_key_packages x
    WHERE x.created_ms <= sqlc.arg(created_ms) OR x.taken_ms <= sqlc.arg(taken_ms)
    FOR UPDATE SKIP LOCKED);

-- Bodies whose last mail went in two transactions at once, each still seeing
-- the other's.
-- name: DeleteUnusedMailBodies :execrows
DELETE FROM mail_bodies
WHERE id IN (
    SELECT x.id FROM mail_bodies x
    WHERE x.created_ms <= sqlc.arg(cutoff_ms) AND NOT EXISTS (SELECT 1 FROM mail m WHERE m.body_id = x.id)
    FOR UPDATE SKIP LOCKED);
