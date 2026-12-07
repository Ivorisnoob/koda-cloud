# v1 sync log

How devices exchange encrypted changes through the server (protocol.md section 4, security.md section 6). Every change a device makes is one **op**, appended to that device's own **feed** for one collection. The server stores ops, orders them for reading, and checks what it can without reading them: the collection, the feed sequence, the key epoch and sizes. Op ciphertext is opaque to it.

This file fixes the server's half. The plaintext of ops and snapshots, their signatures and their encryption envelope are in [data.md](data.md); the server never reads them.

Messages are in `proto/koda/cloud/v1/sync.proto`. Every endpoint here needs a session (auth.md).

## Feeds and collections

A feed is identified by `(device_id, collection)` within an account. Its ops are numbered `seq = 1, 2, 3, ...` by the device that writes it, without gaps; the feed's **head** is the highest `seq` stored (0 when empty). Only the device itself writes its feeds.

`collection` is one of `history`, `likes`, `playlists`, `subscriptions`, `blocklist`, `taste`, `video_progress`, `search_history`, `profile`, `settings`, `inbox`, `own_playlists`, `keep_offline` (security.md section 3). A server lists the ones it accepts in `GET /v1/status` (`collections`), so an app writes a collection added after v1's first ten only to a server that lists it: a push naming one the server does not know is refused whole. Any other name is `malformed`. A new collection is a protocol change.

Every stored op also gets the account's next **position**, an account-wide counter starting at 1. Positions order pulls; they are never reused.

## Push

`POST /v1/sync/push` with `PushRequest{ops}` returns `PushResponse{heads}`.

- 1 to 500 ops; each with a valid `collection`, `seq >= 1`, and 1 to 65,536 bytes of `ciphertext` [`malformed`]. The request body is at most 1 MB [`too_large`].
- In one transaction holding the account's lock, the server re-checks the session [`session_expired`] and that the device is active [`device_removed`], then checks the device may write: a device whose place among the account's active devices, in the order they were added, is at or past its plan's device limit is read-only and gets `403 limit_reached` with limit `devices`. It can still pull. Going over a limit never deletes anything.
- The ops are then taken in order:
  - An op with `seq` at or below its feed's head is a **retry**: it must equal the stored op, same `epoch` and same `ciphertext`, and changes nothing. Otherwise `sequence_conflict`.
  - Any other op must have `seq` exactly one above its feed's head, counting ops earlier in the same push [`sequence_conflict`], and `epoch` equal to the account's current key epoch [`stale_epoch`]. It is stored with the next position.
- The new ops must fit the account's sync storage (below) [`limit_reached`, limit `sync_bytes`].
- **All or nothing**: a push with any refused op stores none.
- `heads` lists, for every feed the push named, in the order first named, `{device_id, collection, seq}` after the push.

`sequence_conflict` on a push the device did not retry means another install holds the same device id: the app stops and asks to re-pair (protocol.md section 4). `stale_epoch` means the account has moved to a new epoch (a device was removed or the epoch rotated): the device fetches the new keys, writes its pending ops again under the new epoch and pushes again ([keys.md](keys.md), "After `stale_epoch`").

Pushes are rate limited per account (`account_push`).

## Storage

An account's **sync storage** is the ciphertext of every op and snapshot it holds, counted exactly as stored. Its limit is the plan's `sync_mb` (server.md section 4), reported with the usage by `GET /v1/account` (`limits.sync_bytes`, `usage.sync_bytes`).

A push whose new ops would take the account past its limit is refused with `limit_reached`, limit `sync_bytes`. Retries add nothing and are never refused for space. Nothing is ever deleted to make room, and reading, acknowledging and everything already stored go on as before; the space comes back as compaction drops ops that snapshots cover.

## Pull

`GET /v1/sync/pull?cursor=<c>` returns `PullResponse{ops, cursor, has_more}`.

- `ops` are other devices' ops with a position after the cursor, in position order, as `{device_id, collection, seq, epoch, ciphertext, received_ms}`. A device's own ops are not returned.
- At most 500 ops and about 1 MB of ciphertext per page, and always at least one op when there is one. `has_more` says another page is waiting; the device asks again with the new `cursor`.
- A page runs only up to the last position at the moment it is read, so an op committed meanwhile is in the next page, never skipped.
- `cursor` is opaque to clients: store it, send it back. No cursor, or an empty one, is the start. A cursor the server did not issue for this account is `malformed`. In v1 it is a decimal position, but clients must not rely on that.

Removed devices' ops stay readable: they were written while the device was trusted. Read-only devices pull as any other.

## Acknowledge

`POST /v1/sync/ack` with `AckRequest{heads}` answers `204`.

- 1 to 2000 heads, each `{device_id, collection, seq}` naming a feed of the account, with `seq` at or below its head [`malformed`].
- Records that this device has applied each feed up to `seq`. An acknowledgement never moves back: a lower `seq` than one recorded changes nothing.

After an acknowledgement the server compacts the account ([Compaction](#compaction)).

## Snapshots

A snapshot is one collection's whole state, encrypted by the device that wrote it, with the feed heads it covers. A new device restores the newest snapshot of each collection, then pulls; it skips ops the snapshot's heads cover. Older snapshots are **restore points**.

A snapshot can be larger than a request body, so it travels in **parts**: 1 to 64 parts of 1 byte to 1 MB each, 64 MB at most in all.

### Start

`POST /v1/sync/snapshots` with `CreateSnapshotRequest{collection, epoch, heads, size, parts}` returns `201 CreateSnapshotResponse{snapshot_id, expires_ms}`.

- `collection` is valid, `size` is 1 byte to 64 MB, `parts` 1 to 64, and `parts <= size <= parts * 1 MB` [`malformed`].
- `heads`: at most 1000, each `{device_id, seq}` naming a feed of this collection in the account, once, with `1 <= seq <=` its head [`malformed`]. Their `collection` field is ignored.
- Under the account's lock, as a push: the session and device are re-checked, a read-only device is refused [`limit_reached`, `devices`], and `epoch` must be the account's current epoch [`stale_epoch`].
- A snapshot may take the account's sync storage to **twice** its limit [`limit_reached`, `sync_bytes`]. This headroom is what lets a full account still snapshot, so compaction can then free the ops it covers.
- A snapshot of the same collection the device started earlier and has not finished is discarded.
- The parts must all arrive within an hour (`expires_ms`). An unfinished snapshot is never listed or readable, and is discarded when it expires.

### Upload

`PUT /v1/sync/snapshots/{id}/parts/{n}` with `SnapshotPart{data}` returns `PutSnapshotPartResponse{complete}`.

- Only the device that started the snapshot uploads it; for anyone else, after it expires, or for `n` outside `1..parts`, it is `not_found`.
- Parts go in order: `n` is one more than the parts stored [`sequence_conflict`]. An identical retry of a stored part changes nothing; a different one is `sequence_conflict`.
- `data` is 1 byte to 1 MB [`malformed`]; the parts must not exceed `size`, and the last must bring them to exactly `size` [`malformed`]. The request body is at most 1 MB and 64 bytes [`too_large`].
- Each part counts against sync storage as it arrives, under the same twice-the-limit rule.
- With its last part the snapshot is complete (`complete` true) and the account is compacted.

### List and download

`GET /v1/sync/snapshots?collection=<c>` returns `ListSnapshotsResponse{snapshots}`: the account's complete snapshots, of collection `c` or of every collection without the query, newest first by completion time (then start time, then id). Each is `{snapshot_id, device_id, collection, epoch, heads, size, parts, created_ms, completed_ms}`. The first of each collection is its current snapshot; the rest are restore points. An empty or unknown collection, or any other query, is `malformed`.

`GET /v1/sync/snapshots/{id}/parts/{n}` returns `SnapshotPart{data}` of a complete snapshot of the account, or `not_found`.

Any active device of the account may list and download, read-only ones included.

## Compaction

The server compacts an account after an acknowledgement, after a snapshot completes, and periodically. In one transaction holding the account's lock it removes:

1. **Covered ops**: an op `(device d, collection c, seq)` goes once the newest complete snapshot of `c` covers it (its head for `d` is at least `seq`) and every active device other than `d` has acknowledged `d`'s feed of `c` at least to `seq`. With one device, its own snapshot is enough.
2. **Unfinished snapshots** past their expiry.
3. **Restore points** completed longer ago than the plan's `restore_days`.
4. **While the account is over its sync storage**, its oldest restore points, one at a time, until it fits or none is left.

It never removes the newest complete snapshot of a collection, nor any op that snapshot does not cover. A device that never acknowledges keeps the ops it has not applied; removing it from the chain lets them go. Apps show a device that has not signed in for months in the device list (`GET /v1/account` says when each last did) and offer to remove it; the server does not stop waiting for it on its own.

A compacted op is gone: pushing it again is no longer recognised as a retry and gets `sequence_conflict`. Devices only push ops they have not had accepted, so this arises only from a bug.

## Errors

| HTTP | Code | When |
|---|---|---|
| 400 | `malformed` | Bad counts, sizes, collection, cursor, query, or an acknowledgement past a head |
| 400 | `stale_epoch` | A new op under an epoch other than the account's |
| 401 | `session_expired`, `device_removed` | As auth.md |
| 403 | `limit_reached` | `devices`: the device is read-only. `sync_bytes`: the account's sync storage is full |
| 404 | `not_found` | A snapshot or part that does not exist for this caller |
| 409 | `sequence_conflict` | An op that neither retries a stored one exactly nor continues its feed; a snapshot part out of order |
| 413 | `too_large` | A body over its limit |
| 429 | `rate_limited` | |

## What the server keeps

Per op: the account, device, collection, seq, epoch, position, the ciphertext and when it was received. Per feed: its head. Per device: the heads it has acknowledged. Per snapshot: its writer, collection, epoch, heads, size, parts, times and ciphertext. Nothing about what an op or snapshot says.
