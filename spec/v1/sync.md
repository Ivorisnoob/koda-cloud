# v1 sync log

How devices exchange encrypted changes through the server (protocol.md section 4, security.md section 6). Every change a device makes is one **op**, appended to that device's own **feed** for one collection. The server stores ops, orders them for reading, and checks what it can without reading them: the collection, the feed sequence, the key epoch and sizes. Op ciphertext is opaque to it.

This file fixes the server's half. The op's plaintext, its signature and its encryption envelope (associated data, padding) are fixed with `core/` and added here before any app syncs.

Messages are in `proto/koda/cloud/v1/sync.proto`. Every endpoint here needs a session (auth.md).

## Feeds and collections

A feed is identified by `(device_id, collection)` within an account. Its ops are numbered `seq = 1, 2, 3, ...` by the device that writes it, without gaps; the feed's **head** is the highest `seq` stored (0 when empty). Only the device itself writes its feeds.

`collection` is one of `history`, `likes`, `playlists`, `subscriptions`, `blocklist`, `taste`, `video_progress`, `search_history`, `profile`, `youtube_accounts`, `settings` (security.md section 3). Any other name is `malformed`. A new collection is a protocol change.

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

`sequence_conflict` on a push the device did not retry means another install holds the same device id: the app stops and asks to re-pair (protocol.md section 4). `stale_epoch` means the account has moved to a new epoch (a device was removed or the epoch rotated): the device fetches the new keys, re-encrypts its pending ops under the new epoch and pushes again.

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

Acknowledgements are what will let the server compact ops that a snapshot covers and every active device has applied (protocol.md section 4); snapshots and compaction are specified with their endpoints.

## Errors

| HTTP | Code | When |
|---|---|---|
| 400 | `malformed` | Bad counts, sizes, collection, cursor, query, or an acknowledgement past a head |
| 400 | `stale_epoch` | A new op under an epoch other than the account's |
| 401 | `session_expired`, `device_removed` | As auth.md |
| 403 | `limit_reached` | `devices`: the device is read-only. `sync_bytes`: the account's sync storage is full |
| 409 | `sequence_conflict` | An op that neither retries a stored one exactly nor continues its feed |
| 413 | `too_large` | A body over 1 MB |
| 429 | `rate_limited` | |

## What the server keeps

Per op: the account, device, collection, seq, epoch, position, the ciphertext and when it was received. Per feed: its head. Per device: the heads it has acknowledged. Nothing about what an op says.
