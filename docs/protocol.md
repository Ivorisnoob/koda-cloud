# Protocol

How the apps and the server talk. This is the outline the versioned specification in `spec/` and the schema in `proto/` are written from; where they disagree, `spec/` wins.

Cryptographic details - keys, envelopes, pairing, the device chain - are in [security.md](security.md). This document refers to them by name.

---

## 1. Basics

- **Transport.** HTTPS for requests, one WebSocket for the live connection. TLS 1.2 minimum, 1.3 preferred; the apps refuse plain HTTP except to `localhost` in debug builds.
- **Encoding.** Protocol Buffers (`proto/koda/cloud/v1/`), media type `application/x-protobuf`. Anything signed is carried as the exact serialized bytes (`bytes signed_payload` beside `bytes signature`), and receivers verify those bytes before decoding them, so no two implementations ever need to re-encode identically. Signed payloads are decoded strictly: no unknown or repeated fields, at most one `oneof` arm, minimal varints ([spec/v1/encoding.md](../spec/v1/encoding.md)).
- **Versioning.** The path carries the major version (`/v1/`). A server lists the versions it speaks at `GET /v1/status`. Fields are only ever added; a removed field's number is reserved forever. Unknown fields are kept and passed on by clients, except in signed payloads, where they are rejected so every verifier gives a link one meaning.
- **Ids.** Account, device, op, blob, mailbox, invite and room ids are random 128-bit values, encoded as unpadded lowercase base32 in URLs (26 characters, one spelling per id).
- **Time.** Milliseconds since the Unix epoch, UTC. Ordering between devices never relies on wall clocks alone (section 4).
- **Errors.** Every error is a status code plus a JSON body `{ "code": "<stable_snake_case>", "retry_after_ms": <optional>, "limit": <optional> }`, whatever the request's encoding. `limit` names the limit for `limit_reached`. Codes are part of the API; messages are not. The apps map codes to their own words. The full table is in [spec/v1/encoding.md](../spec/v1/encoding.md#errors).

| HTTP | Typical codes |
|---|---|
| 400 | `malformed`, `bad_signature`, `stale_epoch` |
| 401 | `session_expired`, `device_removed` |
| 403 | `not_a_member`, `limit_reached`, `registration_closed` |
| 404 | `not_found` (also for anything the caller may not know exists) |
| 405 | `method_not_allowed` |
| 409 | `sequence_conflict`, `chain_conflict`, `epoch_conflict`, `account_exists`, `username_taken`, `already_friends` |
| 413 | `too_large` |
| 429 | `rate_limited`, with `retry_after_ms` |
| 500 | `internal` |
| 503 | `maintenance`, with `retry_after_ms` |

---

## 2. HTTP API

All endpoints except health, challenge, account creation, recovery and pairing require `Authorization: Bearer <session token>`. Pairing mailbox calls carry a participant token in the same header instead.

### Health
| Method and path | Purpose |
|---|---|
| `GET /ping` | Liveness. Answers `200 pong` without touching storage, for uptime checks and keep-alive pings. Not logged. |
| `GET /v1/status` | Readiness and the server's public facts: status (`ok`, `degraded`, `maintenance`), server version, protocol versions, the limits a new account gets, and which optional features are on. No counts of users or anything else about accounts. For a status page. |

### Authentication
| Method and path | Purpose |
|---|---|
| `POST /v1/auth/challenge` | `{device_id}` returns a 32-byte nonce, valid 60 s, single use, and the server's identity `server_id` (that of the alias the request was sent to, when the server lists `public_url_aliases`). Any well-formed id gets one; the server keeps no state until it is used. |
| `POST /v1/auth/session` | `{device_id, nonce, signature}` returns a session token (1 h). The DSK signs `server_id \|\| account_id \|\| device_id \|\| nonce` ([spec/v1/auth.md](../spec/v1/auth.md)). |
| `POST /v1/auth/logout` | Revokes the current session |

### Accounts and devices
| Method and path | Purpose |
|---|---|
| `POST /v1/accounts` | Create: account id, chain genesis link, wrapped recovery bundle, recovery public key, an AIK signature binding those and this server's identity, and a registration code when the server's registration is `invite`. Rate limited per IP. |
| `GET /v1/account` | The account's limits and current usage, and when each active device last signed in (for the device list, and to offer removing a device not seen for a long time) |
| `POST /v1/account/delete-challenge` | A challenge for deleting the account, for the session's device |
| `DELETE /v1/account` | Delete everything, now. Requires the session and that challenge signed by the device's DSK. Rules: [spec/v1/recovery.md](../spec/v1/recovery.md). |
| `GET /v1/chain?after=<seq>` | Device chain links after a sequence number, paged |
| `POST /v1/chain` | Append a signed link. The server checks the signature against the AIK in force (`bad_signature`), the encoding (`malformed`), the sequence, the previous hash and the link's meaning (`chain_conflict`), and the device limit (`limit_reached`). A removal hands the account over to a new AIK, and a device cannot submit its own removal. A removal or epoch rotation carries the re-sealed recovery bundle and a key update for every device active after it in the same request (`malformed` without them, or with them on any other link). An identical retry succeeds without a second effect, even one signed by an AIK since handed over. Rules: [spec/v1/chain.md](../spec/v1/chain.md). |
| `GET /v1/key-updates?after=<seq>` | The session's device's key updates after a link: each removal's or rotation's new ARK, and a removal's new AIK, sealed to this device ([spec/v1/keys.md](../spec/v1/keys.md)), paged |
| `GET /v1/devices/{id}/keys` | A device's public keys, as they appear in the chain |
| `POST /v1/recovery/challenge`, `POST /v1/recovery/bundle` | Fetch the wrapped bundle by signing a challenge with the recovery key; earns a 10-minute recovery grant |
| `GET /v1/recovery/chain`, `POST /v1/recovery/device` | With the grant: read the chain, and add the recovering device with one `add_device` link, past the device limit |
| `PUT /v1/recovery/bundle` | Replace the wrapped bundle and the recovery public key, when the recovery key is replaced; signed by the AIK, naming the key it replaces. A new AIK or epoch replaces the bundle through `POST /v1/chain` instead, in the same transaction as its link. Rules: [spec/v1/recovery.md](../spec/v1/recovery.md). |

### Pairing mailboxes
No session, by design, because the new device has no account yet; each participant has its own participant token, and every later call carries it. Each mailbox has a random id, an 8-character code, a 10-minute life, a limit of two participants and 16 messages (72 KB), and is closed when the pairing ends. Rules: [spec/v1/pairing.md](../spec/v1/pairing.md). The server only relays: the devices derive the pairing key from their own key exchange, and the person comparing digits on both screens authenticates everything they post to each other ([security.md, section 5](security.md#5-pairing-a-device)).

| Method and path | Purpose |
|---|---|
| `POST /v1/pairing` | Open a mailbox; returns its id, a participant token, an 8-character code for the no-camera flow, and its expiry |
| `POST /v1/pairing/join` | `{code}` or `{mailbox_id}`, with the joiner's own participant token; joining again with the same token is a safe retry, and any other join to a mailbox with two participants is refused |
| `PUT /v1/pairing/{id}/messages` | Post the sender's next message, numbered by the sender (`seq`); an identical retry changes nothing |
| `GET /v1/pairing/{id}/messages?after=<n>` | The other side's messages after `n`, waiting up to 20 s for one; also says whether the other side has joined |
| `DELETE /v1/pairing/{id}` | End it (either participant) |

### Sync
| Method and path | Purpose |
|---|---|
| `POST /v1/sync/push` | Up to 500 ops for one or more of the device's own feeds, each `{collection, seq, epoch, ciphertext}`, all or none. Sequence numbers must continue the feed exactly, and an identical retry of a stored op changes nothing; the server answers with the heads or `sequence_conflict`. New ops must be under the account's current epoch (`stale_epoch`). A device over its plan's device limit is read-only (`limit_reached`). Rules: [spec/v1/sync.md](../spec/v1/sync.md). |
| `GET /v1/sync/pull?cursor=<c>` | Everything other devices appended since the cursor, across all collections, in the order the server stored it, paged (500 ops, about 1 MB), with a new opaque cursor. Ops are opaque to the server. |
| `POST /v1/sync/snapshots` | Start an encrypted snapshot of one collection: its epoch, the feed heads it covers, its size and number of parts (up to 64 MB in 1 MB parts) |
| `PUT /v1/sync/snapshots/{id}/parts/{n}` | Upload part `n`, in order; the snapshot is complete with its last part |
| `GET /v1/sync/snapshots?collection=<c>` | Complete snapshots, newest first: the first of each collection is its current snapshot (for a new device's first sync), the rest are restore points |
| `GET /v1/sync/snapshots/{id}/parts/{n}` | Download part `n` of a complete snapshot |
| `POST /v1/sync/ack` | The heads of other devices' feeds this device has applied, so covered ops can be compacted. Never moves back. |

### Blobs
| Method and path | Purpose |
|---|---|
| `PUT /v1/blobs/{sha256}` | Upload ciphertext; the server checks the hash and the account's blob quota |
| `GET /v1/blobs/{sha256}` | Download. Only members of the uploading account, or of a room or shared playlist that references it, may read it. |

### Friends
| Method and path | Purpose |
|---|---|
| `PUT /v1/card` | Store the account's card: its ids and public keys, signed by the AIK in force. Others reach the account through it; a device removal retires it, and the account puts a new one |
| `PUT /v1/username`, `DELETE /v1/username` | Set, change or give up the account's username (`username_taken` when another has it, holds it, or it is reserved; `not_found` without a card) |
| `POST /v1/usernames/lookup` | The card of the account with exactly that name, with the hand-overs that lead from its first key to the one in force |
| `POST /v1/invites` | Create an invite: the secret's hash, expiry, uses |
| `GET /v1/invites/{id}` | The inviter's card, so the link's fingerprint can be checked |
| `DELETE /v1/invites/{id}` | Withdraw an invite |
| `POST /v1/friend-requests` | Ask an account to be friends, by invite or username, with a hello sealed to it. An invite, or a request crossing one from the other side, makes the friendship at once (`already_friends` when there is one) |
| `POST /v1/friend-requests/{id}/accept` | Accept a request, with this account's own hello |
| `DELETE /v1/friend-requests/{id}` | Decline a request, or withdraw one. The asker is not told of a decline |
| `GET /v1/friends` | The account's username, friends with their hellos and chain heads, requests both ways, blocks and open invites; and for this device, its key packages left and its groups |
| `PUT /v1/friends/{account_id}/hello` | The hello an inviter answers a new friend with |
| `GET /v1/friends/{account_id}/chain?after=<seq>` | The device chain of a friend, or of an account in a group with this one, paged as `GET /v1/chain` |
| `DELETE /v1/friends/{account_id}` | Unfriend: each one's devices leave the other's groups, and letters still waiting between them are dropped. `?block=true` also keeps that account from reaching this one; it works on an account that is not a friend too |
| `DELETE /v1/blocks/{account_id}` | Unblock |

A `DELETE` here and below answers `204` whether or not there was anything to delete. Rules: [spec/v1/friends.md](../spec/v1/friends.md).

### Letters and mail
| Method and path | Purpose |
|---|---|
| `POST /v1/letters` | A message to a friend that has to arrive: one copy sealed to each of their devices, and to the sender's others. An identical letter id changes nothing |
| `GET /v1/mail?after=<n>` | What waits for this device, in the order the server took it: letters, Welcomes, commits, kept group messages, and notices that a group ended, a member left or its owner changed. Paged (200 items, about 1 MB) |
| `POST /v1/mail/ack` | Everything up to `n` is handled and may be deleted |

### MLS delivery
| Method and path | Purpose |
|---|---|
| `POST /v1/mls/key-packages` | Upload one-time key packages and a last-resort one, per device |
| `POST /v1/mls/key-packages/claim` | Claim one key package for each device of a friend, or of this account but the caller, optionally only for some devices |
| `POST /v1/mls/groups` | Start a group (activity, room or shared playlist) with this device as its one member; its account owns it |
| `POST /v1/mls/groups/{id}/commit` | A commit of one of the owner's member devices for the current epoch, with the devices it adds and their Welcome, and those it removes. The first for an epoch wins, the rest get `epoch_conflict`; an identical retry of the winner succeeds. The server mails the Welcome to those added and the commit to those that stay |
| `POST /v1/mls/groups/{id}/messages` | An application message for the current epoch (`epoch_conflict`), mailed to every other member device. With a `slot`, it replaces the sender's earlier one where that has not been fetched |
| `PUT /v1/mls/groups/{id}/owner` | Hand a room or shared playlist to another member account, within that account's limits |
| `DELETE /v1/mls/groups/{id}/members/me` | This device leaves; the owner's devices are told and commit the removal. A room or activity group its owner has no device left in ends |
| `DELETE /v1/mls/groups/{id}` | End the group (owner only) |

The server is the delivery service of RFC 9750: it orders commits and routes messages, and reads none of them. Only members send (`not_a_member`), and only active devices of the owner or the owner's friends can be added (`malformed`, so that `not_found` always means the group is gone). A room whose owner has had no device connected for 2 minutes ends.

---

## 3. Live connection

`GET /v1/live` upgrades to a WebSocket; the session token is sent in the first frame, never in the URL. One connection per device; the server keeps nothing it carries. What has to reach a device that is not connected goes over HTTP and waits as mail. The exact rules are [spec/v1/live.md](../spec/v1/live.md).

### Frames
Every frame is a protobuf `LiveFrame` with a type and a body. Bodies the server routes are ciphertext.

| Type | Direction | Body |
|---|---|---|
| `hello` | device to server | Session token and protocol version; sent again with each new session to keep the connection |
| `welcome` | server to device | Accepted: the device id, the server's clock, when the session ends, and the account's other connected devices |
| `peers` | server to device | The account's other connected devices changed: the full list. "Online" in the apps comes from this |
| `clock` | both | NTP-style exchange (section 6) |
| `sync_hint` | server to device | "New ops are waiting"; the device then pulls over HTTP |
| `self` | device to devices | Sealed with `PK(e)`, to the account's other online devices: presence, commands, handoff |
| `mls` | both | A group id and an MLS message: what a friend is playing, and rooms. The server hands it to the group's other connected member devices with the sending device's id, and keeps nothing. A sender that is not a member gets `error{not_a_member}` and stays connected |
| `mail_hint` | server to device | Something was added to this device's mail |
| `friends_hint` | server to device | The account's friends, requests, invites or blocks changed, or a friend's chain, card or username; the device then reads `GET /v1/friends`. Not sent to the device that made the change |
| `chain_hint` | server to device | "The device chain changed"; the device fetches and verifies it |
| `error` | server to device | A frame was refused, with an error code as in section 1 |
| `bye` | server to device | Why the connection is closing (`superseded`, `session_expired`, `device_removed`, `maintenance`) |

- **Heartbeat**: WebSocket pings every 25 s; three unanswered pings close the connection.
- **Reconnect** with jittered exponential backoff from 1 s to 60 s, resetting after a minute connected; not on its own after `superseded`.
- **Size**: 64 KB per frame, 48 KB per sealed self message and per MLS message; clock, self and mls frames rate limited per device (`live_frame`).

---

## 4. Sync and merging

### Clocks
Every op carries a **hybrid logical clock** (HLC): wall time, a counter, and the device id as a tiebreaker. It orders changes sensibly across devices even when a clock is minutes off, and never lets one device's bad clock push a change into the future (a device's clock takes in at most 5 minutes beyond its own time from other devices' ops; ops are ordered by the time they carry, unchanged, so every device orders them alike). The op format is in [spec/v1/data.md](../spec/v1/data.md).

### Merge types
Each collection uses one conflict-free type. Two devices that applied the same set of ops reach the same state regardless of order.

| Collection | Type | Notes |
|---|---|---|
| `history` | Grow-only map keyed by play id | A play's `heard_ms` merges as the maximum. Each app's existing play id becomes the op key, so a backup imported on two devices yields one play, not two. Clearing a range is a tombstone op covering a time range. |
| `likes`, `taste`, `profile`, `settings`, `video_progress` | Last-writer-wins register per key, by HLC | `video_progress` keeps the newer position; finishing a video is a separate flag that wins over any position |
| `subscriptions`, `blocklist` | Observed-remove set | Adding after a remove on another device keeps the add |
| `own_playlists`, replacing `playlists` | Per playlist: LWW registers for name, description, offline and whether it exists (a cover later, with blobs); a sequence CRDT (Fugue) for the song list, each song a register naming its place | Songs added at one point on two devices stay together and are never doubled; a moved song is one change, not a delete and insert; a playlist from `playlists` is converted once, with ids derived from it so two devices converting it write the same songs. `playlists` stays a whole-playlist register for builds from before it ([spec/v1/collections.md](../spec/v1/collections.md)) |
| `search_history` | Grow-only set with a clear-before tombstone | |
| `inbox` | Last-writer-wins register per key | Send to device for a device that is not connected: written once, removed by the target as it carries it out |
| `keep_offline` | Last-writer-wins register per saved album or playlist | Keep offline everywhere for saved albums and saved YouTube playlists; each device downloads them for itself, songs added later included. Own playlists carry the flag in `own_playlists` |

### Flow
1. A change becomes an op, written to the device's local log first.
2. The device pushes pending ops when online, in order. `sequence_conflict` means another install claimed the same device id - the app stops and asks to re-pair.
3. On `sync_hint`, a launch, or every few minutes, the device pulls from its cursor and applies ops through the merge types, verifying each op's signature and chain head.
4. A new device restores the newest snapshot of each collection, then pulls ops after the snapshot's heads.
5. Devices take a snapshot of a collection after about 1,000 ops or a week, whichever is first, and acknowledge heads so the server can compact.

### Mapping to each app
Each app maps its own stores onto the collections. The collections are the contract between apps; how an app stores them locally is its own. The mapping for Android, the reference, is the backup's store list, which is already the cross-platform format.

---

## 5. Presence, handoff and remote control

### Presence
Each device publishes its state on change and every 30 s while playing, as a `self` frame (and to the friend presence group if sharing):

```
Presence {
  device_id, mode (music | video | idle),
  item { kind, youtube_id, title, artist_or_channel, artwork_url, duration_ms },
  position_ms, at_server_ms, playing, rate,
  queue_length, volume (own devices only)
}
```

Presence is not stored. A device that goes quiet for 90 s is shown as idle.

### Handoff ("Take it here")
1. Target T sends `handoff_request{nonce}` to source S.
2. S replies `handoff_play` (the current play's start time, heard time and whether it was scrobbled, so history keeps one play and Last.fm counts it once) and then `handoff_state`: the queue (item ids and the queue occurrence ids, so the same song twice stays two entries), current occurrence, position, shuffle order and the pre-shuffle order, the hand-queued items, repeat mode, the radio seed, `at_server_ms`.
3. T loads it, seeks to `position + (now_server - at_server_ms)`, starts, and sends `handoff_done`.
4. S pauses on `handoff_done`, not before, so music never stops if T fails. If T has not confirmed in 10 s, S keeps playing.

### Remote control
`command{target_device, action, args, counter, sent_server_ms, signature}` with actions `play`, `pause`, `next`, `previous`, `seek`, `set_volume`, `like`, `queue_add`, `queue_move`, `queue_remove`, `play_item`, `open_item`. The target rejects anything not signed by a current device of its account, older than 60 s, or not above the last counter from that sender.

### Send to device
A `command` with `open_item` or `play_item`, for a song, video, album, playlist or artist. If the target is not connected, the sender writes it to the small `inbox` collection instead, carried out when the target next syncs and removed then; a `play_item` taken more than 10 minutes after it was sent opens instead of playing ([spec/v1/collections.md](../spec/v1/collections.md)).

---

## 6. Clock and listen-together

### Clock sync
On connecting (a few in a row) and every 60 s, a device sends `clock{t0}`; the server answers `{t0, t1, t2}` (received, sent); the device records `t3`. Offset `((t1 - t0) + (t2 - t3)) / 2`, keeping the sample with the smallest round trip of the last eight. Everything time-sensitive is expressed in server time.

### Room state
The controlling device publishes `RoomState` as an MLS application message on every change and every 10 s:

```
RoomState {
  version, item { kind, youtube_id, duration_ms },
  occurrence_id, position_ms, at_server_ms, playing, rate,
  queue [next items, up to 50], controller_device, permissions
}
```

Each member's device resolves and buffers the item itself, then plays at `position + (now_server - at_server_ms)`:
- off by under 80 ms: nothing,
- 80 ms to 2 seconds: play 3% faster or slower until within 20 ms,
- over 2 seconds (500 ms while paused): seek.

A member that cannot play an item (unavailable in their country, offline) shows why and rejoins at the next item.

Members who may control the room send `room_command` messages; only the controlling device applies them and publishes the resulting state, so there is one order of events.

---

## 7. Limits on the wire

| Thing | Limit |
|---|---|
| Request body | 1 MB, except blob uploads and letters (6.3 MB); smaller per route (authentication 1 KB, pairing open and join 1 KB, chain append 640 KB, account creation 80 KB, pairing message 68 KB, commit 805 KB, key packages 407 KB, sealed hello or group message 65 KB) |
| Chain link | 8 KB signed payload; 10,000 links per chain, not counting removals |
| Wrapped recovery bundle | 64 KB |
| Key updates | 512 bytes each, one per active device; 1000 active devices per account whatever the plan |
| Ops per push | 500 |
| Op ciphertext | 64 KB |
| Blob | Server limit, 5 MB default |
| Live frame | 64 KB |
| Pairing mailbox | 10 min, 2 participants, 16 messages, 68 KB per message and 72 KB in all (the sealed account bundle is as large as a wrapped recovery bundle) |
| Invite | 7 days and 1 use by default, at most 30 days and 20 uses; 20 open per account |
| Username | 3 to 20 of `a-z`, `0-9` and `_`, starting with a letter; held for 30 days once given up |
| Friend request | 30 days; 50 sent and waiting per account; the newest 100 received are listed |
| Sealed hello, sealed letter copy | 64 KB; 100 copies per letter. `GET /v1/friends` carries at most 4 MB of friends' hellos and 4 MB of requests, the newest first |
| Mail | 2000 items and 32 MB per device, 30 days; past that the oldest goes |
| Key packages | 4 KB each; 100 one-time ones per device, the newest kept, and one last-resort; handed out for 80 days |
| Commit, Welcome | 256 KB, 512 KB; 1000 devices added and 1000 removed at once; 2000 in a group |
| Group message | 64 KB kept, 48 KB live; slots 1 to 15 |

Account-level limits (devices, blob and sync storage, restore days, friends, room size, open rooms, shared playlists) come from the server's configuration and are reported by `GET /v1/account`.
