# v1 live connection

How a device stays connected to the server, learns which of its account's devices are online, and exchanges presence, handoff and remote-control messages with them (protocol.md sections 3 and 5, security.md section 7). The server routes these messages as ciphertext and keeps none of them.

The frames are in `proto/koda/cloud/v1/live.proto`; what is inside a `self` frame is in `proto/koda/cloud/v1/self.proto`, and its vectors in [`vectors/v1/live.json`](../vectors/v1/live.json). Notation is data.md's. Friend presence and rooms (`mls` frames) come with the MLS milestone and are not part of this file yet.

## Connecting

`GET /v1/live` upgrades to a WebSocket (RFC 6455). Each WebSocket message is one binary `LiveFrame{type, body}`, at most 65,536 bytes; a larger message closes the connection with status 1009. Text messages close it with 1003.

- The request carries no token: the URL and headers stay free of secrets. A request with an `Origin` header naming another origin is refused (403), so a web page cannot open a connection with someone's cookies; the apps send none.
- The upgrade counts against `ip_request` (server.md section 5). A server already holding its ceiling of connections (10,000) answers `503 rate_limited` with `retry_after_ms`.
- The device's first frame is `hello`, within 10 seconds of the upgrade, or the connection closes.

`Hello{session_token, protocol_version}`: the session token as auth.md issues it (43 characters, no `Bearer`) and `protocol_version` 1. The server authenticates the token exactly as a request's `Authorization` header (auth.md, Tokens), checks the device's `device` rate limit, and answers either `error` and closes with 1008 (`malformed` for a bad frame or version, `session_expired`, `device_removed`, `rate_limited`, or `maintenance` while the server shuts down), or `welcome`:

```
Welcome { device_id, server_ms, session_expires_ms, online_device_ids }
```

- `online_device_ids` are the account's other devices connected at that moment, in byte order.
- `server_ms` is the server's clock when it sent the frame; devices start their clock estimate from it (protocol.md section 6).
- `Hello.sync_cursor` is not used in v1: devices leave it empty and the server ignores it.

**One connection per device.** A `welcome` to a device that already has a connection closes the older one with `bye{superseded}`.

**Staying connected past the session.** A session lasts an hour (auth.md). Before it ends, the device opens a new session over HTTP and sends `hello` again on the open connection with the new token. The server authenticates it as above; it must be the same device's [`session_expired` and close otherwise]. It answers with a new `welcome` and the connection now ends with the new session. At `session_expires_ms` of the session in force the server sends `bye{session_expired}` and closes.

## Frames

| Type | From | Body | Meaning |
|---|---|---|---|
| `hello` | device | `Hello` | Authenticate, first or again (above) |
| `welcome` | server | `Welcome` | Accepted |
| `peers` | server | `Peers{online_device_ids}` | The account's other connected devices changed; the full list, in byte order |
| `clock` | both | `Clock{t0, t1, t2}` | The device sends `t0`, its own clock; the server answers with `t0` unchanged, `t1` when it read the frame and `t2` when it sent the answer, in server ms |
| `sync_hint` | server | `SyncHint{}` | Another device of the account stored new ops; pull (sync.md) |
| `chain_hint` | server | `ChainHint{seq}` | A link was appended to the account's chain; fetch and verify it (chain.md) |
| `self` | both | `SelfFrame` | Sealed messages between the account's devices (below) |
| `error` | server | `ErrorFrame{error}` | A frame was refused (below) |
| `bye` | server | `Bye{reason}` | The server is closing the connection |
| `mls` | both | `GroupFrame{group_id, message}` | An MLS message to the other connected members of a group, not kept (friends.md, "Groups") |
| `mail_hint` | server | `MailHint{}` | Mail was added for this device; read `GET /v1/mail` (friends.md) |
| `friends_hint` | server | `FriendsHint{}` | The account's friends, requests, invites or blocks changed, or a friend's chain, card or username; read `GET /v1/friends` (friends.md) |

A frame whose type the device may not send, or whose body does not decode, gets `error{malformed}` and the connection closes with 1008. Unknown fields inside a body are ignored, as in requests (protocol.md section 1).

**Hints carry nothing but that something changed.** `sync_hint` goes to the account's connected devices other than the pusher after each accepted push (a push of retries only sends one too; the pull finds nothing); `chain_hint` to its connected devices other than the submitter after a new link is stored, whichever route appended it (a chain append, which is also how pairing adds a device, or recovery). `mail_hint` goes to the device the mail is for, and `friends_hint` to the connected devices of the accounts a change concerns, but not to the device that made it. None replaces asking: a device pulls, fetches the chain and reads its friends and mail whenever it connects, and on a timer as before, because hints are best effort.

**Peers come from connections**, not from what devices say: a device is online while it has a connection. The list is metadata the server holds anyway (who is connected); a server can lie about it, so apps use it to show "online" and never to decide anything about keys or trust.

**Rate.** `clock`, `self` and `mls` frames count against `live_frame` per device (server.md section 5): 120 a minute with bursts of 60. A frame over the limit is dropped and answered with `error{rate_limited, retry_after_ms}`; the connection stays open.

**Closing.** The server sends `bye` and closes with status 1000 when:

| `reason` | When |
|---|---|
| `superseded` | The same device connected again |
| `session_expired` | The session in force reached its end, or was logged out |
| `device_removed` | A `remove_device` link for this device was stored, or the account was deleted |
| `maintenance` | The server is shutting down or entering maintenance |

**Heartbeats** are WebSocket pings. The server pings every 25 seconds and closes a connection that has answered none of its last three; devices may ping the server, which answers at once. Devices reconnect with jittered exponential backoff from 1 second to 60 seconds, reset after a minute connected. After `superseded` a device does not reconnect on its own: it says another install is using it and reconnects when the user asks, so two installs of one device id do not take turns.

**Slow readers.** The server holds at most 64 frames waiting to go out on one connection. A connection that falls further behind is closed with 1008.

The hub that tracks connections lives in one server process. Running more than one instance of a server needs a shared hub, which v1 does not have.

## Self frames

A device sends `SelfFrame{to_device_ids, ciphertext}`:

- `to_device_ids`: at most 64 distinct 16-byte device ids, none its own; empty means every other connected device of the account [`malformed`].
- `ciphertext`: 1 to 49,152 bytes [`malformed`]. The server never reads it.

The server delivers `SelfFrame{ciphertext, from_device_id}` to each listed device of the same account that is connected, or to every other connected device when the list is empty, setting `from_device_id` to the sender and leaving `to_device_ids` empty. Devices of other accounts are never reached. A listed device that is not connected is skipped without a word: self frames are not stored. A frame arriving with `from_device_id` set is `malformed`.

### Key

```
PK(e) = HKDF(ARK_e, ac || u64(e), "koda-cloud/v1/presence-key", 32)
```

One key per epoch, for every self message of the account (security.md section 3).

### Envelope

```
ciphertext = 0x01 || u64(e) || nonce (24) || AEAD(PK(e), nonce, aad, padded)
aad        = ctx("koda-cloud/v1/self-envelope") || ac || from || u64(e)
padded     = u32(len(SignedSelf)) || SignedSelf || zero bytes
```

- `0x01` names the v1 suite; `e` is in the clear so the receiver knows which key to use (the server knows the epoch anyway).
- `from` is the sender's device id. The receiver takes it from `from_device_id` as delivered, so a server that misattributes a frame makes it fail to open.
- `nonce` is 24 fresh random bytes for every message.
- The whole ciphertext is the smallest of **256, 1024, 4096, 16,384 or 49,152 bytes** that holds it: `len(padded) = size - 49`.

### Plaintext

`SignedSelf{payload, signature}`: `payload` is a serialized `SelfPayload`, `signature` the sender's DSK signature over it with context `koda-cloud/v1/self` (signatures.md).

| `SelfPayload` field | Meaning |
|---|---|
| `account_id`, `device_id`, `epoch` | The envelope's `ac`, `from` and `e` |
| `chain_seq`, `chain_hash` | The chain head the sender had verified when it wrote the message |
| `counter` | Above every counter the sender used before (below) |
| `sent_ms` | The sender's estimate of the server's clock when it sent the message |
| `body` | Exactly one of `presence`, `handoff_request`, `handoff_state`, `handoff_done`, `command` |

**Counters.** A device keeps one counter for all its self messages and stores it, taking `counter = max(last counter + 1, unix ms × 1000)` for each, so a restart that lost the last value still moves forward.

### Receiving

With `from_device_id` as delivered, a device in this order:

1. Requires the ciphertext to be one of the five sizes, start with `0x01`, and name its current epoch. A message under another epoch is dropped: epochs change only when a device is removed, and the next one comes under the new key.
2. Opens it under `PK(e)` and `aad`. A failure drops it.
3. Requires `len(SignedSelf) <= len(padded) - 4`, every padding byte zero, and `SignedSelf` and `SelfPayload` to decode under encoding.md's strict rules, with exactly one `body`.
4. Requires `account_id`, `device_id` and `epoch` to equal `ac`, `from` and `e`.
5. Requires `from` to be active at the head of its verified chain, fetching the chain first if `chain_seq` is past its head, and verifies `signature` under `from`'s DSK from the chain.
6. Requires `counter` above the highest it accepted from `from`, and `sent_ms` within 60 seconds of its own estimate of the server's clock, either way. It keeps the highest counter per sender and stores it before carrying out a `command` or `handoff_state`.
7. Acts on the body (below), ignoring a `command` or handoff message whose target is another device.

Every failure drops the message silently; a device may count drops for diagnostics. Because step 6 stores the counter, a message cannot be carried out twice, even by a server that replays it after the receiver restarts; and because the window is 60 seconds, a delayed one is not carried out late.

## Bodies

### Presence

Sent on every change of what is playing, play or pause, a seek, or a change of queue length or volume, and every 30 seconds while playing; to every other device (empty `to_device_ids`). A device seen through `peers` that has sent no presence for 90 seconds is shown as idle. Presence is not stored anywhere. Incognito devices send none.

| Field | Meaning |
|---|---|
| `mode` | `idle`, `music` or `video` |
| `item` | What is playing: `kind` (`song` or `video`), `youtube_id`, `title`, `artist` (artist or channel), `artwork_url`, `duration_ms`; [Items](#commands) says more |
| `position_ms`, `at_server_ms` | The position at that server time; a receiver shows `position_ms + (now - at_server_ms) × rate` while `playing` |
| `playing`, `rate_permille` | Whether it is playing, and the rate (1000 is normal speed) |
| `queue_length` | Entries left in the queue |
| `volume_percent` | 0 to 100 |

### Handoff ("Take it here")

1. The target T sends `handoff_request{nonce, source_device_id}` to the source S, with a fresh 16-byte `nonce`.
2. S answers T with `handoff_play` (below) and then `handoff_state{nonce, target_device_id, ...}`: `queue` (up to 1000 `QueueEntry{occurrence_id, kind, youtube_id, hand_queued}`; a longer queue, or one whose message would not fit 49,152 bytes, sends a smaller window around the current entry), `current_occurrence_id`, `current` (the full `item` of the current entry), `position_ms`, `at_server_ms`, `playing`, `rate_permille`, `shuffle`, `unshuffled_order` (the queue's occurrence ids before shuffling, when shuffled), `repeat` (`off`, `all` or `one`) and `radio_seed`.
3. T loads it, seeks to `position_ms + (now - at_server_ms)` and starts, then sends `handoff_done{nonce, source_device_id}`.
4. S pauses on `handoff_done` carrying its own `nonce`, not before, so the music never stops if T fails. Without it in 10 seconds, S keeps playing.

`occurrence_id` is 16 random bytes a device gives each queue entry, so the same song twice stays two entries.

**The play carries on.** `handoff_play{nonce, target_device_id, started_ms, heard_ms, scrobbled}` names the play S hands over: `started_ms`, when it started (the time in its `history` key, collections.md), `heard_ms`, how long it has been heard so far, and `scrobbled`, whether S has scrobbled it. T keeps it for the `nonce` it asked with and records the play it starts under that key, counting heard time on from `heard_ms`, so history keeps one play. T scrobbles it only if `scrobbled` is false, once its heard time in all reaches the scrobbling threshold, with `started_ms` as its time. From sending `handoff_play`, S adds no heard time to that play and does not scrobble it, unless `handoff_done` does not come and it keeps playing. It is a message of its own, sent before the state, so a target from before it refuses only it (step 3) and still takes the handoff.

### Commands

`command{target_device_id, action, ...}` to one device. The target carries it out as if its own user had, then publishes presence.

| `action` | Fields used |
|---|---|
| `play`, `pause`, `next`, `previous` | none |
| `seek` | `position_ms` |
| `set_volume` | `volume_percent` |
| `like` | `item` |
| `queue_add` | `item`; `play_next` to put it after the current entry, else at the end |
| `queue_move` | `occurrence_id`, `to_index` |
| `queue_remove` | `occurrence_id` |
| `play_item`, `open_item` | `item`: play it now, or open its page without playing |

**Items.** An `item`'s `kind` is `song`, `video`, `album` (its `youtube_id` the album's browse id), `playlist` (the playlist's id, without `VL`) or `artist` (the artist's channel id). Albums, playlists and artists travel only in `play_item` and `open_item`: a presence, a handoff's `current` or queue entry, or a `like` or `queue_add` naming one is refused at step 3, as is a kind v1 does not list.

**Send to device.** `play_item` and `open_item` reach only a connected device. For one that is not connected, the sender writes the command to the `inbox` collection instead (collections.md, "`inbox`"), and the target carries it out when it next syncs.

## What the server learns

Which devices are connected and when, and the size bucket, time, sender and recipients of each self message. Not what is playing, what a command does, or whether a message is presence, handoff or a command.
