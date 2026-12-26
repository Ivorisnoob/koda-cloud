# koda-client

Koda Cloud for the apps: one device's account (keys, the verified chain, feeds, pending ops), every request and response body of the API, pairing, and sync, built on `koda-core`. The app does the networking; this crate makes and checks everything it sends and receives.

It is a static library with a two-function C ABI, so Swift, Kotlin (JNI) and C# (P/Invoke) bind the same pair with no generated code:

```c
uint8_t *koda_call(const uint8_t *request, size_t len, size_t *out_len);
void koda_free(uint8_t *ptr, size_t len);
```

A request is `{"method": "...", "params": {...}}`; the answer is `{"ok": {...}}` or `{"error": {"kind", "message"}}`. Bytes are base64, ids hex, times milliseconds. Accounts and pairing attempts live behind numeric handles. The keys file (`account.files` → `keys`) holds the device keys and account secrets and belongs in the platform keystore; the state file holds nothing secret.

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo run --example e2e -- http://localhost:8090     # against a local server, end to end
cargo run --example friends -- http://localhost:8090 # friends, on a server whose room_size is 3
```

Two benchmarks for rooms, to run on the code before and after a change:

```sh
cargo test --release room_bench -- --ignored --nocapture # a simulated player kept with a room on slow connections
KODA_BENCH=1 cargo run --release --example friends -- http://localhost:8090 # how long a room's calls take
```

## Methods

| Method | Params | Answer |
|---|---|---|
| `origin` | `url` | `origin`, canonical (auth.md) |
| `account.create` | `origin`, `now_ms`, and optionally `name`, `platform` (this device's label, sealed into its genesis entry) | `account`, `words` (24, show once), `body` for `POST /v1/accounts` |
| `account.open` / `.close` / `.files` / `.info` | `keys`, `state` / `account` | handle / - / `keys`, `state` / origin, ids, head, epoch, `pending`, `devices`, `keys` (as `account.apply_key_updates` says) |
| `account.challenge`, `account.session`, `session.read` | `account` / `account`, `challenge` (the `ChallengeResponse`) / `body` | bodies for `POST /v1/auth/challenge` and `/session`; `token`, `expires_ms` |
| `usage.read` | `body` (the `AccountInfo` from `GET /v1/account`) | `plan`, `limits` (`devices`, `restore_days`, `blob_bytes`, `sync_bytes`, `room_size`, `open_rooms`, `server_smart_features`, `upload_alerts_channels`), `usage` (`devices`, `blob_bytes`, `sync_bytes`), `read_only`, `devices_seen` (every active device in the order added: `device_id`, `last_seen_ms`, 0 when never) |
| `account.chain_after`, `account.chain_page` | `account` / `account`, `body` | `after` for `GET /v1/chain` (null: from genesis) / `has_more`; every link verified |
| `account.write` | `account`, `collection`, `change`, `now_ms` | the op's clock: `hlc_ms`, `hlc_count`, `device_id` |
| `account.push`, `account.pushed` | `account` / `account`, `count` | `body` for `POST /v1/sync/push` and its `count`, or null / - |
| `account.cursor`, `account.pull`, `account.retry` | `account` / `account`, `body`, `now_ms` | `cursor` / `changes` (`collection`, `device_id`, `hlc_ms`, `hlc_count`, `change`), `has_more`, `need_chain`, `refused` |
| `account.ack`, `account.acked` | `account` | `body` for `POST /v1/sync/ack` or null / - |
| `account.key_updates_after`, `account.key_updates_page`, `account.apply_key_updates` | `account` / `account`, `body` / `account` | `after` for `GET /v1/key-updates` / `has_more` / `keys`: `current`, `missing` (fetch them) or `none` |
| `account.rename` | `account`, `device_id`, `name` (1 to 64 bytes), `platform` (`android`, `ios`, `macos`, `windows`), `now_ms` | `body` for `POST /v1/chain`, then `account.chain_written`. A device that joined by pairing names itself this way once installed; `account.info`'s `devices` show every `name` and `platform` this device can read |
| `account.remove_device`, `account.rotate_epoch` | `account`, `device_id`, `now_ms` / `account`, `now_ms` | `body` for `POST /v1/chain`: the link, the re-sealed bundle and a key update for every remaining device. Then `account.chain_written`, or on any refusal `account.chain_refused` |
| `account.replace_recovery`, `account.recovery_replaced` | `account` | `words` (the new 24, show once) and `body` for `PUT /v1/recovery/bundle` / - after its `204` |
| `account.delete` | `account`, `challenge` (from `POST /v1/account/delete-challenge`) | `body` for `DELETE /v1/account` |
| `recovery.word_list` | - | `words`: BIP-39's English list, the only words recovery words are spelt with, to check and complete them as they are typed |
| `recovery.start`, `recovery.challenge`, `recovery.bundle`, `recovery.take_bundle` | `origin`, `words` / `recovery` / `recovery`, `challenge` / `recovery`, `body` | handle / bodies for `POST /v1/recovery/challenge` and `/bundle` / `token`, the grant |
| `recovery.chain_after`, `recovery.chain_page`, `recovery.add_device`, `recovery.done`, `recovery.close` | `recovery` / + `body` / + optional `name`, `platform`, `now_ms` / `recovery` | `after` for `GET /v1/recovery/chain` (with the grant) / `has_more` / `body` for `POST /v1/recovery/device` (the bundle is checked against the chain first) / `account`: sign in, then `account.rotate_epoch` at once |
| `account.snapshot_due` | `account`, `now_ms` | `collections` due a snapshot (about 1,000 ops, or a week) |
| `account.snapshot`, `account.snapshot_part`, `account.snapshot_uploaded` | `account`, `collection`, `body` (the state, collections.md "Snapshots"), `now_ms` / `account`, `n` / `account` | `body` for `POST /v1/sync/snapshots` and its `parts` / `body` for `PUT /v1/sync/snapshots/{id}/parts/{n}` / - |
| `snapshot.created` | `body` (the `201` answer to `POST /v1/sync/snapshots`) | `snapshot_id` (URL form, for the parts' paths), `expires_ms` (every part must be up by then) |
| `account.snapshot_pick`, `account.snapshot_take_part`, `account.snapshot_restore` | `account`, `body` (the `ListSnapshotsResponse`), `collection` / `account`, `n`, `body` / `account` | `snapshot_id` (URL form, or null when the device already has the collection) and `parts` / - / `collection` and `body` to apply, its heads restored so the ops they cover are skipped |
| `account.push_stale` | `account` | after `stale_epoch` on a push, once the chain and key updates are fetched: `rewritten` (the waiting ops were written again under the new epoch) or false (the next pushes carry one op at a time until one is refused again) |
| `mailbox.open_read`, `mailbox.join`, `mailbox.join_read`, `mailbox.post`, `mailbox.messages_read` | bodies, `code`, `seq` + `message` | the pairing mailbox's bodies (pairing.md, "The mailbox"); `mailbox_url` is the id's URL form |
| `pair.existing` | `account`, `mailbox_id`, `now_ms` | `pair` (this device adds the new one) |
| `pair.new` | `origin`, `mailbox_id`, `now_ms` | `pair` and `outputs` (this device joins) |
| `pair.receive`, `pair.confirm`, `pair.appended`, `pair.installed` | `pair`, `body` / `now_ms` | `outputs` |
| `pair.account`, `pair.chain_fetched` | `pair`, `account_id` / `pair`, `now_ms` | the joining account's handle, to sign in and fetch the chain into / `outputs` |
| `pair.status`, `pair.finished_again`, `pair.append_refused`, `pair.cancel`, `pair.close` | `pair` | state, step 6 again, ending |

Pairing outputs are `post` (`seq`, `body`: post it to the mailbox), `digits` (show them), `append` (`body` for `POST /v1/chain`, then `pair.appended`), `fetch_chain` (`account_id`: `pair.account`, sign in, fetch the chain and then the key updates, `pair.chain_fetched`; the key updates let N join an account whose epoch or AIK moved during the pairing), `install` (the joining account now holds the secrets: keep its files, then `pair.installed`) and `done`.

## Playlists

`own_playlists` (collections.md) is merged here, once for every app. The app keeps a `playlists` handle beside its account, gives it every change it pulls of `own_playlists` and `playlists`, and asks it for the ops of its own edits, which it writes to the account itself.

| Method | Params | Answer |
|---|---|---|
| `playlists.open`, `playlists.save`, `playlists.close` | `state` (what `playlists.save` gave, or none) / `playlists` | `playlists` (a handle) / `state`, to keep beside the account's state (nothing secret) / - |
| `playlists.apply` | `playlists`, `changes` (as `account.pull` answers them; other collections are skipped) | `changed`: the ids of the playlists that changed |
| `playlists.apply_snapshot`, `playlists.snapshot` | `playlists`, `collection` (`own_playlists` or `playlists`), `body` / `playlists`, `collection` | `changed` / `body` for `account.snapshot` |
| `playlists.list`, `playlists.get` | `playlists` / `playlists`, `id` | `playlists` / `playlist` or null; each `id` (uppercase UUID), `created_ms`, `name`, `summary`, `offline`, `songs` (as `likes` writes songs) |
| `playlists.edit` | `playlists`, `account`, `id` (the playlist's UUID), `playlist` (`created_ms`, `name`, `summary`, `offline`, `songs`, as the device now has it) or null when deleted, `now_ms` | `ops` written to the account, `changed`. A playlist still only in `playlists` is converted first |
| `playlists.convert` | `playlists`, `account`, `now_ms` | `converted` (ids) and `ops`: every playlist still only in `playlists` |

How an app uses it:

1. Only with a server whose `/v1/status` lists `own_playlists`; with another, it keeps syncing `playlists` as before.
2. The first time, it applies what it already holds of `playlists` (each item as a change with its clock); from then on, every pulled change of both collections.
3. When a pull has reached the end, `playlists.convert`; then `playlists.edit` for each playlist changed on this device since it last synced, with the playlist as it now is. It shows what `changed` names, read with `playlists.get`, and saves the state with the account's.
4. It writes snapshots of both collections from `playlists.snapshot` and gives restored ones to `playlists.apply_snapshot`.

## Live

The live connection (spec/v1/live.md) is a WebSocket to `/v1/live` (`wss://` for an `https` origin) that the app opens and keeps; this crate makes every frame it sends and reads every frame it receives. Frames travel as base64 like every other body, and go on the socket as binary messages.

| Method | Params | Answer |
|---|---|---|
| `live.hello` | `token` (a session token) | `frame`: send it first, within 10 seconds of connecting, and again with each new session before `session_expires_ms` |
| `live.clock` | `now_ms` | `frame`: a clock exchange. Send a few after each `welcome` and one a minute: the account's estimate of the server's clock is the one with the shortest round trip of the last eight, and a room is only as close as its members' estimates |
| `live.server_now` | `account`, `now_ms` | `server_ms`: the server's clock as this device estimates it, for `at_server_ms` |
| `live.send` | `account`, `message`, `now_ms`, and optionally `to` (device ids, at most 64; none: every other device) | `frame` and `message` as sealed (a handoff request's `nonce` is filled in when left out). Keep the state file after it: it holds the counter |
| `live.read` | `account`, `frame`, `now_ms` | one of the types below |

`live.read` answers by `type`:

- `welcome`: `device_id`, `server_ms`, `session_expires_ms`, `online` (the account's other connected devices). The clock estimate starts from it, late by its way here.
- `peers`: `online`, whenever it changes.
- `clock`: `offset_ms`, `rtt_ms`.
- `sync_hint`: another device pushed; pull. `chain_hint`: `seq`, `need_chain` (fetch the chain and then the key updates).
- `self`: `from`, `sent_ms` and `message`; or `refused` (`step`, `reason`) when the message is not carried out, with `need_chain` when this device's chain is behind the sender's (fetch it, then wait for the next). Keep the state file before carrying out a command or a handoff's state, so a restart cannot carry it out twice.
- `error`: `code` and `retry_after_ms` (`rate_limited`, `maintenance`); `bye`: `reason` (`superseded`: another connection of this device took over, do not reconnect; `session_expired`: sign in and reconnect; `device_removed`: this device is off the account; `maintenance`: reconnect later). `unknown`: a frame type from a later version, ignored.

A `message` is one of `presence` (`mode` `idle`, `music` or `video`, `item`, `position_ms`, `at_server_ms`, `playing`, `rate_permille`, `queue_length`, `volume_percent`), `handoff_request` (`nonce`, `source_device_id`), `handoff_state` (`nonce`, `target_device_id`, `queue` of `occurrence_id`, `kind`, `youtube_id`, `hand_queued`; `current_occurrence_id`, `current`, `position_ms`, `at_server_ms`, `playing`, `rate_permille`, `shuffle`, `unshuffled_order`, `repeat` `off`, `all` or `one`, `radio_seed`), `handoff_done` (`nonce`, `source_device_id`), `handoff_play` (`nonce`, `target_device_id`, `started_ms`, `heard_ms`, `scrobbled`: send it just before `handoff_state`, live.md "Handoff") and `command` (`target_device_id`, `action` one of `play`, `pause`, `next`, `previous`, `seek`, `set_volume`, `like`, `queue_add`, `queue_move`, `queue_remove`, `play_item`, `open_item`; `position_ms`, `volume_percent`, `item`, `occurrence_id`, `to_index`, `play_next`). An `item` is `kind` (`song`, `video`, `album`, `playlist` or `artist`; the last three only in `play_item` and `open_item`), `youtube_id`, `title`, `artist`, `artwork_url`, `duration_ms`, or null; ids are hex.

Send to device: to a connected device, `live.send` a `command` with `play_item` or `open_item`; to one that is not, `account.write` it to the `inbox` collection (spec/v1/collections.md), but only when the server's `GET /v1/status` lists `inbox` in `collections`.

When the connection drops, reconnect with backoff (one second, doubling to a minute, with jitter, reset after a minute connected) and a fresh hello; after `rate_limited` or `maintenance`, wait `retry_after_ms` first.

Collections' `change` bytes, and a snapshot's `body`, are the app's, as spec/v1/collections.md writes them. A new device restores each collection's current snapshot (`GET /v1/sync/snapshots?collection=<c>`, `account.snapshot_pick`) before it pulls.

## Friends

Friends, activity, rooms, shared playlists and blends (spec/v1/friends.md) are run by this crate. The app does three things: it carries out the HTTP requests it is given, passes on live frames, and draws the state. It holds no protocol logic of its own and never sees a group, a commit or a key.

Only with a server whose `GET /v1/status` answers `features.friends: true`; with another, the app shows nothing of friends.

### The loop

| Method | Params | Answer |
|---|---|---|
| `friends.open` | `account`, `store` (what `friends.save` gave, or null), `now_ms` | `state_version`. Once, after `account.open` |
| `friends.save` | `account` | `store`: an opaque sealed text. It is safe in the profile's folder beside the state file; without the keys file it cannot be opened |
| `friends.wake` | `account`, `reason` (`start`, `mail`, `friends`, `timer`, `chain`), `now_ms` | -. Says there may be something to fetch |
| `friends.next` | `account`, `now_ms` | `request`: null, or `id`, `method`, `path` (from the origin, with its query) and `body` (base64, or null). `events`, `frames`. With no request, `wait_ms`: when something held back can be tried again, or null |
| `friends.done` | `account`, `id`, `status` (the HTTP status), `body` (base64, whatever came), `now_ms` | `events`, `frames` |
| `friends.failed` | `account`, `id`, `now_ms` | -. No answer came (offline, timeout): it is asked again later |
| `friends.state` | `account`, `now_ms` | the whole state to draw, below |
| `friends.act` | `account`, `action`, the action's own params, `now_ms` | `events`, `frames`, and what the action says it answers |

One loop at a time per account, on a background thread:

1. `friends.next`. A null `request`: stop, save, and wait for a reason to wake, or for `wait_ms` if it is not null. Take its `events` and `frames` as in 4.
2. Carry it out with the session's `Authorization` header and `application/x-protobuf`, as every other request. On `401`, sign in again and repeat the same request.
3. `friends.done` with whatever status and body came back, errors included; the crate reads the error code itself. Only when nothing came back, `friends.failed`, and stop the loop until the connection is back or 30 seconds pass.
4. Send `frames` on the live connection if it is up; drop them if it is not. Show `events`. Go to 1.

**Save with `friends.save` after every loop and after every `friends.act`, before the app sleeps.** The mail a loop handled is acknowledged only by a later request, so a crash repeats work and loses none.

The save writes everything, pictures too, and a room says something every few seconds. So what only passes between friends (`friends` answers of `live.read`, a loop that had no request, and the actions `activity`, `room_state`, `room_command` and `room_react`) may be saved up to 30 seconds later, once for all of it, when all of this holds: an answer with `save` true is saved before its `frames` are sent (every answer with `frames` has it; it is true for the first message to a group since `friends.open`), no more than 8 frames go out between two saves, and the app saves before it goes to the background. A store that is older than the last messages sent then skips past them.

Run the loop after `friends.open`, when the live connection is welcomed (`wake` `start`), on the live answers `mail_hint` (`mail`) and `friends_hint` (`friends`), after the chain or the key updates changed (`chain`), after every `friends.act` and `friends.apply`, when `wait_ms` has passed (no `wake` needed), and every 15 minutes while the app is open (`timer`).

`live.read` gains three answers: `mail_hint`, `friends_hint`, and `friends` with `events` and `frames`, for a message from a friend that needed no request. When `friends` says `more: true`, run the loop as well.

The `friends` collection is the crate's too. Give it every pulled change with `friends.apply` (`account`, `changes` as `account.pull` answers them; others are skipped) and its snapshots with `friends.apply_snapshot` / `friends.snapshot` (`body`), as with `playlists.*`; it writes its own ops to the account, so push when `account.info` shows any `pending`.

### The state

`friends.state` answers this. Ids are hex, `item` is as in Live (or null), pictures are base64 JPEG or null. Lists are in the order to show them.

```json
{
  "version": 12,
  "ready": true,
  "me": {"account_id": "..", "username": "ivor", "name": "Ivor", "bio": "", "favourite": null, "picture": null, "hidden": false, "sharing": true},
  "friends": [{
    "account_id": "..", "name": "..", "username": "..", "bio": "..", "favourite": null, "picture": null,
    "since_ms": 0, "by": "invite", "verified": false, "warning": null,
    "sharing": false, "shares_with_me": true,
    "activity": {"now": null, "live": false, "at_ms": 0, "recent": [{"item": {}, "played_ms": 0}]}
  }],
  "incoming": [{"request_id": "..", "username": "..", "name": "..", "picture": null, "note": "..", "created_ms": 0, "readable": true}],
  "outgoing": [{"request_id": "..", "username": "..", "created_ms": 0, "sending": false}],
  "blocked": [{"account_id": "..", "name": ".."}],
  "invites": [{"invite_id": "..", "link": "..", "expires_ms": 0, "uses_left": 1}],
  "received": [{"letter_id": "..", "from": "<account id>", "name": "..", "item": {}, "note": "..", "sent_ms": 0, "seen": false}],
  "room_invites": [{"room": "..", "from": "..", "title": "..", "item": null, "sent_ms": 0}],
  "room": null,
  "playlist_invites": [{"playlist": "..", "from": "..", "name": "..", "songs": 12, "sent_ms": 0}],
  "playlists": [{"playlist": "..", "name": "..", "summary": "..", "owner": "..", "mine": true, "members": [".."], "invited": [".."], "names": {"<account id>": ".."}, "songs": 12, "changed_ms": 0}],
  "blend_invites": [{"blend": "..", "from": "..", "sent_ms": 0}],
  "blends": [{"blend": "..", "with": "..", "status": "waiting", "week": 0, "songs": [{"item": {}, "from": "both"}], "match_percent": 0, "needs_sample": false}],
  "busy": ["set_username"]
}
```

- `ready` is false until the first loop has ended; draw a loading state, not an empty one.
- `warning` is `forked` (their devices list changed in a way it must not; nothing is sent to them) or null.
- `activity.now` is a presence (Live), `live` false once it is over 90 seconds old. `at_ms` is when anything last came. `activity` is null when they share nothing.
- `me.sharing` is whether anyone gets this account's activity now. `invites[].link` is null when this device does not have the link yet. `playlists[].names` names every member, friends or not; `name` in `received` stays when the friend does not.
- `room` is `{"room", "title", "joined" (false until the host let this device in), "host" (account id), "hosting", "open_control", "members": [{"account_id", "name", "picture", "me"}], "invited": [..], "state": null or {"version", "current": {"occurrence_id", "item", "added_by"} or null, "position_ms", "at_server_ms", "playing", "rate_permille", "queue": [..]}, "chat": [{"from", "text", "at_ms"}], "can_control"}`. One room at a time.
- A blend's `status` is `waiting` (for the other's sample) or `ready`; `from` is `both`, `me` or `them`.
- `needs_sample`: give one with `blend_sample`. `busy` names the actions still on their way.

### Actions

| `action` | Params | Note |
|---|---|---|
| `set_profile` | any of `name`, `bio` (160 bytes), `favourite` (item or null), `picture` (a square JPEG of at most 24 KB, or null) | The app scales the picture, 256 px is plenty |
| `check_username` | `username` | Answers `ok` or `problem`: `short`, `long`, `letters`, `start`. No request |
| `set_username`, `clear_username` | `username` / - | `error` events: `username_taken`, `rate_limited` |
| `create_invite`, `withdraw_invite` | `uses` (1), `valid_ms` (7 days) / `invite_id` | Answers `link`, `invite_id` and `expires_ms` at once; the link works after `invite_ready` |
| `read_link` | `link` | Answers `origin`, `invite_id`, `same_server`. No request |
| `add_by_link`, `add_by_username` | `link` / `username`; `note` (200 bytes) | Ends in `friend_added`, `request_sent`, or `error`: `not_found`, `already_friends`, `other_server`, `bad_link`, `yourself` |
| `accept_request`, `decline_request`, `withdraw_request` | `request_id`; accept: `share` | |
| `remove_friend`, `unblock` | `account_id`; remove: `block` | |
| `set_sharing`, `set_hidden` | `account_id`, `share` / `hidden` | |
| `safety_code`, `set_verified` | `account_id` / + `verified` | Answers `digits` (60) and `qr` / - |
| `check_safety_qr` | `account_id`, `qr` (as scanned) | Answers `match`; a match also marks them verified |
| `activity` | `presence` (Live's, or null when idle), `recent` (`item`, `played_ms`, newest first) | On every change and every 30 seconds while playing. Not in incognito: then `presence` null and `incognito` true |
| `send_item` | `to` (account ids), `item` (any kind), `note` (280 bytes) | |
| `seen_item`, `remove_item` | `letter_id` | |
| `room_start` | `title`, `item` (or null), `invite` (account ids), `open_control` | Answers `room`. `error`: `in_room` when in one already, `limit_reached` when the plan's rooms are open |
| `room_invite`, `room_answer` | `invite` / `room`, `join` | Host only (`not_hosting`) / joining while in another room is `in_room`: leave it first |
| `room_state` | `current`, `queue` (`occurrence_id` or null for a new one, `item`, `added_by` or null), `position_ms`, `playing`, `rate_permille`, `open_control` | Host only: on every change and every 10 seconds |
| `room_command` | `command` (`play`, `pause`, `next`, `previous`, `seek`, `queue_add`, `queue_move`, `queue_remove`, `play_item`), and Live's fields for it | Anyone when `can_control` (else `not_allowed`). The host's app gets it as an event, its own never |
| `room_follow` | `position_ms`, `playing`, `item_id` (the YouTube id it has on, or null), `leads` (optional: true when the app adds nothing of its own to a `load` or `seek` for the time it takes to sound) | A member's app, every second: answers `do`: `none`, `rate` (`rate_permille`, said when it changes and after a `load`, `play` or `pause`), `seek` (`position_ms`), `play`, `pause`, `load` (`item`, `position_ms`, `playing`), `stop`. With `leads`, a `position_ms` is ahead of the room by what this device's last starts took |
| `room_react`, `room_chat` | `emoji` / `text` (500 bytes) | |
| `room_give_host`, `room_leave`, `room_end` | `account_id` / - / - | |
| `playlist_create` | `name`, `summary`, `songs` (as `likes` writes songs), `invite` | Answers `playlist` |
| `playlist_get` | `playlist` | Answers `name`, `summary`, `songs`: each song with `added_by` |
| `playlist_edit` | `playlist`, and as it now is: `name`, `summary`, `songs` | As `playlists.edit`: the crate finds what changed |
| `playlist_invite`, `playlist_answer` | `playlist`, `invite` / `playlist`, `join` | |
| `playlist_remove_member`, `playlist_leave`, `playlist_delete` | `playlist`, `account_id` / `playlist` / `playlist` | Owner / member / owner; `not_owner` otherwise |
| `blend_start`, `blend_answer`, `blend_end` | `account_id` / `blend`, `join` / `blend` | |
| `blend_sample` | `songs`: up to 150 of the most played in the last 90 days, `item` and `plays`, most first | One sample serves every blend that needs one |

### Codes an action answers itself

`bad_link`, `other_server`, `yourself`, `unreadable` (a request whose sender cannot be read; decline it), `already_friends`, `in_room`, `not_hosting`, `not_allowed`, `not_owner`. They come as `error` events, like the server's.

### Events

Each has a `type`. After any event, read `friends.state` again.

`changed`; `error` (`action`, `code`, `retry_after_ms` or null, and the action's ids; show it as the action's failure, whatever the code); `invite_ready` (`invite_id`); `request_sent`, `request_received` (`request_id`, `name`, `username`); `friend_added` (`account_id`, `name`); `item_received` (`letter_id`, `from`, `name`, `item`, `note`); `room_invited` (`room`, `from`, `name`, `title`); `room_joined`, `room_changed` (its state: follow it), `room_ended` (`reason`: `ended`, `left`, `lost`, or `full`: the host could not let this device in, and the invitation is there again), `room_full` (host: `account_id`, `name`: who could not come in; they stay invited), `room_host` (`hosting`); `room_command` (host: `command`, its fields, `from`: carry it out, then `room_state`); `room_reaction` (`from`, `emoji`), `room_message` (`from`, `text`); `playlist_invited` (`playlist`, `from`, `name` of the playlist, `by`: the friend's name), `playlist_changed` (`playlist`), `playlist_gone` (`playlist`, `name`); `blend_invited` (`blend`, `from`, `name`), `blend_ready` (`blend`, `with`); `security_warning` (`account_id`, `name`). Every room event carries `room`.

Worth a notification while the app is in the background: `request_received`, `friend_added`, `item_received`, `room_invited`, `playlist_invited`, `blend_invited`.
