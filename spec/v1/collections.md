# v1 collections (draft)

What an op's `change` holds and how it merges, for the collections that sync so far, and what a snapshot's body holds (data.md leaves both opaque). **Draft**: `likes` and `playlists` are what Koda for iPhone and Mac sends today, written down so the other apps can match it; `history` and the snapshot body are written from protocol.md section 4 before any app sends them; `own_playlists` is merged in `core/` for every app. It changes only by adding fields until the owner fixes it, and is replaced by protocol.md section 4's types where they differ (below).

## Encoding

Every change is one UTF-8 JSON object:

```json
{"k": "<key>", "v": <item> | null}
```

- `k` names the item within the collection. `v` is the item as it now is, or `null` when it was removed.
- Receivers ignore fields of `v` they do not know, and leave alone a change whose key or item they cannot read (it is kept for a later version, never applied half).
- In `own_playlists` a change may also be an array of such objects, read whole or left alone whole.

## Merge

In `likes` and `playlists` each key is a **last-writer-wins register**. A device keeps, for every key, the clock of the newest change it has applied or written, `(hlc_ms, hlc_count, device_id)` from the op (data.md, "The clock"), ordered as data.md orders ops. A change applies only when it is newer than that; an older one is dropped, a removal included. The clock is kept after a removal, so a stale add delivered late cannot bring an item back.

A device turns its own local edits into changes by comparing its library with what it last synced (written or applied), so edits made offline or by any path are sent, and what arrived from others is not sent back. Two devices joining an account each send everything they hold: their libraries meet as the union.

## `likes`

Keys and items:

| Key | Item |
|---|---|
| `song:<video id>` | a song: `id`, `title`, `artistLine`, `artists` (`[{id?, name}]`), `album` (`{id?, title}`)?, `duration` (seconds)?, `artwork` (`{url, width, height}`)?, `isVideo`, `year`? |
| `album:<browse id>` | a saved album: `id`, `title`, `artistLine`, `artists`, `year`?, `kind`?, `artwork`? |
| `playlist:<playlist id>` | a saved YouTube playlist, without the `VL` prefix: `id`, `title`, `subtitle`?, `artwork`? |
| `artist:<channel id>` | a followed artist: `id`, `name`, `subtitle`?, `artwork`? |

## `playlists`

The listener's own playlists. Key: the playlist's UUID in its canonical text form (uppercase, as Swift writes it). Item: `name`, `summary`?, `songs` (songs as in `likes`, in order), `created` (seconds since 2001-01-01, as Foundation writes dates). Photos do not travel yet (they need blobs).

This is a whole-playlist register: two devices editing one playlist's songs at once keep only the later edit. [`own_playlists`](#own_playlists) replaces it: a device that syncs `own_playlists` converts each playlist from here once and writes here no more.

## `own_playlists`

The listener's own playlists, merged field by field and song by song: a rename on one device and a reorder on another both stay, songs two devices add at one place while apart all stay, each device's together, and a song moved on two devices at once ends in one place. It replaces `playlists`. A device syncs it only with a server that lists it in `GET /v1/status`'s `collections` (sync.md); with one that does not, it keeps to `playlists`.

`core/` implements this section for every app (`koda_core::playlists`, behind the client's `playlists.*` calls).

### Keys and items

`<P>` is the playlist's UUID in canonical text form, uppercase. `<id>` is 8 bytes in lowercase hex (16 characters): random when an edit writes it, derived when converting.

| Key | Item |
|---|---|
| `<P>/created` | `created_ms`: when the playlist was made, milliseconds since the Unix epoch. `null`: deleted |
| `<P>/name` | `name` |
| `<P>/summary` | `summary`, its description; `null` for none |
| `<P>/offline` | `offline`: `true` when every device keeps the playlist's songs to play offline |
| `<P>/n/<id>` | a place in the song list: `p`, the place it hangs from (absent: the start of the list), and `s`, the side it hangs on, `"l"` or `"r"` |
| `<P>/e/<id>` | a song in the list: `song` (a song as in `likes`) and `n`, the place it is at. `null`: removed |

**Changes.** A change is one `{"k", "v"}` object (Encoding) or an array of at least one, each key at most once, all taking the op's clock; a device writes arrays. One edit is one array, split across ops in order when it would not fit one (an op is at most 65,491 bytes, data.md). An object with `"converted": true` was written by converting `playlists` (below).

### Merge

Every key is a last-writer-wins register as in `likes`, with one addition: an item written by converting loses to every item written otherwise, whatever their clocks; among converted items, as among the others, the newer wins. So every device that applied the same changes holds the same items, and a device that converts late never undoes an edit. Places are written once; their registers only make a faulty second write converge. Everything shown is read from the items:

- **A playlist** is shown while `<P>/created` holds an item, with the items of its `name` (empty until one arrives), `summary` and `offline` registers.
- **Places** form a tree whose root is the start of the list; each hangs from the place `p` names, on side `s`. The tree is read in order: for each place, the places on its left, then the place, then those on its right; the places on one side of one place in order of their ids. A place that hangs from one the device does not have, or from itself through others, is not in the tree until that changes.
- **Songs** are the `<P>/e/<id>` items, each at the place its `n` names, in the tree's order; songs at one place in order of their ids. A song at a place not in the tree is not shown.
- An item that cannot be read (a place without `s`, a song whose `song` has no `id`) is kept as its register's item and shows nothing. So are keys of kinds this version does not know, for a later one.

### Editing

A device turns a local edit into changes by comparing the playlist it has with the one shown. A song that stays keeps its key: the k-th song with a video id in the old list is the k-th with that id in the new. Of those, the longest run still in the same order stays where it is and the others move; the rest are added or removed.

- **Adding** a song after the song at place `A` (at the start, `A` is the root): when nothing hangs on `A`'s right, the new place hangs on its right; otherwise it hangs on the left of the place that comes right after `A` in the tree's order. Songs added in a row hang one from the next, so the songs two devices add at one point stay together.
- **Removing** writes `null` for the song. Its place stays.
- **Moving** is a new place, chosen as for adding, and the song's item rewritten to name it, in one change.
- **Deleting** the playlist writes `null` for `<P>/created` and nothing else; writing it again brings the playlist back.

### Converting `playlists`

Once it has pulled both collections to the end, a device converts each playlist in `playlists` that has no key in `own_playlists` yet; an edit of one converts it first. It writes, as one edit with every object `"converted": true`:

- `<P>/created` with `created_ms` = (`created` + 978,307,200) × 1000, rounded (`created` counts seconds from 2001-01-01), or 0 without one; `<P>/name`; and `<P>/summary` when the playlist has one.
- For each song with an `id`, in order, the k-th with its video id counting from 0: `<id>` = the first 8 bytes of `SHA-256(ctx("koda-cloud/v1/playlist-convert") || <P> || 0x00 || video id || 0x00 || u32(k))` in hex (`ctx` and `u32` as data.md writes them); a place `<P>/n/<id>` hanging on the right of the previous song's place (the first on the right of the root), and the song `<P>/e/<id>` at it.

The ids are derived, so devices that convert the same playlist write the same items, and each song is in it once. A device that has converted writes nothing more to `playlists`. A playlist changed there afterwards, by a device from before `own_playlists`, is not converted again.

### Snapshots of `own_playlists`

As for every collection (Snapshots, below), with `"converted": true` on an item whose newest change was converted. Removed songs and deleted playlists stay in it, so a late change cannot bring them back.

## `keep_offline`

"Keep offline everywhere" for saved albums and saved YouTube playlists: every device downloads what is here for itself. The listener's own playlists carry their own flag (`<P>/offline` in [`own_playlists`](#own_playlists)). Each key is a last-writer-wins register, as in `likes`.

| Key | Item |
|---|---|
| `album:<browse id>` | `offline`: `true` |
| `playlist:<playlist id>` | `offline`: `true` |

Keys are `likes`' keys for the same album or playlist (a playlist's id without the `VL` prefix). `v` is `null` once it is no longer kept offline.

- **Only what is saved.** A key counts only while `likes` holds the same key. Marking an album or playlist that is not saved saves it too. A device that removes one from `likes` removes its key here as well, and a device that finds a key here whose item `likes` does not hold, after a pull that brought it up to date, removes it, so an unsave on one device and a mark on another end unmarked.
- **Every device downloads** the songs of each key it holds: an album's tracks, and a playlist's songs as YouTube lists them now, read again when the app starts and at least once a day while it runs, so songs added later are downloaded and songs taken out may be dropped. A device may wait, for Wi-Fi or for space or by its own settings, and shows what it waits for; it never removes a key because it cannot download.
- **When a key is removed**, each device may delete what it downloaded for it, but keeps a song it holds for another reason: another album or playlist kept offline, an own playlist kept offline, or a download made by hand.
- Downloads are each device's own: no media goes through the server.
- A key or item the device cannot read is left alone ([Encoding](#encoding)).

## `history`

Every play of a song, as protocol.md section 4 says: a **grow-only map keyed by play id**, where a play's `heard_ms` merges as the maximum, and clearing is a tombstone over a range of time. Not a last-writer-wins register: a play once added is never removed by an older or newer add, only hidden by a clear.

### Keys and items

| Key | Item |
|---|---|
| `play:<song id>:<at>` | one play: `song` (a song as in `likes`), `at` (milliseconds since the Unix epoch, UTC, when it started), `heard_ms`? (how long it was actually heard) |
| `clear:<from>:<to>` | a clear: `from` and `to` (milliseconds, inclusive) |
| `clear:<from>:<to>:<song id>` | a clear of one song's plays: `from`, `to`, `song` (its video id) |

`<at>`, `<from>` and `<to>` are decimal, without sign or leading zeros. A play's id is the song's video id and the time the play started, to the millisecond: what Koda for Android's backup identifies a play by (`songId`, `timestamp`; it already counts two plays of one song within ten seconds as one), and what every app can compute from a play it has, so a backup imported on two devices gives one play, not two. An app whose own plays carry another id (Koda for iPhone and Mac's `PlayEvent.id`) keys them by song and start time all the same.

A play handed over by Play Here keeps its key: the device taking over records it under the `started_ms` its `handoff_play` carries (live.md, "Handoff"), so it stays one play.

`v` is never `null` in `history`: removing is a clear. An item whose `at`, `from`, `to` or song differs from its key, or a clear with `from` after `to`, is left alone, as an item a receiver cannot read.

### Merge

A device keeps, for each play key, the item and the clock of the newest change it has applied to it, and the set of clears.

- A play change applies always. Its `heard_ms` becomes the larger of the kept one and the change's (one that has none counts as 0). Its `song` becomes the change's when the change is newer than the kept clock (data.md, "The clock"), so every device shows one title for a play whatever order the changes came in; the kept clock moves to the newer.
- A clear change adds the clear. Clears are never removed.
- A play is shown when no clear covers it: a clear of all songs covers it when `from <= at <= to`, a clear of one song when it is also that song's.

Both sets only grow and the rules above take the maximum, so any order of the same changes gives the same plays, hidden and shown alike. A play written after a clear, inside its range, stays hidden: a clear is of a range of time, not of what one device had seen.

Removing one play is a clear of that song from its `at` to its `at`; removing every play of a song is a clear of that song from 0 to the current time; clearing history is a clear from 0 to the current time. A device that keeps no plays older than some date writes nothing: plays it drops are still in the account.

## `profile`

The Koda profile the account belongs to. Each key is a last-writer-wins register, as in `likes`.

| Key | Item |
|---|---|
| `name` | `name`: the profile's name, 1 to 64 bytes of UTF-8 |

- A name outside that length, or an item without one, is left alone ([Encoding](#encoding)).
- The device that creates the account writes its profile's name. A device that joins one, by pairing or with the recovery words, writes none until it has applied the account's, and then takes it as its profile's name: joining a profile does not rename it.
- A picture is not synced yet: it needs blobs.

## `inbox`

What a device sends to another of the account's devices that is not connected (live.md, "Send to device"). Each key is a last-writer-wins register, as in `likes`, written once by the sender and afterwards only removed.

| Key | Item |
|---|---|
| `send:<id>` | `to` (the target's device id, hex), `action` (`play_item` or `open_item`), `item` (live.md's item as the client writes it: `kind`, `youtube_id`, `title`, `artist`, `artwork_url`?, `duration_ms`?), `sent_ms` (when it was sent, milliseconds since the Unix epoch) |

`<id>` is 16 random bytes in lowercase hex, fresh for every send.

- **The target** takes each item addressed to it and not yet removed: it removes it (`v` null) and then carries it out as the command it names, so it is carried out at most once. A `play_item` sent more than 10 minutes before the target takes it is carried out as `open_item`: music that starts by itself long after it was sent would be a surprise. An item sent more than 30 days before is removed without being carried out. Times are the target's own clock against `sent_ms`.
- **The sender** may remove an item the target has not taken, to take it back. Any device may remove an item whose target is no longer an active device.
- Other devices leave the rest alone, and may show what waits for each device.
- An item with an `action` or `kind` the device cannot read, or a `to` that is not a device id, is left alone ([Encoding](#encoding)).
- A snapshot of `inbox` may leave out removed keys and items sent more than 30 days before: a key is written once and then only removed, so nothing brings a left-out key back.

## `friends`

What an account keeps about its friends, written and read by the shared client only: friends.md, "The `friends` collection".

## Snapshots

A snapshot's `body` (data.md, "Snapshots") is the collection's state, in one form for every collection: each key's newest change with its clock, so that restoring a snapshot is applying changes, whatever the merge.

```json
{"items": [{"k": "<key>", "v": <item> | null, "c": [<hlc_ms>, <hlc_count>, "<device id, hex>"]}, ...]}
```

- One item per key the writer has applied or written: `v` as the collection's merge leaves it (for `history`, `heard_ms` the largest seen), and `c` the clock of the newest change to that key. A removed key keeps its item with `v` null, so the removal survives the snapshot.
- Items are in key order (by UTF-8 bytes), each key once.
- A restoring device applies each item as a change of `c`'s clock, then the ops after the snapshot's heads. Applying a snapshot to state that already holds some of the changes is the same as applying those changes again: nothing.

The heads of a snapshot are the last op of each feed of the collection its writer had applied, its own included, so the writer pushes its own waiting ops of the collection before it writes one.

A device writes a snapshot of a collection after about 1,000 ops of it (applied or written) or a week since its first op after the last one, whichever is first (protocol.md section 4). A new device restores the current snapshot of each collection before it pulls.

## Not yet

`subscriptions`, `blocklist`, `taste`, `video_progress`, `search_history`, `settings`.
