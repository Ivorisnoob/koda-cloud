# v1 collections (draft)

What an op's `change` holds and how it merges, for the collections that sync so far (data.md leaves `change` opaque). **Draft**: this is what Koda for iPhone and Mac sends today, written down so the other apps can match it. It changes only by adding fields until the owner fixes it, and is replaced by protocol.md section 4's types where they differ (below).

## Encoding

Every change is one UTF-8 JSON object:

```json
{"k": "<key>", "v": <item> | null}
```

- `k` names the item within the collection. `v` is the item as it now is, or `null` when it was removed.
- Receivers ignore fields of `v` they do not know, and leave alone a change whose key or item they cannot read (it is kept for a later version, never applied half).

## Merge

Each key is a **last-writer-wins register**. A device keeps, for every key, the clock of the newest change it has applied or written, `(hlc_ms, hlc_count, device_id)` from the op (data.md, "The clock"), ordered as data.md orders ops. A change applies only when it is newer than that; an older one is dropped, a removal included. The clock is kept after a removal, so a stale add delivered late cannot bring an item back.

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

This is a whole-playlist register, simpler than protocol.md's per-field registers and Fugue song list: two devices editing one playlist's songs at once keep only the later edit. Replacing it with the per-field merge is a known gap.

## Not yet

`history`, `subscriptions`, `blocklist`, `taste`, `video_progress`, `search_history`, `profile`, `youtube_accounts`, `settings`, and snapshots of any collection (until then, a new device reads every op from the start of the log, and the server keeps every op).
