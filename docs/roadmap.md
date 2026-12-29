# Roadmap

Where the work stands and what comes next, in order. [features.md](features.md) says what each phase does for a person; this file tracks the engineering. It is updated with every step.

## Where it stands (24 December 2026)

Koda Cloud is in use. Koda for iPhone and Mac and Koda for Android link `client/` (iKoda `Koda/Cloud`, `CloudFFI/`, and its `docs/cloud.md` for the app side; Koda through JNI): you create an account on one device, add another by scanning a QR code and comparing six digits, the libraries merge and stay merged, and each device shows what the others are playing, controls them and can take playback over. The owner runs a public server at a permanent https address, on PostgreSQL, and both apps fill it in as their server, still editable. As of 5 December the owner and three beta testers use it through the apps, and it works. CI runs the whole flow against a real server on every push. Nothing is released.

The 7 December batch is under way: its protocol half is done and on the public server, Koda for Android has all of it waiting for the owner's test on devices, and Koda for iPhone and Mac has all of it built (8 December, iKoda pull request #21; KodaCore's tests pass and both apps build), not yet tried; see "Next" below.

Friends (phase 3) are built in the server, `core/` and `client/`, with their spec and vectors: see "Done".

## Done

**Server, Phase 1** (Go, `server/`), each with its spec in `spec/v1/`:

- Configuration, HTTP, storage on SQLite and PostgreSQL (both tested in CI), rate limits, health and status.
- Accounts and the signed device chain; device sign-in (auth.md, chain.md).
- Pairing mailboxes and the exchange the devices run through them (pairing.md), after two outside reviews.
- The sync log: push, pull, acknowledge; snapshots in parts, restore points, compaction; sync storage limits (sync.md).
- Recovery with the 24 words, replacing them, deleting the account (recovery.md).
- `public_url_aliases` (22 December 2026): a server reachable at several addresses accepts signatures for any of them, and a challenge carries the identity of the address it was sent to (auth.md). It exists because both apps' 20 December release fills in the server's second address, and every sign-up through that address was refused `bad_signature`.

**Friends, Phase 3** (24 December 2026; friends.md, vectors `friends.json`): usernames, invite links and QR codes, requests, profiles, letters, activity, rooms, shared playlists and blends.

- The server keeps friendships, key packages, groups and mail (migration 8), orders MLS commits and routes frames (`internal/friends`, `internal/live/groups.go`). `features.friends` in `GET /v1/status` says it has them.
- `core::friends` holds cards, sealed hellos and letters, MLS groups on OpenMLS, the decoders and the blend. `client/` runs everything else for the apps: they carry out its requests, pass live frames and draw `friends.state` (`client/README.md`, "Friends"), so no app holds protocol logic.
- `cargo run --example friends` runs three people with five devices through all of it, and CI does so on SQLite and PostgreSQL.

**Protocol written down with test vectors** (`spec/vectors/v1/`): chain links, session and recovery signatures, the pairing exchange, and the op and snapshot format (data.md). Vectors the server must not make (they need encryption) come from `spec/gen`.

**`core/`** (Rust), checked against every vector and against mutated input:

- The signature profile and strict decoding (`sig`, `pb`).
- The server identity and the messages devices sign to the server (`auth`).
- Chain verification from genesis, and the devices, AIKs and epochs it builds (`chain`).
- Ops and snapshots: writing, sealing and every receiving check (`data`).
- The pairing values: commitment, digits, pairing key, tags, sealed secrets, message decoding, and the chain checks on both sides (`pairing`).
- Pairing as one object per device and attempt (`pairing::NewDevice`, `pairing::ExistingDevice`): mailbox messages and the person's answers in; bodies to post, digits, the link to append and the account to install out. They keep pairing.md's rules themselves (the first message of each step only, the 10-minute deadline by the device's own clock, ending on any failure and dropping the ephemeral keys, `K` and staged secrets) and report a device appended but never confirmed. Checked by running the vectors' pairing message by message, every reject, and mutated messages at every step.
- Recovery keys: the 24 words (BIP-39's list and checksum), RSK and RXK, and the recovery bundle sealed and opened, with its checks against the chain (`recovery`; recovery.md, "Keys").
- Writing chain links: genesis, `add_device` (with the new device's entry and binding), `rename_device`, `rotate_epoch`, and `remove_device` with the AIK hand-over (`chain`). Each written link is checked by the verifier before it is returned, and the valid chain of `chain_links.json` is written again byte for byte.

**`client/`** (Rust): one device's account for the apps (keys, verified chain, feeds, pending ops, the clock), every request and response body of the API, pairing and sync, behind a two-function C ABI that takes JSON, so every platform binds the same pair. `examples/e2e.rs` drives a real server through it (create an account, pair a second device, sync both ways), and CI runs it against the server binary on every push. Koda for iPhone and Mac links it (iKoda `CloudFFI/`).

**Key updates and removing a device** (spec/v1/keys.md, vectors `keys.json` from `spec/gen`): every `remove_device` and `rotate_epoch` carries one key update per device active after it, the writer's own included, with the new ARK (and a removal's new AIK) sealed with HPKE to that device's DXK and signed by the AIK in force after the link. The server checks the recipients against its active devices and stores them in the link's transaction (`key_updates`, migration 7), deletes a removed device's, and hands each device its own (`GET /v1/key-updates`); no account has more than 1000 active devices, so a removal always fits one request. `core::keys` seals, opens and applies them; pairing's step 5 now takes an account that moved during the pairing. `client/` writes removals and rotations (`account.remove_device`, `account.rotate_epoch`), fetches and applies key updates, and after `stale_epoch` writes waiting ops again under the new epoch, probing one op at a time when a lost answer may have stored some. The end-to-end run rotates while the other device has an op waiting, then removes it.

**Collections, first draft** (spec/v1/collections.md): `likes` and `playlists` as last-writer-wins registers per item, the encoding Koda for iPhone and Mac sends.

**History and snapshots** (spec/v1/collections.md): `history` as a grow-only map keyed by play id, `play:<song id>:<start ms>` (what Koda for Android's backup identifies a play by, and what every app can compute), `heard_ms` merging as the maximum, and clears of a time range, optionally of one song, as tombstones. One snapshot body for every collection: each key's newest change with its clock. `client/` writes snapshots (heads of every feed it applied and its own, sealed, cut into 1 MiB parts), says when one is due (about 1,000 ops or a week), and restores the current one on a new device before it pulls, skipping the ops its heads cover. The end-to-end run snapshots history and has a third device restore it.

**Device names** (spec/v1/chain.md, "Labels", vectors `labels.json`): `sealed_label` is a `DeviceLabel` (name and platform) sealed with XChaCha20-Poly1305 under `LK(e)`, derived from the epoch's ARK, bound to the account and the device it names, and always 241 bytes. `core::label` seals and opens it; `client/` seals the first device's label into its genesis entry, writes `rename_device` links (`account.rename`), and shows names in the device list. In the end-to-end run each paired device names itself and the other device reads it.

**Recovery in `client/`** (vectors `recovery.json`: words, RSK, RXK and a bundle, with rejects): `recovery.*` runs words → challenge → bundle → grant → chain → `add_device` with the bundle checked against the chain (its AIK in force, its signature, its head, its epoch) → the account, which signs in and rotates the epoch. `account.replace_recovery` makes new words and re-seals the bundle to them, and `account.delete` signs the deletion challenge. The end-to-end run replaces the words, has the old ones refused, recovers a new device with the new ones, and deletes the account.

**For the apps' screens** (2 December 2026): `recovery.word_list` gives BIP-39's list, so a recovery screen can check and complete each word as it is typed, and `snapshot.created` reads the server's answer to a new snapshot (the id its parts go to), so no app needs protobuf of its own. The end-to-end run uploads its snapshot through it.

**The plan for the apps' screens** (4 December 2026): `usage.read` reads the server's answer to `GET /v1/account` (the plan's name, its limits, what the account uses, and whether this device is past the device limit and read-only), so an app shows limits as the server sets them without protobuf of its own or a plan of its own.

**The server as a container** (`server/Dockerfile`, built in CI).

**A public server** (4 December 2026): the container behind a TLS proxy, on PostgreSQL, at an address that will not change. Where it runs is the owner's choice and stays out of these docs. The end-to-end run, through a local relay to https, passes against it.

**A janitor that lets an idle database sleep** (4 December 2026): `janitor_interval` (`KODA_CLOUD_JANITOR_INTERVAL`, 1m to 24h, 10m by default) sets how often expired rows are deleted and the sync log compacted, and the janitor skips that database work when no request has come in since its last run (server.md section 3). Every read already checks expiry, so nothing waited on the deletion. Compaction in one run is capped at 5 minutes; the in-memory rate-limit sweep keeps its 10 minutes.

**The live connection, the server's half** (4 December 2026, spec/v1/live.md): `GET /v1/live` takes a device's WebSocket, authenticates it by its first frame, tells each device which of its account's devices are online and when that changes, hints when another device pushed or the chain changed, answers clock exchanges, routes sealed self frames between an account's devices without reading them, and closes a connection with a reason when its session ends or is logged out, its device is removed, the account is deleted, another install of the device connects, or the server shuts down. The spec also fixes what is inside a self frame (presence, handoff, commands), sealed with `PK(e)` and signed by the sender, for `core/` to build.

**Self messages and the live connection in `core/` and `client/`** (4 December 2026, spec/v1/live.md, vectors `live.json` from `spec/gen`): `core::live` derives `PK(e)`, signs, numbers, pads and seals self messages (presence, handoff request, state and done, commands) and receives them in the spec's seven steps, each refusal at its step; the Go generator and the Rust code agree byte for byte. `client/` keeps the sender's counter and the highest counter seen from each device in the state file, so a restart can neither reuse a counter nor carry out a message twice, estimates the server's clock from the welcome and clock exchanges, and makes and reads every frame (`live.*`). The end-to-end run connects two devices, which see each other online, exchange presence and a seek, and see the other leave.

**The operator's console** (4 December 2026, server.md section 7): `koda-cloud admin` serves a page on a loopback address of the operator's computer against the database: accounts by id with plan, devices and when each was seen, storage against the plan, server-wide counts and 30 days of activity, the public server's status, changing an account's plan, deleting an account, and making, listing and withdrawing registration codes. Nothing new is reachable on the public server. Since 25 December 2026 it also covers friends (usernames, counts of friendships, requests, shared playlists and waiting mail, and the rooms open now, never who is with whom), finds accounts by username or id, compares its limits with the server's, and leaves the database's schema alone.

**Playlists that merge, the protocol half** (7 December 2026, collections.md "`own_playlists`", `core::playlists`, the client's `playlists.*`): a new collection in which a playlist's name, description, offline flag and existence are registers of their own and its songs sit at places in a Fugue tree. A rename and a reorder made at once both stay, songs added at one point on two devices stay together, and a song moved on two devices is there once. Merged once in `core/` for every app, behind the client. Devices convert `playlists` with ids derived from each playlist and song, so two that convert one write the same items, and a converted item loses to every edit, so a late conversion never undoes one. A new collection rather than new keys in `playlists`, because builds from before it leave keys they cannot apply out of the snapshots they write; apps use it only with a server that lists it.

**Keep offline everywhere, the protocol half** (7 December 2026, collections.md "`keep_offline`"): a new collection holding, per saved album and saved YouTube playlist, whether every device keeps it to play offline, a last-writer-wins register keyed as in `likes`. It counts only while the album or playlist is saved, so an unsave on one device and a mark on another end unmarked. Each device downloads for itself, reads a playlist's songs again at start and daily so songs added later come too, and keeps a song another reason holds when a mark is removed. Own playlists carry the flag in `own_playlists`. A new collection rather than a field in `likes` for the same reason as `own_playlists`; apps use it only with a server that lists it.

**The profile's name** (7 December 2026, collections.md "`profile`"): one register, `name`, written by the device that creates the account and taken, not overwritten, by a device that joins. No picture: it needs blobs, and the owner left it for later.

**Play Here keeps the play, the protocol half** (7 December 2026, live.md "Handoff", vector `handoff_play` in `live.json`): the source sends `handoff_play` (the play's start time, heard time and whether it was scrobbled) just before `handoff_state`, so the target records the same history key and Last.fm counts the play once. A message of its own, so a build from before it drops only that message and still takes the handoff.

**Send to device, the protocol half** (7 December 2026, live.md "Items", collections.md "`inbox`"): items may be albums, playlists and artists as well as songs and videos, only in `play_item` and `open_item` (`core::live` refuses them anywhere else); the `inbox` collection carries a send to a device that is not connected, taken once by the target, a late `play_item` opening instead of playing; and `GET /v1/status` lists the collections a server accepts, so an app writes `inbox` only to a server that takes it. The apps' half is next.

**When each device last signed in** (7 December 2026): `GET /v1/account` lists every active device in the order added with when it last opened a session (`AccountInfo.devices`, field 8), and `usage.read` hands it to the apps as `devices_seen`, for the device list and for offering to remove a device not seen for a long time. The server already kept it for the console; only the account's own devices are told.

**In the apps** (2 to 4 December 2026, merged into each app's `beta`): Koda for iPhone and Mac has removing and renaming devices, key updates with `stale_epoch` handling, `history` with clears, snapshots, device names, recovery from the words, replacing them and deleting the account. Koda for Android binds the client through JNI and has all of that, alongside `likes` and `playlists` written in the same shapes as Koda for iPhone and Mac, and pairing by typed code and by QR code, shown and scanned. Both fill in Koda's own server by default and take any other address (Koda pull request #403, iKoda #17, 4 December 2026). The owner and three beta testers use them against the public server.

**Koda for Android's half of the 7 December batch** (7 and 8 December 2026, Koda pull request #407 into `beta`, not merged; built and compiled, not yet tried on devices): old devices, send to device and the `inbox`, commands held while the connection is down, `handoff_play`, the profile's name, and playlists through the client's `playlists.*`. Then (8 December, in the same pull request) saved albums and YouTube playlists in `likes`, which Koda for Android had kept unshown until then, and Keep offline: the `offline` register and `keep_offline`, with each device downloading for itself. The app-side details are in Koda's `cloud/README.md`.

## Next, in order

1. **The 7 December batch** (the owner's choice, 7 December 2026): what is left of playing across devices, and the library features below, each through the spec, `core/` and `client/` and the server where it needs it, then Koda for Android and Koda for iPhone and Mac. Playing across devices itself is in both apps' `beta` (iKoda pull request #16, Koda pull requests #401 and #402, 4 December 2026), tried by the owner on devices.
   Koda for Android has every item below (Koda pull request #407, above); what each line says is left is Koda for iPhone and Mac's, built in iKoda pull request #21.
   - **Old devices.** The server half is done (below). The apps show when each device last signed in and offer to remove one not seen for 90 days.
   - **Send to device.** `play_item` and `open_item` for songs, albums, playlists and artists, from each app's share and item menus; the `inbox` collection for a device that is not connected, carried out when it next syncs (protocol.md section 5).
   - **Commands while the connection is down.** Kept for up to 10 seconds and sent once it is back; otherwise the controls go back and say the device could not be reached. Never shown as done before the other device says so (Known gaps).
   - **Play Here keeps the play.** The handoff carries the current play's start and heard time, so history keeps one play and Last.fm (a Koda Pro feature) scrobbles it once.
   - **Keep offline everywhere.** Own playlists, saved albums and saved playlists, marked once and downloaded by every device, songs added later included. The protocol half is done (above): the `offline` register in `own_playlists`, and `keep_offline` for saved albums and playlists. Left: Koda for iPhone and Mac's switch and the downloads behind it.
   - **The profile's name** in the `profile` collection. No picture and no blob storage yet (the owner's decision).
   - **Playlists that merge.** The protocol half is done (below): `own_playlists`, merged in `core/`. Left: Koda for iPhone and Mac moves its playlists onto the client's `playlists.*`, converts once and writes only the new form; the owner and the beta testers update both apps together.
   Video stays out (the owner's decision, 7 December 2026): no video in presence and no `video_progress` until it is picked up again.
2. **Phase 3, friends, in the apps**: built in Koda for Android and in Koda for iPhone and Mac (25 December 2026), on the client's `friends.*`. Checked with two copies of the Mac app's code in a room, playing silently against a local server: songs and videos settled 15 to 40 ms apart. Left: the owner tries it on devices, first a room between two phones.
3. **The rest of the first test pass on the public server.** The beta covers pairing, sync and playing across devices. Not yet reported tried on it: recovering a device with the words, restoring a new device from snapshots, removing a device, and pairing Android and iPhone in both directions.
4. **The rest of the collections.** `subscriptions`, `blocklist`, `taste`, `search_history`, `settings`, with the merge types of protocol.md section 4. Each needs the owner's decisions where the apps differ. YouTube accounts are not synced at all (the owner's decision, 4 December 2026): the `youtube_accounts` collection is gone from the spec, `core/` and the server, and each device keeps its own sign-ins.
5. **Koda for Windows.** It binds the same two C functions through P/Invoke; the JSON calls are in `client/README.md`. Its live connection does the WebSocket itself (connect, re-hello before the session ends, backoff, as client/README.md's "Live" says), then presence, "Take it here", remote control and send to device (protocol.md sections 3 and 5).
6. **Billing's admin API** (server.md section 7): setting an account's plan from a billing service, on a separate listen address with a token. Until then the operator sets plans by hand in the console.

## Picking it up on another machine

- **Repos:** this one (`main`) and iKoda (`beta`). Pull both first.
- **Toolchains:** Go (the version in `server/go.mod`) and Rust stable with clippy and rustfmt. On the Windows PC both work in WSL; `client/` and `core/` build and test there as they are. The iPhone and Mac apps build only in iKoda's CI, which checks out this repo's `main` and builds `client/` for each platform, so push here before pushing iKoda when both change.
- **Checks:** the "Build and test" commands in CLAUDE.md, and the end-to-end run: start a server (`cd server && go run ./cmd/koda-cloud` with `KODA_CLOUD_LISTEN=127.0.0.1:8090 KODA_CLOUD_PUBLIC_URL=http://localhost:8090 KODA_CLOUD_DATA_DIR=/tmp/kc`), then `cd client && cargo run --example e2e -- http://localhost:8090`, and `--example friends` with `KODA_CLOUD_PLANS_FREE_ROOM_SIZE=3` set for the server.
- **Testing on devices:** the apps take any `https://` server address in Settings → Koda Cloud. A test server needs a public https address: any tunnel or TLS proxy in front of the server's loopback port gives one, with `trusted_proxies` naming it and `public_url` set to its address.

## Later

- **Phase 4, extras:** new-upload alerts, the web view, moving servers.
- **An independent audit** of `core/` and the protocol before the first stable release (security.md section 12).

## Known gaps

Things noticed and not yet fixed, so they are not lost:

- The client's request bodies and response readers live in `client/`, not `core/`; they move into `core/` if a binding other than the C ABI ever needs them.
- A playlist changed in `playlists` by a build from before `own_playlists`, after an updated device converted it, is not converted again: updated devices do not see that change.
- The client puts every applied feed in each op's `seen`, not only when changed (data.md allows sending them more often than needed).
- `pairing.json` starts its pairing at genesis; a vector for a pairing right after an AIK hand-over (the review's point on `A`) is not written yet.
- A device's key updates are kept on the server while it is active, one per removal or rotation since it joined; nothing lets a device say it has taken them, so they are never dropped earlier.
- Whether a song a friend sent was seen is kept on each device, not synced.
- `room_size` counts member devices, one for each person in it; the default free plan has 2, so a third friend is told the room is full. A server for more sets it higher.
- After a pause for the whole room, a member can start up to half a second off and take about 15 seconds to close that at 3%. A song or video that was slow to load can start up to 2 seconds off and take about a minute, unless its app asks for `leads`: then the client aims ahead by the shorter of the device's last two starts, so from the third on only what differs is left to close. Seeking sooner would be quicker, and heard: the owner chose fewer jumps (25 December 2026).
- An invite link is `koda-cloud://`, which many chat apps don't make tappable: the apps send it with a line saying to copy and paste it. A page over `https` that opens the app would end that.
- A shared playlist whose owner has only devices that never held it (the one that made it was removed before it could add the others) cannot be recovered by the owner; a member still has a copy, but nothing asks them for it.
- A friend's newly added device is let into activity and playlists when one of the owner's devices is next open; until then it sees nothing of them.
- Someone who unfriends or blocks the owner of a room they are in leaves it, but two members of someone else's room who block each other both stay.
- `client/` holds a snapshot whole in memory while it uploads or restores it, up to 64 MB.
- A database restored from a backup knows nothing of what devices pushed after the copy was made: each of those devices gets `sequence_conflict` on its next push, and the apps do not recover from it by themselves yet.
- How long backups are kept is not in `/v1/status` or on any status page yet, though security.md section 11 says it is stated there.
- The live hub is in one process's memory: a server cannot run as more than one instance. An account deleted from the operator's console, which is another process, keeps its live connections until their sessions end (at most an hour); deletion through the API ends them at once.
- `sync_hint` follows every accepted push, including one of retries only, because the push does not report whether it stored anything new. `Hello.sync_cursor` is unused.
- Live connections are not in the metrics yet.
- Behind a proxy that answers a WebSocket close itself, the server hears of it late (10 seconds, measured on the public server), and the device looks online to the account's others until then. A frame that says goodbye before the close would end that.
- A self message refused because the receiver's chain is behind is dropped, not kept for after the chain is fetched; a presence repeats, but a command sent at that moment is lost.
- A command given while an app's live connection is down or reconnecting is not sent and not kept. Koda for iPhone and Mac still shows it as done (the new volume, play or pause) until the other device's next presence, up to 30 seconds later. Koda for Android holds it for 10 seconds and shows it pending (Koda pull request #407, not merged yet). Koda for iPhone also closes the connection whenever it leaves the active scene phase while not playing, including for Control Center, which empties its device list until it reconnects.
- The console reads plans and the registration mode from its own configuration, not the server's; when they differ it shows and sets limits the apps do not see. It does not measure a SQLite database's size, and its activity counts only the ops still stored (compaction removes older ones).
- Each collection's merge rules but `own_playlists`' exist only in collections.md and in the apps; `core/` has no shared implementation of them yet.
- With a long `janitor_interval`, an unfinished snapshot past its hour keeps counting against its account's sync storage until the account next acknowledges or the janitor runs, so a push in that window can be refused `sync_bytes` that a fresh compaction would allow. Pushes do not compact first.
- Any request but `/ping` counts as traffic for the janitor, `/v1/status` included, so a monitor polling `/v1/status` keeps the janitor running (that endpoint wakes the database itself anyway). Monitors should call `/ping`.
- Both apps fill in the public server's second address as the default since their 20 December release; the server accepts it only through `public_url_aliases`. The apps' default goes back to the main address in their next release.
- `server/Dockerfile` does not stamp the version, so a container's `/v1/status` reports `commit: "unknown"`.
- `client/examples/` speak plain HTTP only; against an https server it needs a local relay in front.
- Step 2's collections need the owner's decisions: subscriptions and the blocklist exist only in Koda for Android (Koda for iPhone and Mac's "Not interested" is a different thing), which settings sync and what `taste` holds. `video_progress` and `search_history` have the same shape in both apps.
