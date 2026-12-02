# Roadmap

Where the work stands and what comes next, in order. [features.md](features.md) says what each phase does for a person; this file tracks the engineering. It is updated with every step.

## Where it stands (30 November 2026)

Koda Cloud works end to end for one thing: keeping a profile's likes, saved music and own playlists the same on several devices. Koda for iPhone and Mac links `client/` (iKoda `Koda/Cloud`, `CloudFFI/`, and its `docs/cloud.md` for the app side): you create an account on one device, add another by scanning a QR code and comparing six digits, and the libraries merge and stay merged. CI here runs that whole flow against a real server on every push. Nothing is released; the only server so far was a test one on the owner's Mac behind a temporary tunnel (its address changes on every start, and accounts belong to the address they were made on).

The next three steps, in order, are below under "Next": key updates (so a device can be removed), history sync, then device names and recovery in the apps.

## Done

**Server, Phase 1** (Go, `server/`), each with its spec in `spec/v1/`:

- Configuration, HTTP, storage on SQLite and PostgreSQL (both tested in CI), rate limits, health and status.
- Accounts and the signed device chain; device sign-in (auth.md, chain.md).
- Pairing mailboxes and the exchange the devices run through them (pairing.md), after two outside reviews.
- The sync log: push, pull, acknowledge; snapshots in parts, restore points, compaction; sync storage limits (sync.md).
- Recovery with the 24 words, replacing them, deleting the account (recovery.md).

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

**The server as a container** (`server/Dockerfile`, built in CI).

## Next, in order

1. **Removing a device in the apps.** `client/` has it (above); the apps need a Remove button in the device list that calls `account.remove_device`, fetching key updates after every chain fetch, and handling `stale_epoch` with `account.push_stale`.
2. **History and snapshots in the apps.** Map each app's plays onto `history` (Koda for iPhone and Mac keys its `PlayEvent`s by song and start time, not by `PlayEvent.id`), write snapshots when `account.snapshot_due` says, and restore them on a new device before pulling.
3. **Device names in the apps.** Pass the device's name and platform to `account.create`, call `account.rename` for itself after pairing installs, offer renaming in the device list, and show `name` there.
4. **Recovery in the apps.** Screens for typing the 24 words (`recovery.*`), for replacing them (`account.replace_recovery`), and for deleting the account (`account.delete`); after a recovery, ask the person to remove the devices they lost.
5. **The rest of the collections.** `subscriptions`, `blocklist`, `taste`, `video_progress`, `search_history`, `settings`, `profile`, `youtube_accounts`, with the merge types of protocol.md section 4, and `playlists` moved to per-field registers and a Fugue song list. Each needs the owner's decisions where the apps differ.
6. **The other apps.** Koda for Android (JNI) and Koda for Windows (P/Invoke) bind the same two C functions; their JSON calls are in `client/README.md`.
7. **A real server.** Hosting is the owner's choice and stays out of these docs. `server/Dockerfile` or the binary behind TLS (server.md, "Running it"); the public URL must never change once devices have signed in.

## Picking it up on another machine

- **Repos:** this one (`main`) and iKoda (`beta`). Pull both first.
- **Toolchains:** Go (the version in `server/go.mod`) and Rust stable with clippy and rustfmt. On the Windows PC both work in WSL; `client/` and `core/` build and test there as they are. The iPhone and Mac apps build only in iKoda's CI, which checks out this repo's `main` and builds `client/` for each platform, so push here before pushing iKoda when both change.
- **Checks:** the "Build and test" commands in CLAUDE.md, and the end-to-end run: start a server (`cd server && go run ./cmd/koda-cloud` with `KODA_CLOUD_LISTEN=127.0.0.1:8090 KODA_CLOUD_PUBLIC_URL=http://localhost:8090 KODA_CLOUD_DATA_DIR=/tmp/kc`), then `cd client && cargo run --example e2e -- http://localhost:8090`.
- **Testing on devices:** the apps take any `https://` server address in Settings → Koda Cloud. A test server needs a public https address: any tunnel or TLS proxy in front of the server's loopback port gives one, with `trusted_proxies` naming it and `public_url` set to its address.

## Later

- **Phase 2, playing across devices:** the live connection, presence, handoff, remote control (protocol.md sections 3 and 5).
- **Phase 3, friends:** invites, MLS groups, rooms, shared playlists.
- **Phase 4, extras:** new-upload alerts, the web view, moving servers.
- **An independent audit** of `core/` and the protocol before the first stable release (security.md section 12).

## Known gaps

Things noticed and not yet fixed, so they are not lost:

- protocol.md's `inbox` collection is not in sync.md's collection list (step 5).
- The client's request bodies and response readers live in `client/`, not `core/`; they move into `core/` if a binding other than the C ABI ever needs them.
- collections.md's `playlists` is one register per playlist, not protocol.md's per-field registers and Fugue list: concurrent edits of one playlist keep only the later.
- The client puts every applied feed in each op's `seen`, not only when changed (data.md allows sending them more often than needed).
- `pairing.json` starts its pairing at genesis; a vector for a pairing right after an AIK hand-over (the review's point on `A`) is not written yet.
- A device's key updates are kept on the server while it is active, one per removal or rotation since it joined; nothing lets a device say it has taken them, so they are never dropped earlier.
- A removal does not yet rotate presence or MLS memberships (security.md section 9, step 2): neither is built.
- `client/` holds a snapshot whole in memory while it uploads or restores it, up to 64 MB.
- Each collection's merge rules exist only in collections.md and in the apps; `core/` has no shared implementation of them yet.
- Step 5's collections need the owner's decisions: subscriptions and the blocklist exist only in Koda for Android (Koda for iPhone and Mac's "Not interested" is a different thing), which settings sync, what `taste` and `profile` hold, and whether `playlists` moves to per-field registers and a Fugue song list now. `video_progress` and `search_history` have the same shape in both apps.
