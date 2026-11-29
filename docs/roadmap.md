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

**Collections, first draft** (spec/v1/collections.md): `likes` and `playlists` as last-writer-wins registers per item, the encoding Koda for iPhone and Mac sends.

**The server as a container** (`server/Dockerfile`, built in CI).

## Next, in order

1. **Key updates, and removing a device.** Specify in `spec/v1/` (with vectors from `spec/gen`) how a `remove_device` or `rotate_epoch` delivers the new epoch's ARK (and, for a removal, the new AIK) sealed with HPKE to each remaining device's DXK (security.md section 9), and the server endpoint that stores them and hands each device its own. Then in `client/`: write the removal (`Chain::write_remove_device` exists) with the re-sealed recovery bundle of the new head, fetch and open key updates, re-seal pending ops after `stale_epoch`. Then pairing's step 5 can take an account that moved during the pairing instead of refusing it. Apps: a Remove button in the device list.
2. **History sync.** protocol.md section 4: a grow-only map keyed by play id, `heard_ms` merging as the maximum, a tombstone op for clearing a range. Write it into collections.md, decide the play id with Koda for Android's backup as the reference (iKoda's `PlayEvent` has an id), then map it in the apps. History is the first collection big enough to need snapshots: build snapshots in `client/` (core has `write_snapshot`/`receive_snapshot`; sync.md has the endpoints) so a new device restores state instead of reading every op, and so compaction frees space.
3. **Device names.** Specify how `sealed_label` is encrypted under an account key; `client/` writes a `rename_device` after joining (`Chain::write_rename_device` exists) and shows names in the device list.
4. **Recovery in the apps.** The words, RSK, RXK and the bundle are built and specified (recovery.md, "Keys"); add their vectors, then the flow: words → challenge → bundle → grant → chain → `add_device` → sign in → `rotate_epoch`. Also replacing the recovery key and deleting the account.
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
