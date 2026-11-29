# Roadmap

Where the work stands and what comes next, in order. [features.md](features.md) says what each phase does for a person; this file tracks the engineering. It is updated with every step.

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
- Writing chain links: genesis, `add_device` (with the new device's entry and binding), `rename_device`, `rotate_epoch`, and `remove_device` with the AIK hand-over (`chain`). Each written link is checked by the verifier before it is returned, and the valid chain of `chain_links.json` is written again byte for byte.

## Next, in order

1. **The client-side specs still missing.** Each is fixed in `spec/v1/` with vectors before it is built:
   - Recovery: deriving RSK and RXK from the 24 words, the word list and checksum, and the recovery bundle's contents and signature (recovery.md says these are "fixed with `core/`").
   - Key updates: how a removal or rotation delivers the new ARK (and, for a removal, the new AIK) sealed to each remaining device's DXK (security.md section 9), and where devices fetch them. Pairing's step 5 relies on these when the account moved during a pairing; until they exist, `NewDevice` refuses such a chain and the person starts again. This is a new server endpoint as well.
   - Device labels: how `sealed_label` is encrypted under an account key.
2. **The collections: what a change looks like, and how changes merge.** Each collection's `change` and snapshot `body` encoding (data.md leaves them opaque) and its merge type (protocol.md section 4). This is the largest step and the first that depends on the apps: it starts from how Koda for Android stores each thing today (its backup format is the reference), and needs the owner's decisions where the apps differ. The `inbox` collection that protocol.md mentions for send-to-device is not in sync.md's list yet; it is added here or protocol.md is changed.
3. **Bindings for the apps.** UniFFI for Swift first (Koda for iPhone and Mac), then Kotlin, then C# through a C ABI. A small API: create an account, pair, sync now, list and remove devices, recover. Network calls stay in the apps; `core/` builds and checks what they send and receive.
4. **Integration tests.** The real server binary driven by `core/` clients in CI: create an account, pair a second device, sync both ways, remove a device, recover (server.md, "Testing").

At step 3 the iOS app can start using Koda Cloud.

## Later

- **Phase 2, playing across devices:** the live connection, presence, handoff, remote control (protocol.md sections 3 and 5).
- **Phase 3, friends:** invites, MLS groups, rooms, shared playlists.
- **Phase 4, extras:** new-upload alerts, the web view, moving servers.
- **An independent audit** of `core/` and the protocol before the first stable release (security.md section 12).

## Known gaps

Things noticed and not yet fixed, so they are not lost:

- protocol.md's `inbox` collection is not in sync.md's collection list (step 2).
- `pairing.json` starts its pairing at genesis; a vector for a pairing right after an AIK hand-over (the review's point on `A`) is not written yet.
