# CLAUDE.md

The rulebook for working in Koda Cloud, for people and coding agents alike. Read `docs/security.md` before changing anything that touches keys, ids, envelopes, endpoints or logs, and `docs/protocol.md` before changing anything on the wire.

## What this is

The sync, handoff and friends service for the Koda family: Koda for Android (`Ivorisnoob/Koda`, the reference app), Koda for iPhone and Mac (`Ivorisnoob/iKoda`) and Koda for Windows (`Ivorisnoob/koda-windows`). Open source; anyone can run a server. What is built and what is next is in `docs/roadmap.md`; check it rather than assuming from memory.

- `server/` - Go. Stores ciphertext, verifies device signatures, orders messages, routes live frames, enforces limits.
- `core/` - Rust. The client side of the protocol for every app (crypto, MLS, sync log, merge types, live self messages).
- `client/` - Rust. What the apps link: account state, the API's bodies, pairing, sync and live frames, behind a C ABI taking JSON (`koda_call`, `koda_free`). `cargo run --example e2e -- <server>` drives a real server through it, and `--example friends` does the same for friends.
- `backup/` - Shell. Encrypted daily copies of a server's PostgreSQL database and restoring them. An operator's private repository runs it pinned to a commit.
- `proto/` - Protobuf schema. `spec/` - versioned protocol text and test vectors; `spec/` wins over `docs/`.

**The client is an API the apps build against.** The CI of Koda for Android and of iKoda builds it from this repository's `main` on every run, and Koda for Windows pins a commit in `scripts/build-cloud-client.ps1` and its `build.yml`. Change a `koda_call` method or its JSON only by adding; a rename or removal breaks an app's build or, worse, its users' sync.

## Invariants

Breaking one is a bug even when tests pass.

1. **The server never decrypts.** No server package imports an AEAD for data, `core/`, or anything that could. It verifies signatures for authentication only.
2. **Only an AIK-signed chain link adds a device.** Nothing on the server path may admit a device key that is not in a verified chain.
3. **No YouTube credentials, anywhere.** Nothing about a person's YouTube accounts is synced; no collection holds them. Never add a cookie, token or password field to any message.
4. **No media through the server.** Rooms and handoff carry ids and positions, never audio or video.
5. **Limits live in server configuration.** Apps and `core/` never check a plan; they read what `GET /v1/account` answers. No feature is compiled out by plan.
6. **Nothing secret in logs.** No bodies, ciphertext, tokens, invite secrets, mailbox codes or IP addresses; account ids only at debug level.
7. **Every size, count and depth is bounded before allocation**, and every decoder has a fuzz test.
8. **Signed data is verified as received bytes**, never re-encoded and then checked.
9. **Fields are only added.** A removed protobuf field's number is reserved forever; the major version is in the path.
10. **One crypto suite per protocol version**, no negotiation, no fallback.
11. **Losing a plan never deletes data.** Over-limit devices go read-only.

## Working rules

- **A change to the wire or to security updates `docs/security.md` or `docs/protocol.md`, `spec/` and the test vectors in the same change.** If a guarantee in `security.md` would get weaker, stop and ask.
- **`docs/roadmap.md` tracks what is done and what is next.** Update it in the same change as each step, and add anything noticed and not fixed to its known gaps.
- **Standard library first** in Go. A new dependency needs a reason in its commit.
- **All database access through sqlc-generated queries**, written for both SQLite and PostgreSQL. No string-built SQL.
- **Constant-time comparison** (`crypto/subtle`) for every secret, token and hash.
- **Error codes are API.** Add new ones; never repurpose or rename one.
- **Keep hosting out of the docs.** Where a server runs is the operator's choice; nothing here names a provider or a plan's price.
- **Name only the Koda apps listed in the README.** A platform joins the docs when the owner announces it.
- **No emojis** in code, comments, docs or logs.
- **Do what was asked.** If you notice other work worth doing, add it to the roadmap's known gaps or list it at the end of your report, and leave it alone.

## Commits, branches and secrets

- **Commits and pushes are the owner's call.** Leave work uncommitted until asked.
- This repository has no `beta` branch: pull requests target `main`. Keep each to one change. Merge only when CI is green and there are no conflicts, and only when the owner says so; remember that the Android and iPhone builds pick up `main` as soon as it lands.
- Commit subjects are imperative, 72 characters or fewer, naming what changed for someone reading `git log` later, with a body when the reason isn't obvious.
- **Never commit secrets:** server signing or admin keys, a filled-in config (only `koda-cloud.example.yaml` is tracked), database files, tokens, or anything from a real account. Test values that are plainly throwaway (CI's local Postgres) are fine.

## Build and test

```sh
cd server && go vet ./... && CGO_ENABLED=1 go test -race ./...
cd tools && go tool govulncheck -C ../server ./...     # build tools are pinned in tools/go.mod
cd core && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo audit
cd spec/gen && go vet ./... && go test ./...           # vectors the server cannot make
cd client && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

- Run the checks for the part you changed once, and every part a change reaches (a wire change reaches all of them) once at the end. Don't re-run passing tests or benchmark unless asked. For anything touching keys, signatures, the chain or a migration, check as much as you need to.
- `-race` needs a C compiler. The store tests also run against PostgreSQL when `KODA_CLOUD_TEST_DATABASE_URL` is set (`server/README.md`), as CI does.
- Regenerating code (`buf`, `sqlc`) and the test vectors: `server/README.md`.

## Scratch work

- One-time scripts go in `.scratch/` at the repository root (gitignored). Write them with the file-writing tool and run them by path (`python3 .scratch/edit_docs.py`) rather than passing a multi-line script inline through a heredoc or `-c`, where shell quoting breaks them.
- Edit tracked files with the file-editing tool; use a scratch script only for edits across many files at once.
- Scratch files are throwaway: never reference them from tracked files or commit them.
