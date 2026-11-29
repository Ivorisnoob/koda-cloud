# CLAUDE.md

Guidance for working in Koda Cloud. Read `docs/security.md` before changing anything that touches keys, ids, envelopes, endpoints or logs; read `docs/protocol.md` before changing anything on the wire.

## What this is

The sync, handoff and friends service for the Koda family: Koda for Android (`Ivorisnoob/Koda`, the reference app), Koda for iPhone and Mac (`Ivorisnoob/iKoda`) and Koda for Windows (`Ivorisnoob/koda-windows`). Open source; anyone can run a server. Status: the server's Phase 1 (device chain, authentication, pairing, sync, snapshots, recovery, deletion) is built; `core/` is started (signatures, strict decoding, chain verification and writing, ops and snapshots, pairing values and the pairing state machines); friends, MLS delivery and the live connection are not.

- `server/` - Go. Stores ciphertext, verifies device signatures, orders messages, enforces limits.
- `core/` - Rust. The client side of the protocol for every app (crypto, MLS, sync log, merge types).
- `client/` - Rust. What the apps link: account state, the API's bodies, pairing and sync, behind a C ABI taking JSON (`koda_call`, `koda_free`). `cargo run --example e2e -- <server>` drives a real server through it.
- `proto/` - Protobuf schema. `spec/` - versioned protocol text and test vectors; `spec/` wins over `docs/`.

## Invariants

Breaking one is a bug even when tests pass.

1. **The server never decrypts.** No server package imports an AEAD for data, `core/`, or anything that could. It verifies signatures for authentication only.
2. **Only an AIK-signed chain link adds a device.** Nothing on the server path may admit a device key that is not in a verified chain.
3. **No YouTube credentials, anywhere.** `youtube_accounts` has name, channel id, handle, picture URL, brand flag - and decoders reject unknown fields there. Never add a cookie, token or password field to any message.
4. **No media through the server.** Rooms and handoff carry ids and positions, never audio or video.
5. **Limits live in server configuration.** Apps and `core/` never check a plan; they read what `GET /v1/account` answers. No feature is compiled out by plan.
6. **Nothing secret in logs.** No bodies, ciphertext, tokens, invite secrets, mailbox codes or IP addresses; account ids only at debug level.
7. **Every size, count and depth is bounded before allocation**, and every decoder has a fuzz test.
8. **Signed data is verified as received bytes**, never re-encoded and then checked.
9. **Fields are only added.** A removed protobuf field's number is reserved forever; the major version is in the path.
10. **One crypto suite per protocol version**, no negotiation, no fallback.
11. **Losing a plan never deletes data.** Over-limit devices go read-only.

## Rules

- **A change to the wire or to security updates `docs/security.md` or `docs/protocol.md`, and `spec/`, in the same change.** If a guarantee in `security.md` would get weaker, stop and ask.
- **Keep hosting out of the docs.** Where a server runs is the operator's choice; nothing here names a provider or a plan's price.
- **Standard library first** in Go. A new dependency needs a reason in its commit.
- **All database access through sqlc-generated queries.** No string-built SQL.
- **Constant-time comparison** (`crypto/subtle`) for every secret, token and hash.
- **Error codes are API.** Add new ones; never repurpose or rename one.
- **Name only the Koda apps listed in the README.** A platform joins the docs when the owner announces it.
- **No emojis** in code, comments, docs or logs.
- **Commits and pushes are the owner's call.** Leave work uncommitted until asked.
- **`docs/roadmap.md` tracks what is done and what is next.** Update it in the same change as each step, and add anything noticed and not fixed to its known gaps.

## Scratch work

- **One-time scripts go in `.scratch/`** at the repo root (gitignored), written with the file-writing tool and then run by path: `python3 .scratch/edit_docs.py`. Never pass a multi-line script inline through a shell heredoc or `-c`; quoting in the shell wrapper breaks on them and the call has to be redone.
- Prefer the file-editing tool for edits to tracked files; use a scratch script only for edits across many files at once.
- Scratch files are throwaway: never reference them from tracked files or commit them.

## Build and test

```sh
cd server && go vet ./... && CGO_ENABLED=1 go test -race ./...
cd tools && go tool govulncheck -C ../server ./...     # build tools are pinned in tools/go.mod
cd core && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo audit
cd spec/gen && go vet ./... && go test ./...           # vectors the server cannot make
cd client && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

Regenerating code (`buf`, `sqlc`) and the test vectors: see `server/README.md`.
