# Koda Cloud

**One Koda, every device.** Koda Cloud keeps your Koda profile in step across Android, iPhone, Mac and Windows: your listening history, likes, playlists, subscriptions and taste, what is playing where, and the friends you listen with.

It is end-to-end encrypted. Your devices encrypt everything before it leaves them, so the server - whoever runs it - stores and forwards data it cannot read. It is open source, and anyone can run their own.

[![CI](https://github.com/Ivorisnoob/koda-cloud/actions/workflows/ci.yml/badge.svg)](https://github.com/Ivorisnoob/koda-cloud/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/server-Go-00ADD8.svg)](server/)

> [!WARNING]
> **Koda Cloud is not ready for real use yet.** Koda for iPhone and Mac connects to it for testing, recovery and removing devices are not built in the apps, and the security design has open questions still being settled. Run it to read, test or help build it - not to hold anyone's data. This notice goes when the first release is.

## What it will do

- **Your library on every device.** History, likes, saved and your own playlists, subscriptions, "Don't recommend", taste setup, video progress and settings, merged rather than overwritten, and working offline.
- **Playing across devices.** See what is playing on each device, move playback to this one at the exact second with the whole queue, and use any device as a remote for another.
- **Friends and listening together.** Share what you are playing with the friends you choose, and start a room where everyone hears the same song at the same second on their own device.
- **Restore points**, so a bad import or a deleted playlist can be undone.

The full list, in the order it will be built: [docs/features.md](docs/features.md).

## Koda's server

Koda runs its own server at **`https://koda-cloud.ivorisnoob.lol`**. The Koda apps fill it in as the server address, and anyone can type another, their own included. Its address never changes: the address is part of every account's identity ([spec/v1/auth.md](spec/v1/auth.md)), so devices signed in there could not sign in at any other.

## Principles

1. **The server cannot read your data.** Not your history, not your playlists, not what you are playing, not what your friends say in a room. It sees only what it needs to route messages, and [docs/security.md](docs/security.md) lists exactly what that is.
2. **Your devices are the source of truth.** Every Koda app keeps working offline and without an account. Koda Cloud passes changes between devices; losing the server never loses your library.
3. **Only your own devices can add a device.** A new device is admitted by one you already have, by scanning a code. The server cannot add one, even if it is compromised.
4. **No YouTube credentials, ever.** The protocol has no field that could carry them.
5. **No media.** Songs and videos are never stored on or streamed through the server. Each device fetches its own.
6. **Limits are server configuration, not app code.** Every feature is in the open-source apps and server. A server operator decides its own limits; someone running their own server can set them all to unlimited.

## Status

| Part | State |
|---|---|
| Server foundation: configuration, HTTP, storage (SQLite and PostgreSQL), rate limits, health and status | Built |
| Accounts, the signed device chain, device sign-in | Built, with a written spec and test vectors |
| Pairing: the server's mailboxes and the exchange the devices run through them | Built, with a written spec and test vectors |
| The sync log: pushing, pulling and acknowledging encrypted ops | Built, with a written spec; the op and snapshot format has its spec and test vectors |
| Snapshots, restore points and compaction | Built, with a written spec |
| Recovery with the 24 words, replacing them, account deletion | Built, with a written spec and test vectors |
| The live connection: presence, remote control and handoff between your devices | Built, with a written spec and test vectors |
| Friends: usernames, invites, activity, rooms, shared playlists and blends | Built, with a written spec and test vectors, and run end to end in CI |
| Admin API | Later |
| `core/`, the shared client library the apps will use | Started: signatures, strict decoding, verifying and writing the chain, the op and snapshot format, pairing as a state machine for each device, and recovery keys, checked against every test vector, and the merge of own playlists. Next steps: [docs/roadmap.md](docs/roadmap.md) |
| `client/`, what the apps link: account state, the API's bodies, pairing and sync behind a C ABI | Built, and run end to end against the server in CI |
| Koda apps connecting to it | Koda for Android, iPhone and Mac, for testing: library sync and playing across devices |

## Try the server

You need Go (the version in [`server/go.mod`](server/go.mod)). Generated code is checked in, so nothing else is required to build.

```sh
cd server
go run ./cmd/koda-cloud            # listens on 127.0.0.1:8080, SQLite in ./data
curl http://127.0.0.1:8080/ping
curl http://127.0.0.1:8080/v1/status
```

Configuration, tests and code generation: [server/README.md](server/README.md). A commented example config: [server/koda-cloud.example.yaml](server/koda-cloud.example.yaml).

## Documents

| Document | What it covers |
|---|---|
| [docs/features.md](docs/features.md) | Everything Koda Cloud does, in the order it will be built, and what is limited by plan |
| [docs/security.md](docs/security.md) | Threat model, key hierarchy, cryptography, pairing, recovery, what the server can and cannot see |
| [docs/protocol.md](docs/protocol.md) | Wire format, the HTTP and WebSocket API, sync, merging, presence, handoff and rooms |
| [docs/roadmap.md](docs/roadmap.md) | What is built, what comes next in order, and known gaps |
| [docs/server.md](docs/server.md) | The Go server: layout, storage, configuration, limits, health endpoints, hardening and release |
| [spec/](spec/) | The normative protocol text and test vectors. Where it differs from `docs/`, `spec/` wins |

## Repository layout

| Path | Language | Role |
|---|---|---|
| `server/` | Go | Accounts, device registry, encrypted sync log, blob store, pairing mailboxes, the live connection, room message ordering. Never holds a decryption key. |
| `core/` | Rust | The client side of the protocol, shared by every app: cryptography, MLS, sync log, merging, codecs. Started. |
| `client/` | Rust | What the apps link: one device's account, the API's bodies, pairing and sync, as a static library with a two-function C ABI that takes JSON, so every app encrypts and merges the same way. |
| `proto/` | Protobuf | The wire schema both sides are generated from. |
| `spec/` | Markdown | Versioned protocol documents and test vectors. Any client that passes the vectors interoperates. |
| `tools/` | Go | Pinned versions of the build tools (`buf`, `sqlc`, `govulncheck`). |
| `backup/` | Shell | A GitHub action that saves an encrypted, checked copy of a server's PostgreSQL database every day, and the script that restores one. |

The apps stay in their own repositories: [Koda for Android](https://github.com/Ivorisnoob/Koda), [Koda for iPhone and Mac](https://github.com/Ivorisnoob/iKoda) and [Koda for Windows](https://github.com/Ivorisnoob/koda-windows).

## Contributing

Ideas, questions and reviews of the design are welcome now - the security and protocol documents especially. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

Found a security problem? Please do not open an issue; see [SECURITY.md](SECURITY.md).

Questions and chat: the [Koda Telegram community](https://t.me/ivorisnoob_chat), shared by every Koda app.

## License

Koda Cloud is free software under the [GNU General Public License v3.0](LICENSE). You may run, study, change and share it; if you distribute a changed version, its source goes with it under the same license.

Koda is an independent project and is not affiliated with Google or YouTube.
