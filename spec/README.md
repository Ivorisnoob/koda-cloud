# Koda Cloud protocol specification

The versioned, normative description of the protocol between the Koda apps and a Koda Cloud server. Where this directory and `docs/` disagree, this directory wins; `docs/protocol.md` and `docs/security.md` are the readable outline it is written from.

| Path | What it fixes |
|---|---|
| [v1/encoding.md](v1/encoding.md) | Protobuf on the wire, ids, errors, and the strict decoding of signed payloads |
| [v1/signatures.md](v1/signatures.md) | The Ed25519 and X25519 profile and every signing context |
| [v1/chain.md](v1/chain.md) | Device chain links: format, hash, and verification rules |
| [v1/auth.md](v1/auth.md) | Challenges, the session signature, and session tokens |
| [v1/keys.md](v1/keys.md) | Key updates: a new epoch's ARK, and a removal's new AIK, sealed to each remaining device |
| [v1/recovery.md](v1/recovery.md) | Recovery with the 24 words, replacing them, and deleting an account |
| [v1/sync.md](v1/sync.md) | The sync log: feeds, pushes, pulls, cursors and acknowledgements |
| [v1/data.md](v1/data.md) | What ops and snapshots hold, how they are signed, and their encryption envelope |
| [v1/pairing.md](v1/pairing.md) | Pairing: the server's mailboxes, and the exchange the devices run through them |
| [vectors/](vectors/) | Test vectors every client and the server run in CI |
| [gen/](gen/) | The generator of the vectors the server cannot make (pairing, ops and snapshots, key updates) |

The schema is in `proto/koda/cloud/v1/`. A client that passes every vector in `vectors/v1/` produces and accepts the same bytes as the server.

A change to anything here is a change to the protocol: it updates `docs/protocol.md` or `docs/security.md` in the same change, and fields are only ever added.
