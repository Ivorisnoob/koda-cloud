# koda-core

The client side of the Koda Cloud protocol, shared by every Koda app. It follows `spec/v1/`; every value it computes is checked against `spec/vectors/v1/` in its tests.

| Module | What it does | Spec |
|---|---|---|
| `pb` | Strict decoding of signed and encrypted messages, and the deterministic encoder | encoding.md |
| `sig` | The Ed25519 and X25519 profile and every signing context | signatures.md |
| `auth` | The server identity and the messages devices sign to the server | auth.md, recovery.md |
| `chain` | The device chain verified from genesis, and the devices, AIKs and epochs it builds; writing every kind of link, each checked by the verifier before it is returned | chain.md |
| `data` | Ops and snapshots: plaintext, signatures, envelopes, and the receiving checks; opening a device's own waiting op to write it again under a new epoch | data.md |
| `live` | Self messages between an account's devices: presence, handoff and commands, `PK(e)`, the envelope, counters, and the receiving checks | live.md |
| `recovery` | The recovery key and its 24 words, RSK and RXK, and the recovery bundle sealed and opened | recovery.md |
| `label` | Device names and platforms: sealed under the epoch's label key, padded to one size, opened and checked | chain.md, "Labels" |
| `keys` | Key updates: sealing a new epoch's ARK, and a removal's new AIK, to each device active after the link; opening and checking them; taking a device's secrets up to the chain's epoch and AIK | keys.md |
| `pairing` | The pairing exchange's values: commitment, digits, pairing key, tags, sealed secrets, its messages, and the chain checks on both sides; `NewDevice` and `ExistingDevice` run the exchange step by step and keep its rules | pairing.md |
| `playlists` | The listener's own playlists: registers per field and song, the song list as a Fugue tree read without recursion, the changes that make a playlist read as the device has it, the conversion of `playlists`, snapshots | collections.md, "`own_playlists`" |

Not yet here: the merge types of the other collections, and the bindings to Kotlin, Swift and C#.

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo audit
```

`tests/vectors.rs` checks the vectors; `tests/robustness.rs` feeds mutated inputs to every decoder and receiver, which must refuse them without panicking.
