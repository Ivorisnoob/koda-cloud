# koda-core

The client side of the Koda Cloud protocol, shared by every Koda app. It follows `spec/v1/`; every value it computes is checked against `spec/vectors/v1/` in its tests.

| Module | What it does | Spec |
|---|---|---|
| `pb` | Strict decoding of signed and encrypted messages, and the deterministic encoder | encoding.md |
| `sig` | The Ed25519 and X25519 profile and every signing context | signatures.md |
| `auth` | The server identity and the messages devices sign to the server | auth.md, recovery.md |
| `data` | Ops and snapshots: plaintext, signatures, envelopes, and the receiving checks | data.md |
| `pairing` | The pairing exchange's values: commitment, digits, pairing key, tags, sealed secrets, and its messages | pairing.md |

Not yet here: verifying the device chain, the pairing steps as a state machine, the merge types of each collection, and the bindings to Kotlin, Swift and C#.

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo audit
```

`tests/vectors.rs` checks the vectors; `tests/robustness.rs` feeds mutated inputs to every decoder and receiver, which must refuse them without panicking.
