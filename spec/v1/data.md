# v1 ops and snapshots

What is inside an op's and a snapshot's ciphertext (security.md section 6): the plaintext, its signature, and the encryption envelope. The server stores these envelopes as opaque bytes (sync.md) and never decrypts, decodes or checks anything in this file; devices do all of it.

Messages are in `proto/koda/cloud/v1/data.proto`; vectors in [`vectors/v1/data.json`](../vectors/v1/data.json). Each collection's `change` and snapshot body encodings are fixed with its merge rules in `core/`, and added here before any app syncs; to this file they are opaque bytes.

## Notation

- `||` is concatenation, `u8(x)`, `u32(x)`, `u64(x)` are big-endian unsigned integers of 1, 4 and 8 bytes, and `ctx(c)` is the ASCII string `c` followed by one `0x00` byte, used only where written.
- `H(x)` is SHA-256. `HKDF(ikm, salt, info, L)` is HKDF-SHA-256 (RFC 5869) with `info` the ASCII label alone.
- `AEAD` is XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha, as libsodium and RustCrypto implement it): 32-byte key, 24-byte nonce, 16-byte tag.
- `coll` is a collection name (sync.md), `ac` the 16-byte account id, `dev` the writer's 16-byte device id, `e` the key epoch.
- `ARK_e` is the epoch's account root key (security.md section 3).

## Keys

```
CK(e, coll) = HKDF(ARK_e, ac || u64(e), "koda-cloud/v1/collection-key/" || coll, 32)
```

One key per epoch and collection, used for both ops and snapshots of that collection. A snapshot derives its own key from it (below).

## Ops

### Plaintext

An op's plaintext is a serialized `SignedOp`: `payload`, a serialized `OpPayload`, and `signature`, the writer's DSK signature over `payload` with context `koda-cloud/v1/op` (signatures.md). The op's **hash** is

```
op_hash = H(ctx("koda-cloud/v1/op-hash") || payload)
```

over the payload as received. `OpPayload`:

| Field | Meaning |
|---|---|
| `account_id`, `device_id`, `collection`, `seq`, `epoch` | The same values as the envelope's (sync.md) |
| `prev_hash` | The `op_hash` of this feed's op at `seq - 1`; empty at `seq` 1 |
| `chain_seq`, `chain_hash` | The device chain head the writer had verified when it wrote the op |
| `hlc_ms`, `hlc_count` | The writer's hybrid logical clock (below) |
| `seen` | Up to 1000 `{device_id, seq, op_hash}`: other devices' feeds of this collection the writer had applied, each at most once |
| `change` | The change, in the collection's encoding |

A `SignedOp` is at most 65,491 bytes, so it fits the largest envelope.

**The clock.** A device keeps one clock for all its feeds. For each op it takes `hlc_ms = max(now in ms, last hlc_ms, largest hlc_ms it has applied from other devices)`, and `hlc_count` one more than the last if `hlc_ms` did not change, else 0. From another device's op it takes in at most its own time plus 5 minutes, so one device's bad clock cannot drag the others into the future. Ops are ordered by `(hlc_ms, hlc_count, device_id)` exactly as written, never adjusted by the receiver, so every device orders them the same; merge rules that say "last change wins" use this order.

### Envelope

```
ciphertext = 0x01 || nonce (24) || AEAD(CK(e, coll), nonce, aad, padded)
aad        = ctx("koda-cloud/v1/op-envelope") || ac || dev || u8(len(coll)) || coll || u64(seq) || u64(e)
padded     = u32(len(SignedOp)) || SignedOp || zero bytes
```

- `0x01` names the v1 suite. Another value is refused.
- `nonce` is 24 fresh random bytes for every op, including an op encrypted again under a new epoch after `stale_epoch`.
- `padded` is long enough that the whole ciphertext is the smallest of **256, 1024, 4096, 16,384 or 65,536 bytes** that holds it: `len(padded) = size - 41`.
- `aad` binds the op to its account, writer, collection, place in the feed and epoch, so the server cannot move it to another.

### Receiving an op

With the op's `device_id`, `collection`, `seq` and `epoch` as the server delivered them (sync.md, Pull), a device in this order:

1. Requires the ciphertext to be one of the five sizes, start with `0x01`, and name an epoch whose ARK it holds.
2. Opens it under `CK(e, coll)` and `aad` from the delivered values. A failure refuses the op.
3. Requires `len(SignedOp) <= len(padded) - 4`, every padding byte zero, and `SignedOp` and `OpPayload` to decode under encoding.md's strict rules.
4. Requires `account_id`, `device_id`, `collection`, `seq` and `epoch` to equal the delivered values.
5. Requires `(chain_seq, chain_hash)` to be a link of its verified chain (fetching the chain first if it is newer), the writer to be active in the chain at that link, and `epoch` to be the chain's epoch there.
6. Verifies `signature` under the writer's DSK from the chain.
7. Applies ops of each feed in `seq` order, only when `seq` is one above the last it applied from that feed (or that a snapshot covered) and `prev_hash` is that op's hash. An op further ahead waits for the ones before it.

A failure at steps 1 to 6 refuses the op; the device reports it and goes on with other feeds. A `prev_hash` that differs from the op before it, or two different ops at one `seq`, means the feed was forked: the device stops applying that feed and shows it.

Removed devices' ops stay valid: step 5 checks the writer against the head it named, so an op written while it was active keeps verifying. The server refuses new ops under any epoch but the current one, so a removed device cannot write anything new that verifies.

**Withholding.** `seen` tells other devices what the writer had. A device that has pulled everything and still lacks an op another device's `seen` names is being shown less than the server stored, and says so. A device puts its current heads in `seen` whenever they have changed since its last op of the collection.

## Snapshots

### Plaintext

```
body_hash = H(ctx("koda-cloud/v1/snapshot-body") || body)
plain     = u32(len(SignedSnapshot)) || SignedSnapshot || body || zero bytes
```

- `body` is the collection's whole state, in its collection's encoding.
- `SignedSnapshot` holds `payload`, a serialized `SnapshotPayload`, and `signature`, the writer's DSK signature over it with context `koda-cloud/v1/snapshot`. It is at most 131,072 bytes.
- `SnapshotPayload` has the snapshot's `account_id`, `device_id`, `collection`, `epoch`, the chain head and clock as for ops, `heads` (up to 1000 `{device_id, seq, op_hash}`, one per device, each the last op of that feed the state includes), `body_size` and `body_hash`.
- `plain` is padded with zeros to the smallest of **256, 1024, 4096, 16,384, 65,536 bytes or a multiple of 65,536** that holds it, at most 1023 × 65,536 bytes.

### Envelope

```
ciphertext = 0x01 || salt (32) || seg_0 || seg_1 || ... || seg_last
SK         = HKDF(CK(e, coll), salt, "koda-cloud/v1/snapshot-key", 32)
seg_i      = AEAD(SK, nonce_i, aad, plain_i)
nonce_i    = 15 zero bytes || u64(i) || (0x01 for the last segment, else 0x00)
aad        = ctx("koda-cloud/v1/snapshot-envelope") || ac || dev || u8(len(coll)) || coll || u64(e)
```

- `salt` is 32 fresh random bytes per snapshot, so every snapshot has its own key and nonces can count from 0.
- `plain` is cut into segments of 65,536 bytes, the last holding the rest (1 to 65,536 bytes). Each segment's ciphertext is 16 bytes longer. The last-segment flag in the nonce means a snapshot cut short, or with segments reordered, fails to open.
- The ciphertext is what `size` and the parts in sync.md count, at most 64 MiB. Parts are byte ranges of it; segments do not follow part boundaries.

### Receiving a snapshot

With its listing (sync.md, List) and its parts joined in order, a device:

1. Requires `0x01`, an epoch it holds the ARK of, and a length that is 33 bytes plus whole segments, the last at least 17 bytes.
2. Opens every segment in order with the delivered `device_id`, `collection` and `epoch`, requiring the last flag on the final segment only. Any failure refuses the snapshot.
3. Requires `len(SignedSnapshot)` within its bound, strict decoding, `body_size` within what follows, every padding byte zero, and `body_hash` to match.
4. Requires `account_id`, `device_id`, `collection` and `epoch` to equal the listing's, the `heads` to name the same feeds at the same `seq` as the listing's, the chain head and writer to pass step 5 for ops, and the signature to verify.

Restoring takes the state and, for each feed in `heads`, its `seq` and `op_hash` as the last applied; ops pulled at or below a head are skipped. The next op of that feed must have `prev_hash` equal to that `op_hash`. A device trusts a snapshot's account of other devices' feeds because its writer is an active device of the account, not because of their signatures, which the snapshot does not carry.

## Vectors

[`vectors/v1/data.json`](../vectors/v1/data.json), generated by `spec/gen`. It uses the account and devices of `pairing.json`, whose chain they were written under: three ops of `likes` (the existing device's first, then two by the new device, the second large enough for the 1024-byte size and naming the first in `seen`), and a snapshot by the new device covering them, of two segments. Each has its keys, plaintexts, hashes, nonce or salt and ciphertext. `change` and `body` are placeholder bytes; they are opaque here. The rejects are ciphertexts and delivered values a device must refuse, each with the step that refuses it.
