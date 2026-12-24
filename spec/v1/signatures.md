# v1 signatures

One suite, no negotiation (security.md section 2). This file fixes the exact checks so that the server (Go `crypto/ed25519` plus `filippo.io/edwards25519`) and the clients (`core/`, RustCrypto `ed25519-dalek` with `verify_strict` or equivalent) accept exactly the same signatures and keys.

## Signing

Every signature is pure Ed25519 (RFC 8032, no prehash, no context parameter) over

```
context || 0x00 || message
```

where `context` is an ASCII string from the table. Because every context is followed by `0x00` and no context contains `0x00`, no signature made for one purpose verifies for another.

| Context | Signer | Message | Defined in |
|---|---|---|---|
| `koda-cloud/v1/chain-link` | AIK | a link's `signed_payload` | [chain.md](chain.md) |
| `koda-cloud/v1/device-binding` | the device's DSK | `account_id (16) \|\| aik_public (32) \|\| device_keys` | [chain.md](chain.md) |
| `koda-cloud/v1/auth-session` | DSK | `server_id (32) \|\| account_id (16) \|\| device_id (16) \|\| nonce (32)` | [auth.md](auth.md) |
| `koda-cloud/v1/registration` | AIK | `server_id (32) \|\| genesis link hash (32) \|\| recovery_public_key (32) \|\| SHA-256(wrapped_recovery_bundle) (32)` | [auth.md](auth.md#registration) |
| `koda-cloud/v1/aik-handover` | outgoing AIK | a removal's hand-over statement | [chain.md](chain.md) |
| `koda-cloud/v1/aik-possession` | new AIK | the same hand-over statement | [chain.md](chain.md) |
| `koda-cloud/v1/recovery-session` | RSK | `server_id (32) \|\| recovery_public_key (32) \|\| nonce (32)` | [recovery.md](recovery.md) |
| `koda-cloud/v1/recovery-replace` | AIK in force | `server_id (32) \|\| account_id (16) \|\| current recovery key (32) \|\| new recovery key (32) \|\| SHA-256(new bundle) (32)` | [recovery.md](recovery.md) |
| `koda-cloud/v1/account-delete` | DSK | `server_id (32) \|\| account_id (16) \|\| device_id (16) \|\| nonce (32)` | [recovery.md](recovery.md) |
| `koda-cloud/v1/recovery-bundle` | AIK in force | the bundle's contents, account id and chain head, inside the sealed bundle (the server never sees it) | security.md section 10 |
| `koda-cloud/v1/key-update` | the AIK in force after the link | a key update's contents (inside its sealed form; the server never sees it) | [keys.md](keys.md) |
| `koda-cloud/v1/op` | the writer's DSK | an op's `payload` (inside its ciphertext; the server never sees it) | [data.md](data.md) |
| `koda-cloud/v1/snapshot` | the writer's DSK | a snapshot's `payload` (inside its ciphertext) | [data.md](data.md) |
| `koda-cloud/v1/self` | the sender's DSK | a self message's `payload` (inside its ciphertext; the server never sees it) | [live.md](live.md) |
| `koda-cloud/v1/account-card` | AIK in force | an account's card | [friends.md](friends.md) |
| `koda-cloud/v1/friend-hello` | AIK in force | a hello to another account (inside its sealed form; the server never sees it) | [friends.md](friends.md) |
| `koda-cloud/v1/letter` | the sender's DSK | a letter's `payload` (inside its sealed form; the server never sees it) | [friends.md](friends.md) |

MLS signs its own structures with the DSK as RFC 9420 lays them out: each begins with the length-prefixed label `MLS 1.0 ...`, which no context above can produce, since a context is followed by `0x00` and an MLS message starts with a length byte and then `MLS 1.0 `.

Pairing adds no signature context: the new device's binding is the `device-binding` signature above. Its tags and derivations have contexts of their own, listed in [pairing.md](pairing.md#the-exchange).

New purposes get new contexts.

## Ed25519 public keys

An AIK (including a new one named by a hand-over), DSK or recovery public key is accepted only if it is 32 bytes and:

1. its `y` coordinate (the bytes with the top bit cleared, little endian) is below `p = 2^255 - 19`: the encoding is canonical;
2. it decodes to a point on the curve, and re-encoding that point gives the same 32 bytes;
3. the point does not have small order: `[8]P` is not the identity;
4. the point is in the prime-order subgroup: `[L]P` is the identity.

Keys failing any check are refused when they are admitted (`malformed`), and a signature under such a key never verifies.

## Ed25519 signatures

A signature is accepted only if it is 64 bytes, `R` (its first 32 bytes) passes checks 1 to 3 above, `S` (its last 32 bytes) is below the group order `L`, and the cofactorless equation `[S]B = R + [k]A` holds with `k = SHA-512(R || A || M)`. This is RFC 8032's verification with `R` canonical and not of small order, the same equation and `R` checks as `ed25519-dalek`'s `verify_strict`. The public-key checks above are stricter than `verify_strict` (which accepts mixed-order keys), so clients apply them explicitly when they admit a key.

## X25519 public keys

A DXK is accepted only if it is 32 bytes, its top bit is clear, its value is below `p`, and it is not of low order: X25519 of any scalar with it is not all zeros. Clients must also enforce HPKE's all-zero shared-secret check (RFC 9180 section 7.1.4).

## Vectors

`vectors/v1/chain_links.json` and `vectors/v1/auth_session.json` include keys from fixed seeds, signatures made with them, and invalid cases (a small-order AIK, a low-order DXK, a forged binding). The server's own unit tests add the eight small-order points, a mixed-order key, non-canonical encodings, a small-order `R` and `S + L`.
