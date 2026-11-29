# v1 recovery and account deletion

How a person gets back into their account after losing every device, how a linked device replaces the recovery key, and how an account is deleted (security.md section 10). Messages are in `proto/koda/cloud/v1/recovery.proto`; vectors in [`vectors/v1/auth_session.json`](../vectors/v1/auth_session.json).

## Keys

The recovery key `RK` is 256 random bits shown once as 24 words; no device keeps it. From it a device derives the recovery sealing key (RXK, X25519), to whose public half the account secrets bundle is sealed, and the recovery signing key (RSK, Ed25519), whose public half the server stores as the account's `recovery_public_key`. The server sees only the RSK public key and the sealed bundle.

### Words

The 24 words are BIP-39's: `RK` followed by the first byte of `SHA-256(RK)`, 264 bits read as 24 groups of 11 bits, most significant first, each an index into BIP-39's English list (2048 words, `core/src/recovery/english.txt`, SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`). Words are compared in lowercase, separated by any whitespace; an unknown word or a wrong checksum is refused. BIP-39's seed derivation (PBKDF2 with a passphrase) is not used: the words are only a spelling of `RK`.

### Derivations

```
RSK seed = HKDF(RK, -, "koda-cloud/v1/recovery-signing-key", 32)    Ed25519 seed (RFC 8032)
RXK      = HKDF(RK, -, "koda-cloud/v1/recovery-sealing-key", 32)    X25519 private key
```

HKDF is HKDF-SHA-256 with an empty salt; the info strings are the ASCII labels alone.

### The bundle

```
RecoveryBundleContents { bytes account_id = 1; uint64 head_seq = 2; bytes head_hash = 3; bytes secrets = 4; }
RecoveryBundle         { bytes contents = 1; bytes signature = 2; }
wrapped_recovery_bundle = enc (32) || HPKE.Seal(RXK public, info "koda-cloud/v1/recovery-bundle", aad = account_id (16), RecoveryBundle)
```

- `secrets` is a serialized `AccountSecrets` (pairing.proto), the secrets as they are at the chain head `(head_seq, head_hash)`.
- `signature` is the AIK in force's, with context `koda-cloud/v1/recovery-bundle`, over `contents` as serialized.
- HPKE is the v1 suite (security.md section 2), base mode, single shot. The whole value is at most 64 KB.

A recovering device opens it with RXK, decodes both messages strictly (encoding.md), requires `account_id` to be the account's in both, and then trusts it only through the chain (below).

Every device seals a new bundle with the chain head it writes: a device that writes a `remove_device` or `rotate_epoch` seals the secrets of the head that link makes (the new AIK and epoch included). Vectors for the words, the derivations and a bundle are still to be added to `vectors/v1/`.

A recovery public key belongs to at most one account on a server. Registering, or replacing to, a key another account has is `409 account_exists`.

## Recovery

### Challenge

`POST /v1/recovery/challenge` with `RecoveryChallengeRequest{recovery_public_key}` returns `ChallengeResponse{nonce, expires_ms, server_id}`.

- `recovery_public_key` passes the Ed25519 key checks of signatures.md [`malformed`].
- The nonce is a ticket as in auth.md, with purpose 2 and, in place of a device id, the first 16 bytes of `SHA-256(recovery_public_key)`. It is valid for 60 seconds and single use. Any valid key gets one, whether an account has it or not. The client checks `server_id` as for a session.

### Bundle

`POST /v1/recovery/bundle` with `RecoveryBundleRequest{recovery_public_key, nonce, signature}` returns `RecoveryBundleResponse{account_id, wrapped_recovery_bundle, token, expires_ms}`.

`signature` is the RSK's, with context `koda-cloud/v1/recovery-session`, over

```
server_id (32) || recovery_public_key (32) || nonce (32)
```

The server checks sizes [`malformed`], the ticket for this key and purpose [`bad_signature`], finds the account with this recovery key (an unknown key is checked against a fixed dummy key, so it costs the same, then refused [`bad_signature`]), and verifies the signature [`bad_signature`]. Then, in one transaction holding the account's lock, it re-checks the key is still the account's, spends the nonce [`bad_signature` if spent or past its deadline], and stores a **recovery grant**.

`token` is the grant: 32 random bytes as base64url without padding, valid for 10 minutes (`expires_ms`). The server keeps only its SHA-256. It is not a session.

Requests are rate limited per IP and by the server-wide ceiling on signature checks.

### With the grant

Both endpoints take `Authorization: Bearer <grant token>`. A missing, unknown, expired or spent grant is `401 session_expired`.

- `GET /v1/recovery/chain?after=<seq>` reads the chain exactly as `GET /v1/chain` does (chain.md).
- `POST /v1/recovery/device` with `RecoveryAddDeviceRequest{link}` returns `AppendChainResponse{head_seq, head_hash}`. The link must be an `add_device` for the recovering device, verified as chain.md says against the head under the account's lock; any other kind is `chain_conflict`. The plan's device limit is not applied: recovery is always possible, like removal, because the devices it replaces are usually lost but still in the chain. Storing the link spends the grant.

### What the device does

1. Derives RSK and RXK from the words, gets a challenge and the bundle, and opens the bundle with RXK.
2. Reads the chain with the grant and verifies it from genesis. It trusts the bundle only through the chain: the bundle's AIK must be the AIK in force, the bundle's signature must verify under it, and the chain head the bundle names must be in the chain (security.md section 10).
3. Generates its own keys and appends its `add_device` link, signed with the AIK from the bundle.
4. Signs in with its DSK (auth.md) and immediately rotates the ARK epoch (`rotate_epoch`, with the re-sealed bundle), and every other device is told.
5. Asks the person to remove the devices they lost. Until the account is back within its device limit, the new device is read-only for sync (sync.md), but it can write the chain.

## Replacing the recovery key

`PUT /v1/recovery/bundle` with `ReplaceRecoveryRequest{current_recovery_public_key, recovery_public_key, wrapped_recovery_bundle, signature}`, with a session, answers `204`.

`signature` is the AIK in force's, with context `koda-cloud/v1/recovery-replace`, over

```
server_id (32) || account_id (16) || current_recovery_public_key (32) || recovery_public_key (32) || SHA-256(wrapped_recovery_bundle) (32)
```

- `current_recovery_public_key` is 32 bytes and `signature` 64 [`malformed`]; `recovery_public_key` passes the key checks [`malformed`]; the bundle is 1 byte to 64 KB [`malformed`].
- Under the account's lock: the session and device are re-checked [`session_expired`, `device_removed`]; `current_recovery_public_key` must be the key in force [`chain_conflict`]; the signature must verify under the AIK in force [`bad_signature`]; the new key must not be another account's [`account_exists`]. The key and the bundle are then replaced together.

Naming the key being replaced makes a replayed replacement useless once any other has followed it, so old words that were replaced cannot be brought back. A link that changes the bundle's secrets (a removal, an epoch rotation) replaces the bundle through `POST /v1/chain` instead and leaves the key as it is.

## Deleting the account

1. `POST /v1/account/delete-challenge`, with a session, returns `ChallengeResponse`: a ticket with purpose 3 for the session's device.
2. `DELETE /v1/account` with `DeleteAccountRequest{nonce, signature}`, with the same session, answers `204`.

`signature` is the device's DSK's, with context `koda-cloud/v1/account-delete`, over

```
server_id (32) || account_id (16) || device_id (16) || nonce (32)
```

The server checks sizes [`malformed`], the ticket for this device and purpose [`bad_signature`] and the signature [`bad_signature`]. Then, in one transaction holding the account's lock, it re-checks the session and device, spends the nonce [`bad_signature`], and deletes the account. Every table that holds the account's data references it, directly or through its devices or snapshots, with `ON DELETE CASCADE`, so its chain, devices, sessions, ops, snapshots, acknowledgements, blobs, grants and friendships go in the same transaction. A test checks every table of the schema for it.

A session alone cannot delete: a stolen token is not enough, the device key must sign. Backups of the server's database age out within the operator's retention window (security.md section 11).

## Vectors

`vectors/v1/auth_session.json` holds, besides the session and registration signatures, `recovery`, `replace_recovery_key` and `delete_account`: each with its context, the signer's seed and public key, the fields of its message, the exact bytes signed (context included) and the signature.
