# v1 device chain

The device chain is the signed, append-only list of an account's devices (security.md section 4). Every device verifies it from genesis; the server verifies every link it stores. Schema: `proto/koda/cloud/v1/chain.proto`.

## Link

```
ChainLink        { bytes signed_payload = 1; bytes signature = 2; }
ChainLinkPayload { uint32 protocol_version = 1; bytes account_id = 2; uint64 seq = 3;
                   bytes prev_hash = 4; int64 created_ms = 5;
                   oneof body { Genesis 10; AddDevice 11; RemoveDevice 12;
                                RotateEpoch 13; RenameDevice 14; } }
Genesis          { bytes aik_public = 1; DeviceEntry device = 2; }
AddDevice        { DeviceEntry device = 1; }
RemoveDevice     { bytes device_id = 1; uint64 new_epoch = 2; bytes new_aik_public = 3;
                   bytes handover_signature = 4; bytes possession_signature = 5; }
RotateEpoch      { uint64 epoch = 1; }
RenameDevice     { bytes device_id = 1; bytes sealed_label = 2; }
DeviceEntry      { bytes device_keys = 1; bytes device_signature = 2; }
DeviceKeys       { bytes device_id = 1; bytes dsk_public = 2; bytes dxk_public = 3;
                   bytes sealed_label = 4; }
```

`signed_payload` is a serialized `ChainLinkPayload`, at most 8192 bytes, decoded under the strict rules of [encoding.md](encoding.md). `device_keys` is a serialized `DeviceKeys`, at most 1024 bytes, also strict. Field maxima: ids 16, keys 32, hashes 32, signatures 64, `sealed_label` 512, `Genesis` and `AddDevice` 4096, `DeviceEntry` 2048, `RemoveDevice` 256.

`sealed_label` carries the device's name and platform encrypted by the client under an account key ([Labels](#labels)); the server stores it inside the link and never reads it. It may be empty.

## Labels

A device's name and platform, sealed under a key of the epoch in force when it was written, so every device of the account reads it and the server does not. Notation as data.md.

```
DeviceLabel  { string name = 1; string platform = 2; }
LK(e)        = HKDF(ARK_e, ac || u64(e), "koda-cloud/v1/label-key", 32)
sealed_label = 0x01 || u64(e) || nonce (24) || AEAD(LK(e), nonce, aad, plain)
aad          = ctx("koda-cloud/v1/device-label") || ac || device_id
plain        = u8(len(DeviceLabel)) || DeviceLabel || zero bytes, 192 bytes in all
```

- `name` is what the person calls the device, 1 to 64 bytes of UTF-8; `platform` is the app's own word for where it runs, 0 to 32 bytes (Koda for Android, Koda for iPhone and Mac and Koda for Windows say `android`, `ios`, `macos`, `windows`). Both are shown as text, never interpreted.
- `e` is the epoch in force when the label was written, in the clear so a reader knows which ARK opens it; `nonce` is 24 fresh random bytes; `device_id` is the device the label names: the one in the same `DeviceKeys`, or a `rename_device`'s.
- Every sealed label is 1 + 8 + 24 + 192 + 16 = 241 bytes, whatever the name, so the server cannot tell names apart by size.
- A reader refuses a label that is not 241 bytes, does not start with `0x01`, names an epoch whose ARK it does not hold, does not open, or whose length byte, zero padding or strict decoding of `DeviceLabel` (encoding.md) fails; it then shows the device without a name. A label never makes a link invalid: links are checked without reading them.

A device written into the chain without a label (a new device's entry in pairing, whose label N cannot seal until it has the account secrets) names itself afterwards with a `rename_device`. The first device of an account seals its own label into the genesis entry. A removed device can still read labels written while it held their epoch's ARK; the server never can.

## Signatures and hash

- `signature` is the signature of the **AIK in force** over `signed_payload` with context `koda-cloud/v1/chain-link` ([signatures.md](signatures.md)). The AIK in force at genesis is `Genesis.aik_public`. A `remove_device` at seq `n` is signed by the AIK in force and puts its `new_aik_public` in force from seq `n + 1`. No other link changes it.
- `device_signature` is the new device's DSK signature with context `koda-cloud/v1/device-binding` over `account_id (16) || aik_public (32) || device_keys`, where `aik_public` is the AIK in force at that link. It proves the device holds the DSK and binds it to this account and this AIK, so no account can list another's device key as its own.
- The **hand-over statement** of a `remove_device` at seq `n` is `account_id (16) || n (8, big endian) || prev_hash (32) || outgoing AIK (32) || new_aik_public (32)`. `handover_signature` is the outgoing AIK's signature over it with context `koda-cloud/v1/aik-handover`; `possession_signature` is the new AIK's, with context `koda-cloud/v1/aik-possession`. The first repeats what the link signature already says, in a form that can be shown without the rest of the link (to friends, security.md section 7). The second proves the new key is held by whoever wrote the link.
- The link hash is `SHA-256("koda-cloud/v1/chain-link-hash" || 0x00 || signed_payload)`. The signature is not part of it: a link's identity is exactly what the AIK signed.

## Rules

A link is valid at a chain whose head is `(seq, hash, epoch)` with AIK `aik` when all of these hold. The error each failure gets from the server is in brackets.

### Every link
1. `signed_payload` is 1 to 8192 bytes and `signature` is 64 bytes [`malformed`, `too_large`].
2. The signature verifies under `aik`, the AIK in force (for genesis, under `Genesis.aik_public`) [`bad_signature`]. A link signed by an AIK since handed over never verifies against a later head; see [Appending](#appending) for retries.
3. The payload passes the strict rules and has exactly one body [`malformed`].
4. `protocol_version` is 1 and `account_id` is 16 bytes [`malformed`].

### Genesis (link 0)
5. `seq` is 0, `prev_hash` is empty, the body is `genesis`, `account_id` equals the account being created [`malformed`].
6. `aik_public` passes the key checks [`malformed`].
7. The device entry is valid (below).

The key epoch starts at 0.

### Every later link
8. `account_id` is the chain's account [`chain_conflict`].
9. `seq` is `head.seq + 1` and `prev_hash` is `head.hash` [`chain_conflict`].
10. The body is not `genesis` [`chain_conflict`].
11. Unless the body is `remove_device`, `seq` is below 10000 [`limit_reached`, limit `chain_links`]. Removal is always possible, so an account can always take a device away.

### Bodies
- **add_device**: the device entry is valid; its `device_id`, `dsk_public` and `dxk_public` have never been used on this server [`chain_conflict`]. The DXK is checked for reuse because the proof of possession covers only the DSK: a removed device must never share an exchange key that new epochs are sealed to; the account has fewer active devices than its plan's device limit, and fewer than 1000 whatever the plan or a recovery grant says [`limit_reached`, limit `devices`]. The second bound keeps every removal's key updates (keys.md) within one request.
- **add_device**, further: `dsk_public` is not a key this chain has had as its AIK [`chain_conflict`].
- **remove_device**:
  - `device_id` is an active device of this account, not the last one [`chain_conflict`].
  - `new_epoch` is `head.epoch + 1` [`chain_conflict`].
  - `new_aik_public` passes the Ed25519 key checks [`malformed`].
  - `handover_signature` verifies under `aik`, and `possession_signature` under `new_aik_public`, both over the hand-over statement [`bad_signature`].
  - `new_aik_public` is not a key this chain has had as its AIK, the current one included, and not the DSK of any device [`chain_conflict`].

  The removal, the move to the new epoch and the move to the new AIK are one link, so there is no point at which a device is removed but its epoch or AIK is still current. The removed device's sessions end in the same transaction.
- **rotate_epoch**: `epoch` is `head.epoch + 1` [`chain_conflict`].
- **rename_device**: `device_id` is an active device of this account [`chain_conflict`].

### Device entry
- `device_keys` decodes; `device_id` is 16 bytes and not all zero; `dsk_public` passes the Ed25519 key checks; `dxk_public` passes the X25519 checks; `dsk_public` is not the AIK [`malformed`].
- `device_signature` verifies [`bad_signature`].

### Server-only rules
The server alone can check that a device id, DSK or DXK is unused across the whole server, and that a new AIK is no device's DSK anywhere on it; clients check the same within their own chain. It alone also checks:

- that the plan's device limit holds;
- that the submitting device is still active (`device_removed` otherwise);
- that a `remove_device` does not remove the device submitting it (`chain_conflict`). The device that writes a removal generates the new AIK, so a device removing itself would keep it. Clients check everything else, and a client must reject a chain whose links break any rule above, whatever the server said.

## Appending

`POST /v1/chain` with `AppendChainRequest{link, wrapped_recovery_bundle, key_updates}`, authenticated. The server verifies the link inside one transaction that holds the account's lock, so two racing appends for one `seq` cannot both succeed: the second gets `chain_conflict`. That is the server's half of fork rejection; the clients' half is comparing chain heads inside encrypted sync ops (security.md section 4).

`wrapped_recovery_bundle` is the account secrets bundle, re-sealed by the submitter (security.md section 10), 1 byte to 64 KB. `key_updates` are the new epoch's ARK, and for a removal the new AIK, sealed to each device active after the link ([keys.md](keys.md)). Both are required with a `remove_device` or `rotate_epoch`, which change the secrets, and must be empty with any other link [`malformed`]. The server replaces the stored bundle and stores the key updates in the transaction that stores the link, and never reads either.

A link whose `seq` is already stored is a retry. If its signature verifies under the AIK that was in force at that `seq` and its hash equals the stored link's, the server answers success and changes nothing; any bundle or key updates sent with it are ignored. Otherwise it is `chain_conflict`.

A link that does not verify under the AIK in force is decoded only to find its `seq` for this check, and is `bad_signature` unless it is such a retry. A link signed by a handed-over AIK for a `seq` at which that key was in force, but differing from the stored link, is a fork attempt and gets `chain_conflict`.

## Reading

`GET /v1/chain?after=<seq>` returns `GetChainResponse{links, has_more, head_seq}`: links with `seq > after` in ascending order, at most 500 and about 1 MB per page; without `after`, from genesis. `after` is a decimal number without sign or leading zeros. Ask again after the last `seq` returned while `has_more` is true.

## Vectors

[`vectors/v1/chain_links.json`](../vectors/v1/chain_links.json): a valid chain (genesis, add, rename, add, remove with an AIK hand-over, rotate under the new AIK) and invalid links, each tried against the chain as it stood after a given valid link. Among the invalid links are ones signed by the handed-over AIK. Cases marked `server_only` test a rule clients cannot check. Format in [`vectors/README.md`](../vectors/README.md).
