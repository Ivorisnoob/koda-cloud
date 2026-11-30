# v1 key updates

How a new key epoch, and after a removal the new AIK, reach the devices that remain (security.md section 9). Every `remove_device` and `rotate_epoch` link travels with one **key update** per device active after it, each sealed to that device's DXK. The server stores them beside the link, in the same transaction, and hands each device its own. It never opens them.

Messages are in `proto/koda/cloud/v1/chain.proto`; vectors in [`vectors/v1/keys.json`](../vectors/v1/keys.json).

## Notation

As data.md: `||` is concatenation, `u64(x)` a big-endian 8-byte integer, `H` SHA-256. HPKE is the v1 suite of security.md section 2 (base mode, single shot), as in pairing.md.

## What a key update holds

```
KeyUpdateContents { bytes account_id = 1; uint64 seq = 2; bytes link_hash = 3; bytes device_id = 4;
                    uint64 epoch = 5; bytes ark = 6; bytes aik_seed = 7; }
SignedKeyUpdate   { bytes contents = 1; bytes signature = 2; }
sealed            = enc (32) || HPKE.Seal(DXK of device_id, info "koda-cloud/v1/key-update", aad, SignedKeyUpdate)
aad               = account_id (16) || u64(seq) || device_id (16)
```

- `seq` and `link_hash` are the link's: the `remove_device` or `rotate_epoch` the update goes with.
- `device_id` is the recipient's.
- `epoch` is the link's new epoch (`RemoveDevice.new_epoch`, `RotateEpoch.epoch`), and `ark` its 32-byte ARK, fresh from the operating system's random source.
- `aik_seed` is the new AIK's 32-byte Ed25519 seed for a `remove_device`, and empty for a `rotate_epoch`.
- `signature` is the **AIK in force after the link**, with context `koda-cloud/v1/key-update`, over `contents` as serialized: for a removal its `new_aik_public`, for a rotation the AIK that signed it. Anyone can seal to a DXK, since DXKs are in the chain; only a holder of the AIK in force can sign, and a removed device never holds the AIK in force after its removal.
- Both messages are decoded under encoding.md's strict rules. `contents` is at most 256 bytes and `sealed` at most 512.

## Appending

`AppendChainRequest.key_updates` (chain.md, "Appending") carries `KeyUpdate{device_id, sealed}` entries:

- With a `remove_device` or `rotate_epoch`: exactly one for every device active after the link, in any order, **the submitting device included**, so it can recover the keys it made if it loses them before it keeps them. For a removal that is every active device but the one removed. Each `device_id` once; `sealed` 1 to 512 bytes; at most 1000 entries [`malformed`].
- With any other link: none [`malformed`].
- A retry of a stored link ignores them, as it ignores the bundle.

The server checks the set of recipients against its own list of active devices inside the append transaction, under the account's lock, and stores the updates with the link and the bundle, or none of them. It checks nothing else about them: it cannot.

An account never has more than 1000 active devices (chain.md, "Bodies"), so a removal can always carry its updates.

## Fetching

`GET /v1/key-updates?after=<seq>`, with a session, returns `GetKeyUpdatesResponse{updates, has_more}`: the session's device's updates with `seq > after`, ascending, as `{seq, sealed}`, at most 500 per page. Without `after`, from the start. `after` is a decimal number without sign or leading zeros [`malformed`]. Ask again after the last `seq` returned while `has_more` is true.

A device's updates are kept while it is active. Removing it deletes them in the transaction that stores the removal; deleting the account deletes them with everything else.

Read-only devices (sync.md) fetch like any other.

## Receiving

A device holds secrets as of some link of its chain: its pairing link, its recovery link, or the last link it applied. For each later `remove_device` or `rotate_epoch` in its verified chain, in `seq` order, it needs that link's update. With the update at `seq` as delivered, it:

1. Requires `sealed` to be 48 to 512 bytes, and opens it with its DXK under the info and `aad` above, built from its own account id, `seq` and its own device id.
2. Decodes `SignedKeyUpdate` and `KeyUpdateContents` strictly.
3. Requires `account_id`, `seq` and `device_id` to be its own and the delivered `seq`, and `link_hash` to be the hash of the link at `seq` in its verified chain, a `remove_device` or `rotate_epoch`.
4. Verifies `signature` under the AIK in force after that link.
5. Requires `epoch` to be that link's new epoch and one more than the newest epoch it holds, `ark` to be 32 bytes, and for a removal `aik_seed` to be 32 bytes whose Ed25519 public key is the link's `new_aik_public` (for a rotation, empty).

Then it adds the ARK, and for a removal replaces its AIK. A failure refuses the update: the device keeps what it had, says so, and stops writing until it has the keys of the chain's epoch. An update for an epoch it already holds is skipped.

A device without the keys of the chain's epoch can read ops under epochs it holds, and cannot write: the server refuses new ops under any epoch but the current one (`stale_epoch`, sync.md).

## After `stale_epoch`

The account moved to a new epoch while ops waited to be pushed. The device takes the new keys as above, then writes its waiting ops again under the current epoch: same `seq`, `change`, clock and `seen`, the new `epoch`, its current chain head, a fresh nonce, and each op's `prev_hash` the hash of the op before it as written again. Then it pushes them.

A push that the server stored but whose answer was lost leaves some of the waiting ops stored under the old epoch. Pushes are all or nothing and in order, so the stored ones are the first waiting ops; they are retries of stored ops whatever the epoch, and must not be written again. So after `stale_epoch` on a push of several ops, the device pushes its waiting ops one at a time until one is refused with `stale_epoch`, and writes again from that one on.

## Vectors

[`vectors/v1/keys.json`](../vectors/v1/keys.json), generated by `spec/gen`: the chain of `pairing.json` continued with a `rotate_epoch` by the existing device and a `remove_device` in which the new device removes the existing one and hands the account over, after a third device joined; each link's key updates with their contents, signatures, associated data and sealed form, and the recipients' keys to open them; and rejects that a device must refuse, each with its step.
