# v1 encoding

## Messages

- Request and response bodies are Protocol Buffers (`proto/koda/cloud/v1/`), media type `application/x-protobuf`. A request with a non-empty body of another type is `400 malformed`.
- Unsigned messages are decoded leniently: unknown fields are kept and passed on (protocol.md section 1).
- Errors are always JSON, `application/json`, whatever the request's type: see [Errors](#errors).

## Signed payloads

Anything signed travels as the exact bytes that were signed (`bytes signed_payload` beside `bytes signature`, or a `bytes` field holding a serialized message, such as `DeviceEntry.device_keys`). A receiver:

1. bounds the size of the bytes before reading them,
2. verifies the signature over the bytes as received, where the verifying key is already known,
3. checks the bytes against the strict rules below,
4. decodes them.

Nothing is ever re-encoded to be verified or compared. There are two exceptions to the order:

- A genesis link's verifying key (the AIK) is inside it. It is checked strictly and decoded first, and nothing in it is acted on until its signature verifies.
- A link that does not verify under the AIK in force may be a retry of one signed before a hand-over. The server decodes it strictly only to learn its `seq`, then verifies it under the AIK in force at that `seq` ([chain.md](chain.md#appending)), and acts on nothing else in it.

### Strict rules

Ordinary protobuf decoding is lenient in ways that would let two implementations read one signed byte string differently. A signed payload, and every message nested in it (including messages carried inside a `bytes` field), is rejected with `malformed` unless:

| Rule | Why |
|---|---|
| Every field number is one the schema declares, with the declared wire type | Unknown fields are not forwarded in signed data; a newer link type must not slip past an older verifier |
| Every field appears at most once | Protobuf's "last one wins" and message merging differ in subtle ways between libraries |
| At most one arm of each `oneof` appears, and where the schema requires a body, exactly one | Two arms would be read as the last one by some decoders and as an error by others |
| Tags, lengths and varints use the minimal encoding | No two spellings of one value |
| `uint32` values fit in 32 bits; `bool` values are 0 or 1 | Decoders truncate silently otherwise |
| Lengths are within the field's maximum | Bounds before allocation |
| Nesting is at most 8 levels | Bounded work |

Fields may appear in any order, and a field holding its default value may be present or absent: every conforming decoder reads those the same way. Signed schemas have no repeated fields.

The schemas these rules are checked against are the messages in `chain.proto` reached from `ChainLinkPayload` and `DeviceKeys`; the field maxima are in [chain.md](chain.md). Devices also decode every message of the pairing exchange (`PairingStep` and what it carries, pairing.md) under these rules, except that `AccountSecrets.epochs` is repeated, every op and snapshot plaintext (`SignedOp`, `SignedSnapshot` and their payloads, data.md), where `seen` and `heads` are repeated, every opened key update (`SignedKeyUpdate` and `KeyUpdateContents`, keys.md), and every opened `DeviceLabel` (chain.md, "Labels"); the server never decodes those.

## Ids

Account, device and other ids are 16 random bytes. On the wire they are `bytes` of exactly 16. In a URL they are lowercase RFC 4648 base32 (`a-z2-7`) without padding, exactly 26 characters; any other spelling (upper case, padding, nonzero unused bits in the last character) is rejected. The all-zero id is never valid.

## Times

Milliseconds since the Unix epoch, UTC, as `int64`.

## Errors

```json
{ "code": "chain_conflict" }
{ "code": "rate_limited", "retry_after_ms": 1200 }
{ "code": "limit_reached", "limit": "devices" }
```

`code` is always present. `retry_after_ms` is present with `rate_limited` and `maintenance` (an HTTP `Retry-After` header in whole seconds goes with it). `limit` is present with `limit_reached` and names the limit as `Limits` names it (`devices`, `sync_bytes`, ...), or `chain_links` for the chain length cap. Codes are part of the API: new ones are added, none is renamed or reused.

| HTTP | Code | Meaning |
|---|---|---|
| 400 | `malformed` | Undecodable, wrong type or size, fails the strict rules |
| 413 | `too_large` | The request body over its route's limit, a link's `signed_payload` over 8192 bytes, or a pairing mailbox's messages or bytes spent. A field inside a signed payload over its maximum fails the strict rules instead, and is `malformed` |
| 400 | `bad_signature` | A signature does not verify, or a challenge is unknown, expired or spent |
| 400 | `stale_epoch` | A new sync op under a key epoch other than the account's (sync.md) |
| 401 | `session_expired` | No, unknown, malformed or expired session token |
| 401 | `device_removed` | The device has been removed from its account's chain |
| 403 | `not_a_member` | The device is not in the group, or its account may not do this to it (friends.md) |
| 403 | `limit_reached` | An account limit; see `limit`. `devices` also answers a push from a device over its plan's device limit, which is read-only |
| 403 | `registration_closed` | Account creation is closed, or the registration code is missing or not valid |
| 404 | `not_found` | Also for anything the caller may not know exists, and every way of not being a participant of a pairing mailbox |
| 405 | `method_not_allowed` | The path exists, the method does not |
| 409 | `sequence_conflict` | A sync op that neither retries a stored one nor continues its feed (sync.md), or a pairing message that does not continue its sender's sequence (pairing.md) |
| 409 | `chain_conflict` | A link does not continue the chain (see chain.md) |
| 409 | `epoch_conflict` | A commit or group message for an epoch other than the group's current one (friends.md) |
| 409 | `account_exists` | An account with that id exists, or another account has that recovery key (recovery.md) |
| 409 | `username_taken` | Someone has the name, it is held after they gave it up, or it is reserved (friends.md) |
| 409 | `already_friends` | A friend request to a friend (friends.md) |
| 429 | `rate_limited` | With `retry_after_ms` |
| 500 | `internal` | A server fault; nothing about it is returned |
| 503 | `maintenance` | With `retry_after_ms` |
