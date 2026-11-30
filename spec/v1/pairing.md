# v1 pairing

Adding a device to an account (security.md section 5). A new device N and a device E already on the account run [the exchange](#the-exchange) through a **pairing mailbox** on the server. The server relays without decoding. Most of what it relays is public (keys, the account statement, the device binding); the account secrets are sealed to N; and the person comparing six digits on both screens is what authenticates everything else, so neither a server nor anyone who saw a code can stand in for either device except by a one-in-a-million guess.

Messages are in `proto/koda/cloud/v1/pairing.proto`; vectors in [`vectors/v1/pairing.json`](../vectors/v1/pairing.json).

## The mailbox

### Participants and tokens

A mailbox has at most two participants: participant 1 opened it, participant 2 joined it. Either device may be either participant. Each holds its own **participant token**, 32 random bytes sent as base64url without padding (43 characters), exactly like a session token (auth.md). Every call on an existing mailbox carries it as `Authorization: Bearer <token>`. The server stores only `SHA-256(token bytes)` and compares in constant time.

A participant token is not a session: it grants nothing outside its mailbox, and session tokens grant nothing inside one.

### Endpoints

| Method and path | Request | Response |
|---|---|---|
| `POST /v1/pairing` | `OpenPairingRequest` (may be empty) | `201 OpenPairingResponse{mailbox_id, token, code, expires_ms}` |
| `POST /v1/pairing/join` | `JoinPairingRequest{code or mailbox_id, token}` | `200 JoinPairingResponse{mailbox_id, token, expires_ms}` |
| `PUT /v1/pairing/{id}/messages` | `PostPairingMessageRequest{seq, body}` | `200 PostPairingMessageResponse{n}` |
| `GET /v1/pairing/{id}/messages?after=<n>` | none | `200 GetPairingMessagesResponse{messages, peer_joined, expires_ms}` |
| `DELETE /v1/pairing/{id}` | none | `204` |

`{id}` is the mailbox id in its URL form (encoding.md). None of these endpoints takes a session.

### Open

Creates a mailbox with a fresh random id and a fresh **mailbox code**: 8 characters of lowercase RFC 4648 base32 (`a-z`, `2-7`), 40 random bits. The code is unique among open mailboxes. The mailbox expires 10 minutes after it is opened (`expires_ms`); nothing extends it. An opener whose answer is lost opens another mailbox.

### Join

- Exactly one of `code` (as shown, sent in lowercase; apps may show it in upper case and accept either from the person) and `mailbox_id` (16 bytes) [`malformed`].
- `token` is the joiner's participant token, chosen by the joiner as above [`malformed`]. It must differ from the opener's.

The caller becomes participant 2, and the answer repeats its `token`. Joining again with the same token is a **retry** and succeeds again, so a lost answer costs nothing. A join with any other token to a mailbox that has its participant 2 is `not_found`, and the mailbox carries on: an extra join neither joins nor ends the pairing. A joiner by QR code checks that `mailbox_id` in the answer is the one it scanned.

### Post

`seq` is the sender's own sequence number: 1 for its first message, 2 for its second. `n` in the answer is the message's number in the mailbox, counting both participants' messages from 1 in the order the server stored them. `n` is a cursor for reading, not part of the exchange.

- `seq` equal to one more than the sender's last: stored, `n` returned.
- `seq` of a message already stored, with the identical `body`: a retry. Nothing changes; the stored `n` is returned.
- Any other `seq`, or a used `seq` with a different body: `sequence_conflict`.
- `body` empty or over 69,632 bytes (68 KB): `malformed`. A request body over the route's limit: `too_large`.
- A message that would take the mailbox over 16 messages or 73,728 bytes (72 KB) of bodies in all: `too_large`.

Participant 1 may post before anyone has joined.

### Read

Returns the **other** participant's messages with `n > after`, in order. `after` is a decimal number without leading zeros, at most `2^32 - 1`, and defaults to 0; any other query is `malformed`.

When there are none, the server waits up to 20 seconds for one, then answers with an empty list. It also answers as soon as a participant 2 joins, so participant 1 can show that the other device has connected. `peer_joined` says whether participant 2 has joined. A mailbox closed during the wait is `not_found`.

### Close

Either participant destroys the mailbox, with its messages. E closes it once it has read and verified N's `finished`; either device closes it when the pairing fails. Expiry is the fallback.

### Errors

Every way of not being a participant of an open mailbox is `404 not_found`: an unknown or malformed id, a missing, malformed or wrong token, an expired or closed mailbox, an unknown code, a mailbox whose participant 2 is someone else. Nothing tells a caller whether a mailbox exists unless it holds a token for it.

| HTTP | Code | When |
|---|---|---|
| 400 | `malformed` | Undecodable request, bad code, id or token form, bad query, empty or oversized body |
| 404 | `not_found` | As above |
| 409 | `sequence_conflict` | A post that does not continue the sender's sequence |
| 413 | `too_large` | The request body over its limit, or the mailbox's messages or bytes spent |
| 429 | `rate_limited` | See below |

### Limits

| Thing | Limit |
|---|---|
| Life | 10 minutes from opening |
| Participants | 2 |
| Messages | 16 |
| One message body | 69,632 bytes |
| All message bodies | 73,728 bytes |
| Read wait | 20 seconds |

Rate limits (server.md section 5): every pairing request per IP address (`ip_pairing`); joins per IP address on top of that (`ip_pairing_join`, 5 a minute by default), which makes guessing codes hopeless; posts per mailbox (`mailbox`); and a server-wide cap on mailboxes opened (`server_pairing_open`).

A code has 40 bits. With the join limit, one address makes at most about 50 guesses during a mailbox's life. A guess that lands, or a code someone saw, only lets that party take a participant's place in the mailbox. It can then play the other device in the exchange, which the digits catch.

### What the server keeps

The mailbox id, `SHA-256` of the code and of each token, the expiry, and the message bodies with their sender and numbers. Codes, tokens and bodies are never logged. Expired mailboxes are deleted by the janitor.

## The exchange

### Notation

- `||` is concatenation. `ctx(c)` is the ASCII string `c` followed by one `0x00` byte. It prefixes a hash input only where written, and every HMAC input through `HMAC` below. No context contains `0x00`, so no value made for one purpose is valid for another.
- `H(x)` is SHA-256. `HMAC(K, c, x)` is HMAC-SHA-256 with key `K` over `ctx(c) || x`.
- `HKDF(ikm, salt, info, L)` is HKDF-SHA-256 (RFC 5869); `-` is an empty salt. Its `info`, like HPKE's, is the ASCII label alone, without `0x00`.
- `mb` is the mailbox's 16-byte id. `sid` is the `server_id` of auth.md, which each device computes itself from the server it is configured with, never from the code or the server's answers.
- Every input to a hash, HMAC or derivation is fixed length, or is hashed whole first, so no two inputs share an encoding.
- HPKE is the v1 suite of security.md section 2: base mode, `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305` (RFC 9180 ids `0x0020`, `0x0001`, `0x0003`), single-shot.

### Messages

Every mailbox body is one serialized `PairingStep` with exactly one arm set. Every message of the exchange is decoded under the strict rules of [encoding.md](encoding.md) (`AccountSecrets.epochs` is its one repeated field), and every hash and tag is over the bytes as received, never re-encoded.

| Value | What it is |
|---|---|
| `M_N` | A serialized `DeviceOffer`: N's `device_id`, `dsk_public`, `dxk_public`, a fresh X25519 key `e_N`, and a fresh 32-byte random `nonce`. `h_N = H(M_N)` |
| `C` | N's commitment: `H(ctx("koda-cloud/v1/pair-commit") \|\| M_N)` |
| `A` | A serialized `AccountStatement`: the `account_id`, the chain head `(head_seq, head_hash)` E has verified from genesis, before it adds N, and the AIK that signs the next link: the AIK in force after applying the head (for a `remove_device` head, its `new_aik_public`; chain.md). `h_A = H(A)` |
| `e_E` | E's fresh X25519 key |
| `keys`, `sig` | N's `DeviceEntry`: `device_keys` (a serialized `DeviceKeys` with `M_N`'s `device_id`, `dsk_public`, `dxk_public` and an empty `sealed_label`) and `device_signature`, N's binding signature under `A`'s account and AIK (chain.md). Both are compared and hashed as the exact byte strings received |

A receiver checks every key it receives as signatures.md says (Ed25519 for the DSK and AIK, X25519 for the DXK, `e_N` and `e_E`), every id, nonce, hash and tag for its length, and ends the pairing on any failure.

### Starting

Either device opens the mailbox and shows its code, as 8 characters to type or as a QR code:

```
koda-cloud://pair?v=1&s=<origin>&m=<mailbox id>
```

with exactly these three parameters, once each: `v` is `1`; `origin` is the server's canonical origin (auth.md), percent-encoded; `mailbox id` is in its URL form. Anything else is refused. The QR code holds no secret: it only saves typing. The other device joins. A device joining by QR code refuses an `origin` other than the server it is configured with (E: its account's server; N: the one the person chose). A typed code names no server, so `sid` in `T` is what makes both devices agree on one: two devices talking to different servers never see the same digits.

Who opened the mailbox does not change the exchange: N always commits, E always shares its key.

### Steps

| # | From | Step | Contents |
|---|---|---|---|
| 1 | N | `commitment` | `C` |
| 2 | E | `key_share` | `e_E`, and `statement = A` |
| 3 | N | `device_offer` | `offer = M_N` |
| 4 | N | `device_binding` | `entry = {keys, sig}`, `tag = HMAC(K, "koda-cloud/v1/pair-binding", mb \|\| h_N \|\| h_A \|\| H(keys) \|\| H(sig))` |
| 5 | E | `account_secrets` | `link_hash`, `sealed_secrets`, `confirm` |
| 6 | N | `finished` | `tag = HMAC(K, "koda-cloud/v1/pair-finished", mb \|\| h_N \|\| link_hash)` |

**After step 3** both devices compute

```
T      = H(ctx("koda-cloud/v1/pair-transcript") || sid || mb || C || e_E || h_A || h_N)
digits = big-endian uint64 of HKDF(T, -, "koda-cloud/v1/pair-digits", 8), mod 1 000 000, as 6 decimal digits
K      = HKDF(X25519(e_N, e_E), T, "koda-cloud/v1/pair-key", 32)
```

refuse an all-zero X25519 result, and show the digits. E first requires `C` to equal `H(ctx("koda-cloud/v1/pair-commit") || M_N)`. The person confirms on **both** screens that the digits match; E asks only whether to add the device showing them, since N has no name in the account until step 6.

- N posts step 4 only once the person has confirmed on N. Posting it is N's confirmation.
- E acts on step 4 only once the person has confirmed on E. It requires the tag to verify in constant time, `keys` to hold exactly `M_N`'s device id and keys with an empty label, and `sig` to verify. It then appends the `add_device` link whose `DeviceEntry` is exactly `keys` and `sig`, at `head_seq + 1` (`POST /v1/chain`). If the chain has moved since E wrote `A` (`chain_conflict`), E ends this attempt and the person starts again. Appending is E's confirmation. `link_hash` is the link's hash (chain.md).
- `sealed_secrets = enc || ct`: HPKE to `e_N`, info `koda-cloud/v1/pair-secrets`, associated data `mb || h_N` (48 bytes), over a serialized `AccountSecrets`. `enc` is 32 bytes, decoded as RFC 9180 says, with its all-zero shared-secret check.
- `confirm = HMAC(K, "koda-cloud/v1/pair-confirm", mb || h_N || h_A || link_hash || H(sealed_secrets))`.

**On step 5**, N in this order: bounds and decodes the step; checks `confirm` in constant time (anyone who knows `e_N`'s public half can seal to it, the server included, but only a holder of `K` can produce `confirm`); opens `sealed_secrets`; and requires of the secrets

1. `account_id` equal to `A`'s, `aik_seed` of 32 bytes whose public key is `A`'s AIK, `axk_private` of 32 bytes;
2. `epochs` not empty, in order from epoch 0 without gaps, each ARK 32 bytes; `rxk_public` and `rsk_public` passing their key checks.

It keeps the secrets staged, not installed. After signing in with its DSK (auth.md) it fetches the chain, verifies it from genesis, and requires that the link at `head_seq` has hash `head_hash` and the AIK in force after it is `A`'s; that the link at `head_seq + 1` has hash `link_hash`, is signed by that AIK, and adds exactly `keys` and `sig`; that no later link removes N; and that the newest epoch in `epochs` is the chain's epoch at that link. If later links moved the epoch or the AIK, N fetches the key updates sealed to its DXK and takes those keys ([keys.md](keys.md), "Receiving"), which leaves its secrets at the chain's epoch and AIK, before it uses the account; it starts again if it cannot get them. Only then does it install the account durably, post step 6, and delete `e_N` and `K`. On any failure it wipes what it staged.

N posts step 6 again, as the same message, until E closes the mailbox or its own deadline passes. **On step 6**, E checks the tag in constant time, shows the pairing as done, and closes the mailbox. If E appended but never sees step 6, it shows N as added but unconfirmed, and the person can remove it from the device list. N then names itself with a `rename_device` link: its label is sealed under an account key, which N has only now.

### One attempt, one guess

The digits are worth one guess per attempt only if nothing can be swapped once seen. So:

- Each device accepts the first message of each step and nothing later: a message that repeats an accepted step, or arrives out of order, ends the attempt. A repeated delivery never advances the state or replaces an accepted value.
- A device runs one attempt at a time. Every attempt uses a fresh `e_N`, `nonce` and `e_E`, and a fresh mailbox. Starting again takes an action by the person; a device never retries an exchange on its own. If the other device cannot join (someone else took the place), the person starts again with a new code.
- Each device ends the attempt by its own clock 10 minutes after it started, whatever the server says, and wipes `e_N`, `e_E`, `K` and anything staged.

With that, a party in the middle (the server, or anyone who joined with a code they saw) has to choose the `e_E` it gives N before N reveals `M_N`, and commit towards E before E's `e_E` exists. Each side's digits are then random to it, and both match about one time in a million per attempt. The commitment hides `M_N` because `M_N` carries a fresh random nonce, whatever else about N is known.

### What each step proves

- The digits: that both devices saw the same server, `C`, `e_E`, `A` and `M_N`. That fixes N's keys for E, the account for N, and gives both the same `K`, which no one else can derive.
- The binding tag: that this entry was posted in this attempt by the holder of `K`, so a binding from an abandoned attempt cannot be replayed into a later one.
- `confirm`: that the secrets come from E in this attempt and that E appended exactly this link.
- `finished`: that N has the account installed.

The chain only shows what the server serves. E writes `A` from its own verified head and never from a view older than one it has seen; N's checks then tie the link adding it to that head. A server that withholds every newer link from both can still show them an older chain; the devices' head comparison in sync catches it once either device sees the other branch, and a server that keeps them apart forever can delay that (security.md section 4).

### Vectors

[`vectors/v1/pairing.json`](../vectors/v1/pairing.json) holds every value above for one pairing: the keys of both devices and of the account, the ephemeral keys and nonce, `M_N`, `C`, `A`, `T`, the X25519 result, the digits and `K`, the entry with its binding tag, the chain with the link adding N, the account secrets and their sealed form, `confirm`, the finished tag, every mailbox body in order, and **rejects**: bodies that must be refused at their step (an offer that does not match the commitment, tags from another mailbox, a binding without its tag, secrets sealed for another mailbox under a valid `confirm`). HPKE sealing is randomized, so a client checks opening against the stored ciphertexts and checks its own sealing by opening what it sealed. The fixture reuses one set of keys throughout; real attempts never do. The vectors are generated by `spec/gen`, outside the server, which never seals or opens anything; the server's tests check the chain in them with the server's own verifier.
