# v1 pairing mailboxes

A pairing mailbox relays the messages of one pairing between a new device N and a device E already on the account (security.md section 5). The server only relays: it never sees the pairing secret or the pairing key, and message bodies are opaque to it. This file fixes both halves: the mailbox, which the server runs, and [the exchange](#the-exchange), which the two devices run through it and the server cannot read.

Messages are in `proto/koda/cloud/v1/pairing.proto`; vectors in [`vectors/v1/pairing.json`](../vectors/v1/pairing.json).

## Participants and tokens

A mailbox has at most two participants: participant 1 opened it, participant 2 joined it. Each holds its own **participant token**, 32 random bytes sent as base64url without padding (43 characters), exactly like a session token (auth.md). Every call on an existing mailbox carries it as `Authorization: Bearer <token>`. The server stores only `SHA-256(token bytes)` and compares in constant time.

A participant token is not a session: it grants nothing outside its mailbox, and session tokens grant nothing inside one.

## Endpoints

| Method and path | Request | Response |
|---|---|---|
| `POST /v1/pairing` | `OpenPairingRequest` (may be empty) | `201 OpenPairingResponse{mailbox_id, token, code, expires_ms}` |
| `POST /v1/pairing/join` | `JoinPairingRequest`, exactly one of `code` and `mailbox_id` | `200 JoinPairingResponse{mailbox_id, token, expires_ms}` |
| `PUT /v1/pairing/{id}/messages` | `PostPairingMessageRequest{seq, body}` | `200 PostPairingMessageResponse{n}` |
| `GET /v1/pairing/{id}/messages?after=<n>` | none | `200 GetPairingMessagesResponse{messages, peer_joined, expires_ms}` |
| `DELETE /v1/pairing/{id}` | none | `204` |

`{id}` is the mailbox id in its URL form (encoding.md). None of these endpoints takes a session.

### Open

Creates a mailbox with a fresh random id and a fresh **mailbox code**: 8 characters of lowercase RFC 4648 base32 (`a-z`, `2-7`), 40 random bits. The code is unique among open mailboxes. The mailbox expires 10 minutes after it is opened (`expires_ms`); nothing extends it.

### Join

- `code`: the code as shown, in lowercase. Apps may show it in upper case and accept either from the person, but send lowercase. Anything else is `malformed`.
- `mailbox_id`: 16 bytes, from the QR code.
- Both or neither: `malformed`.

The caller becomes participant 2. If the mailbox already has a participant 2, **the mailbox is destroyed** and the caller gets `not_found`: someone besides the two devices knows its code or id, so the pairing ends (security.md section 5). The two devices learn of it because their next call gets `not_found`.

### Post

`seq` is the sender's own sequence number: 1 for its first message, 2 for its second. `n` in the answer is the message's number in the mailbox, counting both participants' messages from 1 in the order the server stored them.

- `seq` equal to one more than the sender's last: stored, `n` returned.
- `seq` of a message already stored, with the identical `body`: a retry. Nothing changes; the stored `n` is returned.
- Any other `seq`, or a used `seq` with a different body: `sequence_conflict`.
- `body` empty or over 69,632 bytes (68 KB): `malformed`. A request body over the route's limit: `too_large`.
- A message that would take the mailbox over 16 messages or 73,728 bytes (72 KB) of bodies in all: `too_large`.

Participant 1 may post before anyone has joined.

### Read

Returns the **other** participant's messages with `n > after`, in order. `after` is a decimal number without leading zeros, at most `2^32 - 1`, and defaults to 0; any other query is `malformed`.

When there are none, the server waits up to 20 seconds for one, then answers with an empty list. It also answers as soon as a participant 2 joins, so participant 1 can show that the other device has connected. `peer_joined` says whether participant 2 has joined. A mailbox destroyed during the wait is `not_found`.

### Close

Either participant destroys the mailbox, with its messages. Devices close the mailbox when the pairing ends, whether it succeeded or not.

## Errors

Every way of not being a participant of an open mailbox is `404 not_found`: an unknown or malformed id, a missing, malformed or wrong token, an expired or destroyed mailbox, an unknown code. Nothing tells a caller whether a mailbox exists unless it holds a token for it.

| HTTP | Code | When |
|---|---|---|
| 400 | `malformed` | Undecodable request, bad code or id form, bad query, empty or oversized body |
| 404 | `not_found` | As above, and a join to a mailbox that already has two participants |
| 409 | `sequence_conflict` | A post that does not continue the sender's sequence |
| 413 | `too_large` | The request body over its limit, or the mailbox's messages or bytes spent |
| 429 | `rate_limited` | See below |

## Limits

| Thing | Limit |
|---|---|
| Life | 10 minutes from opening |
| Participants | 2 |
| Messages | 16 |
| One message body | 69,632 bytes |
| All message bodies | 73,728 bytes |
| Read wait | 20 seconds |

Rate limits (server.md section 5): every pairing request per IP address (`ip_pairing`); joins per IP address on top of that (`ip_pairing_join`, 5 a minute by default), which makes guessing codes hopeless; posts per mailbox (`mailbox`); and a server-wide cap on mailboxes opened (`server_pairing_open`).

A code has 40 bits. With the join limit, one address makes at most about 50 guesses during a mailbox's life. A guess that lands only gets the guesser into the mailbox as participant 2. It learns nothing it can use: the bodies are sealed under a key it does not have, and the person's own device then joins as a third participant, which destroys the mailbox.

## What the server keeps

The mailbox id, `SHA-256` of the code and of each token, the expiry, and the message bodies with their sender and numbers. Nothing about the account being joined. Expired mailboxes are deleted by the janitor; codes, tokens and bodies are never logged.

## The exchange

What N and E post to each other. The server relays it without decoding it. It authenticates both directions through something the server cannot touch (security.md section 5): a secret on the screen, or digits the person compares.

### Notation

- `||` is concatenation. `ctx(c)` is the ASCII context string `c` followed by one `0x00` byte. No context contains `0x00`, so no value made for one purpose is valid for another.
- `H(x)` is SHA-256. `HMAC(K, c, x)` is HMAC-SHA-256 with key `K` over `ctx(c) || x`. `HKDF(ikm, salt, info, L)` is HKDF-SHA-256 (RFC 5869); `-` is an empty salt.
- `mb` is the mailbox's 16-byte id.
- Every value fed to a hash, tag or derivation below is fixed length, so no two inputs share an encoding.
- HPKE is the v1 suite of security.md section 2: base mode, `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305` (RFC 9180 ids `0x0020`, `0x0001`, `0x0003`), single-shot.

### Messages

Every mailbox body is one serialized `PairingStep` with exactly one arm set. Every message of the exchange is decoded under the strict rules of [encoding.md](encoding.md) (`AccountSecrets.epochs` is its one repeated field), and every hash and tag is over the bytes as received, never re-encoded.

| Value | What it is |
|---|---|
| `M_N` | A serialized `DeviceOffer`: N's `device_id`, `dsk_public`, `dxk_public`, and a fresh X25519 key `e_N` used only for this pairing. `h_N = H(M_N)` |
| `A` | A serialized `AccountStatement`: the `account_id`, the AIK in force, and the chain head `(head_seq, head_hash)` E has verified from genesis, before it adds N. `h_A = H(A)` |
| `entry` | N's `DeviceEntry` for the link that adds it (chain.md), with `sealed_label` empty |

A receiver checks every key it receives as signatures.md says (Ed25519 for the DSK and AIK, X25519 for the DXK, `e_N` and `e_E`) and every id and hash for its length, and ends the pairing on any failure.

### Flows

There are three flows. Each ends with the same three steps, once both devices hold the **pairing key** `K` and N holds an authenticated `A`.

**N shows the code** (the default). N opens the mailbox, posts step 1, and shows

```
koda-cloud://pair?v=1&s=<origin>&m=<mailbox id>&d=<h_N>#<t>
```

`origin` is the server's canonical origin (auth.md), percent-encoded; `mailbox id` is in its URL form; `h_N` and the 32-byte random **pairing secret** `t` are base64url without padding. The secret is after `#` and is never sent anywhere. `K = HKDF(t, -, "koda-cloud/v1/pair-key", 32)`.

| # | From | Step | Contents |
|---|---|---|---|
| 1 | N | `device_offer` | `offer = M_N`, no tag |
| 2 | E | `account_offer` | `statement = A`, `tag = HMAC(K, "koda-cloud/v1/pair-account", mb \|\| h_N \|\| h_A)` |

E scans the code, refuses an `origin` other than its own server's, joins with the mailbox id, reads step 1, and requires `H(offer)` to equal `d` in constant time. It asks the person to confirm the device, then posts step 2. N checks the tag in constant time before it uses `A`.

**E shows the code** (a computer without a camera, scanned by a phone). E opens the mailbox and shows the same URI with `a=<H(aik_public)>` in place of `d`, where `aik_public` is the AIK in force; `K` is derived from `t` as above. N joins with the mailbox id.

| # | From | Step | Contents |
|---|---|---|---|
| 1 | N | `device_offer` | `offer = M_N`, `tag = HMAC(K, "koda-cloud/v1/pair-device", mb \|\| h_N)` |
| 2 | E | `account_offer` | as above |

E checks step 1's tag in constant time, then asks the person to confirm. N requires step 2's tag to verify and `H(aik_public)` of `A` to equal `a`.

**Digits** (two computers, no camera). N opens the mailbox and shows its 8-character code; the person types it on E, which joins with it.

| # | From | Step | Contents |
|---|---|---|---|
| 1 | N | `commitment` | `commitment = H(ctx("koda-cloud/v1/pair-commit") \|\| M_N)` |
| 2 | E | `key_share` | E's fresh X25519 key `e_E`, and `statement = A` |
| 3 | N | `device_offer` | `offer = M_N`, no tag |

N posts step 3 only after it has read step 2; E requires the commitment to match `M_N`. Both then compute

```
T      = H(ctx("koda-cloud/v1/pair-transcript") || mb || commitment || e_E || h_A || h_N)
digits = big-endian uint64 of HKDF(T, -, "koda-cloud/v1/pair-digits", 8), mod 1 000 000, as 6 decimal digits
K      = HKDF(X25519(e_N, e_E), T, "koda-cloud/v1/pair-key", 32)
```

refuse an all-zero X25519 result, and show the digits. The person confirms they match on both screens.

Why this holds against a server in the middle: the commitment fixes `M_N` before anyone sees `e_E`, and it hashes under its own context, so it does not reveal `h_N`. The digits depend on `h_N` and on `e_E`, so the server must pick the `e_E` it sends N before it can compute N's digits, and must commit to an `M_N` towards E before it sees E's `e_E`. Each side's digits are then random to it, and they match at most one time in a million.

**Then, in every flow:**

| # | From | Step | Contents |
|---|---|---|---|
| n | N | `device_binding` | `entry`. Its `device_keys` holds exactly `M_N`'s `device_id`, `dsk_public` and `dxk_public` and an empty `sealed_label`; its `device_signature` is N's binding signature (chain.md) under `A`'s `account_id` and AIK |
| n+1 | E | `account_secrets` | `link_hash`, `sealed_secrets`, `confirm`, below |
| n+2 | N | `finished` | `tag = HMAC(K, "koda-cloud/v1/pair-finished", mb \|\| h_N \|\| link_hash)` |

- N signs its binding only once `A` is authenticated: by step 2's tag, or by the person confirming the digits. In the digits flow, posting `device_binding` is N's confirmation.
- E requires `device_keys` to be exactly as stated and the signature to verify, then appends the `add_device` link with `entry` (`POST /v1/chain`). Posting the link is E's confirmation. `link_hash` is that link's hash (chain.md).
- `sealed_secrets = enc || ct`: HPKE to `e_N`, info `koda-cloud/v1/pair-secrets`, associated data `mb || h_N`, over a serialized `AccountSecrets`.
- `confirm = HMAC(K, "koda-cloud/v1/pair-confirm", mb || h_N || h_A || link_hash || H(sealed_secrets))`.

N checks `confirm` in constant time before it uses anything in that step: anyone who knows `e_N`'s public half can seal something to it, the server included, but only a holder of `K` can produce `confirm`. N then opens the secrets and requires:

1. `account_id` equals `A`'s, and the public key of `aik_seed` equals `A`'s AIK;
2. `epochs` runs from epoch 0 without gaps, every ARK is 32 bytes, and `rxk_public` and `rsk_public` pass their key checks;
3. after signing in with its DSK (auth.md), the chain it fetches verifies from genesis and contains `A`'s head, and after it the link with hash `link_hash`, signed by `A`'s AIK, adding exactly `entry`;
4. the newest epoch in `epochs` is the chain's epoch at that link.

Then N posts `finished`, deletes `e_N`, `t` and `K`, and closes the mailbox. E shows the pairing as done once the `finished` tag verifies. N then names itself with a `rename_device` link: its label is sealed under an account key, which N has only now.

Either device ends the pairing and closes the mailbox on a wrong hash, tag, commitment, signature or key, a step out of order, the mailbox going away, or the person declining. A pairing that ends before N opens the secrets leaves N with nothing of the account.

### Vectors

[`vectors/v1/pairing.json`](../vectors/v1/pairing.json) holds every value above for one pairing: the keys of both devices and of the account, `M_N`, `A`, `entry`, the chain with the link adding N, the account secrets and their sealed form, the digits flow's commitment, transcript, shared secret and digits, and for each flow its code, pairing key, tags and every mailbox body in order. HPKE sealing is randomized, so a client checks opening against `sealed_secrets`, and checks its own sealing by opening what it sealed. The vectors are generated by `spec/gen`, outside the server, which never seals or opens anything; the server's tests check the chain in them with the server's own verifier.
