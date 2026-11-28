# v1 pairing mailboxes

A pairing mailbox relays the messages of one pairing between a new device N and a device E already on the account (security.md section 5). The server only relays: it never sees the pairing secret or the pairing key, and message bodies are opaque to it. This file fixes the mailbox. The messages the devices exchange through it, and how they seal and authenticate them, are fixed by security.md section 5; their exact byte layouts and vectors are added here before any app implements pairing.

Messages are in `proto/koda/cloud/v1/pairing.proto`.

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
