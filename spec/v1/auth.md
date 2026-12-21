# v1 authentication

A device authenticates by signing a server challenge with its DSK (security.md section 8). There are no passwords.

## Server identity

```
server_id = SHA-256("koda-cloud/v1/server-id" || 0x00 || origin)
```

`origin` is the canonical origin of the server's public URL: lowercase scheme, `://`, host, and `:port` only when the port is not the scheme's default; no path and no trailing slash. The host is a lowercase ASCII name (IDNA hosts in their punycode form), a dotted-quad IPv4 address, or an IPv6 address in brackets written as RFC 5952 says (lowercase, longest run of zeros compressed, no zone), the form URL libraries serialize. For example `https://cloud.example.org`, `https://cloud.example.org:8443`, `https://[2001:db8::1]`.

The client computes it from the server URL it is configured with. The server computes it from its `public_url` setting, never from request headers. A client refuses to sign when the `server_id` in a challenge differs from its own, so a signature made for one server is useless at another.

A server reachable at more than one address may list the others as `public_url_aliases` (at most 4). It then accepts every signature in this protocol (registration, sessions, recovery, replacing the recovery key, deletion) made for any of its own identities, and a challenge carries the identity of the alias whose host the request was sent to (the `Host` header, a default port ignored), or that of `public_url` for any other host. The header only chooses among the server's own identities: a forged one can only make a client refuse the challenge. A signature made for a server that lists neither origin is still refused.

## Challenge

`POST /v1/auth/challenge` with `ChallengeRequest{device_id}` returns `ChallengeResponse{nonce, expires_ms, server_id}`.

- `nonce` is 32 bytes, valid until `expires_ms` (60 seconds), single use.
- The server keeps no state for a challenge it issues. The nonce is a ticket: `issued_ms (8, big endian) || random (8) || HMAC-SHA-256(key, "koda-cloud/v1/challenge-ticket" || 0x00 || purpose (1) || device_id (16) || issued_ms || random)[0:16]`, where `key` is a server secret. Clients treat the nonce as opaque.
- Any well-formed device id gets a challenge, whether the device exists or not, so challenges reveal nothing about which devices exist and cannot exhaust anything. Requests are rate limited per IP.

## Session

`POST /v1/auth/session` with `SessionRequest{device_id, nonce, signature}` returns `SessionResponse{token, expires_ms}`.

`signature` is the DSK's signature with context `koda-cloud/v1/auth-session` over

```
server_id (32) || account_id (16) || device_id (16) || nonce (32)
```

The server, in order:

1. checks sizes [`malformed`];
2. checks the ticket's MAC for this device and purpose, and that it is no more than 60 s old (with 5 s of tolerated clock skew) [`bad_signature`];
3. looks up the device; an unknown device is checked against a fixed dummy key so it costs the same, then refused [`bad_signature`];
4. verifies the signature under the device's DSK from the chain, with the device's own account id [`bad_signature`];
5. refuses a removed device [`device_removed`]. Only a valid signature reaches this step, so only the key's holder learns the device was removed;
6. in one transaction holding the account's lock: re-checks the device is active [`device_removed`], re-checks the challenge's 60 s deadline against the clock at that moment [`bad_signature`], records `SHA-256(nonce)` as spent [`bad_signature` if it already was], and stores the session.

The spent nonce is kept for 2 minutes and 5 seconds past the challenge's deadline, longer than any request may run, so it is never deleted while a request carrying it could still commit; and step 6 refuses a challenge past its deadline whether or not its row is still there. A device removal takes the same account lock, so no session can be created for a device after its removal commits.

Requests are rate limited per IP and by a server-wide ceiling on signature checks.

## Tokens

- A token is 32 random bytes, sent as base64url without padding (43 characters): `Authorization: Bearer <token>`.
- The server stores only `SHA-256(token bytes)`, finds the session by it, and compares it again in constant time.
- A session lasts 1 hour from creation and does not slide. It is bound to one device; removing the device deletes its sessions in the removal's transaction, and every request re-checks the device.
- A missing, malformed, unknown, expired or revoked token is `401 session_expired`. Removing a device deletes its sessions, so its old tokens are revoked tokens and get `session_expired` too; the device learns it was removed when it next signs a challenge (`device_removed` at step 5).
- A chain append re-checks its session under the account lock, so a request that waited for the lock after its session ended (logout, expiry, removal) is refused with `session_expired`.
- `POST /v1/auth/logout` deletes the current session and answers `204`.

## Registration

`CreateAccountRequest.registration_signature` is the AIK's signature with context `koda-cloud/v1/registration` over

```
server_id (32) || genesis link hash (32) || recovery_public_key (32) || SHA-256(wrapped_recovery_bundle) (32)
```

It binds the recovery credentials and the target server to the account, so a genesis link seen elsewhere (another server, a move between servers) cannot be registered here with someone else's recovery key or bundle. A missing or invalid one is `400 bad_signature`, checked after the genesis link itself verifies. Moving an account to another server means signing a new registration for that server.

## Vectors

[`vectors/v1/auth_session.json`](../vectors/v1/auth_session.json): an origin and its `server_id`, a device key from a fixed seed, a nonce, the exact signed message (context included), the signature, a token with its hash, and a registration signature with everything it covers.
