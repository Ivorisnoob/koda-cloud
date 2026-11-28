# Security

Koda Cloud is designed so that **a fully compromised server learns as little as possible and can change nothing undetected.** This document is the threat model, the keys, the cryptography, and an honest list of what the server can still see.

Every new endpoint, field or message type updates this document in the same change. A feature that cannot be described here without weakening a guarantee below does not ship.

---

## 1. Threat model

### What we defend against

| Attacker | Can do | Must not be able to |
|---|---|---|
| **Network attacker** (public Wi-Fi, a hostile ISP) | See and alter traffic | Read anything, impersonate a device or the server, replay a command |
| **Compromised or malicious server** (a breach, a rogue operator, a modified self-hosted server) | Read its whole database, alter responses, withhold or reorder messages, run modified code | Read any synced data, presence, room content or friend messages; add a device to an account; forge a change from a device; impersonate a friend; silently drop or roll back a device's changes |
| **Stolen unlocked device** | Everything that device could do, until removed | Keep access after it is removed from another device; read anything written after removal |
| **Stolen locked device** | Copy its storage | Read account keys (they are in the platform keystore, behind the device lock) |
| **Malicious friend** | Everything a friend may see | See what you did not share with them; keep seeing anything after removal; add people to a room without the host's approval |
| **Stranger** | Guess links and ids, flood the server | Find a person, join a room, use an invite meant for someone else, exhaust another account's limits |

### What we do not defend against
- **A device that is compromised while in use** (malware with root, a modified app build). It holds the keys; nothing above it can help. Official builds are published only from the family's own repositories.
- **Traffic analysis of size and timing.** Padding (section 6) blurs it; it does not remove it.
- **The friend graph being visible to the server** (section 7).
- **Losing every device and the recovery key.** The data is gone by design.

---

## 2. Cryptography

One fixed suite per protocol version. There is no negotiation and no fallback: a client and server either speak `v1` or refuse.

| Purpose | Primitive |
|---|---|
| Symmetric encryption | XChaCha20-Poly1305 (192-bit random nonces, so random nonces are safe at any volume) |
| Signatures | Ed25519 |
| Key agreement and sealing to a public key | HPKE (RFC 9180), base mode, `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305` |
| Key derivation | HKDF-SHA-256 with a distinct, versioned `info` label for every use (`koda-cloud/v1/...`) |
| Hashing | SHA-256 |
| Groups (rooms, friend presence) | MLS (RFC 9420), ciphersuite `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (0x0003) |
| Server session tokens | 256-bit random, stored only as SHA-256 |

- **All client cryptography lives in `core/`** (Rust: RustCrypto and OpenMLS), shared by every app. No app implements a primitive itself.
- **One signature profile.** Every signature is over `context || 0x00 || message` with a distinct context per purpose, so a signature made for one thing never verifies as another. Ed25519 public keys must be canonical points of prime order, signatures must have a canonical `R` not of small order and `S < L`, and X25519 keys must not be of low order. The server and `core/` apply the same checks ([spec/v1/signatures.md](../spec/v1/signatures.md)).
- **Test vectors** for every derivation, envelope and message are in `spec/vectors/`, and every client and the server run them in CI.
- **Post-quantum.** `v2` will move pairing, key sealing and MLS to hybrid X25519 + ML-KEM-768 once the libraries all four platforms use support it. Data encrypted under `v1` stays readable; the suite is recorded on every envelope.

---

## 3. Keys

```
Recovery key (RK, 256-bit, 24 words, shown once)
  └─ wraps ─▶ Account secrets bundle (stored on the server, encrypted)

Account secrets (held by every linked device, never by the server in the clear)
  ├─ Account identity key (AIK)      Ed25519   signs the device chain and friend bindings
  ├─ Account exchange key (AXK)      X25519    friends seal to it
  └─ Account root key (ARK_e)        32 bytes  one per epoch e; rotates when a device is removed
        └─ HKDF ─▶ collection key CK(e, collection)   encrypts sync ops and snapshots
        └─ HKDF ─▶ presence key PK(e)                 encrypts presence to your own devices

Per device (generated on the device, private halves never leave it)
  ├─ Device signing key (DSK)        Ed25519   authenticates to the server, signs every op
  └─ Device exchange key (DXK)       X25519    receives sealed key updates

Per blob
  └─ Blob key (random 32 bytes)      carried inside the encrypted op that references the blob
```

- **Where keys are kept.** Account secrets and device private keys are stored in the platform keystore: Android Keystore (wrapping key, hardware-backed where available), the Apple Keychain (`ThisDeviceOnly`, never synced to iCloud), Windows DPAPI under the user's credentials. A backup of the device's files does not contain them.
- **Account ids** are random 128-bit values, not derived from anything about the person.
- **Collection keys** are derived per collection (`history`, `likes`, `playlists`, `subscriptions`, `blocklist`, `taste`, `video_progress`, `search_history`, `profile`, `youtube_accounts`, `settings`) so a bug in one collection's handling cannot be used to decrypt another's.

---

## 4. The device chain

The list of devices on an account is a **signed, append-only chain**, verified by every device. It is what stops a server from adding a device of its own.

- Link 0 (genesis) states the account id, the AIK public key and the first device's keys, signed by the AIK.
- Every later link - add a device, remove a device, rotate the ARK epoch, rename - is signed by the AIK, and includes the hash of the previous link and a sequence number.
- **Every device in a link proves it holds its DSK**: the device signs its own keys together with the account id and the AIK. No account can list another account's device key as its own, and the server refuses a device id, DSK or DXK that has been used before, so a removed device never shares an exchange key that later epochs are sealed to.
- **Creating an account binds the recovery credentials**: the AIK signs the server's identity, the genesis link's hash, the recovery public key and the hash of the wrapped bundle, so a genesis link seen elsewhere cannot be registered with someone else's recovery data.
- **Removing a device moves the account to the next key epoch in the same link**, so there is never a committed removal whose old epoch is still current.
- Device names and platforms ride in the chain encrypted (`sealed_label`); the server stores them without being able to read them.
- **Signed links are decoded strictly**: no unknown or repeated fields, one body, minimal encodings, so the server and every client give one link one meaning ([spec/v1/encoding.md](../spec/v1/encoding.md)).
- **A device accepts a public key only if it appears in a chain it has verified from genesis.** The server stores the chain and hands it out; it cannot produce a valid link because it does not hold the AIK. The server also verifies every link before storing it, under the account's lock, so two links can never both take one sequence number on the server ([spec/v1/chain.md](../spec/v1/chain.md)).
- **Every device shows a notice for every new link it has not seen** ("Koda on a Windows PC was added 2 minutes ago"), and the device list is read from the chain, not from the server's opinion.
- A server that serves two different chains to two devices (a fork) is detected: devices exchange their latest chain hash inside encrypted sync ops, and a mismatch is shown as a security warning and stops sync.

---

## 5. Pairing a device

The new device N proves its keys to an existing device E through something the server cannot touch: the screen.

### With a camera (default)
1. N generates its DSK and DXK and an ephemeral X25519 key `e_N`, opens a **pairing mailbox** on the server (random id, 10-minute life, two participants, single use), and posts its public keys there.
2. N shows a QR code: `koda-cloud://pair?v=1&s=<server>&m=<mailbox>&k=<e_N public>&d=<SHA-256 of N's DSK and DXK public keys>`.
3. E scans it, reads N's public keys from the mailbox, and **checks them against `d`**. A server that swapped them is caught here.
4. E asks the person to confirm ("Add Koda on Windows PC to your account?"), appends an AIK-signed chain link adding N, and posts it.
5. E seals the account secrets to `e_N` with HPKE, binding the mailbox id and both devices' keys as associated data, and posts the sealed bundle to the mailbox.
6. N opens it, verifies the chain from genesis including its own link, and deletes `e_N`. The mailbox is destroyed.

Either side can show the code; a computer without a camera shows it and the phone scans.

### Without a camera (two computers)
Numeric comparison, as in Bluetooth pairing:
1. N opens a mailbox and shows a short mailbox code (8 characters, base32, 10-minute life). The person types it on E.
2. N posts a **commitment** `H(e_N)`; E posts `e_E`; N then reveals `e_N`. The commitment stops an attacker from choosing a key after seeing the other side's.
3. Both devices display six digits derived from the whole transcript with HKDF. The person confirms they match on both screens.
4. Steps 4 to 6 above follow.

A mismatch, a second participant, or an expired mailbox ends the attempt; a mailbox is never reused.

---

## 6. Encrypted data

### Sync operations
Every change a device makes is one **op**, appended to that device's own feed for one collection.

- The op's plaintext carries the change, a hybrid logical clock timestamp, the device id, the feed sequence number, the hash of the device's previous op in that feed, and the hash of the device chain head it was written under.
- The plaintext is **signed with the device's DSK, then encrypted** with `CK(e, collection)`. Signing inside the encryption keeps the signer hidden from the server while letting every device attribute and verify each op.
- The envelope's associated data binds the account id, collection, device id, sequence number and key epoch, so the server cannot move an op to another feed, collection, account or position.
- Sequence numbers and the previous-op hash make a **dropped, reordered or replayed op detectable**. Devices report the heads they have seen inside their own ops, so a server that withholds one device's changes from another is caught.
- **Padding.** Every ciphertext is padded to the next size bucket (256 B, 1 KB, 4 KB, 16 KB, 64 KB, then 64 KB steps), so the server cannot tell a like from a rename by size.

### Snapshots and restore points
A device periodically writes an encrypted snapshot of a collection, with the feed heads it includes. The server can then discard ops covered by a snapshot that every active device has acknowledged. Restore points are snapshots kept for the configured number of days.

### Blobs
Profile pictures and playlist covers are encrypted with a fresh random key and stored by the SHA-256 of the ciphertext. The key travels only inside the op that references the blob. The server stores opaque bytes of a padded size.

### What is never encrypted, because the server needs it
Account id, device ids, device public keys, collection name, sequence number, key epoch, ciphertext size bucket, and timestamps of receipt. The server also records when each device last opened a session (for the device list), and holds one secret of its own: the key that MACs authentication challenges, which protects no account data.

---

## 7. Friends, presence and rooms

### Friend invites
- An invite is `koda-cloud://invite?v=1&s=<server>&i=<invite id>#<secret>.<AIK fingerprint>`. The server stores only the SHA-256 of the secret, the inviter, an expiry (7 days by default) and a use count (1 by default).
- The person accepting fetches the inviter's AIK from the server and **checks it against the fingerprint in the link**, so a server cannot substitute a key. The accepting app then exchanges its own AIK and AXK with the inviter through the server, sealed with HPKE.
- **Safety codes.** Each friendship has a 60-digit code derived from both AIKs, shown as a QR to scan in person. A friend whose key changes is flagged until re-verified.

### Presence
- Your own devices receive presence encrypted with `PK(e)`.
- Friends receive it through an **MLS group per sharer** whose members are the friends that person shares with. Removing a friend from it is an MLS commit, so the removed friend cannot read anything after that point (forward secrecy and post-compromise security come from MLS, not from code of ours).
- Sharing per friend is a membership choice, enforced by keys, not by a server-side filter.

### Rooms
- A room is an MLS group whose members are the participants' devices. Each device's MLS credential is its DSK, and every device checks that the DSK appears in the participant's verified device chain.
- **Only a member can add a member.** The server orders commits for each group (it accepts the first commit for an epoch and rejects the rest) but cannot create one. A join request reaches the host's devices; the host approves it; the host's device commits the add.
- Room messages - the playing song, its position, the queue, reactions, chat - are MLS application messages. The server routes them by group id.

### What the server sees here
That two accounts are friends; which accounts are in which room and when; the size and timing of messages. It never sees what is shared, played or said.

---

## 8. Authentication to the server

- No passwords. A device authenticates by signing a server challenge with its DSK: `POST /v1/auth/challenge` returns a 32-byte nonce valid for 60 seconds; `POST /v1/auth/session` returns a session token if the signature verifies and the device is current in the account's chain.
- **The signature is bound to the server, the account and the device**: the DSK signs the server's identity (a hash of its public origin), the account id, the device id and the nonce. A signature made for one server is useless at another.
- **Challenges hold no server state until they are used.** The nonce is a ticket the server MACs with its own key, so anyone may ask for any device's challenge without filling a table, using up another device's attempts, or learning whether the device exists. A nonce is recorded as spent in the same transaction that creates the session, which makes it single use.
- Only a valid signature from a removed device is told `device_removed`; every other failure is the same `bad_signature`.
- Session tokens are 256-bit random, stored only as SHA-256, compared in constant time, valid for 1 hour without sliding, and bound to one device. Removing the device revokes its sessions at once: the removal and every session creation take the same account lock, so no session can be created for a device after its removal commits, every request re-checks the device, and a chain change re-checks its session under the lock, so a request that outlived its session while it waited cannot commit.
- **Every command between devices carries its own signature**, a per-device counter and a timestamp; receivers reject anything older than 60 seconds or not above the last counter seen. Remote control cannot be replayed even by the server.

---

## 9. Removing a device

1. Another device appends a signed "remove" link to the chain. The link also names the next key epoch, so the removal and the move to the new epoch are one step.
2. It generates the new ARK for that epoch and seals it with HPKE to each remaining device's DXK, then rotates the account's presence and MLS memberships.
3. The server revokes the removed device's sessions in the same transaction that stores the link, and refuses its key from then on.
4. Everything written after the rotation uses the new epoch. Data the removed device already had, it keeps - no system can take back what a device has already read - but it cannot read anything new.

---

## 10. Recovery

- The recovery key is 256 random bits shown once as 24 words (BIP-39 word list, with its checksum). It is not a password and is never typed into a server.
- `HKDF(RK)` gives a wrapping key, which encrypts the account secrets bundle (AIK, AXK, every ARK epoch). The server stores the wrapped bundle.
- `HKDF(RK)` also gives a separate Ed25519 key; its public half is registered with the account. Fetching the wrapped bundle requires signing a challenge with it, so nobody can download the bundle to attack it offline, even though at 256 bits they could not succeed anyway.
- Recovering on a new device adds that device to the chain and **immediately rotates the ARK epoch**, and every other device is told.
- The recovery key can be shown again from any linked device (after the device's own lock check) and can be replaced, which re-wraps the bundle.
- A passphrase-based recovery, if it is ever added, will use OPAQUE so the server never sees the passphrase or anything it can guess against.

---

## 11. Data rules

- **YouTube accounts are listed, never logged in.** The `youtube_accounts` collection's schema has name, channel id, handle, picture URL and brand-account flag. There is no field for a cookie, token or password, and the apps' encoders reject unknown fields. Each device signs in to YouTube itself.
- **Incognito** devices produce no history, search or progress ops and publish no presence.
- **Deletion is real.** Deleting an account removes every row and blob for it at once, and backups of the server database age out within the operator's retention window, stated on the server's status page.
- **Logs** never contain ciphertext, tokens, invite secrets, mailbox codes or request bodies. IP addresses are used in memory for rate limiting and are not written to logs by default.

---

## 12. Engineering rules

- **The server never imports a decryption routine.** It verifies device signatures on authentication only. A server package that imports `core` or an AEAD for data is a bug.
- **Every decoder is fuzzed** (Go native fuzzing on the server, `cargo fuzz` in `core`), and every size, count and depth is bounded before allocation.
- **Constant-time comparisons** for every token, hash and secret.
- **Dependencies are few and justified** in the commit that adds them. CI runs `govulncheck`, `go mod verify`, `cargo audit` and `cargo deny`.
- **Releases are reproducible and signed**: `-trimpath` Go builds, a published SBOM, and signatures on every binary and container image.
- **Disclosure.** Vulnerabilities are reported privately through GitHub's security advisories. A fix ships before details are published, and the advisory credits the reporter unless they ask otherwise.
- **An independent audit** of `core/` and the protocol happens before the first stable release.

---

## 13. Open questions

Weaknesses found in review and not yet settled. Each is fixed in the design, and then in this document, before the part it affects is built. Reviews and proposals are welcome as ordinary issues.

1. **A new device has no trust anchor for the account it joins.** In pairing (section 5) the new device learns the account's identity key through the server and never authenticates it, so a malicious server could hand it a substitute account. The likely fix: the QR code carries a one-time secret that never passes through the server, and the existing device proves the account identity key to the new device with it; in the no-camera flow, the six digits both devices compare confirm the same thing.
2. **A removed device keeps the account identity key.** Every linked device holds the AIK, so a removed device working with a malicious server could still sign chain links that admit new devices. Removing it from the chain (section 9) does not take the key away. The likely fix: replace the AIK whenever a device is removed, with the old key signing the hand-over and the new one reaching only the devices that remain.
