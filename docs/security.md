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
Recovery key (RK, 256-bit, 24 words, shown once, kept by no device)
  └─ HKDF ─▶ recovery sealing key (RXK)     X25519    the bundle is sealed to its public half
  └─ HKDF ─▶ recovery signing key (RSK)     Ed25519   unlocks the bundle's download
        Account secrets bundle (stored on the server, sealed to RXK, signed by the AIK)

Account secrets (held by every linked device, never by the server in the clear)
  ├─ Account identity key (AIK)      Ed25519   signs the device chain; replaced when a device is removed
  ├─ Account exchange key (AXK)      X25519    friends seal to it
  ├─ Account root key (ARK_e)        32 bytes  one per epoch e; rotates when a device is removed
  └─ RXK and RSK public halves                 so any device can re-seal the bundle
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
- Every later link - add a device, remove a device, rotate the ARK epoch, rename - is signed by the AIK in force, and includes the hash of the previous link and a sequence number.
- **Every device in a link proves it holds its DSK**: the device signs its own keys together with the account id and the AIK in force. No account can list another account's device key as its own, and the server refuses a device id, DSK or DXK that has been used before, so a removed device never shares an exchange key that later epochs are sealed to.
- **Creating an account binds the recovery credentials**: the AIK signs the server's identity, the genesis link's hash, the recovery public key and the hash of the wrapped bundle, so a genesis link seen elsewhere cannot be registered with someone else's recovery data.
- **Removing a device moves the account to the next key epoch and to a new AIK in the same link**, so there is never a committed removal whose old epoch or old AIK is still current. Every linked device holds the AIK, so the removed device still has the outgoing one; the hand-over makes that key useless:
  - The remaining device that writes the removal generates a fresh AIK. The link, signed by the outgoing AIK, names the new public key, and carries a hand-over statement (account id, sequence number, previous link hash, outgoing and new key) signed by both keys: the outgoing key authorizes the hand-over, the new one proves whoever wrote it holds it.
  - Every later link must verify under the new AIK. A link signed by the outgoing key cannot continue the chain, and one it signs for an earlier sequence number is a fork, refused by the server (the sequence number is taken) and caught by the devices' head comparison below.
  - The new AIK reaches only the devices that remain, sealed with HPKE to each one's DXK together with the new epoch's ARK (section 9), and the recovery bundle is re-sealed in the same request (section 10).
  - A device cannot write its own removal (it would learn the new key): another device removes it. A hand-over to a key the account has had before, or to any device's DSK, is refused, since a removed device may hold the old key.
  - The genesis AIK still names the account for friends; they follow it to the current AIK through the hand-over statements (section 7).
- Device names and platforms ride in the chain encrypted (`sealed_label`); the server stores them without being able to read them.
- **Signed links are decoded strictly**: no unknown or repeated fields, one body, minimal encodings, so the server and every client give one link one meaning ([spec/v1/encoding.md](../spec/v1/encoding.md)).
- **A device accepts a public key only if it appears in a chain it has verified from genesis**, each link under the AIK in force at that point. The server stores the chain and hands it out; it cannot produce a valid link because it does not hold the AIK. The server also verifies every link before storing it, under the account's lock, so two links can never both take one sequence number on the server ([spec/v1/chain.md](../spec/v1/chain.md)).
- **Every device shows a notice for every new link it has not seen** ("Koda on a Windows PC was added 2 minutes ago"), and the device list is read from the chain, not from the server's opinion.
- A server that serves two different chains to two devices (a fork) is detected: devices exchange their latest chain hash inside encrypted sync ops, and a mismatch is shown as a security warning and stops sync.

---

## 5. Pairing a device

Pairing has to authenticate both directions through something the server cannot touch: the existing device E must learn N's real keys, and the new device N must learn the real account it is joining. N has no account yet, so it cannot check anything the server tells it about one. Everything N trusts comes from E through the screen, or through a key only N and E hold.

Each pairing therefore establishes a **pairing key** `K` that never passes through the server: from a one-time secret in the QR code, or, without a camera, from a key exchange the person confirms by comparing digits. E proves the account to N with `K`.

N's opening message `M_N` is its DSK, DXK and a fresh ephemeral X25519 key `e_N`, all public. E's account statement `A` is the account id, the AIK in force and the chain head (sequence number and hash) E has verified, before it adds N.

### With a camera (default)
1. N generates its DSK, DXK, `e_N` and a 32-byte random **pairing secret** `t`. It opens a **pairing mailbox** on the server (random id, 10-minute life, two participants, single use) and posts `M_N` there.
2. N shows a QR code: `koda-cloud://pair?v=1&s=<server>&m=<mailbox>&d=<SHA-256(M_N)>#<t>`. The secret travels only from screen to camera; the server never sees it. `K = HKDF(t, info "koda-cloud/v1/pair-key")`.
3. E scans it, reads `M_N` from the mailbox, and **checks it against `d`**. A server that swapped N's keys is caught here.
4. E asks the person to confirm ("Add Koda on Windows PC to your account?") and posts `A` with a tag `HMAC-SHA-256(K, "koda-cloud/v1/pair-account" || 0x00 || mailbox id || SHA-256(M_N) || SHA-256(A))`. N checks the tag before it uses `A`, so a server cannot point N at another account.
5. N signs its device binding (section 4) for the account and AIK in `A`, and posts it. Every device in the chain must prove it holds its DSK for this account and this AIK, and N can only do that once it knows them. E checks the binding is for exactly the keys in `M_N`, then appends the AIK-signed link adding N.
6. E seals the account secrets to `e_N` with HPKE, binding the mailbox id and `SHA-256(M_N)` as associated data. It posts the sealed bundle together with a **confirmation tag** `c = HMAC-SHA-256(K, "koda-cloud/v1/pair-confirm" || 0x00 || mailbox id || SHA-256(M_N) || SHA-256(A) || hash of the link adding N || SHA-256(sealed bundle))`.
7. N checks `c` in constant time before it uses anything it received. Anyone who knows `e_N`'s public half can seal something to it, including the server; only a holder of `K` can produce `c`. N then opens the bundle and requires its account id and AIK to equal those in `A`. It verifies the chain from genesis and requires it to contain the head in `A`, and after it the link adding N with the hash in `c`, signed by the AIK in `A`. It posts a last tag so E can show the pairing as done, deletes `e_N`, `t` and `K`, and destroys the mailbox.

Either side can show the code; a computer without a camera shows it and the phone scans. When E shows it, the QR code carries `a=<SHA-256 of the AIK in force>` instead of `d`, and the same `#<t>`. N then posts `M_N` with a tag `HMAC-SHA-256(K, "koda-cloud/v1/pair-device" || 0x00 || mailbox id || SHA-256(M_N))`, which E checks in place of `d`. N checks the AIK in `A` against `a` as well as the tag.

### Without a camera (two computers)
Numeric comparison, as in Bluetooth pairing:
1. N opens a mailbox and shows a short mailbox code (8 characters, base32, 10-minute life). The person types it on E.
2. N posts a **commitment** to `M_N`, a hash of it under its own context, so the commitment does not reveal `SHA-256(M_N)`. E then posts its ephemeral key `e_E` together with `A`. After that, N reveals `M_N`. The commitment stops either side, or the server in the middle, from choosing a key after seeing the other side's.
3. Both devices display six digits derived with HKDF from the transcript: mailbox id, commitment, `e_E`, `SHA-256(A)` and `SHA-256(M_N)`. The person confirms they match on both screens. Matching digits confirm, in one step, N's keys to E and the account and AIK to N. Because the digits depend on `SHA-256(M_N)`, which the commitment hides, a server in the middle cannot compute N's digits before it has chosen the key it sends N, and cannot change what it committed to E after seeing E's key; it matches the digits by chance at most once in a million.
4. `K = HKDF(X25519(e_N, e_E), transcript hash, info "koda-cloud/v1/pair-key")`. A server that relayed the exchange honestly does not hold either private key; one that substituted its own keys produces different digits.
5. Steps 5 to 7 of the camera flow follow, with this `K`. N posting its binding is N's confirmation of the digits; E appending the link is E's.

The exact messages, byte layouts and test vectors are in [spec/v1/pairing.md](../spec/v1/pairing.md#the-exchange).

A mismatch, a wrong tag, a second participant or an expired mailbox ends the attempt; a mailbox is never reused. A pairing that ends before step 7 leaves N with no account secrets at all.

The mailbox itself ([spec/v1/pairing.md](../spec/v1/pairing.md)) adds nothing the devices rely on; it only keeps strangers out of an honest server's relay. Each of the two participants holds its own random token, which the server stores as a hash and compares in constant time; anyone without one gets `not_found` for everything about the mailbox. A third device trying to join destroys the mailbox, so a guessed or photographed code ends the pairing rather than joining it. Mailbox codes, tokens and message bodies are never logged.

What this still assumes: nobody else reads the QR code while the pairing is open. The code fixes the showing side by hash and the other side by the secret, so someone who both photographs it and controls the server within those 10 minutes could forge the side the hash does not fix. When N shows the code, that is the account N joins. When E shows it, that is N's keys, and the person still confirms the device on E (step 4) and every device announces the new link (section 4). Without either the photograph or the server, nothing can be substituted. The numeric flow has no secret on screen; there, an attacker in the middle has one guess in a million at the digits.

---

## 6. Encrypted data

### Sync operations
Every change a device makes is one **op**, appended to that device's own feed for one collection.

- The op's plaintext carries the change, a hybrid logical clock timestamp, the device id, the feed sequence number, the hash of the device's previous op in that feed, and the hash of the device chain head it was written under.
- The plaintext is **signed with the device's DSK, then encrypted** with `CK(e, collection)`. Signing inside the encryption keeps the signer hidden from the server while letting every device attribute and verify each op.
- The envelope's associated data binds the account id, collection, device id, sequence number and key epoch, so the server cannot move an op to another feed, collection, account or position.
- Sequence numbers and the previous-op hash make a **dropped, reordered or replayed op detectable**. Devices report the heads they have seen inside their own ops, so a server that withholds one device's changes from another is caught.
- **The server refuses a new op under any epoch but the account's current one** ([spec/v1/sync.md](../spec/v1/sync.md)), so once a removal commits, nothing new reaches the log under keys the removed device holds. Devices check the epoch themselves too; the server's refusal stops an out-of-date device from writing data the removed device could read.
- **Padding.** Every ciphertext is padded to the next size bucket (256 B, 1 KB, 4 KB, 16 KB, 64 KB, then 64 KB steps), so the server cannot tell a like from a rename by size.

### Snapshots and restore points
A device periodically writes an encrypted snapshot of a collection, with the feed heads it includes, under the current epoch. The server can then discard ops covered by the newest snapshot that every other active device has acknowledged. Restore points are older snapshots, kept for the configured number of days. The server sees a snapshot's collection, size, epoch, heads and times, never its contents; a device trusts a snapshot only through the signatures inside it, as it does ops.

### Blobs
Profile pictures and playlist covers are encrypted with a fresh random key and stored by the SHA-256 of the ciphertext. The key travels only inside the op that references the blob. The server stores opaque bytes of a padded size.

### What is never encrypted, because the server needs it
Account id, device ids, device public keys, every AIK public key the account has had, collection name, sequence number, key epoch, ciphertext size bucket, and timestamps of receipt. The server also records when each device last opened a session (for the device list), and holds one secret of its own: the key that MACs authentication challenges, which protects no account data.

---

## 7. Friends, presence and rooms

### Friend invites
- An invite is `koda-cloud://invite?v=1&s=<server>&i=<invite id>#<secret>.<AIK fingerprint>`. The server stores only the SHA-256 of the secret, the inviter, an expiry (7 days by default) and a use count (1 by default).
- The person accepting fetches the inviter's AIK from the server and **checks it against the fingerprint in the link**, so a server cannot substitute a key. If the inviter removed a device after making the link, the AIK has moved on, and the accepting app follows the hand-over statements from the fingerprinted key to the current one, as below. The accepting app then exchanges its own AIK and AXK with the inviter through the server, sealed with HPKE.
- **Following a friend's AIK.** A removal replaces the AIK (section 4). Each hand-over is a statement (account id, sequence number, previous link hash, outgoing key, new key) signed by both keys. It can be shown on its own, without the device list. A friend accepts a new AIK only through an unbroken run of hand-overs from a key it already trusts. Two different hand-overs from one key are a fork: the friend is flagged and stays on the last key it trusted until re-verified.
- **Safety codes.** Each friendship has a 60-digit code derived from both accounts' genesis AIKs, which never change, shown as a QR to scan in person. A friend whose AIK changes other than by a valid hand-over is flagged until re-verified.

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

1. Another device appends a "remove" link to the chain, signed by the outgoing AIK. A device cannot remove itself. The link names the next key epoch and a freshly generated AIK, with the hand-over signed by both keys (section 4). The removal, the move to the new epoch and the move to the new AIK are one step.
2. It generates the new ARK for that epoch and seals it, with the new AIK, with HPKE to each remaining device's DXK, then rotates the account's presence and MLS memberships.
3. In the same request it sends the recovery bundle, re-sealed with the new AIK and ARK (section 10). The server stores the link, puts the new AIK in force, replaces the bundle and revokes the removed device's sessions in one transaction, and refuses the removed device's key from then on.
4. Everything written after the rotation uses the new epoch, and every later link must be signed by the new AIK. Data the removed device already had, it keeps - no system can take back what a device has already read - but it cannot read anything new, and the AIK it holds can no longer add a device or change the chain.

---

## 10. Recovery

- The recovery key is 256 random bits shown once as 24 words (BIP-39 word list, with its checksum). It is not a password and is never typed into a server.
- **No device keeps the recovery key.** The device that generates it shows it, derives the two keys below, and erases it. A device that kept it could open every later bundle, including one holding the AIK and ARK that replaced the ones it had when it was removed. That would undo the removal (section 9).
- `HKDF(RK)` gives a **recovery sealing key** (RXK, X25519). The account secrets bundle (AIK, AXK, every ARK epoch, and the RXK and RSK public keys) is signed by the AIK in force, with context `koda-cloud/v1/recovery-bundle`, over its contents plus the account id and the chain head it was sealed at. It is then sealed with HPKE to the RXK public key. Devices keep only RXK's public half, so any linked device can re-seal the bundle and none can open it.
- `HKDF(RK)` also gives a separate **recovery signing key** (RSK, Ed25519); its public half is registered with the account. Fetching the wrapped bundle requires signing a challenge with it, so nobody can download the bundle to attack it offline, even though at 256 bits they could not succeed anyway.
- **Every link that changes the bundle's secrets carries the re-sealed bundle in the same request**: a removal (new AIK and ARK) and an epoch rotation (new ARK). The server replaces the stored bundle in the transaction that stores the link, so the bundle never lags the chain, and refuses such a link without one.
- **A recovering device trusts the bundle only through the chain.** Anyone with the RXK public key can seal something to it, the server included. So after opening the bundle, the device verifies the chain from genesis and requires three things: the bundle's AIK is the AIK in force, its signature verifies under that key, and the chain head it names is in the chain. A server that substitutes a bundle is caught. One that serves an old chain with its matching old bundle can only show a past state; the device then appends to a fork that the other devices' head comparison catches (section 4).
- **Recovering** is a signed challenge: the RSK answers a server challenge, which earns a 10-minute grant to read the chain and append one `add_device` link, past the device limit ([spec/v1/recovery.md](../spec/v1/recovery.md)). The server cannot recover an account, since it has no RSK private key, and a grant can add a device only with a link signed by the AIK from the bundle.
- Recovering on a new device adds that device to the chain and **immediately rotates the ARK epoch**, and every other device is told. The app then asks the person to remove the devices they lost; each removal also replaces the AIK, which the lost devices held.
- The recovery key **can be replaced** from any linked device (after the device's own lock check). The device generates a new RK, shows it once, re-seals the bundle to the new RXK, and registers the new RSK public key, in a request signed by the AIK that names the key it replaces, so a replayed replacement cannot bring back words that were replaced. It **cannot be shown again**, because no device has it; a person who has lost their words but still has a device replaces them.
- A passphrase-based recovery, if it is ever added, will use OPAQUE so the server never sees the passphrase or anything it can guess against.

---

## 11. Data rules

- **YouTube accounts are listed, never logged in.** The `youtube_accounts` collection's schema has name, channel id, handle, picture URL and brand-account flag. There is no field for a cookie, token or password, and the apps' encoders reject unknown fields. Each device signs in to YouTube itself.
- **Incognito** devices produce no history, search or progress ops and publish no presence.
- **Deletion is real.** It needs a session and a fresh challenge signed by the device's DSK, so a stolen token alone cannot do it. Deleting an account removes every row and blob for it at once, in one transaction, and backups of the server database age out within the operator's retention window, stated on the server's status page.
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

None is open. Settled so far:

1. **A new device had no trust anchor for the account it joined.** In pairing it learned the account's identity key through the server, so a malicious server could hand it a substitute account. Fixed in section 5: each pairing has a key that never passes through the server, from a one-time secret in the QR code or from the digits the person compares, and the existing device proves the account and its AIK to the new device with it.
2. **A removed device kept the account identity key.** Every linked device holds the AIK, so a removed device working with a malicious server could still sign links that admit devices. Fixed in sections 4, 9 and 10: every removal hands the account over to a new AIK, which only the remaining devices receive. Devices no longer keep the recovery key, so a removed one cannot fetch the new AIK through the recovery bundle either.
