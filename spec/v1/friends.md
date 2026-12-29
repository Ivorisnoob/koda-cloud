# v1 friends

How two accounts become friends, what they send each other, and how activity, rooms and shared playlists work (features.md phase 3, security.md section 7). The server's messages are in `proto/koda/cloud/v1/friends.proto`; what is sealed inside them is in `social.proto` and `self.proto`. Notation is data.md's. Every sealed message is decoded under encoding.md's strict rules.

A server that has all of this says `features.friends: true` in `GET /v1/status`. Apps show nothing of it with another server.

## The card

`AccountCard{account_id, genesis_aik, axk_public, aik, chain_seq}`, signed by `aik` with context `koda-cloud/v1/account-card`. `PUT /v1/card` stores it.

- The server requires `account_id` to be the session's, `aik` to be the AIK in force and `genesis_aik` that of link 0, and the signature to verify [`malformed`, `bad_signature`].
- A removal changes the AIK, so a card not signed by the AIK in force counts as absent: `has_card` is false, and the card's readers get `not_found`. The device that wrote the removal puts a new one; any device that finds `has_card` false does too.
- A `CardResponse` carries the card with the account's hand-overs (chain.md), so a reader follows `genesis_aik` to `aik` without the device list. A reader requires the hand-overs to be an unbroken run from `genesis_aik` that ends at `aik`, both signatures of each, and the card's signature. An account with no removal has none, and `aik` is `genesis_aik`.

`fingerprint = SHA-256(ctx("koda-cloud/v1/friend-fingerprint") || account_id || genesis_aik)[0..20]`, written as 32 characters of base32.

## Usernames

Optional. 3 to 20 characters of `a-z`, `0-9` and `_`, starting with a letter; apps lower-case what is typed and drop a leading `@`. One per account, unique on the server.

- `PUT /v1/username` sets or changes it, and needs a card [`not_found` without one]. Taken, held or reserved: `409 username_taken`. Not a valid name: `malformed`. `DELETE /v1/username` gives it up.
- A name given up or changed is held for 30 days: only the account that had it can take it. A deleted account's name is held the same way, by a row that names no account.
- `POST /v1/usernames/lookup` answers the card of the account with exactly that name, or `not_found`. It is a POST so names stay out of URLs. There is no search, no prefix match and no list. It is limited per account (`account_username_lookup`) and per address (`ip_username_lookup`).
- An account that blocked the caller is `not_found`.

**What a username cannot prove.** The server says which account has a name. A lying server could answer with an account of its own, so a friend added by name is shown as not verified until the two compare the safety code. An invite link carries the fingerprint, so it has no such gap.

## Invites

The link, also shown as a QR code:

```
koda-cloud://invite?v=1&s=<origin, percent-encoded>&i=<invite id>#<secret, base64url>.<fingerprint>
```

The secret `S` is 32 random bytes, and **the server never gets it**. What it gets is a token made from it:

```
T   = HKDF-SHA256(ikm = S, salt = "", info = "koda-cloud/v1/invite-token", 32 bytes)
tag = HMAC-SHA256(HKDF-SHA256(ikm = S, salt = "", info = "koda-cloud/v1/invite-proof", 32 bytes),
                  ctx("koda-cloud/v1/invite-proof") || from_account_id || from genesis_aik || to_account_id)
```

`POST /v1/invites` stores the id, `SHA-256(T)` as `secret_hash`, when it ends (7 days when not said, at most 30) and its uses (1 when not said, at most 20). `GET /v1/invites/{id}` answers the inviter's card; the reader requires its fingerprint to be the link's. `DELETE /v1/invites/{id}` withdraws it. At most 20 are open per account [`limit_reached`, `invites`].

Someone who uses a link sends `T` to the server as `InviteProof.secret` and puts `tag` in the sealed hello as `invite_tag`. The inviter's devices keep `S` for each open invite and check the tag against those. A hello whose tag matches one was written by someone who holds the link, whatever the server says, and the friend is recorded as added by invite; any other is recorded as added by username, and shown as not verified. So a server that makes up a friendship, or puts an account of its own in place of the one that used a link, gains a friend the app marks as unproven.

## Requests

The asking device reads the card (by invite or username), checks it, and posts a `FriendRequest` with its `FriendHello` sealed:

```
sealed = enc (32) || HPKE ciphertext, to axk_public
info   = "koda-cloud/v1/friend-hello"
aad    = from_account_id || to_account_id
plain  = u32(len(SignedHello)) || SignedHello || zero bytes, to 1024, 4096, 16384 or 49152 bytes
```

`SignedHello` is signed by the sender's AIK in force, context `koda-cloud/v1/friend-hello`. The receiver requires the hello's card to pass the card's rules, `card.account_id` to be the account the server names, `to_account_id` to be its own, and the signature to verify under `card.aik`.

- **By invite**: the server compares the hash of `T` in constant time, takes one use, and makes the friendship at once, since the inviter chose who got the link. The inviter's device then answers with its own hello (`PUT /v1/friends/{account_id}/hello`).
- **By username**: the request waits, and its answer is `friends: false`. Accepting it carries the other hello. Two requests that cross make the friendship.
- Declining (`DELETE /v1/friend-requests/{id}` by the one asked) drops the request from their list for good. The asker still sees it as sent until 30 days have passed, and asking again in that time changes nothing, so nobody learns they were turned down. The asker's own `DELETE` withdraws it.
- A request to an account that blocked the asker answers as if it were sent.
- Refused: asking oneself [`malformed`], a friend [`already_friends`], past 50 waiting requests sent [`limit_reached`, `friend_requests`], past the account's `friends` limit on either side [`limit_reached`, `friends`].

`DELETE /v1/friends/{account_id}` ends the friendship, and with `?block=true` blocks. The server drops waiting letters between the two, takes each one's devices off the other's groups' routes, and tells the owners of those groups (`member_left`), whose devices then commit the removal. `DELETE /v1/blocks/{account_id}` unblocks.

**Pinning.** From the first hello a device keeps the friend's `account_id` and `genesis_aik` for good, in the `friends` collection. The device that asked, or that accepted, writes `friend:<account id>` with what was chosen there (`share`, and `by` for a link). Any other device of the account waits 20 seconds for that before it writes its own, with `share` false; a friend who proves one of this account's own links needs no waiting for. The device that chose sets its choice right if another wrote first. `GET /v1/friends/{account_id}/chain` gives a friend's chain, which must verify from that `genesis_aik`. Friends see each other's device keys and how many devices there are; device names stay sealed. A chain that does not continue the one a device already verified is a fork: the friend is flagged, nothing more is sent to them, and the app shows a warning.

**Safety code.** 60 digits: `SHA-256(ctx("koda-cloud/v1/safety-code") || a || b)`, where `a` and `b` are each `account_id || genesis_aik`, the lower one first. The hash is stretched to 60 bytes with HKDF (info `koda-cloud/v1/safety-digits`), and each 5 bytes, big endian, modulo 100000 give 5 digits.

## Mail

What waits for one device, in one order: letters, welcomes, commits, kept group messages and notices. `GET /v1/mail?after=<n>` pages it, `POST /v1/mail/ack` deletes up to `n`. The server sends `mail_hint` when something is added.

A device holds at most 2000 items and 32 MB; past that, and after 30 days, the oldest go. A device whose lost item was a commit or a welcome can no longer read that group and asks to be added again (Groups, below). Handling an item is idempotent: a device stores its state and then acknowledges.

## Letters

A letter is a message to a friend that has to arrive, such as a song sent to them. `POST /v1/letters` carries one sealed copy per active device of the friend and, for what the sender's other devices should show, of those too. The server requires each device to be active and of either account, and the two to be friends [`not_found`].

```
sealed = enc (32) || HPKE ciphertext, to the device's DXK
info   = "koda-cloud/v1/letter"
aad    = letter_id || from_account_id || from_device_id || to_account_id || to_device_id
plain  = padded as a hello is
```

`SignedLetter` is signed by the sending device's DSK, context `koda-cloud/v1/letter`. The receiver opens it, requires the payload's ids to be the envelope's, fetches the sender's chain first if `chain_seq` is past what it has, requires the device to be active in it, and verifies the signature. It keeps the last 500 letter ids and drops a repeat.

Letters are sealed to device keys and not to the AXK, because a removed device still holds the AXK.

| Body | Meaning |
|---|---|
| `profile` | The sender's profile; the highest `updated_ms` wins. Sent to every friend when it changes |
| `item` | Something to play or open, with a note |
| `room_invite`, `room_join` | An invitation, and the invited device's answer to the host |
| `playlist_invite`, `playlist_answer` | The same for a shared playlist. A `playlist_answer` of no also leaves one joined before |
| `group_rejoin` | Add this device to the group again |
| `blend_invite`, `blend_sample`, `blend_end` | Blend, below |

## Groups

A group is an MLS group (RFC 9420) of devices, suite 0x0003, whose id is 16 random bytes. A member's credential is a BasicCredential of `account_id || device_id`, and its signature key is the device's DSK. **A device accepts a leaf only if that DSK is the device's in the account's verified chain and the device is active there**, whether it comes in a key package, a Welcome's tree or a commit.

- Its own account's leaves are checked against its own chain, and a friend's against the chain pinned for them.
- **Someone who is not a friend** can only be in a room or a shared playlist, let in by its owner. A device reads their chain from the server (`GET /v1/friends/{account_id}/chain` answers for accounts in a group with the caller), keeps it as long as they share a group, and requires each later page to continue it. The genesis key it starts from is not pinned by any link or hello, so this shows the person as the owner and the server both present them; the owner, who is their friend, has checked them against the pinned one.
- If the server no longer gives that chain, because they are out of the group by now, a device may still follow the commits past them. While their leaf is in the group, nothing they send is shown and nothing is sent. It asks again whenever the members of its groups change.
- A leaf that fails is a commit or Welcome refused, and the group is lost to this device (below).

Commits and application messages are both MLS PrivateMessages, padded to steps of 256 bytes; PublicMessage is never used, and a member refuses one.

**Only the owner's devices commit.** The server refuses another account's commit [`not_a_member`], and a member that receives one ignores it and asks to be added again. The one exception to waiting on the owner is leaving: `DELETE /v1/mls/groups/{id}/members/me` takes the device off the routes at once, and the owner's next commit removes its leaf.

- **Commits** name the epoch they end. The server takes the first for an epoch and answers the rest `epoch_conflict`; a refused device takes the winning commit from its mail and tries again if there is still something to change. A committer merges its own commit only when the server took it.
- **Added devices** must be active and belong to the owner or to a friend of the owner [`malformed`]. The server mails them the Welcome, with the ratchet tree in it, and mails the commit to the members that stay.
- **The owner reconciles.** Whenever a friend's chain or the wanted members change, and before it sends to the group, the owner's device compares the group's leaves with the devices that should be there and commits the difference: new devices of a member are added, removed devices, former friends and members who left are removed. A device never sends to a group it owns while it holds a leaf that should not be there.
- **Healing.** The owner commits an update of its own leaf after 1000 messages or 7 days.
- **Key packages**: each device keeps 20 one-time packages on the server, topped up below 8 and renewed after 60 days, and one last-resort package, replaced every 30 days. A claim takes a one-time package when there is one. A device that has none yet, because it was only just added, is asked for again after 10 seconds, then less and less often.
- **One account's devices stay in step.** Who should be in a group is in the sync log, and who is in it comes by mail, so a device that has one and not yet the other would undo what another of its account just did, and be undone in turn. Before it commits a change to a playlist or activity group, a device of an account with several therefore (1) pushes the `friends` changes it wrote itself, waiting 10 seconds at most, and (2) has pulled the log to its end since it started and since it last read a commit or Welcome for that group from another of the account's devices, waiting 20 seconds at most. (2) does not hold back what its listener takes someone out of on that device. It sends nothing meanwhile if someone is in the group whom it does not expect there.
- **Falling behind.** A device that cannot read a group (a lost commit, an unknown epoch) drops its state for it. In a friend's group it sends the owner `group_rejoin`, and one of the owner's devices removes and adds it again in one commit. In a group of its own account it writes `rejoin:<group id>:<device id>` in the `friends` collection, and another of the account's devices does the same and clears the key.
- **A device added to the account later** is in none of its groups. It asks for the shared playlists its account owns, and for the activity group, with the same `rejoin` keys, once it has key packages on the server. Friends add it to theirs when they see the chain's new link.
- When no other device of the account can read a group, a room ends, the activity group is made anew, and a shared playlist is made again from this device's copy under a new id, with its people invited again.

Application messages go one of two ways. **Passing** ones are `mls` live frames, `GroupFrame{group_id, message}`: the server hands them to the members connected now and keeps nothing. **Kept** ones (`POST .../messages`) are mailed to every member device but the sender. With a `slot`, a newer one replaces an unfetched older one from the same device. A receiver takes messages out of order and up to 20,000 ahead of the last in an epoch.

A frame's sender must be a member [`error{not_a_member}`]. `mls` frames count against `live_frame`.

### Activity

One group per account that shares with anyone, owned by it: its own devices and every device of the friends it shares with. **Sharing is off for each friend until it is turned on.** The key `activity` in the `friends` collection names the group, so the account's devices agree on one: a device that is in the named group ends any other activity group of the account, and one that is not asks to be added, and makes and names a new group if nobody has added it after 10 minutes. The server allows 10 per account, for devices that made one each while apart.

- The device that is playing sends `Activity` passing, on every change and every 30 seconds while playing; and kept, in slot 1, when a play ends, at most once in 10 minutes. `now` leaves the queue's length and the volume at 0. `recent` holds the last 10 plays.
- A friend shows `now` for 90 seconds after the last message, then as last played.
- **Hide** (one switch, synced) sends `Activity{hidden: true}` passing and kept, and then nothing until it is turned off. Incognito does the same on its device. A receiver of `hidden` forgets what it showed.
- Turning sharing off for one friend, unfriending and blocking remove their devices from the group before anything more is sent.

### Rooms

Owned by the host. A member is one device per person, the one they joined on.

1. The host starts a group, and sends `room_invite` letters.
2. A person who joins sends `room_join{join: true}` from that device. The host's device adds it if it invited that account, the room is not full, and it is still on. That answer is the only approval there is; nobody joins uninvited. When the server refuses the commit because the room is full, the host sends `room_join{join: false}` to that device, which stops waiting and may ask again later. A host that ends the room sends the same to everyone invited who has not come, and their invitation goes.
3. The host sends `RoomState` passing, on every change and every 10 seconds, and as soon as someone joins. Each device finds and plays the item itself.

`RoomState.people` names everyone in the room, for the members who are not friends of each other. Names of others are the host's word, shown and used for nothing else.

`at_server_ms` is in the server's clock (live.md). A member compares its own position with `position_ms + (now - at_server_ms) × rate`:

| Off by | It |
|---|---|
| under 80 ms | does nothing |
| 80 ms to 2 seconds | plays 3% faster or slower until it is within 20 ms |
| over 2 seconds, or over 500 ms while paused | seeks |

A seek is heard, and the time it takes to load can leave a player behind again, so a player still loading after one is not corrected. A member may aim a load or a seek ahead of the room by the time its last ones took to sound, so that it lands beside the room; one that keeps landing over 2 seconds behind must, or it would seek without end.

The rate is one steady value and not one that follows the gap, because each change of it can cost a player a moment.

A member that cannot play an item says why and rejoins at the next. With `open_control`, any member's `room_command` is carried out by the host's device, which then sends the new state, so there is one order. Without it, the host's device ignores them. `reaction` and `chat` go to who is there now and are not kept.

`PUT /v1/mls/groups/{id}/owner` hands the room to another member; the new host sends the next state with a higher `version`. A room whose host leaves without that, or is not connected for 2 minutes, ends. The server checks `room_size` and `open_rooms` of the host's plan [`limit_reached`].

### Shared playlists

Owned by who made it; every device of every member is in the group. `PlaylistChanges` carries `own_playlists` changes (collections.md) with their clocks, kept, and each device merges them in `core::playlists`, so edits made at once all stay. On adding someone, the owner sends the playlist's whole state the same way, and with `people` who is in it. Any member may edit; only the owner adds or removes people. A member who leaves keeps nothing of it, and can first copy it to their own playlists. The limit is `shared_playlists` for owned ones.

The playlist's id inside the changes is the group's id written as an uppercase UUID. A receiver drops a change whose keys are of another playlist, one marked `converted`, and one whose clock is more than a day ahead of the server's time, so no member can write to anything else or keep winning with a clock from the future. A change is signed by its sender's leaf in the group, and `device_id` only orders changes.

## Blend

A playlist made from two people's listening, computed on their devices.

1. One sends `blend_invite`; the other accepts by sending its `blend_sample`, and the first answers with its own.
2. A sample is the sender's up to 150 most played songs of the last 90 days, with weights, in at most 40 KB. It goes only to that friend, sealed as any letter. The server sees that a letter went.
3. Both sides compute the same 50 songs from the latest sample each has sent; `week` is the higher of the two samples' weeks. A song in a sample twice counts once, with its higher weight. First come the songs both play, by the lower of the two weights; then each one's own by weight, one at a time in turn, starting with the lower account id. At most 3 are by one artist, by the lowercased name; songs without an artist are not limited. Ties break on `SHA-256(blend_id || u32(week) || youtube_id)`, the lower first.
4. The match, in whole percent, is `isqrt(10000 × shared / all)`, both divisions rounded down: `shared` adds up the lower weight of each song both play, and `all` the higher weight of every song.
5. Each account sends a new sample in a new week, from the first of its devices that is opened.

Either ends it with `blend_end`, and both drop the samples. Nothing here runs on the server.

## The `friends` collection

What an account's devices must agree on, last writer wins per key (data.md, collections.md). Keys and JSON values:

| Key | Value |
|---|---|
| `friend:<account id>` | `{"genesis_aik": hex, "verified": bool, "share": bool, "by": "invite" or "username"}`; removed with the friendship |
| `profile` | The account's own `Profile`: `name`, `bio`, `favourite`, `picture` (base64), `updated_ms` |
| `hidden` | `{"on": bool}` |
| `invite:<invite id>` | `{"secret": base64, "expires_ms": n}`, dropped a day after it ends, so any of the account's devices can show the link and check a hello's tag |
| `activity` | `{"group": hex}`: the account's activity group (above) |
| `playlist:<group id>` | `{"owner": hex, "name": ..., "members": [hex], "invited": [hex]}` for a shared playlist this account is in. `members` and `invited` are the owner's; others leave them empty |
| `rejoin:<group id>:<device id>` | `{"at": n}`: that device asks this account's others to add it to the group |
| `blend:<blend id>` | `{"with": hex, "asked": bool}`: `asked` while the other has not accepted |
| `blend:<blend id>/mine`, `blend:<blend id>/theirs` | `{"week": n, "songs": [{"item": ..., "weight": n}]}`: the latest samples |

Apps write it only to a server whose status lists `friends` in `collections`.

What must not be lost but is one device's own (group states, mail in hand, letters waiting to go) stays on the device, sealed with XChaCha20-Poly1305 under `HKDF-SHA256(ikm = DSK seed, salt = "", info = "koda-cloud/v1/friends-store", 32 bytes)`.

## What others write

Everything in this file that comes from a friend or a group member is untrusted input. Before it is shown, control characters and characters that change the direction of text are removed; artwork is loaded only from `https://` addresses; and items are looked up by their YouTube id, never fetched from an address a friend gave.

## What the server learns

Usernames, and who has which. Who is friends with whom, who asked whom, and who blocked whom. Which devices are in which group, its kind and owner, and so who shares activity with whom, who is in a room together, and who shares a playlist. The time, size step, sender and recipients of each letter and group message. Never a name, bio, picture, song, playlist, note or message.
