# Features

What Koda Cloud does, grouped by what a person notices, in the order it will be built. Each phase ships on its own and is useful without the next one.

Every feature is in the open-source apps and server. Where a hosted server offers plans, the plan changes a **limit the server enforces** (see [Plans and limits](#plans-and-limits)), never whether the code exists.

---

## Phase 1 - Your profile on every device

The minimum worth releasing: sign up, add devices, and have your library follow you.

### Account and devices
- **A Koda Cloud account is a Koda profile**, not a Google account and not an email address. Creating one needs no personal details at all.
- **Add a device by scanning a code.** One device shows a QR code and the other scans it, or you type its 8 characters where there is no camera. Then both screens show six digits and you confirm they match, which is what stops anyone who saw the code from pairing in your device's place.
- **A device list** on every device: name, platform, when it was added, when it was last seen. Remove any device from any other; the removed one is signed out at once, cannot read anything written after it left, and can no longer add devices.
- **A notice on every device when one is added**, so a device you did not add cannot join unseen.
- **A recovery key**, 24 words shown once when the account is made. With it you can get back in after losing every device. No device keeps a copy, so it cannot be shown again; a device on the account can replace it with new words. Without it and without any device, the data is gone - the server cannot reset it, because it never had it. The app says so plainly before you skip writing it down.
- **Several profiles on one device keep their own accounts.** A household tablet with three Koda profiles can link each to a different Koda Cloud account, or leave some local.
- **Delete the account** from any device: everything on the server is removed at once.

### What syncs
Per profile, both ways, merged rather than overwritten:

| Data | Merge rule |
|---|---|
| Listening history (every play, with how long it was heard) | Each play is kept once; a play's heard time takes the longest any device measured |
| Liked songs, saved albums, saved playlists, followed artists | Last change wins, per item |
| Your own playlists: name, cover, songs and their order | Each edit merges on its own: renaming on one device and reordering on another, offline, both survive |
| Subscriptions and channel groups | Add and remove merge per channel |
| "Don't recommend" and "Suggest less" | Add and remove merge per item |
| Taste setup: picked artists, genres, deck songs | Last change wins, per item |
| Video watch progress and history | Latest position wins, per video |
| Search history | Each search kept once; clearing clears everywhere |
| Profile name and picture | Last change wins |
| Shared settings | Last change wins, per setting |

- **Settings sync in two layers.** Things that are about you follow you (lyrics look, player style, crossfade, Last.fm on or off, SponsorBlock categories). Things that are about the device stay with it (cache size, mobile-data quality, downloads folder, display size). Each app marks which is which; the person can move a setting between the two.
- **Incognito is respected end to end.** A device in incognito sends no history, searches or progress, and stays out of presence.
- **Offline first.** Changes queue on the device and go out when it reconnects. Nothing waits on the server to work.
- **First sync from an existing library.** Turning Koda Cloud on uploads what the device already has; a second device's existing library is merged in, not replaced. Duplicate plays (the same backup imported on two devices) are recognised and kept once.

### Backups
- **Restore points.** The server keeps encrypted snapshots, so you can put your library back as it was on an earlier day - after a bad import, or a playlist deleted by mistake. How many days are kept is a server limit.
- The existing backup file keeps working; Koda Cloud does not replace it.

---

## Phase 2 - Playing across devices

Where Koda Cloud does more than Apple Music or Spotify: it works the same way on every platform.

- **Playing on.** Every device shows what the others are playing, live: song or video, cover, position, and whether it is paused.
- **Take it here.** One tap moves playback to this device at the exact second, with the whole queue, the shuffle order, the songs you queued by hand, and the radio it was playing. The other device pauses.
- **Remote control.** Play, pause, skip, seek, volume, like, and the queue of any device, from any other. A phone becomes the remote for the computer and the other way round.
- **Send to device.** Share a song, album, playlist, video or link straight to one of your devices; it opens there, or plays if you choose.
- **Automatic handoff** (off by default). When headphones connect to the phone while the computer is playing, the phone offers to take over - or takes over, if you said so.
- **Videos continue** on any device from where you stopped, with the same quality choice and captions.
- **Downloads on every device.** Mark a playlist or a saved album "keep offline everywhere" and each device downloads it for itself, songs added later included. Media never goes through the server.
- **Last.fm counts once.** Each play carries an id, so a play heard on one device and seen by another is never scrobbled twice.

---

## Phase 3 - Friends

Opt-in at every step. Nothing about you is visible to anyone until you choose to share it.

### Friends
- **Add a friend with a link or a QR code**, or by username. A username is optional. There is no searchable directory of people: without your link or your exact username, nobody can find you, and a request by username waits until you accept it.
- **A profile** friends see: a name, a picture, a few words and a favourite song. Only friends can read it.
- **Verify a friend** (optional) by comparing a short safety code in person, as in Signal.
- **Friend activity.** See what friends are playing now and recently, if they share it. Sharing is per friend: share with your partner and not your manager.
- **Hide yourself** from everyone in one switch; incognito does it automatically.
- **Send a song, album, playlist or video** to a friend with a short note. It waits for them if they are away.
- **Remove or block** a friend: they stop seeing anything at once, and the key they had is replaced.

### Listen together
- **Rooms.** Start a room and invite friends; everyone hears the same song at the same second, on their own device, from their own connection.
- **Join late** and land on the current second.
- **Who controls it.** The host chooses: only the host, or everyone can add to the queue, skip, and reorder.
- **Reactions** on the song playing, and a short chat in the room.
- **Watch together.** The same works for videos.
- **Rooms survive the host leaving** if the host hands it on; otherwise the room ends.
- Room size is a server limit.

### Shared playlists
- **Playlists several friends can edit**, merged the same way your own devices merge.
- **Blend**: a playlist made from two people's listening, computed on their devices from their own histories, with how well they match. It refreshes each week once both have opened the app; nothing of it runs on the server.

---

## Phase 4 - Extras

- **New-upload alerts** for the channels you follow, sent while the app is closed. Today each device checks for itself; this lets the server send the alert. It needs the device to tell the server which channels to watch, so it is opt-in and says so.
- **Web view**: read-only access to your library and history from a browser, with the decryption done in the page. Later, and only if it can be done without the server ever handling keys.
- **Move servers.** Export the encrypted account and import it into another Koda Cloud server, so leaving a host never means leaving your data.

---

## Smart features

Smart features follow one rule: **they run on your devices by default.** Recommendations, Blend, "music for this time of day" and anything else that reads your history are computed in the app, which already holds the history.

A smart feature that genuinely needs the server to read something (a weekly Blend built while both phones are off, new-upload alerts) is:
- off until the person turns it on,
- described in one plain sentence saying what the server will see, when it is turned on,
- limited to exactly that data, processed and then discarded, never added to the account's stored data.

They also follow the family's existing rule for Recap: they tell only what the plays show. No invented genres, moods or personality labels.

---

## Plans and limits

A server reads its limits from configuration ([server.md](server.md#limits)). An operator can define plans that raise them; someone running their own server can make everything unlimited. Nothing in the apps checks a plan - they ask the server and show what it answers.

| Limit | What it caps |
|---|---|
| Devices per account | How many devices can be linked |
| Restore-point days | How far back restore points go |
| Blob storage per account | Playlist covers and profile pictures at full size |
| Sync storage per account | The encrypted library itself: history, playlists, likes, settings and their restore points. Generous: years of heavy listening fit the default |
| Room size | People in one listen-together room |
| Open rooms per account | Rooms one person can host at once |
| Server-side smart features | Whether the opt-in server jobs are offered |
| New-upload alerts | Whether the server sends them, and for how many channels |

Two rules apply on every server:
- **Nobody loses data when a plan ends.** Sync carries on within the lower limits; devices over the limit become read-only and are never deleted.
- **A plan never changes anything about YouTube**: not quality, not downloads, not access. Plans pay for the server, never for the content.
