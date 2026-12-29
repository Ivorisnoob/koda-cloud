//! What the friends engine keeps between launches. Ids are hex; items,
//! presences and profiles are the apps' JSON (client/README.md).

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A register of the `friends` collection, last writer wins.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Register {
    /// `null` when removed.
    pub v: Value,
    /// `(hlc_ms, hlc_count, device_id)`.
    pub c: (i64, u32, String),
}

/// A device of a friend, from their verified chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub dsk: String,
    pub dxk: String,
}

/// What a friend last shared of what they play.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Shown {
    pub now: Value,
    pub recent: Vec<Value>,
    /// The server time it was sent at.
    pub sent_ms: i64,
    /// When it came, by this device's clock.
    pub at_ms: i64,
}

/// What this device verified of another account's device chain.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Known {
    /// The head the server names, and the last one verified here.
    pub head_seq: u64,
    pub known_seq: Option<u64>,
    pub links: Vec<[String; 2]>,
    pub devices: Vec<Device>,
    /// It does not continue the one verified before, or does not start at
    /// the key pinned for the account.
    pub forked: bool,
    /// Fetch it whatever the head says.
    pub refetch: bool,
    /// The server no longer gives it: the account left the group this device
    /// knows it from. Its devices are neither heard nor sent to.
    pub gone: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Friend {
    pub since_ms: i64,
    pub username: String,
    pub chain: Known,
    pub profile: Value,
    /// Their hello was read.
    pub hello_seen: bool,
    /// This device said they are a friend now.
    pub told: bool,
    /// This account's own hello still has to be sent.
    pub hello_due: bool,
    /// Their AXK, from their card.
    pub axk: String,
    /// They share what they play with this device.
    pub shares: bool,
    pub shown: Option<Shown>,
}

/// An account asked to be a friend: whom the friendship must be with.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Pin {
    pub genesis_aik: String,
    pub by: String,
    pub share: bool,
    pub axk: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Incoming {
    pub request_id: String,
    pub from: String,
    pub username: String,
    pub name: String,
    pub picture: Value,
    pub note: String,
    pub created_ms: i64,
    pub readable: bool,
    pub genesis_aik: String,
    pub axk: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Outgoing {
    pub request_id: String,
    pub username: String,
    pub created_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Invite {
    pub invite_id: String,
    pub expires_ms: i64,
    pub uses_left: u32,
}

/// Something a friend sent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Item {
    pub letter_id: String,
    pub from: String,
    pub item: Value,
    pub note: String,
    pub sent_ms: i64,
    pub seen: bool,
}

/// An invitation to a room, a playlist or a blend.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Asked {
    pub id: String,
    pub from: String,
    pub title: String,
    pub item: Value,
    pub songs: u32,
    pub sent_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Room {
    pub id: String,
    pub title: String,
    pub host: String,
    pub hosting: bool,
    pub open_control: bool,
    pub invited: Vec<String>,
    /// The device of each person in it, as the host adds them.
    pub members: BTreeMap<String, String>,
    pub names: BTreeMap<String, String>,
    /// What it was started with, for invitations sent before it plays.
    pub first: Value,
    pub state: Value,
    pub version: u64,
    pub chat: Vec<Value>,
    /// This device is in the group.
    pub joined: bool,
    /// When it asked to join, or last heard from the host.
    pub heard_ms: i64,
}

/// A commit sent and not answered yet.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Waiting {
    pub body: String,
    pub added: Vec<String>,
    /// The server refused it for its epoch: another won, or this one did
    /// and its answer was lost.
    pub unsure: bool,
}

/// A message to keep for a group's members, encrypted when it is sent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Kept {
    pub payload: String,
    pub slot: u32,
}

pub const ACTIVITY: u64 = 1;
pub const ROOM: u64 = 2;
pub const PLAYLIST: u64 = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Group {
    pub kind: u64,
    pub owner: String,
    pub created_ms: i64,
    /// The server has it.
    pub made: bool,
    /// The epoch the server named last, and the devices it routes to.
    pub server_epoch: u64,
    pub members: Vec<String>,
    pub commit: Option<Waiting>,
    /// Devices that left, and devices that lost the group.
    pub left: Vec<String>,
    pub again: Vec<String>,
    pub kept: VecDeque<Kept>,
    pub sent: u32,
    pub healed_ms: i64,
    /// This device cannot read it; when it last asked to be added again.
    pub lost: bool,
    pub asked_ms: i64,
}

/// A shared playlist's local side; its owner, name, members and who is
/// invited are in the register `playlist:<group id>`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Shared {
    /// Everyone in it, as its owner names them.
    pub names: BTreeMap<String, String>,
    pub changed_ms: i64,
    /// `Playlists::save`.
    pub state: String,
}

/// A blend's songs as last computed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Blended {
    pub week: u32,
    pub songs: Vec<Value>,
    pub match_percent: u32,
}

/// Something the person asked for, on its way to the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Job {
    SetUsername {
        username: String,
    },
    ClearUsername,
    CreateInvite {
        invite_id: String,
        secret_hash: String,
        valid_ms: i64,
        uses: u32,
    },
    WithdrawInvite {
        invite_id: String,
    },
    Lookup {
        username: String,
        note: String,
    },
    ReadInvite {
        invite_id: String,
        secret: String,
        fingerprint: String,
        note: String,
    },
    Ask {
        request_id: String,
        to: String,
        username: String,
        invite: Option<(String, String)>,
        sealed: String,
    },
    Accept {
        request_id: String,
    },
    DropRequest {
        request_id: String,
        mine: bool,
    },
    Remove {
        account_id: String,
        block: bool,
    },
    Unblock {
        account_id: String,
    },
    Letter {
        letter_id: String,
        to: String,
        /// Its contents, as `letters::body_from` reads them.
        body: Value,
        /// Only these devices, or every one.
        devices: Vec<String>,
        /// The sender's other devices get it too.
        own: bool,
    },
    GiveGroup {
        group: String,
        to: String,
    },
    LeaveGroup {
        group: String,
    },
    EndGroup {
        group: String,
    },
}

/// What this device last shared of what it plays.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Mine {
    pub now: Value,
    pub recent: Vec<Value>,
    pub incognito: bool,
    /// Friends were shown something since the last `hidden`.
    pub shown: bool,
    pub kept_ms: i64,
    /// The newest play in the last kept message.
    pub kept_play_ms: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Data {
    pub ready: bool,
    pub version: u64,
    pub username: String,
    pub has_card: bool,
    pub key_packages: u32,
    pub last_resort: bool,
    pub packages_ms: i64,
    pub last_resort_ms: i64,
    pub registers: BTreeMap<String, Register>,
    pub friends: BTreeMap<String, Friend>,
    pub pins: BTreeMap<String, Pin>,
    pub names: BTreeMap<String, String>,
    pub incoming: Vec<Incoming>,
    pub outgoing: Vec<Outgoing>,
    pub blocked: Vec<String>,
    pub invites: Vec<Invite>,
    pub letters: VecDeque<String>,
    pub received: Vec<Item>,
    pub room_invites: Vec<Asked>,
    pub playlist_invites: Vec<Asked>,
    pub blend_invites: Vec<Asked>,
    pub room: Option<Room>,
    pub groups: BTreeMap<String, Group>,
    /// The chains of people in a group with this account who are not its
    /// friends.
    pub met: BTreeMap<String, Known>,
    pub shared: BTreeMap<String, Shared>,
    pub blended: BTreeMap<String, Blended>,
    pub jobs: VecDeque<Job>,
    pub mine: Mine,
    /// The clock of this device's changes to shared playlists.
    pub clock: (i64, u32),
    /// Mail handled, and mail the server was told is handled.
    pub mail_after: u64,
    pub mail_acked: u64,
    /// Requests to wait with: how often each failed, and until when.
    pub backoff: BTreeMap<String, (u32, i64)>,
    /// How long this device's last two loads and jumps in a room took to
    /// sound, by what was started (`load:song`, `seek:video`).
    pub starts: BTreeMap<String, [i64; 2]>,
}
