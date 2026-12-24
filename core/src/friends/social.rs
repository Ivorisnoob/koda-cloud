//! What friends send each other (`social.proto`; friends.md): the contents of
//! hellos, letters and group messages, strictly decoded.

use super::card::{MAX_HANDOVER, MAX_SIGNED_CARD};
use crate::live::{Action, Item, MAX_ITEM, Presence, opt_item, playable};
use crate::pb::{self, Enc, Field};
use crate::{Error, Result};

/// The longest name, in bytes.
pub const MAX_NAME: usize = 64;
/// The longest bio, in bytes.
pub const MAX_BIO: usize = 160;
/// The largest profile picture.
pub const MAX_PICTURE: usize = 24 * 1024;
/// The longest note with a request.
pub const MAX_HELLO_NOTE: usize = 200;
/// The longest note with something sent.
pub const MAX_ITEM_NOTE: usize = 280;
/// The longest room chat message.
pub const MAX_CHAT: usize = 500;
/// The most entries a room's queue shows.
pub const MAX_ROOM_QUEUE: usize = 50;
/// The most recent plays an activity lists.
pub const MAX_RECENT: usize = 10;
/// The most songs of a blend sample.
pub const MAX_SAMPLE: usize = 150;
/// The most people a room or playlist names.
pub const MAX_PEOPLE: usize = 100;
/// The most changes in one message of a shared playlist.
pub const MAX_CHANGES: usize = 1000;
/// The largest group message the server keeps, before MLS wraps it.
pub const MAX_GROUP_PAYLOAD: usize = 60 * 1024;

const MAX_PROFILE: usize = MAX_PICTURE + MAX_ITEM + 1024;
const MAX_BODY: usize = 49_152;

type Id = [u8; 16];

fn id16(b: &[u8], what: &'static str) -> Result<Id> {
    b.try_into().map_err(|_| Error::Malformed(what))
}

fn time(v: i64) -> Result<i64> {
    if v < 0 {
        Err(Error::Malformed("negative time"))
    } else {
        Ok(v)
    }
}

/// What an account shows its friends.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Profile {
    /// Its name; empty until one is set.
    pub name: String,
    /// A few words.
    pub bio: String,
    /// A song or video.
    pub favourite: Option<Item>,
    /// A JPEG, or empty.
    pub picture: Vec<u8>,
    /// Rises with every change.
    pub updated_ms: i64,
}

const PROFILE: &[Field] = &[
    Field::string(1, MAX_NAME),
    Field::string(2, MAX_BIO),
    Field::bytes(3, MAX_ITEM),
    Field::bytes(4, MAX_PICTURE),
    Field::varint(5),
];

impl Profile {
    fn encode(&self) -> Vec<u8> {
        Enc::new()
            .bytes(1, self.name.as_bytes())
            .bytes(2, self.bio.as_bytes())
            .bytes(3, &opt_item(&self.favourite))
            .bytes(4, &self.picture)
            .int(5, self.updated_ms)
            .finish()
    }

    fn decode(b: &[u8]) -> Result<Profile> {
        let m = pb::decode(b, PROFILE)?;
        let picture = m.bytes(4);
        if !picture.is_empty() && !picture.starts_with(&[0xff, 0xd8, 0xff]) {
            return Err(Error::Malformed("a picture that is not a JPEG"));
        }
        Ok(Profile {
            name: m.string(1).to_owned(),
            bio: m.string(2).to_owned(),
            favourite: playable(Item::optional(m.bytes(3))?)?,
            picture: picture.to_vec(),
            updated_ms: time(m.i64(5))?,
        })
    }
}

/// The first thing one account sends another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendHello {
    /// The sender's serialized `SignedCard`.
    pub card: Vec<u8>,
    /// The sender's serialized `Handover`s.
    pub handovers: Vec<Vec<u8>>,
    /// Who it is for.
    pub to_account_id: Id,
    /// The sender's profile.
    pub profile: Profile,
    /// A few words with a request.
    pub note: String,
    /// When it was written.
    pub sent_ms: i64,
    /// Proof of the invite link's secret (`card::invite_tag`), or empty.
    pub invite_tag: Vec<u8>,
}

const HELLO: &[Field] = &[
    Field::bytes(1, MAX_SIGNED_CARD),
    Field::repeated(2, MAX_HANDOVER, super::card::MAX_HANDOVERS),
    Field::bytes(3, 16),
    Field::bytes(4, MAX_PROFILE),
    Field::string(5, MAX_HELLO_NOTE),
    Field::varint(6),
    Field::bytes(7, 32),
];

impl FriendHello {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new().bytes(1, &self.card);
        for h in &self.handovers {
            e = e.bytes(2, h);
        }
        e.bytes(3, &self.to_account_id)
            .bytes(4, &self.profile.encode())
            .bytes(5, self.note.as_bytes())
            .int(6, self.sent_ms)
            .bytes(7, &self.invite_tag)
            .finish()
    }

    pub(super) fn decode(b: &[u8]) -> Result<FriendHello> {
        let m = pb::decode(b, HELLO)?;
        Ok(FriendHello {
            card: m.bytes(1).to_vec(),
            handovers: m.all(2).map(<[u8]>::to_vec).collect(),
            to_account_id: id16(m.bytes(3), "account id")?,
            profile: Profile::decode(m.bytes(4))?,
            note: m.string(5).to_owned(),
            sent_ms: time(m.i64(6))?,
            invite_tag: m.bytes(7).to_vec(),
        })
    }
}

/// A song of a blend sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlendSong {
    /// The song.
    pub item: Item,
    /// 1 to 1000, the sender's most played being 1000.
    pub weight: u32,
}

/// What a letter says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LetterBody {
    /// The sender's profile, after it changed.
    Profile(Profile),
    /// Something to play or open.
    Item {
        /// It.
        item: Item,
        /// A few words.
        note: String,
    },
    /// An invitation to a room.
    RoomInvite {
        /// The room's group.
        group_id: Id,
        /// Its title.
        title: String,
        /// What is playing in it.
        item: Option<Item>,
    },
    /// The answer to one, from the device that joins.
    RoomJoin {
        /// The room's group.
        group_id: Id,
        /// Whether it joins.
        join: bool,
    },
    /// An invitation to a shared playlist.
    PlaylistInvite {
        /// The playlist's group.
        group_id: Id,
        /// Its name.
        name: String,
        /// How many songs it has.
        songs: u32,
    },
    /// The answer to one.
    PlaylistAnswer {
        /// The playlist's group.
        group_id: Id,
        /// Whether they join.
        join: bool,
    },
    /// The sending device lost the group and asks to be added again.
    GroupRejoin {
        /// The group.
        group_id: Id,
    },
    /// Asks for a blend.
    BlendInvite {
        /// The blend.
        blend_id: Id,
    },
    /// What the sender plays most, for one week.
    BlendSample {
        /// The blend.
        blend_id: Id,
        /// Whole weeks since the Unix epoch.
        week: u32,
        /// The songs.
        songs: Vec<BlendSong>,
    },
    /// Ends a blend, or turns one down.
    BlendEnd {
        /// The blend.
        blend_id: Id,
    },
}

/// A message to a friend that has to arrive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Letter {
    /// 16 random bytes.
    pub letter_id: Id,
    /// Who sent it.
    pub from_account_id: Id,
    /// The device that sent it.
    pub from_device_id: Id,
    /// Who it is for.
    pub to_account_id: Id,
    /// The sender's chain head.
    pub chain_seq: u64,
    /// That head's hash.
    pub chain_hash: [u8; 32],
    /// When it was written.
    pub sent_ms: i64,
    /// What it says.
    pub body: LetterBody,
}

const LETTER: &[Field] = &[
    Field::bytes(1, 16),
    Field::bytes(2, 16),
    Field::bytes(3, 16),
    Field::bytes(4, 16),
    Field::varint(5),
    Field::bytes(6, 32),
    Field::varint(7),
    Field::bytes(10, MAX_BODY),
    Field::bytes(11, MAX_BODY),
    Field::bytes(12, MAX_BODY),
    Field::bytes(13, 64),
    Field::bytes(14, 512),
    Field::bytes(15, 64),
    Field::bytes(16, 64),
    Field::bytes(17, 64),
    Field::bytes(18, MAX_BODY),
    Field::bytes(19, 64),
];

/// A message of an id, optionally with a flag.
const ID_FLAG: &[Field] = &[Field::bytes(1, 16), Field::boolean(2)];
const SENT_ITEM: &[Field] = &[Field::bytes(1, MAX_ITEM), Field::string(2, MAX_ITEM_NOTE)];
const ROOM_INVITE: &[Field] = &[
    Field::bytes(1, 16),
    Field::string(2, MAX_NAME),
    Field::bytes(3, MAX_ITEM),
];
const PLAYLIST_INVITE: &[Field] = &[Field::bytes(1, 16), Field::string(2, 256), Field::uint32(3)];
const SAMPLE: &[Field] = &[
    Field::bytes(1, 16),
    Field::uint32(2),
    Field::repeated(3, MAX_ITEM + 16, MAX_SAMPLE),
];
const BLEND_SONG: &[Field] = &[Field::bytes(1, MAX_ITEM), Field::uint32(2)];

fn id_flag(id: &Id, flag: bool) -> Vec<u8> {
    Enc::new().bytes(1, id).uint(2, u64::from(flag)).finish()
}

fn read_id_flag(b: &[u8]) -> Result<(Id, bool)> {
    let m = pb::decode(b, ID_FLAG)?;
    Ok((id16(m.bytes(1), "id")?, m.u64(2) == 1))
}

impl LetterBody {
    fn field(&self) -> (u32, Vec<u8>) {
        match self {
            LetterBody::Profile(p) => (10, p.encode()),
            LetterBody::Item { item, note } => (
                11,
                Enc::new().bytes(1, &item.encode()).bytes(2, note.as_bytes()).finish(),
            ),
            LetterBody::RoomInvite { group_id, title, item } => (
                12,
                Enc::new()
                    .bytes(1, group_id)
                    .bytes(2, title.as_bytes())
                    .bytes(3, &opt_item(item))
                    .finish(),
            ),
            LetterBody::RoomJoin { group_id, join } => (13, id_flag(group_id, *join)),
            LetterBody::PlaylistInvite { group_id, name, songs } => (
                14,
                Enc::new()
                    .bytes(1, group_id)
                    .bytes(2, name.as_bytes())
                    .uint(3, u64::from(*songs))
                    .finish(),
            ),
            LetterBody::PlaylistAnswer { group_id, join } => (15, id_flag(group_id, *join)),
            LetterBody::GroupRejoin { group_id } => (16, id_flag(group_id, false)),
            LetterBody::BlendInvite { blend_id } => (17, id_flag(blend_id, false)),
            LetterBody::BlendSample { blend_id, week, songs } => {
                let mut e = Enc::new().bytes(1, blend_id).uint(2, u64::from(*week));
                for s in songs {
                    let song = Enc::new()
                        .bytes(1, &s.item.encode())
                        .uint(2, u64::from(s.weight))
                        .finish();
                    e = e.bytes(3, &song);
                }
                (18, e.finish())
            }
            LetterBody::BlendEnd { blend_id } => (19, id_flag(blend_id, false)),
        }
    }

    fn decode(num: u32, b: &[u8]) -> Result<LetterBody> {
        Ok(match num {
            10 => LetterBody::Profile(Profile::decode(b)?),
            11 => {
                let m = pb::decode(b, SENT_ITEM)?;
                LetterBody::Item {
                    item: Item::decode(m.bytes(1))?,
                    note: m.string(2).to_owned(),
                }
            }
            12 => {
                let m = pb::decode(b, ROOM_INVITE)?;
                LetterBody::RoomInvite {
                    group_id: id16(m.bytes(1), "group id")?,
                    title: m.string(2).to_owned(),
                    item: playable(Item::optional(m.bytes(3))?)?,
                }
            }
            13 => {
                let (group_id, join) = read_id_flag(b)?;
                LetterBody::RoomJoin { group_id, join }
            }
            14 => {
                let m = pb::decode(b, PLAYLIST_INVITE)?;
                LetterBody::PlaylistInvite {
                    group_id: id16(m.bytes(1), "group id")?,
                    name: m.string(2).to_owned(),
                    songs: m.u32(3),
                }
            }
            15 => {
                let (group_id, join) = read_id_flag(b)?;
                LetterBody::PlaylistAnswer { group_id, join }
            }
            16 => LetterBody::GroupRejoin {
                group_id: read_id_flag(b)?.0,
            },
            17 => LetterBody::BlendInvite {
                blend_id: read_id_flag(b)?.0,
            },
            18 => {
                let m = pb::decode(b, SAMPLE)?;
                let songs = m
                    .all(3)
                    .map(|s| {
                        let s = pb::decode(s, BLEND_SONG)?;
                        let weight = s.u32(2);
                        if !(1..=1000).contains(&weight) {
                            return Err(Error::Malformed("blend weight"));
                        }
                        let item = playable(Some(Item::decode(s.bytes(1))?))?.expect("an item");
                        Ok(BlendSong { item, weight })
                    })
                    .collect::<Result<_>>()?;
                LetterBody::BlendSample {
                    blend_id: id16(m.bytes(1), "blend id")?,
                    week: m.u32(2),
                    songs,
                }
            }
            _ => LetterBody::BlendEnd {
                blend_id: read_id_flag(b)?.0,
            },
        })
    }
}

impl Letter {
    pub(super) fn encode(&self) -> Vec<u8> {
        let (num, body) = self.body.field();
        let mut out = Enc::new()
            .bytes(1, &self.letter_id)
            .bytes(2, &self.from_account_id)
            .bytes(3, &self.from_device_id)
            .bytes(4, &self.to_account_id)
            .uint(5, self.chain_seq)
            .bytes(6, &self.chain_hash)
            .int(7, self.sent_ms)
            .bytes(num, &body)
            .finish();
        // A profile with nothing in it is still a body: its field is written.
        if body.is_empty() {
            out.extend_from_slice(&[((num << 3) | 2) as u8, 0]);
        }
        out
    }

    pub(super) fn decode(b: &[u8]) -> Result<Letter> {
        let m = pb::decode(b, LETTER)?;
        let bodies: Vec<u32> = (10..=19).filter(|&n| m.has(n)).collect();
        let [num] = bodies[..] else {
            return Err(Error::Malformed("not exactly one body"));
        };
        Ok(Letter {
            letter_id: id16(m.bytes(1), "letter id")?,
            from_account_id: id16(m.bytes(2), "account id")?,
            from_device_id: id16(m.bytes(3), "device id")?,
            to_account_id: id16(m.bytes(4), "account id")?,
            chain_seq: m.u64(5),
            chain_hash: crate::primitives::array32(m.bytes(6), "chain hash")?,
            sent_ms: time(m.i64(7))?,
            body: LetterBody::decode(num, m.bytes(num))?,
        })
    }
}

/// A play in an activity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentPlay {
    /// What was played.
    pub item: Item,
    /// When.
    pub played_ms: i64,
}

/// What an account shares it is playing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Activity {
    /// Nothing is shared now: forget what was shown.
    pub hidden: bool,
    /// What is playing.
    pub now: Option<Presence>,
    /// The latest plays, newest first.
    pub recent: Vec<RecentPlay>,
}

const ACTIVITY: &[Field] = &[
    Field::boolean(1),
    Field::bytes(2, MAX_ITEM + 128),
    Field::repeated(3, MAX_ITEM + 16, MAX_RECENT),
];
const RECENT: &[Field] = &[Field::bytes(1, MAX_ITEM), Field::varint(2)];

impl Activity {
    fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new()
            .uint(1, u64::from(self.hidden))
            .bytes(2, &self.now.as_ref().map(Presence::encode).unwrap_or_default());
        for r in &self.recent {
            e = e.bytes(3, &Enc::new().bytes(1, &r.item.encode()).int(2, r.played_ms).finish());
        }
        e.finish()
    }

    fn decode(b: &[u8]) -> Result<Activity> {
        let m = pb::decode(b, ACTIVITY)?;
        Ok(Activity {
            hidden: m.u64(1) == 1,
            now: if m.has(2) {
                Some(Presence::decode(m.bytes(2))?)
            } else {
                None
            },
            recent: m
                .all(3)
                .map(|r| {
                    let r = pb::decode(r, RECENT)?;
                    Ok(RecentPlay {
                        item: Item::decode(r.bytes(1))?,
                        played_ms: time(r.i64(2))?,
                    })
                })
                .collect::<Result<_>>()?,
        })
    }
}

/// An entry of a room's queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomQueueItem {
    /// 16 random bytes.
    pub occurrence_id: Id,
    /// What to play.
    pub item: Item,
    /// The account that added it.
    pub added_by: Id,
}

const ROOM_QUEUE_ITEM: &[Field] = &[Field::bytes(1, 16), Field::bytes(2, MAX_ITEM), Field::bytes(3, 16)];

impl RoomQueueItem {
    fn encode(&self) -> Vec<u8> {
        Enc::new()
            .bytes(1, &self.occurrence_id)
            .bytes(2, &self.item.encode())
            .bytes(3, &self.added_by)
            .finish()
    }

    fn decode(b: &[u8]) -> Result<RoomQueueItem> {
        let m = pb::decode(b, ROOM_QUEUE_ITEM)?;
        Ok(RoomQueueItem {
            occurrence_id: id16(m.bytes(1), "occurrence id")?,
            item: playable(Some(Item::decode(m.bytes(2))?))?.expect("an item"),
            added_by: id16(m.bytes(3), "account id")?,
        })
    }
}

/// Someone in a room or a shared playlist, named by its owner, for members
/// who are not friends with each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// The account.
    pub account_id: Id,
    /// Its name.
    pub name: String,
}

const PERSON: &[Field] = &[Field::bytes(1, 16), Field::string(2, MAX_NAME)];

impl Person {
    fn encode(&self) -> Vec<u8> {
        Enc::new()
            .bytes(1, &self.account_id)
            .bytes(2, self.name.as_bytes())
            .finish()
    }

    fn decode(b: &[u8]) -> Result<Person> {
        let m = pb::decode(b, PERSON)?;
        Ok(Person {
            account_id: id16(m.bytes(1), "account id")?,
            name: m.string(2).to_owned(),
        })
    }
}

/// What a room is playing, from its host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomState {
    /// Rises with every state.
    pub version: u64,
    /// The room's title.
    pub title: String,
    /// What is on.
    pub current: Option<RoomQueueItem>,
    /// The position at `at_server_ms`.
    pub position_ms: i64,
    /// The server time of `position_ms`.
    pub at_server_ms: i64,
    /// Whether it is playing.
    pub playing: bool,
    /// The rate; 1000 is normal speed.
    pub rate_permille: u32,
    /// What comes next.
    pub queue: Vec<RoomQueueItem>,
    /// Everyone may control and add.
    pub open_control: bool,
    /// Who is in it, as the host names them.
    pub people: Vec<Person>,
}

const ROOM_STATE: &[Field] = &[
    Field::varint(1),
    Field::string(2, MAX_NAME),
    Field::bytes(3, MAX_ITEM + 64),
    Field::varint(4),
    Field::varint(5),
    Field::boolean(6),
    Field::uint32(7),
    Field::repeated(8, MAX_ITEM + 64, MAX_ROOM_QUEUE),
    Field::boolean(9),
    Field::repeated(10, 128, MAX_PEOPLE),
];

impl RoomState {
    fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new()
            .uint(1, self.version)
            .bytes(2, self.title.as_bytes())
            .bytes(3, &self.current.as_ref().map(RoomQueueItem::encode).unwrap_or_default())
            .int(4, self.position_ms)
            .int(5, self.at_server_ms)
            .uint(6, u64::from(self.playing))
            .uint(7, u64::from(self.rate_permille));
        for q in &self.queue {
            e = e.bytes(8, &q.encode());
        }
        e = e.uint(9, u64::from(self.open_control));
        for p in &self.people {
            e = e.bytes(10, &p.encode());
        }
        e.finish()
    }

    fn decode(b: &[u8]) -> Result<RoomState> {
        let m = pb::decode(b, ROOM_STATE)?;
        Ok(RoomState {
            version: m.u64(1),
            title: m.string(2).to_owned(),
            current: if m.has(3) {
                Some(RoomQueueItem::decode(m.bytes(3))?)
            } else {
                None
            },
            position_ms: time(m.i64(4))?,
            at_server_ms: time(m.i64(5))?,
            playing: m.u64(6) == 1,
            rate_permille: m.u32(7),
            queue: m.all(8).map(RoomQueueItem::decode).collect::<Result<_>>()?,
            open_control: m.u64(9) == 1,
            people: m.all(10).map(Person::decode).collect::<Result<_>>()?,
        })
    }
}

/// What someone in a room asks its host to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomCommand {
    /// Play, pause, next, previous, seek, a queue change or play an item.
    pub action: Action,
    /// For `seek`.
    pub position_ms: i64,
    /// For `queue_add` and `play_item`.
    pub item: Option<Item>,
    /// For `queue_move` and `queue_remove`.
    pub occurrence_id: Option<Id>,
    /// For `queue_move`.
    pub to_index: u32,
    /// For `queue_add`: next rather than last.
    pub play_next: bool,
}

const ROOM_COMMAND: &[Field] = &[
    Field::varint(1),
    Field::varint(2),
    Field::bytes(3, MAX_ITEM),
    Field::bytes(4, 16),
    Field::uint32(5),
    Field::boolean(6),
];

impl RoomCommand {
    /// Requires an action rooms have, and what it needs.
    pub fn check(&self) -> Result<()> {
        let ok = match self.action {
            Action::Play | Action::Pause | Action::Next | Action::Previous | Action::Seek => true,
            Action::QueueAdd | Action::PlayItem => self.item.as_ref().is_some_and(|i| i.kind.playable()),
            Action::QueueMove | Action::QueueRemove => self.occurrence_id.is_some(),
            Action::SetVolume | Action::Like | Action::OpenItem => false,
        };
        if ok {
            Ok(())
        } else {
            Err(Error::Malformed("a room command lacks what it needs"))
        }
    }

    fn encode(&self) -> Vec<u8> {
        Enc::new()
            .uint(1, self.action.number())
            .int(2, self.position_ms)
            .bytes(3, &opt_item(&self.item))
            .bytes(4, self.occurrence_id.as_ref().map_or(&[][..], |o| &o[..]))
            .uint(5, u64::from(self.to_index))
            .uint(6, u64::from(self.play_next))
            .finish()
    }

    fn decode(b: &[u8]) -> Result<RoomCommand> {
        let m = pb::decode(b, ROOM_COMMAND)?;
        let c = RoomCommand {
            action: Action::from_number(m.u64(1))?,
            position_ms: time(m.i64(2))?,
            item: Item::optional(m.bytes(3))?,
            occurrence_id: if m.has(4) {
                Some(id16(m.bytes(4), "occurrence id")?)
            } else {
                None
            },
            to_index: m.u32(5),
            play_next: m.u64(6) == 1,
        };
        c.check()?;
        Ok(c)
    }
}

/// Changes one device made to a shared playlist: an `own_playlists` change
/// with its clock (collections.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaylistChange {
    /// The clock.
    pub hlc_ms: i64,
    /// Its count.
    pub hlc_count: u32,
    /// The device that made it.
    pub device_id: Id,
    /// The change, as `own_playlists` writes one.
    pub change: Vec<u8>,
}

const PLAYLIST_CHANGE: &[Field] = &[
    Field::varint(1),
    Field::uint32(2),
    Field::bytes(3, 16),
    Field::bytes(4, MAX_GROUP_PAYLOAD),
];
const PLAYLIST_CHANGES: &[Field] = &[
    Field::repeated(1, MAX_GROUP_PAYLOAD, MAX_CHANGES),
    Field::repeated(2, 128, MAX_PEOPLE),
];

/// What a group message says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupBody {
    /// What the sender is playing.
    Activity(Activity),
    /// What a room is playing.
    RoomState(RoomState),
    /// A request to the host.
    RoomCommand(RoomCommand),
    /// A reaction: one emoji.
    Reaction(String),
    /// A chat message.
    Chat(String),
    /// Changes to a shared playlist, and who is in it when its owner sends.
    Playlist {
        /// The changes.
        changes: Vec<PlaylistChange>,
        /// The people.
        people: Vec<Person>,
    },
}

/// The plaintext of an MLS application message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPayload {
    /// When it was sent, by the server's clock.
    pub sent_ms: i64,
    /// What it says.
    pub body: GroupBody,
}

const GROUP_PAYLOAD: &[Field] = &[
    Field::varint(1),
    Field::bytes(10, MAX_GROUP_PAYLOAD),
    Field::bytes(11, MAX_GROUP_PAYLOAD),
    Field::bytes(12, MAX_ITEM + 64),
    Field::bytes(13, 64),
    Field::bytes(14, MAX_CHAT + 16),
    Field::bytes(15, MAX_GROUP_PAYLOAD),
];
const REACTION: &[Field] = &[Field::string(1, 32)];
const CHAT: &[Field] = &[Field::string(1, MAX_CHAT)];

fn text(b: &[u8], schema: &[Field]) -> Result<String> {
    let m = pb::decode(b, schema)?;
    if m.string(1).is_empty() {
        return Err(Error::Malformed("empty text"));
    }
    Ok(m.string(1).to_owned())
}

impl GroupPayload {
    /// The serialized `GroupPayload`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let (num, body) = match &self.body {
            GroupBody::Activity(a) => (10, a.encode()),
            GroupBody::RoomState(s) => (11, s.encode()),
            GroupBody::RoomCommand(c) => (12, c.encode()),
            GroupBody::Reaction(e) => (13, Enc::new().bytes(1, e.as_bytes()).finish()),
            GroupBody::Chat(t) => (14, Enc::new().bytes(1, t.as_bytes()).finish()),
            GroupBody::Playlist { changes, people } => {
                let mut e = Enc::new();
                for c in changes {
                    let one = Enc::new()
                        .int(1, c.hlc_ms)
                        .uint(2, u64::from(c.hlc_count))
                        .bytes(3, &c.device_id)
                        .bytes(4, &c.change)
                        .finish();
                    e = e.bytes(1, &one);
                }
                for p in people {
                    e = e.bytes(2, &p.encode());
                }
                (15, e.finish())
            }
        };
        // An empty body is still a body: its field is written.
        let mut out = Enc::new().int(1, self.sent_ms).bytes(num, &body).finish();
        if body.is_empty() {
            out.extend_from_slice(&[((num << 3) | 2) as u8, 0]);
        }
        if out.len() > MAX_GROUP_PAYLOAD {
            return Err(Error::LimitReached("group message size"));
        }
        Ok(out)
    }

    /// Decodes one strictly.
    pub fn decode(b: &[u8]) -> Result<GroupPayload> {
        if b.len() > MAX_GROUP_PAYLOAD {
            return Err(Error::Malformed("group message size"));
        }
        let m = pb::decode(b, GROUP_PAYLOAD)?;
        let bodies: Vec<u32> = (10..=15).filter(|&n| m.has(n)).collect();
        let [num] = bodies[..] else {
            return Err(Error::Malformed("not exactly one body"));
        };
        let b = m.bytes(num);
        let body = match num {
            10 => GroupBody::Activity(Activity::decode(b)?),
            11 => GroupBody::RoomState(RoomState::decode(b)?),
            12 => GroupBody::RoomCommand(RoomCommand::decode(b)?),
            13 => GroupBody::Reaction(text(b, REACTION)?),
            14 => GroupBody::Chat(text(b, CHAT)?),
            _ => {
                let p = pb::decode(b, PLAYLIST_CHANGES)?;
                GroupBody::Playlist {
                    changes: p
                        .all(1)
                        .map(|c| {
                            let c = pb::decode(c, PLAYLIST_CHANGE)?;
                            Ok(PlaylistChange {
                                hlc_ms: time(c.i64(1))?,
                                hlc_count: c.u32(2),
                                device_id: id16(c.bytes(3), "device id")?,
                                change: c.bytes(4).to_vec(),
                            })
                        })
                        .collect::<Result<_>>()?,
                    people: p.all(2).map(Person::decode).collect::<Result<_>>()?,
                }
            }
        };
        Ok(GroupPayload {
            sent_ms: time(m.i64(1))?,
            body,
        })
    }
}
