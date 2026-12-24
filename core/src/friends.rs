//! Friends (friends.md): how two accounts prove who they are to each other,
//! what they send, and the groups they share.
//!
//! - [`card`]: the account card, its hand-overs, the fingerprint in an
//!   invite link, the invite's proofs and the safety code.
//! - [`social`]: what hellos, letters and group messages carry.
//! - [`seal`]: hellos sealed to an account, letters sealed to a device.
//! - [`group`]: the MLS groups of a device.
//! - [`blend`]: the playlist of two people's listening.

pub mod blend;
pub mod card;
pub mod group;
pub mod seal;
pub mod social;
