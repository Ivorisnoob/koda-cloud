//! The client side of the Koda Cloud protocol, shared by every Koda app.
//!
//! Everything here follows `spec/v1/`, which wins where this code and the
//! docs disagree. All client cryptography lives in this crate; the apps call
//! it and implement no primitive themselves (security.md section 2).
//!
//! What is here so far:
//!
//! - [`pb`]: strict protobuf decoding of signed and encrypted messages
//!   (encoding.md) and the deterministic encoder that writes them.
//! - [`sig`]: the Ed25519 and X25519 profile and every signing context
//!   (signatures.md).
//! - [`auth`]: the server identity and the messages devices sign to the
//!   server (auth.md, recovery.md).
//! - [`chain`]: the device chain, verified from genesis, the state it
//!   builds, and the links a device writes to it (chain.md).
//! - [`data`]: ops and snapshots: their plaintext, signatures and envelopes
//!   (data.md).
//! - [`recovery`]: the recovery key, its words, RSK and RXK, and the
//!   recovery bundle (recovery.md).
//! - [`friends`]: cards, safety codes, hellos and letters between accounts,
//!   what they carry, and the MLS groups behind activity, rooms and shared
//!   playlists (friends.md).
//! - [`keys`]: key updates, a new epoch's ARK and a removal's new AIK
//!   sealed to each remaining device (keys.md).
//! - [`label`]: device names and platforms, sealed in the chain (chain.md,
//!   "Labels").
//! - [`pairing`]: the derivations, tags and sealing of the pairing exchange,
//!   and the exchange itself as one object per device and attempt
//!   (pairing.md).
//! - [`playlists`]: the listener's own playlists, merged field by field and
//!   song by song, and the conversion of the whole-playlist registers before
//!   them (collections.md, "`own_playlists`").
//!
//! Every value is checked against `spec/vectors/v1/` in this crate's tests.

pub mod auth;
pub mod chain;
pub mod data;
mod error;
pub mod friends;
pub mod keys;
pub mod label;
pub mod live;
pub mod pairing;
pub mod pb;
pub mod playlists;
mod primitives;
pub mod recovery;
pub mod sig;

pub use error::{Error, Result};
pub use primitives::random;
