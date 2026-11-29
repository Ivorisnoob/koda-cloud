use std::fmt;

/// Why something was refused.
///
/// Messages say what failed, never the values involved: nothing secret is
/// ever put in an error.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Bytes that break the encoding or the strict rules (encoding.md), or a
    /// value of the wrong size or form.
    Malformed(&'static str),
    /// A key that fails its checks (signatures.md).
    BadKey(&'static str),
    /// A signature, tag or ciphertext that does not verify.
    BadSignature(&'static str),
    /// A chain link that breaks the chain's rules: wrong seq or previous
    /// hash, a key or device used before, a removal of the last device.
    Conflict(&'static str),
    /// A link past a limit of the chain itself (`chain_links`).
    LimitReached(&'static str),
    /// A received op or snapshot refused at a numbered step of data.md's
    /// "Receiving" lists.
    Refused {
        /// The step of the receiving list that refused it.
        step: u8,
        /// What failed.
        reason: &'static str,
    },
    /// A pairing attempt that has ended: expired, cancelled, or ended by an
    /// earlier failure or a message out of order. The person starts again.
    Ended(&'static str),
}

/// The crate's result type.
pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(why) => write!(f, "malformed: {why}"),
            Error::BadKey(why) => write!(f, "bad key: {why}"),
            Error::BadSignature(why) => write!(f, "does not verify: {why}"),
            Error::Conflict(why) => write!(f, "chain conflict: {why}"),
            Error::LimitReached(what) => write!(f, "limit reached: {what}"),
            Error::Refused { step, reason } => write!(f, "refused at step {step}: {reason}"),
            Error::Ended(why) => write!(f, "pairing ended: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// Refuses at a step of a receiving list.
pub(crate) fn refuse<T>(step: u8, reason: &'static str) -> Result<T> {
    Err(Error::Refused { step, reason })
}
