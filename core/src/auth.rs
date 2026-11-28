//! The server identity and the messages a device signs to the server
//! (auth.md, recovery.md).

use crate::primitives::hash_ctx;

/// `server_id = SHA-256("koda-cloud/v1/server-id" || 0x00 || origin)`, from
/// the canonical origin the device is configured with, never from anything
/// the server says.
pub fn server_id(origin: &str) -> [u8; 32] {
    hash_ctx("koda-cloud/v1/server-id", &[origin.as_bytes()])
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// The session message: `server_id || account_id || device_id || nonce`,
/// signed with the DSK under `auth-session`.
pub fn session_message(server_id: &[u8; 32], account_id: &[u8; 16], device_id: &[u8; 16], nonce: &[u8; 32]) -> Vec<u8> {
    cat(&[server_id, account_id, device_id, nonce])
}

/// The recovery message: `server_id || recovery_public_key || nonce`,
/// signed with the RSK under `recovery-session`.
pub fn recovery_message(server_id: &[u8; 32], recovery_public: &[u8; 32], nonce: &[u8; 32]) -> Vec<u8> {
    cat(&[server_id, recovery_public, nonce])
}

/// The deletion message: `server_id || account_id || device_id || nonce`,
/// signed with the DSK under `account-delete`.
pub fn delete_message(server_id: &[u8; 32], account_id: &[u8; 16], device_id: &[u8; 16], nonce: &[u8; 32]) -> Vec<u8> {
    cat(&[server_id, account_id, device_id, nonce])
}

/// The registration message: `server_id || genesis link hash ||
/// recovery_public_key || SHA-256(wrapped_recovery_bundle)`, signed with the
/// genesis AIK under `registration`.
pub fn registration_message(
    server_id: &[u8; 32],
    genesis_hash: &[u8; 32],
    recovery_public: &[u8; 32],
    bundle: &[u8],
) -> Vec<u8> {
    cat(&[
        server_id,
        genesis_hash,
        recovery_public,
        &crate::primitives::sha256(&[bundle]),
    ])
}

/// The replacement message: `server_id || account_id || current recovery
/// key || new recovery key || SHA-256(new bundle)`, signed with the AIK in
/// force under `recovery-replace`.
pub fn replace_message(
    server_id: &[u8; 32],
    account_id: &[u8; 16],
    current_recovery_public: &[u8; 32],
    new_recovery_public: &[u8; 32],
    new_bundle: &[u8],
) -> Vec<u8> {
    cat(&[
        server_id,
        account_id,
        current_recovery_public,
        new_recovery_public,
        &crate::primitives::sha256(&[new_bundle]),
    ])
}
