//! Koda Cloud for the apps.
//!
//! The apps call two C functions, [`koda_call`] and [`koda_free`], with
//! JSON: every platform binds the same pair without generated code, and the
//! app does the networking while this crate makes and checks every body
//! (`client/README.md`). The protocol itself is `koda-core`'s.

pub mod account;
pub mod api;
pub mod codec;
pub mod friends;
pub mod live;
pub mod recover;

use std::panic::{AssertUnwindSafe, catch_unwind};

/// Answers one JSON call. `request` is `len` bytes of UTF-8 JSON; the answer
/// is a buffer of `*out_len` bytes the caller frees with [`koda_free`].
///
/// # Safety
///
/// `request` must point to `len` readable bytes (or be null with `len` 0),
/// and `out_len` must point to writable memory for one `usize`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn koda_call(request: *const u8, len: usize, out_len: *mut usize) -> *mut u8 {
    let input: &[u8] = if request.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: the caller promises `len` readable bytes at `request`.
        unsafe { std::slice::from_raw_parts(request, len) }
    };
    let out = catch_unwind(AssertUnwindSafe(|| api::call(input))).unwrap_or_else(|_| {
        br#"{"error":{"kind":"internal","message":"the client failed"}}"#.to_vec()
    });
    let boxed = out.into_boxed_slice();
    // SAFETY: the caller promises `out_len` is writable.
    unsafe { *out_len = boxed.len() };
    Box::into_raw(boxed).cast::<u8>()
}

/// Frees an answer of [`koda_call`].
///
/// # Safety
///
/// `ptr` and `len` must be exactly what one `koda_call` returned, freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn koda_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        // SAFETY: the pointer and length came from `Box::into_raw` above.
        drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) });
    }
}
