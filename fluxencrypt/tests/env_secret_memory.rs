//! Rejected secrets must not leave decoded bytes in freed memory.

use fluxencrypt::env::secrets::{EnvSecret, SecretFormat};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

const MARKER: &[u8] = b"FLUX-SECRET-MARKER";

thread_local! {
    static LEAKS: Cell<usize> = const { Cell::new(0) };
}

/// Counts the blocks that still hold the marker when they are freed.
struct ScanningAllocator;

// SAFETY: every call goes to the system allocator with the caller's layout.
unsafe impl GlobalAlloc for ScanningAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that the scan below never reads uninitialized memory.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        let block = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
        if block.windows(MARKER.len()).any(|window| window == MARKER) {
            let _ = LEAKS.try_with(|leaks| leaks.set(leaks.get() + 1));
        }
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: ScanningAllocator = ScanningAllocator;

fn leaks(run: impl FnOnce()) -> usize {
    LEAKS.set(0);
    run();
    LEAKS.get()
}

#[test]
fn the_allocator_sees_a_secret_that_is_not_wiped() {
    assert_eq!(leaks(|| drop(MARKER.to_vec())), 1);
}

#[test]
fn a_late_invalid_hex_pair_wipes_the_decoded_bytes() {
    for tail in ["zz", "é"] {
        let value = hex::encode(MARKER) + tail;
        assert_eq!(
            leaks(|| {
                EnvSecret::from_string_with_format(value, SecretFormat::Hex).unwrap_err();
            }),
            0,
            "{tail}"
        );
    }
}

#[test]
fn a_late_invalid_base64_symbol_wipes_the_decoded_bytes() {
    // The marker's 18 bytes encode without padding.
    let value = "RkxVWC1TRUNSRVQtTUFSS0VS!!!!".to_string();
    assert_eq!(
        leaks(|| {
            let error =
                EnvSecret::from_string_with_format(value, SecretFormat::Base64).unwrap_err();
            assert_eq!(
                error.to_string(),
                "Invalid input: Invalid base64: Invalid symbol 33, offset 24."
            );
        }),
        0
    );
}

#[test]
fn invalid_utf8_leaves_no_copy_of_the_secret() {
    let secret = EnvSecret::new([MARKER, b"\xff"].concat(), SecretFormat::Raw, String::new());
    assert_eq!(
        leaks(|| {
            let error = secret.as_string().unwrap_err();
            assert_eq!(
                error.to_string(),
                "Invalid input: Secret contains invalid UTF-8: \
                 invalid utf-8 sequence of 1 bytes from index 18"
            );
        }),
        0
    );
    assert_eq!(leaks(|| assert!(secret.as_private_key().is_err())), 0);
    assert_eq!(leaks(|| assert!(secret.as_public_key().is_err())), 0);
}

#[test]
fn accepted_secrets_are_unchanged_and_wiped_on_drop() {
    for (value, format) in [
        (hex::encode(MARKER), SecretFormat::Hex),
        ("RkxVWC1TRUNSRVQtTUFSS0VS".to_string(), SecretFormat::Base64),
    ] {
        assert_eq!(
            leaks(|| {
                let secret = EnvSecret::from_string_with_format(value, format).unwrap();
                assert_eq!(secret.as_bytes(), MARKER);
            }),
            0,
            "{format:?}"
        );
    }
}
