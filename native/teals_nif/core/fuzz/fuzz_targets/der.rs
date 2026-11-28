//! The public-key reader on arbitrary bytes: malformed input yields `None`,
//! never a panic, and what it finds lies inside the input.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use teals_core::der::{key_kind, spki, tlv};

fn within(outer: &[u8], inner: &[u8]) -> bool {
    let range = outer.as_ptr_range();
    let inner = inner.as_ptr_range();
    range.start <= inner.start && inner.end <= range.end
}

fuzz_target!(|input: &[u8]| {
    if let Some((_, whole, contents, rest)) = tlv(input) {
        assert!(within(input, whole) && within(whole, contents) && within(input, rest));
        assert_eq!(whole.len() + rest.len(), input.len());
    }
    for candidate in [Some(input), spki(input)].into_iter().flatten() {
        assert!(within(input, candidate));
        if let Some(kind) = key_kind(candidate) {
            let _ = kind.server_supported();
            let _ = kind.describe();
        }
    }
});
