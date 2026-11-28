//! Raw bytes as a client's first flights, split across calls: every call
//! returns, and a failed session stays failed and silent.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use teals_core_fuzz::{Driver, server};

fuzz_target!(|input: &[u8]| {
    let Some((&split, input)) = input.split_first() else {
        return;
    };
    let mut driver = Driver::new(server());
    driver.feed(input, split as usize + 1);
    // Whatever state it reached, the other calls behave.
    driver.encrypt(b"x");
    driver.close_write();
    driver.feed(input, usize::MAX);
});
