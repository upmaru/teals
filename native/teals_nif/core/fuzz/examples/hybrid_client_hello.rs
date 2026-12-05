//! Writes a hybrid ClientHello to seed the handshake corpus.
#![forbid(unsafe_code)]

use std::io::{self, Write};

fn main() -> io::Result<()> {
    let mut client = teals_core_fuzz::client(true);
    let mut out = io::stdout().lock();
    // The handshake target reads the first byte as the chunk size minus one.
    out.write_all(&[u8::MAX])?;
    while client.wants_write() {
        client.write_tls(&mut out)?;
    }
    Ok(())
}
