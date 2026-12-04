//! Writes a hybrid ClientHello to seed the handshake corpus.
#![forbid(unsafe_code)]

use std::io;

fn main() -> io::Result<()> {
    let mut client = teals_core_fuzz::client(true);
    let mut out = io::stdout().lock();
    while client.wants_write() {
        client.write_tls(&mut out)?;
    }
    Ok(())
}
