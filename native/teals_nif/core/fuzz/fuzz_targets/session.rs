//! A real client and the server, driven by a sequence of steps: client data,
//! key updates and close_notify, server writes and close_write, garbage and
//! replayed records, each delivery to the server optionally corrupted or
//! truncated and split across calls. Beyond the checks of every result
//! (`Driver`), the plaintext the server delivers must always be a prefix of
//! what the client wrote: nothing forged, replayed or reordered gets through.
#![no_main]
#![forbid(unsafe_code)]

use std::io::{Read, Write};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use teals_core::rustls::ClientConnection;
use teals_core_fuzz::{Driver, client, server};

#[derive(Arbitrary, Debug)]
enum Action {
    /// Delivers whatever the client has queued (handshake flights included).
    Pump,
    Data(Vec<u8>),
    KeyUpdate,
    CloseNotify,
    Garbage(Vec<u8>),
    /// Delivers an earlier delivery again.
    Replay(u8),
    ServerEncrypt(Vec<u8>),
    ServerCloseWrite,
}

#[derive(Arbitrary, Debug)]
enum Mutation {
    None,
    Flip { at: u16, bit: u8 },
    Truncate(u16),
    Append(Vec<u8>),
}

#[derive(Arbitrary, Debug)]
struct Step {
    action: Action,
    mutation: Mutation,
    split: u16,
}

fn outgoing(client: &mut ClientConnection) -> Vec<u8> {
    let mut out = Vec::new();
    while client.wants_write() {
        if client.write_tls(&mut out).is_err() {
            break;
        }
    }
    out
}

/// The client takes the server's output; its errors (an alert, say) are
/// not the server's concern.
fn incoming(client: &mut ClientConnection, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        if client.read_tls(&mut bytes).is_err() || client.process_new_packets().is_err() {
            return;
        }
        let mut sink = Vec::new();
        let _ = client.reader().read_to_end(&mut sink);
    }
}

fn mutate(mut bytes: Vec<u8>, mutation: &Mutation) -> Vec<u8> {
    match mutation {
        Mutation::None => {}
        Mutation::Flip { at, bit } => {
            if !bytes.is_empty() {
                let at = *at as usize % bytes.len();
                bytes[at] ^= 1 << (bit % 8);
            }
        }
        Mutation::Truncate(n) => bytes.truncate(*n as usize),
        Mutation::Append(extra) => bytes.extend_from_slice(extra),
    }
    bytes
}

fuzz_target!(|input: (bool, Vec<Step>)| {
    let (prefer_hybrid, steps) = input;
    let mut client = client(prefer_hybrid);
    let mut driver = Driver::new(server());
    let mut written = Vec::new();
    let mut client_closed = false;
    let mut history: Vec<Vec<u8>> = Vec::new();

    for step in steps.iter().take(64) {
        let input = match &step.action {
            Action::Pump => outgoing(&mut client),
            Action::Data(data) => {
                if !client_closed && client.writer().write_all(data).is_ok() {
                    written.extend_from_slice(data);
                }
                outgoing(&mut client)
            }
            Action::KeyUpdate => {
                let _ = client.refresh_traffic_keys();
                outgoing(&mut client)
            }
            Action::CloseNotify => {
                client.send_close_notify();
                client_closed = true;
                outgoing(&mut client)
            }
            Action::Garbage(bytes) => bytes.clone(),
            Action::Replay(i) => match history.len() {
                0 => continue,
                n => history[*i as usize % n].clone(),
            },
            Action::ServerEncrypt(data) => {
                let out = driver.encrypt(data);
                incoming(&mut client, &out);
                continue;
            }
            Action::ServerCloseWrite => {
                let out = driver.close_write();
                incoming(&mut client, &out);
                continue;
            }
        };
        let input = mutate(input, &step.mutation);
        history.push(input.clone());
        let out = driver.feed(&input, step.split as usize);
        incoming(&mut client, &out);
        assert!(
            written.starts_with(&driver.plaintext),
            "plaintext the client never sent"
        );
    }
});
