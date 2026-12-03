//! The connection resource: a `teals_core` session behind a mutex, and the
//! NIFs that drive it. Elixir reads the socket, passes ciphertext to `feed`
//! and writes what comes back; it passes plaintext to `encrypt` and writes the
//! result.
//!
//! Each call takes at most `MAX_INPUT` bytes, so its work is bounded. Input
//! that completes the handshake runs on a dirty CPU scheduler
//! (`feed_handshake`); `feed` refuses to run while the handshake is in
//! progress.

use std::sync::{Mutex, MutexGuard};

use rustler::{Binary, Encoder, Env, NewBinary, Resource, ResourceArc, Term};
use teals_core::session::{EncryptError, MAX_INPUT, ReadState, Reason, Session};

use crate::config::Config;

mod atoms {
    rustler::atoms! {
        ok, error, tls, handshaking, open, read_closed, write_closed, closed,
    }
}

pub struct Connection(Mutex<Session>);

#[rustler::resource_impl]
impl Resource for Connection {}

impl Connection {
    fn lock(&self) -> Result<MutexGuard<'_, Session>, rustler::Error> {
        // A panic while the lock was held leaves the session unusable.
        self.0
            .lock()
            .map_err(|_| rustler::Error::RaiseAtom("poisoned"))
    }
}

fn binary<'a>(env: Env<'a>, bytes: &[u8]) -> Binary<'a> {
    NewBinary::from_slice(env, bytes).into()
}

fn bounded(input: &Binary) -> Result<(), rustler::Error> {
    if input.len() > MAX_INPUT {
        Err(rustler::Error::BadArg)
    } else {
        Ok(())
    }
}

fn encode_state<'a>(env: Env<'a>, state: ReadState) -> Term<'a> {
    match state {
        ReadState::Handshaking => atoms::handshaking().encode(env),
        ReadState::Open => atoms::open().encode(env),
        ReadState::ReadClosed => atoms::read_closed().encode(env),
    }
}

fn encode_reason<'a>(env: Env<'a>, reason: &Reason) -> Term<'a> {
    match reason {
        Reason::Tls(message) => (atoms::tls(), message).encode(env),
        Reason::Closed => atoms::closed().encode(env),
    }
}

fn encode_encrypt_error<'a>(env: Env<'a>, error: EncryptError) -> Term<'a> {
    match error {
        EncryptError::Handshaking => atoms::handshaking().encode(env),
        EncryptError::WriteClosed => atoms::write_closed().encode(env),
        EncryptError::Closed => atoms::closed().encode(env),
    }
}

#[rustler::nif]
fn connection_new(env: Env, config: ResourceArc<Config>) -> Term {
    match Session::new(config.inner.clone()) {
        Ok(session) => (
            atoms::ok(),
            ResourceArc::new(Connection(Mutex::new(session))),
        )
            .encode(env),
        Err(e) => (
            atoms::error(),
            encode_reason(env, &Reason::Tls(e.to_string())),
        )
            .encode(env),
    }
}

fn feed_term<'a>(
    env: Env<'a>,
    conn: &Connection,
    input: &Binary,
    dirty: bool,
) -> Result<Term<'a>, rustler::Error> {
    bounded(input)?;
    let mut session = conn.lock()?;
    if !dirty && session.is_handshaking() {
        return Err(rustler::Error::BadArg);
    }
    Ok(match session.feed(input) {
        Ok(fed) => (
            atoms::ok(),
            binary(env, &fed.plaintext),
            binary(env, &fed.ciphertext),
            encode_state(env, session.state()),
        )
            .encode(env),
        Err(failed) => (
            atoms::error(),
            encode_reason(env, &failed.reason),
            binary(env, &failed.plaintext),
            binary(env, &failed.ciphertext),
        )
            .encode(env),
    })
}

/// `feed` for the handshake, on a dirty CPU scheduler: signatures and
/// certificate checks can take milliseconds.
#[rustler::nif(schedule = "DirtyCpu")]
fn feed_handshake<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
    input: Binary,
) -> Result<Term<'a>, rustler::Error> {
    feed_term(env, &conn, &input, true)
}

/// Returns `{:ok, plaintext, ciphertext, state}` or
/// `{:error, reason, plaintext, ciphertext}`, where the plaintext is that of the
/// records before the one that failed; raises `badarg` during the handshake or
/// for input over 64 KiB.
#[rustler::nif]
fn feed<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
    input: Binary,
) -> Result<Term<'a>, rustler::Error> {
    feed_term(env, &conn, &input, false)
}

/// Returns `{:ok, ciphertext}` or `{:error, :handshaking | :write_closed |
/// :closed}`; raises `badarg` for input over 64 KiB.
#[rustler::nif]
fn encrypt<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
    plaintext: Binary,
) -> Result<Term<'a>, rustler::Error> {
    bounded(&plaintext)?;
    let mut session = conn.lock()?;
    Ok(match session.encrypt(&plaintext) {
        Ok(out) => (atoms::ok(), binary(env, &out)).encode(env),
        Err(e) => (atoms::error(), encode_encrypt_error(env, e)).encode(env),
    })
}

/// Returns the ciphertext carrying `close_notify`, empty after the first call.
#[rustler::nif]
fn close_write<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
) -> Result<Binary<'a>, rustler::Error> {
    let out = conn.lock()?.close_write();
    Ok(binary(env, &out))
}

#[rustler::nif]
fn peer_certificate<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
) -> Result<Option<Binary<'a>>, rustler::Error> {
    let session = conn.lock()?;
    Ok(session.peer_certificate().map(|der| binary(env, der)))
}

/// Panics while holding the connection's lock, for the test that a panic
/// raises in the caller and leaves other connections working.
#[cfg(feature = "test-panic")]
#[rustler::nif]
fn connection_panic(conn: ResourceArc<Connection>) -> Result<(), rustler::Error> {
    let _session = conn.lock()?;
    panic!("forced by a test");
}

#[rustler::nif]
fn alpn_protocol<'a>(
    env: Env<'a>,
    conn: ResourceArc<Connection>,
) -> Result<Option<Binary<'a>>, rustler::Error> {
    let session = conn.lock()?;
    Ok(session.alpn_protocol().map(|p| binary(env, p)))
}
