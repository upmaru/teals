//! The teals NIF: rustls as a sans-I/O TLS 1.3 server engine. It performs no
//! I/O; Elixir owns the socket.
#![forbid(unsafe_code)]

mod config;
mod connection;
mod der;

rustler::init!("Elixir.Teals.Native");
