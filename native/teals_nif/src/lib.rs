//! The teals NIF: the `teals_core` TLS engine exposed to the BEAM. It performs
//! no I/O; Elixir owns the socket.
#![forbid(unsafe_code)]

mod config;
mod connection;

rustler::init!("Elixir.Teals.Native");
