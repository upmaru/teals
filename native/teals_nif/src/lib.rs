//! The teals NIF: rustls as a sans-I/O TLS 1.3 server engine. It performs no
//! I/O; Elixir owns the socket. Functions arrive with the NIF tasks of the
//! OpenSpec change `add-half-close-tls-server`.
#![forbid(unsafe_code)]

rustler::init!("Elixir.Teals.Native");
