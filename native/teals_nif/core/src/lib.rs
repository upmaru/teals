//! The teals TLS engine: rustls configured as a TLS 1.3 server, with no I/O
//! and no Rustler. The `teals_nif` crate wraps it for the BEAM; keeping it
//! separate lets its tests and fuzz targets run as ordinary programs.
#![forbid(unsafe_code)]

pub mod config;
pub mod der;
pub mod mldsa65;
pub mod session;

pub use rustls;
