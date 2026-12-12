//! The teals NIF: the `teals_core` TLS engine exposed to the BEAM. It performs
//! no I/O; Elixir owns the socket.
#![forbid(unsafe_code)]

// Rustler turns a panic into an exception only when panics unwind; aborting
// would take the VM down. This fails every build that would abort, whatever
// its profile or RUSTFLAGS. Rustler 0.39 refuses such builds too; this keeps
// the rule if a later Rustler does not.
#[cfg(not(panic = "unwind"))]
compile_error!("teals_nif must be built with panic = \"unwind\"");

mod config;
mod connection;
mod mldsa65;

rustler::init!("Elixir.Teals.Native");
