//! The server configuration handle: a `teals_core` configuration shared by
//! every connection. Key material never leaves it.

use std::sync::Arc;

use rustler::{Atom, Binary, Encoder, Env, Resource, ResourceArc, Term};
use teals_core::config::{ConfigError, Verify, build};
use teals_core::rustls::ServerConfig;

mod atoms {
    rustler::atoms! {
        ok, error, none, request, optional, required, tls,
        no_certificate, invalid_certificate, invalid_key, key_mismatch, unsupported_key,
        no_cacerts, invalid_cacerts, unexpected_cacerts, invalid_verify,
    }
}

pub struct Config {
    #[allow(dead_code)] // read by the connection NIFs of later tasks
    pub(crate) inner: Arc<ServerConfig>,
}

#[rustler::resource_impl]
impl Resource for Config {}

fn encode_error<'a>(env: Env<'a>, error: &ConfigError) -> Term<'a> {
    match error {
        ConfigError::NoCertificate => atoms::no_certificate().encode(env),
        ConfigError::InvalidCertificate => atoms::invalid_certificate().encode(env),
        ConfigError::InvalidKey => atoms::invalid_key().encode(env),
        ConfigError::KeyMismatch => atoms::key_mismatch().encode(env),
        ConfigError::UnsupportedKey(key) => (atoms::unsupported_key(), key).encode(env),
        ConfigError::NoCacerts => atoms::no_cacerts().encode(env),
        ConfigError::InvalidCacerts => atoms::invalid_cacerts().encode(env),
        ConfigError::UnexpectedCacerts => atoms::unexpected_cacerts().encode(env),
        ConfigError::Tls(message) => (atoms::tls(), message).encode(env),
    }
}

/// Builds a configuration. `cacerts` is required for `:optional` and
/// `:required` and refused otherwise; `alpn` lists protocols in preference
/// order.
#[rustler::nif(schedule = "DirtyCpu")]
fn config_new<'a>(
    env: Env<'a>,
    cert_pem: Binary,
    key_pem: Binary,
    verify: Atom,
    cacerts_pem: Option<Binary>,
    alpn: Vec<Binary>,
) -> Term<'a> {
    let verify = if verify == atoms::none() {
        Verify::None
    } else if verify == atoms::request() {
        Verify::Request
    } else if verify == atoms::optional() {
        Verify::Optional
    } else if verify == atoms::required() {
        Verify::Required
    } else {
        return (atoms::error(), atoms::invalid_verify()).encode(env);
    };
    let alpn = alpn.iter().map(|p| p.as_slice().to_vec()).collect();
    match build(&cert_pem, &key_pem, verify, cacerts_pem.as_deref(), alpn) {
        Ok(config) => (
            atoms::ok(),
            ResourceArc::new(Config {
                inner: Arc::new(config),
            }),
        )
            .encode(env),
        Err(reason) => (atoms::error(), encode_error(env, &reason)).encode(env),
    }
}
