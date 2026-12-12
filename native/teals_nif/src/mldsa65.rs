//! Standalone signing keys have no connection to a TLS configuration.

use rustler::{Atom, Binary, Encoder, Env, NewBinary, Resource, ResourceArc, Term};
use teals_core::mldsa65::{self, SigningKey};

mod atoms {
    rustler::atoms! {
        ok, error, unavailable, invalid_private_key, invalid_signing_key,
        invalid_public_key, invalid_signature,
    }
}

struct Key(SigningKey);

#[rustler::resource_impl]
impl Resource for Key {}

// A reference alone does not establish that this is our resource.
fn signing_key(term: Term) -> Result<ResourceArc<Key>, Atom> {
    term.decode().map_err(|_| atoms::invalid_signing_key())
}

#[rustler::nif(schedule = "DirtyCpu")]
fn mldsa65_generate_key(env: Env) -> Term {
    match SigningKey::generate() {
        Ok((key, der)) => {
            let bytes: Binary = NewBinary::from_slice(env, der.as_ref()).into();
            (atoms::ok(), ResourceArc::new(Key(key)), bytes).encode(env)
        }
        Err(_) => (atoms::error(), atoms::unavailable()).encode(env),
    }
}

#[rustler::nif(schedule = "DirtyCpu")]
fn mldsa65_load_key(der: Binary) -> Result<ResourceArc<Key>, Atom> {
    SigningKey::load(&der)
        .map(|key| ResourceArc::new(Key(key)))
        .ok_or_else(atoms::invalid_private_key)
}

// Only a fixed-size copy of the already derived public key.
#[rustler::nif]
fn mldsa65_public_key<'a>(env: Env<'a>, key: Term) -> Result<Binary<'a>, Atom> {
    let key = signing_key(key)?;
    Ok(NewBinary::from_slice(env, key.0.public_key()).into())
}

#[rustler::nif(schedule = "DirtyCpu")]
fn mldsa65_sign<'a>(env: Env<'a>, key: Term, message: Binary) -> Result<Binary<'a>, Atom> {
    let signature = signing_key(key)?
        .0
        .sign(&message)
        .map_err(|_| atoms::unavailable())?;
    Ok(NewBinary::from_slice(env, &signature).into())
}

#[rustler::nif(schedule = "DirtyCpu")]
fn mldsa65_verify<'a>(
    env: Env<'a>,
    public_key: Binary,
    message: Binary,
    signature: Binary,
) -> Term<'a> {
    if public_key.len() != mldsa65::PUBLIC_KEY_LEN {
        (atoms::error(), atoms::invalid_public_key()).encode(env)
    } else if mldsa65::verify(&public_key, &message, &signature) {
        atoms::ok().encode(env)
    } else {
        (atoms::error(), atoms::invalid_signature()).encode(env)
    }
}
