//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Common test definitions.

use super::curve_consts::ORDER;
use crate::ecdsa::{Compression, EcdsaPublicKey, EcdsaRecSignature, EcdsaSecretKey, EcdsaSignature};
pub(crate) use crate::tests::ecdsa::{message_hash, ALICE_SK};

use hex_conservative::hex;
use rstest::fixture;

pub const BOB_SK: [u8; 32] = hex!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
pub const MSG: [u8; 32] = hex!("deadbeefdeadbeefdeadbeefdeadbeefcafebabecafebabecafebabecafebabe");

/// DER object identifier of `id-ecPublicKey`.
const OID_EC_PUBLIC_KEY: [u8; 7] = hex!("2a8648ce3d0201");

/// DER object identifier of the named curve secp256k1.
const OID_SECP256K1: [u8; 5] = hex!("2b8104000a");

/// Negate a scalar modulo the curve order (`order - s`).
///
/// Turns a low-S signature into a high-S one, which the library never makes,
/// and builds the tweak that cancels a key.
pub(crate) fn negate_scalar(s: &[u8]) -> [u8; 32] {
  let mut out = [0u8; 32];
  let mut borrow = 0i16;
  for i in (0..32).rev() {
    let diff = i16::from(ORDER[i]) - i16::from(s[i]) - borrow;
    borrow = i16::from(diff < 0);
    out[i] = diff.rem_euclid(256) as u8;
  }
  out
}

#[fixture]
pub fn alice_pk() -> EcdsaPublicKey {
  alice_sk().public_key()
}

#[fixture]
pub fn alice_sk() -> EcdsaSecretKey {
  EcdsaSecretKey::from_bytes(&ALICE_SK, Compression::Compressed).unwrap()
}

#[fixture]
pub fn bob_sk() -> EcdsaSecretKey {
  EcdsaSecretKey::from_bytes(&BOB_SK, Compression::Compressed).unwrap()
}

#[fixture]
pub fn alice_rec_sig() -> EcdsaRecSignature {
  alice_sk().sign_recoverable(&MSG)
}

#[fixture]
pub fn alice_sig() -> EcdsaSignature {
  alice_sk().sign_digest(&MSG)
}

/// Unwrap a DER SubjectPublicKeyInfo to its SEC1 point, or `None` unless it
/// is strict DER naming secp256k1.
pub fn spki_to_sec1(der: &[u8]) -> Option<&[u8]> {
  let (spki, rest) = der_read(der, 0x30)?;
  let (algorithm, key) = der_read(spki, 0x30)?;
  let (bits, tail) = der_read(key, 0x03)?;
  let (oid, params) = der_read(algorithm, 0x06)?;
  let (curve, params_tail) = der_read(params, 0x06)?;
  let named = oid == OID_EC_PUBLIC_KEY && curve == OID_SECP256K1;
  if !named || !rest.is_empty() || !tail.is_empty() || !params_tail.is_empty() {
    return None;
  }
  // A point is whole bytes, so its bit string has no unused bits.
  bits.strip_prefix(&[0u8])
}

/// Read one DER element tagged `tag`, returning its contents and the rest.
/// Lengths must take their shortest form.
fn der_read(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
  let (&[found, first], input) = input.split_first_chunk::<2>()?;
  let (len, input) = match first {
    0x00..=0x7f => (usize::from(first), input),
    0x81 => {
      let (&[len], input) = input.split_first_chunk::<1>()?;
      (len >= 0x80).then_some((usize::from(len), input))?
    }
    0x82 => {
      let (&len, input) = input.split_first_chunk::<2>()?;
      let len = usize::from(u16::from_be_bytes(len));
      (len >= 0x100).then_some((len, input))?
    }
    _ => return None,
  };
  (found == tag && input.len() >= len).then(|| input.split_at(len))
}
