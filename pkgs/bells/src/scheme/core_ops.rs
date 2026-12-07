//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! CoreSign, CoreVerify and CoreAggregateVerify of the BLS draft, section 2.

use crate::error::Error;
use crate::group::{G1, G2};
use crate::h2c::hash_to_g1;
use crate::pairing::pairing_product_is_one;
use crate::params::Bls24Params;
use crate::prelude::*;

/// CoreSign, the hash of `message` under `dst` times the secret.
pub(crate) fn core_sign<P: Bls24Params>(sk: &P::Fr, message: &[u8], dst: &[u8]) -> G1<P> {
  hash_to_g1::<P>(message, dst).times(sk)
}

/// CoreAggregateVerify over `pairs` of a key and a message, each hashed under
/// `dst`. CoreVerify is the case of one pair.
///
/// Every key passes KeyValidate, and the signature is in G1 by its type. The
/// signature at infinity is refused with the keys at infinity, as no key
/// that passes KeyValidate makes it.
///
/// # Errors
///
/// Returns `EmptyInput` for no pairs, `PointAtInfinity` for a key or the
/// signature at infinity, and `VerifyFailed` when the pairing check does not
/// hold.
pub(crate) fn core_aggregate_verify<P: Bls24Params>(
  sig: &G1<P>,
  pairs: &[(&G2<P>, &[u8])],
  dst: &[u8],
) -> Result<(), Error> {
  if pairs.is_empty() {
    return Err(Error::EmptyInput);
  }
  if sig.is_infinity() || pairs.iter().any(|(pk, _)| pk.is_infinity()) {
    return Err(Error::PointAtInfinity);
  }
  let mut all = Vec::with_capacity(pairs.len() + 1);
  all.push((*sig, -G2::base_point()));
  all.extend(pairs.iter().map(|(pk, message)| (hash_to_g1::<P>(message, dst), **pk)));
  if pairing_product_is_one(&all) {
    Ok(())
  } else {
    Err(Error::VerifyFailed)
  }
}
