//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! RFC 9380 `hash_to_curve` into G1.

mod expand;
mod svdw;

use crate::curve::Projective;
use crate::group::{G1Curve, G1};
use crate::params::{BaseField, Bls24Params};

pub(crate) use expand::expand_message_xmd;

/// Returns the two field elements of `hash_to_field`, each `L` bytes of
/// `expand_message_xmd` read big-endian modulo `p`.
pub(crate) fn hash_to_field<P: Bls24Params>(message: &[u8], dst: &[u8]) -> [P::Fp; 2] {
  let len = (<P::Fp as BaseField>::BITS + P::SECURITY_BITS).div_ceil(8);
  let uniform = expand_message_xmd::<P::ExpandHash>(message, dst, 2 * len);
  let (first, second) = uniform.split_at(len);
  [first, second].map(P::Fp::from_be_bytes_reduced)
}

/// Returns the point of the curve the suite maps `u` to.
pub(crate) fn map_to_curve<P: Bls24Params>(u: P::Fp) -> Projective<G1Curve<P>> {
  svdw::map_to_curve(u, P::MAP_Z, P::MAP_C3)
}

/// `hash_to_curve` of RFC 9380, section 3, into G1.
pub(crate) fn hash_to_g1<P: Bls24Params>(message: &[u8], dst: &[u8]) -> G1<P> {
  let [u0, u1] = hash_to_field::<P>(message, dst);
  let sum = map_to_curve::<P>(u0).add(&map_to_curve::<P>(u1));
  G1(G1Curve::<P>::clear_cofactor(&sum))
}
