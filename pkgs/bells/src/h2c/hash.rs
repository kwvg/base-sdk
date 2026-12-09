//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Hashing of messages to field elements and points of G1.

use super::expand::expand_message_xmd;
use super::svdw::map_to_curve;
use crate::group::{G1Curve, G1};
use crate::params::{BaseField, Bls24Params};

use digest::typenum::Unsigned;
use digest::OutputSizeUser;

/// `hash_to_field` for two elements. Each is `L` bytes of
/// `expand_message_xmd` read big-endian modulo `p`.
///
/// # References
///
/// - Section 5.2, "hash_to_field Implementation", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
pub(crate) fn hash_to_field<P: Bls24Params>(message: &[u8], dst: &[u8]) -> [P::Fp; 2] {
  let len = const {
    let len = (<P::Fp as BaseField>::BITS + P::SECURITY_BITS).div_ceil(8);
    // `expand_message_xmd` gives at most 255 digests and 65535 bytes.
    assert!(2 * len <= 255 * <P::ExpandHash as OutputSizeUser>::OutputSize::USIZE && 2 * len <= 65535);
    len
  };
  let uniform = expand_message_xmd::<P::ExpandHash>(message, dst, 2 * len);
  let (first, second) = uniform.split_at(len);
  [first, second].map(P::Fp::from_be_bytes_reduced)
}

/// `hash_to_curve` into G1.
///
/// # References
///
/// - Section 3, "Encoding Byte Strings to Elliptic Curves", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
pub(crate) fn hash_to_g1<P: Bls24Params>(message: &[u8], dst: &[u8]) -> G1<P> {
  let [u0, u1] = hash_to_field::<P>(message, dst);
  let sum = map_to_curve::<P>(u0).add(&map_to_curve::<P>(u1));
  G1(G1Curve::<P>::clear_cofactor(&sum))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::encoding::EncodedCurve;
  use crate::p509::Params;
  use crate::prelude::*;
  use crate::scheme::Signature;
  use crate::util::Repr;

  use dash_dev::{arr_from_hex, vec_from_hex, Corpus};
  use rstest::rstest;
  use serde::Deserialize;

  /// `hash_to_curve` gives points of G1 that depend on the message and the
  /// domain separation tag.
  fn assert_hash_to_curve<P: Bls24Params>() {
    let point = hash_to_g1::<P>(b"abc", P::SIG_DST).0;
    assert!(!bool::from(point.is_identity()));
    assert!(G1Curve::<P>::is_torsion_free(&point));
    assert_ne!(hash_to_g1::<P>(b"abd", P::SIG_DST).0, point);
    assert_ne!(hash_to_g1::<P>(b"abc", P::POP_DST).0, point);
  }

  #[rstest]
  #[case::p509(assert_hash_to_curve::<Params>)]
  fn hash_to_curve(#[case] assertion: fn()) {
    assertion();
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct HashVector {
    dst: String,
    msg: String,
    out: String,
  }

  /// hash_to_curve under both ciphersuites against RELIC.
  #[rstest]
  fn relic_hash() {
    for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_relic").vectors::<HashVector>("hash") {
      let point = hash_to_g1::<Params>(&vec_from_hex(&v.msg), v.dst.as_bytes());
      assert_eq!(Signature(point).to_bytes(), Repr(arr_from_hex(&v.out)), "{v:?}");
    }
  }
}
