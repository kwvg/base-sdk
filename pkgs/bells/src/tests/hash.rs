//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! `hash_to_curve` of RFC 9380 into G1.

use super::{corpus, sample_fp};
use crate::encoding::EncodedCurve;
use crate::field::{Element, SignedField};
use crate::group::G1Curve;
use crate::h2c::{expand_message_xmd, hash_to_g1, map_to_curve};
use crate::params::{BaseField, Bls24Params};
use crate::prelude::*;

use dash_dev::vec_from_hex;
use digest::block_api::BlockSizeUser;
use digest::Digest;
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct XmdVector {
  msg: String,
  len: usize,
  out: String,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct XmdSuite {
  dst: String,
  vectors: Vec<XmdVector>,
}

fn check_xmd<D: Digest + BlockSizeUser>(section: &str) {
  let suite: XmdSuite = corpus("rfc9380_xmd").value(section);
  for v in &suite.vectors {
    let out = expand_message_xmd::<D>(v.msg.as_bytes(), suite.dst.as_bytes(), v.len);
    assert_eq!(out, vec_from_hex(&v.out), "{v:?}");
  }
}

/// `expand_message_xmd` against appendices K.1 and K.3.
pub(crate) fn rfc9380_xmd() {
  check_xmd::<sha2::Sha256>("sha256");
  check_xmd::<sha2::Sha512>("sha512");
}

/// `Z` and `c3` meet appendix H.1 and section 6.6.1. The map lands on the
/// curve with the parity of `u`, the inputs where `inv0` sees zero included.
pub(crate) fn svdw<P: Bls24Params>() {
  let g = |x: P::Fp| x.square() * x + P::B;
  let z = P::MAP_Z;
  let three_z2 = P::Fp::small(3) * z.square();
  assert!(!bool::from(g(z).is_zero()));
  assert!(bool::from(
    (-three_z2 * (P::Fp::small(4) * g(z)).invert().unwrap())
      .sqrt()
      .is_some()
  ));
  assert!(bool::from(
    g(z).sqrt().is_some() | g(-(z * P::Fp::ONE_HALF)).sqrt().is_some()
  ));
  assert_eq!(P::MAP_C3.square(), -(g(z) * three_z2));
  assert!(!bool::from(P::MAP_C3.is_odd()));

  let c1 = g(z);
  let exceptional = [c1, -c1]
    .into_iter()
    .filter_map(|c| Option::from(c.invert().and_then(|inverse| inverse.sqrt())));
  let edges = [P::Fp::ZERO, P::Fp::ONE, -P::Fp::ONE].into_iter().chain(exceptional);
  for u in sample_fp::<P>(16).into_iter().chain(edges) {
    let point = map_to_curve::<P>(u);
    assert!(bool::from(point.is_on_curve()), "{u:?}");
    let y = point.affine().unwrap().y;
    assert_eq!(bool::from(y.is_odd()), bool::from(u.is_odd()), "{u:?}");
  }
}

/// `hash_to_curve` gives points of G1 that depend on the message and the
/// domain separation tag.
pub(crate) fn hash_to_curve<P: Bls24Params>() {
  let point = hash_to_g1::<P>(b"abc", P::SIG_DST).0;
  assert!(!bool::from(point.is_identity()));
  assert!(G1Curve::<P>::is_torsion_free(&point));
  assert_ne!(hash_to_g1::<P>(b"abd", P::SIG_DST).0, point);
  assert_ne!(hash_to_g1::<P>(b"abc", P::POP_DST).0, point);
}
