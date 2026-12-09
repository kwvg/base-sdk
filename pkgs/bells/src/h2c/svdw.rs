//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The Shallue-van de Woestijne map of RFC 9380, section 6.6.1, for `A = 0`.

use crate::curve::Projective;
use crate::field::{Element, SignedField};
use crate::group::G1Curve;
use crate::params::{BaseField, Bls24Params};

use subtle::{ConditionallySelectable, ConstantTimeEq};

/// Returns the point of the curve that `u` maps to, in constant time. The point
/// need not be in the group of order `r`.
pub(crate) fn map_to_curve<P: Bls24Params>(u: P::Fp) -> Projective<G1Curve<P>> {
  let z = P::MAP_Z;
  let g = |x: P::Fp| x.square() * x + P::B;
  let c1 = g(z);
  let c2 = -(z * P::Fp::ONE_HALF);
  let three = P::Fp::small(3);
  let c4 = -(c1.double().double()) * (three * z.square()).invert().unwrap_or(P::Fp::ZERO);

  let tv1 = u.square() * c1;
  let tv2 = P::Fp::ONE + tv1;
  let tv1 = P::Fp::ONE - tv1;
  let tv3 = (tv1 * tv2).invert().unwrap_or(P::Fp::ZERO);
  let tv4 = u * tv1 * tv3 * P::MAP_C3;
  let x1 = c2 - tv4;
  let x2 = c2 + tv4;
  let x3 = z + c4 * (tv2.square() * tv3).square();

  let e1 = g(x1).sqrt().is_some();
  let e2 = g(x2).sqrt().is_some() & !e1;
  let x = P::Fp::conditional_select(&x3, &x2, e2);
  let x = P::Fp::conditional_select(&x, &x1, e1);
  let y = g(x).sqrt().unwrap_or(P::Fp::ZERO);
  let y = P::Fp::conditional_select(&-y, &y, u.is_odd().ct_eq(&y.is_odd()));
  Projective::from_affine(x, y)
}
