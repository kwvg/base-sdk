//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Shallue-van de Woestijne map to a curve.

use crate::curve::Projective;
use crate::field::{Element, SignedField};
use crate::group::G1Curve;
use crate::params::{BaseField, Bls24Params};

use subtle::{ConditionallySelectable, ConstantTimeEq};

/// Returns the point `u` maps to, for `A = 0`. The map runs in constant time
/// and its point may lie outside G1.
///
/// # References
///
/// - Section 6.6.1, "Shallue-van de Woestijne Method", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
pub(crate) fn map_to_curve<P: Bls24Params>(u: P::Fp) -> Projective<G1Curve<P>> {
  let z = P::MAP_Z;
  let g = |x: P::Fp| x.square() * x + P::B;
  let c1 = g(z);
  let c2 = -(z * P::Fp::ONE_HALF);
  let three_z2 = P::Fp::small(3) * z.square();

  let tv1 = u.square() * c1;
  let tv2 = P::Fp::ONE + tv1;
  let tv1 = P::Fp::ONE - tv1;
  // One inversion gives `tv3` and `c4 = -4 * c1 / three_z2` of the map.
  let inverse = (tv1 * tv2 * three_z2).invert().unwrap_or(P::Fp::ZERO);
  let tv3 = inverse * three_z2;
  let c4 = -(c1.double().double()) * inverse * tv1 * tv2;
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

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::p509::Params;
  use crate::tests::sample_fp;

  use rstest::rstest;

  /// `Z` of the search of RFC 9380, appendix H.1, for `A = 0`.
  fn find_z<P: Bls24Params>() -> P::Fp {
    let g = |x: P::Fp| x.square() * x + P::B;
    let meets = |z: P::Fp| {
      let h = -(P::Fp::small(3) * z.square()) * (P::Fp::small(4) * g(z)).invert().unwrap_or(P::Fp::ZERO);
      !bool::from(g(z).is_zero() | h.is_zero())
        && bool::from(h.sqrt().is_some())
        && bool::from(g(z).sqrt().is_some() | g(-(z * P::Fp::ONE_HALF)).sqrt().is_some())
    };
    (1..1000)
      .flat_map(|ctr| [P::Fp::small(ctr), -P::Fp::small(ctr)])
      .find(|z| meets(*z))
      .unwrap()
  }

  /// `Z` is the first the search of RFC 9380, appendix H.1, finds and `c3`
  /// the root of section 6.6.1 with `sgn0(c3) = 0`. The map lands on the
  /// curve with the parity of `u`, the inputs where `inv0` sees zero included.
  fn assert_svdw<P: Bls24Params>() {
    let g = |x: P::Fp| x.square() * x + P::B;
    let z = P::MAP_Z;
    assert_eq!(find_z::<P>(), z);
    assert_eq!(P::MAP_C3.square(), -(g(z) * P::Fp::small(3) * z.square()));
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

  #[rstest]
  #[case::p509(assert_svdw::<Params>)]
  fn svdw(#[case] assertion: fn()) {
    assertion();
  }
}
