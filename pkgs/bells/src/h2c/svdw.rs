//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The Shallue-van de Woestijne map of RFC 9380, section 6.6.1, for `A = 0`.

use crate::curve::{CurveSpec, Projective};
use crate::field::SignedField;
use crate::params::BaseField;

use ff::Field;
use subtle::{ConditionallySelectable, ConstantTimeEq};

/// Returns the point of the curve that `u` maps to, in constant time. The point
/// need not be in the group of order `r`.
///
/// `z` is the curve's `Z` and `c3` the square root of `-3 * Z^2 * g(Z)` that
/// is even.
pub(crate) fn map_to_curve<C: CurveSpec>(u: C::Base, z: C::Base, c3: C::Base) -> Projective<C>
where
  C::Base: BaseField,
{
  let g = |x: C::Base| x.square() * x + C::b();
  let c1 = g(z);
  let c2 = -(z * C::Base::ONE_HALF);
  let three = C::Base::small(3);
  // `z` passed RFC 9380's checks, so `3 * Z^2` is no zero.
  let c4 = -(c1.double().double()) * (three * z.square()).invert().unwrap_or(C::Base::ZERO);

  let tv1 = u.square() * c1;
  let tv2 = C::Base::ONE + tv1;
  let tv1 = C::Base::ONE - tv1;
  let tv3 = (tv1 * tv2).invert().unwrap_or(C::Base::ZERO);
  let tv4 = u * tv1 * tv3 * c3;
  let x1 = c2 - tv4;
  let x2 = c2 + tv4;
  let x3 = z + c4 * (tv2.square() * tv3).square();

  // One of the three is the abscissa of a point, for every `u`.
  let e1 = g(x1).sqrt().is_some();
  let e2 = g(x2).sqrt().is_some() & !e1;
  let x = C::Base::conditional_select(&x3, &x2, e2);
  let x = C::Base::conditional_select(&x, &x1, e1);
  let y = g(x).sqrt().unwrap_or(C::Base::ZERO);
  let y = C::Base::conditional_select(&-y, &y, u.is_odd().ct_eq(&y.is_odd()));
  Projective::from_affine(x, y)
}
