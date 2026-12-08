//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The optimal ate pairing of a BLS24 curve. Its inputs are public.

use crate::curve::{Affine, CurveSpec};
use crate::field::{Element, SignedField};
use crate::group::{G2Curve, G1, G2};
use crate::params::{naf, Bls24Params};
use crate::prelude::*;
use crate::tower::{Fp24, Fp4};

/// A line through points of the twist, as its factors of the ordinate and the
/// abscissa of the point of G1, and its constant.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Line<P: Bls24Params> {
  for_y: Fp4<P>,
  for_x: Fp4<P>,
  constant: Fp4<P>,
}

/// A point `(x / z, y / z)` of the twist.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Running<P: Bls24Params> {
  x: Fp4<P>,
  y: Fp4<P>,
  z: Fp4<P>,
}

impl<P: Bls24Params> Running<P> {
  /// Doubles the point and returns the tangent at it.
  fn double(&mut self) -> Line<P> {
    let b = G2Curve::<P>::b();
    let a = (self.x * self.y).mul_by_fp(P::Fp::ONE_HALF);
    let y_squared = self.y.square();
    let z_squared = self.z.square();
    let e = b * (z_squared.double() + z_squared);
    let f = e.double() + e;
    let g = (y_squared + f).mul_by_fp(P::Fp::ONE_HALF);
    let h = (self.y + self.z).square() - (y_squared + z_squared);
    let x_squared = self.x.square();
    let e_squared = e.square();
    self.x = a * (y_squared - f);
    self.y = g.square() - (e_squared.double() + e_squared);
    self.z = y_squared * h;
    Line {
      for_y: -h,
      for_x: x_squared.double() + x_squared,
      constant: e - y_squared,
    }
  }

  /// Adds `q`, which is neither this point nor its negative, and returns the
  /// line through the two.
  fn add(&mut self, q: &Affine<Fp4<P>>) -> Line<P> {
    let theta = self.y - q.y * self.z;
    let lambda = self.x - q.x * self.z;
    let c = theta.square();
    let d = lambda.square();
    let e = lambda * d;
    let f = self.z * c;
    let g = self.x * d;
    let h = e + f - g.double();
    self.x = lambda * h;
    self.y = theta * (g - h) - e * self.y;
    self.z = self.z * e;
    Line {
      for_y: lambda,
      for_x: -theta,
      constant: theta * q.x - lambda * q.y,
    }
  }
}

/// Returns `f` times the line evaluated at the point of G1.
fn mul_by_line<P: Bls24Params>(f: Fp24<P>, line: &Line<P>, point: &Affine<P::Fp>) -> Fp24<P> {
  let for_y = line.for_y.mul_by_fp(point.y);
  let for_x = line.for_x.mul_by_fp(point.x);
  f.mul_by_line(for_y, for_x, line.constant)
}

/// A pair of the loop, with its running point.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Pair<P: Bls24Params> {
  g1: Affine<P::Fp>,
  g2: Affine<Fp4<P>>,
  g2_negative: Affine<Fp4<P>>,
  running: Running<P>,
}

/// Returns the product of the Miller functions of length `u` of the pairs. A
/// pair with a point at infinity counts as one.
pub(crate) fn miller_loop<P: Bls24Params>(pairs: &[(G1<P>, G2<P>)]) -> Fp24<P> {
  let mut pairs: Vec<Pair<P>> = pairs
    .iter()
    .filter_map(|(g1, g2)| {
      let g1 = g1.0.affine()?;
      let g2 = g2.0.affine()?;
      Some(Pair {
        g1,
        g2,
        g2_negative: Affine { x: g2.x, y: -g2.y },
        running: Running {
          x: g2.x,
          y: g2.y,
          z: Fp4::ONE,
        },
      })
    })
    .collect();

  let digits = naf(P::SEED_ABS);
  let mut f = Fp24::<P>::ONE;
  for digit in digits.iter().rev().skip(1) {
    f = f.square();
    for pair in &mut pairs {
      let line = pair.running.double();
      f = mul_by_line(f, &line, &pair.g1);
    }
    if *digit != 0 {
      for pair in &mut pairs {
        let addend = if *digit == 1 { pair.g2 } else { pair.g2_negative };
        let line = pair.running.add(&addend);
        f = mul_by_line(f, &line, &pair.g1);
      }
    }
  }
  f.conjugate()
}

/// Returns the power to the seed, for `f` in the cyclotomic subgroup.
fn pow_seed<P: Bls24Params>(f: Fp24<P>) -> Fp24<P> {
  let inverse = f.conjugate();
  let digits = naf(P::SEED_ABS);
  let mut power = f;
  for digit in digits.iter().rev().skip(1) {
    power = power.cyclotomic_square();
    match digit {
      1 => power = power * f,
      -1 => power = power * inverse,
      _ => {}
    }
  }
  power.conjugate()
}

/// Returns `f` to the power `3 * (p^24 - 1) / r`.
///
/// The exponent is `(p^12 - 1) * (p^4 + 1)` times
/// `(u - 1)^2 * (u + p) * (u^2 + p^2) * (u^4 + p^4 - 1) + 3`.
pub(crate) fn final_exponentiation<P: Bls24Params>(f: Fp24<P>) -> Fp24<P> {
  let f = f.conjugate() * f.invert().unwrap_or(Fp24::ZERO);
  let f = f.frobenius_k(4) * f;

  let a = pow_seed(f) * f.conjugate();
  let b = pow_seed(a) * a.conjugate();
  let c = pow_seed(b) * b.frobenius();
  let d = pow_seed(pow_seed(c)) * c.frobenius_k(2);
  let e = pow_seed(pow_seed(pow_seed(pow_seed(d)))) * d.frobenius_k(4) * d.conjugate();
  e * f.square() * f
}

/// Whether the product of the pairings of the pairs is one.
pub(crate) fn pairing_product_is_one<P: Bls24Params>(pairs: &[(G1<P>, G2<P>)]) -> bool {
  final_exponentiation(miller_loop(pairs)) == Fp24::ONE
}
