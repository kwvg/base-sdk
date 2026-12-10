//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Pairing of a BLS24 curve.

use crate::curve::{Affine, CurveSpec, Projective};
use crate::field::{Element, SignedField};
use crate::group::{G2Curve, G1, G2};
use crate::params::{naf, Bls24Params, Twist};
use crate::prelude::*;
use crate::tower::{Fp24, Fp4};

/// A line through points of the twist, as its factors of the ordinate and the
/// abscissa of the point of G1, and its constant.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Line<P: Bls24Params> {
  /// The factor of the ordinate.
  for_y: Fp4<P>,
  /// The factor of the abscissa.
  for_x: Fp4<P>,
  /// The constant term.
  constant: Fp4<P>,
}

impl<P: Bls24Params> Projective<G2Curve<P>> {
  /// Doubles the point and returns the tangent at it.
  fn double_with_line(&mut self) -> Line<P> {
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
  fn add_with_line(&mut self, q: &Affine<Fp4<P>>) -> Line<P> {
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

/// Returns `f` times the line evaluated at the point of G1. The line of an
/// M-type twist comes times `w^3`, which the final exponentiation takes to
/// one.
fn mul_by_line<P: Bls24Params>(f: Fp24<P>, line: &Line<P>, point: &Affine<P::Fp>) -> Fp24<P> {
  let for_y = line.for_y.mul_by_fp(point.y);
  let for_x = line.for_x.mul_by_fp(point.x);
  f.mul_by_line(match P::TWIST {
    Twist::D => [for_y, for_x, Fp4::ZERO, line.constant],
    Twist::M => [line.constant, Fp4::ZERO, for_x, for_y],
  })
}

/// A pair of the loop, with its running point.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Pair<P: Bls24Params> {
  /// The point of G1.
  g1: Affine<P::Fp>,
  /// The point of G2.
  g2: Affine<Fp4<P>>,
  /// The negation of `g2`, for the negative digits of the seed.
  g2_negative: Affine<Fp4<P>>,
  /// The multiple of `g2` the loop has reached.
  running: Projective<G2Curve<P>>,
}

/// Returns the product of the Miller functions of length `u` of the pairs, in
/// time that varies with the public pairs. A pair with a point at infinity
/// counts as one.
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
        running: Projective::from_affine(g2.x, g2.y),
      })
    })
    .collect();

  let digits = naf(P::SEED.unsigned_abs());
  let mut f = Fp24::<P>::ONE;
  for digit in digits.iter().rev().skip(1) {
    f = f.square();
    for pair in &mut pairs {
      let line = pair.running.double_with_line();
      f = mul_by_line(f, &line, &pair.g1);
    }
    if *digit != 0 {
      for pair in &mut pairs {
        let addend = if *digit == 1 { pair.g2 } else { pair.g2_negative };
        let line = pair.running.add_with_line(&addend);
        f = mul_by_line(f, &line, &pair.g1);
      }
    }
  }
  // The loop ran to `|u|`, and the conjugate inverts a Miller function up to
  // a factor the final exponentiation takes to one.
  if P::SEED < 0 {
    f.conjugate()
  } else {
    f
  }
}

/// Returns the power to the seed, for `f` in the cyclotomic subgroup.
fn pow_seed<P: Bls24Params>(f: Fp24<P>) -> Fp24<P> {
  let inverse = f.conjugate();
  let digits = naf(P::SEED.unsigned_abs());
  let mut power = f;
  for digit in digits.iter().rev().skip(1) {
    power = power.cyclotomic_square();
    match digit {
      1 => power = power * f,
      -1 => power = power * inverse,
      _ => {}
    }
  }
  if P::SEED < 0 {
    power.conjugate()
  } else {
    power
  }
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

#[cfg(test)]
mod tests {
  use super::*;
  use crate::p509::{Fp, Fr, Params};
  use crate::params::{BaseField, ScalarField};
  use crate::tests::{be_words, kamel_g2, modulus_be, order_be, sample_fp24, seed_plus, wide, KamelMultiple, TestRng};

  use crypto_bigint::U4096;
  use dash_dev::{vec_from_hex, Corpus};
  use ff::Field;
  use group::Group;
  use rstest::rstest;
  use serde::Deserialize;

  /// The pairing of one pair.
  fn pairing<P: Bls24Params>(a: &G1<P>, b: &G2<P>) -> Fp24<P> {
    final_exponentiation(miller_loop(&[(*a, *b)]))
  }

  /// `final_exponentiation` raises to `3 * (p^24 - 1) / r`. The hard part of
  /// the exponent is `lambda = 3 * (p^8 - p^4 + 1) / r`, checked by its product
  /// with `r`, and the easy part `(p^12 - 1) * (p^4 + 1)` is a Frobenius map.
  fn assert_final_exponent<P: Bls24Params>() {
    let (p, r) = (wide(&modulus_be::<P>()), wide(&order_be::<P>()));
    let (s, less) = (seed_plus::<P>(0), seed_plus::<P>(-1));
    let (one, three) = (U4096::ONE, U4096::from(3u64));
    let (s2, p2) = (s * s, p * p);
    let (s4, p4) = (s2 * s2, p2 * p2);
    let sum = if P::SEED < 0 { p - s } else { p + s };
    let lambda = less * less * sum * (s2 + p2) * (s4 + p4 - one) + three;
    assert_eq!(lambda * r, (p4 * p4 - p4 + one) * three);
    let lambda = be_words(lambda.to_be_bytes().as_ref());

    for f in sample_fp24::<P>(1) {
      let easy = f.frobenius_k(12) * f.invert().unwrap();
      let easy = easy.frobenius_k(4) * easy;
      assert_eq!(final_exponentiation(f), easy.pow_vartime(&lambda));
    }
  }

  #[rstest]
  #[case::p509(assert_final_exponent::<Params>)]
  fn final_exponent(#[case] assertion: fn()) {
    assertion();
  }

  /// The pairing is bilinear and not degenerate, products of pairings multiply
  /// their Miller functions, and a point at infinity pairs to one.
  fn assert_bilinearity<P: Bls24Params>()
  where
    G1<P>: Group<Scalar = P::Fr>,
    G2<P>: Group<Scalar = P::Fr>,
  {
    let (g1, g2) = (G1::<P>::generator(), G2::<P>::generator());
    let e = pairing(&g1, &g2);
    assert_ne!(e, Fp24::ONE);
    assert_eq!(e.pow_vartime(&be_words(&order_be::<P>())), Fp24::ONE);

    let (a, b) = (0x1234_5678_9abc_def1u64, 0x0fed_cba9_8765_4321u64);
    let (fa, fb) = (P::Fr::from(a), P::Fr::from(b));
    assert_eq!(pairing(&(g1 * fa), &g2), e.pow_vartime(&[a]));
    assert_eq!(pairing(&g1, &(g2 * fb)), e.pow_vartime(&[b]));
    assert_eq!(pairing(&(g1 * fa), &(g2 * fb)), e.pow_vartime(&[a]).pow_vartime(&[b]));
    assert_eq!(pairing(&-g1, &g2), e.conjugate());

    let mut rng = TestRng(7);
    let (c, d) = (P::Fr::random(&mut rng), P::Fr::random(&mut rng));
    let wide = pairing(&(g1 * c), &(g2 * d));
    assert_eq!(wide, pairing(&(g1 * (c * d)), &g2));
    assert_eq!(wide, pairing(&g1, &(g2 * (c * d))));
    assert_eq!(
      pairing(&(g1 * (c + fa)), &(g2 * d)),
      wide * pairing(&(g1 * fa), &(g2 * d))
    );
    assert_eq!(
      pairing(&(g1 * c), &(g2 * (d + fb))),
      wide * pairing(&(g1 * c), &(g2 * fb))
    );

    let pairs = [(g1 * fa, g2), (g1, g2 * fb)];
    assert_eq!(miller_loop(&pairs), miller_loop(&pairs[..1]) * miller_loop(&pairs[1..]));
    assert!(pairing_product_is_one(&[(g1 * fa, g2 * fb), (-(g1 * fb), g2 * fa)]));
    assert!(!pairing_product_is_one(&[(g1, g2)]));
    assert!(pairing_product_is_one::<P>(&[]));
    assert!(pairing_product_is_one(&[(G1::identity(), g2), (g1, G2::identity())]));
  }

  #[rstest]
  #[case::p509(assert_bilinearity::<Params>)]
  fn bilinearity(#[case] assertion: fn()) {
    assertion();
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct PairingVector {
    a: String,
    b: String,
    out: Vec<String>,
  }

  /// The pairing against RELIC's, with the scalars on either point or on both.
  #[rstest]
  fn relic_pairing() {
    let (g1, g2) = (G1::<Params>::generator(), G2::<Params>::generator());
    for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_relic").vectors::<PairingVector>("pairing") {
      let a = Fr::from_be_bytes_reduced(&vec_from_hex(&v.a));
      let b = Fr::from_be_bytes_reduced(&vec_from_hex(&v.b));
      let coefficients: Vec<Fp4<Params>> = v
        .out
        .chunks(4)
        .map(|c| Fp4::from_coefficients([0, 1, 2, 3].map(|k| Fp::from_be_bytes(&vec_from_hex(&c[k])).unwrap())))
        .collect();
      let expected = Fp24::from_coefficients([0, 1, 2, 3, 4, 5].map(|k| coefficients[k]));
      assert_eq!(pairing(&(g1 * a), &(g2 * b)), expected, "{v:?}");
      assert_eq!(pairing(&(g1 * (a * b)), &g2), expected, "{v:?}");
      assert_eq!(pairing(&g1, &(g2 * (a * b))), expected, "{v:?}");
    }
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct KamelPairing {
    a: String,
    b: String,
    trace: String,
  }

  /// The pairing against kamel78's, by its trace over the base field.
  #[rstest]
  fn kamel_pairing() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_kamel");
    let g2 = kamel_g2(&corpus.vectors::<KamelMultiple>("mul"));
    for v in corpus.vectors::<KamelPairing>("pair") {
      let a = G1::<Params>::generator() * Fr::from_be_bytes_reduced(&vec_from_hex(&v.a));
      let mut e = pairing(&a, &(g2 * Fr::from_be_bytes_reduced(&vec_from_hex(&v.b))));
      let mut trace = Fp::ZERO;
      for _ in 0..24 {
        trace = trace + e.coefficients()[0].coefficients()[0];
        e = e.frobenius();
      }
      assert_eq!(trace, Fp::from_be_bytes(&vec_from_hex(&v.trace)).unwrap(), "{v:?}");
    }
  }
}
