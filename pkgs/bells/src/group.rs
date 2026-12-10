//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Groups G1 and G2 of a BLS24 curve.

use crate::curve::{CurveSpec, Projective};
use crate::encoding::{self, EncodedCurve};
use crate::error::Error;
use crate::field::Element;
use crate::macros::impl_group;
use crate::params::{BaseField, Bls24Params, Twist};
use crate::tower::{frobenius_w_powers, Fp4};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::marker::PhantomData;
use core::ops::{Add, Neg};

/// The curve over the base field of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct G1Curve<P>(PhantomData<P>);

impl<P: Bls24Params> G1Curve<P> {
  /// The generator.
  pub(crate) fn generator() -> Projective<Self> {
    let [x, y] = P::G1_GENERATOR;
    Projective::from_affine(x, y)
  }

  /// Returns `h_eff * point` for `h_eff = 1 - u`.
  pub(crate) fn clear_cofactor(point: &Projective<Self>) -> Projective<Self> {
    point.add(&point.mul_vartime(P::SEED).neg())
  }
}

impl<P: Bls24Params> CurveSpec for G1Curve<P> {
  type Base = P::Fp;
  type Scalar = P::Fr;

  fn b() -> P::Fp {
    P::B
  }
}

impl<P: Bls24Params> EncodedCurve for G1Curve<P> {
  const X_BYTES: usize = <P::Fp as BaseField>::BYTES;

  fn read_x(bytes: &[u8]) -> Result<P::Fp, Error> {
    Option::from(P::Fp::from_be_bytes(bytes)).ok_or(Error::CoordinateNotBelowModulus)
  }

  fn write_x(x: &P::Fp, out: &mut [u8]) {
    x.write_be_bytes(out);
  }

  /// Whether `u^4 * point` is `(BETA * x, -y)`.
  fn is_torsion_free(point: &Projective<Self>) -> bool {
    let product = (0..4).fold(*point, |product, _| product.mul_vartime(P::SEED));
    let image = Projective {
      x: point.x * P::BETA,
      y: -point.y,
      z: point.z,
    };
    product == image
  }
}

/// The twist of `P`. Its point `(x, y)` is `(x * w^2, y * w^3)` on the curve
/// over `Fp24` for a D-type twist, and `(x / w^2, y / w^3)` for an M-type.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct G2Curve<P>(PhantomData<P>);

impl<P: Bls24Params> G2Curve<P> {
  /// The generator.
  pub(crate) fn generator() -> Projective<Self> {
    let [x, y] = P::G2_GENERATOR;
    Projective::from_affine(Fp4::from_coefficients(x), Fp4::from_coefficients(y))
  }

  /// Returns the image of a point under the map that is the power to `p` on
  /// the curve over `Fp24`.
  pub(crate) fn psi(point: &Projective<Self>) -> Projective<Self> {
    let powers = frobenius_w_powers::<P>();
    let [x, y, z] = [point.x, point.y, point.z].map(|coordinate| coordinate.frobenius());
    match P::TWIST {
      Twist::D => Projective {
        x: x * powers[2],
        y: y * powers[3],
        z,
      },
      // The quotients by `powers[2]` and `powers[3]`, scaled by `powers[3]`.
      Twist::M => Projective {
        x: x * powers[1],
        y,
        z: z * powers[3],
      },
    }
  }
}

impl<P: Bls24Params> CurveSpec for G2Curve<P> {
  type Base = Fp4<P>;
  type Scalar = P::Fr;

  fn b() -> Fp4<P> {
    Fp4::from_coefficients(P::B_TWIST)
  }
}

impl<P: Bls24Params> EncodedCurve for G2Curve<P> {
  const X_BYTES: usize = 4 * <P::Fp as BaseField>::BYTES;

  fn read_x(bytes: &[u8]) -> Result<Fp4<P>, Error> {
    let size = <P::Fp as BaseField>::BYTES;
    let mut coefficients = [P::Fp::ZERO; 4];
    for (k, coefficient) in coefficients.iter_mut().enumerate() {
      let offset = (3 - k) * size;
      *coefficient =
        Option::from(P::Fp::from_be_bytes(&bytes[offset..offset + size])).ok_or(Error::CoordinateNotBelowModulus)?;
    }
    Ok(Fp4::from_coefficients(coefficients))
  }

  fn write_x(x: &Fp4<P>, out: &mut [u8]) {
    let size = <P::Fp as BaseField>::BYTES;
    for (k, coefficient) in x.coefficients().iter().enumerate() {
      let offset = (3 - k) * size;
      coefficient.write_be_bytes(&mut out[offset..offset + size]);
    }
  }

  /// Whether `psi(point)` is `u * point`.
  fn is_torsion_free(point: &Projective<Self>) -> bool {
    Self::psi(point) == point.mul_vartime(P::SEED)
  }
}

impl_group!(
  /// A point of G1, the group of order `r` over the base field.
  G1,
  G1Curve,
  G1Repr
);

impl_group!(
  /// A point of G2, the group of order `r` over `Fp4`.
  G2,
  G2Curve,
  G2Repr
);

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::h2c::map_to_curve;
  use crate::p509::{Fp, Fr, Params};
  use crate::params::ScalarField;
  use crate::prelude::*;
  use crate::scheme::{PublicKey, Signature};
  use crate::tests::{
    exact_div, kamel_fp4, kamel_g2, modulus_be, order_be, sample_fp, sample_twist_points, seed_plus, wide,
    KamelMultiple, TestRng,
  };
  use crate::util::Repr;

  use crypto_bigint::{NonZero, U4096};
  use dash_dev::{arr_from_hex, vec_from_hex, Corpus};
  use group::{Group, GroupEncoding};
  use rstest::rstest;
  use serde::Deserialize;

  /// Of the sextic twists over `Fp4`, one has an order `r` divides. Its
  /// cofactor is prime to that of G1, which the check `psi(Q) = [u]Q` needs,
  /// and to `r`, so that `[r]Q = O` decides G2.
  fn assert_twist_cofactor<P: Bls24Params>() {
    let (p, r) = (wide(&modulus_be::<P>()), wide(&order_be::<P>()));
    let (one, two, three) = (U4096::ONE, U4096::from(2u64), U4096::from(3u64));
    let (p2, t) = (p * p, seed_plus::<P>(1));
    let t2 = two * p - t * t;
    let t4 = t2 * t2 - two * p2;
    let f = exact_div(two * two * p2 * p2 - t4 * t4, three).floor_sqrt_vartime();
    assert_eq!(three * f * f + t4 * t4, two * two * p2 * p2);
    let twice = two * (p2 * p2 + one);
    let orders = [
      twice + two * t4,
      twice - t4 - three * f,
      twice - t4 + three * f,
      twice + t4 - three * f,
      twice + t4 + three * f,
    ];
    let r_divides = |order: &U4096| order.div_rem(&NonZero::new(r).unwrap()).1 == U4096::ZERO;
    let cofactors: Vec<U4096> = orders
      .into_iter()
      .map(|order| exact_div(order, two))
      .filter(r_divides)
      .map(|order| exact_div(order, r))
      .collect();
    assert_eq!(cofactors.len(), 1);
    let h1 = exact_div(seed_plus::<P>(-1) * seed_plus::<P>(-1), three);
    assert_eq!(cofactors[0].gcd(&h1), one);
    assert_eq!(cofactors[0].gcd(&r), one);
  }

  #[rstest]
  #[case::p509(assert_twist_cofactor::<Params>)]
  fn twist_cofactor(#[case] assertion: fn()) {
    assertion();
  }

  /// The generators have order `r`, and the subgroup checks decide `[r]P = O`
  /// as section 5.4.1 of draft-irtf-cfrg-pairing-friendly-curves-16 defines
  /// them.
  fn assert_subgroup_checks<P: Bls24Params>() {
    let r = order_be::<P>();
    let g1 = G1Curve::<P>::generator();
    assert!(bool::from(g1.is_on_curve()) && bool::from(g1.mul_vartime_be(&r).is_identity()));
    assert!(G1Curve::<P>::is_torsion_free(&g1));
    let g2 = G2Curve::<P>::generator();
    assert!(bool::from(g2.is_on_curve()) && bool::from(g2.mul_vartime_be(&r).is_identity()));
    assert!(G2Curve::<P>::is_torsion_free(&g2));
    assert!(G1Curve::<P>::is_torsion_free(&Projective::IDENTITY));
    assert!(G2Curve::<P>::is_torsion_free(&Projective::IDENTITY));

    for u in sample_fp::<P>(6) {
      let point = map_to_curve::<P>(u);
      assert!(bool::from(point.is_on_curve()));
      let in_group = bool::from(point.mul_vartime_be(&r).is_identity());
      assert_eq!(G1Curve::<P>::is_torsion_free(&point), in_group);
      assert!(!in_group);
      let cleared = G1Curve::<P>::clear_cofactor(&point);
      assert!(bool::from(cleared.mul_vartime_be(&r).is_identity()));
      assert!(G1Curve::<P>::is_torsion_free(&cleared));
    }
    for point in sample_twist_points::<P>(3) {
      assert!(bool::from(point.is_on_curve()));
      assert!(!bool::from(point.mul_vartime_be(&r).is_identity()));
      assert!(!G2Curve::<P>::is_torsion_free(&point));
    }
  }

  #[rstest]
  #[case::p509(assert_subgroup_checks::<Params>)]
  fn subgroup_checks(#[case] assertion: fn()) {
    assertion();
  }

  /// The twist's Frobenius map satisfies `m^2 - (u + 1) * m + p = 0`, and is
  /// `u` on G2.
  fn assert_psi<P: Bls24Params>() {
    let p = modulus_be::<P>();
    for point in sample_twist_points::<P>(2) {
      let psi = G2Curve::<P>::psi(&point);
      assert!(bool::from(psi.is_on_curve()));
      let psi2 = G2Curve::<P>::psi(&psi);
      let trace = psi.mul_vartime(P::SEED).add(&psi);
      let sum = psi2.add(&trace.neg()).add(&point.mul_vartime_be(&p));
      assert!(bool::from(sum.is_identity()));
    }
    let g2 = G2Curve::<P>::generator();
    assert_eq!(G2Curve::<P>::psi(&g2), g2.mul_vartime(P::SEED));
  }

  #[rstest]
  #[case::p509(assert_psi::<Params>)]
  fn psi(#[case] assertion: fn()) {
    assertion();
  }

  /// The `group` traits of G1 and G2 agree with the group law.
  fn assert_group_traits<P: Bls24Params>()
  where
    G1<P>: Group<Scalar = P::Fr> + GroupEncoding,
    G2<P>: Group<Scalar = P::Fr> + GroupEncoding,
  {
    fn check<G>(three: G::Scalar)
    where
      G: Group + GroupEncoding + Default + core::hash::Hash + ConditionallySelectable + ConstantTimeEq,
    {
      let g = G::generator();
      let mut rng = TestRng(7);
      let random = G::try_random(&mut rng).unwrap();
      assert_ne!(random, G::identity());
      assert_ne!(random, G::try_random(&mut rng).unwrap());
      assert_eq!(g + g + g, g * three);
      assert_eq!(g.double(), g + g);
      assert_eq!(g + g - g, g);
      let mut sum = g;
      sum += &g;
      sum -= g;
      sum *= three;
      sum *= &three;
      assert_eq!(sum, g * three * three);
      assert_eq!([g, g, g].iter().sum::<G>(), g * three);
      assert!(bool::from(G::identity().is_identity()) && !bool::from(g.is_identity()));
      assert_eq!(G::default(), G::identity());
      assert_eq!(G::conditional_select(&g, &random, Choice::from(1)), random);
      assert!(bool::from(g.ct_eq(&(g + G::identity()))) && !bool::from(g.ct_eq(&random)));
      assert_eq!(G::from_bytes(&random.to_bytes()).unwrap(), random);
      assert_eq!(G::from_bytes_unchecked(&random.to_bytes()).unwrap(), random);
      assert!(bool::from(G::from_bytes(&G::Repr::default()).is_none()));
      let hash = |point: &G| {
        let mut hasher = ByteHasher(Vec::new());
        point.hash(&mut hasher);
        hasher.0
      };
      assert_eq!(hash(&(g + g + g)), hash(&(g * three)));
      assert_ne!(hash(&g), hash(&random));
    }
    check::<G1<P>>(P::Fr::from(3));
    check::<G2<P>>(P::Fr::from(3));
  }

  #[rstest]
  #[case::p509(assert_group_traits::<Params>)]
  fn group_traits(#[case] assertion: fn()) {
    assertion();
  }

  /// Records the bytes a value hashes.
  struct ByteHasher(Vec<u8>);

  impl core::hash::Hasher for ByteHasher {
    fn finish(&self) -> u64 {
      0
    }

    fn write(&mut self, bytes: &[u8]) {
      self.0.extend_from_slice(bytes);
    }
  }

  /// vsss-rs takes the scalar field and G2 as they are. A Feldman split of a
  /// secret verifies and recombines.
  fn assert_vsss_feldman<P: Bls24Params>()
  where
    G2<P>: Group<Scalar = P::Fr> + GroupEncoding + Default,
  {
    use vsss_rs::{
      feldman, DefaultShare, FeldmanVerifierSet, IdentifierPrimeField, ReadableShareSet, ShareVerifierGroup,
    };

    type Share<F> = DefaultShare<IdentifierPrimeField<F>, IdentifierPrimeField<F>>;
    let mut rng = TestRng(24);
    let secret = IdentifierPrimeField(P::Fr::from(0x0bad_cafe));
    let (shares, verifiers) =
      feldman::split_secret::<Share<P::Fr>, ShareVerifierGroup<G2<P>>>(3, 5, &secret, None, &mut rng).unwrap();
    for share in &shares {
      assert!(verifiers.verify_share(share).is_ok());
    }
    assert_eq!(shares[1..4].to_vec().combine().unwrap(), secret);
    let commitments = FeldmanVerifierSet::<Share<P::Fr>, ShareVerifierGroup<G2<P>>>::verifiers(&verifiers);
    assert_eq!(*commitments[0], G2::<P>::generator() * secret.0);
  }

  #[rstest]
  #[case::p509(assert_vsss_feldman::<Params>)]
  fn vsss_feldman(#[case] assertion: fn()) {
    assertion();
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct MultipleVector {
    k: String,
    out: String,
  }

  /// Multiples of the generators against RELIC.
  #[rstest]
  fn relic_multiples() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_relic");
    for v in corpus.vectors::<MultipleVector>("mul_g1") {
      let point = G1::<Params>::generator() * Fr::from_be_bytes_reduced(&vec_from_hex(&v.k));
      assert_eq!(Signature(point).to_bytes(), Repr(arr_from_hex(&v.out)), "{v:?}");
    }
    for v in corpus.vectors::<MultipleVector>("mul_g2") {
      let point = G2::<Params>::generator() * Fr::from_be_bytes_reduced(&vec_from_hex(&v.k));
      assert_eq!(PublicKey(point).to_bytes(), Repr(arr_from_hex(&v.out)), "{v:?}");
    }
  }

  /// Multiples of the generators against kamel78's, as affine coordinates.
  #[rstest]
  fn kamel_multiples() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_kamel");
    let vectors = corpus.vectors::<KamelMultiple>("mul");
    let g2 = kamel_g2(&vectors);
    for v in vectors {
      let k = Fr::from_be_bytes_reduced(&vec_from_hex(&v.k));
      let p1 = (G1::<Params>::generator() * k).0.affine().unwrap();
      assert_eq!(
        [p1.x, p1.y],
        v.g1.each_ref().map(|c| Fp::from_be_bytes(&vec_from_hex(c)).unwrap()),
        "{v:?}"
      );
      let p2 = (g2 * k).0.affine().unwrap();
      assert_eq!([p2.x, p2.y], v.g2.each_ref().map(kamel_fp4), "{v:?}");
    }
  }
}
