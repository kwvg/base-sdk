//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! G1, G2, their subgroup checks and their `group` traits.

use super::{modulus_be, order_be, sample_fp, sample_twist_points, TestRng};
use crate::curve::Projective;
use crate::encoding::EncodedCurve;
use crate::group::{endomorphism, G1Curve, G2Curve, G1, G2};
use crate::h2c::map_to_curve;
use crate::params::Bls24Params;
use crate::prelude::*;

use ff::{Field, PrimeField};
use group::{Group, GroupEncoding};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// The generators have order `r`, and the subgroup checks decide `[r]P = O`
/// as section 5.4.1 of the pairing-friendly curves draft defines them.
pub(crate) fn subgroup_checks<P: Bls24Params>() {
  let r = order_be::<P>();
  let g1 = G1Curve::<P>::generator();
  assert!(bool::from(g1.is_on_curve()) && bool::from(g1.mul_vartime_be(&r).is_identity()));
  assert!(G1Curve::<P>::is_torsion_free(&g1));
  let g2 = G2Curve::<P>::generator();
  assert!(bool::from(g2.is_on_curve()) && bool::from(g2.mul_vartime_be(&r).is_identity()));
  assert!(G2Curve::<P>::is_torsion_free(&g2));
  assert!(G1Curve::<P>::is_torsion_free(&Projective::IDENTITY));
  assert!(G2Curve::<P>::is_torsion_free(&Projective::IDENTITY));

  let mut product = g1;
  for _ in 0..4 {
    product = product.mul_vartime_u64(P::SEED_ABS);
  }
  assert_eq!(endomorphism(&g1), product.neg());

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

/// The twist's Frobenius map satisfies `m^2 - (u + 1) * m + p = 0`, and is `u`
/// on G2.
pub(crate) fn psi<P: Bls24Params>() {
  let p = modulus_be::<P>();
  for point in sample_twist_points::<P>(2) {
    let psi = G2Curve::<P>::psi(&point);
    assert!(bool::from(psi.is_on_curve()));
    let psi2 = G2Curve::<P>::psi(&psi);
    let trace = G2Curve::<P>::mul_by_seed(&psi).add(&psi);
    let sum = psi2.add(&trace.neg()).add(&point.mul_vartime_be(&p));
    assert!(bool::from(sum.is_identity()));
  }
  let g2 = G2Curve::<P>::generator();
  assert_eq!(G2Curve::<P>::psi(&g2), G2Curve::<P>::mul_by_seed(&g2));
  assert_eq!(G2Curve::<P>::mul_by_seed(&g2).neg(), g2.mul_vartime_u64(P::SEED_ABS));
}

/// The complete formulas give a group law on points in and out of G1.
pub(crate) fn group_law<P: Bls24Params>() {
  let points: Vec<_> = sample_fp::<P>(3).into_iter().map(map_to_curve::<P>).collect();
  let [p, q, r] = [points[0], points[1], points[2]];
  assert_eq!(p.add(&q).add(&r), p.add(&q.add(&r)));
  assert_eq!(p.add(&q), q.add(&p));
  assert_eq!(p.add(&p), p.double());
  assert!(bool::from(p.add(&p.neg()).is_identity()));
  assert_eq!(p.add(&Projective::IDENTITY), p);
  assert!(bool::from(Projective::<G1Curve<P>>::IDENTITY.double().is_identity()));
  assert_eq!(p.mul_vartime_u64(5), p.double().double().add(&p));
  assert_eq!(p.mul_vartime_u64(3), p.add(&p).add(&p));
  assert_eq!(
    p.mul_vartime_u64(P::SEED_ABS),
    p.mul_vartime_be(&P::SEED_ABS.to_be_bytes())
  );
  for k in [0u64, 1, 2, 15, 16, 17, 0x1234_5678_9abc_def1] {
    assert_eq!(p.mul_ct(&P::Fr::from(k)), p.mul_vartime_u64(k), "{k}");
  }
  let minus_one = -P::Fr::ONE;
  assert_eq!(p.mul_ct(&minus_one), p.mul_vartime_be(minus_one.to_repr().as_ref()));
  let affine = p.affine().unwrap();
  assert_eq!(Projective::<G1Curve<P>>::from_affine(affine.x, affine.y), p);
  assert!(Projective::<G1Curve<P>>::IDENTITY.affine().is_none());
}

/// The `group` traits of G1 and G2 agree with the group law.
pub(crate) fn group_traits<P: Bls24Params>()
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
    assert!(alloc::format!("{:?}", G::identity()).contains("([c0, 0, 0, "));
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
pub(crate) fn vsss_feldman<P: Bls24Params>()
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
