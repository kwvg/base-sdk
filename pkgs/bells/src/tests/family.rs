//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Laws every curve of the family satisfies, run on each curve.

use crate::util::threshold;
use crate::curve::Projective;
use crate::encoding::{self, EncodedCurve};
use crate::field::{QuadraticConfig, SignedField};
use crate::group::{G1, G1Curve, G2, G2Curve, endomorphism};
use crate::h2c::{hash_to_field, map_to_curve};
use crate::pairing::{pairing, pairing_product_is_one};
use crate::params::{BaseField, Bls24Params};
use crate::prelude::*;
use crate::scheme::{PublicKey, SecretKey, Signature};
use crate::tower::{Fp12, Fp2, Fp24, Fp4, Fp4Config};

use ff::{Field, PrimeField};
use group::{Group, GroupEncoding};

/// Elements of the base field that depend on `count` alone.
pub(crate) fn sample_fp<P: Bls24Params>(count: usize) -> Vec<P::Fp> {
  (0..count as u64)
    .flat_map(|index| hash_to_field::<P>(&index.to_be_bytes(), b"bells family samples"))
    .take(count)
    .collect()
}

pub(crate) fn sample_fp4<P: Bls24Params>(count: usize) -> Vec<Fp4<P>> {
  sample_fp::<P>(4 * count)
    .chunks(4)
    .map(|c| Fp4::from_coefficients([c[0], c[1], c[2], c[3]]))
    .collect()
}

pub(crate) fn sample_fp24<P: Bls24Params>(count: usize) -> Vec<Fp24<P>> {
  sample_fp4::<P>(6 * count)
    .chunks(6)
    .map(|a| Fp24::from_coefficients([a[0], a[1], a[2], a[3], a[4], a[5]]))
    .collect()
}

/// Points of the twist, outside G2 but by a chance of one in the cofactor.
pub(crate) fn sample_twist_points<P: Bls24Params>(count: usize) -> Vec<Projective<G2Curve<P>>> {
  sample_fp4::<P>(64 * count)
    .into_iter()
    .filter_map(|x| encoding::point_from_x::<G2Curve<P>>(x, false).ok())
    .take(count)
    .collect()
}

/// The words of `p`, least significant first.
fn modulus_words<P: Bls24Params>() -> Vec<u64> {
  let mut bytes = vec![0u8; P::Fp::BYTES];
  (-P::Fp::ONE).write_be_bytes(&mut bytes);
  let mut words = be_words(&bytes);
  words[0] += 1;
  words
}

/// The words of `r`, least significant first.
fn order_be<P: Bls24Params>() -> Vec<u8> {
  let mut bytes = vec![0u8; <P::Fr as crate::params::ScalarField>::BYTES];
  crate::params::ScalarField::write_be_bytes(&(-P::Fr::ONE), &mut bytes);
  let mut carry = 1u16;
  for byte in bytes.iter_mut().rev() {
    let sum = u16::from(*byte) + carry;
    *byte = sum as u8;
    carry = sum >> 8;
  }
  bytes
}

fn be_words(bytes: &[u8]) -> Vec<u64> {
  bytes
    .rchunks(8)
    .map(|chunk| {
      let mut word = [0u8; 8];
      word[8 - chunk.len()..].copy_from_slice(chunk);
      u64::from_be_bytes(word)
    })
    .collect()
}

fn check_field<F: Field>(elements: &[F]) {
  let [a, b, c] = [elements[0], elements[1], elements[2]];
  assert_eq!((a * b) * c, a * (b * c));
  assert_eq!(a * b, b * a);
  assert_eq!(a * (b + c), a * b + a * c);
  assert_eq!(a * (b - c), a * b - a * c);
  assert_eq!(a.square(), a * a);
  assert_eq!(a.double(), a + a);
  assert_eq!(a * F::ONE, a);
  assert_eq!(a + -a, F::ZERO);
  assert_eq!(a * a.invert().unwrap(), F::ONE);
  assert!(bool::from(F::ZERO.invert().is_none()));
}

/// The extensions are fields that adjoin the roots the tower names.
pub(crate) fn tower_is_a_field<P: Bls24Params>() {
  let fp4 = sample_fp4::<P>(18);
  let fp2: Vec<Fp2<P>> = fp4.iter().map(|a| a.c0).collect();
  let fp12: Vec<Fp12<P>> = fp4.chunks(3).map(|c| Fp12::new(c[0], c[1], c[2])).collect();
  let fp24: Vec<Fp24<P>> = fp12.chunks(2).map(|c| Fp24::new(c[0], c[1])).collect();
  check_field(&sample_fp::<P>(3));
  check_field(&fp2);
  check_field(&fp4);
  check_field(&fp12);
  check_field(&fp24);

  let u = Fp2::<P>::new(P::Fp::ZERO, P::Fp::ONE);
  assert_eq!(u.square(), -Fp2::ONE);
  let v = Fp4::<P>::new(Fp2::ZERO, Fp2::ONE);
  assert_eq!(
    v.square(),
    Fp4::new(Fp4Config::<P>::mul_by_non_residue(Fp2::ONE), Fp2::ZERO)
  );
  let s = Fp12::<P>::new(Fp4::ZERO, Fp4::ONE, Fp4::ZERO);
  assert_eq!(s * s * s, Fp12::new(v, Fp4::ZERO, Fp4::ZERO));
  let mut coefficients = [Fp4::ZERO; 6];
  coefficients[1] = Fp4::ONE;
  let w = Fp24::<P>::from_coefficients(coefficients);
  assert_eq!(w.square(), Fp24::new(s, Fp12::ZERO));
}

/// The Frobenius constants give the power to `p`.
pub(crate) fn frobenius_is_the_power_to_the_prime<P: Bls24Params>() {
  let p = modulus_words::<P>();
  for a in sample_fp4::<P>(2) {
    assert_eq!(a.frobenius(), a.pow_vartime(&p));
  }
  for a in sample_fp24::<P>(1) {
    assert_eq!(a.frobenius(), a.pow_vartime(&p));
  }
}

/// Square roots exist for squares and come back with either sign.
pub(crate) fn square_roots<P: Bls24Params>() {
  for a in sample_fp4::<P>(6) {
    let root = a.square().sqrt().unwrap();
    assert!(root == a || root == -a);
    assert!(bool::from(a.is_larger_than_negative()) != bool::from((-a).is_larger_than_negative()));
  }
  for a in sample_fp::<P>(6) {
    let root = a.square().sqrt().unwrap();
    assert!(root == a || root == -a);
    // `p = 3 mod 4`, so `-a^2` is no square.
    assert!(bool::from((-a.square()).sqrt().is_none()));
  }
}

/// The generators are points of order `r`, and the subgroup checks agree with
/// that definition.
pub(crate) fn groups_have_order_r<P: Bls24Params>() {
  let r = order_be::<P>();
  let g1 = G1Curve::<P>::generator();
  assert!(bool::from(g1.is_on_curve()));
  assert!(bool::from(g1.mul_vartime_be(&r).is_identity()));
  assert!(G1Curve::<P>::is_torsion_free(&g1));
  let g2 = G2Curve::<P>::generator();
  assert!(bool::from(g2.is_on_curve()));
  assert!(bool::from(g2.mul_vartime_be(&r).is_identity()));
  assert!(G2Curve::<P>::is_torsion_free(&g2));

  // `BETA` acts as `-u^4` on G1.
  let mut product = G1Curve::<P>::generator();
  for _ in 0..4 {
    product = product.mul_vartime_u64(P::SEED_ABS);
  }
  assert_eq!(endomorphism(&G1Curve::<P>::generator()), product.neg());

  for u in sample_fp::<P>(6) {
    let point = map_to_curve::<P>(u);
    assert!(bool::from(point.is_on_curve()));
    let cleared = G1Curve::<P>::clear_cofactor(&point);
    assert!(bool::from(cleared.mul_vartime_be(&r).is_identity()));
    assert!(G1Curve::<P>::is_torsion_free(&cleared));
    let outside = bool::from(!point.mul_vartime_be(&r).is_identity());
    assert_eq!(G1Curve::<P>::is_torsion_free(&point), !outside);
  }
  for point in sample_twist_points::<P>(2) {
    assert!(bool::from(point.is_on_curve()));
    assert!(!bool::from(point.mul_vartime_be(&r).is_identity()));
    assert!(!G2Curve::<P>::is_torsion_free(&point));
  }
}

/// The twist's Frobenius map satisfies `m^2 - (u + 1) * m + p = 0`.
pub(crate) fn psi_satisfies_its_equation<P: Bls24Params>() {
  let p_bytes: Vec<u8> = {
    let mut bytes = vec![0u8; P::Fp::BYTES];
    (-P::Fp::ONE).write_be_bytes(&mut bytes);
    let mut carry = 1u16;
    for byte in bytes.iter_mut().rev() {
      let sum = u16::from(*byte) + carry;
      *byte = sum as u8;
      carry = sum >> 8;
    }
    bytes
  };
  for point in sample_twist_points::<P>(2) {
    let psi = G2Curve::<P>::psi(&point);
    assert!(bool::from(psi.is_on_curve()));
    let psi2 = G2Curve::<P>::psi(&psi);
    let seed_plus_one = G2Curve::<P>::mul_by_seed(&psi).add(&psi);
    let sum = psi2.add(&seed_plus_one.neg()).add(&point.mul_vartime_be(&p_bytes));
    assert!(bool::from(sum.is_identity()));
  }
}

/// The group law of the complete formulas on points in and out of the group.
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
  let scalar = P::Fr::from(0x1234_5678_9abc_def1);
  assert_eq!(p.mul_ct(&scalar), p.mul_vartime_u64(0x1234_5678_9abc_def1));
  assert_eq!(
    p.mul_vartime_u64(P::SEED_ABS),
    p.mul_vartime_be(&P::SEED_ABS.to_be_bytes())
  );
}

/// The pairing is bilinear and not degenerate.
pub(crate) fn pairing_is_bilinear<P: Bls24Params>()
where
  G1<P>: Group<Scalar = P::Fr>,
  G2<P>: Group<Scalar = P::Fr>,
{
  let (g1, g2) = (G1::<P>::generator(), G2::<P>::generator());
  let e = pairing(&g1, &g2);
  assert_ne!(e, Fp24::ONE);
  let r = be_words(&order_be::<P>());
  assert_eq!(e.pow_vartime(&r), Fp24::ONE);

  let (a, b) = (0x1234_5678_9abc_def1u64, 0x0fed_cba9_8765_4321u64);
  let (fa, fb) = (P::Fr::from(a), P::Fr::from(b));
  assert_eq!(pairing(&(g1 * fa), &g2), e.pow_vartime([a]));
  assert_eq!(pairing(&g1, &(g2 * fb)), e.pow_vartime([b]));
  assert_eq!(pairing(&(g1 * fa), &(g2 * fb)), e.pow_vartime([a]).pow_vartime([b]));
  assert_eq!(pairing(&-g1, &g2), e.conjugate());

  assert!(pairing_product_is_one(&[(g1 * fa, g2 * fb), (-(g1 * fb), g2 * fa)]));
  assert!(!pairing_product_is_one(&[(g1, g2)]));
  assert!(pairing_product_is_one::<P>(&[]));
  assert!(pairing_product_is_one(&[(G1::identity(), g2), (g1, G2::identity())]));
}

/// Encodings round-trip, and points outside the group are refused.
pub(crate) fn encodings_round_trip<P: Bls24Params>()
where
  G1<P>: Group<Scalar = P::Fr> + GroupEncoding<Repr = P::G1Repr>,
  G2<P>: Group<Scalar = P::Fr> + GroupEncoding<Repr = P::G2Repr>,
{
  for k in [1u64, 2, 3, 0xffff_ffff] {
    let p1 = G1::<P>::generator() * P::Fr::from(k);
    assert_eq!(G1::<P>::from_bytes(&p1.to_bytes()).unwrap(), p1);
    let p2 = G2::<P>::generator() * P::Fr::from(k);
    assert_eq!(G2::<P>::from_bytes(&p2.to_bytes()).unwrap(), p2);
  }
  let infinity = G1::<P>::identity();
  assert_eq!(G1::<P>::from_bytes(&infinity.to_bytes()).unwrap(), infinity);
  let mut repr = P::G2Repr::default();
  encoding::encode(&sample_twist_points::<P>(1)[0], repr.as_mut());
  assert!(bool::from(G2::<P>::from_bytes(&repr).is_none()));
  assert!(bool::from(G2::<P>::from_bytes_unchecked(&repr).is_some()));
}

/// Keys sign and verify, alone, in aggregates and through threshold recovery.
pub(crate) fn scheme_round_trips<P: Bls24Params>()
where
  G1<P>: Group<Scalar = P::Fr>,
  G2<P>: Group<Scalar = P::Fr>,
{
  let sks: Vec<SecretKey<P>> = (0u8..3).map(|i| SecretKey::key_gen(&[i; 32], b"").unwrap()).collect();
  let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
  let message = b"bells";
  let sig = sks[0].sign(message);
  assert_eq!(pks[0].verify(message, &sig), Ok(()));
  assert_eq!(pks[1].verify(message, &sig), Err(crate::error::Error::VerifyFailed));
  assert_eq!(SecretKey::<P>::from_bytes(&sks[0].to_bytes()).unwrap(), sks[0]);
  assert_eq!(Signature::from_bytes(&sig.to_bytes()), Ok(sig));

  let pop = sks[1].prove_possession();
  assert_eq!(pks[1].verify_possession(&pop), Ok(()));
  assert_eq!(pks[0].verify_possession(&pop), Err(crate::error::Error::VerifyFailed));

  let sigs: Vec<Signature<P>> = sks.iter().map(|sk| sk.sign(message)).collect();
  let refs: Vec<&Signature<P>> = sigs.iter().collect();
  let pk_refs: Vec<&PublicKey<P>> = pks.iter().collect();
  assert_eq!(
    Signature::aggregate(&refs).unwrap().fast_aggregate_verify(message, &pk_refs),
    Ok(())
  );

  let messages: [&[u8]; 3] = [b"a", b"b", b"c"];
  let distinct: Vec<Signature<P>> = sks.iter().zip(messages).map(|(sk, m)| sk.sign(m)).collect();
  let refs: Vec<&Signature<P>> = distinct.iter().collect();
  assert_eq!(
    Signature::aggregate(&refs).unwrap().aggregate_verify(&messages, &pk_refs),
    Ok(())
  );

  // A 2-of-3 split of the first key recovers its signature.
  let coefficients = [sks[0].0, sks[1].0];
  let ids = [P::Fr::from(7), P::Fr::from(11), P::Fr::from(13)];
  let shares: Vec<(P::Fr, Signature<P>)> = ids
    .iter()
    .map(|id| {
      let share = SecretKey::<P>(threshold::eval_poly_scalar(&coefficients, id));
      (*id, share.sign(message))
    })
    .collect();
  let recovered = Signature::recover(&shares[1..]).unwrap();
  assert_eq!(recovered, sig);
  let vvec: Vec<PublicKey<P>> = coefficients.iter().map(|c| SecretKey::<P>(*c).public_key()).collect();
  let vvec_refs: Vec<&PublicKey<P>> = vvec.iter().collect();
  let share_pk = PublicKey::derive_share(&vvec_refs, &ids[2]).unwrap();
  assert_eq!(share_pk.verify(message, &shares[2].1), Ok(()));
}

/// `ff`'s constants of the scalar field hold together.
pub(crate) fn scalar_field_constants<P: Bls24Params>() {
  let two = P::Fr::from(2);
  assert_eq!(P::Fr::TWO_INV * two, P::Fr::ONE);
  assert_eq!(P::Fr::ROOT_OF_UNITY * P::Fr::ROOT_OF_UNITY_INV, P::Fr::ONE);
  let mut root = P::Fr::ROOT_OF_UNITY;
  for _ in 0..P::Fr::S {
    assert_ne!(root, P::Fr::ONE);
    root = root.square();
  }
  assert_eq!(root, P::Fr::ONE);
  for a in [P::Fr::from(5), P::Fr::from(0x1234_5678)] {
    let root = a.square().sqrt().unwrap();
    assert!(root == a || root == -a);
    assert_eq!(P::Fr::from_repr(a.to_repr()).unwrap(), a);
  }
  assert!(bool::from(P::Fr::MULTIPLICATIVE_GENERATOR.sqrt().is_none()));
}

/// Records the bytes a value hashes, so two values compare by what they feed.
struct ByteHasher(Vec<u8>);

impl core::hash::Hasher for ByteHasher {
  fn finish(&self) -> u64 {
    0
  }

  fn write(&mut self, bytes: &[u8]) {
    self.0.extend_from_slice(bytes);
  }
}

/// A fixed stream of bytes, for tests that need a `CryptoRng`.
pub(crate) struct TestRng(u64);

impl rand_core::TryRng for TestRng {
  type Error = core::convert::Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    self.try_next_u64().map(|value| value as u32)
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    // SplitMix64
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    Ok(z ^ (z >> 31))
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    for chunk in dst.chunks_mut(8) {
      let word = self.try_next_u64()?.to_le_bytes();
      chunk.copy_from_slice(&word[..chunk.len()]);
    }
    Ok(())
  }
}

impl rand_core::TryCryptoRng for TestRng {}

/// vsss-rs takes the scalar field and G2 as they are. A Feldman split of a
/// secret key verifies against the public key and recombines.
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
  let set = &verifiers;
  let generator = FeldmanVerifierSet::<Share<P::Fr>, ShareVerifierGroup<G2<P>>>::generator(set);
  let commitments = FeldmanVerifierSet::<Share<P::Fr>, ShareVerifierGroup<G2<P>>>::verifiers(set);
  assert_eq!(*generator, G2::<P>::generator());
  assert_eq!(*commitments[0], G2::<P>::generator() * secret.0);
}

/// The group operators agree with one another, by value and by reference.
pub(crate) fn group_operators<P: Bls24Params>()
where
  G1<P>: Group<Scalar = P::Fr>,
  G2<P>: Group<Scalar = P::Fr>,
{
  fn check<G>(three: G::Scalar)
  where
    G: Group + core::fmt::Debug + core::hash::Hash + subtle::ConditionallySelectable + subtle::ConstantTimeEq,
  {
    let g = G::generator();
    let mut rng = TestRng(7);
    let random = G::try_random(&mut rng).unwrap();
    assert_eq!(g + &g, g.double());
    assert_eq!(g - &g, G::identity());
    let mut sum = g;
    sum += g;
    sum += &g;
    assert_eq!(sum, g * three);
    sum -= g;
    sum -= &g;
    assert_eq!(sum, g);
    let mut product = g;
    product *= three;
    product *= &three;
    assert_eq!(product, g * three * three);
    assert_eq!(g * &three, g * three);
    assert_eq!([g, g, g].into_iter().sum::<G>(), g * three);
    assert_eq!([g, g, g].iter().sum::<G>(), g * three);
    assert_eq!(G::mul_by_generator(&three), g * three);
    assert!(bool::from(G::identity().is_identity()) && !bool::from(g.is_identity()));
    assert_eq!(G::conditional_select(&g, &random, subtle::Choice::from(1)), random);
    assert!(bool::from(g.ct_eq(&g)) && !bool::from(g.ct_eq(&random)));
    assert!(!alloc::format!("{g:?}").is_empty());
    // One point in two projective forms feeds a hasher the same bytes.
    let hash = |point: &G| {
      let mut hasher = ByteHasher(Vec::new());
      point.hash(&mut hasher);
      hasher.0
    };
    assert_eq!(hash(&(g + g + g)), hash(&(g * three)));
  }
  check::<G1<P>>(P::Fr::from(3));
  check::<G2<P>>(P::Fr::from(3));
}

/// The field operators agree with one another, and `ff`'s helpers hold.
pub(crate) fn field_operators<P: Bls24Params>() {
  fn check<F: Field + core::fmt::Debug>(elements: &[F]) {
    let [a, b] = [elements[0], elements[1]];
    let mut rng = TestRng(9);
    let _ = F::try_random(&mut rng).unwrap();
    assert_eq!(a + &b, a + b);
    assert_eq!(a - &b, a - b);
    assert_eq!(a * &b, a * b);
    let mut c = a;
    c += b;
    c += &b;
    c -= b;
    c -= &b;
    c *= b;
    c *= &b;
    assert_eq!(c, a * b * b);
    assert_eq!([a, b].into_iter().sum::<F>(), a + b);
    assert_eq!([a, b].iter().sum::<F>(), a + b);
    assert_eq!([a, b].into_iter().product::<F>(), a * b);
    assert_eq!([a, b].iter().product::<F>(), a * b);
    assert_eq!(F::conditional_select(&a, &b, subtle::Choice::from(1)), b);
    assert!(!alloc::format!("{a:?}").is_empty());
  }
  let fp4 = sample_fp4::<P>(4);
  check(&sample_fp::<P>(2));
  check(&[fp4[0].c0, fp4[1].c0]);
  check(&fp4);
  check(&[Fp12::new(fp4[0], fp4[1], fp4[2]), Fp12::new(fp4[3], fp4[2], fp4[1])]);
  check(&sample_fp24::<P>(2));
  check(&[P::Fr::from(5), P::Fr::from(11)]);

  // `sqrt_ratio` of a square, of no square and over zero.
  for a in sample_fp4::<P>(4).into_iter().chain([Fp4::from_coefficients([P::Fp::ONE; 4])]) {
    let (is_square, root) = Fp4::<P>::sqrt_ratio(&a.square(), &Fp4::ONE);
    assert!(bool::from(is_square) && (root == a || root == -a));
    let (over_zero, _) = Fp4::<P>::sqrt_ratio(&a, &Fp4::ZERO);
    assert!(!bool::from(over_zero));
  }
  let a = sample_fp::<P>(1)[0];
  assert!(bool::from(P::Fp::sqrt_ratio(&a.square(), &P::Fp::ONE).0));
  assert!(!bool::from(P::Fp::sqrt_ratio(&-a.square(), &P::Fp::ONE).0));
  assert!(!bool::from(P::Fp::sqrt_ratio(&a, &P::Fp::ZERO).0));
  // An element of the base field is a square in `Fp2`, as `x` or `x * u`.
  for a in [a, -a.square()] {
    let lifted = Fp2::<P>::new(a, P::Fp::ZERO);
    assert_eq!(lifted.sqrt().unwrap().square(), lifted);
  }
  assert!(!bool::from(Fp12::<P>::sqrt_ratio(&Fp12::ONE, &Fp12::ONE).0));
  let (fr_square, _) = P::Fr::sqrt_ratio(&P::Fr::from(4), &P::Fr::ONE);
  assert!(bool::from(fr_square));
  assert_eq!(alloc::format!("{:?}", P::Fr::from(5)), "Fr(..)");
  assert_eq!(P::Fr::from_u128(1 << 70), P::Fr::from(1 << 35).square());
  assert!(bool::from(P::Fr::from(3).is_odd()));
  assert!(bool::from(P::Fp::from_be_bytes(&[0; 3]).is_none()));
}

/// The scheme refuses what it cannot check, with the error the docs name.
pub(crate) fn scheme_refusals<P: Bls24Params>()
where
  G1<P>: Group<Scalar = P::Fr>,
  G2<P>: Group<Scalar = P::Fr>,
{
  use crate::error::Error;
  assert_eq!(SecretKey::<P>::key_gen(&[0; 31], b"").unwrap_err(), Error::KeyMaterialTooShort);
  let width = <P::Fr as crate::params::ScalarField>::BYTES;
  assert_eq!(SecretKey::<P>::from_bytes(&[1]).unwrap_err(), Error::InvalidSecretKey);
  assert_eq!(SecretKey::<P>::from_bytes(&vec![0; width]).unwrap_err(), Error::InvalidSecretKey);
  assert_eq!(SecretKey::<P>::from_bytes(&vec![0xff; width]).unwrap_err(), Error::InvalidSecretKey);

  let sk = SecretKey::<P>::key_gen(&[3; 32], b"info").unwrap();
  assert_eq!(alloc::format!("{sk:?}"), "SecretKey(..)");
  let pk = sk.public_key();
  let sig = sk.sign(b"m");
  assert_eq!(PublicKey::<P>::aggregate(&[]), Err(Error::EmptyInput));
  assert_eq!(Signature::<P>::aggregate(&[]), Err(Error::EmptyInput));
  let infinity_pk = PublicKey::aggregate(&[&pk, &PublicKey(-pk.0)]).unwrap();
  let infinity_sig = Signature::aggregate(&[&sig, &Signature(-sig.0)]).unwrap();
  assert!(infinity_pk.as_point().is_infinity() && infinity_sig.as_point().is_infinity());
  assert_eq!(infinity_pk.verify(b"m", &sig), Err(Error::PointAtInfinity));
  assert_eq!(pk.verify(b"m", &infinity_sig), Err(Error::PointAtInfinity));
  assert_eq!(pk.verify_possession(&infinity_sig), Err(Error::PointAtInfinity));
  assert_eq!(pk.verify_possession(&sig), Err(Error::VerifyFailed));
  assert!(!infinity_pk.is_valid() && pk.is_valid());

  assert_eq!(sig.fast_aggregate_verify(b"m", &[]), Err(Error::EmptyInput));
  assert_eq!(sig.fast_aggregate_verify(b"m", &[&pk, &infinity_pk]), Err(Error::PointAtInfinity));
  assert_eq!(sig.fast_aggregate_verify(b"m", &[&pk, &PublicKey(-pk.0)]), Err(Error::PointAtInfinity));
  assert_eq!(sig.aggregate_verify(&[], &[]), Err(Error::EmptyInput));
  assert_eq!(SecretKey::<P>::from_bytes(&sk.to_bytes()), Ok(sk.clone()));
  assert_eq!(sig.aggregate_verify(&[b"m"], &[&pk, &pk]), Err(Error::CountMismatch));
  // Under proofs of possession a message may repeat.
  let twice = Signature::aggregate(&[&sig, &sig]).unwrap();
  assert_eq!(twice.aggregate_verify(&[b"m", b"m"], &[&pk, &pk]), Ok(()));
  assert_eq!(infinity_sig.aggregate_verify(&[b"m"], &[&pk]), Err(Error::PointAtInfinity));

  assert_eq!(Signature::<P>::recover(&[]), Err(Error::InsufficientShares));
  assert_eq!(Signature::recover(&[(P::Fr::ONE, sig)]), Err(Error::InsufficientShares));
  let two = P::Fr::from(2);
  assert_eq!(Signature::recover(&[(P::Fr::ONE, sig), (two, infinity_sig)]), Err(Error::PointAtInfinity));
  assert_eq!(Signature::recover(&[(P::Fr::ZERO, sig), (two, sig)]), Err(Error::ZeroShareId));
  assert_eq!(Signature::recover(&[(P::Fr::ONE, sig), (P::Fr::ONE, sig)]), Err(Error::DuplicateShareId));
  // Shares on the line through zero, `f(x) = x * sig`, recover infinity.
  let thrice = Signature(sig.0 + sig.0.double());
  assert_eq!(Signature::recover(&[(P::Fr::ONE, sig), (two, thrice)]), Ok(Signature(-sig.0)));
  let line = Signature(sig.0.double());
  assert_eq!(Signature::recover(&[(P::Fr::ONE, sig), (two, line)]), Err(Error::PointAtInfinity));
  assert_eq!(PublicKey::<P>::derive_share(&[&pk], &P::Fr::ONE), Err(Error::InsufficientShares));
  assert_eq!(PublicKey::derive_share(&[&pk, &pk], &P::Fr::ZERO), Err(Error::ZeroShareId));
  assert_eq!(PublicKey::derive_share(&[&pk, &PublicKey(-pk.0)], &P::Fr::ONE), Err(Error::PointAtInfinity));
}
