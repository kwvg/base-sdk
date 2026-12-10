//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Common test definitions.

use crate::curve::Projective;
use crate::encoding::lift_x;
use crate::field::Element;
use crate::group::{G2Curve, G1, G2};
use crate::h2c::hash_to_field;
use crate::p509::{Fp, Fr, Params};
use crate::pairing::{final_exponentiation, miller_loop};
use crate::params::{BaseField, Bls24Params, ScalarField};
use crate::prelude::*;
use crate::scheme::SecretKey;
use crate::tower::{Fp24, Fp4};

use crypto_bigint::{NonZero, U4096};
use dash_dev::vec_from_hex;
use ff::Field;
use serde::Deserialize;

/// Declares the test `$name`, which runs `$assertion` once per curve.
macro_rules! per_curve {
  ($name:ident, $assertion:ident) => {
    #[rstest::rstest]
    #[cfg_attr(feature = "p509", case::p509($assertion::<$crate::p509::Params>))]
    fn $name(#[case] assertion: fn()) {
      assertion();
    }
  };
}

pub(crate) use per_curve;

/// A secret key that depends on `seed` alone.
pub(crate) fn key<P: Bls24Params>(seed: u8) -> SecretKey<P> {
  SecretKey::key_gen(&[seed; 32], b"").unwrap()
}

/// The pairing of one pair.
pub(crate) fn pairing<P: Bls24Params>(a: &G1<P>, b: &G2<P>) -> Fp24<P> {
  final_exponentiation(miller_loop(&[(*a, *b)]))
}

/// Elements of the base field that depend on `count` alone.
pub(crate) fn sample_fp<P: Bls24Params>(count: usize) -> Vec<P::Fp> {
  (0..count as u64)
    .flat_map(|index| hash_to_field::<P>(&index.to_be_bytes(), b"bells samples"))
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
  sample_fp4::<P>(8 * count)
    .into_iter()
    .filter_map(|x| lift_x::<G2Curve<P>>(x, false).ok())
    .take(count)
    .collect()
}

/// Adds one to a big-endian number.
pub(crate) fn increment(bytes: &mut [u8]) {
  for byte in bytes.iter_mut().rev() {
    let (sum, carry) = byte.overflowing_add(1);
    *byte = sum;
    if !carry {
      return;
    }
  }
}

/// `p`, big-endian in [`BaseField::BYTES`] bytes.
pub(crate) fn modulus_be<P: Bls24Params>() -> Vec<u8> {
  let mut bytes = vec![0u8; P::Fp::BYTES];
  (-P::Fp::ONE).write_be_bytes(&mut bytes);
  increment(&mut bytes);
  bytes
}

/// `r`, big-endian in [`ScalarField::BYTES`] bytes.
pub(crate) fn order_be<P: Bls24Params>() -> Vec<u8> {
  let mut bytes = vec![0u8; P::Fr::BYTES];
  (-<P::Fr as ff::Field>::ONE).write_be_bytes(&mut bytes);
  increment(&mut bytes);
  bytes
}

/// The words of a big-endian number, least significant first.
pub(crate) fn be_words(bytes: &[u8]) -> Vec<u64> {
  bytes
    .rchunks(8)
    .map(|chunk| {
      let mut word = [0u8; 8];
      word[8 - chunk.len()..].copy_from_slice(chunk);
      u64::from_be_bytes(word)
    })
    .collect()
}

/// A big-endian number in an integer wide enough for `p^8`.
pub(crate) fn wide(bytes: &[u8]) -> U4096 {
  U4096::from_be_slice(&[&vec![0; U4096::BYTES - bytes.len()], bytes].concat())
}

/// `|u + offset|` for the seed `u`.
pub(crate) fn seed_plus<P: Bls24Params>(offset: i64) -> U4096 {
  U4096::from((P::SEED + offset).unsigned_abs())
}

/// `a / d`, which leaves no remainder.
pub(crate) fn exact_div(a: U4096, d: U4096) -> U4096 {
  let (quotient, remainder) = a.div_rem(&NonZero::new(d).unwrap());
  assert_eq!(remainder, U4096::ZERO);
  quotient
}

/// A fixed stream of bytes, for tests that need a `CryptoRng`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct TestRng(pub(crate) u64);

impl rand_core::TryRng for TestRng {
  type Error = core::convert::Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    self.try_next_u64().map(|value| value as u32)
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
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

/// A multiple of kamel78's generators, in affine coordinates.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct KamelMultiple {
  pub(crate) k: String,
  pub(crate) g1: [String; 2],
  pub(crate) g2: [[String; 4]; 2],
}

/// An element of `Fp4` from kamel78's coefficients.
pub(crate) fn kamel_fp4(coefficients: &[String; 4]) -> Fp4<Params> {
  Fp4::from_coefficients(
    coefficients
      .each_ref()
      .map(|c| Fp::from_be_bytes(&vec_from_hex(c)).unwrap()),
  )
}

/// kamel78's generator of G2, which is not RELIC's, from its multiple by one.
pub(crate) fn kamel_g2(vectors: &[KamelMultiple]) -> G2<Params> {
  let one = vectors
    .iter()
    .find(|v| Fr::from_be_bytes_reduced(&vec_from_hex(&v.k)) == Fr::ONE)
    .unwrap();
  let point = G2(Projective::from_affine(kamel_fp4(&one.g2[0]), kamel_fp4(&one.g2[1])));
  assert!(bool::from(point.0.is_on_curve()) && !bool::from(point.0.is_identity()));
  assert!(bool::from(point.0.mul_vartime_be(&order_be::<Params>()).is_identity()));
  point
}
