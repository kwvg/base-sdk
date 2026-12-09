//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Common test definitions.

use crate::curve::Projective;
use crate::encoding::lift_x;
use crate::field::Element;
use crate::group::{G2Curve, G2};
use crate::h2c::hash_to_field;
use crate::p509::{Fp, Fr, Params};
use crate::params::{BaseField, Bls24Params, ScalarField};
use crate::prelude::*;
use crate::scheme::{PublicKey, SecretKey, Signature};
use crate::tower::{Fp24, Fp4};

use dash_dev::{vec_from_hex, Corpus};
use ff::Field;
use serde::Deserialize;

/// Opens `corpus/<name>.json5` of this crate.
pub(crate) fn corpus(name: &str) -> Corpus {
  Corpus::open(env!("CARGO_MANIFEST_DIR"), name)
}

/// Copies hex into a representation, which must fit it exactly.
pub(crate) fn repr_from_hex<R: AsMut<[u8]> + Default>(hex: &str) -> R {
  let bytes = vec_from_hex(hex);
  let mut repr = R::default();
  repr.as_mut().copy_from_slice(&bytes);
  repr
}

/// A secret key that depends on `seed` alone.
pub(crate) fn key<P: Bls24Params>(seed: u8) -> SecretKey<P> {
  SecretKey::key_gen(&[seed; 32], b"").unwrap()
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

/// A fixed stream of bytes, for tests that need a `CryptoRng`.
#[derive(Debug)]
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

pub(crate) fn relic() -> Corpus {
  corpus("oracle_bls24_509_relic")
}

pub(crate) fn scalar(hex: &str) -> Fr {
  Fr::from_be_bytes_reduced(&vec_from_hex(hex))
}

pub(crate) fn public_key(hex: &str) -> PublicKey<Params> {
  PublicKey::from_bytes(&repr_from_hex(hex)).unwrap()
}

pub(crate) fn signature(hex: &str) -> Signature<Params> {
  Signature::from_bytes(&repr_from_hex(hex)).unwrap()
}

pub(crate) fn kamel() -> Corpus {
  corpus("oracle_bls24_509_kamel")
}

pub(crate) fn fp(hex: &str) -> Fp {
  Fp::from_be_bytes(&vec_from_hex(hex)).unwrap()
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct KamelMultiple {
  pub(crate) k: String,
  pub(crate) g1: [String; 2],
  pub(crate) g2: [[String; 4]; 2],
}

pub(crate) fn kamel_fp4(coefficients: &[String; 4]) -> Fp4<Params> {
  Fp4::from_coefficients(coefficients.each_ref().map(|c| fp(c)))
}

/// kamel78's generator of G2, which is not RELIC's, from its multiple by one.
pub(crate) fn kamel_g2(vectors: &[KamelMultiple]) -> G2<Params> {
  let one = vectors.iter().find(|v| scalar(&v.k) == Fr::ONE).unwrap();
  let point = G2(Projective::from_affine(kamel_fp4(&one.g2[0]), kamel_fp4(&one.g2[1])));
  assert!(bool::from(point.0.is_on_curve()) && !bool::from(point.0.is_identity()));
  assert!(bool::from(point.0.mul_vartime_be(&order_be::<Params>()).is_identity()));
  point
}
