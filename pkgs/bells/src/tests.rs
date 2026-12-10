//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Common test definitions.

use crate::curve::{CurveSpec, Projective};
use crate::encoding::lift_x;
use crate::error::Error;
use crate::field::{Element, SignedField};
use crate::group::{G1Curve, G2Curve, Point, G1, G2};
use crate::h2c::hash_to_field;
use crate::pairing::{final_exponentiation, miller_loop};
use crate::params::{BaseField, Bls24Params, ScalarField};
use crate::prelude::*;
use crate::scheme::SecretKey;
use crate::tower::{Fp24, Fp4};

use crypto_bigint::{NonZero, U4096};
use dash_dev::{vec_from_hex, Corpus};
use ff::{Field, PrimeField};
use serde::Deserialize;

/// Declares the test `$name`, which runs `$assertion` once per curve.
macro_rules! per_curve {
  ($name:ident, $assertion:ident) => {
    #[rstest::rstest]
    #[cfg_attr(feature = "p317", case::p317($assertion::<$crate::p317::Params>))]
    #[cfg_attr(feature = "p477", case::p477($assertion::<$crate::p477::Params>))]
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

/// The element of the base field of a small number.
pub(crate) fn small<P: Bls24Params>(value: u64) -> P::Fp {
  P::Fp::from_be_bytes_reduced(&value.to_be_bytes())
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
  let mut bytes = (-P::Fr::ONE).to_repr().as_ref().to_vec();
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

/// An element of the base field from big-endian hex below the prime.
fn fp<P: Bls24Params>(hex: impl AsRef<str>) -> P::Fp {
  P::Fp::from_be_bytes(&vec_from_hex(hex.as_ref())).unwrap()
}

/// A multiple of the generators of an oracle, in affine coordinates. The
/// point at infinity has none.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct Multiple {
  k: String,
  g1: Option<[String; 2]>,
  g2: Option<[[String; 4]; 2]>,
}

impl Multiple {
  /// The points, with each coordinate below the prime.
  fn points<P: Bls24Params>(&self) -> (G1<P>, G2<P>) {
    let fp4 = |hexes: &[String; 4]| Fp4::<P>::from_coefficients(hexes.each_ref().map(fp::<P>));
    let g1 = self
      .g1
      .as_ref()
      .map(|c| Projective::from_affine(fp::<P>(&c[0]), fp::<P>(&c[1])));
    let g2 = self
      .g2
      .as_ref()
      .map(|c| Projective::from_affine(fp4(&c[0]), fp4(&c[1])));
    (
      Point(g1.unwrap_or(Projective::IDENTITY)),
      Point(g2.unwrap_or(Projective::IDENTITY)),
    )
  }
}

/// A scalar from big-endian hex.
fn scalar<P: Bls24Params>(hex: &str) -> P::Fr {
  P::Fr::from_be_bytes_reduced(&vec_from_hex(hex))
}

/// Multiples of the generators against an oracle, as affine coordinates.
pub(crate) fn assert_oracle_multiples<P: Bls24Params>(name: &str) {
  let (g1, g2) = (G1::<P>::base_point(), G2::<P>::base_point());
  for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), name).vectors::<Multiple>("mul") {
    let k = scalar::<P>(&v.k);
    assert_eq!((g1.times(&k), g2.times(&k)), v.points::<P>(), "{v:?}");
  }
}

/// The pairing of multiples of the generators of `P` against an oracle of the
/// tower of this crate, with the scalars on either point or on both.
#[cfg(any(feature = "p317", feature = "p509"))]
pub(crate) fn assert_oracle_pairings<P: Bls24Params>(name: &str) {
  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct Pairing {
    a: String,
    b: String,
    out: Vec<String>,
  }

  let (g1, g2) = (G1::<P>::base_point(), G2::<P>::base_point());
  for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), name).vectors::<Pairing>("pairing") {
    let (a, b) = (scalar::<P>(&v.a), scalar::<P>(&v.b));
    let coefficients: Vec<Fp4<P>> = v
      .out
      .chunks(4)
      .map(|c| Fp4::from_coefficients([0, 1, 2, 3].map(|k| fp::<P>(&c[k]))))
      .collect();
    let expected = Fp24::from_coefficients([0, 1, 2, 3, 4, 5].map(|k| coefficients[k]));
    assert_eq!(pairing(&g1.times(&a), &g2.times(&b)), expected, "{v:?}");
    assert_eq!(pairing(&g1.times(&(a * b)), &g2), expected, "{v:?}");
    assert_eq!(pairing(&g1, &g2.times(&(a * b))), expected, "{v:?}");
  }
}

/// The pairing of multiples of the generators against an oracle, by its trace
/// over the base field, which no choice of tower changes.
#[cfg(any(feature = "p477", feature = "p509"))]
pub(crate) fn assert_oracle_traces<P: Bls24Params>(name: &str) {
  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct Trace {
    a: String,
    b: String,
    trace: String,
  }

  let (g1, g2) = (G1::<P>::base_point(), G2::<P>::base_point());
  for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), name).vectors::<Trace>("pairing") {
    let mut e = pairing(&g1.times(&scalar::<P>(&v.a)), &g2.times(&scalar::<P>(&v.b)));
    let mut trace = P::Fp::ZERO;
    for _ in 0..24 {
      trace = trace + e.c0.c0.c0.c0;
      e = e.frobenius();
    }
    assert_eq!(trace, fp::<P>(&v.trace), "{v:?}");
  }
}

/// What decoding finds at an abscissa.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Found {
  Valid,
  NotOnCurve,
  NotInSubgroup,
}

/// A compressed point with what an oracle finds at its abscissa, or with what
/// the derivation of the inputs expects there.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct Encoding {
  #[serde(rename = "in")]
  input: String,
  #[serde(alias = "expect")]
  out: Found,
}

/// Decoding of compressed points of small abscissa, of small order and of the
/// groups, against the verdicts of `name`.
pub(crate) fn assert_decodes<P: Bls24Params>(name: &str) {
  fn check<C: CurveSpec>(vectors: Vec<Encoding>) {
    for v in vectors {
      let mut repr = C::Repr::default();
      repr.as_mut().copy_from_slice(&vec_from_hex(&v.input));
      let expected = match v.out {
        Found::Valid => Ok(repr),
        Found::NotOnCurve => Err(Error::NotOnCurve),
        Found::NotInSubgroup => Err(Error::NotInSubgroup),
      };
      assert_eq!(Point::<C>::decode(&repr).map(|point| point.encode()), expected, "{v:?}");
    }
  }
  let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), name);
  check::<G1Curve<P>>(corpus.vectors("decode_g1"));
  check::<G2Curve<P>>(corpus.vectors("decode_g2"));
}
