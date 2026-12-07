//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! What a BLS24 curve fixes, and the family's requirements on it.

use crate::field::SignedField;
use crate::h2c::MapToCurve;
use crate::prelude::*;

use core::fmt::Debug;

use digest::block_api::BlockSizeUser;
use digest::Digest;
use ff::PrimeField;
use subtle::{Choice, CtOption};
use zeroize::Zeroize;

/// Which sextic twist carries G2.
///
/// With `Fp24 = Fp4[w] / (w^6 - v)`, a D-type twist is
/// `y^2 = x^3 + b / v` and an M-type twist is `y^2 = x^3 + b * v`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Twist {
  /// Divisive, `b' = b / v`.
  D,
  /// Multiplicative, `b' = b * v`.
  M,
}

/// The base field of a curve.
pub trait BaseField: SignedField {
  /// Bytes of an encoded element.
  const BYTES: usize;

  /// Bits of the modulus, `ceil(log2(p))`.
  const BITS: usize;

  /// Returns the element of a small number.
  fn small(value: u64) -> Self;

  /// Reads [`Self::BYTES`] big-endian bytes, none when the number is not below
  /// the modulus.
  fn from_be_bytes(bytes: &[u8]) -> CtOption<Self>;

  /// Writes [`Self::BYTES`] big-endian bytes.
  fn write_be_bytes(&self, out: &mut [u8]);

  /// Returns the number big-endian `bytes` are, modulo the modulus.
  fn from_be_bytes_reduced(bytes: &[u8]) -> Self;

  /// Whether the number is odd, `sgn0` of RFC 9380.
  fn is_odd(&self) -> Choice;
}

/// The scalar field of a curve.
pub trait ScalarField: PrimeField + Zeroize {
  /// Bytes of an encoded scalar.
  const BYTES: usize;

  /// Returns the number big-endian `bytes` are, modulo the group order.
  fn from_be_bytes_reduced(bytes: &[u8]) -> Self;

  /// Writes [`Self::BYTES`] big-endian bytes.
  fn write_be_bytes(&self, out: &mut [u8]);
}

/// A fixed-size byte encoding usable as an `ff` or `group` representation.
pub trait Repr: Copy + Default + Send + Sync + 'static + AsRef<[u8]> + AsMut<[u8]> + Debug + Eq {}

impl<T: Copy + Default + Send + Sync + 'static + AsRef<[u8]> + AsMut<[u8]> + Debug + Eq> Repr for T {}

/// The parameters of one BLS24 curve.
///
/// The family is `r = u^8 - u^4 + 1` and `p = (u - 1)^2 * r / 3 + u` for the
/// seed `u`. Every curve here also has `p = 3 mod 4`, `Fp2 = Fp[u] / (u^2 + 1)`
/// and `Fp4 = Fp2[v] / (v^2 - (1 + u))`, which `contrib/gen_consts.py` checks
/// before it writes a curve's constants.
pub trait Bls24Params: 'static + Copy + Debug + Default + Eq + Send + Sync + crate::sealed::Sealed {
  /// The base field.
  type Fp: BaseField;
  /// The scalar field, of the group order `r`.
  type Fr: ScalarField;
  /// The compressed encoding of a point of G1.
  type G1Repr: Repr;
  /// The compressed encoding of a point of G2.
  type G2Repr: Repr;

  /// The absolute value of the seed.
  const SEED_ABS: u64;
  /// Whether the seed is negative.
  const SEED_NEGATIVE: bool;
  /// The twist that carries G2.
  const TWIST: Twist;

  /// `b` of `y^2 = x^3 + b`.
  const B: Self::Fp;
  /// `b'` of the twist, as the coefficients of `(c0 + c1 u) + (c2 + c3 u) v`.
  const B_TWIST: [Self::Fp; 4];

  /// The generator of G1.
  const G1_GENERATOR: [Self::Fp; 2];
  /// The generator of G2, each coordinate as four coefficients.
  const G2_GENERATOR: [[Self::Fp; 4]; 2];

  /// The cube root of unity for which `(BETA * x, y)` is `-u^4` times `(x, y)`
  /// on G1.
  const BETA: Self::Fp;

  /// `v^(p - 1)`, an element of `Fp2`.
  const FROBENIUS_V: [Self::Fp; 2];
  /// `w^(p - 1)`, an element of `Fp4`.
  const FROBENIUS_W: [Self::Fp; 4];

  /// The hash of `expand_message_xmd`.
  type Hash: Digest + BlockSizeUser;
  /// The hash of KeyGen, whose output is at least `log2(r)` bits.
  type KeyGenHash: Digest + BlockSizeUser + Clone + digest::block_api::EagerHash;
  /// The security level `k` of `hash_to_field`.
  const SECURITY_BITS: usize;
  /// The map from the base field to the curve.
  const MAP: MapToCurve<Self::Fp>;
  /// The domain separation tag of signatures.
  const SIG_DST: &'static [u8];
  /// The domain separation tag of proofs of possession.
  const POP_DST: &'static [u8];
}

/// Returns the non-adjacent form of `value`, its signed binary digits, least
/// significant first.
pub(crate) fn naf(mut value: u64) -> Vec<i8> {
  let mut digits = Vec::with_capacity(65);
  while value != 0 {
    if value & 1 == 1 {
      // The digit is 1 or -1, whichever leaves a multiple of 4.
      let digit = 2 - (value % 4) as i8;
      digits.push(digit);
      value = if digit == 1 { value - 1 } else { value + 1 };
    } else {
      digits.push(0);
    }
    value >>= 1;
  }
  digits
}
