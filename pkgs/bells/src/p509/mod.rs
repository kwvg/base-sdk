//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509, the seed `u = -(2^51 + 2^28 - 2^11 + 1)`.
//!
//! The curve of Aranha, Fotiadis and Guillevic at the 192-bit level. G2 sits
//! on the D-type twist, and messages hash to G1 by SvdW over SHA-384.

mod consts;
#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests;

use crate::h2c::MapToCurve;
use crate::params::{Bls24Params, Twist};
use crate::util::Repr;

pub use consts::{Fp, Fr};

/// The parameters of BLS24-509.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Params;

impl crate::sealed::Sealed for Params {}

impl Bls24Params for Params {
  type Fp = Fp;
  type Fr = Fr;
  type G1Repr = Repr<{ consts::BYTES }>;
  type G2Repr = Repr<{ 4 * consts::BYTES }>;

  const SEED_ABS: u64 = consts::SEED_ABS;
  const SEED_NEGATIVE: bool = consts::SEED_NEGATIVE;
  const TWIST: Twist = Twist::D;
  const B: Fp = consts::B;
  const B_TWIST: [Fp; 4] = consts::B_TWIST;
  const G1_GENERATOR: [Fp; 2] = consts::G1_GENERATOR;
  const G2_GENERATOR: [[Fp; 4]; 2] = consts::G2_GENERATOR;
  const BETA: Fp = consts::BETA;
  const FROBENIUS_V: [Fp; 2] = consts::FROBENIUS_V;
  const FROBENIUS_W: [Fp; 4] = consts::FROBENIUS_W;

  type Hash = sha2::Sha384;
  type KeyGenHash = sha2::Sha512;
  const SECURITY_BITS: usize = 192;
  const MAP: MapToCurve<Fp> = MapToCurve::Svdw {
    z: consts::SVDW_Z,
    c3: consts::SVDW_C3,
  };
  const SIG_DST: &'static [u8] = b"BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_NUL_";
  const POP_DST: &'static [u8] = b"BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_";
}

crate::macros::impl_group_traits!(Params);

/// A point of G1 of BLS24-509.
pub type B24509G1 = crate::group::G1<Params>;
/// A point of G2 of BLS24-509.
pub type B24509G2 = crate::group::G2<Params>;
/// A scalar of BLS24-509.
pub type B24509Scalar = Fr;
/// A BLS24-509 secret key.
pub type B24509SecretKey = crate::scheme::SecretKey<Params>;
/// A BLS24-509 public key, a point of G2.
pub type B24509PublicKey = crate::scheme::PublicKey<Params>;
/// A BLS24-509 signature, a point of G1.
pub type B24509Signature = crate::scheme::Signature<Params>;
/// The bytes of a BLS24-509 public key.
pub type B24509PkBytes = <Params as Bls24Params>::G2Repr;
/// The bytes of a BLS24-509 signature.
pub type B24509SigBytes = <Params as Bls24Params>::G1Repr;
/// The bytes of a BLS24-509 secret key.
pub type B24509SkBytes = Repr<{ consts::FR_BYTES }>;
