//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Parameters and types of BLS24-509.

use super::consts::{self, Fp, Fr};
use crate::params::{BaseField, Bls24Params, Twist};
use crate::util::Repr;

/// The parameters of BLS24-509.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Params;

impl crate::sealed::Sealed for Params {}

impl Bls24Params for Params {
  type Fp = Fp;
  type Fr = Fr;
  type G1Repr = Repr<{ Fp::BYTES }>;
  type G2Repr = Repr<{ 4 * Fp::BYTES }>;

  const SEED: i64 = consts::SEED;
  const SCALAR_GENERATOR: u32 = consts::SCALAR_GENERATOR;
  const TWIST: Twist = Twist::D;
  const B: Fp = consts::B;
  const B_TWIST: [Fp; 4] = consts::B_TWIST;
  const G1_GENERATOR: [Fp; 2] = consts::G1_GENERATOR;
  const G2_GENERATOR: [[Fp; 4]; 2] = consts::G2_GENERATOR;
  const BETA: Fp = consts::BETA;
  const FROBENIUS_V: [Fp; 2] = consts::FROBENIUS_V;
  const FROBENIUS_W: [Fp; 4] = consts::FROBENIUS_W;

  type ExpandHash = sha2::Sha384;
  const SECURITY_BITS: usize = 192;
  const MAP_Z: Fp = consts::SVDW_Z;
  const MAP_C3: Fp = consts::SVDW_C3;
  const SIG_DST: &'static [u8] = b"BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_";
  const POP_DST: &'static [u8] = b"BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_";

  type KeyHash = sha2::Sha512;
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
