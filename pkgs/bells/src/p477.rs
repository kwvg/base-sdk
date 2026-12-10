//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-477.

use crate::field::{self, SignedField};
use crate::params::{Bls24Params, Twist};
use crate::util::Repr;

use crypto_bigint::{U384, U512};

/// The base field, of a prime of 477 bits.
pub type Fp = field::Fp<Params, { U512::LIMBS }>;

/// The scalar field, of an order of 383 bits.
pub type Fr = field::Fr<Params, { U384::LIMBS }, 48>;

/// The definition of BLS24-477.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Params;

impl crate::sealed::Sealed for Params {}

impl Bls24Params for Params {
  type Fp = Fp;
  type Fr = Fr;
  type G1Repr = Repr<{ Fp::BYTES }>;
  type G2Repr = Repr<{ 4 * Fp::BYTES }>;

  /// `u = -2^48 + 2^45 + 2^31 - 2^7`
  ///
  /// # References
  ///
  /// - Table 5, "Attractive Subfamilies of BLS Curves for Implementing
  ///   High-Security Pairings", IACR ePrint 2011/465
  ///   <https://eprint.iacr.org/2011/465>
  ///
  ///   > -2^48 + 2^45 + 2^31 - 2^7 | 4 | 477 | 383 | 191
  const SEED: i64 = -0xdfff80000080;

  /// The least generator.
  const SCALAR_GENERATOR: u32 = 13;

  /// `b` and the twist of the seeds `16 mod 72`.
  ///
  /// # References
  ///
  /// - Table 1, "Attractive Subfamilies of BLS Curves for Implementing
  ///   High-Security Pairings", IACR ePrint 2011/465
  ///   <https://eprint.iacr.org/2011/465>
  const B: i64 = 4;
  const TWIST: Twist = Twist::M;

  /// The cofactor times the point of abscissa 1 with the smaller ordinate.
  ///
  /// # References
  ///
  /// - `g1_generator` of `BLS24_477_PARAMS` of kamel78/efficient-rust-pairings <https://github.com/kamel78/efficient-rust-pairings/blob/bc646242/pairings/src/parameters/paramlist.rs#L598-L599>
  const G1_GENERATOR: [Fp; 2] = [
    Fp::from_be_hex("000000000e3b0f28d3345c75e41b6aed3ab790406529bc043b2b2b629ce00ef88da85f38d2b112277d091f9bfff4afcba80142966f9cd1af367aff4fafa8efc8"),
    Fp::from_be_hex("000000000eb8de2accd8cdbc61f3d02b8d69cbbf2fc0e447f591257ba59c5c3c44bb7db927c644dd454b3a42d0f7f2e39e2b38b9a85de1328f312ee0880ff4e1"),
  ];

  /// The cofactor times the point of abscissa 3 with the smaller ordinate.
  ///
  /// # References
  ///
  /// - `g2_generator` of `BLS24_477_PARAMS` of kamel78/efficient-rust-pairings <https://github.com/kamel78/efficient-rust-pairings/blob/bc646242/pairings/src/parameters/paramlist.rs#L600-L607>
  const G2_GENERATOR: [[Fp; 4]; 2] = [[
    Fp::from_be_hex("00000000002254755d39b815b689f3154d2fc73dc857e562a28cf3c2a6c0797d09e32abb31a9f7fa363a9e17e20f2b77b30b6e704080d9ea06ff34697b666a2b"),
    Fp::from_be_hex("00000000108090d3a225c34402465095b27e34dba4b960896e6ab7a5a3b82c0271ebe4e5852738db13d02ddb04db71bea375fb1f0225b33173b6932474da6833"),
    Fp::from_be_hex("000000000c7ae8bc83506717851705524a3f3f1ad9d196eceb893b65c12aa25572eea261c4426997e2d6e79f84e0bb51daee290f9ea9dd8da6ef0b7634283054"),
    Fp::from_be_hex("0000000005847c4e2381186ebb98594662b45ddd12934e5836e299de3753815ec3247dda638cee3c3fa653a149bade1bae4ef74ce34febce0dbdfed730679d02"),
  ], [
    Fp::from_be_hex("000000000ab51d26449cc1293c1cf963c85311197d9625aabd09a0ccc1c670b1c0056974a5dcc6d0bb71e4f5e556f8e8757fdf7680ce4f81b1632f4abd935586"),
    Fp::from_be_hex("000000000c3b58172993c1249e7f6a49ed98e8cf8e89504a92843c562826876a6c1e8c3fbcd2ac56f83b27e4b410f5deb06555c6486c1932adc2486599191f7c"),
    Fp::from_be_hex("0000000001a91d4c467176f5ff5fe1735025eb7a15d2e568ecb89ecd976741191ace83301f0cce5ba72281b8e4eadc7f036ecd7989e5263c2dba622b1eac2e18"),
    Fp::from_be_hex("000000000edb07c62166cdd62b0b0c43d04db8f2430e06304af354bffd439b352157f1c38690365a5daa5eb2d902016a6ff4dab40bff41c45199fd5cfce2344b"),
  ]];

  type ExpandHash = sha2::Sha384;
  const SECURITY_BITS: usize = 192;
  const SIG_DST: &'static [u8] = b"BLS_SIG_BLS24477G1_XMD:SHA-384_SVDW_RO_POP_";
  const POP_DST: &'static [u8] = b"BLS_POP_BLS24477G1_XMD:SHA-384_SVDW_RO_POP_";

  type KeyHash = sha2::Sha384;
}

/// A point of G1 of BLS24-477.
pub type B24477G1 = crate::group::G1<Params>;
/// A point of G2 of BLS24-477.
pub type B24477G2 = crate::group::G2<Params>;
/// A scalar of BLS24-477.
pub type B24477Scalar = Fr;
/// A BLS24-477 secret key.
pub type B24477SecretKey = crate::scheme::SecretKey<Params>;
/// A BLS24-477 public key, a point of G2.
pub type B24477PublicKey = crate::scheme::PublicKey<Params>;
/// A BLS24-477 signature, a point of G1.
pub type B24477Signature = crate::scheme::Signature<Params>;
/// The bytes of a BLS24-477 public key.
pub type B24477PkBytes = <Params as Bls24Params>::G2Repr;
/// The bytes of a BLS24-477 signature.
pub type B24477SigBytes = <Params as Bls24Params>::G1Repr;

#[cfg(test)]
mod tests {
  use super::*;
  use crate::tests::{assert_decodes, assert_oracle_multiples, assert_oracle_traces};

  use rstest::rstest;

  /// Multiples of the generators of kamel78 and its pairing.
  #[rstest]
  fn kamel() {
    assert_oracle_multiples::<Params>("oracle_bls24_477_kamel");
    assert_oracle_traces::<Params>("oracle_bls24_477_kamel");
  }

  /// Compressed points against what the derivation of the inputs expects.
  /// kamel78 takes the points of order 3 for points of G1, so its verdicts
  /// pin nothing here.
  #[rstest]
  fn decode() {
    assert_decodes::<Params>("bls24_477_inputs");
  }
}
