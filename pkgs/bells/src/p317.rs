//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-317.

use crate::field::{self, SignedField};
use crate::params::{Bls24Params, Twist};
use crate::util::Repr;

use crypto_bigint::{U256, U320};

/// The base field, of a prime of 317 bits.
pub type Fp = field::Fp<Params, { U320::LIMBS }>;

/// The scalar field, of an order of 255 bits.
pub type Fr = field::Fr<Params, { U256::LIMBS }, 32>;

/// The definition of BLS24-317.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Params;

impl crate::sealed::Sealed for Params {}

impl Bls24Params for Params {
  type Fp = Fp;
  type Fr = Fr;
  type G1Repr = Repr<{ Fp::BYTES }>;
  type G2Repr = Repr<{ 4 * Fp::BYTES }>;

  /// `u = 2^31 + 2^30 + 2^28 + 2^27 + 2^24 + 2^16 + 2^15`
  ///
  /// # References
  ///
  /// - `xGen` of gnark-crypto <https://github.com/Consensys/gnark-crypto/blob/v0.19.2/ecc/bls24-317/bls24-317.go#L149>
  const SEED: i64 = 0xd9018000;

  /// The least generator.
  const SCALAR_GENERATOR: u32 = 7;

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
  /// - `g1Gen` of gnark-crypto <https://github.com/Consensys/gnark-crypto/blob/v0.19.2/ecc/bls24-317/bls24-317.go#L104-L105>
  const G1_GENERATOR: [Fp; 2] = [
    Fp::from_be_hex("0325c2b065c4fac86d1140c27f7335cacb7d5c0542cae9e790b8a1290570a39ca25ffaef7f1da1f7"),
    Fp::from_be_hex("032239cb1d737f2283ba0707d11b291df9ac9255df42134f7d5c9a6b3b4038e13b4544bdc6f7e333"),
  ];

  /// The cofactor times the point of abscissa 1 with the smaller ordinate.
  ///
  /// # References
  ///
  /// - `g2Gen` of gnark-crypto <https://github.com/Consensys/gnark-crypto/blob/v0.19.2/ecc/bls24-317/bls24-317.go#L109-L116>
  const G2_GENERATOR: [[Fp; 4]; 2] = [
    [
      Fp::from_be_hex("036a6220950c7870b9d42ff09cefe0520deab97207021685b35ba445849cd469d1be033f82e5f017"),
      Fp::from_be_hex("0c91f3b3134fb62c277eddaf617551090b4ce7550b63a7dbdec4aa7aa4398ac69460650efc67408b"),
      Fp::from_be_hex("1015c5600f61264941003d36e6c44373cfe660b3e58d022cd09022e888c30019f769bf66aa4d5b1d"),
      Fp::from_be_hex("05bad535da2a42c5d074af7c66e0a7f455343c891add40be6fbbe7e3aa9ab0d43f72997d40039ea6"),
    ],
    [
      Fp::from_be_hex("0af7e47b2c41683b76e545a9124e54500468cb736cf2511bfa4b2a701638da87cf4db32a05c28b24"),
      Fp::from_be_hex("019ca14178b54b1f00dfa9f1c2ee3edab9aae97ec0d054b4442ac47f56c08f58e6461943b996d329"),
      Fp::from_be_hex("003cc71f2768ccabdb4e59ed5843672aad9ed9cc9013fe03dc4385324fb2b89d19f8441ec780193f"),
      Fp::from_be_hex("101a83d160e4cab745f944fe44506b4ca63098605b00d937eebf4785587075d552e11033ff12e8f8"),
    ],
  ];

  type ExpandHash = sha2::Sha256;
  const SECURITY_BITS: usize = 128;
  const SIG_DST: &'static [u8] = b"BLS_SIG_BLS24317G1_XMD:SHA-256_SVDW_RO_POP_";
  const POP_DST: &'static [u8] = b"BLS_POP_BLS24317G1_XMD:SHA-256_SVDW_RO_POP_";

  type KeyHash = sha2::Sha256;
}

/// A point of G1 of BLS24-317.
pub type B24317G1 = crate::group::G1<Params>;
/// A point of G2 of BLS24-317.
pub type B24317G2 = crate::group::G2<Params>;
/// A scalar of BLS24-317.
pub type B24317Scalar = Fr;
/// A BLS24-317 secret key.
pub type B24317SecretKey = crate::scheme::SecretKey<Params>;
/// A BLS24-317 public key, a point of G2.
pub type B24317PublicKey = crate::scheme::PublicKey<Params>;
/// A BLS24-317 signature, a point of G1.
pub type B24317Signature = crate::scheme::Signature<Params>;
/// The bytes of a BLS24-317 public key.
pub type B24317PkBytes = <Params as Bls24Params>::G2Repr;
/// The bytes of a BLS24-317 signature.
pub type B24317SigBytes = <Params as Bls24Params>::G1Repr;

#[cfg(test)]
mod tests {
  use super::*;
  use crate::tests::{assert_decodes, assert_oracle_multiples, assert_oracle_pairings};

  use rstest::rstest;

  /// Multiples of the generators of gnark-crypto, its pairing and its verdicts
  /// on compressed points.
  #[rstest]
  fn gnark() {
    assert_oracle_multiples::<Params>("oracle_bls24_317_gnark");
    assert_oracle_pairings::<Params>("oracle_bls24_317_gnark");
    assert_decodes::<Params>("oracle_bls24_317_gnark");
  }
}
