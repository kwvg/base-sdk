//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Constants of BLS24-317, written by `contrib/gen_consts.py`.

use crate::field::{Fp as FpOf, FpParams, Fr as FrOf, FrParams};

use crypto_bigint::{U256, U320};

crypto_bigint::const_monty_params!(
  FpModulus,
  U320,
  "1058ca226f60892cf28fc5a0b7f9d039169a61e684c73446d6f339e43424bf7e8d512e565dab2aab",
  "The base field prime."
);
crypto_bigint::const_monty_params!(
  FrModulus,
  U256,
  "443f917ea68dafc2d0b097f28d83cd491cd1e79196bf0e7af000000000000001",
  "The group order."
);

impl FpParams<{ U320::LIMBS }> for FpModulus {
  const BYTES: usize = 40;
}

impl FrParams<{ U256::LIMBS }> for FrModulus {
  const MODULUS_HEX: &'static str = "0x443f917ea68dafc2d0b097f28d83cd491cd1e79196bf0e7af000000000000001";
  const GENERATOR: u64 = 7;
}

/// The base field.
pub type Fp = FpOf<FpModulus, { U320::LIMBS }>;

/// The scalar field.
pub type Fr = FrOf<FrModulus, { U256::LIMBS }, 32>;

pub(super) const SEED_ABS: u64 = 0xd9018000;
pub(super) const SEED_NEGATIVE: bool = false;
pub(super) const B: Fp = Fp::from_u64(4);
pub(super) const B_TWIST: [Fp; 4] = [
  Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000000"),
  Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000000"),
  Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000004"),
  Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000000"),
];
pub(super) const G1_GENERATOR: [Fp; 2] = [
  Fp::from_be_hex("0325c2b065c4fac86d1140c27f7335cacb7d5c0542cae9e790b8a1290570a39ca25ffaef7f1da1f7"),
  Fp::from_be_hex("032239cb1d737f2283ba0707d11b291df9ac9255df42134f7d5c9a6b3b4038e13b4544bdc6f7e333"),
];
pub(super) const G2_GENERATOR: [[Fp; 4]; 2] = [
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
pub(super) const BETA: Fp =
  Fp::from_be_hex("1058ca223586407a09e2664abf0cb4e711dc161f60ea6ded8b741e815d7b01018ef0d852b6acaaa9");
pub(super) const FROBENIUS_V: [Fp; 2] = [
  Fp::from_be_hex("08e8cabba968a5769001864f37c436d2038c784f00be974d8b481bc210fff37361368b04f76ba0f1"),
  Fp::from_be_hex("08e8cabba968a5769001864f37c436d2038c784f00be974d8b481bc210fff37361368b04f76ba0f1"),
];
pub(super) const FROBENIUS_W: [Fp; 4] = [
  Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000000"),
  Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000000"),
  Fp::from_be_hex("0570d2b80db1f5f1e93444db33bb6285ae3312771ac3d4012252bd70d7405f943bdee071e3ab05de"),
  Fp::from_be_hex("0ae7f76a61ae933b095b80c5843e6db368674f6f6a036045b4a07c735ce45fea51724de47a0024cd"),
];
pub(super) const SVDW_Z: Fp =
  Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000001");
pub(super) const SVDW_C3: Fp =
  Fp::from_be_hex("026004a72dbfe58311f4238bfb2b74e7c30780a099e97424cd5bf01d360994ce5878ca2dc046a040");
pub(super) const BYTES: usize = 40;
pub(super) const FR_BYTES: usize = 32;
