//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-KEM-768 decapsulation key.

use super::capsule::{MlKemCapsule, MlKemShared};
use super::decap_bytes::{MlKemDkBytes, MLKEM_DK_LEN};
use super::encap_ops::MlKemEncapKey;

use dash_types::{qtypestr, type_cvrt};
use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey, MlKem768};
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// An ML-KEM-768 decapsulation key (64-byte seed `d || z`).
///
/// Holds the seed beside the key it expands to. Only the seed is ever
/// emitted, so every key enters through its seed.
pub struct MlKemDecapKey {
  seed: [u8; MLKEM_DK_LEN],
  inner: DecapsulationKey<MlKem768>,
}

impl MlKemDecapKey {
  /// Expands a key from its 64-byte seed.
  pub fn from_bytes(seed: &[u8; MLKEM_DK_LEN]) -> Self {
    Self {
      seed: *seed,
      inner: DecapsulationKey::from_seed(Array::from(*seed)),
    }
  }

  /// Generates a new random decapsulation key.
  pub fn generate(rng: &mut impl CryptoRng) -> Self {
    let mut seed = Zeroizing::new([0u8; MLKEM_DK_LEN]);
    rng.fill_bytes(&mut *seed);
    Self::from_bytes(&seed)
  }

  /// Emits the seed the key expands from.
  pub fn to_bytes(&self) -> Zeroizing<[u8; MLKEM_DK_LEN]> {
    Zeroizing::new(self.seed)
  }

  /// Derives the corresponding encapsulation key.
  pub fn encap_key(&self) -> MlKemEncapKey {
    MlKemEncapKey::from_inner(self.inner.encapsulation_key().clone())
  }

  /// Verify that an encapsulation key matches this decapsulation key.
  pub fn verify_encap_key(&self, encap_key: &MlKemEncapKey) -> bool {
    self.encap_key() == *encap_key
  }

  /// Recovers the shared secret a capsule carries.
  ///
  /// A capsule this key did not produce yields a pseudorandom secret, so
  /// decapsulation never fails.
  pub fn decapsulate(&self, capsule: &MlKemCapsule) -> MlKemShared {
    let shared = Zeroizing::new(self.inner.decapsulate(&Array::from(capsule.to_bytes())).0);
    MlKemShared::from_bytes(*shared)
  }
}

impl Clone for MlKemDecapKey {
  fn clone(&self) -> Self {
    Self {
      seed: self.seed,
      inner: self.inner.clone(),
    }
  }
}

impl Debug for MlKemDecapKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    f.write_str("(..)")
  }
}

impl Eq for MlKemDecapKey {}

impl PartialEq for MlKemDecapKey {
  fn eq(&self, other: &Self) -> bool {
    self.seed.ct_eq(&other.seed).into()
  }
}

impl Zeroize for MlKemDecapKey {
  /// Overwrites the seed and the key it expands to.
  fn zeroize(&mut self) {
    self.seed.zeroize();
    self.inner = DecapsulationKey::from_seed(Array::from(self.seed));
  }
}

impl ZeroizeOnDrop for MlKemDecapKey {}

impl Drop for MlKemDecapKey {
  fn drop(&mut self) {
    self.seed.zeroize();
  }
}

type_cvrt!(From<MlKemDecapKey> for MlKemDkBytes, |dk| {
  Self::from_bytes(*dk.to_bytes())
});

type_cvrt!(From<MlKemDkBytes> for MlKemDecapKey, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

#[cfg(test)]
mod tests {
  use super::*;
  use crate::mlkem::MLKEM_EK_LEN;
  use crate::prelude::*;
  use crate::tests::mlkem::*;

  use dash_dev::{arr_from_hex, vec_from_hex, Corpus, WycheExpected};
  use getrandom::SysRng;
  use rand_core::UnwrapErr;
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct Group<T> {
    tests: Vec<T>,
  }

  #[derive(Deserialize)]
  struct KeygenCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    seed: String,
    ek: String,
  }

  #[derive(Deserialize)]
  struct DecapCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    seed: String,
    c: String,
    #[serde(rename = "K")]
    k: String,
    result: WycheExpected,
  }

  fn cases<T: serde::de::DeserializeOwned>(name: &str) -> Vec<T> {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), name);
    corpus
      .vectors::<Group<T>>("testGroups")
      .into_iter()
      .flat_map(|g| g.tests)
      .collect()
  }

  #[rstest]
  fn wycheproof_derive_encap_key() {
    for case in cases::<KeygenCase>("mlkem_768_keygen_seed") {
      let dk = MlKemDecapKey::from_bytes(&arr_from_hex(&case.seed));
      assert_eq!(
        dk.encap_key().to_bytes(),
        arr_from_hex::<MLKEM_EK_LEN>(&case.ek),
        "tcId {}",
        case.tc_id
      );
    }
  }

  /// Random, bit-flipped and malleable capsules decapsulate to the secret
  /// implicit rejection derives from `z`. The invalid cases carry a seed or
  /// capsule of the wrong length, which the types refuse.
  #[rstest]
  fn wycheproof_decapsulate() {
    for case in cases::<DecapCase>("mlkem_768") {
      let seed = <[u8; MLKEM_DK_LEN]>::try_from(vec_from_hex(&case.seed).as_slice());
      let capsule = MlKemCapsule::try_from(vec_from_hex(&case.c).as_slice());
      let (Ok(seed), Ok(capsule)) = (seed, capsule) else {
        assert_eq!(case.result, WycheExpected::Invalid, "tcId {}", case.tc_id);
        continue;
      };
      assert_ne!(case.result, WycheExpected::Invalid, "tcId {}", case.tc_id);
      let shared = MlKemDecapKey::from_bytes(&seed).decapsulate(&capsule);
      assert_eq!(
        shared.as_bytes().as_slice(),
        vec_from_hex(&case.k),
        "tcId {}",
        case.tc_id
      );
    }
  }

  #[rstest]
  fn reference_key_round_trips(alice_dk: MlKemDecapKey) {
    assert_eq!(*alice_dk.to_bytes(), ALICE_DK);
    assert_eq!(MlKemDecapKey::from(MlKemDkBytes::from(alice_dk.clone())), alice_dk);
  }

  #[rstest]
  fn generate_yields_a_working_key() {
    let dk = MlKemDecapKey::generate(&mut UnwrapErr(SysRng));
    let (shared, capsule) = dk.encap_key().encapsulate(&mut UnwrapErr(SysRng));

    assert_eq!(dk.decapsulate(&capsule), shared);
    assert_eq!(MlKemDecapKey::from_bytes(&dk.to_bytes()), dk);
    assert_ne!(dk, MlKemDecapKey::generate(&mut UnwrapErr(SysRng)));
  }

  #[rstest]
  fn verify_encap_key_matches(alice_dk: MlKemDecapKey, bob_dk: MlKemDecapKey) {
    assert!(alice_dk.verify_encap_key(&alice_dk.encap_key()));
    assert!(!alice_dk.verify_encap_key(&bob_dk.encap_key()));
  }

  #[rstest]
  fn zeroize_clears_seed(alice_dk: MlKemDecapKey) {
    let mut dk = alice_dk;
    dk.zeroize();
    assert_eq!(*dk.to_bytes(), [0u8; MLKEM_DK_LEN]);
    assert_eq!(
      dk.encap_key(),
      MlKemDecapKey::from_bytes(&[0u8; MLKEM_DK_LEN]).encap_key()
    );
  }
}
