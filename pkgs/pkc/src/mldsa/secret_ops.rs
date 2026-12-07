//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA-65 secret key.

use super::error::MlDsaError;
use super::public_ops::MlDsaPublicKey;
use super::secret_bytes::{MlDsaSkBytes, MLDSA_SK_LEN};
use super::sig_bytes::MLDSA_CTX_MAX_LEN;
use super::sig_ops::MlDsaSignature;
use crate::prelude::*;

use dash_types::{qtypestr, type_cvrt};
use ml_dsa::{ExpandedSigningKey, MlDsa65, Seed};
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// An ML-DSA-65 secret key (32-byte seed).
///
/// Holds the seed beside the key it expands to. Only the seed is ever
/// emitted, so every key enters through its seed.
pub struct MlDsaSecretKey {
  seed: [u8; MLDSA_SK_LEN],
  inner: Box<ExpandedSigningKey<MlDsa65>>,
}

impl MlDsaSecretKey {
  /// Expands a key from its 32-byte seed.
  pub fn from_bytes(seed: &[u8; MLDSA_SK_LEN]) -> Self {
    Self {
      seed: *seed,
      inner: expand(seed),
    }
  }

  /// Generates a new random secret key.
  pub fn generate(rng: &mut impl CryptoRng) -> Self {
    let mut seed = Zeroizing::new([0u8; MLDSA_SK_LEN]);
    rng.fill_bytes(&mut *seed);
    Self::from_bytes(&seed)
  }

  /// Emits the seed the key expands from.
  pub fn to_bytes(&self) -> Zeroizing<[u8; MLDSA_SK_LEN]> {
    Zeroizing::new(self.seed)
  }

  /// Derives the corresponding public key.
  pub fn public_key(&self) -> MlDsaPublicKey {
    MlDsaPublicKey::from_inner(self.inner.verifying_key())
  }

  /// Verify that a public key matches this secret key.
  pub fn verify_pubkey(&self, pubkey: &MlDsaPublicKey) -> bool {
    self.public_key() == *pubkey
  }

  /// Signs a message under a context string, which may be empty.
  ///
  /// Signing is deterministic, so a key, message and context always give
  /// the same signature.
  ///
  /// # Errors
  ///
  /// Returns `InvalidContext` when `ctx` is longer than 255 bytes, and
  /// `SignFailed` when the rejection loop finds no signature.
  pub fn sign_message(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsaSignature, MlDsaError> {
    if ctx.len() > MLDSA_CTX_MAX_LEN {
      return Err(MlDsaError::InvalidContext);
    }
    self
      .inner
      .sign_deterministic(msg, ctx)
      .map(MlDsaSignature::from_inner)
      .map_err(|_| MlDsaError::SignFailed)
  }
}

impl Clone for MlDsaSecretKey {
  fn clone(&self) -> Self {
    Self {
      seed: self.seed,
      inner: self.inner.clone(),
    }
  }
}

impl Debug for MlDsaSecretKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    f.write_str("(..)")
  }
}

impl Eq for MlDsaSecretKey {}

impl PartialEq for MlDsaSecretKey {
  fn eq(&self, other: &Self) -> bool {
    self.seed.ct_eq(&other.seed).into()
  }
}

impl Zeroize for MlDsaSecretKey {
  /// Overwrites the seed and the key it expands to.
  fn zeroize(&mut self) {
    self.seed.zeroize();
    self.inner = expand(&self.seed);
  }
}

impl ZeroizeOnDrop for MlDsaSecretKey {}

impl Drop for MlDsaSecretKey {
  fn drop(&mut self) {
    self.seed.zeroize();
  }
}

/// Expands a seed, wiping the copy the backend takes.
fn expand(seed: &[u8; MLDSA_SK_LEN]) -> Box<ExpandedSigningKey<MlDsa65>> {
  let seed = Zeroizing::new(Seed::from(*seed));
  Box::new(ExpandedSigningKey::from_seed(&seed))
}

type_cvrt!(From<MlDsaSecretKey> for MlDsaSkBytes, |sk| {
  Self::from_bytes(*sk.to_bytes())
});

type_cvrt!(From<MlDsaSkBytes> for MlDsaSecretKey, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

#[cfg(test)]
mod tests {
  use super::*;
  use crate::mldsa::MLDSA_PK_LEN;
  use crate::tests::mldsa::*;

  use dash_dev::{arr_from_hex, vec_from_hex, Corpus, WycheExpected};
  use getrandom::SysRng;
  use rand_core::UnwrapErr;
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct Group {
    #[serde(rename = "privateSeed")]
    seed: Option<String>,
    #[serde(rename = "publicKey")]
    pk: Option<String>,
    tests: Vec<SignCase>,
  }

  #[derive(Deserialize)]
  struct SignCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    msg: Option<String>,
    ctx: Option<String>,
    rnd: Option<String>,
    sig: String,
    result: WycheExpected,
  }

  /// The invalid cases carry a seed of the wrong length, which the types
  /// refuse, or an overlong context. Cases that sign a precomputed digest
  /// with no message, or sign with fresh randomness, are out of scope.
  #[rstest]
  fn wycheproof_sign() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "mldsa_65_sign_seed");
    for group in corpus.vectors::<Group>("testGroups") {
      let seed = group
        .seed
        .as_deref()
        .and_then(|seed| <[u8; MLDSA_SK_LEN]>::try_from(vec_from_hex(seed).as_slice()).ok());
      let Some(seed) = seed else {
        for case in &group.tests {
          assert_eq!(case.result, WycheExpected::Invalid, "tcId {}", case.tc_id);
        }
        continue;
      };
      let sk = MlDsaSecretKey::from_bytes(&seed);
      let pk = group.pk.as_deref().map(arr_from_hex::<MLDSA_PK_LEN>);
      assert_eq!(Some(sk.public_key().to_bytes()), pk);

      for case in group.tests {
        let (Some(msg), None) = (case.msg, case.rnd) else {
          continue;
        };
        let sig = sk.sign_message(&vec_from_hex(&msg), &vec_from_hex(case.ctx.as_deref().unwrap_or("")));
        let Ok(sig) = sig else {
          assert_eq!(case.result, WycheExpected::Invalid, "tcId {}", case.tc_id);
          continue;
        };
        assert_eq!(case.result, WycheExpected::Valid, "tcId {}", case.tc_id);
        assert_eq!(
          sig.to_bytes().as_slice(),
          vec_from_hex(&case.sig),
          "tcId {}",
          case.tc_id
        );
      }
    }
  }

  #[rstest]
  fn reference_key_round_trips(alice_sk: MlDsaSecretKey) {
    assert_eq!(*alice_sk.to_bytes(), ALICE_SK);
    assert_eq!(MlDsaSecretKey::from(MlDsaSkBytes::from(alice_sk.clone())), alice_sk);
  }

  #[rstest]
  fn generate_yields_a_working_key() {
    let sk = MlDsaSecretKey::generate(&mut UnwrapErr(SysRng));

    assert!(sk.verify_pubkey(&sk.public_key()));
    assert_eq!(MlDsaSecretKey::from_bytes(&sk.to_bytes()), sk);
    assert_ne!(sk, MlDsaSecretKey::generate(&mut UnwrapErr(SysRng)));
  }

  #[rstest]
  fn verify_pubkey_matches(alice_sk: MlDsaSecretKey, bob_sk: MlDsaSecretKey) {
    assert!(alice_sk.verify_pubkey(&alice_sk.public_key()));
    assert!(!alice_sk.verify_pubkey(&bob_sk.public_key()));
  }

  #[rstest]
  fn zeroize_clears_seed(alice_sk: MlDsaSecretKey) {
    let mut sk = alice_sk;
    sk.zeroize();
    assert_eq!(*sk.to_bytes(), [0u8; MLDSA_SK_LEN]);
    assert_eq!(
      sk.public_key(),
      MlDsaSecretKey::from_bytes(&[0u8; MLDSA_SK_LEN]).public_key()
    );
  }
}
