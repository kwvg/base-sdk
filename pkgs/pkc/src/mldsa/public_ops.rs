//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA-65 public key.

use super::public_bytes::{MlDsaPkBytes, MLDSA_PK_LEN};

use dash_types::type_cvrt;
#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey};

use core::hash::{Hash, Hasher};

/// An ML-DSA-65 public key.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "MlDsaPkBytes", from = "MlDsaPkBytes"))]
pub struct MlDsaPublicKey(VerifyingKey<MlDsa65>);

impl MlDsaPublicKey {
  pub(super) fn from_inner(inner: VerifyingKey<MlDsa65>) -> Self {
    Self(inner)
  }

  /// Parses a key from its 1952-byte encoding. Every encoding is a key.
  pub fn from_bytes(bytes: &[u8; MLDSA_PK_LEN]) -> Self {
    Self(VerifyingKey::decode(&EncodedVerifyingKey::<MlDsa65>::from(*bytes)))
  }

  /// Emits the 1952-byte encoding.
  pub fn to_bytes(&self) -> [u8; MLDSA_PK_LEN] {
    self.0.encode().into()
  }
}

impl Eq for MlDsaPublicKey {}

impl Hash for MlDsaPublicKey {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.to_bytes().hash(state);
  }
}

impl PartialEq for MlDsaPublicKey {
  fn eq(&self, other: &Self) -> bool {
    self.0 == other.0
  }
}

type_cvrt!(From<MlDsaPublicKey> for MlDsaPkBytes, |pk| {
  Self::from_bytes(pk.to_bytes())
});

type_cvrt!(From<MlDsaPkBytes> for MlDsaPublicKey, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

#[cfg(test)]
mod tests {
  use super::*;
  use crate::tests::mldsa::*;

  #[cfg(feature = "serde")]
  use dash_dev::assert_json_rt;
  use rstest::rstest;

  #[rstest]
  fn pk_round_trip(alice_pk: MlDsaPublicKey) {
    assert_eq!(MlDsaPublicKey::from_bytes(&alice_pk.to_bytes()), alice_pk);
    assert_eq!(MlDsaPublicKey::from(MlDsaPkBytes::from(alice_pk.clone())), alice_pk);

    #[cfg(feature = "serde")]
    assert_json_rt(&alice_pk);
  }
}
