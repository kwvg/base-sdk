//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA-65 signature.

use super::error::MlDsaError;
use super::sig_bytes::{MlDsaSigBytes, MLDSA_SIG_LEN};

use dash_types::type_cvrt;
#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use ml_dsa::{EncodedSignature, MlDsa65, Signature};

use core::hash::{Hash, Hasher};

/// An ML-DSA-65 signature (3309 bytes).
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "MlDsaSigBytes", try_from = "MlDsaSigBytes"))]
pub struct MlDsaSignature(Signature<MlDsa65>);

impl MlDsaSignature {
  pub(super) fn from_inner(inner: Signature<MlDsa65>) -> Self {
    Self(inner)
  }

  pub(super) fn as_inner(&self) -> &Signature<MlDsa65> {
    &self.0
  }

  /// Parses a signature from its 3309-byte encoding.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSignature` when the hints are not canonically encoded,
  /// or a response coefficient is out of range.
  pub fn from_bytes(bytes: &[u8; MLDSA_SIG_LEN]) -> Result<Self, MlDsaError> {
    Signature::decode(&EncodedSignature::<MlDsa65>::from(*bytes))
      .map(Self)
      .ok_or(MlDsaError::InvalidSignature)
  }

  /// Emits the 3309-byte encoding.
  pub fn to_bytes(&self) -> [u8; MLDSA_SIG_LEN] {
    self.0.encode().into()
  }
}

impl Eq for MlDsaSignature {}

impl Hash for MlDsaSignature {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.to_bytes().hash(state);
  }
}

type_cvrt!(From<MlDsaSignature> for MlDsaSigBytes, |sig| {
  Self::from_bytes(sig.to_bytes())
});

type_cvrt!(TryFrom<MlDsaSigBytes> for MlDsaSignature, MlDsaError, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::mldsa::{MlDsaPublicKey, MlDsaSecretKey, MLDSA_CTX_MAX_LEN};
  use crate::tests::mldsa::*;

  #[cfg(feature = "serde")]
  use dash_dev::assert_json_rt;
  use rstest::rstest;

  #[rstest]
  fn the_signature_round_trips(alice_sig: MlDsaSignature) {
    assert_eq!(MlDsaSignature::from_bytes(&alice_sig.to_bytes()).unwrap(), alice_sig);
    assert_eq!(
      MlDsaSignature::try_from(MlDsaSigBytes::from(alice_sig.clone())).unwrap(),
      alice_sig
    );

    #[cfg(feature = "serde")]
    assert_json_rt(&alice_sig);
  }

  #[rstest]
  fn signature_verifies_under_its_own_key_and_context(
    alice_sk: MlDsaSecretKey,
    alice_pk: MlDsaPublicKey,
    bob_sk: MlDsaSecretKey,
  ) {
    let sig = alice_sk.sign_message(MSG, CTX).unwrap();

    assert_eq!(alice_sk.sign_message(MSG, CTX).unwrap(), sig);
    assert!(alice_pk.verify_message(MSG, CTX, &sig).is_ok());
    assert!(alice_pk.verify_message(b"another message", CTX, &sig).is_err());
    assert!(alice_pk.verify_message(MSG, b"", &sig).is_err());
    assert!(bob_sk.public_key().verify_message(MSG, CTX, &sig).is_err());
  }

  #[rstest]
  fn overlong_context_is_refused(alice_sk: MlDsaSecretKey, alice_pk: MlDsaPublicKey, alice_sig: MlDsaSignature) {
    let ctx = [0u8; MLDSA_CTX_MAX_LEN + 1];

    assert_eq!(alice_sk.sign_message(MSG, &ctx), Err(MlDsaError::InvalidContext));
    assert_eq!(
      alice_pk.verify_message(MSG, &ctx, &alice_sig),
      Err(MlDsaError::InvalidContext)
    );
    assert!(alice_sk.sign_message(MSG, &ctx[1..]).is_ok());
  }

  /// The hint bytes close the encoding. Setting every bit there claims more
  /// hints than the scheme allows.
  #[rstest]
  fn malformed_hints_are_refused(alice_sig: MlDsaSignature) {
    let mut bytes = alice_sig.to_bytes();
    bytes[MLDSA_SIG_LEN - 1] = 0xff;

    assert_eq!(MlDsaSignature::from_bytes(&bytes), Err(MlDsaError::InvalidSignature));
  }
}
