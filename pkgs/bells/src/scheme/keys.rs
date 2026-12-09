//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Secret and public keys of the BLS signature scheme.

use super::core_ops::{core_aggregate_verify, core_sign, key_validate};
use super::sig::Signature;
use crate::error::Error;
use crate::group::G2;
use crate::params::{Bls24Params, ScalarField};
use crate::prelude::*;

use ff::{Field, PrimeField};
use hkdf::Hkdf;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// The string whose hash is the first salt of KeyGen.
///
/// # References
///
/// - Section 2.3, "KeyGen", draft-irtf-cfrg-bls-signature-07 <https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/07/>
///
///   > Setting salt to the value H("BLS-SIG-KEYGEN-SALT-") (i.e., the hash
///   > of an ASCII string comprising 20 octets) results in a KeyGen
///   > algorithm that is compatible with version 4 of this document.
const KEYGEN_SALT: &[u8] = b"BLS-SIG-KEYGEN-SALT-";

/// A secret key of the proof-of-possession scheme. The scalar is nonzero.
///
/// # References
///
/// - Section 3.3, "Proof of possession", draft-irtf-cfrg-bls-signature-07 <https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/07/>
#[derive(Clone)]
pub struct SecretKey<P: Bls24Params>(pub(crate) P::Fr);

impl<P: Bls24Params> SecretKey<P> {
  /// KeyGen, from at least 32 bytes of `ikm`.
  ///
  /// # Errors
  ///
  /// Returns `KeyMaterialTooShort` for fewer than 32 bytes of `ikm`.
  ///
  /// # References
  ///
  /// - Section 2.3, "KeyGen", draft-irtf-cfrg-bls-signature-07 <https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/07/>
  pub fn key_gen(ikm: &[u8], key_info: &[u8]) -> Result<Self, Error> {
    if ikm.len() < 32 {
      return Err(Error::KeyMaterialTooShort);
    }
    let len = (3 * P::Fr::NUM_BITS as usize).div_ceil(16);
    let mut salt = KEYGEN_SALT.to_vec();
    let mut input = Zeroizing::new(Vec::with_capacity(ikm.len() + 1));
    input.extend_from_slice(ikm);
    input.push(0);
    let mut info = Vec::with_capacity(key_info.len() + 2);
    info.extend_from_slice(key_info);
    info.extend_from_slice(&(len as u16).to_be_bytes());
    let mut okm = Zeroizing::new(vec![0u8; len]);
    let mut key = Self(P::Fr::ZERO);
    while bool::from(key.0.is_zero()) {
      salt = <P::KeyHash as digest::Digest>::digest(&salt).to_vec();
      Hkdf::<P::KeyHash>::new(Some(&salt), &input)
        .expand(&info, &mut okm)
        .map_err(|_| Error::InvalidSecretKey)?;
      key.0 = P::Fr::from_be_bytes_reduced(&okm);
    }
    Ok(key)
  }

  /// Reads the big-endian encoding of a scalar.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` for zero, a number not below `r` or a wrong
  /// length.
  pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
    let mut repr = <P::Fr as PrimeField>::Repr::default();
    if bytes.len() != repr.as_ref().len() {
      return Err(Error::InvalidSecretKey);
    }
    repr.as_mut().copy_from_slice(bytes);
    let key = Self(P::Fr::from_repr(repr).unwrap_or(P::Fr::ZERO));
    repr.as_mut().zeroize();
    if bool::from(key.0.is_zero()) {
      Err(Error::InvalidSecretKey)
    } else {
      Ok(key)
    }
  }

  /// Writes the big-endian encoding of the scalar.
  pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(vec![0u8; P::Fr::BYTES]);
    self.0.write_be_bytes(&mut bytes);
    bytes
  }

  /// SkToPk.
  pub fn public_key(&self) -> PublicKey<P> {
    PublicKey(G2::base_point().times(&self.0))
  }

  /// Sign, CoreSign under the tag of signatures.
  pub fn sign(&self, message: &[u8]) -> Signature<P> {
    Signature(core_sign::<P>(&self.0, message, P::SIG_DST))
  }

  /// PopProve.
  pub fn prove_possession(&self) -> Signature<P> {
    let pk = self.public_key().to_bytes();
    Signature(core_sign::<P>(&self.0, pk.as_ref(), P::POP_DST))
  }
}

impl<P: Bls24Params> Debug for SecretKey<P> {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.write_str("SecretKey(..)")
  }
}

impl<P: Bls24Params> ConstantTimeEq for SecretKey<P> {
  fn ct_eq(&self, other: &Self) -> Choice {
    self.0.ct_eq(&other.0)
  }
}

impl<P: Bls24Params> PartialEq for SecretKey<P> {
  fn eq(&self, other: &Self) -> bool {
    self.ct_eq(other).into()
  }
}

impl<P: Bls24Params> Eq for SecretKey<P> {}

impl<P: Bls24Params> Drop for SecretKey<P> {
  fn drop(&mut self) {
    self.0.zeroize();
  }
}

impl<P: Bls24Params> ZeroizeOnDrop for SecretKey<P> {}

/// A public key, a point of G2 or the point at infinity.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PublicKey<P: Bls24Params>(pub(crate) G2<P>);

impl<P: Bls24Params> PublicKey<P> {
  /// `pubkey_to_point`, which admits the point at infinity.
  ///
  /// # Errors
  ///
  /// Returns the errors of [`G2::decode`].
  pub fn from_bytes(bytes: &P::G2Repr) -> Result<Self, Error> {
    G2::decode(bytes).map(Self)
  }

  /// Writes the compressed point.
  pub fn to_bytes(&self) -> P::G2Repr {
    self.0.encode()
  }

  /// The point of G2.
  pub fn as_point(&self) -> &G2<P> {
    &self.0
  }

  /// KeyValidate of the decoded key.
  ///
  /// # Errors
  ///
  /// Returns `PointAtInfinity` for the point at infinity.
  pub fn validate(&self) -> Result<(), Error> {
    key_validate(&self.0)
  }

  /// Verify, CoreVerify under the tag of signatures.
  ///
  /// # Errors
  ///
  /// Returns `PointAtInfinity` when the key fails KeyValidate and
  /// `VerifyFailed` when the pairing check does not hold.
  pub fn verify(&self, message: &[u8], sig: &Signature<P>) -> Result<(), Error> {
    core_aggregate_verify(&sig.0, &[(&self.0, message)], P::SIG_DST)
  }

  /// PopVerify.
  ///
  /// # Errors
  ///
  /// Returns `PointAtInfinity` when the key fails KeyValidate and
  /// `VerifyFailed` when the pairing check does not hold.
  pub fn verify_possession(&self, pop: &Signature<P>) -> Result<(), Error> {
    let pk = self.to_bytes();
    core_aggregate_verify(&pop.0, &[(&self.0, pk.as_ref())], P::POP_DST)
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::group::G1;
  use crate::p509::Params;
  use crate::tests::{key, order_be};
  use crate::util::Repr;

  use dash_dev::{arr_from_hex, vec_from_hex, Corpus};
  use rstest::rstest;
  use serde::Deserialize;

  /// KeyGen, the encoding of secret keys and SkToPk.
  fn assert_secret_keys<P: Bls24Params>() {
    assert_eq!(
      SecretKey::<P>::key_gen(&[1; 31], b"").err(),
      Some(Error::KeyMaterialTooShort)
    );
    let sk = key::<P>(1);
    assert_ne!(sk, key::<P>(2));
    assert_ne!(sk, SecretKey::key_gen(&[1; 32], b"info").unwrap());
    assert_eq!(alloc::format!("{sk:?}"), "SecretKey(..)");

    let bytes = sk.to_bytes();
    assert_eq!(bytes.len(), P::Fr::BYTES);
    assert_eq!(SecretKey::<P>::from_bytes(&bytes).unwrap(), sk);
    let r = order_be::<P>();
    let mut below = r.clone();
    *below.last_mut().unwrap() -= 1;
    assert_eq!(SecretKey::<P>::from_bytes(&below).unwrap().0, -P::Fr::ONE);
    for refused in [
      r.clone(),
      vec![0; r.len()],
      below[1..].to_vec(),
      [&below[..], &[0]].concat(),
    ] {
      assert_eq!(
        SecretKey::<P>::from_bytes(&refused).err(),
        Some(Error::InvalidSecretKey),
        "{refused:x?}"
      );
    }
  }

  #[rstest]
  #[case::p509(assert_secret_keys::<Params>)]
  fn secret_keys(#[case] assertion: fn()) {
    assertion();
  }

  /// Verify and PopVerify of valid and altered signatures, keys and messages.
  fn assert_verify<P: Bls24Params>() {
    let sk = key::<P>(1);
    let pk = sk.public_key();
    let message: &[u8] = b"message";
    let sig = sk.sign(message);
    let large = vec![0xa5; 4096];
    let pk_bytes = pk.to_bytes();
    assert_eq!(pk.verify(message, &sig), Ok(()));
    assert_eq!(pk.verify(b"", &sk.sign(b"")), Ok(()));
    assert_eq!(pk.verify(&large, &sk.sign(&large)), Ok(()));
    assert_eq!(pk.validate(), Ok(()));
    assert_eq!(Signature::from_bytes(&sig.to_bytes()), Ok(sig));
    assert_eq!(PublicKey::from_bytes(&pk.to_bytes()), Ok(pk));

    let refused = [
      (pk, b"messagf".as_slice(), sig),
      (key::<P>(2).public_key(), message, sig),
      (pk, message, Signature(-sig.0)),
      (pk, message, Signature(sig.0 + sig.0)),
      (pk, message, Signature(G1::infinity())),
      (pk, pk_bytes.as_ref(), sk.prove_possession()),
    ];
    for (pk, message, sig) in refused {
      assert_eq!(pk.verify(message, &sig), Err(Error::VerifyFailed), "{sig:?}");
    }

    let pop = sk.prove_possession();
    assert_eq!(pk.verify_possession(&pop), Ok(()));
    assert_eq!(
      key::<P>(2).public_key().verify_possession(&pop),
      Err(Error::VerifyFailed)
    );
    assert_eq!(
      pk.verify_possession(&sk.sign(pk_bytes.as_ref())),
      Err(Error::VerifyFailed)
    );

    let infinity = PublicKey::<P>(G2::infinity());
    let infinity_sig = Signature::<P>(G1::infinity());
    assert_eq!(PublicKey::from_bytes(&infinity.to_bytes()), Ok(infinity));
    assert_eq!(Signature::from_bytes(&infinity_sig.to_bytes()), Ok(infinity_sig));
    assert_eq!(infinity.validate(), Err(Error::PointAtInfinity));
    assert_eq!(infinity.verify(message, &infinity_sig), Err(Error::PointAtInfinity));
    assert_eq!(infinity.verify_possession(&infinity_sig), Err(Error::PointAtInfinity));
  }

  #[rstest]
  #[case::p509(assert_verify::<Params>)]
  fn verify(#[case] assertion: fn()) {
    assertion();
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct KeyGenVector {
    ikm: String,
    key_info: String,
    sk: String,
  }

  /// KeyGen against `contrib/gen_keygen.py`.
  #[rstest]
  fn keygen() {
    for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), "keygen_bls24_509").vectors::<KeyGenVector>("keygen") {
      let sk = SecretKey::<Params>::key_gen(&vec_from_hex(&v.ikm), &vec_from_hex(&v.key_info)).unwrap();
      assert_eq!(sk.to_bytes().as_slice(), vec_from_hex(&v.sk), "{v:?}");
      assert_eq!(SecretKey::<Params>::from_bytes(&vec_from_hex(&v.sk)), Ok(sk));
    }
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct SignVector {
    sk: String,
    msg: String,
    pk: String,
    sig: String,
    pop: String,
  }

  /// SkToPk, Sign and PopProve against RELIC, and their verification.
  #[rstest]
  fn relic_sign() {
    for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_relic").vectors::<SignVector>("sign") {
      let sk = SecretKey::<Params>::from_bytes(&vec_from_hex(&v.sk)).unwrap();
      let msg = vec_from_hex(&v.msg);
      let pk = PublicKey::from_bytes(&Repr(arr_from_hex(&v.pk))).unwrap();
      let sig = Signature::from_bytes(&Repr(arr_from_hex(&v.sig))).unwrap();
      let pop = Signature::from_bytes(&Repr(arr_from_hex(&v.pop))).unwrap();
      assert_eq!(sk.public_key(), pk, "{v:?}");
      assert_eq!(sk.sign(&msg), sig, "{v:?}");
      assert_eq!(sk.prove_possession(), pop, "{v:?}");
      assert_eq!(pk.verify(&msg, &sig), Ok(()));
      assert_eq!(pk.verify_possession(&pop), Ok(()));
    }
  }
}
