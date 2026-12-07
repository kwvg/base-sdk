//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Secret and public keys of the BLS signature scheme.
//!
//! The scheme is the proof-of-possession scheme of the BLS draft, section 3.3.

use super::core_ops::{core_aggregate_verify, core_sign};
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

/// The salt KeyGen starts from, section 2.3 of the BLS draft.
const KEYGEN_SALT: &[u8] = b"BLS-SIG-KEYGEN-SALT-";

/// A secret key, a scalar that is not zero.
#[derive(Clone)]
pub struct SecretKey<P: Bls24Params>(pub(crate) P::Fr);

impl<P: Bls24Params> SecretKey<P> {
  /// Derives a key from at least 32 bytes of keying material, KeyGen of the
  /// BLS draft, section 2.3, over the suite's hash.
  ///
  /// # Errors
  ///
  /// Returns `KeyMaterialTooShort` for fewer than 32 bytes of `ikm`.
  pub fn key_gen(ikm: &[u8], key_info: &[u8]) -> Result<Self, Error> {
    if ikm.len() < 32 {
      return Err(Error::KeyMaterialTooShort);
    }
    // `L = ceil((3 * ceil(log2(r))) / 16)`
    let len = (3 * P::Fr::NUM_BITS as usize).div_ceil(16);
    let mut salt = Zeroizing::new(<P::Hash as digest::Digest>::digest(KEYGEN_SALT).to_vec());
    let mut input = Zeroizing::new(Vec::with_capacity(ikm.len() + 1));
    input.extend_from_slice(ikm);
    input.push(0);
    let mut info = Vec::with_capacity(key_info.len() + 2);
    info.extend_from_slice(key_info);
    info.extend_from_slice(&(len as u16).to_be_bytes());
    let mut okm = Zeroizing::new(vec![0u8; len]);
    loop {
      // The extractor holds the PRK, and the zeroize feature of hmac wipes it
      // as the temporary drops. HKDF refuses only an output above 255 digests,
      // and `len` is far below that.
      if Hkdf::<P::Hash>::new(Some(&salt), &input).expand(&info, &mut okm).is_err() {
        return Err(Error::InvalidSecretKey);
      }
      let mut scalar = P::Fr::from_be_bytes_reduced(&okm);
      let found = !bool::from(scalar.is_zero());
      let key = Self(scalar);
      scalar.zeroize();
      if found {
        return Ok(key);
      }
      *salt = <P::Hash as digest::Digest>::digest(&*salt).to_vec();
    }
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
    let read = P::Fr::from_repr(repr);
    repr.as_mut().zeroize();
    let valid = read.is_some() & !read.unwrap_or(P::Fr::ZERO).is_zero();
    let key = Self(read.unwrap_or(P::Fr::ONE));
    if bool::from(valid) {
      Ok(key)
    } else {
      Err(Error::InvalidSecretKey)
    }
  }

  /// Writes the big-endian encoding of the scalar.
  pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(vec![0u8; P::Fr::BYTES]);
    self.0.write_be_bytes(&mut bytes);
    bytes
  }

  /// SkToPk, the secret times the generator of G2.
  pub fn public_key(&self) -> PublicKey<P> {
    PublicKey(G2::base_point().times(&self.0))
  }

  /// Sign, CoreSign under the tag of signatures.
  pub fn sign(&self, message: &[u8]) -> Signature<P> {
    Signature(core_sign::<P>(&self.0, message, P::SIG_DST))
  }

  /// PopProve, CoreSign of the encoded public key under the tag of proofs.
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

impl<P: Bls24Params> Zeroize for SecretKey<P> {
  fn zeroize(&mut self) {
    self.0.zeroize();
  }
}

impl<P: Bls24Params> Drop for SecretKey<P> {
  fn drop(&mut self) {
    self.zeroize();
  }
}

impl<P: Bls24Params> ZeroizeOnDrop for SecretKey<P> {}

/// A public key, a point of G2 or the point at infinity.
///
/// The point at infinity reads, as the draft's `pubkey_to_point` does, and
/// fails KeyValidate in every check.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PublicKey<P: Bls24Params>(pub(crate) G2<P>);

impl<P: Bls24Params> PublicKey<P> {
  /// Reads a compressed point of G2.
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

  /// KeyValidate, whether the key is a point of G2 other than infinity.
  pub fn is_valid(&self) -> bool {
    !self.0.is_infinity()
  }

  /// Verify, CoreVerify of `sig` over `message` under the tag of signatures.
  ///
  /// # Errors
  ///
  /// Returns `PointAtInfinity` when the key or `sig` is the point at infinity,
  /// and `VerifyFailed` when the pairing check does not hold.
  pub fn verify(&self, message: &[u8], sig: &Signature<P>) -> Result<(), Error> {
    core_aggregate_verify(&sig.0, &[(&self.0, message)], P::SIG_DST)
  }

  /// PopVerify, CoreVerify of `pop` over the encoded key under the tag of
  /// proofs.
  ///
  /// # Errors
  ///
  /// Returns `PointAtInfinity` when the key or `pop` is the point at infinity,
  /// and `VerifyFailed` when the pairing check does not hold.
  pub fn verify_possession(&self, pop: &Signature<P>) -> Result<(), Error> {
    let pk = self.to_bytes();
    core_aggregate_verify(&pop.0, &[(&self.0, pk.as_ref())], P::POP_DST)
  }

  /// The sum of the keys, the aggregation inside FastAggregateVerify.
  ///
  /// # Errors
  ///
  /// Returns `EmptyInput` for no keys.
  pub fn aggregate(pks: &[&Self]) -> Result<Self, Error> {
    if pks.is_empty() {
      return Err(Error::EmptyInput);
    }
    Ok(Self(pks.iter().map(|pk| pk.0).sum()))
  }
}
