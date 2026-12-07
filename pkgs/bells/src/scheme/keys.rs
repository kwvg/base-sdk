//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Secret and public keys of the BLS signature scheme.

use super::sig::{check, Signature};
use crate::error::Error;
use crate::group::G2;
use crate::h2c::hash_to_g1;
use crate::params::{Bls24Params, ScalarField};
use crate::prelude::*;

use core::fmt::{Debug, Formatter, Result as FmtResult};

use ff::{Field, PrimeField};
use hkdf::Hkdf;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The salt KeyGen starts from, section 2.3 of the BLS draft.
const KEYGEN_SALT: &[u8] = b"BLS-SIG-KEYGEN-SALT-";

/// A secret key, a scalar that is not zero.
#[derive(Clone)]
pub struct SecretKey<P: Bls24Params>(pub(crate) P::Fr);

impl<P: Bls24Params> SecretKey<P> {
  /// Derives a key from at least 32 bytes of keying material, KeyGen of the
  /// BLS draft over the curve's KeyGen hash.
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
    let mut salt = Zeroizing::new(<P::KeyGenHash as digest::Digest>::digest(KEYGEN_SALT).to_vec());
    let mut input = Zeroizing::new(Vec::with_capacity(ikm.len() + 1));
    input.extend_from_slice(ikm);
    input.push(0);
    let mut info = Vec::with_capacity(key_info.len() + 2);
    info.extend_from_slice(key_info);
    info.extend_from_slice(&(len as u16).to_be_bytes());
    let mut okm = Zeroizing::new(vec![0u8; len]);
    loop {
      let hkdf = Hkdf::<P::KeyGenHash>::new(Some(&salt), &input);
      // `len` is far below the 255 digests HKDF allows.
      if hkdf.expand(&info, &mut okm).is_err() {
        return Err(Error::KeyMaterialTooShort);
      }
      let mut scalar = P::Fr::from_be_bytes_reduced(&okm);
      if !bool::from(scalar.is_zero()) {
        return Ok(Self(scalar));
      }
      scalar.zeroize();
      *salt = <P::KeyGenHash as digest::Digest>::digest(&*salt).to_vec();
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
    let scalar = Option::<P::Fr>::from(P::Fr::from_repr(repr));
    repr.as_mut().zeroize();
    match scalar {
      Some(scalar) if !bool::from(scalar.is_zero()) => Ok(Self(scalar)),
      _ => Err(Error::InvalidSecretKey),
    }
  }

  /// Writes the big-endian encoding of the scalar.
  pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(vec![0u8; P::Fr::BYTES]);
    self.0.write_be_bytes(&mut bytes);
    bytes
  }

  /// The public key, the secret times the generator of G2.
  pub fn public_key(&self) -> PublicKey<P> {
    PublicKey(G2::base_point().times(&self.0))
  }

  /// Signs `message` under the tag of signatures.
  pub fn sign(&self, message: &[u8]) -> Signature<P> {
    Signature(hash_to_g1::<P>(message, P::SIG_DST).times(&self.0))
  }

  /// Proves possession of the key by signing `m_pop` under the tag of proofs.
  ///
  /// The draft's PopProve is this over the encoding of the public key.
  pub fn prove_possession(&self, m_pop: &[u8]) -> Signature<P> {
    Signature(hash_to_g1::<P>(m_pop, P::POP_DST).times(&self.0))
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
/// The point at infinity reads and is refused by every check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

  /// Verifies `sig` over `message`.
  ///
  /// # Errors
  ///
  /// Returns `PointAtInfinity` when the key or `sig` is the point at infinity,
  /// and `VerifyFailed` when the pairing check does not hold.
  pub fn verify(&self, message: &[u8], sig: &Signature<P>) -> Result<(), Error> {
    if self.0.is_infinity() || sig.0.is_infinity() {
      return Err(Error::PointAtInfinity);
    }
    check(&sig.0, [(hash_to_g1::<P>(message, P::SIG_DST), self.0)])
  }

  /// Verifies a proof of possession of the key's secret, its signature of
  /// `m_pop` under the tag of proofs.
  ///
  /// `m_pop` must commit to this key. A proof over a message that does not
  /// lets a key built from another key's proof pass.
  ///
  /// # Errors
  ///
  /// Returns `PointAtInfinity` when the key or `pop` is the point at infinity,
  /// and `VerifyFailed` when the pairing check does not hold.
  pub fn verify_possession(&self, m_pop: &[u8], pop: &Signature<P>) -> Result<(), Error> {
    if self.0.is_infinity() || pop.0.is_infinity() {
      return Err(Error::PointAtInfinity);
    }
    check(&pop.0, [(hash_to_g1::<P>(m_pop, P::POP_DST), self.0)])
  }

  /// The sum of the keys, at infinity for none.
  pub fn aggregate(pks: &[&Self]) -> Self {
    Self(pks.iter().map(|pk| pk.0).sum())
  }
}
