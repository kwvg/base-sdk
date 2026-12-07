//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures of the BLS signature scheme, their aggregates and recovery.

use super::keys::PublicKey;
use crate::util::threshold;
use crate::error::Error;
use crate::group::{G1, G2};
use crate::h2c::hash_to_g1;
use crate::pairing::pairing_product_is_one;
use crate::params::Bls24Params;
use crate::prelude::*;

use group::Group;

/// Whether `e(sig, g2)` is the product of `e(hashed_i, pk_i)` over the pairs.
pub(crate) fn check<P: Bls24Params>(sig: &G1<P>, pairs: impl IntoIterator<Item = (G1<P>, G2<P>)>) -> Result<(), Error> {
  let mut all = Vec::from([(*sig, -G2::base_point())]);
  all.extend(pairs);
  if pairing_product_is_one(&all) {
    Ok(())
  } else {
    Err(Error::VerifyFailed)
  }
}

/// A signature, a point of G1 or the point at infinity.
///
/// The point at infinity reads and is refused by every check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Signature<P: Bls24Params>(pub(crate) G1<P>);

impl<P: Bls24Params> Signature<P> {
  /// Reads a compressed point of G1.
  ///
  /// # Errors
  ///
  /// Returns the errors of [`G1::decode`].
  pub fn from_bytes(bytes: &P::G1Repr) -> Result<Self, Error> {
    G1::decode(bytes).map(Self)
  }

  /// Writes the compressed point.
  pub fn to_bytes(&self) -> P::G1Repr {
    self.0.encode()
  }

  /// The point of G1.
  pub fn as_point(&self) -> &G1<P> {
    &self.0
  }

  /// The sum of the signatures, at infinity for none.
  pub fn aggregate(sigs: &[&Self]) -> Self {
    Self(sigs.iter().map(|sig| sig.0).sum())
  }

  /// Verifies that every key in `pks` signed `message`, against the sum of the
  /// keys. Sound only for keys whose proof of possession, over an `m_pop` that
  /// commits to the key, [`PublicKey::verify_possession`] accepted.
  ///
  /// A key given twice counts twice.
  ///
  /// # Errors
  ///
  /// Returns `EmptyInput` when no keys are given, `PointAtInfinity` when the
  /// signature, a key or the sum of the keys is the point at infinity, and
  /// `VerifyFailed` when the pairing check does not hold.
  pub fn fast_aggregate_verify(&self, message: &[u8], pks: &[&PublicKey<P>]) -> Result<(), Error> {
    if pks.is_empty() {
      return Err(Error::EmptyInput);
    }
    if pks.iter().any(|pk| pk.0.is_infinity()) {
      return Err(Error::PointAtInfinity);
    }
    PublicKey::aggregate(pks).verify(message, self)
  }

  /// Verifies that each key in `pks` signed the message at its position.
  ///
  /// # Errors
  ///
  /// Returns `EmptyInput` when no keys are given, `CountMismatch` unless there
  /// is one message per key, `DuplicateMessage` when a message repeats,
  /// `PointAtInfinity` when the signature or a key is the point at infinity,
  /// and `VerifyFailed` when the pairing check does not hold.
  pub fn aggregate_verify(&self, messages: &[&[u8]], pks: &[&PublicKey<P>]) -> Result<(), Error> {
    if pks.is_empty() {
      return Err(Error::EmptyInput);
    }
    if pks.len() != messages.len() {
      return Err(Error::CountMismatch);
    }
    let mut sorted: Vec<&[u8]> = messages.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
      return Err(Error::DuplicateMessage);
    }
    if self.0.is_infinity() || pks.iter().any(|pk| pk.0.is_infinity()) {
      return Err(Error::PointAtInfinity);
    }
    check(
      &self.0,
      messages
        .iter()
        .zip(pks)
        .map(|(message, pk)| (hash_to_g1::<P>(message, P::SIG_DST), pk.0)),
    )
  }

  /// Recovers the signature of the constant coefficient from signature shares,
  /// each with its signer's id, by interpolation at zero. Fewer shares than
  /// the threshold give some other point, so verify the result.
  ///
  /// # Errors
  ///
  /// Returns `EmptyInput` for no shares, `PointAtInfinity` for a share at
  /// infinity, `ZeroShareId` for the id zero and `DuplicateShareId` for two
  /// shares of one id.
  pub fn recover(shares: &[(P::Fr, Self)]) -> Result<Self, Error>
  where
    G1<P>: Group<Scalar = P::Fr>,
  {
    if shares.is_empty() {
      return Err(Error::EmptyInput);
    }
    if shares.iter().any(|(_, sig)| sig.0.is_infinity()) {
      return Err(Error::PointAtInfinity);
    }
    let ids: Vec<P::Fr> = shares.iter().map(|(id, _)| *id).collect();
    threshold::check_ids(&ids)?;
    let points: Vec<G1<P>> = shares.iter().map(|(_, sig)| sig.0).collect();
    Ok(Self(threshold::interpolate(&ids, &points)?))
  }
}

impl<P: Bls24Params> PublicKey<P> {
  /// The public key share of `id` from a verification vector, lowest
  /// coefficient first.
  ///
  /// # Errors
  ///
  /// Returns `EmptyInput` for an empty vector and `ZeroShareId` for the id
  /// zero.
  pub fn derive_share(master_pks: &[&Self], id: &P::Fr) -> Result<Self, Error>
  where
    G2<P>: Group<Scalar = P::Fr>,
  {
    if master_pks.is_empty() {
      return Err(Error::EmptyInput);
    }
    threshold::check_ids(core::slice::from_ref(id))?;
    let coefficients: Vec<G2<P>> = master_pks.iter().map(|pk| pk.0).collect();
    Ok(Self(threshold::eval_poly(&coefficients, id)))
  }
}
