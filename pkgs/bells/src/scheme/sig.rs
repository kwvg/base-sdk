//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures of the BLS signature scheme, their aggregates and recovery.

use super::core_ops::core_aggregate_verify;
use super::keys::PublicKey;
use crate::error::Error;
use crate::group::{G1, G2};
use crate::params::Bls24Params;
use crate::prelude::*;
use crate::util::threshold;

use group::Group;

/// A signature, a point of G1 or the point at infinity.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Signature<P: Bls24Params>(pub(crate) G1<P>);

impl<P: Bls24Params> Signature<P> {
  /// `signature_to_point`.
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

  /// Aggregate.
  ///
  /// # Errors
  ///
  /// Returns `EmptyInput` for no signatures.
  pub fn aggregate(sigs: &[&Self]) -> Result<Self, Error> {
    if sigs.is_empty() {
      return Err(Error::EmptyInput);
    }
    Ok(Self(sigs.iter().map(|sig| sig.0).sum()))
  }

  /// FastAggregateVerify. Sound only for keys whose proof of possession
  /// [`PublicKey::verify_possession`] accepted.
  ///
  /// # Errors
  ///
  /// Returns `EmptyInput` when no keys are given, `PointAtInfinity` when the
  /// sum of the keys is the point at infinity, and `VerifyFailed` when the
  /// pairing check does not hold.
  pub fn fast_aggregate_verify(&self, message: &[u8], pks: &[&PublicKey<P>]) -> Result<(), Error> {
    if pks.is_empty() {
      return Err(Error::EmptyInput);
    }
    let sum: G2<P> = pks.iter().map(|pk| *pk.as_point()).sum();
    core_aggregate_verify(&self.0, &[(&sum, message)], P::SIG_DST)
  }

  /// AggregateVerify of the proof-of-possession scheme. Sound only for keys
  /// whose proof of possession [`PublicKey::verify_possession`] accepted.
  ///
  /// # Errors
  ///
  /// Returns `CountMismatch` unless there is one message per key, `EmptyInput`
  /// when no keys are given, `PointAtInfinity` when a key fails KeyValidate,
  /// and `VerifyFailed` when the pairing check does not hold.
  pub fn aggregate_verify(&self, messages: &[&[u8]], pks: &[&PublicKey<P>]) -> Result<(), Error> {
    if pks.len() != messages.len() {
      return Err(Error::CountMismatch);
    }
    let pairs: Vec<(&G2<P>, &[u8])> = pks.iter().map(|pk| &pk.0).zip(messages.iter().copied()).collect();
    core_aggregate_verify(&self.0, &pairs, P::SIG_DST)
  }

  /// Recovers the signature of the constant coefficient from signature shares
  /// at their ids, by interpolation at zero. Fewer shares than the threshold
  /// give some other point, so verify the result.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientShares` for fewer than two shares, `PointAtInfinity`
  /// for a share or a result at infinity, `ZeroShareId` for the id zero and
  /// `DuplicateShareId` for two shares of one id.
  pub fn recover(shares: &[(P::Fr, Self)]) -> Result<Self, Error>
  where
    G1<P>: Group<Scalar = P::Fr>,
  {
    if shares.len() < 2 {
      return Err(Error::InsufficientShares);
    }
    if shares.iter().any(|(_, sig)| sig.0.is_infinity()) {
      return Err(Error::PointAtInfinity);
    }
    let ids: Vec<P::Fr> = shares.iter().map(|(id, _)| *id).collect();
    let points: Vec<G1<P>> = shares.iter().map(|(_, sig)| sig.0).collect();
    let recovered = threshold::interpolate(&ids, &points)?;
    if recovered.is_infinity() {
      return Err(Error::PointAtInfinity);
    }
    Ok(Self(recovered))
  }
}

impl<P: Bls24Params> PublicKey<P> {
  /// The public key share of `id` from a verification vector, lowest
  /// coefficient first.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientShares` for fewer than two coefficients,
  /// `ZeroShareId` for the id zero and `PointAtInfinity` for a share at
  /// infinity.
  pub fn derive_share(master_pks: &[&Self], id: &P::Fr) -> Result<Self, Error>
  where
    G2<P>: Group<Scalar = P::Fr>,
  {
    if master_pks.len() < 2 {
      return Err(Error::InsufficientShares);
    }
    threshold::check_ids(core::slice::from_ref(id))?;
    let coefficients: Vec<G2<P>> = master_pks.iter().map(|pk| pk.0).collect();
    let share = threshold::eval_poly(&coefficients, id);
    if share.is_infinity() {
      return Err(Error::PointAtInfinity);
    }
    Ok(Self(share))
  }
}
