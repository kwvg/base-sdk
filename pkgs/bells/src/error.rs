//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Error type for BLS24 operations.

use crate::util::threshold::ThresholdError;

/// Errors produced by BLS24 operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Error {
  /// a coordinate is not below the base field prime
  #[error("coordinate not below the field prime")]
  CoordinateNotBelowModulus,
  /// paired input counts do not match
  #[error("paired input counts differ")]
  CountMismatch,
  /// repeated message in a distinct-message aggregate
  #[error("repeated message in a distinct-message aggregate")]
  DuplicateMessage,
  /// duplicate share id in recovery set
  #[error("duplicate share id in recovery set")]
  DuplicateShareId,
  /// no keys, signatures or shares given
  #[error("no keys, signatures or shares given")]
  EmptyInput,
  /// fewer shares or coefficients than a threshold scheme needs
  #[error("fewer shares or coefficients than a threshold scheme needs")]
  InsufficientShares,
  /// the point at infinity has a coordinate bit set
  #[error("point at infinity with a coordinate bit set")]
  InfinityNotZero,
  /// the point at infinity has the sign bit set
  #[error("point at infinity with the sign bit set")]
  InfinityWithSign,
  /// input keying material is shorter than 32 bytes
  #[error("input keying material shorter than 32 bytes")]
  KeyMaterialTooShort,
  /// the compression bit is clear
  #[error("compression bit clear")]
  NotCompressed,
  /// the point is outside the group of prime order
  #[error("point outside the group of prime order")]
  NotInSubgroup,
  /// no point of the curve has the abscissa
  #[error("abscissa of no curve point")]
  NotOnCurve,
  /// a key, a sum of keys, a signature or a share is the point at infinity
  #[error("key, signature or share at infinity")]
  PointAtInfinity,
  /// a secret key is zero or not below the group order
  #[error("secret key zero or not below the group order")]
  InvalidSecretKey,
  /// signature verification failed
  #[error("signature verification failed")]
  VerifyFailed,
  /// a share id is zero
  #[error("share id is zero")]
  ZeroShareId,
  /// the sign bit is set on an ordinate of zero
  #[error("sign bit set on an ordinate of zero")]
  ZeroWithSign,
}

impl From<ThresholdError> for Error {
  fn from(err: ThresholdError) -> Self {
    match err {
      ThresholdError::CountMismatch => Self::CountMismatch,
      ThresholdError::DuplicateShareId => Self::DuplicateShareId,
      ThresholdError::ZeroShareId => Self::ZeroShareId,
    }
  }
}
