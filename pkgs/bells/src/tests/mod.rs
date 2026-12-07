//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Corpus readers and the laws every curve of the family is held to.

pub(crate) mod family;

use crate::error::Error;
use crate::params::{Bls24Params, ScalarField};
use crate::prelude::*;
use crate::scheme::{PublicKey, Signature};

use dash_dev::{vec_from_hex, Corpus};
use serde::Deserialize;

/// Opens `corpus/<name>.json5` of this crate.
pub(crate) fn corpus(name: &str) -> Corpus {
  Corpus::open(env!("CARGO_MANIFEST_DIR"), name)
}

/// The reference implementation's outcome for one vector.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
  Point,
  Infinity,
  Valid,
  CoordinateNotBelowP,
  IdRepeated,
  IdZero,
  InfinityNotZero,
  InfinityWithSign,
  IsInfinity,
  MessageRepeated,
  NotCompressed,
  NotInSubgroup,
  NotOnCurve,
  NotVerified,
}

impl Outcome {
  /// The error that stands for the refusal, `None` when accepted.
  pub(crate) fn fault(self) -> Option<Error> {
    match self {
      Self::Point | Self::Infinity | Self::Valid => None,
      Self::CoordinateNotBelowP => Some(Error::CoordinateNotBelowModulus),
      Self::IdRepeated => Some(Error::DuplicateShareId),
      Self::IdZero => Some(Error::ZeroShareId),
      Self::InfinityNotZero => Some(Error::InfinityNotZero),
      Self::InfinityWithSign => Some(Error::InfinityWithSign),
      Self::IsInfinity => Some(Error::PointAtInfinity),
      Self::MessageRepeated => Some(Error::DuplicateMessage),
      Self::NotCompressed => Some(Error::NotCompressed),
      Self::NotInSubgroup => Some(Error::NotInSubgroup),
      Self::NotOnCurve => Some(Error::NotOnCurve),
      Self::NotVerified => Some(Error::VerifyFailed),
    }
  }

  /// Whether `result` is this outcome.
  pub(crate) fn matches<T>(self, result: &Result<T, Error>) -> bool {
    result.as_ref().err().copied() == self.fault()
  }

  /// Whether a read gives this outcome. A malformed infinity may carry both
  /// infinity faults, and either one is a match.
  pub(crate) fn matches_read<T>(self, result: &Result<T, Error>) -> bool {
    const INFINITY_FAULTS: [Error; 2] = [Error::InfinityNotZero, Error::InfinityWithSign];
    match (result, self.fault()) {
      (Err(found), Some(expected)) if INFINITY_FAULTS.contains(&expected) => INFINITY_FAULTS.contains(found),
      _ => self.matches(result),
    }
  }
}

/// An output point, or the reason the reference implementation refuses.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum PointOutcome {
  Refused(Outcome),
  Point(String),
}

/// One encoding and what reading it gives.
#[derive(Debug, Deserialize)]
pub(crate) struct ReadVector {
  #[serde(rename = "in")]
  pub(crate) input: String,
  pub(crate) out: Outcome,
}

/// One key, message and signature and whether they verify.
#[derive(Debug, Deserialize)]
pub(crate) struct VerifyVector {
  pub(crate) pk: String,
  pub(crate) msg: String,
  pub(crate) sig: String,
  pub(crate) out: Outcome,
}

/// Keys that signed one message, a signature and whether they verify.
#[derive(Debug, Deserialize)]
pub(crate) struct SameVector {
  pub(crate) pks: Vec<String>,
  pub(crate) msg: String,
  pub(crate) sig: String,
  pub(crate) out: Outcome,
}

/// Keys that each signed their own message, a signature and whether they
/// verify.
#[derive(Debug, Deserialize)]
pub(crate) struct DistinctVector {
  pub(crate) pks: Vec<String>,
  pub(crate) msgs: Vec<String>,
  pub(crate) sig: String,
  pub(crate) out: Outcome,
}

/// One key, its `m_pop` and a proof and whether they verify.
#[derive(Debug, Deserialize)]
pub(crate) struct PossessionVector {
  pub(crate) pk: String,
  pub(crate) m_pop: String,
  pub(crate) proof: String,
  pub(crate) out: Outcome,
}

/// A verification vector, an id and the public key share.
#[derive(Debug, Deserialize)]
pub(crate) struct ShareVector {
  pub(crate) vvec: Vec<String>,
  pub(crate) id: String,
  pub(crate) out: PointOutcome,
}

/// Signature shares at their ids and what recovery gives.
#[derive(Debug, Deserialize)]
pub(crate) struct RecoverVector {
  pub(crate) ids: Vec<String>,
  pub(crate) sigs: Vec<String>,
  pub(crate) out: PointOutcome,
}

/// A message and the encoding of its point.
#[derive(Debug, Deserialize)]
pub(crate) struct HashVector {
  pub(crate) msg: String,
  pub(crate) out: String,
}

/// A point of the twist outside G2 and its sum with the generator.
#[derive(Debug, Deserialize)]
pub(crate) struct SignVector {
  #[serde(rename = "in")]
  pub(crate) input: String,
  pub(crate) sum: String,
}

/// Copies hex into a representation, which must fit it exactly.
pub(crate) fn repr_from_hex<R: AsMut<[u8]> + Default>(hex: &str) -> R {
  let bytes = vec_from_hex(hex);
  let mut repr = R::default();
  repr.as_mut().copy_from_slice(&bytes);
  repr
}

/// A share id read as a big-endian number, reduced modulo `r`.
pub(crate) fn share_id<P: Bls24Params>(hex: &str) -> P::Fr {
  P::Fr::from_be_bytes_reduced(&vec_from_hex(hex))
}

pub(crate) fn read_pk<P: Bls24Params>(hex: &str) -> Result<PublicKey<P>, Error> {
  PublicKey::from_bytes(&repr_from_hex(hex))
}

pub(crate) fn read_sig<P: Bls24Params>(hex: &str) -> Result<Signature<P>, Error> {
  Signature::from_bytes(&repr_from_hex(hex))
}

/// Reads every key, stopping at the first that does not decode.
pub(crate) fn read_pks<P: Bls24Params>(hexes: &[String]) -> Result<Vec<PublicKey<P>>, Error> {
  hexes.iter().map(|hex| read_pk(hex)).collect()
}
