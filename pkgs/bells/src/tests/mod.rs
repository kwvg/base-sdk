//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Corpus readers and the laws every curve of the family is held to.

#[expect(clippy::op_ref, reason = "the reference operators are under test")]
pub(crate) mod family;

use crate::error::Error;
use crate::params::{BaseField, Bls24Params, ScalarField};
use crate::prelude::*;
use crate::scheme::{PublicKey, Signature};

use dash_dev::{vec_from_hex, Corpus};
use ff::Field;
use serde::Deserialize;

/// Opens `corpus/<name>.json5` of this crate.
pub(crate) fn corpus(name: &str) -> Corpus {
  Corpus::open(env!("CARGO_MANIFEST_DIR"), name)
}

/// The reference implementation's outcome for one vector.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq)]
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
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
#[serde(untagged)]
pub(crate) enum PointOutcome {
  Refused(Outcome),
  Point(String),
}

/// One encoding and what reading it gives.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct ReadVector {
  #[serde(rename = "in")]
  pub(crate) input: String,
  pub(crate) out: Outcome,
}

/// One key, message and signature and whether they verify.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct VerifyVector {
  pub(crate) pk: String,
  pub(crate) msg: String,
  pub(crate) sig: String,
  pub(crate) out: Outcome,
}

/// Keys that signed one message, a signature and whether they verify.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct SameVector {
  pub(crate) pks: Vec<String>,
  pub(crate) msg: String,
  pub(crate) sig: String,
  pub(crate) out: Outcome,
}

/// Keys that each signed their own message, a signature and whether they
/// verify.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct DistinctVector {
  pub(crate) pks: Vec<String>,
  pub(crate) msgs: Vec<String>,
  pub(crate) sig: String,
  pub(crate) out: Outcome,
}

/// One key, its `m_pop` and a proof and whether they verify.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct PossessionVector {
  pub(crate) pk: String,
  pub(crate) m_pop: String,
  pub(crate) proof: String,
  pub(crate) out: Outcome,
}

/// A verification vector, an id and the public key share.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct ShareVector {
  pub(crate) vvec: Vec<String>,
  pub(crate) id: String,
  pub(crate) out: PointOutcome,
}

/// Signature shares at their ids and what recovery gives.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct RecoverVector {
  pub(crate) ids: Vec<String>,
  pub(crate) sigs: Vec<String>,
  pub(crate) out: PointOutcome,
}

/// A message and the encoding of its point.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct HashVector {
  pub(crate) msg: String,
  pub(crate) out: String,
}

/// A point of the twist outside G2 and its sum with the generator.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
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

/// A multiple of the generators in another implementation.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct MulVector {
  pub(crate) k: String,
  pub(crate) g1: [String; 2],
  pub(crate) g2: [[String; 4]; 2],
}

/// The trace of a pairing in kamel78, and of its cube.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
pub(crate) struct TraceVector {
  pub(crate) a: u64,
  pub(crate) b: u64,
  pub(crate) trace: String,
  pub(crate) trace_cube: String,
}

/// An element of the base field from hex of any length.
pub(crate) fn fp_from_hex<P: Bls24Params>(hex: &str) -> P::Fp {
  let padded = if hex.len() % 2 == 1 {
    format!("0{hex}")
  } else {
    String::from(hex)
  };
  P::Fp::from_be_bytes_reduced(&vec_from_hex(&padded))
}

/// A scalar from hex of any length.
pub(crate) fn fr_from_hex<P: Bls24Params>(hex: &str) -> P::Fr {
  let padded = if hex.len() % 2 == 1 {
    format!("0{hex}")
  } else {
    String::from(hex)
  };
  P::Fr::from_be_bytes_reduced(&vec_from_hex(&padded))
}

/// The points another implementation takes as generators, its multiples by 1.
///
/// They must be points of G1 and G2, though another implementation may pick
/// other ones than this crate.
pub(crate) fn their_generators<P: Bls24Params>(vectors: &[MulVector]) -> (crate::group::G1<P>, crate::group::G2<P>) {
  use crate::curve::Projective;
  use crate::encoding::EncodedCurve;
  use crate::tower::Fp4;
  let v = vectors.iter().find(|v| v.k == "1").unwrap();
  let fp4 = |c: &[String; 4]| Fp4::<P>::from_coefficients(c.each_ref().map(|h| fp_from_hex::<P>(h)));
  let g1 = Projective::from_affine(fp_from_hex::<P>(&v.g1[0]), fp_from_hex::<P>(&v.g1[1]));
  let g2 = Projective::from_affine(fp4(&v.g2[0]), fp4(&v.g2[1]));
  assert!(bool::from(g1.is_on_curve()) && crate::group::G1Curve::<P>::is_torsion_free(&g1));
  assert!(bool::from(g2.is_on_curve()) && crate::group::G2Curve::<P>::is_torsion_free(&g2));
  (crate::group::G1(g1), crate::group::G2(g2))
}

/// Compares multiples of another implementation's generators with its own.
pub(crate) fn check_multiples<P: Bls24Params>(vectors: &[MulVector])
where
  crate::group::G1<P>: group::Group<Scalar = P::Fr>,
  crate::group::G2<P>: group::Group<Scalar = P::Fr>,
{
  use crate::tower::Fp4;
  let (g1, g2) = their_generators::<P>(vectors);
  for v in vectors {
    let k = fr_from_hex::<P>(&v.k);
    let p1 = (g1 * k).0.affine().unwrap();
    assert_eq!(
      (p1.x, p1.y),
      (fp_from_hex::<P>(&v.g1[0]), fp_from_hex::<P>(&v.g1[1])),
      "{v:?}"
    );
    let p2 = (g2 * k).0.affine().unwrap();
    let fp4 = |c: &[String; 4]| Fp4::<P>::from_coefficients(c.each_ref().map(|h| fp_from_hex::<P>(h)));
    assert_eq!((p2.x, p2.y), (fp4(&v.g2[0]), fp4(&v.g2[1])), "{v:?}");
  }
}

/// Compares the trace of pairings with kamel78's, which picks no tower.
///
/// The pairings are of multiples of kamel78's generators. Both crates raise
/// to three times `(p^24 - 1) / r`, so the traces agree, and the trace of the
/// cube tells a pairing that raises to `(p^24 - 1) / r` apart.
pub(crate) fn check_traces<P: Bls24Params>(generators: &[MulVector], vectors: &[TraceVector])
where
  crate::group::G1<P>: group::Group<Scalar = P::Fr>,
  crate::group::G2<P>: group::Group<Scalar = P::Fr>,
{
  let (g1, g2) = their_generators::<P>(generators);
  let trace = |e: crate::tower::Fp24<P>| {
    let mut sum = P::Fp::ZERO;
    let mut conjugate = e;
    for _ in 0..24 {
      sum += conjugate.c0.c0.c0.c0;
      conjugate = conjugate.frobenius();
    }
    sum
  };
  for v in vectors {
    let ours = trace(crate::pairing::pairing(
      &(g1 * P::Fr::from(v.a)),
      &(g2 * P::Fr::from(v.b)),
    ));
    assert_eq!(ours, fp_from_hex::<P>(&v.trace), "{v:?}");
    assert_ne!(ours, fp_from_hex::<P>(&v.trace_cube), "{v:?}");
  }
}
