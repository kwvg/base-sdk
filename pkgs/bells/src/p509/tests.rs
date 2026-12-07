//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 against the family's laws and the reference implementation's
//! vectors.

use super::Params;
use crate::error::Error;
use crate::group::{G1, G2};
use crate::h2c::hash_to_g1;
use crate::params::Bls24Params;
use crate::prelude::*;
use crate::scheme::core_aggregate_verify;
use crate::scheme::{PublicKey, Signature};
use crate::tests::family;
use crate::tests::{
  corpus, read_pk, read_pks, read_sig, repr_from_hex, share_id, DistinctVector, HashVector, Outcome, PointOutcome,
  PossessionVector, ReadVector, RecoverVector, SameVector, ShareVector, SignVector, VerifyVector,
};

use dash_dev::vec_from_hex;
use rstest::rstest;

#[rstest]
#[case::tower(family::tower_is_a_field::<Params>)]
#[case::frobenius(family::frobenius_is_the_power_to_the_prime::<Params>)]
#[case::square_roots(family::square_roots::<Params>)]
#[case::groups(family::groups_have_order_r::<Params>)]
#[case::psi(family::psi_satisfies_its_equation::<Params>)]
#[case::group_law(family::group_law::<Params>)]
#[case::pairing(family::pairing_is_bilinear::<Params>)]
#[case::encodings(family::encodings_round_trip::<Params>)]
#[case::scheme(family::scheme_round_trips::<Params>)]
#[case::scalars(family::scalar_field_constants::<Params>)]
#[case::vsss(family::vsss_feldman::<Params>)]
#[case::group_operators(family::group_operators::<Params>)]
#[case::field_operators(family::field_operators::<Params>)]
#[case::refusals(family::scheme_refusals::<Params>)]
fn laws_of_the_family(#[case] law: fn()) {
  law();
}

/// Whether this crate refuses the sign bit on an ordinate of zero where the
/// reference implementation reads the point and finds it outside the group.
fn zero_with_sign<T>(v: &ReadVector, read: &Result<T, Error>) -> bool {
  v.out == Outcome::NotInSubgroup && matches!(read, Err(Error::ZeroWithSign))
}

#[rstest]
fn corpus_read() {
  let corpus = corpus("bls24_509_read");
  for v in corpus.vectors::<ReadVector>("sig") {
    let read = Signature::<Params>::from_bytes(&repr_from_hex(&v.input));
    assert!(
      v.out.matches_read(&read) || zero_with_sign(&v, &read),
      "{v:?}: {read:?}"
    );
    if let Ok(sig) = read {
      assert_eq!(sig.as_point().is_infinity(), v.out == Outcome::Infinity);
      assert_eq!(sig.to_bytes().0.to_vec(), vec_from_hex(&v.input));
    }
  }
  for v in corpus.vectors::<ReadVector>("pk") {
    let read = PublicKey::<Params>::from_bytes(&repr_from_hex(&v.input));
    assert!(
      v.out.matches_read(&read) || zero_with_sign(&v, &read),
      "{v:?}: {read:?}"
    );
    if let Ok(pk) = read {
      assert_eq!(pk.as_point().is_infinity(), v.out == Outcome::Infinity);
      assert_eq!(pk.to_bytes().0.to_vec(), vec_from_hex(&v.input));
    }
  }
  for v in corpus.vectors::<SignVector>("pk_sign") {
    let point = G2::<Params>::decode_unchecked(&repr_from_hex(&v.input)).unwrap();
    assert!(G2::<Params>::decode(&repr_from_hex(&v.input)).is_err());
    assert_eq!(point.encode().0.to_vec(), vec_from_hex(&v.input));
    let sum = point + G2::base_point();
    assert_eq!(sum.encode().0.to_vec(), vec_from_hex(&v.sum), "{v:?}");
  }
}

/// The tag the reference implementation signed its vectors under, that of
/// the draft's basic scheme. This crate signs under the PoP scheme's tag.
const REFERENCE_SIG_DST: &[u8] = b"BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_NUL_";

/// AggregateVerify of the draft's basic scheme, section 3.1.1, which the
/// reference implementation's distinct-message vectors follow.
fn basic_aggregate_verify(
  sig: &Signature<Params>,
  messages: &[&[u8]],
  pks: &[&PublicKey<Params>],
) -> Result<(), Error> {
  if pks.len() != messages.len() {
    return Err(Error::CountMismatch);
  }
  let mut sorted = messages.to_vec();
  sorted.sort_unstable();
  if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
    return Err(Error::DuplicateMessage);
  }
  let pairs: Vec<_> = pks
    .iter()
    .map(|pk| pk.as_point())
    .zip(messages.iter().copied())
    .collect();
  core_aggregate_verify(sig.as_point(), &pairs, REFERENCE_SIG_DST)
}

#[rstest]
fn corpus_verify() {
  let corpus = corpus("bls24_509_verify");
  for v in corpus.vectors::<VerifyVector>("verify") {
    let result = read_pk::<Params>(&v.pk).and_then(|pk| {
      let msg = vec_from_hex(&v.msg);
      core_aggregate_verify(
        read_sig::<Params>(&v.sig)?.as_point(),
        &[(pk.as_point(), &msg)],
        REFERENCE_SIG_DST,
      )
    });
    assert!(v.out.matches(&result), "{v:?}: {result:?}");
  }
  for v in corpus.vectors::<PossessionVector>("possession") {
    let result = read_pk::<Params>(&v.pk).and_then(|pk| {
      let m_pop = vec_from_hex(&v.m_pop);
      core_aggregate_verify(
        read_sig::<Params>(&v.proof)?.as_point(),
        &[(pk.as_point(), &m_pop)],
        Params::POP_DST,
      )
    });
    assert!(v.out.matches(&result), "{v:?}: {result:?}");
  }
  for v in corpus.vectors::<SameVector>("same") {
    let result = read_pks::<Params>(&v.pks).and_then(|pks| {
      let refs: Vec<&PublicKey<Params>> = pks.iter().collect();
      if refs.iter().any(|pk| !pk.is_valid()) {
        return Err(Error::PointAtInfinity);
      }
      let sum = PublicKey::aggregate(&refs)?;
      let msg = vec_from_hex(&v.msg);
      core_aggregate_verify(
        read_sig::<Params>(&v.sig)?.as_point(),
        &[(sum.as_point(), &msg)],
        REFERENCE_SIG_DST,
      )
    });
    assert!(v.out.matches(&result), "{v:?}: {result:?}");
  }
  for v in corpus.vectors::<DistinctVector>("distinct") {
    let result = read_pks::<Params>(&v.pks).and_then(|pks| {
      let refs: Vec<&PublicKey<Params>> = pks.iter().collect();
      let msgs: Vec<Vec<u8>> = v.msgs.iter().map(|m| vec_from_hex(m)).collect();
      let msg_refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
      basic_aggregate_verify(&read_sig::<Params>(&v.sig)?, &msg_refs, &refs)
    });
    assert!(v.out.matches(&result), "{v:?}: {result:?}");
  }
}

#[rstest]
fn corpus_threshold() {
  let corpus = corpus("bls24_509_threshold");
  for v in corpus.vectors::<RecoverVector>("recover") {
    let shares: Vec<_> = v
      .ids
      .iter()
      .zip(&v.sigs)
      .map(|(id, sig)| (share_id::<Params>(id), read_sig::<Params>(sig).unwrap()))
      .collect();
    let recovered = Signature::recover(&shares);
    // The reference implementation recovers from one share, which this crate
    // refuses as BLS12-381's threshold code does.
    if shares.len() < 2 {
      assert_eq!(recovered, Err(Error::InsufficientShares), "{v:?}");
      continue;
    }
    match v.out {
      PointOutcome::Refused(out) => assert!(out.matches(&recovered), "{v:?}: {recovered:?}"),
      PointOutcome::Point(ref hex) => assert_eq!(recovered.unwrap(), read_sig(hex).unwrap(), "{v:?}"),
    }
  }
  for v in corpus.vectors::<ShareVector>("pk_share") {
    let master = read_pks::<Params>(&v.vvec).unwrap();
    let refs: Vec<&PublicKey<Params>> = master.iter().collect();
    let share = PublicKey::derive_share(&refs, &share_id::<Params>(&v.id));
    // The reference implementation evaluates one coefficient, which this crate
    // refuses as BLS12-381's threshold code does.
    if refs.len() < 2 {
      assert_eq!(share, Err(Error::InsufficientShares), "{v:?}");
      continue;
    }
    match v.out {
      PointOutcome::Refused(out) => assert!(out.matches(&share), "{v:?}: {share:?}"),
      PointOutcome::Point(ref hex) => assert_eq!(share.unwrap(), read_pk(hex).unwrap(), "{v:?}"),
    }
  }
}

#[rstest]
#[case::sig("sig", REFERENCE_SIG_DST)]
#[case::pop("pop", Params::POP_DST)]
fn corpus_hash(#[case] section: &str, #[case] dst: &[u8]) {
  for v in corpus("bls24_509_hash").vectors::<HashVector>(section) {
    let point: G1<Params> = hash_to_g1::<Params>(&vec_from_hex(&v.msg), dst);
    assert_eq!(point.encode().0.to_vec(), vec_from_hex(&v.out), "{v:?}");
  }
}

#[rstest]
fn oracle_kamel() {
  let corpus = crate::tests::corpus("oracle_bls24_509_kamel");
  crate::tests::check_multiples::<Params>(&corpus.vectors("mul"));
  crate::tests::check_traces::<Params>(&corpus.vectors("mul"), &corpus.vectors("pair"));
}
