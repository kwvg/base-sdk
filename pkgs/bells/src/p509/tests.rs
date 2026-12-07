//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 against the family's laws and the reference implementation's
//! vectors.

use super::Params;
use crate::group::{G1, G2};
use crate::h2c::hash_to_g1;
use crate::prelude::*;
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
fn laws_of_the_family(#[case] law: fn()) {
  law();
}

#[rstest]
fn corpus_read() {
  let corpus = corpus("bls24_509_read");
  for v in corpus.vectors::<ReadVector>("sig") {
    let read = Signature::<Params>::from_bytes(&repr_from_hex(&v.input));
    assert!(v.out.matches_read(&read), "{v:?}: {read:?}");
    if let Ok(sig) = read {
      assert_eq!(sig.as_point().is_infinity(), v.out == Outcome::Infinity);
      assert_eq!(sig.to_bytes().0.to_vec(), vec_from_hex(&v.input));
    }
  }
  for v in corpus.vectors::<ReadVector>("pk") {
    let read = PublicKey::<Params>::from_bytes(&repr_from_hex(&v.input));
    assert!(v.out.matches_read(&read), "{v:?}: {read:?}");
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

#[rstest]
fn corpus_verify() {
  let corpus = corpus("bls24_509_verify");
  for v in corpus.vectors::<VerifyVector>("verify") {
    let result = read_pk::<Params>(&v.pk).and_then(|pk| pk.verify(&vec_from_hex(&v.msg), &read_sig(&v.sig)?));
    assert!(v.out.matches(&result), "{v:?}: {result:?}");
  }
  for v in corpus.vectors::<PossessionVector>("possession") {
    let result =
      read_pk::<Params>(&v.pk).and_then(|pk| pk.verify_possession(&vec_from_hex(&v.m_pop), &read_sig(&v.proof)?));
    assert!(v.out.matches(&result), "{v:?}: {result:?}");
  }
  for v in corpus.vectors::<SameVector>("same") {
    let result = read_pks::<Params>(&v.pks).and_then(|pks| {
      let refs: Vec<&PublicKey<Params>> = pks.iter().collect();
      read_sig::<Params>(&v.sig)?.fast_aggregate_verify(&vec_from_hex(&v.msg), &refs)
    });
    assert!(v.out.matches(&result), "{v:?}: {result:?}");
  }
  for v in corpus.vectors::<DistinctVector>("distinct") {
    let result = read_pks::<Params>(&v.pks).and_then(|pks| {
      let refs: Vec<&PublicKey<Params>> = pks.iter().collect();
      let msgs: Vec<Vec<u8>> = v.msgs.iter().map(|m| vec_from_hex(m)).collect();
      let msg_refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
      read_sig::<Params>(&v.sig)?.aggregate_verify(&msg_refs, &refs)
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
    match v.out {
      PointOutcome::Refused(out) => assert!(out.matches(&recovered), "{v:?}: {recovered:?}"),
      PointOutcome::Point(ref hex) => assert_eq!(recovered.unwrap(), read_sig(hex).unwrap(), "{v:?}"),
    }
  }
  for v in corpus.vectors::<ShareVector>("pk_share") {
    let master = read_pks::<Params>(&v.vvec).unwrap();
    let refs: Vec<&PublicKey<Params>> = master.iter().collect();
    let share = PublicKey::derive_share(&refs, &share_id::<Params>(&v.id));
    match v.out {
      PointOutcome::Refused(out) => assert!(out.matches(&share), "{v:?}: {share:?}"),
      PointOutcome::Point(ref hex) => assert_eq!(share.unwrap(), read_pk(hex).unwrap(), "{v:?}"),
    }
  }
}

#[rstest]
#[case::sig("sig", <Params as crate::params::Bls24Params>::SIG_DST)]
#[case::pop("pop", <Params as crate::params::Bls24Params>::POP_DST)]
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
