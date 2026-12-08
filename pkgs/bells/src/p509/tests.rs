//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 against the laws of the crate and its own vectors.

use super::{consts, Fp, Fr, Params};
use crate::curve::Projective;
use crate::error::Error;
use crate::field::Element;
use crate::group::{G1, G2};
use crate::h2c::hash_to_g1;
use crate::params::{BaseField, ScalarField};
use crate::prelude::*;
use crate::scheme::{PublicKey, SecretKey, Signature};
use crate::tests::{corpus, encoding, fields, groups, hash, order_be, pairing, repr_from_hex, scheme};
use crate::tower::Fp4;

use dash_dev::{vec_from_hex, Corpus};
use ff::Field;
use group::Group;
use rstest::rstest;
use serde::Deserialize;

#[rstest]
#[case::tower(fields::tower_is_a_field::<Params>)]
#[case::frobenius(fields::frobenius_is_the_power_to_the_prime::<Params>)]
#[case::square_roots(fields::square_roots::<Params>)]
#[case::signs(fields::signs::<Params>)]
#[case::base_field_bytes(fields::base_field_bytes::<Params>)]
#[case::scalar_field(fields::scalar_field::<Params>)]
#[case::subgroup_checks(groups::subgroup_checks::<Params>)]
#[case::psi(groups::psi::<Params>)]
#[case::group_law(groups::group_law::<Params>)]
#[case::group_traits(groups::group_traits::<Params>)]
#[case::vsss_feldman(groups::vsss_feldman::<Params>)]
#[case::encodings(encoding::encodings::<Params>)]
#[case::rfc9380_xmd(hash::rfc9380_xmd)]
#[case::svdw(hash::svdw::<Params>)]
#[case::hash_to_curve(hash::hash_to_curve::<Params>)]
#[case::final_exponent(pairing::final_exponent::<Params>)]
#[case::bilinearity(pairing::bilinearity::<Params>)]
#[case::secret_keys(scheme::secret_keys::<Params>)]
#[case::verify(scheme::verify::<Params>)]
#[case::aggregates(scheme::aggregates::<Params>)]
#[case::threshold(scheme::threshold::<Params>)]
fn laws(#[case] law: fn()) {
  law();
}

/// `p - 1` in hex, as `consts.rs` writes elements and `Debug` prints them.
const P_MINUS_ONE: &str = concat!(
  "155556ffff39ca9bfcedf2b4f9c0ecf6cb8ac8495d187e8c32ea0103e01090bb",
  "626e85bf7c18a0f0cfcb5c6071bad3d2ee63bd076e8d9300a13d118db8bfd2aa",
);

#[rstest]
fn base_field_hex() {
  let minus_one = Fp::from_be_hex(P_MINUS_ONE);
  assert_eq!(minus_one, -Fp::ONE);
  assert_eq!(alloc::format!("{minus_one:?}"), alloc::format!("Fp(0x{P_MINUS_ONE})"));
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
  for v in corpus("keygen_bls24_509").vectors::<KeyGenVector>("keygen") {
    let sk = SecretKey::<Params>::key_gen(&vec_from_hex(&v.ikm), &vec_from_hex(&v.key_info)).unwrap();
    assert_eq!(sk.to_bytes().as_slice(), vec_from_hex(&v.sk), "{v:?}");
    assert_eq!(SecretKey::<Params>::from_bytes(&vec_from_hex(&v.sk)), Ok(sk));
  }
}

fn relic() -> Corpus {
  corpus("oracle_bls24_509_relic")
}

fn scalar(hex: &str) -> Fr {
  Fr::from_be_bytes_reduced(&vec_from_hex(hex))
}

fn public_key(hex: &str) -> PublicKey<Params> {
  PublicKey::from_bytes(&repr_from_hex(hex)).unwrap()
}

fn signature(hex: &str) -> Signature<Params> {
  Signature::from_bytes(&repr_from_hex(hex)).unwrap()
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct HashVector {
  dst: String,
  msg: String,
  out: String,
}

/// hash_to_curve under both ciphersuites against RELIC.
#[rstest]
fn relic_hash() {
  for v in relic().vectors::<HashVector>("hash") {
    let point = hash_to_g1::<Params>(&vec_from_hex(&v.msg), v.dst.as_bytes());
    assert_eq!(Signature(point).to_bytes(), repr_from_hex(&v.out), "{v:?}");
  }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct MultipleVector {
  k: String,
  out: String,
}

/// Multiples of the generators against RELIC.
#[rstest]
fn relic_multiples() {
  let corpus = relic();
  for v in corpus.vectors::<MultipleVector>("mul_g1") {
    let point = G1::<Params>::generator() * scalar(&v.k);
    assert_eq!(Signature(point).to_bytes(), repr_from_hex(&v.out), "{v:?}");
  }
  for v in corpus.vectors::<MultipleVector>("mul_g2") {
    let point = G2::<Params>::generator() * scalar(&v.k);
    assert_eq!(PublicKey(point).to_bytes(), repr_from_hex(&v.out), "{v:?}");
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
  for v in relic().vectors::<SignVector>("sign") {
    let sk = SecretKey::<Params>::from_bytes(&vec_from_hex(&v.sk)).unwrap();
    let msg = vec_from_hex(&v.msg);
    let (pk, sig, pop) = (public_key(&v.pk), signature(&v.sig), signature(&v.pop));
    assert_eq!(sk.public_key(), pk, "{v:?}");
    assert_eq!(sk.sign(&msg), sig, "{v:?}");
    assert_eq!(sk.prove_possession(), pop, "{v:?}");
    assert_eq!(pk.verify(&msg, &sig), Ok(()));
    assert_eq!(pk.verify_possession(&pop), Ok(()));
  }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct AggregateVector {
  pks: Vec<String>,
  msgs: Vec<String>,
  sig: String,
  out: Verified,
}

/// RELIC's verdict on an aggregate signature.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Verified {
  Valid,
  Invalid,
}

/// AggregateVerify, and FastAggregateVerify where one message is signed,
/// against RELIC's pairing products.
#[rstest]
fn relic_aggregates() {
  for v in relic().vectors::<AggregateVector>("aggregate") {
    let pks: Vec<PublicKey<Params>> = v.pks.iter().map(|pk| public_key(pk)).collect();
    let pks: Vec<&PublicKey<Params>> = pks.iter().collect();
    let msgs: Vec<Vec<u8>> = v.msgs.iter().map(|msg| vec_from_hex(msg)).collect();
    let msgs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
    let sig = signature(&v.sig);
    let expected = match v.out {
      Verified::Valid => Ok(()),
      Verified::Invalid => Err(Error::VerifyFailed),
    };
    assert_eq!(sig.aggregate_verify(&msgs, &pks), expected, "{v:?}");
    if msgs.iter().all(|msg| *msg == msgs[0]) {
      assert_eq!(sig.fast_aggregate_verify(msgs[0], &pks), expected, "{v:?}");
    }
  }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct ThresholdVector {
  msg: String,
  ids: Vec<String>,
  master_pks: Vec<String>,
  pk_shares: Vec<String>,
  sig_shares: Vec<String>,
  sig: String,
}

/// Shares of public keys and recovery of signatures against RELIC.
#[rstest]
fn relic_threshold() {
  for v in relic().vectors::<ThresholdVector>("threshold") {
    let master: Vec<PublicKey<Params>> = v.master_pks.iter().map(|pk| public_key(pk)).collect();
    let master: Vec<&PublicKey<Params>> = master.iter().collect();
    let msg = vec_from_hex(&v.msg);
    let mut shares = Vec::new();
    for ((id, pk), sig) in v.ids.iter().zip(&v.pk_shares).zip(&v.sig_shares) {
      let (id, pk, sig) = (scalar(id), public_key(pk), signature(sig));
      assert_eq!(PublicKey::derive_share(&master, &id), Ok(pk), "{v:?}");
      assert_eq!(pk.verify(&msg, &sig), Ok(()));
      shares.push((id, sig));
    }
    assert_eq!(Signature::recover(&shares), Ok(signature(&v.sig)), "{v:?}");
  }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct PairingVector {
  a: String,
  b: String,
  out: Vec<String>,
}

/// The pairing against RELIC's, coefficient by coefficient over the tower.
#[rstest]
fn relic_pairing() {
  for v in relic().vectors::<PairingVector>("pairing") {
    let a = G1::<Params>::generator() * scalar(&v.a);
    let b = G2::<Params>::generator() * scalar(&v.b);
    let coefficients: Vec<Vec<u8>> = pairing::pairing(&a, &b)
      .coefficients()
      .iter()
      .flat_map(|c| c.coefficients())
      .map(|c| {
        let mut bytes = vec![0; consts::BYTES];
        c.write_be_bytes(&mut bytes);
        bytes
      })
      .collect();
    let expected: Vec<Vec<u8>> = v.out.iter().map(|c| vec_from_hex(c)).collect();
    assert_eq!(coefficients, expected, "{v:?}");
  }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct DecodeVector {
  #[serde(rename = "in")]
  input: String,
  out: Decoded,
}

/// RELIC's verdict on a compressed point.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Decoded {
  Valid,
  NotOnCurve,
  NotInSubgroup,
}

impl DecodeVector {
  /// What decoding gives, the input itself when it is a point of the group.
  fn expected<R: AsMut<[u8]> + Default>(&self) -> Result<R, Error> {
    match self.out {
      Decoded::Valid => Ok(repr_from_hex(&self.input)),
      Decoded::NotOnCurve => Err(Error::NotOnCurve),
      Decoded::NotInSubgroup => Err(Error::NotInSubgroup),
    }
  }
}

/// Decoding of compressed points, near the curve's points of small order, and
/// off the curve.
#[rstest]
fn relic_decode() {
  let corpus = relic();
  for v in corpus.vectors::<DecodeVector>("decode_g1") {
    let decoded = Signature::<Params>::from_bytes(&repr_from_hex(&v.input));
    assert_eq!(decoded.map(|sig| sig.to_bytes()), v.expected(), "{v:?}");
  }
  for v in corpus.vectors::<DecodeVector>("decode_g2") {
    let decoded = PublicKey::<Params>::from_bytes(&repr_from_hex(&v.input));
    assert_eq!(decoded.map(|pk| pk.to_bytes()), v.expected(), "{v:?}");
  }
}

fn kamel() -> Corpus {
  corpus("oracle_bls24_509_kamel")
}

fn fp(hex: &str) -> Fp {
  Fp::from_be_bytes(&vec_from_hex(hex)).unwrap()
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct KamelMultiple {
  k: String,
  g1: [String; 2],
  g2: [[String; 4]; 2],
}

fn kamel_fp4(coefficients: &[String; 4]) -> Fp4<Params> {
  Fp4::from_coefficients(coefficients.each_ref().map(|c| fp(c)))
}

/// kamel78's generator of G2, which is not RELIC's, from its multiple by one.
fn kamel_g2(vectors: &[KamelMultiple]) -> G2<Params> {
  let one = vectors.iter().find(|v| scalar(&v.k) == Fr::ONE).unwrap();
  let point = G2(Projective::from_affine(kamel_fp4(&one.g2[0]), kamel_fp4(&one.g2[1])));
  assert!(bool::from(point.0.is_on_curve()) && !bool::from(point.0.is_identity()));
  assert!(bool::from(point.0.mul_vartime_be(&order_be::<Params>()).is_identity()));
  point
}

/// Multiples of the generators against kamel78's, as affine coordinates.
#[rstest]
fn kamel_multiples() {
  let vectors = kamel().vectors::<KamelMultiple>("mul");
  let g2 = kamel_g2(&vectors);
  for v in vectors {
    let k = scalar(&v.k);
    let p1 = (G1::<Params>::generator() * k).0.affine().unwrap();
    assert_eq!([p1.x, p1.y], v.g1.each_ref().map(|c| fp(c)), "{v:?}");
    let p2 = (g2 * k).0.affine().unwrap();
    assert_eq!([p2.x, p2.y], v.g2.each_ref().map(kamel_fp4), "{v:?}");
  }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
struct KamelPairing {
  a: String,
  b: String,
  trace: String,
}

/// The pairing against kamel78's, by its trace over the base field.
#[rstest]
fn kamel_pairing() {
  let corpus = kamel();
  let g2 = kamel_g2(&corpus.vectors::<KamelMultiple>("mul"));
  for v in corpus.vectors::<KamelPairing>("pair") {
    let a = G1::<Params>::generator() * scalar(&v.a);
    let mut e = pairing::pairing(&a, &(g2 * scalar(&v.b)));
    let mut trace = Fp::ZERO;
    for _ in 0..24 {
      trace = trace + e.coefficients()[0].coefficients()[0];
      e = e.frobenius();
    }
    assert_eq!(trace, fp(&v.trace), "{v:?}");
  }
}
