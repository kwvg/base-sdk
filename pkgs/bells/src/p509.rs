//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509.

use crate::field;
use crate::params::{BaseField, Bls24Params, Twist};
use crate::util::Repr;

use crypto_bigint::{U448, U512};

/// The base field, of a prime of 509 bits.
pub type Fp = field::Fp<Params, { U512::LIMBS }>;

/// The scalar field, of an order of 409 bits.
pub type Fr = field::Fr<Params, { U448::LIMBS }, 52>;

/// The definition of BLS24-509.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Params;

impl crate::sealed::Sealed for Params {}

impl Bls24Params for Params {
  type Fp = Fp;
  type Fr = Fr;
  type G1Repr = Repr<{ Fp::BYTES }>;
  type G2Repr = Repr<{ 4 * Fp::BYTES }>;

  /// `u = -2^51 - 2^28 + 2^11 - 1`
  ///
  /// # References
  ///
  /// - Table 4, "Attractive Subfamilies of BLS Curves for Implementing
  ///   High-Security Pairings", IACR ePrint 2011/465
  ///   <https://eprint.iacr.org/2011/465>
  ///
  ///   > -1 + 2^11 - 2^28 - 2^51 | 4 | 509 | 409 | 205
  const SEED: i64 = -0x800000ffff801;

  /// The least generator.
  const SCALAR_GENERATOR: u32 = 11;

  /// `b` and the twist of the seeds `7 mod 72`.
  ///
  /// # References
  ///
  /// - Table 1, "Attractive Subfamilies of BLS Curves for Implementing
  ///   High-Security Pairings", IACR ePrint 2011/465
  ///   <https://eprint.iacr.org/2011/465>
  const B: i64 = 1;
  const TWIST: Twist = Twist::D;

  /// # References
  ///
  /// - `B24_P509_X` and `B24_P509_Y` of RELIC <https://github.com/relic-toolkit/relic/blob/97db921b/src/ep/relic_ep_param.c#L596-L597>
  const G1_GENERATOR: [Fp; 2] = [
    Fp::from_be_hex("118f08cec4c82dcaa9c240b50ec60aaff53da181abb24f4f1bb96c09c696da1ffb1794746cf9a0582e5ed2ecb5689c3d57a6140ee29d099619c455279c82e2d3"),
    Fp::from_be_hex("086b48a4539e514dbd0754cfe03ddd7a76f9b894af4f84f523d34d14880e62b69e0bf48700be85cf53e15ba009df292e06f4512eb44eb6d3c8be9388e23bed96"),
  ];

  /// # References
  ///
  /// - `B24_P509_X0` to `B24_P509_Y3` of RELIC <https://github.com/relic-toolkit/relic/blob/97db921b/src/epx/relic_ep4_curve.c#L166-L173>
  const G2_GENERATOR: [[Fp; 4]; 2] = [[
    Fp::from_be_hex("0927879267500f31e123685dfe56521992d6d0eede96f7efa385466503c9ac6bb88ba1fa43b53e8b98e9e7834feb83e1854ef3dc869fc9d41939ff7a1a3b90bb"),
    Fp::from_be_hex("11382fdd19d128c8c8c5cee368ef3897d40035d21bc430b57262479dc3ea06277c7680ace462dc3780e9140845d431e550106f15748785d7796a1063cff2ca7f"),
    Fp::from_be_hex("122dbc587bbf831b166c137a1d87a5b3236f3a14022bbf90ca7ed890d3fd516e5b5196c7cbb4d77f10ceb26e17a6c9b6bb259bdb5dccf3a5c4bd8cda65154e75"),
    Fp::from_be_hex("0eff036115647bc93867f07af4b118021e1a6f14b13133571643b1066e1528811644e97e22cc6b9da44b6bba7d573230e4744d30aa22dd5c826606f4770590b2"),
  ], [
    Fp::from_be_hex("083eec575faaca96314a20b6f0304968ddb92c3e2547797b366a74c633c9d35bc52ca825cb1f026e5ea2f022db7d391cf0eeebde10be091bb957691d86fcf59c"),
    Fp::from_be_hex("0e2d3654331c73f199d85b944aba15483c7af9777aa75eb71883281ccb50b06c87cdb93717be728509dbc323191747996d4373e80c9a86e84bd094d3f07a6222"),
    Fp::from_be_hex("02524e0f4325868a6ddca6ad2bbab86de591215578610d034c30474ed2ef75c8a24b6c1fa06796bff421ffbb99039ac007977b29c657836fe0560a5377ffbf9f"),
    Fp::from_be_hex("0ea98163611e033550f5221eecc454cb6ad046bd547c25d4b75ada44137c794b8a9b2f2d908c573ea3568fc3467c28960fab660e49df297363f3dca0c7e1d77b"),
  ]];

  type ExpandHash = sha2::Sha384;
  const SECURITY_BITS: usize = 192;
  const SIG_DST: &'static [u8] = b"BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_";
  const POP_DST: &'static [u8] = b"BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_";

  type KeyHash = sha2::Sha512;
}

crate::macros::impl_group_traits!(Params);

/// A point of G1 of BLS24-509.
pub type B24509G1 = crate::group::G1<Params>;
/// A point of G2 of BLS24-509.
pub type B24509G2 = crate::group::G2<Params>;
/// A scalar of BLS24-509.
pub type B24509Scalar = Fr;
/// A BLS24-509 secret key.
pub type B24509SecretKey = crate::scheme::SecretKey<Params>;
/// A BLS24-509 public key, a point of G2.
pub type B24509PublicKey = crate::scheme::PublicKey<Params>;
/// A BLS24-509 signature, a point of G1.
pub type B24509Signature = crate::scheme::Signature<Params>;
/// The bytes of a BLS24-509 public key.
pub type B24509PkBytes = <Params as Bls24Params>::G2Repr;
/// The bytes of a BLS24-509 signature.
pub type B24509SigBytes = <Params as Bls24Params>::G1Repr;

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::error::Error;
  use crate::field::Element;
  use crate::group::{G1, G2};
  use crate::h2c::hash_to_g1;
  use crate::params::ScalarField;
  use crate::prelude::*;
  use crate::scheme::{PublicKey, SecretKey, Signature};
  use crate::tests::{be_words, exact_div, kamel_fp4, kamel_g2, order_be, pairing, wide, KamelMultiple};
  use crate::tower::{Fp24, Fp4};

  use crypto_bigint::U4096;
  use dash_dev::{arr_from_hex, vec_from_hex, Corpus};
  use ff::Field;
  use group::Group;
  use rstest::rstest;
  use serde::Deserialize;

  /// The prime factors of `r - 1` and their multiplicities.
  const ORDER_FACTORS: [(u64, u32); 16] = [
    (2, 13),
    (3, 1),
    (5, 2),
    (7, 4),
    (13, 1),
    (17, 4),
    (257, 1),
    (281, 1),
    (2447, 1),
    (5179, 1),
    (6637, 4),
    (29614111, 1),
    (2851090819, 4),
    (4278255871, 1),
    (2077629939029, 1),
    (13362009918529, 1),
  ];

  /// The factors are primes whose product is `r - 1`. `GENERATOR` has order
  /// `r - 1` and no lesser number has, which by Lucas's test proves `r` prime.
  #[rstest]
  fn generator_of_the_scalars() {
    let order_less_one = wide(&order_be::<Params>()) - U4096::ONE;
    let product = ORDER_FACTORS
      .iter()
      .flat_map(|(q, e)| (0..*e).map(|_| U4096::from(*q)))
      .fold(U4096::ONE, |product, q| product * q);
    assert_eq!(product, order_less_one);
    for (q, _) in ORDER_FACTORS {
      assert!((2..).take_while(|d| d * d <= q).all(|d| q % d != 0), "{q}");
    }

    let words = |value: U4096| be_words(value.to_be_bytes().as_ref());
    let parts: Vec<Vec<u64>> = ORDER_FACTORS
      .iter()
      .map(|(q, _)| words(exact_div(order_less_one, U4096::from(*q))))
      .collect();
    let is_generator = |g: u32| {
      let g = Fr::from(u64::from(g));
      g.pow_vartime(words(order_less_one)) == Fr::ONE && parts.iter().all(|part| g.pow_vartime(part) != Fr::ONE)
    };
    assert!(is_generator(Params::SCALAR_GENERATOR));
    assert!((2..Params::SCALAR_GENERATOR).all(|g| !is_generator(g)));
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
    for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_relic").vectors::<HashVector>("hash") {
      let point = hash_to_g1::<Params>(&vec_from_hex(&v.msg), v.dst.as_bytes());
      assert_eq!(Signature(point).to_bytes(), Repr(arr_from_hex(&v.out)), "{v:?}");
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
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_relic");
    for v in corpus.vectors::<MultipleVector>("mul_g1") {
      let point = G1::<Params>::generator() * Fr::from_be_bytes_reduced(&vec_from_hex(&v.k));
      assert_eq!(Signature(point).to_bytes(), Repr(arr_from_hex(&v.out)), "{v:?}");
    }
    for v in corpus.vectors::<MultipleVector>("mul_g2") {
      let point = G2::<Params>::generator() * Fr::from_be_bytes_reduced(&vec_from_hex(&v.k));
      assert_eq!(PublicKey(point).to_bytes(), Repr(arr_from_hex(&v.out)), "{v:?}");
    }
  }

  /// Multiples of the generators against kamel78's, as affine coordinates.
  #[rstest]
  fn kamel_multiples() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_kamel");
    let vectors = corpus.vectors::<KamelMultiple>("mul");
    let g2 = kamel_g2(&vectors);
    for v in vectors {
      let k = Fr::from_be_bytes_reduced(&vec_from_hex(&v.k));
      let p1 = (G1::<Params>::generator() * k).0.affine().unwrap();
      assert_eq!(
        [p1.x, p1.y],
        v.g1.each_ref().map(|c| Fp::from_be_bytes(&vec_from_hex(c)).unwrap()),
        "{v:?}"
      );
      let p2 = (g2 * k).0.affine().unwrap();
      assert_eq!([p2.x, p2.y], v.g2.each_ref().map(kamel_fp4), "{v:?}");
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
    fn expected<const N: usize>(&self) -> Result<Repr<N>, Error> {
      match self.out {
        Decoded::Valid => Ok(Repr(arr_from_hex(&self.input))),
        Decoded::NotOnCurve => Err(Error::NotOnCurve),
        Decoded::NotInSubgroup => Err(Error::NotInSubgroup),
      }
    }
  }

  /// Decoding of compressed points, near the curve's points of small order, and
  /// off the curve.
  #[rstest]
  fn relic_decode() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_relic");
    for v in corpus.vectors::<DecodeVector>("decode_g1") {
      let decoded = Signature::<Params>::from_bytes(&Repr(arr_from_hex(&v.input)));
      assert_eq!(decoded.map(|sig| sig.to_bytes()), v.expected(), "{v:?}");
    }
    for v in corpus.vectors::<DecodeVector>("decode_g2") {
      let decoded = PublicKey::<Params>::from_bytes(&Repr(arr_from_hex(&v.input)));
      assert_eq!(decoded.map(|pk| pk.to_bytes()), v.expected(), "{v:?}");
    }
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
    for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), "keygen_bls24_509").vectors::<KeyGenVector>("keygen") {
      let sk = SecretKey::<Params>::key_gen(&vec_from_hex(&v.ikm), &vec_from_hex(&v.key_info)).unwrap();
      assert_eq!(sk.to_bytes().as_slice(), vec_from_hex(&v.sk), "{v:?}");
      assert_eq!(SecretKey::<Params>::from_bytes(&vec_from_hex(&v.sk)), Ok(sk));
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
    for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_relic").vectors::<SignVector>("sign") {
      let sk = SecretKey::<Params>::from_bytes(&vec_from_hex(&v.sk)).unwrap();
      let msg = vec_from_hex(&v.msg);
      let pk = PublicKey::from_bytes(&Repr(arr_from_hex(&v.pk))).unwrap();
      let sig = Signature::from_bytes(&Repr(arr_from_hex(&v.sig))).unwrap();
      let pop = Signature::from_bytes(&Repr(arr_from_hex(&v.pop))).unwrap();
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
    for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_relic").vectors::<AggregateVector>("aggregate")
    {
      let pks: Vec<PublicKey<Params>> = v
        .pks
        .iter()
        .map(|pk| PublicKey::from_bytes(&Repr(arr_from_hex(pk))).unwrap())
        .collect();
      let pks: Vec<&PublicKey<Params>> = pks.iter().collect();
      let msgs: Vec<Vec<u8>> = v.msgs.iter().map(|msg| vec_from_hex(msg)).collect();
      let msgs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
      let sig = Signature::from_bytes(&Repr(arr_from_hex(&v.sig))).unwrap();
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
    for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_relic").vectors::<ThresholdVector>("threshold")
    {
      let master: Vec<PublicKey<Params>> = v
        .master_pks
        .iter()
        .map(|pk| PublicKey::from_bytes(&Repr(arr_from_hex(pk))).unwrap())
        .collect();
      let master: Vec<&PublicKey<Params>> = master.iter().collect();
      let msg = vec_from_hex(&v.msg);
      let mut shares = Vec::new();
      for ((id, pk), sig) in v.ids.iter().zip(&v.pk_shares).zip(&v.sig_shares) {
        let id = Fr::from_be_bytes_reduced(&vec_from_hex(id));
        let pk = PublicKey::from_bytes(&Repr(arr_from_hex(pk))).unwrap();
        let sig = Signature::from_bytes(&Repr(arr_from_hex(sig))).unwrap();
        assert_eq!(PublicKey::derive_share(&master, &id), Ok(pk), "{v:?}");
        assert_eq!(pk.verify(&msg, &sig), Ok(()));
        shares.push((id, sig));
      }
      assert_eq!(
        Signature::recover(&shares),
        Ok(Signature::from_bytes(&Repr(arr_from_hex(&v.sig))).unwrap()),
        "{v:?}"
      );
    }
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct PairingVector {
    a: String,
    b: String,
    out: Vec<String>,
  }

  /// The pairing against RELIC's, with the scalars on either point or on both.
  #[rstest]
  fn relic_pairing() {
    let (g1, g2) = (G1::<Params>::generator(), G2::<Params>::generator());
    for v in Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_relic").vectors::<PairingVector>("pairing") {
      let a = Fr::from_be_bytes_reduced(&vec_from_hex(&v.a));
      let b = Fr::from_be_bytes_reduced(&vec_from_hex(&v.b));
      let coefficients: Vec<Fp4<Params>> = v
        .out
        .chunks(4)
        .map(|c| Fp4::from_coefficients([0, 1, 2, 3].map(|k| Fp::from_be_bytes(&vec_from_hex(&c[k])).unwrap())))
        .collect();
      let expected = Fp24::from_coefficients([0, 1, 2, 3, 4, 5].map(|k| coefficients[k]));
      assert_eq!(pairing(&(g1 * a), &(g2 * b)), expected, "{v:?}");
      assert_eq!(pairing(&(g1 * (a * b)), &g2), expected, "{v:?}");
      assert_eq!(pairing(&g1, &(g2 * (a * b))), expected, "{v:?}");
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
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "oracle_bls24_509_kamel");
    let g2 = kamel_g2(&corpus.vectors::<KamelMultiple>("mul"));
    for v in corpus.vectors::<KamelPairing>("pair") {
      let a = G1::<Params>::generator() * Fr::from_be_bytes_reduced(&vec_from_hex(&v.a));
      let mut e = pairing(&a, &(g2 * Fr::from_be_bytes_reduced(&vec_from_hex(&v.b))));
      let mut trace = Fp::ZERO;
      for _ in 0..24 {
        trace = trace + e.coefficients()[0].coefficients()[0];
        e = e.frobenius();
      }
      assert_eq!(trace, Fp::from_be_bytes(&vec_from_hex(&v.trace)).unwrap(), "{v:?}");
    }
  }
}
