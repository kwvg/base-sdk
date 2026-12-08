//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The proof-of-possession scheme of the BLS signature draft.

use super::order_be;
use crate::error::Error;
use crate::group::{G1, G2};
use crate::params::{Bls24Params, ScalarField};
use crate::prelude::*;
use crate::scheme::{PublicKey, SecretKey, Signature};
use crate::util::threshold::ThresholdError;

use ff::Field;
use group::Group;
use zeroize::Zeroize;

fn key<P: Bls24Params>(seed: u8) -> SecretKey<P> {
  SecretKey::key_gen(&[seed; 32], b"").unwrap()
}

/// KeyGen, the encoding of secret keys and SkToPk.
pub(crate) fn secret_keys<P: Bls24Params>() {
  assert_eq!(
    SecretKey::<P>::key_gen(&[1; 31], b"").err(),
    Some(Error::KeyMaterialTooShort)
  );
  let sk = key::<P>(1);
  assert_ne!(sk, key::<P>(2));
  assert_ne!(sk, SecretKey::key_gen(&[1; 32], b"info").unwrap());
  assert_eq!(alloc::format!("{sk:?}"), "SecretKey(..)");

  let bytes = sk.to_bytes();
  assert_eq!(bytes.len(), P::Fr::BYTES);
  assert_eq!(SecretKey::<P>::from_bytes(&bytes).unwrap(), sk);
  let r = order_be::<P>();
  let mut below = r.clone();
  *below.last_mut().unwrap() -= 1;
  assert_eq!(SecretKey::<P>::from_bytes(&below).unwrap().0, -P::Fr::ONE);
  for refused in [
    r.clone(),
    vec![0; r.len()],
    below[1..].to_vec(),
    [&below[..], &[0]].concat(),
  ] {
    assert_eq!(
      SecretKey::<P>::from_bytes(&refused).err(),
      Some(Error::InvalidSecretKey),
      "{refused:x?}"
    );
  }
  let mut wiped = sk.clone();
  wiped.zeroize();
  assert_eq!(wiped.0, P::Fr::ZERO);
}

/// Verify and PopVerify of valid and altered signatures, keys and messages.
pub(crate) fn verify<P: Bls24Params>() {
  let sk = key::<P>(1);
  let pk = sk.public_key();
  let message: &[u8] = b"message";
  let sig = sk.sign(message);
  let large = vec![0xa5; 4096];
  let pk_bytes = pk.to_bytes();
  assert_eq!(pk.verify(message, &sig), Ok(()));
  assert_eq!(pk.verify(b"", &sk.sign(b"")), Ok(()));
  assert_eq!(pk.verify(&large, &sk.sign(&large)), Ok(()));
  assert_eq!(pk.validate(), Ok(()));
  assert_eq!(Signature::from_bytes(&sig.to_bytes()), Ok(sig));
  assert_eq!(PublicKey::from_bytes(&pk.to_bytes()), Ok(pk));

  let refused = [
    (pk, b"messagf".as_slice(), sig),
    (key::<P>(2).public_key(), message, sig),
    (pk, message, Signature(-sig.0)),
    (pk, message, Signature(sig.0 + sig.0)),
    (pk, message, Signature(G1::infinity())),
    (pk, pk_bytes.as_ref(), sk.prove_possession()),
  ];
  for (pk, message, sig) in refused {
    assert_eq!(pk.verify(message, &sig), Err(Error::VerifyFailed), "{sig:?}");
  }

  let pop = sk.prove_possession();
  assert_eq!(pk.verify_possession(&pop), Ok(()));
  assert_eq!(
    key::<P>(2).public_key().verify_possession(&pop),
    Err(Error::VerifyFailed)
  );
  assert_eq!(
    pk.verify_possession(&sk.sign(pk_bytes.as_ref())),
    Err(Error::VerifyFailed)
  );

  let infinity = PublicKey::<P>(G2::infinity());
  let infinity_sig = Signature::<P>(G1::infinity());
  assert_eq!(PublicKey::from_bytes(&infinity.to_bytes()), Ok(infinity));
  assert_eq!(Signature::from_bytes(&infinity_sig.to_bytes()), Ok(infinity_sig));
  assert_eq!(infinity.validate(), Err(Error::PointAtInfinity));
  assert_eq!(infinity.verify(message, &infinity_sig), Err(Error::PointAtInfinity));
  assert_eq!(infinity.verify_possession(&infinity_sig), Err(Error::PointAtInfinity));
}

/// Aggregate, FastAggregateVerify and AggregateVerify.
pub(crate) fn aggregates<P: Bls24Params>() {
  let sks: Vec<SecretKey<P>> = (1..=3).map(key::<P>).collect();
  let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
  let refs: Vec<&PublicKey<P>> = pks.iter().collect();
  let infinity = PublicKey::<P>(G2::infinity());
  let negated = PublicKey::<P>(-pks[0].0);
  let aggregate = |messages: &[&[u8]], sks: &[SecretKey<P>]| {
    let sigs: Vec<Signature<P>> = sks.iter().zip(messages).map(|(sk, m)| sk.sign(m)).collect();
    Signature::aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap()
  };
  assert_eq!(Signature::<P>::aggregate(&[]), Err(Error::EmptyInput));

  let same = aggregate(&[b"m".as_slice(); 3], &sks);
  let sum: G1<P> = sks.iter().map(|sk| *sk.sign(b"m").as_point()).sum();
  assert_eq!(*same.as_point(), sum);
  assert_eq!(same.fast_aggregate_verify(b"m", &refs), Ok(()));
  assert_eq!(
    same.fast_aggregate_verify(b"m", &[refs[0], refs[1], refs[2], &infinity]),
    Ok(())
  );
  assert_eq!(same.fast_aggregate_verify(b"m", &refs[..2]), Err(Error::VerifyFailed));
  assert_eq!(same.fast_aggregate_verify(b"n", &refs), Err(Error::VerifyFailed));
  assert_eq!(same.fast_aggregate_verify(b"m", &[]), Err(Error::EmptyInput));
  assert_eq!(
    Signature(G1::infinity()).fast_aggregate_verify(b"m", &[refs[0], &negated]),
    Err(Error::PointAtInfinity)
  );

  let messages: [&[u8]; 3] = [b"a", b"b", b"c"];
  let distinct = aggregate(&messages, &sks);
  assert_eq!(distinct.aggregate_verify(&messages, &refs), Ok(()));
  assert_eq!(
    distinct.aggregate_verify(&[b"b", b"a", b"c"], &refs),
    Err(Error::VerifyFailed)
  );
  assert_eq!(
    distinct.aggregate_verify(&messages[..2], &refs),
    Err(Error::CountMismatch)
  );
  assert_eq!(distinct.aggregate_verify(&[], &[]), Err(Error::EmptyInput));
  let repeated: [&[u8]; 3] = [b"a", b"a", b"c"];
  assert_eq!(aggregate(&repeated, &sks).aggregate_verify(&repeated, &refs), Ok(()));

  let one = sks[0].sign(b"a");
  assert_eq!(
    one.aggregate_verify(&[b"a", b"a"], &[refs[0], &infinity]),
    Err(Error::PointAtInfinity)
  );
}

/// Shares of a secret key polynomial sign, and their signatures recover that
/// of the constant coefficient from any `threshold` of them.
pub(crate) fn threshold<P: Bls24Params>()
where
  G1<P>: Group<Scalar = P::Fr>,
  G2<P>: Group<Scalar = P::Fr>,
{
  let master: Vec<SecretKey<P>> = (1..=3).map(key::<P>).collect();
  let vvec: Vec<PublicKey<P>> = master.iter().map(SecretKey::public_key).collect();
  let vvec: Vec<&PublicKey<P>> = vvec.iter().collect();
  let message: &[u8] = b"threshold";
  let expected = master[0].sign(message);
  let shares: Vec<(P::Fr, Signature<P>)> = (1..=5u64)
    .map(|id| {
      let id = P::Fr::from(id);
      let share = SecretKey::<P>(master[0].0 + master[1].0 * id + master[2].0 * id.square());
      assert_eq!(PublicKey::derive_share(&vvec, &id), Ok(share.public_key()));
      (id, share.sign(message))
    })
    .collect();
  assert_eq!(Signature::recover(&shares[..3]), Ok(expected));
  assert_eq!(Signature::recover(&[shares[4], shares[0], shares[2]]), Ok(expected));
  assert_eq!(Signature::recover(&shares), Ok(expected));
  let short = Signature::recover(&shares[..2]).unwrap();
  assert_eq!(vvec[0].verify(message, &short), Err(Error::VerifyFailed));

  let (id, sig) = shares[0];
  let refusals = [
    (vec![], Error::InsufficientShares),
    (vec![(id, sig)], Error::InsufficientShares),
    (vec![(P::Fr::ZERO, sig), shares[1]], Error::ZeroShareId),
    (vec![(id, sig), (id, shares[1].1)], Error::DuplicateShareId),
    (vec![(id, Signature(G1::infinity())), shares[1]], Error::PointAtInfinity),
    (
      vec![(id, sig), (P::Fr::from(2), Signature(sig.0 + sig.0))],
      Error::PointAtInfinity,
    ),
  ];
  for (shares, error) in refusals {
    assert_eq!(Signature::recover(&shares), Err(error), "{shares:?}");
  }
  assert_eq!(PublicKey::derive_share(&vvec[..1], &id), Err(Error::InsufficientShares));
  assert_eq!(Error::from(ThresholdError::CountMismatch), Error::CountMismatch);
  assert_eq!(PublicKey::derive_share(&vvec, &P::Fr::ZERO), Err(Error::ZeroShareId));
  let negated = PublicKey(-vvec[0].0);
  assert_eq!(
    PublicKey::derive_share(&[vvec[0], &negated], &P::Fr::ONE),
    Err(Error::PointAtInfinity)
  );
}
