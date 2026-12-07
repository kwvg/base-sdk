//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Properties `bells` must keep on any input, per curve.
//!
//! The first byte of an input picks the curve and the rest feeds the property.
//! A broken property panics, which AFL++ records as a crash.

use bells::util::threshold;
use bells::scheme::{PublicKey, SecretKey, Signature};
use bells::{Bls24Params, Error, G1, G2};
use ff::{Field, PrimeField};
use group::{Group, GroupEncoding};

/// Runs `$body` with `$p` bound to the curve the first byte of `$data` picks,
/// and `$rest` to the bytes after it.
#[macro_export]
macro_rules! per_curve {
  ($data:expr, |$p:ident, $rest:ident| $body:block) => {{
    if let Some((first, $rest)) = $data.split_first() {
      match first % 3 {
        0 => {
          type $p = bells::p317::Params;
          $body
        }
        1 => {
          type $p = bells::p477::Params;
          $body
        }
        _ => {
          type $p = bells::p509::Params;
          $body
        }
      }
    }
  }};
}

/// Copies the start of `data` into a representation, none when too short.
fn repr<R: Default + AsMut<[u8]>>(data: &[u8]) -> Option<R> {
  let mut repr = R::default();
  let len = repr.as_mut().len();
  repr.as_mut().copy_from_slice(data.get(..len)?);
  Some(repr)
}

/// Decoding takes what decodes back to the same bytes, and the subgroup check
/// is the only difference between the checked and the unchecked decoder.
pub fn decode<P: Bls24Params>(data: &[u8])
where
  G1<P>: GroupEncoding<Repr = P::G1Repr>,
  G2<P>: GroupEncoding<Repr = P::G2Repr>,
{
  if let Some(bytes) = repr::<P::G1Repr>(data) {
    let checked = G1::<P>::decode(&bytes);
    let unchecked = G1::<P>::decode_unchecked(&bytes);
    assert!(
      checked.is_ok() == unchecked.is_ok() || checked == Err(Error::NotInSubgroup),
      "decoders disagree: {checked:?} {unchecked:?}"
    );
    if let Ok(point) = unchecked {
      assert!(point.encode() == bytes);
      assert!(checked.is_err() || checked == Ok(point));
    } else {
      assert_eq!(checked, unchecked);
    }
  }
  if let Some(bytes) = repr::<P::G2Repr>(data) {
    let checked = G2::<P>::decode(&bytes);
    let unchecked = G2::<P>::decode_unchecked(&bytes);
    assert!(
      checked.is_ok() == unchecked.is_ok() || checked == Err(Error::NotInSubgroup),
      "decoders disagree: {checked:?} {unchecked:?}"
    );
    if let Ok(point) = unchecked {
      assert!(point.encode() == bytes);
      assert!(checked.is_err() || checked == Ok(point));
    } else {
      assert_eq!(checked, unchecked);
    }
  }
}

/// Scalars read back to their bytes and keep the field laws.
pub fn scalar<P: Bls24Params>(data: &[u8]) {
  let (Some(a), Some(b)) = (
    repr::<<P::Fr as PrimeField>::Repr>(data),
    data
      .get(<P::Fr as PrimeField>::Repr::default().as_ref().len()..)
      .and_then(repr::<<P::Fr as PrimeField>::Repr>),
  ) else {
    return;
  };
  let (Some(a), Some(b)) = (
    Option::<P::Fr>::from(P::Fr::from_repr(a)),
    Option::<P::Fr>::from(P::Fr::from_repr(b)),
  ) else {
    return;
  };
  assert!(P::Fr::from_repr(a.to_repr()).unwrap_or(P::Fr::ONE) == a);
  assert!((a + b) - b == a);
  assert!(a * b == b * a);
  assert!(a * (b + P::Fr::ONE) == a * b + a);
  if let Some(inverse) = Option::<P::Fr>::from(a.invert()) {
    assert!(a * inverse == P::Fr::ONE);
  } else {
    assert!(bool::from(a.is_zero()));
  }
  let square = a.square();
  let root = Option::<P::Fr>::from(square.sqrt());
  assert!(root.is_some_and(|root| root.square() == square));
}

/// A key derived from any keying material signs what it verifies, and reads
/// back from its bytes.
pub fn keygen<P: Bls24Params>(data: &[u8])
where
  G1<P>: Group<Scalar = P::Fr>,
  G2<P>: Group<Scalar = P::Fr>,
{
  let Some((ikm, message)) = data.split_at_checked(32) else {
    return;
  };
  let sk = SecretKey::<P>::key_gen(ikm, b"");
  assert!(sk.is_ok(), "32 bytes of keying material are enough");
  let Ok(sk) = sk else {
    return;
  };
  let pk = sk.public_key();
  let sig = sk.sign(message);
  assert!(pk.verify(message, &sig).is_ok());
  assert!(pk.verify_possession(&sk.prove_possession()).is_ok());
  assert!(PublicKey::from_bytes(&pk.to_bytes()) == Ok(pk));
  assert!(Signature::from_bytes(&sig.to_bytes()) == Ok(sig));
  assert!(SecretKey::<P>::from_bytes(&sk.to_bytes()).is_ok_and(|read| read == sk));
}

/// Verification takes any key, signature and message without panicking.
pub fn verify<P: Bls24Params>(data: &[u8]) {
  let Some(pk) = repr::<P::G2Repr>(data) else {
    return;
  };
  let rest = &data[pk.as_ref().len()..];
  let Some(sig) = repr::<P::G1Repr>(rest) else {
    return;
  };
  let message = &rest[sig.as_ref().len()..];
  if let (Ok(pk), Ok(sig)) = (PublicKey::<P>::from_bytes(&pk), Signature::<P>::from_bytes(&sig)) {
    let _ = pk.verify(message, &sig);
    let _ = sig.fast_aggregate_verify(message, &[&pk, &pk]);
    let _ = sig.aggregate_verify(&[message, b"other"], &[&pk, &pk]);
  }
}

/// Recovery from shares at any ids agrees with interpolation, and refuses
/// repeated or zero ids.
pub fn recover<P: Bls24Params>(data: &[u8])
where
  G1<P>: Group<Scalar = P::Fr>,
{
  let chunks: Vec<&[u8]> = data.chunks(2).take(8).collect();
  let shares: Vec<(P::Fr, Signature<P>)> = chunks
    .iter()
    .enumerate()
    .filter_map(|(i, chunk)| {
      let id = P::Fr::from(u64::from(chunk[0]));
      let point = G1::<P>::generator() * P::Fr::from(u64::from(*chunk.last().unwrap_or(&0)) + i as u64);
      Some((id, Signature::<P>::from_bytes(&point.encode()).ok()?))
    })
    .collect();
  assert_eq!(shares.len(), chunks.len(), "multiples of the generator read");
  let ids: Vec<P::Fr> = shares.iter().map(|(id, _)| *id).collect();
  match Signature::recover(&shares) {
    Ok(sig) => assert!(
      Ok(*sig.as_point())
        == threshold::interpolate(&ids, &shares.iter().map(|(_, sig)| *sig.as_point()).collect::<Vec<_>>())
    ),
    Err(err) => assert!(
      shares.len() < 2
        || threshold::check_ids(&ids).is_err()
        || shares.iter().any(|(_, sig)| sig.as_point().is_infinity())
        || threshold::interpolate(&ids, &shares.iter().map(|(_, sig)| *sig.as_point()).collect::<Vec<_>>())
          .is_ok_and(|point| point.is_infinity()),
      "{err:?}"
    ),
  }
}

#[cfg(test)]
#[expect(clippy::panic, reason = "test code")]
mod tests {
  use std::fs;
  use std::path::Path;

  /// A fuzz target by name, and its property.
  type Target = (&'static str, fn(&[u8]));

  /// Each committed input keeps its target's property on every curve.
  #[test]
  fn corpora_keep_their_properties() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpora");
    let targets: [Target; 5] = [
      ("decode", |data| {
        per_curve!(data, |P, rest| { super::decode::<P>(rest) })
      }),
      ("keygen", |data| {
        per_curve!(data, |P, rest| { super::keygen::<P>(rest) })
      }),
      ("recover", |data| {
        per_curve!(data, |P, rest| { super::recover::<P>(rest) })
      }),
      ("scalar", |data| {
        per_curve!(data, |P, rest| { super::scalar::<P>(rest) })
      }),
      ("verify", |data| {
        per_curve!(data, |P, rest| { super::verify::<P>(rest) })
      }),
    ];
    for (target, property) in targets {
      let entries = fs::read_dir(root.join(target)).unwrap_or_else(|err| panic!("{target}: {err}"));
      for entry in entries.flatten() {
        let mut input = fs::read(entry.path()).unwrap_or_else(|err| panic!("{target}: {err}"));
        for curve in 0..3u8 {
          input[0] = curve;
          property(&input);
        }
      }
    }
  }
}
