//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Compressed encoding of curve points.

use crate::curve::{CurveSpec, Projective};
use crate::error::Error;
use crate::field::{Element, SignedField};

/// The flag of the compressed form.
const C_BIT: u8 = 0x80;

/// The flag of the point at infinity.
const I_BIT: u8 = 0x40;

/// The flag of the larger of the two ordinates.
const S_BIT: u8 = 0x20;

/// The bits of the first byte that hold the flags.
const METADATA: u8 = 0xe0;

/// A curve whose points have a compressed encoding.
pub trait EncodedCurve: CurveSpec {
  /// Bytes of an encoded abscissa.
  const X_BYTES: usize;

  /// `OS2FE` of the abscissa, whose metadata bits are clear.
  ///
  /// # Errors
  ///
  /// Returns `CoordinateNotBelowModulus` when a coefficient is not below `p`.
  fn read_x(bytes: &[u8]) -> Result<Self::Base, Error>;

  /// Writes the abscissa, highest coefficient first.
  fn write_x(x: &Self::Base, out: &mut [u8]);

  /// Whether a point of the curve is in the group of order `r`. Its input is
  /// public.
  fn is_torsion_free(point: &Projective<Self>) -> bool;
}

/// Returns the point with abscissa `x` and ordinate of sign `s_bit`, steps 6
/// and 7 of `octets_to_point`. The point may lie outside the group.
pub(crate) fn lift_x<C: CurveSpec>(x: C::Base, s_bit: bool) -> Result<Projective<C>, Error> {
  let y = Option::<C::Base>::from((x.square() * x + C::b()).sqrt()).ok_or(Error::NotOnCurve)?;
  if bool::from(y.is_larger_than_negative()) == s_bit {
    Ok(Projective::from_affine(x, y))
  } else {
    Ok(Projective::from_affine(x, -y))
  }
}

/// `octets_to_point` for the compressed form. `bytes` holds `X_BYTES`.
///
/// # Errors
///
/// Returns `InvalidMetadata` for a forbidden combination of the metadata
/// bits, `NotCompressed` for the uncompressed form and `InfinityNotZero` for
/// the point at infinity with another bit set.
///
/// Returns `CoordinateNotBelowModulus` for a coefficient that reaches `p`,
/// `NotOnCurve` for the abscissa of no point and `NotInSubgroup` for a point
/// outside the group.
///
/// # References
///
/// - Section 5.4, "Point Deserialization",
///   draft-irtf-cfrg-pairing-friendly-curves-16
///   <https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/16/>
pub(crate) fn decode<C: EncodedCurve>(bytes: &[u8]) -> Result<Projective<C>, Error> {
  const { assert!(C::X_BYTES <= 512, "an abscissa fits 512 bytes") };
  let mut body = [0u8; 512];
  let body = &mut body[..C::X_BYTES];
  body.copy_from_slice(bytes);
  let m_byte = body[0] & METADATA;
  if matches!(m_byte, 0x20 | 0x60 | 0xe0) {
    return Err(Error::InvalidMetadata);
  }
  if m_byte & C_BIT == 0 {
    return Err(Error::NotCompressed);
  }
  body[0] &= !METADATA;
  if m_byte & I_BIT != 0 {
    return if body.iter().all(|byte| *byte == 0) {
      Ok(Projective::IDENTITY)
    } else {
      Err(Error::InfinityNotZero)
    };
  }
  let point = lift_x(C::read_x(body)?, m_byte & S_BIT != 0)?;
  if C::is_torsion_free(&point) {
    Ok(point)
  } else {
    Err(Error::NotInSubgroup)
  }
}

/// `point_to_octets` in the compressed form. `out` holds `X_BYTES`.
///
/// # References
///
/// - Section 5.3, "Point Serialization",
///   draft-irtf-cfrg-pairing-friendly-curves-16
///   <https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/16/>
pub(crate) fn encode<C: EncodedCurve>(point: &Projective<C>, out: &mut [u8]) {
  out.fill(0);
  if let Some(affine) = point.affine() {
    C::write_x(&affine.x, out);
    if bool::from(affine.y.is_larger_than_negative()) {
      out[0] |= S_BIT;
    }
  } else {
    out[0] |= I_BIT;
  }
  out[0] |= C_BIT;
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::group::{G1Curve, G2Curve};
  use crate::p509::Params;
  use crate::params::Bls24Params;
  use crate::prelude::*;
  use crate::scheme::{PublicKey, Signature};
  use crate::tests::{modulus_be, sample_twist_points, TestRng};
  use crate::util::Repr;

  use dash_dev::{arr_from_hex, Corpus};
  use ff::Field;
  use rand_core::Rng;
  use rstest::rstest;
  use serde::Deserialize;

  /// Decodes `bytes` with the metadata bits of the first byte replaced.
  fn with_metadata<C: EncodedCurve>(bytes: &[u8], m_byte: u8) -> Result<Projective<C>, Error> {
    let mut bytes = bytes.to_vec();
    bytes[0] = (bytes[0] & 0x1f) | m_byte;
    decode::<C>(&bytes)
  }

  fn encoded<C: EncodedCurve>(point: &Projective<C>) -> Vec<u8> {
    let mut bytes = vec![0u8; C::X_BYTES];
    encode(point, &mut bytes);
    bytes
  }

  /// Each refused case breaks one step of `octets_to_point`. `p` is the
  /// modulus, big-endian in the bytes of one coefficient.
  fn check_curve<C: EncodedCurve>(generator: Projective<C>, p: &[u8]) {
    let point = generator.double();
    let bytes = encoded(&point);
    let affine = point.affine().unwrap();
    let s_bit = if bool::from(affine.y.is_larger_than_negative()) {
      0x20
    } else {
      0
    };
    assert_eq!(bytes[0] & 0xe0, 0x80 | s_bit);
    assert_eq!(decode::<C>(&bytes), Ok(point));
    assert_eq!(with_metadata::<C>(&bytes, 0x80 | (s_bit ^ 0x20)), Ok(point.neg()));

    let mut infinity = vec![0u8; C::X_BYTES];
    infinity[0] = 0xc0;
    assert_eq!(encoded(&Projective::<C>::IDENTITY), infinity);
    assert_eq!(decode::<C>(&infinity), Ok(Projective::IDENTITY));

    for m_byte in [0x20, 0x60, 0xe0] {
      assert_eq!(
        with_metadata::<C>(&bytes, m_byte),
        Err(Error::InvalidMetadata),
        "{m_byte:#x}"
      );
      assert_eq!(
        with_metadata::<C>(&infinity, m_byte),
        Err(Error::InvalidMetadata),
        "{m_byte:#x}"
      );
    }
    for m_byte in [0x00, 0x40] {
      assert_eq!(
        with_metadata::<C>(&bytes, m_byte),
        Err(Error::NotCompressed),
        "{m_byte:#x}"
      );
      assert_eq!(
        with_metadata::<C>(&infinity, m_byte),
        Err(Error::NotCompressed),
        "{m_byte:#x}"
      );
    }
    assert_eq!(with_metadata::<C>(&bytes, 0xc0), Err(Error::InfinityNotZero));
    for index in [0, C::X_BYTES - 1] {
      let mut bad = infinity.clone();
      bad[index] |= 1;
      assert_eq!(decode::<C>(&bad), Err(Error::InfinityNotZero), "{index}");
    }

    let size = p.len();
    for slot in 0..C::X_BYTES / size {
      let range = slot * size..(slot + 1) * size;
      for coefficient in [p.to_vec(), [&[0x1f][..], &vec![0xff; size - 1]].concat()] {
        let mut big = vec![0u8; C::X_BYTES];
        big[range.clone()].copy_from_slice(&coefficient);
        big[0] |= 0x80;
        assert_eq!(decode::<C>(&big), Err(Error::CoordinateNotBelowModulus), "{slot}");
      }
    }
  }

  /// Encodings of points of G1 and G2, with one fault at a time.
  fn assert_encodings<P: Bls24Params>() {
    let p = modulus_be::<P>();
    check_curve(G1Curve::<P>::generator(), &p);
    check_curve(G2Curve::<P>::generator(), &p);
    for point in sample_twist_points::<P>(2) {
      let bytes = encoded(&point);
      assert_eq!(decode::<G2Curve<P>>(&bytes), Err(Error::NotInSubgroup));
    }
  }

  #[rstest]
  #[case::p509(assert_encodings::<Params>)]
  fn encodings(#[case] assertion: fn()) {
    assertion();
  }

  /// Encodings of random group points decode to the points. An encoding with a
  /// metadata bit or a random bit altered fails or encodes what it decodes to.
  fn assert_decoding_is_canonical<P: Bls24Params>() {
    fn check<C: EncodedCurve>(generator: Projective<C>) {
      let mut rng = TestRng(6);
      for _ in 0..2 {
        let point = generator.mul_ct(&C::Scalar::random(&mut rng));
        let bytes = encoded(&point);
        assert_eq!(decode::<C>(&bytes), Ok(point));
        let random_bits = [(); 8].map(|()| rng.next_u64() as usize % (8 * bytes.len()));
        for bit in (0..8).chain(random_bits) {
          let mut altered = bytes.clone();
          altered[bit / 8] ^= 1 << (bit % 8);
          if let Ok(other) = decode::<C>(&altered) {
            assert_eq!(encoded(&other), altered, "{bit}");
          }
        }
      }
    }
    check(G1Curve::<P>::generator());
    check(G2Curve::<P>::generator());
  }

  #[rstest]
  #[case::p509(assert_decoding_is_canonical::<Params>)]
  fn decoding_is_canonical(#[case] assertion: fn()) {
    assertion();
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
}
