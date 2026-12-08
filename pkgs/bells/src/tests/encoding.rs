//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Point encodings of the pairing-friendly curves draft, sections 5.3 and 5.4.

use super::{modulus_be, sample_twist_points};
use crate::curve::Projective;
use crate::encoding::{decode, encode, EncodedCurve};
use crate::error::Error;
use crate::field::SignedField;
use crate::group::{G1Curve, G2Curve};
use crate::params::Bls24Params;
use crate::prelude::*;

/// Decodes `bytes` with the metadata bits of the first byte replaced.
pub(crate) fn with_metadata<C: EncodedCurve>(bytes: &[u8], m_byte: u8) -> Result<Projective<C>, Error> {
  let mut bytes = bytes.to_vec();
  bytes[0] = (bytes[0] & 0x1f) | m_byte;
  decode::<C>(&bytes)
}

pub(crate) fn encoded<C: EncodedCurve>(point: &Projective<C>) -> Vec<u8> {
  let mut bytes = vec![0u8; C::X_BYTES];
  encode(point, &mut bytes);
  bytes
}

/// Each refused case breaks one step of section 5.4. `p` is the modulus,
/// big-endian in the bytes of one coefficient.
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
pub(crate) fn encodings<P: Bls24Params>() {
  let p = modulus_be::<P>();
  check_curve(G1Curve::<P>::generator(), &p);
  check_curve(G2Curve::<P>::generator(), &p);
  for point in sample_twist_points::<P>(2) {
    let bytes = encoded(&point);
    assert_eq!(decode::<G2Curve<P>>(&bytes), Err(Error::NotInSubgroup));
  }
}
