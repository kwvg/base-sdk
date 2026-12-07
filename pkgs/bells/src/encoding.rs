//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Compressed point encodings of the pairing-friendly curves draft, section 5.
//!
//! The abscissa's coefficients are written highest first, and the three top
//! bits of the first byte flag compression, infinity and the larger ordinate.

use crate::curve::{CurveSpec, Projective};
use crate::error::Error;
use crate::field::SignedField;

use ff::Field;

const FLAG_COMPRESSED: u8 = 0x80;
const FLAG_INFINITY: u8 = 0x40;
const FLAG_SIGN: u8 = 0x20;

/// The bits of the first byte that belong to the flags.
pub(crate) const FLAG_MASK: u8 = FLAG_COMPRESSED | FLAG_INFINITY | FLAG_SIGN;

/// A curve whose points this module encodes.
pub trait EncodedCurve: CurveSpec {
  /// Bytes of an encoded abscissa.
  const X_BYTES: usize;

  /// Reads an abscissa, highest coefficient first. The flag bits are clear.
  ///
  /// # Errors
  ///
  /// Returns `CoordinateNotBelowModulus` when a coefficient is not below `p`.
  fn read_x(bytes: &[u8]) -> Result<Self::Base, Error>;

  /// Writes an abscissa, highest coefficient first.
  fn write_x(x: &Self::Base, out: &mut [u8]);

  /// Whether a point of the curve is in the group of order `r`. Its input is
  /// public.
  fn is_torsion_free(point: &Projective<Self>) -> bool;
}

/// Reads the flags of an encoding, `None` for the point at infinity, whose
/// encoding has no other bit set, and otherwise whether the ordinate is the
/// larger of the two candidates.
fn read_flags(bytes: &[u8]) -> Result<Option<bool>, Error> {
  let (first, rest) = bytes.split_first().ok_or(Error::NotCompressed)?;
  if first & FLAG_COMPRESSED == 0 {
    return Err(Error::NotCompressed);
  }
  let larger_y = first & FLAG_SIGN != 0;
  if first & FLAG_INFINITY == 0 {
    return Ok(Some(larger_y));
  }
  if larger_y {
    return Err(Error::InfinityWithSign);
  }
  if first & !FLAG_MASK != 0 || rest.iter().any(|byte| *byte != 0) {
    return Err(Error::InfinityNotZero);
  }
  Ok(None)
}

/// Returns the point of the curve with this abscissa and this choice of
/// ordinate. The point need not be in the group of order `r`.
///
/// An ordinate of zero takes the clear sign bit only. Its point has order 2,
/// which no group of order `r` has.
pub(crate) fn point_from_x<C: CurveSpec>(x: C::Base, larger_y: bool) -> Result<Projective<C>, Error> {
  let y = Option::<C::Base>::from((x.square() * x + C::b()).sqrt()).ok_or(Error::NotOnCurve)?;
  // Zero is not the larger of itself and its negative, so its sign bit is
  // clear, appendix C of the pairing-friendly curves draft.
  if larger_y && bool::from(y.is_zero()) {
    return Err(Error::ZeroWithSign);
  }
  if bool::from(y.is_larger_than_negative()) == larger_y {
    Ok(Projective::from_affine(x, y))
  } else {
    Ok(Projective::from_affine(x, -y))
  }
}

/// Reads a point of the curve, which need not be in the group of order `r`.
///
/// # Errors
///
/// Returns `NotCompressed`, `InfinityWithSign` or `InfinityNotZero` for bad
/// flags, `CoordinateNotBelowModulus` for a coefficient not below `p` and
/// `NotOnCurve` when no point has the abscissa.
pub(crate) fn decode_on_curve<C: EncodedCurve>(bytes: &[u8]) -> Result<Projective<C>, Error> {
  if bytes.len() != C::X_BYTES {
    return Err(Error::NotCompressed);
  }
  let Some(larger_y) = read_flags(bytes)? else {
    return Ok(Projective::IDENTITY);
  };
  let mut body = [0u8; 512];
  let body = &mut body[..C::X_BYTES];
  body.copy_from_slice(bytes);
  body[0] &= !FLAG_MASK;
  point_from_x(C::read_x(body)?, larger_y)
}

/// Reads a point of the group of order `r` or the point at infinity.
///
/// # Errors
///
/// Those of [`decode_on_curve`], and `NotInSubgroup` for a point outside the
/// group.
pub(crate) fn decode<C: EncodedCurve>(bytes: &[u8]) -> Result<Projective<C>, Error> {
  let point = decode_on_curve(bytes)?;
  if C::is_torsion_free(&point) {
    Ok(point)
  } else {
    Err(Error::NotInSubgroup)
  }
}

/// Writes a point, compressed.
pub(crate) fn encode<C: EncodedCurve>(point: &Projective<C>, out: &mut [u8]) {
  out.fill(0);
  match point.affine() {
    None => out[0] = FLAG_COMPRESSED | FLAG_INFINITY,
    Some(affine) => {
      C::write_x(&affine.x, out);
      out[0] |= if bool::from(affine.y.is_larger_than_negative()) {
        FLAG_COMPRESSED | FLAG_SIGN
      } else {
        FLAG_COMPRESSED
      };
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  use rstest::rstest;

  fn flags_of_bytes(first: u8, last: u8) -> Result<Option<bool>, Error> {
    let mut bytes = [0u8; 64];
    bytes[0] = first;
    bytes[63] = last;
    read_flags(&bytes)
  }

  /// Each input carries at most one fault.
  #[rstest]
  #[case::point(0x80, 0x01, Ok(Some(false)))]
  #[case::point_larger_y(0xa0, 0x01, Ok(Some(true)))]
  #[case::infinity(0xc0, 0x00, Ok(None))]
  #[case::uncompressed(0x00, 0x01, Err(Error::NotCompressed))]
  #[case::uncompressed_infinity(0x40, 0x00, Err(Error::NotCompressed))]
  #[case::infinity_with_sign(0xe0, 0x00, Err(Error::InfinityWithSign))]
  #[case::infinity_with_bit(0xc0, 0x01, Err(Error::InfinityNotZero))]
  #[case::infinity_with_high_bit(0xc1, 0x00, Err(Error::InfinityNotZero))]
  fn flags_read_as_one_fault(#[case] first: u8, #[case] last: u8, #[case] expected: Result<Option<bool>, Error>) {
    assert_eq!(flags_of_bytes(first, last), expected);
  }
}
