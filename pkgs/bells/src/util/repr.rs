//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! A fixed-size byte encoding of a scalar or a point.

/// `N` bytes holding an encoding, usable as an `ff` or `group` representation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Repr<const N: usize>(pub [u8; N]);

/// `ff` and `group` require `Default`, which core implements for arrays of
/// at most 32 bytes.
impl<const N: usize> Default for Repr<N> {
  fn default() -> Self {
    Self([0; N])
  }
}

impl<const N: usize> AsRef<[u8]> for Repr<N> {
  fn as_ref(&self) -> &[u8] {
    &self.0
  }
}

impl<const N: usize> AsMut<[u8]> for Repr<N> {
  fn as_mut(&mut self) -> &mut [u8] {
    &mut self.0
  }
}

impl<const N: usize> From<[u8; N]> for Repr<N> {
  fn from(bytes: [u8; N]) -> Self {
    Self(bytes)
  }
}

impl<const N: usize> From<Repr<N>> for [u8; N] {
  fn from(repr: Repr<N>) -> Self {
    repr.0
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn converts_to_and_from_arrays() {
    let mut repr = Repr::<40>::default();
    assert_eq!(repr.as_ref(), &[0; 40]);
    repr.as_mut()[0] = 7;
    let bytes: [u8; 40] = repr.into();
    assert_eq!(Repr::from(bytes), repr);
  }
}
