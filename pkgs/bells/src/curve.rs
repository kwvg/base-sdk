//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Points of `y^2 = x^3 + b` in projective coordinates and their group law.
//!
//! The sum and the double are the complete formulas of Renes, Costello and
//! Batina for `a = 0`, with no branch on their inputs. They hold for every pair
//! of points whose difference is not of order 2, so for all of G1 and G2.

use crate::field::SignedField;
use crate::params::{naf, ScalarField};

use ff::{Field, PrimeField};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use core::fmt::Debug;

/// A curve `y^2 = x^3 + b` and the scalars that multiply its points.
pub trait CurveSpec: 'static + Copy + Debug + Default + Eq + core::hash::Hash + Send + Sync {
  type Base: SignedField;
  type Scalar: ScalarField;

  /// `b` of the curve.
  fn b() -> Self::Base;
}

/// The point `(x / z, y / z)`, or the point at infinity when `z` is zero.
#[derive(Clone, Copy, Debug)]
pub struct Projective<C: CurveSpec> {
  pub(crate) x: C::Base,
  pub(crate) y: C::Base,
  pub(crate) z: C::Base,
}

/// Coordinates of a point other than the point at infinity.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Affine<F> {
  pub(crate) x: F,
  pub(crate) y: F,
}

impl<C: CurveSpec> Projective<C> {
  pub(crate) const IDENTITY: Self = Self {
    x: C::Base::ZERO,
    y: C::Base::ONE,
    z: C::Base::ZERO,
  };

  pub(crate) const fn from_affine(x: C::Base, y: C::Base) -> Self {
    Self { x, y, z: C::Base::ONE }
  }

  pub(crate) fn is_identity(&self) -> Choice {
    self.z.is_zero()
  }

  /// Returns the coordinates, none for the point at infinity.
  pub(crate) fn affine(&self) -> Option<Affine<C::Base>> {
    let z_inverse = Option::<C::Base>::from(self.z.invert())?;
    Some(Affine {
      x: self.x * z_inverse,
      y: self.y * z_inverse,
    })
  }

  /// Whether `y^2 z = x^3 + b z^3`. The point at infinity is on the curve.
  #[cfg(test)]
  pub(crate) fn is_on_curve(&self) -> Choice {
    let z_squared = self.z.square();
    let lhs = self.y.square() * self.z;
    let rhs = self.x.square() * self.x + C::b() * z_squared * self.z;
    lhs.ct_eq(&rhs) | (self.x.is_zero() & self.z.is_zero())
  }

  pub(crate) fn neg(&self) -> Self {
    Self { y: -self.y, ..*self }
  }

  fn mul_by_3b(a: C::Base) -> C::Base {
    let b3 = C::b().double() + C::b();
    a * b3
  }

  /// Returns the sum, algorithm 7 of Renes, Costello and Batina.
  pub(crate) fn add(&self, rhs: &Self) -> Self {
    let t0 = self.x * rhs.x;
    let t1 = self.y * rhs.y;
    let t2 = self.z * rhs.z;
    let t3 = (self.x + self.y) * (rhs.x + rhs.y) - (t0 + t1);
    let t4 = (self.y + self.z) * (rhs.y + rhs.z) - (t1 + t2);
    let x3 = (self.x + self.z) * (rhs.x + rhs.z);
    let y3 = x3 - (t0 + t2);
    let t0 = t0.double() + t0;
    let t2 = Self::mul_by_3b(t2);
    let z3 = t1 + t2;
    let t1 = t1 - t2;
    let y3 = Self::mul_by_3b(y3);
    let x3 = t3 * t1 - t4 * y3;
    let y3 = t1 * z3 + y3 * t0;
    let z3 = z3 * t4 + t0 * t3;
    Self { x: x3, y: y3, z: z3 }
  }

  /// Returns twice the point, algorithm 9 of Renes, Costello and Batina.
  pub(crate) fn double(&self) -> Self {
    let t0 = self.y.square();
    let z3 = t0.double().double().double();
    let t1 = self.y * self.z;
    let t2 = Self::mul_by_3b(self.z.square());
    let x3 = t2 * z3;
    let y3 = t0 + t2;
    let z3 = t1 * z3;
    let t2 = t2.double() + t2;
    let t0 = t0 - t2;
    let y3 = x3 + t0 * y3;
    let x3 = (t0 * (self.x * self.y)).double();
    Self { x: x3, y: y3, z: z3 }
  }

  /// Returns the point times a scalar that may be secret.
  ///
  /// Four bits at a time, highest first, each picked from a table of the first
  /// sixteen multiples by a select over the whole table. The steps taken depend
  /// on the length of the encoding only.
  pub(crate) fn mul_ct(&self, scalar: &C::Scalar) -> Self {
    let mut table = [Self::IDENTITY; 16];
    for i in 1..16 {
      table[i] = table[i - 1].add(self);
    }
    let mut repr = scalar.to_repr();
    let mut product = Self::IDENTITY;
    for byte in repr.as_ref() {
      for nibble in [byte >> 4, byte & 0x0f] {
        product = product.double().double().double().double();
        let mut entry = Self::IDENTITY;
        for (i, candidate) in table.iter().enumerate() {
          entry.conditional_assign(candidate, (i as u8).ct_eq(&nibble));
        }
        product = product.add(&entry);
      }
    }
    repr.as_mut().zeroize();
    product
  }

  /// Returns the point times a public number given as big-endian bytes. The
  /// steps taken depend on its bits.
  #[cfg(test)]
  pub(crate) fn mul_vartime_be(&self, scalar: &[u8]) -> Self {
    let mut product = Self::IDENTITY;
    for byte in scalar {
      for shift in (0..8).rev() {
        product = product.double();
        if (byte >> shift) & 1 == 1 {
          product = product.add(self);
        }
      }
    }
    product
  }

  /// Returns the point times `value`, from its signed digits. The steps taken
  /// depend on `value`.
  pub(crate) fn mul_vartime_u64(&self, value: u64) -> Self {
    let negative = self.neg();
    naf(value).iter().rev().fold(Self::IDENTITY, |product, digit| {
      let product = product.double();
      match digit {
        1 => product.add(self),
        -1 => product.add(&negative),
        _ => product,
      }
    })
  }
}

impl<C: CurveSpec> ConditionallySelectable for Projective<C> {
  fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
    Self {
      x: C::Base::conditional_select(&a.x, &b.x, choice),
      y: C::Base::conditional_select(&a.y, &b.y, choice),
      z: C::Base::conditional_select(&a.z, &b.z, choice),
    }
  }
}

impl<C: CurveSpec> ConstantTimeEq for Projective<C> {
  fn ct_eq(&self, other: &Self) -> Choice {
    // `(x1 / z1, y1 / z1) = (x2 / z2, y2 / z2)`, or both at infinity.
    let both_infinity = self.is_identity() & other.is_identity();
    let neither = !self.is_identity() & !other.is_identity();
    let same = (self.x * other.z).ct_eq(&(other.x * self.z)) & (self.y * other.z).ct_eq(&(other.y * self.z));
    both_infinity | (neither & same)
  }
}

impl<C: CurveSpec> PartialEq for Projective<C> {
  fn eq(&self, other: &Self) -> bool {
    self.ct_eq(other).into()
  }
}

impl<C: CurveSpec> Eq for Projective<C> {}

impl<C: CurveSpec> Default for Projective<C> {
  fn default() -> Self {
    Self::IDENTITY
  }
}

impl<C: CurveSpec> core::hash::Hash for Projective<C> {
  /// Hashes the coordinates, which one point has however it is scaled.
  fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
    self.affine().hash(state);
  }
}
