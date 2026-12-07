//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The extension fields of a BLS24 curve.
//!
//! `Fp2 = Fp[u] / (u^2 + 1)`, `Fp4 = Fp2[v] / (v^2 - (1 + u))`,
//! `Fp12 = Fp4[s] / (s^3 - v)` and `Fp24 = Fp12[w] / (w^2 - s)`, so `w^6 = v`.
//! The `Fp4` coefficient of `w^k` sits in `c0` for even `k`, `c1` for odd.

use crate::field::{Quadratic, QuadraticConfig, SignedField};
use crate::macros::impl_field_ops;
use crate::params::Bls24Params;

use ff::Field;
use rand_core::TryRng;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

use core::fmt::Debug;
use core::marker::PhantomData;
use core::ops::{Add, Mul, Neg, Sub};

/// `Fp2` over the base field of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp2Config<P>(PhantomData<P>);

impl<P: Bls24Params> QuadraticConfig for Fp2Config<P> {
  type Base = P::Fp;

  fn mul_by_non_residue(a: P::Fp) -> P::Fp {
    -a
  }
}

pub type Fp2<P> = Quadratic<Fp2Config<P>>;

/// `Fp4` over `Fp2` of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp4Config<P>(PhantomData<P>);

impl<P: Bls24Params> QuadraticConfig for Fp4Config<P> {
  type Base = Fp2<P>;

  /// Returns `a * (1 + u)`.
  fn mul_by_non_residue(a: Fp2<P>) -> Fp2<P> {
    Fp2::new(a.c0 - a.c1, a.c0 + a.c1)
  }
}

pub type Fp4<P> = Quadratic<Fp4Config<P>>;

impl<P: Bls24Params> Fp4<P> {
  /// Returns the element of the four numbers `(c0 + c1 * u) + (c2 + c3 * u) *
  /// v`.
  pub(crate) const fn from_coefficients(c: [P::Fp; 4]) -> Self {
    Self::new(Fp2::new(c[0], c[1]), Fp2::new(c[2], c[3]))
  }

  /// Returns the four numbers `c0` to `c3` of `(c0 + c1 * u) + (c2 + c3 * u) *
  /// v`.
  pub(crate) fn coefficients(&self) -> [P::Fp; 4] {
    [self.c0.c0, self.c0.c1, self.c1.c0, self.c1.c1]
  }

  pub(crate) fn mul_by_fp(&self, factor: P::Fp) -> Self {
    Self::new(self.c0.mul_by_base(factor), self.c1.mul_by_base(factor))
  }

  pub(crate) fn mul_by_v(&self) -> Self {
    Self::new(Fp4Config::<P>::mul_by_non_residue(self.c1), self.c0)
  }

  /// Returns the power to `p`.
  pub(crate) fn frobenius(&self) -> Self {
    let [v0, v1] = P::FROBENIUS_V;
    Self::new(self.c0.conjugate(), self.c1.conjugate() * Fp2::new(v0, v1))
  }
}

/// Returns `w^(k * (p - 1))` for `k` from 0 to 5.
pub(crate) fn frobenius_w_powers<P: Bls24Params>() -> [Fp4<P>; 6] {
  let w = Fp4::from_coefficients(P::FROBENIUS_W);
  let mut powers = [Fp4::ONE; 6];
  for k in 1..6 {
    powers[k] = powers[k - 1] * w;
  }
  powers
}

/// The element `c0 + c1 * s + c2 * s^2` of `Fp12`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp12<P: Bls24Params> {
  pub(crate) c0: Fp4<P>,
  pub(crate) c1: Fp4<P>,
  pub(crate) c2: Fp4<P>,
}

impl<P: Bls24Params> Fp12<P> {
  pub(crate) const fn new(c0: Fp4<P>, c1: Fp4<P>, c2: Fp4<P>) -> Self {
    Self { c0, c1, c2 }
  }

  pub(crate) fn mul_by_s(&self) -> Self {
    Self::new(self.c2.mul_by_v(), self.c0, self.c1)
  }

  pub(crate) fn mul_by_fp4(&self, factor: Fp4<P>) -> Self {
    Self::new(self.c0 * factor, self.c1 * factor, self.c2 * factor)
  }

  /// Returns the product with `b0 + b1 * s`.
  pub(crate) fn mul_by_01(&self, b0: Fp4<P>, b1: Fp4<P>) -> Self {
    let v0 = self.c0 * b0;
    let v1 = self.c1 * b1;
    let c0 = v0 + ((self.c1 + self.c2) * b1 - v1).mul_by_v();
    let c1 = (self.c0 + self.c1) * (b0 + b1) - v0 - v1;
    let c2 = (self.c0 + self.c2) * b0 - v0 + v1;
    Self::new(c0, c1, c2)
  }
}

impl<P: Bls24Params> Add for Fp12<P> {
  type Output = Self;

  fn add(self, rhs: Self) -> Self {
    Self::new(self.c0 + rhs.c0, self.c1 + rhs.c1, self.c2 + rhs.c2)
  }
}

impl<P: Bls24Params> Sub for Fp12<P> {
  type Output = Self;

  fn sub(self, rhs: Self) -> Self {
    Self::new(self.c0 - rhs.c0, self.c1 - rhs.c1, self.c2 - rhs.c2)
  }
}

impl<P: Bls24Params> Neg for Fp12<P> {
  type Output = Self;

  fn neg(self) -> Self {
    Self::new(-self.c0, -self.c1, -self.c2)
  }
}

impl<P: Bls24Params> Mul for Fp12<P> {
  type Output = Self;

  fn mul(self, rhs: Self) -> Self {
    let v0 = self.c0 * rhs.c0;
    let v1 = self.c1 * rhs.c1;
    let v2 = self.c2 * rhs.c2;
    let c0 = v0 + ((self.c1 + self.c2) * (rhs.c1 + rhs.c2) - v1 - v2).mul_by_v();
    let c1 = (self.c0 + self.c1) * (rhs.c0 + rhs.c1) - v0 - v1 + v2.mul_by_v();
    let c2 = (self.c0 + self.c2) * (rhs.c0 + rhs.c2) - v0 - v2 + v1;
    Self::new(c0, c1, c2)
  }
}

impl_field_ops!([P: Bls24Params] Fp12<P>);

impl<P: Bls24Params> ConditionallySelectable for Fp12<P> {
  fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
    Self::new(
      Fp4::conditional_select(&a.c0, &b.c0, choice),
      Fp4::conditional_select(&a.c1, &b.c1, choice),
      Fp4::conditional_select(&a.c2, &b.c2, choice),
    )
  }
}

impl<P: Bls24Params> ConstantTimeEq for Fp12<P> {
  fn ct_eq(&self, other: &Self) -> Choice {
    self.c0.ct_eq(&other.c0) & self.c1.ct_eq(&other.c1) & self.c2.ct_eq(&other.c2)
  }
}

impl<P: Bls24Params> Field for Fp12<P> {
  const ZERO: Self = Self::new(Fp4::ZERO, Fp4::ZERO, Fp4::ZERO);
  const ONE: Self = Self::new(Fp4::ONE, Fp4::ZERO, Fp4::ZERO);

  fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
    Ok(Self::new(
      Fp4::try_random(rng)?,
      Fp4::try_random(rng)?,
      Fp4::try_random(rng)?,
    ))
  }

  fn square(&self) -> Self {
    *self * *self
  }

  fn double(&self) -> Self {
    *self + *self
  }

  fn invert(&self) -> CtOption<Self> {
    let t0 = self.c0.square() - (self.c1 * self.c2).mul_by_v();
    let t1 = self.c2.square().mul_by_v() - self.c0 * self.c1;
    let t2 = self.c1.square() - self.c0 * self.c2;
    let norm = self.c0 * t0 + (self.c2 * t1 + self.c1 * t2).mul_by_v();
    norm.invert().map(|inverse| Self::new(t0, t1, t2).mul_by_fp4(inverse))
  }

  /// No square root is taken in `Fp12`, so only zero over anything is known
  /// to be a square.
  fn sqrt_ratio(num: &Self, _div: &Self) -> (Choice, Self) {
    (num.is_zero(), Self::ZERO)
  }
}

impl<P: Bls24Params> SignedField for Fp12<P> {
  const ONE_HALF: Self = Self::new(Fp4::<P>::ONE_HALF, Fp4::ZERO, Fp4::ZERO);

  fn is_larger_than_negative(&self) -> Choice {
    let mut larger = self.c0.is_larger_than_negative();
    larger.conditional_assign(&self.c1.is_larger_than_negative(), !self.c1.is_zero());
    larger.conditional_assign(&self.c2.is_larger_than_negative(), !self.c2.is_zero());
    larger
  }
}

/// `Fp24` over `Fp12` of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp24Config<P>(PhantomData<P>);

impl<P: Bls24Params> QuadraticConfig for Fp24Config<P> {
  type Base = Fp12<P>;

  fn mul_by_non_residue(a: Fp12<P>) -> Fp12<P> {
    a.mul_by_s()
  }
}

pub type Fp24<P> = Quadratic<Fp24Config<P>>;

impl<P: Bls24Params> Fp24<P> {
  /// Returns the element whose coefficients of `w^0` to `w^5` are given.
  pub(crate) const fn from_coefficients(a: [Fp4<P>; 6]) -> Self {
    Self::new(Fp12::new(a[0], a[2], a[4]), Fp12::new(a[1], a[3], a[5]))
  }

  /// Returns the coefficients of `w^0` to `w^5`.
  pub(crate) fn coefficients(&self) -> [Fp4<P>; 6] {
    [self.c0.c0, self.c1.c0, self.c0.c1, self.c1.c1, self.c0.c2, self.c1.c2]
  }

  /// Returns the power to `p`.
  pub(crate) fn frobenius(&self) -> Self {
    let mut coefficients = self.coefficients();
    for (coefficient, w_power) in coefficients.iter_mut().zip(frobenius_w_powers::<P>()) {
      *coefficient = coefficient.frobenius() * w_power;
    }
    Self::from_coefficients(coefficients)
  }

  /// Returns the power to `p^k`.
  pub(crate) fn frobenius_k(&self, k: u32) -> Self {
    (0..k).fold(*self, |f, _| f.frobenius())
  }

  /// Returns the square of an element whose power to `p^8 - p^4 + 1` is one, by
  /// the method of Granger and Scott. With `a_k` the coefficient of `w^k`,
  /// the three pairs `a_k + a_(k+3) * w^3` are squared in `Fp4[w^3]`, where
  /// `(w^3)^2 = v`.
  pub(crate) fn cyclotomic_square(&self) -> Self {
    let square = |low: Fp4<P>, high: Fp4<P>| {
      let product = low * high;
      let c0 = (low + high) * (low + high.mul_by_v()) - product - product.mul_by_v();
      (c0, product.double())
    };
    let triple = |a: Fp4<P>| a.double() + a;
    let a = self.coefficients();
    let (t0, t1) = square(a[0], a[3]);
    let (t2, t3) = square(a[1], a[4]);
    let (t4, t5) = square(a[2], a[5]);
    Self::from_coefficients([
      triple(t0) - a[0].double(),
      triple(t5.mul_by_v()) + a[1].double(),
      triple(t2) - a[2].double(),
      triple(t1) + a[3].double(),
      triple(t4) - a[4].double(),
      triple(t3) + a[5].double(),
    ])
  }

  /// Returns the product with `a + b * w + c * w^3`, the line of a D-type
  /// twist.
  pub(crate) fn mul_by_line_d(&self, a: Fp4<P>, b: Fp4<P>, c: Fp4<P>) -> Self {
    let low = self.c0.mul_by_fp4(a);
    let high = self.c1.mul_by_01(b, c);
    let cross = (self.c0 + self.c1).mul_by_01(a + b, c) - low - high;
    Self::new(low + high.mul_by_s(), cross)
  }

  /// Returns the product with `a + b * w^2 + c * w^3`, the line of an M-type
  /// twist. With `w^2 = s` that is `(a + b * s) + (c * s) * w`.
  pub(crate) fn mul_by_line_m(&self, a: Fp4<P>, b: Fp4<P>, c: Fp4<P>) -> Self {
    let low = self.c0.mul_by_01(a, b);
    let high = self.c1.mul_by_fp4(c).mul_by_s();
    let cross = (self.c0 + self.c1).mul_by_01(a, b + c) - low - high;
    Self::new(low + high.mul_by_s(), cross)
  }
}
