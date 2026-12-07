//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Macros that implement operators and traits on the fields and groups.

/// Implements the reference, assigning and folding operators of a field from
/// its by-value `Add`, `Sub`, `Mul` and `Neg`.
macro_rules! impl_field_ops {
  ([$($gen:tt)*] $ty:ty) => {
    impl<'a, $($gen)*> ::core::ops::Add<&'a Self> for $ty {
      type Output = Self;

      fn add(self, rhs: &'a Self) -> Self {
        self + *rhs
      }
    }

    impl<'a, $($gen)*> ::core::ops::Sub<&'a Self> for $ty {
      type Output = Self;

      fn sub(self, rhs: &'a Self) -> Self {
        self - *rhs
      }
    }

    impl<'a, $($gen)*> ::core::ops::Mul<&'a Self> for $ty {
      type Output = Self;

      fn mul(self, rhs: &'a Self) -> Self {
        self * *rhs
      }
    }

    impl<$($gen)*> ::core::ops::AddAssign for $ty {
      fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
      }
    }

    impl<'a, $($gen)*> ::core::ops::AddAssign<&'a Self> for $ty {
      fn add_assign(&mut self, rhs: &'a Self) {
        *self = *self + *rhs;
      }
    }

    impl<$($gen)*> ::core::ops::SubAssign for $ty {
      fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
      }
    }

    impl<'a, $($gen)*> ::core::ops::SubAssign<&'a Self> for $ty {
      fn sub_assign(&mut self, rhs: &'a Self) {
        *self = *self - *rhs;
      }
    }

    impl<$($gen)*> ::core::ops::MulAssign for $ty {
      fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
      }
    }

    impl<'a, $($gen)*> ::core::ops::MulAssign<&'a Self> for $ty {
      fn mul_assign(&mut self, rhs: &'a Self) {
        *self = *self * *rhs;
      }
    }

    impl<$($gen)*> ::core::iter::Sum for $ty {
      fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(<Self as ff::Field>::ZERO, |acc, x| acc + x)
      }
    }

    impl<'a, $($gen)*> ::core::iter::Sum<&'a Self> for $ty {
      fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.fold(<Self as ff::Field>::ZERO, |acc, x| acc + *x)
      }
    }

    impl<$($gen)*> ::core::iter::Product for $ty {
      fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(<Self as ff::Field>::ONE, |acc, x| acc * x)
      }
    }

    impl<'a, $($gen)*> ::core::iter::Product<&'a Self> for $ty {
      fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.fold(<Self as ff::Field>::ONE, |acc, x| acc * *x)
      }
    }
  };
}

pub(crate) use impl_field_ops;

macro_rules! impl_group {
  ($(#[$doc:meta])* $name:ident, $curve:ident, $repr:ident) => {
    $(#[$doc])*
    #[derive(Clone, Copy, Default, Eq, Hash, PartialEq)]
    pub struct $name<P: Bls24Params>(pub(crate) Projective<$curve<P>>);

    impl<P: Bls24Params> $name<P> {
      /// Reads a point of the group or the point at infinity.
      ///
      /// # Errors
      ///
      /// Returns `NotCompressed`, `InfinityWithSign` or `InfinityNotZero` for
      /// bad flags, `CoordinateNotBelowModulus` for a coefficient not below
      /// `p`, `NotOnCurve` when no point has the abscissa and `NotInSubgroup`
      /// for a point outside the group.
      pub fn decode(bytes: &P::$repr) -> Result<Self, crate::error::Error> {
        encoding::decode::<$curve<P>>(bytes.as_ref()).map(Self)
      }

      /// The point at infinity.
      pub fn infinity() -> Self {
        Self(Projective::IDENTITY)
      }

      /// The generator of the group.
      pub fn base_point() -> Self {
        Self($curve::<P>::generator())
      }

      /// Whether this is the point at infinity.
      pub fn is_infinity(&self) -> bool {
        self.0.is_identity().into()
      }

      /// Returns the point times a scalar, in constant time.
      pub fn times(&self, scalar: &P::Fr) -> Self {
        Self(self.0.mul_ct(scalar))
      }

      /// Reads a point of the curve, which need not be in the group.
      ///
      /// The sum of two such points whose difference has order 2 is wrong, as
      /// the complete formulas hold only off that case. Add points of the
      /// group only.
      ///
      /// # Errors
      ///
      /// Those of [`Self::decode`] but `NotInSubgroup`.
      pub fn decode_unchecked(bytes: &P::$repr) -> Result<Self, crate::error::Error> {
        encoding::decode_on_curve::<$curve<P>>(bytes.as_ref()).map(Self)
      }

      /// Writes the point, compressed.
      pub fn encode(&self) -> P::$repr {
        let mut repr = P::$repr::default();
        encoding::encode(&self.0, repr.as_mut());
        repr
      }
    }

    impl<P: Bls24Params> Debug for $name<P> {
      fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(f, concat!(stringify!($name), "({:x?})"), self.encode().as_ref())
      }
    }

    impl<P: Bls24Params> Add for $name<P> {
      type Output = Self;

      fn add(self, rhs: Self) -> Self {
        Self(self.0.add(&rhs.0))
      }
    }

    impl<P: Bls24Params> Neg for $name<P> {
      type Output = Self;

      fn neg(self) -> Self {
        Self(self.0.neg())
      }
    }

    $crate::util::impl_group_ops!([P: Bls24Params] $name<P>, Self(Projective::IDENTITY));

    impl<P: Bls24Params> ConditionallySelectable for $name<P> {
      fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(Projective::conditional_select(&a.0, &b.0, choice))
      }
    }

    impl<P: Bls24Params> ConstantTimeEq for $name<P> {
      fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
      }
    }
  };
}

pub(crate) use impl_group;

/// Implements scalar multiplication and the `group` traits on G1 and G2 of
/// one curve. They need the curve's scalar type by name, which a generic impl
/// cannot tell apart from a reference to it.
macro_rules! impl_group_traits {
  ($p:ty) => {
    $crate::macros::impl_group_traits!(@one $p, G1, G1Repr);
    $crate::macros::impl_group_traits!(@one $p, G2, G2Repr);
  };
  (@one $p:ty, $name:ident, $repr:ident) => {
    impl ::core::ops::Mul<<$p as $crate::params::Bls24Params>::Fr> for $crate::group::$name<$p> {
      type Output = Self;

      fn mul(self, rhs: <$p as $crate::params::Bls24Params>::Fr) -> Self {
        Self(self.0.mul_ct(&rhs))
      }
    }

    impl<'a> ::core::ops::Mul<&'a <$p as $crate::params::Bls24Params>::Fr> for $crate::group::$name<$p> {
      type Output = Self;

      fn mul(self, rhs: &'a <$p as $crate::params::Bls24Params>::Fr) -> Self {
        Self(self.0.mul_ct(rhs))
      }
    }

    impl ::core::ops::MulAssign<<$p as $crate::params::Bls24Params>::Fr> for $crate::group::$name<$p> {
      fn mul_assign(&mut self, rhs: <$p as $crate::params::Bls24Params>::Fr) {
        *self = *self * rhs;
      }
    }

    impl<'a> ::core::ops::MulAssign<&'a <$p as $crate::params::Bls24Params>::Fr> for $crate::group::$name<$p> {
      fn mul_assign(&mut self, rhs: &'a <$p as $crate::params::Bls24Params>::Fr) {
        *self = *self * rhs;
      }
    }

    impl group::Group for $crate::group::$name<$p> {
      type Scalar = <$p as $crate::params::Bls24Params>::Fr;

      fn try_random<R: rand_core::TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        Ok(Self::generator() * <<$p as $crate::params::Bls24Params>::Fr as ff::Field>::try_random(rng)?)
      }

      fn identity() -> Self {
        Self::infinity()
      }

      fn generator() -> Self {
        Self::base_point()
      }

      fn is_identity(&self) -> subtle::Choice {
        self.0.is_identity()
      }

      fn double(&self) -> Self {
        Self(self.0.double())
      }
    }

    impl group::GroupEncoding for $crate::group::$name<$p> {
      type Repr = <$p as $crate::params::Bls24Params>::$repr;

      fn from_bytes(bytes: &Self::Repr) -> subtle::CtOption<Self> {
        match Self::decode(bytes) {
          Ok(point) => subtle::CtOption::new(point, subtle::Choice::from(1)),
          Err(_) => subtle::CtOption::new(<Self as group::Group>::identity(), subtle::Choice::from(0)),
        }
      }

      fn from_bytes_unchecked(bytes: &Self::Repr) -> subtle::CtOption<Self> {
        match Self::decode_unchecked(bytes) {
          Ok(point) => subtle::CtOption::new(point, subtle::Choice::from(1)),
          Err(_) => subtle::CtOption::new(<Self as group::Group>::identity(), subtle::Choice::from(0)),
        }
      }

      fn to_bytes(&self) -> Self::Repr {
        self.encode()
      }
    }

    impl group::prime::PrimeGroup for $crate::group::$name<$p> {}
  };
}

pub(crate) use impl_group_traits;
