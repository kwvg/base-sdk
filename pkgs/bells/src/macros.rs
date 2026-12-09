//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Macros that implement operators and traits on the fields and groups.

/// Implements the coefficient-wise operators and constant-time traits of a
/// struct of field elements.
macro_rules! impl_coefficient_ops {
  ([$($gen:tt)*] $ty:ty { $($c:ident),+ }) => {
    impl<$($gen)*> Add for $ty {
      type Output = Self;

      fn add(self, rhs: Self) -> Self {
        Self { $($c: self.$c + rhs.$c),+ }
      }
    }

    impl<$($gen)*> Sub for $ty {
      type Output = Self;

      fn sub(self, rhs: Self) -> Self {
        Self { $($c: self.$c - rhs.$c),+ }
      }
    }

    impl<$($gen)*> Neg for $ty {
      type Output = Self;

      fn neg(self) -> Self {
        Self { $($c: -self.$c),+ }
      }
    }

    impl<$($gen)*> ConstantTimeEq for $ty {
      fn ct_eq(&self, other: &Self) -> Choice {
        $(self.$c.ct_eq(&other.$c))&+
      }
    }

    $crate::macros::impl_coefficient_ops!(@select [$($gen)*] $ty { $($c),+ });
  };
  (@select [$($gen:tt)*] $ty:ty { $($c:ident),+ }) => {
    impl<$($gen)*> ConditionallySelectable for $ty {
      fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self { $($c: ConditionallySelectable::conditional_select(&a.$c, &b.$c, choice)),+ }
      }
    }
  };
}

pub(crate) use impl_coefficient_ops;

/// Implements the operators and constant-time traits of a field element that
/// wraps a Montgomery form.
macro_rules! impl_monty_ops {
  ([$($gen:tt)*] $ty:ty) => {
    $crate::macros::impl_monty_ops!(@binary [$($gen)*] $ty: Add add);
    $crate::macros::impl_monty_ops!(@binary [$($gen)*] $ty: Sub sub);
    $crate::macros::impl_monty_ops!(@binary [$($gen)*] $ty: Mul mul);

    impl<$($gen)*> Neg for $ty {
      type Output = Self;

      fn neg(self) -> Self {
        Self(self.0.neg())
      }
    }

    impl<$($gen)*> ConditionallySelectable for $ty {
      fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(ConditionallySelectable::conditional_select(&a.0, &b.0, choice))
      }
    }

    impl<$($gen)*> ConstantTimeEq for $ty {
      fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
      }
    }
  };
  (@binary [$($gen:tt)*] $ty:ty: $op:ident $method:ident) => {
    impl<$($gen)*> $op for $ty {
      type Output = Self;

      fn $method(self, rhs: Self) -> Self {
        Self(self.0.$method(&rhs.0))
      }
    }
  };
}

pub(crate) use impl_monty_ops;

macro_rules! impl_group {
  ($(#[$doc:meta])* $name:ident, $curve:ident, $repr:ident) => {
    $(#[$doc])*
    #[derive(Clone, Copy, Default, Eq, Hash, PartialEq)]
    pub struct $name<P: Bls24Params>(pub(crate) Projective<$curve<P>>);

    impl<P: Bls24Params> $name<P> {
      /// Reads a compressed point of the group or the point at infinity.
      ///
      /// # Errors
      ///
      /// Returns `InvalidMetadata`, `NotCompressed` or `InfinityNotZero` for
      /// bad metadata bits, `CoordinateNotBelowModulus` for a coefficient not
      /// below `p`, `NotOnCurve` when no point has the abscissa and
      /// `NotInSubgroup` for a point outside the group.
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
/// one curve, by the name of its scalar type.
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
        <Self as group::GroupEncoding>::from_bytes(bytes)
      }

      fn to_bytes(&self) -> Self::Repr {
        self.encode()
      }
    }

    impl group::prime::PrimeGroup for $crate::group::$name<$p> {}
  };
}

pub(crate) use impl_group_traits;
