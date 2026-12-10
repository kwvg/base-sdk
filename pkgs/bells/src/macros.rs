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
    impl<$($gen)*> ::core::ops::Add for $ty {
      type Output = Self;

      fn add(self, rhs: Self) -> Self {
        Self { $($c: self.$c + rhs.$c),+ }
      }
    }

    impl<$($gen)*> ::core::ops::Sub for $ty {
      type Output = Self;

      fn sub(self, rhs: Self) -> Self {
        Self { $($c: self.$c - rhs.$c),+ }
      }
    }

    impl<$($gen)*> ::core::ops::Neg for $ty {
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

    impl<$($gen)*> ::core::ops::Neg for $ty {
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
    impl<$($gen)*> ::core::ops::$op for $ty {
      type Output = Self;

      fn $method(self, rhs: Self) -> Self {
        Self(self.0.$method(&rhs.0))
      }
    }
  };
}

pub(crate) use impl_monty_ops;

/// Defines a group as a newtype over the projective points of a curve, with
/// the encoding `$repr`.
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
      /// bad metadata bits and `CoordinateNotBelowModulus` for a coefficient
      /// that reaches `p`.
      ///
      /// Returns `NotOnCurve` for the abscissa of no point and `NotInSubgroup`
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
    $crate::macros::impl_group_traits!(@one $crate::group::G1<$p>, $p, G1Repr);
    $crate::macros::impl_group_traits!(@one $crate::group::G2<$p>, $p, G2Repr);
  };
  (@one $group:ty, $p:ty, $repr:ident) => {
    $crate::macros::impl_group_traits!(@mul $group, [] <$p as $crate::params::Bls24Params>::Fr);
    $crate::macros::impl_group_traits!(@mul $group, ['a] &'a <$p as $crate::params::Bls24Params>::Fr);

    impl group::Group for $group {
      type Scalar = <$p as $crate::params::Bls24Params>::Fr;

      fn try_random<R: rand_core::TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        Ok(Self::generator() * <Self::Scalar as ff::Field>::try_random(rng)?)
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

    impl group::GroupEncoding for $group {
      type Repr = <$p as $crate::params::Bls24Params>::$repr;

      fn from_bytes(bytes: &Self::Repr) -> subtle::CtOption<Self> {
        let point = Self::decode(bytes);
        subtle::CtOption::new(point.unwrap_or_default(), u8::from(point.is_ok()).into())
      }

      fn from_bytes_unchecked(bytes: &Self::Repr) -> subtle::CtOption<Self> {
        <Self as group::GroupEncoding>::from_bytes(bytes)
      }

      fn to_bytes(&self) -> Self::Repr {
        self.encode()
      }
    }

    impl group::prime::PrimeGroup for $group {}
  };
  (@mul $group:ty, [$($lt:lifetime)?] $rhs:ty) => {
    impl<$($lt)?> ::core::ops::Mul<$rhs> for $group {
      type Output = Self;

      fn mul(self, rhs: $rhs) -> Self {
        self.times(::core::borrow::Borrow::borrow(&rhs))
      }
    }

    impl<$($lt)?> ::core::ops::MulAssign<$rhs> for $group {
      fn mul_assign(&mut self, rhs: $rhs) {
        *self = *self * rhs;
      }
    }
  };
}

pub(crate) use impl_group_traits;
