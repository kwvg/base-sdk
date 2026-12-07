//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The groups G1 and G2, their curves and their `group` traits.

use crate::curve::{CurveSpec, Projective};
use crate::encoding::{self, EncodedCurve};
use crate::error::Error;
use crate::macros::impl_group;
use crate::params::{BaseField, Bls24Params, Twist};
use crate::tower::{Fp4, frobenius_w_powers};

use ff::Field;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::marker::PhantomData;
use core::ops::{Add, Neg};

/// The curve over the base field of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct G1Curve<P>(PhantomData<P>);

impl<P: Bls24Params> G1Curve<P> {
  /// The generator.
  pub(crate) fn generator() -> Projective<Self> {
    let [x, y] = P::G1_GENERATOR;
    Projective::from_affine(x, y)
  }

  /// Returns `(1 - u) * point`, which takes every point of the curve into G1.
  pub(crate) fn clear_cofactor(point: &Projective<Self>) -> Projective<Self> {
    let multiple = point.mul_vartime_u64(P::SEED_ABS);
    // `1 - u` is `1 + |u|` for a negative seed and `1 - |u|` for a positive.
    let multiple = if P::SEED_NEGATIVE { multiple } else { multiple.neg() };
    point.add(&multiple)
  }
}

impl<P: Bls24Params> CurveSpec for G1Curve<P> {
  type Base = P::Fp;
  type Scalar = P::Fr;

  fn b() -> P::Fp {
    P::B
  }
}

impl<P: Bls24Params> EncodedCurve for G1Curve<P> {
  const X_BYTES: usize = <P::Fp as BaseField>::BYTES;

  fn read_x(bytes: &[u8]) -> Result<P::Fp, Error> {
    Option::from(P::Fp::from_be_bytes(bytes)).ok_or(Error::CoordinateNotBelowModulus)
  }

  fn write_x(x: &P::Fp, out: &mut [u8]) {
    x.write_be_bytes(out);
  }

  /// The map `(x, y) -> (BETA * x, y)` satisfies `m^2 + m + 1 = 0`, and `r` is
  /// `(-u^4)^2 + (-u^4) + 1`. A point the map takes to `-u^4` times itself is
  /// therefore taken to infinity by `r`, and every point of G1 is such a point.
  fn is_torsion_free(point: &Projective<Self>) -> bool {
    let mut product = *point;
    for _ in 0..4 {
      product = product.mul_vartime_u64(P::SEED_ABS);
    }
    let image = Projective {
      x: point.x * P::BETA,
      y: -point.y,
      z: point.z,
    };
    product == image
  }
}

/// Returns the image of `(x, y)` under `(x, y) -> (BETA * x, y)`.
#[cfg(test)]
pub(crate) fn endomorphism<P: Bls24Params>(point: &Projective<G1Curve<P>>) -> Projective<G1Curve<P>> {
  Projective {
    x: point.x * P::BETA,
    ..*point
  }
}

/// The twist of `P` that carries G2.
///
/// A point `(x, y)` of a D-type twist stands for `(x * w^2, y * w^3)` on the
/// curve over `Fp24`, and one of an M-type twist for `(x / w^2, y / w^3)`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct G2Curve<P>(PhantomData<P>);

impl<P: Bls24Params> G2Curve<P> {
  /// The generator.
  pub(crate) fn generator() -> Projective<Self> {
    let [x, y] = P::G2_GENERATOR;
    Projective::from_affine(Fp4::from_coefficients(x), Fp4::from_coefficients(y))
  }

  /// Returns the image of a point under the map that is the power to `p` on
  /// the curve over `Fp24`.
  pub(crate) fn psi(point: &Projective<Self>) -> Projective<Self> {
    let powers = frobenius_w_powers::<P>();
    let (to_x, to_y) = match P::TWIST {
      Twist::D => (powers[2], powers[3]),
      // `w^(p - 1)` is no zero, nor are its powers.
      Twist::M => (
        powers[2].invert().unwrap_or(Fp4::ZERO),
        powers[3].invert().unwrap_or(Fp4::ZERO),
      ),
    };
    Projective {
      x: point.x.frobenius() * to_x,
      y: point.y.frobenius() * to_y,
      z: point.z.frobenius(),
    }
  }

  /// Returns `u * point` for the signed seed `u`.
  pub(crate) fn mul_by_seed(point: &Projective<Self>) -> Projective<Self> {
    let multiple = point.mul_vartime_u64(P::SEED_ABS);
    if P::SEED_NEGATIVE {
      multiple.neg()
    } else {
      multiple
    }
  }
}

impl<P: Bls24Params> CurveSpec for G2Curve<P> {
  type Base = Fp4<P>;
  type Scalar = P::Fr;

  fn b() -> Fp4<P> {
    Fp4::from_coefficients(P::B_TWIST)
  }
}

impl<P: Bls24Params> EncodedCurve for G2Curve<P> {
  const X_BYTES: usize = 4 * <P::Fp as BaseField>::BYTES;

  fn read_x(bytes: &[u8]) -> Result<Fp4<P>, Error> {
    let size = <P::Fp as BaseField>::BYTES;
    let mut coefficients = [P::Fp::ZERO; 4];
    for (k, coefficient) in coefficients.iter_mut().enumerate() {
      let offset = (3 - k) * size;
      *coefficient =
        Option::from(P::Fp::from_be_bytes(&bytes[offset..offset + size])).ok_or(Error::CoordinateNotBelowModulus)?;
    }
    Ok(Fp4::from_coefficients(coefficients))
  }

  fn write_x(x: &Fp4<P>, out: &mut [u8]) {
    let size = <P::Fp as BaseField>::BYTES;
    for (k, coefficient) in x.coefficients().iter().enumerate() {
      let offset = (3 - k) * size;
      coefficient.write_be_bytes(&mut out[offset..offset + size]);
    }
  }

  /// The map `m` of [`G2Curve::psi`] satisfies `m^2 - (u + 1) * m + p = 0`.
  /// A point it takes to `u` times itself is therefore taken to infinity by
  /// `p - u`, which is `r` times the cofactor of G1. That cofactor is coprime
  /// to the order of the twist divided by `r`, so the point has order `r`. On
  /// G2 the map is `p`, which is `u` modulo `r`.
  fn is_torsion_free(point: &Projective<Self>) -> bool {
    Self::psi(point) == Self::mul_by_seed(point)
  }
}

impl_group!(
  /// A point of G1, the group of order `r` over the base field.
  G1,
  G1Curve,
  G1Repr
);

impl_group!(
  /// A point of G2, the group of order `r` over `Fp4`.
  G2,
  G2Curve,
  G2Repr
);
