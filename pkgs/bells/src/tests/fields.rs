//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The base field, its tower and the scalar field.

use super::{be_words, modulus_be, order_be, sample_fp, sample_fp24, sample_fp4, TestRng};
use crate::field::{Element, QuadraticConfig, SignedField};
use crate::params::{BaseField, Bls24Params, ScalarField};
use crate::prelude::*;
use crate::tower::{Fp12, Fp2, Fp24, Fp4, Fp4Config};

use ff::{Field, PrimeField};
use zeroize::Zeroize;

fn check_field<F: Element>(elements: &[F]) {
  let [a, b, c] = [elements[0], elements[1], elements[2]];
  assert_eq!((a * b) * c, a * (b * c));
  assert_eq!(a * b, b * a);
  assert_eq!(a * (b + c), a * b + a * c);
  assert_eq!(a * (b - c), a * b - a * c);
  assert_eq!(a.square(), a * a);
  assert_eq!(a.double(), a + a);
  assert_eq!(a * F::ONE, a);
  assert_eq!(a + -a, F::ZERO);
  assert_eq!(a * a.invert().unwrap(), F::ONE);
  assert!(bool::from(F::ZERO.invert().is_none()));
  assert!(bool::from(F::ZERO.is_zero()) && !bool::from(a.is_zero()));
  assert_ne!(F::ONE, F::ZERO);
  assert!(bool::from(a.ct_eq(&a)) && !bool::from(a.ct_eq(&(a + F::ONE))));
  assert_eq!(a.pow_vartime(&[5]), a.square().square() * a);
  assert_eq!(a.pow_vartime(&[0, 1]), (0..64).fold(a, |x, _| x.square()));
}

/// The extensions are fields that adjoin the roots the tower names.
pub(crate) fn tower_is_a_field<P: Bls24Params>() {
  let fp4 = sample_fp4::<P>(18);
  let fp2: Vec<Fp2<P>> = fp4.iter().map(|a| a.c0).collect();
  let fp12: Vec<Fp12<P>> = fp4.chunks(3).map(|c| Fp12::new(c[0], c[1], c[2])).collect();
  let fp24: Vec<Fp24<P>> = fp12.chunks(2).map(|c| Fp24::new(c[0], c[1])).collect();
  check_field(&sample_fp::<P>(3));
  check_field(&fp2);
  check_field(&fp4);
  check_field(&fp12);
  check_field(&fp24);

  let u = Fp2::<P>::new(P::Fp::ZERO, P::Fp::ONE);
  assert_eq!(u.square(), -Fp2::ONE);
  let v = Fp4::<P>::new(Fp2::ZERO, Fp2::ONE);
  assert_eq!(v.square(), Fp4::new(Fp2::ONE + u, Fp2::ZERO));
  assert_eq!(Fp4Config::<P>::mul_by_non_residue(u), (Fp2::ONE + u) * u);
  let s = Fp12::<P>::new(Fp4::ZERO, Fp4::ONE, Fp4::ZERO);
  assert_eq!(s * s * s, Fp12::new(v, Fp4::ZERO, Fp4::ZERO));
  let mut coefficients = [Fp4::ZERO; 6];
  coefficients[1] = Fp4::ONE;
  let w = Fp24::<P>::from_coefficients(coefficients);
  assert_eq!(w.square(), Fp24::new(s, Fp12::ZERO));
  for a in &fp24[..2] {
    assert_eq!(Fp24::from_coefficients(a.coefficients()), *a);
    assert_eq!(a.conjugate(), a.frobenius_k(12));
  }
}

/// The Frobenius constants give the power to `p`.
pub(crate) fn frobenius_is_the_power_to_the_prime<P: Bls24Params>() {
  let p = be_words(&modulus_be::<P>());
  for a in sample_fp4::<P>(2) {
    assert_eq!(a.frobenius(), a.pow_vartime(&p));
  }
  for a in sample_fp24::<P>(1) {
    assert_eq!(a.frobenius(), a.pow_vartime(&p));
    assert_eq!(a.frobenius_k(2), a.pow_vartime(&p).pow_vartime(&p));
  }
}

/// Square roots exist exactly for squares, and come with either sign.
pub(crate) fn square_roots<P: Bls24Params>() {
  for a in sample_fp::<P>(6) {
    let root = a.square().sqrt().unwrap();
    assert!(root == a || root == -a);
    assert!(bool::from((-a.square()).sqrt().is_none()));
  }
  let v = Fp4::<P>::new(Fp2::ZERO, Fp2::ONE);
  for a in sample_fp4::<P>(6) {
    let root = a.square().sqrt().unwrap();
    assert!(root == a || root == -a);
    assert!(bool::from((v * a.square()).sqrt().is_none()));
  }
  let a = sample_fp::<P>(1)[0];
  for base in [a.square(), -a.square()] {
    let lifted = Fp2::<P>::new(base, P::Fp::ZERO);
    assert_eq!(lifted.sqrt().unwrap().square(), lifted);
  }
  let b = sample_fp4::<P>(1)[0].c0;
  for base in [b.square(), (Fp2::ONE + Fp2::new(P::Fp::ZERO, P::Fp::ONE)) * b.square()] {
    let lifted = Fp4::<P>::new(base, Fp2::ZERO);
    assert_eq!(lifted.sqrt().unwrap().square(), lifted);
  }
  assert_eq!(Fp4::<P>::ZERO.sqrt().unwrap(), Fp4::ZERO);
}

/// `sign_GF_p` and its extension by the highest coefficient that is not zero,
/// the pairing-friendly curves draft, section 5.1.
pub(crate) fn signs<P: Bls24Params>() {
  let half = P::Fp::ONE_HALF;
  assert!(bool::from(half.is_larger_than_negative()));
  assert!(!bool::from((half - P::Fp::ONE).is_larger_than_negative()));
  assert!(!bool::from(P::Fp::ZERO.is_larger_than_negative()));
  let (small, large) = (P::Fp::ONE, -P::Fp::ONE);
  for index in 0..4 {
    for (top, larger) in [(small, false), (large, true)] {
      let mut coefficients = [P::Fp::ZERO; 4];
      coefficients[index] = top;
      for lower in &mut coefficients[..index] {
        *lower = if larger { small } else { large };
      }
      let element = Fp4::<P>::from_coefficients(coefficients);
      assert_eq!(bool::from(element.is_larger_than_negative()), larger, "{index}");
    }
  }
  assert!(!bool::from(Fp4::<P>::ZERO.is_larger_than_negative()));
}

/// Base field elements read and write as section 5.3 of the pairing-friendly
/// curves draft writes coordinates, and reduce wide inputs modulo `p`.
pub(crate) fn base_field_bytes<P: Bls24Params>() {
  let p = modulus_be::<P>();
  let mut below = p.clone();
  *below.last_mut().unwrap() -= 1;
  assert_eq!(P::Fp::from_be_bytes(&below).unwrap(), -P::Fp::ONE);
  assert!(bool::from(P::Fp::from_be_bytes(&p).is_none()));
  assert!(bool::from(P::Fp::from_be_bytes(&p[1..]).is_none()));
  let mut out = vec![0u8; P::Fp::BYTES];
  (-P::Fp::ONE).write_be_bytes(&mut out);
  assert_eq!(out, below);

  assert_eq!(P::Fp::from_be_bytes_reduced(&p), P::Fp::ZERO);
  assert_eq!(P::Fp::from_be_bytes_reduced(&[]), P::Fp::ZERO);
  assert_eq!(P::Fp::from_be_bytes_reduced(&[7]), P::Fp::small(7));
  let mut wide = vec![0u8; 2 * P::Fp::BYTES + 5];
  wide[0] = 1;
  wide[P::Fp::BYTES + 4] = 2;
  let shift = P::Fp::small(256);
  let expected =
    shift.pow_vartime(&[wide.len() as u64 - 1]) + P::Fp::small(2) * shift.pow_vartime(&[P::Fp::BYTES as u64]);
  assert_eq!(P::Fp::from_be_bytes_reduced(&wide), expected);

  assert!(bool::from(P::Fp::ONE.is_odd()) && !bool::from((-P::Fp::ONE).is_odd()));
  assert_eq!(P::Fp::small(2) * P::Fp::ONE_HALF, P::Fp::ONE);
}

/// The scalar field: its encoding of section 5.2 of the pairing-friendly
/// curves draft, its arithmetic and `ff`'s constants.
pub(crate) fn scalar_field<P: Bls24Params>() {
  let r = order_be::<P>();
  let mut below = r.clone();
  *below.last_mut().unwrap() -= 1;
  let repr = |bytes: &[u8]| {
    let mut repr = <P::Fr as PrimeField>::Repr::default();
    repr.as_mut().copy_from_slice(bytes);
    repr
  };
  assert_eq!(P::Fr::from_repr(repr(&below)).unwrap(), -P::Fr::ONE);
  assert!(bool::from(P::Fr::from_repr(repr(&r)).is_none()));
  assert_eq!(P::Fr::from_repr(repr(&vec![0; r.len()])).unwrap(), P::Fr::ZERO);
  assert_eq!((-P::Fr::ONE).to_repr().as_ref(), below.as_slice());
  assert_eq!(P::Fr::from_be_bytes_reduced(&r), P::Fr::ZERO);
  let mut wide = vec![0u8; 2 * P::Fr::BYTES + 5];
  wide[0] = 3;
  let expected = P::Fr::from(3) * P::Fr::from(256).pow_vartime([wide.len() as u64 - 1]);
  assert_eq!(P::Fr::from_be_bytes_reduced(&wide), expected);

  let (a, b) = (P::Fr::from(0x1234_5678_9abc), P::Fr::from(0x0fed_cba9));
  assert_eq!(a * a.invert().unwrap(), P::Fr::ONE);
  assert!(bool::from(P::Fr::ZERO.invert().is_none()));
  assert_eq!(a.square(), a * a);
  assert_eq!(a.double(), a + a);
  assert_eq!(a - b + b, a);
  let root = a.square().sqrt().unwrap();
  assert!(root == a || root == -a);
  assert!(bool::from(P::Fr::MULTIPLICATIVE_GENERATOR.sqrt().is_none()));
  let (is_square, root) = P::Fr::sqrt_ratio(&(a.square() * b), &b);
  assert!(bool::from(is_square) && (root == a || root == -a));
  assert!(bool::from(P::Fr::from(3).is_odd()) && !bool::from(P::Fr::from(4).is_odd()));
  assert_eq!(alloc::format!("{a:?}"), "Fr(..)");
  let mut wiped = a;
  wiped.zeroize();
  assert_eq!(wiped, P::Fr::ZERO);
  let mut rng = TestRng(9);
  let random = [(); 2].map(|()| P::Fr::try_random(&mut rng).unwrap());
  assert_ne!(random[0], random[1]);
  for scalar in random {
    assert_ne!(scalar.to_repr().as_ref()[..16], [0; 16]);
  }

  let mut c = a;
  c += b;
  c -= &b;
  c *= &b;
  assert_eq!(c, a * b);
  assert_eq!([a, b].iter().sum::<P::Fr>(), a + b);
  assert_eq!([a, b].into_iter().product::<P::Fr>(), a * b);

  assert_eq!(P::Fr::TWO_INV * P::Fr::from(2), P::Fr::ONE);
  assert_eq!(P::Fr::ROOT_OF_UNITY * P::Fr::ROOT_OF_UNITY_INV, P::Fr::ONE);
  let mut root = P::Fr::ROOT_OF_UNITY;
  for _ in 0..P::Fr::S {
    assert_ne!(root, P::Fr::ONE);
    root = root.square();
  }
  assert_eq!(root, P::Fr::ONE);
  assert_eq!(
    P::Fr::DELTA,
    P::Fr::MULTIPLICATIVE_GENERATOR.pow_vartime([1u64 << P::Fr::S])
  );
  assert_eq!(P::Fr::NUM_BITS as usize, 8 * r.len() - r[0].leading_zeros() as usize);
  let ones = |bits: u32| {
    let mut bytes = vec![0u8; r.len()];
    for bit in 0..bits as usize {
      bytes[r.len() - 1 - bit / 8] |= 1 << (bit % 8);
    }
    repr(&bytes)
  };
  assert!(bool::from(P::Fr::from_repr(ones(P::Fr::CAPACITY)).is_some()));
  assert!(bool::from(P::Fr::from_repr(ones(P::Fr::CAPACITY + 1)).is_none()));
}
