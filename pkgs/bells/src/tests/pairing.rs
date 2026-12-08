//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The optimal ate pairing and its final exponentiation.

use super::{be_words, modulus_be, order_be, sample_fp24};
use crate::field::Element;
use crate::group::{G1, G2};
use crate::pairing::{final_exponentiation, miller_loop, pairing_product_is_one};
use crate::params::Bls24Params;
use crate::prelude::*;
use crate::tower::Fp24;

use group::Group;

/// The pairing of one pair.
pub(crate) fn pairing<P: Bls24Params>(a: &G1<P>, b: &G2<P>) -> Fp24<P> {
  final_exponentiation(miller_loop(&[(*a, *b)]))
}

fn trim(mut words: Vec<u64>) -> Vec<u64> {
  while words.last() == Some(&0) {
    words.pop();
  }
  words
}

fn add(a: &[u64], b: &[u64]) -> Vec<u64> {
  let mut out = Vec::new();
  let mut carry = 0u128;
  for index in 0..a.len().max(b.len()) {
    let sum = u128::from(*a.get(index).unwrap_or(&0)) + u128::from(*b.get(index).unwrap_or(&0)) + carry;
    out.push(sum as u64);
    carry = sum >> 64;
  }
  out.push(carry as u64);
  trim(out)
}

/// `a - b`, for `a` not below `b`.
fn sub(a: &[u64], b: &[u64]) -> Vec<u64> {
  let mut out = Vec::new();
  let mut borrow = false;
  for (index, word) in a.iter().enumerate() {
    let (difference, under) = word.overflowing_sub(*b.get(index).unwrap_or(&0));
    let (difference, under_borrow) = difference.overflowing_sub(u64::from(borrow));
    out.push(difference);
    borrow = under || under_borrow;
  }
  assert!(!borrow);
  trim(out)
}

fn mul(a: &[u64], b: &[u64]) -> Vec<u64> {
  let mut out = vec![0u64; a.len() + b.len()];
  for (i, x) in a.iter().enumerate() {
    let mut carry = 0u128;
    for (j, y) in b.iter().enumerate() {
      let product = u128::from(*x) * u128::from(*y) + u128::from(out[i + j]) + carry;
      out[i + j] = product as u64;
      carry = product >> 64;
    }
    out[i + b.len()] = carry as u64;
  }
  trim(out)
}

/// `final_exponentiation` raises to `3 * (p^24 - 1) / r`. The hard part of
/// the exponent is `lambda = 3 * (p^8 - p^4 + 1) / r`, checked by its product
/// with `r`, and the easy part `(p^12 - 1) * (p^4 + 1)` is a Frobenius map.
pub(crate) fn final_exponent<P: Bls24Params>() {
  let p = be_words(&modulus_be::<P>());
  let r = be_words(&order_be::<P>());
  let s = [P::SEED_ABS];
  let one = [1u64];
  let (s2, p2) = (mul(&s, &s), mul(&p, &p));
  let (s4, p4) = (mul(&s2, &s2), mul(&p2, &p2));
  let lambda = [
    mul(&add(&s, &one), &add(&s, &one)),
    sub(&p, &s),
    add(&s2, &p2),
    sub(&add(&s4, &p4), &one),
  ]
  .iter()
  .fold(one.to_vec(), |product, factor| mul(&product, factor));
  let lambda = add(&lambda, &[3]);
  let phi = sub(&add(&mul(&p4, &p4), &one), &p4);
  assert_eq!(mul(&lambda, &r), mul(&phi, &[3]));

  for f in sample_fp24::<P>(1) {
    let easy = f.frobenius_k(12) * f.invert().unwrap();
    let easy = easy.frobenius_k(4) * easy;
    assert_eq!(final_exponentiation(f), easy.pow_vartime(&lambda));
  }
}

/// The pairing is bilinear and not degenerate, products of pairings multiply
/// their Miller functions, and a point at infinity pairs to one.
pub(crate) fn bilinearity<P: Bls24Params>()
where
  G1<P>: Group<Scalar = P::Fr>,
  G2<P>: Group<Scalar = P::Fr>,
{
  let (g1, g2) = (G1::<P>::generator(), G2::<P>::generator());
  let e = pairing(&g1, &g2);
  assert_ne!(e, Fp24::ONE);
  assert_eq!(e.pow_vartime(&be_words(&order_be::<P>())), Fp24::ONE);

  let (a, b) = (0x1234_5678_9abc_def1u64, 0x0fed_cba9_8765_4321u64);
  let (fa, fb) = (P::Fr::from(a), P::Fr::from(b));
  assert_eq!(pairing(&(g1 * fa), &g2), e.pow_vartime(&[a]));
  assert_eq!(pairing(&g1, &(g2 * fb)), e.pow_vartime(&[b]));
  assert_eq!(pairing(&(g1 * fa), &(g2 * fb)), e.pow_vartime(&[a]).pow_vartime(&[b]));
  assert_eq!(pairing(&-g1, &g2), e.conjugate());

  let pairs = [(g1 * fa, g2), (g1, g2 * fb)];
  assert_eq!(miller_loop(&pairs), miller_loop(&pairs[..1]) * miller_loop(&pairs[1..]));
  assert!(pairing_product_is_one(&[(g1 * fa, g2 * fb), (-(g1 * fb), g2 * fa)]));
  assert!(!pairing_product_is_one(&[(g1, g2)]));
  assert!(pairing_product_is_one::<P>(&[]));
  assert!(pairing_product_is_one(&[(G1::identity(), g2), (g1, G2::identity())]));
}
