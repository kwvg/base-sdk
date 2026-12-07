//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-317 against the family's laws.

use super::Params;
use crate::prelude::*;
use crate::tests::family;

use rstest::rstest;

#[rstest]
#[case::tower(family::tower_is_a_field::<Params>)]
#[case::frobenius(family::frobenius_is_the_power_to_the_prime::<Params>)]
#[case::square_roots(family::square_roots::<Params>)]
#[case::groups(family::groups_have_order_r::<Params>)]
#[case::psi(family::psi_satisfies_its_equation::<Params>)]
#[case::group_law(family::group_law::<Params>)]
#[case::pairing(family::pairing_is_bilinear::<Params>)]
#[case::encodings(family::encodings_round_trip::<Params>)]
#[case::scheme(family::scheme_round_trips::<Params>)]
#[case::scalars(family::scalar_field_constants::<Params>)]
#[case::vsss(family::vsss_feldman::<Params>)]
fn laws_of_the_family(#[case] law: fn()) {
  law();
}

/// A multiple of the generators in gnark-crypto.
#[derive(Debug, ::serde::Deserialize)]
struct MulVector {
  k: String,
  g1: [String; 2],
  g2: [[String; 4]; 2],
}

/// A pairing of multiples of the generators in gnark-crypto.
#[derive(Debug, ::serde::Deserialize)]
struct PairVector {
  a: u64,
  b: u64,
  e: Vec<String>,
}

fn fp(hex: &str) -> super::Fp {
  use crate::params::BaseField;
  super::Fp::from_be_bytes(&dash_dev::vec_from_hex(hex)).unwrap()
}

fn fp4(hexes: &[String]) -> crate::tower::Fp4<Params> {
  crate::tower::Fp4::from_coefficients([fp(&hexes[0]), fp(&hexes[1]), fp(&hexes[2]), fp(&hexes[3])])
}

#[rstest]
fn oracle_gnark() {
  use crate::group::{G1, G2};
  use crate::params::ScalarField;
  use crate::tower::{Fp12, Fp24};
  use ff::Field;
  use group::Group;

  let corpus = crate::tests::corpus("oracle_bls24_317_gnark");
  for v in corpus.vectors::<MulVector>("mul") {
    let mut k = dash_dev::vec_from_hex(&format!("{:0>64}", v.k));
    let scalar = super::Fr::from_be_bytes_reduced(&k);
    k.clear();
    let p1 = (G1::<Params>::generator() * scalar).0.affine().unwrap();
    assert_eq!((p1.x, p1.y), (fp(&v.g1[0]), fp(&v.g1[1])), "{v:?}");
    let p2 = (G2::<Params>::generator() * scalar).0.affine().unwrap();
    assert_eq!((p2.x, p2.y), (fp4(&v.g2[0]), fp4(&v.g2[1])), "{v:?}");
  }
  for v in corpus.vectors::<PairVector>("pair") {
    let e: Vec<_> = v.e.chunks(4).map(fp4).collect();
    let theirs = Fp24::new(Fp12::new(e[0], e[1], e[2]), Fp12::new(e[3], e[4], e[5]));
    let g1 = G1::<Params>::generator() * super::Fr::from(v.a);
    let g2 = G2::<Params>::generator() * super::Fr::from(v.b);
    // Both raise to `3 * (p^24 - 1) / r`, so the values agree exactly.
    assert_eq!(crate::pairing::pairing(&g1, &g2), theirs, "{v:?}");
    assert_ne!(theirs, Fp24::ONE);
  }
}
