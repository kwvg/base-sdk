//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 against the laws of the crate and its own vectors.

use super::{Fp, Params};
use crate::field::Element;
use crate::tests::{encoding, fields, groups, hash, pairing, scheme};

use rstest::rstest;

#[rstest]
#[case::tower(fields::tower_is_a_field::<Params>)]
#[case::frobenius(fields::frobenius_is_the_power_to_the_prime::<Params>)]
#[case::square_roots(fields::square_roots::<Params>)]
#[case::signs(fields::signs::<Params>)]
#[case::base_field_bytes(fields::base_field_bytes::<Params>)]
#[case::scalar_field(fields::scalar_field::<Params>)]
#[case::subgroup_checks(groups::subgroup_checks::<Params>)]
#[case::psi(groups::psi::<Params>)]
#[case::group_law(groups::group_law::<Params>)]
#[case::group_traits(groups::group_traits::<Params>)]
#[case::vsss_feldman(groups::vsss_feldman::<Params>)]
#[case::encodings(encoding::encodings::<Params>)]
#[case::rfc9380_xmd(hash::rfc9380_xmd)]
#[case::svdw(hash::svdw::<Params>)]
#[case::hash_to_curve(hash::hash_to_curve::<Params>)]
#[case::final_exponent(pairing::final_exponent::<Params>)]
#[case::bilinearity(pairing::bilinearity::<Params>)]
#[case::secret_keys(scheme::secret_keys::<Params>)]
#[case::verify(scheme::verify::<Params>)]
#[case::aggregates(scheme::aggregates::<Params>)]
#[case::threshold(scheme::threshold::<Params>)]
fn laws(#[case] law: fn()) {
  law();
}

/// `p - 1` in hex, as `consts.rs` writes elements and `Debug` prints them.
const P_MINUS_ONE: &str = concat!(
  "155556ffff39ca9bfcedf2b4f9c0ecf6cb8ac8495d187e8c32ea0103e01090bb",
  "626e85bf7c18a0f0cfcb5c6071bad3d2ee63bd076e8d9300a13d118db8bfd2aa",
);

#[rstest]
fn base_field_hex() {
  let minus_one = Fp::from_be_hex(P_MINUS_ONE);
  assert_eq!(minus_one, -Fp::ONE);
  assert_eq!(alloc::format!("{minus_one:?}"), alloc::format!("Fp(0x{P_MINUS_ONE})"));
}
