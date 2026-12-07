//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-477 against the family's laws.

use super::Params;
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
#[case::group_operators(family::group_operators::<Params>)]
#[case::field_operators(family::field_operators::<Params>)]
#[case::refusals(family::scheme_refusals::<Params>)]
fn laws_of_the_family(#[case] law: fn()) {
  law();
}

#[rstest]
fn oracle_kamel() {
  let corpus = crate::tests::corpus("oracle_bls24_477_kamel");
  crate::tests::check_multiples::<Params>(&corpus.vectors("mul"));
  crate::tests::check_traces::<Params>(&corpus.vectors("mul"), &corpus.vectors("pair"));
}
