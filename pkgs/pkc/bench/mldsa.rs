//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks for the `mldsa` (ML-DSA-65) feature

use crate::common::mldsa::ALICE_SK;

use dash_pkc::mldsa::{MlDsaPublicKey, MlDsaSecretKey};

#[divan::bench]
fn keygen(bencher: divan::Bencher) {
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| MlDsaSecretKey::from_bytes(&ALICE_SK));
}

#[divan::bench]
fn deser_public_key(bencher: divan::Bencher) {
  let bytes = MlDsaSecretKey::from_bytes(&ALICE_SK).public_key().to_bytes();
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| MlDsaPublicKey::from_bytes(&bytes));
}
