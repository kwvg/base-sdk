//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks for the `mlkem` (ML-KEM-768) feature

use crate::common::mlkem::ALICE_DK;

use dash_pkc::mlkem::{MlKemDecapKey, MlKemEncapKey};

fn test_key() -> MlKemDecapKey {
  MlKemDecapKey::from_bytes(&ALICE_DK)
}

#[divan::bench]
fn keygen(bencher: divan::Bencher) {
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| MlKemDecapKey::from_bytes(&ALICE_DK));
}

#[divan::bench]
fn deser_encap_key(bencher: divan::Bencher) {
  let bytes = test_key().encap_key().to_bytes();
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| MlKemEncapKey::from_bytes(&bytes).unwrap());
}
