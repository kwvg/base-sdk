//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks.

#![expect(clippy::unwrap_used, reason = "benchmark setup")]

use bells::p509::{B24509PublicKey, B24509SecretKey, B24509Signature};

fn keys() -> (B24509SecretKey, B24509PublicKey, B24509Signature) {
  let sk = B24509SecretKey::key_gen(&[7; 32], b"").unwrap();
  let pk = sk.public_key();
  let sig = sk.sign(b"bench");
  (sk, pk, sig)
}

#[divan::bench]
fn p509_verify(bencher: divan::Bencher) {
  let (_, pk, sig) = keys();
  bencher.bench(|| pk.verify(b"bench", &sig));
}

#[divan::bench]
fn p509_sign(bencher: divan::Bencher) {
  let (sk, _, _) = keys();
  bencher.bench(|| sk.sign(b"bench"));
}

#[divan::bench]
fn p509_public_key(bencher: divan::Bencher) {
  let (sk, _, _) = keys();
  bencher.bench(|| sk.public_key());
}

#[divan::bench]
fn p509_decode_pk(bencher: divan::Bencher) {
  let (_, pk, _) = keys();
  let bytes = pk.to_bytes();
  bencher.bench(|| B24509PublicKey::from_bytes(&bytes));
}

fn main() {
  divan::main();
}
