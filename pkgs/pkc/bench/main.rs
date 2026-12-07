//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#![cfg_attr(
  any(
    feature = "bls",
    feature = "ecdsa",
    feature = "eddsa",
    feature = "mldsa",
    feature = "mlkem"
  ),
  expect(clippy::unwrap_used, reason = "benchmarks rely on trusted test vectors")
)]

extern crate alloc;

/// Drops the test fixtures that reach crate internals.
#[cfg(any(
  feature = "bls",
  feature = "ecdsa",
  feature = "eddsa",
  feature = "mldsa",
  feature = "mlkem"
))]
macro_rules! lib_only {
  ($($item:item)*) => {};
}

#[cfg(feature = "bls")]
mod bls;
#[cfg(any(
  feature = "bls",
  feature = "ecdsa",
  feature = "eddsa",
  feature = "mldsa",
  feature = "mlkem"
))]
#[path = "../src/tests.rs"]
mod common;
#[cfg(feature = "ecdsa")]
mod ecdsa;
#[cfg(feature = "eddsa")]
mod eddsa;
#[cfg(feature = "mldsa")]
mod mldsa;
#[cfg(feature = "mlkem")]
mod mlkem;

fn main() {
  divan::main();
}
