//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Fuzz target for the `recover` property of `bells_fuzz`.

fn main() {
  afl::fuzz!(|data: &[u8]| {
    bells_fuzz::per_curve!(data, |P, rest| { bells_fuzz::recover::<P>(rest) });
  });
}
