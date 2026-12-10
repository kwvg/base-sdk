//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The BLS24 corpus program over kamel78/efficient-rust-pairings.

use pairings::curves::gt::GTElement;
use pairings::fields::prime_fields::FieldElement;
use pairings::{BLS24Curves, Pairings, PairingsEngine, BLS24};
use serde::Serialize;

/// Scalars every curve multiplies its generators by, in hex, and what each
/// pins.
const MULTIPLES: [(&str, &str); 3] = [("0x1", "one"), ("0x2", "two"), ("0x123456789abcdef1", "64 bits")];

/// Pairs of scalars whose multiples of the generators every curve pairs, in
/// hex.
const PAIRS: [([&str; 2], &str); 2] = [(["0x1", "0x1"], "the generators"), (["0x2", "0x3"], "small multiples")];

/// A scalar and a pair of scalars below the group order of BLS24-477, in hex.
const PICKED_477: [&str; 3] = [
  "0x18e4e57d70a7ada36909e2913cc7701b0dcf06db7b5f348c3ecb287e5d8bca169f10b8206e1f8af2173e1dc1e3ee450b",
  "0x2f7c67333f30650e55e327ee1f4a5a9545254243c0248415236c9151618c599fefb3018be750abd5e09096022d6bf5ff",
  "0x142ccce2cea857d672d05cdbdc51c6823a5efdf217e108cb4f3396f99f72c47c2de427e9aaffeb55a24b23b8dc7e8a6f",
];

/// A scalar and a pair of scalars below the group order of BLS24-509, in hex.
const PICKED_509: [&str; 3] = [
  "0xa03571381750d1fd76500d34085f80841043d2acbcb8e7dd08e9b89e41baff06f836c23b7e118fb0f024208eec4a087abc0c3f",
  "0xb077e30454db0603da6a8ff63fbeb503d8cdf3728391b224e564942e71e97bd5d09869d9cf86401916ce05f8da36e84fe1d892",
  "0xf5fc771c94936b0f9a5709bd2c6b6a358db10fa9ed84dc33c4d38bfabeb68f6d74175dd5914f8d65ac3cb0791e8a4cbc83cf17",
];

/// `k` times the generators of kamel78, as affine coordinates over its
/// tower.
#[derive(Serialize)]
struct Multiple {
  comment: &'static str,
  k: String,
  g1: [String; 2],
  g2: [Vec<String>; 2],
}

/// The trace over the base field of `e([a] g1, [b] g2)`.
#[derive(Serialize)]
struct Pairing {
  comment: &'static str,
  a: String,
  b: String,
  trace: String,
}

#[derive(Serialize)]
struct Corpus {
  mul: Vec<Multiple>,
  pair: Vec<Pairing>,
}

fn hex(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn coefficients<const N: usize>(values: &[FieldElement<N>]) -> Vec<String> {
  values.iter().map(|c| hex(&c.to_i2osp_bytearray())).collect()
}

/// Returns the multiples and pairings of one curve, the scalars of `picked`
/// among them.
fn corpus<const R: usize, const N: usize, const C1: usize, const S: usize, const C2: usize>(
  engine: &Pairings<R, N, C1, S, C2>,
  picked: [&'static str; 3],
) -> Corpus {
  let base = engine.g1.base_field;
  // The sum of the 24 conjugates, which no choice of tower changes.
  let trace = |e: &GTElement<_, _>| {
    let mut sum = base.zero();
    let mut conjugate = e.clone();
    for _ in 0..24 {
      sum = sum + conjugate.content()[0];
      conjugate = conjugate.frobinus(1);
    }
    hex(&sum.to_i2osp_bytearray())
  };

  let mul = MULTIPLES
    .iter()
    .chain(&[(picked[0], "picked once")])
    .map(|&(k, comment)| {
      let scalar = engine.fr.from_hex_str(k);
      let g1 = (scalar * engine.g1.default_generator()).to_affine();
      let g2 = (scalar * engine.g2.default_generator()).to_affine();
      Multiple {
        comment,
        k: hex(&scalar.to_i2osp_bytearray()),
        g1: [
          hex(&g1.point.x.to_i2osp_bytearray()),
          hex(&g1.point.y.to_i2osp_bytearray()),
        ],
        g2: [coefficients(g2.point.x.content()), coefficients(g2.point.y.content())],
      }
    })
    .collect();
  let pair = PAIRS
    .iter()
    .chain(&[([picked[1], picked[2]], "picked once")])
    .map(|&([a, b], comment)| {
      let (a, b) = (engine.fr.from_hex_str(a), engine.fr.from_hex_str(b));
      let e = engine.paire(
        &(a * engine.g1.default_generator()),
        &(b * engine.g2.default_generator()),
      );
      Pairing {
        comment,
        a: hex(&a.to_i2osp_bytearray()),
        b: hex(&b.to_i2osp_bytearray()),
        trace: trace(&e),
      }
    })
    .collect();
  Corpus { mul, pair }
}

fn main() -> Result<(), serde_json::Error> {
  let corpus = match std::env::args().nth(1).as_deref() {
    Some("477") => corpus(BLS24::_477(), PICKED_477),
    Some("509") => corpus(BLS24::_509(), PICKED_509),
    _ => {
      eprintln!("usage: bells-corpus-kamel 477|509");
      std::process::exit(2);
    }
  };
  println!("{}", serde_json::to_string_pretty(&corpus)?);
  Ok(())
}
