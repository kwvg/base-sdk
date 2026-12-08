//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Writes oracle_bls24_509_kamel.json5, BLS24-509 as kamel78 computes it.
//!
//! Points come as affine coordinates over kamel78's tower. A pairing comes
//! as its trace over the base field, which no tower changes.

use pairings::curves::gt::GTElement;
use pairings::fields::prime_fields::FieldElement;
use pairings::{BLS24Curves, PairingsEngine, BLS24};

/// Scalars the generators are multiplied by, in hex, and what each pins.
const MULTIPLES: [(&str, &str); 4] = [
  ("0x1", "one"),
  ("0x2", "two"),
  ("0x123456789abcdef1", "64 bits"),
  (
    "0xa03571381750d1fd76500d34085f80841043d2acbcb8e7dd08e9b89e41baff06f836c23b7e118fb0f024208eec4a087abc0c3f",
    "picked once",
  ),
];

/// Pairs of scalars whose multiples of the generators pair, in hex.
const PAIRS: [([&str; 2], &str); 3] = [
  (["0x1", "0x1"], "the generators"),
  (["0x2", "0x3"], "small multiples"),
  (
    [
      "0xb077e30454db0603da6a8ff63fbeb503d8cdf3728391b224e564942e71e97bd5d09869d9cf86401916ce05f8da36e84fe1d892",
      "0xf5fc771c94936b0f9a5709bd2c6b6a358db10fa9ed84dc33c4d38bfabeb68f6d74175dd5914f8d65ac3cb0791e8a4cbc83cf17",
    ],
    "picked once",
  ),
];

fn hex(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn coefficients<const N: usize>(values: &[FieldElement<N>]) -> Vec<String> {
  values.iter().map(|c| hex(&c.to_i2osp_bytearray())).collect()
}

fn list(values: &[String]) -> String {
  let quoted: Vec<String> = values.iter().map(|v| format!("\"{v}\"")).collect();
  format!("[{}]", quoted.join(", "))
}

fn main() {
  let engine = BLS24::_509();
  let base = engine.g1.base_field;
  let trace = |e: &GTElement<_, _>| {
    let mut sum = base.zero();
    let mut conjugate = e.clone();
    for _ in 0..24 {
      sum = sum + conjugate.content()[0];
      conjugate = conjugate.frobinus(1);
    }
    hex(&sum.to_i2osp_bytearray())
  };

  println!("// BLS24-509 as kamel78/efficient-rust-pairings computes it, written by");
  println!("// contrib/regen.py through contrib/oracle/kamel.");
  println!("{{");
  println!("  // k times the generators of kamel78, as affine coordinates.");
  println!("  \"mul\": [");
  for (k, note) in MULTIPLES {
    let scalar = engine.fr.from_hex_str(k);
    let g1 = (scalar * engine.g1.default_generator()).to_affine();
    let g2 = (scalar * engine.g2.default_generator()).to_affine();
    println!(
      "    {{\"k\": \"{}\", \"g1\": {}, \"g2\": [{}, {}]}}, // {note}",
      hex(&scalar.to_i2osp_bytearray()),
      list(&[
        hex(&g1.point.x.to_i2osp_bytearray()),
        hex(&g1.point.y.to_i2osp_bytearray())
      ]),
      list(&coefficients(g2.point.x.content())),
      list(&coefficients(g2.point.y.content())),
    );
  }
  println!("  ],");
  println!("  // The trace over the base field of e([a] g1, [b] g2).");
  println!("  \"pair\": [");
  for ([a, b], note) in PAIRS {
    let (a, b) = (engine.fr.from_hex_str(a), engine.fr.from_hex_str(b));
    let e = engine.paire(
      &(a * engine.g1.default_generator()),
      &(b * engine.g2.default_generator()),
    );
    println!(
      "    {{\"a\": \"{}\", \"b\": \"{}\", \"trace\": \"{}\"}}, // {note}",
      hex(&a.to_i2osp_bytearray()),
      hex(&b.to_i2osp_bytearray()),
      trace(&e),
    );
  }
  println!("  ],");
  println!("}}");
}
