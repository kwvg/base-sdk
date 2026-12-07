//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Prints kamel78's BLS24-477 or BLS24-509 values bells compares itself with.
//!
//! Multiples of the generators come as affine coordinates, big-endian hex. A
//! pairing comes as its trace over the base field, which no choice of tower
//! changes, of the value and of its cube.

use num_bigint::BigUint;
use pairings::{BLS24Curves, PairingsEngine, BLS24};
use serde::Serialize;

/// One multiple of both generators.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
struct Mul {
  k: String,
  g1: [String; 2],
  g2: [Vec<String>; 2],
}

/// The traces of the pairing of `[a]G1` with `[b]G2` and of its cube.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
struct Pair {
  a: u64,
  b: u64,
  trace: String,
  trace_cube: String,
}

/// The whole printed document.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
struct Corpus {
  mul: Vec<Mul>,
  pair: Vec<Pair>,
}

fn hex(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{b:02x}")).collect()
}

macro_rules! dump {
  ($engine:expr, $name:literal) => {{
    let engine = $engine;
    let base = engine.g1.base_field.clone();
    let modulus = BigUint::from_bytes_be(&(-base.one()).to_i2osp_bytearray()) + 1u32;
    let trace = |e: &pairings::curves::gt::GTElement<_, _>| {
      let mut sum = BigUint::from(0u32);
      let mut conjugate = e.clone();
      for _ in 0..24 {
        sum += conjugate.content()[0].to_big_uint();
        conjugate = conjugate.frobinus(1);
      }
      sum % &modulus
    };
    let coefficients = |e: &[pairings::fields::prime_fields::FieldElement<_>]| -> Vec<String> {
      e.iter().map(|c| hex(&c.to_i2osp_bytearray())).collect()
    };
    let mul = [1u64, 2, 0x1234_5678_9abc_def1]
      .into_iter()
      .map(|k| {
        let scalar = engine.fr.from_u64(k);
        let p1 = (scalar * engine.g1.default_generator()).to_affine();
        let p2 = (scalar * engine.g2.default_generator()).to_affine();
        Mul {
          k: format!("{k:x}"),
          g1: [
            hex(&p1.point.x.to_i2osp_bytearray()),
            hex(&p1.point.y.to_i2osp_bytearray()),
          ],
          g2: [coefficients(p2.point.x.content()), coefficients(p2.point.y.content())],
        }
      })
      .collect();
    let pair = [(1u64, 1u64), (2, 3)]
      .into_iter()
      .map(|(a, b)| {
        let p1 = engine.fr.from_u64(a) * engine.g1.default_generator();
        let p2 = engine.fr.from_u64(b) * engine.g2.default_generator();
        let e = engine.paire(&p1, &p2);
        let cube = e.clone() * e.clone() * e.clone();
        Pair {
          a,
          b,
          trace: format!("{:x}", trace(&e)),
          trace_cube: format!("{:x}", trace(&cube)),
        }
      })
      .collect();
    println!(
      "// {} values of kamel78/efficient-rust-pairings@bc646242, printed by contrib/oracle/kamel.",
      $name
    );
    match serde_json::to_string_pretty(&Corpus { mul, pair }) {
      Ok(doc) => println!("{doc}"),
      Err(err) => {
        eprintln!("{err}");
        ::std::process::exit(1);
      }
    }
  }};
}

fn main() {
  match std::env::args().nth(1).as_deref() {
    Some("477") => dump!(BLS24::_477(), "BLS24-477"),
    Some("509") => dump!(BLS24::_509(), "BLS24-509"),
    _ => {
      eprintln!("usage: bells-oracle-kamel 477|509");
      std::process::exit(2);
    }
  }
}
