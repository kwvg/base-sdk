//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures over BLS24 pairing-friendly curves.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[allow(unused_imports, reason = "ergonomic shim, exports may be unused")]
mod prelude;

pub mod util;

#[doc(hidden)]
pub mod __private {
  pub use group;
}

/// Declares items of the BLS24 family, which exist once some curve is on.
macro_rules! k24 {
  ($($item:item)*) => {
    $(#[cfg(any(feature = "p317", feature = "p477", feature = "p509"))] $item)*
  };
}

k24! {
  mod curve;
  mod encoding;
  mod error;
  mod field;
  mod group;
  mod h2c;
  mod macros;
  mod pairing;
  mod params;
  mod sealed;
  mod tower;
  pub mod scheme;
  #[cfg(test)]
  #[expect(clippy::unwrap_used, reason = "test code")]
  #[cfg_attr(not(feature = "p509"), expect(dead_code, reason = "code usage conditional on feature enablement"))]
  mod tests;

  pub use error::Error;
  pub use group::{G1, G2};
  pub use pairing::{pairing, pairing_product_is_one};
  pub use params::{Bls24Params, Twist};
}

#[cfg(feature = "p317")]
pub mod p317;
#[cfg(feature = "p477")]
pub mod p477;
#[cfg(feature = "p509")]
pub mod p509;
