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

cfg_if::cfg_if! {
  if #[cfg(any(feature = "p317", feature = "p477", feature = "p509"))] {
    mod curve;
    mod encoding;
    mod error;
    mod field;
    mod group;
    mod h2c;
    mod macros;
    mod pairing;
    mod params;
    /// The seal of the traits only this crate implements.
    mod sealed {
      /// The sealing marker.
      pub trait Sealed {}
    }
    #[cfg(test)]
    #[expect(clippy::unwrap_used, reason = "test code")]
    mod tests;
    mod tower;

    #[cfg(feature = "p317")]
    pub mod p317;
    #[cfg(feature = "p477")]
    pub mod p477;
    #[cfg(feature = "p509")]
    pub mod p509;
    pub mod scheme;

    pub use error::Error;
    pub use group::{G1, G2};
    pub use params::{Bls24Params, Twist};
  }
}
