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

#[cfg(feature = "p509")]
mod curve;
#[cfg(feature = "p509")]
mod encoding;
#[cfg(feature = "p509")]
mod error;
#[cfg(feature = "p509")]
mod field;
#[cfg(feature = "p509")]
mod group;
#[cfg(feature = "p509")]
mod h2c;
#[cfg(feature = "p509")]
mod macros;
#[cfg(feature = "p509")]
mod pairing;
#[cfg(feature = "p509")]
mod params;
#[allow(unused_imports, reason = "ergonomic shim, exports may be unused")]
mod prelude;
#[cfg(feature = "p509")]
mod sealed {
  /// Sealing marker for traits only this crate implements.
  pub trait Sealed {}
}
#[cfg(test)]
#[cfg(feature = "p509")]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests;
#[cfg(feature = "p509")]
mod tower;

#[cfg(feature = "p509")]
pub mod p509;
#[cfg(feature = "p509")]
pub mod scheme;
pub mod util;

#[doc(hidden)]
pub mod __private {
  pub use group;
}

#[cfg(feature = "p509")]
pub use error::Error;
#[cfg(feature = "p509")]
pub use group::{G1, G2};
#[cfg(feature = "p509")]
pub use params::Bls24Params;
