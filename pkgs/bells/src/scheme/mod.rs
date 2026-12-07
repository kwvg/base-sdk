//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The BLS signature scheme of the CFRG draft, over the curves of this crate.

mod core_ops;
mod keys;
mod sig;

#[cfg(all(test, feature = "p509"))]
pub(crate) use self::core_ops::core_aggregate_verify;

pub use keys::{PublicKey, SecretKey};
pub use sig::Signature;
