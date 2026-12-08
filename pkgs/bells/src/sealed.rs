//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! A supertrait no type outside this crate can implement.

/// Seals [`crate::params::Bls24Params`], so only the curves of this crate run.
pub trait Sealed {}
