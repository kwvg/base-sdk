//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! A supertrait no type outside this crate can implement.

/// Sealing [`crate::params::Bls24Params`]: only the curves of this crate run.
pub trait Sealed {}
