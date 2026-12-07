//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-DSA-65 (FIPS 204) signatures.

mod public_bytes;
mod secret_bytes;

pub use public_bytes::{MlDsaPkBytes, MLDSA_PK_LEN};
pub use secret_bytes::{MlDsaSkBytes, MLDSA_SK_LEN};

cfg_if::cfg_if! {
  if #[cfg(feature = "mldsa")] {
    mod public_ops;
    mod secret_ops;

    pub use public_ops::MlDsaPublicKey;
    pub use secret_ops::MlDsaSecretKey;
  }
}
