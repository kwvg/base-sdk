//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Message expansion for hashing to a field.

use crate::prelude::*;

use digest::{block_api::BlockSizeUser, Digest};

/// `expand_message_xmd` of `message` under `dst`. A `dst` over 255 bytes is
/// reduced first. `len` is at most 255 digests and at most 65535 bytes.
///
/// # References
///
/// - Section 5.3.1, "expand_message_xmd", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
///
///   > 2.  ABORT if ell > 255 or len_in_bytes > 65535 or len(DST) > 255
///
/// - Section 5.3.3, "Using DSTs Longer than 255 Bytes", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
pub(crate) fn expand_message_xmd<D: Digest + BlockSizeUser>(message: &[u8], dst: &[u8], len: usize) -> Vec<u8> {
  let digest_len = <D as Digest>::output_size();
  let block_len = <D as BlockSizeUser>::block_size();
  let reduced;
  let dst = match dst.len() {
    0..=255 => dst,
    _ => {
      reduced = D::new().chain_update(b"H2C-OVERSIZE-DST-").chain_update(dst).finalize();
      &reduced[..]
    }
  };
  let dst_len = [dst.len() as u8];

  let b0 = D::new()
    .chain_update(vec![0u8; block_len])
    .chain_update(message)
    .chain_update((len as u16).to_be_bytes())
    .chain_update([0])
    .chain_update(dst)
    .chain_update(dst_len)
    .finalize();

  let mut uniform = Vec::with_capacity(len);
  let mut previous = vec![0u8; digest_len];
  for index in 1..=len.div_ceil(digest_len) {
    let mixed: Vec<u8> = b0.iter().zip(&previous).map(|(a, b)| a ^ b).collect();
    let block = D::new()
      .chain_update(mixed)
      .chain_update([index as u8])
      .chain_update(dst)
      .chain_update(dst_len)
      .finalize();
    previous.copy_from_slice(&block);
    uniform.extend_from_slice(&block);
  }
  uniform.truncate(len);
  uniform
}

#[cfg(test)]
mod tests {
  use super::*;

  use dash_dev::{vec_from_hex, Corpus};
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct XmdVector {
    msg: String,
    len: usize,
    out: String,
  }

  #[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq)]
  struct XmdSuite {
    dst: String,
    vectors: Vec<XmdVector>,
  }

  fn check_xmd<D: Digest + BlockSizeUser>(section: &str) {
    let suite: XmdSuite = Corpus::open(env!("CARGO_MANIFEST_DIR"), "rfc9380_xmd").value(section);
    for v in &suite.vectors {
      let out = expand_message_xmd::<D>(v.msg.as_bytes(), suite.dst.as_bytes(), v.len);
      assert_eq!(out, vec_from_hex(&v.out), "{v:?}");
    }
  }

  /// `expand_message_xmd` against appendices K.1, K.2 and K.3.
  #[rstest]
  fn rfc9380_xmd() {
    check_xmd::<sha2::Sha256>("sha256");
    check_xmd::<sha2::Sha256>("sha256_long_dst");
    check_xmd::<sha2::Sha512>("sha512");
  }
}
