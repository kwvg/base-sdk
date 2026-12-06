//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! AES-256-CBC in unpadded and PKCS#7 padded modes.

use crate::prelude::*;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::Aes256;
use subtle::{ConstantTimeEq, ConstantTimeLess};
use zeroize::{Zeroize, Zeroizing};

/// AES block length in bytes.
pub(crate) const AES_BLOCK_LEN: usize = 16;

/// AES-256 key length in bytes.
pub(crate) const AES_KEY_LEN: usize = 32;

/// Encrypts under unpadded AES-256-CBC, or `None` when the input is not a
/// whole number of blocks.
#[cfg(feature = "bls")]
pub(crate) fn encrypt(key: &[u8; AES_KEY_LEN], iv: &[u8; AES_BLOCK_LEN], plaintext: &[u8]) -> Option<Vec<u8>> {
  if !plaintext.len().is_multiple_of(AES_BLOCK_LEN) {
    return None;
  }
  Some(encrypt_blocks(key, iv, plaintext))
}

/// Encrypts whole blocks under AES-256-CBC, dropping a partial trailing one.
fn encrypt_blocks(key: &[u8; AES_KEY_LEN], iv: &[u8; AES_BLOCK_LEN], plaintext: &[u8]) -> Vec<u8> {
  let cipher = Aes256::new(key.into());
  let mut output = Vec::with_capacity(plaintext.len());
  let mut chain = *iv;

  for plain in plaintext.chunks_exact(AES_BLOCK_LEN) {
    let mut block = aes::Block::default();
    for (out, (p, c)) in block.iter_mut().zip(plain.iter().zip(&chain)) {
      *out = p ^ c;
    }
    cipher.encrypt_block(&mut block);
    chain.copy_from_slice(&block);
    output.extend_from_slice(&block); // nosemgrep: codec-no-raw-extend
  }

  output
}

/// Decrypts under unpadded AES-256-CBC, or `None` when the input is not a
/// whole number of blocks.
pub(crate) fn decrypt(
  key: &[u8; AES_KEY_LEN],
  iv: &[u8; AES_BLOCK_LEN],
  ciphertext: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
  if !ciphertext.len().is_multiple_of(AES_BLOCK_LEN) {
    return None;
  }

  let cipher = Aes256::new(key.into());
  let mut output = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
  let mut chain = *iv;

  for cipher_text in ciphertext.chunks_exact(AES_BLOCK_LEN) {
    let mut block = aes::Block::default();
    block.copy_from_slice(cipher_text);
    cipher.decrypt_block(&mut block);
    for (out, c) in block.iter().zip(&chain) {
      output.push(out ^ c);
    }
    chain.copy_from_slice(cipher_text);
    block[..].zeroize();
  }

  Some(output)
}

/// Encrypts under AES-256-CBC, padding the input to whole blocks with PKCS#7.
#[cfg(feature = "ecdsa")]
pub(crate) fn encrypt_pkcs7(key: &[u8; AES_KEY_LEN], iv: &[u8; AES_BLOCK_LEN], plaintext: &[u8]) -> Vec<u8> {
  let pad = AES_BLOCK_LEN - plaintext.len() % AES_BLOCK_LEN;
  let mut padded = Zeroizing::new(Vec::with_capacity(plaintext.len() + pad));
  padded.extend_from_slice(plaintext); // nosemgrep: codec-no-raw-extend
  padded.resize(plaintext.len() + pad, pad as u8);
  encrypt_blocks(key, iv, &padded)
}

/// Decrypts under AES-256-CBC and strips PKCS#7 padding, or `None` when the
/// input is empty, not a whole number of blocks, or badly padded.
#[cfg(feature = "ecdsa")]
pub(crate) fn decrypt_pkcs7(
  key: &[u8; AES_KEY_LEN],
  iv: &[u8; AES_BLOCK_LEN],
  ciphertext: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
  let mut plaintext = decrypt(key, iv, ciphertext)?;
  let (&pad, _) = plaintext.split_last()?;
  let tail = &plaintext[plaintext.len() - AES_BLOCK_LEN..];
  let mut valid = !pad.ct_eq(&0) & !(AES_BLOCK_LEN as u8).ct_lt(&pad);
  for (back, byte) in (0u8..).zip(tail.iter().rev()) {
    let in_pad = back.ct_lt(&pad);
    valid &= !in_pad | byte.ct_eq(&pad);
  }
  if !bool::from(valid) {
    return None;
  }
  let len = plaintext.len() - usize::from(pad);
  plaintext.truncate(len);
  Some(plaintext)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;

  use rstest::rstest;

  fn key_and_iv() -> ([u8; AES_KEY_LEN], [u8; AES_BLOCK_LEN]) {
    let mut key = [0u8; AES_KEY_LEN];
    let mut iv = [0u8; AES_BLOCK_LEN];
    getrandom::fill(&mut key).unwrap();
    getrandom::fill(&mut iv).unwrap();
    (key, iv)
  }

  #[rstest]
  #[case::empty(vec![])]
  #[case::one_block(vec![0x11; 16])]
  #[case::many_blocks(vec![0x22; 64])]
  #[cfg(feature = "bls")]
  fn cbc_roundtrips(#[case] plaintext: Vec<u8>) {
    let (key, iv) = key_and_iv();
    let ciphertext = encrypt(&key, &iv, &plaintext).unwrap();
    assert_eq!(*decrypt(&key, &iv, &ciphertext).unwrap(), plaintext);
  }

  /// Identical plaintext blocks must not encrypt alike.
  #[rstest]
  #[cfg(feature = "bls")]
  fn cbc_chains_ciphertext_blocks() {
    let (key, iv) = key_and_iv();
    let ciphertext = encrypt(&key, &iv, &[0x11u8; 32]).unwrap();
    assert_ne!(ciphertext[..AES_BLOCK_LEN], ciphertext[AES_BLOCK_LEN..]);
  }

  /// Neither direction may silently truncate a partial trailing block.
  #[rstest]
  #[case::one_over(17)]
  #[case::under_a_block(15)]
  #[cfg(feature = "bls")]
  fn cbc_rejects_a_partial_trailing_block(#[case] len: usize) {
    let (key, iv) = key_and_iv();
    let input = vec![0x11u8; len];
    assert!(encrypt(&key, &iv, &input).is_none());
    assert!(decrypt(&key, &iv, &input).is_none());
  }

  #[rstest]
  #[case::empty(0)]
  #[case::under_a_block(15)]
  #[case::one_block(16)]
  #[case::one_over(17)]
  #[cfg(feature = "ecdsa")]
  fn pkcs7_roundtrips_and_always_pads(#[case] len: usize) {
    let (key, iv) = key_and_iv();
    let plaintext = vec![0x11u8; len];
    let ciphertext = encrypt_pkcs7(&key, &iv, &plaintext);
    assert_eq!(ciphertext.len(), (len / AES_BLOCK_LEN + 1) * AES_BLOCK_LEN);
    assert_eq!(*decrypt_pkcs7(&key, &iv, &ciphertext).unwrap(), plaintext);
  }

  /// Padding of zero, padding past a block, and a pad byte unlike the final
  /// byte.
  #[rstest]
  #[case::zero(&[0u8; 16])]
  #[case::past_a_block(&[17u8; 16])]
  #[case::mismatched(&[[1u8; 14].as_slice(), &[1, 2]].concat())]
  #[cfg(feature = "ecdsa")]
  fn pkcs7_rejects_bad_padding(#[case] padded: &[u8]) {
    let (key, iv) = key_and_iv();
    let ciphertext = encrypt_blocks(&key, &iv, padded);
    assert!(decrypt_pkcs7(&key, &iv, &ciphertext).is_none());
    assert!(decrypt_pkcs7(&key, &iv, &[]).is_none());
  }
}
