#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Print the KeyGen vectors of BLS24-509, `corpus/keygen_bls24_509.json5`.

KeyGen of draft-irtf-cfrg-bls-signature-07, section 2.3, with `H` SHA-512
and HKDF of RFC 5869, from the standard library alone. The HKDF is checked
against Wycheproof's HKDF-SHA512 vectors first.

Usage:

  ./pkgs/bells/contrib/gen_keygen.py > pkgs/bells/corpus/keygen_bls24_509.json5
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
from pathlib import Path

CRATE = Path(__file__).resolve().parent.parent
WYCHEPROOF = (
  CRATE.parent.parent
  / "third_party"
  / "wycheproof"
  / "testvectors_v1"
  / "hkdf_sha512_test.json"
)

R = int(
  "100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cab"
  "c647746ae3ecb627c943998457fe001",
  16,
)

L = -(-3 * R.bit_length() // 16)

SALT = b"BLS-SIG-KEYGEN-SALT-"

# Inputs, with what each pins.
IKMS = [
  (bytes(range(32)), "32 bytes of ikm"),
  (bytes([0xFF]) * 32, "32 bytes of 0xff"),
  (bytes(range(64)), "64 bytes of ikm"),
]
KEY_INFOS = [(b"", "no key_info"), (b"bells", "a key_info")]


def h(data: bytes) -> bytes:
  """Return `H` of the draft, SHA-512."""
  return hashlib.sha512(data).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
  """Return HKDF-Extract of RFC 5869, section 2.2."""
  return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
  """Return HKDF-Expand of RFC 5869, section 2.3."""
  okm, block = b"", b""
  for index in range(1, -(-length // 64) + 1):
    message = block + info + bytes([index])
    block = hmac.new(prk, message, hashlib.sha512).digest()
    okm += block
  return okm[:length]


def check_hkdf() -> int:
  """Return the count of Wycheproof's valid vectors the HKDF reproduces."""
  checked = 0
  for group in json.loads(WYCHEPROOF.read_text())["testGroups"]:
    for test in group["tests"]:
      if test["result"] != "valid":
        continue
      prk = hkdf_extract(
        bytes.fromhex(test["salt"]), bytes.fromhex(test["ikm"])
      )
      okm = hkdf_expand(prk, bytes.fromhex(test["info"]), test["size"])
      if okm.hex() != test["okm"]:
        raise SystemExit(f"HKDF differs from Wycheproof tcId {test['tcId']}")
      checked += 1
  return checked


def key_gen(ikm: bytes, key_info: bytes) -> int:
  """Return KeyGen of the draft, section 2.3."""
  salt = SALT
  while True:
    salt = h(salt)
    prk = hkdf_extract(salt, ikm + b"\x00")
    okm = hkdf_expand(prk, key_info + L.to_bytes(2, "big"), L)
    sk = int.from_bytes(okm, "big") % R
    if sk != 0:
      return sk


def main() -> None:
  """Print the corpus."""
  print(f"HKDF matches {check_hkdf()} Wycheproof vectors", file=sys.stderr)
  rows = []
  for ikm, ikm_note in IKMS:
    for info, info_note in KEY_INFOS:
      sk = key_gen(ikm, info)
      rows.append(
        f'    {{"ikm": "{ikm.hex()}", "key_info": "{info.hex()}", '
        f'"sk": "{sk:0104x}"}}, // {ikm_note}, {info_note}'
      )
  lines = [
    "// KeyGen of draft-irtf-cfrg-bls-signature-07, section 2.3, over",
    "// BLS24-509 with H = SHA-512, written by contrib/regen.py through",
    "// contrib/gen_keygen.py.",
    "{",
    '  "keygen": [',
    *rows,
    "  ],",
    "}",
  ]
  sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
  main()
