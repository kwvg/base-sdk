#!/usr/bin/env python3
#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Derive the constants of a BLS24 curve from its seed and choices.

Writes `src/<curve>/consts.rs`. The inputs are the seed, `b`, the twist type
and the generators, each cited in `corpus/<curve>_params.json5`; everything
else follows from them and is checked here before it is written.
"""

from __future__ import annotations

import argparse
import random
import sys
from dataclasses import dataclass
from pathlib import Path

CRATE = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Curve:
  """The choices that fix one curve."""

  name: str
  seed: int
  b: int
  twist: str
  g1: tuple[int, int]
  g2: tuple[tuple[int, int, int, int], tuple[int, int, int, int]]


def family(u: int) -> tuple[int, int]:
  """Return `(p, r)` of the BLS24 seed `u`."""
  r = u**8 - u**4 + 1
  p3 = (u - 1) ** 2 * r
  assert p3 % 3 == 0
  return p3 // 3 + u, r


def is_probable_prime(n: int) -> bool:
  """Miller-Rabin with fixed bases, ample for these sizes."""
  if n < 2:
    return False
  small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
  for q in small:
    if n % q == 0:
      return n == q
  d, s = n - 1, 0
  while d % 2 == 0:
    d //= 2
    s += 1
  rng = random.Random(n)
  for _ in range(40):
    x = pow(rng.randrange(2, n - 1), d, n)
    if x in (1, n - 1):
      continue
    for _ in range(s - 1):
      x = x * x % n
      if x == n - 1:
        break
    else:
      return False
  return True


def pollard_rho(n: int) -> int:
  """Return a nontrivial factor of the composite `n`."""
  if n % 2 == 0:
    return 2
  rng = random.Random(n)
  while True:
    c = rng.randrange(1, n)
    x = y = rng.randrange(2, n)
    d = 1
    while d == 1:
      x = (x * x + c) % n
      y = (y * y + c) % n
      y = (y * y + c) % n
      d = gcd(abs(x - y), n)
    if d != n:
      return d


def gcd(a: int, b: int) -> int:
  while b:
    a, b = b, a % b
  return a


def factor(n: int) -> set[int]:
  """Return the primes dividing `n`."""
  primes: set[int] = set()
  stack = [n]
  while stack:
    m = stack.pop()
    if m == 1:
      continue
    if is_probable_prime(m):
      primes.add(m)
      continue
    for q in range(2, 1 << 16):
      if m % q == 0:
        stack += [q, m // q]
        break
    else:
      d = pollard_rho(m)
      stack += [d, m // d]
  return primes


class Fp2:
  """`Fp[u] / (u^2 + 1)`."""

  p = 0

  def __init__(self, a: int, b: int = 0) -> None:
    self.a, self.b = a % Fp2.p, b % Fp2.p

  def __add__(self, o: Fp2) -> Fp2:
    return Fp2(self.a + o.a, self.b + o.b)

  def __sub__(self, o: Fp2) -> Fp2:
    return Fp2(self.a - o.a, self.b - o.b)

  def __neg__(self) -> Fp2:
    return Fp2(-self.a, -self.b)

  def __mul__(self, o: Fp2) -> Fp2:
    return Fp2(self.a * o.a - self.b * o.b, self.a * o.b + self.b * o.a)

  def __eq__(self, o: object) -> bool:
    return isinstance(o, Fp2) and (self.a, self.b) == (o.a, o.b)

  def __hash__(self) -> int:
    return hash((self.a, self.b))

  def inv(self) -> Fp2:
    n = pow(self.a * self.a + self.b * self.b, -1, Fp2.p)
    return Fp2(self.a * n, -self.b * n)

  def is_zero(self) -> bool:
    return self.a == 0 and self.b == 0


XI = None  # 1 + u, set once p is known


class Fp4:
  """`Fp2[v] / (v^2 - (1 + u))`."""

  def __init__(self, a: Fp2, b: Fp2) -> None:
    self.a, self.b = a, b

  @staticmethod
  def of(c: tuple[int, int, int, int]) -> Fp4:
    return Fp4(Fp2(c[0], c[1]), Fp2(c[2], c[3]))

  def coefficients(self) -> list[int]:
    return [self.a.a, self.a.b, self.b.a, self.b.b]

  def __add__(self, o: Fp4) -> Fp4:
    return Fp4(self.a + o.a, self.b + o.b)

  def __sub__(self, o: Fp4) -> Fp4:
    return Fp4(self.a - o.a, self.b - o.b)

  def __neg__(self) -> Fp4:
    return Fp4(-self.a, -self.b)

  def __mul__(self, o: Fp4) -> Fp4:
    assert XI is not None
    return Fp4(self.a * o.a + XI * self.b * o.b, self.a * o.b + self.b * o.a)

  def __eq__(self, o: object) -> bool:
    return isinstance(o, Fp4) and self.a == o.a and self.b == o.b

  def __hash__(self) -> int:
    return hash((self.a, self.b))

  def inv(self) -> Fp4:
    assert XI is not None
    norm = (self.a * self.a - XI * self.b * self.b).inv()
    return Fp4(self.a * norm, -self.b * norm)

  def is_zero(self) -> bool:
    return self.a.is_zero() and self.b.is_zero()

  def __pow__(self, e: int) -> Fp4:
    result, base = Fp4(Fp2(1), Fp2(0)), self
    while e:
      if e & 1:
        result = result * base
      base = base * base
      e >>= 1
    return result


def ec_add(p1, p2, zero, b):
  """Affine sum on `y^2 = x^3 + b`; `None` is the point at infinity."""
  if p1 is None:
    return p2
  if p2 is None:
    return p1
  (x1, y1), (x2, y2) = p1, p2
  if x1 == x2:
    if (y1 + y2) == zero:
      return None
    lam = (x1 * x1 * three(zero)) * (y1 + y1).inv()
  else:
    lam = (y2 - y1) * (x2 - x1).inv()
  x3 = lam * lam - x1 - x2
  return (x3, lam * (x1 - x3) - y1)


def three(zero):
  one = one_of(zero)
  return one + one + one


def one_of(zero):
  if isinstance(zero, Fp4):
    return Fp4(Fp2(1), Fp2(0))
  return FpE(1)


def ec_mul(point, k, zero, b):
  result = None
  for bit in bin(k)[2:]:
    result = ec_add(result, result, zero, b)
    if bit == "1":
      result = ec_add(result, point, zero, b)
  return result


class FpE:
  """An element of `Fp`, with the methods the curve code needs."""

  p = 0

  def __init__(self, a: int) -> None:
    self.a = a % FpE.p

  def __add__(self, o: FpE) -> FpE:
    return FpE(self.a + o.a)

  def __sub__(self, o: FpE) -> FpE:
    return FpE(self.a - o.a)

  def __neg__(self) -> FpE:
    return FpE(-self.a)

  def __mul__(self, o: FpE) -> FpE:
    return FpE(self.a * o.a)

  def __eq__(self, o: object) -> bool:
    return isinstance(o, FpE) and self.a == o.a

  def __hash__(self) -> int:
    return hash(self.a)

  def inv(self) -> FpE:
    return FpE(pow(self.a, -1, FpE.p))


def sqrt_fp(a: int, p: int) -> int | None:
  root = pow(a, (p + 1) // 4, p)
  return root if root * root % p == a % p else None


def svdw_z(p: int, b: int) -> tuple[int, int]:
  """Return `Z` and the even root `c3` of RFC 9380, appendix H.1, `A = 0`."""

  def g(x: int) -> int:
    return (x**3 + b) % p

  def is_square(a: int) -> bool:
    return a % p == 0 or pow(a, (p - 1) // 2, p) == 1

  for k in range(1, 1000):
    for z in (k, -k):
      gz = g(z)
      if gz == 0:
        continue
      h = -3 * z * z * pow(4 * gz, -1, p) % p
      if h == 0 or not is_square(h):
        continue
      if not (is_square(gz) or is_square(g(-z * pow(2, -1, p)))):
        continue
      c3 = sqrt_fp(-3 * z * z * gz % p, p)
      assert c3 is not None
      if c3 % 2 == 1:
        c3 = p - c3
      return z % p, c3
  raise ValueError("no Z")


def fr_generator(r: int) -> int:
  """Return the smallest generator of the multiplicative group modulo `r`."""
  primes = factor(r - 1)
  for g in range(2, 1000):
    if all(pow(g, (r - 1) // q, r) != 1 for q in primes):
      return g
  raise ValueError("no generator")


def derive(curve: Curve) -> dict[str, object]:
  global XI
  u = curve.seed
  p, r = family(u)
  assert is_probable_prime(p) and is_probable_prime(r)
  assert u % 3 == 1, "u = 1 mod 3"
  assert p % 4 == 3, "p = 3 mod 4, so u^2 = -1 is the Fp2 non-residue"
  bits = p.bit_length()
  size = (bits + 7) // 8
  assert 8 * size - bits >= 3, "three flag bits"
  Fp2.p = p
  FpE.p = p
  XI = Fp2(1, 1)

  # (1 + u) is no square in Fp2 and no cube, so Fp4[w] / (w^6 - v) is a field.
  xi = Fp4(XI, Fp2(0))
  assert xi ** ((p**2 - 1) // 2) != Fp4(Fp2(1), Fp2(0))

  v = Fp4(Fp2(0), Fp2(1))
  frob_v = Fp4(XI, Fp2(0)) ** ((p - 1) // 2)
  assert frob_v.b.is_zero()
  frob_w = v ** ((p - 1) // 6)
  assert (p - 1) % 6 == 0

  if curve.twist == "D":
    b_twist = Fp4.of((curve.b, 0, 0, 0)) * v.inv()
  else:
    b_twist = Fp4.of((curve.b, 0, 0, 0)) * v

  # G1 generator on the curve and of order r.
  gx, gy = FpE(curve.g1[0]), FpE(curve.g1[1])
  assert gy * gy == gx * gx * gx + FpE(curve.b), "G1 generator off the curve"
  assert ec_mul((gx, gy), r, FpE(0), curve.b) is None, "G1 generator not of order r"

  # G2 generator on the twist and of order r.
  qx, qy = Fp4.of(curve.g2[0]), Fp4.of(curve.g2[1])
  assert qy * qy == qx * qx * qx + b_twist, "G2 generator off the twist"
  zero4 = Fp4(Fp2(0), Fp2(0))
  assert ec_mul((qx, qy), r, zero4, b_twist) is None, "G2 generator not of order r"

  # BETA with (BETA x, y) = -u^4 (x, y) on G1.
  minus_u4 = ec_mul((gx, gy), (-(u**4)) % r, FpE(0), curve.b)
  beta = None
  for candidate in (pow(c, (p - 1) // 3, p) for c in range(2, 100)):
    if candidate != 1 and (FpE(candidate) * gx, gy) == minus_u4:
      beta = candidate
      break
  assert beta is not None and pow(beta, 3, p) == 1

  z, c3 = svdw_z(p, curve.b)
  return {
    "p": p,
    "r": r,
    "bits": bits,
    "size": size,
    "r_size": (r.bit_length() + 7) // 8,
    "frob_v": [frob_v.a.a, frob_v.a.b],
    "frob_w": frob_w.coefficients(),
    "b_twist": b_twist.coefficients(),
    "beta": beta,
    "svdw_z": z,
    "svdw_c3": c3,
    "fr_generator": fr_generator(r),
  }


def uint_type(bits: int) -> tuple[str, int]:
  """Return the crypto-bigint type and its hex digit count for `bits`."""
  limbs = (bits + 63) // 64
  width = 64 * limbs
  return f"U{width}", width // 4


def hexed(value: int, digits: int) -> str:
  return f'"{value:0{digits}x}"'


def render(curve: Curve, d: dict[str, object]) -> str:
  fp_type, fp_digits = uint_type(int(d["bits"]))  # type: ignore[arg-type]
  fr_type, fr_digits = uint_type(int(d["r"]).bit_length())  # type: ignore[arg-type]

  def fp(value: int) -> str:
    return f"Fp::from_be_hex({hexed(value, fp_digits)})"

  def fp4(values: list[int] | tuple[int, ...]) -> str:
    inner = ",\n    ".join(fp(v) for v in values)
    return f"[\n    {inner},\n  ]"

  g2x = fp4(curve.g2[0])
  g2y = fp4(curve.g2[1])
  lines = [
    "//",
    "// Copyright (c) 2026-present, The Dash Core developers",
    "// SPDX-License-Identifier: MIT",
    "// See the accompanying file LICENSE or https://opensource.org/license/MIT",
    "//",
    "",
    f"//! Constants of {curve.name}, written by `contrib/gen_consts.py`.",
    "",
    "use crate::field::{Fp as FpOf, FpParams, Fr as FrOf, FrParams};",
    "",
    f"use crypto_bigint::{{{', '.join(sorted({fp_type, fr_type}))}}};",
    "",
    f'crypto_bigint::const_monty_params!(FpModulus, {fp_type}, {hexed(int(d["p"]), fp_digits)}, "The base field prime.");',  # type: ignore[arg-type]
    f'crypto_bigint::const_monty_params!(FrModulus, {fr_type}, {hexed(int(d["r"]), fr_digits)}, "The group order.");',  # type: ignore[arg-type]
    "",
    f"impl FpParams<{{ {fp_type}::LIMBS }}> for FpModulus {{",
    f"  const BYTES: usize = {d['size']};",
    "}",
    "",
    f"impl FrParams<{{ {fr_type}::LIMBS }}> for FrModulus {{",
    f'  const MODULUS_HEX: &\'static str = "0x{int(d["r"]):x}";',  # type: ignore[arg-type]
    f"  const GENERATOR: u64 = {d['fr_generator']};",
    "}",
    "",
    "/// The base field.",
    f"pub type Fp = FpOf<FpModulus, {{ {fp_type}::LIMBS }}>;",
    "",
    "/// The scalar field.",
    f"pub type Fr = FrOf<FrModulus, {{ {fr_type}::LIMBS }}, {d['r_size']}>;",
    "",
    f"pub(super) const SEED_ABS: u64 = 0x{abs(curve.seed):x};",
    f"pub(super) const SEED_NEGATIVE: bool = {'true' if curve.seed < 0 else 'false'};",
    f"pub(super) const B: Fp = Fp::from_u64({curve.b});",
    f"pub(super) const B_TWIST: [Fp; 4] = {fp4(d['b_twist'])};",  # type: ignore[arg-type]
    f"pub(super) const G1_GENERATOR: [Fp; 2] = [{fp(curve.g1[0])}, {fp(curve.g1[1])}];",
    f"pub(super) const G2_GENERATOR: [[Fp; 4]; 2] = [{g2x}, {g2y}];",
    f"pub(super) const BETA: Fp = {fp(int(d['beta']))};",  # type: ignore[arg-type]
    f"pub(super) const FROBENIUS_V: [Fp; 2] = [{', '.join(fp(v) for v in d['frob_v'])}];",  # type: ignore[union-attr]
    f"pub(super) const FROBENIUS_W: [Fp; 4] = {fp4(d['frob_w'])};",  # type: ignore[arg-type]
    f"pub(super) const SVDW_Z: Fp = {fp(int(d['svdw_z']))};",  # type: ignore[arg-type]
    f"pub(super) const SVDW_C3: Fp = {fp(int(d['svdw_c3']))};",  # type: ignore[arg-type]
    f"pub(super) const BYTES: usize = {d['size']};",
    f"pub(super) const FR_BYTES: usize = {d['r_size']};",
    "",
  ]
  return "\n".join(lines)


CURVES = {
  "p509": Curve(
    name="BLS24-509",
    seed=-0x800000FFFF801,
    b=1,
    twist="D",
    g1=(
      0x118F08CEC4C82DCAA9C240B50EC60AAFF53DA181ABB24F4F1BB96C09C696DA1FFB1794746CF9A0582E5ED2ECB5689C3D57A6140EE29D099619C455279C82E2D3,
      0x086B48A4539E514DBD0754CFE03DDD7A76F9B894AF4F84F523D34D14880E62B69E0BF48700BE85CF53E15BA009DF292E06F4512EB44EB6D3C8BE9388E23BED96,
    ),
    g2=(
      (
        0x0927879267500F31E123685DFE56521992D6D0EEDE96F7EFA385466503C9AC6BB88BA1FA43B53E8B98E9E7834FEB83E1854EF3DC869FC9D41939FF7A1A3B90BB,
        0x11382FDD19D128C8C8C5CEE368EF3897D40035D21BC430B57262479DC3EA06277C7680ACE462DC3780E9140845D431E550106F15748785D7796A1063CFF2CA7F,
        0x122DBC587BBF831B166C137A1D87A5B3236F3A14022BBF90CA7ED890D3FD516E5B5196C7CBB4D77F10CEB26E17A6C9B6BB259BDB5DCCF3A5C4BD8CDA65154E75,
        0x0EFF036115647BC93867F07AF4B118021E1A6F14B13133571643B1066E1528811644E97E22CC6B9DA44B6BBA7D573230E4744D30AA22DD5C826606F4770590B2,
      ),
      (
        0x083EEC575FAACA96314A20B6F0304968DDB92C3E2547797B366A74C633C9D35BC52CA825CB1F026E5EA2F022DB7D391CF0EEEBDE10BE091BB957691D86FCF59C,
        0x0E2D3654331C73F199D85B944ABA15483C7AF9777AA75EB71883281CCB50B06C87CDB93717BE728509DBC323191747996D4373E80C9A86E84BD094D3F07A6222,
        0x02524E0F4325868A6DDCA6AD2BBAB86DE591215578610D034C30474ED2EF75C8A24B6C1FA06796BFF421FFBB99039AC007977B29C657836FE0560A5377FFBF9F,
        0x0EA98163611E033550F5221EECC454CB6AD046BD547C25D4B75ADA44137C794B8A9B2F2D908C573EA3568FC3467C28960FAB660E49DF297363F3DCA0C7E1D77B,
      ),
    ),
  ),
}


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__)
  parser.add_argument("curves", nargs="*", default=sorted(CURVES), help="curves to write")
  parser.add_argument("--check", action="store_true", help="fail if a written file differs")
  args = parser.parse_args()
  stale = False
  for name in args.curves:
    curve = CURVES[name]
    text = render(curve, derive(curve))
    path = CRATE / "src" / name / "consts.rs"
    if args.check:
      if not path.exists() or path.read_text() != text:
        print(f"{path} is stale", file=sys.stderr)
        stale = True
      continue
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    print(f"wrote {path}")
  return 1 if stale else 0


if __name__ == "__main__":
  sys.exit(main())
