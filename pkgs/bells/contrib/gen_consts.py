#!/usr/bin/env python3
#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Derive the constants of a BLS24 curve from its seed and choices.

Writes `src/<curve>/consts.rs`. The inputs are the seed, `b`, the twist type
and the generators of the implementation each curve is compared with. All else
follows from them and is checked here before it is written.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

CRATE = Path(__file__).resolve().parent.parent


class CheckError(ValueError):
  """An input or a derived constant fails a check."""


def require(condition: bool, what: str) -> None:
  """Raise `CheckError` naming `what` unless `condition` holds."""
  if not condition:
    raise CheckError(what)


def h(*parts: str) -> int:
  """Read hex split across several strings."""
  return int("".join(parts), 16)


@dataclass(frozen=True)
class Curve:
  """The choices that fix one curve."""

  name: str
  seed: int
  b: int
  twist: str
  g1: tuple[int, int]
  g2: tuple[tuple[int, ...], tuple[int, ...]]


def family(u: int) -> tuple[int, int]:
  """Return `(p, r)` of the BLS24 seed `u`."""
  r = u**8 - u**4 + 1
  p3 = (u - 1) ** 2 * r
  require(p3 % 3 == 0, "(u - 1)^2 r divisible by 3")
  return p3 // 3 + u, r


SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]


def is_probable_prime(n: int) -> bool:
  """Miller-Rabin over the first fifteen primes as bases."""
  if n < 2:
    return False
  for q in SMALL_PRIMES:
    if n % q == 0:
      return n == q
  d, s = n - 1, 0
  while d % 2 == 0:
    d //= 2
    s += 1
  for base in SMALL_PRIMES:
    x = pow(base, d, n)
    if x in (1, n - 1):
      continue
    for _ in range(s - 1):
      x = x * x % n
      if x == n - 1:
        break
    else:
      return False
  return True


def gcd(a: int, b: int) -> int:
  while b:
    a, b = b, a % b
  return a


def pollard_rho(n: int) -> int:
  """Return a nontrivial factor of the composite `n`."""
  c = 0
  while True:
    c += 1
    x = y = 2
    d = 1
    while d == 1:
      x = (x * x + c) % n
      y = (y * y + c) % n
      y = (y * y + c) % n
      d = gcd(abs(x - y), n)
    if d != n:
      return d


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
    small = next((q for q in range(2, 1 << 16) if m % q == 0), None)
    d = small if small is not None else pollard_rho(m)
    stack += [d, m // d]
  return primes


class Fp:
  """An element of the base field."""

  p = 0

  def __init__(self, a: int) -> None:
    self.a = a % Fp.p

  def __add__(self, o: Fp) -> Fp:
    return Fp(self.a + o.a)

  def __sub__(self, o: Fp) -> Fp:
    return Fp(self.a - o.a)

  def __neg__(self) -> Fp:
    return Fp(-self.a)

  def __mul__(self, o: Fp) -> Fp:
    return Fp(self.a * o.a)

  def __eq__(self, o: object) -> bool:
    return isinstance(o, Fp) and self.a == o.a

  def __hash__(self) -> int:
    return hash(self.a)

  def inv(self) -> Fp:
    return Fp(pow(self.a, -1, Fp.p))

  def is_zero(self) -> bool:
    return self.a == 0

  def unit(self) -> Fp:
    return Fp(1)


class Fp2:
  """`Fp[u] / (u^2 + 1)`."""

  def __init__(self, a: int, b: int = 0) -> None:
    self.a, self.b = a % Fp.p, b % Fp.p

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
    n = pow(self.a * self.a + self.b * self.b, -1, Fp.p)
    return Fp2(self.a * n, -self.b * n)

  def is_zero(self) -> bool:
    return self.a == 0 and self.b == 0


def xi() -> Fp2:
  """The non-residue `1 + u` that `v^2` is."""
  return Fp2(1, 1)


class Fp4:
  """`Fp2[v] / (v^2 - (1 + u))`."""

  def __init__(self, a: Fp2, b: Fp2) -> None:
    self.a, self.b = a, b

  @staticmethod
  def of(c: tuple[int, ...]) -> Fp4:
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
    return Fp4(self.a * o.a + xi() * self.b * o.b, self.a * o.b + self.b * o.a)

  def __eq__(self, o: object) -> bool:
    return isinstance(o, Fp4) and self.a == o.a and self.b == o.b

  def __hash__(self) -> int:
    return hash((self.a, self.b))

  def inv(self) -> Fp4:
    norm = (self.a * self.a - xi() * self.b * self.b).inv()
    return Fp4(self.a * norm, -self.b * norm)

  def is_zero(self) -> bool:
    return self.a.is_zero() and self.b.is_zero()

  def unit(self) -> Fp4:
    return Fp4(Fp2(1), Fp2(0))

  def __pow__(self, e: int) -> Fp4:
    result, base = self.unit(), self
    while e:
      if e & 1:
        result = result * base
      base = base * base
      e >>= 1
    return result


Elem = Fp | Fp4
Point = tuple[Elem, Elem] | None


def ec_add(p1: Point, p2: Point) -> Point:
  """Affine sum on `y^2 = x^3 + b`; `None` is the point at infinity."""
  if p1 is None:
    return p2
  if p2 is None:
    return p1
  (x1, y1), (x2, y2) = p1, p2
  if x1 == x2:
    if (y1 + y2).is_zero():
      return None
    three = x1.unit() + x1.unit() + x1.unit()
    lam = x1 * x1 * three * (y1 + y1).inv()
  else:
    lam = (y2 - y1) * (x2 - x1).inv()
  x3 = lam * lam - x1 - x2
  return (x3, lam * (x1 - x3) - y1)


def ec_mul(point: Point, k: int) -> Point:
  result: Point = None
  for bit in bin(k)[2:]:
    result = ec_add(result, result)
    if bit == "1":
      result = ec_add(result, point)
  return result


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
      hz = -3 * z * z * pow(4 * gz, -1, p) % p
      if hz == 0 or not is_square(hz):
        continue
      if not (is_square(gz) or is_square(g(-z * pow(2, -1, p)))):
        continue
      c3 = sqrt_fp(-3 * z * z * gz % p, p)
      if c3 is None:
        raise CheckError("-3 Z^2 g(Z) is no square")
      return z % p, p - c3 if c3 % 2 == 1 else c3
  raise CheckError("no Z")


def fr_generator(r: int) -> int:
  """Return the smallest generator of the multiplicative group modulo `r`."""
  primes = factor(r - 1)
  for g in range(2, 1000):
    if all(pow(g, (r - 1) // q, r) != 1 for q in primes):
      return g
  raise CheckError("no generator")


def isqrt(n: int) -> int:
  x = 1 << ((n.bit_length() + 1) // 2)
  while True:
    y = (x + n // x) // 2
    if y >= x:
      return x
    x = y


def twist_order(u: int, p: int, r: int) -> int:
  """Return the order of the sextic twist over `Fp4` that `r` divides."""
  t2 = (u + 1) ** 2 - 2 * p
  t4 = t2 * t2 - 2 * p * p
  f3 = 4 * p**4 - t4 * t4
  require(f3 % 3 == 0, "3 divides 4 p^4 - t4^2")
  f = isqrt(f3 // 3)
  require(3 * f * f == f3, "4 p^4 - t4^2 = 3 f^2")
  # The curve itself over `Fp4`, of trace `t4`, is no twist of it.
  traces = [-t4, *((s * t4 + e * 3 * f) // 2 for s in (1, -1) for e in (1, -1))]
  orders = {p**4 + 1 - c for c in traces}
  divisible = [n for n in orders if n % r == 0]
  require(len(divisible) == 1, "one twist order divisible by r")
  return divisible[0]


def check_cofactors(curve: Curve, p: int, r: int) -> None:
  """Check the group structure the subgroup checks and clearing rely on.

  The G2 check `psi(Q) = u Q` needs the twist cofactor coprime to the G1
  cofactor and to `r`. Clearing by `1 - u` needs it to take sampled points of
  the curve into G1.
  """
  u = curve.seed
  h1 = (u - 1) ** 2 // 3
  h2 = twist_order(u, p, r) // r
  require(gcd(h1, h2) == 1, "G1 and G2 cofactors coprime")
  require(h2 % r != 0, "r does not divide the G2 cofactor")
  sampled = 0
  x = 1
  while sampled < 8:
    x += 1
    y = sqrt_fp(x**3 + curve.b, p)
    if y is None:
      continue
    # The curve has `p + 1 - (u + 1)` points, so `1 - u` is taken modulo that.
    cleared = ec_mul((Fp(x), Fp(y)), (1 - u) % (p - u))
    require(ec_mul(cleared, r) is None, "1 - u clears the G1 cofactor")
    sampled += 1


@dataclass(frozen=True)
class Derived:
  """Constants that follow from a curve's choices."""

  p: int
  r: int
  bits: int
  size: int
  r_size: int
  frob_v: list[int]
  frob_w: list[int]
  b_twist: list[int]
  beta: int
  svdw_z: int
  svdw_c3: int
  fr_generator: int


def derive(curve: Curve) -> Derived:
  u = curve.seed
  p, r = family(u)
  require(is_probable_prime(p) and is_probable_prime(r), "p and r prime")
  require(u % 3 == 1, "u = 1 mod 3")
  require(p % 4 == 3, "p = 3 mod 4, so u^2 = -1 is the Fp2 non-residue")
  bits = p.bit_length()
  size = (bits + 7) // 8
  require(8 * size - bits >= 3, "three flag bits")
  Fp.p = p

  # `1 + u` is no square in Fp2, so the tower is a field.
  one4 = Fp4(Fp2(1), Fp2(0))
  require(Fp4(xi(), Fp2(0)) ** ((p**2 - 1) // 2) != one4, "1 + u no square")
  require((p - 1) % 6 == 0, "6 divides p - 1")

  v = Fp4(Fp2(0), Fp2(1))
  frob_v = Fp4(xi(), Fp2(0)) ** ((p - 1) // 2)
  require(frob_v.b.is_zero(), "v^(p - 1) in Fp2")
  frob_w = v ** ((p - 1) // 6)
  b4 = Fp4.of((curve.b, 0, 0, 0))
  b_twist = b4 * v.inv() if curve.twist == "D" else b4 * v

  g1 = (Fp(curve.g1[0]), Fp(curve.g1[1]))
  require(g1[1] * g1[1] == g1[0] * g1[0] * g1[0] + Fp(curve.b), "G1 on curve")
  require(ec_mul(g1, r) is None, "G1 generator of order r")
  g2 = (Fp4.of(curve.g2[0]), Fp4.of(curve.g2[1]))
  require(g2[1] * g2[1] == g2[0] * g2[0] * g2[0] + b_twist, "G2 on twist")
  require(ec_mul(g2, r) is None, "G2 generator of order r")

  # BETA with (BETA x, y) = -u^4 (x, y) on G1.
  image = ec_mul(g1, (-(u**4)) % r)
  roots = (pow(c, (p - 1) // 3, p) for c in range(2, 100))
  beta = next(
    (b for b in roots if b != 1 and (Fp(b) * g1[0], g1[1]) == image), None
  )
  if beta is None:
    raise CheckError("no BETA")

  check_cofactors(curve, p, r)

  z, c3 = svdw_z(p, curve.b)
  return Derived(
    p=p,
    r=r,
    bits=bits,
    size=size,
    r_size=(r.bit_length() + 7) // 8,
    frob_v=[frob_v.a.a, frob_v.a.b],
    frob_w=frob_w.coefficients(),
    b_twist=b_twist.coefficients(),
    beta=beta,
    svdw_z=z,
    svdw_c3=c3,
    fr_generator=fr_generator(r),
  )


def uint_type(bits: int) -> tuple[str, int]:
  """Return the crypto-bigint type and its hex digit count for `bits`."""
  width = 64 * ((bits + 63) // 64)
  return f"U{width}", width // 4


def render(curve: Curve, d: Derived) -> str:
  fp_type, fp_digits = uint_type(d.bits)
  fr_type, fr_digits = uint_type(d.r.bit_length())

  def fp(value: int) -> str:
    return f'Fp::from_be_hex("{value:0{fp_digits}x}")'

  def fps(values: tuple[int, ...] | list[int]) -> str:
    inner = "".join(f"  {fp(v)},\n" for v in values)
    return f"[\n{inner}]"

  uints = ", ".join(sorted({fp_type, fr_type}))
  negative = "true" if curve.seed < 0 else "false"
  g2 = f"[{fps(curve.g2[0])}, {fps(curve.g2[1])}]"
  return f"""//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Constants of {curve.name}, written by `contrib/gen_consts.py`.

use crate::field::{{Fp as FpOf, FpParams, Fr as FrOf, FrParams}};

use crypto_bigint::{{{uints}}};

crypto_bigint::const_monty_params!(
  FpModulus,
  {fp_type},
  "{d.p:0{fp_digits}x}",
  "The base field prime."
);
crypto_bigint::const_monty_params!(
  FrModulus,
  {fr_type},
  "{d.r:0{fr_digits}x}",
  "The group order."
);

impl FpParams<{{ {fp_type}::LIMBS }}> for FpModulus {{
  const BYTES: usize = {d.size};
}}

impl FrParams<{{ {fr_type}::LIMBS }}> for FrModulus {{
  const MODULUS_HEX: &'static str = "0x{d.r:x}";
  const GENERATOR: u64 = {d.fr_generator};
}}

/// The base field.
pub type Fp = FpOf<FpModulus, {{ {fp_type}::LIMBS }}>;

/// The scalar field.
pub type Fr = FrOf<FrModulus, {{ {fr_type}::LIMBS }}, {d.r_size}>;

pub(super) const SEED_ABS: u64 = 0x{abs(curve.seed):x};
pub(super) const SEED_NEGATIVE: bool = {negative};
pub(super) const B: Fp = Fp::from_u64({curve.b});
pub(super) const B_TWIST: [Fp; 4] = {fps(d.b_twist)};
pub(super) const G1_GENERATOR: [Fp; 2] = {fps(curve.g1)};
pub(super) const G2_GENERATOR: [[Fp; 4]; 2] = {g2};
pub(super) const BETA: Fp = {fp(d.beta)};
pub(super) const FROBENIUS_V: [Fp; 2] = {fps(d.frob_v)};
pub(super) const FROBENIUS_W: [Fp; 4] = {fps(d.frob_w)};
pub(super) const SVDW_Z: Fp = {fp(d.svdw_z)};
pub(super) const SVDW_C3: Fp = {fp(d.svdw_c3)};
pub(super) const BYTES: usize = {d.size};
pub(super) const FR_BYTES: usize = {d.r_size};
"""


# Each curve's generators are those of the implementation it is compared with:
# gnark-crypto for BLS24-317, kamel78/efficient-rust-pairings for BLS24-477,
# and the reference implementation's vector set for BLS24-509.
CURVES = {
  "p317": Curve(
    name="BLS24-317",
    seed=0xD9018000,
    b=4,
    twist="M",
    g1=(
      h(
        "0325c2b065c4fac86d1140c27f7335cacb7d5c05",
        "42cae9e790b8a1290570a39ca25ffaef7f1da1f7",
      ),
      h(
        "032239cb1d737f2283ba0707d11b291df9ac9255",
        "df42134f7d5c9a6b3b4038e13b4544bdc6f7e333",
      ),
    ),
    g2=(
      (
        h(
          "036a6220950c7870b9d42ff09cefe0520deab972",
          "07021685b35ba445849cd469d1be033f82e5f017",
        ),
        h(
          "0c91f3b3134fb62c277eddaf617551090b4ce755",
          "0b63a7dbdec4aa7aa4398ac69460650efc67408b",
        ),
        h(
          "1015c5600f61264941003d36e6c44373cfe660b3",
          "e58d022cd09022e888c30019f769bf66aa4d5b1d",
        ),
        h(
          "05bad535da2a42c5d074af7c66e0a7f455343c89",
          "1add40be6fbbe7e3aa9ab0d43f72997d40039ea6",
        ),
      ),
      (
        h(
          "0af7e47b2c41683b76e545a9124e54500468cb73",
          "6cf2511bfa4b2a701638da87cf4db32a05c28b24",
        ),
        h(
          "019ca14178b54b1f00dfa9f1c2ee3edab9aae97e",
          "c0d054b4442ac47f56c08f58e6461943b996d329",
        ),
        h(
          "003cc71f2768ccabdb4e59ed5843672aad9ed9cc",
          "9013fe03dc4385324fb2b89d19f8441ec780193f",
        ),
        h(
          "101a83d160e4cab745f944fe44506b4ca6309860",
          "5b00d937eebf4785587075d552e11033ff12e8f8",
        ),
      ),
    ),
  ),
  "p477": Curve(
    name="BLS24-477",
    seed=-0xDFFF80000080,
    b=4,
    twist="M",
    g1=(
      h(
        "e3b0f28d3345c75e41b6aed3ab790406529bc043b2b2b629ce00ef88da85f38d",
        "2b112277d091f9bfff4afcba80142966f9cd1af367aff4fafa8efc8",
      ),
      h(
        "eb8de2accd8cdbc61f3d02b8d69cbbf2fc0e447f591257ba59c5c3c44bb7db92",
        "7c644dd454b3a42d0f7f2e39e2b38b9a85de1328f312ee0880ff4e1",
      ),
    ),
    g2=(
      (
        h(
          "2254755d39b815b689f3154d2fc73dc857e562a28cf3c2a6c0797d09e32abb31",
          "a9f7fa363a9e17e20f2b77b30b6e704080d9ea06ff34697b666a2b",
        ),
        h(
          "108090d3a225c34402465095b27e34dba4b960896e6ab7a5a3b82c0271ebe4e5",
          "852738db13d02ddb04db71bea375fb1f0225b33173b6932474da6833",
        ),
        h(
          "c7ae8bc83506717851705524a3f3f1ad9d196eceb893b65c12aa25572eea261c",
          "4426997e2d6e79f84e0bb51daee290f9ea9dd8da6ef0b7634283054",
        ),
        h(
          "5847c4e2381186ebb98594662b45ddd12934e5836e299de3753815ec3247dda6",
          "38cee3c3fa653a149bade1bae4ef74ce34febce0dbdfed730679d02",
        ),
      ),
      (
        h(
          "ab51d26449cc1293c1cf963c85311197d9625aabd09a0ccc1c670b1c0056974a",
          "5dcc6d0bb71e4f5e556f8e8757fdf7680ce4f81b1632f4abd935586",
        ),
        h(
          "c3b58172993c1249e7f6a49ed98e8cf8e89504a92843c562826876a6c1e8c3fb",
          "cd2ac56f83b27e4b410f5deb06555c6486c1932adc2486599191f7c",
        ),
        h(
          "1a91d4c467176f5ff5fe1735025eb7a15d2e568ecb89ecd976741191ace83301",
          "f0cce5ba72281b8e4eadc7f036ecd7989e5263c2dba622b1eac2e18",
        ),
        h(
          "edb07c62166cdd62b0b0c43d04db8f2430e06304af354bffd439b352157f1c38",
          "690365a5daa5eb2d902016a6ff4dab40bff41c45199fd5cfce2344b",
        ),
      ),
    ),
  ),
  "p509": Curve(
    name="BLS24-509",
    seed=-0x800000FFFF801,
    b=1,
    twist="D",
    g1=(
      h(
        "118f08cec4c82dcaa9c240b50ec60aaff53da181abb24f4f1bb96c09c696da1f",
        "fb1794746cf9a0582e5ed2ecb5689c3d57a6140ee29d099619c455279c82e2d3",
      ),
      h(
        "086b48a4539e514dbd0754cfe03ddd7a76f9b894af4f84f523d34d14880e62b6",
        "9e0bf48700be85cf53e15ba009df292e06f4512eb44eb6d3c8be9388e23bed96",
      ),
    ),
    g2=(
      (
        h(
          "0927879267500f31e123685dfe56521992d6d0eede96f7efa385466503c9ac6b",
          "b88ba1fa43b53e8b98e9e7834feb83e1854ef3dc869fc9d41939ff7a1a3b90bb",
        ),
        h(
          "11382fdd19d128c8c8c5cee368ef3897d40035d21bc430b57262479dc3ea0627",
          "7c7680ace462dc3780e9140845d431e550106f15748785d7796a1063cff2ca7f",
        ),
        h(
          "122dbc587bbf831b166c137a1d87a5b3236f3a14022bbf90ca7ed890d3fd516e",
          "5b5196c7cbb4d77f10ceb26e17a6c9b6bb259bdb5dccf3a5c4bd8cda65154e75",
        ),
        h(
          "0eff036115647bc93867f07af4b118021e1a6f14b13133571643b1066e152881",
          "1644e97e22cc6b9da44b6bba7d573230e4744d30aa22dd5c826606f4770590b2",
        ),
      ),
      (
        h(
          "083eec575faaca96314a20b6f0304968ddb92c3e2547797b366a74c633c9d35b",
          "c52ca825cb1f026e5ea2f022db7d391cf0eeebde10be091bb957691d86fcf59c",
        ),
        h(
          "0e2d3654331c73f199d85b944aba15483c7af9777aa75eb71883281ccb50b06c",
          "87cdb93717be728509dbc323191747996d4373e80c9a86e84bd094d3f07a6222",
        ),
        h(
          "02524e0f4325868a6ddca6ad2bbab86de591215578610d034c30474ed2ef75c8",
          "a24b6c1fa06796bff421ffbb99039ac007977b29c657836fe0560a5377ffbf9f",
        ),
        h(
          "0ea98163611e033550f5221eecc454cb6ad046bd547c25d4b75ada44137c794b",
          "8a9b2f2d908c573ea3568fc3467c28960fab660e49df297363f3dca0c7e1d77b",
        ),
      ),
    ),
  ),
}


def rustfmt(text: str) -> str:
  """Format Rust source as the repository's rustfmt configuration does."""
  binary = shutil.which("rustfmt")
  if binary is None:
    raise CheckError("rustfmt not found")
  result = subprocess.run(  # noqa: S603
    [binary, "+nightly", "--edition", "2021", "--emit", "stdout"],
    input=text,
    capture_output=True,
    check=True,
    cwd=CRATE,
    text=True,
  )
  return result.stdout


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__)
  parser.add_argument("curves", nargs="*", default=sorted(CURVES))
  parser.add_argument(
    "--check", action="store_true", help="fail where a written file differs"
  )
  args = parser.parse_args()
  stale = False
  for name in args.curves:
    curve = CURVES[name]
    text = rustfmt(render(curve, derive(curve)))
    path = CRATE / "src" / name / "consts.rs"
    if args.check:
      if not path.exists() or path.read_text() != text:
        print(f"{path} is stale", file=sys.stderr)
        stale = True
      continue
    path.write_text(text)
    print(f"wrote {path}")
  return 1 if stale else 0


if __name__ == "__main__":
  sys.exit(main())
