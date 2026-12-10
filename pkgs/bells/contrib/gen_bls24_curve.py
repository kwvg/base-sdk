#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Derive a BLS24 curve from its seed, and the inputs of its oracles.

`CHOICES` holds what is chosen for each curve, with the source of each choice.
Every other constant follows by the rule its function cites, from the standard
library alone. `regen.py` writes the output to `corpus/bls24_<bits>_curve.json5`
and `corpus/bls24_<bits>_inputs.json5`.

Usage:

  python3 -I pkgs/bells/contrib/gen_bls24_curve.py 509 curve
  python3 -I pkgs/bells/contrib/gen_bls24_curve.py 509 inputs
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import textwrap
from dataclasses import dataclass
from itertools import islice
from typing import TYPE_CHECKING

if TYPE_CHECKING:
  from collections.abc import Iterator

# Bases of the Miller-Rabin test, the primes below 180.
BASES = [n for n in range(2, 180) if all(n % d for d in range(2, n))]

# The coefficients of an element over `Fp`, those of the lower half first.
Element = tuple[int, ...]

# A point in affine coordinates. `None` is the point at infinity.
Point = tuple[Element, Element] | None

# A member of the output, as its name, its comment and its value.
Member = tuple[str, str, object]

# Width of a comment of the output.
WIDTH = 116


class DeriveError(Exception):
  """A step whose result fails the check the step states."""


def require(condition: bool, what: str) -> None:
  """Raise `DeriveError` naming *what* unless *condition* holds."""
  if not condition:
    raise DeriveError(what)


@dataclass(frozen=True)
class Choice:
  """What is chosen for one curve, and where each choice comes from."""

  # The seed `u` of the family, as a sum of powers of two.
  seed: str
  seed_source: str
  # The security level `k` of hash_to_field, in bits.
  level: int
  level_source: str
  # Whether the generators take the larger ordinate, by sign_GF_p.
  larger: bool
  larger_source: str
  # Whether an oracle implements hash_to_curve, which the scheme needs.
  hashes: bool


CHOICES = {
  "317": Choice(
    seed="2^31 + 2^30 + 2^28 + 2^27 + 2^24 + 2^16 + 2^15",
    seed_source="gnark-crypto v0.19.2 holds it as xGen of ecc/bls24-317.",
    level=128,
    level_source="r has 255 bits, so the suite takes k = 128.",
    larger=False,
    larger_source="g1Gen and g2Gen of gnark-crypto v0.19.2 are these points.",
    hashes=False,
  ),
  "477": Choice(
    seed="-2^48 + 2^45 + 2^31 - 2^7",
    seed_source="Table 5 of ePrint 2011/465 lists it, with weight 4.",
    level=192,
    level_source="Table 5 of ePrint 2011/465 estimates 191 bits.",
    larger=False,
    larger_source=(
      "BLS24_477_PARAMS of kamel78/efficient-rust-pairings bc646242 holds"
      " these points."
    ),
    hashes=False,
  ),
  "509": Choice(
    seed="-2^51 - 2^28 + 2^11 - 2^0",
    seed_source="Table 4 of ePrint 2011/465 lists it, with weight 4.",
    level=192,
    level_source="Table 5 of ePrint 2024/1223 estimates 193 bits.",
    larger=True,
    larger_source=(
      "BLS24_509_PARAMS of kamel78/efficient-rust-pairings bc646242 holds"
      " these points."
    ),
    hashes=True,
  ),
}

# `b` and the type of the twist by the seed modulo 72, for the rows of table
# 1 of ePrint 2011/465 that the seeds fall under.
TABLE_1 = {7: (1, "D"), 16: (4, "M")}

# Messages that keys sign, with where each comes from.
MESSAGES = [
  ("the empty message of appendix J of RFC 9380", b""),
  ("abc of appendix J of RFC 9380", b"abc"),
  ("the bytes 0 to 31, the width of a digest", bytes(range(32))),
]

# The five messages of the vectors of appendix J of RFC 9380.
HASH_MESSAGES = [
  ("empty", b""),
  ("abc", b"abc"),
  ("abcdef0123456789", b"abcdef0123456789"),
  ("q128_ and 128 of q", b"q128_" + b"q" * 128),
  ("a512_ and 512 of a", b"a512_" + b"a" * 512),
]

# Signers as pairs of a derived key and a message, each by its index, and the
# pairs listed against the sum of their signatures where the two differ.
AGGREGATES = [
  ("a shared message", [(0, 1), (1, 1)], None),
  ("distinct messages", [(0, 0), (1, 1), (2, 2)], None),
  ("one signer", [(0, 1)], None),
  ("messages swapped between keys", [(0, 1), (1, 2)], [(0, 2), (1, 1)]),
  ("a key replaced", [(0, 1), (1, 2)], [(0, 1), (2, 2)]),
  (
    "a key replaced under a shared message",
    [(0, 1), (1, 1)],
    [(0, 1), (2, 1)],
  ),
]

# Thresholds and counts of shares. Polynomials of degree 1 and 2 are each
# recovered from exactly enough shares and from more.
THRESHOLDS = [(2, 2), (2, 3), (3, 3), (3, 5)]


def is_probable_prime(n: int) -> bool:
  """Miller-Rabin to each of `BASES`."""
  if n < 2:
    return False
  for q in BASES:
    if n % q == 0:
      return n == q
  d, s = n - 1, 0
  while d % 2 == 0:
    d, s = d // 2, s + 1
  for base in BASES:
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


def prime_factors(n: int) -> list[int]:
  """Return the primes that divide *n*, each proven by trial division.

  Pollard's rho splits what has no factor below 4096.
  """
  found: set[int] = set()
  stack = [n]
  while stack:
    m = stack.pop()
    if m == 1:
      continue
    if is_probable_prime(m):
      require(all(m % d for d in range(2, math.isqrt(m) + 1)), "a prime")
      found.add(m)
      continue
    d = next((q for q in range(2, 1 << 12) if m % q == 0), m)
    c = 0
    while d == m:
      c += 1
      x = y = 2
      d = 1
      while d == 1:
        x = (x * x + c) % m
        y = (y * y + c) % m
        y = (y * y + c) % m
        d = math.gcd(abs(x - y), m)
    stack += [d, m // d]
  return sorted(found)


def sha2(bits: int) -> str:
  """Return the least of SHA-256, SHA-384 and SHA-512 that gives *bits*."""
  return next(f"SHA-{size}" for size in (256, 384, 512) if size >= bits)


def even_hex(n: int) -> str:
  """Return the hex of *n* in whole bytes."""
  return f"{n:0{2 * -(-n.bit_length() // 8)}x}"


class Field:
  """`Fp` for `p = 3 mod 4`, or *base* with a square root of *residue*."""

  def __init__(
    self, p: int, base: Field | None = None, residue: Element = ()
  ) -> None:
    self.p, self.base, self.residue = p, base, residue
    self.degree = 2 * base.degree if base else 1
    self.zero: Element = (0,) * self.degree
    self.one = self.lift(1)

  def lift(self, n: int) -> Element:
    return (n % self.p, *self.zero[1:])

  def add(self, a: Element, b: Element) -> Element:
    return tuple((x + y) % self.p for x, y in zip(a, b, strict=True))

  def sub(self, a: Element, b: Element) -> Element:
    return tuple((x - y) % self.p for x, y in zip(a, b, strict=True))

  def neg(self, a: Element) -> Element:
    return self.sub(self.zero, a)

  def mul(self, a: Element, b: Element) -> Element:
    f, half = self.base, self.degree // 2
    if f is None:
      return (a[0] * b[0] % self.p,)
    (a0, a1), (b0, b1) = (a[:half], a[half:]), (b[:half], b[half:])
    high = f.mul(self.residue, f.mul(a1, b1))
    return f.add(f.mul(a0, b0), high) + f.add(f.mul(a0, b1), f.mul(a1, b0))

  def norm(self, a: Element, f: Field) -> Element:
    """Return `a0^2 - residue a1^2` in the base *f*, for `a = a0 + a1 j`."""
    a0, a1 = a[: f.degree], a[f.degree :]
    return f.sub(f.mul(a0, a0), f.mul(self.residue, f.mul(a1, a1)))

  def inv(self, a: Element) -> Element:
    f, half = self.base, self.degree // 2
    if f is None:
      return (pow(a[0], -1, self.p),)
    n = f.inv(self.norm(a, f))
    return f.mul(a[:half], n) + f.neg(f.mul(a[half:], n))

  def pow(self, a: Element, e: int) -> Element:
    result = self.one
    for bit in bin(e)[2:]:
      result = self.mul(result, result)
      if bit == "1":
        result = self.mul(result, a)
    return result

  def sqrt(self, a: Element) -> Element | None:
    """Return a square root of *a*, or `None` where it has none.

    In an extension, `a` is a square exactly when its norm is one in the base.
    For `a = (x + y j)^2`, one of `(a0 +- sqrt(norm)) / 2` is `x^2`.
    """
    f, half = self.base, self.degree // 2
    if f is None:
      root = pow(a[0], (self.p + 1) // 4, self.p)
      return (root,) if root * root % self.p == a[0] else None
    a0, a1 = a[:half], a[half:]
    if a1 == f.zero:
      root = f.sqrt(a0)
      if root is not None:
        return root + f.zero
      root = f.sqrt(f.mul(a0, f.inv(self.residue)))
      return None if root is None else f.zero + root
    n = f.sqrt(self.norm(a, f))
    if n is None:
      return None
    for x2 in (f.add(a0, n), f.sub(a0, n)):
      x = f.sqrt(f.mul(x2, f.inv(f.lift(2))))
      if x is not None:
        return x + f.mul(a1, f.inv(f.add(x, x)))
    return None

  def is_larger(self, a: Element) -> bool:
    """`sign_GF_p^m` of pairing-friendly-curves-16, section 5.1."""
    top = next((c for c in reversed(a) if c), 0)
    return top > (self.p - 1) // 2


@dataclass(frozen=True)
class Curve:
  """`y^2 = x^3 + b` over *field*."""

  field: Field
  b: Element

  def lift_x(self, x: Element, larger: bool) -> Point:
    """Return the point of abscissa *x* with the ordinate of that sign.

    `None` here says that the curve has no such point.
    """
    f = self.field
    y = f.sqrt(f.add(f.mul(x, f.mul(x, x)), self.b))
    if y is None:
      return None
    return (x, y if f.is_larger(y) == larger else f.neg(y))

  def add(self, p1: Point, p2: Point) -> Point:
    f = self.field
    if p1 is None or p2 is None:
      return p1 or p2
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
      if f.add(y1, y2) == f.zero:
        return None
      slope = f.mul(f.mul(f.lift(3), f.mul(x1, x1)), f.inv(f.add(y1, y1)))
    else:
      slope = f.mul(f.sub(y2, y1), f.inv(f.sub(x2, x1)))
    x3 = f.sub(f.mul(slope, slope), f.add(x1, x2))
    return (x3, f.sub(f.mul(slope, f.sub(x1, x3)), y1))

  def mul(self, k: int, point: Point) -> Point:
    result: Point = None
    for bit in bin(k)[2:]:
      result = self.add(result, result)
      if bit == "1":
        result = self.add(result, point)
    return result

  def least_points(self, larger: bool) -> Iterator[tuple[int, Point]]:
    """Yield the points of abscissa 1, 2, 3 and on, where one exists."""
    x = 0
    while True:
      x += 1
      point = self.lift_x(self.field.lift(x), larger)
      if point is not None:
        yield x, point

  def roots(self, order: int, beta: int) -> list[Element]:
    """Return the roots of `x^3 + b`, the abscissas of the points of order 2.

    Such a point is a double of a point whose order is a power of two, and
    the cube roots of one turn its abscissa into those of the others.
    """
    f, odd = self.field, order
    while odd % 2 == 0:
      odd //= 2
    if odd == order:
      return []
    points = (self.mul(odd, point) for _, point in self.least_points(False))
    half = next(point for point in points if point is not None)
    while half[1] != f.zero:
      half = self.add(half, half)
    turns = (f.lift(1), f.lift(beta), f.lift(beta * beta))
    return sorted(f.mul(half[0], turn) for turn in turns)


def twist_order(u: int, p: int, r: int) -> int:
  """Return the order of the sextic twist over `Fp4` that `r` divides.

  The curve has the trace `t = u + 1` over `Fp`, so `t4 = t2^2 - 2 p^2` over
  `Fp4` for `t2 = t^2 - 2 p`. With `4 p^4 = t4^2 + 3 f^2`, the sextic twists
  have the traces `(+-t4 +- 3 f) / 2`.
  """
  t2 = (u + 1) ** 2 - 2 * p
  t4 = t2 * t2 - 2 * p * p
  f = math.isqrt((4 * p**4 - t4 * t4) // 3)
  require(3 * f * f + t4 * t4 == 4 * p**4, "4 p^4 = t4^2 + 3 f^2")
  traces = [(s * t4 + e * 3 * f) // 2 for s in (1, -1) for e in (1, -1)]
  orders = [p**4 + 1 - t for t in traces if (p**4 + 1 - t) % r == 0]
  require(len(orders) == 1, "r divides the order of one sextic twist")
  return orders[0]


def expand_message_xmd(name: str, msg: bytes, dst: bytes, size: int) -> bytes:
  """`expand_message_xmd` of RFC 9380, section 5.3.1."""
  new = getattr(hashlib, name.replace("-", "").lower())
  tag = dst + bytes([len(dst)])
  head = bytes(new().block_size) + msg + size.to_bytes(2, "big") + b"\0"
  b0 = new(head + tag).digest()
  out, block = b"", bytes(len(b0))
  for index in range(1, -(-size // len(b0)) + 1):
    mixed = bytes(x ^ y for x, y in zip(b0, block, strict=True))
    block = new(mixed + bytes([index]) + tag).digest()
    out += block
  return out[:size]


class Derived:
  """A curve, with the constants that follow from its choice."""

  def __init__(self, bits: str) -> None:
    self.bits = bits
    self.choice = CHOICES[bits]
    terms = re.findall(r"([+-]?) ?2\^(\d+)", self.choice.seed)
    u = self.u = sum(int(sign + "1") << int(e) for sign, e in terms)
    # Equation 1 of ePrint 2011/465.
    require(u % 3 == 1, "the seed is 1 mod 3")
    r = self.r = u**8 - u**4 + 1
    p = self.p = (u - 1) ** 2 * r // 3 + u
    require(str(p.bit_length()) == bits, "p has the bits of the name")
    require(is_probable_prime(p), "p passes the Miller-Rabin test")
    require(p % 4 == 3, "p is 3 mod 4, so u^2 + 1 is irreducible")
    self.fp_bytes = -(-p.bit_length() // 8)
    require(8 * self.fp_bytes - p.bit_length() >= 3, "three bits of flags")
    self.fr_bytes = -(-r.bit_length() // 8)
    # The hash of expand_message_xmd gives at least `2 k` bits, RFC 9380,
    # section 5.3.1. `H` of KeyGen gives at least `ceil(log2(r))` bits,
    # bls-signature-07, section 2.2.
    self.expand_hash = sha2(2 * self.choice.level)
    self.key_hash = sha2(r.bit_length())
    self.tower()
    self.curves()
    self.endomorphisms()
    self.generators()
    self.scalars()
    self.map()

  def tower(self) -> None:
    """Build `Fp4` and check that `w^6 - v` is irreducible over it.

    By Euler's criterion `1 + u` is a square of nothing in `Fp2`, and `v` is
    neither a square nor a cube in `Fp4`.
    """
    p = self.p
    self.fp = Field(p)
    self.fp2 = Field(p, self.fp, self.fp.lift(-1))
    self.fp4 = Field(p, self.fp2, (1, 1))
    self.v: Element = (0, 0, 1, 0)
    euler = self.fp2.pow((1, 1), (p * p - 1) // 2)
    require(euler == self.fp2.lift(-1), "1 + u is no square in Fp2")
    for degree in (2, 3):
      power = self.fp4.pow(self.v, (p**4 - 1) // degree)
      require(power != self.fp4.one, f"v is no power of degree {degree}")

  def curves(self) -> None:
    """Find `b`, the twist that carries G2, and the cofactors."""
    u, p, r, fp, fp4 = self.u, self.p, self.r, self.fp, self.fp4
    # The trace is `u + 1`, so the curve has `p - u` points. `b` is the least
    # positive one whose curve has that order, which four points decide.
    order = p - u
    self.h1 = (u - 1) ** 2 // 3
    require(self.h1 * r == order, "the order of the curve is h r")
    for b in range(1, 100):
      curve = Curve(fp, fp.lift(b))
      points = islice(curve.least_points(False), 4)
      if all(curve.mul(order, q) is None for _, q in points):
        break
    else:
      raise DeriveError("no b below 100 gives the order")
    self.b, self.e1 = b, curve
    # Of `b / v` and `b v`, the twist is the one whose order `r` divides,
    # proposition 4 of ePrint 2011/465.
    order2 = twist_order(u, p, r)
    self.h2 = order2 // r
    twists = {
      "D": fp4.mul(fp4.lift(b), fp4.inv(self.v)),
      "M": fp4.mul(fp4.lift(b), self.v),
    }
    kinds = []
    for kind, b2 in twists.items():
      curve = Curve(fp4, b2)
      _, point = next(curve.least_points(False))
      if curve.mul(order2, point) is None:
        kinds.append(kind)
    require(len(kinds) == 1, "one of the two twists has the order")
    self.twist = kinds[0]
    self.e2 = Curve(fp4, twists[self.twist])
    require(TABLE_1[u % 72] == (b, self.twist), "b and the twist of table 1")
    # The check `psi(Q) = [u]Q` needs the cofactors coprime, and `[r]Q = O`
    # decides G2 when `r` is prime to its cofactor.
    require(math.gcd(self.h1, self.h2) == 1, "the cofactors are coprime")
    require(math.gcd(self.h1 * self.h2, r) == 1, "r is prime to them")
    # `h_eff = 1 - u` takes the curve into G1, as section 7 of RFC 9380 and
    # section 5 of ePrint 2019/403 clear the cofactor of a BLS curve.
    self.h_eff = 1 - u
    for _, point in islice(self.e1.least_points(False), 4):
      cleared = self.e1.mul(self.h_eff % order, point)
      require(self.e1.mul(r, cleared) is None, "1 - u clears the cofactor")

  def endomorphisms(self) -> None:
    """Derive `BETA` and the constants of the Frobenius maps."""
    u, p = self.u, self.p
    # Equation 1 of ePrint 2011/465 gives `4 p = t^2 + 3 f^2`, so `t / f` is
    # a square root of -3 and `(t / f - 1) / 2` a cube root of one.
    t, f = u + 1, (u - 1) * (2 * u**4 - 1) // 3
    require(4 * p == t * t + 3 * f * f, "4 p = t^2 + 3 f^2")
    self.beta = (t * pow(f, -1, p) - 1) * pow(2, -1, p) % p
    require(pow(self.beta, 3, p) == 1 and self.beta != 1, "BETA^3 = 1")
    # `v^(p - 1) = (1 + u)^((p - 1) / 2)` lies in `Fp2`, and
    # `w^(p - 1) = v^((p - 1) / 6)` is `v` times an element of `Fp2`.
    self.frobenius_v = self.fp2.pow((1, 1), (p - 1) // 2)
    w = self.fp4.pow(self.v, (p - 1) // 6)
    require(w[:2] == self.fp2.zero, "w^(p - 1) / v lies in Fp2")
    self.frobenius_w = w[2:]

  def generators(self) -> None:
    """Find the generators by the rule of the least abscissa.

    Each is the cofactor times the point of the least positive integer
    abscissa that the cofactor takes off the point at infinity.
    """
    found = []
    for curve, cofactor in ((self.e1, self.h1), (self.e2, self.h2)):
      x, image = next(
        (x, image)
        for x, point in curve.least_points(self.choice.larger)
        if (image := curve.mul(cofactor, point)) is not None
      )
      require(curve.mul(self.r, image) is None, "a generator has order r")
      found.append((x, image))
    (self.g1_x, self.g1), (self.g2_x, self.g2) = found
    # `(BETA x, y)` is `-u^4` times `(x, y)` on G1.
    image = self.e1.mul(-(self.u**4) % self.r, self.g1)
    turned = ((self.beta * self.g1[0][0] % self.p,), self.g1[1])
    require(image == turned, "BETA has the eigenvalue -u^4 on G1")

  def scalars(self) -> None:
    """Find the least generator of the scalars, which proves `r` prime.

    `r - 1 = u^4 (u - 1) (u + 1) (u^2 + 1)`. By Lucas's test, `r` is prime
    when a number has the order `r - 1` modulo it.
    """
    u, r = self.u, self.r
    parts = [abs(u), abs(u - 1), abs(u + 1), u * u + 1]
    require(r - 1 == parts[0] ** 4 * math.prod(parts[1:]), "r - 1 factors")
    self.order_factors = sorted({q for n in parts for q in prime_factors(n)})
    self.scalar_generator = next(
      g
      for g in range(2, 1000)
      if pow(g, r - 1, r) == 1
      and all(pow(g, (r - 1) // q, r) != 1 for q in self.order_factors)
    )

  def map(self) -> None:
    """Find `Z` by appendix H.1 of RFC 9380, and `c1` to `c4` by F.1."""
    p, b = self.p, self.b

    def g(x: int) -> int:
      return (x**3 + b) % p

    def is_square(a: int) -> bool:
      return a == 0 or pow(a, (p - 1) // 2, p) == 1

    for z in (sign * ctr for ctr in range(1, 1000) for sign in (1, -1)):
      if g(z) == 0:
        continue
      h = -3 * z * z * pow(4 * g(z), -1, p) % p
      if h == 0 or not is_square(h):
        continue
      if is_square(g(z)) or is_square(g(-z * pow(2, -1, p))):
        break
    else:
      raise DeriveError("no Z below 1000")
    root = self.fp.sqrt((-g(z) * 3 * z * z % p,))
    require(root is not None, "-g(Z) 3 Z^2 is a square")
    (c3,) = root or (0,)
    self.svdw_z = z
    self.svdw_c: Element = (
      g(z),
      -z * pow(2, -1, p) % p,
      p - c3 if c3 % 2 else c3,
      -4 * g(z) * pow(3 * z * z, -1, p) % p,
    )

  def dst(self, kind: str) -> str:
    """Section 4.1 of bls-signature-07 over section 8.10 of RFC 9380."""
    suite = f"BLS24{self.bits}G1_XMD:{self.expand_hash}_SVDW_RO_"
    return f"BLS_{kind}_{suite}POP_"

  def fp_hex(self, a: Element) -> list[str]:
    return [f"{c:0{2 * self.fp_bytes}x}" for c in a]

  def fr_hex(self, k: int) -> str:
    return f"{k:0{2 * self.fr_bytes}x}"

  def scalar(self, index: int) -> int:
    """Return a scalar that depends on *index* alone.

    `hash_to_field` of RFC 9380, section 5.2, into the scalars. The message
    is the four bytes of *index* and the tag is `BELLS_TEST_SCALAR_`.
    """
    size = -(-(self.r.bit_length() + self.choice.level) // 8)
    msg, tag = index.to_bytes(4, "big"), b"BELLS_TEST_SCALAR_"
    uniform = expand_message_xmd(self.expand_hash, msg, tag, size)
    return int.from_bytes(uniform, "big") % self.r

  def curve_members(self) -> list[Member]:
    """Return each constant with its name and the rule it follows."""
    c, p, r = self.choice, self.p, self.r
    sign = "larger" if c.larger else "smaller"
    twist = "b / v" if self.twist == "D" else "b v"
    factors = " ".join(str(q) for q in self.order_factors)
    return [
      ("bits", "The bits of p, which name the curve.", int(self.bits)),
      ("seed", f"u = {c.seed}. {c.seed_source}", self.u),
      (
        "p",
        "p = (u - 1)^2 r / 3 + u, equation 1 of ePrint 2011/465. It passes"
        " the Miller-Rabin test to the primes below 180 and is 3 mod 4, so"
        " that Fp2 = Fp[u] / (u^2 + 1).",
        self.fp_hex((p,))[0],
      ),
      (
        "r",
        "r = u^8 - u^4 + 1, equation 1 of ePrint 2011/465. The entry"
        " scalar_generator proves it prime.",
        self.fr_hex(r),
      ),
      (
        "b",
        "E is y^2 = x^3 + b, with b the least positive one whose curve has"
        " the p - u points of the trace u + 1. Table 1 of ePrint 2011/465"
        f" lists it for seeds that are {self.u % 72} mod 72.",
        self.b,
      ),
      ("h1", "The cofactor of G1, (u - 1)^2 / 3.", even_hex(self.h1)),
      (
        "twist",
        f"E' is y^2 = x^3 + {twist} over Fp4 = Fp2[v] / (v^2 - (1 + u)), a"
        f" twist of type {self.twist}. Of b / v and b v it is the one with"
        " an order that r divides, proposition 4 of ePrint 2011/465. v is"
        " neither a square nor a cube in Fp4, so that Fp24 ="
        " Fp4[w] / (w^6 - v).",
        self.twist,
      ),
      (
        "twist_b",
        "The constant of E' as c0 to c3 of (c0 + c1 u) + (c2 + c3 u) v,"
        " which is how every element of Fp4 below is written.",
        self.fp_hex(self.e2.b),
      ),
      (
        "h2",
        "The cofactor of G2. E' has p^4 + 1 - (t4 +- 3 f) / 2 points, for"
        " the trace t4 of E over Fp4 and 4 p^4 = t4^2 + 3 f^2. It is prime"
        " to h1 and to r, which the subgroup checks rely on.",
        even_hex(self.h2),
      ),
      (
        "h_eff",
        "h_eff = 1 - u takes E into G1, as section 7 of RFC 9380 and section"
        " 5 of ePrint 2019/403 clear the cofactor of a BLS curve.",
        self.h_eff,
      ),
      (
        "beta",
        "BETA = (t / f - 1) / 2 for 4 p = t^2 + 3 f^2 of equation 1 of"
        " ePrint 2011/465, a cube root of one. (BETA x, y) is -u^4 times"
        " (x, y) on G1.",
        self.fp_hex((self.beta,))[0],
      ),
      (
        "frobenius_v",
        "v^(p - 1) = (1 + u)^((p - 1) / 2), in Fp2.",
        self.fp_hex(self.frobenius_v),
      ),
      (
        "frobenius_w",
        "w^(p - 1) / v = (1 + u)^((p - 7) / 12), in Fp2.",
        self.fp_hex(self.frobenius_w),
      ),
      (
        "g1",
        f"The generator of G1, h1 times the point of abscissa {self.g1_x}"
        f" with the {sign} ordinate by sign_GF_p. {self.g1_x} is the least"
        " positive abscissa of a point that h1 takes off the point at"
        f" infinity. {c.larger_source}",
        self.fp_hex(self.g1[0] + self.g1[1]),
      ),
      (
        "g2",
        f"The generator of G2, h2 times the point of abscissa {self.g2_x}"
        f" with the {sign} ordinate, by the rule of g1 over E'.",
        [self.fp_hex(self.g2[0]), self.fp_hex(self.g2[1])],
      ),
      (
        "scalar_generator",
        "The least generator of the scalars. It has the order r - 1, which"
        " by Lucas's test proves r prime. r - 1 = u^4 (u - 1) (u + 1)"
        f" (u^2 + 1) has the prime factors {factors}.",
        self.scalar_generator,
      ),
      (
        "svdw_z",
        "Z of the Shallue-van de Woestijne map, the first that the search"
        " of appendix H.1 of RFC 9380 finds.",
        self.svdw_z,
      ),
      (
        "svdw_c",
        "c1 to c4 of appendix F.1 of RFC 9380, with c3 of sgn0 zero.",
        self.fp_hex(self.svdw_c),
      ),
      (
        "fp_bytes",
        "Bytes of a coordinate, which leave three bits for the flags of"
        " the encoding.",
        self.fp_bytes,
      ),
      ("fr_bytes", "Bytes of a scalar.", self.fr_bytes),
      ("level", f"k of hash_to_field, in bits. {c.level_source}", c.level),
      (
        "expand_hash",
        "The hash of expand_message_xmd, the least of SHA-2 that gives the"
        " 2 k bits of RFC 9380, section 5.3.1.",
        self.expand_hash,
      ),
      (
        "l",
        "L = ceil((ceil(log2(p)) + k) / 8) of RFC 9380, section 5.",
        -(-(p.bit_length() + c.level) // 8),
      ),
      (
        "key_hash",
        "H of KeyGen, the least of SHA-2 that gives the ceil(log2(r)) bits"
        " of bls-signature-07, section 2.2.",
        self.key_hash,
      ),
      (
        "keygen_l",
        "L = ceil((3 * ceil(log2(r))) / 16) of KeyGen, bls-signature-07,"
        " section 2.3.",
        -(-3 * r.bit_length() // 16),
      ),
      (
        "sig_dst",
        "The tag of signatures, by bls-signature-07, section 4.1, over the"
        " suite of RFC 9380, section 8.10.",
        self.dst("SIG"),
      ),
      ("pop_dst", "The tag of proofs of possession.", self.dst("POP")),
    ]

  def encode(self, x: Element, larger: bool) -> str:
    """Return the compressed encoding of a point of abscissa *x*.

    Section 5 of pairing-friendly-curves-16, the highest coefficient first.
    """
    out = bytearray.fromhex("".join(reversed(self.fp_hex(x))))
    out[0] |= 0xA0 if larger else 0x80
    return out.hex()

  def decode_rows(self, curve: Curve, generator: Point, name: str) -> list:
    """Return abscissas to decode, each with either sign."""
    f = curve.field
    order = self.r * (self.h1 if f.degree == 1 else self.h2)
    cases = [(f"x = {n}", f.lift(n)) for n in range(5)]
    if f.degree == 4:
      cases += [(f"x = {n} (1 + u + v + u v)", (n,) * 4) for n in range(1, 5)]
    roots = curve.roots(order, self.beta)
    cases += [("a root of x^3 + b", root) for root in roots]
    double = curve.add(generator, generator)
    cases += [("the generator", generator[0]), ("its double", double[0])]
    rows = []
    for note, x in cases:
      point = curve.lift_x(x, False)
      small = (n for n in range(2, 13) if curve.mul(n, point) is None)
      if point is None:
        found, verdict = "no point", "not_on_curve"
      elif n := next(small, 0):
        found, verdict = f"a point of order {n}", "not_in_subgroup"
      elif curve.mul(self.r, point) is None:
        found, verdict = f"a point of {name}", "valid"
      else:
        found, verdict = f"a point outside {name}", "not_in_subgroup"
      rows += [
        {
          "comment": f"{note}, {found}, sign {side}",
          "in": self.encode(x, larger),
          "x": self.fp_hex(x),
          "expect": verdict,
        }
        for larger, side in ((False, "clear"), (True, "set"))
      ]
    return rows

  def input_members(self) -> list[Member]:
    """Return each table of inputs with its name and its rationale."""
    r = self.r
    edges = [
      ("zero", 0),
      ("one", 1),
      ("two", 2),
      ("three", 3),
      ("|u|", abs(self.u)),
      ("(r - 1) / 2", (r - 1) // 2),
      ("r - 1", r - 1),
    ]
    keys = [(f"scalar {i}", self.scalar(i)) for i in range(4)]
    pairs = [
      ("the generators", 1, 1),
      ("small multiples", 2, 3),
      ("r - 1 and one", r - 1, 1),
      ("scalars 0 and 1", keys[0][1], keys[1][1]),
      ("scalars 2 and 3", keys[2][1], keys[3][1]),
    ]
    members: list[Member] = [
      (
        "mul",
        "Scalars that multiply the generators. They are 0 to 3, |u|,"
        " (r - 1) / 2 and r - 1, then scalars 0 and 1.",
        [
          {"comment": note, "k": self.fr_hex(k)} for note, k in edges + keys[:2]
        ],
      ),
      (
        "pairing",
        "Scalars a and b of e([a] g1, [b] g2).",
        [
          {"comment": note, "a": self.fr_hex(a), "b": self.fr_hex(b)}
          for note, a, b in pairs
        ],
      ),
      (
        "decode_g1",
        "Encodings of abscissas of E to decode. They are 0 to 4, the roots"
        " of x^3 + b where E has points of order 2, the generator and its"
        " double. Each says what the derivation finds there, and expects"
        " the point to decode exactly when r times it is the point at"
        " infinity.",
        self.decode_rows(self.e1, self.g1, "G1"),
      ),
      (
        "decode_g2",
        "Encodings of abscissas of E' to decode. They are 0 to 4, 1 to 4"
        " times the element whose coefficients are all one, the roots of"
        " x^3 + b' where E' has points of order 2, the generator and its"
        " double.",
        self.decode_rows(self.e2, self.g2, "G2"),
      ),
    ]
    if not self.choice.hashes:
      return members
    signers = [("one", 1), ("r - 1", r - 1), *keys[:2]]
    ids = [1, 2, 3, self.scalar(4), 7]

    def listed(pairs: list[tuple[int, int]]) -> list[dict[str, str]]:
      return [
        {"sk": self.fr_hex(keys[k][1]), "msg": MESSAGES[m][1].hex()}
        for k, m in pairs
      ]

    return [
      *members,
      (
        "hash",
        "The messages of the vectors of appendix J of RFC 9380, under the"
        " tags of signatures and of proofs of possession.",
        [
          {"comment": note, "dst": self.dst(kind), "msg": msg.hex()}
          for kind in ("SIG", "POP")
          for note, msg in HASH_MESSAGES
        ],
      ),
      (
        "sign",
        "Secret keys and the messages they sign. The keys are the least,"
        " the greatest, and scalars 0 and 1.",
        [
          {"comment": f"{key}, {note}", "sk": self.fr_hex(sk), "msg": msg.hex()}
          for key, sk in signers
          for note, msg in MESSAGES
        ],
      ),
      (
        "aggregate",
        "Signers whose signatures add up, and the pairs of a key and a"
        " message listed against the sum. The keys are scalars 0 to 2. The"
        " first three list their signers, and the last three list a pair"
        " that signed nothing.",
        [
          {
            "comment": note,
            "signers": listed(signed),
            "listed": listed(other or signed),
          }
          for note, signed, other in AGGREGATES
        ],
      ),
      (
        "threshold",
        "Coefficients of a secret polynomial, the constant first, and the"
        " ids of the shares that sign abc. The coefficients are scalars 0"
        " to 2. The ids are 1 to 3, scalar 4 of full width, and 7 past a"
        " gap. Each degree is recovered from exactly enough shares and from"
        " more.",
        [
          {
            "comment": f"{threshold} of {count} shares",
            "msg": MESSAGES[1][1].hex(),
            "coefficients": [self.fr_hex(k) for _, k in keys[:threshold]],
            "ids": [self.fr_hex(i) for i in ids[:count]],
          }
          for threshold, count in THRESHOLDS
        ],
      ),
    ]


def render(header: str, members: list[Member]) -> str:
  """Return JSON whose members each follow a comment."""

  def comment(text: str, indent: str) -> list[str]:
    wrapped = textwrap.wrap(
      text, WIDTH, break_long_words=False, break_on_hyphens=False
    )
    return [f"{indent}// {line}" for line in wrapped]

  lines = [*comment(header, ""), "{"]
  for index, (key, note, value) in enumerate(members):
    body = json.dumps(value, indent=2).replace("\n", "\n  ")
    comma = "" if index + 1 == len(members) else ","
    lines += [*comment(note, "  "), f'  "{key}": {body}{comma}']
  return "\n".join([*lines, "}"]) + "\n"


def main() -> None:
  parser = argparse.ArgumentParser(
    description=__doc__.splitlines()[0] if __doc__ else None
  )
  parser.add_argument("curve", choices=sorted(CHOICES))
  parser.add_argument("output", choices=["curve", "inputs"])
  args = parser.parse_args()
  derived = Derived(args.curve)
  exception = (
    " It is this crate's own derivation, kept as an exception to the rule"
    " that corpora hold third-party values, so that the oracles and the"
    " crate read one curve."
  )
  if args.output == "curve":
    header = (
      f"The constants of BLS24-{args.curve}, which gen_bls24_curve.py"
      f" derives from the seed.{exception} A number in quotes is big-endian"
      " hex."
    )
    text = render(header, derived.curve_members())
  else:
    header = (
      f"The inputs of the oracles of BLS24-{args.curve}, which"
      f" gen_bls24_curve.py derives.{exception} Scalar i is hash_to_field"
      " of RFC 9380, section 5.2, into the scalars. Its message is the four"
      " big-endian bytes of i, its tag is BELLS_TEST_SCALAR_, and it"
      f" expands by {derived.expand_hash} at k = {derived.choice.level}."
    )
    text = render(header, derived.input_members())
  sys.stdout.buffer.write(text.encode("latin-1"))


if __name__ == "__main__":
  try:
    main()
  except DeriveError as err:
    sys.exit(f"gen_bls24_curve: {err}")
