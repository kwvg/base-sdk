//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The base and scalar fields over crypto-bigint, and the quadratic extension.

use crate::util::Repr;
use crate::macros::impl_field_ops;
use crate::params::{BaseField, ScalarField};

use crypto_bigint::Uint;
use crypto_bigint::modular::{ConstMontyForm, ConstMontyParams};
use ff::{Field, PrimeField};
use rand_core::TryRng;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater, CtOption};
use zeroize::Zeroize;

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::ops::{Add, Mul, Neg, Sub};

/// A field whose elements decoders compare with their negatives.
pub trait SignedField: Field + core::hash::Hash {
  /// `1 / 2`
  const ONE_HALF: Self;

  /// Whether the element is the larger of itself and its negative.
  ///
  /// In the base field that is a number above `(p - 1) / 2`. In an extension
  /// the highest coefficient that is not zero decides. Zero is not larger.
  fn is_larger_than_negative(&self) -> Choice;
}

/// Names the base field and the non-residue of a quadratic extension.
pub trait QuadraticConfig: 'static + Copy + Debug + Default + Eq + core::hash::Hash + Send + Sync {
  type Base: SignedField;

  /// Returns `a` times the element whose square root the extension adjoins.
  fn mul_by_non_residue(a: Self::Base) -> Self::Base;
}

/// The element `c0 + c1 * j` of a quadratic extension, where `j^2` is the
/// non-residue.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Quadratic<C: QuadraticConfig> {
  pub(crate) c0: C::Base,
  pub(crate) c1: C::Base,
}

impl<C: QuadraticConfig> Quadratic<C> {
  pub(crate) const fn new(c0: C::Base, c1: C::Base) -> Self {
    Self { c0, c1 }
  }

  /// Returns `c0 - c1 * j`.
  pub(crate) fn conjugate(&self) -> Self {
    Self::new(self.c0, -self.c1)
  }

  /// Returns the element times one of the base field.
  pub(crate) fn mul_by_base(&self, factor: C::Base) -> Self {
    Self::new(self.c0 * factor, self.c1 * factor)
  }

  /// Returns the norm `c0^2 - c1^2 * j^2`, an element of the base field.
  fn norm(&self) -> C::Base {
    self.c0.square() - C::mul_by_non_residue(self.c1.square())
  }
}

impl<C: QuadraticConfig> Add for Quadratic<C> {
  type Output = Self;

  fn add(self, rhs: Self) -> Self {
    Self::new(self.c0 + rhs.c0, self.c1 + rhs.c1)
  }
}

impl<C: QuadraticConfig> Sub for Quadratic<C> {
  type Output = Self;

  fn sub(self, rhs: Self) -> Self {
    Self::new(self.c0 - rhs.c0, self.c1 - rhs.c1)
  }
}

impl<C: QuadraticConfig> Neg for Quadratic<C> {
  type Output = Self;

  fn neg(self) -> Self {
    Self::new(-self.c0, -self.c1)
  }
}

impl<C: QuadraticConfig> Mul for Quadratic<C> {
  type Output = Self;

  fn mul(self, rhs: Self) -> Self {
    let low = self.c0 * rhs.c0;
    let high = self.c1 * rhs.c1;
    let cross = (self.c0 + self.c1) * (rhs.c0 + rhs.c1) - low - high;
    Self::new(low + C::mul_by_non_residue(high), cross)
  }
}

impl_field_ops!([C: QuadraticConfig] Quadratic<C>);

impl<C: QuadraticConfig> ConditionallySelectable for Quadratic<C> {
  fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
    Self::new(
      C::Base::conditional_select(&a.c0, &b.c0, choice),
      C::Base::conditional_select(&a.c1, &b.c1, choice),
    )
  }
}

impl<C: QuadraticConfig> ConstantTimeEq for Quadratic<C> {
  fn ct_eq(&self, other: &Self) -> Choice {
    self.c0.ct_eq(&other.c0) & self.c1.ct_eq(&other.c1)
  }
}

impl<C: QuadraticConfig> Field for Quadratic<C> {
  const ZERO: Self = Self::new(C::Base::ZERO, C::Base::ZERO);
  const ONE: Self = Self::new(C::Base::ONE, C::Base::ZERO);

  fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
    Ok(Self::new(C::Base::try_random(rng)?, C::Base::try_random(rng)?))
  }

  fn square(&self) -> Self {
    let product = self.c0 * self.c1;
    let c0 =
      (self.c0 + self.c1) * (self.c0 + C::mul_by_non_residue(self.c1)) - product - C::mul_by_non_residue(product);
    Self::new(c0, product.double())
  }

  fn double(&self) -> Self {
    Self::new(self.c0.double(), self.c1.double())
  }

  fn invert(&self) -> CtOption<Self> {
    self
      .norm()
      .invert()
      .map(|norm_inverse| Self::new(self.c0 * norm_inverse, -(self.c1 * norm_inverse)))
  }

  /// Square roots of an extension are taken of public values only, the
  /// coordinates of encoded points, so this one branches on its input. For no
  /// square it gives zero, not the root of a non-square multiple.
  fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
    if bool::from(num.is_zero()) {
      return (Choice::from(1), Self::ZERO);
    }
    let Some(ratio) = Option::<Self>::from(div.invert()).map(|inverse| *num * inverse) else {
      return (Choice::from(0), Self::ZERO);
    };
    match sqrt_vartime(&ratio) {
      Some(root) => (Choice::from(1), root),
      None => (Choice::from(0), Self::ZERO),
    }
  }
}

/// Returns a square root of `a`, or `None` when there is none.
///
/// With `s` a root of the norm, `x + (a1 / 2x) * j` squares to the element
/// when `x^2` is `(a0 + s) / 2` or `(a0 - s) / 2`.
fn sqrt_vartime<C: QuadraticConfig>(a: &Quadratic<C>) -> Option<Quadratic<C>> {
  let (a0, a1) = (a.c0, a.c1);
  if bool::from(a1.is_zero()) {
    // An element of the base field is a square here, of one of the base field
    // or of one times `j`.
    if let Some(root) = Option::<C::Base>::from(a0.sqrt()) {
      return Some(Quadratic::new(root, C::Base::ZERO));
    }
    let non_residue_inverse = Option::<C::Base>::from(C::mul_by_non_residue(C::Base::ONE).invert())?;
    return Option::<C::Base>::from((a0 * non_residue_inverse).sqrt()).map(|root| Quadratic::new(C::Base::ZERO, root));
  }
  let s = Option::<C::Base>::from(a.norm().sqrt())?;
  [(a0 + s) * C::Base::ONE_HALF, (a0 - s) * C::Base::ONE_HALF]
    .into_iter()
    .find_map(|candidate| {
      let x = Option::<C::Base>::from(candidate.sqrt()).filter(|x| !bool::from(x.is_zero()))?;
      let inverse = Option::<C::Base>::from(x.double().invert())?;
      let root = Quadratic::new(x, a1 * inverse);
      (root.square() == *a).then_some(root)
    })
}

impl<C: QuadraticConfig> SignedField for Quadratic<C> {
  const ONE_HALF: Self = Self::new(C::Base::ONE_HALF, C::Base::ZERO);

  fn is_larger_than_negative(&self) -> Choice {
    let c1_zero = self.c1.is_zero();
    Choice::conditional_select(
      &self.c1.is_larger_than_negative(),
      &self.c0.is_larger_than_negative(),
      c1_zero,
    )
  }
}

/// The modulus of a base field and its encoding.
///
/// The modulus is 3 modulo 4, which every curve of the family is held to.
pub trait FpParams<const L: usize>: ConstMontyParams<L> {
  /// Bytes of an encoded element, `ceil(log2(p) / 8)`.
  const BYTES: usize;
}

/// An element of the base field of the modulus `M`, on `L` words.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct Fp<M: FpParams<L>, const L: usize>(ConstMontyForm<M, L>);

impl<M: FpParams<L>, const L: usize> Fp<M, L> {
  /// The modulus.
  const MODULUS: Uint<L> = *M::PARAMS.modulus().as_ref();

  /// Bits of the modulus.
  pub(crate) const BITS: usize = Self::MODULUS.bit_width_vartime() as usize;

  /// `(p - 1) / 2`. An element above it is the larger of itself and its
  /// negative.
  const HALF: Uint<L> = Self::MODULUS.shr_vartime(1);

  /// `(p + 1) / 4`, the exponent of the square root.
  const SQRT_EXPONENT: Uint<L> = Self::MODULUS.wrapping_add(&Uint::ONE).shr_vartime(2);

  /// Returns the element of a number below `p`, given as `16 * L` hex digits.
  pub(crate) const fn from_be_hex(hex: &str) -> Self {
    Self(ConstMontyForm::new(&Uint::from_be_hex(hex)))
  }

  pub(crate) const fn from_u64(value: u64) -> Self {
    Self(ConstMontyForm::new(&Uint::from_u64(value)))
  }

  /// Returns the number the element is, below `p`.
  pub(crate) const fn to_uint(self) -> Uint<L> {
    self.0.retrieve()
  }
}

impl<M: FpParams<L>, const L: usize> core::hash::Hash for Fp<M, L> {
  fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
    self.to_uint().as_words().hash(state);
  }
}

impl<M: FpParams<L>, const L: usize> Debug for Fp<M, L> {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    write!(f, "Fp(0x{:x})", self.to_uint())
  }
}

impl<M: FpParams<L>, const L: usize> Add for Fp<M, L> {
  type Output = Self;

  fn add(self, rhs: Self) -> Self {
    Self(self.0.add(&rhs.0))
  }
}

impl<M: FpParams<L>, const L: usize> Sub for Fp<M, L> {
  type Output = Self;

  fn sub(self, rhs: Self) -> Self {
    Self(self.0.sub(&rhs.0))
  }
}

impl<M: FpParams<L>, const L: usize> Mul for Fp<M, L> {
  type Output = Self;

  fn mul(self, rhs: Self) -> Self {
    Self(self.0.mul(&rhs.0))
  }
}

impl<M: FpParams<L>, const L: usize> Neg for Fp<M, L> {
  type Output = Self;

  fn neg(self) -> Self {
    Self(self.0.neg())
  }
}

impl_field_ops!([M: FpParams<L>, const L: usize] Fp<M, L>);

impl<M: FpParams<L>, const L: usize> ConditionallySelectable for Fp<M, L> {
  fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
    Self(ConstMontyForm::conditional_select(&a.0, &b.0, choice))
  }
}

impl<M: FpParams<L>, const L: usize> ConstantTimeEq for Fp<M, L> {
  fn ct_eq(&self, other: &Self) -> Choice {
    self.0.ct_eq(&other.0)
  }
}

impl<M: FpParams<L>, const L: usize> Field for Fp<M, L> {
  const ZERO: Self = Self::from_u64(0);
  const ONE: Self = Self::from_u64(1);

  fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
    // Sixteen bytes past the modulus leave a bias below `2^-128`.
    let mut bytes = [0u8; 512];
    let wide = &mut bytes[..M::BYTES + 16];
    rng.try_fill_bytes(wide)?;
    Ok(Self::from_be_bytes_reduced(wide))
  }

  fn square(&self) -> Self {
    Self(self.0.square())
  }

  fn double(&self) -> Self {
    Self(self.0.double())
  }

  fn invert(&self) -> CtOption<Self> {
    let inverse = self.0.invert();
    CtOption::new(Self(inverse.unwrap_or(ConstMontyForm::ZERO)), inverse.is_some().into())
  }

  /// As `ff` specifies, with `-1` as the non-square `ff` calls `G_S`, since
  /// `p = 3 mod 4`.
  fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
    let inverse = div.invert();
    let ratio = *num * inverse.unwrap_or(Self::ZERO);
    let root = ratio.sqrt();
    let other = (-ratio).sqrt().unwrap_or(Self::ZERO);
    let is_square = (inverse.is_some() & root.is_some()) | num.is_zero();
    (is_square, Self::conditional_select(&other, &root.unwrap_or(Self::ZERO), root.is_some()))
  }

  fn sqrt(&self) -> CtOption<Self> {
    let root = Self(self.0.pow(&Self::SQRT_EXPONENT));
    CtOption::new(root, root.square().ct_eq(self))
  }
}

impl<M: FpParams<L>, const L: usize> SignedField for Fp<M, L> {
  const ONE_HALF: Self = Self(ConstMontyForm::new(&Self::HALF.wrapping_add(&Uint::ONE)));

  fn is_larger_than_negative(&self) -> Choice {
    self.to_uint().ct_gt(&Self::HALF)
  }
}

impl<M: FpParams<L>, const L: usize> BaseField for Fp<M, L> {
  const BYTES: usize = M::BYTES;
  const BITS: usize = Self::BITS;

  fn small(value: u64) -> Self {
    Self::from_u64(value)
  }

  /// Reads [`FpParams::BYTES`] big-endian bytes, none when the number is not
  /// below `p` or the length is wrong.
  fn from_be_bytes(bytes: &[u8]) -> CtOption<Self> {
    if bytes.len() != M::BYTES {
      return CtOption::new(Self::ZERO, Choice::from(0));
    }
    let mut padded = [0u8; 512];
    let words = &mut padded[..Uint::<L>::BYTES];
    words[Uint::<L>::BYTES - M::BYTES..].copy_from_slice(bytes);
    let value = Uint::<L>::from_be_slice(words);
    CtOption::new(Self(ConstMontyForm::new(&value)), Self::MODULUS.ct_gt(&value))
  }

  /// Writes the element as [`FpParams::BYTES`] big-endian bytes.
  fn write_be_bytes(&self, out: &mut [u8]) {
    let encoded = self.to_uint().to_be_bytes();
    out.copy_from_slice(&encoded.as_ref()[Uint::<L>::BYTES - M::BYTES..]);
  }

  /// Returns the number big-endian `bytes` are, modulo `p`, for any length.
  fn from_be_bytes_reduced(bytes: &[u8]) -> Self {
    // Each chunk is a byte shorter than an element, so below `p`.
    let chunk_len = M::BYTES - 1;
    let shift = Self::from_u64(256).pow_vartime([chunk_len as u64]);
    let head = bytes.len() % chunk_len;
    let (first, rest) = bytes.split_at(head);
    let read = |chunk: &[u8]| {
      let mut padded = [0u8; 512];
      let words = &mut padded[..Uint::<L>::BYTES];
      words[Uint::<L>::BYTES - chunk.len()..].copy_from_slice(chunk);
      Self(ConstMontyForm::new(&Uint::<L>::from_be_slice(words)))
    };
    rest
      .chunks(chunk_len)
      .fold(read(first), |acc, chunk| acc * shift + read(chunk))
  }

  /// Whether the number is odd, `sgn0` of RFC 9380.
  fn is_odd(&self) -> Choice {
    self.to_uint().is_odd().into()
  }
}

/// The group order of a curve and what `ff` needs of it.
pub trait FrParams<const L: usize>: ConstMontyParams<L> {
  /// The order as `0x`-prefixed big-endian hex.
  const MODULUS_HEX: &'static str;
  /// A generator of the multiplicative group, a quadratic non-residue.
  const GENERATOR: u64;
}

/// A scalar modulo the group order `M`, on `L` words, encoded in `N` bytes.
///
/// Scalars may be secret keys or shares. Every operation runs in constant
/// time, equality included, and `Debug` prints nothing of the value.
#[derive(Clone, Copy, Default)]
pub struct Fr<M: FrParams<L>, const L: usize, const N: usize>(ConstMontyForm<M, L>);

impl<M: FrParams<L>, const L: usize, const N: usize> Fr<M, L, N> {
  const MODULUS: Uint<L> = *M::PARAMS.modulus().as_ref();

  /// The 2-adicity of `r - 1`, below 64 so `2^s` fits one word.
  const TWO_ADICITY: u32 = {
    let s = Self::MODULUS.wrapping_sub(&Uint::ONE).trailing_zeros_vartime();
    assert!(s < 64, "the 2-adicity of r - 1 fits one word");
    assert!(Self::MODULUS.bit_width_vartime() <= 512, "the order has at most 512 bits");
    s
  };

  /// `t` of `r - 1 = 2^s * t`.
  const T: Uint<L> = Self::MODULUS.wrapping_sub(&Uint::ONE).shr_vartime(Self::TWO_ADICITY);

  /// `(t - 1) / 2`, which Tonelli-Shanks raises to.
  const T_MINUS_ONE_HALF: Uint<L> = Self::T.wrapping_sub(&Uint::ONE).shr_vartime(1);

  /// `r - 2`, the exponent of the inverse.
  const INVERSE_EXPONENT: Uint<L> = Self::MODULUS.wrapping_sub(&Uint::from_u64(2));

  const GENERATOR_FORM: ConstMontyForm<M, L> = ConstMontyForm::new(&Uint::from_u64(M::GENERATOR));

  const ROOT_FORM: ConstMontyForm<M, L> = Self::GENERATOR_FORM.pow_vartime(&Self::T);

  const fn from_uint(value: &Uint<L>) -> Self {
    Self(ConstMontyForm::new(value))
  }

  /// Returns the number the scalar is, below `r`.
  pub(crate) const fn to_uint(self) -> Uint<L> {
    self.0.retrieve()
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> Debug for Fr<M, L, N> {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.write_str("Fr(..)")
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> PartialEq for Fr<M, L, N> {
  fn eq(&self, other: &Self) -> bool {
    self.ct_eq(other).into()
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> Eq for Fr<M, L, N> {}

impl<M: FrParams<L>, const L: usize, const N: usize> Zeroize for Fr<M, L, N> {
  fn zeroize(&mut self) {
    self.0.zeroize();
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> From<u64> for Fr<M, L, N> {
  fn from(value: u64) -> Self {
    Self::from_uint(&Uint::from_u64(value))
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> Add for Fr<M, L, N> {
  type Output = Self;

  fn add(self, rhs: Self) -> Self {
    Self(self.0.add(&rhs.0))
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> Sub for Fr<M, L, N> {
  type Output = Self;

  fn sub(self, rhs: Self) -> Self {
    Self(self.0.sub(&rhs.0))
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> Mul for Fr<M, L, N> {
  type Output = Self;

  fn mul(self, rhs: Self) -> Self {
    Self(self.0.mul(&rhs.0))
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> Neg for Fr<M, L, N> {
  type Output = Self;

  fn neg(self) -> Self {
    Self(self.0.neg())
  }
}

impl_field_ops!([M: FrParams<L>, const L: usize, const N: usize] Fr<M, L, N>);

impl<M: FrParams<L>, const L: usize, const N: usize> ConditionallySelectable for Fr<M, L, N> {
  fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
    Self(ConstMontyForm::conditional_select(&a.0, &b.0, choice))
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> ConstantTimeEq for Fr<M, L, N> {
  fn ct_eq(&self, other: &Self) -> Choice {
    self.0.ct_eq(&other.0)
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> Field for Fr<M, L, N> {
  const ZERO: Self = Self(ConstMontyForm::ZERO);
  const ONE: Self = Self(ConstMontyForm::ONE);

  fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
    // Sixteen bytes past the order leave a bias below `2^-128`.
    let mut wide = [0u8; 512];
    let wide = &mut wide[..N + 16];
    rng.try_fill_bytes(wide)?;
    let scalar = Self::from_be_bytes_reduced(wide);
    wide.zeroize();
    Ok(scalar)
  }

  fn square(&self) -> Self {
    Self(self.0.square())
  }

  fn double(&self) -> Self {
    Self(self.0.double())
  }

  /// The power to `r - 2`, which leaves no inverse behind in a local.
  fn invert(&self) -> CtOption<Self> {
    CtOption::new(Self(self.0.pow(&Self::INVERSE_EXPONENT)), !self.is_zero())
  }

  fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
    ff::helpers::sqrt_ratio_generic(num, div)
  }

  fn sqrt(&self) -> CtOption<Self> {
    let mut words = [0u64; 8];
    let bytes = Self::T_MINUS_ONE_HALF.to_le_bytes();
    for (word, chunk) in words.iter_mut().zip(bytes.as_ref().chunks(8)) {
      let mut buf = [0u8; 8];
      buf[..chunk.len()].copy_from_slice(chunk);
      *word = u64::from_le_bytes(buf);
    }
    ff::helpers::sqrt_tonelli_shanks(self, words)
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> PrimeField for Fr<M, L, N> {
  type Repr = Repr<N>;

  const MODULUS: &'static str = M::MODULUS_HEX;
  const NUM_BITS: u32 = Self::MODULUS.bit_width_vartime();
  const CAPACITY: u32 = Self::NUM_BITS - 1;
  const TWO_INV: Self = Self::from_uint(&Self::MODULUS.wrapping_add(&Uint::ONE).shr_vartime(1));
  const MULTIPLICATIVE_GENERATOR: Self = Self(Self::GENERATOR_FORM);
  const S: u32 = Self::TWO_ADICITY;
  const ROOT_OF_UNITY: Self = Self(Self::ROOT_FORM);
  const ROOT_OF_UNITY_INV: Self =
    Self(Self::ROOT_FORM.pow_vartime(&Uint::<1>::ONE.shl_vartime(Self::TWO_ADICITY).wrapping_sub(&Uint::ONE)));
  const DELTA: Self = Self(Self::GENERATOR_FORM.pow_vartime(&Uint::<1>::ONE.shl_vartime(Self::TWO_ADICITY)));

  /// Reads `N` big-endian bytes, the encoding of the BLS draft's secret keys.
  fn from_repr(repr: Self::Repr) -> CtOption<Self> {
    let mut words = [0u8; 512];
    let words = &mut words[..Uint::<L>::BYTES];
    words[Uint::<L>::BYTES - N..].copy_from_slice(&repr.0);
    let mut value = Uint::<L>::from_be_slice(words);
    words.zeroize();
    let scalar = CtOption::new(Self::from_uint(&value), Self::MODULUS.ct_gt(&value));
    value.zeroize();
    scalar
  }

  fn to_repr(&self) -> Self::Repr {
    let mut repr = Repr::default();
    self.write_be_bytes(&mut repr.0);
    repr
  }

  fn is_odd(&self) -> Choice {
    self.to_uint().is_odd().into()
  }
}

impl<M: FrParams<L>, const L: usize, const N: usize> ScalarField for Fr<M, L, N> {
  const BYTES: usize = N;

  fn from_be_bytes_reduced(bytes: &[u8]) -> Self {
    // Each chunk is a byte shorter than a scalar, so below `r`.
    let chunk_len = N - 1;
    let shift = Self::from(256).pow_vartime([chunk_len as u64]);
    let head = bytes.len() % chunk_len;
    let (first, rest) = bytes.split_at(head);
    let read = |chunk: &[u8]| {
      let mut padded = [0u8; 512];
      let words = &mut padded[..Uint::<L>::BYTES];
      words[Uint::<L>::BYTES - chunk.len()..].copy_from_slice(chunk);
      let mut value = Uint::<L>::from_be_slice(words);
      let scalar = Self::from_uint(&value);
      words.zeroize();
      value.zeroize();
      scalar
    };
    let mut acc = read(first);
    for chunk in rest.chunks(chunk_len) {
      let mut part = read(chunk);
      let mut next = acc * shift + part;
      core::mem::swap(&mut acc, &mut next);
      next.zeroize();
      part.zeroize();
    }
    acc
  }

  fn write_be_bytes(&self, out: &mut [u8]) {
    let mut value = self.to_uint();
    let mut encoded = value.to_be_bytes();
    out.copy_from_slice(&encoded.as_ref()[Uint::<L>::BYTES - N..]);
    encoded.zeroize();
    value.zeroize();
  }
}
