//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Constants of BLS24-509.

use crate::field::{Fp as FpOf, FpParams, Fr as FrOf, FrParams};

use crypto_bigint::{U448, U512};

crypto_bigint::const_monty_params!(
  FpModulus,
  U512,
  "155556ffff39ca9bfcedf2b4f9c0ecf6cb8ac8495d187e8c32ea0103e01090bb626e85bf7c18a0f0cfcb5c6071bad3d2ee63bd076e8d9300a13d118db8bfd2ab",
  "The base field prime, `p = (u - 1)^2 (u^8 - u^4 + 1) / 3 + u`."
);

crypto_bigint::const_monty_params!(
  FrModulus,
  U448,
  "000000000100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998457fe001",
  "The group order, `r = u^8 - u^4 + 1`."
);

impl FpParams<{ U512::LIMBS }> for FpModulus {
  const BYTES: usize = 64;
}

impl FrParams<{ U448::LIMBS }> for FrModulus {
  const MODULUS_HEX: &'static str =
    "0x100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c943998457fe001";
  /// The least generator of the multiplicative group modulo `r`.
  const GENERATOR: u64 = 11;
}

/// The base field.
pub type Fp = FpOf<FpModulus, { U512::LIMBS }>;

/// The scalar field.
pub type Fr = FrOf<FrModulus, { U448::LIMBS }, 52>;

/// `-u` for the seed `u = -2^51 - 2^28 + 2^11 - 1`.
///
/// # References
///
/// - Table 4, "Attractive Subfamilies of BLS Curves for Implementing
///   High-Security Pairings", IACR ePrint 2011/465
///   <https://eprint.iacr.org/2011/465>
///
///   > -1 + 2^11 - 2^28 - 2^51 | 4 | 509 | 409 | 205
pub(super) const SEED_ABS: u64 = 0x800000ffff801;

/// `b` of the seeds `7 mod 72`.
///
/// # References
///
/// - Table 1, "Attractive Subfamilies of BLS Curves for Implementing
///   High-Security Pairings", IACR ePrint 2011/465
///   <https://eprint.iacr.org/2011/465>
pub(super) const B: Fp = Fp::from_u64(1);

/// `b / v`, the coefficient of the D-type twist of G2.
///
/// # References
///
/// - `B24_P509_B0` to `B24_P509_B3` of RELIC <https://github.com/relic-toolkit/relic/blob/97db921b/src/epx/relic_ep4_curve.c#L162-L165>
pub(super) const B_TWIST: [Fp; 4] = [
  Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
  Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
  Fp::from_be_hex("0aaaab7fff9ce54dfe76f95a7ce0767b65c56424ae8c3f4619750081f008485db13742dfbe0c507867e5ae3038dd69e97731de83b746c980509e88c6dc5fe956"),
  Fp::from_be_hex("0aaaab7fff9ce54dfe76f95a7ce0767b65c56424ae8c3f4619750081f008485db13742dfbe0c507867e5ae3038dd69e97731de83b746c980509e88c6dc5fe955"),
];

/// The generator of G1.
///
/// # References
///
/// - `B24_P509_X` and `B24_P509_Y` of RELIC <https://github.com/relic-toolkit/relic/blob/97db921b/src/ep/relic_ep_param.c#L596-L597>
pub(super) const G1_GENERATOR: [Fp; 2] = [
  Fp::from_be_hex("118f08cec4c82dcaa9c240b50ec60aaff53da181abb24f4f1bb96c09c696da1ffb1794746cf9a0582e5ed2ecb5689c3d57a6140ee29d099619c455279c82e2d3"),
  Fp::from_be_hex("086b48a4539e514dbd0754cfe03ddd7a76f9b894af4f84f523d34d14880e62b69e0bf48700be85cf53e15ba009df292e06f4512eb44eb6d3c8be9388e23bed96"),
];

/// The generator of G2.
///
/// # References
///
/// - `B24_P509_X0` to `B24_P509_Y3` of RELIC <https://github.com/relic-toolkit/relic/blob/97db921b/src/epx/relic_ep4_curve.c#L166-L173>
pub(super) const G2_GENERATOR: [[Fp; 4]; 2] = [[
  Fp::from_be_hex("0927879267500f31e123685dfe56521992d6d0eede96f7efa385466503c9ac6bb88ba1fa43b53e8b98e9e7834feb83e1854ef3dc869fc9d41939ff7a1a3b90bb"),
  Fp::from_be_hex("11382fdd19d128c8c8c5cee368ef3897d40035d21bc430b57262479dc3ea06277c7680ace462dc3780e9140845d431e550106f15748785d7796a1063cff2ca7f"),
  Fp::from_be_hex("122dbc587bbf831b166c137a1d87a5b3236f3a14022bbf90ca7ed890d3fd516e5b5196c7cbb4d77f10ceb26e17a6c9b6bb259bdb5dccf3a5c4bd8cda65154e75"),
  Fp::from_be_hex("0eff036115647bc93867f07af4b118021e1a6f14b13133571643b1066e1528811644e97e22cc6b9da44b6bba7d573230e4744d30aa22dd5c826606f4770590b2"),
], [
  Fp::from_be_hex("083eec575faaca96314a20b6f0304968ddb92c3e2547797b366a74c633c9d35bc52ca825cb1f026e5ea2f022db7d391cf0eeebde10be091bb957691d86fcf59c"),
  Fp::from_be_hex("0e2d3654331c73f199d85b944aba15483c7af9777aa75eb71883281ccb50b06c87cdb93717be728509dbc323191747996d4373e80c9a86e84bd094d3f07a6222"),
  Fp::from_be_hex("02524e0f4325868a6ddca6ad2bbab86de591215578610d034c30474ed2ef75c8a24b6c1fa06796bff421ffbb99039ac007977b29c657836fe0560a5377ffbf9f"),
  Fp::from_be_hex("0ea98163611e033550f5221eecc454cb6ad046bd547c25d4b75ada44137c794b8a9b2f2d908c573ea3568fc3467c28960fab660e49df297363f3dca0c7e1d77b"),
]];

/// The cube root of unity of the G1 subgroup check.
pub(super) const BETA: Fp = Fp::from_be_hex("0000000000000800008fffbc8bfb95c10064573d512e7608eb809f8837210349069202fc5b46ce35e046a9e458e94683bc19e53f7c63f39dedd94e1dd77d3808");

/// `v^(p - 1)`
pub(super) const FROBENIUS_V: [Fp; 2] = [
  Fp::from_be_hex("11e5521bcb21ac3ea8765fdb8a940d9109b4ab1b09723aeae29c73a11e3c586852ec3121d438c2f805c28ebd0522ee2e10f8712f13f86a40f288d055f9920189"),
  Fp::from_be_hex("11e5521bcb21ac3ea8765fdb8a940d9109b4ab1b09723aeae29c73a11e3c586852ec3121d438c2f805c28ebd0522ee2e10f8712f13f86a40f288d055f9920189"),
];

/// `w^(p - 1)`
pub(super) const FROBENIUS_W: [Fp; 4] = [
  Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
  Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
  Fp::from_be_hex("035ba538b2da929924763dc2e1e85137426f3c2d9950aca22ba572215aa506e8d7fae80e810c85bc994aa862afe639b646cd7a325595f5b97324f5cf05c240c5"),
  Fp::from_be_hex("11f9b1c74c5f3802d877b4f217d89bbf891b8c1bc3c7d1ea07448ee2856b89d28a739db0fb0c1b343680b3fdc1d49a1ca79642d518f79d472e181bbeb2fd91e6"),
];

/// `Z` of the Shallue-van de Woestijne map.
///
/// # References
///
/// - Appendix H.1, "Finding Z for the Shallue-van de Woestijne Map", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
pub(super) const SVDW_Z: Fp = Fp::from_be_hex("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002");

/// `c3` of the Shallue-van de Woestijne map, with `sgn0(c3) = 0`.
///
/// # References
///
/// - Section 6.6.1, "Shallue-van de Woestijne Method", RFC 9380 <https://datatracker.ietf.org/doc/rfc9380>
pub(super) const SVDW_C3: Fp = Fp::from_be_hex("000000000000600006bffcd68fcb050c04b416dfce2d886b0a077a62958c276c4ed823d44751aa86834ff6b42aef4e2cd136bef9d4af6b67262fa96619dea066");

/// The bytes of an element of the base field.
pub(super) const BYTES: usize = 64;

#[cfg(test)]
mod tests {
  use super::*;
  use crate::p509::Params;
  use crate::prelude::*;
  use crate::tests::{be_words, exact_div, order_be, wide};

  use crypto_bigint::U4096;
  use ff::Field;
  use rstest::rstest;

  /// The prime factors of `r - 1` and their multiplicities.
  const ORDER_FACTORS: [(u64, u32); 16] = [
    (2, 13),
    (3, 1),
    (5, 2),
    (7, 4),
    (13, 1),
    (17, 4),
    (257, 1),
    (281, 1),
    (2447, 1),
    (5179, 1),
    (6637, 4),
    (29614111, 1),
    (2851090819, 4),
    (4278255871, 1),
    (2077629939029, 1),
    (13362009918529, 1),
  ];

  /// The factors are primes whose product is `r - 1`. `GENERATOR` has order
  /// `r - 1` and no lesser number has, which by Lucas's test proves `r` prime.
  #[rstest]
  fn generator_of_the_scalars() {
    let order_less_one = wide(&order_be::<Params>()) - U4096::ONE;
    let product = ORDER_FACTORS
      .iter()
      .flat_map(|(q, e)| (0..*e).map(|_| U4096::from(*q)))
      .fold(U4096::ONE, |product, q| product * q);
    assert_eq!(product, order_less_one);
    for (q, _) in ORDER_FACTORS {
      assert!((2..).take_while(|d| d * d <= q).all(|d| q % d != 0), "{q}");
    }

    let words = |value: U4096| be_words(value.to_be_bytes().as_ref());
    let parts: Vec<Vec<u64>> = ORDER_FACTORS
      .iter()
      .map(|(q, _)| words(exact_div(order_less_one, U4096::from(*q))))
      .collect();
    let is_generator = |g: u64| {
      let g = Fr::from(g);
      g.pow_vartime(words(order_less_one)) == Fr::ONE && parts.iter().all(|part| g.pow_vartime(part) != Fr::ONE)
    };
    assert!(is_generator(FrModulus::GENERATOR));
    assert!((2..FrModulus::GENERATOR).all(|g| !is_generator(g)));
  }
}
