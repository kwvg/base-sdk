[![bells](https://img.shields.io/github/actions/workflow/status/dashpay/base-sdk/pkg_bells.yml?style=flat&logo=github&logoColor=white&label=bells)](https://github.com/dashpay/base-sdk/actions/workflows/pkg_bells.yml)
[![bells](https://img.shields.io/codecov/c/github/dashpay/base-sdk/develop?flag=bells&style=flat&logo=codecov&logoColor=white&label=bells)](https://app.codecov.io/github/dashpay/base-sdk/tree/develop/pkgs%2Fbells)

> [!WARNING]
>
> This library offers low level primitives that are susceptible to misuse. The curves offered are based on available
> reference implementations in the absence of a finalized IETF spec for 192-bit security BLS curves. They may include
> quirks, properties or constructions that may be superseded or deemed insecure by a future standard or review.
>
> **This library has not undergone a formal security review.**

# bells

Signatures over BLS24 pairing-friendly curves.

## Usage

```toml
bells = "0.1.0-beta"
```

## BLS24-509

The BLS24 curve of RELIC's `B24_P509`, seed `u = -(2^51 + 2^28 - 2^11 + 1)`, with `E: y^2 = x^3 + 1`. G2 lies on the
D-type twist `y^2 = x^3 + 1 / v` over `Fp4`.

| Item | Value |
| --- | --- |
| Signature DST | `BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_` |
| Proof DST | `BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_` |
| `hash_to_point` | `expand_message_xmd` with SHA-384, `k = 192`, `L = 88`, Shallue-van de Woestijne map, `h_eff = 1 - u` |
| `H` of KeyGen | SHA-512, `L = 77` |
| Sizes | 64-byte signatures, 256-byte public keys, 52-byte secret keys |

### Conformance

The scheme is the proof-of-possession scheme of [draft-irtf-cfrg-bls-signature-07][bls], section 3.3: KeyGen,
SkToPk, KeyValidate, Sign, Verify, Aggregate, FastAggregateVerify, AggregateVerify, PopProve and PopVerify, with
signatures in G1 and public keys in G2. `hash_to_point` is `hash_to_curve` of [RFC 9380][h2c]. Points and scalars are
serialized as in section 5 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc].

The tests compare the crate value by value with two implementations, whose corpora `contrib/regen.py` writes.

| Oracle | Compared |
| --- | --- |
| RELIC | `hash_to_curve` under both DSTs, multiples of the generators, SkToPk, Sign, PopProve, AggregateVerify, FastAggregateVerify, recovery from shares, the 24 coefficients of the pairing, decoding near the points of small order |
| kamel78/efficient-rust-pairings, BLS24-509 | Multiples of the generators, the trace of the pairing |

kamel78 takes another generator of G2 than RELIC. The tests check that it lies in G2, then multiply and pair it. The
trace of the pairing is the same for every Frobenius conjugate, so only RELIC's corpus pins the pairing itself.

### Deviations and why

- **Curve.** The pairing-friendly curves draft selects no curve at the 192-bit level, and the BLS draft names suites
  for BLS12-381 only. Seed, tower and generators are RELIC's, so RELIC serves as an oracle on equal terms. The tower is
  `Fp2 = Fp[u] / (u^2 + 1)`, `Fp4 = Fp2[v] / (v^2 - (1 + u))`, `Fp12 = Fp4[s] / (s^3 - v)` and
  `Fp24 = Fp12[w] / (w^2 - s)`. An element of `Fp4` has coefficients `(c0, c1, c2, c3)` of
  `(c0 + c1 u) + (c2 + c3 u) v`, the order of section 5.1 of the curves draft with `m = 4` and `n = 64`.
- **Ciphersuite.** The suite ID follows section 4.1 of the BLS draft and section 8.10 of RFC 9380. `k = 192` is the
  curve's security level. `H` of KeyGen is SHA-512, as section 2.2 of the BLS draft requires `H` to output at least
  `ceil(log2(r)) = 409` bits.
- **Map to the curve.** RFC 9380 maps curves with `A = 0` by the simplified SWU map through an isogeny. No isogeny is
  published for this curve, so the suite takes the Shallue-van de Woestijne map of section 6.6.1. `Z` is the first
  value of the search of appendix H.1, and `c3` is the root with `sgn0(c3) = 0`.
- **Clearing the cofactor.** `h_eff` is `1 - u`, as the BLS12-381 G1 suites of RFC 9380, section 8.8.1, take `1 - z`.
  `contrib/gen_consts.py` checks that it takes points of the curve into G1.
- **Subgroup checks.** Section 5.4.1 of the curves draft allows any method that decides `[r]P = O`. G1 checks
  `[u^4]P = (beta x, -y)` and G2 checks `psi(Q) = [u]Q`. `contrib/gen_consts.py` checks the coprimality of the
  cofactors that the G2 check relies on, and the tests compare both checks with `[r]P = O`.
- **Final exponentiation.** The pairing is the cube of the optimal ate pairing of the curves draft. The hard part
  raises to `3 (p^8 - p^4 + 1) / r`, which has a short chain in `u`. As 3 does not divide `r`, the cube is bilinear and
  not degenerate, and no verification changes. RELIC raises to the same power.
- **Threshold recovery.** `Signature::recover` and `PublicKey::derive_share` are outside the BLS draft. They take
  share ids as scalars and refuse fewer than two shares or coefficients, a zero or repeated id, a share at infinity
  and a result at infinity.

### Answers to section 5.6 of the curves draft

- **Accepted point form.** Compressed only. `NotCompressed` refuses the uncompressed form.
- **Identity element.** Allowed at deserialization. `PublicKey::validate`, and every verification through it, rejects
  the identity public key as KeyValidate does. An identity signature decodes and fails the pairing check.
- **Zero scalar.** Section 5.2 is followed for `Fr`, which reads zero. `SecretKey::from_bytes` refuses zero, as
  section 2.3 of the BLS draft requires `1 <= SK < r`.

## License

`bells` is released under the terms of the MIT license. Copyright &copy; 2026-present, The Dash Core developers. To
read a copy of the license terms, visit <https://opensource.org/license/MIT>.

[bls]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/07/
[h2c]: https://www.rfc-editor.org/rfc/rfc9380
[pfc]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/16/
