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

| | k (Embedding degree) | p (bits) | r (bits) | `p^(k/d)` / G2 (bits) | `p^k` / GT (bits) | Security level |
| --- | --- | --- | --- | --- | --- | --- |
| [BLS24-509](#bls24-509) | 24 | 509 | 409 | 2036 | 12216 | 192 |

## BLS24-509

| Property | Value | Notes |
| --- | --- | --- |
| Seed | `u = -2^51 - 2^28 + 2^11 - 1` | Table 4 of [CLN][cln] |
| E | `y^2 = x^3 + 1` | Table 1 of [CLN][cln], for seeds `7 mod 72` |
| Tower | `Fp2 = Fp[u] / (u^2 + 1)` <br> `Fp4 = Fp2[v] / (v^2 - (1 + u))` <br> `Fp12 = Fp4[s] / (s^3 - v)` <br> `Fp24 = Fp12[w] / (w^2 - s)` | From [RELIC `97db921b`][relic], as BLS24 is omitted from [draft-irtf-cfrg-pairing-friendly-curves-16][pfc] |
| G2 | D-type twist `y^2 = x^3 + 1 / v` over `Fp4` | From [RELIC `97db921b`][relic] |
| Generators | `B24_P509` | From [RELIC `97db921b`][relic] |
| Scheme | Proof of possession, signatures in G1 | Section 3.3 of [draft-irtf-cfrg-bls-signature-07][bls] |
| DSTs | Signature `BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_` <br> Proof `BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_` | Section 4.1 of [draft-irtf-cfrg-bls-signature-07][bls], section 8.10 of [RFC 9380][h2c] |
| `expand_message` | XMD with SHA-384, `k = 192`, `L = 88` | `k` is the security level |
| Map to E | Shallue-van de Woestijne, `Z` first of appendix H.1, `sgn0(c3) = 0` | No isogeny is published for the simplified SWU map |
| `h_eff` | `1 - u` | As `1 - z` of section 8.8.1 of [RFC 9380][h2c] |
| `H` of KeyGen | SHA-512, `L = 77` | Section 2.2 of [draft-irtf-cfrg-bls-signature-07][bls] asks for at least 409 bits |
| Subgroup checks | G1 `[u^4]P = (beta x, -y)` <br> G2 `psi(Q) = [u]Q` | Section 5.4.1 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc] allows any method |
| Pairing | Cube of the optimal ate pairing | Hard part `3 (p^8 - p^4 + 1) / r` as RELIC, bilinear as 3 does not divide `r` |
| Sizes | Signature 64 <br> Public key 256 <br> Secret key 52 | Bytes. `Fp4` is serialized as `(c0 + c1 u) + (c2 + c3 u) v` with `m = 4` and `n = 64` |
| Point form | Compressed only | Section 5.6.1 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc] |
| Identity | Decodes, KeyValidate refuses it as a public key | Section 5.6.2 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc] |
| Zero scalar | `Fr` reads it, `SecretKey` refuses it | Section 5.6.3 of [draft-irtf-cfrg-pairing-friendly-curves-16][pfc], `1 <= SK < r` of section 2.3 of [draft-irtf-cfrg-bls-signature-07][bls] |
| Threshold | `Signature::recover`, `PublicKey::derive_share` | Outside [draft-irtf-cfrg-bls-signature-07][bls]. Refuses fewer than two shares, zero or repeated ids, and inputs or results at infinity |
| Oracle | [RELIC `97db921b`][relic] | `hash_to_curve` under both DSTs, multiples of the generators, SkToPk, Sign, PopProve, aggregate verification, recovery, decoding, the pairing |
| Oracle | [kamel78/efficient-rust-pairings `bc646242`][kamel] | Multiples of its own generator of G2, the trace of the pairing |
| Oracle | `contrib/gen_keygen.py` | KeyGen, with HKDF from the Python standard library |

## License

`bells` is released under the terms of the MIT license. Copyright &copy; 2026-present, The Dash Core developers. To
read a copy of the license terms, visit <https://opensource.org/license/MIT>.

[bls]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/07/
[cln]: https://eprint.iacr.org/2011/465
[h2c]: https://datatracker.ietf.org/doc/rfc9380
[kamel]: https://github.com/kamel78/efficient-rust-pairings/tree/bc646242
[pfc]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/16/
[relic]: https://github.com/relic-toolkit/relic/tree/97db921b
