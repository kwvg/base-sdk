# BLS24-477

A BLS24 curve of the short-list before the newer number field sieve estimates, seed `u = -0xdfff80000080`. Aranha,
Fotiadis and Guillevic put its security below 192 bits. G2 sits on the M-type twist `y^2 = x^3 + 4 v`, and the
generators are those of kamel78/efficient-rust-pairings.

| Item | Value |
| --- | --- |
| Signature DST | `BLS_SIG_BLS24477G1_XMD:SHA-384_SVDW_RO_POP_` |
| Proof DST | `BLS_POP_BLS24477G1_XMD:SHA-384_SVDW_RO_POP_` |
| Hash, security | SHA-384, `k = 192` |
| Sizes | 60-byte signatures, 240-byte public keys, 48-byte secret keys |

## Conformance

The signature scheme is the proof-of-possession scheme of [draft-irtf-cfrg-bls-signature][bls], section 3.3:
KeyGen, SkToPk, KeyValidate, Sign, Verify, Aggregate, FastAggregateVerify, AggregateVerify, PopProve and PopVerify,
with signatures in G1 and public keys in G2. Messages hash to G1 by [RFC 9380][h2c] `hash_to_curve`, with
`expand_message_xmd`. Points encode as in section 5 and appendix C of [draft-irtf-cfrg-pairing-friendly-curves][pfc].

## Deviations and why

- **Ciphersuite.** The BLS draft names suites for BLS12-381 only. This curve's suite follows the naming of its
  section 4.2 and RFC 9380, section 8.10, for a curve neither document lists. KeyGen uses the suite's hash, as the
  draft does, with `L = ceil(3 * ceil(log2(r)) / 16)`.
- **Map to the curve.** RFC 9380 gives the simplified SWU map through an isogeny for the curves it lists. No isogeny
  is published for this one, so the suite takes the Shallue-van de Woestijne map of section 6.6.1, which suits any
  curve, with `Z` from the search of appendix H.1. `contrib/gen_consts.py` derives `Z` and checks it.
- **Clearing the cofactor.** `h_eff` is `1 - u`, which takes every point of the curve into G1 for this family.
  RFC 9380, section 7, allows any such multiple. `contrib/gen_consts.py` checks it on sampled points.
- **Encoding.** The pairing draft encodes BLS12 and BN points. G2 here lies over `Fp4`, so its abscissa takes the
  four coefficients of `(c0 + c1 u) + (c2 + c3 u) v`, highest first, and the sign is that of the highest coefficient
  that is not zero, as section 5 prescribes for extensions. The sign bit on an ordinate of zero is refused, as
  appendix C requires.
- **Threshold recovery.** `Signature::recover` and `PublicKey::derive_share` are outside the draft. They take
  share ids as scalars, refuse fewer than two shares or coefficients, repeated or zero ids, and a result at
  infinity, the rules of the BLS12-381 threshold code they share `bells::util` with.

[bls]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/
[h2c]: https://www.rfc-editor.org/rfc/rfc9380
[pfc]: https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/

kamel78 hashes with the simplified SWU map, so messages hash to other points there.
