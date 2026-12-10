The corpora in `pkgs/bells/corpus` hold values that programs independent of the crate computed, or a published
specification lists. The files `bls24_<bits>_curve.json5` and `bls24_<bits>_inputs.json5` are the exception, as they
hold this crate's own derivation of each curve, which every oracle and the crate read.

| Corpus | Generator | Source |
| --- | --- | --- |
| `bls24_<bits>_curve.json5` | `gen_bls24_curve.py` | The constants of a curve, derived from its seed over the Python standard library |
| `bls24_<bits>_inputs.json5` | `gen_bls24_curve.py` | The inputs of the oracles of a curve, each derived by a stated rule |
| `keygen_bls24_509.json5` | `gen_keygen.py` | KeyGen of draft-irtf-cfrg-bls-signature-07 over the Python standard library |
| `oracle_bls24_317_gnark.json5` | `gnark` | BLS24-317 of Consensys/gnark-crypto |
| `oracle_bls24_477_kamel.json5` | `kamel` | BLS24-477 of kamel78/efficient-rust-pairings |
| `oracle_bls24_509_kamel.json5` | `kamel` | BLS24-509 of kamel78/efficient-rust-pairings |
| `oracle_bls24_509_relic.json5` | `relic` | RELIC |
| `rfc9380_xmd.json5` | _Not applicable_ | Appendices K.1, K.2 and K.3 of RFC 9380 |

RELIC and kamel78/efficient-rust-pairings are submodules of `third_party`, pinned at the commits the corpora come from.
gnark-crypto is a Go module, pinned at v0.19.2 by `gnark/go.mod` and `gnark/go.sum`.

## Derivation

`gen_bls24_curve.py` holds every choice, with its source. A curve is its seed, its security level and the sign of the
ordinates of its generators. The script computes every other constant by the rule its comment cites, and checks each
on the way. It proves `r` prime by Lucas's test, finds `b` and the twist by the orders of the curves, the generators
by the rule of the least abscissa, and `Z` by the search of appendix H.1 of RFC 9380.

The inputs follow rules as well. The scalars are the edges `0` to `3`, `|u|`, `(r - 1) / 2` and `r - 1`, and the
outputs of `hash_to_field` of RFC 9380 into the scalars under the tag `BELLS_TEST_SCALAR_`. The messages are those of
appendix J of RFC 9380 and the bytes `0` to `31`. The abscissas to decode are `0` to `4`, the roots of `x^3 + b`, and
those of the generators and their doubles. The tables of keys, aggregates, thresholds and pairings name those values.

The oracle programs hold no value of their own. Each reads the two files of its curve, stops unless the parameters
its library holds are those of the derivation, computes, and writes its outputs beside the inputs. A test of the crate
compares every constant of each curve, written or computed at compile time, with the derivation.

| Constant | RELIC | kamel78 | gnark-crypto |
| --- | --- | --- | --- |
| Seed | Equal | Equal | _Hidden_ |
| `p`, `r` | Equal | Equal | Equal |
| `b` | Equal | Equal | Its generator of G1 lies on `E` |
| Cofactor of G1 | Equal | _Hidden_ | _Hidden_ |
| `h_eff` | _Hidden_ | Equal | _Hidden_ |
| Type of the twist | Equal | Equal | _Hidden_ |
| Constant of the twist | Equal | Equal | Its generator of G2 lies on `E'` |
| Cofactor of G2 | Equal | _Hidden_ | _Hidden_ |
| `BETA` | The square of `BETA` | _Hidden_ | _Hidden_ |
| Generator of G1 | Equal | Equal | Equal |
| Generator of G2 | Read from the derivation | Equal | Equal |

RELIC sets the multiple of the point of abscissa `2 + v` as its generator of G2, so its program reads the generator of
the derivation and checks that it lies in G2. No library shows the constants of the Frobenius maps or of the map to
the curve. The pairings and the hashes of the corpora pin those.

## Oracles

The RELIC program checks its signatures, proofs, aggregates, recovered shares and pairings under RELIC's own pairing
before it prints. It labels each abscissa to decode by RELIC's subgroup check, and stops unless `[r]P` agrees. `[r]P`
is computed with RELIC's affine formulas, as its projective ones fail at the points of order 2 and 6. It compresses
RELIC's points itself, as section 5 of draft-irtf-cfrg-pairing-friendly-curves-16 specifies, since RELIC writes points
in another format.

The gnark-crypto program labels each abscissa by `IsOnCurve` and `IsInSubGroup`.

The kamel78 program multiplies by the plain windowed multiplication of the library, as the recoding of its faster
multiplication panics at the scalar `r - 1` of BLS24-477. It decodes nothing. The subgroup check of G1 of the library takes
the points of order 3 of BLS24-477 and those of order 2 of BLS24-509 for points of G1, and its square root loops at
zero. BLS24-477 is therefore decoded against the verdicts that the derivation expects, which `regen.py` holds RELIC
and gnark-crypto to on their curves.

`gen_keygen.py` checks its HKDF against the vectors of `third_party/wycheproof` for `H` before it prints.

## Regenerating

`regen.py` requires the following dependencies, they are provided in the development shell but must be obtained manually
if attempting to run the script outside said environment

* Python 3.11.4 or later
* Git
* CMake
* C99 and C++20 compilers
* nlohmann/json
* A Rust toolchain for an x86-64 host, which kamel78/efficient-rust-pairings requires
* A Go toolchain, 1.23 or later

It fetches the `third_party/relic`, `third_party/efficient-rust-pairings` and `third_party/wycheproof` submodules at
their pins when they are absent. Under `target/bells-corpus`, CMake builds RELIC and its program, Cargo the kamel78
program, with its own lockfile, which `just lock` refreshes, and Go the gnark-crypto program, with the module the Go
proxy serves under the sums of `gnark/go.sum`. `gen_bls24_curve.py` then derives each curve, and the oracles read the
derivation. Nothing is written unless every program succeeds.

Each corpus opens with a line naming the program that computed it and the UTC time it ran. A corpus whose content is
unchanged keeps that line.

```bash
pkgs/bells/contrib/regen.py
```
