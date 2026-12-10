The corpora in `pkgs/bells/corpus` hold values that programs independent of the crate computed, or a published
specification lists.

| Corpus | Generator | Source |
| --- | --- | --- |
| `keygen_bls24_509.json5` | `gen_keygen.py` | KeyGen of draft-irtf-cfrg-bls-signature-07 over the Python standard library |
| `oracle_bls24_317_gnark.json5` | `gnark` | BLS24-317 of Consensys/gnark-crypto |
| `oracle_bls24_477_kamel.json5` | `kamel` | BLS24-477 of kamel78/efficient-rust-pairings |
| `oracle_bls24_509_kamel.json5` | `kamel` | BLS24-509 of kamel78/efficient-rust-pairings |
| `oracle_bls24_509_relic.json5` | `relic` | RELIC |
| `rfc9380_xmd.json5` | _Not applicable_ | Appendices K.1, K.2 and K.3 of RFC 9380 |

RELIC and kamel78/efficient-rust-pairings are submodules of `third_party`, pinned at the commits the corpora come from.
gnark-crypto is a Go module, pinned at v0.19.2 by `gnark/go.mod` and `gnark/go.sum`.

`gen_keygen.py` checks its HKDF against the HKDF-SHA512 vectors of `third_party/wycheproof` before it prints.

The RELIC program checks its signatures, proofs, aggregates, recovered shares and pairings under RELIC's own pairing
before it prints. It labels each decoding vector by RELIC's subgroup check, and stops unless `[r]P` agrees. `[r]P` is
computed with RELIC's affine formulas, as its projective ones fail at the points of order 2 and 6. It compresses RELIC's
points itself, as section 5 of draft-irtf-cfrg-pairing-friendly-curves-16 specifies, since RELIC writes points in
another format. It multiplies the generator of G2 of the crate, read from constants, where RELIC sets the multiple of the
point of abscissa `2 + v`.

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
proxy serves under the sums of `gnark/go.sum`. Nothing is written unless every program succeeds.

Each corpus opens with a line naming the program that computed it and the UTC time it ran. A corpus whose JSON is
unchanged keeps that line.

```bash
pkgs/bells/contrib/regen.py
```
