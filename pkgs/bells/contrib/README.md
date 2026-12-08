The corpora in `pkgs/bells/corpus` hold values that programs independent of the crate computed, or a published
specification lists.

| Corpus | Generator | Source |
| --- | --- | --- |
| `keygen_bls24_509.json5` | `gen_keygen.py` | KeyGen of draft-irtf-cfrg-bls-signature-07 over the Python standard library |
| `oracle_bls24_509_kamel.json5` | `oracle/kamel` | BLS24-509 of kamel78/efficient-rust-pairings |
| `oracle_bls24_509_relic.json5` | `oracle/relic` | RELIC |
| `rfc9380_xmd.json5` | _Not applicable_ | Appendices K.1 and K.3 of RFC 9380 |

Both oracles are submodules of `third_party`, pinned at the commits the corpora come from.

`gen_keygen.py` checks its HKDF against the HKDF-SHA512 vectors of `third_party/wycheproof` before it prints.

The RELIC program checks its signatures, proofs, aggregates, recovered shares and pairings under RELIC's own pairing
before it prints. It labels each decoding vector by RELIC's subgroup check, and stops unless `[r]P` agrees. `[r]P` is
computed with RELIC's affine formulas, as its projective ones fail at the points of order 2 and 6. It compresses RELIC's
points itself, as section 5 of the curves draft specifies, since RELIC writes points in another format.

`gen_consts.py` writes `src/p509/consts.rs` from the seed, `b` and RELIC's generators, and checks every constant it
derives. With `--check`, it compares the file instead, as the corpora workflow does.

## Regenerating

`regen.py` requires the following dependencies, they are provided in the development shell but must be obtained manually
if attempting to run the script outside said environment

* Python 3.11.4 or later
* Git
* CMake
* C99 and C++20 compilers
* A Rust toolchain

It checks the `third_party/relic`, `third_party/efficient-rust-pairings` and `third_party/wycheproof` submodules out
at their pins. CMake builds RELIC and its program under `target/bells-corpus`, and Cargo the kamel78 program, with its
own lockfile. Nothing is written unless every program succeeds.

```bash
pkgs/bells/contrib/regen.py
```
