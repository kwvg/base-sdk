> [!NOTE]
>
> In order to run the test suite for this crate, submodules need to be initialised from the repository root. Use
> `git submodule update --init --recursive --depth 1` to initialise an existing clone. On Windows, `core.symlinks` must
> be enabled to ensure expected behaviour, see [guidance](https://gitforwindows.org/symbolic-links.html) for more
> information.

The corpora in `pkgs/pkc/corpus` hold values a third party produced, either a reference implementation release or a
published test suite.

| Corpus | Generator | Dash Core | dashj | Wycheproof |
| --- | --- | --- | --- | --- |
| `aes_cbc_pkcs5.json5` | _Not applicable_ | | | ✅ |
| `bls_aggregate.json5` | `gen_aggregate.cpp` | ✅ | | |
| `bls_envelope.json5` | `gen_envelope.cpp` | ✅ | | |
| `bls_hash.json5` | `gen_hash.cpp` | ✅ | | |
| `bls_keygen.json5` | `gen_keygen.cpp` | ✅ | | |
| `bls_llmq_100.json5` | `gen_llmq_100.cpp` | ✅ | | |
| `bls_read.json5` | `gen_read.cpp` | ✅ | | |
| `bls_secure_aggregate.json5` | `gen_secure_aggregate.cpp` | ✅ | | |
| `bls_serialize.json5` | `gen_serialize.cpp` | ✅ | | |
| `bls_sign.json5` | `gen_sign.cpp` | ✅ | | |
| `bls_threshold.json5` | `gen_threshold.cpp` | ✅ | | |
| `ecdh_secp256k1.json5` | _Not applicable_ | | | ✅ |
| `ecdsa_envelope.json5` | _Not applicable_ | | ✅ | |
| `mldsa_65_sign_seed.json5` | _Not applicable_ | | | ✅ |
| `mldsa_65_verify.json5` | _Not applicable_ | | | ✅ |
| `mlkem_768.json5` | _Not applicable_ | | | ✅ |
| `mlkem_768_encaps.json5` | _Not applicable_ | | | ✅ |
| `mlkem_768_keygen_seed.json5` | _Not applicable_ | | | ✅ |

The programs here write the BLS corpora from libraries used by the release implementation. Each program prints its
corpus on stdout.

`bls_llmq_100.json5`'s `member_pks` and `member_sig` values are fixed inputs derived from a LLMQ session conducted on
regtest, which the program checks against the commitment hash it computes.

`bls_hash.json5` repeats the legacy map's hashing and reduction steps with `relic`, which the library does not expose.
It then runs the map's own encoding and cofactor steps on the field elements it writes, and stops unless they give the
library's point. That ties every value but the order of the two pairs of tags, which the sum of their encodings do not
show.

`bls_read.json5` records how the library reads key and signature bytes under each scheme, as `gen_read.cpp` describes.

`bls_envelope.json5` records envelopes keyed by each encoding of the shared point. The release's ephemeral-static
encryption keys each envelope with the point's basic encoding, so `gen_envelope.cpp` builds the envelopes keyed by its
legacy encoding from the release's key exchange, serialization and AES, which reproduce the release's envelopes under
the basic encoding.

The static-static vectors in `ecdsa_envelope.json5` come from dashj's `KeyCrypterECDHTest`. As it is embedded in source,
they required transcription in order to be consumed here.

## Regenerating

`regen.py` requires the following dependencies, they are provided in the development shell but must be obtained manually
if attempting to run the script outside said environment

* Python 3.11.4 or later
* Git
* CMake
* C11 and C++20 compilers
* Boost
* GNU Multi Precision library

It extracts the release's `src` into `target/bls-corpus` and applies two patches: one restores the relic CMake
configuration template the release leaves out, and one gives two steps of the legacy map external linkage for
`gen_hash.cpp`. It builds the library and the programs there with CMake. The build is kept for later runs with the same
compilers, flags, generator and patches. Nothing is written unless every program succeeds.

```bash
pkgs/pkc/contrib/regen.py
```

To write a corpus, or to target the output to another directory, see below

```bash
pkgs/pkc/contrib/regen.py --program keygen --corpus /tmp/bls
```

To write the corpora from another release, check the submodule out, then fetch and check out the release's tag and stage
it.
