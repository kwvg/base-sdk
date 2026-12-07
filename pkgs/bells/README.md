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

Signatures over BLS24 pairing-friendly curves, with no tie to any one chain.

The crate is written for curves of embedding degree 24 and generic over the curve. Each curve sits in a module behind
a feature of the same name:

| Feature | Curve | Seed | Twist | Hash to G1 | Compared with |
| --- | --- | --- | --- | --- | --- |
| `p317` | BLS24-317 | `0xd9018000` | M | SvdW, SHA-256 | gnark-crypto |
| `p477` | BLS24-477 | `-0xdfff80000080` | M | SvdW, SHA-384 | kamel78/efficient-rust-pairings |
| `p509` | BLS24-509 | `-0x800000ffff801` | D | SvdW, SHA-384 | kamel78, the reference implementation's vectors |

The scheme is the proof-of-possession scheme of the IETF BLS draft, with signatures in G1 and public keys in G2.
Messages hash by RFC 9380 and points encode by the pairing-friendly curves draft. Each curve's module documents where
it deviates from those drafts and why. Scalars implement `ff::PrimeField` and the groups `group::Group` and
`GroupEncoding`, so threshold crates such as `vsss-rs` take them as they are. Field arithmetic is crypto-bigint's
constant-time Montgomery form.

`bells::util` holds what BLS schemes share whatever their curve: Lagrange interpolation and polynomial evaluation
over any `ff`/`group` field, and fixed-size representations.

## Usage

```toml
bells = { version = "0.1.0-beta", features = ["p509"] }
```

```rust
use bells::p509::B24509SecretKey;

let sk = B24509SecretKey::key_gen(&[7; 32], b"").unwrap();
let pk = sk.public_key();
assert!(pk.verify_possession(&sk.prove_possession()).is_ok());
assert!(pk.verify(b"message", &sk.sign(b"message")).is_ok());
```

## License

`bells` is released under the terms of the MIT license. Copyright &copy; 2026-present, The Dash Core developers. To
read a copy of the license terms, visit <https://opensource.org/license/MIT>.
