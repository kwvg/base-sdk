# Recipes for bells, run as `just bells::<recipe>`

import '../../bazel/mod.just'
import '../cargo.just'

crates := "-p bells"

mod fuzz '../../fuzz/bells/mod.just'

# Build crate with cargo
build *args='--features full':
    cargo build -p bells {{ args }}

# Build crate with Bazel
zbuild *args:
    bazel build {{ args }} //pkgs/bells/...

# Test crate once per feature, with clippy over feature powerset
test:
    cargo hack {{ crates }} {{ powerset }} clippy --all-targets -- -D warnings
    cargo hack {{ crates }} {{ each }} nextest run --config-file {{ quote(justfile_directory() / ".cargo/nextest.toml") }} --no-tests=warn
    cargo hack {{ crates }} {{ each }} test --doc
    cargo hack {{ crates }} {{ each }} test --benches
