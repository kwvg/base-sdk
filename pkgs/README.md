Every public `just` recipe is listed below. Run them from the repository root. The root `Justfile` holds the workspace
recipes and loads each module, whose recipes run as `just <module>::<recipe>`. `just --list --list-submodules` prints
every public recipe.

> [!WARNING]
> `just` finds the root `Justfile` from any subdirectory, but a recipe without its `<module>::` path runs the root
> recipe of that name. Running `just build` inside a crate builds the whole workspace.

`<crate>` is one of `bells`, `num`, `p2p_core`, `params`, `pkc`, `pow`, `primitives`, `script` and `types`.

| Recipe | Purpose | Args forwarded |
| --- | --- | --- |
| `just <crate>::build *args` | Build the crate with cargo, `--features full` unless `args` are given | `cargo build` |
| `just <crate>::test` | Run clippy over the crate's feature powerset, then its tests, doctests and bench tests once per feature | *None* |
| `just <crate>::zbuild *args` | Build the crate with Bazel | `bazel build` |
| `just bells::fuzz::build target` | Build a `target` for AFL++ | *None* |
| `just bells::fuzz::reduce target` | Reduce the AFL++ queue of `target` into its corpus | *None* |
| `just bells::fuzz::run target *args` | Fuzz a `target` (`decode`, `keygen`, `recover`, `scalar`, `verify`) | `afl-fuzz` |
| `just bells::fuzz::setup` | Install `cargo-afl` and build AFL++ | *None* |
| `just bells::fuzz::test` | Check the fuzz harness of `bells` | *None* |
| `just bench` | Run every benchmark in the workspace with `--features full` | *None* |
| `just build` | Build the workspace once per feature | *None* |
| `just comb` | Run `lint`, `test`, `bells::fuzz::test` and `pow::fuzz::test` on every commit since `develop` | *None* |
| `just gha::lock` | Pin every action in `actions.lock`, keeping major version refs | *None* |
| `just gha::setup` | Install or upgrade the `gh actions-lock` extension | *None* |
| `just gha::verify` | Check that `actions.lock` covers every action and each pin resolves | *None* |
| `just lint` | Run every linter, the Bazel graph check and the CodeQL suites | *None* |
| `just lock` | Update the Cargo lockfiles of the workspace, the doc samples and the fuzzers, and the Bazel lockfile | *None* |
| `just mutants *args` | Run mutation testing over the workspace | `cargo mutants` |
| `just pow::fuzz::build target` | Build a `target` for AFL++ | *None* |
| `just pow::fuzz::build_portable target` | Build the baseline `portable` build of a `target` for AFL++ | *None* |
| `just pow::fuzz::reduce target` | Reduce both AFL++ queues of `target` into its corpus, keeping what either build needs | *None* |
| `just pow::fuzz::run target *args` | Fuzz a `target` against sphlib | `afl-fuzz` |
| `just pow::fuzz::run_portable target *args` | Fuzz the baseline `portable` build of a `target` against sphlib | `afl-fuzz` |
| `just pow::fuzz::setup` | Fetch sphlib, install `cargo-afl` and build AFL++ | *None* |
| `just pow::fuzz::test` | Check every stage against sphlib, natively and as a baseline `portable` build | *None* |
| `just preview` | Render the documentation site, then serve it over localhost | *None* |
| `just sh` | Enter the `dev` development shell | *None* |
| `just test` | Run clippy, then tests, doctests and bench tests over the workspace with default, no and all features, and rustdoc with `--features full` | *None* |
| `just zbuild *args` | Build every target with Bazel | `bazel build` |
