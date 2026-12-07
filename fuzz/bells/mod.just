# Fuzzing recipes for bells, run as `just bells::fuzz::<recipe>`

import '../afl.just'

# AFL++ needs `cargo afl system-config` again after every reboot.
# Install cargo-afl and build AFL++
setup: setup_afl

# Check the fuzz harness of bells
test:
    cargo test --locked -p bells-fuzz

# Fuzz a `target` (decode, keygen, recover, scalar, verify); extra arguments go to `afl-fuzz`
run target *args: (run_afl "bells" target rustflags "" ramdisk args)

# Build a `target` for AFL++
build target: (build_afl "bells" target rustflags "" ramdisk)

# Reduce the AFL++ queue of `target` into its corpus
reduce target: (build target) (reduce_from "bells" target ramdisk)
