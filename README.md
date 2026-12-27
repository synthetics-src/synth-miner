# Kallima miner

For Mainnet, use the [Mainnet mining quickstart](https://synthetics.money/docs/mining/mainnet) and the wallet and miner releases tagged `mainnet-v1.0.0`. The Mainnet invitation helper is in `mainnet-join/join.py`.


To mine with a personal invitation, follow the [Kallima quickstart](https://synthetics.money/docs/mining/kallima). The guide walks you through preparing the wallet and miner, entering your ten words, starting work and checking your payout.

This Linux x86-64 client runs on Ubuntu 24.04. Mining requires a current invitation. Use a machine you have permission to mine on. Follow the [installation and mining instructions](participant/README.md).

For support, report the state in your own words, such as “connecting,” “hashing” or “stopped.” Keep console output, job identifiers, receiving addresses, invitations and local files private. Send registration material only through the approved private handoff.

## Package contents

The participant directory contains the distributed Python client, installer, guide and native software notices. The native directory contains the worker and recipient-checker application sources. The native tools use RandomX and the Kallima address libraries. This repository supplies the packaging step with measured Linux executable inputs.

To reproduce the archive, place the measured check-recipient and hot-search executables together in a directory. Their SHA-256 digests are in native/inputs.json. Run the following command with the directory path and a new output path.

```sh
python3 -IB package.py native-tools kallima-miner-linux-x86_64.tar.gz
```

The [solver notice](participant/app/notices/solver.txt) and [RandomX notice](participant/app/notices/RandomX.txt) accompany those components.


## Native build inputs

The CPU worker uses standard RandomX v1. The release input was taken from commit befccbf5954075ce169fa6d15859a9f7d6d49090 of [RandomX](https://github.com/tevador/RandomX/tree/befccbf5954075ce169fa6d15859a9f7d6d49090). The input manifest covers each selected source file, the license and CMakeLists.txt. In a fresh Linux x86-64 builder with Clang, CMake, OpenSSL development files and GNU binutils, mount this repository’s native directory at /src, the upstream RandomX checkout at /randomx, and an empty writable output directory at /out. Run the following recipe and compare the resulting executable with native/inputs.json.

```sh
sh /src/build_hot_search.sh
```

The Rust recipient checker uses Rust 1.95.0. The selected registry dependencies and their checksums are in native/recipient/Cargo.lock. Four local components supply the Kallima address behavior and protocol support. Their source commitments are in native/recipient/components.json. A native build requires the matching Kallima SDK, its active address settings, the Cargo cache and a compatible Linux compiler and linker. Those customized SDK sources and the original build image are external inputs to this miner repository.

For an independent comparison, arrange the matching SDK at /tmp/sdk with its components directory, copy native/recipient to /tmp/native, place the active settings at /tmp/network-settings/kallima-v2/address.rs, and build in a fresh offline Linux x86-64 environment. Use /cargo for the locked registry cache and /target for output.

```sh
cd /tmp/native
export CARGO_HOME=/cargo CARGO_TARGET_DIR=/target SYNTH_BUILD_PROFILE=kallima-v2
export RUSTFLAGS="--remap-path-prefix=/cargo=deps --remap-path-prefix=/sdk=sdk --remap-path-prefix=/tmp=build --remap-path-prefix=/src=src --remap-path-prefix=/target=out -C debuginfo=0 -C link-arg=-Wl,--build-id=none"
cargo build --release --locked --offline --bin check-recipient
strip --strip-all --remove-section=.comment /target/release/check-recipient
```

The two measured Linux executables are sufficient to reproduce the complete download with package.py. Toolchain changes can produce a different executable.
