#!/usr/bin/env bash
# Builds the encryption core to the same WebAssembly file the SayShh apps load,
# and prints its SHA-256. Needs Rust 1.99.0 and wasm-bindgen-cli 0.2.130:
#   rustup toolchain install 1.99.0 --target wasm32-unknown-unknown
#   cargo install wasm-bindgen-cli --version 0.2.130 --locked
set -euo pipefail
cd "$(dirname "$0")/core"
RUST=1.99.0 BINDGEN=0.2.130
if command -v rustup >/dev/null && rustup toolchain list | grep -q "^$RUST-"; then export RUSTUP_TOOLCHAIN=$RUST; fi
rustc --version | grep -q "^rustc $RUST " || { echo "Needs Rust $RUST"; exit 1; }
wasm-bindgen --version | grep -q " $BINDGEN$" || { echo "Needs wasm-bindgen-cli $BINDGEN"; exit 1; }
# Folder paths on your computer are replaced with fixed ones, as in our builds.
export RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$PWD=/src"
cargo build --release --locked --target wasm32-unknown-unknown
rm -rf ../out
wasm-bindgen --target web --no-typescript --omit-default-module-path --out-dir ../out target/wasm32-unknown-unknown/release/sc_core.wasm
SUM=$( (command -v sha256sum >/dev/null && sha256sum ../out/sc_core_bg.wasm || shasum -a 256 ../out/sc_core_bg.wasm) | cut -d" " -f1)
echo
echo "SHA-256: $SUM"
echo "The apps load this file as /wasm/sc_core-${SUM:0:16}.wasm"
