#!/bin/sh
# Builds the encryption core to WebAssembly. Runs only inside the pinned
# build container, so every official build and every outside check makes
# the same file, byte for byte:
#   rust:1.99.0-alpine@sha256:0cce0a5e0e8ba67b455257a3a02a1d99005f382748789d6464460028810f1627
#   on linux/amd64, with wasm-bindgen-cli 0.2.130.
# (Builds on other systems differ: Cargo mixes the build machine into names.)
#   build-wasm.sh <crate folder> <output folder>
# Output: sc_core_bg.wasm, sc_core.js, sc_core.d.ts
set -eu
IN=$1 OUT=$2
rustc --version | grep -q '^rustc 1.99.0 ' || { echo "Run this in the pinned build container (see above)"; exit 1; }
[ "$(uname -m)" = x86_64 ] || { echo "Run the container as linux/amd64 (see above)"; exit 1; }
apk add --no-cache musl-dev >/dev/null
rustup target add wasm32-unknown-unknown >/dev/null 2>&1
wasm-bindgen --version 2>/dev/null | grep -q ' 0.2.130$' || cargo install wasm-bindgen-cli --version 0.2.130 --locked
# The same folders every time, and none of this computer's paths in the file.
rm -rf /build && mkdir -p /build && cp -R "$IN" /build/crypto && rm -rf /build/crypto/target
cd /build/crypto
export CARGO_TARGET_DIR=/build/target RUSTFLAGS="--remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=/build/crypto=/src"
cargo build --release --locked --target wasm32-unknown-unknown
W=/build/target/wasm32-unknown-unknown/release/sc_core.wasm
mkdir -p "$OUT" /build/types
wasm-bindgen --target web --no-typescript --omit-default-module-path --out-dir "$OUT" "$W"
wasm-bindgen --target web --omit-default-module-path --out-dir /build/types "$W"
cp /build/types/sc_core.d.ts "$OUT/"
sha256sum "$OUT/sc_core_bg.wasm"
