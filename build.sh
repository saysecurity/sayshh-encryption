#!/usr/bin/env bash
# Builds the encryption core to the exact WebAssembly file the SayShh apps
# load, and prints its SHA-256. Needs Docker. The build runs in the same
# pinned container as our own builds (see build-wasm.sh), on any computer.
set -euo pipefail
cd "$(dirname "$0")"
IMAGE=rust:1.99.0-alpine@sha256:0cce0a5e0e8ba67b455257a3a02a1d99005f382748789d6464460028810f1627
rm -rf out && mkdir -p out
docker run --rm --platform linux/amd64 \
  -v "$PWD/core":/in:ro -v "$PWD/build-wasm.sh":/build-wasm.sh:ro -v "$PWD/out":/out \
  "$IMAGE" sh /build-wasm.sh /in /out
SUM=$( (command -v sha256sum >/dev/null && sha256sum out/sc_core_bg.wasm || shasum -a 256 out/sc_core_bg.wasm) | cut -d" " -f1)
echo
echo "SHA-256: $SUM"
echo "The apps load this file as /wasm/sc_core-${SUM:0:16}.wasm"
