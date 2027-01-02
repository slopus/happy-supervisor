#!/bin/sh
# Builds the package into the folder given: `happy_supervisor_link.js` with its types, and
# `happy_supervisor_link_bg.wasm`. Needs the wasm32-unknown-unknown target and wasm-bindgen
# 0.2.130 (`cargo install wasm-bindgen-cli --version 0.2.130`).
set -eu
out=${1:?usage: build.sh <output folder>}
case $out in /*) ;; *) out=$PWD/$out ;; esac
cd "$(dirname "$0")"
# No path of this computer goes into the binary.
RUSTFLAGS="--remap-path-prefix=$(cd .. && pwd)=happy-supervisor --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo" \
    cargo build --locked --release --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir "$out" target/wasm32-unknown-unknown/release/happy_supervisor_link.wasm
