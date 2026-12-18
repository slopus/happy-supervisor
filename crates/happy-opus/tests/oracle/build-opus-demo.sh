#!/bin/sh
# Builds the two opus_demo programs tests/libopus.rs compares against, from a libopus 1.3.1
# source tree (the release tarball, or the opus/ folder of the audiopus_sys 0.2.2 crate):
#
#   build-opus-demo.sh <libopus source> <output dir>
#   export HAPPY_OPUS_DEMO=<output dir>/opus_demo
#   export HAPPY_OPUS_DEMO_NO_ANALYSIS=<output dir>/opus_demo-no-analysis
#
# The second has libopus' tonality analysis (run at complexity 7 and up) switched off, as this
# crate does not have it. libopus is only run as a program; nothing links it.
set -eu
src=$1
out=$(mkdir -p "$2" && cd "$2" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

build() {
    rm -rf "$work/opus"
    cp -R "$src" "$work/opus"
    (cd "$work/opus" && "$@" && make -f Makefile.unix -j8 opus_demo >/dev/null 2>&1)
}

build true
cp "$work/opus/opus_demo" "$out/opus_demo"
build sed -i.orig 's/if (st->silk_mode.complexity >= 7 && st->Fs>=16000)/if (0)/' src/opus_encoder.c
grep -q 'if (0)' "$work/opus/src/opus_encoder.c"
cp "$work/opus/opus_demo" "$out/opus_demo-no-analysis"
echo "built $out/opus_demo and $out/opus_demo-no-analysis"
