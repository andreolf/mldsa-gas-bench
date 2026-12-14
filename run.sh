#!/usr/bin/env bash
# Builds and runs both benchmarks, writing JSON into results/.
# Usage: ./run.sh [run-label]   (default label: run1)
set -euo pipefail
cd "$(dirname "$0")"
label="${1:-run1}"
tag="$(uname -m)-$(uname -s | tr '[:upper:]' '[:lower:]')"
mkdir -p results

echo "== Rust (release, LTO) =="
(cd rust && cargo build --release)
./rust/target/release/mldsabench vectors | tee "results/${tag}-rust-${label}.json"

echo "== Go (cgo libsecp256k1, circl with assembly where available) =="
(cd go && go mod tidy && go build -o bench . && ./bench ../vectors) | tee "results/${tag}-go-${label}.json"

echo "== Go (circl without assembly: -tags purego) =="
(cd go && go build -tags purego -o bench_purego . && ./bench_purego ../vectors) | tee "results/${tag}-go-purego-${label}.json"
