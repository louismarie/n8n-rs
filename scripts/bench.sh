#!/usr/bin/env bash
set -euo pipefail

cargo build --locked --release -p n8n_rs-cli -p n8n_rs-parity
BIN="${CARGO_TARGET_DIR:-target}/release/n8n-rs"

echo "==> Benchmarking $BIN on parity fixtures"
"$BIN" --version
"${CARGO_TARGET_DIR:-target}/release/n8n_rs-parity" bench
