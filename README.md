# n8n-rs — n8n workflow automation engine in Rust

[![CI and parity checks](https://github.com/louismarie/n8n-rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/louismarie/n8n-rs/actions/workflows/ci.yml) · [CLI reference](REFERENCE.md) · [Compatibility report](PARITY.md) · [MIT license](LICENSE)

Run n8n workflow JSON locally with sample inputs. Inspect each node’s output, test branching logic and validate edits before deploying a workflow or starting the webhook server.

**Route 10,000 orders through three nodes in 72.97 ms** on a GitHub Actions runner. Median of nine runs with the release binary.

[![Order routing workflow benchmark. 100 items in 2.01 ms, 1,000 items in 7.56 ms, 10,000 items in 72.97 ms.](benchmarks/latency.svg)](benchmarks/samples.json)

## Route two sample orders

With stable Rust and Cargo installed, run these commands in a POSIX shell.

```sh
git clone https://github.com/louismarie/n8n-rs.git
cd n8n-rs
cargo build --locked --release --bin n8n-rs
./target/release/n8n-rs execute --file examples/orders.json --input examples/items.json --json
```

Inspect `node_outputs.IsVIP`. The order worth 250 goes to the VIP branch and the order worth 40 goes to the standard branch.

[Example inputs](examples/) · [More commands and examples](REFERENCE.md)

## Performance benchmark

A manual trigger feeds a Set node and an IF branch. The test checks the two equally sized output groups and their assigned tiers. All operations run locally.

| Input | Median | Min–max |
|:---|---:|---:|
| 100 items | 2.01 ms | 1.98–2.09 ms |
| 1,000 items | 7.56 ms | 7.36–7.84 ms |
| 10,000 items | 72.97 ms | 71.57–75.57 ms |

[GitHub Actions run](https://github.com/louismarie/n8n-rs/actions/runs/49000225563) · [Raw timings](benchmarks/samples.json) · [Benchmark script](scripts/benchmark.py) · [Source at measurement](https://github.com/louismarie/n8n-rs/tree/a1918d6f18020904175d2486912c0138a77635a3)

Measured on 2026-12-12 with AMD EPYC 9V74 80-Core Processor, Linux x86_64 and Rust 1.100.1. Each size gets one warm-up and nine timed processes. Elapsed time includes CLI startup, file I/O and output. Compilation, input generation and result checks happen outside the timer. Runner load and filesystem caching can affect results.

To repeat after building, use Python 3.9+ or [run the workflow](https://github.com/louismarie/n8n-rs/actions/workflows/benchmark.yml).

```sh
python3 scripts/benchmark.py
```

The script saves `samples.json` and `latency.svg` under `target/benchmark/`.

## Compatibility and limits

350 recorded cases exercise workflow graphs, expressions, node execution and recovery. Community nodes, external credentials and the n8n editor require separate checks.

[Browse test cases](parity/manifest.json) · [Read the results](PARITY.md) · [Verification script](scripts/verify-parity.sh)

This independent project has no affiliation with the upstream developers or trademark owners.
