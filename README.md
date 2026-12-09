# n8n-rs

> **Independent clean-room Rust reimplementation targeting compatibility with n8n-io/n8n (TypeScript/Node.js).**
> Not affiliated with or endorsed by the upstream project or trademark holders.

High-throughput Rust workflow execution engine compatible with n8n JSON workflow graphs.
**Why:** Node.js n8n workers use heavy RAM per execution and throttle on high-volume webhook/ETL workflows.

---

## Copy-Paste Prompt to Accelerate Development (Claude Code / Codex / Gemini CLI / Antigravity / Cursor)

Paste this prompt directly into your coding agent after cloning the repo to implement the next highest-impact feature and prove 100% parity automatically:

```text
Clone and work on https://github.com/louismarie/n8n-rs.

1. Read AGENTS.md, PARITY.md, and parity/manifest.json first.
2. Run `./scripts/verify-parity.sh` to see the current parity score, failing/unimplemented cases, and stability checks.
3. Pick the highest-priority unimplemented parity category from PARITY.md (or add real edge-case fixtures recorded from the upstream oracle: `n8n execute --file workflow.json`).
4. Implement the missing behavior in pure, idiomatic Rust inside `crates/n8n_rs-core` and wire it into `crates/n8n_rs-cli`:
   - Zero `unsafe` code, zero `.unwrap()`/`.expect()` in library code, deterministic outputs.
   - Add unit tests, proptest fuzz/property tests, and differential parity cases proving exact behavioral equivalence.
5. Run `./scripts/verify-parity.sh` (which runs `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, the differential parity harness, and updates `PARITY.md`).
6. Do not mark the task done until every gate passes with zero regressions. Open a PR with the before/after PARITY.md diff and benchmark numbers (`./scripts/bench.sh`).
```

---

## Current Parity & Benchmark Results

Verified locally via `./scripts/verify-parity.sh` and `./scripts/bench.sh`:

| Metric | Result |
|---|---|
| **Recorded Parity Corpus** | **16 / 16 (100.0%)** across branching, expressions, transform, merge, ETL, loops, workflow metadata, error handling, triggers, and live HTTP I/O — see [PARITY.md](./PARITY.md) |
| **Unit + Proptest Stability Suite** | **39 / 39 passed** (0.38 s), including property-based fuzzing of arbitrary expressions and arbitrary cyclic/diamond workflow graphs |
| **Safety & Guardrails** | `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()` in `n8n_rs-core`, deterministic `BTreeMap`/`BTreeSet` outputs, hard `max_steps` / `max_node_runs` / `max_items` / `max_value_nodes` execution guards |
| **10,000-Item ETL Throughput** (`Set+Expr → Filter → Sort → Limit → Aggregate`) | **262.14 ms** (**38,148 items/sec**, 500 top orders verified) |
| **Full 16-Fixture Parity Suite** (incl. live local TCP/HTTP mock server) | **25 iterations in 69.19 ms** (**2.77 ms / iteration**) |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/n8n_rs-parity`) and **property-based stability tests** (`proptest`):

- **Oracle:** Upstream n8n workflow JSON execution oracle comparing item-by-item output JSON, branching paths, expression resolution (`={{ $json... }}`), and recorded HTTP webhook side effects
- **Modes:**
  - `cargo run -p n8n_rs-parity -- verify` — runs the Rust engine against all recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p n8n_rs-parity -- verify --live-oracle` — runs both the upstream oracle and the Rust binary side-by-side and diffs outputs/side-effects directly.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit tests, `proptest` fuzzing, parity harness, release build).
  - `./scripts/bench.sh` — reproducible latency and throughput benchmark on the 10k-item ETL workflow and full parity corpus.

### Parity Matrix Targets

- [x] n8n workflow JSON schema parsing & validation (`nodes`, `connections`, `settings`, `pinData`, `staticData`, disabled passthrough)
- [x] DAG execution engine: multi-output branching, `IF` (v1/v2), `Switch` (v1/v2/v3 + expression mode + fallback), `Merge` (append/combine by field/position/multiplex/chooseBranch), `SplitInBatches` loop state machine, `Set` (v3 + legacy), `Filter`, `Aggregate`, `Limit`, `Sort`, `RemoveDuplicates`, `SplitOut`, `NoOp`, `StopAndError`, plus hard step/cycle/item/payload guards
- [x] Expression evaluator parity (`={{ $json.field }}`, `$node["Name"].json`, `$('Name').item.json`, `$itemIndex`, `$items()`, `$now`, template interpolation, operators, string/array/Math/Object methods)
- [x] HTTP Request & Webhook trigger node parity verified against live local TCP/HTTP recording sink
- [x] Node error routing (`continueOnFail` / `onError`: `stopWorkflow`, `continueRegularOutput`, `continueErrorOutput`)
- [ ] Retry/backoff execution (`retryOnFail`, `maxTries`, `waitBetweenTries`) & dedicated `errorWorkflow` dispatch
- [ ] Optional Node.js fallback bridge for long-tail third-party community nodes

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## Workspace Layout

```text
n8n-rs/
├── crates/
│   ├── n8n_rs-core/     # Pure Rust engine + unit tests + proptest fuzzing
│   ├── n8n_rs-cli/      # Drop-in CLI binary (`n8n-rs`)
│   └── n8n_rs-parity/   # Differential oracle runner, normalizers, PARITY.md generator
├── parity/
│   ├── manifest.json          # Fixture registry, categories, tolerances
│   └── fixtures/              # Real inputs & golden oracle outputs
├── scripts/
│   ├── verify-parity.sh       # Complete verification gate (used by CI & agents)
│   └── bench.sh               # Release throughput & parity harness benchmark
├── AGENTS.md                  # Rules & workflow for AI coding agents
├── PARITY.md                  # Auto-generated parity scoreboard
└── .github/workflows/ci.yml   # Automated CI gate
```

## Quickstart

```bash
cargo test --workspace
./scripts/verify-parity.sh
./scripts/bench.sh

# Validate or execute a workflow JSON file with the CLI
./target/release/n8n-rs validate --file workflow.json
./target/release/n8n-rs execute --file workflow.json --input items.json --json
```

## License

[MIT](./LICENSE)
