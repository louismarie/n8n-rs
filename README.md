# n8n-rs

> **Independent clean-room Rust reimplementation targeting compatibility with n8n-io/n8n (TypeScript/Node.js).**
> Not affiliated with or endorsed by the upstream project or trademark holders.

High-throughput, self-hostable Rust workflow execution engine and live webhook server compatible with n8n JSON workflow graphs.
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
| **Recorded Parity Corpus** | **46 / 46 (100.0%)** across branching, expressions (`$env`/`$vars`/`$execution`/`$workflow`/`$binary`/Luxon `$now`/`$today`), transform, merge, ETL (`summarize`, `renameKeys`, `itemLists`), loops, sandboxed JS Code node, sub-workflows, `errorTrigger`/`errorWorkflow`, HTTP retry/backoff, SQL (`postgres`/`sqlite` parameterized queries), binary/gzip/PKZIP compression, Markdown/HTML/XML/CSV parsing, SMTP mock sink, JWT (`HS256`/`HS384`/`HS512`), AES-256-GCM credentials, HMAC-SHA256 webhook auth, and deterministic Cron scheduler — see [PARITY.md](./PARITY.md) |
| **Unit + Integration + Proptest Suite** | **64 / 64 passed** (~8.21 s), including property-based fuzzing of arbitrary expressions, JS Code scripts, CSV/GZIP/ZIP round-trips, corrupted archives, SQL injection payloads, Markdown/Postgres-URL inputs, 16 MiB zip/gzip decompression-bomb DoS guards, JWT algorithm pinning, and live `n8n-rs serve` CLI HTTP + SQLite integration |
| **Safety & Guardrails** | `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()` in `n8n_rs-core`, deterministic `BTreeMap`/`BTreeSet` outputs, constant-time HMAC/JWT/auth verification (`hmac::Mac::verify_slice` + `constant_time_eq`), hard 16 MiB decompression cap & 1,024 ZIP entry cap, plus `max_steps` / `max_node_runs` / `max_items` / `max_value_nodes` / `max_code_instructions` / `max_subworkflow_depth` execution guards |
| **10,000-Item ETL Throughput** (`Set+Expr → Filter → Sort → Limit → Aggregate`) | **374.69 ms** (**26,689 items/sec**, 500 top orders verified) |
| **100,000-Item ETL Throughput** (`Set+Expr → Filter → Sort → Limit → Aggregate`) | **3,076.99 ms** (**32,499 items/sec**, 500 top orders verified) |
| **Full 46-Fixture Parity Suite** (incl. live HTTP mock, retry backoff, live HMAC webhook server, Cron ticks & SQLite) | **10 iterations in 750.17 ms** (**75.02 ms / iteration**) |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/n8n_rs-parity`) and **property-based stability tests** (`proptest`):

- **Oracle:** Upstream n8n workflow JSON execution oracle comparing item-by-item output JSON, branching paths, expression resolution (`={{ $json... }}`), sandboxed JS Code outputs, encrypted credential wire delivery + log redaction, and live webhook server responses + SQLite persistence
- **Modes:**
  - `cargo run -p n8n_rs-parity -- verify` — runs the Rust engine against all 46 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p n8n_rs-parity -- verify --live-oracle` — runs both the upstream oracle and the Rust binary side-by-side and diffs outputs/side-effects directly.
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit/integration tests, `proptest` fuzzing, parity harness, release build).
  - `./scripts/bench.sh` — reproducible latency and throughput benchmark on the 10k-item and 100k-item ETL workflows plus the full 46-fixture parity corpus.

### Parity Matrix Targets

- [x] n8n workflow JSON schema parsing & validation (`nodes`, `connections`, `settings`, `pinData`, `staticData`, disabled passthrough)
- [x] **38+ Built-in Core Nodes** (44 node type aliases): `manualTrigger`, `webhook`, `scheduleTrigger` (5-field cron matcher + live scheduler), `executeWorkflowTrigger`, `errorTrigger`, `respondToWebhook`, `code` / `function` / `functionItem` (sandboxed JS `runOnceForAllItems` & `runOnceForEachItem` + hard instruction budget), `executeWorkflow` (sub-workflow invocation + recursion depth guard), `set` / `editFields` (v3 + legacy), `if` (v1/v2), `switch` (v1/v2/v3 + expression + fallback), `filter`, `sort`, `limit`, `removeDuplicates`, `splitOut`, `aggregate`, `summarize` (group-by aggregations), `renameKeys` (dot-path + regex), `itemLists`, `merge` (append/combine/chooseBranch), `compareDatasets` (4-way `inAOnly`/`same`/`different`/`inBOnly`), `splitInBatches`, `httpRequest` (retry/backoff on 429/5xx), `postgres` / `sqlite` (parameterized `$1`/named bindings, CRUD/upsert, URL parser), `convertToFile` (CSV/JSON/NDJSON/Text/Base64), `extractFromFile` / `spreadsheetFile`, `moveBinaryData`, `compression` (GZIP & PKZIP compress/decompress with 16 MiB bomb cap), `markdown` (Markdown <-> HTML), `emailSend` (SMTP mock sink), `jwt` (`HS256`/`HS384`/`HS512` sign/verify/decode + algorithm pinning + exp/nbf checks), `dateTime`, `crypto` (SHA-256/384/512, MD5, HMAC-SHA256, Base64), `html` (CSS selectors + table), `xml` (JSON <-> XML), `wait`, `noOp`, `stopAndError`
- [x] Expression evaluator parity (`={{ $json.field }}`, `$node["Name"].json`, `$('Name').item.json`, `$itemIndex`, `$items()`, `$env`, `$vars`, `$execution`, `$workflow`, `$binary`, Luxon-style `$now`/`$today` `.plus()`/`.minus()`/`.toFormat()`/`.toISO()`, `.isEmpty()`, `.parseJson()`, `.toJsonString()`, template interpolation, operators, string/array/Math/Object methods)
- [x] SQLite execution history persistence (`workflows`, `executions`, `credentials`) + **AES-256-GCM encrypted credentials** (`N8N_ENCRYPTION_KEY`) safely injected into `httpRequest`/SQL/JWT/Webhook auth and redacted (`[REDACTED]`) in logs
- [x] Live HTTP webhook, Cron scheduler & REST API server (`n8n-rs serve`): auto-registers webhook routes with `basicAuth`/`headerAuth`/`hmacAuth` (GitHub & Stripe-style constant-time HMAC-SHA256), deterministic & background Cron runner, honors `respondToWebhook` status/headers/body, persists executions to SQLite, exposes `/healthz`, `/api/v1/workflows`, `/api/v1/executions`, `/api/v1/schedules`
- [x] Node error routing (`continueOnFail` / `onError`: `stopWorkflow`, `continueRegularOutput`, `continueErrorOutput`), retry/backoff execution (`retryOnFail`, `maxTries`, `waitBetweenTries`), and dedicated `errorWorkflow` / `errorTrigger` dispatch
- [ ] Optional Node.js fallback bridge for long-tail third-party community nodes

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## Workspace Layout

```text
n8n-rs/
├── crates/
│   ├── n8n_rs-core/     # Pure Rust engine, sandboxed JS Code node, 38+ nodes, SQL/Binary/JWT/SMTP/Cron, SQLite + AES-256-GCM storage, live HTTP/HMAC webhook server, unit & proptest suites
│   ├── n8n_rs-cli/      # Drop-in CLI binary (`n8n-rs execute|validate|serve|credentials`) + live serve integration tests
│   └── n8n_rs-parity/   # Differential oracle runner, normalizers, PARITY.md generator, 10k/100k ETL benchmarks
├── parity/
│   ├── manifest.json          # Fixture registry, categories, tolerances (46 cases)
│   └── fixtures/              # Real inputs & golden oracle outputs
├── scripts/
│   ├── verify-parity.sh       # Complete verification gate (used by CI & agents)
│   └── bench.sh               # Release throughput (10k + 100k ETL) & parity harness benchmark
├── AGENTS.md                  # Rules & workflow for AI coding agents
├── PARITY.md                  # Auto-generated parity scoreboard
└── .github/workflows/
    ├── ci.yml                 # Automated CI & parity gate
    └── release.yml            # Multi-platform release binary builds & checksums
```

## Quickstart

```bash
cargo test --workspace
./scripts/verify-parity.sh
./scripts/bench.sh

# Validate or execute a workflow JSON file
./target/release/n8n-rs validate --file workflow.json
./target/release/n8n-rs execute --file workflow.json --input items.json --json

# Store an AES-256-GCM encrypted credential in SQLite
export N8N_ENCRYPTION_KEY="replace-with-strong-secret"
./target/release/n8n-rs credentials set \
  --db n8n-rs.db --id cred-1 --name "API Bearer" \
  --type httpBearerAuth --data '{"token":"my-api-token"}'

# Boot the live webhook & REST API server
./target/release/n8n-rs serve --workflows ./workflows --db n8n-rs.db --port 5678
```

## License

[MIT](./LICENSE)
