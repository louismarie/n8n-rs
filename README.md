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
| **Recorded Parity Corpus** | **101 / 101 (100.0%)** across branching, **full n8n expression context & JMESPath** (`$jmespath(data, query)` with filtering, projections, flatten `[]`, pipes `|`, `length`/`sort`/`sort_by`/`keys`/`values`/`join`/`contains`/`max`/`min`/`sum`/`avg`, `$input.all()`/`first()`/`last()`/`item.json`, `$('NodeName').first()`/`all()`/`item`/`itemMatching`, `$itemIndex`, `$runIndex`, `$env`/`$vars`/`$execution`/`$workflow`/`$binary`/Luxon `$now`/`$today`), **top production wire-protocol integration nodes** (**`awsS3`** with genuine `AWS4-HMAC-SHA256` SigV4 verified against official AWS specification vectors + live S3 CRUD & binary round-trip, **`stripe`** form-encoded REST API with `Idempotency-Key` + constant-time replay-window `t=<unix>,v1=<hmac>` webhook verifier, **`github`** Issues/PRs/Comments/Releases + `X-Hub-Signature-256` verifier, **`slack`** `chat.postMessage`/`chat.update`/`reactions.add` + Block Kit JSON builders, **`redis`** pure-Rust RESP2/RESP3 TCP client for `GET`/`SET EX`/`DEL`/`INCR`/`HSET`/`HGETALL`/`LPUSH`/`RPOP`/`PUBLISH`/`AUTH`), transform, merge, ETL (`summarize`, `renameKeys`, `itemLists`), loops, sandboxed JS Code node (`flatMap`/`reduce`/`some`/`every`/`find`/`Object.entries`/`Object.fromEntries` + prototype-pollution/OOM/regex-DoS defense), **AI Agent & RAG pipeline nodes** (`@n8n/n8n-nodes-langchain.agent`, `textSplitterRecursiveCharacterTextSplitter`, `embeddingsOpenAi`, `vectorStoreInMemory`), sub-workflows (`A -> B -> A` cycle guard), `errorTrigger`/`errorWorkflow` dead-letter routing, HTTP retry/backoff + **`multipart/form-data` binary uploads**, `graphql`, `wait` resume-webhook tokens, real wire-protocol `postgres`/`sqlite`, binary/gzip/PKZIP compression, Markdown/HTML/XML/CSV parsing, SMTP mock sink, JWT (`HS256`/`HS384`/`HS512`), SSRF guard + redirect-to-metadata block + HTTP response byte cap, AES-256-GCM key rotation + zero-leak guarantee, HMAC-SHA256 & **`multipart/form-data` binary webhook server** with strict `413` upload cap & Stripe replay-window guard, Prometheus **`/metrics` + `/readyz` + `/healthz`** observability, deterministic Cron scheduler, bounded worker-pool `ExecutionQueue` with failed-node retry, and an **end-to-end multi-integration workflow** (`Webhook -> Stripe verify -> Postgres -> Redis RESP3 -> S3 SigV4 -> AI Agent -> Slack -> RespondToWebhook`) — see [PARITY.md](./PARITY.md) |
| **Live PostgreSQL 16 Docker Oracle** | **PASS** against ephemeral `postgres:16-alpine` (`N8N_RS_LIVE_ORACLE=1` / `--live-oracle`, RAII Drop cleanup with 0 leftover containers): proves parameterized `$1, $2` & `:param` ETL, batch `INSERT ... ON CONFLICT DO UPDATE` UPSERT, multi-table `INNER JOIN` + `GROUP BY` ETL, `errorTrigger` dead-letter routing, SQLi immunity, atomic transaction rollback on constraint error, exact `RETURNING *` parity vs embedded SQLite, credential zero-leak, and a full live multi-integration pipeline (`Webhook -> Stripe verify -> PG16 UPSERT -> Redis RESP3 cache -> AWS S3 SigV4 archive -> AI Agent summary -> Slack Block Kit notify`) |
| **Unit + Integration + Proptest Suite** | **92 / 92 passed** (including `PROPTEST_CASES=1000` fuzzing), covering JMESPath arbitrary-query fuzzing, official AWS SigV4 specification vectors (`GET Object`, `PUT Object`, `GetBucket`, `IAM GetUser` key derivation) & sign/verify round-trips, Stripe replay-window tolerance & form-encoding determinism, GitHub `X-Hub-Signature-256`, Slack Block Kit builders, pure-Rust RESP2/RESP3 wire codec fuzzing & live TCP round-trips, arbitrary expressions, adversarial JS Code scripts (prototype pollution, giant string OOM, regex bombs), multipart/form-data boundaries & binary round-trips, cosine similarity vector math, recursive UTF-8 text chunking, SSRF private/loopback/metadata IP ranges, CSV/GZIP/ZIP round-trips, corrupted archives, SQL injection payloads, Markdown/Postgres-URL inputs, 16 MiB zip/gzip decompression-bomb DoS guards, JWT algorithm pinning, bounded worker-pool queue concurrency/cancel/retry, and live `n8n-rs serve` (`/healthz`, `/readyz`, `/metrics`, multipart `413` cap) + `credentials rotate-key` CLI HTTP/SQLite integration |
| **Safety & Guardrails** | `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()` in `n8n_rs-core`, deterministic `BTreeMap`/`BTreeSet` outputs, configurable SSRF guard (`127.0.0.0/8`, `::1`, RFC1918, `169.254.169.254` metadata, DNS/redirect re-validation) + hard HTTP response byte cap, strict webhook upload cap (`413 Payload Too Large`), Stripe replay-window timestamp enforcement & constant-time HMAC/JWT/SigV4/auth verification (`hmac::Mac::verify_slice` + `constant_time_eq`), hard RESP2/RESP3 frame size & nesting caps, AI Agent `maxIterations` infinite tool-loop guard, Code sandbox 1 MiB string / 4 MiB cumulative allocation cap & prototype-pollution immunity, hard 16 MiB decompression cap & 1,024 ZIP entry cap, credential secret zero-leak scrubbing across logs/errors/SQLite/`/metrics`, plus `max_steps` / `max_node_runs` / `max_items` / `max_value_nodes` / `max_code_instructions` / `max_subworkflow_depth` / `A -> B -> A` cycle guards |
| **10,000-Item ETL Throughput** (`Set+Expr → Filter → Sort → Limit → Aggregate`) | **425.90 ms** (**23,479 items/sec**, 500 top orders verified) |
| **100,000-Item ETL Throughput** (`Set+Expr → Filter → Sort → Limit → Aggregate`) | **6,279.18 ms** (**15,926 items/sec**, 500 top orders verified) |
| **Full 101-Fixture Parity Suite** (incl. live AWS S3 SigV4 mock, live TCP RESP2/RESP3 Redis mock, Stripe/GitHub/Slack/OpenAI mocks, live webhook server, multipart binary uploads & 413 cap, Prometheus `/metrics`, SSRF redirect block, Wait resume-webhook, Cron ticks, ExecutionQueue & SQLite) | **10 iterations in 2,622.91 ms** (**262.29 ms / iteration**) |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/n8n_rs-parity`) and **property-based stability tests** (`proptest`):

- **Oracle:** Upstream n8n workflow JSON execution oracle comparing item-by-item output JSON, branching paths, expression resolution (`={{ $json... }}`), sandboxed JS Code outputs, encrypted credential wire delivery + log redaction, and live webhook server responses + SQLite persistence
- **Modes:**
  - `cargo run -p n8n_rs-parity -- verify` — runs the Rust engine against all 101 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p n8n_rs-parity -- verify --live-oracle` — runs all 101 fixtures plus a live ephemeral PostgreSQL 16 (`postgres:16-alpine`) Docker wire-protocol differential oracle (CRUD `RETURNING *`, batch `UPSERT`, multi-table `JOIN` ETL, `errorTrigger` dead-letter routing, and end-to-end `Webhook -> Stripe -> PG16 -> Redis RESP3 -> S3 SigV4 -> AI Agent -> Slack` pipeline, with automatic RAII container cleanup).
  - `N8N_RS_LIVE_ORACLE=1 cargo test -p n8n_rs-core --test postgres_live_oracle` — runs the full live PostgreSQL 16 Docker integration test suite (parameterized ETL, batch UPSERT, multi-table JOIN ETL, `errorTrigger` DLQ, SQLi immunity, transaction rollback, `RETURNING *` parity, credential zero-leak).
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit/integration tests, `proptest` fuzzing, parity harness, release build).
  - `./scripts/bench.sh` — reproducible latency and throughput benchmark on the 10k-item and 100k-item ETL workflows plus the full 101-fixture parity corpus.

### Parity Matrix Targets

- [x] n8n workflow JSON schema parsing & validation (`nodes`, `connections`, `settings`, `pinData`, `staticData`, disabled passthrough)
- [x] **48+ Built-in Core, AI/RAG & Cloud/SaaS Integration Nodes** (60 node type aliases): `manualTrigger`, `webhook` (JSON + `multipart/form-data` binary uploads + strict `413` cap + Stripe replay-window guard), `scheduleTrigger` (5-field cron matcher + live scheduler), `executeWorkflowTrigger`, `errorTrigger`, `respondToWebhook`, **`awsS3`** (genuine `AWS4-HMAC-SHA256` SigV4 canonical request & signing key derivation, `PutObject`, `GetObject` lossless binary, `ListObjectsV2` XML, `DeleteObject`, `HeadObject`), **`stripe`** (`customers`, `charges`, `paymentIntents`, `invoices` with recursive bracket form-encoding & `Idempotency-Key` + `verifySignature` replay-window HMAC verifier), **`github`** (`issue`, `pullRequest`, `comment`, `release` + `X-Hub-Signature-256` verifier), **`slack`** (`chat.postMessage`, `chat.update`, `chat.delete`, `reactions.add`/`remove`, declarative Block Kit JSON builders), **`redis`** (pure-Rust RESP2/RESP3 TCP client supporting `HELLO 3`, `AUTH`, `SELECT`, `GET`, `SET EX`, `DEL`, `INCR`, `HSET`/`HGETALL`, `LPUSH`/`RPOP`, `PUBLISH`, `KEYS`, `PING`), **`@n8n/n8n-nodes-langchain.agent`** / `chainLlm` (OpenAI-compatible `/v1/chat/completions` multi-turn `tools`/`tool_calls` loop, `maxIterations` safety cap, structured JSON output), **`@n8n/n8n-nodes-langchain.textSplitterRecursiveCharacterTextSplitter`**, **`@n8n/n8n-nodes-langchain.embeddingsOpenAi`**, **`@n8n/n8n-nodes-langchain.vectorStoreInMemory`**, `code` / `function` / `functionItem`, `executeWorkflow` (recursion depth & `A -> B -> A` cycle guards), `set` / `editFields`, `if`, `switch`, `filter`, `sort`, `limit`, `removeDuplicates`, `splitOut`, `aggregate`, `summarize`, `renameKeys`, `itemLists`, `merge`, `compareDatasets`, `splitInBatches`, `httpRequest` (retry/backoff + `multipart/form-data` + SSRF guard & byte cap), `graphql`, `postgres` / `sqlite` (wire-protocol PG client + SQLite fallback), `convertToFile`, `extractFromFile` / `spreadsheetFile`, `moveBinaryData`, `compression` (GZIP & PKZIP with 16 MiB bomb cap), `markdown`, `emailSend`, `jwt`, `dateTime`, `crypto`, `html`, `xml`, `wait`, `noOp`, `stopAndError`
- [x] Expression evaluator & **JMESPath** parity (`$jmespath(data, query)` with filtering, projections, flatten `[]`, pipes `|`, `length`/`sort`/`sort_by`/`keys`/`values`/`join`/`contains`/`max`/`min`/`sum`/`avg`/`map`, `$input.all()`/`first()`/`last()`/`item.json`, `$('Name').first()`/`all()`/`item`/`itemMatching`/`isExecuted`, `$itemIndex`, `$runIndex`, `$items()`, `$node["Name"].json`, `$env`, `$vars`, `$execution`, `$workflow`, `$binary`, Luxon-style `$now`/`$today` `.plus()`/`.minus()`/`.toFormat()`/`.toISO()`, `.isEmpty()`, `.parseJson()`, `.toJsonString()`, template interpolation, operators, string/array/Math/Object methods)
- [x] SQLite execution history persistence (`workflows`, `executions`, `credentials`), bounded worker-pool **`ExecutionQueue`** (`queued` -> `running` -> `success` | `error` | `canceled`, retry from failed node), and **AES-256-GCM encrypted credentials** (`N8N_ENCRYPTION_KEY`) with atomic key rotation (`n8n-rs credentials rotate-key`) & zero-leak secret scrubbing across errors, traces, SQLite rows, and `/metrics`
- [x] Live HTTP webhook, **`multipart/form-data` binary upload** (populating `item.binary` + `413` byte cap), Wait resume-webhook (`/webhook-waiting/:token`), Cron scheduler, REST API & **Prometheus observability** server (`n8n-rs serve`): auto-registers webhook routes with `basicAuth`/`headerAuth`/`hmacAuth` (GitHub & Stripe-style constant-time HMAC-SHA256), deterministic & background Cron runner, honors `respondToWebhook` status/headers/body, persists executions to SQLite, exposes **`/healthz`**, **`/readyz`**, **`/metrics`** (Prometheus text exposition format), `/api/v1/workflows`, `/api/v1/executions`, `/api/v1/schedules`
- [x] Node error routing (`continueOnFail` / `onError`: `stopWorkflow`, `continueRegularOutput`, `continueErrorOutput`), retry/backoff execution (`retryOnFail`, `maxTries`, `waitBetweenTries`), and dedicated `errorWorkflow` / `errorTrigger` dispatch
- [ ] Optional Node.js fallback bridge for long-tail third-party community nodes

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## Workspace Layout

```text
n8n-rs/
├── crates/
│   ├── n8n_rs-core/     # Pure Rust engine, JMESPath & expression evaluator, AWS S3 SigV4, Stripe/GitHub/Slack/Redis RESP2/RESP3 nodes, AI Agent/RAG/VectorStore nodes, multipart binary HTTP/webhooks, Prometheus /metrics & /readyz, real PostgreSQL wire client, sandboxed JS Code node, 48+ nodes, SSRF guard, bounded ExecutionQueue, SQLite + AES-256-GCM storage, unit, live PG16 oracle & proptest suites
│   ├── n8n_rs-cli/      # Drop-in CLI binary (`n8n-rs execute|validate|serve|credentials`) incl. `credentials rotate-key` + live serve integration tests
│   └── n8n_rs-parity/   # Differential oracle runner (incl. live S3 SigV4, TCP RESP2/RESP3 Redis, HTTP mocks & live PG16 Docker oracle), normalizers, PARITY.md generator, 10k/100k ETL benchmarks
├── parity/
│   ├── manifest.json          # Fixture registry, categories, tolerances (101 cases)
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

# Store and rotate AES-256-GCM encrypted credentials in SQLite
export N8N_ENCRYPTION_KEY="replace-with-strong-secret"
./target/release/n8n-rs credentials set \
  --db n8n-rs.db --id cred-1 --name "API Bearer" \
  --type httpBearerAuth --data '{"token":"my-api-token"}'
./target/release/n8n-rs credentials rotate-key \
  --db n8n-rs.db --old-key "$N8N_ENCRYPTION_KEY" --new-key "new-strong-master-secret"

# Boot the live webhook & REST API server
./target/release/n8n-rs serve --workflows ./workflows --db n8n-rs.db --port 5678
```

## License

[MIT](./LICENSE)
