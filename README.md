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
| **Recorded Parity Corpus** | **122 / 122 (100.0%)** across branching, **SSE streaming AI Agents** (`@n8n/n8n-nodes-langchain.agent` with `stream: true`, `text/event-stream` `delta.content` + incremental `delta.tool_calls` + `data: [DONE]` assembly & token/byte caps), **per-webhook token-bucket rate limiting** (`429 Too Many Requests` + `Retry-After` header + isolated per-route buckets), **persistent SQLite Dead-Letter Queue (DLQ)** with strict secret redaction & HTTP/CLI replay (`GET /api/v1/dlq`, `POST /api/v1/dlq/:id/replay`, `n8n-rs dlq list/show/replay`), **RSS 2.0 & Atom 1.0 feed reader** (`n8n-nodes-base.rssFeedRead` with live HTTP & inline XML, CDATA, namespaces, RFC 2822/ISO-8601 dates, enclosures, XXE/malformed-XML & SSRF guards), **pure-Rust OOXML `.xlsx` spreadsheet engine** (`n8n-nodes-base.spreadsheetFile` multi-sheet read/write, `sharedStrings`, numeric/boolean/Excel-serial-date cells, formula-injection-safe export, 16 MiB zip-bomb cap alongside CSV/JSON/NDJSON), **enhanced `dateTime`** (`businessDays` + holidays, `roundToDate`/`startOf`/`endOf` period incl. leap years, IANA timezones, multi-unit diffs), **`splitInBatches` / `loopOverItems` v3**, **`respondToWebhook` binary/custom-header/status/redirect responses**, full n8n expression context & JMESPath (`$jmespath`, `$input`, `$('NodeName')`, `$runIndex`, Luxon `$now`/`$today`), top production wire-protocol integrations (**`awsS3`** SigV4, **`stripe`** replay-window, **`github`**, **`slack`** Block Kit, **`redis`** RESP2/RESP3), RAG/VectorStore, sandboxed JS Code node, sub-workflows, `errorTrigger`/`errorWorkflow`, HTTP retry/backoff + `multipart/form-data`, `graphql`, `wait` resume-webhook, real wire-protocol `postgres`/`sqlite`, compression, Markdown/HTML/XML, SMTP mock sink, JWT, SSRF guard, AES-256-GCM key rotation, Prometheus `/metrics` + `/readyz` + `/healthz`, Cron scheduler, and bounded `ExecutionQueue` — see [PARITY.md](./PARITY.md) |
| **Live PostgreSQL 16 Docker Oracle** | **PASS** against ephemeral `postgres:16-alpine` (`N8N_RS_LIVE_ORACLE=1` / `--live-oracle`, RAII Drop cleanup with 0 leftover containers): proves parameterized `$1, $2` & `:param` ETL, batch `INSERT ... ON CONFLICT DO UPDATE` UPSERT, multi-table `INNER JOIN` + `GROUP BY` ETL, `errorTrigger` dead-letter routing, SQLi immunity, atomic transaction rollback on constraint error, exact `RETURNING *` parity vs embedded SQLite, credential zero-leak, full live multi-integration pipeline (`Webhook -> Stripe verify -> PG16 UPSERT -> Redis RESP3 cache -> AWS S3 SigV4 archive -> AI Agent summary -> Slack Block Kit notify`), and **Pass 7 multi-workflow persistent SQLite DLQ recovery against live PG16** (FK failure -> redacted DLQ capture -> parent row provisioning -> `from_failed_node` DLQ replay commit) |
| **Unit + Integration + Proptest Suite** | **107 / 107 passed** (including `PROPTEST_CASES=1000` fuzzing), covering SSE streaming parser & token/byte caps, per-webhook token-bucket rate limiter (`429` + `Retry-After`), persistent SQLite DLQ capture/redaction/replay + live `n8n-rs dlq list/show/replay` CLI binary tests, RSS 2.0 & Atom 1.0 XML/XXE fuzzing, OOXML `.xlsx` multi-sheet round-trips/formula-injection sanitization/16 MiB zip-bomb guard/arbitrary-byte fuzzing, `dateTime` business-day & rounding invariants, `loopOverItems` v3, JMESPath fuzzing, AWS SigV4 official vectors, Stripe/GitHub/Slack/Redis RESP2/RESP3, expressions, adversarial JS Code scripts, multipart/form-data, cosine similarity, recursive UTF-8 text chunking, SSRF private/loopback/metadata IP ranges, CSV/GZIP/ZIP, SQLi, JWT, bounded `ExecutionQueue`, and live `n8n-rs serve` + `credentials rotate-key` |
| **Safety & Guardrails** | `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()` in `n8n_rs-core`, deterministic `BTreeMap`/`BTreeSet` outputs, SSE streaming token/byte caps, per-webhook token-bucket `429` rate limiting, strict DLQ secret redaction across headers/JSON/`rawBody`/errors, XML XXE/`<!ENTITY` rejection + 10 MiB / 128-depth caps, formula-injection-safe `.xlsx`/CSV export, hard 16 MiB `.xlsx`/ZIP/GZIP decompression-bomb cap & 1,024 ZIP entry cap, configurable SSRF guard + DNS/redirect re-validation + HTTP response byte cap, strict webhook upload cap (`413`), Stripe replay-window & constant-time HMAC/JWT/SigV4/auth verification, RESP2/RESP3 frame caps, AI Agent `maxIterations` guard, Code sandbox memory/instruction/prototype-pollution guards, credential secret zero-leak scrubbing, plus `max_steps` / `max_node_runs` / `max_items` / `max_value_nodes` / `max_subworkflow_depth` / cycle guards |
| **10,000-Item ETL Throughput** (`Set+Expr → Filter → Sort → Limit → Aggregate`) | **264.82 ms** (**37,762 items/sec**, 500 top orders verified) |
| **100,000-Item ETL Throughput** (`Set+Expr → Filter → Sort → Limit → Aggregate`) | **3,496.55 ms** (**28,600 items/sec**, 500 top orders verified) |
| **Full 122-Fixture Parity Suite** (incl. SSE AI Agent mocks, per-webhook 429 rate-limiter, DLQ capture & HTTP replay, live RSS/Atom mock, OOXML `.xlsx` & 16 MiB zip-bomb guard, binary webhook downloads, live AWS S3 SigV4 mock, live TCP RESP2/RESP3 Redis mock, Stripe/GitHub/Slack mocks, multipart `413` cap, Prometheus `/metrics`, SSRF redirect block, Wait resume-webhook, Cron ticks, ExecutionQueue & SQLite) | **10 iterations in 1,531.26 ms** (**153.13 ms / iteration**) |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/n8n_rs-parity`) and **property-based stability tests** (`proptest`):

- **Oracle:** Upstream n8n workflow JSON execution oracle comparing item-by-item output JSON, branching paths, expression resolution (`={{ $json... }}`), sandboxed JS Code outputs, encrypted credential wire delivery + log redaction, and live webhook server responses + SQLite persistence
- **Modes:**
  - `cargo run -p n8n_rs-parity -- verify` — runs the Rust engine against all 122 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p n8n_rs-parity -- verify --live-oracle` — runs all 122 fixtures plus a live ephemeral PostgreSQL 16 (`postgres:16-alpine`) Docker wire-protocol differential oracle (CRUD `RETURNING *`, batch `UPSERT`, multi-table `JOIN` ETL, `errorTrigger` dead-letter routing, end-to-end `Webhook -> Stripe -> PG16 -> Redis RESP3 -> S3 SigV4 -> AI Agent -> Slack` pipeline, and multi-workflow persistent SQLite DLQ recovery, with automatic RAII container cleanup).
  - `N8N_RS_LIVE_ORACLE=1 cargo test -p n8n_rs-core --test postgres_live_oracle` — runs the full live PostgreSQL 16 Docker integration test suite (parameterized ETL, batch UPSERT, multi-table JOIN ETL, `errorTrigger` DLQ, persistent DLQ replay recovery, SQLi immunity, transaction rollback, `RETURNING *` parity, credential zero-leak).
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit/integration tests, `proptest` fuzzing, parity harness, release build).
  - `./scripts/bench.sh` — reproducible latency and throughput benchmark on the 10k-item and 100k-item ETL workflows plus the full 122-fixture parity corpus.

### Parity Matrix Targets

- [x] n8n workflow JSON schema parsing & validation (`nodes`, `connections`, `settings`, `pinData`, `staticData`, disabled passthrough)
- [x] **50+ Built-in Core, AI/RAG, Format & Cloud/SaaS Integration Nodes** (63 node type aliases): `manualTrigger`, `webhook` (JSON + `multipart/form-data` binary uploads + per-webhook token-bucket `429` rate limiting + strict `413` cap + Stripe replay-window guard), `scheduleTrigger` (5-field cron matcher + live scheduler), `executeWorkflowTrigger`, `errorTrigger`, `respondToWebhook` (JSON, text, `noData`, `redirect`, raw `binary` downloads + custom status & headers), **`rssFeedRead`** (RSS 2.0 & Atom 1.0 XML with CDATA, namespaces, dates, enclosures, XXE & SSRF safety), **`spreadsheetFile`** / `extractFromFile` (pure-Rust multi-sheet OOXML `.xlsx` read/write with `sharedStrings`, typed numeric/boolean/date cells, formula-injection-safe export, 16 MiB zip-bomb cap + CSV/JSON/NDJSON), **`dateTime`** (ISO-8601 & RFC 2822 parsing, `businessDays` + holidays, `roundToDate`/`startOf`/`endOf` period, IANA timezones, multi-unit diffs), **`splitInBatches` / `loopOverItems` v3**, **`awsS3`** (SigV4), **`stripe`** (API + replay-window verifier), **`github`** (API + `X-Hub-Signature-256`), **`slack`** (API + Block Kit), **`redis`** (pure-Rust RESP2/RESP3 TCP client), **`@n8n/n8n-nodes-langchain.agent`** / `chainLlm` (OpenAI-compatible `/v1/chat/completions` multi-turn `tools`/`tool_calls` + **SSE `stream: true` live streaming assembly** with token/byte caps + structured JSON output), **`textSplitterRecursiveCharacterTextSplitter`**, **`embeddingsOpenAi`**, **`vectorStoreInMemory`**, `code` / `function` / `functionItem`, `executeWorkflow`, `set` / `editFields`, `if`, `switch`, `filter`, `sort`, `limit`, `removeDuplicates`, `splitOut`, `aggregate`, `summarize`, `renameKeys`, `itemLists`, `merge`, `compareDatasets`, `httpRequest`, `graphql`, `postgres` / `sqlite`, `convertToFile`, `moveBinaryData`, `compression`, `markdown`, `emailSend`, `jwt`, `crypto`, `html`, `xml`, `wait`, `noOp`, `stopAndError`
- [x] Expression evaluator & **JMESPath** parity (`$jmespath(data, query)` with filtering, projections, flatten `[]`, pipes `|`, `length`/`sort`/`sort_by`/`keys`/`values`/`join`/`contains`/`max`/`min`/`sum`/`avg`/`map`, `$input.all()`/`first()`/`last()`/`item.json`, `$('Name').first()`/`all()`/`item`/`itemMatching`/`isExecuted`, `$itemIndex`, `$runIndex`, `$items()`, `$node["Name"].json`, `$env`, `$vars`, `$execution`, `$workflow`, `$binary`, Luxon-style `$now`/`$today` `.plus()`/`.minus()`/`.toFormat()`/`.toISO()`, `.isEmpty()`, `.parseJson()`, `.toJsonString()`, template interpolation, operators, string/array/Math/Object methods)
- [x] SQLite execution history & **persistent Dead-Letter Queue (DLQ)** (`workflows`, `executions`, `credentials`, `dead_letter_queue` with strict secret redaction & `n8n-rs dlq list/show/replay` + HTTP replay), bounded worker-pool **`ExecutionQueue`** (`queued` -> `running` -> `success` | `error` | `canceled`, retry from failed node), and **AES-256-GCM encrypted credentials** (`N8N_ENCRYPTION_KEY`) with atomic key rotation (`n8n-rs credentials rotate-key`) & zero-leak secret scrubbing across errors, traces, SQLite rows, DLQ snapshots, and `/metrics`
- [x] Live HTTP webhook, **per-webhook token-bucket rate limiter (`429` + `Retry-After`)**, **`multipart/form-data` binary upload** (populating `item.binary` + `413` byte cap), Wait resume-webhook (`/webhook-waiting/:token`), Cron scheduler, REST API (incl. `/api/v1/dlq` & `/api/v1/dlq/:id/replay`) & **Prometheus observability** server (`n8n-rs serve`): auto-registers webhook routes with `basicAuth`/`headerAuth`/`hmacAuth` (GitHub & Stripe-style constant-time HMAC-SHA256), deterministic & background Cron runner, honors `respondToWebhook` status/headers/body/binary, persists executions & DLQ to SQLite, exposes **`/healthz`**, **`/readyz`**, **`/metrics`**, `/api/v1/workflows`, `/api/v1/executions`, `/api/v1/schedules`, `/api/v1/dlq`
- [x] Node error routing (`continueOnFail` / `onError`: `stopWorkflow`, `continueRegularOutput`, `continueErrorOutput`), retry/backoff execution (`retryOnFail`, `maxTries`, `waitBetweenTries`), and dedicated `errorWorkflow` / `errorTrigger` dispatch
- [ ] Optional Node.js fallback bridge for long-tail third-party community nodes

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## Workspace Layout

```text
n8n-rs/
├── crates/
│   ├── n8n_rs-core/     # Pure Rust engine, SSE AI Agent/RAG/VectorStore, per-webhook token-bucket 429 rate limiter, persistent SQLite DLQ + redaction, RSS 2.0/Atom 1.0, pure-Rust OOXML .xlsx, enhanced dateTime, loopOverItems v3, binary respondToWebhook, JMESPath, AWS S3 SigV4, Stripe/GitHub/Slack/Redis RESP2/RESP3, Prometheus /metrics, real PostgreSQL wire client, sandboxed JS Code node, 50+ nodes, SSRF guard, ExecutionQueue, AES-256-GCM storage, unit, live PG16 oracle & proptest suites
│   ├── n8n_rs-cli/      # Drop-in CLI binary (`n8n-rs execute|validate|serve|credentials|dlq`) incl. `dlq list|show|replay`, `credentials rotate-key` + live integration tests
│   └── n8n_rs-parity/   # Differential oracle runner (incl. SSE/RSS/HTTP/S3 SigV4/TCP RESP2/RESP3 Redis mocks & live PG16 Docker oracle), normalizers, PARITY.md generator, 10k/100k ETL benchmarks
├── parity/
│   ├── manifest.json          # Fixture registry, categories, tolerances (122 cases)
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

# Inspect & replay failed executions from the persistent SQLite Dead-Letter Queue (DLQ)
./target/release/n8n-rs dlq list --db n8n-rs.db --status pending
./target/release/n8n-rs dlq replay <dlq-id> --db n8n-rs.db --from-failed-node --json
```

## License

[MIT](./LICENSE)
