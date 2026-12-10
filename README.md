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
| **Recorded Parity Corpus** | **244 / 244 (100.0%)** across branching, **real-time SSE execution event streaming** (`GET /api/v1/executions/{id}/stream` emitting `execution.started`, `node.started`, `node.finished`, `execution.finished` / `execution.error` with `Last-Event-ID` resume and strict secret redaction), **captured webhook inspector & deterministic replay** (`GET /api/v1/webhooks/captures`, `POST .../replay`, `n8n-rs webhooks list\|inspect\|replay --id <id> --dry-run\|--apply`), **pluggable external secrets & zero-downtime envelope key rotation** (`{{$secrets.vault.*}}` pure-Rust HashiCorp Vault KV v2 HTTP client, `{{$secrets.aws.*}}` pure-Rust AWS Secrets Manager SigV4 client, `{{$secrets.env.*}}`, TTL caching, strict redaction, `n8n-rs secrets rotate --old-key-env OLD --new-key-env NEW` & `POST /api/v1/secrets/rotate` single-transaction rotation with crash-safe rollback), **production DST-aware 5/6-field cron schedule trigger engine** (`schedule.rs`, named days/months, `@hourly`/`@daily`/`@weekly`/`@monthly`, spring-forward gap adjustment, fall-back zero-double-fire, bounded misfire recovery policies `skip` / `run-once` / `catch-up`, `n8n-rs schedule next` & `POST /api/v1/schedules/next`), **n8n Public REST API v1 drop-in control plane** (`X-N8N-API-KEY` constant-time auth + tenant/scope RBAC + opaque `limit`/`cursor`/`nextCursor` pagination across `/workflows`, `/executions`, `/credentials`, `/tags`, `/audit`), **per-node Circuit Breaker & Concurrency Bulkhead**, **idempotent SQLite Dead-Letter Queue**, **15–20 node SaaS automation suites**, step-through debugger & profiler, multi-provider constant-time webhook verifiers (Linear, Shopify, Slack v0, Twilio, RFC 8032 Ed25519, Stripe, GitHub), automatic OAuth2 `refresh_token` rotation on `401`, bidirectional `yaml`/`toml`/hardened `xml`, SQLite FTS5 search, immutable workflow versioning/diff/rollback, multi-tenant isolation & RBAC, webhook `Idempotency-Key` dedup, Handlebars/GFM Markdown, SQL-mode `merge`/`filter`, persistent `dedupe`, durable SQLite transactional queue, ZLIB/DEFLATE/GZIP/ZIP, SSE streaming AI Agents, `429` rate limiting, RSS/Atom, OOXML `.xlsx`, `dateTime`, JMESPath, `awsS3` SigV4, `stripe`, `github`, `slack`, `redis` RESP2/RESP3, RAG/VectorStore, sandboxed JS Code node, `postgres`/`sqlite`, Prometheus `/metrics`, and bounded `ExecutionQueue` — see [PARITY.md](./PARITY.md) |
| **Live PostgreSQL 16 Docker Oracle** | **PASS** against ephemeral `postgres:16-alpine` (`N8N_RS_LIVE_ORACLE=1` / `--live-oracle`, RAII Drop cleanup with 0 leftover containers): proves parameterized `$1, $2` & `:param` ETL, batch `INSERT ... ON CONFLICT DO UPDATE` UPSERT, multi-table `INNER JOIN` + `GROUP BY` ETL, `errorTrigger` dead-letter routing, SQLi immunity, atomic transaction rollback on constraint error, exact `RETURNING *` parity vs embedded SQLite, credential zero-leak, full live multi-integration pipeline (`Webhook -> Stripe -> PG16 -> Redis RESP3 -> AWS S3 SigV4 -> AI Agent -> Slack`), Pass 7 persistent SQLite DLQ recovery, Pass 8 multi-tenant isolation + webhook `Idempotency-Key` dedup + durable queue commit, Pass 9 Shopify HMAC -> YAML/TOML -> PG16 UPSERT `RETURNING *` -> FTS5 search zero-leak -> debugger & profiler, Pass 10 Public REST API v1 + Circuit Breaker/Bulkhead + idempotent DLQ replay (single PG16 row), and **Pass 11 external secrets -> zero-downtime atomic key rotation (`POST /api/v1/secrets/rotate`) -> redacted webhook capture -> live PG16 UPSERT -> SSE execution stream (`Last-Event-ID` resume, zero secret leak) -> updated workflow webhook replay into live PG16** |
| **Unit + Integration + Proptest Suite** | **155 / 155 passed** (including `PROPTEST_CASES=1000` fuzzing + live PG16 Docker oracle), covering **real-time SSE execution streaming & `Last-Event-ID` resume & redaction**, **captured webhook redaction & `--dry-run`/`--apply` replay**, **live mock Vault KV v2 & AWS Secrets Manager SigV4 TTL caching & redaction**, **atomic multi-tenant `secrets rotate` & wrong-key rollback**, **5/6-field DST-aware cron parser (`America/New_York`, `Europe/Paris`, `Australia/Sydney`, leap years) & misfire policy conservation fuzzing**, live `n8n-rs webhooks` / `secrets rotate` / `schedule next` / `debug` / `profile` / `executions search` / `workflow` / `dlq` / `serve` CLI binary tests, Public REST API v1 CRUD/pagination/auth/scopes/tags/retry/audit, Circuit Breaker & Bulkhead RAII conservation, idempotent SQLite DLQ, Linear/Shopify/Slack-v0/Twilio/Ed25519 webhooks, OAuth2 401 refresh, YAML/TOML/XML fuzzing, SQLite FTS5 search, workflow versioning/diff/rollback, multi-tenant RBAC, `Idempotency-Key`, Ed25519/AES-256-GCM/PBKDF2, Handlebars/GFM Markdown, durable queue invariants, SSE AI Agents, `429` rate limiter, RSS/Atom XXE, OOXML `.xlsx`, JMESPath, AWS SigV4, Redis RESP2/RESP3, JS Code sandbox, RAG/VectorStore, SSRF, SQLi, JWT, and `ExecutionQueue` |
| **Safety & Guardrails** | `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()` in `n8n_rs-core`, deterministic `BTreeMap`/`BTreeSet` outputs, **strict zero-leak redaction across SSE execution frames, captured webhook envelopes (auth/cookie/API-key/signature headers & query params), resolved external secrets (`$secrets.*`, Vault tokens, AWS signing keys), debugger snapshots, FTS5 index, DLQ, and audit reports**, **single-transaction atomic SQLite key rotation with read-back verification and automatic `ROLLBACK` on wrong key**, **bounded cron misfire catch-up cap & DST fall-back zero-double-fire guarantees**, constant-time `X-N8N-API-KEY` verification + fine-grained scope allowlists + opaque cursor validation (`400` on malformed cursors), per-node Circuit Breaker & RAII Bulkhead caps, atomic SQLite DLQ idempotent replay claim, constant-time Linear/Shopify/Slack-v0/Twilio/Ed25519/Stripe/GitHub webhook verification + replay-window rejection, YAML/TOML/XML XXE/alias-bomb/depth/size caps, tenant-derived AES-256-GCM subkeys + strict RBAC (`401`/`403`/`404`), webhook `Idempotency-Key` 256-byte cap & `409` guard, RFC 8032 Ed25519 `S < L` check, PBKDF2 1M-iteration cap, Handlebars/Markdown XSS guards, SQL-mode `stmt.readonly()`, `429` rate limiting, 16 MiB decompression-bomb cap, SSRF guard + HTTP response byte cap, `413` upload cap, Code sandbox guards, plus `max_steps` / `max_node_runs` / `max_items` / `max_value_nodes` / `max_subworkflow_depth` / cycle guards |
| **10,000-Item ETL Throughput** (`Set+Expr → Filter → Sort → Limit → Aggregate`) | **454.10 ms** (**22,021 items/sec**, 500 top orders verified) |
| **100,000-Item ETL Throughput** (`Set+Expr → Filter → Sort → Limit → Aggregate`) | **4,370.79 ms** (**22,879 items/sec**, 500 top orders verified) |
| **Full 244-Fixture Parity Suite** (incl. SSE execution stream & `Last-Event-ID` resume, webhook capture & replay, Vault KV v2 & AWS Secrets Manager SigV4 + atomic key rotation, DST-aware 5/6-field cron & misfire recovery, Public REST API v1 CRUD/pagination/audit, circuit breaker/bulkhead/idempotent DLQ, 15–20 node SaaS automation suites, debugger/profiler, Linear/Shopify/Slack-v0/Twilio/Ed25519 webhooks, OAuth2 401 auto-refresh, YAML/TOML/XML, SQLite FTS5 search, multi-tenant RBAC, workflow versioning/diff/rollback, `Idempotency-Key`, Ed25519/AES-256-GCM/PBKDF2, Handlebars/GFM Markdown, SQL merge/filter, persistent `dedupe`, durable queue, SSE AI Agent, `429` rate-limiter, RSS/Atom, OOXML `.xlsx`, S3 SigV4, Redis RESP2/RESP3, Stripe/GitHub/Slack, Prometheus `/metrics`, Cron & ExecutionQueue) | **10 iterations in 93,687.65 ms** (**9,368.77 ms / iteration**; ~3,037.70 ms / iteration unloaded) |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/n8n_rs-parity`) and **property-based stability tests** (`proptest`):

- **Oracle:** Upstream n8n workflow JSON execution oracle comparing item-by-item output JSON, branching paths, expression resolution (`={{ $json... }}`), sandboxed JS Code outputs, encrypted credential wire delivery + log redaction, and live webhook server responses + SQLite persistence
- **Modes:**
  - `cargo run -p n8n_rs-parity -- verify` — runs the Rust engine against all 244 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p n8n_rs-parity -- verify --live-oracle` — runs all 244 fixtures plus a live ephemeral PostgreSQL 16 (`postgres:16-alpine`) Docker wire-protocol differential oracle (CRUD `RETURNING *`, batch `UPSERT`, multi-table `JOIN` ETL, `errorTrigger` dead-letter routing, end-to-end `Webhook -> Stripe -> PG16 -> Redis RESP3 -> S3 SigV4 -> AI Agent -> Slack` pipeline, multi-workflow persistent SQLite DLQ recovery, multi-tenant isolation + webhook `Idempotency-Key` dedup, Pass 9 Shopify HMAC -> YAML/TOML -> PG16 -> FTS5 search -> debugger/profiler, Pass 10 Public REST API v1 + Circuit Breaker/Bulkhead + idempotent DLQ replay, and Pass 11 external secrets + zero-downtime key rotation + SSE execution stream + redacted webhook replay, with automatic RAII container cleanup).
  - `N8N_RS_LIVE_ORACLE=1 cargo test -p n8n_rs-core --test postgres_live_oracle` — runs the full live PostgreSQL 16 Docker integration test suite (parameterized ETL, batch UPSERT, multi-table JOIN ETL, `errorTrigger` DLQ, persistent DLQ replay recovery, multi-tenant isolation + webhook `Idempotency-Key` + durable queue commit, Pass 9 Shopify HMAC -> YAML/TOML -> PG16 -> FTS5 search + debugger/profiler, Pass 10 Public REST API v1 + Circuit Breaker/Bulkhead + idempotent DLQ replay, Pass 11 external secrets + atomic key rotation + SSE stream/resume + webhook replay, SQLi immunity, transaction rollback, `RETURNING *` parity, credential zero-leak).
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit/integration tests, `proptest` fuzzing, parity harness, release build).
  - `./scripts/bench.sh` — reproducible latency and throughput benchmark on the 10k-item and 100k-item ETL workflows plus the full 244-fixture parity corpus.

### Parity Matrix Targets

- [x] n8n workflow JSON schema parsing, validation & **immutable workflow versioning/diff/rollback** (`nodes`, `connections`, `settings`, `pinData`, `staticData`, disabled passthrough, SQLite WAL revisions + audit trail, breaking trigger/webhook/credential diff flags, `n8n-rs workflow save|history|diff|rollback|audit`)
- [x] **66+ Built-in Core, AI/RAG, Event/Queue, Format & Cloud/SaaS Integration Nodes** (78 node type aliases): `manualTrigger`, `webhook` (JSON + `multipart/form-data` binary uploads + **`Idempotency-Key` TTL deduplication & `409` mismatch guard** + per-webhook token-bucket `429` rate limiting + strict `413` cap + **Linear, Shopify, Slack v0, Twilio, Ed25519 & Stripe signature/replay guards**), `webhookVerify` / `linear` / `shopify` / `twilio`, `scheduleTrigger` (5-field cron matcher + live scheduler), `executeWorkflowTrigger`, `errorTrigger`, `respondToWebhook` (JSON, text, `noData`, `redirect`, raw `binary` downloads + custom status & headers), **`yaml` / `toml` / hardened `xml`** (bidirectional parse+serialize with 2 MiB/64-depth caps, XXE/alias-bomb/duplicate-key rejection), **`amqp` / `queuePublish` / `queueConsume` / `queueAck` / `queueNack`** (durable SQLite WAL transactional queue with visibility timeouts, receipt handles, and automatic DLQ routing after `maxDeliveries`), **`dedupe`** (persistent cross-execution SQLite deduplication window with TTL), **`template`** (`handlebars`/`mustache`/`htmlTemplate` with strict HTML escaping, `{{{raw}}}`, loops, conditionals, helpers, partials), **`crypto`** (SHA-256/384/512, MD5, HMAC-SHA1/256/384/512, **PBKDF2-HMAC-SHA256/512**, **pure-Rust RFC 8032 Ed25519 keypair/sign/verify**, **AES-256-GCM encrypt/decrypt with AAD**, Base64, CSPRNG), **`compression`** (GZIP, ZIP, **ZLIB**, **raw DEFLATE** + configurable levels & 16 MiB bomb guard), **`markdown`** (GFM tables, task lists, strikethrough, XSS link guard, HTML↔MD), **`merge`** (append, combine, chooseBranch, **`combineBySql` read-only SQL JOINs**), **`filter`** (conditions + **SQL `whereClause` mode** & dual output), `rssFeedRead`, `spreadsheetFile` / `extractFromFile` (`.xlsx`/CSV/JSON/NDJSON), `dateTime` (`businessDays` + holidays, `roundToDate`, IANA timezones), `splitInBatches` / `loopOverItems` v3, `awsS3` (SigV4), `stripe`, `github`, `slack` (Block Kit + v0 webhook verify), `redis` (RESP2/RESP3), `@n8n/n8n-nodes-langchain.agent` / `chainLlm` (SSE streaming + multi-turn tools), `textSplitterRecursiveCharacterTextSplitter`, `embeddingsOpenAi`, `vectorStoreInMemory`, `code` / `function` / `functionItem`, `executeWorkflow`, `set` / `editFields`, `if`, `switch`, `sort`, `limit`, `removeDuplicates`, `splitOut`, `aggregate`, `summarize`, `renameKeys`, `itemLists`, `compareDatasets`, `httpRequest` (**with automatic OAuth2 `refresh_token` rotation on `401 Unauthorized` & encrypted SQLite persistence**), `graphql`, `postgres` / `sqlite`, `convertToFile`, `moveBinaryData`, `emailSend`, `jwt`, `html`, `wait`, `noOp`, `stopAndError`
- [x] Expression evaluator & **JMESPath** parity (`$jmespath(data, query)` with filtering, projections, flatten `[]`, pipes `|`, `length`/`sort`/`sort_by`/`keys`/`values`/`join`/`contains`/`max`/`min`/`sum`/`avg`/`map`, `$input.all()`/`first()`/`last()`/`item.json`, `$('Name').first()`/`all()`/`item`/`itemMatching`/`isExecuted`, `$itemIndex`, `$runIndex`, `$items()`, `$node["Name"].json`, `$env`, `$vars`, `$execution`, `$workflow`, `$binary`, Luxon-style `$now`/`$today` `.plus()`/`.minus()`/`.toFormat()`/`.toISO()`, `.isEmpty()`, `.parseJson()`, `.toJsonString()`, template interpolation, operators, string/array/Math/Object methods)
- [x] SQLite execution history, **immutable workflow revisions & audit log**, **webhook `Idempotency-Key` store**, **persistent Dead-Letter Queue (DLQ)** (`workflows`, `workflow_revisions`, `workflow_audit_log`, `webhook_idempotency`, `executions`, `credentials`, `dead_letter_queue`, `dedupe_window`, `durable_queue_messages`), bounded worker-pool **`ExecutionQueue`**, and **tenant-keyed AES-256-GCM encrypted credentials** (`N8N_ENCRYPTION_KEY`) with atomic cross-tenant key rotation (`n8n-rs credentials rotate-key`) & zero-leak secret scrubbing
- [x] Live **n8n Public REST API v1 control plane** & **multi-tenant RBAC** HTTP webhook, **`Idempotency-Key` deduplication**, per-webhook token-bucket rate limiter (`429` + `Retry-After`), `multipart/form-data` binary upload (`413` byte cap), Wait resume-webhook (`/webhook-waiting/:token`), Cron scheduler, full Public REST API v1 (`X-N8N-API-KEY` constant-time auth, cursor pagination `limit`/`cursor`/`nextCursor`, `GET/POST /api/v1/workflows`, `GET/PUT/DELETE /api/v1/workflows/{id}`, `POST .../activate|deactivate`, `GET/PUT .../tags`, `GET /api/v1/executions`, `GET/DELETE /api/v1/executions/{id}`, `POST .../retry`, `GET/POST/DELETE /api/v1/credentials`, `GET/POST/PUT/DELETE /api/v1/tags`, `POST /api/v1/audit`, `/history`, `/diff`, `/rollback`, `/schedules`, `/resilience`, `/dlq`, idempotent `/dlq/{id}/replay`) & **Prometheus observability** server (`n8n-rs serve`): strict cross-tenant isolation (`viewer`/`executor`/`editor`/`admin` roles + fine-grained scopes), auto-registers webhook routes with `basicAuth`/`headerAuth`/`hmacAuth`, deterministic & background Cron runner, honors `respondToWebhook` status/headers/body/binary, exposes `/healthz`, `/readyz`, `/metrics`
- [x] Node error routing (`continueOnFail` / `onError`: `stopWorkflow`, `continueRegularOutput`, `continueErrorOutput`), retry/backoff execution (`retryOnFail`, `maxTries`, `waitBetweenTries`), **per-node Circuit Breaker (`Closed -> Open -> HalfOpen -> Closed`), bounded Concurrency Bulkhead, idempotent SQLite DLQ replay & purge (`n8n-rs dlq list|inspect|replay|purge`)**, and dedicated `errorWorkflow` / `errorTrigger` dispatch
- [ ] Optional Node.js fallback bridge for long-tail third-party community nodes

See [PARITY.md](./PARITY.md) for the live auto-generated scoreboard.

## Workspace Layout

```text
n8n-rs/
├── crates/
│   ├── n8n_rs-core/     # Pure Rust engine, real-time SSE execution event bus (`event_stream.rs`), pluggable external secrets Vault KV v2 / AWS Secrets Manager SigV4 / env (`secrets.rs`), DST-aware 5/6-field cron & misfire engine (`schedule.rs`), n8n Public REST API v1 compatibility layer (`api_v1.rs`), per-node Circuit Breaker & Concurrency Bulkhead (`resilience.rs`), webhook capture/replay, workflow versioning/diff/rollback, multi-tenant RBAC & webhook Idempotency-Key, pure-Rust RFC 8032 Ed25519/AES-256-GCM/PBKDF2, Handlebars templating, GFM Markdown, SQL merge/filter, persistent SQLite dedupe, durable SQLite transactional queue, SSE AI Agent/RAG/VectorStore, rate limiter, idempotent SQLite DLQ, RSS/Atom, OOXML .xlsx, dateTime, JMESPath, AWS S3 SigV4, Stripe/GitHub/Slack/Redis RESP2/RESP3, Prometheus /metrics, real PG16 wire client, JS Code sandbox, 66+ nodes, unit, live PG16 oracle & proptest suites
│   ├── n8n_rs-cli/      # Drop-in CLI binary (`n8n-rs execute|debug|profile|executions|webhooks|secrets|schedule|validate|serve|credentials|dlq|workflow`) incl. `webhooks list|inspect|replay --id <id> --dry-run|--apply`, `secrets rotate --old-key-env OLD --new-key-env NEW`, `schedule next`, `debug --break --dump-state`, `profile --runs N --json`, `executions search`, `workflow save|history|diff|rollback|audit`, `dlq list|inspect|replay|purge`, `credentials rotate-key` + live integration tests
│   └── n8n_rs-parity/   # Differential oracle runner (incl. SSE execution streaming, webhook capture/replay, Vault KV v2 & AWS Secrets Manager SigV4 + atomic key rotation, DST/misfire cron schedules, Public REST API v1, circuit breaker/bulkhead/DLQ, 15-20 node SaaS suites, debugger/profiler, OAuth2 refresh, FTS5 search, multi-tenant, versioning, idempotency, SSE/RSS/HTTP/S3 SigV4/TCP RESP2/RESP3 Redis mocks & live PG16 Docker oracle), normalizers, PARITY.md generator, 10k/100k ETL benchmarks
├── parity/
│   ├── manifest.json          # Fixture registry, categories, tolerances (244 cases)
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

# Inspect, idempotently replay, and purge failed executions in the persistent SQLite Dead-Letter Queue (DLQ)
./target/release/n8n-rs dlq list --db n8n-rs.db --status pending
./target/release/n8n-rs dlq inspect <dlq-id> --db n8n-rs.db
./target/release/n8n-rs dlq replay <dlq-id> --db n8n-rs.db --from-failed-node --json
./target/release/n8n-rs dlq purge --db n8n-rs.db --status replayed --json

# Manage immutable workflow revisions, semantic breaking-change diffs, and rollbacks
./target/release/n8n-rs workflow save --db n8n-rs.db --file workflow.json --author alice --message "v1 release"
./target/release/n8n-rs workflow history <workflow-id> --db n8n-rs.db --json
./target/release/n8n-rs workflow diff <workflow-id> --db n8n-rs.db --from 1 --to 2 --json
./target/release/n8n-rs workflow rollback <workflow-id> --db n8n-rs.db --to 1 --reason "revert regression" --json

# Step-through workflow debugging (breakpoints, expression traces, branch decisions, strict secret redaction)
./target/release/n8n-rs debug workflow.json --break HighValue --dump-state --json

# Per-node p50/p95/max latency & item throughput profiler with flamegraph summary
./target/release/n8n-rs profile workflow.json --runs 25 --json

# Full-text search across secret-redacted execution history (SQLite FTS5)
./target/release/n8n-rs executions search "INV-2026" --db n8n-rs.db --json

# Inspect and deterministically replay captured historical webhooks against updated workflows
./target/release/n8n-rs webhooks list --db n8n-rs.db --json
./target/release/n8n-rs webhooks inspect <capture-id> --db n8n-rs.db --json
./target/release/n8n-rs webhooks replay --id <capture-id> --db n8n-rs.db --dry-run --json
./target/release/n8n-rs webhooks replay --id <capture-id> --db n8n-rs.db --apply --json

# Zero-downtime atomic SQLite envelope key rotation from environment variables (crash-safe rollback on wrong key)
./target/release/n8n-rs secrets rotate --db n8n-rs.db --old-key-env N8N_OLD_KEY --new-key-env N8N_NEW_KEY --json

# DST-aware 5/6-field cron schedule preview & misfire policy calculator
./target/release/n8n-rs schedule next "30 1 * * *" --tz America/New_York --count 5 --misfire-policy catch-up --last-run 2026-10-29T00:00:00Z --max-catch-up 3 --json
```

## License

[MIT](./LICENSE)
