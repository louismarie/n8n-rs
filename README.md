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
| **Recorded Parity Corpus** | **315 / 315 (100.0%)** across branching, **lock-free optimistic-lease multi-worker distributed cluster queue** (`cluster.rs` — SQLite WAL & PostgreSQL 16 strictly lock-free conditional atomic `UPDATE ... WHERE status = 'queued' OR lease_expires_at < now RETURNING ...` with ZERO `SELECT ... FOR UPDATE` or advisory locks, periodic lease heartbeat renewal, automatic dead-worker lease-expiry takeover, fencing-token zombie rejection, idempotent completion, tenant-scoped `dedupe_key`, priority/delayed scheduling, backoff retry & exhausted-lease dead-letter reaper), **OpenTelemetry OTLP/JSON distributed tracing & W3C `traceparent`** (`telemetry.rs` — strict W3C Trace Context Level 1 propagation across incoming webhooks, outgoing HTTP/GraphQL calls, cluster workers, sub-workflows & error workflows, valid OTLP/JSON `resourceSpans` trees with parent-child links, node timings, status codes, SSRF-guarded HTTP collector flush, `GET /api/v1/traces/{trace_id}` with tenant isolation, and strict secret redaction), **deterministic chaos fault-injection harness & CLI** (`chaos.rs` & `n8n-rs chaos <workflow.json> --inject http_500\|http_429\|timeout\|corrupt_json --node <Name>` proving retry recovery, circuit-breaker tripping, error-workflow dispatch, and SQLite DLQ capture), **GraphQL client** (typed queries/mutations, variables, custom headers, OAuth2 `401` auto-refresh, API-key auth, automatic `errors[]` detection, `pageInfo.hasNextPage`/`endCursor` cursor pagination with `maxPages` & duplicate-cursor loop guard), **pure-Rust Protobuf v3 wire-format codec** (`protobuf.rs` — varint, 64-bit, length-delimited, 32-bit, nested messages, packed repeated fields, zig-zag `sint32`/`sint64`, unknown-field preservation, size/depth/field caps, JSON ↔ base64/hex/`$binary`), **multi-tenant execution metering, quota & rate-limit governance** (`metering.rs` — per-tenant monthly execution quota, RAII concurrent execution cap, per-minute webhook & API token-bucket burst limits returning `429 Too Many Requests` + `Retry-After`, SQLite-persisted auditable counters exposed via `GET /api/v1/usage` & Prometheus `GET /metrics`), **workflow static security & reliability OASIS SARIF 2.1.0 linter** (`lint.rs` & `n8n-rs lint <workflow.json> [--format json\|sarif]`), **real-time SSE execution event streaming** (`GET /api/v1/executions/{id}/stream`), **captured webhook inspector & deterministic replay**, **pluggable external secrets & zero-downtime envelope key rotation**, **DST-aware 5/6-field cron schedule trigger engine**, **n8n Public REST API v1 drop-in control plane**, **per-node Circuit Breaker & Concurrency Bulkhead**, **idempotent SQLite Dead-Letter Queue**, **15–20 node SaaS automation suites**, step-through debugger & profiler, multi-provider constant-time webhook verifiers (Linear, Shopify, Slack v0, Twilio, RFC 8032 Ed25519, Stripe, GitHub), automatic OAuth2 `refresh_token` rotation on `401`, bidirectional `yaml`/`toml`/hardened `xml`, SQLite FTS5 search, immutable workflow versioning/diff/rollback, multi-tenant isolation & RBAC, webhook `Idempotency-Key` dedup, Handlebars/GFM Markdown, SQL-mode `merge`/`filter`, persistent `dedupe`, durable SQLite transactional queue, ZLIB/DEFLATE/GZIP/ZIP, SSE streaming AI Agents, `429` rate limiting, RSS/Atom, OOXML `.xlsx`, `dateTime`, JMESPath, `awsS3` SigV4, `stripe`, `github`, `slack`, `redis` RESP2/RESP3, RAG/VectorStore, sandboxed JS Code node, `postgres`/`sqlite`, Prometheus `/metrics`, and bounded `ExecutionQueue` — see [PARITY.md](./PARITY.md) |
| **Live PostgreSQL 16 Docker Oracle** | **PASS** against ephemeral `postgres:16-alpine` (`N8N_RS_LIVE_ORACLE=1` / `--live-oracle`, RAII Drop cleanup with 0 leftover containers): proves parameterized `$1, $2` & `:param` ETL, batch `INSERT ... ON CONFLICT DO UPDATE` UPSERT, multi-table `INNER JOIN` + `GROUP BY` ETL, `errorTrigger` dead-letter routing, SQLi immunity, atomic transaction rollback on constraint error, exact `RETURNING *` parity vs embedded SQLite, credential zero-leak, full live multi-integration pipeline (`Webhook -> Stripe -> PG16 -> Redis RESP3 -> AWS S3 SigV4 -> AI Agent -> Slack`), Pass 7 persistent SQLite DLQ recovery, Pass 8 multi-tenant isolation + webhook `Idempotency-Key` dedup + durable queue commit, Pass 9 Shopify HMAC -> YAML/TOML -> PG16 UPSERT `RETURNING *` -> FTS5 search zero-leak -> debugger & profiler, Pass 10 Public REST API v1 + Circuit Breaker/Bulkhead + idempotent DLQ replay (single PG16 row), Pass 11 external secrets -> zero-downtime atomic key rotation (`POST /api/v1/secrets/rotate`) -> redacted webhook capture -> live PG16 UPSERT -> SSE execution stream (`Last-Event-ID` resume) -> webhook replay, Pass 12 loopback GraphQL cursor pagination + OAuth2 401 refresh -> pure-Rust Protobuf wire encode/decode -> metered PG16 UPSERT `RETURNING *` -> monthly quota `429` + `GET /api/v1/usage` + `GET /metrics` + SARIF 2.1.0 lint gate, and **Pass 13 lock-free optimistic-lease multi-worker cluster queue LIVE on PG16 (8 independent TCP worker connections competing over 32 jobs with ZERO double-execution, live heartbeat lease renewal blocking premature steal, >=4 dead-worker lease-expiry takeovers, zombie stale-lease fencing rejection, idempotent completion, retry backoff + exhausted-lease reaper, 32 W3C `traceparent` OTLP/JSON span trees with zero PG password leak, and chaos fault injection)** |
| **Unit + Integration + Proptest Suite** | **186 / 186 passed** (including `PROPTEST_CASES=1000` fuzzing + live PG16 Docker oracle), covering **lock-free cluster SQL invariants, 8-worker SQLite WAL & PG16 concurrent zero-double-execution, live heartbeat renewal, dead-worker takeover, zombie fencing & randomized cluster state-machine proptest**, **W3C `traceparent` arbitrary-string fuzzing, OTLP/JSON `resourceSpans` tree integrity & zero-leak secret redaction proptest**, **deterministic chaos fault-injection (`http_500`, `http_429`, `timeout`, `corrupt_json`) & `n8n-rs chaos` / `execute --otlp-out` CLI binary tests**, GraphQL cursor pagination / duplicate-cursor loop guard / OAuth2 401 auto-refresh / SSRF, pure-Rust Protobuf v3 wire round-trip / zig-zag / unknown-field preservation / arbitrary-byte DoS fuzzing, multi-tenant metering quotas, concurrency RAII conservation, `429` rate limits, restart durability & `GET /api/v1/usage`, SARIF 2.1.0 workflow security linter fuzzing & `n8n-rs lint` CLI binary tests, SSE execution streaming & redaction, captured webhook replay, Vault KV v2 & AWS Secrets Manager SigV4 + atomic `secrets rotate`, 5/6-field DST-aware cron & misfire conservation fuzzing, live CLI binary tests (`chaos`, `lint`, `webhooks`, `secrets`, `schedule`, `debug`, `profile`, `executions`, `workflow`, `dlq`, `serve`), Public REST API v1, Circuit Breaker & Bulkhead RAII conservation, idempotent SQLite DLQ, Linear/Shopify/Slack-v0/Twilio/Ed25519 webhooks, OAuth2 401 refresh, YAML/TOML/XML fuzzing, SQLite FTS5 search, workflow versioning/diff/rollback, multi-tenant RBAC, `Idempotency-Key`, Ed25519/AES-256-GCM/PBKDF2, Handlebars/GFM Markdown, durable queue invariants, SSE AI Agents, `429` rate limiter, RSS/Atom XXE, OOXML `.xlsx`, JMESPath, AWS SigV4, Redis RESP2/RESP3, JS Code sandbox, RAG/VectorStore, SSRF, SQLi, JWT, and `ExecutionQueue` |
| **Safety & Guardrails** | `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()` in `n8n_rs-core`, deterministic `BTreeMap`/`BTreeSet` outputs, **strictly lock-free conditional atomic SQLite/PG16 cluster writes (ZERO `SELECT ... FOR UPDATE`, `FOR SHARE`, `SKIP LOCKED`, or advisory locks) with `(worker_id, lease_token, lease_version, lease_expires_at)` fencing**, **W3C Trace Context strict lowercase-hex/non-zero/no-`ff` validation + SSRF-guarded OTLP HTTP export + zero-leak secret redaction across OTLP `resourceSpans`, Chaos reports, SARIF 2.1.0 lint reports, SSE execution frames, captured webhook envelopes, external secrets, debugger snapshots, FTS5 index, DLQ, and audit reports**, pure-Rust Protobuf v3 malformed-varint (>10-byte / 64-bit overflow), invalid wire-type, depth-cap (`maxDepth`), byte-cap (`maxBytes`), and field-count bomb guards, multi-tenant RAII concurrency guard, atomic monthly quota enforcement, and per-tenant token-bucket `429` isolation, single-transaction atomic SQLite key rotation with read-back verification and automatic `ROLLBACK` on wrong key, bounded cron misfire catch-up cap & DST fall-back zero-double-fire guarantees, constant-time `X-N8N-API-KEY` verification + fine-grained scope allowlists (`usage:read`, etc.) + opaque cursor validation, per-node Circuit Breaker & RAII Bulkhead caps, atomic SQLite DLQ idempotent replay claim, constant-time Linear/Shopify/Slack-v0/Twilio/Ed25519/Stripe/GitHub webhook verification + replay-window rejection, YAML/TOML/XML XXE/alias-bomb/depth/size caps, tenant-derived AES-256-GCM subkeys + strict RBAC (`401`/`403`/`404`), webhook `Idempotency-Key` 256-byte cap & `409` guard, RFC 8032 Ed25519 `S < L` check, PBKDF2 1M-iteration cap, Handlebars/Markdown XSS guards, SQL-mode `stmt.readonly()`, `429` rate limiting, 16 MiB decompression-bomb cap, SSRF guard + HTTP response byte cap, `413` upload cap, Code sandbox guards, plus `max_steps` / `max_node_runs` / `max_items` / `max_value_nodes` / `max_subworkflow_depth` / cycle guards |
| **10,000-Item ETL Throughput** (`Set+Expr → Filter → Sort → Limit → Aggregate`) | **400.12 ms** (**24,993 items/sec**, 500 top orders verified) |
| **100,000-Item ETL Throughput** (`Set+Expr → Filter → Sort → Limit → Aggregate`) | **5,662.46 ms** (**17,660 items/sec**, 500 top orders verified) |
| **Full 315-Fixture Parity Suite** (incl. lock-free multi-worker cluster queue & dead-worker takeover, OpenTelemetry OTLP/JSON & W3C `traceparent` tracing, chaos fault-injection experiments, GraphQL cursor pagination & OAuth2 refresh, pure-Rust Protobuf v3 wire codec, multi-tenant quotas/rate-limits + `/api/v1/usage` + Prometheus tenant metrics, SARIF 2.1.0 workflow security linter, SSE execution stream & `Last-Event-ID` resume, webhook capture & replay, Vault KV v2 & AWS Secrets Manager SigV4 + atomic key rotation, DST-aware 5/6-field cron & misfire recovery, Public REST API v1 CRUD/pagination/audit, circuit breaker/bulkhead/idempotent DLQ, 15–20 node SaaS automation suites, debugger/profiler, Linear/Shopify/Slack-v0/Twilio/Ed25519 webhooks, OAuth2 401 auto-refresh, YAML/TOML/XML, SQLite FTS5 search, multi-tenant RBAC, workflow versioning/diff/rollback, `Idempotency-Key`, Ed25519/AES-256-GCM/PBKDF2, Handlebars/GFM Markdown, SQL merge/filter, persistent `dedupe`, durable queue, SSE AI Agent, `429` rate-limiter, RSS/Atom, OOXML `.xlsx`, S3 SigV4, Redis RESP2/RESP3, Stripe/GitHub/Slack, Prometheus `/metrics`, Cron & ExecutionQueue) | **10 iterations in 72,997.68 ms** (**7,299.77 ms / iteration**) |

## Parity & Stability Verification Harness

Every feature in this repository is gated by a **differential parity harness** (`crates/n8n_rs-parity`) and **property-based stability tests** (`proptest`):

- **Oracle:** Upstream n8n workflow JSON execution oracle comparing item-by-item output JSON, branching paths, expression resolution (`={{ $json... }}`), sandboxed JS Code outputs, encrypted credential wire delivery + log redaction, and live webhook server responses + SQLite persistence
- **Modes:**
  - `cargo run -p n8n_rs-parity -- verify` — runs the Rust engine against all 315 recorded fixtures & invariants, regenerates `PARITY.md` and `parity/parity-report.json`.
  - `cargo run -p n8n_rs-parity -- verify --live-oracle` — runs all 315 fixtures plus a live ephemeral PostgreSQL 16 (`postgres:16-alpine`) Docker wire-protocol differential oracle (CRUD `RETURNING *`, batch `UPSERT`, multi-table `JOIN` ETL, `errorTrigger` dead-letter routing, end-to-end `Webhook -> Stripe -> PG16 -> Redis RESP3 -> S3 SigV4 -> AI Agent -> Slack` pipeline, multi-workflow persistent SQLite DLQ recovery, multi-tenant isolation + webhook `Idempotency-Key` dedup, Pass 9 Shopify HMAC -> YAML/TOML -> PG16 -> FTS5 search -> debugger/profiler, Pass 10 Public REST API v1 + Circuit Breaker/Bulkhead + idempotent DLQ replay, Pass 11 external secrets + zero-downtime key rotation + SSE execution stream + redacted webhook replay, Pass 12 GraphQL OAuth2/cursor-pagination + pure-Rust Protobuf wire codec + metered PG16 + `429` quota + `/api/v1/usage` + SARIF 2.1.0 lint gate, and Pass 13 lock-free optimistic-lease multi-worker PG16 cluster queue with 6 competing workers, 0 double-executions, dead-worker lease-expiry takeover, zombie fencing, idempotent completion & W3C OTLP/JSON span tree, with automatic RAII container cleanup).
  - `N8N_RS_LIVE_ORACLE=1 cargo test -p n8n_rs-core --test postgres_live_oracle` — runs the full live PostgreSQL 16 Docker integration test suite (parameterized ETL, batch UPSERT, multi-table JOIN ETL, `errorTrigger` DLQ, persistent DLQ replay recovery, multi-tenant isolation + webhook `Idempotency-Key` + durable queue commit, Pass 9 Shopify HMAC -> YAML/TOML -> PG16 -> FTS5 search + debugger/profiler, Pass 10 Public REST API v1 + Circuit Breaker/Bulkhead + idempotent DLQ replay, Pass 11 external secrets + atomic key rotation + SSE stream/resume + webhook replay, Pass 12 GraphQL cursor pagination/OAuth2 refresh + pure-Rust Protobuf wire codec + metered PG16 + `429` quota + `/api/v1/usage` + SARIF 2.1.0 lint gate, Pass 13 lock-free 8-worker PG16 cluster queue + live heartbeat renewal + dead-worker takeover + zombie fencing + idempotent completion + retry/reaper + OTLP/JSON traces + chaos fault injection, SQLi immunity, transaction rollback, `RETURNING *` parity, credential zero-leak).
  - `./scripts/verify-parity.sh` — full local & CI quality gate (`fmt`, `clippy -D warnings`, unit/integration tests, `proptest` fuzzing, parity harness, release build).
  - `./scripts/bench.sh` — reproducible latency and throughput benchmark on the 10k-item and 100k-item ETL workflows plus the full 315-fixture parity corpus.

### Parity Matrix Targets

- [x] n8n workflow JSON schema parsing, validation & **immutable workflow versioning/diff/rollback** (`nodes`, `connections`, `settings`, `pinData`, `staticData`, disabled passthrough, SQLite WAL revisions + audit trail, breaking trigger/webhook/credential diff flags, `n8n-rs workflow save|history|diff|rollback|audit`)
- [x] **67+ Built-in Core, AI/RAG, Event/Queue, Format & Cloud/SaaS Integration Nodes** (81 node type aliases): `manualTrigger`, `webhook` (JSON + `multipart/form-data` binary uploads + **`Idempotency-Key` TTL deduplication & `409` mismatch guard** + per-webhook & per-tenant token-bucket `429` rate limiting + strict `413` cap + **Linear, Shopify, Slack v0, Twilio, Ed25519 & Stripe signature/replay guards**), `webhookVerify` / `linear` / `shopify` / `twilio`, `scheduleTrigger` (5/6-field DST-aware cron + misfire policies + live scheduler), `executeWorkflowTrigger`, `errorTrigger`, `respondToWebhook` (JSON, text, `noData`, `redirect`, raw `binary` downloads + custom status & headers), **`protobuf`** (`proto` — pure-Rust Protobuf v3 wire-format encoder/decoder/inspector supporting varint, 64-bit, length-delimited, 32-bit, nested messages, packed repeated fields, zig-zag `sint32`/`sint64`, unknown-field preservation, size/depth/field caps, JSON ↔ base64/hex/`$binary`), **`graphql`** (`graphQl` — typed queries/mutations, expression variables, custom headers, OAuth2 `401` auto-refresh, API-key auth, automatic `errors[]` detection, `pageInfo.hasNextPage`/`endCursor` cursor pagination + loop guard), **`yaml` / `toml` / hardened `xml`** (bidirectional parse+serialize with 2 MiB/64-depth caps, XXE/alias-bomb/duplicate-key rejection), **`amqp` / `queuePublish` / `queueConsume` / `queueAck` / `queueNack`** (durable SQLite WAL transactional queue with visibility timeouts, receipt handles, and automatic DLQ routing after `maxDeliveries`), **`dedupe`** (persistent cross-execution SQLite deduplication window with TTL), **`template`** (`handlebars`/`mustache`/`htmlTemplate` with strict HTML escaping, `{{{raw}}}`, loops, conditionals, helpers, partials), **`crypto`** (SHA-256/384/512, MD5, HMAC-SHA1/256/384/512, **PBKDF2-HMAC-SHA256/512**, **pure-Rust RFC 8032 Ed25519 keypair/sign/verify**, **AES-256-GCM encrypt/decrypt with AAD**, Base64, CSPRNG), **`compression`** (GZIP, ZIP, **ZLIB**, **raw DEFLATE** + configurable levels & 16 MiB bomb guard), **`markdown`** (GFM tables, task lists, strikethrough, XSS link guard, HTML↔MD), **`merge`** (append, combine, chooseBranch, **`combineBySql` read-only SQL JOINs**), **`filter`** (conditions + **SQL `whereClause` mode** & dual output), `rssFeedRead`, `spreadsheetFile` / `extractFromFile` (`.xlsx`/CSV/JSON/NDJSON), `dateTime` (`businessDays` + holidays, `roundToDate`, IANA timezones), `splitInBatches` / `loopOverItems` v3, `awsS3` (SigV4), `stripe`, `github`, `slack` (Block Kit + v0 webhook verify), `redis` (RESP2/RESP3), `@n8n/n8n-nodes-langchain.agent` / `chainLlm` (SSE streaming + multi-turn tools), `textSplitterRecursiveCharacterTextSplitter`, `embeddingsOpenAi`, `vectorStoreInMemory`, `code` / `function` / `functionItem`, `executeWorkflow`, `set` / `editFields`, `if`, `switch`, `sort`, `limit`, `removeDuplicates`, `splitOut`, `aggregate`, `summarize`, `renameKeys`, `itemLists`, `compareDatasets`, `httpRequest` (**with automatic OAuth2 `refresh_token` rotation on `401 Unauthorized` & encrypted SQLite persistence**), `postgres` / `sqlite`, `convertToFile`, `moveBinaryData`, `emailSend`, `jwt`, `html`, `wait`, `noOp`, `stopAndError`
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
│   ├── n8n_rs-core/     # Pure Rust engine, lock-free optimistic-lease multi-worker cluster queue SQLite/PG16 (`cluster.rs`), OpenTelemetry OTLP/JSON distributed tracing & W3C `traceparent` (`telemetry.rs`), deterministic chaos fault-injection harness (`chaos.rs`), pure-Rust Protobuf v3 wire-format codec (`protobuf.rs`), GraphQL client with cursor pagination & OAuth2 refresh, multi-tenant metering/quota/rate-limit governance (`metering.rs`), OASIS SARIF 2.1.0 static workflow security linter (`lint.rs`), real-time SSE execution event bus (`event_stream.rs`), pluggable external secrets Vault KV v2 / AWS Secrets Manager SigV4 / env (`secrets.rs`), DST-aware 5/6-field cron & misfire engine (`schedule.rs`), n8n Public REST API v1 compatibility layer (`api_v1.rs`), per-node Circuit Breaker & Concurrency Bulkhead (`resilience.rs`), webhook capture/replay, workflow versioning/diff/rollback, multi-tenant RBAC & webhook Idempotency-Key, pure-Rust RFC 8032 Ed25519/AES-256-GCM/PBKDF2, Handlebars templating, GFM Markdown, SQL merge/filter, persistent SQLite dedupe, durable SQLite transactional queue, SSE AI Agent/RAG/VectorStore, rate limiter, idempotent SQLite DLQ, RSS/Atom, OOXML .xlsx, dateTime, JMESPath, AWS S3 SigV4, Stripe/GitHub/Slack/Redis RESP2/RESP3, Prometheus /metrics, real PG16 wire client, JS Code sandbox, 67+ nodes, unit, live PG16 oracle & proptest suites
│   ├── n8n_rs-cli/      # Drop-in CLI binary (`n8n-rs execute|chaos|lint|debug|profile|executions|webhooks|secrets|schedule|validate|serve|credentials|dlq|workflow`) incl. `chaos <workflow.json> --inject http_500|http_429|timeout|corrupt_json --node <Name>`, `execute --traceparent --otlp-out`, `lint <workflow.json> [--format text|json|sarif]`, `webhooks list|inspect|replay`, `secrets rotate`, `schedule next`, `debug --break --dump-state`, `profile --runs N --json`, `executions search`, `workflow save|history|diff|rollback|audit`, `dlq list|inspect|replay|purge`, `credentials rotate-key` + live integration tests
│   └── n8n_rs-parity/   # Differential oracle runner (incl. lock-free multi-worker cluster queue & takeover, OpenTelemetry OTLP/JSON + W3C traceparent, chaos fault-injection matrix, GraphQL pagination/OAuth2, pure-Rust Protobuf v3 wire codec, multi-tenant quotas/metering + /api/v1/usage + /api/v1/traces + /metrics, SARIF 2.1.0 workflow linting, SSE execution streaming, webhook capture/replay, Vault KV v2 & AWS Secrets Manager SigV4 + atomic key rotation, DST/misfire cron schedules, Public REST API v1, circuit breaker/bulkhead/DLQ, 15-20 node SaaS suites, debugger/profiler, OAuth2 refresh, FTS5 search, multi-tenant, versioning, idempotency, SSE/RSS/HTTP/S3 SigV4/TCP RESP2/RESP3 Redis mocks & live PG16 Docker oracle), normalizers, PARITY.md generator, 10k/100k ETL benchmarks
├── parity/
│   ├── manifest.json          # Fixture registry, categories, tolerances (315 cases)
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

# Static security & reliability workflow linting (JSON or OASIS SARIF 2.1.0 for CI/Code Scanning)
./target/release/n8n-rs lint workflow.json --format sarif --output results.sarif
./target/release/n8n-rs lint workflow.json --format json --allow-host internal.service.local

# Execute with W3C traceparent propagation and OpenTelemetry OTLP/JSON resourceSpans export
./target/release/n8n-rs execute --file workflow.json \
  --traceparent "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" \
  --otlp-out trace.otlp.json --json

# Deterministic chaos fault-injection testing (proving retries, circuit breakers, error workflows, and DLQ capture)
./target/release/n8n-rs chaos workflow.json --inject http_500 --node "FetchAPI" --max-injections 2 --expect-retry-recovery --json
./target/release/n8n-rs chaos workflow.json --inject http_429 --node "BillingAPI" --runs 4 --expect-circuit-open --json
./target/release/n8n-rs chaos workflow.json --inject timeout --node "ExternalCRM" --error-workflow error_wf.json --expect-error-workflow --json
./target/release/n8n-rs chaos workflow.json --inject corrupt_json --node "ParseAPI" --dlq-db n8n-rs.db --expect-dlq --trace-out chaos.otlp.json --json
```

## License

[MIT](./LICENSE)
