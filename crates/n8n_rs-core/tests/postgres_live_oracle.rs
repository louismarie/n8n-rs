use n8n_rs_core::{
    compute_shopify_webhook_signature, debug_workflow, execute_http_request,
    execute_workflow_capturing_failure, execute_workflow_with_options, lint_workflow_json,
    now_unix_ms, parse_sse_frames, profile_workflow, run_chaos_experiment,
    run_competing_cluster_workers, validate_otlp_span_tree, verify_lock_free_sql_invariants,
    verify_zero_double_execution, ApiKeySpec, ChaosExpectations, ChaosExperimentConfig,
    ChaosFaultKind, ChaosFaultRule, ClusterQueueStore, ClusterWorkerConfig, ClusterWorkerRunner,
    CompleteOutcome, CredentialCipher, DebugOptions, EnqueueClusterJob, EnvSecretsConfig,
    ExecutionOptions, FailOutcome, HeartbeatOutcome, HttpRequestSpec, LintOptions,
    PostgresClusterStore, ResilienceController, SecretsConfig, SecretsManager, ServerConfig,
    Storage, TenantApiToken, TenantQuotaConfig, TenantRole, TraceCollector, TraceContext,
    WebhookServer, WorkerJobOutcome, Workflow,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PG_USER: &str = "n8n";
const PG_PASS: &str = "pg16_super_secret_pw_2026";
const PG_DB: &str = "n8n_oracle";

struct DockerPg16Guard {
    container_name: String,
    port: u16,
}

impl DockerPg16Guard {
    fn start() -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let container_name = format!("n8n-rs-pg16-oracle-{}-{}", std::process::id(), nanos);

        let out = Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--name",
                &container_name,
                "-e",
                &format!("POSTGRES_USER={PG_USER}"),
                "-e",
                &format!("POSTGRES_PASSWORD={PG_PASS}"),
                "-e",
                &format!("POSTGRES_DB={PG_DB}"),
                "-p",
                "127.0.0.1:0:5432",
                "postgres:16-alpine",
            ])
            .output()
            .map_err(|e| format!("failed invoking docker run: {e}"))?;

        if !out.status.success() {
            return Err(format!(
                "docker run postgres:16-alpine failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }

        // Guard ensures container is removed even if port lookup or readiness polling fails
        let mut guard = Self {
            container_name: container_name.clone(),
            port: 0,
        };

        let port_out = Command::new("docker")
            .args(["port", &container_name, "5432/tcp"])
            .output()
            .map_err(|e| format!("failed invoking docker port: {e}"))?;
        if !port_out.status.success() {
            return Err(format!(
                "docker port failed: {}",
                String::from_utf8_lossy(&port_out.stderr)
            ));
        }
        let port_line = String::from_utf8_lossy(&port_out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let port_str = port_line
            .rsplit(':')
            .next()
            .ok_or_else(|| format!("unexpected docker port output '{port_line}'"))?;
        guard.port = port_str
            .parse::<u16>()
            .map_err(|e| format!("invalid mapped port '{port_str}': {e}"))?;

        // Wait until PostgreSQL 16 accepts wire-protocol connections
        let deadline = Instant::now() + Duration::from_secs(30);
        let probe_wf: Workflow = serde_json::from_value(json!({
            "name": "PG16 Readiness Probe",
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "Probe",
                    "type": "n8n-nodes-base.postgres",
                    "parameters": {
                        "connectionString": guard.connection_url(),
                        "operation": "executeQuery",
                        "query": "SELECT 1 AS ready"
                    }
                }
            ],
            "connections": {
                "Start": { "main": [[{ "node": "Probe", "type": "main", "index": 0 }]] }
            }
        }))
        .map_err(|e| format!("invalid probe workflow: {e}"))?;

        let opts = ExecutionOptions {
            live_postgres: true,
            ..ExecutionOptions::default()
        };

        let mut last_err = String::new();
        while Instant::now() < deadline {
            match execute_workflow_with_options(&probe_wf, vec![json!({})], &opts) {
                Ok(_) => return Ok(guard),
                Err(e) => {
                    last_err = e.to_string();
                    thread::sleep(Duration::from_millis(250));
                }
            }
        }

        Err(format!(
            "PostgreSQL 16 container '{container_name}' did not become ready within 30s: {last_err}"
        ))
    }

    fn connection_url(&self) -> String {
        format!(
            "postgres://{PG_USER}:{PG_PASS}@127.0.0.1:{}/{PG_DB}",
            self.port
        )
    }
}

impl Drop for DockerPg16Guard {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container_name])
            .output();
    }
}

fn live_oracle_enabled() -> bool {
    std::env::var("N8N_RS_LIVE_ORACLE").as_deref() == Ok("1")
        || std::env::var("N8N_RS_LIVE_PG_ORACLE").as_deref() == Ok("1")
}

fn parse_wf(v: Value) -> Workflow {
    serde_json::from_value(v).unwrap_or_else(|e| panic!("invalid test workflow: {e}"))
}

#[test]
fn live_pg16_docker_oracle_etl_sqli_tx_rollback_returning_parity_and_zero_leak() {
    if !live_oracle_enabled() {
        eprintln!("Skipping live PostgreSQL 16 Docker oracle (set N8N_RS_LIVE_ORACLE=1 to run)");
        return;
    }

    let pg = DockerPg16Guard::start().unwrap_or_else(|e| panic!("PG16 oracle boot failed: {e}"));
    let url = pg.connection_url();

    // 1. Parameterized CRUD + RETURNING * + SQL injection immunity + differential parity vs SQLite
    let build_crud_workflow = |conn_url: &str| {
        parse_wf(json!({
            "name": "Live PG16 CRUD Returning & SQLi Parity",
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "InsertReturning",
                    "type": "n8n-nodes-base.postgres",
                    "parameters": {
                        "connectionString": conn_url,
                        "operation": "insert",
                        "returning": true,
                        "setupQueries": [
                            "DROP TABLE IF EXISTS live_orders",
                            "CREATE TABLE live_orders (id TEXT PRIMARY KEY, customer TEXT NOT NULL, amount INTEGER NOT NULL CHECK (amount > 0), status TEXT NOT NULL)"
                        ],
                        "table": "live_orders",
                        "columns": {
                            "value": {
                                "id": "={{ $json.id }}",
                                "customer": "={{ $json.customer }}",
                                "amount": "={{ $json.amount }}",
                                "status": "={{ $json.status }}"
                            }
                        }
                    }
                },
                {
                    "id": "3",
                    "name": "UpdateReturning",
                    "type": "n8n-nodes-base.postgres",
                    "parameters": {
                        "connectionString": conn_url,
                        "operation": "update",
                        "returning": true,
                        "options": { "executeOnce": true },
                        "table": "live_orders",
                        "matchingColumn": "id",
                        "columns": {
                            "value": {
                                "id": "ORD-1",
                                "status": "vip"
                            }
                        }
                    }
                },
                {
                    "id": "4",
                    "name": "DeleteReturning",
                    "type": "n8n-nodes-base.postgres",
                    "parameters": {
                        "connectionString": conn_url,
                        "operation": "delete",
                        "returning": true,
                        "options": { "executeOnce": true },
                        "table": "live_orders",
                        "matchingColumn": "id",
                        "value": "ORD-3"
                    }
                },
                {
                    "id": "5",
                    "name": "SelectFiltered",
                    "type": "n8n-nodes-base.postgres",
                    "parameters": {
                        "connectionString": conn_url,
                        "operation": "select",
                        "options": { "executeOnce": true },
                        "table": "live_orders",
                        "where": {
                            "values": [
                                { "column": "amount", "condition": "gte", "value": 100 }
                            ]
                        },
                        "orderBy": "id"
                    }
                },
                {
                    "id": "6",
                    "name": "NamedQuery",
                    "type": "n8n-nodes-base.postgres",
                    "parameters": {
                        "connectionString": conn_url,
                        "operation": "executeQuery",
                        "options": { "executeOnce": true },
                        "query": "SELECT id, customer, status FROM live_orders WHERE status = :st AND amount >= :min_amt ORDER BY id ASC",
                        "params": {
                            "st": "vip",
                            "min_amt": 200
                        }
                    }
                }
            ],
            "connections": {
                "Start": { "main": [[{ "node": "InsertReturning", "type": "main", "index": 0 }]] },
                "InsertReturning": { "main": [[{ "node": "UpdateReturning", "type": "main", "index": 0 }]] },
                "UpdateReturning": { "main": [[{ "node": "DeleteReturning", "type": "main", "index": 0 }]] },
                "DeleteReturning": { "main": [[{ "node": "SelectFiltered", "type": "main", "index": 0 }]] },
                "SelectFiltered": { "main": [[{ "node": "NamedQuery", "type": "main", "index": 0 }]] }
            }
        }))
    };

    let items = vec![
        json!({ "id": "ORD-1", "customer": "Alice", "amount": 250, "status": "new" }),
        json!({ "id": "ORD-2", "customer": "'; DROP TABLE live_orders; --", "amount": 175, "status": "new" }),
        json!({ "id": "ORD-3", "customer": "Bob", "amount": 50, "status": "new" }),
    ];

    let live_opts = ExecutionOptions {
        live_postgres: true,
        ..ExecutionOptions::default()
    };
    let live_res =
        execute_workflow_with_options(&build_crud_workflow(&url), items.clone(), &live_opts)
            .unwrap_or_else(|e| panic!("live PG16 CRUD workflow failed: {e}"));

    let sqlite_opts = ExecutionOptions {
        live_postgres: false,
        ..ExecutionOptions::default()
    };
    let sqlite_res = execute_workflow_with_options(&build_crud_workflow(&url), items, &sqlite_opts)
        .unwrap_or_else(|e| panic!("SQLite parity CRUD workflow failed: {e}"));

    // Exact differential parity across ALL 5 SQL nodes (Insert RETURNING *, Update RETURNING *, Delete RETURNING *, Select, NamedQuery)
    for node_name in [
        "InsertReturning",
        "UpdateReturning",
        "DeleteReturning",
        "SelectFiltered",
        "NamedQuery",
    ] {
        assert_eq!(
            live_res.node_outputs.get(node_name),
            sqlite_res.node_outputs.get(node_name),
            "live PG16 vs SQLite parity mismatch on node '{node_name}'"
        );
    }

    assert_eq!(
        live_res.node_outputs["UpdateReturning"][0],
        vec![json!({ "id": "ORD-1", "customer": "Alice", "amount": 250, "status": "vip" })]
    );
    assert_eq!(
        live_res.node_outputs["DeleteReturning"][0],
        vec![json!({ "id": "ORD-3", "customer": "Bob", "amount": 50, "status": "new" })]
    );
    assert_eq!(
        live_res.node_outputs["SelectFiltered"][0],
        vec![
            json!({ "id": "ORD-1", "customer": "Alice", "amount": 250, "status": "vip" }),
            json!({ "id": "ORD-2", "customer": "'; DROP TABLE live_orders; --", "amount": 175, "status": "new" })
        ]
    );

    // 2. Transaction Rollback on Error: item 1 valid, item 2 violates CHECK (amount > 0) -> 0 rows committed!
    let tx_fail_wf = parse_wf(json!({
        "name": "Live PG16 Tx Rollback",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "AtomicInsert",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": url,
                    "operation": "insert",
                    "useTransaction": true,
                    "returning": true,
                    "setupQueries": [
                        "DROP TABLE IF EXISTS tx_ledger",
                        "CREATE TABLE tx_ledger (id TEXT PRIMARY KEY, amount INTEGER NOT NULL CHECK (amount > 0))"
                    ],
                    "table": "tx_ledger",
                    "columns": {
                        "value": {
                            "id": "={{ $json.id }}",
                            "amount": "={{ $json.amount }}"
                        }
                    }
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "AtomicInsert", "type": "main", "index": 0 }]] }
        }
    }));

    let tx_err = execute_workflow_with_options(
        &tx_fail_wf,
        vec![
            json!({ "id": "TX-1", "amount": 500 }),
            json!({ "id": "TX-2", "amount": -10 }),
        ],
        &live_opts,
    )
    .expect_err("second item violating CHECK constraint must fail transaction");
    assert!(
        !tx_err.to_string().contains(PG_PASS),
        "PG password leaked in tx error: {tx_err}"
    );

    // Verify tx_ledger has ZERO rows (TX-1 was rolled back cleanly!)
    let verify_empty_wf = parse_wf(json!({
        "name": "Verify Tx Rollback",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "CheckRows",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": url,
                    "operation": "select",
                    "table": "tx_ledger"
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "CheckRows", "type": "main", "index": 0 }]] }
        }
    }));
    let verify_res = execute_workflow_with_options(&verify_empty_wf, vec![json!({})], &live_opts)
        .unwrap_or_else(|e| panic!("verify rollback query failed: {e}"));
    assert!(
        verify_res.node_outputs["CheckRows"][0].is_empty(),
        "expected 0 committed rows after transaction rollback, got {:?}",
        verify_res.node_outputs["CheckRows"][0]
    );

    // 3. Credential Zero-Leak on Auth Failure
    let secret_bad_pw = "ultra_secret_wrong_pg_pw_998877";
    let cipher =
        CredentialCipher::from_passphrase("pg-oracle-master-key").unwrap_or_else(|e| panic!("{e}"));
    let storage = Storage::open_in_memory().unwrap_or_else(|e| panic!("{e}"));
    storage
        .save_credential(
            &cipher,
            "pg-cred-1",
            "Live PG Cred",
            "postgres",
            &json!({
                "connectionString": format!("postgres://{PG_USER}:{secret_bad_pw}@127.0.0.1:{}/{PG_DB}", pg.port)
            }),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    let bad_auth_wf = parse_wf(json!({
        "name": "PG Auth Failure Zero Leak",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "BadAuthQuery",
                "type": "n8n-nodes-base.postgres",
                "credentials": { "postgres": { "id": "pg-cred-1", "name": "Live PG Cred" } },
                "parameters": {
                    "operation": "executeQuery",
                    "query": "SELECT 1"
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "BadAuthQuery", "type": "main", "index": 0 }]] }
        }
    }));
    let bad_opts = ExecutionOptions {
        live_postgres: true,
        credentials: storage
            .load_all_credentials(&cipher)
            .unwrap_or_else(|e| panic!("{e}")),
        ..ExecutionOptions::default()
    };
    let auth_err = execute_workflow_with_options(&bad_auth_wf, vec![json!({})], &bad_opts)
        .expect_err("wrong PG password must fail");
    let auth_err_str = auth_err.to_string();
    assert!(
        !auth_err_str.contains(secret_bad_pw),
        "decrypted PG password leaked in connection error: {auth_err_str}"
    );

    // 4. Batch `INSERT ... ON CONFLICT DO UPDATE` UPSERT with exact RETURNING * parity vs SQLite
    let build_upsert_wf = |conn_url: &str| {
        parse_wf(json!({
            "name": "Live PG16 Batch Upsert Parity",
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "BatchUpsert",
                    "type": "n8n-nodes-base.postgres",
                    "parameters": {
                        "connectionString": conn_url,
                        "operation": "upsert",
                        "returning": true,
                        "useTransaction": true,
                        "setupQueries": [
                            "DROP TABLE IF EXISTS live_inventory",
                            "CREATE TABLE live_inventory (sku TEXT PRIMARY KEY, title TEXT NOT NULL, stock INTEGER NOT NULL, price_cents INTEGER NOT NULL)",
                            "INSERT INTO live_inventory (sku, title, stock, price_cents) VALUES ('SKU-A', 'Widget Old', 10, 1500), ('SKU-B', 'Gadget', 5, 2900)"
                        ],
                        "table": "live_inventory",
                        "matchingColumns": ["sku"],
                        "columns": {
                            "value": {
                                "sku": "={{ $json.sku }}",
                                "title": "={{ $json.title }}",
                                "stock": "={{ $json.stock }}",
                                "price_cents": "={{ $json.price_cents }}"
                            }
                        }
                    }
                },
                {
                    "id": "3",
                    "name": "ReadInventory",
                    "type": "n8n-nodes-base.postgres",
                    "parameters": {
                        "connectionString": conn_url,
                        "operation": "select",
                        "options": { "executeOnce": true },
                        "table": "live_inventory",
                        "orderBy": "sku"
                    }
                }
            ],
            "connections": {
                "Start": { "main": [[{ "node": "BatchUpsert", "type": "main", "index": 0 }]] },
                "BatchUpsert": { "main": [[{ "node": "ReadInventory", "type": "main", "index": 0 }]] }
            }
        }))
    };
    let upsert_items = vec![
        json!({ "sku": "SKU-A", "title": "Widget v2", "stock": 42, "price_cents": 1999 }),
        json!({ "sku": "SKU-C", "title": "Gizmo New", "stock": 18, "price_cents": 4500 }),
    ];
    let live_upsert =
        execute_workflow_with_options(&build_upsert_wf(&url), upsert_items.clone(), &live_opts)
            .unwrap_or_else(|e| panic!("live PG16 batch upsert failed: {e}"));
    let sqlite_upsert =
        execute_workflow_with_options(&build_upsert_wf(&url), upsert_items, &sqlite_opts)
            .unwrap_or_else(|e| panic!("SQLite parity batch upsert failed: {e}"));
    assert_eq!(
        live_upsert.node_outputs.get("BatchUpsert"),
        sqlite_upsert.node_outputs.get("BatchUpsert"),
        "live PG16 vs SQLite UPSERT RETURNING * mismatch"
    );
    assert_eq!(
        live_upsert.node_outputs.get("ReadInventory"),
        sqlite_upsert.node_outputs.get("ReadInventory"),
        "live PG16 vs SQLite UPSERT final table mismatch"
    );
    assert_eq!(
        live_upsert.node_outputs["ReadInventory"][0],
        vec![
            json!({ "sku": "SKU-A", "title": "Widget v2", "stock": 42, "price_cents": 1999 }),
            json!({ "sku": "SKU-B", "title": "Gadget", "stock": 5, "price_cents": 2900 }),
            json!({ "sku": "SKU-C", "title": "Gizmo New", "stock": 18, "price_cents": 4500 }),
        ]
    );

    // 5. Multi-Table JOIN + GROUP BY ETL with exact differential parity vs SQLite
    let build_join_etl_wf = |conn_url: &str| {
        parse_wf(json!({
            "name": "Live PG16 Multi-Table JOIN ETL",
            "nodes": [
                { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
                {
                    "id": "2",
                    "name": "JoinRevenue",
                    "type": "n8n-nodes-base.postgres",
                    "parameters": {
                        "connectionString": conn_url,
                        "operation": "executeQuery",
                        "options": { "executeOnce": true },
                        "setupQueries": [
                            "DROP TABLE IF EXISTS live_join_orders",
                            "DROP TABLE IF EXISTS live_join_customers",
                            "CREATE TABLE live_join_customers (id TEXT PRIMARY KEY, name TEXT NOT NULL, tier TEXT NOT NULL)",
                            "CREATE TABLE live_join_orders (id TEXT PRIMARY KEY, customer_id TEXT NOT NULL REFERENCES live_join_customers(id), amount INTEGER NOT NULL, status TEXT NOT NULL)",
                            "INSERT INTO live_join_customers (id, name, tier) VALUES ('C1', 'Acme', 'enterprise'), ('C2', 'Beta', 'pro'), ('C3', 'Gamma', 'enterprise')",
                            "INSERT INTO live_join_orders (id, customer_id, amount, status) VALUES ('O1', 'C1', 500, 'paid'), ('O2', 'C1', 300, 'paid'), ('O3', 'C2', 200, 'paid'), ('O4', 'C3', 700, 'paid'), ('O5', 'C2', 999, 'refunded')"
                        ],
                        "query": "SELECT c.tier AS tier, COUNT(o.id) AS order_count, SUM(o.amount) AS total_revenue FROM live_join_customers c INNER JOIN live_join_orders o ON o.customer_id = c.id WHERE o.status = :st GROUP BY c.tier ORDER BY total_revenue DESC",
                        "params": {
                            "st": "paid"
                        }
                    }
                },
                {
                    "id": "3",
                    "name": "TagReport",
                    "type": "n8n-nodes-base.set",
                    "parameters": {
                        "assignments": {
                            "assignments": [
                                { "id": "a1", "name": "avgOrder", "value": "={{ $json.total_revenue / $json.order_count }}", "type": "number" }
                            ]
                        }
                    }
                }
            ],
            "connections": {
                "Start": { "main": [[{ "node": "JoinRevenue", "type": "main", "index": 0 }]] },
                "JoinRevenue": { "main": [[{ "node": "TagReport", "type": "main", "index": 0 }]] }
            }
        }))
    };
    let live_join =
        execute_workflow_with_options(&build_join_etl_wf(&url), vec![json!({})], &live_opts)
            .unwrap_or_else(|e| panic!("live PG16 multi-table JOIN ETL failed: {e}"));
    let sqlite_join =
        execute_workflow_with_options(&build_join_etl_wf(&url), vec![json!({})], &sqlite_opts)
            .unwrap_or_else(|e| panic!("SQLite parity multi-table JOIN ETL failed: {e}"));
    assert_eq!(
        live_join.node_outputs.get("JoinRevenue"),
        sqlite_join.node_outputs.get("JoinRevenue"),
        "live PG16 vs SQLite JOIN query mismatch"
    );
    assert_eq!(
        live_join.node_outputs.get("TagReport"),
        sqlite_join.node_outputs.get("TagReport"),
        "live PG16 vs SQLite JOIN downstream Set mismatch"
    );
    assert_eq!(
        live_join.node_outputs["TagReport"][0],
        vec![
            json!({ "tier": "enterprise", "order_count": 3, "total_revenue": 1500, "avgOrder": 500 }),
            json!({ "tier": "pro", "order_count": 1, "total_revenue": 200, "avgOrder": 200 }),
        ]
    );

    // 6. Error-Trigger Dead-Letter Routing persisting failed event to live PG16 `live_dlq` table
    let dlq_wf = parse_wf(json!({
        "id": "pg16-dlq-handler",
        "name": "PG16 Dead-Letter Handler",
        "nodes": [
            { "id": "1", "name": "ErrTrigger", "type": "n8n-nodes-base.errorTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "WriteDlq",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": url,
                    "operation": "insert",
                    "returning": true,
                    "setupQueries": [
                        "DROP TABLE IF EXISTS live_dlq",
                        "CREATE TABLE live_dlq (id TEXT PRIMARY KEY, workflow_name TEXT NOT NULL, failed_node TEXT NOT NULL, err_summary TEXT NOT NULL)"
                    ],
                    "table": "live_dlq",
                    "columns": {
                        "value": {
                            "id": "DLQ-1",
                            "workflow_name": "={{ $json.workflow.name }}",
                            "failed_node": "={{ $json.execution.lastNodeExecuted }}",
                            "err_summary": "={{ $json.execution.error.message }}"
                        }
                    }
                }
            }
        ],
        "connections": {
            "ErrTrigger": { "main": [[{ "node": "WriteDlq", "type": "main", "index": 0 }]] }
        }
    }));

    let failing_primary_wf = parse_wf(json!({
        "id": "pg16-primary-ingest",
        "name": "PG16 Primary Ingest",
        "settings": { "errorWorkflow": "pg16-dlq-handler" },
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "StrictInsert",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": url,
                    "operation": "insert",
                    "setupQueries": [
                        "DROP TABLE IF EXISTS live_strict_payments",
                        "CREATE TABLE live_strict_payments (id TEXT PRIMARY KEY, amount INTEGER NOT NULL CHECK (amount > 0))"
                    ],
                    "table": "live_strict_payments",
                    "columns": {
                        "value": {
                            "id": "={{ $json.id }}",
                            "amount": "={{ $json.amount }}"
                        }
                    }
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "StrictInsert", "type": "main", "index": 0 }]] }
        }
    }));

    let mut dlq_opts = ExecutionOptions {
        live_postgres: true,
        ..ExecutionOptions::default()
    };
    dlq_opts
        .error_workflows
        .insert("pg16-dlq-handler".to_string(), dlq_wf);

    let dlq_res = execute_workflow_with_options(
        &failing_primary_wf,
        vec![json!({ "id": "PAY-BAD", "amount": -50 })],
        &dlq_opts,
    )
    .unwrap_or_else(|e| {
        panic!("primary workflow with errorWorkflow should dispatch DLQ cleanly: {e}")
    });
    let err_wf_res = dlq_res
        .error_workflow_result
        .as_deref()
        .unwrap_or_else(|| panic!("expected error_workflow_result to be populated"));
    let dlq_rows = &err_wf_res.node_outputs["WriteDlq"][0];
    assert_eq!(dlq_rows.len(), 1);
    assert_eq!(dlq_rows[0]["workflow_name"], json!("PG16 Primary Ingest"));
    assert_eq!(dlq_rows[0]["failed_node"], json!("StrictInsert"));
    let dlq_err_text = dlq_rows[0]["err_summary"].as_str().unwrap_or("");
    assert!(
        !dlq_err_text.is_empty() && !dlq_err_text.contains(PG_PASS),
        "DLQ error message must be non-empty and never leak PG password: {dlq_err_text}"
    );

    // 7. Pass 7 Multi-Workflow Persistent SQLite DLQ Capture -> PG16 Parent Provision -> DLQ Replay
    let dlq_store = Storage::open_in_memory().unwrap_or_else(|e| panic!("open dlq store: {e}"));
    let fk_setup = parse_wf(json!({
        "id": "pg16-test-fk-setup",
        "name": "PG16 FK Setup",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Init",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": url,
                    "operation": "executeQuery",
                    "setupQueries": [
                        "DROP TABLE IF EXISTS live_dlq_orders",
                        "DROP TABLE IF EXISTS live_dlq_accounts",
                        "CREATE TABLE live_dlq_accounts (id TEXT PRIMARY KEY, tier TEXT NOT NULL)",
                        "CREATE TABLE live_dlq_orders (id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES live_dlq_accounts(id), amount INTEGER NOT NULL)"
                    ],
                    "query": "SELECT 1 AS ok"
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Init", "type": "main", "index": 0 }]] } }
    }));
    let _ = execute_workflow_with_options(&fk_setup, vec![json!({})], &live_opts)
        .unwrap_or_else(|e| panic!("fk setup failed: {e}"));

    let order_ingest_wf = parse_wf(json!({
        "id": "pg16-test-order-ingest",
        "name": "PG16 Order Ingest",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "PrepareOrder",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "keepOnlySet": true,
                    "assignments": {
                        "assignments": [
                            { "id": "a1", "name": "orderId", "value": "={{ $json.body.orderId }}", "type": "string" },
                            { "id": "a2", "name": "accountId", "value": "={{ $json.body.accountId }}", "type": "string" },
                            { "id": "a3", "name": "amount", "value": "={{ $json.body.amount }}", "type": "number" }
                        ]
                    }
                }
            },
            {
                "id": "3",
                "name": "SaveOrder",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": url,
                    "operation": "insert",
                    "returning": true,
                    "table": "live_dlq_orders",
                    "columns": {
                        "value": {
                            "id": "={{ $json.orderId }}",
                            "account_id": "={{ $json.accountId }}",
                            "amount": "={{ $json.amount }}"
                        }
                    }
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "PrepareOrder", "type": "main", "index": 0 }]] },
            "PrepareOrder": { "main": [[{ "node": "SaveOrder", "type": "main", "index": 0 }]] }
        }
    }));
    dlq_store
        .upsert_workflow(&order_ingest_wf)
        .unwrap_or_else(|e| panic!("upsert order wf: {e}"));

    let order_payload = vec![json!({
        "headers": { "authorization": "Bearer live_pg16_dlq_secret_tok" },
        "body": { "orderId": "LIVE-ORD-9", "accountId": "ACC-MISSING", "amount": 950 }
    })];
    let snap =
        execute_workflow_capturing_failure(&order_ingest_wf, order_payload.clone(), &live_opts)
            .err()
            .unwrap_or_else(|| panic!("expected FK failure before account creation"));
    let dlq_id = dlq_store
        .record_dead_letter(
            "exec-live-fk-1",
            "pg16-test-order-ingest",
            "PG16 Order Ingest",
            "webhook",
            snap.failed_node.as_deref(),
            &snap.error.to_string(),
            &order_payload,
            &snap.partial_outputs,
            &std::collections::BTreeMap::new(),
        )
        .unwrap_or_else(|e| panic!("record_dead_letter: {e}"));
    let saved_dlq = dlq_store
        .get_dead_letter(&dlq_id)
        .unwrap_or_else(|e| panic!("get_dead_letter: {e}"))
        .unwrap_or_else(|| panic!("missing dlq entry"));
    let saved_str = serde_json::to_string(&saved_dlq).unwrap_or_default();
    assert!(!saved_str.contains("live_pg16_dlq_secret_tok"));
    assert!(!saved_str.contains(PG_PASS));

    // Provision the missing account via a second workflow in live PG16
    let provision_wf = parse_wf(json!({
        "id": "pg16-test-provision-acc",
        "name": "PG16 Provision Account",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "CreateAcc",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": url,
                    "operation": "insert",
                    "returning": true,
                    "table": "live_dlq_accounts",
                    "columns": { "value": { "id": "ACC-MISSING", "tier": "enterprise" } }
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "CreateAcc", "type": "main", "index": 0 }]] } }
    }));
    let _ = execute_workflow_with_options(&provision_wf, vec![json!({})], &live_opts)
        .unwrap_or_else(|e| panic!("provision account failed: {e}"));

    // Replay DLQ entry from failed node `SaveOrder` against live PG16
    let replayed = dlq_store
        .replay_dead_letter(&dlq_id, None, &live_opts, true)
        .unwrap_or_else(|e| panic!("replay_dead_letter failed: {e}"));
    assert_eq!(replayed.status, "replayed");
    assert_eq!(replayed.replay_count, 1);
    let res = replayed
        .result
        .as_ref()
        .unwrap_or_else(|| panic!("expected replay result"));
    assert_eq!(
        res.node_outputs["SaveOrder"][0],
        vec![json!({ "id": "LIVE-ORD-9", "account_id": "ACC-MISSING", "amount": 950 })]
    );

    // 8. Pass 8 Multi-Tenant Isolation + Webhook Idempotency-Key + Durable Queue Commit on Live PG16
    let mt_init_wf = parse_wf(json!({
        "id": "pg16-p8-mt-init",
        "name": "PG16 P8 Multi-Tenant Init",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Init",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": url,
                    "operation": "executeQuery",
                    "setupQueries": [
                        "DROP TABLE IF EXISTS p8_tenant_a_ledger",
                        "DROP TABLE IF EXISTS p8_tenant_b_ledger",
                        "CREATE TABLE p8_tenant_a_ledger (id TEXT PRIMARY KEY, sku TEXT NOT NULL, amount INTEGER NOT NULL)",
                        "CREATE TABLE p8_tenant_b_ledger (id TEXT PRIMARY KEY, sku TEXT NOT NULL, amount INTEGER NOT NULL)"
                    ],
                    "query": "SELECT 1 AS ok"
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Init", "type": "main", "index": 0 }]] } }
    }));
    let _ = execute_workflow_with_options(&mt_init_wf, vec![json!({})], &live_opts)
        .unwrap_or_else(|e| panic!("p8 mt init failed: {e}"));

    let wf_tenant_a = parse_wf(json!({
        "id": "p8-tenant-a-etl",
        "name": "Tenant A Idempotent Ledger",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": { "httpMethod": "POST", "path": "ledger/post", "idempotencyTtlSeconds": 300 }
            },
            {
                "id": "2",
                "name": "Enqueue",
                "type": "n8n-nodes-base.queuePublish",
                "parameters": { "tenantId": "tenant-a", "queue": "pg16-ledger", "payload": "={{ $json.body }}", "nowOverrideUnix": 9000 }
            },
            {
                "id": "3",
                "name": "Consume",
                "type": "n8n-nodes-base.queueConsume",
                "parameters": { "tenantId": "tenant-a", "queue": "pg16-ledger", "maxMessages": 1, "nowOverrideUnix": 9000 }
            },
            {
                "id": "4",
                "name": "CommitPg",
                "type": "n8n-nodes-base.postgres",
                "credentials": { "postgres": { "id": "pg-cred", "name": "Tenant PG" } },
                "parameters": {
                    "operation": "insert",
                    "returning": true,
                    "table": "p8_tenant_a_ledger",
                    "columns": {
                        "value": {
                            "id": "={{ $json.payload.id }}",
                            "sku": "={{ $json.payload.sku }}",
                            "amount": "={{ $json.payload.amount }}"
                        }
                    }
                }
            },
            {
                "id": "5",
                "name": "Ack",
                "type": "n8n-nodes-base.queueAck",
                "parameters": {
                    "tenantId": "tenant-a",
                    "queue": "pg16-ledger",
                    "messageId": "={{ $('Consume').first().json.messageId }}",
                    "receiptHandle": "={{ $('Consume').first().json.receiptHandle }}",
                    "nowOverrideUnix": 9001
                }
            }
        ],
        "connections": {
            "Hook": { "main": [[{ "node": "Enqueue", "type": "main", "index": 0 }]] },
            "Enqueue": { "main": [[{ "node": "Consume", "type": "main", "index": 0 }]] },
            "Consume": { "main": [[{ "node": "CommitPg", "type": "main", "index": 0 }]] },
            "CommitPg": { "main": [[{ "node": "Ack", "type": "main", "index": 0 }]] }
        }
    }));

    let wf_tenant_b = parse_wf(json!({
        "id": "p8-tenant-b-etl",
        "name": "Tenant B Secret Ledger",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": { "httpMethod": "POST", "path": "ledger/post" }
            },
            {
                "id": "2",
                "name": "Out",
                "type": "n8n-nodes-base.set",
                "parameters": { "keepOnlySet": true, "assignments": { "assignments": [{ "id": "1", "name": "tenant", "value": "tenant-b", "type": "string" }] } }
            }
        ],
        "connections": { "Hook": { "main": [[{ "node": "Out", "type": "main", "index": 0 }]] } }
    }));

    let mut tw = BTreeMap::new();
    tw.insert("tenant-a".to_string(), vec![wf_tenant_a]);
    tw.insert("tenant-b".to_string(), vec![wf_tenant_b]);

    let mt_server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        tenant_workflows: tw,
        tenant_tokens: vec![
            TenantApiToken {
                token: "pg16-tok-a".into(),
                tenant_id: "tenant-a".into(),
                role: TenantRole::Admin,
                subject: "alice".into(),
            },
            TenantApiToken {
                token: "pg16-tok-b".into(),
                tenant_id: "tenant-b".into(),
                role: TenantRole::Admin,
                subject: "bob".into(),
            },
        ],
        encryption_key: Some("pg16-p8-mt-key".into()),
        enable_cron_runner: false,
        live_postgres: true,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("start mt_server: {e}"));
    mt_server
        .save_credential_for_tenant(
            "tenant-a",
            "pg-cred",
            "Tenant PG",
            "postgres",
            &json!({"connectionString": url}),
        )
        .unwrap_or_else(|e| panic!("save tenant-a pg cred: {e}"));

    let mut hdrs_a = BTreeMap::new();
    hdrs_a.insert("Authorization".into(), "Bearer pg16-tok-a".into());
    hdrs_a.insert("Idempotency-Key".into(), "pg16-idem-entry-1".into());
    hdrs_a.insert("Content-Type".into(), "application/json".into());
    let body_a = json!({"id": "LED-A-1", "sku": "PRO-PLAN", "amount": 9900});

    let p1 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/ledger/post", mt_server.base_url()),
        headers: hdrs_a.clone(),
        query: BTreeMap::new(),
        body: Some(body_a.to_string()),
        body_json: Some(body_a.clone()),
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("p1: {e}"));
    assert_eq!(p1.status, 200);
    assert_eq!(
        p1.headers.get("x-idempotent-replayed").map(String::as_str),
        Some("false")
    );
    assert_eq!(p1.body_json["acked"], json!(true));

    // Exact retry with same Idempotency-Key -> replayed cached 200 without duplicate PG16 PK write!
    let p2 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/ledger/post", mt_server.base_url()),
        headers: hdrs_a,
        query: BTreeMap::new(),
        body: Some(body_a.to_string()),
        body_json: Some(body_a),
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("p2: {e}"));
    assert_eq!(p2.status, 200);
    assert_eq!(
        p2.headers.get("x-idempotent-replayed").map(String::as_str),
        Some("true")
    );
    assert_eq!(p1.body_json, p2.body_json);

    // Cross-tenant access denied
    let mut hdrs_b = BTreeMap::new();
    hdrs_b.insert("Authorization".into(), "Bearer pg16-tok-b".into());
    let cross = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/workflows/p8-tenant-a-etl", mt_server.base_url()),
        headers: hdrs_b,
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("cross: {e}"));
    assert_eq!(cross.status, 404);
    mt_server.shutdown();

    // Confirm directly in live PG16 that LED-A-1 was committed exactly once
    let check_mt_pg = parse_wf(json!({
        "id": "pg16-p8-mt-verify",
        "name": "PG16 P8 Verify Ledger",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "ReadLedger",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": url,
                    "operation": "select",
                    "table": "p8_tenant_a_ledger",
                    "orderBy": "id"
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "ReadLedger", "type": "main", "index": 0 }]] } }
    }));
    let verify_mt = execute_workflow_with_options(&check_mt_pg, vec![json!({})], &live_opts)
        .unwrap_or_else(|e| panic!("verify mt ledger failed: {e}"));
    assert_eq!(
        verify_mt.node_outputs["ReadLedger"][0],
        vec![json!({ "id": "LED-A-1", "sku": "PRO-PLAN", "amount": 9900 })]
    );

    // 11. Pass 9 Live PG16 Multi-Stage Pipeline:
    //     Shopify X-Shopify-Hmac-Sha256 Webhook -> YAML parse -> TOML roundtrip -> PG16 UPSERT RETURNING *
    //     -> FTS5 Execution Search (zero secret leak) -> Debugger breakpoint + Profiler on live PG16!
    let p9_setup = parse_wf(json!({
        "id": "pg16-p9-setup",
        "name": "PG16 P9 Setup",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "CreateTbl",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": url,
                    "operation": "executeQuery",
                    "query": "CREATE TABLE p9_catalog (sku TEXT PRIMARY KEY, tier TEXT NOT NULL, price INT NOT NULL)"
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "CreateTbl", "type": "main", "index": 0 }]] } }
    }));
    execute_workflow_with_options(&p9_setup, vec![json!({})], &live_opts)
        .unwrap_or_else(|e| panic!("p9 setup failed: {e}"));

    let shopify_secret = "shpss_pg16_live_secret_2026";
    let p9_wf = parse_wf(json!({
        "id": "p9-shopify-yaml-pg16",
        "name": "Pass9 Shopify YAML PG16 Sync",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "ShopifyHook",
                "type": "n8n-nodes-base.webhook",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "shopify/catalog",
                    "authentication": "shopifySignature",
                    "webhookSecret": shopify_secret
                }
            },
            {
                "id": "2",
                "name": "ParseYaml",
                "type": "n8n-nodes-base.yaml",
                "parameters": { "mode": "yamlToJson", "dataPropertyName": "body.yamlConfig" }
            },
            {
                "id": "3",
                "name": "ToToml",
                "type": "n8n-nodes-base.toml",
                "parameters": { "mode": "jsonToToml", "dataPropertyName": "tomlDoc" }
            },
            {
                "id": "4",
                "name": "FromToml",
                "type": "n8n-nodes-base.toml",
                "parameters": { "mode": "tomlToJson", "dataPropertyName": "tomlDoc" }
            },
            {
                "id": "5",
                "name": "UpsertPg16",
                "type": "n8n-nodes-base.postgres",
                "credentials": { "postgres": { "id": "pg-p9", "name": "PG P9" } },
                "parameters": {
                    "operation": "executeQuery",
                    "query": "INSERT INTO p9_catalog (sku, tier, price) VALUES ($1, $2, $3) ON CONFLICT (sku) DO UPDATE SET tier = EXCLUDED.tier, price = EXCLUDED.price RETURNING sku, tier, price",
                    "queryParams": [
                        "={{ $json.sku }}",
                        "={{ $json.tier }}",
                        "={{ $json.price }}"
                    ]
                }
            },
            {
                "id": "6",
                "name": "Respond",
                "type": "n8n-nodes-base.respondToWebhook",
                "parameters": {
                    "respondWith": "json",
                    "responseCode": 200,
                    "responseBody": "={{ { synced: true, sku: $json.sku, price: $json.price } }}"
                }
            }
        ],
        "connections": {
            "ShopifyHook": { "main": [[{ "node": "ParseYaml", "type": "main", "index": 0 }]] },
            "ParseYaml": { "main": [[{ "node": "ToToml", "type": "main", "index": 0 }]] },
            "ToToml": { "main": [[{ "node": "FromToml", "type": "main", "index": 0 }]] },
            "FromToml": { "main": [[{ "node": "UpsertPg16", "type": "main", "index": 0 }]] },
            "UpsertPg16": { "main": [[{ "node": "Respond", "type": "main", "index": 0 }]] }
        }
    }));

    let p9_server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        inline_workflows: vec![p9_wf.clone()],
        encryption_key: Some("pg16-p9-enc-key".to_string()),
        enable_cron_runner: false,
        live_postgres: true,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("p9 server: {e}"));
    p9_server
        .save_credential(
            "pg-p9",
            "PG P9",
            "postgres",
            &json!({"connectionString": url}),
        )
        .unwrap_or_else(|e| panic!("save pg-p9 cred: {e}"));

    let shop_payload =
        json!({"yamlConfig": "sku: QUANTUM-9000\ntier: enterprise\nprice: 4900\n"}).to_string();
    let valid_shop_sig =
        compute_shopify_webhook_signature(shopify_secret.as_bytes(), shop_payload.as_bytes())
            .unwrap_or_else(|e| panic!("{e}"));

    // Invalid Shopify signature rejected with 401
    let mut bad_hdrs = BTreeMap::new();
    bad_hdrs.insert("Content-Type".into(), "application/json".into());
    bad_hdrs.insert("X-Shopify-Hmac-Sha256".into(), "invalid_sig_base64".into());
    let bad_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/shopify/catalog", p9_server.base_url()),
        headers: bad_hdrs,
        query: BTreeMap::new(),
        body: Some(shop_payload.clone()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("bad shopify: {e}"));
    assert_eq!(bad_resp.status, 401);

    // Valid Shopify signature commits through YAML -> TOML -> PG16 RETURNING *
    let mut good_hdrs = BTreeMap::new();
    good_hdrs.insert("Content-Type".into(), "application/json".into());
    good_hdrs.insert("X-Shopify-Hmac-Sha256".into(), valid_shop_sig);
    let good_resp = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/shopify/catalog", p9_server.base_url()),
        headers: good_hdrs,
        query: BTreeMap::new(),
        body: Some(shop_payload),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("good shopify: {e}"));
    assert_eq!(good_resp.status, 200);
    assert_eq!(good_resp.body_json["sku"], json!("QUANTUM-9000"));
    assert_eq!(good_resp.body_json["price"], json!(4900));

    // FTS5 execution search via live REST API finds QUANTUM-9000 and NEVER leaks PG password
    let fts_resp = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!(
            "{}/api/v1/executions/search?q=QUANTUM-9000",
            p9_server.base_url()
        ),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("fts search: {e}"));
    assert_eq!(fts_resp.status, 200);
    assert_eq!(fts_resp.body_json["data"].as_array().map(Vec::len), Some(1));
    assert!(!fts_resp.body_text.contains(PG_PASS));
    p9_server.shutdown();

    // Debugger breakpoint + Profiler against live PG16 (confirming PG_PASS zero-leak in debug dump!)
    let mut p9_creds = BTreeMap::new();
    p9_creds.insert(
        "pg-p9".to_string(),
        n8n_rs_core::CredentialRecord {
            id: "pg-p9".to_string(),
            name: "PG P9".to_string(),
            cred_type: "postgres".to_string(),
            data: json!({"connectionString": url}),
        },
    );
    let p9_exec_opts = ExecutionOptions {
        credentials: p9_creds,
        live_postgres: true,
        ..ExecutionOptions::default()
    };
    let mut bp = BTreeSet::new();
    bp.insert("UpsertPg16".to_string());
    let dbg_rep = debug_workflow(
        &p9_wf,
        vec![json!({"body": {"yamlConfig": "sku: QUANTUM-9000\ntier: vip\nprice: 5500\n"}})],
        &p9_exec_opts,
        &DebugOptions {
            breakpoints: bp,
            stop_on_breakpoint: true,
            dump_state: true,
            trace_expressions: true,
        },
    )
    .unwrap_or_else(|e| panic!("p9 debug: {e}"));
    assert_eq!(dbg_rep.stopped_at_breakpoint.as_deref(), Some("UpsertPg16"));
    assert!(!dbg_rep.node_outputs.contains_key("Respond"));
    let dbg_dump = serde_json::to_string(&dbg_rep).unwrap_or_default();
    assert!(
        !dbg_dump.contains(PG_PASS),
        "PG password leaked into debug dump!"
    );

    let prof_rep = profile_workflow(
        &p9_wf,
        &[json!({"body": {"yamlConfig": "sku: QUANTUM-9000\ntier: vip\nprice: 5500\n"}})],
        &p9_exec_opts,
        3,
    )
    .unwrap_or_else(|e| panic!("p9 profile: {e}"));
    assert_eq!(prof_rep.runs, 3);
    assert!(prof_rep.nodes.iter().any(|n| n.node_name == "UpsertPg16"));

    // ------------------------------------------------------------------------
    // Pass 10: Public REST API v1 Control Plane (X-N8N-API-KEY + tags + audit)
    // + Circuit Breaker/Bulkhead + Idempotent DLQ Replay against live PG16
    // ------------------------------------------------------------------------
    let p10_key = "n8n_p10_pg16_test_key";
    let p10_resilience = Arc::new(ResilienceController::new());
    let p10_server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        api_keys: vec![ApiKeySpec {
            key: p10_key.to_string(),
            tenant_id: "p10-tenant".to_string(),
            role: TenantRole::Admin,
            subject: "p10-tester".to_string(),
            scopes: vec![],
        }],
        encryption_key: Some("p10-pg16-enc-secret".to_string()),
        enable_cron_runner: false,
        live_postgres: true,
        resilience: Some(Arc::clone(&p10_resilience)),
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("p10 server: {e}"));
    let p10_hdrs = BTreeMap::from([
        ("X-N8N-API-KEY".to_string(), p10_key.to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
    ]);
    let p10_c = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/credentials", p10_server.base_url()),
        headers: p10_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some(
            json!({
                "id": "pg16-p10",
                "name": "PG16 P10",
                "type": "postgres",
                "data": {"connectionString": url}
            })
            .to_string(),
        ),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("p10 cred: {e}"));
    assert_eq!(p10_c.status, 201);
    assert!(!p10_c.body_text.contains(PG_PASS));

    let p10_wf = json!({
        "id": "wf-p10-pg-live",
        "name": "Pass 10 PG16 Live Control Plane",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "p10-pg"}},
            {"id": "2", "name": "UpsertPg", "type": "n8n-nodes-base.postgres", "credentials": {"postgres": {"id": "pg16-p10", "name": "PG16 P10"}}, "parameters": {
                "operation": "executeQuery",
                "setupQueries": [
                    "DROP TABLE IF EXISTS p10_test_orders",
                    "CREATE TABLE p10_test_orders (id TEXT PRIMARY KEY, total INTEGER NOT NULL)"
                ],
                "query": "INSERT INTO p10_test_orders (id, total) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET total = EXCLUDED.total RETURNING id, total",
                "queryParams": ["={{ $json.body.id }}", "={{ $json.body.total }}"],
                "circuitBreaker": {"key": "pg16-p10-cb", "failureThreshold": 3, "resetTimeoutMs": 5000},
                "bulkhead": {"key": "pg16-p10-bh", "maxConcurrent": 2}
            }},
            {"id": "3", "name": "Reply", "type": "n8n-nodes-base.respondToWebhook", "parameters": {"respondWith": "json", "responseBody": "={{ $json }}"}}
        ],
        "connections": {
            "Hook": {"main": [[{"node": "UpsertPg", "type": "main", "index": 0}]]},
            "UpsertPg": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}
        }
    });
    let p10_w = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/workflows", p10_server.base_url()),
        headers: p10_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some(p10_wf.to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("p10 wf post: {e}"));
    assert_eq!(p10_w.status, 201);

    let p10_hit = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/t/p10-tenant/p10-pg", p10_server.base_url()),
        headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        query: BTreeMap::new(),
        body: Some(json!({"id": "P10-LIVE-1", "total": 9900}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("p10 hit: {e}"));
    assert_eq!(p10_hit.status, 200);
    assert_eq!(p10_hit.body_json["id"], json!("P10-LIVE-1"));
    assert_eq!(p10_hit.body_json["total"], json!(9900));

    let p10_audit = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/audit", p10_server.base_url()),
        headers: p10_hdrs,
        query: BTreeMap::new(),
        body: Some(json!({}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("p10 audit: {e}"));
    assert_eq!(p10_audit.status, 200);
    assert_eq!(
        p10_audit.body_json["summary"]["unauthenticatedWebhooks"],
        json!(1)
    );
    assert!(!p10_audit.body_text.contains(PG_PASS));
    p10_server.shutdown();

    // Idempotent DLQ replay against live PG16 inserts strictly once
    let p10_store = Storage::open_in_memory().unwrap_or_else(|e| panic!("p10 db: {e}"));
    let p10_fail: Workflow = serde_json::from_value(json!({
        "id": "wf-p10-idem",
        "name": "P10 PG Idem",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Ins", "type": "n8n-nodes-base.stopAndError", "parameters": {"errorMessage": "transient"}}
        ],
        "connections": {"Start": {"main": [[{"node": "Ins", "type": "main", "index": 0}]]}}
    }))
    .unwrap_or_else(|e| panic!("p10 fail wf: {e}"));
    let p10_ok: Workflow = serde_json::from_value(json!({
        "id": "wf-p10-idem",
        "name": "P10 PG Idem",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Ins", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": url,
                "operation": "executeQuery",
                "setupQueries": ["DROP TABLE IF EXISTS p10_idem_events", "CREATE TABLE p10_idem_events (seq SERIAL PRIMARY KEY, code TEXT NOT NULL)"],
                "query": "INSERT INTO p10_idem_events (code) VALUES ($1) RETURNING code",
                "queryParams": ["={{ $json.code }}"]
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "Ins", "type": "main", "index": 0}]]}}
    }))
    .unwrap_or_else(|e| panic!("p10 ok wf: {e}"));
    p10_store
        .upsert_workflow(&p10_fail)
        .unwrap_or_else(|e| panic!("upsert: {e}"));
    let fail_snap = execute_workflow_capturing_failure(
        &p10_fail,
        vec![json!({"code": "ONCE-ONLY"})],
        &live_opts,
    )
    .err()
    .unwrap_or_else(|| panic!("expected fail"));
    let dlq_id = p10_store
        .record_dead_letter(
            "exec-p10-t",
            "wf-p10-idem",
            "P10 PG Idem",
            "webhook",
            fail_snap.failed_node.as_deref(),
            &fail_snap.error.to_string(),
            &[json!({"code": "ONCE-ONLY"})],
            &fail_snap.partial_outputs,
            &BTreeMap::new(),
        )
        .unwrap_or_else(|e| panic!("record dlq: {e}"));
    p10_store
        .upsert_workflow(&p10_ok)
        .unwrap_or_else(|e| panic!("upsert ok: {e}"));
    let rep1 = p10_store
        .replay_dead_letter(&dlq_id, None, &live_opts, false)
        .unwrap_or_else(|e| panic!("rep1: {e}"));
    let rep2 = p10_store
        .replay_dead_letter(&dlq_id, None, &live_opts, false)
        .unwrap_or_else(|e| panic!("rep2: {e}"));
    assert_eq!(rep1.status, "replayed");
    assert_eq!(rep1.replay_count, 1);
    assert_eq!(rep2.status, "already_replayed");
    assert!(rep2.already_replayed);
    assert_eq!(rep2.replay_count, 1);
    let cnt_wf: Workflow = serde_json::from_value(json!({
        "name": "Count P10 Idem",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Cnt", "type": "n8n-nodes-base.postgres", "parameters": {
                "connectionString": url,
                "operation": "executeQuery",
                "query": "SELECT COUNT(*)::int AS cnt FROM p10_idem_events"
            }}
        ],
        "connections": {"Start": {"main": [[{"node": "Cnt", "type": "main", "index": 0}]]}}
    }))
    .unwrap_or_else(|e| panic!("cnt_wf: {e}"));
    let cnt_res = execute_workflow_with_options(&cnt_wf, vec![json!({})], &live_opts)
        .unwrap_or_else(|e| panic!("cnt_res: {e}"));
    assert_eq!(cnt_res.node_outputs["Cnt"][0][0]["cnt"], json!(1));

    // =========================================================================
    // Pass 11 Live PG16 Oracle: External Secrets -> Atomic Key Rotation ->
    // Webhook Capture (redacted) -> Live PG16 UPSERT -> SSE Execution Stream
    // + Last-Event-ID resume -> Updated Workflow Webhook Replay (dry-run & apply)
    // =========================================================================
    let p11_api_key = "n8n_api_p11_live_pg16_key";
    let p11_old_enc = "p11-oracle-old-master-key";
    let p11_new_enc = "p11-oracle-new-master-key";
    let p11_bearer_tok = "p11_webhook_bearer_secret_9944";
    let p11_ext_secret = "p11_external_env_secret_7733";
    let p11_secrets = Arc::new(SecretsManager::new(SecretsConfig {
        env: EnvSecretsConfig {
            overrides: BTreeMap::from([("P11_SIGN_KEY".to_string(), p11_ext_secret.to_string())]),
            allow_process_env: false,
            prefix: None,
        },
        ..SecretsConfig::default()
    }));

    let p11_wf_v1: Workflow = serde_json::from_value(json!({
        "id": "wf-p11-pg16-sse",
        "name": "Pass 11 PG16 SSE Replay Pipeline",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "p11-ledger"}},
            {"id": "2", "name": "TagSecret", "type": "n8n-nodes-base.set", "parameters": {
                "assignments": {"assignments": [
                    {"id": "a1", "name": "entry_id", "value": "={{ $json.body.entry_id }}", "type": "string"},
                    {"id": "a2", "name": "amount", "value": "={{ $json.body.amount }}", "type": "number"},
                    {"id": "a3", "name": "version", "value": "v1", "type": "string"},
                    {"id": "a4", "name": "sec_len", "value": "={{ $secrets.env.P11_SIGN_KEY.length }}", "type": "number"}
                ]}
            }},
            {"id": "3", "name": "PgUpsert", "type": "n8n-nodes-base.postgres", "credentials": {"postgres": {"id": "pg16-p11-cred", "name": "PG16 P11"}}, "parameters": {
                "operation": "executeQuery",
                "setupQueries": [
                    "DROP TABLE IF EXISTS p11_ledger",
                    "CREATE TABLE p11_ledger (entry_id TEXT PRIMARY KEY, amount INTEGER NOT NULL, version TEXT NOT NULL, sec_len INTEGER NOT NULL)"
                ],
                "query": "INSERT INTO p11_ledger (entry_id, amount, version, sec_len) VALUES ($1, $2, $3, $4) ON CONFLICT (entry_id) DO UPDATE SET amount = EXCLUDED.amount, version = EXCLUDED.version, sec_len = EXCLUDED.sec_len RETURNING entry_id, amount, version, sec_len",
                "queryParams": ["={{ $json.entry_id }}", "={{ $json.amount }}", "={{ $json.version }}", "={{ $json.sec_len }}"]
            }},
            {"id": "4", "name": "Reply", "type": "n8n-nodes-base.respondToWebhook", "parameters": {"respondWith": "json", "responseBody": "={{ $json }}"}}
        ],
        "connections": {
            "Hook": {"main": [[{"node": "TagSecret", "type": "main", "index": 0}]]},
            "TagSecret": {"main": [[{"node": "PgUpsert", "type": "main", "index": 0}]]},
            "PgUpsert": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}
        }
    }))
    .unwrap_or_else(|e| panic!("p11_wf_v1: {e}"));

    let p11_srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        inline_workflows: vec![p11_wf_v1],
        api_keys: vec![ApiKeySpec {
            key: p11_api_key.to_string(),
            tenant_id: "default".to_string(),
            role: TenantRole::Admin,
            subject: "p11-ci".to_string(),
            scopes: vec![],
        }],
        encryption_key: Some(p11_old_enc.to_string()),
        secrets: Some(p11_secrets),
        enable_cron_runner: false,
        live_postgres: true,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("p11_srv: {e}"));

    p11_srv
        .save_credential(
            "pg16-p11-cred",
            "PG16 P11",
            "postgres",
            &json!({"connectionString": url}),
        )
        .unwrap_or_else(|e| panic!("save p11 cred: {e}"));

    let mut p11_api_hdrs = BTreeMap::new();
    p11_api_hdrs.insert("X-N8N-API-KEY".to_string(), p11_api_key.to_string());
    p11_api_hdrs.insert("Content-Type".to_string(), "application/json".to_string());

    // Wrong key rotation fails cleanly (400) without breaking credential decryption
    let bad_rot = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/secrets/rotate", p11_srv.base_url()),
        headers: p11_api_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some(json!({"oldKey": "wrong-key", "newKey": p11_new_enc}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("bad rot: {e}"));
    assert_eq!(bad_rot.status, 400);

    // Atomic zero-downtime key rotation succeeds (200)
    let ok_rot = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/api/v1/secrets/rotate", p11_srv.base_url()),
        headers: p11_api_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some(json!({"oldKey": p11_old_enc, "newKey": p11_new_enc}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("ok rot: {e}"));
    assert_eq!(ok_rot.status, 200);
    assert_eq!(ok_rot.body_json["rotated_count"], json!(1));
    assert_eq!(ok_rot.body_json["verified"], json!(true));

    // Fire webhook after zero-downtime key rotation -> hits live PG16 with rotated credential!
    let mut p11_wh_hdrs = BTreeMap::new();
    p11_wh_hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    p11_wh_hdrs.insert(
        "Authorization".to_string(),
        format!("Bearer {p11_bearer_tok}"),
    );
    let p11_wh = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/p11-ledger", p11_srv.base_url()),
        headers: p11_wh_hdrs,
        query: BTreeMap::new(),
        body: Some(json!({"entry_id": "LEDGER-11", "amount": 500}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("p11 wh: {e}"));
    assert_eq!(p11_wh.status, 200);
    assert_eq!(p11_wh.body_json["entry_id"], json!("LEDGER-11"));
    assert_eq!(p11_wh.body_json["version"], json!("v1"));
    assert_eq!(p11_wh.body_json["sec_len"], json!(p11_ext_secret.len()));
    let p11_exec_id = p11_wh
        .headers
        .get("x-execution-id")
        .cloned()
        .unwrap_or_else(|| panic!("missing X-Execution-Id"));
    let p11_cap_id = p11_wh
        .headers
        .get("x-webhook-capture-id")
        .cloned()
        .unwrap_or_else(|| panic!("missing X-Webhook-Capture-Id"));

    // Stream SSE events + resume via Last-Event-ID -> zero leak of PG_PASS, bearer token, or external secret!
    let p11_sse = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!(
            "{}/api/v1/executions/{p11_exec_id}/stream",
            p11_srv.base_url()
        ),
        headers: p11_api_hdrs.clone(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("p11 sse: {e}"));
    assert_eq!(p11_sse.status, 200);
    assert!(!p11_sse.body_text.contains(PG_PASS));
    assert!(!p11_sse.body_text.contains(p11_bearer_tok));
    assert!(!p11_sse.body_text.contains(p11_ext_secret));
    let p11_frames = parse_sse_frames(&p11_sse.body_text);
    assert!(p11_frames.len() >= 10);
    assert_eq!(
        p11_frames.first().and_then(|f| f.event.as_deref()),
        Some("execution.started")
    );
    assert_eq!(
        p11_frames.last().and_then(|f| f.event.as_deref()),
        Some("execution.finished")
    );

    let mut resume_hdrs = p11_api_hdrs.clone();
    resume_hdrs.insert(
        "Last-Event-ID".to_string(),
        (p11_frames.len() - 2).to_string(),
    );
    let p11_sse_res = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!(
            "{}/api/v1/executions/{p11_exec_id}/stream",
            p11_srv.base_url()
        ),
        headers: resume_hdrs,
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("p11 sse resume: {e}"));
    assert_eq!(parse_sse_frames(&p11_sse_res.body_text).len(), 2);

    // Update workflow to v2 (doubles amount) and replay captured webhook (--apply) into live PG16!
    let p11_wf_v2 = json!({
        "id": "wf-p11-pg16-sse",
        "name": "Pass 11 PG16 SSE Replay Pipeline v2",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "p11-ledger"}},
            {"id": "2", "name": "TagSecret", "type": "n8n-nodes-base.set", "parameters": {
                "assignments": {"assignments": [
                    {"id": "a1", "name": "entry_id", "value": "={{ $json.body.entry_id }}", "type": "string"},
                    {"id": "a2", "name": "amount", "value": "={{ $json.body.amount * 2 }}", "type": "number"},
                    {"id": "a3", "name": "version", "value": "v2", "type": "string"},
                    {"id": "a4", "name": "sec_len", "value": "={{ $secrets.env.P11_SIGN_KEY.length }}", "type": "number"}
                ]}
            }},
            {"id": "3", "name": "PgUpsert", "type": "n8n-nodes-base.postgres", "credentials": {"postgres": {"id": "pg16-p11-cred", "name": "PG16 P11"}}, "parameters": {
                "operation": "executeQuery",
                "query": "INSERT INTO p11_ledger (entry_id, amount, version, sec_len) VALUES ($1, $2, $3, $4) ON CONFLICT (entry_id) DO UPDATE SET amount = EXCLUDED.amount, version = EXCLUDED.version, sec_len = EXCLUDED.sec_len RETURNING entry_id, amount, version, sec_len",
                "queryParams": ["={{ $json.entry_id }}", "={{ $json.amount }}", "={{ $json.version }}", "={{ $json.sec_len }}"]
            }},
            {"id": "4", "name": "Reply", "type": "n8n-nodes-base.respondToWebhook", "parameters": {"respondWith": "json", "responseBody": "={{ $json }}"}}
        ],
        "connections": {
            "Hook": {"main": [[{"node": "TagSecret", "type": "main", "index": 0}]]},
            "TagSecret": {"main": [[{"node": "PgUpsert", "type": "main", "index": 0}]]},
            "PgUpsert": {"main": [[{"node": "Reply", "type": "main", "index": 0}]]}
        }
    });
    let put_v2 = execute_http_request(&HttpRequestSpec {
        method: "PUT".into(),
        url: format!("{}/api/v1/workflows/wf-p11-pg16-sse", p11_srv.base_url()),
        headers: p11_api_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some(p11_wf_v2.to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("put v2: {e}"));
    assert_eq!(put_v2.status, 200);

    let replay_apply = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/api/v1/webhooks/captures/{p11_cap_id}/replay",
            p11_srv.base_url()
        ),
        headers: p11_api_hdrs,
        query: BTreeMap::new(),
        body: Some(json!({"dryRun": false}).to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .unwrap_or_else(|e| panic!("replay apply: {e}"));
    assert_eq!(replay_apply.status, 200);
    assert_eq!(replay_apply.body_json["status"], json!("replayed"));
    assert_eq!(replay_apply.body_json["replay_count"], json!(1));
    assert_eq!(
        replay_apply.body_json["node_outputs"]["PgUpsert"][0][0]["amount"],
        json!(1000)
    );
    assert_eq!(
        replay_apply.body_json["node_outputs"]["PgUpsert"][0][0]["version"],
        json!("v2")
    );
    p11_srv.shutdown();

    // =========================================================================
    // Pass 12 Live PG16 Oracle: Loopback GraphQL Cursor Pagination + OAuth2 401
    // Refresh -> Pure-Rust Protobuf Wire Encode/Decode (zig-zag + packed +
    // unknown fields) -> Live PG16 UPSERT RETURNING * -> Multi-Tenant Metering
    // Quota 429 + GET /api/v1/usage + GET /metrics + SARIF 2.1.0 Lint Gate
    // =========================================================================
    let gql_listener = TcpListener::bind("127.0.0.1:0").expect("bind p12 gql mock");
    let gql_base = format!("http://{}", gql_listener.local_addr().expect("addr"));
    let gql_thread = thread::spawn(move || {
        let script = [
            (401u16, json!({"error": "expired_token"})),
            (
                200u16,
                json!({
                    "access_token": "p12_live_fresh_tok_9001",
                    "refresh_token": "p12_live_rot_ref_9002",
                    "token_type": "Bearer",
                    "expires_in": 3600
                }),
            ),
            (
                200u16,
                json!({
                    "data": {
                        "telemetry": {
                            "nodes": [{"sensor": "S-1", "delta": -125}],
                            "pageInfo": {"hasNextPage": true, "endCursor": "c1"}
                        }
                    }
                }),
            ),
            (
                200u16,
                json!({
                    "data": {
                        "telemetry": {
                            "nodes": [{"sensor": "S-2", "delta": 340}],
                            "pageInfo": {"hasNextPage": false, "endCursor": "c2"}
                        }
                    }
                }),
            ),
        ];
        for (st, body) in script {
            let Ok((mut s, _)) = gql_listener.accept() else {
                break;
            };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut hend = None;
            let mut clen = 0usize;
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if hend.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        hend = Some(pos);
                        for line in String::from_utf8_lossy(&raw[..pos]).split("\r\n") {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    clen = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(h) = hend {
                    if raw.len() >= h + 4 + clen {
                        break;
                    }
                }
            }
            let bs = serde_json::to_string(&body).unwrap_or_else(|_| "{}".into());
            let resp = format!(
                "HTTP/1.1 {st} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bs}",
                bs.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });

    let p12_wf_val = json!({
        "id": "wf-p12-pg16",
        "name": "Pass 12 Live PG16 GraphQL Protobuf Metered Pipeline",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": {"httpMethod": "POST", "path": "p12-telemetry", "authentication": "headerAuth"},
                "credentials": {"httpHeaderAuth": {"id": "p12-wh-key", "name": "WH Key"}}
            },
            {
                "id": "2",
                "name": "FetchGql",
                "type": "n8n-nodes-base.graphql",
                "retryOnFail": true,
                "maxTries": 2,
                "credentials": {"oAuth2Api": {"id": "p12-gql-oauth", "name": "GQL OAuth"}},
                "parameters": {
                    "endpoint": format!("{gql_base}/graphql"),
                    "query": "query($after: String) { telemetry(after: $after) { nodes { sensor delta } pageInfo { hasNextPage endCursor } } }",
                    "options": {"timeout": 5000},
                    "pagination": {
                        "enabled": true,
                        "cursorVariable": "after",
                        "nodesPath": "data.telemetry.nodes",
                        "pageInfoPath": "data.telemetry.pageInfo",
                        "splitItems": true
                    }
                }
            },
            {
                "id": "3",
                "name": "EncodePb",
                "type": "n8n-nodes-base.protobuf",
                "parameters": {
                    "mode": "encode",
                    "schema": {
                        "fields": [
                            {"number": 1, "name": "sensor", "type": "string"},
                            {"number": 2, "name": "delta", "type": "sint32"}
                        ]
                    }
                }
            },
            {
                "id": "4",
                "name": "DecodePb",
                "type": "n8n-nodes-base.protobuf",
                "parameters": {
                    "mode": "decode",
                    "schema": {
                        "fields": [
                            {"number": 1, "name": "sensor", "type": "string"},
                            {"number": 2, "name": "delta", "type": "sint32"}
                        ]
                    }
                }
            },
            {
                "id": "5",
                "name": "PgUpsert",
                "type": "n8n-nodes-base.postgres",
                "credentials": {"postgres": {"id": "pg16-p12-cred", "name": "PG16 P12"}},
                "parameters": {
                    "operation": "executeQuery",
                    "setupQueries": [
                        "DROP TABLE IF EXISTS p12_live_telemetry",
                        "CREATE TABLE p12_live_telemetry (sensor TEXT PRIMARY KEY, delta INTEGER NOT NULL)"
                    ],
                    "query": "INSERT INTO p12_live_telemetry (sensor, delta) VALUES ($1, $2) ON CONFLICT (sensor) DO UPDATE SET delta = EXCLUDED.delta RETURNING sensor, delta",
                    "queryParams": ["={{ $json.sensor }}", "={{ $json.delta }}"]
                }
            }
        ],
        "connections": {
            "Hook": {"main": [[{"node": "FetchGql", "type": "main", "index": 0}]]},
            "FetchGql": {"main": [[{"node": "EncodePb", "type": "main", "index": 0}]]},
            "EncodePb": {"main": [[{"node": "DecodePb", "type": "main", "index": 0}]]},
            "DecodePb": {"main": [[{"node": "PgUpsert", "type": "main", "index": 0}]]}
        }
    });

    // Pass 12 SARIF 2.1.0 security lint gate on the live workflow
    let p12_lint = lint_workflow_json(
        &serde_json::to_string_pretty(&p12_wf_val).expect("wf json"),
        &LintOptions {
            allowed_hosts: BTreeSet::from(["127.0.0.1".to_string()]),
            ..LintOptions::default()
        },
    )
    .expect("p12 lint");
    assert!(p12_lint.valid, "p12 lint errors: {:?}", p12_lint.findings);
    assert_eq!(p12_lint.warning_count, 0);
    let p12_sarif = p12_lint.to_sarif_json("p12_live_pg16.json");
    assert_eq!(p12_sarif["version"], json!("2.1.0"));

    let p12_wf: Workflow = serde_json::from_value(p12_wf_val).expect("parse p12 wf");
    let mut p12_quotas = BTreeMap::new();
    p12_quotas.insert(
        "default".to_string(),
        TenantQuotaConfig {
            monthly_execution_quota: Some(1),
            max_concurrent_executions: Some(2),
            webhook_rate_limit_per_min: Some(60),
            webhook_burst: Some(10),
            api_rate_limit_per_min: Some(120),
            api_burst: Some(20),
        },
    );
    let p12_api_key = "n8n_api_p12_live_pg16";
    let p12_srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        inline_workflows: vec![p12_wf],
        api_keys: vec![ApiKeySpec {
            key: p12_api_key.to_string(),
            tenant_id: "default".to_string(),
            role: TenantRole::Admin,
            subject: "p12-live".to_string(),
            scopes: vec![],
        }],
        tenant_quotas: p12_quotas,
        encryption_key: Some("p12-live-pg16-enc-key".to_string()),
        enable_cron_runner: false,
        live_postgres: true,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("p12_srv: {e}"));

    p12_srv
        .save_credential(
            "pg16-p12-cred",
            "PG16 P12",
            "postgres",
            &json!({"connectionString": url}),
        )
        .expect("save pg12");
    p12_srv
        .save_credential(
            "p12-wh-key",
            "WH Key",
            "httpHeaderAuth",
            &json!({"name": "X-Hook-Key", "value": "p12_hook_secret_ok"}),
        )
        .expect("save wh key");
    p12_srv
        .save_credential(
            "p12-gql-oauth",
            "GQL OAuth",
            "oAuth2Api",
            &json!({
                "access_token": "p12_live_stale_tok_1111",
                "refresh_token": "p12_live_init_ref_2222",
                "tokenUrl": format!("{gql_base}/oauth/token"),
                "clientId": "p12-cid",
                "clientSecret": "p12-csec"
            }),
        )
        .expect("save gql oauth");

    let mut p12_wh_hdrs = BTreeMap::new();
    p12_wh_hdrs.insert("Content-Type".to_string(), "application/json".to_string());
    p12_wh_hdrs.insert("X-Hook-Key".to_string(), "p12_hook_secret_ok".to_string());

    let p12_ok = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/p12-telemetry", p12_srv.base_url()),
        headers: p12_wh_hdrs.clone(),
        query: BTreeMap::new(),
        body: Some("{}".to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("p12 webhook 1");
    assert_eq!(p12_ok.status, 200);
    assert_eq!(
        p12_ok.body_json,
        json!([{"sensor": "S-1", "delta": -125}, {"sensor": "S-2", "delta": 340}])
    );

    // 2nd execution hits monthly quota (1) -> 429 Too Many Requests + Retry-After
    let p12_quota = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/p12-telemetry", p12_srv.base_url()),
        headers: p12_wh_hdrs,
        query: BTreeMap::new(),
        body: Some("{}".to_string()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("p12 webhook 2");
    assert_eq!(p12_quota.status, 429);
    assert!(p12_quota.headers.contains_key("retry-after"));

    let mut p12_api_hdrs = BTreeMap::new();
    p12_api_hdrs.insert("X-N8N-API-KEY".to_string(), p12_api_key.to_string());
    let p12_usage = execute_http_request(&HttpRequestSpec {
        method: "GET".into(),
        url: format!("{}/api/v1/usage", p12_srv.base_url()),
        headers: p12_api_hdrs,
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("p12 usage");
    assert_eq!(p12_usage.status, 200);
    assert_eq!(p12_usage.body_json["totals"]["executionsTotal"], json!(1));
    assert_eq!(p12_usage.body_json["totals"]["nodeStepsTotal"], json!(5));
    assert_eq!(p12_usage.body_json["totals"]["quotaRejected"], json!(1));
    assert_eq!(
        p12_usage.body_json["quota"]["monthlyExecutionsRemaining"],
        json!(0)
    );

    let p12_prom = p12_srv.render_prometheus();
    assert!(p12_prom.contains("n8n_rs_tenant_executions_total"));
    assert!(p12_prom.contains("n8n_rs_tenant_node_steps_total"));
    assert!(p12_prom.contains("n8n_rs_tenant_rate_limited_total"));
    assert!(!p12_prom.contains(PG_PASS));
    assert!(!p12_prom.contains("p12_live_fresh_tok_9001"));

    p12_srv.shutdown();
    let _ = gql_thread.join();

    // =========================================================================
    // Pass 13 Live PG16 Oracle: Lock-Free Optimistic-Lease Multi-Worker Cluster
    // Queue (8 competing PG16 TCP connections, heartbeat renewal, dead-worker
    // takeover, zombie fencing, idempotent complete, retry/DLQ/reaper) +
    // OpenTelemetry OTLP/JSON W3C traceparent tree + Chaos fault injection
    // =========================================================================
    verify_lock_free_sql_invariants().expect("lock-free SQL invariants");

    let p13_table = "cluster_jobs_p13_live_test";
    let p13_seed =
        PostgresClusterStore::connect_with_table(&url, p13_table).expect("connect p13 pg16 seed");
    p13_seed.init_schema().expect("init p13 schema");

    // 13a. Live PG16 heartbeat renewal keeps active lease alive beyond initial TTL
    let p13_hb_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-p13-pg16-hb",
        "name": "Pass 13 PG16 Heartbeat Job",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Mark",
                "type": "n8n-nodes-base.set",
                "parameters": { "assignments": { "assignments": [{ "name": "hbOk", "value": true, "type": "boolean" }] } }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Mark", "type": "main", "index": 0 }]] } }
    }))
    .expect("p13 hb wf");

    let mut hb_req =
        EnqueueClusterJob::from_workflow(&p13_hb_wf, vec![json!({"seq": 0})], 3).expect("hb req");
    hb_req.job_id = Some("pg16-hb-job".to_string());
    p13_seed.enqueue(hb_req, now_unix_ms()).expect("enqueue hb");

    let hb_worker_store = Arc::new(
        PostgresClusterStore::connect_with_table(&url, p13_table).expect("hb worker conn"),
    );
    let hb_rival_store =
        PostgresClusterStore::connect_with_table(&url, p13_table).expect("hb rival conn");
    let hb_runner = ClusterWorkerRunner::new(
        hb_worker_store,
        ClusterWorkerConfig {
            worker_id: "pg16-hb-live".to_string(),
            lease_ttl_ms: 150,
            heartbeat_interval_ms: 40,
            ..ClusterWorkerConfig::default()
        },
    );
    let hb_out = hb_runner
        .process_one_job_with_hook(move |_| {
            thread::sleep(Duration::from_millis(180));
            let stolen = hb_rival_store
                .claim_next("pg16-hb-rival", now_unix_ms(), 5_000)
                .expect("rival claim");
            assert!(
                stolen.is_none(),
                "rival MUST NOT steal PG16 lease kept alive by heartbeats"
            );
            thread::sleep(Duration::from_millis(50));
        })
        .expect("hb process");
    match hb_out {
        WorkerJobOutcome::Completed {
            heartbeats_renewed, ..
        } => {
            assert!(
                heartbeats_renewed >= 2,
                "expected >=2 PG16 heartbeats renewed, got {heartbeats_renewed}"
            );
        }
        other => panic!("expected PG16 heartbeat job Completed, got {:?}", other),
    }

    // 13b. 8 competing PG16 TCP worker connections claiming & executing 32 jobs concurrently
    //      with 4 simulated dead-worker expired leases -> 0 double-executions, >=4 takeovers!
    let p13_table_conc = "cluster_jobs_p13_conc_live";
    let conc_seed =
        PostgresClusterStore::connect_with_table(&url, p13_table_conc).expect("connect conc seed");
    conc_seed.init_schema().expect("init conc schema");

    let p13_conc_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-p13-pg16-conc",
        "name": "Pass 13 PG16 Concurrent Job",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Compute",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "assignments": {
                        "assignments": [
                            { "name": "seq", "value": "={{ $json.seq }}", "type": "number" },
                            { "name": "ok", "value": true, "type": "boolean" }
                        ]
                    }
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Compute", "type": "main", "index": 0 }]] } }
    }))
    .expect("p13 conc wf");

    let t_start = now_unix_ms();
    let total_pg_jobs = 32usize;
    for i in 0..total_pg_jobs {
        let mut req =
            EnqueueClusterJob::from_workflow(&p13_conc_wf, vec![json!({"seq": i + 1})], 3)
                .expect("req");
        req.job_id = Some(format!("pg16-c-{i:03}"));
        req.dedupe_key = Some(format!("pg16-dk-{i:03}"));
        req.traceparent = Some(TraceContext::new_root(true).to_traceparent());
        conc_seed.enqueue(req, t_start).expect("enqueue conc");
    }

    // Dead worker claims 4 jobs with 80ms lease and crashes
    let dead_conn =
        PostgresClusterStore::connect_with_table(&url, p13_table_conc).expect("dead worker conn");
    let mut zombie_pg_leases = Vec::new();
    for _ in 0..4 {
        let c = dead_conn
            .claim_next("pg16-dead-worker", t_start, 80)
            .expect("dead claim")
            .expect("job");
        zombie_pg_leases.push(c);
    }
    thread::sleep(Duration::from_millis(140));

    let p13_collector = Arc::new(TraceCollector::new("n8n-rs-pg16-live-oracle"));
    let mut pg_workers: Vec<(String, Arc<dyn ClusterQueueStore>)> = Vec::new();
    for w in 0..8 {
        let conn = PostgresClusterStore::connect_with_table(&url, p13_table_conc)
            .expect("worker pg16 conn");
        pg_workers.push((format!("pg16-worker-{w}"), Arc::new(conn)));
    }
    let pg_reports = run_competing_cluster_workers(
        pg_workers,
        5_000,
        500,
        ExecutionOptions::default(),
        Some(Arc::clone(&p13_collector)),
        Duration::from_secs(25),
    )
    .expect("8 competing PG16 workers finished");
    let owners = verify_zero_double_execution(&pg_reports, total_pg_jobs)
        .expect("ZERO double execution on PG16");
    assert_eq!(owners.len(), total_pg_jobs);

    // Zombie worker stale-lease heartbeats & completions MUST be rejected on PG16
    for z in &zombie_pg_leases {
        let ztok = z.lease_token.as_deref().unwrap_or("");
        assert_eq!(
            dead_conn
                .renew_lease(
                    &z.job_id,
                    "pg16-dead-worker",
                    ztok,
                    z.lease_version,
                    now_unix_ms(),
                    5_000
                )
                .expect("z renew"),
            HeartbeatOutcome::LostLease
        );
        let zc = dead_conn
            .complete_job(
                &z.job_id,
                "pg16-dead-worker",
                ztok,
                z.lease_version,
                now_unix_ms(),
                "exec-z-stale",
                &json!({"stale": true}),
            )
            .expect("z complete");
        assert!(matches!(zc, CompleteOutcome::StaleLease { .. }));
    }

    // Idempotent completion replay on an already-completed PG16 row
    let done0 = conc_seed
        .get_job("pg16-c-000")
        .expect("get job 0")
        .expect("exists");
    let idem0 = conc_seed
        .complete_job(
            &done0.job_id,
            done0.worker_id.as_deref().unwrap_or(""),
            done0.lease_token.as_deref().unwrap_or(""),
            done0.lease_version,
            now_unix_ms(),
            done0.execution_id.as_deref().unwrap_or("e0"),
            &json!({"ok": true}),
        )
        .expect("idem complete");
    assert_eq!(idem0, CompleteOutcome::AlreadyCompletedIdempotent);

    let conc_stats = conc_seed.stats(now_unix_ms()).expect("conc stats");
    assert_eq!(conc_stats.completed, total_pg_jobs as u64);
    assert!(
        conc_stats.total_takeovers >= 4,
        "expected >=4 PG16 dead-worker takeovers, got {}",
        conc_stats.total_takeovers
    );

    // 13c. Live PG16 fail_job retry backoff -> dead_letter & reap_exhausted_leases
    let mut fail_req = EnqueueClusterJob::from_workflow(&p13_conc_wf, vec![json!({"seq": 999})], 2)
        .expect("fail req");
    fail_req.job_id = Some("pg16-fail-dlq".to_string());
    conc_seed.enqueue(fail_req, 1_000_000).expect("enq fail");
    let fc1 = conc_seed
        .claim_next("pg16-fw", 1_000_000, 5_000)
        .expect("fc1")
        .expect("job");
    assert!(matches!(
        conc_seed
            .fail_job(
                &fc1.job_id,
                "pg16-fw",
                fc1.lease_token.as_deref().unwrap_or(""),
                fc1.lease_version,
                1_000_050,
                &format!("connection failed to {url}"),
                200,
            )
            .expect("fail 1"),
        FailOutcome::RequeuedForRetry {
            attempt: 1,
            max_attempts: 2,
            available_at_ms: 1_000_250
        }
    ));
    let fc2 = conc_seed
        .claim_next("pg16-fw", 1_000_250, 100)
        .expect("fc2")
        .expect("requeued job");
    assert_eq!(fc2.attempt, 2);
    // Let attempt 2 expire -> reap_exhausted_leases moves it directly to dead_letter!
    let reaped = conc_seed
        .reap_exhausted_leases(1_001_000)
        .expect("reap pg16");
    assert_eq!(reaped, vec!["pg16-fail-dlq".to_string()]);
    let dead_rec = conc_seed
        .get_job("pg16-fail-dlq")
        .expect("get")
        .expect("exists");
    assert_eq!(dead_rec.status, "dead_letter");
    assert!(
        !dead_rec
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains(PG_PASS),
        "PG16 password leaked into cluster_jobs.last_error!"
    );

    // 13d. Validate OTLP/JSON resourceSpans tree across all 32 PG16 cluster executions + zero PG_PASS leak
    let p13_otlp = p13_collector.export_otlp_json();
    let p13_val = validate_otlp_span_tree(&p13_otlp, None);
    assert!(
        p13_val.valid,
        "Pass 13 PG16 OTLP span tree invalid: {:?}",
        p13_val.errors
    );
    assert_eq!(p13_val.distinct_trace_ids.len(), total_pg_jobs);
    let p13_otlp_str = serde_json::to_string(&p13_otlp).expect("serialize otlp");
    assert!(!p13_otlp_str.contains(PG_PASS));

    // 13e. Chaos fault injection check (circuit breaker + DLQ + OTLP)
    let p13_chaos_wf: Workflow = serde_json::from_value(json!({
        "id": "wf-p13-chaos-oracle",
        "name": "Pass 13 Live Chaos",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "Upstream",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "method": "GET",
                    "url": "http://127.0.0.1:1/upstream",
                    "circuitBreaker": { "failureThreshold": 2, "resetTimeoutMs": 60000 }
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "Upstream", "type": "main", "index": 0 }]] } }
    }))
    .expect("chaos wf");
    let p13_chaos_rep = run_chaos_experiment(
        &p13_chaos_wf,
        vec![json!({})],
        &ChaosExperimentConfig {
            rules: vec![ChaosFaultRule::always("Upstream", ChaosFaultKind::Http500)],
            runs: 3,
            capture_dlq: true,
            collect_otlp_traces: true,
            expectations: ChaosExpectations {
                expect_circuit_open: true,
                expect_dlq_capture: true,
                min_injections: Some(2),
                ..ChaosExpectations::default()
            },
            ..ChaosExperimentConfig::default()
        },
    )
    .expect("chaos oracle");
    assert!(p13_chaos_rep.verdict.passed);
    assert_eq!(p13_chaos_rep.circuit_short_circuited_runs, 1);

    // =========================================================================
    // Pass 14 Live PG16 Oracle: Canary Workflow Splitter & Auto-Rollback
    // Controller + SchemaValidate Draft-2020-12 Contract Gate + In-Memory
    // SqlTransform Analytical Rollup -> Live PG16 UPSERT RETURNING *
    // =========================================================================
    let p14_ddl_wf: Workflow = serde_json::from_value(json!({
        "name": "Pass 14 Live PG16 DDL",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "CreateTable",
                "type": "n8n-nodes-base.postgres",
                "parameters": {
                    "connectionString": url,
                    "operation": "executeQuery",
                    "query": "CREATE TABLE IF NOT EXISTS p14_live_canary_metrics (req_key TEXT NOT NULL, version TEXT NOT NULL, region TEXT NOT NULL, orders_cnt INTEGER NOT NULL, net_total INTEGER NOT NULL, PRIMARY KEY (req_key, region))"
                }
            }
        ],
        "connections": { "Start": { "main": [[{ "node": "CreateTable", "type": "main", "index": 0 }]] } }
    }))
    .expect("p14 ddl wf");
    execute_workflow_with_options(
        &p14_ddl_wf,
        vec![json!({})],
        &ExecutionOptions {
            live_postgres: true,
            ..ExecutionOptions::default()
        },
    )
    .expect("p14 create table");

    let build_p14_wf = |ver: &str| -> Workflow {
        serde_json::from_value(json!({
            "id": "wf-p14-live-pg16",
            "name": format!("Pass 14 PG16 Canary {ver}"),
            "active": true,
            "nodes": [
                {
                    "id": "1",
                    "name": "Hook",
                    "type": "n8n-nodes-base.webhook",
                    "parameters": { "path": "p14-live-rollup", "httpMethod": "POST" }
                },
                {
                    "id": "2",
                    "name": "SplitLines",
                    "type": "n8n-nodes-base.splitOut",
                    "parameters": { "fieldToSplitOut": "body.lines" }
                },
                {
                    "id": "3",
                    "name": "SchemaGate",
                    "type": "n8n-nodes-base.schemaValidate",
                    "parameters": {
                        "schema": {
                            "type": "object",
                            "required": ["reqKey", "region", "amount"],
                            "additionalProperties": false,
                            "properties": {
                                "reqKey": { "type": "string", "minLength": 2 },
                                "region": { "enum": ["EU", "US"] },
                                "amount": { "type": "number", "minimum": 1 }
                            }
                        }
                    }
                },
                {
                    "id": "4",
                    "name": "SqlAnalytics",
                    "type": "n8n-nodes-base.sqlTransform",
                    "parameters": {
                        "query": format!("SELECT reqKey, '{}' AS version, region, COUNT(*) AS orders_cnt, SUM(amount) AS net_total FROM items GROUP BY reqKey, region ORDER BY region ASC", ver)
                    }
                },
                {
                    "id": "5",
                    "name": "PgUpsert",
                    "type": "n8n-nodes-base.postgres",
                    "parameters": {
                        "connectionString": url,
                        "operation": "executeQuery",
                        "query": "INSERT INTO p14_live_canary_metrics (req_key, version, region, orders_cnt, net_total) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (req_key, region) DO UPDATE SET version = EXCLUDED.version, orders_cnt = EXCLUDED.orders_cnt, net_total = EXCLUDED.net_total RETURNING req_key, version, region, orders_cnt, net_total",
                        "queryParams": ["={{ $json.reqKey }}", "={{ $json.version }}", "={{ $json.region }}", "={{ $json.orders_cnt }}", "={{ $json.net_total }}"]
                    }
                },
                {
                    "id": "6",
                    "name": "Agg",
                    "type": "n8n-nodes-base.aggregate",
                    "parameters": { "aggregate": "aggregateAllItemData", "destinationFieldName": "rows" }
                },
                {
                    "id": "7",
                    "name": "RespondOk",
                    "type": "n8n-nodes-base.respondToWebhook",
                    "parameters": {
                        "respondWith": "json",
                        "responseCode": 200,
                        "responseBody": format!("={{{{ {{ \"version\": \"{ver}\", \"rows\": $json.rows }} }}}}")
                    }
                },
                {
                    "id": "8",
                    "name": "RespondBad",
                    "type": "n8n-nodes-base.respondToWebhook",
                    "parameters": {
                        "respondWith": "json",
                        "responseCode": 422,
                        "responseBody": "={{ { \"rejected\": true, \"errors\": $json.errors } }}"
                    }
                }
            ],
            "connections": {
                "Hook": { "main": [[{ "node": "SplitLines", "type": "main", "index": 0 }]] },
                "SplitLines": { "main": [[{ "node": "SchemaGate", "type": "main", "index": 0 }]] },
                "SchemaGate": {
                    "main": [
                        [{ "node": "SqlAnalytics", "type": "main", "index": 0 }],
                        [{ "node": "RespondBad", "type": "main", "index": 0 }]
                    ]
                },
                "SqlAnalytics": { "main": [[{ "node": "PgUpsert", "type": "main", "index": 0 }]] },
                "PgUpsert": { "main": [[{ "node": "Agg", "type": "main", "index": 0 }]] },
                "Agg": { "main": [[{ "node": "RespondOk", "type": "main", "index": 0 }]] }
            }
        }))
        .expect("p14 wf")
    };

    let p14_v1 = build_p14_wf("v1-stable");
    let p14_v2_broken: Workflow = serde_json::from_value(json!({
        "id": "wf-p14-live-pg16",
        "name": "Pass 14 PG16 Canary v2-broken",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Hook",
                "type": "n8n-nodes-base.webhook",
                "parameters": { "path": "p14-live-rollup", "httpMethod": "POST" }
            },
            {
                "id": "2",
                "name": "Boom",
                "type": "n8n-nodes-base.stopAndError",
                "parameters": { "errorMessage": "v2 canary regression" }
            }
        ],
        "connections": { "Hook": { "main": [[{ "node": "Boom", "type": "main", "index": 0 }]] } }
    }))
    .expect("p14 v2 broken");
    let p14_v3_fixed = build_p14_wf("v3-canary");

    let p14_api_key = "p14-live-oracle-admin";
    let p14_srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        inline_workflows: vec![p14_v1],
        api_keys: vec![ApiKeySpec {
            key: p14_api_key.into(),
            tenant_id: "default".into(),
            role: TenantRole::Admin,
            subject: "pg16-release".into(),
            scopes: vec!["*".into()],
        }],
        live_postgres: true,
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .expect("start p14 live server");

    let p14_api_hdrs = BTreeMap::from([
        ("X-N8N-API-KEY".into(), p14_api_key.into()),
        ("Content-Type".into(), "application/json".into()),
    ]);

    // 14a. Stage broken v2 canary at 100%, trip auto-rollback at 3 samples
    let cfg_v2 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/api/v1/workflows/wf-p14-live-pg16/canary",
            p14_srv.base_url()
        ),
        headers: p14_api_hdrs.clone(),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({
            "canaryWorkflow": p14_v2_broken,
            "weightPct": 100,
            "maxErrorRatePct": 10.0,
            "minSamples": 3
        })),
        timeout_ms: 5_000,
    })
    .expect("stage p14 v2");
    assert_eq!(cfg_v2.status, 200);

    for i in 1..=3 {
        let r = execute_http_request(&HttpRequestSpec {
            method: "POST".into(),
            url: format!("{}/webhook/p14-live-rollup", p14_srv.base_url()),
            headers: BTreeMap::from([
                ("Content-Type".into(), "application/json".into()),
                ("Idempotency-Key".into(), format!("live-p14-fail-{i}")),
            ]),
            query: BTreeMap::new(),
            body: None,
            body_json: Some(
                json!({ "lines": [{ "reqKey": format!("k-{i}"), "region": "EU", "amount": 50 }] }),
            ),
            timeout_ms: 5_000,
        })
        .expect("v2 fail req");
        assert_eq!(r.status, 500);
        if i == 3 {
            assert_eq!(
                r.headers
                    .get("x-canary-auto-rolled-back")
                    .map(String::as_str),
                Some("true")
            );
        }
    }

    // 14b. Retry same Idempotency-Key -> recovers on stable v1 -> writes rolled-up PG16 row!
    let recov = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/p14-live-rollup", p14_srv.base_url()),
        headers: BTreeMap::from([
            ("Content-Type".into(), "application/json".into()),
            ("Idempotency-Key".into(), "live-p14-fail-3".into()),
        ]),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({
            "lines": [
                { "reqKey": "k-recov", "region": "EU", "amount": 75 },
                { "reqKey": "k-recov", "region": "EU", "amount": 125 }
            ]
        })),
        timeout_ms: 5_000,
    })
    .expect("recov req");
    assert_eq!(recov.status, 200);
    assert_eq!(recov.body_json["version"], json!("v1-stable"));
    assert_eq!(recov.body_json["rows"][0]["orders_cnt"], json!(2));
    assert_eq!(recov.body_json["rows"][0]["net_total"], json!(200));

    // 14c. Contract violation -> 422 JSON-Pointer error, zero bad PG16 rows
    let bad_req = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{}/webhook/p14-live-rollup", p14_srv.base_url()),
        headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({ "lines": [{ "reqKey": "bad", "region": "APAC", "amount": -1 }] })),
        timeout_ms: 5_000,
    })
    .expect("bad contract req");
    assert_eq!(bad_req.status, 422);
    assert_eq!(bad_req.body_json["rejected"], json!(true));

    // 14d. Stage fixed v3 canary at 50%, send deterministic split traffic to PG16, then promote!
    let cfg_v3 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/api/v1/workflows/wf-p14-live-pg16/canary",
            p14_srv.base_url()
        ),
        headers: p14_api_hdrs.clone(),
        query: BTreeMap::new(),
        body: None,
        body_json: Some(json!({
            "stableVersion": 1,
            "canaryWorkflow": p14_v3_fixed,
            "weightPct": 50,
            "maxErrorRatePct": 5.0,
            "minSamples": 5
        })),
        timeout_ms: 5_000,
    })
    .expect("stage v3");
    assert_eq!(cfg_v3.status, 200);

    let mut seen_v1 = 0usize;
    let mut seen_v3 = 0usize;
    for i in 0..12 {
        let r = execute_http_request(&HttpRequestSpec {
            method: "POST".into(),
            url: format!("{}/webhook/p14-live-rollup", p14_srv.base_url()),
            headers: BTreeMap::from([
                ("Content-Type".into(), "application/json".into()),
                ("X-Canary-Key".into(), format!("pg16-split-{i}")),
            ]),
            query: BTreeMap::new(),
            body: None,
            body_json: Some(json!({
                "lines": [{ "reqKey": format!("split-{i}"), "region": "US", "amount": 10 + i }]
            })),
            timeout_ms: 5_000,
        })
        .expect("split req");
        assert_eq!(r.status, 200);
        if r.body_json["version"] == json!("v1-stable") {
            seen_v1 += 1;
        } else if r.body_json["version"] == json!("v3-canary") {
            seen_v3 += 1;
        }
    }
    assert!(
        seen_v1 > 0 && seen_v3 > 0,
        "expected both v1 ({seen_v1}) and v3 ({seen_v3}) on live PG16 split"
    );

    let prom_v3 = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!(
            "{}/api/v1/workflows/wf-p14-live-pg16/canary/promote",
            p14_srv.base_url()
        ),
        headers: p14_api_hdrs,
        query: BTreeMap::new(),
        body: Some("{}".into()),
        body_json: None,
        timeout_ms: 5_000,
    })
    .expect("promote v3");
    assert_eq!(prom_v3.status, 200);
    assert_eq!(prom_v3.body_json["state"], json!("promoted"));
    assert_eq!(prom_v3.body_json["stable_version"], json!(3));

    let p14_prom_text = p14_srv.render_prometheus();
    assert!(p14_prom_text.contains("n8n_rs_canary_requests_total"));
    assert!(p14_prom_text.contains("n8n_rs_canary_rollbacks_total"));
    assert!(!p14_prom_text.contains(PG_PASS));

    p14_srv.shutdown();
}
