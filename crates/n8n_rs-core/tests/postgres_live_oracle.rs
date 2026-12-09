use n8n_rs_core::{
    execute_workflow_with_options, CredentialCipher, ExecutionOptions, Storage, Workflow,
};
use serde_json::{json, Value};
use std::process::Command;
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
}
