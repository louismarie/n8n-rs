#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use n8n_rs_core::{
    execute_workflow_with_options, parse_workflow, validate_workflow, CredentialCipher,
    ExecutionOptions, ServerConfig, Storage, WebhookServer,
};
use serde_json::{Map, Value};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "n8n-rs",
    version,
    about = "High-throughput Rust workflow execution engine compatible with n8n JSON workflow graphs."
)]
struct Cli {
    /// Print target upstream compatibility info
    #[arg(long)]
    info: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Execute an n8n workflow JSON file
    Execute {
        /// Path to the n8n workflow JSON file
        #[arg(long)]
        file: PathBuf,

        /// Optional path to a JSON file containing input items (array or single object)
        #[arg(long)]
        input: Option<PathBuf>,

        /// Emit deterministic JSON output (execution trace, node outputs, errors, HTTP log)
        #[arg(long)]
        json: bool,

        /// Maximum execution steps (cycle guard)
        #[arg(long, default_value_t = 10_000)]
        max_steps: usize,

        /// Maximum items processed/buffered across execution (fan-out guard)
        #[arg(long, default_value_t = 100_000)]
        max_items: usize,
    },

    /// Validate an n8n workflow JSON file without executing it
    Validate {
        /// Path to the n8n workflow JSON file
        #[arg(long)]
        file: PathBuf,

        /// Emit validation report as JSON
        #[arg(long)]
        json: bool,
    },

    /// Start the live webhook & REST API server with SQLite execution persistence
    Serve {
        /// Directory containing n8n workflow JSON files to load
        #[arg(long)]
        workflows: PathBuf,

        /// Path to SQLite database file (use ":memory:" for ephemeral storage)
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// TCP port to listen on (0 binds an ephemeral port)
        #[arg(long, default_value_t = 5678)]
        port: u16,

        /// Bind host address
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        /// Optional encryption key (defaults to N8N_ENCRYPTION_KEY env var)
        #[arg(long)]
        encryption_key: Option<String>,
    },

    /// Manage AES-256-GCM encrypted credentials in SQLite
    Credentials {
        #[command(subcommand)]
        action: CredentialAction,
    },

    /// Inspect and replay failed executions from the persistent SQLite Dead-Letter Queue (DLQ)
    Dlq {
        #[command(subcommand)]
        action: DlqAction,
    },
}

#[derive(Debug, Subcommand)]
enum DlqAction {
    /// List Dead-Letter Queue entries (strictly secret-redacted)
    List {
        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Filter by status (pending | replayed | replay_failed)
        #[arg(long)]
        status: Option<String>,

        /// Filter by workflow ID
        #[arg(long)]
        workflow_id: Option<String>,

        /// Maximum records to return
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },

    /// Show a single Dead-Letter Queue entry by ID
    Show {
        /// Dead-Letter Queue entry ID (e.g. dlq-...)
        id: String,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,
    },

    /// Replay a failed workflow execution from the Dead-Letter Queue
    Replay {
        /// Dead-Letter Queue entry ID to replay (e.g. dlq-...)
        id: String,

        /// Path to SQLite database file
        #[arg(long, default_value = "n8n-rs.db")]
        db: PathBuf,

        /// Optional encryption key for loading stored credentials (defaults to N8N_ENCRYPTION_KEY)
        #[arg(long)]
        encryption_key: Option<String>,

        /// Resume strictly from the failed node using persisted partial outputs
        #[arg(long)]
        from_failed_node: bool,

        /// Enable live PostgreSQL wire protocol during replay
        #[arg(long)]
        live_postgres: bool,

        /// Emit full JSON replay outcome
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CredentialAction {
    /// Encrypt and store a credential in SQLite using N8N_ENCRYPTION_KEY
    Set {
        /// Path to SQLite database file
        #[arg(long)]
        db: PathBuf,

        /// Unique credential ID
        #[arg(long)]
        id: String,

        /// Human-readable credential name
        #[arg(long)]
        name: String,

        /// Credential type (httpBearerAuth | httpBasicAuth | httpHeaderAuth)
        #[arg(long = "type")]
        cred_type: String,

        /// JSON credential payload (e.g. '{"token":"secret"}')
        #[arg(long)]
        data: String,

        /// Optional encryption key (defaults to N8N_ENCRYPTION_KEY env var)
        #[arg(long)]
        encryption_key: Option<String>,
    },

    /// List stored credential metadata (never prints secret payloads)
    List {
        /// Path to SQLite database file
        #[arg(long)]
        db: PathBuf,
    },

    /// Atomically re-encrypt all stored SQLite credentials from an old key to a new key
    RotateKey {
        /// Path to SQLite database file
        #[arg(long)]
        db: PathBuf,

        /// Previous encryption key (defaults to N8N_OLD_ENCRYPTION_KEY env var)
        #[arg(long)]
        old_key: Option<String>,

        /// New encryption key (defaults to N8N_ENCRYPTION_KEY env var)
        #[arg(long)]
        new_key: Option<String>,
    },
}

fn load_input_items(path: Option<&PathBuf>) -> Result<Vec<Value>, String> {
    let Some(p) = path else {
        return Ok(vec![Value::Object(Map::new())]);
    };
    let raw = fs::read_to_string(p)
        .map_err(|e| format!("failed to read input file '{}': {e}", p.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse input JSON '{}': {e}", p.display()))?;
    match val {
        Value::Array(items) => Ok(items),
        other => Ok(vec![other]),
    }
}

fn run_execute(
    file: &PathBuf,
    input: Option<&PathBuf>,
    as_json: bool,
    max_steps: usize,
    max_items: usize,
) -> Result<(), String> {
    let raw = fs::read_to_string(file)
        .map_err(|e| format!("failed to read workflow '{}': {e}", file.display()))?;
    let wf = parse_workflow(&raw)
        .map_err(|e| format!("failed to parse workflow '{}': {e}", file.display()))?;
    let items = load_input_items(input)?;
    let opts = ExecutionOptions {
        max_steps,
        max_items,
        ..ExecutionOptions::default()
    };

    let result = execute_workflow_with_options(&wf, items, &opts)
        .map_err(|e| format!("workflow execution failed: {e}"))?;

    if as_json {
        let out = serde_json::to_string_pretty(&result)
            .map_err(|e| format!("failed to serialize result: {e}"))?;
        println!("{out}");
    } else {
        println!(
            "Workflow '{}' executed {} step(s) in {} us",
            if wf.name.is_empty() {
                "(unnamed)"
            } else {
                wf.name.as_str()
            },
            result.trace.len(),
            result.total_duration_us
        );
        for step in &result.trace {
            let mut flags = Vec::new();
            if step.disabled {
                flags.push("disabled");
            }
            if step.pinned {
                flags.push("pinned");
            }
            if step.error.is_some() {
                flags.push("error");
            }
            let suffix = if flags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", flags.join(", "))
            };
            println!(
                "  - {} ({}) [run {}]: in={} out={:?} ({} us){}",
                step.node_name,
                step.node_type,
                step.run_index,
                step.input_count,
                step.output_counts,
                step.duration_us,
                suffix
            );
        }
        if !result.http_requests.is_empty() {
            println!("HTTP requests recorded: {}", result.http_requests.len());
        }
        if !result.errors.is_empty() {
            println!("Captured non-fatal errors: {}", result.errors.len());
        }
    }
    Ok(())
}

fn run_validate(file: &PathBuf, as_json: bool) -> Result<bool, String> {
    let raw = fs::read_to_string(file)
        .map_err(|e| format!("failed to read workflow '{}': {e}", file.display()))?;
    let wf = parse_workflow(&raw)
        .map_err(|e| format!("failed to parse workflow '{}': {e}", file.display()))?;
    let report = validate_workflow(&wf);

    if as_json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize validation report: {e}"))?;
        println!("{out}");
    } else {
        let status = if report.valid { "VALID" } else { "INVALID" };
        println!(
            "{status}: '{}' (nodes={}, triggers={}, connections={}, disabled={}, pinned={})",
            if report.workflow_name.is_empty() {
                "(unnamed)"
            } else {
                report.workflow_name.as_str()
            },
            report.node_count,
            report.trigger_count,
            report.connection_count,
            report.disabled_count,
            report.pinned_node_count
        );
        for w in &report.warnings {
            println!("  warning: {w}");
        }
        for e in &report.errors {
            eprintln!("  error: {e}");
        }
    }
    Ok(report.valid)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.info {
        println!(
            "n8n-rs v{} targeting compatibility with n8n-io/n8n (TypeScript/Node.js)",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }

    match cli.command {
        Some(Command::Execute {
            file,
            input,
            json,
            max_steps,
            max_items,
        }) => match run_execute(&file, input.as_ref(), json, max_steps, max_items) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Validate { file, json }) => match run_validate(&file, json) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Serve {
            workflows,
            db,
            port,
            host,
            encryption_key,
        }) => {
            let cfg = ServerConfig {
                host,
                port,
                workflows_dir: Some(workflows),
                inline_workflows: Vec::new(),
                db_path: Some(db),
                encryption_key,
                ..ServerConfig::default()
            };
            match WebhookServer::run_blocking(cfg) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::Credentials { action }) => match run_credentials(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Dlq { action }) => match run_dlq(action) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        None => {
            println!(
                "n8n-rs v{} — run `n8n-rs execute`, `n8n-rs validate`, `n8n-rs serve`, `n8n-rs credentials`, or `n8n-rs dlq`.",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
    }
}

fn run_credentials(action: CredentialAction) -> Result<(), String> {
    match action {
        CredentialAction::Set {
            db,
            id,
            name,
            cred_type,
            data,
            encryption_key,
        } => {
            let cipher = match encryption_key {
                Some(k) => CredentialCipher::from_passphrase(&k),
                None => CredentialCipher::from_env(),
            }
            .map_err(|e| e.to_string())?;
            let payload: Value = serde_json::from_str(&data)
                .map_err(|e| format!("invalid credential JSON payload: {e}"))?;
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            storage
                .save_credential(&cipher, &id, &name, &cred_type, &payload)
                .map_err(|e| e.to_string())?;
            println!("Stored encrypted credential '{name}' (id={id}, type={cred_type})");
            Ok(())
        }
        CredentialAction::List { db } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let list = storage
                .list_credential_summaries()
                .map_err(|e| e.to_string())?;
            let out = serde_json::to_string_pretty(&list)
                .map_err(|e| format!("failed serializing credential list: {e}"))?;
            println!("{out}");
            Ok(())
        }
        CredentialAction::RotateKey {
            db,
            old_key,
            new_key,
        } => {
            let old_cipher = match old_key {
                Some(k) => CredentialCipher::from_passphrase(&k),
                None => {
                    let env_old = std::env::var("N8N_OLD_ENCRYPTION_KEY").map_err(|_| {
                        "missing --old-key and environment variable N8N_OLD_ENCRYPTION_KEY is not set"
                            .to_string()
                    })?;
                    CredentialCipher::from_passphrase(&env_old)
                }
            }
            .map_err(|e| e.to_string())?;
            let new_cipher = match new_key {
                Some(k) => CredentialCipher::from_passphrase(&k),
                None => CredentialCipher::from_env(),
            }
            .map_err(|e| e.to_string())?;
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let rotated = storage
                .rotate_credential_key(&old_cipher, &new_cipher)
                .map_err(|e| e.to_string())?;
            println!("Rotated encryption key for {rotated} credential(s)");
            Ok(())
        }
    }
}

fn run_dlq(action: DlqAction) -> Result<(), String> {
    match action {
        DlqAction::List {
            db,
            status,
            workflow_id,
            limit,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let entries = storage
                .list_dead_letters(status.as_deref(), workflow_id.as_deref(), limit)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&entries)
                    .map_err(|e| format!("failed serializing DLQ list: {e}"))?;
                println!("{out}");
            } else if entries.is_empty() {
                println!("No Dead-Letter Queue entries found.");
            } else {
                for rec in &entries {
                    println!(
                        "{}  status={}  workflow={} ({})  failed_node={}  replays={}  error={}",
                        rec.id,
                        rec.status,
                        rec.workflow_id,
                        rec.workflow_name,
                        rec.failed_node.as_deref().unwrap_or("-"),
                        rec.replay_count,
                        rec.error_message
                    );
                }
            }
            Ok(())
        }
        DlqAction::Show { id, db } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let rec = storage
                .get_dead_letter(&id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("dead-letter entry '{id}' not found"))?;
            let out = serde_json::to_string_pretty(&rec)
                .map_err(|e| format!("failed serializing DLQ entry: {e}"))?;
            println!("{out}");
            Ok(())
        }
        DlqAction::Replay {
            id,
            db,
            encryption_key,
            from_failed_node,
            live_postgres,
            json,
        } => {
            let storage = Storage::open(&db).map_err(|e| e.to_string())?;
            let cipher_opt =
                match encryption_key.or_else(|| std::env::var("N8N_ENCRYPTION_KEY").ok()) {
                    Some(k) if !k.is_empty() => {
                        Some(CredentialCipher::from_passphrase(&k).map_err(|e| e.to_string())?)
                    }
                    _ => None,
                };
            let credentials = match cipher_opt {
                Some(ref c) => storage.load_all_credentials(c).map_err(|e| e.to_string())?,
                None => std::collections::BTreeMap::new(),
            };
            let opts = ExecutionOptions {
                credentials,
                live_postgres,
                ..ExecutionOptions::default()
            };
            let outcome = storage
                .replay_dead_letter(&id, None, &opts, from_failed_node)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&outcome)
                    .map_err(|e| format!("failed serializing replay outcome: {e}"))?;
                println!("{out}");
            } else {
                println!(
                    "DLQ '{}' replay status={} execution_id={} replay_count={}",
                    outcome.dlq_id, outcome.status, outcome.execution_id, outcome.replay_count
                );
                if let Some(ref err) = outcome.error_message {
                    eprintln!("replay error: {err}");
                }
            }
            if outcome.status == "replayed" {
                Ok(())
            } else {
                Err(outcome
                    .error_message
                    .unwrap_or_else(|| format!("DLQ replay '{id}' failed")))
            }
        }
    }
}
