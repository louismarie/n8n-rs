#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use n8n_rs_core::{
    execute_workflow_with_options, parse_workflow, validate_workflow, ExecutionOptions,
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
        None => {
            println!(
                "n8n-rs v{} — run `n8n-rs execute --file <workflow.json>` or `n8n-rs validate --file <workflow.json>`.",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
    }
}
