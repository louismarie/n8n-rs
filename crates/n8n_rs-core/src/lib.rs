#![forbid(unsafe_code)]

pub mod code_node;
pub mod conditions;
pub mod engine;
pub mod error;
pub mod expr;
pub mod http_client;
pub mod nodes;
pub mod nodes_ext;
pub mod server;
pub mod storage;
pub mod workflow;

pub use code_node::{execute_code_node, DEFAULT_CODE_MAX_INSTRUCTIONS};
pub use engine::{
    execute_workflow, execute_workflow_with_options, ExecutionErrorRecord, ExecutionOptions,
    ExecutionResult, NodeExecutionTrace,
};
pub use error::EngineError;
pub use expr::{eval_raw_expression, evaluate_string, evaluate_value, ExprContext};
pub use http_client::{execute_http_request, HttpRequestSpec, HttpResponse, RecordedHttpRequest};
pub use nodes_ext::{cron_matches, parse_csv, stringify_csv, WebhookResponseSpec};
pub use server::{RegisteredWebhook, ServerConfig, WebhookServer, WebhookServerHandle};
pub use storage::{
    CredentialCipher, CredentialRecord, CredentialSummary, ExecutionLogRecord, Storage,
    StoredWorkflowRecord,
};
pub use workflow::{
    parse_workflow, validate_workflow, ConnectionTarget, NodeConnections, OnErrorMode,
    ValidationReport, Workflow, WorkflowNode, WorkflowSettings,
};
