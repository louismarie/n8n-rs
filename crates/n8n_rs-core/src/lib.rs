#![forbid(unsafe_code)]

pub mod code_node;
pub mod conditions;
pub mod engine;
pub mod error;
pub mod expr;
pub mod http_client;
pub mod nodes;
pub mod nodes_ext;
pub mod nodes_pass3;
pub mod postgres_wire;
pub mod queue;
pub mod server;
pub mod storage;
pub mod workflow;

pub use code_node::{
    execute_code_node, DEFAULT_CODE_MAX_ALLOC_BYTES, DEFAULT_CODE_MAX_INSTRUCTIONS,
    DEFAULT_CODE_MAX_STRING_BYTES,
};
pub use engine::{
    execute_workflow, execute_workflow_capturing_failure, execute_workflow_from_node,
    execute_workflow_from_node_capturing_failure, execute_workflow_with_options,
    ExecutionErrorRecord, ExecutionOptions, ExecutionResult, FailedExecutionSnapshot,
    NodeExecutionTrace,
};
pub use error::EngineError;
pub use expr::{
    eval_raw_expression, evaluate_string, evaluate_value, ExprContext, ExprRuntimeMeta,
};
pub use http_client::{
    execute_http_request, execute_http_request_with_policy, ssrf_block_reason, HttpRequestSpec,
    HttpResponse, HttpSecurityPolicy, RecordedHttpRequest, DEFAULT_MAX_HTTP_REDIRECTS,
    DEFAULT_MAX_HTTP_RESPONSE_BYTES,
};
pub use nodes_ext::{
    compute_wait_resume_token, cron_matches, parse_csv, stringify_csv, WaitResumeToken,
    WebhookResponseSpec,
};
pub use nodes_pass3::{
    constant_time_eq, gunzip_bytes, gzip_bytes, html_to_markdown, make_binary_entry,
    markdown_to_html, parse_postgres_url, rewrite_postgres_placeholders, unzip_bytes, zip_entries,
    PostgresConnectionConfig, RecordedEmail, SqlConnectionPool, MAX_DECOMPRESSED_BYTES,
};
pub use postgres_wire::{redact_postgres_url, rewrite_named_params_to_pg};
pub use queue::{ExecutionQueue, QueueConfig};
pub use server::{
    compute_hmac_sha256_hex, CronTickReport, RegisteredSchedule, RegisteredWebhook, ServerConfig,
    WebhookServer, WebhookServerHandle,
};
pub use storage::{
    collect_credential_secrets, redact_credential_secrets, redact_secrets_in_value,
    CredentialCipher, CredentialRecord, CredentialSummary, ExecutionLogRecord, Storage,
    StoredWorkflowRecord,
};
pub use workflow::{
    parse_workflow, validate_workflow, ConnectionTarget, NodeConnections, OnErrorMode,
    ValidationReport, Workflow, WorkflowNode, WorkflowSettings,
};
