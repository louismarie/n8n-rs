#![forbid(unsafe_code)]

pub mod conditions;
pub mod engine;
pub mod error;
pub mod expr;
pub mod http_client;
pub mod nodes;
pub mod workflow;

pub use engine::{
    execute_workflow, execute_workflow_with_options, ExecutionErrorRecord, ExecutionOptions,
    ExecutionResult, NodeExecutionTrace,
};
pub use error::EngineError;
pub use expr::{eval_raw_expression, evaluate_string, evaluate_value, ExprContext};
pub use http_client::{HttpRequestSpec, HttpResponse, RecordedHttpRequest};
pub use workflow::{
    parse_workflow, validate_workflow, ConnectionTarget, NodeConnections, OnErrorMode,
    ValidationReport, Workflow, WorkflowNode, WorkflowSettings,
};
