use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("workflow error: {0}")]
    InvalidWorkflow(String),

    #[error("json parse error: {0}")]
    JsonParse(#[from] serde_json::Error),

    #[error("expression error: {0}")]
    Expression(String),

    #[error("node '{node}' execution failed: {message}")]
    NodeExecutionFailed { node: String, message: String },

    #[error("http request error: {0}")]
    Http(String),

    #[error("cycle detected at node '{0}'")]
    CycleDetected(String),

    #[error("execution step limit ({max_steps}) exceeded at node '{last_node}'")]
    MaxStepsExceeded { max_steps: usize, last_node: String },

    #[error("execution item limit ({max_items}) exceeded at node '{node}' (items={actual_items})")]
    MaxItemsExceeded {
        max_items: usize,
        actual_items: usize,
        node: String,
    },

    #[error("execution payload limit ({max_value_nodes} JSON nodes) exceeded at node '{node}'")]
    MaxPayloadExceeded {
        max_value_nodes: usize,
        node: String,
    },
}
