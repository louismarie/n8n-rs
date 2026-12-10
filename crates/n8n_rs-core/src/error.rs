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

    #[error("SSRF blocked request to '{url}': {reason}")]
    SsrfBlocked { url: String, reason: String },

    #[error("http response exceeded maximum allowed size ({max_bytes} bytes)")]
    HttpResponseLimitExceeded { max_bytes: usize },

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

    #[error("code sandbox error at node '{node}': {message}")]
    CodeSandbox { node: String, message: String },

    #[error("code sandbox instruction budget ({max_instructions}) exceeded at node '{node}'")]
    CodeSandboxBudgetExceeded {
        node: String,
        max_instructions: usize,
    },

    #[error("code sandbox memory limit ({max_bytes} bytes) exceeded at node '{node}'")]
    CodeSandboxMemoryExceeded { node: String, max_bytes: usize },

    #[error("sub-workflow recursion depth limit ({max_depth}) exceeded at node '{node}'")]
    SubworkflowDepthExceeded { node: String, max_depth: usize },

    #[error("sub-workflow cycle detected at node '{node}': {cycle}")]
    SubworkflowCycleDetected { node: String, cycle: String },

    #[error("AI agent node '{node}' exceeded maxIterations limit ({max_iterations})")]
    AgentMaxIterationsExceeded { node: String, max_iterations: usize },

    #[error(
        "circuit breaker '{key}' for node '{node}' is {state} (retry after {retry_after_ms}ms)"
    )]
    CircuitOpen {
        node: String,
        key: String,
        state: String,
        retry_after_ms: u64,
    },

    #[error("concurrency bulkhead '{key}' for node '{node}' rejected request (active={active}, max={max_concurrent})")]
    BulkheadRejected {
        node: String,
        key: String,
        active: usize,
        max_concurrent: usize,
    },

    #[error("storage error: {0}")]
    Storage(String),

    #[error("credential crypto error: {0}")]
    Crypto(String),

    #[error("server error: {0}")]
    Server(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),
}
