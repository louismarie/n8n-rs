use crate::chaos::ChaosController;
use crate::code_node::{execute_code_node, DEFAULT_CODE_MAX_INSTRUCTIONS};
use crate::conditions::{eval_single_op, evaluate_condition_block, evaluate_node_conditions};
use crate::engine::ExecutionOptions;
use crate::error::EngineError;
use crate::expr::{
    compare_values, evaluate_string, evaluate_value, get_dot_path, is_truthy, number_to_value,
    set_dot_path, value_to_f64, value_to_string, ExprContext, ExprRuntimeMeta,
};
use crate::http_client::{
    execute_http_request_bytes_with_policy, execute_http_request_with_policy, percent_encode,
    HttpRequestSpec, HttpSecurityPolicy, RecordedHttpRequest,
};
use crate::multipart::{build_multipart_form_data, MultipartOutPart, DEFAULT_MULTIPART_BOUNDARY};
use crate::nodes_ai::{
    exec_ai_agent, exec_embeddings_openai, exec_text_splitter, exec_vector_store_in_memory,
    InMemoryVectorStore,
};
use crate::nodes_ext::{
    exec_compare_datasets, exec_crypto, exec_date_time, exec_html, exec_respond_to_webhook,
    exec_schedule_trigger, exec_wait, WaitResumeToken, WebhookResponseSpec,
};
use crate::nodes_formats::{exec_toml_node, exec_xml_hardened, exec_yaml_node};
use crate::nodes_integrations::{exec_aws_s3, exec_github, exec_redis, exec_slack, exec_stripe};
use crate::nodes_pass3::{
    exec_compression, exec_convert_to_file, exec_email_send, exec_jwt, exec_markdown,
    exec_move_binary_data, exec_rename_keys, exec_sql_node, exec_summarize, read_binary_entry,
    RecordedEmail, SqlConnectionPool,
};
use crate::nodes_pass7::{exec_rss_feed_read, exec_spreadsheet_node};
use crate::nodes_pass8::{
    exec_dedupe, exec_durable_queue_node, exec_filter_sql, exec_merge_sql, exec_template,
};
use crate::oauth2::{is_oauth2_cred_type, OAuth2RuntimeState};
use crate::protobuf::exec_protobuf_node;
use crate::schema_validate::exec_schema_validate;
use crate::secrets::SecretsManager;
use crate::sql_transform::exec_sql_transform;
use crate::storage::{redact_credential_secrets, redact_secrets_in_value, CredentialRecord};
use crate::telemetry::{
    now_unix_nanos, OtlpAnyValue, OtlpSpan, OtlpSpanKind, OtlpStatusCode, TraceCollector,
    TraceContext,
};
use crate::webhooks_verify::exec_webhook_verify_node;
use crate::workflow::{OnErrorMode, WorkflowNode};
use base64::Engine as _;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Output produced by executing a single node invocation.
pub struct NodeExecOutcome {
    pub outputs: Vec<Vec<Value>>,
    pub errors: Vec<(Option<usize>, String)>,
    pub http_requests: Vec<RecordedHttpRequest>,
    pub sent_emails: Vec<RecordedEmail>,
    pub webhook_response: Option<WebhookResponseSpec>,
    pub pending_resume: Option<WaitResumeToken>,
}

impl NodeExecOutcome {
    pub(crate) fn single(items: Vec<Value>) -> Self {
        Self {
            outputs: vec![items],
            errors: Vec::new(),
            http_requests: Vec::new(),
            sent_emails: Vec::new(),
            webhook_response: None,
            pending_resume: None,
        }
    }

    pub(crate) fn branches(outputs: Vec<Vec<Value>>) -> Self {
        Self {
            outputs,
            errors: Vec::new(),
            http_requests: Vec::new(),
            sent_emails: Vec::new(),
            webhook_response: None,
            pending_resume: None,
        }
    }
}

/// Executes a built-in node (excluding `splitInBatches` and `executeWorkflow`, handled by the engine).
pub fn execute_builtin_node(
    node: &WorkflowNode,
    inputs: &BTreeMap<usize, Vec<Value>>,
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
) -> Result<NodeExecOutcome, EngineError> {
    let opts = ExecutionOptions {
        max_items: usize::MAX,
        max_code_instructions: DEFAULT_CODE_MAX_INSTRUCTIONS,
        ..ExecutionOptions::default()
    };
    execute_builtin_node_with_options(node, inputs, node_outputs, &opts)
}

/// Executes a built-in node with an explicit hard upper bound on output items produced.
pub fn execute_builtin_node_with_limit(
    node: &WorkflowNode,
    inputs: &BTreeMap<usize, Vec<Value>>,
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let opts = ExecutionOptions {
        max_items,
        ..ExecutionOptions::default()
    };
    execute_builtin_node_with_options(node, inputs, node_outputs, &opts)
}

/// Executes a built-in node with full [`ExecutionOptions`] (limits, sandbox budget, credentials).
pub fn execute_builtin_node_with_options(
    node: &WorkflowNode,
    inputs: &BTreeMap<usize, Vec<Value>>,
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    options: &ExecutionOptions,
) -> Result<NodeExecOutcome, EngineError> {
    let sql_pool = SqlConnectionPool::new();
    let vector_store = InMemoryVectorStore::new();
    execute_builtin_node_with_runtime(
        node,
        inputs,
        node_outputs,
        options,
        None,
        &sql_pool,
        &vector_store,
        None,
        None,
    )
}

/// Executes a built-in node with execution-scoped runtime metadata, SQL pool, vector store, OAuth2 state, and trace context.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_builtin_node_with_runtime(
    node: &WorkflowNode,
    inputs: &BTreeMap<usize, Vec<Value>>,
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    options: &ExecutionOptions,
    meta: Option<&ExprRuntimeMeta>,
    sql_pool: &SqlConnectionPool,
    vector_store: &InMemoryVectorStore,
    oauth2_state: Option<&OAuth2RuntimeState>,
    node_trace_ctx: Option<&TraceContext>,
) -> Result<NodeExecOutcome, EngineError> {
    let primary_items = inputs.get(&0).cloned().unwrap_or_default();
    let max_items = options.max_items;
    let live_creds_owned = oauth2_state.map(OAuth2RuntimeState::snapshot_credentials);
    let active_creds: &BTreeMap<String, CredentialRecord> =
        live_creds_owned.as_ref().unwrap_or(&options.credentials);

    match node.node_type.as_str() {
        "n8n-nodes-base.manualTrigger"
        | "n8n-nodes-base.webhook"
        | "n8n-nodes-base.executeWorkflowTrigger"
        | "n8n-nodes-base.errorTrigger"
        | "n8n-nodes-base.noOp" => Ok(NodeExecOutcome::single(primary_items)),

        "n8n-nodes-base.scheduleTrigger" => exec_schedule_trigger(node, &primary_items),
        "n8n-nodes-base.respondToWebhook" => {
            exec_respond_to_webhook(node, &primary_items, node_outputs, meta)
        }
        "n8n-nodes-base.code" | "n8n-nodes-base.function" | "n8n-nodes-base.functionItem" => {
            let items = execute_code_node(
                node,
                &primary_items,
                node_outputs,
                max_items,
                options.max_code_instructions,
            )?;
            Ok(NodeExecOutcome::single(items))
        }
        "n8n-nodes-base.dateTime" => exec_date_time(node, &primary_items, node_outputs, meta),
        "n8n-nodes-base.crypto" => exec_crypto(node, &primary_items, node_outputs, meta),
        "n8n-nodes-base.html" => exec_html(node, &primary_items, node_outputs, meta),
        "n8n-nodes-base.xml" => exec_xml_hardened(node, &primary_items),
        "n8n-nodes-base.yaml" => exec_yaml_node(node, &primary_items),
        "n8n-nodes-base.toml" => exec_toml_node(node, &primary_items),
        "n8n-nodes-base.webhookVerify"
        | "n8n-nodes-base.linear"
        | "n8n-nodes-base.shopify"
        | "n8n-nodes-base.twilio" => {
            exec_webhook_verify_node(node, &primary_items, node_outputs, meta, active_creds)
        }
        "n8n-nodes-base.spreadsheetFile" | "n8n-nodes-base.extractFromFile" => {
            exec_spreadsheet_node(node, &primary_items, max_items)
        }
        "n8n-nodes-base.rssFeedRead" | "n8n-nodes-base.rssFeed" => exec_rss_feed_read(
            node,
            &primary_items,
            node_outputs,
            meta,
            &options.credentials,
            &options.http_security_policy,
            max_items,
        ),
        "n8n-nodes-base.convertToFile" => exec_convert_to_file(node, &primary_items),
        "n8n-nodes-base.moveBinaryData" => exec_move_binary_data(node, &primary_items),
        "n8n-nodes-base.compression" => exec_compression(node, &primary_items),
        "n8n-nodes-base.markdown" => exec_markdown(node, &primary_items, node_outputs, meta),
        "n8n-nodes-base.template"
        | "n8n-nodes-base.handlebars"
        | "n8n-nodes-base.mustache"
        | "n8n-nodes-base.htmlTemplate" => exec_template(node, &primary_items, node_outputs, meta),
        "n8n-nodes-base.dedupe" => {
            exec_dedupe(node, &primary_items, node_outputs, meta, sql_pool, options)
        }
        "n8n-nodes-base.amqp"
        | "n8n-nodes-base.queuePublish"
        | "n8n-nodes-base.queueConsume"
        | "n8n-nodes-base.queueAck"
        | "n8n-nodes-base.queueNack" => {
            exec_durable_queue_node(node, &primary_items, node_outputs, meta, sql_pool, options)
        }
        "n8n-nodes-base.postgres" | "n8n-nodes-base.sqlite" => exec_sql_node(
            node,
            &primary_items,
            node_outputs,
            meta,
            sql_pool,
            options.sql_db_path.as_deref(),
            &options.credentials,
            options.live_postgres,
        ),
        "n8n-nodes-base.summarize" => exec_summarize(node, &primary_items),
        "n8n-nodes-base.renameKeys" => exec_rename_keys(node, &primary_items),
        "n8n-nodes-base.itemLists" => {
            exec_item_lists(node, &primary_items, node_outputs, meta, max_items)
        }
        "n8n-nodes-base.emailSend" => exec_email_send(node, &primary_items, node_outputs, meta),
        "n8n-nodes-base.jwt" => exec_jwt(
            node,
            &primary_items,
            node_outputs,
            meta,
            &options.credentials,
        ),
        "n8n-nodes-base.wait" => exec_wait(
            node,
            &primary_items,
            node_outputs,
            meta,
            options.resume_webhook_token.as_deref(),
            options.resume_webhook_payload.as_ref(),
        ),
        "n8n-nodes-base.compareDatasets" => exec_compare_datasets(node, inputs),
        "n8n-nodes-base.graphql" | "n8n-nodes-base.graphQl" => exec_graphql(
            node,
            &primary_items,
            node_outputs,
            meta,
            active_creds,
            &options.http_security_policy,
            oauth2_state,
            max_items,
            node_trace_ctx,
            options.trace_collector.as_deref(),
            options.chaos.as_deref(),
            options.secrets.as_deref(),
        ),
        "n8n-nodes-base.protobuf" | "n8n-nodes-base.proto" => {
            exec_protobuf_node(node, &primary_items)
        }
        "n8n-nodes-base.sqlTransform" | "n8n-nodes-base.sqltransform" | "SqlTransform" => {
            exec_sql_transform(node, inputs, node_outputs, meta, max_items)
        }
        "n8n-nodes-base.schemaValidate"
        | "n8n-nodes-base.schemavalidate"
        | "n8n-nodes-base.jsonSchemaValidate"
        | "SchemaValidate" => exec_schema_validate(node, &primary_items, node_outputs, meta),

        "n8n-nodes-base.set" | "n8n-nodes-base.editFields" => {
            exec_set(node, &primary_items, node_outputs, meta)
        }
        "n8n-nodes-base.if" => exec_if(node, &primary_items, node_outputs, meta),
        "n8n-nodes-base.switch" => exec_switch(node, &primary_items, node_outputs, meta, max_items),
        "n8n-nodes-base.filter" => exec_filter(node, &primary_items, node_outputs, meta, max_items),
        "n8n-nodes-base.sort" => exec_sort(node, &primary_items),
        "n8n-nodes-base.limit" => exec_limit(node, &primary_items, node_outputs, meta),
        "n8n-nodes-base.removeDuplicates" => {
            let is_persistent = node
                .parameters
                .get("operation")
                .and_then(Value::as_str)
                .is_some_and(|op| op == "removeItemsSeenInPreviousExecutions")
                || node
                    .parameters
                    .get("persistent")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            if is_persistent {
                exec_dedupe(node, &primary_items, node_outputs, meta, sql_pool, options)
            } else {
                exec_remove_duplicates(node, &primary_items)
            }
        }
        "n8n-nodes-base.splitOut" => exec_split_out(node, &primary_items, max_items),
        "n8n-nodes-base.aggregate" => exec_aggregate(node, &primary_items),
        "n8n-nodes-base.merge" => exec_merge(node, inputs, max_items),
        "n8n-nodes-base.httpRequest" => exec_http_request(
            node,
            &primary_items,
            node_outputs,
            meta,
            active_creds,
            &options.http_security_policy,
            oauth2_state,
            node_trace_ctx,
            options.trace_collector.as_deref(),
            options.chaos.as_deref(),
            options.secrets.as_deref(),
        ),
        "n8n-nodes-base.stopAndError" => {
            exec_stop_and_error(node, &primary_items, node_outputs, meta)
        }

        // Modern n8n AI Agent & RAG Pipeline Nodes
        "@n8n/n8n-nodes-langchain.agent"
        | "@n8n/n8n-nodes-langchain.chainLlm"
        | "n8n-nodes-langchain.agent" => exec_ai_agent(
            node,
            &primary_items,
            node_outputs,
            meta,
            options,
            vector_store,
        ),
        "@n8n/n8n-nodes-langchain.textSplitterRecursiveCharacterTextSplitter"
        | "n8n-nodes-langchain.textSplitterRecursiveCharacterTextSplitter" => {
            exec_text_splitter(node, &primary_items, node_outputs, meta, max_items)
        }
        "@n8n/n8n-nodes-langchain.embeddingsOpenAi" | "n8n-nodes-langchain.embeddingsOpenAi" => {
            exec_embeddings_openai(
                node,
                &primary_items,
                node_outputs,
                meta,
                &options.credentials,
                &options.http_security_policy,
            )
        }
        "@n8n/n8n-nodes-langchain.vectorStoreInMemory"
        | "n8n-nodes-langchain.vectorStoreInMemory" => exec_vector_store_in_memory(
            node,
            &primary_items,
            node_outputs,
            meta,
            vector_store,
            &options.credentials,
            &options.http_security_policy,
            max_items,
        ),

        // Top Production Wire-Protocol Integration Nodes
        "n8n-nodes-base.awsS3" | "n8n-nodes-base.s3" => exec_aws_s3(
            node,
            &primary_items,
            node_outputs,
            meta,
            &options.credentials,
            &options.http_security_policy,
        ),
        "n8n-nodes-base.stripe" => exec_stripe(
            node,
            &primary_items,
            node_outputs,
            meta,
            &options.credentials,
            &options.http_security_policy,
        ),
        "n8n-nodes-base.github" => exec_github(
            node,
            &primary_items,
            node_outputs,
            meta,
            active_creds,
            &options.http_security_policy,
        ),
        "n8n-nodes-base.slack" => exec_slack(
            node,
            &primary_items,
            node_outputs,
            meta,
            active_creds,
            &options.http_security_policy,
        ),
        "n8n-nodes-base.redis" => exec_redis(
            node,
            &primary_items,
            node_outputs,
            meta,
            &options.credentials,
        ),

        // Any other trigger or unknown passthrough node
        other if other.to_ascii_lowercase().contains("trigger") => {
            Ok(NodeExecOutcome::single(primary_items))
        }
        _ => Ok(NodeExecOutcome::single(primary_items)),
    }
}

fn exec_item_lists(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let op = node
        .parameters
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("splitOutItems");
    match op {
        "concatenateItems" | "aggregate" => exec_aggregate(node, items),
        "sort" => exec_sort(node, items),
        "limit" => exec_limit(node, items, node_outputs, meta),
        "removeDuplicates" => exec_remove_duplicates(node, items),
        "summarize" => exec_summarize(node, items),
        _ => exec_split_out(node, items, max_items),
    }
}

// ============================================================================
// Set Node (v3 assignments + legacy typed values + simple map + keepOnlySet)
// ============================================================================

fn exec_set(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let dot_notation = params
        .get("options")
        .and_then(|o| o.get("dotNotation"))
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let keep_only_set = if let Some(k) = params.get("keepOnlySet").and_then(Value::as_bool) {
        k
    } else if let Some(inc_other) = params.get("includeOtherFields").and_then(Value::as_bool) {
        !inc_other
    } else if let Some(inc) = params.get("include").and_then(Value::as_str) {
        inc == "none"
    } else {
        false
    };

    let include_mode = params.get("include").and_then(Value::as_str).unwrap_or("");
    let selected_fields = parse_field_list(params.get("includeFields"));
    let excluded_fields = parse_field_list(params.get("excludeFields"));
    let set_mode = params
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("manual");

    let mut mapped = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);

        let mut obj = if keep_only_set {
            Map::new()
        } else if include_mode == "selected" && !selected_fields.is_empty() {
            let mut m = Map::new();
            for f in &selected_fields {
                if let Some(v) = get_dot_path(item, f) {
                    set_dot_path(&mut m, f, v.clone(), dot_notation);
                }
            }
            m
        } else if include_mode == "except" && !excluded_fields.is_empty() {
            let mut m = item.as_object().cloned().unwrap_or_else(Map::new);
            for f in &excluded_fields {
                m.remove(f);
            }
            m
        } else {
            item.as_object().cloned().unwrap_or_else(Map::new)
        };

        // 0. Raw JSON output mode (`mode: "raw"`, `jsonOutput`)
        if set_mode == "raw" {
            if let Some(raw_json) = params.get("jsonOutput") {
                let evaluated = evaluate_value(raw_json, &ctx)?;
                let parsed = match evaluated {
                    Value::String(ref s) => serde_json::from_str::<Value>(s).map_err(|e| {
                        EngineError::NodeExecutionFailed {
                            node: node.name.clone(),
                            message: format!("invalid jsonOutput in editFields/set: {e}"),
                        }
                    })?,
                    other => other,
                };
                if let Some(rmap) = parsed.as_object() {
                    for (rk, rv) in rmap {
                        obj.insert(rk.clone(), rv.clone());
                    }
                }
            }
        }

        // 1. Set v3: parameters.assignments.assignments = [{ name, value, type }]
        if let Some(assignments) = params
            .get("assignments")
            .and_then(|a| a.get("assignments"))
            .and_then(Value::as_array)
        {
            for entry in assignments {
                let raw_name = entry.get("name").and_then(Value::as_str).unwrap_or("");
                let name_val = evaluate_string(raw_name, &ctx)?;
                let field_name = value_to_string(&name_val);
                if field_name.is_empty() {
                    continue;
                }
                let raw_val = entry.get("value").unwrap_or(&Value::Null);
                let mut evaluated = evaluate_value(raw_val, &ctx)?;
                if let Some(ty) = entry.get("type").and_then(Value::as_str) {
                    evaluated = coerce_set_type(evaluated, ty);
                }
                set_dot_path(&mut obj, &field_name, evaluated, dot_notation);
            }
        }

        // 2. Legacy v1/v2 `values`: either typed buckets ({ string: [{name, value}], ... })
        //    or direct key -> value map ({ tier: "={{ ... }}" }).
        if let Some(vmap) = params.get("values").and_then(Value::as_object) {
            for (k, v) in vmap {
                if matches!(k.as_str(), "string" | "number" | "boolean")
                    && is_legacy_typed_bucket(v)
                {
                    if let Some(entries) = v.as_array() {
                        for entry in entries {
                            let raw_name = entry.get("name").and_then(Value::as_str).unwrap_or("");
                            if raw_name.is_empty() {
                                continue;
                            }
                            let raw_val = entry.get("value").unwrap_or(&Value::Null);
                            let evaluated = evaluate_value(raw_val, &ctx)?;
                            let coerced = coerce_set_type(evaluated, k);
                            set_dot_path(&mut obj, raw_name, coerced, dot_notation);
                        }
                    }
                } else {
                    let evaluated = evaluate_value(v, &ctx)?;
                    set_dot_path(&mut obj, k, evaluated, dot_notation);
                }
            }
        }

        mapped.push(Value::Object(obj));
    }

    Ok(NodeExecOutcome::single(mapped))
}

fn is_legacy_typed_bucket(v: &Value) -> bool {
    let Some(arr) = v.as_array() else {
        return false;
    };
    if arr.is_empty() {
        return true;
    }
    arr.iter()
        .all(|el| el.as_object().is_some_and(|o| o.contains_key("name")))
}

fn coerce_set_type(val: Value, ty: &str) -> Value {
    match ty {
        "string" => Value::String(value_to_string(&val)),
        "number" => {
            if val.is_number() {
                val
            } else {
                number_to_value(value_to_f64(&val))
            }
        }
        "boolean" => Value::Bool(is_truthy(&val)),
        "array" => match val {
            Value::Array(_) => val,
            Value::String(ref s) => serde_json::from_str::<Value>(s)
                .ok()
                .filter(Value::is_array)
                .unwrap_or_else(|| Value::Array(vec![val])),
            other => Value::Array(vec![other]),
        },
        "object" => match val {
            Value::Object(_) => val,
            Value::String(ref s) => serde_json::from_str::<Value>(s)
                .ok()
                .filter(Value::is_object)
                .unwrap_or(val),
            other => other,
        },
        _ => val,
    }
}

// ============================================================================
// IF Node
// ============================================================================

fn exec_if(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let mut yes = Vec::new();
    let mut no = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        if evaluate_node_conditions(&node.parameters, &ctx)? {
            yes.push(item.clone());
        } else {
            no.push(item.clone());
        }
    }
    Ok(NodeExecOutcome::branches(vec![yes, no]))
}

// ============================================================================
// Switch Node (v3 rules + v1/v2 rules + expression mode + fallback)
// ============================================================================

fn exec_switch(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let mode = params
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("rules");

    if mode == "expression" {
        let num_outputs = params
            .get("numberOutputs")
            .and_then(Value::as_u64)
            .unwrap_or(4)
            .clamp(1, 64) as usize;
        let mut branches = vec![Vec::new(); num_outputs];
        let output_expr = params.get("output").unwrap_or(&Value::Null);
        for (idx, item) in items.iter().enumerate() {
            let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
            let out_val = evaluate_value(output_expr, &ctx)?;
            let branch_idx = value_to_f64(&out_val) as usize;
            if let Some(bucket) = branches.get_mut(branch_idx) {
                bucket.push(item.clone());
            }
        }
        return Ok(NodeExecOutcome::branches(branches));
    }

    // Switch v3: rules.values = [{ conditions: {...} }, ...]
    if let Some(v3_rules) = params
        .get("rules")
        .and_then(|r| r.get("values"))
        .and_then(Value::as_array)
    {
        let fallback_opt = params
            .get("options")
            .and_then(|o| o.get("fallbackOutput"))
            .or_else(|| params.get("fallbackOutput"));
        let all_matching = params
            .get("options")
            .and_then(|o| o.get("allMatchingOutputs"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let extra_fallback = fallback_opt.and_then(Value::as_str) == Some("extra");
        let explicit_fallback = fallback_opt
            .and_then(Value::as_i64)
            .and_then(|n| usize::try_from(n).ok());

        let total_outputs = v3_rules.len() + usize::from(extra_fallback);
        let mut branches = vec![Vec::new(); total_outputs.max(1)];
        let mut emitted = 0usize;

        for (idx, item) in items.iter().enumerate() {
            let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
            let mut matched = false;
            for (rule_idx, rule) in v3_rules.iter().enumerate() {
                let cond_block = rule.get("conditions").unwrap_or(&Value::Null);
                if evaluate_condition_block(cond_block, &ctx)? {
                    if let Some(bucket) = branches.get_mut(rule_idx) {
                        emitted = emitted.saturating_add(1);
                        if emitted > max_items {
                            return Err(EngineError::MaxItemsExceeded {
                                max_items,
                                actual_items: emitted,
                                node: node.name.clone(),
                            });
                        }
                        bucket.push(item.clone());
                    }
                    matched = true;
                    if !all_matching {
                        break;
                    }
                }
            }
            if !matched {
                if extra_fallback {
                    if let Some(bucket) = branches.get_mut(v3_rules.len()) {
                        emitted = emitted.saturating_add(1);
                        if emitted > max_items {
                            return Err(EngineError::MaxItemsExceeded {
                                max_items,
                                actual_items: emitted,
                                node: node.name.clone(),
                            });
                        }
                        bucket.push(item.clone());
                    }
                } else if let Some(fb_idx) = explicit_fallback {
                    if let Some(bucket) = branches.get_mut(fb_idx) {
                        emitted = emitted.saturating_add(1);
                        if emitted > max_items {
                            return Err(EngineError::MaxItemsExceeded {
                                max_items,
                                actual_items: emitted,
                                node: node.name.clone(),
                            });
                        }
                        bucket.push(item.clone());
                    }
                }
            }
        }
        return Ok(NodeExecOutcome::branches(branches));
    }

    // Switch v1/v2: rules.rules = [{ operation, value2, output? }]
    let v1_rules = params
        .get("rules")
        .and_then(|r| r.get("rules"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let data_type = params
        .get("dataType")
        .and_then(Value::as_str)
        .unwrap_or("string");
    let raw_v1 = params.get("value1").unwrap_or(&Value::Null);

    let fallback_raw = params.get("fallbackOutput");
    let extra_fallback = fallback_raw.and_then(Value::as_str) == Some("extra");
    let explicit_fallback = fallback_raw
        .and_then(Value::as_i64)
        .and_then(|n| usize::try_from(n).ok());

    let max_rule_out = v1_rules
        .iter()
        .enumerate()
        .map(|(i, r)| {
            r.get("output")
                .and_then(Value::as_u64)
                .map(|o| o as usize)
                .unwrap_or(i)
        })
        .max()
        .map(|m| m + 1)
        .unwrap_or(1);
    let fallback_slot = if extra_fallback {
        Some(max_rule_out)
    } else {
        explicit_fallback
    };
    let total_outputs = max_rule_out
        .max(fallback_slot.map(|s| s + 1).unwrap_or(0))
        .max(1);
    let mut branches = vec![Vec::new(); total_outputs];

    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let v1 = evaluate_value(raw_v1, &ctx)?;
        let mut matched = false;
        for (rule_idx, rule) in v1_rules.iter().enumerate() {
            let op = rule
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or("equal");
            let v2 = evaluate_value(rule.get("value2").unwrap_or(&Value::Null), &ctx)?;
            if eval_single_op(&v1, &v2, data_type, op, true)? {
                let target_branch = rule
                    .get("output")
                    .and_then(Value::as_u64)
                    .map(|o| o as usize)
                    .unwrap_or(rule_idx);
                if let Some(bucket) = branches.get_mut(target_branch) {
                    bucket.push(item.clone());
                }
                matched = true;
                break;
            }
        }
        if !matched {
            if let Some(fb_idx) = fallback_slot {
                if let Some(bucket) = branches.get_mut(fb_idx) {
                    bucket.push(item.clone());
                }
            }
        }
    }

    Ok(NodeExecOutcome::branches(branches))
}

// ============================================================================
// Filter Node
// ============================================================================

fn exec_filter(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    if node
        .parameters
        .get("mode")
        .and_then(Value::as_str)
        .is_some_and(|m| m.eq_ignore_ascii_case("sql"))
    {
        return exec_filter_sql(node, items, max_items);
    }
    let mut kept = Vec::new();
    let mut discarded = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        if evaluate_node_conditions(&node.parameters, &ctx)? {
            kept.push(item.clone());
        } else {
            discarded.push(item.clone());
        }
    }
    Ok(NodeExecOutcome::branches(vec![kept, discarded]))
}

// ============================================================================
// Sort Node
// ============================================================================

fn exec_sort(node: &WorkflowNode, items: &[Value]) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let mut specs: Vec<(String, bool)> = Vec::new(); // (fieldName, descending)

    if let Some(fields) = params
        .get("sortFieldsUi")
        .and_then(|u| u.get("sortField"))
        .and_then(Value::as_array)
    {
        for f in fields {
            if let Some(name) = f.get("fieldName").and_then(Value::as_str) {
                let desc = f.get("order").and_then(Value::as_str).is_some_and(|o| {
                    o.eq_ignore_ascii_case("descending") || o.eq_ignore_ascii_case("desc")
                });
                specs.push((name.to_string(), desc));
            }
        }
    } else if let Some(field) = params.get("field").and_then(Value::as_str) {
        let desc = params
            .get("order")
            .and_then(Value::as_str)
            .is_some_and(|o| {
                o.eq_ignore_ascii_case("descending") || o.eq_ignore_ascii_case("desc")
            });
        specs.push((field.to_string(), desc));
    }

    let mut out = items.to_vec();
    if !specs.is_empty() {
        out.sort_by(|a, b| {
            for (field, desc) in &specs {
                let va = get_dot_path(a, field).unwrap_or(&Value::Null);
                let vb = get_dot_path(b, field).unwrap_or(&Value::Null);
                let ord = deterministic_value_cmp(va, vb);
                if ord != std::cmp::Ordering::Equal {
                    return if *desc { ord.reverse() } else { ord };
                }
            }
            std::cmp::Ordering::Equal
        });
    }

    Ok(NodeExecOutcome::single(out))
}

fn deterministic_value_cmp(a: &Value, b: &Value) -> std::cmp::Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => std::cmp::Ordering::Equal,
        (Value::Null, _) => std::cmp::Ordering::Greater, // nulls sort last
        (_, Value::Null) => std::cmp::Ordering::Less,
        _ => compare_values(a, b).unwrap_or_else(|| value_to_string(a).cmp(&value_to_string(b))),
    }
}

// ============================================================================
// Limit Node
// ============================================================================

fn exec_limit(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let empty_item = Value::Null;
    let ctx = ExprContext::new(
        items.first().unwrap_or(&empty_item),
        items,
        0,
        node_outputs,
        meta,
    );
    let max_items = match params.get("maxItems") {
        Some(v) => {
            let evaluated = evaluate_value(v, &ctx)?;
            value_to_f64(&evaluated).max(0.0) as usize
        }
        None => 1,
    };
    let keep = params
        .get("keep")
        .and_then(Value::as_str)
        .unwrap_or("firstItems");

    let limited = if items.len() <= max_items {
        items.to_vec()
    } else if keep == "lastItems" {
        let start = items.len().saturating_sub(max_items);
        items.get(start..).unwrap_or(&[]).to_vec()
    } else {
        items.get(..max_items).unwrap_or(&[]).to_vec()
    };

    Ok(NodeExecOutcome::single(limited))
}

// ============================================================================
// RemoveDuplicates Node
// ============================================================================

fn exec_remove_duplicates(
    node: &WorkflowNode,
    items: &[Value],
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let compare = params
        .get("compare")
        .and_then(Value::as_str)
        .unwrap_or("allFields");
    let fields_to_compare = parse_field_list(params.get("fieldsToCompare"));
    let fields_to_exclude = parse_field_list(params.get("fieldsToExclude"));

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut kept = Vec::new();
    let mut discarded = Vec::new();

    for item in items {
        let key_val = match compare {
            "selectedFields" => {
                let mut m = Map::new();
                for f in &fields_to_compare {
                    let v = get_dot_path(item, f).cloned().unwrap_or(Value::Null);
                    m.insert(f.clone(), v);
                }
                Value::Object(m)
            }
            "allFieldsExcept" => {
                let mut m = item.as_object().cloned().unwrap_or_else(Map::new);
                for f in &fields_to_exclude {
                    m.remove(f);
                }
                Value::Object(m)
            }
            _ => item.clone(),
        };
        let key = serde_json::to_string(&key_val).unwrap_or_default();
        if seen.insert(key) {
            kept.push(item.clone());
        } else {
            discarded.push(item.clone());
        }
    }

    Ok(NodeExecOutcome::branches(vec![kept, discarded]))
}

// ============================================================================
// SplitOut Node
// ============================================================================

fn exec_split_out(
    node: &WorkflowNode,
    items: &[Value],
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let field = params
        .get("fieldToSplitOut")
        .and_then(Value::as_str)
        .unwrap_or("");
    let include = params
        .get("include")
        .and_then(Value::as_str)
        .unwrap_or("noOtherFields");
    let fields_to_include = parse_field_list(params.get("fieldsToInclude"));
    let dest_field = params
        .get("options")
        .and_then(|o| o.get("destinationFieldName"))
        .and_then(Value::as_str)
        .or_else(|| params.get("destinationFieldName").and_then(Value::as_str))
        .filter(|s| !s.is_empty());

    let mut out = Vec::new();
    for item in items {
        let Some(arr) = get_dot_path(item, field).and_then(Value::as_array) else {
            continue;
        };
        if out.len().saturating_add(arr.len()) > max_items {
            return Err(EngineError::MaxItemsExceeded {
                max_items,
                actual_items: out.len().saturating_add(arr.len()),
                node: node.name.clone(),
            });
        }
        for elem in arr {
            let mut base = match include {
                "allOtherFields" => {
                    let mut m = item.as_object().cloned().unwrap_or_else(Map::new);
                    m.remove(field);
                    m
                }
                "selectedOtherFields" => {
                    let mut m = Map::new();
                    for f in &fields_to_include {
                        if let Some(v) = get_dot_path(item, f) {
                            set_dot_path(&mut m, f, v.clone(), true);
                        }
                    }
                    m
                }
                _ => Map::new(),
            };

            if let Some(df) = dest_field {
                base.insert(df.to_string(), elem.clone());
                out.push(Value::Object(base));
            } else if let Some(elem_obj) = elem.as_object() {
                for (k, v) in elem_obj {
                    base.insert(k.clone(), v.clone());
                }
                out.push(Value::Object(base));
            } else {
                let target_key = field.rsplit('.').next().unwrap_or(field);
                let key = if target_key.is_empty() {
                    "value"
                } else {
                    target_key
                };
                base.insert(key.to_string(), elem.clone());
                out.push(Value::Object(base));
            }
        }
    }

    Ok(NodeExecOutcome::single(out))
}

// ============================================================================
// Aggregate Node
// ============================================================================

fn exec_aggregate(node: &WorkflowNode, items: &[Value]) -> Result<NodeExecOutcome, EngineError> {
    if items.is_empty() {
        return Ok(NodeExecOutcome::single(Vec::new()));
    }
    let params = &node.parameters;
    let mode = params
        .get("aggregate")
        .and_then(Value::as_str)
        .unwrap_or("aggregateAllItemData");

    if mode == "aggregateIndividualFields" {
        let keep_missing = params
            .get("options")
            .and_then(|o| o.get("keepMissing"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let merge_lists = params
            .get("options")
            .and_then(|o| o.get("mergeLists"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut field_specs: Vec<(String, String)> = Vec::new();
        if let Some(list) = params
            .get("fieldsToAggregate")
            .and_then(|f| f.get("fieldToAggregate"))
            .and_then(Value::as_array)
        {
            for entry in list {
                let src = entry
                    .get("fieldToAggregate")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if src.is_empty() {
                    continue;
                }
                let rename = entry
                    .get("renameField")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let out_name = if rename {
                    entry
                        .get("outputFieldName")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(src)
                } else {
                    src
                };
                field_specs.push((src.to_string(), out_name.to_string()));
            }
        }

        let mut agg = Map::new();
        for (src, out_name) in field_specs {
            let mut vals = Vec::new();
            for item in items {
                match get_dot_path(item, &src) {
                    Some(v) if !v.is_null() => {
                        if merge_lists {
                            if let Some(arr) = v.as_array() {
                                vals.extend(arr.iter().cloned());
                            } else {
                                vals.push(v.clone());
                            }
                        } else {
                            vals.push(v.clone());
                        }
                    }
                    _ => {
                        if keep_missing {
                            vals.push(Value::Null);
                        }
                    }
                }
            }
            agg.insert(out_name, Value::Array(vals));
        }

        return Ok(NodeExecOutcome::single(vec![Value::Object(agg)]));
    }

    // Default: aggregateAllItemData
    let dest = params
        .get("destinationFieldName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");
    let include = params
        .get("include")
        .and_then(Value::as_str)
        .unwrap_or("allFields");
    let specified = parse_field_list(params.get("fieldsToInclude"));
    let excluded = parse_field_list(params.get("fieldsToExclude"));

    let collected: Vec<Value> = items
        .iter()
        .map(|item| match include {
            "specifiedFields" => {
                let mut m = Map::new();
                for f in &specified {
                    if let Some(v) = get_dot_path(item, f) {
                        set_dot_path(&mut m, f, v.clone(), true);
                    }
                }
                Value::Object(m)
            }
            "allFieldsExcept" => {
                let mut m = item.as_object().cloned().unwrap_or_else(Map::new);
                for f in &excluded {
                    m.remove(f);
                }
                Value::Object(m)
            }
            _ => item.clone(),
        })
        .collect();

    let mut out = Map::new();
    out.insert(dest.to_string(), Value::Array(collected));
    Ok(NodeExecOutcome::single(vec![Value::Object(out)]))
}

// ============================================================================
// Merge Node (append, combine by matching key / position / multiplex, chooseBranch)
// ============================================================================

fn exec_merge(
    node: &WorkflowNode,
    inputs: &BTreeMap<usize, Vec<Value>>,
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let mode = params
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("append");

    let input1 = inputs.get(&0).map(Vec::as_slice).unwrap_or(&[]);
    let input2 = inputs.get(&1).map(Vec::as_slice).unwrap_or(&[]);

    match mode {
        "combineBySql" | "sql" => exec_merge_sql(node, inputs, max_items),

        "append" => {
            let total: usize = inputs
                .values()
                .fold(0usize, |acc, v| acc.saturating_add(v.len()));
            if total > max_items {
                return Err(EngineError::MaxItemsExceeded {
                    max_items,
                    actual_items: total,
                    node: node.name.clone(),
                });
            }
            let mut out = Vec::with_capacity(total);
            for branch_items in inputs.values() {
                out.extend(branch_items.iter().cloned());
            }
            Ok(NodeExecOutcome::single(out))
        }

        "chooseBranch" => {
            let choice = params
                .get("output")
                .or_else(|| params.get("useDataOfInput"));
            let out = match choice {
                Some(Value::String(s)) if s == "input2" => input2.to_vec(),
                Some(Value::Number(n)) if n.as_u64() == Some(2) => input2.to_vec(),
                Some(Value::String(s)) if s == "empty" => vec![Value::Object(Map::new())],
                _ => input1.to_vec(),
            };
            if out.len() > max_items {
                return Err(EngineError::MaxItemsExceeded {
                    max_items,
                    actual_items: out.len(),
                    node: node.name.clone(),
                });
            }
            Ok(NodeExecOutcome::single(out))
        }

        "combine" => {
            let combine_by = params
                .get("combineBy")
                .or_else(|| params.get("combinationMode"))
                .and_then(Value::as_str)
                .unwrap_or("combineByFields");

            match combine_by {
                "combineByPosition" | "mergeByPosition" | "position" => {
                    let include_unpaired = params
                        .get("options")
                        .and_then(|o| o.get("includeUnpaired"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let len = if include_unpaired {
                        input1.len().max(input2.len())
                    } else {
                        input1.len().min(input2.len())
                    };
                    if len > max_items {
                        return Err(EngineError::MaxItemsExceeded {
                            max_items,
                            actual_items: len,
                            node: node.name.clone(),
                        });
                    }
                    let mut out = Vec::with_capacity(len);
                    for i in 0..len {
                        match (input1.get(i), input2.get(i)) {
                            (Some(a), Some(b)) => out.push(merge_json_objects(a, b)),
                            (Some(a), None) => out.push(a.clone()),
                            (None, Some(b)) => out.push(b.clone()),
                            (None, None) => {}
                        }
                    }
                    Ok(NodeExecOutcome::single(out))
                }

                "combineAll" | "multiplex" | "all" => {
                    let product = input1.len().saturating_mul(input2.len());
                    if product > max_items {
                        return Err(EngineError::MaxItemsExceeded {
                            max_items,
                            actual_items: product,
                            node: node.name.clone(),
                        });
                    }
                    let mut out = Vec::with_capacity(product);
                    for a in input1 {
                        for b in input2 {
                            out.push(merge_json_objects(a, b));
                        }
                    }
                    Ok(NodeExecOutcome::single(out))
                }

                _ => {
                    // Combine by matching fields
                    let field_pairs = extract_merge_field_pairs(params);
                    let join_mode = params
                        .get("joinMode")
                        .and_then(Value::as_str)
                        .unwrap_or("keepMatches");

                    let mut out = Vec::new();
                    let mut matched_in2 = vec![false; input2.len()];

                    for item1 in input1 {
                        let mut any_match = false;
                        for (j, item2) in input2.iter().enumerate() {
                            if items_match_on_fields(item1, item2, &field_pairs) {
                                any_match = true;
                                if let Some(slot) = matched_in2.get_mut(j) {
                                    *slot = true;
                                }
                                if matches!(
                                    join_mode,
                                    "keepMatches"
                                        | "enrichInput1"
                                        | "enrichInput2"
                                        | "keepEverything"
                                ) {
                                    if out.len() >= max_items {
                                        return Err(EngineError::MaxItemsExceeded {
                                            max_items,
                                            actual_items: out.len().saturating_add(1),
                                            node: node.name.clone(),
                                        });
                                    }
                                    out.push(merge_json_objects(item1, item2));
                                }
                            }
                        }
                        if !any_match
                            && matches!(
                                join_mode,
                                "enrichInput1" | "keepEverything" | "keepNonMatches"
                            )
                        {
                            if out.len() >= max_items {
                                return Err(EngineError::MaxItemsExceeded {
                                    max_items,
                                    actual_items: out.len().saturating_add(1),
                                    node: node.name.clone(),
                                });
                            }
                            out.push(item1.clone());
                        }
                    }

                    if matches!(
                        join_mode,
                        "enrichInput2" | "keepEverything" | "keepNonMatches"
                    ) {
                        for (j, item2) in input2.iter().enumerate() {
                            if !matched_in2.get(j).copied().unwrap_or(false) {
                                if out.len() >= max_items {
                                    return Err(EngineError::MaxItemsExceeded {
                                        max_items,
                                        actual_items: out.len().saturating_add(1),
                                        node: node.name.clone(),
                                    });
                                }
                                out.push(item2.clone());
                            }
                        }
                    }

                    Ok(NodeExecOutcome::single(out))
                }
            }
        }

        _ => {
            let total: usize = inputs
                .values()
                .fold(0usize, |acc, v| acc.saturating_add(v.len()));
            if total > max_items {
                return Err(EngineError::MaxItemsExceeded {
                    max_items,
                    actual_items: total,
                    node: node.name.clone(),
                });
            }
            let mut out = Vec::with_capacity(total);
            for branch_items in inputs.values() {
                out.extend(branch_items.iter().cloned());
            }
            Ok(NodeExecOutcome::single(out))
        }
    }
}

fn extract_merge_field_pairs(params: &Value) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    if let Some(arr) = params
        .get("mergeByFields")
        .and_then(|m| m.get("values"))
        .and_then(Value::as_array)
    {
        for entry in arr {
            let f1 = entry
                .get("field1")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let f2 = entry
                .get("field2")
                .and_then(Value::as_str)
                .unwrap_or(f1)
                .trim();
            if !f1.is_empty() && !f2.is_empty() {
                pairs.push((f1.to_string(), f2.to_string()));
            }
        }
    } else if let Some(fields_str) = params.get("fieldsToMatchString").and_then(Value::as_str) {
        for f in fields_str
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            pairs.push((f.to_string(), f.to_string()));
        }
    } else if let (Some(p1), Some(p2)) = (
        params.get("propertyName1").and_then(Value::as_str),
        params.get("propertyName2").and_then(Value::as_str),
    ) {
        pairs.push((p1.to_string(), p2.to_string()));
    } else if let Some(jf) = params.get("joinField").and_then(Value::as_str) {
        pairs.push((jf.to_string(), jf.to_string()));
    }
    pairs
}

fn items_match_on_fields(a: &Value, b: &Value, pairs: &[(String, String)]) -> bool {
    if pairs.is_empty() {
        return false;
    }
    pairs.iter().all(
        |(f1, f2)| match (get_dot_path(a, f1), get_dot_path(b, f2)) {
            (Some(v1), Some(v2)) => !v1.is_null() && !v2.is_null() && v1 == v2,
            _ => false,
        },
    )
}

fn merge_json_objects(left: &Value, right: &Value) -> Value {
    let mut out = left.as_object().cloned().unwrap_or_else(Map::new);
    if let Some(rmap) = right.as_object() {
        for (k, v) in rmap {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

// ============================================================================
// HTTP Request Node (real HTTP/1.1 + recording sink + continueOnFail/onError)
// ============================================================================

fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 408 | 425 | 429 | 500 | 502 | 503 | 504)
}

#[allow(clippy::too_many_arguments)]
fn record_http_client_span(
    collector: Option<&TraceCollector>,
    parent_ctx: Option<&TraceContext>,
    client_ctx: Option<&TraceContext>,
    span_name: &str,
    node_name: &str,
    method: &str,
    url: &str,
    attempt: u32,
    graphql_operation: Option<&str>,
    chaos_injected: bool,
    start_ns: u64,
    resp_res: &Result<crate::http_client::HttpResponse, EngineError>,
    credentials: &BTreeMap<String, CredentialRecord>,
    secrets: Option<&SecretsManager>,
) {
    let (Some(tc), Some(c_ctx)) = (collector, client_ctx) else {
        return;
    };
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "http.request.method".to_string(),
        OtlpAnyValue::String(method.to_string()),
    );
    attrs.insert(
        "url.full".to_string(),
        OtlpAnyValue::String(url.to_string()),
    );
    attrs.insert(
        "n8n.node.name".to_string(),
        OtlpAnyValue::String(node_name.to_string()),
    );
    attrs.insert(
        "n8n.http.attempt".to_string(),
        OtlpAnyValue::Int(i64::from(attempt)),
    );
    if let Some(op) = graphql_operation {
        attrs.insert(
            "graphql.operation.name".to_string(),
            OtlpAnyValue::String(op.to_string()),
        );
    }
    if chaos_injected {
        attrs.insert("n8n.chaos.injected".to_string(), OtlpAnyValue::Bool(true));
    }
    let (status_code, status_message) = match resp_res {
        Ok(resp) => {
            attrs.insert(
                "http.response.status_code".to_string(),
                OtlpAnyValue::Int(i64::from(resp.status)),
            );
            if resp.status < 400 {
                (OtlpStatusCode::Ok, String::new())
            } else {
                (OtlpStatusCode::Error, format!("HTTP {}", resp.status))
            }
        }
        Err(e) => (OtlpStatusCode::Error, e.to_string()),
    };
    tc.record_span(
        OtlpSpan {
            trace_id: c_ctx.trace_id.clone(),
            span_id: c_ctx.span_id.clone(),
            parent_span_id: parent_ctx.map(|p| p.span_id.clone()),
            name: span_name.to_string(),
            kind: OtlpSpanKind::Client,
            start_time_unix_nano: start_ns,
            end_time_unix_nano: now_unix_nanos().max(start_ns),
            attributes: attrs,
            events: Vec::new(),
            status_code,
            status_message,
        },
        credentials,
        secrets,
    );
}

#[allow(clippy::too_many_arguments)]
fn exec_http_request(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
    security_policy: &HttpSecurityPolicy,
    oauth2_state: Option<&OAuth2RuntimeState>,
    node_trace_ctx: Option<&TraceContext>,
    trace_collector: Option<&TraceCollector>,
    chaos: Option<&ChaosController>,
    secrets: Option<&SecretsManager>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let on_error = node.effective_on_error();
    let max_tries = if node.retry_on_fail {
        node.max_tries.unwrap_or(3).clamp(1, 10)
    } else {
        1
    };
    let base_wait_ms = node.wait_between_tries.unwrap_or(1000).min(10_000);

    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut errors = Vec::new();
    let mut recorded = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
        let live_creds = oauth2_state
            .map(OAuth2RuntimeState::snapshot_credentials)
            .unwrap_or_else(|| credentials.clone());
        let injected_auth_headers = resolve_http_credential_headers(node, &live_creds);

        let method = match params.get("method") {
            Some(v) => value_to_string(&evaluate_value(v, &ctx)?),
            None => "GET".to_string(),
        };
        let url = match params.get("url") {
            Some(v) => value_to_string(&evaluate_value(v, &ctx)?),
            None => String::new(),
        };

        // Query params
        let mut query = BTreeMap::new();
        let send_query = params
            .get("sendQuery")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if send_query {
            if let Some(qlist) = params
                .get("queryParameters")
                .and_then(|q| q.get("parameters"))
                .and_then(Value::as_array)
            {
                for entry in qlist {
                    let k = value_to_string(&evaluate_value(
                        entry.get("name").unwrap_or(&Value::Null),
                        &ctx,
                    )?);
                    let v = value_to_string(&evaluate_value(
                        entry.get("value").unwrap_or(&Value::Null),
                        &ctx,
                    )?);
                    if !k.is_empty() {
                        query.insert(k, v);
                    }
                }
            }
        }

        // Headers
        let mut headers = BTreeMap::new();
        let send_headers = params
            .get("sendHeaders")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if send_headers {
            if let Some(hlist) = params
                .get("headerParameters")
                .and_then(|h| h.get("parameters"))
                .and_then(Value::as_array)
            {
                for entry in hlist {
                    let k = value_to_string(&evaluate_value(
                        entry.get("name").unwrap_or(&Value::Null),
                        &ctx,
                    )?);
                    let v = value_to_string(&evaluate_value(
                        entry.get("value").unwrap_or(&Value::Null),
                        &ctx,
                    )?);
                    if !k.is_empty() {
                        headers.insert(k, v);
                    }
                }
            } else if let Some(hmap) = params.get("headers").and_then(Value::as_object) {
                for (k, v) in hmap {
                    let ev = value_to_string(&evaluate_value(v, &ctx)?);
                    headers.insert(k.clone(), ev);
                }
            }
        }

        // Body
        let send_body = params
            .get("sendBody")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| {
                params.get("jsonBody").is_some()
                    || params.get("body").is_some()
                    || params.get("bodyParameters").is_some()
            });

        let (body_str, body_bytes_opt, body_json) = if send_body {
            build_http_body(node, item, params, &ctx, &mut headers)?
        } else {
            (None, None, None)
        };

        let timeout_ms = params
            .get("options")
            .and_then(|o| o.get("timeout"))
            .and_then(Value::as_u64)
            .unwrap_or(10_000);

        let resp_opts = params
            .get("options")
            .and_then(|o| o.get("response"))
            .and_then(|r| r.get("response"));
        let full_response = resp_opts
            .and_then(|r| r.get("fullResponse"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let never_error = resp_opts
            .and_then(|r| r.get("neverError"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut wire_headers = headers.clone();
        let mut logged_headers = headers;
        for (hk, hv) in &injected_auth_headers {
            wire_headers.insert(hk.clone(), hv.clone());
            logged_headers.insert(hk.clone(), "[REDACTED]".to_string());
        }

        let mut spec = HttpRequestSpec {
            method: method.to_ascii_uppercase(),
            url: url.clone(),
            headers: wire_headers,
            query: query.clone(),
            body: body_str,
            body_json: body_json.clone(),
            timeout_ms,
        };

        let logged_url = redact_credential_secrets(&spec.url, &live_creds);
        let mut oauth2_refreshed_for_item = false;

        let user_set_traceparent = spec
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("traceparent"));

        for attempt in 1..=max_tries {
            let client_ctx = node_trace_ctx.map(TraceContext::new_child);
            if let Some(ref c_ctx) = client_ctx {
                if !user_set_traceparent {
                    let tp = c_ctx.to_traceparent();
                    spec.headers.insert("traceparent".to_string(), tp.clone());
                    logged_headers.insert("traceparent".to_string(), tp);
                    if let Some(ref ts) = c_ctx.tracestate {
                        spec.headers.insert("tracestate".to_string(), ts.clone());
                        logged_headers.insert("tracestate".to_string(), ts.clone());
                    }
                }
            }
            let raw_body_ref = body_bytes_opt
                .as_deref()
                .or_else(|| spec.body.as_deref().map(str::as_bytes));
            let call_start_ns = now_unix_nanos();
            let (mut resp_res, chaos_injected) = match chaos
                .and_then(|c| c.maybe_inject_http(&node.name, &node.node_type, spec.timeout_ms))
            {
                Some(injected) => (injected, true),
                None => (
                    execute_http_request_bytes_with_policy(&spec, raw_body_ref, security_policy),
                    false,
                ),
            };

            // Automatic OAuth2 refresh_token rotation on 401 Unauthorized (at most once per item)
            if !oauth2_refreshed_for_item {
                if let Ok(ref resp) = resp_res {
                    if resp.status == 401 {
                        if let Some(oauth_rt) = oauth2_state {
                            if let Some(binding) = oauth_rt.find_oauth2_binding(node) {
                                if binding.refresh_token.is_some() && binding.token_url.is_some() {
                                    oauth2_refreshed_for_item = true;
                                    match oauth_rt.refresh_token_on_401(&binding, security_policy) {
                                        Ok((new_auth_header, _refresh_info)) => {
                                            spec.headers.insert(
                                                "Authorization".to_string(),
                                                new_auth_header,
                                            );
                                            logged_headers.insert(
                                                "Authorization".to_string(),
                                                "[REDACTED]".to_string(),
                                            );
                                            resp_res = execute_http_request_bytes_with_policy(
                                                &spec,
                                                raw_body_ref,
                                                security_policy,
                                            );
                                        }
                                        Err(refresh_err) => {
                                            resp_res = Err(refresh_err);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let active_redact_creds = oauth2_state
                .map(OAuth2RuntimeState::snapshot_credentials)
                .unwrap_or_else(|| live_creds.clone());

            record_http_client_span(
                trace_collector,
                node_trace_ctx,
                client_ctx.as_ref(),
                &format!("HTTP {}", spec.method),
                &node.name,
                &spec.method,
                &spec.url,
                attempt,
                None,
                chaos_injected,
                call_start_ns,
                &resp_res,
                &active_redact_creds,
                secrets,
            );

            match resp_res {
                Ok(resp) if resp.status < 400 || never_error => {
                    let safe_resp_body =
                        redact_secrets_in_value(&resp.body_json, &active_redact_creds);
                    recorded.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: spec.method.clone(),
                        url: logged_url.clone(),
                        headers: logged_headers.clone(),
                        query: spec.query.clone(),
                        body: spec.body_json.clone(),
                        status: Some(resp.status),
                        response_body: Some(safe_resp_body),
                        error: None,
                    });

                    let out_item = if full_response {
                        let mut m = Map::new();
                        m.insert("statusCode".to_string(), Value::from(resp.status));
                        let mut h_obj = Map::new();
                        for (hk, hv) in resp.headers {
                            h_obj.insert(hk, Value::String(hv));
                        }
                        m.insert("headers".to_string(), Value::Object(h_obj));
                        m.insert(
                            "body".to_string(),
                            redact_secrets_in_value(&resp.body_json, &active_redact_creds),
                        );
                        Value::Object(m)
                    } else if resp.body_json.is_object() {
                        redact_secrets_in_value(&resp.body_json, &active_redact_creds)
                    } else {
                        let mut m = Map::new();
                        m.insert(
                            "data".to_string(),
                            redact_secrets_in_value(&resp.body_json, &active_redact_creds),
                        );
                        Value::Object(m)
                    };
                    regular_out.push(out_item);
                    break;
                }
                Ok(resp) => {
                    let err_msg = redact_credential_secrets(
                        &format!("HTTP request failed with status {}", resp.status),
                        &active_redact_creds,
                    );
                    let safe_resp_body =
                        redact_secrets_in_value(&resp.body_json, &active_redact_creds);
                    recorded.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: spec.method.clone(),
                        url: logged_url.clone(),
                        headers: logged_headers.clone(),
                        query: spec.query.clone(),
                        body: spec.body_json.clone(),
                        status: Some(resp.status),
                        response_body: Some(safe_resp_body),
                        error: Some(err_msg.clone()),
                    });
                    if attempt < max_tries && is_retryable_http_status(resp.status) {
                        let delay_ms = base_wait_ms
                            .saturating_mul(1u64 << (attempt - 1).min(10))
                            .min(30_000);
                        if delay_ms > 0 {
                            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                        }
                        continue;
                    }
                    handle_item_error(
                        node,
                        on_error,
                        idx,
                        err_msg,
                        &mut regular_out,
                        &mut error_out,
                        &mut errors,
                    )?;
                    break;
                }
                Err(e) => {
                    let is_policy_block = matches!(
                        e,
                        EngineError::SsrfBlocked { .. }
                            | EngineError::HttpResponseLimitExceeded { .. }
                    );
                    let err_msg = redact_credential_secrets(&e.to_string(), &active_redact_creds);
                    recorded.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: spec.method.clone(),
                        url: logged_url.clone(),
                        headers: logged_headers.clone(),
                        query: spec.query.clone(),
                        body: spec.body_json.clone(),
                        status: None,
                        response_body: None,
                        error: Some(err_msg.clone()),
                    });
                    if !is_policy_block && attempt < max_tries {
                        let delay_ms = base_wait_ms
                            .saturating_mul(1u64 << (attempt - 1).min(10))
                            .min(30_000);
                        if delay_ms > 0 {
                            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                        }
                        continue;
                    }
                    if is_policy_block && matches!(on_error, OnErrorMode::StopWorkflow) {
                        return Err(e);
                    }
                    handle_item_error(
                        node,
                        on_error,
                        idx,
                        err_msg,
                        &mut regular_out,
                        &mut error_out,
                        &mut errors,
                    )?;
                    break;
                }
            }
        }
    }

    let outputs = if matches!(on_error, OnErrorMode::ContinueErrorOutput) {
        vec![regular_out, error_out]
    } else {
        vec![regular_out]
    };

    Ok(NodeExecOutcome {
        outputs,
        errors,
        http_requests: recorded,
        sent_emails: Vec::new(),
        webhook_response: None,
        pending_resume: None,
    })
}

// ============================================================================
// GraphQL Node (`n8n-nodes-base.graphql`)
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn exec_graphql(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
    security_policy: &HttpSecurityPolicy,
    oauth2_state: Option<&OAuth2RuntimeState>,
    max_items: usize,
    node_trace_ctx: Option<&TraceContext>,
    trace_collector: Option<&TraceCollector>,
    chaos: Option<&ChaosController>,
    secrets: Option<&SecretsManager>,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let on_error = node.effective_on_error();
    let max_tries: u32 = if node.retry_on_fail {
        node.max_tries.unwrap_or(3).clamp(1, 10)
    } else {
        1
    };
    let base_wait_ms: u64 = node.wait_between_tries.unwrap_or(0).min(10_000);

    let run_items: Vec<Value> = if items.is_empty() {
        vec![Value::Object(Map::new())]
    } else {
        items.to_vec()
    };

    let pagination_cfg = params
        .get("pagination")
        .or_else(|| params.get("options").and_then(|o| o.get("pagination")));
    let paginate_enabled = params
        .get("paginate")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || pagination_cfg
            .and_then(|p| p.as_object())
            .is_some_and(|m| m.get("enabled").and_then(Value::as_bool).unwrap_or(true));
    let cursor_variable = pagination_cfg
        .and_then(|p| p.get("cursorVariable"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("after");
    let page_info_path = pagination_cfg
        .and_then(|p| p.get("pageInfoPath"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let nodes_path = pagination_cfg
        .and_then(|p| p.get("nodesPath").or_else(|| p.get("itemsPath")))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let max_pages = pagination_cfg
        .and_then(|p| p.get("maxPages"))
        .and_then(Value::as_u64)
        .map(|n| (n as usize).clamp(1, 500))
        .unwrap_or(100);
    let split_items = pagination_cfg
        .and_then(|p| p.get("splitItems"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let output_mode = pagination_cfg
        .and_then(|p| p.get("outputMode"))
        .and_then(Value::as_str)
        .unwrap_or(if split_items { "items" } else { "combined" });
    let fail_on_loop = pagination_cfg
        .and_then(|p| p.get("failOnLoop"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut errors = Vec::new();
    let mut recorded = Vec::new();

    for (idx, item) in run_items.iter().enumerate() {
        let ctx = ExprContext::new(item, &run_items, idx, node_outputs, meta);

        let endpoint = params
            .get("endpoint")
            .or_else(|| params.get("url"))
            .map(|v| evaluate_value(v, &ctx))
            .transpose()?
            .map(|v| value_to_string(&v))
            .unwrap_or_default();

        let method = params
            .get("requestMethod")
            .or_else(|| params.get("method"))
            .and_then(Value::as_str)
            .unwrap_or("POST")
            .trim()
            .to_ascii_uppercase();

        let query_str = params
            .get("query")
            .map(|v| evaluate_value(v, &ctx))
            .transpose()?
            .map(|v| value_to_string(&v))
            .unwrap_or_default();

        let operation_name = params
            .get("operationName")
            .map(|v| evaluate_value(v, &ctx))
            .transpose()?
            .map(|v| value_to_string(&v))
            .filter(|s| !s.trim().is_empty());

        let base_variables_val: Option<Value> = match params.get("variables") {
            Some(v) => {
                let ev = evaluate_value(v, &ctx)?;
                match ev {
                    Value::Null => None,
                    Value::String(ref s) if s.trim().is_empty() => None,
                    Value::String(ref s) => {
                        Some(serde_json::from_str::<Value>(s).map_err(|e| {
                            EngineError::NodeExecutionFailed {
                                node: node.name.clone(),
                                message: format!("invalid GraphQL variables JSON: {e}"),
                            }
                        })?)
                    }
                    other => Some(other),
                }
            }
            None => None,
        };

        let mut base_headers = BTreeMap::new();
        if let Some(hlist) = params
            .get("headerParametersUi")
            .or_else(|| params.get("headerParameters"))
            .and_then(|h| h.get("parameter").or_else(|| h.get("parameters")))
            .and_then(Value::as_array)
        {
            for entry in hlist {
                let k = value_to_string(&evaluate_value(
                    entry.get("name").unwrap_or(&Value::Null),
                    &ctx,
                )?);
                let v = value_to_string(&evaluate_value(
                    entry.get("value").unwrap_or(&Value::Null),
                    &ctx,
                )?);
                if !k.is_empty() {
                    base_headers.insert(k, v);
                }
            }
        } else if let Some(hmap) = params.get("headers").and_then(Value::as_object) {
            for (k, v) in hmap {
                base_headers.insert(k.clone(), value_to_string(&evaluate_value(v, &ctx)?));
            }
        }

        let timeout_ms = params
            .get("options")
            .and_then(|o| o.get("timeout"))
            .and_then(Value::as_u64)
            .unwrap_or(10_000);
        let fail_on_gql_errors = params
            .get("failOnErrors")
            .or_else(|| params.get("options").and_then(|o| o.get("failOnErrors")))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let data_path = params
            .get("dataPath")
            .or_else(|| params.get("responsePath"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let data_prop = params
            .get("dataPropertyName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());

        let page_limit = if paginate_enabled { max_pages } else { 1 };
        let mut current_cursor: Option<String> = None;
        let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
        let mut collected_items: Vec<Value> = Vec::new();
        let mut collected_pages: Vec<Value> = Vec::new();
        let mut last_page_info: Value = Value::Null;
        let mut pages_fetched = 0usize;
        let mut truncated = false;
        let mut stop_reason = "complete";
        let mut item_failed = false;

        for page_num in 1..=page_limit {
            let live_creds = oauth2_state
                .map(OAuth2RuntimeState::snapshot_credentials)
                .unwrap_or_else(|| credentials.clone());
            let injected_auth_headers = resolve_http_credential_headers(node, &live_creds);

            let mut wire_headers = base_headers.clone();
            let mut logged_headers = base_headers.clone();
            for (hk, hv) in &injected_auth_headers {
                wire_headers.insert(hk.clone(), hv.clone());
                logged_headers.insert(hk.clone(), "[REDACTED]".to_string());
            }

            let variables_val = match (&base_variables_val, &current_cursor) {
                (Some(Value::Object(map)), Some(cursor)) => {
                    let mut m = map.clone();
                    m.insert(cursor_variable.to_string(), Value::String(cursor.clone()));
                    Some(Value::Object(m))
                }
                (None, Some(cursor)) => {
                    let mut m = Map::new();
                    m.insert(cursor_variable.to_string(), Value::String(cursor.clone()));
                    Some(Value::Object(m))
                }
                (other, _) => other.clone(),
            };

            let (query_params, body_str, body_json) = if method == "GET" {
                let mut qp = BTreeMap::new();
                qp.insert("query".to_string(), query_str.clone());
                if let Some(ref vars) = variables_val {
                    qp.insert(
                        "variables".to_string(),
                        serde_json::to_string(vars).unwrap_or_default(),
                    );
                }
                if let Some(ref op) = operation_name {
                    qp.insert("operationName".to_string(), op.clone());
                }
                (qp, None, None)
            } else {
                if !wire_headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("content-type"))
                {
                    wire_headers.insert("Content-Type".to_string(), "application/json".to_string());
                    logged_headers
                        .insert("Content-Type".to_string(), "application/json".to_string());
                }
                let mut gql_payload = Map::new();
                gql_payload.insert("query".to_string(), Value::String(query_str.clone()));
                if let Some(vars) = variables_val {
                    gql_payload.insert("variables".to_string(), vars);
                }
                if let Some(ref op) = operation_name {
                    gql_payload.insert("operationName".to_string(), Value::String(op.clone()));
                }
                let payload_val = Value::Object(gql_payload);
                let serialized = serde_json::to_string(&payload_val).unwrap_or_default();
                (BTreeMap::new(), Some(serialized), Some(payload_val))
            };

            let mut spec = HttpRequestSpec {
                method: method.clone(),
                url: endpoint.clone(),
                headers: wire_headers,
                query: query_params.clone(),
                body: body_str,
                body_json: body_json.clone(),
                timeout_ms,
            };
            let logged_url = redact_credential_secrets(&endpoint, &live_creds);
            let mut oauth2_refreshed_for_page = false;

            let mut page_response_opt: Option<Value> = None;

            let user_set_traceparent = spec
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("traceparent"));

            for attempt in 1..=max_tries {
                let client_ctx = node_trace_ctx.map(TraceContext::new_child);
                if let Some(ref c_ctx) = client_ctx {
                    if !user_set_traceparent {
                        let tp = c_ctx.to_traceparent();
                        spec.headers.insert("traceparent".to_string(), tp.clone());
                        logged_headers.insert("traceparent".to_string(), tp);
                        if let Some(ref ts) = c_ctx.tracestate {
                            spec.headers.insert("tracestate".to_string(), ts.clone());
                            logged_headers.insert("tracestate".to_string(), ts.clone());
                        }
                    }
                }
                let call_start_ns = now_unix_nanos();
                let (mut resp_res, chaos_injected) = match chaos
                    .and_then(|c| c.maybe_inject_http(&node.name, &node.node_type, spec.timeout_ms))
                {
                    Some(injected) => (injected, true),
                    None => (
                        execute_http_request_with_policy(&spec, security_policy),
                        false,
                    ),
                };

                // Automatic OAuth2 refresh_token rotation on 401 Unauthorized (at most once per request)
                if !oauth2_refreshed_for_page {
                    if let Ok(ref resp) = resp_res {
                        if resp.status == 401 {
                            if let Some(oauth_rt) = oauth2_state {
                                if let Some(binding) = oauth_rt.find_oauth2_binding(node) {
                                    if binding.refresh_token.is_some()
                                        && binding.token_url.is_some()
                                    {
                                        oauth2_refreshed_for_page = true;
                                        match oauth_rt
                                            .refresh_token_on_401(&binding, security_policy)
                                        {
                                            Ok((new_auth_header, _)) => {
                                                spec.headers.insert(
                                                    "Authorization".to_string(),
                                                    new_auth_header,
                                                );
                                                logged_headers.insert(
                                                    "Authorization".to_string(),
                                                    "[REDACTED]".to_string(),
                                                );
                                                resp_res = execute_http_request_with_policy(
                                                    &spec,
                                                    security_policy,
                                                );
                                            }
                                            Err(refresh_err) => {
                                                resp_res = Err(refresh_err);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                let active_redact_creds = oauth2_state
                    .map(OAuth2RuntimeState::snapshot_credentials)
                    .unwrap_or_else(|| live_creds.clone());

                let gql_span_name = match operation_name.as_deref() {
                    Some(op) => format!("GraphQL {op}"),
                    None => format!("GraphQL {}", spec.method),
                };
                record_http_client_span(
                    trace_collector,
                    node_trace_ctx,
                    client_ctx.as_ref(),
                    &gql_span_name,
                    &node.name,
                    &spec.method,
                    &spec.url,
                    attempt,
                    operation_name.as_deref(),
                    chaos_injected,
                    call_start_ns,
                    &resp_res,
                    &active_redact_creds,
                    secrets,
                );

                match resp_res {
                    Ok(resp) if resp.status < 400 => {
                        let safe_resp_body =
                            redact_secrets_in_value(&resp.body_json, &active_redact_creds);
                        let gql_errors = resp
                            .body_json
                            .get("errors")
                            .and_then(Value::as_array)
                            .filter(|arr| !arr.is_empty());

                        if let Some(err_arr) = gql_errors {
                            let joined: Vec<String> = err_arr
                                .iter()
                                .map(|e| {
                                    e.get("message")
                                        .and_then(Value::as_str)
                                        .map(String::from)
                                        .unwrap_or_else(|| e.to_string())
                                })
                                .collect();
                            let err_msg = redact_credential_secrets(
                                &format!("GraphQL error: {}", joined.join("; ")),
                                &active_redact_creds,
                            );
                            recorded.push(RecordedHttpRequest {
                                node_name: node.name.clone(),
                                item_index: idx,
                                method: spec.method.clone(),
                                url: logged_url.clone(),
                                headers: logged_headers.clone(),
                                query: query_params.clone(),
                                body: body_json.clone(),
                                status: Some(resp.status),
                                response_body: Some(safe_resp_body.clone()),
                                error: if fail_on_gql_errors {
                                    Some(err_msg.clone())
                                } else {
                                    None
                                },
                            });
                            if fail_on_gql_errors {
                                item_failed = true;
                                handle_item_error(
                                    node,
                                    on_error,
                                    idx,
                                    err_msg,
                                    &mut regular_out,
                                    &mut error_out,
                                    &mut errors,
                                )?;
                                break;
                            } else {
                                page_response_opt = Some(safe_resp_body);
                                break;
                            }
                        } else {
                            recorded.push(RecordedHttpRequest {
                                node_name: node.name.clone(),
                                item_index: idx,
                                method: spec.method.clone(),
                                url: logged_url.clone(),
                                headers: logged_headers.clone(),
                                query: query_params.clone(),
                                body: body_json.clone(),
                                status: Some(resp.status),
                                response_body: Some(safe_resp_body.clone()),
                                error: None,
                            });
                            page_response_opt = Some(safe_resp_body);
                            break;
                        }
                    }
                    Ok(resp) => {
                        let err_msg = redact_credential_secrets(
                            &format!("GraphQL HTTP request failed with status {}", resp.status),
                            &active_redact_creds,
                        );
                        recorded.push(RecordedHttpRequest {
                            node_name: node.name.clone(),
                            item_index: idx,
                            method: spec.method.clone(),
                            url: logged_url.clone(),
                            headers: logged_headers.clone(),
                            query: query_params.clone(),
                            body: body_json.clone(),
                            status: Some(resp.status),
                            response_body: Some(redact_secrets_in_value(
                                &resp.body_json,
                                &active_redact_creds,
                            )),
                            error: Some(err_msg.clone()),
                        });
                        if attempt < max_tries && is_retryable_http_status(resp.status) {
                            let delay_ms = base_wait_ms
                                .saturating_mul(1u64 << (attempt - 1).min(10))
                                .min(30_000);
                            if delay_ms > 0 {
                                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                            }
                            continue;
                        }
                        item_failed = true;
                        handle_item_error(
                            node,
                            on_error,
                            idx,
                            err_msg,
                            &mut regular_out,
                            &mut error_out,
                            &mut errors,
                        )?;
                        break;
                    }
                    Err(e) => {
                        let is_policy_block = matches!(
                            e,
                            EngineError::SsrfBlocked { .. }
                                | EngineError::HttpResponseLimitExceeded { .. }
                        );
                        let err_msg =
                            redact_credential_secrets(&e.to_string(), &active_redact_creds);
                        recorded.push(RecordedHttpRequest {
                            node_name: node.name.clone(),
                            item_index: idx,
                            method: spec.method.clone(),
                            url: logged_url.clone(),
                            headers: logged_headers.clone(),
                            query: query_params.clone(),
                            body: body_json.clone(),
                            status: None,
                            response_body: None,
                            error: Some(err_msg.clone()),
                        });
                        if !is_policy_block && attempt < max_tries {
                            let delay_ms = base_wait_ms
                                .saturating_mul(1u64 << (attempt - 1).min(10))
                                .min(30_000);
                            if delay_ms > 0 {
                                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                            }
                            continue;
                        }
                        if is_policy_block && matches!(on_error, OnErrorMode::StopWorkflow) {
                            return Err(e);
                        }
                        item_failed = true;
                        handle_item_error(
                            node,
                            on_error,
                            idx,
                            err_msg,
                            &mut regular_out,
                            &mut error_out,
                            &mut errors,
                        )?;
                        break;
                    }
                }
            }

            if item_failed {
                break;
            }
            let Some(page_resp) = page_response_opt else {
                break;
            };
            pages_fetched += 1;

            if !paginate_enabled {
                let extracted = if let Some(dp) = data_path {
                    get_dot_path(&page_resp, dp)
                        .or_else(|| page_resp.get("data").and_then(|d| get_dot_path(d, dp)))
                        .cloned()
                        .unwrap_or(Value::Null)
                } else {
                    page_resp
                };
                let out_item = if let Some(prop) = data_prop {
                    let mut m = Map::new();
                    m.insert(prop.to_string(), extracted);
                    Value::Object(m)
                } else if extracted.is_object() {
                    extracted
                } else {
                    let mut m = Map::new();
                    m.insert("data".to_string(), extracted);
                    Value::Object(m)
                };
                regular_out.push(out_item);
                break;
            }

            // Paginated mode: extract page items & inspect pageInfo.hasNextPage / endCursor
            if let Some(np) = nodes_path {
                let nodes_val = get_dot_path(&page_resp, np)
                    .or_else(|| page_resp.get("data").and_then(|d| get_dot_path(d, np)));
                if let Some(arr) = nodes_val.and_then(Value::as_array) {
                    if collected_items
                        .len()
                        .saturating_add(arr.len())
                        .saturating_add(regular_out.len())
                        > max_items
                    {
                        return Err(EngineError::MaxItemsExceeded {
                            max_items,
                            actual_items: collected_items
                                .len()
                                .saturating_add(arr.len())
                                .saturating_add(regular_out.len()),
                            node: node.name.clone(),
                        });
                    }
                    collected_items.extend(arr.iter().cloned());
                }
            }
            let pi_opt = find_graphql_page_info(&page_resp, page_info_path, nodes_path).cloned();
            collected_pages.push(page_resp);

            let Some(pi) = pi_opt else {
                stop_reason = "complete";
                break;
            };
            last_page_info = pi.clone();
            let has_next = pi
                .get("hasNextPage")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_next {
                stop_reason = "complete";
                break;
            }
            if page_num >= page_limit {
                truncated = true;
                stop_reason = "maxPages";
                break;
            }
            let next_cursor_opt = pi
                .get("endCursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from);
            match next_cursor_opt {
                None => {
                    truncated = true;
                    stop_reason = "missingCursor";
                    if fail_on_loop {
                        item_failed = true;
                        handle_item_error(
                            node,
                            on_error,
                            idx,
                            "GraphQL pagination error: hasNextPage is true but endCursor is missing"
                                .to_string(),
                            &mut regular_out,
                            &mut error_out,
                            &mut errors,
                        )?;
                    }
                    break;
                }
                Some(cursor) => {
                    if !seen_cursors.insert(cursor.clone()) {
                        truncated = true;
                        stop_reason = "duplicateCursor";
                        if fail_on_loop {
                            item_failed = true;
                            handle_item_error(
                                node,
                                on_error,
                                idx,
                                format!(
                                    "GraphQL pagination loop detected: duplicate endCursor '{cursor}'"
                                ),
                                &mut regular_out,
                                &mut error_out,
                                &mut errors,
                            )?;
                        }
                        break;
                    }
                    current_cursor = Some(cursor);
                }
            }
        }

        if paginate_enabled && !item_failed {
            match output_mode {
                "items" => {
                    if nodes_path.is_some() {
                        for it in collected_items {
                            if it.is_object() {
                                regular_out.push(it);
                            } else {
                                let mut m = Map::new();
                                m.insert("value".to_string(), it);
                                regular_out.push(Value::Object(m));
                            }
                        }
                    } else {
                        regular_out.extend(collected_pages);
                    }
                }
                "pages" => {
                    regular_out.extend(collected_pages);
                }
                _ => {
                    let mut m = Map::new();
                    if nodes_path.is_some() {
                        let total = collected_items.len();
                        m.insert("items".to_string(), Value::Array(collected_items));
                        m.insert("totalItems".to_string(), Value::from(total));
                    } else {
                        m.insert("pages".to_string(), Value::Array(collected_pages));
                    }
                    m.insert("pageInfo".to_string(), last_page_info);
                    m.insert("pagesFetched".to_string(), Value::from(pages_fetched));
                    m.insert("truncated".to_string(), Value::Bool(truncated));
                    m.insert(
                        "stopReason".to_string(),
                        Value::String(stop_reason.to_string()),
                    );
                    let out_item = if let Some(prop) = data_prop {
                        let mut wrap = Map::new();
                        wrap.insert(prop.to_string(), Value::Object(m));
                        Value::Object(wrap)
                    } else {
                        Value::Object(m)
                    };
                    regular_out.push(out_item);
                }
            }
        }
    }

    let outputs = if matches!(on_error, OnErrorMode::ContinueErrorOutput) {
        vec![regular_out, error_out]
    } else {
        vec![regular_out]
    };

    Ok(NodeExecOutcome {
        outputs,
        errors,
        http_requests: recorded,
        sent_emails: Vec::new(),
        webhook_response: None,
        pending_resume: None,
    })
}

fn find_graphql_page_info<'a>(
    resp: &'a Value,
    explicit_path: Option<&str>,
    nodes_path: Option<&str>,
) -> Option<&'a Value> {
    if let Some(ep) = explicit_path {
        if let Some(v) = get_dot_path(resp, ep) {
            if v.is_object() {
                return Some(v);
            }
        }
        if let Some(v) = resp.get("data").and_then(|d| get_dot_path(d, ep)) {
            if v.is_object() {
                return Some(v);
            }
        }
    }
    if let Some(np) = nodes_path {
        if let Some((parent, _)) = np.rsplit_once('.') {
            let candidate = format!("{parent}.pageInfo");
            if let Some(v) = get_dot_path(resp, &candidate) {
                if v.is_object() {
                    return Some(v);
                }
            }
            if let Some(v) = resp.get("data").and_then(|d| get_dot_path(d, &candidate)) {
                if v.is_object() {
                    return Some(v);
                }
            }
        }
    }
    if let Some(data_obj) = resp.get("data").and_then(Value::as_object) {
        if let Some(pi) = data_obj.get("pageInfo").filter(|v| v.is_object()) {
            return Some(pi);
        }
        // Deterministically scan top-level data fields in sorted key order
        let sorted_keys: BTreeSet<&String> = data_obj.keys().collect();
        for k in sorted_keys {
            if let Some(pi) = data_obj
                .get(k)
                .and_then(|v| v.get("pageInfo"))
                .filter(|v| v.is_object())
            {
                return Some(pi);
            }
        }
    }
    None
}

fn resolve_http_credential_headers(
    node: &WorkflowNode,
    credentials: &BTreeMap<String, CredentialRecord>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(cred_obj) = node.credentials.as_ref().and_then(Value::as_object) else {
        return out;
    };

    for (cred_type_key, ref_val) in cred_obj {
        let lookup_id = ref_val.get("id").and_then(Value::as_str);
        let lookup_name = ref_val.get("name").and_then(Value::as_str);
        let record = lookup_id
            .and_then(|id| credentials.get(id))
            .or_else(|| lookup_name.and_then(|name| credentials.get(name)));

        let Some(cred) = record else {
            continue;
        };

        let effective_type = if cred.cred_type.is_empty() {
            cred_type_key.as_str()
        } else {
            cred.cred_type.as_str()
        };

        match effective_type {
            "httpBearerAuth" => {
                if let Some(tok) = cred.data.get("token").and_then(Value::as_str) {
                    out.push(("Authorization".to_string(), format!("Bearer {tok}")));
                }
            }
            "httpBasicAuth" => {
                let user = cred
                    .data
                    .get("user")
                    .or_else(|| cred.data.get("username"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let pass = cred
                    .data
                    .get("password")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let encoded =
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
                out.push(("Authorization".to_string(), format!("Basic {encoded}")));
            }
            "httpHeaderAuth" | "apiKeyAuth" | "graphqlApi" => {
                let header_name = cred
                    .data
                    .get("name")
                    .or_else(|| cred.data.get("headerName"))
                    .and_then(Value::as_str)
                    .unwrap_or("X-Api-Key");
                let header_val = cred
                    .data
                    .get("value")
                    .or_else(|| cred.data.get("apiKey"))
                    .or_else(|| cred.data.get("api_key"))
                    .or_else(|| cred.data.get("key"))
                    .and_then(Value::as_str);
                if let Some(val) = header_val {
                    if !header_name.is_empty() && !val.is_empty() {
                        out.push((header_name.to_string(), val.to_string()));
                    }
                } else if let Some(tok) = cred.data.get("token").and_then(Value::as_str) {
                    if !tok.is_empty() {
                        out.push(("Authorization".to_string(), format!("Bearer {tok}")));
                    }
                }
            }
            other if is_oauth2_cred_type(other, &cred.data) => {
                let tok = cred
                    .data
                    .get("access_token")
                    .or_else(|| cred.data.get("accessToken"))
                    .or_else(|| cred.data.get("token"))
                    .or_else(|| {
                        cred.data
                            .get("oauthTokenData")
                            .and_then(|o| o.get("access_token"))
                    })
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let token_type = cred
                    .data
                    .get("token_type")
                    .or_else(|| cred.data.get("tokenType"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Bearer");
                if !tok.is_empty() {
                    out.push(("Authorization".to_string(), format!("{token_type} {tok}")));
                }
            }
            _ => {}
        }
    }

    out
}

type BuiltHttpBody = (Option<String>, Option<Vec<u8>>, Option<Value>);

fn build_http_body(
    node: &WorkflowNode,
    item: &Value,
    params: &Value,
    ctx: &ExprContext<'_>,
    headers: &mut BTreeMap<String, String>,
) -> Result<BuiltHttpBody, EngineError> {
    let content_type = params
        .get("contentType")
        .and_then(Value::as_str)
        .unwrap_or("json");
    let specify_body = params
        .get("specifyBody")
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            if params.get("jsonBody").is_some() {
                "json"
            } else {
                "keypair"
            }
        });

    let has_ct = headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("content-type"));

    if matches!(
        content_type,
        "multipart-form-data" | "form-data" | "multipart"
    ) {
        let mut parts: Vec<MultipartOutPart> = Vec::new();
        let mut summary = Map::new();
        let boundary = params
            .get("options")
            .and_then(|o| o.get("boundary"))
            .or_else(|| params.get("boundary"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_MULTIPART_BOUNDARY);

        if let Some(plist) = params
            .get("bodyParameters")
            .and_then(|b| b.get("parameters"))
            .and_then(Value::as_array)
        {
            for entry in plist {
                let param_type = entry
                    .get("parameterType")
                    .and_then(Value::as_str)
                    .unwrap_or("formData");
                let name = value_to_string(&evaluate_value(
                    entry.get("name").unwrap_or(&Value::Null),
                    ctx,
                )?);
                if name.is_empty() {
                    continue;
                }
                if param_type == "formBinaryData" || param_type == "binary" {
                    let bin_prop = entry
                        .get("inputDataFieldName")
                        .or_else(|| entry.get("binaryPropertyName"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("data");
                    let (bytes, mime_type, file_name) =
                        read_binary_entry(item, bin_prop, &node.name)?;
                    let file_size = bytes.len() as u64;
                    parts.push(MultipartOutPart::File {
                        name: name.clone(),
                        file_name: file_name.clone(),
                        mime_type: mime_type.clone(),
                        bytes,
                    });
                    summary.insert(
                        name,
                        serde_json::json!({
                            "type": "binary",
                            "fileName": file_name,
                            "mimeType": mime_type,
                            "fileSize": file_size,
                        }),
                    );
                } else {
                    let val = value_to_string(&evaluate_value(
                        entry.get("value").unwrap_or(&Value::Null),
                        ctx,
                    )?);
                    parts.push(MultipartOutPart::Field {
                        name: name.clone(),
                        value: val.clone(),
                    });
                    summary.insert(name, Value::String(val));
                }
            }
        }

        let (ct_header, raw_bytes) = build_multipart_form_data(&parts, boundary);
        headers.insert("Content-Type".to_string(), ct_header);
        return Ok((None, Some(raw_bytes), Some(Value::Object(summary))));
    }

    if content_type == "form-urlencoded" {
        if !has_ct {
            headers.insert(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            );
        }
        let mut pairs = Vec::new();
        let mut obj = Map::new();
        if let Some(plist) = params
            .get("bodyParameters")
            .and_then(|b| b.get("parameters"))
            .and_then(Value::as_array)
        {
            for entry in plist {
                let k = value_to_string(&evaluate_value(
                    entry.get("name").unwrap_or(&Value::Null),
                    ctx,
                )?);
                let v = value_to_string(&evaluate_value(
                    entry.get("value").unwrap_or(&Value::Null),
                    ctx,
                )?);
                if !k.is_empty() {
                    pairs.push(format!("{}={}", percent_encode(&k), percent_encode(&v)));
                    obj.insert(k, Value::String(v));
                }
            }
        }
        return Ok((Some(pairs.join("&")), None, Some(Value::Object(obj))));
    }

    if content_type == "raw" {
        if let Some(raw_val) = params.get("body") {
            let evaluated = evaluate_value(raw_val, ctx)?;
            let s = value_to_string(&evaluated);
            return Ok((Some(s), None, Some(evaluated)));
        }
        return Ok((None, None, None));
    }

    // JSON body
    if !has_ct {
        headers.insert("Content-Type".to_string(), "application/json".to_string());
    }

    if specify_body == "json" || params.get("jsonBody").is_some() {
        if let Some(raw_json) = params.get("jsonBody").or_else(|| params.get("body")) {
            let evaluated = evaluate_value(raw_json, ctx)?;
            let parsed_val = match evaluated {
                Value::String(ref s) => {
                    serde_json::from_str::<Value>(s).unwrap_or_else(|_| Value::String(s.clone()))
                }
                other => other,
            };
            let serialized = serde_json::to_string(&parsed_val).unwrap_or_default();
            return Ok((Some(serialized), None, Some(parsed_val)));
        }
    }

    if let Some(plist) = params
        .get("bodyParameters")
        .and_then(|b| b.get("parameters"))
        .and_then(Value::as_array)
    {
        let mut obj = Map::new();
        for entry in plist {
            let k = value_to_string(&evaluate_value(
                entry.get("name").unwrap_or(&Value::Null),
                ctx,
            )?);
            let v = evaluate_value(entry.get("value").unwrap_or(&Value::Null), ctx)?;
            if !k.is_empty() {
                obj.insert(k, v);
            }
        }
        let val = Value::Object(obj);
        let serialized = serde_json::to_string(&val).unwrap_or_default();
        return Ok((Some(serialized), None, Some(val)));
    }

    if let Some(body) = params.get("body") {
        let evaluated = evaluate_value(body, ctx)?;
        let serialized = serde_json::to_string(&evaluated).unwrap_or_default();
        return Ok((Some(serialized), None, Some(evaluated)));
    }

    Ok((None, None, None))
}

// ============================================================================
// StopAndError Node
// ============================================================================

fn exec_stop_and_error(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
) -> Result<NodeExecOutcome, EngineError> {
    let on_error = node.effective_on_error();
    let raw_msg = node.parameters.get("errorMessage").unwrap_or(&Value::Null);

    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut errors = Vec::new();

    if items.is_empty() {
        let msg = match raw_msg.as_str() {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => "Workflow stopped with error".to_string(),
        };
        handle_item_error(
            node,
            on_error,
            0,
            msg,
            &mut regular_out,
            &mut error_out,
            &mut errors,
        )?;
    } else {
        for (idx, item) in items.iter().enumerate() {
            let ctx = ExprContext::new(item, items, idx, node_outputs, meta);
            let evaluated = evaluate_value(raw_msg, &ctx)?;
            let msg_str = value_to_string(&evaluated);
            let msg = if msg_str.is_empty() {
                "Workflow stopped with error".to_string()
            } else {
                msg_str
            };
            handle_item_error(
                node,
                on_error,
                idx,
                msg,
                &mut regular_out,
                &mut error_out,
                &mut errors,
            )?;
        }
    }

    let outputs = if matches!(on_error, OnErrorMode::ContinueErrorOutput) {
        vec![regular_out, error_out]
    } else {
        vec![regular_out]
    };

    Ok(NodeExecOutcome {
        outputs,
        errors,
        http_requests: Vec::new(),
        sent_emails: Vec::new(),
        webhook_response: None,
        pending_resume: None,
    })
}

fn handle_item_error(
    node: &WorkflowNode,
    mode: OnErrorMode,
    item_idx: usize,
    message: String,
    regular_out: &mut Vec<Value>,
    error_out: &mut Vec<Value>,
    errors: &mut Vec<(Option<usize>, String)>,
) -> Result<(), EngineError> {
    match mode {
        OnErrorMode::StopWorkflow => Err(EngineError::NodeExecutionFailed {
            node: node.name.clone(),
            message,
        }),
        OnErrorMode::ContinueRegularOutput => {
            let mut m = Map::new();
            m.insert("error".to_string(), Value::String(message.clone()));
            regular_out.push(Value::Object(m));
            errors.push((Some(item_idx), message));
            Ok(())
        }
        OnErrorMode::ContinueErrorOutput => {
            let mut m = Map::new();
            m.insert("error".to_string(), Value::String(message.clone()));
            error_out.push(Value::Object(m));
            errors.push((Some(item_idx), message));
            Ok(())
        }
    }
}

fn parse_field_list(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect(),
        _ => Vec::new(),
    }
}
