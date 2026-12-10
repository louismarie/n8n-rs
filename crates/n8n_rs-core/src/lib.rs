#![forbid(unsafe_code)]

pub mod api_v1;
pub mod aws_sigv4;
pub mod canary;
pub mod chaos;
pub mod cluster;
pub mod code_node;
pub mod conditions;
pub mod debugger;
pub mod ed25519_pure;
pub mod engine;
pub mod error;
pub mod event_stream;
pub mod expr;
pub mod http_client;
pub mod jmespath;
pub mod lint;
pub mod metering;
pub mod metrics;
pub mod multipart;
pub mod nodes;
pub mod nodes_ai;
pub mod nodes_ext;
pub mod nodes_formats;
pub mod nodes_integrations;
pub mod nodes_pass3;
pub mod nodes_pass7;
pub mod nodes_pass8;
pub mod oauth2;
pub mod postgres_wire;
pub mod protobuf;
pub mod queue;
pub mod redis_resp;
pub mod resilience;
pub mod schedule;
pub mod schema_validate;
pub mod secrets;
pub mod server;
pub mod sql_transform;
pub mod storage;
pub mod telemetry;
pub mod versioning;
pub mod webhooks_verify;
pub mod workflow;

pub use api_v1::{
    authorize_scope, build_live_audit_report, decode_cursor, encode_cursor,
    format_credential_summary_v1, format_execution_v1, format_workflow_v1, paginate_items,
    parse_limit_param, ApiKeySpec, AuditAdditionalOptions, AuditCategoryReport, AuditFinding,
    AuditRequest, AuditSection, AuditSummary, CursorPage, DEFAULT_API_V1_LIMIT, MAX_API_V1_LIMIT,
    SCOPE_AUDIT_READ, SCOPE_CREDENTIAL_READ, SCOPE_CREDENTIAL_WRITE, SCOPE_DLQ_READ,
    SCOPE_DLQ_WRITE, SCOPE_EXECUTION_READ, SCOPE_EXECUTION_WRITE, SCOPE_TAG_READ, SCOPE_TAG_WRITE,
    SCOPE_USAGE_READ, SCOPE_WORKFLOW_READ, SCOPE_WORKFLOW_WRITE,
};
pub use aws_sigv4::{
    aws_uri_encode, derive_sigv4_signing_key, sha256_hex, sign_aws_v4, verify_aws_v4_authorization,
    SigV4Request, SigV4SignedOutput,
};
pub use canary::{
    compute_canary_bucket, compute_track_window_stats, extract_canary_routing_key,
    CanaryController, CanaryOutcomeReport, CanaryPolicyConfig, CanaryRolloutRecord,
    CanaryRoutingDecision, CanarySample, CanaryState, CanaryTrack, CanaryTrackWindowStats,
    PersistedCanaryBundle, DEFAULT_CANARY_MAX_ERROR_RATE_PCT, DEFAULT_CANARY_MIN_SAMPLES,
    DEFAULT_CANARY_WINDOW_SIZE, MAX_CANARY_WINDOW_SIZE,
};
pub use chaos::{
    run_chaos_experiment, ChaosAssertionCheck, ChaosController, ChaosExpectations,
    ChaosExperimentConfig, ChaosExperimentReport, ChaosFaultKind, ChaosFaultRule,
    ChaosInjectionEvent, ChaosRunSummary, ChaosVerdict, DEFAULT_CHAOS_SEED,
};
pub use cluster::{
    now_unix_ms, redact_cluster_error, run_competing_cluster_workers,
    verify_lock_free_sql_invariants, verify_zero_double_execution, ClusterJobRecord,
    ClusterQueueStats, ClusterQueueStore, ClusterWorkerConfig, ClusterWorkerReport,
    ClusterWorkerRunner, CompleteOutcome, EnqueueClusterJob, FailOutcome, HeartbeatOutcome,
    PostgresClusterStore, SqliteClusterStore, WorkerJobOutcome, CLUSTER_SQL_TEMPLATES,
    DEFAULT_CLUSTER_HEARTBEAT_MS, DEFAULT_CLUSTER_LEASE_TTL_MS, DEFAULT_CLUSTER_MAX_CAS_RETRIES,
    DEFAULT_CLUSTER_TABLE,
};

pub use code_node::{
    execute_code_node, DEFAULT_CODE_MAX_ALLOC_BYTES, DEFAULT_CODE_MAX_INSTRUCTIONS,
    DEFAULT_CODE_MAX_STRING_BYTES,
};
pub use debugger::{
    debug_workflow, percentile_u64, profile_workflow, BranchRoutingDecision, DebugOptions,
    DebugSessionReport, DebugStepSnapshot, ExpressionTrace, FlamegraphFrame, NodeProfileStats,
    ProfileReport,
};
pub use ed25519_pure::{
    decode_crypto_bytes, ed25519_generate_keypair, ed25519_public_key, ed25519_sign, ed25519_verify,
};
pub use engine::{
    execute_workflow, execute_workflow_capturing_failure, execute_workflow_from_node,
    execute_workflow_from_node_capturing_failure, execute_workflow_with_options,
    ExecutionErrorRecord, ExecutionOptions, ExecutionResult, FailedExecutionSnapshot,
    NodeExecutionTrace,
};
pub use error::EngineError;
pub use event_stream::{
    format_sse_frame, parse_sse_frames, redact_stream_event, synthesize_events_from_execution,
    ExecutionEventBus, ExecutionStreamEvent, ParsedSseFrame,
};
pub use expr::{
    eval_raw_expression, evaluate_string, evaluate_value, ExprContext, ExprRuntimeMeta,
};
pub use http_client::{
    execute_http_request, execute_http_request_bytes_with_policy, execute_http_request_with_policy,
    ssrf_block_reason, HttpRequestSpec, HttpResponse, HttpSecurityPolicy, RecordedHttpRequest,
    DEFAULT_MAX_HTTP_REDIRECTS, DEFAULT_MAX_HTTP_RESPONSE_BYTES,
};
pub use jmespath::evaluate_jmespath;
pub use lint::{
    builtin_lint_rules, lint_workflow, lint_workflow_json, LintFinding, LintOptions, LintReport,
    LintRuleMetadata, LintSeverity, RULE_HARDCODED_SECRET, RULE_MISSING_HTTP_RETRY,
    RULE_MISSING_HTTP_TIMEOUT, RULE_SSRF_TARGET, RULE_UNAUTHENTICATED_WEBHOOK,
    RULE_UNBOUNDED_CYCLE, RULE_UNREACHABLE_NODE, SARIF_2_1_0_SCHEMA, SARIF_2_1_0_VERSION,
};
pub use metering::{
    period_ym_from_unix, seconds_until_next_month, QuotaRejection, StoredTenantUsage,
    TenantExecutionGuard, TenantMeteringController, TenantQuotaConfig, TenantQuotaStatus,
    TenantUsageReport, TenantUsageTotals, WorkflowUsageSummary,
};
pub use metrics::{normalize_metric_route, MetricsRegistry};
pub use multipart::{
    build_multipart_form_data, extract_multipart_boundary, parse_multipart_form_data,
    MultipartFile, MultipartOutPart, ParsedMultipart, DEFAULT_MAX_MULTIPART_PARTS,
    DEFAULT_MULTIPART_BOUNDARY,
};
pub use nodes_ai::{
    cosine_similarity, deterministic_local_embedding, parse_openai_sse_stream,
    split_text_recursive, InMemoryVectorStore, SseAssembledMessage, TextChunk, VectorDocument,
    VectorSearchHit, DEFAULT_AGENT_MAX_ITERATIONS, DEFAULT_LOCAL_EMBEDDING_DIMS,
    DEFAULT_MAX_SSE_BYTES, DEFAULT_MAX_SSE_CHUNKS, MAX_AGENT_ITERATIONS_CAP,
};
pub use nodes_ext::{
    business_days_between, compute_wait_resume_token, cron_matches, parse_csv,
    round_datetime_period, shift_business_days, stringify_csv, WaitResumeToken,
    WebhookResponseSpec,
};
pub use nodes_formats::{
    parse_toml_strict, parse_toml_with_limits, parse_xml_strict, parse_xml_with_limits,
    parse_yaml_strict, parse_yaml_with_limits, serialize_toml_strict, serialize_toml_with_limits,
    serialize_xml_strict, serialize_xml_with_limits, serialize_yaml_strict,
    serialize_yaml_with_limits, MAX_FORMAT_BYTES, MAX_FORMAT_DEPTH, MAX_FORMAT_NODES,
};
pub use nodes_integrations::{
    build_slack_blocks, stripe_form_encode, verify_github_webhook_signature,
    verify_stripe_webhook_signature, StripeSignatureInfo, DEFAULT_STRIPE_TOLERANCE_SECONDS,
};
pub use nodes_pass3::{
    constant_time_eq, gunzip_bytes, gzip_bytes, html_to_markdown, inflate_raw_bytes,
    make_binary_entry, markdown_to_html, parse_postgres_url, rewrite_postgres_placeholders,
    unzip_bytes, unzlib_bytes, zip_entries, zlib_bytes, PostgresConnectionConfig, RecordedEmail,
    SqlConnectionPool, MAX_DECOMPRESSED_BYTES,
};
pub use nodes_pass7::{
    col_index_to_excel, excel_serial_to_iso, iso_to_excel_serial, parse_excel_cell_ref,
    parse_rss_or_atom_feed, read_xlsx_workbook, sanitize_spreadsheet_formula, write_xlsx_workbook,
    FeedEnclosure, FeedItem, ParsedFeed, XlsxSheet, XlsxWorkbook, MAX_XML_BYTES, MAX_XML_DEPTH,
};
pub use nodes_pass8::{
    aes_256_gcm_decrypt, aes_256_gcm_encrypt, derive_aes256_key, durable_queue_ack,
    durable_queue_consume, durable_queue_list_dlq, durable_queue_nack, durable_queue_publish,
    durable_queue_requeue_dlq, durable_queue_stats, escape_html_strict, pbkdf2_hmac_sha256,
    pbkdf2_hmac_sha512, render_handlebars_template, DurableQueueMessage, DurableQueueStats,
    MAX_PBKDF2_ITERATIONS, MAX_TEMPLATE_DEPTH, MAX_TEMPLATE_OUTPUT_BYTES,
};
pub use oauth2::{
    is_oauth2_cred_type, OAuth2CredentialBinding, OAuth2RefreshResult, OAuth2RuntimeState,
};
pub use postgres_wire::{redact_postgres_url, rewrite_named_params_to_pg};
pub use protobuf::{
    decode_protobuf_schemaless, decode_protobuf_with_schema, decode_raw_wire_fields, decode_varint,
    decode_zigzag_i32, decode_zigzag_i64, encode_protobuf_schemaless, encode_protobuf_with_schema,
    encode_raw_wire_fields, encode_varint, encode_zigzag_i32, encode_zigzag_i64,
    inspect_protobuf_wire, ProtoDecodeOptions, ProtoEncodeOptions, ProtoFieldDescriptor,
    ProtoFieldType, ProtoMessageDescriptor, ProtoSchema, ProtoUnknownField, ProtoWireType,
    ProtobufLimits, RawWireField, RawWireValue, MAX_PROTOBUF_BYTES, MAX_PROTOBUF_DEPTH,
    MAX_PROTOBUF_FIELDS, MAX_PROTOBUF_FIELD_NUMBER,
};
pub use queue::{ExecutionQueue, QueueConfig};
pub use redis_resp::{
    decode_resp_slice, encode_resp_command, encode_resp_value, read_resp_value, RedisClient,
    RedisConfig, RespValue, MAX_RESP_BULK_BYTES, MAX_RESP_COLLECTION_LEN, MAX_RESP_DEPTH,
};
pub use resilience::{
    extract_node_bulkhead, extract_node_circuit_breaker, Bulkhead, BulkheadConfig, BulkheadGuard,
    BulkheadRegistry, BulkheadSnapshot, CircuitBreaker, CircuitBreakerConfig,
    CircuitBreakerRegistry, CircuitBreakerSnapshot, CircuitState, ResilienceController,
    ResilienceSnapshot,
};
pub use schedule::{
    CronSchedule, LocalTimeResolution, MisfireDecision, MisfirePolicy, ScheduleTimezone,
    ScheduledOccurrence, DEFAULT_MAX_CATCH_UP, MAX_CATCH_UP_HARD_CAP,
};
pub use schema_validate::{
    escape_json_pointer_segment, join_json_pointer, json_schema_equal, validate_json_schema,
    validate_json_schema_with_options, SchemaValidateOptions, SchemaValidationError,
    SchemaValidationResult, DEFAULT_SCHEMA_MAX_DEPTH, DEFAULT_SCHEMA_MAX_ERRORS,
};
pub use secrets::{
    key_fingerprint, redact_string_with_list, redact_value_with_list, AwsSecretsManagerConfig,
    EnvSecretsConfig, KeyRotationReport, SecretsCacheStats, SecretsConfig, SecretsManager,
    VaultKv2Config, DEFAULT_SECRETS_TTL_MS,
};
pub use server::{
    compute_hmac_sha256_hex, CronTickReport, RegisteredSchedule, RegisteredWebhook, ServerConfig,
    TenantApiToken, TenantRole, TokenBucket, WebhookRateLimitConfig, WebhookServer,
    WebhookServerHandle, DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_WEBHOOK_IDEMPOTENCY_TTL_SECS,
};
pub use sql_transform::{
    run_sql_transform, validate_sql_table_name, validate_sql_transform_query, SqlTransformOptions,
    DEFAULT_SQL_TRANSFORM_TABLE, MAX_SQL_TRANSFORM_CELL_BYTES, MAX_SQL_TRANSFORM_QUERY_BYTES,
};
pub use storage::{
    collect_credential_secrets, redact_credential_secrets, redact_dlq_payload, redact_dlq_string,
    redact_secrets_in_value, CapturedWebhookRecord, CredentialCipher, CredentialRecord,
    CredentialSummary, DeadLetterRecord, DlqReplayOutcome, ExecutionLogRecord, ExecutionSearchHit,
    Storage, StoredWorkflowRecord, TagRecord, WebhookIdempotencyRecord, WebhookReplayOutcome,
    DEFAULT_TENANT_ID,
};
pub use telemetry::{
    format_traceparent, generate_span_id, generate_trace_id, is_sensitive_telemetry_key,
    now_unix_nanos, parse_traceparent, redact_telemetry_string, redact_url_for_telemetry,
    sanitize_tracestate, validate_otlp_span_tree, OtlpAnyValue, OtlpExportOutcome, OtlpSpan,
    OtlpSpanEvent, OtlpSpanKind, OtlpStatusCode, TraceCollector, TraceContext, TraceTreeValidation,
    DEFAULT_MAX_COLLECTED_SPANS, MAX_TRACESTATE_BYTES, W3C_TRACEPARENT_VERSION,
    W3C_TRACE_FLAG_SAMPLED,
};
pub use versioning::{
    canonical_workflow_sha256, canonicalize_json, compute_workflow_diff, BreakingChange,
    BreakingChangeKind, CredentialChange, EdgeSpec, NodeDiff, NodeSummary, ParamChange,
    WorkflowAuditRecord, WorkflowDiff, WorkflowRevisionRecord, WorkflowRollbackOutcome,
};
pub use webhooks_verify::{
    compute_linear_webhook_signature, compute_shopify_webhook_signature,
    compute_slack_v0_signature, compute_twilio_webhook_signature, form_url_decode, hmac_sha1_bytes,
    parse_form_urlencoded_params, sha1_bytes, verify_ed25519_webhook_signature,
    verify_linear_webhook_signature, verify_shopify_webhook_signature,
    verify_slack_v0_webhook_signature, verify_twilio_webhook_signature, LinearSignatureInfo,
    SlackSignatureInfo, DEFAULT_LINEAR_TOLERANCE_MS, DEFAULT_SLACK_TOLERANCE_SECONDS,
};
pub use workflow::{
    parse_workflow, validate_workflow, ConnectionTarget, NodeConnections, OnErrorMode,
    ValidationReport, Workflow, WorkflowNode, WorkflowSettings,
};
