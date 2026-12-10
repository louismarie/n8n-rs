use crate::error::EngineError;
use crate::http_client::ssrf_block_reason;
use crate::workflow::{parse_workflow, OnErrorMode, Workflow, WorkflowNode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

/// OASIS SARIF 2.1.0 JSON schema URL.
pub const SARIF_2_1_0_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// OASIS SARIF specification version emitted by `n8n-rs lint`.
pub const SARIF_2_1_0_VERSION: &str = "2.1.0";

pub const RULE_HARDCODED_SECRET: &str = "N8N-SEC-001";
pub const RULE_SSRF_TARGET: &str = "N8N-SEC-002";
pub const RULE_UNAUTHENTICATED_WEBHOOK: &str = "N8N-SEC-003";
pub const RULE_MISSING_HTTP_TIMEOUT: &str = "N8N-REL-001";
pub const RULE_MISSING_HTTP_RETRY: &str = "N8N-REL-002";
pub const RULE_UNREACHABLE_NODE: &str = "N8N-REL-003";
pub const RULE_UNBOUNDED_CYCLE: &str = "N8N-REL-004";

/// Severity level for a static workflow lint finding (aligned with OASIS SARIF 2.1.0 `level`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum LintSeverity {
    Error,
    Warning,
    Note,
}

impl LintSeverity {
    pub fn as_sarif_level(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Note => "note",
        }
    }

    fn sort_rank(self) -> u8 {
        match self {
            Self::Error => 0,
            Self::Warning => 1,
            Self::Note => 2,
        }
    }
}

/// Static metadata describing a built-in lint rule (exported into SARIF `tool.driver.rules`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LintRuleMetadata {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub default_severity: LintSeverity,
    pub short_description: &'static str,
    pub full_description: &'static str,
    pub remediation: &'static str,
    pub cwe: Option<&'static str>,
    pub security_severity: &'static str,
}

/// Complete deterministic catalog of built-in security & reliability lint rules.
pub fn builtin_lint_rules() -> &'static [LintRuleMetadata] {
    static RULES: [LintRuleMetadata; 7] = [
        LintRuleMetadata {
            id: RULE_HARDCODED_SECRET,
            name: "HardcodedSecretLiteral",
            category: "security",
            default_severity: LintSeverity::Error,
            short_description: "Hardcoded credential, token, or secret literal in workflow definition",
            full_description: "A node parameter, header, URL, or staticData entry embeds a credential-like literal or API token instead of referencing encrypted n8n credentials or external secrets (`{{$secrets.*}}` / `{{$env.*}}`).",
            remediation: "Move secrets into encrypted credentials (`n8n-rs credentials set`) or external secret references (`={{ $secrets.vault.* }}` / `={{ $env.* }}`).",
            cwe: Some("CWE-798"),
            security_severity: "9.0",
        },
        LintRuleMetadata {
            id: RULE_SSRF_TARGET,
            name: "SsrfProneUrlTarget",
            category: "security",
            default_severity: LintSeverity::Error,
            short_description: "SSRF-prone private, metadata, loopback, or unvalidated dynamic URL target",
            full_description: "An outbound HTTP/GraphQL/network node targets a cloud metadata IP (169.254.169.254), loopback/localhost, RFC1918 private network, or unvalidated dynamic host expression without an explicit host allowlist.",
            remediation: "Restrict outbound targets to public HTTPS domains or configure an explicit `allowed_hosts` allowlist and strict `HttpSecurityPolicy`.",
            cwe: Some("CWE-918"),
            security_severity: "8.6",
        },
        LintRuleMetadata {
            id: RULE_UNAUTHENTICATED_WEBHOOK,
            name: "UnauthenticatedProductionWebhook",
            category: "security",
            default_severity: LintSeverity::Error,
            short_description: "Production webhook trigger lacks authentication or signature verification",
            full_description: "An active webhook trigger exposes an HTTP endpoint with `authentication: none` (or omitted) and no attached authentication credentials or HMAC/Ed25519 signature verifier.",
            remediation: "Enable `headerAuth`, `basicAuth`, `hmacAuth`, or provider signature verification (`stripeSignature`, `githubSignature`, `linearSignature`, `shopifySignature`, `slackSignature`, `twilioSignature`, `ed25519Signature`).",
            cwe: Some("CWE-306"),
            security_severity: "8.2",
        },
        LintRuleMetadata {
            id: RULE_MISSING_HTTP_TIMEOUT,
            name: "MissingHttpTimeout",
            category: "reliability",
            default_severity: LintSeverity::Warning,
            short_description: "External HTTP/GraphQL node has no explicit request timeout",
            full_description: "An outbound HTTP, GraphQL, or RSS request node omits `options.timeout` (or sets an invalid/excessive timeout), risking hung worker slots during upstream stalls.",
            remediation: "Configure `parameters.options.timeout` (in milliseconds, e.g. `5000`–`30000`).",
            cwe: Some("CWE-400"),
            security_severity: "5.3",
        },
        LintRuleMetadata {
            id: RULE_MISSING_HTTP_RETRY,
            name: "MissingHttpRetryPolicy",
            category: "reliability",
            default_severity: LintSeverity::Warning,
            short_description: "External HTTP/GraphQL node has no retry policy or error recovery route",
            full_description: "An outbound network node lacks `retryOnFail: true` (`maxTries >= 2`), a circuit breaker, or an explicit `continueErrorOutput` recovery branch to tolerate transient 5xx/429 outages.",
            remediation: "Enable `retryOnFail: true` with `maxTries >= 2` and `waitBetweenTries`, or configure a circuit breaker / `onError: continueErrorOutput` recovery branch.",
            cwe: None,
            security_severity: "4.0",
        },
        LintRuleMetadata {
            id: RULE_UNREACHABLE_NODE,
            name: "UnreachableOrOrphanNode",
            category: "reliability",
            default_severity: LintSeverity::Warning,
            short_description: "Workflow contains unreachable or disconnected orphan node",
            full_description: "A non-disabled, non-trigger node cannot be reached from any workflow trigger along directed `connections`, indicating dead workflow logic or broken wiring.",
            remediation: "Connect the node into the trigger graph, disable it explicitly (`disabled: true`), or remove unused nodes.",
            cwe: None,
            security_severity: "3.0",
        },
        LintRuleMetadata {
            id: RULE_UNBOUNDED_CYCLE,
            name: "UnboundedLoopCycle",
            category: "reliability",
            default_severity: LintSeverity::Error,
            short_description: "Unbounded directed cycle in workflow graph without loop termination guard",
            full_description: "A strongly connected cycle of workflow nodes has no bounded loop controller (`splitInBatches` / `loopOverItems`) or conditional exit path leaving the cycle, risking infinite execution until `max_steps` aborts.",
            remediation: "Use `n8n-nodes-base.splitInBatches` (`loopOverItems`) or add an `if`/`switch`/`filter` node with a guaranteed exit branch outside the cycle.",
            cwe: Some("CWE-835"),
            security_severity: "7.5",
        },
    ];
    &RULES
}

/// Configuration options controlling static workflow linting.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LintOptions {
    /// Explicit hostnames/IPs permitted for outbound HTTP/GraphQL nodes (suppressing `N8N-SEC-002`).
    #[serde(default)]
    pub allowed_hosts: BTreeSet<String>,
    /// Optional rule IDs to suppress (e.g. `["N8N-REL-002"]`).
    #[serde(default)]
    pub disabled_rules: BTreeSet<String>,
    /// Treat all workflows (even `active: false`) as production when checking webhook auth.
    #[serde(default)]
    pub treat_as_production: bool,
}

/// A single static security or reliability finding (strictly secret-free).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LintFinding {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub severity: LintSeverity,
    pub category: String,
    #[serde(rename = "nodeName")]
    pub node_name: String,
    #[serde(rename = "nodeType")]
    pub node_type: String,
    #[serde(rename = "jsonPath")]
    pub json_path: String,
    pub line: usize,
    pub message: String,
    pub remediation: String,
    pub fingerprint: String,
}

/// Complete deterministic workflow static lint report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LintReport {
    #[serde(rename = "workflowName")]
    pub workflow_name: String,
    pub active: bool,
    pub valid: bool,
    #[serde(rename = "nodeCount")]
    pub node_count: usize,
    #[serde(rename = "errorCount")]
    pub error_count: usize,
    #[serde(rename = "warningCount")]
    pub warning_count: usize,
    #[serde(rename = "noteCount")]
    pub note_count: usize,
    #[serde(rename = "summaryByRule")]
    pub summary_by_rule: BTreeMap<String, usize>,
    pub findings: Vec<LintFinding>,
}

impl LintReport {
    /// Serializes this lint report into a valid OASIS SARIF 2.1.0 JSON document.
    pub fn to_sarif_json(&self, artifact_uri: &str) -> Value {
        let rules = builtin_lint_rules();
        let mut rule_index_map: BTreeMap<&'static str, usize> = BTreeMap::new();
        let sarif_rules: Vec<Value> = rules
            .iter()
            .enumerate()
            .map(|(idx, r)| {
                rule_index_map.insert(r.id, idx);
                let mut tags = vec![r.category.to_string(), "n8n-workflow".to_string()];
                if let Some(cwe) = r.cwe {
                    tags.push(format!("external/cwe/{}", cwe.to_ascii_lowercase()));
                }
                json!({
                    "id": r.id,
                    "name": r.name,
                    "shortDescription": { "text": r.short_description },
                    "fullDescription": { "text": r.full_description },
                    "defaultConfiguration": {
                        "level": r.default_severity.as_sarif_level(),
                    },
                    "help": {
                        "text": r.remediation,
                    },
                    "properties": {
                        "category": r.category,
                        "precision": "high",
                        "security-severity": r.security_severity,
                        "tags": tags,
                    }
                })
            })
            .collect();

        let uri = if artifact_uri.trim().is_empty() {
            "workflow.json"
        } else {
            artifact_uri.trim()
        };

        let sarif_results: Vec<Value> = self
            .findings
            .iter()
            .map(|f| {
                let rule_idx = rule_index_map
                    .get(f.rule_id.as_str())
                    .copied()
                    .unwrap_or(0);
                let fqn = if f.node_name.is_empty() {
                    format!("workflow/{}", self.workflow_name)
                } else {
                    format!("workflow/{}/node/{}", self.workflow_name, f.node_name)
                };
                json!({
                    "ruleId": f.rule_id,
                    "ruleIndex": rule_idx,
                    "level": f.severity.as_sarif_level(),
                    "message": {
                        "text": f.message,
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": uri,
                                },
                                "region": {
                                    "startLine": f.line.max(1),
                                }
                            },
                            "logicalLocations": [
                                {
                                    "name": if f.node_name.is_empty() { self.workflow_name.as_str() } else { f.node_name.as_str() },
                                    "fullyQualifiedName": fqn,
                                    "kind": if f.node_name.is_empty() { "workflow" } else { "node" },
                                }
                            ]
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": f.fingerprint,
                    },
                    "properties": {
                        "nodeName": f.node_name,
                        "nodeType": f.node_type,
                        "jsonPath": f.json_path,
                        "category": f.category,
                        "remediation": f.remediation,
                    }
                })
            })
            .collect();

        json!({
            "$schema": SARIF_2_1_0_SCHEMA,
            "version": SARIF_2_1_0_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "n8n-rs",
                            "version": env!("CARGO_PKG_VERSION"),
                            "informationUri": "https://github.com/louismarie/n8n-rs",
                            "rules": sarif_rules,
                        }
                    },
                    "artifacts": [
                        {
                            "location": {
                                "uri": uri,
                            }
                        }
                    ],
                    "results": sarif_results,
                }
            ]
        })
    }
}

/// Parses raw workflow JSON text and runs all static security & reliability lint rules with
/// exact 1-based line numbers for SARIF physical locations.
pub fn lint_workflow_json(raw_json: &str, opts: &LintOptions) -> Result<LintReport, EngineError> {
    let wf = parse_workflow(raw_json)?;
    Ok(lint_workflow_with_source(&wf, Some(raw_json), opts))
}

/// Runs all static security & reliability lint rules on an in-memory [`Workflow`].
pub fn lint_workflow(wf: &Workflow, opts: &LintOptions) -> LintReport {
    lint_workflow_with_source(wf, None, opts)
}

fn lint_workflow_with_source(
    wf: &Workflow,
    raw_json: Option<&str>,
    opts: &LintOptions,
) -> LintReport {
    let node_lines = raw_json
        .map(|src| index_node_lines(src, &wf.nodes))
        .unwrap_or_default();

    let mut findings: Vec<LintFinding> = Vec::new();

    // 1. N8N-SEC-001: Hardcoded secrets in node parameters & staticData
    if !opts.disabled_rules.contains(RULE_HARDCODED_SECRET) {
        for (idx, node) in wf.nodes.iter().enumerate() {
            let line = node_lines.get(&node.name).copied().unwrap_or(1);
            let base_path = format!("$.nodes[{idx}].parameters");
            scan_value_for_secrets(&node.parameters, &base_path, node, line, &mut findings);
        }
        if let Some(ref static_data) = wf.static_data {
            scan_static_data_for_secrets(static_data, "$.staticData", &mut findings);
        }
    }

    // 2. N8N-SEC-002: SSRF-prone static & dynamic URL targets
    if !opts.disabled_rules.contains(RULE_SSRF_TARGET) {
        for (idx, node) in wf.nodes.iter().enumerate() {
            if node.disabled || !is_outbound_network_node(&node.node_type) {
                continue;
            }
            let line = node_lines.get(&node.name).copied().unwrap_or(1);
            check_node_ssrf_targets(node, idx, line, opts, &mut findings);
        }
    }

    // 3. N8N-SEC-003: Unauthenticated production webhooks
    if !opts.disabled_rules.contains(RULE_UNAUTHENTICATED_WEBHOOK) {
        for (idx, node) in wf.nodes.iter().enumerate() {
            if node.disabled || node.node_type != "n8n-nodes-base.webhook" {
                continue;
            }
            let line = node_lines.get(&node.name).copied().unwrap_or(1);
            check_webhook_authentication(wf, node, idx, line, opts, &mut findings);
        }
    }

    // 4. N8N-REL-001 & N8N-REL-002: Missing timeouts and retries on external HTTP/GraphQL nodes
    for (idx, node) in wf.nodes.iter().enumerate() {
        if node.disabled || !is_http_reliability_checked_node(&node.node_type) {
            continue;
        }
        let line = node_lines.get(&node.name).copied().unwrap_or(1);
        if !opts.disabled_rules.contains(RULE_MISSING_HTTP_TIMEOUT) {
            check_http_timeout(node, idx, line, &mut findings);
        }
        if !opts.disabled_rules.contains(RULE_MISSING_HTTP_RETRY) {
            check_http_retry(node, idx, line, &mut findings);
        }
    }

    // 5. N8N-REL-003: Unreachable / orphan nodes
    if !opts.disabled_rules.contains(RULE_UNREACHABLE_NODE) {
        check_unreachable_nodes(wf, &node_lines, &mut findings);
    }

    // 6. N8N-REL-004: Unbounded loop cycles (Tarjan SCC)
    if !opts.disabled_rules.contains(RULE_UNBOUNDED_CYCLE) {
        check_unbounded_cycles(wf, &node_lines, &mut findings);
    }

    // Deterministic sorting & deduplication
    findings.sort_by(|a, b| {
        a.severity
            .sort_rank()
            .cmp(&b.severity.sort_rank())
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.node_name.cmp(&b.node_name))
            .then_with(|| a.json_path.cmp(&b.json_path))
            .then_with(|| a.message.cmp(&b.message))
    });
    findings.dedup_by(|a, b| {
        a.rule_id == b.rule_id
            && a.node_name == b.node_name
            && a.json_path == b.json_path
            && a.message == b.message
    });

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut note_count = 0usize;
    let mut summary_by_rule: BTreeMap<String, usize> = BTreeMap::new();
    for f in &findings {
        match f.severity {
            LintSeverity::Error => error_count += 1,
            LintSeverity::Warning => warning_count += 1,
            LintSeverity::Note => note_count += 1,
        }
        let entry = summary_by_rule.entry(f.rule_id.clone()).or_insert(0);
        *entry += 1;
    }

    LintReport {
        workflow_name: wf.name.clone(),
        active: wf.active,
        valid: error_count == 0,
        node_count: wf.nodes.len(),
        error_count,
        warning_count,
        note_count,
        summary_by_rule,
        findings,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    out: &mut Vec<LintFinding>,
    rule_id: &'static str,
    severity: LintSeverity,
    category: &'static str,
    node_name: &str,
    node_type: &str,
    json_path: String,
    line: usize,
    message: String,
    remediation: &'static str,
) {
    let fp = compute_fingerprint(rule_id, node_name, &json_path, &message);
    out.push(LintFinding {
        rule_id: rule_id.to_string(),
        severity,
        category: category.to_string(),
        node_name: node_name.to_string(),
        node_type: node_type.to_string(),
        json_path,
        line: line.max(1),
        message,
        remediation: remediation.to_string(),
        fingerprint: fp,
    });
}

fn compute_fingerprint(rule_id: &str, node_name: &str, json_path: &str, message: &str) -> String {
    let mut h = Sha256::new();
    h.update(rule_id.as_bytes());
    h.update(b"|");
    h.update(node_name.as_bytes());
    h.update(b"|");
    h.update(json_path.as_bytes());
    h.update(b"|");
    h.update(message.as_bytes());
    let hex_full = hex::encode(h.finalize());
    hex_full.get(..32).unwrap_or(&hex_full).to_string()
}

fn index_node_lines(raw_json: &str, nodes: &[WorkflowNode]) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for node in nodes {
        let needle_spaced = format!("\"name\": \"{}\"", node.name);
        let needle_compact = format!("\"name\":\"{}\"", node.name);
        for (idx, line) in raw_json.lines().enumerate() {
            if line.contains(&needle_spaced) || line.contains(&needle_compact) {
                out.insert(node.name.clone(), idx + 1);
                break;
            }
        }
    }
    out
}

// ============================================================================
// Rule N8N-SEC-001: Hardcoded Secret & Credential Literal Detection
// ============================================================================

fn secret_value_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let specs: [(&'static str, &str); 10] = [
            (
                "Bearer token literal",
                r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}",
            ),
            (
                "Basic auth credential literal",
                r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}",
            ),
            (
                "Provider live/test API secret key",
                r"\bsk_(?:live|test)_[A-Za-z0-9]{6,}\b",
            ),
            (
                "Webhook signing secret literal",
                r"\bwhsec_[A-Za-z0-9_]{6,}\b",
            ),
            (
                "Personal access token literal",
                r"\bgh[pousr]_[A-Za-z0-9_]{6,}\b",
            ),
            (
                "Chat workspace token literal",
                r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b",
            ),
            (
                "Cloud IAM access key literal",
                r"\b(?:AK|AS)IA[0-9A-Z]{16}\b",
            ),
            (
                "PEM private key block",
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
            ),
            (
                "Incoming webhook secret URL",
                r"(?i)https?://hooks\.[a-z0-9.-]+/services/[A-Za-z0-9/_-]{8,}",
            ),
            (
                "URL with embedded password",
                r"(?i)(?:postgres(?:ql)?|mysql|redis|amqp|mongodb|https?)://[^/\s:@]+:[^/\s@]{3,}@",
            ),
        ];
        specs
            .iter()
            .filter_map(|(label, pat)| Regex::new(pat).ok().map(|re| (*label, re)))
            .collect()
    })
}

fn is_dynamic_secret_reference(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed == "[REDACTED]" {
        return true;
    }
    if trimmed.starts_with("={{") || (trimmed.contains("{{") && trimmed.contains("}}")) {
        // Safe if the expression references external secrets, env vars, or workflow variables,
        // and does not embed a literal token pattern outside expressions.
        if secret_value_patterns()
            .iter()
            .all(|(_, re)| !re.is_match(trimmed))
        {
            return true;
        }
    }
    false
}

fn is_sensitive_param_key(key: &str) -> bool {
    let kl = key.trim().to_ascii_lowercase();
    if matches!(
        kl.as_str(),
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "x-auth-token"
            | "x-webhook-secret"
            | "apikey"
            | "api_key"
            | "api-key"
            | "secret"
            | "password"
            | "passwd"
            | "passphrase"
            | "token"
            | "accesstoken"
            | "access_token"
            | "refreshtoken"
            | "refresh_token"
            | "clientsecret"
            | "client_secret"
            | "privatekey"
            | "private_key"
            | "signingsecret"
            | "signing_secret"
            | "webhooksecret"
            | "webhook_secret"
            | "hmacsecret"
            | "hmac_secret"
            | "secretaccesskey"
            | "secret_access_key"
    ) {
        return true;
    }
    if kl.contains("password")
        || kl.contains("passwd")
        || kl.contains("client_secret")
        || kl.contains("clientsecret")
        || kl.contains("private_key")
        || kl.contains("privatekey")
        || kl.contains("webhook_secret")
        || kl.contains("webhooksecret")
        || kl.contains("api_key")
        || kl.contains("apikey")
    {
        return true;
    }
    false
}

fn scan_value_for_secrets(
    val: &Value,
    path: &str,
    node: &WorkflowNode,
    line: usize,
    findings: &mut Vec<LintFinding>,
) {
    match val {
        Value::Object(map) => {
            // Detect `{ "name": "Authorization" | "X-Api-Key", "value": "<hardcoded>" }` header/query UI entries
            if let (Some(Value::String(k)), Some(Value::String(v))) =
                (map.get("name"), map.get("value"))
            {
                if is_sensitive_param_key(k)
                    && !is_dynamic_secret_reference(v)
                    && v.trim().len() >= 4
                {
                    push_finding(
                        findings,
                        RULE_HARDCODED_SECRET,
                        LintSeverity::Error,
                        "security",
                        &node.name,
                        &node.node_type,
                        format!("{path}.value"),
                        line,
                        format!(
                            "Node '{}' hardcodes a sensitive value for header/parameter '{}' at {}.value (secret value redacted)",
                            node.name, k, path
                        ),
                        "Store secrets in encrypted credentials or reference them via `={{ $secrets.* }}` / `={{ $env.* }}`.",
                    );
                    return;
                }
            }

            let sorted_keys: BTreeSet<&String> = map.keys().collect();
            for k in sorted_keys {
                let Some(v) = map.get(k) else {
                    continue;
                };
                let child_path = format!("{path}.{k}");
                if let Value::String(s) = v {
                    if let Some(kind) = detect_secret_pattern(s) {
                        push_finding(
                            findings,
                            RULE_HARDCODED_SECRET,
                            LintSeverity::Error,
                            "security",
                            &node.name,
                            &node.node_type,
                            child_path,
                            line,
                            format!(
                                "Node '{}' embeds a hardcoded {} in '{}' (secret value redacted)",
                                node.name, kind, k
                            ),
                            "Remove hardcoded credentials from workflow JSON and use encrypted credentials or `={{ $secrets.* }}`.",
                        );
                        continue;
                    }
                    if is_sensitive_param_key(k)
                        && !is_dynamic_secret_reference(s)
                        && s.trim().len() >= 4
                    {
                        push_finding(
                            findings,
                            RULE_HARDCODED_SECRET,
                            LintSeverity::Error,
                            "security",
                            &node.name,
                            &node.node_type,
                            child_path,
                            line,
                            format!(
                                "Node '{}' hardcodes sensitive parameter '{}' as a static literal (secret value redacted)",
                                node.name, k
                            ),
                            "Use encrypted credentials (`node.credentials`) or external secret interpolation (`={{ $secrets.* }}`).",
                        );
                    }
                } else {
                    scan_value_for_secrets(v, &child_path, node, line, findings);
                }
            }
        }
        Value::Array(arr) => {
            for (i, el) in arr.iter().enumerate() {
                let child_path = format!("{path}[{i}]");
                scan_value_for_secrets(el, &child_path, node, line, findings);
            }
        }
        Value::String(s) => {
            if let Some(kind) = detect_secret_pattern(s) {
                push_finding(
                    findings,
                    RULE_HARDCODED_SECRET,
                    LintSeverity::Error,
                    "security",
                    &node.name,
                    &node.node_type,
                    path.to_string(),
                    line,
                    format!(
                        "Node '{}' embeds a hardcoded {} at {} (secret value redacted)",
                        node.name, kind, path
                    ),
                    "Remove hardcoded credentials from workflow JSON and use encrypted credentials or `={{ $secrets.* }}`.",
                );
            }
        }
        _ => {}
    }
}

fn scan_static_data_for_secrets(val: &Value, path: &str, findings: &mut Vec<LintFinding>) {
    match val {
        Value::Object(map) => {
            let sorted_keys: BTreeSet<&String> = map.keys().collect();
            for k in sorted_keys {
                let Some(v) = map.get(k) else {
                    continue;
                };
                let child_path = format!("{path}.{k}");
                if let Value::String(s) = v {
                    if detect_secret_pattern(s).is_some()
                        || (is_sensitive_param_key(k)
                            && !is_dynamic_secret_reference(s)
                            && s.trim().len() >= 4)
                    {
                        push_finding(
                            findings,
                            RULE_HARDCODED_SECRET,
                            LintSeverity::Error,
                            "security",
                            "",
                            "workflow.staticData",
                            child_path,
                            1,
                            format!(
                                "Workflow staticData embeds a hardcoded secret at '{k}' (secret value redacted)"
                            ),
                            "Never store secrets in `staticData`; use encrypted credentials or external secrets.",
                        );
                    }
                } else {
                    scan_static_data_for_secrets(v, &child_path, findings);
                }
            }
        }
        Value::Array(arr) => {
            for (i, el) in arr.iter().enumerate() {
                scan_static_data_for_secrets(el, &format!("{path}[{i}]"), findings);
            }
        }
        _ => {}
    }
}

fn detect_secret_pattern(text: &str) -> Option<&'static str> {
    if text.trim().is_empty() || text.contains("[REDACTED]") {
        return None;
    }
    for (label, re) in secret_value_patterns() {
        if re.is_match(text) {
            return Some(label);
        }
    }
    None
}

// ============================================================================
// Rule N8N-SEC-002: SSRF-Prone Static & Dynamic URL Target Detection
// ============================================================================

fn is_outbound_network_node(node_type: &str) -> bool {
    matches!(
        node_type,
        "n8n-nodes-base.httpRequest"
            | "n8n-nodes-base.graphql"
            | "n8n-nodes-base.graphQl"
            | "n8n-nodes-base.rssFeedRead"
            | "n8n-nodes-base.rssFeed"
            | "@n8n/n8n-nodes-langchain.embeddingsOpenAi"
            | "n8n-nodes-langchain.embeddingsOpenAi"
            | "@n8n/n8n-nodes-langchain.agent"
            | "@n8n/n8n-nodes-langchain.chainLlm"
            | "n8n-nodes-langchain.agent"
    )
}

fn is_http_reliability_checked_node(node_type: &str) -> bool {
    matches!(
        node_type,
        "n8n-nodes-base.httpRequest"
            | "n8n-nodes-base.graphql"
            | "n8n-nodes-base.graphQl"
            | "n8n-nodes-base.rssFeedRead"
            | "n8n-nodes-base.rssFeed"
    )
}

fn check_node_ssrf_targets(
    node: &WorkflowNode,
    node_idx: usize,
    line: usize,
    opts: &LintOptions,
    findings: &mut Vec<LintFinding>,
) {
    let url_keys = ["url", "endpoint", "baseUrl", "feedUrl", "tokenUrl"];
    for key in url_keys {
        let Some(raw) = node.parameters.get(key).and_then(Value::as_str) else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let json_path = format!("$.nodes[{node_idx}].parameters.{key}");

        // Check dynamic URL expressions controlling scheme/host
        if trimmed.starts_with("={{") || trimmed.starts_with("{{") {
            let expr_has_static_public_origin = extract_static_host_prefix(trimmed).is_some();
            if !expr_has_static_public_origin && opts.allowed_hosts.is_empty() {
                push_finding(
                    findings,
                    RULE_SSRF_TARGET,
                    LintSeverity::Warning,
                    "security",
                    &node.name,
                    &node.node_type,
                    json_path,
                    line,
                    format!(
                        "Node '{}' uses an unvalidated dynamic URL expression in '{}' without an explicit host allowlist (SSRF risk)",
                        node.name, key
                    ),
                    "Pin the URL scheme and host statically (only interpolating path/query parameters) or enforce an explicit `allowed_hosts` allowlist.",
                );
            }
            continue;
        }

        // Check static URL with possible interpolated host (`http://{{ $json.host }}/x`)
        if let Some(host) = extract_url_host(trimmed) {
            if host.contains("{{") {
                if opts.allowed_hosts.is_empty() {
                    push_finding(
                        findings,
                        RULE_SSRF_TARGET,
                        LintSeverity::Warning,
                        "security",
                        &node.name,
                        &node.node_type,
                        json_path,
                        line,
                        format!(
                            "Node '{}' interpolates a dynamic host expression in '{}' without an explicit host allowlist (SSRF risk)",
                            node.name, key
                        ),
                        "Do not interpolate untrusted input into URL hostnames; enforce a strict `allowed_hosts` allowlist.",
                    );
                }
                continue;
            }

            if is_host_allowlisted(&host, &opts.allowed_hosts) {
                continue;
            }
            if let Some(reason) = static_host_ssrf_reason(&host) {
                push_finding(
                    findings,
                    RULE_SSRF_TARGET,
                    LintSeverity::Error,
                    "security",
                    &node.name,
                    &node.node_type,
                    json_path,
                    line,
                    format!(
                        "Node '{}' targets SSRF-prone host '{}' in '{}' ({})",
                        node.name, host, key, reason
                    ),
                    "Block loopback, RFC1918 private networks, and cloud metadata endpoints (`169.254.169.254`), or explicitly allowlist trusted internal hosts.",
                );
            }
        }
    }
}

fn extract_static_host_prefix(expr: &str) -> Option<String> {
    let trimmed = expr.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let host = extract_url_host(trimmed)?;
        if !host.contains("{{") && !host.is_empty() {
            return Some(host);
        }
    }
    None
}

fn extract_url_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
        .or_else(|| trimmed.strip_prefix("HTTPS://"))?;
    let authority_raw = match rest.find(['/', '?', '#']) {
        Some(idx) => rest.get(..idx).unwrap_or(""),
        None => rest,
    };
    let authority = match authority_raw.rsplit_once('@') {
        Some((_, h)) => h,
        None => authority_raw,
    };
    if authority.is_empty() {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']')?;
        return Some(after_open.get(..close).unwrap_or("").to_string());
    }
    // Don't split on ':' inside `{{ ... }}`
    if authority.contains("{{") {
        return Some(authority.to_string());
    }
    let host = match authority.rfind(':') {
        Some(colon) => authority.get(..colon).unwrap_or(authority),
        None => authority,
    };
    Some(host.trim().to_string())
}

fn is_host_allowlisted(host: &str, allowed: &BTreeSet<String>) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    allowed
        .iter()
        .any(|a| a.trim().trim_end_matches('.').eq_ignore_ascii_case(&lower))
}

fn static_host_ssrf_reason(host: &str) -> Option<String> {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "localhost"
            | "metadata.google.internal"
            | "metadata.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || lower.ends_with(".localhost")
        || lower.ends_with(".internal")
        || lower.ends_with(".local")
    {
        return Some(format!("private or cloud metadata hostname '{host}'"));
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        if let Some(r) = ssrf_block_reason(ip) {
            return Some(r.to_string());
        }
    }
    if let Some(hex_str) = lower.strip_prefix("0x") {
        if let Ok(n) = u32::from_str_radix(hex_str, 16) {
            let v4 = Ipv4Addr::from(n);
            if let Some(r) = ssrf_block_reason(IpAddr::V4(v4)) {
                return Some(format!("obfuscated IPv4 {v4}: {r}"));
            }
        }
    }
    if !lower.is_empty() && lower.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(n) = lower.parse::<u32>() {
            let v4 = Ipv4Addr::from(n);
            if let Some(r) = ssrf_block_reason(IpAddr::V4(v4)) {
                return Some(format!("obfuscated integer IPv4 {v4}: {r}"));
            }
        }
    }
    None
}

// ============================================================================
// Rule N8N-SEC-003: Unauthenticated Production Webhook Detection
// ============================================================================

fn check_webhook_authentication(
    wf: &Workflow,
    node: &WorkflowNode,
    node_idx: usize,
    line: usize,
    opts: &LintOptions,
    findings: &mut Vec<LintFinding>,
) {
    let auth_mode = node
        .parameters
        .get("authentication")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let has_creds = node
        .credentials
        .as_ref()
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty());
    let is_unauthenticated =
        (auth_mode.is_empty() || auth_mode.eq_ignore_ascii_case("none")) && !has_creds;

    if is_unauthenticated {
        let is_prod = wf.active || opts.treat_as_production;
        let severity = if is_prod {
            LintSeverity::Error
        } else {
            LintSeverity::Warning
        };
        let path = node
            .parameters
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("<unnamed>");
        push_finding(
            findings,
            RULE_UNAUTHENTICATED_WEBHOOK,
            severity,
            "security",
            &node.name,
            &node.node_type,
            format!("$.nodes[{node_idx}].parameters.authentication"),
            line,
            format!(
                "Webhook node '{}' (path '/webhook/{}') has no authentication or signature verification configured",
                node.name, path
            ),
            "Configure `authentication` (`headerAuth`, `basicAuth`, `hmacAuth`, or provider signature verification) and bind encrypted credentials.",
        );
    }
}

// ============================================================================
// Rules N8N-REL-001 & N8N-REL-002: Missing Timeout / Retry on External HTTP
// ============================================================================

fn check_http_timeout(
    node: &WorkflowNode,
    node_idx: usize,
    line: usize,
    findings: &mut Vec<LintFinding>,
) {
    let timeout_val = node
        .parameters
        .get("options")
        .and_then(|o| o.get("timeout"))
        .or_else(|| node.parameters.get("timeout"));

    match timeout_val.and_then(Value::as_i64) {
        None => {
            push_finding(
                findings,
                RULE_MISSING_HTTP_TIMEOUT,
                LintSeverity::Warning,
                "reliability",
                &node.name,
                &node.node_type,
                format!("$.nodes[{node_idx}].parameters.options.timeout"),
                line,
                format!(
                    "External request node '{}' does not specify an explicit timeout (`options.timeout`)",
                    node.name
                ),
                "Set `parameters.options.timeout` (e.g. `10000` ms) to bound upstream socket stalls.",
            );
        }
        Some(ms) if ms <= 0 || ms > 300_000 => {
            push_finding(
                findings,
                RULE_MISSING_HTTP_TIMEOUT,
                LintSeverity::Warning,
                "reliability",
                &node.name,
                &node.node_type,
                format!("$.nodes[{node_idx}].parameters.options.timeout"),
                line,
                format!(
                    "External request node '{}' has an unsafe timeout value ({ms}ms; recommended 1..=300000ms)",
                    node.name
                ),
                "Set `parameters.options.timeout` to a positive value <= 300000ms.",
            );
        }
        Some(_) => {}
    }
}

fn check_http_retry(
    node: &WorkflowNode,
    node_idx: usize,
    line: usize,
    findings: &mut Vec<LintFinding>,
) {
    let has_node_retry = node.retry_on_fail && node.max_tries.unwrap_or(3) >= 2;
    let has_param_retry = node
        .parameters
        .get("options")
        .and_then(|o| o.get("retry"))
        .and_then(|r| r.get("maxTries"))
        .and_then(Value::as_u64)
        .is_some_and(|n| n >= 2);
    let has_circuit_breaker = node
        .parameters
        .get("options")
        .and_then(|o| o.get("circuitBreaker"))
        .is_some_and(Value::is_object);
    let has_error_branch = matches!(node.effective_on_error(), OnErrorMode::ContinueErrorOutput);

    if !has_node_retry && !has_param_retry && !has_circuit_breaker && !has_error_branch {
        push_finding(
            findings,
            RULE_MISSING_HTTP_RETRY,
            LintSeverity::Warning,
            "reliability",
            &node.name,
            &node.node_type,
            format!("$.nodes[{node_idx}].retryOnFail"),
            line,
            format!(
                "External request node '{}' has no retry policy (`retryOnFail`), circuit breaker, or error output route",
                node.name
            ),
            "Enable `retryOnFail: true` with `maxTries >= 2`, add a circuit breaker, or handle failures via `onError: continueErrorOutput`.",
        );
    }
}

// ============================================================================
// Rule N8N-REL-003: Unreachable & Orphan Node Detection
// ============================================================================

fn check_unreachable_nodes(
    wf: &Workflow,
    node_lines: &BTreeMap<String, usize>,
    findings: &mut Vec<LintFinding>,
) {
    if wf.nodes.len() <= 1 {
        return;
    }

    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut in_deg: BTreeMap<&str, usize> = BTreeMap::new();
    let mut out_deg: BTreeMap<&str, usize> = BTreeMap::new();
    for node in &wf.nodes {
        adj.entry(node.name.as_str()).or_default();
        in_deg.entry(node.name.as_str()).or_insert(0);
        out_deg.entry(node.name.as_str()).or_insert(0);
    }

    for (src, conns) in &wf.connections {
        for targets in conns.main.iter().flatten() {
            for t in targets {
                if let Some(list) = adj.get_mut(src.as_str()) {
                    list.push(t.node.as_str());
                }
                if let Some(d) = out_deg.get_mut(src.as_str()) {
                    *d += 1;
                }
                if let Some(d) = in_deg.get_mut(t.node.as_str()) {
                    *d += 1;
                }
            }
        }
    }

    let mut queue: VecDeque<&str> = VecDeque::new();
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    for node in &wf.nodes {
        if !node.disabled && node.is_trigger() && visited.insert(node.name.as_str()) {
            queue.push_back(node.name.as_str());
        }
    }

    // If no triggers exist, only flag completely disconnected orphan nodes
    let has_triggers = !queue.is_empty();
    while let Some(cur) = queue.pop_front() {
        if let Some(neighbors) = adj.get(cur) {
            for &nxt in neighbors {
                if visited.insert(nxt) {
                    queue.push_back(nxt);
                }
            }
        }
    }

    for (idx, node) in wf.nodes.iter().enumerate() {
        if node.disabled || node.is_trigger() {
            continue;
        }
        let is_orphan = in_deg.get(node.name.as_str()).copied().unwrap_or(0) == 0
            && out_deg.get(node.name.as_str()).copied().unwrap_or(0) == 0;
        let is_unreachable = has_triggers && !visited.contains(node.name.as_str());

        if is_orphan || is_unreachable {
            let line = node_lines.get(&node.name).copied().unwrap_or(1);
            let reason = if is_orphan {
                "disconnected orphan node with no incoming or outgoing connections"
            } else {
                "unreachable from any workflow trigger node"
            };
            push_finding(
                findings,
                RULE_UNREACHABLE_NODE,
                LintSeverity::Warning,
                "reliability",
                &node.name,
                &node.node_type,
                format!("$.nodes[{idx}]"),
                line,
                format!("Node '{}' is an {}", node.name, reason),
                "Wire this node into the workflow connection graph, disable it, or remove dead nodes.",
            );
        }
    }
}

// ============================================================================
// Rule N8N-REL-004: Unbounded Loop Cycle Detection (Deterministic Tarjan SCC)
// ============================================================================

fn check_unbounded_cycles(
    wf: &Workflow,
    node_lines: &BTreeMap<String, usize>,
    findings: &mut Vec<LintFinding>,
) {
    let mut active_nodes: BTreeMap<&str, (usize, &WorkflowNode)> = BTreeMap::new();
    for (idx, node) in wf.nodes.iter().enumerate() {
        if !node.disabled {
            active_nodes.insert(node.name.as_str(), (idx, node));
        }
    }

    // Build deterministic adjacency list over active nodes
    let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for &name in active_nodes.keys() {
        adj.insert(name, BTreeSet::new());
    }
    for (src, conns) in &wf.connections {
        if !active_nodes.contains_key(src.as_str()) {
            continue;
        }
        for targets in conns.main.iter().flatten() {
            for t in targets {
                if active_nodes.contains_key(t.node.as_str()) {
                    if let Some(set) = adj.get_mut(src.as_str()) {
                        set.insert(t.node.as_str());
                    }
                }
            }
        }
    }

    // Tarjan SCC
    let mut index_counter = 0usize;
    let mut indices: BTreeMap<&str, usize> = BTreeMap::new();
    let mut lowlinks: BTreeMap<&str, usize> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();
    let mut on_stack: BTreeSet<&str> = BTreeSet::new();
    let mut sccs: Vec<Vec<&str>> = Vec::new();

    for &node_name in active_nodes.keys() {
        if !indices.contains_key(node_name) {
            tarjan_dfs(
                node_name,
                &adj,
                &mut index_counter,
                &mut indices,
                &mut lowlinks,
                &mut stack,
                &mut on_stack,
                &mut sccs,
            );
        }
    }

    for mut scc in sccs {
        scc.sort_unstable();
        let has_cycle = if scc.len() > 1 {
            true
        } else if let Some(&single) = scc.first() {
            adj.get(single).is_some_and(|n| n.contains(single))
        } else {
            false
        };
        if !has_cycle {
            continue;
        }

        let scc_set: BTreeSet<&str> = scc.iter().copied().collect();
        let is_bounded = is_cycle_bounded(wf, &scc_set, &active_nodes);
        if !is_bounded {
            let Some(&rep_name) = scc.first() else {
                continue;
            };
            let Some(&(rep_idx, rep_node)) = active_nodes.get(rep_name) else {
                continue;
            };
            let line = node_lines.get(rep_name).copied().unwrap_or(1);
            let cycle_desc = scc.join(" -> ");
            push_finding(
                findings,
                RULE_UNBOUNDED_CYCLE,
                LintSeverity::Error,
                "reliability",
                rep_name,
                &rep_node.node_type,
                format!("$.connections[\"{rep_name}\"]"),
                line,
                format!(
                    "Unbounded loop cycle detected involving [{}] (starting at node index {}) with no bounded loop controller or conditional exit path",
                    cycle_desc, rep_idx
                ),
                "Bound loops with `n8n-nodes-base.splitInBatches` (`loopOverItems`) or add an `if`/`switch`/`filter` node with a guaranteed exit branch leaving the cycle.",
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn tarjan_dfs<'a>(
    v: &'a str,
    adj: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    index_counter: &mut usize,
    indices: &mut BTreeMap<&'a str, usize>,
    lowlinks: &mut BTreeMap<&'a str, usize>,
    stack: &mut Vec<&'a str>,
    on_stack: &mut BTreeSet<&'a str>,
    sccs: &mut Vec<Vec<&'a str>>,
) {
    let idx = *index_counter;
    *index_counter += 1;
    indices.insert(v, idx);
    lowlinks.insert(v, idx);
    stack.push(v);
    on_stack.insert(v);

    if let Some(neighbors) = adj.get(v) {
        for &w in neighbors {
            if !indices.contains_key(w) {
                tarjan_dfs(
                    w,
                    adj,
                    index_counter,
                    indices,
                    lowlinks,
                    stack,
                    on_stack,
                    sccs,
                );
                let lw = lowlinks.get(w).copied().unwrap_or(idx);
                if let Some(lv) = lowlinks.get_mut(v) {
                    *lv = (*lv).min(lw);
                }
            } else if on_stack.contains(w) {
                let iw = indices.get(w).copied().unwrap_or(idx);
                if let Some(lv) = lowlinks.get_mut(v) {
                    *lv = (*lv).min(iw);
                }
            }
        }
    }

    if lowlinks.get(v).copied() == indices.get(v).copied() {
        let mut comp = Vec::new();
        while let Some(w) = stack.pop() {
            on_stack.remove(w);
            comp.push(w);
            if w == v {
                break;
            }
        }
        sccs.push(comp);
    }
}

fn is_cycle_bounded(
    wf: &Workflow,
    scc: &BTreeSet<&str>,
    active_nodes: &BTreeMap<&str, (usize, &WorkflowNode)>,
) -> bool {
    // A direct single-node self-loop is always unbounded unless it is a conditional/filter gate
    // with an explicit exit branch.
    for &name in scc {
        let Some((_, node)) = active_nodes.get(name) else {
            continue;
        };
        let nt = node.node_type.as_str();
        // `splitInBatches` / `loopOverItems` is inherently bounded over finite input batches
        // as long as it doesn't trivially self-loop directly on itself.
        if matches!(
            nt,
            "n8n-nodes-base.splitInBatches" | "n8n-nodes-base.loopOverItems"
        ) && scc.len() > 1
        {
            return true;
        }
        // Conditional / filtering nodes (`if`, `switch`, `filter`) bound a cycle when at least one
        // branch exits the cycle (points outside the SCC or terminates with empty branch targets).
        if matches!(
            nt,
            "n8n-nodes-base.if" | "n8n-nodes-base.switch" | "n8n-nodes-base.filter"
        ) {
            let Some(conns) = wf.connections.get(name) else {
                return true;
            };
            let branch_count = conns.main.len().max(2);
            for b_idx in 0..branch_count {
                let targets = conns.branch_targets(b_idx);
                if targets.is_empty() || targets.iter().all(|t| !scc.contains(t.node.as_str())) {
                    return true;
                }
            }
        }
    }
    false
}
