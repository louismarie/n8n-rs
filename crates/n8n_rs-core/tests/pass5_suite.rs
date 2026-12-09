use n8n_rs_core::{
    build_multipart_form_data, cosine_similarity, deterministic_local_embedding,
    execute_http_request, execute_http_request_bytes_with_policy, execute_workflow_with_options,
    extract_multipart_boundary, normalize_metric_route, parse_multipart_form_data,
    split_text_recursive, EngineError, ExecutionOptions, HttpRequestSpec, HttpSecurityPolicy,
    InMemoryVectorStore, MultipartOutPart, ServerConfig, VectorDocument, WebhookServer, Workflow,
    DEFAULT_MAX_MULTIPART_PARTS, DEFAULT_MULTIPART_BOUNDARY,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

fn parse_wf(val: Value) -> Workflow {
    serde_json::from_value(val).unwrap_or_else(|e| panic!("invalid test workflow: {e}"))
}

fn spawn_sequence_server(
    responses: Vec<(u16, Value)>,
) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener =
        TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind mock server: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"))
        .port();
    let base_url = format!("http://127.0.0.1:{port}");
    let handle = thread::spawn(move || {
        let mut received_bodies = Vec::new();
        for (status, body) in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_length = 0usize;
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        for line in head.split("\r\n") {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_length = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(hend) = header_end {
                    if raw.len() >= hend + 4 + content_length {
                        break;
                    }
                }
            }
            let hend = header_end.unwrap_or(raw.len());
            let body_start = (hend + 4).min(raw.len());
            received_bodies.push(String::from_utf8_lossy(&raw[body_start..]).to_string());

            let body_str = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_string());
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                body_str.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
        received_bodies
    });
    (base_url, handle)
}

#[test]
fn ai_agent_live_multiturn_tool_calls_and_max_iterations_fatal_guard() {
    // 1. Live multi-turn OpenAI-compatible tool call -> tool execution -> structured answer
    let (base, handle) = spawn_sequence_server(vec![
        (
            200,
            json!({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": null,
                        "tool_calls": [{
                            "id": "call_math_1",
                            "type": "function",
                            "function": {
                                "name": "calc",
                                "arguments": "{\"expression\":\"(15 + 25) * 3\"}"
                            }
                        }]
                    }
                }]
            }),
        ),
        (
            200,
            json!({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "{\"computed\":120,\"verified\":true}"
                    }
                }]
            }),
        ),
    ]);

    let wf = parse_wf(json!({
        "name": "Agent Calculator Live",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "MathAgent",
                "type": "@n8n/n8n-nodes-langchain.agent",
                "parameters": {
                    "model": "gpt-4o-mini",
                    "baseUrl": format!("{base}/v1"),
                    "text": "Compute (15 + 25) * 3",
                    "structuredOutput": true,
                    "options": { "maxIterations": 4 },
                    "tools": [{
                        "name": "calc",
                        "description": "Evaluate arithmetic expression",
                        "type": "calculator"
                    }]
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "MathAgent", "type": "main", "index": 0 }]] }
        }
    }));

    let res = execute_workflow_with_options(&wf, vec![json!({})], &ExecutionOptions::default())
        .unwrap_or_else(|e| panic!("agent failed: {e}"));
    let sent_bodies = handle.join().unwrap_or_default();
    assert_eq!(sent_bodies.len(), 2);
    // Confirm the second OpenAI request included the tool result message (`120`)
    assert!(
        sent_bodies[1].contains("\"role\":\"tool\"") && sent_bodies[1].contains("120"),
        "second turn missing tool response: {}",
        sent_bodies[1]
    );
    let out = &res.node_outputs["MathAgent"][0][0];
    assert_eq!(out["output"], json!({ "computed": 120, "verified": true }));
    assert_eq!(out["iterations"], json!(2));

    // 2. Fatal stop when maxIterations is exceeded with default StopWorkflow onError
    let infinite_turn = json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_inf",
                    "type": "function",
                    "function": { "name": "noop_tool", "arguments": "{}" }
                }]
            }
        }]
    });
    let (base2, handle2) =
        spawn_sequence_server(vec![(200, infinite_turn.clone()), (200, infinite_turn)]);
    let wf_inf = parse_wf(json!({
        "name": "Agent Max Iterations Fatal",
        "nodes": [
            { "id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {} },
            {
                "id": "2",
                "name": "LoopAgent",
                "type": "@n8n/n8n-nodes-langchain.agent",
                "parameters": {
                    "model": "gpt-4o-mini",
                    "baseUrl": format!("{base2}/v1"),
                    "text": "Loop forever",
                    "maxIterations": 2,
                    "tools": [{ "name": "noop_tool", "type": "static", "response": "ok" }]
                }
            }
        ],
        "connections": {
            "Start": { "main": [[{ "node": "LoopAgent", "type": "main", "index": 0 }]] }
        }
    }));
    let err = execute_workflow_with_options(&wf_inf, vec![json!({})], &ExecutionOptions::default())
        .expect_err("infinite tool loop must fail at maxIterations=2");
    let _ = handle2.join();
    assert!(
        matches!(
            err,
            EngineError::AgentMaxIterationsExceeded {
                max_iterations: 2,
                ..
            }
        ),
        "expected typed AgentMaxIterationsExceeded(2), got {err:?}"
    );
}

#[test]
fn vector_store_upsert_cosine_topk_and_metadata_filtering_are_deterministic() {
    let store = InMemoryVectorStore::new();
    let mut m_rust = BTreeMap::new();
    m_rust.insert("lang".into(), json!("rust"));
    m_rust.insert("priority".into(), json!(10));
    let mut m_py = BTreeMap::new();
    m_py.insert("lang".into(), json!("python"));
    m_py.insert("priority".into(), json!(5));

    store
        .upsert(
            "ns1",
            VectorDocument {
                id: "doc-a".into(),
                page_content: "Rust async workflow engine".into(),
                metadata: m_rust.clone(),
                embedding: vec![1.0, 0.0, 0.0],
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
    // Upsert same ID replaces document cleanly
    let total = store
        .upsert(
            "ns1",
            VectorDocument {
                id: "doc-a".into(),
                page_content: "Rust deterministic workflow engine".into(),
                metadata: m_rust,
                embedding: vec![0.9, 0.1, 0.0],
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(total, 1);

    store
        .upsert(
            "ns1",
            VectorDocument {
                id: "doc-b".into(),
                page_content: "Python notebook script".into(),
                metadata: m_py,
                embedding: vec![1.0, 0.0, 0.0],
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));

    // Without filter: doc-b has cosine=1.0, doc-a slightly below 1.0
    let all_hits = store
        .search("ns1", &[1.0, 0.0, 0.0], 5, None, None)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(all_hits.len(), 2);
    assert_eq!(all_hits[0].id, "doc-b");
    assert_eq!(all_hits[1].id, "doc-a");

    // With metadata filter lang=rust & priority >= 8: only doc-a matches
    let filter = json!({ "lang": "rust", "priority": { "$gte": 8 } });
    let filtered_hits = store
        .search("ns1", &[1.0, 0.0, 0.0], 5, Some(&filter), None)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(filtered_hits.len(), 1);
    assert_eq!(filtered_hits[0].id, "doc-a");
    assert_eq!(
        filtered_hits[0].page_content,
        "Rust deterministic workflow engine"
    );
}

#[test]
fn multipart_roundtrip_preserves_arbitrary_binary_bytes_and_live_413_metrics() {
    // 1. Direct binary roundtrip including NUL bytes, high bytes, and CRLF sequences
    let binary_payload: Vec<u8> = vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF, 0xFE,
    ];
    let parts = vec![
        MultipartOutPart::Field {
            name: "title".into(),
            value: "binary-check".into(),
        },
        MultipartOutPart::File {
            name: "image".into(),
            file_name: "icon.png".into(),
            mime_type: "image/png".into(),
            bytes: binary_payload.clone(),
        },
    ];
    let (ct, wire) = build_multipart_form_data(&parts, DEFAULT_MULTIPART_BOUNDARY);
    let boundary = extract_multipart_boundary(&ct).unwrap_or_else(|| panic!("missing boundary"));
    let parsed = parse_multipart_form_data(&wire, &boundary, DEFAULT_MAX_MULTIPART_PARTS)
        .unwrap_or_else(|e| panic!("parse multipart failed: {e}"));
    assert_eq!(parsed.fields.get("title"), Some(&json!("binary-check")));
    assert_eq!(parsed.files.len(), 1);
    assert_eq!(parsed.files[0].file_name, "icon.png");
    assert_eq!(parsed.files[0].mime_type, "image/png");
    assert_eq!(parsed.files[0].bytes, binary_payload);

    // 2. Live server: 413 cap + /readyz + /metrics route normalization (no token leakage!)
    let wf = parse_wf(json!({
        "id": "wf-bin-srv",
        "name": "Binary Upload Server Test",
        "active": true,
        "nodes": [
            { "id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": { "httpMethod": "POST", "path": "bin-in" } },
            { "id": "2", "name": "Reply", "type": "n8n-nodes-base.respondToWebhook", "parameters": { "respondWith": "json", "responseBody": "={{ JSON.stringify({ file: $json.binary.image.fileName, bytes: $json.binary.image.fileSize, title: $json.body.title }) }}", "options": { "responseCode": 200 } } }
        ],
        "connections": {
            "Hook": { "main": [[{ "node": "Reply", "type": "main", "index": 0 }]] }
        }
    }));

    let server = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        inline_workflows: vec![wf],
        enable_cron_runner: false,
        max_upload_bytes: 1024,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("start server: {e}"));
    let base = server.base_url();

    // Valid binary multipart upload
    let mut hdrs = BTreeMap::new();
    hdrs.insert("Content-Type".into(), ct);
    let ok_resp = execute_http_request_bytes_with_policy(
        &HttpRequestSpec {
            method: "POST".into(),
            url: format!("{base}/webhook/bin-in"),
            headers: hdrs,
            query: BTreeMap::new(),
            body: None,
            body_json: None,
            timeout_ms: 5_000,
        },
        Some(&wire),
        &HttpSecurityPolicy::default(),
    )
    .unwrap_or_else(|e| panic!("upload failed: {e}"));
    assert_eq!(ok_resp.status, 200);
    assert_eq!(
        ok_resp.body_json,
        json!({ "file": "icon.png", "bytes": 11, "title": "binary-check" })
    );

    // Oversized upload -> 413 Payload Too Large
    let big = vec![b'Z'; 4096];
    let big_resp = execute_http_request_bytes_with_policy(
        &HttpRequestSpec {
            method: "POST".into(),
            url: format!("{base}/webhook/bin-in"),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            body: None,
            body_json: None,
            timeout_ms: 5_000,
        },
        Some(&big),
        &HttpSecurityPolicy::default(),
    )
    .unwrap_or_else(|e| panic!("413 check failed: {e}"));
    assert_eq!(big_resp.status, 413);

    // Hit /webhook-waiting/secret-token-xyz (404) and confirm token is normalized in /metrics!
    let _ = execute_http_request(&HttpRequestSpec {
        method: "POST".into(),
        url: format!("{base}/webhook-waiting/secret-token-xyz-999"),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        body_json: None,
        timeout_ms: 5_000,
    });
    assert_eq!(
        normalize_metric_route("/webhook-waiting/secret-token-xyz-999"),
        "/webhook-waiting/:token"
    );

    let metrics_text = server.render_prometheus();
    assert!(metrics_text.contains(
        "n8n_rs_http_requests_total{method=\"POST\",route=\"/webhook/:path\",status=\"413\"} 1"
    ));
    assert!(metrics_text.contains("n8n_rs_http_requests_total{method=\"POST\",route=\"/webhook-waiting/:token\",status=\"404\"} 1"));
    assert!(!metrics_text.contains("secret-token-xyz-999"));
    server.shutdown();
}

// ============================================================================
// Proptest Fuzzing: Multipart Boundaries, Cosine Vector Math & Chunker Edges
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn proptest_multipart_parser_never_panics_on_arbitrary_bytes_and_boundaries(
        boundary in "[A-Za-z0-9_-]{1,24}",
        raw_body in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let _ = parse_multipart_form_data(&raw_body, &boundary, 32);
    }

    #[test]
    fn proptest_multipart_roundtrip_lossless_for_arbitrary_binary_files(
        boundary in "[A-Za-z0-9]{6,18}",
        field_val in "[A-Za-z0-9 _.-]{0,40}",
        file_bytes in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        // Skip degenerate case where random file bytes happen to contain the literal boundary
        let needle = format!("--{boundary}").into_bytes();
        prop_assume!(!file_bytes.windows(needle.len()).any(|w| w == needle.as_slice()));

        let parts = vec![
            MultipartOutPart::Field {
                name: "meta".into(),
                value: field_val.clone(),
            },
            MultipartOutPart::File {
                name: "blob".into(),
                file_name: "fuzz.bin".into(),
                mime_type: "application/octet-stream".into(),
                bytes: file_bytes.clone(),
            },
        ];
        let (ct, wire) = build_multipart_form_data(&parts, &boundary);
        let extracted = extract_multipart_boundary(&ct);
        prop_assert_eq!(extracted.as_deref(), Some(boundary.as_str()));

        let parsed = parse_multipart_form_data(&wire, &boundary, 16)
            .expect("valid constructed multipart must parse");
        prop_assert_eq!(parsed.fields.get("meta"), Some(&Value::String(field_val)));
        prop_assert_eq!(parsed.files.len(), 1);
        prop_assert_eq!(parsed.files[0].bytes.as_slice(), file_bytes.as_slice());
    }

    #[test]
    fn proptest_cosine_similarity_bounds_symmetry_and_no_nan(
        a in prop::collection::vec(prop::num::f64::ANY, 0..32),
        b in prop::collection::vec(prop::num::f64::ANY, 0..32),
    ) {
        let sim_ab = cosine_similarity(&a, &b);
        let sim_ba = cosine_similarity(&b, &a);
        prop_assert!(sim_ab.is_finite());
        prop_assert!(sim_ba.is_finite());
        prop_assert!((-1.000001..=1.000001).contains(&sim_ab));
        prop_assert!((sim_ab - sim_ba).abs() < 1e-12);
    }

    #[test]
    fn proptest_cosine_self_similarity_is_one_for_nonzero_finite_vectors(
        v in prop::collection::vec(-1e100_f64..1e100_f64, 1..24),
    ) {
        let has_nonzero = v.iter().any(|&x| x.abs() > 1e-100);
        prop_assume!(has_nonzero);
        let sim = cosine_similarity(&v, &v);
        prop_assert!(sim.is_finite());
        prop_assert!((sim - 1.0).abs() < 1e-9, "expected ~1.0, got {sim}");
    }

    #[test]
    fn proptest_local_embedding_deterministic_unit_vector(
        text in ".*",
        dims in 4usize..64usize,
    ) {
        let e1 = deterministic_local_embedding(&text, dims);
        let e2 = deterministic_local_embedding(&text, dims);
        prop_assert_eq!(&e1, &e2);
        prop_assert_eq!(e1.len(), dims);
        prop_assert!(e1.iter().all(|v| v.is_finite()));
        let self_sim = cosine_similarity(&e1, &e2);
        prop_assert!((self_sim - 1.0).abs() < 1e-4, "expected unit self-sim ~1.0, got {self_sim}");
    }

    #[test]
    fn proptest_recursive_text_splitter_respects_chunk_size_and_unicode(
        text in ".{0,250}",
        chunk_size in 1usize..64usize,
        chunk_overlap in 0usize..80usize,
        keep_sep in any::<bool>(),
    ) {
        let chunks = split_text_recursive(&text, chunk_size, chunk_overlap, &[], keep_sep);
        if text.is_empty() {
            prop_assert!(chunks.is_empty());
        } else {
            prop_assert!(!chunks.is_empty());
            for (i, ch) in chunks.iter().enumerate() {
                prop_assert_eq!(ch.chunk_index, i);
                prop_assert_eq!(ch.total_chunks, chunks.len());
                prop_assert!(
                    ch.content.chars().count() <= chunk_size,
                    "chunk exceeded chunk_size={chunk_size}: len={}",
                    ch.content.chars().count()
                );
                prop_assert_eq!(ch.char_count, ch.content.chars().count());
            }
        }
    }
}
