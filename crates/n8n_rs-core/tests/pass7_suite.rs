use chrono::{Datelike, TimeZone, Utc, Weekday};
use n8n_rs_core::{
    business_days_between, col_index_to_excel, excel_serial_to_iso, execute_http_request,
    execute_workflow, execute_workflow_capturing_failure, iso_to_excel_serial,
    parse_excel_cell_ref, parse_openai_sse_stream, parse_rss_or_atom_feed, read_xlsx_workbook,
    redact_dlq_payload, redact_dlq_string, round_datetime_period, sanitize_spreadsheet_formula,
    shift_business_days, write_xlsx_workbook, zip_entries, CredentialRecord, ExecutionOptions,
    HttpRequestSpec, ServerConfig, Storage, TokenBucket, WebhookRateLimitConfig, WebhookServer,
    Workflow, DEFAULT_MAX_SSE_BYTES, DEFAULT_MAX_SSE_CHUNKS, MAX_DECOMPRESSED_BYTES,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

fn parse_wf(val: Value) -> Workflow {
    serde_json::from_value(val).unwrap_or_else(|e| panic!("invalid test workflow: {e}"))
}

#[test]
fn sse_stream_assembly_handles_chunks_tool_calls_crlf_and_caps() {
    let raw = ": comment line\r\n\r\n\
        data: {\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hello \"}}]}\r\n\r\n\
        data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"world!\"},\"finish_reason\":\"stop\"}],\"usage\":{\"total_tokens\":9}}\r\n\r\n\
        data: [DONE]\r\n\r\n\
        data: {\"choices\":[{\"delta\":{\"content\":\"ignored after done\"}}]}\r\n\r\n";

    let assembled = parse_openai_sse_stream(raw, DEFAULT_MAX_SSE_BYTES, DEFAULT_MAX_SSE_CHUNKS)
        .unwrap_or_else(|e| panic!("SSE parse failed: {e}"));
    assert_eq!(assembled.role, "assistant");
    assert_eq!(assembled.content, "Hello world!");
    assert_eq!(assembled.chunk_count, 2);
    assert!(assembled.done_received);
    assert_eq!(assembled.finish_reason.as_deref(), Some("stop"));
    assert_eq!(assembled.usage, Some(json!({"total_tokens": 9})));

    // Incremental tool_calls assembly across multiple indices
    let tc_raw = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"lookup\",\"arguments\":\"{\\\"k\\\":\"}}]}}]}\n\n\
        data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"1}\"}}]}}]}\n\n\
        data: [DONE]\n\n";
    let tc_assembled = parse_openai_sse_stream(tc_raw, 4096, 100)
        .unwrap_or_else(|e| panic!("SSE tool_calls parse failed: {e}"));
    assert_eq!(tc_assembled.tool_calls.len(), 1);
    assert_eq!(tc_assembled.tool_calls[0]["id"], json!("c1"));
    assert_eq!(
        tc_assembled.tool_calls[0]["function"]["name"],
        json!("lookup")
    );
    assert_eq!(
        tc_assembled.tool_calls[0]["function"]["arguments"],
        json!("{\"k\":1}")
    );

    // Byte & chunk caps rejected cleanly
    assert!(parse_openai_sse_stream(raw, 16, 100).is_err());
    assert!(parse_openai_sse_stream(raw, 4096, 1).is_err());
}

#[test]
fn token_bucket_rate_limiter_enforces_burst_refill_and_429_header() {
    let mut tb = TokenBucket::new(WebhookRateLimitConfig::new(2, 0.5));
    assert_eq!(tb.try_consume_at(0.0), Ok((1, 2)));
    assert_eq!(tb.try_consume_at(0.0), Ok((0, 2)));
    // Empty bucket at t=0.0 with refill 0.5/s -> Retry-After = 2s
    assert_eq!(tb.try_consume_at(0.0), Err(2));
    // At t=1.0 -> 0.5 tokens -> still denied, Retry-After = 1s
    assert_eq!(tb.try_consume_at(1.0), Err(1));
    // At t=2.0 -> 1.0 token -> allowed!
    assert_eq!(tb.try_consume_at(2.0), Ok((0, 2)));

    // Live server HTTP 429 verification
    let wf = parse_wf(json!({
        "id": "wf-rl-unit",
        "name": "RL Unit",
        "active": true,
        "nodes": [
            {"id": "1", "name": "H", "type": "n8n-nodes-base.webhook", "parameters": {
                "httpMethod": "POST", "path": "rl-unit", "rateLimit": {"capacity": 1, "windowSeconds": 30}
            }},
            {"id": "2", "name": "R", "type": "n8n-nodes-base.respondToWebhook", "parameters": {
                "respondWith": "json", "responseBody": "={{ { ok: true } }}"
            }}
        ],
        "connections": {"H": {"main": [[{"node": "R", "type": "main", "index": 0}]]}}
    }));
    let srv = WebhookServer::start(ServerConfig {
        host: "127.0.0.1".into(),
        port: 0,
        inline_workflows: vec![wf],
        enable_cron_runner: false,
        ..ServerConfig::default()
    })
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let url = format!("{}/webhook/rl-unit", srv.base_url());
    let req = HttpRequestSpec {
        method: "POST".into(),
        url,
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: Some("{}".into()),
        body_json: Some(json!({})),
        timeout_ms: 5_000,
    };
    let r1 = execute_http_request(&req).unwrap_or_else(|e| panic!("req1 failed: {e}"));
    assert_eq!(r1.status, 200);
    let r2 = execute_http_request(&req).unwrap_or_else(|e| panic!("req2 failed: {e}"));
    assert_eq!(r2.status, 429);
    assert!(
        r2.headers.contains_key("retry-after"),
        "429 response must include Retry-After header: {:?}",
        r2.headers
    );
    srv.shutdown();
}

#[test]
fn persistent_dlq_capture_strict_redaction_and_replay() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let db_path = std::env::temp_dir().join(format!("n8n-rs-dlq-test-{nanos}.db"));
    let storage = Storage::open(&db_path).unwrap_or_else(|e| panic!("open db failed: {e}"));

    let wf = parse_wf(json!({
        "id": "wf-dlq-unit",
        "name": "DLQ Unit Workflow",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Calc", "type": "n8n-nodes-base.set", "parameters": {
                "keepOnlySet": true,
                "assignments": {"assignments": [
                    {"id": "a1", "name": "orderId", "value": "={{ $json.body.orderId }}", "type": "string"},
                    {"id": "a2", "name": "doubled", "value": "={{ $json.body.qty * 2 }}", "type": "number"}
                ]}
            }},
            {"id": "3", "name": "Gate", "type": "n8n-nodes-base.if", "parameters": {
                "conditions": {"combinator": "and", "conditions": [
                    {"leftValue": "={{ $vars.ok }}", "rightValue": true, "operator": {"type": "boolean", "operation": "equals"}}
                ]}
            }},
            {"id": "4", "name": "Boom", "type": "n8n-nodes-base.stopAndError", "parameters": {
                "errorMessage": "failed with postgres://admin:db_pass_secret@127.0.0.1:5432/prod"
            }},
            {"id": "5", "name": "Done", "type": "n8n-nodes-base.set", "parameters": {
                "assignments": {"assignments": [{"id": "d1", "name": "done", "value": true, "type": "boolean"}]}
            }}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Calc", "type": "main", "index": 0}]]},
            "Calc": {"main": [[{"node": "Gate", "type": "main", "index": 0}]]},
            "Gate": {"main": [
                [{"node": "Done", "type": "main", "index": 0}],
                [{"node": "Boom", "type": "main", "index": 0}]
            ]}
        }
    }));
    storage
        .upsert_workflow(&wf)
        .unwrap_or_else(|e| panic!("upsert wf failed: {e}"));

    let mut creds = BTreeMap::new();
    creds.insert(
        "c1".to_string(),
        CredentialRecord {
            id: "c1".into(),
            name: "ApiCred".into(),
            cred_type: "httpBearerAuth".into(),
            data: json!({"token": "cred_secret_token_alpha99"}),
        },
    );

    let input_items = vec![json!({
        "headers": {
            "authorization": "Bearer hdr_secret_xyz123",
            "x-api-key": "raw_api_key_abc"
        },
        "body": {
            "orderId": "ORD-77",
            "qty": 5,
            "password": "my_plain_password_42"
        },
        "rawBody": "{\"orderId\":\"ORD-77\",\"qty\":5,\"password\":\"my_plain_password_42\"}"
    })];

    let fail_opts = ExecutionOptions {
        credentials: creds.clone(),
        ..ExecutionOptions::default()
    };
    let snap = execute_workflow_capturing_failure(&wf, input_items.clone(), &fail_opts)
        .err()
        .unwrap_or_else(|| panic!("expected workflow failure"));

    let dlq_id = storage
        .record_dead_letter(
            "exec-fail-1",
            "wf-dlq-unit",
            "DLQ Unit Workflow",
            "webhook",
            snap.failed_node.as_deref(),
            &snap.error.to_string(),
            &input_items,
            &snap.partial_outputs,
            &creds,
        )
        .unwrap_or_else(|e| panic!("record_dead_letter failed: {e}"));

    let rec = storage
        .get_dead_letter(&dlq_id)
        .unwrap_or_else(|e| panic!("get_dead_letter failed: {e}"))
        .unwrap_or_else(|| panic!("missing DLQ record"));
    let dumped = serde_json::to_string(&rec).unwrap_or_default();
    for secret in [
        "hdr_secret_xyz123",
        "raw_api_key_abc",
        "my_plain_password_42",
        "db_pass_secret",
        "cred_secret_token_alpha99",
    ] {
        assert!(
            !dumped.contains(secret),
            "DLQ record leaked secret '{secret}': {dumped}"
        );
    }
    assert_eq!(rec.status, "pending");
    assert_eq!(rec.failed_node.as_deref(), Some("Boom"));

    // Replay cleanly with transient condition fixed
    let mut replay_opts = ExecutionOptions::default();
    replay_opts.vars.insert("ok".into(), Value::Bool(true));
    let outcome = storage
        .replay_dead_letter(&dlq_id, None, &replay_opts, false)
        .unwrap_or_else(|e| panic!("replay_dead_letter failed: {e}"));
    assert_eq!(outcome.status, "replayed");
    assert_eq!(outcome.replay_count, 1);
    let done_items = &outcome
        .result
        .as_ref()
        .unwrap_or_else(|| panic!("missing replay result"))
        .node_outputs["Done"][0];
    assert_eq!(
        done_items[0],
        json!({"orderId": "ORD-77", "doubled": 10, "done": true})
    );

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
}

#[test]
fn xlsx_multi_sheet_typed_roundtrip_formula_safety_and_zip_bomb_guard() {
    assert_eq!(col_index_to_excel(0), "A");
    assert_eq!(col_index_to_excel(25), "Z");
    assert_eq!(col_index_to_excel(26), "AA");
    assert_eq!(parse_excel_cell_ref("AA42"), Some((26, 42)));

    let serial = iso_to_excel_serial("2026-03-15").unwrap_or(0.0);
    assert_eq!(excel_serial_to_iso(serial).as_deref(), Some("2026-03-15"));

    let sheets = vec![
        (
            "Orders".to_string(),
            vec![
                json!({"id": 1, "paid": true, "date": "2026-03-15", "amount": 42.5, "formula": "=SUM(A1:A2)"}),
                json!({"id": 2, "paid": false, "date": "2026-03-16T08:15:00Z", "amount": 10, "formula": "+cmd|calc"}),
            ],
        ),
        (
            "Summary".to_string(),
            vec![json!({"total": 52.5, "region": "EU"})],
        ),
    ];

    let bytes = write_xlsx_workbook(&sheets, true, true, true, "TestXlsx")
        .unwrap_or_else(|e| panic!("write_xlsx_workbook failed: {e}"));
    assert_eq!(bytes.get(..4), Some(b"PK\x03\x04".as_slice()));

    let wb = read_xlsx_workbook(&bytes, "TestXlsx")
        .unwrap_or_else(|e| panic!("read_xlsx_workbook failed: {e}"));
    assert_eq!(wb.sheets.len(), 2);
    assert_eq!(wb.sheets[0].name, "Orders");
    assert_eq!(wb.sheets[1].name, "Summary");
    // Formula neutralization verified
    assert_eq!(sanitize_spreadsheet_formula("=1+1"), "'=1+1");
    assert_eq!(sanitize_spreadsheet_formula("hello"), "hello");
    let row1 = &wb.sheets[0].rows[1];
    assert!(row1.contains(&json!("'=SUM(A1:A2)")));
    assert!(row1.contains(&json!("2026-03-15")));
    assert!(row1.contains(&json!(true)));
    assert!(row1.contains(&json!(42.5)));

    // 16 MiB zip-bomb rejection test
    let huge_xml = vec![b'0'; MAX_DECOMPRESSED_BYTES + 1024 * 1024];
    let bomb = zip_entries(
        &[("xl/worksheets/sheet1.xml".to_string(), huge_xml)],
        "Bomb",
    )
    .unwrap_or_else(|e| panic!("zip_entries failed: {e}"));
    let err = read_xlsx_workbook(&bomb, "Bomb")
        .err()
        .unwrap_or_else(|| panic!("expected 16 MiB zip-bomb error"));
    assert!(
        err.to_string().contains("16 MiB"),
        "unexpected zip-bomb error: {err}"
    );
}

#[test]
fn rss_and_atom_parser_handles_cdata_namespaces_enclosures_and_rejects_xxe() {
    let rss = r#"<?xml version="1.0"?>
    <rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
      <channel>
        <title>Test Feed</title>
        <link>https://example.org</link>
        <item>
          <title><![CDATA[Hello & <World>]]></title>
          <link>https://example.org/1</link>
          <pubDate>Mon, 09 Mar 2026 10:00:00 GMT</pubDate>
          <dc:creator>Linus</dc:creator>
          <description><![CDATA[<p>Body <b>text</b></p>]]></description>
          <enclosure url="https://example.org/a.mp3" length="1024" type="audio/mpeg"/>
        </item>
      </channel>
    </rss>"#;
    let parsed =
        parse_rss_or_atom_feed(rss, "RssTest").unwrap_or_else(|e| panic!("RSS parse failed: {e}"));
    assert_eq!(parsed.format, "rss");
    assert_eq!(parsed.items.len(), 1);
    assert_eq!(parsed.items[0].title, "Hello & <World>");
    assert_eq!(
        parsed.items[0].iso_date.as_deref(),
        Some("2026-03-09T10:00:00Z")
    );
    assert_eq!(parsed.items[0].creator.as_deref(), Some("Linus"));
    assert_eq!(parsed.items[0].content_snippet, "Body text");
    assert_eq!(
        parsed.items[0].enclosure.as_ref().map(|e| e.url.as_str()),
        Some("https://example.org/a.mp3")
    );

    let xxe = r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rss><channel><item><title>&xxe;</title></item></channel></rss>"#;
    assert!(parse_rss_or_atom_feed(xxe, "XxeTest").is_err());
}

#[test]
fn datetime_business_days_and_period_rounding_edge_cases() {
    let fri = Utc
        .with_ymd_and_hms(2026, 7, 3, 14, 30, 0)
        .single()
        .unwrap_or_else(Utc::now);
    let mut holidays = BTreeSet::new();
    if let Some(h) = chrono::NaiveDate::from_ymd_opt(2026, 7, 6) {
        holidays.insert(h);
    }
    // Friday + 1 business day (skipping Sat, Sun, and Monday holiday) -> Tuesday 2026-07-07
    let next = shift_business_days(fri, 1, &holidays);
    assert_eq!(next.format("%Y-%m-%d").to_string(), "2026-07-07");
    assert_eq!(business_days_between(fri, next, &holidays), 1);

    // Leap year February endOf month -> Feb 29
    let leap = Utc
        .with_ymd_and_hms(2024, 2, 10, 5, 0, 0)
        .single()
        .unwrap_or_else(Utc::now);
    let end_feb = round_datetime_period(leap, "month", true);
    assert_eq!(
        end_feb.format("%Y-%m-%d %H:%M:%S").to_string(),
        "2024-02-29 23:59:59"
    );
    let start_q = round_datetime_period(leap, "quarter", false);
    assert_eq!(
        start_q.format("%Y-%m-%d %H:%M:%S").to_string(),
        "2024-01-01 00:00:00"
    );
}

#[test]
fn loop_over_items_v3_reset_option_and_batch_execution() {
    let wf = parse_wf(json!({
        "name": "LoopOverItems v3",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Loop", "type": "n8n-nodes-base.loopOverItems", "typeVersion": 3, "parameters": {"batchSize": 2}},
            {"id": "3", "name": "Bump", "type": "n8n-nodes-base.set", "parameters": {"values": {"v": "={{ $json.v + 10 }}"}}},
            {"id": "4", "name": "Out", "type": "n8n-nodes-base.noOp", "parameters": {}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Loop", "type": "main", "index": 0}]]},
            "Loop": {"main": [[{"node": "Out", "type": "main", "index": 0}], [{"node": "Bump", "type": "main", "index": 0}]]},
            "Bump": {"main": [[{"node": "Loop", "type": "main", "index": 0}]]}
        }
    }));
    let res = execute_workflow(&wf, vec![json!({"v": 1}), json!({"v": 2}), json!({"v": 3})])
        .unwrap_or_else(|e| panic!("loopOverItems failed: {e}"));
    assert_eq!(
        res.node_outputs["Out"][0],
        vec![json!({"v": 11}), json!({"v": 12}), json!({"v": 13})]
    );
}

proptest! {
    #[test]
    fn proptest_sse_parser_never_panics_and_enforces_caps(
        raw in ".*",
        max_bytes in 1usize..4096usize,
        max_chunks in 1usize..128usize,
    ) {
        let res = parse_openai_sse_stream(&raw, max_bytes, max_chunks);
        if let Ok(msg) = res {
            prop_assert!(msg.chunk_count <= max_chunks);
            prop_assert!(msg.assembled_bytes <= max_bytes);
        }
    }

    #[test]
    fn proptest_rss_atom_xml_parser_never_panics_on_arbitrary_input(raw in ".*") {
        let _ = parse_rss_or_atom_feed(&raw, "FuzzRss");
    }

    #[test]
    fn proptest_xlsx_reader_never_panics_on_arbitrary_bytes(raw in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = read_xlsx_workbook(&raw, "FuzzXlsx");
    }

    #[test]
    fn proptest_xlsx_formula_sanitization_neutralizes_leading_triggers(
        prefix in prop::sample::select(vec!['=', '+', '-', '@', '\t', '\r']),
        tail in "[a-zA-Z0-9_() ]{0,24}",
    ) {
        let cell = format!("{prefix}{tail}");
        let safe = sanitize_spreadsheet_formula(&cell);
        prop_assert!(safe.starts_with('\''));
        prop_assert_eq!(&safe[1..], cell.as_str());
    }

    #[test]
    fn proptest_token_bucket_never_exceeds_capacity_and_retry_after_positive(
        capacity in 1u32..20u32,
        refill_tenths in 0u32..50u32,
        steps in prop::collection::vec(0u32..10u32, 1..40),
    ) {
        let rate = f64::from(refill_tenths) / 10.0;
        let mut tb = TokenBucket::new(WebhookRateLimitConfig::new(capacity, rate));
        let mut t = 0.0f64;
        for dt_tenths in steps {
            t += f64::from(dt_tenths) / 10.0;
            match tb.try_consume_at(t) {
                Ok((rem, cap)) => {
                    prop_assert_eq!(cap, capacity);
                    prop_assert!(rem < capacity);
                }
                Err(retry_after) => {
                    prop_assert!(retry_after >= 1);
                }
            }
        }
    }

    #[test]
    fn proptest_dlq_redaction_never_leaks_injected_secrets(
        secret in "[A-Za-z0-9]{10,24}",
        order_id in "[A-Z]{3}-[0-9]{1,5}",
    ) {
        let mut creds = BTreeMap::new();
        creds.insert("c".to_string(), CredentialRecord {
            id: "c".into(),
            name: "C".into(),
            cred_type: "httpBearerAuth".into(),
            data: json!({"token": secret.clone()}),
        });
        let payload = json!({
            "headers": {"authorization": format!("Bearer {secret}")},
            "body": {"orderId": order_id.clone(), "password": secret.clone()},
            "rawBody": format!("{{\"orderId\":\"{order_id}\",\"password\":\"{secret}\"}}"),
            "note": format!("leaked {secret} here")
        });
        let redacted = redact_dlq_payload(&payload, &creds);
        let dumped = serde_json::to_string(&redacted).unwrap_or_default();
        prop_assert!(!dumped.contains(secret.as_str()));
        prop_assert!(dumped.contains(order_id.as_str()));
        let red_str = redact_dlq_string(&format!("err Bearer {secret}"), &creds);
        prop_assert!(!red_str.contains(secret.as_str()));
    }

    #[test]
    fn proptest_datetime_business_days_lands_on_weekday_and_roundtrip_invariants(
        year in 2000i32..2035i32,
        day_of_year in 1u32..365u32,
        shift in -30i64..=30i64,
    ) {
        if let Some(nd) = chrono::NaiveDate::from_yo_opt(year, day_of_year) {
            if let Some(ndt) = nd.and_hms_opt(12, 0, 0) {
                let dt = Utc.from_utc_datetime(&ndt);
                let empty_holidays = BTreeSet::new();
                if shift != 0 {
                    let moved = shift_business_days(dt, shift, &empty_holidays);
                    prop_assert!(!matches!(moved.weekday(), Weekday::Sat | Weekday::Sun));
                }
                let start_m = round_datetime_period(dt, "month", false);
                let end_m = round_datetime_period(dt, "month", true);
                prop_assert!(start_m <= dt);
                prop_assert!(dt <= end_m);
                prop_assert_eq!(start_m.day(), 1);
            }
        }
    }
}
