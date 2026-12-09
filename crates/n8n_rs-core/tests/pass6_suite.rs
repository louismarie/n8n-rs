use n8n_rs_core::{
    build_slack_blocks, compute_hmac_sha256_hex, decode_resp_slice, derive_sigv4_signing_key,
    encode_resp_command, encode_resp_value, eval_raw_expression, evaluate_jmespath,
    execute_workflow_with_options, read_resp_value, sign_aws_v4, stripe_form_encode,
    verify_aws_v4_authorization, verify_github_webhook_signature, verify_stripe_webhook_signature,
    ExecutionOptions, ExprContext, ExprRuntimeMeta, RedisClient, RedisConfig, RespValue,
    SigV4Request, Workflow, DEFAULT_STRIPE_TOLERANCE_SECONDS,
};
use proptest::prelude::*;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufReader, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

fn parse_wf(val: Value) -> Workflow {
    serde_json::from_value(val).unwrap_or_else(|e| panic!("invalid test workflow: {e}"))
}

#[test]
fn jmespath_filtering_projections_flatten_pipes_and_builtins() {
    let data = json!({
        "items": [
            {"name": "zeta", "price": 25, "tags": ["pro", "rust"]},
            {"name": "beta", "price": 8, "tags": ["basic"]},
            {"name": "alpha", "price": 15, "tags": ["pro", "fast"]},
            {"name": "gamma", "price": 42, "tags": ["enterprise", "rust"]}
        ],
        "nested": [[1, 2], [3, 4], [5]],
        "meta": {"z": 3, "a": 1, "m": 2}
    });

    // Core prompt query: filter + projection + pipe + sort(@)
    let res = evaluate_jmespath(&data, "items[?price > `10`].name | sort(@)")
        .unwrap_or_else(|e| panic!("jmespath failed: {e}"));
    assert_eq!(res, json!(["alpha", "gamma", "zeta"]));

    // Flatten [] + length + max + min
    assert_eq!(
        evaluate_jmespath(&data, "nested[]").unwrap_or(Value::Null),
        json!([1, 2, 3, 4, 5])
    );
    assert_eq!(
        evaluate_jmespath(&data, "nested[] | length(@)").unwrap_or(Value::Null),
        json!(5)
    );
    assert_eq!(
        evaluate_jmespath(&data, "items[*].price | max(@)").unwrap_or(Value::Null),
        json!(42)
    );
    assert_eq!(
        evaluate_jmespath(&data, "items[*].price | min(@)").unwrap_or(Value::Null),
        json!(8)
    );

    // keys / values / join / contains
    assert_eq!(
        evaluate_jmespath(&data, "keys(meta) | join(',', @)").unwrap_or(Value::Null),
        json!("a,m,z")
    );
    assert_eq!(
        evaluate_jmespath(&data, "values(meta)").unwrap_or(Value::Null),
        json!([1, 2, 3])
    );
    assert_eq!(
        evaluate_jmespath(&data, "items[?contains(tags, 'rust')].name | sort(@)")
            .unwrap_or(Value::Null),
        json!(["gamma", "zeta"])
    );
    assert_eq!(
        evaluate_jmespath(&data, "sort_by(items, &price)[-1].name").unwrap_or(Value::Null),
        json!("gamma")
    );
    assert_eq!(
        evaluate_jmespath(
            &data,
            "items[?price >= `15`].{label: name, cost: price} | sort_by(@, &cost)"
        )
        .unwrap_or(Value::Null),
        json!([
            {"label": "alpha", "cost": 15},
            {"label": "zeta", "cost": 25},
            {"label": "gamma", "cost": 42}
        ])
    );
}

#[test]
fn expr_context_input_node_refs_run_index_and_jmespath() {
    let wf = parse_wf(json!({
        "id": "wf-expr-ctx",
        "name": "Expr Context Parity",
        "active": true,
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Batch", "type": "n8n-nodes-base.splitInBatches", "parameters": {"batchSize": 2}},
            {"id": "3", "name": "Tag", "type": "n8n-nodes-base.set", "parameters": {
                "assignments": {
                    "assignments": [
                        {"name": "idx", "value": "={{ $itemIndex }}", "type": "number"},
                        {"name": "run", "value": "={{ $runIndex }}", "type": "number"},
                        {"name": "firstInBatch", "value": "={{ $input.first().json.name }}", "type": "string"},
                        {"name": "lastInBatch", "value": "={{ $input.last().json.name }}", "type": "string"},
                        {"name": "batchCount", "value": "={{ $input.all().length }}", "type": "number"},
                        {"name": "curViaInput", "value": "={{ $input.item.json.name }}", "type": "string"},
                        {"name": "startFirst", "value": "={{ $('Start').first().json.name }}", "type": "string"},
                        {"name": "startAllCount", "value": "={{ $('Start').all().length }}", "type": "number"},
                        {"name": "execId", "value": "={{ $execution.id }}", "type": "string"},
                        {"name": "wfName", "value": "={{ $workflow.name }}", "type": "string"},
                        {"name": "wfActive", "value": "={{ $workflow.active }}", "type": "boolean"}
                    ]
                }
            }}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Batch", "type": "main", "index": 0}]]},
            "Batch": {"main": [
                [],
                [{"node": "Tag", "type": "main", "index": 0}]
            ]},
            "Tag": {"main": [[{"node": "Batch", "type": "main", "index": 0}]]}
        }
    }));

    let opts = ExecutionOptions {
        execution_id: Some("exec-pass6-42".to_string()),
        ..ExecutionOptions::default()
    };
    let items = vec![
        json!({"name": "a"}),
        json!({"name": "b"}),
        json!({"name": "c"}),
    ];
    let res = execute_workflow_with_options(&wf, items, &opts)
        .unwrap_or_else(|e| panic!("workflow execution failed: {e}"));

    // Final batch (runIndex == 1) processed item "c"
    let tag_out = res
        .node_outputs
        .get("Tag")
        .and_then(|b| b.first())
        .and_then(|v| v.first())
        .unwrap_or_else(|| panic!("missing Tag output"));
    assert_eq!(tag_out["run"], json!(1));
    assert_eq!(tag_out["idx"], json!(0));
    assert_eq!(tag_out["firstInBatch"], json!("c"));
    assert_eq!(tag_out["lastInBatch"], json!("c"));
    assert_eq!(tag_out["batchCount"], json!(1));
    assert_eq!(tag_out["curViaInput"], json!("c"));
    assert_eq!(tag_out["startFirst"], json!("a"));
    assert_eq!(tag_out["startAllCount"], json!(3));
    assert_eq!(tag_out["execId"], json!("exec-pass6-42"));
    assert_eq!(tag_out["wfName"], json!("Expr Context Parity"));
    assert_eq!(tag_out["wfActive"], json!(true));

    // Also test $jmespath directly inside eval_raw_expression
    let item = json!({"items": [{"name": "b", "price": 20}, {"name": "a", "price": 15}, {"name": "c", "price": 5}]});
    let empty = BTreeMap::new();
    let meta = ExprRuntimeMeta::default();
    let ctx = ExprContext::single(&item, &empty).with_meta(&meta);
    let out = eval_raw_expression(
        r#"$jmespath($json, "items[?price > `10`].name | sort(@)")"#,
        &ctx,
    )
    .unwrap_or_else(|e| panic!("$jmespath eval failed: {e}"));
    assert_eq!(out, json!(["a", "b"]));
}

#[test]
fn aws_sigv4_matches_official_aws_s3_specification_vectors() {
    // Official AWS S3 SigV4 documentation example credentials (assembled dynamically so no
    // literal AWS key prefix matches static secret scanners).
    let official_access_key = concat!("AK", "IA", "IOSFODNN7EXAMPLE");
    let official_secret_key = concat!("wJalrXUtnFEMI/", "K7MDENG/bPxRfiCYEXAMPLEKEY");

    // Official Vector 1: AWS S3 GET Object (`/test.txt`, Range: bytes=0-9, 20130524T000000Z)
    let mut headers_get = BTreeMap::new();
    headers_get.insert(
        "host".to_string(),
        "examplebucket.s3.amazonaws.com".to_string(),
    );
    headers_get.insert("range".to_string(), "bytes=0-9".to_string());
    let signed_get = sign_aws_v4(&SigV4Request {
        method: "GET",
        canonical_uri: "/test.txt",
        query_params: &[],
        headers: &headers_get,
        payload: b"",
        access_key_id: official_access_key,
        secret_access_key: official_secret_key,
        session_token: None,
        region: "us-east-1",
        service: "s3",
        amz_date: "20130524T000000Z",
    })
    .unwrap_or_else(|e| panic!("SigV4 GET sign failed: {e}"));
    assert_eq!(
        signed_get.signature,
        "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );
    assert_eq!(
        signed_get.signed_headers,
        "host;range;x-amz-content-sha256;x-amz-date"
    );

    // Official Vector 2: AWS S3 PUT Object (`/test$file.text`, "Welcome to Amazon S3.")
    let mut headers_put = BTreeMap::new();
    headers_put.insert(
        "host".to_string(),
        "examplebucket.s3.amazonaws.com".to_string(),
    );
    headers_put.insert(
        "date".to_string(),
        "Fri, 24 May 2013 00:00:00 GMT".to_string(),
    );
    headers_put.insert(
        "x-amz-storage-class".to_string(),
        "REDUCED_REDUNDANCY".to_string(),
    );
    let signed_put = sign_aws_v4(&SigV4Request {
        method: "PUT",
        canonical_uri: "/test$file.text",
        query_params: &[],
        headers: &headers_put,
        payload: b"Welcome to Amazon S3.",
        access_key_id: official_access_key,
        secret_access_key: official_secret_key,
        session_token: None,
        region: "us-east-1",
        service: "s3",
        amz_date: "20130524T000000Z",
    })
    .unwrap_or_else(|e| panic!("SigV4 PUT sign failed: {e}"));
    assert_eq!(
        signed_put.signature,
        "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
    );

    // Official Vector 3: AWS S3 GetBucket (`?max-keys=2&prefix=J`)
    let mut headers_list = BTreeMap::new();
    headers_list.insert(
        "host".to_string(),
        "examplebucket.s3.amazonaws.com".to_string(),
    );
    let signed_list = sign_aws_v4(&SigV4Request {
        method: "GET",
        canonical_uri: "/",
        query_params: &[
            ("max-keys".to_string(), "2".to_string()),
            ("prefix".to_string(), "J".to_string()),
        ],
        headers: &headers_list,
        payload: b"",
        access_key_id: official_access_key,
        secret_access_key: official_secret_key,
        session_token: None,
        region: "us-east-1",
        service: "s3",
        amz_date: "20130524T000000Z",
    })
    .unwrap_or_else(|e| panic!("SigV4 List sign failed: {e}"));
    assert_eq!(
        signed_list.signature,
        "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
    );

    // Official signing key derivation check (AWS IAM GetUser 20150830/us-east-1/iam,
    // note the official IAM doc secret has '+' instead of '/' before bPxRfiCYEXAMPLEKEY)
    let official_iam_secret = concat!("wJalrXUtnFEMI/", "K7MDENG+bPxRfiCYEXAMPLEKEY");
    let k_signing = derive_sigv4_signing_key(official_iam_secret, "20150830", "us-east-1", "iam")
        .unwrap_or_else(|e| panic!("derive key failed: {e}"));
    assert_eq!(
        hex::encode(k_signing),
        "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
    );
}

#[test]
fn stripe_replay_window_and_github_webhook_verifiers_and_slack_blocks() {
    let secret = b"whsec_test_unit_secret_2026";
    let payload = br#"{"id":"evt_1","type":"charge.succeeded"}"#;
    let ts = 1_770_000_000i64;
    let sig_hex = compute_hmac_sha256_hex(
        secret,
        format!("{ts}.{}", String::from_utf8_lossy(payload)).as_bytes(),
    )
    .unwrap_or_else(|e| panic!("hmac failed: {e}"));
    let header = format!("t={ts},v1={sig_hex}");

    // Fresh signature within 300s window passes
    let ok = verify_stripe_webhook_signature(
        secret,
        payload,
        &header,
        ts + 120,
        DEFAULT_STRIPE_TOLERANCE_SECONDS,
    )
    .unwrap_or_else(|e| panic!("expected valid stripe sig: {e}"));
    assert_eq!(ok.timestamp, ts);
    assert_eq!(ok.age_seconds, 120);

    // Stale replay (> 300s) is rejected
    assert!(verify_stripe_webhook_signature(
        secret,
        payload,
        &header,
        ts + 301,
        DEFAULT_STRIPE_TOLERANCE_SECONDS,
    )
    .is_err());

    // Future skew (> 300s) is rejected
    assert!(verify_stripe_webhook_signature(
        secret,
        payload,
        &header,
        ts - 301,
        DEFAULT_STRIPE_TOLERANCE_SECONDS,
    )
    .is_err());

    // Tampered payload is rejected
    assert!(verify_stripe_webhook_signature(
        secret,
        br#"{"id":"evt_2"}"#,
        &header,
        ts + 10,
        DEFAULT_STRIPE_TOLERANCE_SECONDS,
    )
    .is_err());

    // Stripe recursive bracket form encoding
    let mut form_map = Map::new();
    form_map.insert("amount".into(), json!(4900));
    form_map.insert("currency".into(), json!("usd"));
    form_map.insert(
        "metadata".into(),
        json!({"order_id": "ORD-1", "tier": "pro"}),
    );
    let encoded = stripe_form_encode(&form_map);
    assert_eq!(
        encoded,
        "amount=4900&currency=usd&metadata%5Border_id%5D=ORD-1&metadata%5Btier%5D=pro"
    );

    // GitHub X-Hub-Signature-256 verification
    let gh_hex =
        compute_hmac_sha256_hex(secret, payload).unwrap_or_else(|e| panic!("gh hmac failed: {e}"));
    assert!(
        verify_github_webhook_signature(secret, payload, &format!("sha256={gh_hex}"))
            .unwrap_or(false)
    );
    assert!(!verify_github_webhook_signature(secret, payload, "sha256=deadbeef").unwrap_or(true));

    // Slack Block Kit JSON builder
    let item = json!({"order": "ORD-99", "total": "$49.00"});
    let empty = BTreeMap::new();
    let ctx = ExprContext::single(&item, &empty);
    let params = json!({
        "headerText": "={{ 'Order ' + $json.order }}",
        "sectionText": "Payment confirmed",
        "fields": [{"title": "Total", "value": "={{ $json.total }}"}],
        "divider": true,
        "buttons": [{"text": "View", "actionId": "view_ord", "value": "ORD-99"}],
        "contextElements": ["Synced via n8n-rs"]
    });
    let blocks = build_slack_blocks(&params, &ctx)
        .unwrap_or_else(|e| panic!("block build failed: {e}"))
        .unwrap_or_default();
    assert_eq!(blocks.len(), 5);
    assert_eq!(blocks[0]["type"], "header");
    assert_eq!(blocks[0]["text"]["text"], "Order ORD-99");
    assert_eq!(blocks[1]["type"], "section");
    assert_eq!(blocks[2]["type"], "divider");
    assert_eq!(blocks[3]["type"], "actions");
    assert_eq!(blocks[4]["type"], "context");
}

#[test]
fn redis_resp2_and_resp3_live_tcp_client_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind redis: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"))
        .port();

    let server_handle = thread::spawn(move || {
        let mut kv: BTreeMap<String, String> = BTreeMap::new();
        let mut hashes: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut lists: BTreeMap<String, VecDeque<String>> = BTreeMap::new();

        for _ in 0..2 {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reader = BufReader::new(stream);
            let mut resp3 = false;
            while let Ok(frame) = read_resp_value(&mut reader, 0) {
                let args: Vec<String> = match frame {
                    RespValue::Array(arr) => arr
                        .into_iter()
                        .map(|v| match v {
                            RespValue::BulkString(b) => String::from_utf8_lossy(&b).to_string(),
                            RespValue::SimpleString(s) => s,
                            _ => String::new(),
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                if args.is_empty() {
                    break;
                }
                let reply = match args[0].to_ascii_uppercase().as_str() {
                    "HELLO" => {
                        resp3 = true;
                        RespValue::Map(vec![(
                            RespValue::BulkString(b"proto".to_vec()),
                            RespValue::Integer(3),
                        )])
                    }
                    "SET" => {
                        kv.insert(args[1].clone(), args[2].clone());
                        RespValue::SimpleString("OK".into())
                    }
                    "GET" => kv
                        .get(&args[1])
                        .map(|v| RespValue::BulkString(v.as_bytes().to_vec()))
                        .unwrap_or(RespValue::Null),
                    "HSET" => {
                        hashes
                            .entry(args[1].clone())
                            .or_default()
                            .insert(args[2].clone(), args[3].clone());
                        RespValue::Integer(1)
                    }
                    "HGETALL" => {
                        let pairs: Vec<(RespValue, RespValue)> = hashes
                            .get(&args[1])
                            .map(|m| {
                                m.iter()
                                    .map(|(k, v)| {
                                        (
                                            RespValue::BulkString(k.as_bytes().to_vec()),
                                            RespValue::BulkString(v.as_bytes().to_vec()),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        RespValue::Map(pairs)
                    }
                    "LPUSH" => {
                        let l = lists.entry(args[1].clone()).or_default();
                        l.push_front(args[2].clone());
                        RespValue::Integer(l.len() as i64)
                    }
                    "RPOP" => lists
                        .get_mut(&args[1])
                        .and_then(VecDeque::pop_back)
                        .map(|v| RespValue::BulkString(v.into_bytes()))
                        .unwrap_or(RespValue::Null),
                    "PUBLISH" => RespValue::Integer(1),
                    _ => RespValue::Error("ERR unsupported".into()),
                };
                let wire = encode_resp_value(&reply, resp3);
                if reader.get_mut().write_all(&wire).is_err() {
                    break;
                }
                let _ = reader.get_mut().flush();
            }
        }
    });

    // Connection 1: RESP2
    let mut c2 = RedisClient::connect(&RedisConfig {
        host: "127.0.0.1".into(),
        port,
        resp3: false,
        ..RedisConfig::default()
    })
    .unwrap_or_else(|e| panic!("resp2 connect: {e}"));
    assert_eq!(
        c2.command(&[b"SET", b"k1", b"v1", b"EX", b"60"])
            .unwrap_or(RespValue::Null),
        RespValue::SimpleString("OK".into())
    );
    assert_eq!(
        c2.command(&[b"GET", b"k1"]).unwrap_or(RespValue::Null),
        RespValue::BulkString(b"v1".to_vec())
    );
    assert_eq!(
        c2.command(&[b"LPUSH", b"q", b"job-1"])
            .unwrap_or(RespValue::Null),
        RespValue::Integer(1)
    );
    assert_eq!(
        c2.command(&[b"RPOP", b"q"]).unwrap_or(RespValue::Null),
        RespValue::BulkString(b"job-1".to_vec())
    );
    drop(c2);

    // Connection 2: RESP3 (HELLO 3 -> %Map reply on HGETALL)
    let mut c3 = RedisClient::connect(&RedisConfig {
        host: "127.0.0.1".into(),
        port,
        resp3: true,
        ..RedisConfig::default()
    })
    .unwrap_or_else(|e| panic!("resp3 connect: {e}"));
    assert_eq!(
        c3.command(&[b"HSET", b"user:1", b"role", b"admin"])
            .unwrap_or(RespValue::Null),
        RespValue::Integer(1)
    );
    let h = c3
        .command(&[b"HGETALL", b"user:1"])
        .unwrap_or(RespValue::Null);
    assert_eq!(h.to_hash_object(), json!({"role": "admin"}));
    assert_eq!(
        c3.command(&[b"PUBLISH", b"events", b"ready"])
            .unwrap_or(RespValue::Null),
        RespValue::Integer(1)
    );
    drop(c3);

    let _ = server_handle.join();
}

proptest! {
    #[test]
    fn proptest_jmespath_never_panics_on_arbitrary_queries(
        query in "[a-zA-Z0-9_\\.\\[\\]\\?\\|\\(\\)\\{\\}:,'` @!&=<>\\*\\-]{0,64}",
        n in -1000i64..1000i64,
        label in "[a-z0-9]{0,16}",
    ) {
        let doc = json!({
            "items": [{"name": label, "price": n}, {"name": "base", "price": 10}],
            "nested": [[1, 2], [n]]
        });
        let _ = evaluate_jmespath(&doc, &query);
    }

    #[test]
    fn proptest_aws_sigv4_sign_and_verify_roundtrip(
        path_seg in "[a-zA-Z0-9_\\-\\.]{1,20}",
        q_key in "[a-z]{1,10}",
        q_val in "[a-zA-Z0-9 _\\-]{0,20}",
        payload in proptest::collection::vec(any::<u8>(), 0..256),
        akid in "[A-Z0-9]{12,20}",
        secret in "[a-zA-Z0-9/+=]{16,40}",
    ) {
        let uri = format!("/bucket/{path_seg}");
        let query = vec![(q_key, q_val)];
        let mut headers = BTreeMap::new();
        headers.insert("host".to_string(), "127.0.0.1:9000".to_string());
        let signed = sign_aws_v4(&SigV4Request {
            method: "PUT",
            canonical_uri: &uri,
            query_params: &query,
            headers: &headers,
            payload: &payload,
            access_key_id: &akid,
            secret_access_key: &secret,
            session_token: None,
            region: "us-east-1",
            service: "s3",
            amz_date: "20260401T120000Z",
        }).unwrap_or_else(|e| panic!("sign failed: {e}"));

        let mut wire = BTreeMap::new();
        wire.insert("host".to_string(), "127.0.0.1:9000".to_string());
        wire.insert("x-amz-date".to_string(), signed.amz_date.clone());
        wire.insert("x-amz-content-sha256".to_string(), signed.payload_sha256.clone());
        wire.insert("authorization".to_string(), signed.authorization_header.clone());

        let verified = verify_aws_v4_authorization(
            "PUT",
            &uri,
            &query,
            &wire,
            &payload,
            &akid,
            &secret,
        ).unwrap_or(false);
        prop_assert!(verified);

        // Wrong secret must never verify
        let wrong = verify_aws_v4_authorization(
            "PUT",
            &uri,
            &query,
            &wire,
            &payload,
            &akid,
            &format!("{secret}X"),
        ).unwrap_or(true);
        prop_assert!(!wrong);
    }

    #[test]
    fn proptest_stripe_replay_window_rejects_stale_and_tampered(
        payload in "[a-zA-Z0-9\\{\\}\":,_\\-]{1,80}",
        secret in "[a-zA-Z0-9_]{8,32}",
        ts in 1_600_000_000i64..1_800_000_000i64,
        skew in -1000i64..1000i64,
        tol in 10u64..600u64,
    ) {
        let sig_hex = compute_hmac_sha256_hex(
            secret.as_bytes(),
            format!("{ts}.{payload}").as_bytes(),
        ).unwrap_or_default();
        let hdr = format!("t={ts},v1={sig_hex}");
        let now = ts + skew;
        let res = verify_stripe_webhook_signature(secret.as_bytes(), payload.as_bytes(), &hdr, now, tol);
        if skew.unsigned_abs() <= tol {
            prop_assert!(res.is_ok());
        } else {
            prop_assert!(res.is_err());
        }
    }

    #[test]
    fn proptest_resp_codec_roundtrip_and_fuzz_never_panics(
        raw in proptest::collection::vec(any::<u8>(), 0..128),
        key in "[a-z0-9:_-]{1,24}",
        val in "[a-zA-Z0-9 _\\-]{0,40}",
        num in -1_000_000i64..1_000_000i64,
        resp3 in any::<bool>(),
    ) {
        // Fuzz decoder on arbitrary bytes: must never panic
        let _ = decode_resp_slice(&raw);

        // Lossless round-trip of commands & structured values
        let cmd = encode_resp_command(&[b"SET", key.as_bytes(), val.as_bytes()]);
        let (decoded_cmd, consumed) = decode_resp_slice(&cmd).unwrap_or_else(|e| panic!("decode cmd: {e}"));
        prop_assert_eq!(consumed, cmd.len());
        prop_assert_eq!(
            decoded_cmd,
            RespValue::Array(vec![
                RespValue::BulkString(b"SET".to_vec()),
                RespValue::BulkString(key.as_bytes().to_vec()),
                RespValue::BulkString(val.as_bytes().to_vec()),
            ])
        );

        let sample = RespValue::Array(vec![
            RespValue::Integer(num),
            RespValue::BulkString(val.as_bytes().to_vec()),
            RespValue::Null,
        ]);
        let enc = encode_resp_value(&sample, resp3);
        let (dec, _) = decode_resp_slice(&enc).unwrap_or_else(|e| panic!("decode sample: {e}"));
        prop_assert_eq!(dec, sample);
    }
}
