use n8n_rs_core::{
    eval_raw_expression, evaluate_string, execute_workflow, execute_workflow_with_options,
    parse_workflow, validate_workflow, ConnectionTarget, EngineError, ExecutionOptions,
    ExprContext, NodeConnections, Workflow, WorkflowNode, WorkflowSettings,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

fn parse_wf(v: Value) -> Workflow {
    serde_json::from_value(v).unwrap_or_else(|e| panic!("invalid test workflow JSON: {e}"))
}

// ============================================================================
// 1. Parser & Validation Tests
// ============================================================================

#[test]
fn parses_full_n8n_workflow_schema() {
    let raw = r#"{
        "id": "wf-42",
        "name": "Full Schema",
        "active": true,
        "nodes": [
            {
                "id": "1",
                "name": "Start",
                "type": "n8n-nodes-base.manualTrigger",
                "typeVersion": 1,
                "position": [100, 200],
                "parameters": {}
            },
            {
                "id": "2",
                "name": "Skipped",
                "type": "n8n-nodes-base.set",
                "disabled": true,
                "parameters": {}
            }
        ],
        "connections": {
            "Start": {
                "main": [
                    [{"node": "Skipped", "type": "main", "index": 0}],
                    null
                ]
            }
        },
        "pinData": {
            "Start": [{"json": {"pinned": true}}]
        },
        "settings": {
            "executionOrder": "v1",
            "saveManualExecutions": true
        }
    }"#;

    let wf = parse_workflow(raw).unwrap_or_else(|e| panic!("parse failed: {e}"));
    assert_eq!(wf.id.as_deref(), Some("wf-42"));
    assert!(wf.active);
    assert_eq!(wf.nodes.len(), 2);
    assert!(wf.nodes[1].disabled);
    assert_eq!(wf.settings.execution_order.as_deref(), Some("v1"));
    assert!(wf.pin_data.contains_key("Start"));

    let report = validate_workflow(&wf);
    assert!(report.valid);
    assert_eq!(report.trigger_count, 1);
    assert_eq!(report.disabled_count, 1);
    assert_eq!(report.connection_count, 1);
    assert_eq!(report.pinned_node_count, 1);
}

#[test]
fn validator_catches_missing_trigger_and_bad_target() {
    let wf = parse_wf(json!({
        "name": "Broken",
        "nodes": [
            {"id": "1", "name": "A", "type": "n8n-nodes-base.set", "parameters": {}},
            {"id": "2", "name": "A", "type": "n8n-nodes-base.noOp", "parameters": {}}
        ],
        "connections": {
            "A": {"main": [[{"node": "Ghost", "type": "main", "index": 0}]]}
        }
    }));
    let report = validate_workflow(&wf);
    assert!(!report.valid);
    assert!(report.errors.iter().any(|e| e.contains("no trigger node")));
    assert!(report
        .errors
        .iter()
        .any(|e| e.contains("duplicate node name")));
    assert!(report
        .errors
        .iter()
        .any(|e| e.contains("unknown node 'Ghost'")));
}

// ============================================================================
// 2. Expression Evaluator Tests
// ============================================================================

#[test]
fn expr_nested_paths_and_arrays() {
    let item = json!({"a": {"b": [{"c": "found"}, {"c": "second"}]}});
    let nodes = BTreeMap::new();
    let ctx = ExprContext::single(&item, &nodes);

    let v = evaluate_string("={{ $json.a.b[0].c }}", &ctx).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(v, json!("found"));
    let v2 = evaluate_string("={{ $json.a.b[1].c }}", &ctx).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(v2, json!("second"));
    let missing = evaluate_string("={{ $json.missing?.deep ?? 'fallback' }}", &ctx)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(missing, json!("fallback"));
}

#[test]
fn expr_node_reference_item_index_and_items_length() {
    let items = vec![json!({"x": 10}), json!({"x": 20}), json!({"x": 30})];
    let mut nodes = BTreeMap::new();
    nodes.insert(
        "Source".to_string(),
        vec![vec![
            json!({"rate": 2}),
            json!({"rate": 3}),
            json!({"rate": 4}),
        ]],
    );
    let ctx = ExprContext {
        item: &items[1],
        items: &items,
        item_index: 1,
        node_outputs: &nodes,
        meta: None,
    };

    assert_eq!(
        evaluate_string("={{ $node[\"Source\"].json.rate * $json.x }}", &ctx)
            .unwrap_or_else(|e| panic!("{e}")),
        json!(60)
    );
    assert_eq!(
        evaluate_string("={{ $('Source').item.json.rate }}", &ctx)
            .unwrap_or_else(|e| panic!("{e}")),
        json!(3)
    );
    assert_eq!(
        evaluate_string("={{ $itemIndex }}", &ctx).unwrap_or_else(|e| panic!("{e}")),
        json!(1)
    );
    assert_eq!(
        evaluate_string("={{ $items.length }}", &ctx).unwrap_or_else(|e| panic!("{e}")),
        json!(3)
    );
}

#[test]
fn expr_arithmetic_precedence_and_comparisons() {
    let item = json!({"a": 10, "b": 3});
    let nodes = BTreeMap::new();
    let ctx = ExprContext::single(&item, &nodes);

    assert_eq!(eval_raw_expression("2 + 3 * 4", &ctx).ok(), Some(json!(14)));
    assert_eq!(
        eval_raw_expression("(2 + 3) * 4", &ctx).ok(),
        Some(json!(20))
    );
    assert_eq!(
        eval_raw_expression("$json.a % $json.b", &ctx).ok(),
        Some(json!(1))
    );
    assert_eq!(eval_raw_expression("10 / 4", &ctx).ok(), Some(json!(2.5)));
    assert_eq!(eval_raw_expression("10 / 0", &ctx).ok(), Some(Value::Null));
    assert_eq!(
        eval_raw_expression("5 == '5'", &ctx).ok(),
        Some(json!(true))
    );
    assert_eq!(
        eval_raw_expression("5 === '5'", &ctx).ok(),
        Some(json!(false))
    );
    assert_eq!(
        eval_raw_expression("5 !== '5'", &ctx).ok(),
        Some(json!(true))
    );
    assert_eq!(
        eval_raw_expression("5 != 6 && 3 <= 3 && !(false || 0)", &ctx).ok(),
        Some(json!(true))
    );
}

#[test]
fn expr_ternary_interpolation_and_string_methods() {
    let item = json!({"raw": "  Hello,World,Rust  ", "score": 85});
    let nodes = BTreeMap::new();
    let ctx = ExprContext::single(&item, &nodes);

    assert_eq!(
        evaluate_string("={{ $json.raw.trim().toLowerCase() }}", &ctx).ok(),
        Some(json!("hello,world,rust"))
    );
    assert_eq!(
        evaluate_string(
            "={{ $json.raw.trim().toUpperCase().includes('RUST') }}",
            &ctx
        )
        .ok(),
        Some(json!(true))
    );
    assert_eq!(
        evaluate_string("={{ $json.raw.trim().split(',').length }}", &ctx).ok(),
        Some(json!(3))
    );
    assert_eq!(
        evaluate_string("={{ $json.raw.trim().split(',')[1] }}", &ctx).ok(),
        Some(json!("World"))
    );
    assert_eq!(
        evaluate_string(
            "=Grade: {{ $json.score >= 90 ? 'A' : ($json.score >= 80 ? 'B' : 'C') }} ({{ $json.score }})",
            &ctx
        )
        .ok(),
        Some(json!("Grade: B (85)"))
    );
}

#[test]
fn expr_plain_strings_without_equals_pass_through() {
    let item = json!({"x": 1});
    let nodes = BTreeMap::new();
    let ctx = ExprContext::single(&item, &nodes);
    assert_eq!(
        evaluate_string("{{ $json.x }}", &ctx).ok(),
        Some(json!("{{ $json.x }}"))
    );
}

// ============================================================================
// 3. Built-in Nodes Unit Tests
// ============================================================================

#[test]
fn node_set_v3_assignments_and_keep_only_set() {
    let wf = parse_wf(json!({
        "name": "Set v3",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Transform",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "includeOtherFields": false,
                    "assignments": {
                        "assignments": [
                            {"id": "a1", "name": "user.name", "value": "={{ $json.name.trim().toUpperCase() }}", "type": "string"},
                            {"id": "a2", "name": "total", "value": "={{ $json.qty * $json.price }}", "type": "number"},
                            {"id": "a3", "name": "vip", "value": "={{ $json.qty >= 5 }}", "type": "boolean"}
                        ]
                    }
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "Transform", "type": "main", "index": 0}]]}
        }
    }));

    let res = execute_workflow(
        &wf,
        vec![json!({"name": " alice ", "qty": 5, "price": 12.5, "secret": "drop"})],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let out = &res.node_outputs["Transform"][0][0];
    assert_eq!(
        out,
        &json!({"user": {"name": "ALICE"}, "total": 62.5, "vip": true})
    );
}

#[test]
fn node_set_legacy_typed_values() {
    let wf = parse_wf(json!({
        "name": "Set legacy",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "LegacySet",
                "type": "n8n-nodes-base.set",
                "parameters": {
                    "keepOnlySet": true,
                    "values": {
                        "string": [{"name": "label", "value": "=item-{{ $json.id }}"}],
                        "number": [{"name": "doubled", "value": "={{ $json.val * 2 }}"}],
                        "boolean": [{"name": "active", "value": true}]
                    }
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "LegacySet", "type": "main", "index": 0}]]}
        }
    }));
    let res =
        execute_workflow(&wf, vec![json!({"id": 7, "val": 21})]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.node_outputs["LegacySet"][0][0],
        json!({"label": "item-7", "doubled": 42, "active": true})
    );
}

#[test]
fn node_if_v2_and_or_regex_exists() {
    let wf = parse_wf(json!({
        "name": "IF v2",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Gate",
                "type": "n8n-nodes-base.if",
                "parameters": {
                    "conditions": {
                        "combinator": "and",
                        "conditions": [
                            {"leftValue": "={{ $json.email }}", "rightValue": "^[a-z]+@example\\.com$", "operator": {"type": "string", "operation": "regex"}},
                            {"leftValue": "={{ $json.age }}", "rightValue": 18, "operator": {"type": "number", "operation": "gte"}},
                            {"leftValue": "={{ $json.role }}", "rightValue": "", "operator": {"type": "string", "operation": "exists"}}
                        ]
                    }
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "Gate", "type": "main", "index": 0}]]}
        }
    }));

    let items = vec![
        json!({"email": "alice@example.com", "age": 25, "role": "admin"}),
        json!({"email": "bob@other.org", "age": 30, "role": "user"}),
        json!({"email": "carol@example.com", "age": 16, "role": "user"}),
        json!({"email": "dave@example.com", "age": 22}),
    ];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(res.node_outputs["Gate"][0].len(), 1);
    assert_eq!(
        res.node_outputs["Gate"][0][0]["email"],
        json!("alice@example.com")
    );
    assert_eq!(res.node_outputs["Gate"][1].len(), 3);
}

#[test]
fn node_if_v1_or_combine_operation() {
    let wf = parse_wf(json!({
        "name": "IF v1 OR",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Check",
                "type": "n8n-nodes-base.if",
                "parameters": {
                    "combineOperation": "any",
                    "conditions": {
                        "string": [{"value1": "={{ $json.country }}", "operation": "contains", "value2": "FR"}],
                        "number": [{"value1": "={{ $json.amount }}", "operation": "larger", "value2": 500}]
                    }
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "Check", "type": "main", "index": 0}]]}
        }
    }));

    let items = vec![
        json!({"country": "FR", "amount": 10}),
        json!({"country": "US", "amount": 900}),
        json!({"country": "DE", "amount": 50}),
    ];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(res.node_outputs["Check"][0].len(), 2);
    assert_eq!(res.node_outputs["Check"][1].len(), 1);
}

#[test]
fn node_switch_v3_with_fallback() {
    let wf = parse_wf(json!({
        "name": "Switch",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Router",
                "type": "n8n-nodes-base.switch",
                "parameters": {
                    "rules": {
                        "values": [
                            {"conditions": {"combinator": "and", "conditions": [{"leftValue": "={{ $json.kind }}", "rightValue": "order", "operator": {"type": "string", "operation": "equals"}}]}},
                            {"conditions": {"combinator": "and", "conditions": [{"leftValue": "={{ $json.kind }}", "rightValue": "refund", "operator": {"type": "string", "operation": "equals"}}]}}
                        ]
                    },
                    "options": {"fallbackOutput": "extra"}
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "Router", "type": "main", "index": 0}]]}
        }
    }));
    let items = vec![
        json!({"id": 1, "kind": "order"}),
        json!({"id": 2, "kind": "refund"}),
        json!({"id": 3, "kind": "ping"}),
    ];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(res.node_outputs["Router"].len(), 3);
    assert_eq!(res.node_outputs["Router"][0][0]["id"], json!(1));
    assert_eq!(res.node_outputs["Router"][1][0]["id"], json!(2));
    assert_eq!(res.node_outputs["Router"][2][0]["id"], json!(3));
}

#[test]
fn node_filter_sort_limit_remove_duplicates() {
    let wf = parse_wf(json!({
        "name": "ETL core",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Filter",
                "type": "n8n-nodes-base.filter",
                "parameters": {
                    "conditions": {
                        "combinator": "and",
                        "conditions": [
                            {"leftValue": "={{ $json.active }}", "rightValue": true, "operator": {"type": "boolean", "operation": "equals"}}
                        ]
                    }
                }
            },
            {
                "id": "3",
                "name": "Dedup",
                "type": "n8n-nodes-base.removeDuplicates",
                "parameters": {"compare": "selectedFields", "fieldsToCompare": "sku"}
            },
            {
                "id": "4",
                "name": "Sort",
                "type": "n8n-nodes-base.sort",
                "parameters": {"sortFieldsUi": {"sortField": [{"fieldName": "price", "order": "descending"}]}}
            },
            {
                "id": "5",
                "name": "Top2",
                "type": "n8n-nodes-base.limit",
                "parameters": {"maxItems": 2, "keep": "firstItems"}
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "Filter", "type": "main", "index": 0}]]},
            "Filter": {"main": [[{"node": "Dedup", "type": "main", "index": 0}]]},
            "Dedup": {"main": [[{"node": "Sort", "type": "main", "index": 0}]]},
            "Sort": {"main": [[{"node": "Top2", "type": "main", "index": 0}]]}
        }
    }));

    let items = vec![
        json!({"sku": "A", "price": 10, "active": true}),
        json!({"sku": "B", "price": 50, "active": true}),
        json!({"sku": "B", "price": 99, "active": true}),
        json!({"sku": "C", "price": 30, "active": true}),
        json!({"sku": "D", "price": 100, "active": false}),
    ];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    let top2 = &res.node_outputs["Top2"][0];
    assert_eq!(top2.len(), 2);
    assert_eq!(top2[0]["sku"], json!("B"));
    assert_eq!(top2[0]["price"], json!(50));
    assert_eq!(top2[1]["sku"], json!("C"));
    assert_eq!(res.node_outputs["Dedup"][1].len(), 1);
}

#[test]
fn node_limit_last_items() {
    let wf = parse_wf(json!({
        "name": "Limit Last",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Last2", "type": "n8n-nodes-base.limit", "parameters": {"maxItems": 2, "keep": "lastItems"}}
        ],
        "connections": {"Start": {"main": [[{"node": "Last2", "type": "main", "index": 0}]]}}
    }));
    let res = execute_workflow(&wf, vec![json!({"i": 1}), json!({"i": 2}), json!({"i": 3})])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.node_outputs["Last2"][0],
        vec![json!({"i": 2}), json!({"i": 3})]
    );
}

#[test]
fn node_split_out_and_aggregate() {
    let wf = parse_wf(json!({
        "name": "Split and Agg",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Explode",
                "type": "n8n-nodes-base.splitOut",
                "parameters": {"fieldToSplitOut": "lines", "include": "selectedOtherFields", "fieldsToInclude": "orderId"}
            },
            {
                "id": "3",
                "name": "Collect",
                "type": "n8n-nodes-base.aggregate",
                "parameters": {
                    "aggregate": "aggregateIndividualFields",
                    "fieldsToAggregate": {
                        "fieldToAggregate": [
                            {"fieldToAggregate": "sku", "renameField": true, "outputFieldName": "skus"},
                            {"fieldToAggregate": "orderId"}
                        ]
                    }
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "Explode", "type": "main", "index": 0}]]},
            "Explode": {"main": [[{"node": "Collect", "type": "main", "index": 0}]]}
        }
    }));

    let items = vec![json!({"orderId": "O1", "lines": [{"sku": "X"}, {"sku": "Y"}]})];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(res.node_outputs["Explode"][0].len(), 2);
    assert_eq!(
        res.node_outputs["Collect"][0][0],
        json!({"skus": ["X", "Y"], "orderId": ["O1", "O1"]})
    );
}

#[test]
fn node_merge_combine_by_field_inner_and_left() {
    let wf = parse_wf(json!({
        "name": "Merge Combine",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Users", "type": "n8n-nodes-base.splitOut", "parameters": {"fieldToSplitOut": "users"}},
            {"id": "3", "name": "Orders", "type": "n8n-nodes-base.splitOut", "parameters": {"fieldToSplitOut": "orders"}},
            {
                "id": "4",
                "name": "JoinInner",
                "type": "n8n-nodes-base.merge",
                "parameters": {
                    "mode": "combine",
                    "combineBy": "combineByFields",
                    "mergeByFields": {"values": [{"field1": "userId", "field2": "uid"}]},
                    "joinMode": "keepMatches"
                }
            },
            {
                "id": "5",
                "name": "JoinLeft",
                "type": "n8n-nodes-base.merge",
                "parameters": {
                    "mode": "combine",
                    "combineBy": "combineByFields",
                    "mergeByFields": {"values": [{"field1": "userId", "field2": "uid"}]},
                    "joinMode": "enrichInput1"
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "Users", "type": "main", "index": 0}, {"node": "Orders", "type": "main", "index": 0}]]},
            "Users": {"main": [[{"node": "JoinInner", "type": "main", "index": 0}, {"node": "JoinLeft", "type": "main", "index": 0}]]},
            "Orders": {"main": [[{"node": "JoinInner", "type": "main", "index": 1}, {"node": "JoinLeft", "type": "main", "index": 1}]]}
        }
    }));

    let items = vec![json!({
        "users": [{"userId": 1, "name": "Alice"}, {"userId": 2, "name": "Bob"}],
        "orders": [{"uid": 1, "total": 99}]
    })];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(res.node_outputs["JoinInner"][0].len(), 1);
    assert_eq!(res.node_outputs["JoinInner"][0][0]["name"], json!("Alice"));
    assert_eq!(res.node_outputs["JoinInner"][0][0]["total"], json!(99));
    assert_eq!(res.node_outputs["JoinLeft"][0].len(), 2);
}

#[test]
fn node_merge_choose_branch() {
    let wf = parse_wf(json!({
        "name": "ChooseBranch",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "A", "type": "n8n-nodes-base.set", "parameters": {"values": {"src": "A"}}},
            {"id": "3", "name": "B", "type": "n8n-nodes-base.set", "parameters": {"values": {"src": "B"}}},
            {"id": "4", "name": "Pick", "type": "n8n-nodes-base.merge", "parameters": {"mode": "chooseBranch", "output": "input2"}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "A", "type": "main", "index": 0}, {"node": "B", "type": "main", "index": 0}]]},
            "A": {"main": [[{"node": "Pick", "type": "main", "index": 0}]]},
            "B": {"main": [[{"node": "Pick", "type": "main", "index": 1}]]}
        }
    }));
    let res = execute_workflow(&wf, vec![json!({"k": 1})]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.node_outputs["Pick"][0],
        vec![json!({"k": 1, "src": "B"})]
    );
}

#[test]
fn node_split_in_batches_loop() {
    let wf = parse_wf(json!({
        "name": "Batch Loop",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Batch", "type": "n8n-nodes-base.splitInBatches", "parameters": {"batchSize": 2}},
            {"id": "3", "name": "Tag", "type": "n8n-nodes-base.set", "parameters": {"values": {"batchLen": "={{ $items.length }}", "done": true}}},
            {"id": "4", "name": "Finish", "type": "n8n-nodes-base.noOp", "parameters": {}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Batch", "type": "main", "index": 0}]]},
            "Batch": {
                "main": [
                    [{"node": "Finish", "type": "main", "index": 0}],
                    [{"node": "Tag", "type": "main", "index": 0}]
                ]
            },
            "Tag": {"main": [[{"node": "Batch", "type": "main", "index": 0}]]}
        }
    }));

    let items = vec![
        json!({"id": 1}),
        json!({"id": 2}),
        json!({"id": 3}),
        json!({"id": 4}),
        json!({"id": 5}),
    ];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    let finished = &res.node_outputs["Finish"][0];
    assert_eq!(finished.len(), 5);
    assert_eq!(finished[0]["batchLen"], json!(2));
    assert_eq!(finished[4]["batchLen"], json!(1));
    assert_eq!(finished[4]["done"], json!(true));
    let tag_runs = res.trace.iter().filter(|t| t.node_name == "Tag").count();
    assert_eq!(tag_runs, 3);
}

#[test]
fn node_disabled_passthrough_and_pin_data() {
    let wf = parse_wf(json!({
        "name": "Disabled and Pinned",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "DisabledSet", "type": "n8n-nodes-base.set", "disabled": true, "parameters": {"values": {"mutated": true}}},
            {"id": "3", "name": "Final", "type": "n8n-nodes-base.noOp", "parameters": {}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "DisabledSet", "type": "main", "index": 0}]]},
            "DisabledSet": {"main": [[{"node": "Final", "type": "main", "index": 0}]]}
        },
        "pinData": {
            "Start": [{"json": {"id": 99, "fromPin": true}}]
        }
    }));

    let res = execute_workflow(&wf, vec![json!({"id": 1})]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.node_outputs["Final"][0],
        vec![json!({"id": 99, "fromPin": true})]
    );
    assert!(res.trace.iter().any(|t| t.node_name == "Start" && t.pinned));
    assert!(res
        .trace
        .iter()
        .any(|t| t.node_name == "DisabledSet" && t.disabled));
}

#[test]
fn node_stop_and_error_modes() {
    // 1. Default stopWorkflow fails execution
    let wf_stop = parse_wf(json!({
        "name": "Stop",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Fail", "type": "n8n-nodes-base.stopAndError", "parameters": {"errorMessage": "=bad item {{ $json.id }}"}}
        ],
        "connections": {"Start": {"main": [[{"node": "Fail", "type": "main", "index": 0}]]}}
    }));
    let err = execute_workflow(&wf_stop, vec![json!({"id": 42})]);
    assert!(matches!(err, Err(EngineError::NodeExecutionFailed { .. })));

    // 2. continueOnFail emits error on regular output
    let wf_cont = parse_wf(json!({
        "name": "Continue",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Fail", "type": "n8n-nodes-base.stopAndError", "continueOnFail": true, "parameters": {"errorMessage": "soft error"}},
            {"id": "3", "name": "After", "type": "n8n-nodes-base.noOp", "parameters": {}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Fail", "type": "main", "index": 0}]]},
            "Fail": {"main": [[{"node": "After", "type": "main", "index": 0}]]}
        }
    }));
    let res = execute_workflow(&wf_cont, vec![json!({"id": 1})]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.node_outputs["After"][0][0]["error"],
        json!("soft error")
    );
    assert_eq!(res.errors.len(), 1);

    // 3. onError: continueErrorOutput routes to branch 1
    let wf_err_branch = parse_wf(json!({
        "name": "Error Branch",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Fail", "type": "n8n-nodes-base.stopAndError", "onError": "continueErrorOutput", "parameters": {"errorMessage": "routed error"}},
            {"id": "3", "name": "ErrHandler", "type": "n8n-nodes-base.noOp", "parameters": {}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Fail", "type": "main", "index": 0}]]},
            "Fail": {"main": [[], [{"node": "ErrHandler", "type": "main", "index": 0}]]}
        }
    }));
    let res2 =
        execute_workflow(&wf_err_branch, vec![json!({"id": 1})]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res2.node_outputs["ErrHandler"][0][0]["error"],
        json!("routed error")
    );
}

#[test]
fn cycle_guard_prevents_infinite_loops() {
    let wf = parse_wf(json!({
        "name": "Cycle",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "A", "type": "n8n-nodes-base.noOp", "parameters": {}},
            {"id": "3", "name": "B", "type": "n8n-nodes-base.noOp", "parameters": {}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "A", "type": "main", "index": 0}]]},
            "A": {"main": [[{"node": "B", "type": "main", "index": 0}]]},
            "B": {"main": [[{"node": "A", "type": "main", "index": 0}]]}
        }
    }));
    let opts = ExecutionOptions {
        max_steps: 50,
        max_node_runs: 10,
        ..ExecutionOptions::default()
    };
    let err = execute_workflow_with_options(&wf, vec![json!({"x": 1})], &opts);
    assert!(matches!(
        err,
        Err(EngineError::CycleDetected(_)) | Err(EngineError::MaxStepsExceeded { .. })
    ));
}

#[test]
fn exponential_fanout_hits_max_items_guard_fast() {
    // Cyclic doubling graph with continueOnFail: true — must hit MaxItemsExceeded immediately
    // even under default ExecutionOptions (never hang or OOM).
    let wf = parse_wf(json!({
        "name": "Exponential Fanout",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "A", "type": "n8n-nodes-base.noOp", "continueOnFail": true, "parameters": {}},
            {"id": "3", "name": "B", "type": "n8n-nodes-base.merge", "continueOnFail": true, "parameters": {"mode": "append"}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "A", "type": "main", "index": 0}]]},
            "A": {"main": [[
                {"node": "B", "type": "main", "index": 0},
                {"node": "B", "type": "main", "index": 1}
            ]]},
            "B": {"main": [[{"node": "A", "type": "main", "index": 0}]]}
        }
    }));
    let err = execute_workflow(&wf, vec![json!({"x": 1}), json!({"x": 2})]);
    assert!(matches!(err, Err(EngineError::MaxItemsExceeded { .. })));
}

#[test]
fn cyclic_aggregate_nesting_hits_payload_guard_fast() {
    // Aggregate node fed back into itself on two parallel edges keeps item count = 1
    // while doubling JSON tree size every step — must hit MaxPayloadExceeded fast.
    let wf = parse_wf(json!({
        "name": "Aggregate Bomb",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Agg", "type": "n8n-nodes-base.aggregate", "continueOnFail": true, "parameters": {}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Agg", "type": "main", "index": 0}]]},
            "Agg": {"main": [[
                {"node": "Agg", "type": "main", "index": 0},
                {"node": "Agg", "type": "main", "index": 0}
            ]]}
        }
    }));
    let opts = ExecutionOptions {
        max_steps: 200,
        max_node_runs: 50,
        max_items: 5_000,
        max_value_nodes: 20_000,
        ..ExecutionOptions::default()
    };
    let err = execute_workflow_with_options(&wf, vec![json!({"a": 1})], &opts);
    assert!(matches!(err, Err(EngineError::MaxPayloadExceeded { .. })));
}

#[test]
fn merge_combine_all_respects_max_items_even_with_continue_on_fail() {
    let wf = parse_wf(json!({
        "name": "Cartesian Guard",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Cross",
                "type": "n8n-nodes-base.merge",
                "continueOnFail": true,
                "parameters": {"mode": "combine", "combineBy": "combineAll"}
            }
        ],
        "connections": {
            "Start": {"main": [[
                {"node": "Cross", "type": "main", "index": 0},
                {"node": "Cross", "type": "main", "index": 1}
            ]]}
        }
    }));
    let items: Vec<Value> = (0..50).map(|i| json!({"i": i})).collect();
    let opts = ExecutionOptions {
        max_steps: 50,
        max_node_runs: 10,
        max_items: 500,
        max_value_nodes: 100_000,
        ..ExecutionOptions::default()
    };
    // 50 * 50 = 2500 > 500 -> must fail immediately with MaxItemsExceeded
    let err = execute_workflow_with_options(&wf, items, &opts);
    assert!(matches!(err, Err(EngineError::MaxItemsExceeded { .. })));
}

#[test]
fn webhook_trigger_executes_without_manual_trigger() {
    let wf = parse_wf(json!({
        "name": "Webhook",
        "nodes": [
            {"id": "1", "name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"httpMethod": "POST", "path": "orders"}},
            {"id": "2", "name": "Echo", "type": "n8n-nodes-base.set", "parameters": {"values": {"received": true}}}
        ],
        "connections": {"Hook": {"main": [[{"node": "Echo", "type": "main", "index": 0}]]}}
    }));
    let res =
        execute_workflow(&wf, vec![json!({"order": "ORD-1"})]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.node_outputs["Echo"][0][0],
        json!({"order": "ORD-1", "received": true})
    );
}

// ============================================================================
// 4. Real Local TCP/HTTP Mock Server Test for httpRequest Node
// ============================================================================

#[test]
fn node_http_request_against_live_local_mock_server() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind failed: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr failed: {e}"))
        .port();
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    let handle = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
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
                let req_text = String::from_utf8_lossy(&raw).to_string();
                if let Ok(mut guard) = captured_bg.lock() {
                    guard.push(req_text.clone());
                }
                let (status, body) = if req_text.starts_with("POST /orders") {
                    ("201 Created", r#"{"ok":true,"createdId":77}"#)
                } else {
                    ("500 Internal Server Error", r#"{"error":"boom"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        }
    });

    let wf = parse_wf(json!({
        "name": "HTTP Test",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "PostOrder",
                "type": "n8n-nodes-base.httpRequest",
                "parameters": {
                    "method": "POST",
                    "url": format!("http://127.0.0.1:{port}/orders"),
                    "sendQuery": true,
                    "queryParameters": {"parameters": [{"name": "source", "value": "n8n-rs"}]},
                    "sendHeaders": true,
                    "headerParameters": {"parameters": [{"name": "X-Api-Key", "value": "secret-123"}]},
                    "sendBody": true,
                    "contentType": "json",
                    "bodyParameters": {"parameters": [{"name": "sku", "value": "={{ $json.sku }}"}]}
                }
            },
            {
                "id": "3",
                "name": "FailingCall",
                "type": "n8n-nodes-base.httpRequest",
                "continueOnFail": true,
                "parameters": {
                    "method": "GET",
                    "url": format!("http://127.0.0.1:{port}/fail")
                }
            }
        ],
        "connections": {
            "Start": {"main": [[{"node": "PostOrder", "type": "main", "index": 0}]]},
            "PostOrder": {"main": [[{"node": "FailingCall", "type": "main", "index": 0}]]}
        }
    }));

    let res =
        execute_workflow(&wf, vec![json!({"sku": "WIDGET-9"})]).unwrap_or_else(|e| panic!("{e}"));
    let _ = handle.join();

    assert_eq!(
        res.node_outputs["PostOrder"][0][0],
        json!({"ok": true, "createdId": 77})
    );
    assert_eq!(res.http_requests.len(), 2);
    assert_eq!(res.http_requests[0].method, "POST");
    assert_eq!(res.http_requests[0].status, Some(201));
    assert_eq!(res.http_requests[0].body, Some(json!({"sku": "WIDGET-9"})));
    assert_eq!(res.http_requests[1].status, Some(500));
    assert_eq!(res.errors.len(), 1);

    let reqs = captured.lock().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(reqs.len(), 2);
    assert!(reqs[0].contains("POST /orders?source=n8n-rs HTTP/1.1"));
    assert!(reqs[0].contains("X-Api-Key: secret-123"));
    assert!(reqs[0].contains("WIDGET-9"));
}

// ============================================================================
// 5. Additional Expression & Node Edge Cases (25+ total unit tests)
// ============================================================================

#[test]
fn expr_math_json_object_and_array_methods() {
    let item = json!({"nums": [10, 20, 30], "obj": {"a": 1, "b": 2}, "val": 3.456});
    let nodes = BTreeMap::new();
    let ctx = ExprContext::single(&item, &nodes);

    assert_eq!(
        eval_raw_expression("Math.round($json.val)", &ctx).ok(),
        Some(json!(3))
    );
    assert_eq!(
        eval_raw_expression("Math.max(1, 9, 4)", &ctx).ok(),
        Some(json!(9))
    );
    assert_eq!(
        eval_raw_expression("$json.nums.includes(20)", &ctx).ok(),
        Some(json!(true))
    );
    assert_eq!(
        eval_raw_expression("$json.nums.join('-')", &ctx).ok(),
        Some(json!("10-20-30"))
    );
    assert_eq!(
        eval_raw_expression("Object.keys($json.obj).length", &ctx).ok(),
        Some(json!(2))
    );
    assert_eq!(
        eval_raw_expression("$json.val.toFixed(2)", &ctx).ok(),
        Some(json!("3.46"))
    );
}

#[test]
fn expr_array_and_object_literals() {
    let item = json!({"x": 5});
    let nodes = BTreeMap::new();
    let ctx = ExprContext::single(&item, &nodes);

    assert_eq!(
        eval_raw_expression("[1, $json.x, $json.x * 2]", &ctx).ok(),
        Some(json!([1, 5, 10]))
    );
    assert_eq!(
        eval_raw_expression("{a: $json.x, \"b\": true}", &ctx).ok(),
        Some(json!({"a": 5, "b": true}))
    );
}

#[test]
fn node_merge_position_and_multiplex() {
    let wf = parse_wf(json!({
        "name": "Merge Pos & Multiplex",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Left", "type": "n8n-nodes-base.splitOut", "parameters": {"fieldToSplitOut": "l"}},
            {"id": "3", "name": "Right", "type": "n8n-nodes-base.splitOut", "parameters": {"fieldToSplitOut": "r"}},
            {"id": "4", "name": "ByPos", "type": "n8n-nodes-base.merge", "parameters": {"mode": "combine", "combineBy": "combineByPosition"}},
            {"id": "5", "name": "Cross", "type": "n8n-nodes-base.merge", "parameters": {"mode": "combine", "combineBy": "combineAll"}}
        ],
        "connections": {
            "Start": {"main": [[{"node": "Left", "type": "main", "index": 0}, {"node": "Right", "type": "main", "index": 0}]]},
            "Left": {"main": [[{"node": "ByPos", "type": "main", "index": 0}, {"node": "Cross", "type": "main", "index": 0}]]},
            "Right": {"main": [[{"node": "ByPos", "type": "main", "index": 1}, {"node": "Cross", "type": "main", "index": 1}]]}
        }
    }));

    let items = vec![json!({
        "l": [{"a": 1}, {"a": 2}],
        "r": [{"b": 10}, {"b": 20}]
    })];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.node_outputs["ByPos"][0],
        vec![json!({"a": 1, "b": 10}), json!({"a": 2, "b": 20})]
    );
    assert_eq!(res.node_outputs["Cross"][0].len(), 4);
}

#[test]
fn node_switch_expression_mode() {
    let wf = parse_wf(json!({
        "name": "Switch Expr",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Bucket", "type": "n8n-nodes-base.switch", "parameters": {"mode": "expression", "numberOutputs": 3, "output": "={{ $json.n % 3 }}"}}
        ],
        "connections": {"Start": {"main": [[{"node": "Bucket", "type": "main", "index": 0}]]}}
    }));
    let items = vec![
        json!({"n": 0}),
        json!({"n": 1}),
        json!({"n": 2}),
        json!({"n": 3}),
    ];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(res.node_outputs["Bucket"][0].len(), 2);
    assert_eq!(res.node_outputs["Bucket"][1].len(), 1);
    assert_eq!(res.node_outputs["Bucket"][2].len(), 1);
}

#[test]
fn node_aggregate_all_item_data_specified_fields() {
    let wf = parse_wf(json!({
        "name": "Agg All",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Pack",
                "type": "n8n-nodes-base.aggregate",
                "parameters": {
                    "aggregate": "aggregateAllItemData",
                    "destinationFieldName": "records",
                    "include": "specifiedFields",
                    "fieldsToInclude": "id, name"
                }
            }
        ],
        "connections": {"Start": {"main": [[{"node": "Pack", "type": "main", "index": 0}]]}}
    }));
    let items = vec![
        json!({"id": 1, "name": "A", "secret": "x"}),
        json!({"id": 2, "name": "B", "secret": "y"}),
    ];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.node_outputs["Pack"][0][0],
        json!({"records": [{"id": 1, "name": "A"}, {"id": 2, "name": "B"}]})
    );
}

#[test]
fn node_sort_multi_field_deterministic() {
    let wf = parse_wf(json!({
        "name": "MultiSort",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Sort",
                "type": "n8n-nodes-base.sort",
                "parameters": {
                    "sortFieldsUi": {
                        "sortField": [
                            {"fieldName": "group", "order": "ascending"},
                            {"fieldName": "score", "order": "descending"}
                        ]
                    }
                }
            }
        ],
        "connections": {"Start": {"main": [[{"node": "Sort", "type": "main", "index": 0}]]}}
    }));
    let items = vec![
        json!({"group": "b", "score": 10}),
        json!({"group": "a", "score": 5}),
        json!({"group": "a", "score": 20}),
        json!({"group": "b", "score": 30}),
    ];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.node_outputs["Sort"][0],
        vec![
            json!({"group": "a", "score": 20}),
            json!({"group": "a", "score": 5}),
            json!({"group": "b", "score": 30}),
            json!({"group": "b", "score": 10}),
        ]
    );
}

#[test]
fn node_remove_duplicates_all_fields_except() {
    let wf = parse_wf(json!({
        "name": "Dedup Except",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "Dedup",
                "type": "n8n-nodes-base.removeDuplicates",
                "parameters": {"compare": "allFieldsExcept", "fieldsToExclude": "ts"}
            }
        ],
        "connections": {"Start": {"main": [[{"node": "Dedup", "type": "main", "index": 0}]]}}
    }));
    let items = vec![
        json!({"id": 1, "ts": 100}),
        json!({"id": 1, "ts": 200}),
        json!({"id": 2, "ts": 300}),
    ];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(res.node_outputs["Dedup"][0].len(), 2);
    assert_eq!(res.node_outputs["Dedup"][1].len(), 1);
}

#[test]
fn node_split_out_primitive_array() {
    let wf = parse_wf(json!({
        "name": "Split Primitives",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {
                "id": "2",
                "name": "SplitTags",
                "type": "n8n-nodes-base.splitOut",
                "parameters": {"fieldToSplitOut": "tags", "include": "allOtherFields", "destinationFieldName": "tag"}
            }
        ],
        "connections": {"Start": {"main": [[{"node": "SplitTags", "type": "main", "index": 0}]]}}
    }));
    let items = vec![json!({"id": 1, "tags": ["rust", "n8n"]})];
    let res = execute_workflow(&wf, items).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.node_outputs["SplitTags"][0],
        vec![
            json!({"id": 1, "tag": "rust"}),
            json!({"id": 1, "tag": "n8n"})
        ]
    );
}

#[test]
fn execution_trace_is_deterministic_across_runs() {
    let wf = parse_wf(json!({
        "name": "Determinism",
        "nodes": [
            {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
            {"id": "2", "name": "Step", "type": "n8n-nodes-base.set", "parameters": {"values": {"b": 2, "a": 1}}}
        ],
        "connections": {"Start": {"main": [[{"node": "Step", "type": "main", "index": 0}]]}}
    }));
    let r1 = execute_workflow(&wf, vec![json!({"z": 9, "c": 3})]).unwrap_or_else(|e| panic!("{e}"));
    let r2 = execute_workflow(&wf, vec![json!({"z": 9, "c": 3})]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r1.node_outputs, r2.node_outputs);
    let s1 = serde_json::to_string(&r1.node_outputs).unwrap_or_default();
    let s2 = serde_json::to_string(&r2.node_outputs).unwrap_or_default();
    assert_eq!(s1, s2);
    assert_eq!(r1.trace.len(), 2);
}

#[test]
fn empty_workflow_returns_typed_error() {
    let wf = Workflow {
        id: None,
        name: "Empty".to_string(),
        active: false,
        nodes: Vec::new(),
        connections: BTreeMap::new(),
        pin_data: BTreeMap::new(),
        settings: WorkflowSettings::default(),
        static_data: None,
    };
    let err = execute_workflow(&wf, vec![]);
    assert!(matches!(err, Err(EngineError::InvalidWorkflow(_))));
}

// ============================================================================
// 6. Proptest Fuzzing (Never Panic, Never Infinite-Loop)
// ============================================================================

fn arb_node_type() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("n8n-nodes-base.set"),
        Just("n8n-nodes-base.if"),
        Just("n8n-nodes-base.switch"),
        Just("n8n-nodes-base.filter"),
        Just("n8n-nodes-base.sort"),
        Just("n8n-nodes-base.limit"),
        Just("n8n-nodes-base.removeDuplicates"),
        Just("n8n-nodes-base.splitOut"),
        Just("n8n-nodes-base.aggregate"),
        Just("n8n-nodes-base.splitInBatches"),
        Just("n8n-nodes-base.merge"),
        Just("n8n-nodes-base.noOp"),
    ]
}

proptest! {
    #[test]
    fn fuzz_arbitrary_expression_strings_never_panic(s in ".*") {
        let item = json!({"a": 1, "b": "hello", "nested": {"arr": [10, 20]}});
        let nodes = BTreeMap::new();
        let ctx = ExprContext::single(&item, &nodes);
        let _ = evaluate_string(&s, &ctx);
        let _ = evaluate_string(&format!("={{{{ {s} }}}}"), &ctx);
        let _ = eval_raw_expression(&s, &ctx);
    }

    #[test]
    fn fuzz_arbitrary_expressions_with_operators_never_panic(
        expr in prop::collection::vec(
            prop_oneof![
                Just("$json.a"),
                Just("$json.b"),
                Just("$itemIndex"),
                Just("$items.length"),
                Just(" + "),
                Just(" - "),
                Just(" * "),
                Just(" / "),
                Just(" % "),
                Just(" == "),
                Just(" === "),
                Just(" && "),
                Just(" || "),
                Just(" ? "),
                Just(" : "),
                Just("("),
                Just(")"),
                Just(".trim()"),
                Just(".length"),
                Just("0"),
                Just("'x'"),
                Just("!"),
            ],
            1..20
        )
    ) {
        let code = expr.join("");
        let item = json!({"a": 42, "b": " test "});
        let nodes = BTreeMap::new();
        let ctx = ExprContext::single(&item, &nodes);
        let _ = eval_raw_expression(&code, &ctx);
    }

    #[test]
    fn fuzz_arbitrary_workflow_graphs_never_panic_or_infinite_loop(
        node_types in prop::collection::vec(arb_node_type(), 1..8),
        edges in prop::collection::vec((0usize..9, 0usize..9, 0usize..3, 0usize..2), 0..20),
        disabled_mask in prop::collection::vec(any::<bool>(), 1..8),
    ) {
        let mut nodes = vec![WorkflowNode {
            id: "0".to_string(),
            name: "N0".to_string(),
            node_type: "n8n-nodes-base.manualTrigger".to_string(),
            type_version: Some(1.0),
            position: None,
            parameters: json!({}),
            disabled: false,
            continue_on_fail: false,
            on_error: None,
            retry_on_fail: false,
            max_tries: None,
            wait_between_tries: None,
            notes: None,
            credentials: None,
        }];
        for (i, nt) in node_types.iter().enumerate() {
            let idx = i + 1;
            nodes.push(WorkflowNode {
                id: idx.to_string(),
                name: format!("N{idx}"),
                node_type: (*nt).to_string(),
                type_version: Some(1.0),
                position: None,
                parameters: json!({"batchSize": 2, "maxItems": 3}),
                disabled: disabled_mask.get(i).copied().unwrap_or(false),
                continue_on_fail: true,
                on_error: None,
                retry_on_fail: false,
                max_tries: None,
                wait_between_tries: None,
                notes: None,
                credentials: None,
            });
        }
        let n = nodes.len();
        let mut connections: BTreeMap<String, NodeConnections> = BTreeMap::new();
        for (from, to, branch, input_idx) in edges {
            let src = format!("N{}", from % n);
            let dst = format!("N{}", to % n);
            let entry = connections.entry(src).or_default();
            while entry.main.len() <= branch {
                entry.main.push(Some(Vec::new()));
            }
            if let Some(Some(vec_targets)) = entry.main.get_mut(branch) {
                vec_targets.push(ConnectionTarget {
                    node: dst,
                    conn_type: "main".to_string(),
                    index: input_idx,
                });
            }
        }
        let wf = Workflow {
            id: None,
            name: "Fuzz".to_string(),
            active: false,
            nodes,
            connections,
            pin_data: BTreeMap::new(),
            settings: WorkflowSettings::default(),
            static_data: None,
        };
        let opts = ExecutionOptions {
            max_steps: 200,
            max_node_runs: 30,
            max_items: 2_000,
            max_value_nodes: 20_000,
            ..ExecutionOptions::default()
        };
        let _ = validate_workflow(&wf);
        let _ = execute_workflow_with_options(
            &wf,
            vec![json!({"a": 1, "tags": [1, 2]}), json!({"a": 2, "tags": [3]})],
            &opts,
        );
    }
}
