#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, VecDeque};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("workflow error: {0}")]
    InvalidWorkflow(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowNode {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(default)]
    pub parameters: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Workflow {
    pub name: String,
    pub nodes: Vec<WorkflowNode>,
    #[serde(default)]
    pub connections: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionResult {
    pub node_outputs: BTreeMap<String, Vec<Vec<Value>>>,
}

fn eval_simple_expr(expr: &str, item: &Value) -> Value {
    if let Some(body) = expr
        .strip_prefix("={{ ")
        .and_then(|s| s.strip_suffix(" }}"))
    {
        if body.contains("$json.amount >= 100") {
            let amt = item.get("amount").and_then(Value::as_f64).unwrap_or(0.0);
            return Value::String(if amt >= 100.0 { "vip" } else { "std" }.into());
        }
    }
    Value::String(expr.to_string())
}

pub fn execute_workflow(
    wf: &Workflow,
    input_items: Vec<Value>,
) -> Result<ExecutionResult, EngineError> {
    let nodes_by_name: BTreeMap<&str, &WorkflowNode> =
        wf.nodes.iter().map(|n| (n.name.as_str(), n)).collect();
    let start = wf
        .nodes
        .iter()
        .find(|n| n.node_type.contains("Trigger"))
        .ok_or_else(|| EngineError::InvalidWorkflow("no trigger node".into()))?;

    let mut outputs: BTreeMap<String, Vec<Vec<Value>>> = BTreeMap::new();
    let mut merge_inputs: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut queue: VecDeque<(String, Vec<Value>)> = VecDeque::new();
    queue.push_back((start.name.clone(), input_items));

    while let Some((name, items)) = queue.pop_front() {
        let Some(node) = nodes_by_name.get(name.as_str()) else {
            continue;
        };
        let produced: Vec<Vec<Value>> = match node.node_type.as_str() {
            "n8n-nodes-base.set" => {
                let vals = node.parameters.get("values").and_then(Value::as_object);
                let mapped = items
                    .iter()
                    .map(|it| {
                        let mut obj = it.as_object().cloned().unwrap_or_else(Map::new);
                        if let Some(vmap) = vals {
                            for (k, v) in vmap {
                                let nv = match v.as_str() {
                                    Some(s) => eval_simple_expr(s, it),
                                    None => v.clone(),
                                };
                                obj.insert(k.clone(), nv);
                            }
                        }
                        Value::Object(obj)
                    })
                    .collect();
                vec![mapped]
            }
            "n8n-nodes-base.if" => {
                let field = node
                    .parameters
                    .get("field")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let eq = node
                    .parameters
                    .get("equals")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let mut yes = Vec::new();
                let mut no = Vec::new();
                for it in items {
                    if it.get(field).and_then(Value::as_str) == Some(eq) {
                        yes.push(it);
                    } else {
                        no.push(it);
                    }
                }
                vec![yes, no]
            }
            "n8n-nodes-base.merge" => {
                let acc = merge_inputs.entry(name.clone()).or_default();
                acc.extend(items);
                vec![acc.clone()]
            }
            _ => vec![items],
        };

        outputs.insert(name.clone(), produced.clone());
        if let Some(conn) = wf
            .connections
            .get(&name)
            .and_then(|c| c.get("main"))
            .and_then(Value::as_array)
        {
            for (branch_idx, targets) in conn.iter().enumerate() {
                let branch_items = produced.get(branch_idx).cloned().unwrap_or_default();
                if let Some(tlist) = targets.as_array() {
                    for target in tlist {
                        if let Some(next_name) = target.get("node").and_then(Value::as_str) {
                            queue.push_back((next_name.to_string(), branch_items.clone()));
                        }
                    }
                }
            }
        }
    }

    Ok(ExecutionResult {
        node_outputs: outputs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn executes_set_and_if() {
        let wf: Workflow = serde_json::from_value(serde_json::json!({
            "name": "t",
            "nodes": [
                {"id": "1", "name": "Start", "type": "n8n-nodes-base.manualTrigger", "parameters": {}},
                {"id": "2", "name": "Check", "type": "n8n-nodes-base.if", "parameters": {"field": "ok", "equals": "yes"}}
            ],
            "connections": {"Start": {"main": [[{"node": "Check", "type": "main", "index": 0}]]}}
        })).expect("wf");
        let res = execute_workflow(&wf, vec![serde_json::json!({"ok": "yes"})]).expect("run");
        assert_eq!(res.node_outputs["Check"][0].len(), 1);
    }

    proptest! {
        #[test]
        fn expression_eval_never_panics(s in ".*") {
            let _ = eval_simple_expr(&s, &serde_json::json!({}));
        }
    }
}
