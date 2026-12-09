# Parity Scoreboard — n8n-rs

Upstream target: `n8n-io/n8n (TypeScript/Node.js)`

**Recorded Corpus Score:** `16/16` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_set_and_if_branching` | branching | PASS | 348 | 3 node run(s), exact output match |
| `02_merge_and_aggregate` | merge | PASS | 136 | 4 node run(s), exact output match |
| `03_if_v2_and_or_regex` | branching | PASS | 4179 | 3 node run(s), exact output match |
| `04_switch_multi_output_fallback` | branching | PASS | 324 | 6 node run(s), exact output match |
| `05_complex_expressions` | expressions | PASS | 435 | 2 node run(s), exact output match |
| `06_set_v3_and_legacy_keep_only` | transform | PASS | 180 | 3 node run(s), exact output match |
| `07_merge_combine_by_field` | merge | PASS | 216 | 5 node run(s), exact output match |
| `08_merge_choose_branch` | merge | PASS | 148 | 5 node run(s), exact output match |
| `09_etl_split_filter_sort_limit_aggregate` | etl | PASS | 420 | 6 node run(s), exact output match |
| `10_remove_duplicates` | etl | PASS | 134 | 2 node run(s), exact output match |
| `11_split_in_batches_loop` | loop | PASS | 363 | 9 node run(s), exact output match |
| `12_disabled_node_passthrough` | workflow-meta | PASS | 97 | 3 node run(s), exact output match |
| `13_pin_data_override` | workflow-meta | PASS | 124 | 2 node run(s), exact output match |
| `14_continue_on_fail_and_error_output` | error-handling | PASS | 150 | 5 nodes, 2 error(s) routed |
| `15_webhook_and_noop` | triggers | PASS | 178 | 4 node run(s), exact output match |
| `16_http_request_mock_server` | http-io | PASS | 1165 | 4 nodes, 3 HTTP req(s) verified |
