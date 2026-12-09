# Parity Scoreboard — n8n-rs

Upstream target: `n8n-io/n8n (TypeScript/Node.js)`

**Recorded Corpus Score:** `32/32` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_set_and_if_branching` | branching | PASS | 532 | 3 node run(s), exact output match |
| `02_merge_and_aggregate` | merge | PASS | 159 | 4 node run(s), exact output match |
| `03_if_v2_and_or_regex` | branching | PASS | 4572 | 3 node run(s), exact output match |
| `04_switch_multi_output_fallback` | branching | PASS | 342 | 6 node run(s), exact output match |
| `05_complex_expressions` | expressions | PASS | 452 | 2 node run(s), exact output match |
| `06_set_v3_and_legacy_keep_only` | transform | PASS | 216 | 3 node run(s), exact output match |
| `07_merge_combine_by_field` | merge | PASS | 229 | 5 node run(s), exact output match |
| `08_merge_choose_branch` | merge | PASS | 159 | 5 node run(s), exact output match |
| `09_etl_split_filter_sort_limit_aggregate` | etl | PASS | 458 | 6 node run(s), exact output match |
| `10_remove_duplicates` | etl | PASS | 153 | 2 node run(s), exact output match |
| `11_split_in_batches_loop` | loop | PASS | 387 | 9 node run(s), exact output match |
| `12_disabled_node_passthrough` | workflow-meta | PASS | 127 | 3 node run(s), exact output match |
| `13_pin_data_override` | workflow-meta | PASS | 127 | 2 node run(s), exact output match |
| `14_continue_on_fail_and_error_output` | error-handling | PASS | 199 | 5 nodes, 2 error(s) routed |
| `15_webhook_and_noop` | triggers | PASS | 266 | 4 node run(s), exact output match |
| `16_http_request_mock_server` | http-io | PASS | 1072 | 4 nodes, 3 HTTP req(s) verified |
| `17_code_node_all_items` | code-sandbox | PASS | 1281 | 2 node run(s), exact output match |
| `18_code_node_each_item` | code-sandbox | PASS | 473 | 2 node run(s), exact output match |
| `19_code_node_sandbox_timeout` | code-sandbox | PASS | 295 | 3 nodes, 1 error(s) routed |
| `20_schedule_trigger_cron` | triggers | PASS | 366 | 2 node run(s), exact output match |
| `21_respond_to_webhook` | http-io | PASS | 206 | 3 nodes, webhook response verified |
| `22_execute_workflow_subworkflow` | subworkflow | PASS | 327 | 3 node run(s), exact output match |
| `23_execute_workflow_cycle_guard` | subworkflow | PASS | 176 | guard/error matched expected 'sub-workflow recursion depth limit (3) exceeded' |
| `24_datetime_operations` | datetime | PASS | 262 | 5 node run(s), exact output match |
| `25_crypto_hmac_webhook_sig` | crypto | PASS | 473 | 6 node run(s), exact output match |
| `26_html_extraction` | parsing | PASS | 263 | 3 node run(s), exact output match |
| `27_xml_roundtrip` | parsing | PASS | 164 | 3 node run(s), exact output match |
| `28_csv_extract_and_build` | parsing | PASS | 235 | 4 node run(s), exact output match |
| `29_compare_datasets_4way` | merge | PASS | 329 | 8 node run(s), exact output match |
| `30_encrypted_credentials_http_mock` | security | PASS | 1840 | 3 nodes, 2 HTTP req(s) verified |
| `31_live_webhook_server_roundtrip` | server | PASS | 3076 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `32_wait_node_pipeline` | flow | PASS | 1237 | 3 node run(s), exact output match |
