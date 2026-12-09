# Parity Scoreboard — n8n-rs

Upstream target: `n8n-io/n8n (TypeScript/Node.js)`

**Recorded Corpus Score:** `46/46` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_set_and_if_branching` | branching | PASS | 637 | 3 node run(s), exact output match |
| `02_merge_and_aggregate` | merge | PASS | 279 | 4 node run(s), exact output match |
| `03_if_v2_and_or_regex` | branching | PASS | 4690 | 3 node run(s), exact output match |
| `04_switch_multi_output_fallback` | branching | PASS | 326 | 6 node run(s), exact output match |
| `05_complex_expressions` | expressions | PASS | 638 | 2 node run(s), exact output match |
| `06_set_v3_and_legacy_keep_only` | transform | PASS | 198 | 3 node run(s), exact output match |
| `07_merge_combine_by_field` | merge | PASS | 410 | 5 node run(s), exact output match |
| `08_merge_choose_branch` | merge | PASS | 249 | 5 node run(s), exact output match |
| `09_etl_split_filter_sort_limit_aggregate` | etl | PASS | 824 | 6 node run(s), exact output match |
| `10_remove_duplicates` | etl | PASS | 161 | 2 node run(s), exact output match |
| `11_split_in_batches_loop` | loop | PASS | 506 | 9 node run(s), exact output match |
| `12_disabled_node_passthrough` | workflow-meta | PASS | 113 | 3 node run(s), exact output match |
| `13_pin_data_override` | workflow-meta | PASS | 135 | 2 node run(s), exact output match |
| `14_continue_on_fail_and_error_output` | error-handling | PASS | 173 | 5 nodes, 2 error(s) routed |
| `15_webhook_and_noop` | triggers | PASS | 204 | 4 node run(s), exact output match |
| `16_http_request_mock_server` | http-io | PASS | 1408 | 4 nodes, 3 HTTP req(s) verified |
| `17_code_node_all_items` | code-sandbox | PASS | 1308 | 2 node run(s), exact output match |
| `18_code_node_each_item` | code-sandbox | PASS | 443 | 2 node run(s), exact output match |
| `19_code_node_sandbox_timeout` | code-sandbox | PASS | 456 | 3 nodes, 1 error(s) routed |
| `20_schedule_trigger_cron` | triggers | PASS | 381 | 2 node run(s), exact output match |
| `21_respond_to_webhook` | http-io | PASS | 305 | 3 nodes, webhook response verified |
| `22_execute_workflow_subworkflow` | subworkflow | PASS | 313 | 3 node run(s), exact output match |
| `23_execute_workflow_cycle_guard` | subworkflow | PASS | 190 | guard/error matched expected 'sub-workflow recursion depth limit (3) exceeded' |
| `24_datetime_operations` | datetime | PASS | 275 | 5 node run(s), exact output match |
| `25_crypto_hmac_webhook_sig` | crypto | PASS | 699 | 6 node run(s), exact output match |
| `26_html_extraction` | parsing | PASS | 341 | 3 node run(s), exact output match |
| `27_xml_roundtrip` | parsing | PASS | 345 | 3 node run(s), exact output match |
| `28_csv_extract_and_build` | parsing | PASS | 484 | 4 node run(s), exact output match |
| `29_compare_datasets_4way` | merge | PASS | 700 | 8 node run(s), exact output match |
| `30_encrypted_credentials_http_mock` | security | PASS | 2102 | 3 nodes, 2 HTTP req(s) verified |
| `31_live_webhook_server_roundtrip` | server | PASS | 3333 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `32_wait_node_pipeline` | flow | PASS | 1371 | 3 node run(s), exact output match |
| `33_sql_parameterized_etl` | sql | PASS | 1129 | 4 node run(s), exact output match |
| `34_binary_gzip_compression_roundtrip` | binary | PASS | 504 | 5 node run(s), exact output match |
| `35_binary_zip_archive_roundtrip` | binary | PASS | 408 | 5 node run(s), exact output match |
| `36_summarize_groupby_aggregations` | etl | PASS | 420 | 2 node run(s), exact output match |
| `37_rename_keys_item_lists_edit_fields` | transform | PASS | 1127 | 6 node run(s), exact output match |
| `38_expression_helpers_luxon_env_vars` | expressions | PASS | 816 | 3 node run(s), exact output match |
| `39_error_trigger_workflow_routing` | error-handling | PASS | 732 | 2 nodes, 1 error(s) routed |
| `40_email_send_mock_sink_and_markdown_newsletter` | messaging | PASS | 24540 | 5 node run(s), exact output match |
| `41_jwt_hs256_sign_verify_auth` | security | PASS | 719 | 4 nodes, 1 error(s) routed |
| `42_http_request_retry_503_backoff` | http-io | PASS | 46279 | 2 nodes, 3 HTTP req(s) verified |
| `43_webhook_hmac_sha256_auth` | security | PASS | 5709 | 6 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `44_cron_scheduler_deterministic_tick` | scheduler | PASS | 3273 | 4 deterministic cron tick(s) (3 live + dry-run verified) |
| `45_ecommerce_order_sync_10_node_saas` | saas-e2e | PASS | 17080 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `46_postgres_url_and_named_bindings` | sql | PASS | 1279 | 4 node run(s), exact output match |
