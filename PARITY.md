# Parity Scoreboard — n8n-rs

Upstream target: `n8n-io/n8n (TypeScript/Node.js)`

**Recorded Corpus Score:** `61/61` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_set_and_if_branching` | branching | PASS | 604 | 3 node run(s), exact output match |
| `02_merge_and_aggregate` | merge | PASS | 167 | 4 node run(s), exact output match |
| `03_if_v2_and_or_regex` | branching | PASS | 5410 | 3 node run(s), exact output match |
| `04_switch_multi_output_fallback` | branching | PASS | 623 | 6 node run(s), exact output match |
| `05_complex_expressions` | expressions | PASS | 812 | 2 node run(s), exact output match |
| `06_set_v3_and_legacy_keep_only` | transform | PASS | 212 | 3 node run(s), exact output match |
| `07_merge_combine_by_field` | merge | PASS | 264 | 5 node run(s), exact output match |
| `08_merge_choose_branch` | merge | PASS | 171 | 5 node run(s), exact output match |
| `09_etl_split_filter_sort_limit_aggregate` | etl | PASS | 508 | 6 node run(s), exact output match |
| `10_remove_duplicates` | etl | PASS | 154 | 2 node run(s), exact output match |
| `11_split_in_batches_loop` | loop | PASS | 411 | 9 node run(s), exact output match |
| `12_disabled_node_passthrough` | workflow-meta | PASS | 117 | 3 node run(s), exact output match |
| `13_pin_data_override` | workflow-meta | PASS | 136 | 2 node run(s), exact output match |
| `14_continue_on_fail_and_error_output` | error-handling | PASS | 257 | 5 nodes, 2 error(s) routed |
| `15_webhook_and_noop` | triggers | PASS | 260 | 4 node run(s), exact output match |
| `16_http_request_mock_server` | http-io | PASS | 1181 | 4 nodes, 3 HTTP req(s) verified |
| `17_code_node_all_items` | code-sandbox | PASS | 1419 | 2 node run(s), exact output match |
| `18_code_node_each_item` | code-sandbox | PASS | 561 | 2 node run(s), exact output match |
| `19_code_node_sandbox_timeout` | code-sandbox | PASS | 303 | 3 nodes, 1 error(s) routed |
| `20_schedule_trigger_cron` | triggers | PASS | 569 | 2 node run(s), exact output match |
| `21_respond_to_webhook` | http-io | PASS | 351 | 3 nodes, webhook response verified |
| `22_execute_workflow_subworkflow` | subworkflow | PASS | 307 | 3 node run(s), exact output match |
| `23_execute_workflow_cycle_guard` | subworkflow | PASS | 222 | guard/error matched expected 'sub-workflow recursion depth limit (3) exceeded' |
| `24_datetime_operations` | datetime | PASS | 308 | 5 node run(s), exact output match |
| `25_crypto_hmac_webhook_sig` | crypto | PASS | 739 | 6 node run(s), exact output match |
| `26_html_extraction` | parsing | PASS | 348 | 3 node run(s), exact output match |
| `27_xml_roundtrip` | parsing | PASS | 327 | 3 node run(s), exact output match |
| `28_csv_extract_and_build` | parsing | PASS | 257 | 4 node run(s), exact output match |
| `29_compare_datasets_4way` | merge | PASS | 331 | 8 node run(s), exact output match |
| `30_encrypted_credentials_http_mock` | security | PASS | 2317 | 3 nodes, 2 HTTP req(s) verified |
| `31_live_webhook_server_roundtrip` | server | PASS | 3739 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `32_wait_node_pipeline` | flow | PASS | 1256 | 3 node run(s), exact output match |
| `33_sql_parameterized_etl` | sql | PASS | 1201 | 4 node run(s), exact output match |
| `34_binary_gzip_compression_roundtrip` | binary | PASS | 791 | 5 node run(s), exact output match |
| `35_binary_zip_archive_roundtrip` | binary | PASS | 619 | 5 node run(s), exact output match |
| `36_summarize_groupby_aggregations` | etl | PASS | 485 | 2 node run(s), exact output match |
| `37_rename_keys_item_lists_edit_fields` | transform | PASS | 739 | 6 node run(s), exact output match |
| `38_expression_helpers_luxon_env_vars` | expressions | PASS | 530 | 3 node run(s), exact output match |
| `39_error_trigger_workflow_routing` | error-handling | PASS | 420 | 2 nodes, 1 error(s) routed |
| `40_email_send_mock_sink_and_markdown_newsletter` | messaging | PASS | 21044 | 5 node run(s), exact output match |
| `41_jwt_hs256_sign_verify_auth` | security | PASS | 576 | 4 nodes, 1 error(s) routed |
| `42_http_request_retry_503_backoff` | http-io | PASS | 46305 | 2 nodes, 3 HTTP req(s) verified |
| `43_webhook_hmac_sha256_auth` | security | PASS | 7220 | 6 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `44_cron_scheduler_deterministic_tick` | scheduler | PASS | 5669 | 4 deterministic cron tick(s) (3 live + dry-run verified) |
| `45_ecommerce_order_sync_10_node_saas` | saas-e2e | PASS | 18490 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `46_postgres_url_and_named_bindings` | sql | PASS | 1431 | 4 node run(s), exact output match |
| `47_execute_workflow_ab_cycle_rejection` | subworkflow | PASS | 221 | guard/error matched expected 'sub-workflow cycle detected at node 'CallBackToA': wf-a -> wf-b -> wf-a' |
| `48_execute_workflow_each_item_context` | subworkflow | PASS | 754 | 3 node run(s), exact output match |
| `49_compare_datasets_fuzzy_and_mix` | merge | PASS | 952 | 4 node run(s), exact output match |
| `50_html_css_scraping_advanced` | parsing | PASS | 727 | 2 node run(s), exact output match |
| `51_graphql_query_and_mutation` | http-io | PASS | 4047 | 3 nodes, 2 HTTP req(s) verified |
| `52_wait_resume_webhook_token` | server | PASS | 5067 | 2 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `53_ssrf_blocklist_private_and_metadata` | security | PASS | 770 | 3 nodes, 8 HTTP req(s) verified |
| `54_ssrf_redirect_to_metadata_blocked` | security | PASS | 608 | guard/error matched expected 'SSRF blocked request to 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'' |
| `55_http_response_byte_cap_guard` | security | PASS | 452 | guard/error matched expected 'http response exceeded maximum allowed size (512 bytes)' |
| `56_code_node_array_object_helpers` | code-sandbox | PASS | 5557 | 2 node run(s), exact output match |
| `57_code_node_prototype_pollution_immune` | security | PASS | 714 | 2 node run(s), exact output match |
| `58_code_node_oom_and_regex_dos_defense` | security | PASS | 13410 | 4 nodes, 2 error(s) routed |
| `59_credential_key_rotation_and_zero_leak` | security | PASS | 4786 | 3 nodes, 1 HTTP req(s) verified |
| `60_execution_queue_concurrency_and_retry` | queue | PASS | 7392 | 4 concurrent jobs + failed-node retry ('GateStep') verified |
| `61_postgres_crud_returning_and_tx_rollback` | sql | PASS | 1993 | 6 nodes, 1 error(s) routed |
