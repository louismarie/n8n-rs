# Parity Scoreboard — n8n-rs

Upstream target: `n8n-io/n8n (TypeScript/Node.js)`

**Recorded Corpus Score:** `122/122` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_set_and_if_branching` | branching | PASS | 677 | 3 node run(s), exact output match |
| `02_merge_and_aggregate` | merge | PASS | 169 | 4 node run(s), exact output match |
| `03_if_v2_and_or_regex` | branching | PASS | 3961 | 3 node run(s), exact output match |
| `04_switch_multi_output_fallback` | branching | PASS | 326 | 6 node run(s), exact output match |
| `05_complex_expressions` | expressions | PASS | 482 | 2 node run(s), exact output match |
| `06_set_v3_and_legacy_keep_only` | transform | PASS | 213 | 3 node run(s), exact output match |
| `07_merge_combine_by_field` | merge | PASS | 240 | 5 node run(s), exact output match |
| `08_merge_choose_branch` | merge | PASS | 171 | 5 node run(s), exact output match |
| `09_etl_split_filter_sort_limit_aggregate` | etl | PASS | 457 | 6 node run(s), exact output match |
| `10_remove_duplicates` | etl | PASS | 155 | 2 node run(s), exact output match |
| `11_split_in_batches_loop` | loop | PASS | 413 | 9 node run(s), exact output match |
| `12_disabled_node_passthrough` | workflow-meta | PASS | 117 | 3 node run(s), exact output match |
| `13_pin_data_override` | workflow-meta | PASS | 138 | 2 node run(s), exact output match |
| `14_continue_on_fail_and_error_output` | error-handling | PASS | 192 | 5 nodes, 2 error(s) routed |
| `15_webhook_and_noop` | triggers | PASS | 204 | 4 node run(s), exact output match |
| `16_http_request_mock_server` | http-io | PASS | 1199 | 4 nodes, 3 HTTP req(s) verified |
| `17_code_node_all_items` | code-sandbox | PASS | 1076 | 2 node run(s), exact output match |
| `18_code_node_each_item` | code-sandbox | PASS | 439 | 2 node run(s), exact output match |
| `19_code_node_sandbox_timeout` | code-sandbox | PASS | 312 | 3 nodes, 1 error(s) routed |
| `20_schedule_trigger_cron` | triggers | PASS | 406 | 2 node run(s), exact output match |
| `21_respond_to_webhook` | http-io | PASS | 222 | 3 nodes, webhook response verified |
| `22_execute_workflow_subworkflow` | subworkflow | PASS | 297 | 3 node run(s), exact output match |
| `23_execute_workflow_cycle_guard` | subworkflow | PASS | 209 | guard/error matched expected 'sub-workflow recursion depth limit (3) exceeded' |
| `24_datetime_operations` | datetime | PASS | 296 | 5 node run(s), exact output match |
| `25_crypto_hmac_webhook_sig` | crypto | PASS | 498 | 6 node run(s), exact output match |
| `26_html_extraction` | parsing | PASS | 276 | 3 node run(s), exact output match |
| `27_xml_roundtrip` | parsing | PASS | 177 | 3 node run(s), exact output match |
| `28_csv_extract_and_build` | parsing | PASS | 256 | 4 node run(s), exact output match |
| `29_compare_datasets_4way` | merge | PASS | 375 | 8 node run(s), exact output match |
| `30_encrypted_credentials_http_mock` | security | PASS | 2114 | 3 nodes, 2 HTTP req(s) verified |
| `31_live_webhook_server_roundtrip` | server | PASS | 3609 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `32_wait_node_pipeline` | flow | PASS | 1242 | 3 node run(s), exact output match |
| `33_sql_parameterized_etl` | sql | PASS | 807 | 4 node run(s), exact output match |
| `34_binary_gzip_compression_roundtrip` | binary | PASS | 519 | 5 node run(s), exact output match |
| `35_binary_zip_archive_roundtrip` | binary | PASS | 419 | 5 node run(s), exact output match |
| `36_summarize_groupby_aggregations` | etl | PASS | 253 | 2 node run(s), exact output match |
| `37_rename_keys_item_lists_edit_fields` | transform | PASS | 709 | 6 node run(s), exact output match |
| `38_expression_helpers_luxon_env_vars` | expressions | PASS | 428 | 3 node run(s), exact output match |
| `39_error_trigger_workflow_routing` | error-handling | PASS | 402 | 2 nodes, 1 error(s) routed |
| `40_email_send_mock_sink_and_markdown_newsletter` | messaging | PASS | 19473 | 5 node run(s), exact output match |
| `41_jwt_hs256_sign_verify_auth` | security | PASS | 660 | 4 nodes, 1 error(s) routed |
| `42_http_request_retry_503_backoff` | http-io | PASS | 46279 | 2 nodes, 3 HTTP req(s) verified |
| `43_webhook_hmac_sha256_auth` | security | PASS | 6639 | 6 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `44_cron_scheduler_deterministic_tick` | scheduler | PASS | 3414 | 4 deterministic cron tick(s) (3 live + dry-run verified) |
| `45_ecommerce_order_sync_10_node_saas` | saas-e2e | PASS | 16877 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `46_postgres_url_and_named_bindings` | sql | PASS | 1011 | 4 node run(s), exact output match |
| `47_execute_workflow_ab_cycle_rejection` | subworkflow | PASS | 153 | guard/error matched expected 'sub-workflow cycle detected at node 'CallBackToA': wf-a -> wf-b -> wf-a' |
| `48_execute_workflow_each_item_context` | subworkflow | PASS | 376 | 3 node run(s), exact output match |
| `49_compare_datasets_fuzzy_and_mix` | merge | PASS | 445 | 4 node run(s), exact output match |
| `50_html_css_scraping_advanced` | parsing | PASS | 350 | 2 node run(s), exact output match |
| `51_graphql_query_and_mutation` | http-io | PASS | 2504 | 3 nodes, 2 HTTP req(s) verified |
| `52_wait_resume_webhook_token` | server | PASS | 4012 | 2 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `53_ssrf_blocklist_private_and_metadata` | security | PASS | 383 | 3 nodes, 8 HTTP req(s) verified |
| `54_ssrf_redirect_to_metadata_blocked` | security | PASS | 432 | guard/error matched expected 'SSRF blocked request to 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'' |
| `55_http_response_byte_cap_guard` | security | PASS | 429 | guard/error matched expected 'http response exceeded maximum allowed size (512 bytes)' |
| `56_code_node_array_object_helpers` | code-sandbox | PASS | 2710 | 2 node run(s), exact output match |
| `57_code_node_prototype_pollution_immune` | security | PASS | 310 | 2 node run(s), exact output match |
| `58_code_node_oom_and_regex_dos_defense` | security | PASS | 8234 | 4 nodes, 2 error(s) routed |
| `59_credential_key_rotation_and_zero_leak` | security | PASS | 2944 | 3 nodes, 1 HTTP req(s) verified |
| `60_execution_queue_concurrency_and_retry` | queue | PASS | 4452 | 4 concurrent jobs + failed-node retry ('GateStep') verified |
| `61_postgres_crud_returning_and_tx_rollback` | sql | PASS | 1210 | 6 nodes, 1 error(s) routed |
| `62_ai_agent_multi_turn_tool_calling` | ai-agent | PASS | 4142 | 3 nodes, 4 HTTP req(s) verified |
| `63_ai_agent_max_iterations_loop_guard` | ai-agent | PASS | 1336 | 3 nodes, 3 HTTP req(s) verified |
| `64_ai_agent_subworkflow_tool_and_templates` | ai-agent | PASS | 1098 | 2 nodes, 2 HTTP req(s) verified |
| `65_rag_text_splitter_recursive_chunks` | ai-rag | PASS | 349 | 3 node run(s), exact output match |
| `66_rag_embeddings_and_vector_store_topk` | ai-rag | PASS | 1047 | 6 node run(s), exact output match |
| `67_rag_end_to_end_openai_grounded_answer` | ai-rag | PASS | 1643 | 7 nodes, 4 HTTP req(s) verified |
| `68_ai_agent_vector_store_tool_rag` | ai-rag | PASS | 1409 | 5 nodes, 2 HTTP req(s) verified |
| `69_webhook_multipart_binary_upload` | server | PASS | 3515 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `70_webhook_multipart_413_size_cap` | security | PASS | 3021 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `71_http_request_multipart_binary_upload` | http-io | PASS | 578 | 3 nodes, 1 HTTP req(s) verified |
| `72_observability_healthz_readyz_prometheus_metrics` | observability | PASS | 15096 | 6 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `73_postgres_batch_upsert_and_join_etl` | sql | PASS | 988 | 3 node run(s), exact output match |
| `74_postgres_error_trigger_dead_letter_routing` | error-handling | PASS | 1086 | 2 nodes, 1 error(s) routed |
| `75_complex_compare_merge_subworkflow_fanout` | saas-e2e | PASS | 634 | 10 node run(s), exact output match |
| `76_ai_embeddings_ssrf_and_credential_zero_leak` | security | PASS | 1941 | 3 nodes, 1 HTTP req(s) verified |
| `77_jmespath_filter_projection_pipe_sort` | expressions | PASS | 316 | 2 node run(s), exact output match |
| `78_jmespath_flatten_builtins_multiselect` | expressions | PASS | 384 | 2 node run(s), exact output match |
| `79_expr_input_all_first_last_item_json` | expressions | PASS | 577 | 2 node run(s), exact output match |
| `80_expr_cross_node_refs_and_item_index` | expressions | PASS | 457 | 3 node run(s), exact output match |
| `81_expr_run_index_execution_and_workflow_meta` | expressions | PASS | 458 | 8 node run(s), exact output match |
| `82_aws_s3_sigv4_canonical_signing_vector` | integrations-s3 | PASS | 1752 | 3 nodes, 2 HTTP req(s) verified |
| `83_aws_s3_crud_put_list_head_delete` | integrations-s3 | PASS | 4173 | 7 nodes, 5 HTTP req(s) verified |
| `84_aws_s3_binary_payload_roundtrip` | integrations-s3 | PASS | 2161 | 5 nodes, 2 HTTP req(s) verified |
| `85_aws_s3_ssrf_and_credential_zero_leak` | security | PASS | 1753 | guard/error matched expected 'SSRF blocked' |
| `86_stripe_customers_and_charges_form_encoded` | integrations-stripe | PASS | 924 | 3 nodes, 2 HTTP req(s) verified |
| `87_stripe_payment_intents_and_invoices` | integrations-stripe | PASS | 1754 | 5 nodes, 4 HTTP req(s) verified |
| `88_stripe_webhook_replay_window_accept_and_reject` | integrations-stripe | PASS | 631 | 2 nodes, 2 error(s) routed |
| `89_stripe_live_webhook_server_replay_guard` | server | PASS | 4733 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `90_github_issues_and_comments_live_mock` | integrations-github | PASS | 2086 | 4 nodes, 3 HTTP req(s) verified |
| `91_github_pull_requests_and_releases_live_mock` | integrations-github | PASS | 1519 | 4 nodes, 3 HTTP req(s) verified |
| `92_github_webhook_x_hub_signature_256` | integrations-github | PASS | 481 | 2 nodes, 1 error(s) routed |
| `93_slack_post_update_and_reactions_live_mock` | integrations-slack | PASS | 1809 | 5 nodes, 4 HTTP req(s) verified |
| `94_slack_block_kit_json_builder` | integrations-slack | PASS | 837 | 2 nodes, 1 HTTP req(s) verified |
| `95_redis_resp2_kv_set_ex_get_incr_del` | integrations-redis | PASS | 1497 | 7 node run(s), exact output match |
| `96_redis_resp3_hash_list_and_pubsub` | integrations-redis | PASS | 1564 | 6 node run(s), exact output match |
| `97_redis_auth_and_error_routing` | integrations-redis | PASS | 3296 | 3 nodes, 1 error(s) routed |
| `98_jmespath_cross_node_aggregation_pipeline` | expressions | PASS | 678 | 3 node run(s), exact output match |
| `99_github_slack_s3_incident_automation` | saas-e2e | PASS | 2698 | 5 nodes, 3 HTTP req(s) verified |
| `100_e2e_stripe_pg_redis_s3_ai_slack_pipeline` | saas-e2e | PASS | 7474 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `101_integrations_ssrf_and_encrypted_cred_zero_leak` | security | PASS | 2501 | guard/error matched expected 'SSRF blocked' |
| `102_ai_agent_sse_streaming_assembly` | ai-agent-sse | PASS | 853 | 2 nodes, 1 HTTP req(s) verified |
| `103_ai_agent_sse_streaming_tool_calls` | ai-agent-sse | PASS | 1231 | 2 nodes, 2 HTTP req(s) verified |
| `104_ai_agent_sse_stream_token_and_byte_caps` | security | PASS | 1103 | 5 nodes, 2 HTTP req(s) verified |
| `105_webhook_token_bucket_rate_limit_429` | server-rate-limit | PASS | 6242 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `106_webhook_per_route_isolated_rate_limits` | server-rate-limit | PASS | 5218 | 4 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `107_dlq_capture_secret_redaction_and_http_replay` | dlq | PASS | 10372 | 5 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `108_dlq_full_replay_and_failed_replay_tracking` | dlq | PASS | 13564 | 3 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `109_rss_feed_read_rss2_live_http_mock` | rss-atom | PASS | 1054 | 2 nodes, 1 HTTP req(s) verified |
| `110_rss_feed_read_atom1_inline_and_namespaces` | rss-atom | PASS | 325 | 2 node run(s), exact output match |
| `111_rss_feed_read_malformed_xml_and_xxe_safety` | security | PASS | 253 | 5 nodes, 2 HTTP req(s) verified |
| `112_spreadsheet_xlsx_write_and_read_roundtrip` | spreadsheet-xlsx | PASS | 5873 | 3 node run(s), exact output match |
| `113_spreadsheet_xlsx_multi_sheet_workbook` | spreadsheet-xlsx | PASS | 5449 | 4 node run(s), exact output match |
| `114_spreadsheet_xlsx_formula_injection_sanitization` | security | PASS | 2806 | 4 node run(s), exact output match |
| `115_spreadsheet_xlsx_zip_bomb_16mib_rejection` | security | PASS | 87445 | guard/error matched expected '16 MiB' |
| `116_datetime_business_days_and_holidays` | datetime | PASS | 349 | 4 node run(s), exact output match |
| `117_datetime_round_start_end_and_iana_timezones` | datetime | PASS | 317 | 6 node run(s), exact output match |
| `118_split_in_batches_loop_over_items_v3` | flow-control | PASS | 449 | 11 node run(s), exact output match |
| `119_respond_to_webhook_binary_xlsx_download` | server-binary | PASS | 6389 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `120_respond_to_webhook_custom_status_headers_and_redirect` | server-binary | PASS | 5471 | 3 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `121_e2e_rss_to_xlsx_to_sse_ai_agent_pipeline` | e2e-pass7 | PASS | 5618 | 11 nodes, 2 HTTP req(s) verified |
| `122_e2e_webhook_rate_limit_dlq_recovery_and_metrics` | e2e-pass7 | PASS | 10255 | 5 live webhook round-trip(s) + 3 SQLite execution(s) verified |
