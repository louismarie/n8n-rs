# Parity Scoreboard — n8n-rs

Upstream target: `n8n-io/n8n (TypeScript/Node.js)`

**Recorded Corpus Score:** `280/280` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_set_and_if_branching` | branching | PASS | 427 | 3 node run(s), exact output match |
| `02_merge_and_aggregate` | merge | PASS | 85 | 4 node run(s), exact output match |
| `03_if_v2_and_or_regex` | branching | PASS | 2096 | 3 node run(s), exact output match |
| `04_switch_multi_output_fallback` | branching | PASS | 256 | 6 node run(s), exact output match |
| `05_complex_expressions` | expressions | PASS | 391 | 2 node run(s), exact output match |
| `06_set_v3_and_legacy_keep_only` | transform | PASS | 148 | 3 node run(s), exact output match |
| `07_merge_combine_by_field` | merge | PASS | 169 | 5 node run(s), exact output match |
| `08_merge_choose_branch` | merge | PASS | 110 | 5 node run(s), exact output match |
| `09_etl_split_filter_sort_limit_aggregate` | etl | PASS | 353 | 6 node run(s), exact output match |
| `10_remove_duplicates` | etl | PASS | 88 | 2 node run(s), exact output match |
| `11_split_in_batches_loop` | loop | PASS | 186 | 9 node run(s), exact output match |
| `12_disabled_node_passthrough` | workflow-meta | PASS | 65 | 3 node run(s), exact output match |
| `13_pin_data_override` | workflow-meta | PASS | 57 | 2 node run(s), exact output match |
| `14_continue_on_fail_and_error_output` | error-handling | PASS | 106 | 5 nodes, 2 error(s) routed |
| `15_webhook_and_noop` | triggers | PASS | 115 | 4 node run(s), exact output match |
| `16_http_request_mock_server` | http-io | PASS | 16311 | 4 nodes, 3 HTTP req(s) verified |
| `17_code_node_all_items` | code-sandbox | PASS | 863 | 2 node run(s), exact output match |
| `18_code_node_each_item` | code-sandbox | PASS | 262 | 2 node run(s), exact output match |
| `19_code_node_sandbox_timeout` | code-sandbox | PASS | 149 | 3 nodes, 1 error(s) routed |
| `20_schedule_trigger_cron` | triggers | PASS | 200 | 2 node run(s), exact output match |
| `21_respond_to_webhook` | http-io | PASS | 107 | 3 nodes, webhook response verified |
| `22_execute_workflow_subworkflow` | subworkflow | PASS | 149 | 3 node run(s), exact output match |
| `23_execute_workflow_cycle_guard` | subworkflow | PASS | 115 | guard/error matched expected 'sub-workflow recursion depth limit (3) exceeded' |
| `24_datetime_operations` | datetime | PASS | 127 | 5 node run(s), exact output match |
| `25_crypto_hmac_webhook_sig` | crypto | PASS | 198 | 6 node run(s), exact output match |
| `26_html_extraction` | parsing | PASS | 118 | 3 node run(s), exact output match |
| `27_xml_roundtrip` | parsing | PASS | 87 | 3 node run(s), exact output match |
| `28_csv_extract_and_build` | parsing | PASS | 124 | 4 node run(s), exact output match |
| `29_compare_datasets_4way` | merge | PASS | 172 | 8 node run(s), exact output match |
| `30_encrypted_credentials_http_mock` | security | PASS | 10719 | 3 nodes, 2 HTTP req(s) verified |
| `31_live_webhook_server_roundtrip` | server | PASS | 9907 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `32_wait_node_pipeline` | flow | PASS | 1230 | 3 node run(s), exact output match |
| `33_sql_parameterized_etl` | sql | PASS | 620 | 4 node run(s), exact output match |
| `34_binary_gzip_compression_roundtrip` | binary | PASS | 299 | 5 node run(s), exact output match |
| `35_binary_zip_archive_roundtrip` | binary | PASS | 195 | 5 node run(s), exact output match |
| `36_summarize_groupby_aggregations` | etl | PASS | 127 | 2 node run(s), exact output match |
| `37_rename_keys_item_lists_edit_fields` | transform | PASS | 306 | 6 node run(s), exact output match |
| `38_expression_helpers_luxon_env_vars` | expressions | PASS | 215 | 3 node run(s), exact output match |
| `39_error_trigger_workflow_routing` | error-handling | PASS | 216 | 2 nodes, 1 error(s) routed |
| `40_email_send_mock_sink_and_markdown_newsletter` | messaging | PASS | 3722 | 5 node run(s), exact output match |
| `41_jwt_hs256_sign_verify_auth` | security | PASS | 170 | 4 nodes, 1 error(s) routed |
| `42_http_request_retry_503_backoff` | http-io | PASS | 51398 | 2 nodes, 3 HTTP req(s) verified |
| `43_webhook_hmac_sha256_auth` | security | PASS | 10095 | 6 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `44_cron_scheduler_deterministic_tick` | scheduler | PASS | 8220 | 4 deterministic cron tick(s) (3 live + dry-run verified) |
| `45_ecommerce_order_sync_10_node_saas` | saas-e2e | PASS | 29017 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `46_postgres_url_and_named_bindings` | sql | PASS | 670 | 4 node run(s), exact output match |
| `47_execute_workflow_ab_cycle_rejection` | subworkflow | PASS | 87 | guard/error matched expected 'sub-workflow cycle detected at node 'CallBackToA': wf-a -> wf-b -> wf-a' |
| `48_execute_workflow_each_item_context` | subworkflow | PASS | 205 | 3 node run(s), exact output match |
| `49_compare_datasets_fuzzy_and_mix` | merge | PASS | 250 | 4 node run(s), exact output match |
| `50_html_css_scraping_advanced` | parsing | PASS | 171 | 2 node run(s), exact output match |
| `51_graphql_query_and_mutation` | http-io | PASS | 11376 | 3 nodes, 2 HTTP req(s) verified |
| `52_wait_resume_webhook_token` | server | PASS | 8123 | 2 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `53_ssrf_blocklist_private_and_metadata` | security | PASS | 240 | 3 nodes, 8 HTTP req(s) verified |
| `54_ssrf_redirect_to_metadata_blocked` | security | PASS | 5371 | guard/error matched expected 'SSRF blocked request to 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'' |
| `55_http_response_byte_cap_guard` | security | PASS | 5327 | guard/error matched expected 'http response exceeded maximum allowed size (512 bytes)' |
| `56_code_node_array_object_helpers` | code-sandbox | PASS | 2216 | 2 node run(s), exact output match |
| `57_code_node_prototype_pollution_immune` | security | PASS | 174 | 2 node run(s), exact output match |
| `58_code_node_oom_and_regex_dos_defense` | security | PASS | 10734 | 4 nodes, 2 error(s) routed |
| `59_credential_key_rotation_and_zero_leak` | security | PASS | 6172 | 3 nodes, 1 HTTP req(s) verified |
| `60_execution_queue_concurrency_and_retry` | queue | PASS | 5706 | 4 concurrent jobs + failed-node retry ('GateStep') verified |
| `61_postgres_crud_returning_and_tx_rollback` | sql | PASS | 598 | 6 nodes, 1 error(s) routed |
| `62_ai_agent_multi_turn_tool_calling` | ai-agent | PASS | 21728 | 3 nodes, 4 HTTP req(s) verified |
| `63_ai_agent_max_iterations_loop_guard` | ai-agent | PASS | 15766 | 3 nodes, 3 HTTP req(s) verified |
| `64_ai_agent_subworkflow_tool_and_templates` | ai-agent | PASS | 10571 | 2 nodes, 2 HTTP req(s) verified |
| `65_rag_text_splitter_recursive_chunks` | ai-rag | PASS | 166 | 3 node run(s), exact output match |
| `66_rag_embeddings_and_vector_store_topk` | ai-rag | PASS | 345 | 6 node run(s), exact output match |
| `67_rag_end_to_end_openai_grounded_answer` | ai-rag | PASS | 20978 | 7 nodes, 4 HTTP req(s) verified |
| `68_ai_agent_vector_store_tool_rag` | ai-rag | PASS | 10642 | 5 nodes, 2 HTTP req(s) verified |
| `69_webhook_multipart_binary_upload` | server | PASS | 5756 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `70_webhook_multipart_413_size_cap` | security | PASS | 4707 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `71_http_request_multipart_binary_upload` | http-io | PASS | 5326 | 3 nodes, 1 HTTP req(s) verified |
| `72_observability_healthz_readyz_prometheus_metrics` | observability | PASS | 7075 | 6 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `73_postgres_batch_upsert_and_join_etl` | sql | PASS | 664 | 3 node run(s), exact output match |
| `74_postgres_error_trigger_dead_letter_routing` | error-handling | PASS | 575 | 2 nodes, 1 error(s) routed |
| `75_complex_compare_merge_subworkflow_fanout` | saas-e2e | PASS | 298 | 10 node run(s), exact output match |
| `76_ai_embeddings_ssrf_and_credential_zero_leak` | security | PASS | 3496 | 3 nodes, 1 HTTP req(s) verified |
| `77_jmespath_filter_projection_pipe_sort` | expressions | PASS | 153 | 2 node run(s), exact output match |
| `78_jmespath_flatten_builtins_multiselect` | expressions | PASS | 176 | 2 node run(s), exact output match |
| `79_expr_input_all_first_last_item_json` | expressions | PASS | 214 | 2 node run(s), exact output match |
| `80_expr_cross_node_refs_and_item_index` | expressions | PASS | 205 | 3 node run(s), exact output match |
| `81_expr_run_index_execution_and_workflow_meta` | expressions | PASS | 188 | 8 node run(s), exact output match |
| `82_aws_s3_sigv4_canonical_signing_vector` | integrations-s3 | PASS | 10514 | 3 nodes, 2 HTTP req(s) verified |
| `83_aws_s3_crud_put_list_head_delete` | integrations-s3 | PASS | 26065 | 7 nodes, 5 HTTP req(s) verified |
| `84_aws_s3_binary_payload_roundtrip` | integrations-s3 | PASS | 10572 | 5 nodes, 2 HTTP req(s) verified |
| `85_aws_s3_ssrf_and_credential_zero_leak` | security | PASS | 2123 | guard/error matched expected 'SSRF blocked' |
| `86_stripe_customers_and_charges_form_encoded` | integrations-stripe | PASS | 10506 | 3 nodes, 2 HTTP req(s) verified |
| `87_stripe_payment_intents_and_invoices` | integrations-stripe | PASS | 20816 | 5 nodes, 4 HTTP req(s) verified |
| `88_stripe_webhook_replay_window_accept_and_reject` | integrations-stripe | PASS | 98 | 2 nodes, 2 error(s) routed |
| `89_stripe_live_webhook_server_replay_guard` | server | PASS | 4498 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `90_github_issues_and_comments_live_mock` | integrations-github | PASS | 15557 | 4 nodes, 3 HTTP req(s) verified |
| `91_github_pull_requests_and_releases_live_mock` | integrations-github | PASS | 15513 | 4 nodes, 3 HTTP req(s) verified |
| `92_github_webhook_x_hub_signature_256` | integrations-github | PASS | 60 | 2 nodes, 1 error(s) routed |
| `93_slack_post_update_and_reactions_live_mock` | integrations-slack | PASS | 20793 | 5 nodes, 4 HTTP req(s) verified |
| `94_slack_block_kit_json_builder` | integrations-slack | PASS | 5368 | 2 nodes, 1 HTTP req(s) verified |
| `95_redis_resp2_kv_set_ex_get_incr_del` | integrations-redis | PASS | 26412 | 7 node run(s), exact output match |
| `96_redis_resp3_hash_list_and_pubsub` | integrations-redis | PASS | 21390 | 6 node run(s), exact output match |
| `97_redis_auth_and_error_routing` | integrations-redis | PASS | 10976 | 3 nodes, 1 error(s) routed |
| `98_jmespath_cross_node_aggregation_pipeline` | expressions | PASS | 130 | 3 node run(s), exact output match |
| `99_github_slack_s3_incident_automation` | saas-e2e | PASS | 15543 | 5 nodes, 3 HTTP req(s) verified |
| `100_e2e_stripe_pg_redis_s3_ai_slack_pipeline` | saas-e2e | PASS | 28228 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `101_integrations_ssrf_and_encrypted_cred_zero_leak` | security | PASS | 2291 | guard/error matched expected 'SSRF blocked' |
| `102_ai_agent_sse_streaming_assembly` | ai-agent-sse | PASS | 5373 | 2 nodes, 1 HTTP req(s) verified |
| `103_ai_agent_sse_streaming_tool_calls` | ai-agent-sse | PASS | 10551 | 2 nodes, 2 HTTP req(s) verified |
| `104_ai_agent_sse_stream_token_and_byte_caps` | security | PASS | 10459 | 5 nodes, 2 HTTP req(s) verified |
| `105_webhook_token_bucket_rate_limit_429` | server-rate-limit | PASS | 4814 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `106_webhook_per_route_isolated_rate_limits` | server-rate-limit | PASS | 6248 | 4 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `107_dlq_capture_secret_redaction_and_http_replay` | dlq | PASS | 6623 | 5 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `108_dlq_full_replay_and_failed_replay_tracking` | dlq | PASS | 5853 | 3 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `109_rss_feed_read_rss2_live_http_mock` | rss-atom | PASS | 5453 | 2 nodes, 1 HTTP req(s) verified |
| `110_rss_feed_read_atom1_inline_and_namespaces` | rss-atom | PASS | 132 | 2 node run(s), exact output match |
| `111_rss_feed_read_malformed_xml_and_xxe_safety` | security | PASS | 114 | 5 nodes, 2 HTTP req(s) verified |
| `112_spreadsheet_xlsx_write_and_read_roundtrip` | spreadsheet-xlsx | PASS | 742 | 3 node run(s), exact output match |
| `113_spreadsheet_xlsx_multi_sheet_workbook` | spreadsheet-xlsx | PASS | 875 | 4 node run(s), exact output match |
| `114_spreadsheet_xlsx_formula_injection_sanitization` | security | PASS | 612 | 4 node run(s), exact output match |
| `115_spreadsheet_xlsx_zip_bomb_16mib_rejection` | security | PASS | 28842 | guard/error matched expected '16 MiB' |
| `116_datetime_business_days_and_holidays` | datetime | PASS | 123 | 4 node run(s), exact output match |
| `117_datetime_round_start_end_and_iana_timezones` | datetime | PASS | 114 | 6 node run(s), exact output match |
| `118_split_in_batches_loop_over_items_v3` | flow-control | PASS | 170 | 11 node run(s), exact output match |
| `119_respond_to_webhook_binary_xlsx_download` | server-binary | PASS | 5707 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `120_respond_to_webhook_custom_status_headers_and_redirect` | server-binary | PASS | 7222 | 3 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `121_e2e_rss_to_xlsx_to_sse_ai_agent_pipeline` | e2e-pass7 | PASS | 10547 | 11 nodes, 2 HTTP req(s) verified |
| `122_e2e_webhook_rate_limit_dlq_recovery_and_metrics` | e2e-pass7 | PASS | 6887 | 5 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `123_workflow_versioning_immutable_history_and_sha256` | versioning | PASS | 3998 | 4 revision save(s) + semantic diff/rollback/audit verified |
| `124_workflow_semantic_diff_nodes_edges_and_params` | versioning | PASS | 3324 | 2 revision save(s) + semantic diff/rollback/audit verified |
| `125_workflow_diff_breaking_trigger_webhook_credential` | versioning | PASS | 3272 | 2 revision save(s) + semantic diff/rollback/audit verified |
| `126_workflow_rollback_immutable_audit_and_live_api` | versioning | PASS | 7461 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `127_multitenant_workflow_and_execution_isolation` | multi-tenant | PASS | 6007 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `128_multitenant_credential_crypto_and_dlq_isolation` | multi-tenant | PASS | 8181 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `129_multitenant_rbac_viewer_executor_editor_enforcement` | multi-tenant | PASS | 7261 | 10 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `130_webhook_idempotency_key_dedup_no_side_effect_replay` | idempotency | PASS | 7174 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `131_webhook_idempotency_key_payload_mismatch_409` | idempotency | PASS | 7980 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `132_webhook_idempotency_key_ttl_expiry_and_reexec` | idempotency | PASS | 13221 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `133_crypto_ed25519_rfc8032_sign_and_verify_vectors` | crypto | PASS | 3665 | 4 node run(s), exact output match |
| `134_crypto_ed25519_tamper_and_malleability_rejection` | security | PASS | 989 | 3 node run(s), exact output match |
| `135_crypto_aes_256_gcm_encrypt_decrypt_aad_and_tamper` | crypto | PASS | 217 | 7 nodes, 1 error(s) routed |
| `136_crypto_pbkdf2_sha256_sha512_and_hmac_sha512` | crypto | PASS | 107 | 6 node run(s), exact output match |
| `137_compression_zlib_deflate_and_levels_roundtrip` | binary | PASS | 218 | 8 node run(s), exact output match |
| `138_template_handlebars_escaping_and_raw_stache` | templating | PASS | 68 | 3 node run(s), exact output match |
| `139_template_handlebars_loops_conditionals_helpers_partials` | templating | PASS | 107 | 3 node run(s), exact output match |
| `140_markdown_gfm_tables_tasks_strikethrough_and_xss_guard` | templating | PASS | 65 | 3 node run(s), exact output match |
| `141_template_to_markdown_to_email_report_pipeline` | templating | PASS | 119 | 4 node run(s), exact output match |
| `142_merge_combine_by_sql_joins_and_aggregations` | sql-transform | PASS | 493 | 4 node run(s), exact output match |
| `143_merge_and_filter_sql_readonly_injection_guard` | security | PASS | 368 | 4 nodes, 2 error(s) routed |
| `144_filter_sql_mode_where_clause_dual_output` | sql-transform | PASS | 229 | 4 node run(s), exact output match |
| `145_dedupe_persistent_cross_execution_sqlite_window` | dedupe | PASS | 336558 | 3 cross-execution SQLite WAL run(s) verified |
| `146_durable_queue_publish_consume_ack_priority` | durable-queue | PASS | 1377 | 6 node run(s), exact output match |
| `147_durable_queue_visibility_timeout_redelivery_and_stale_ack` | durable-queue | PASS | 1040 | 7 node run(s), exact output match |
| `148_durable_queue_nack_max_deliveries_auto_dlq_and_requeue` | durable-queue | PASS | 1785 | 11 node run(s), exact output match |
| `149_durable_queue_visibility_expiry_auto_dlq` | durable-queue | PASS | 1296 | 6 node run(s), exact output match |
| `150_e2e_idempotent_signed_webhook_to_durable_queue_and_template_email` | e2e-pass8 | PASS | 8499 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `151_e2e_multitenant_versioned_deploy_diff_rollback_and_idempotency` | e2e-pass8 | PASS | 8146 | 8 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `152_e2e_sql_merge_aes_gcm_compress_and_ed25519_attestation` | e2e-pass8 | PASS | 1691 | 10 node run(s), exact output match |
| `153_debugger_breakpoint_item_snapshots_and_halt` | debugger | PASS | 158 | debugger verified 2 step(s) (stopped_at=Some("EnrichOrder"), zero-leak=0) |
| `154_debugger_expression_traces_and_branch_routing` | debugger | PASS | 124 | debugger verified 4 step(s) (stopped_at=None, zero-leak=0) |
| `155_debugger_strict_secret_redaction_zero_leak` | security | PASS | 2885 | debugger verified 2 step(s) (stopped_at=Some("CopyHeaders"), zero-leak=4) |
| `156_debugger_multi_node_loop_and_error_capture` | debugger | PASS | 166 | debugger verified 7 step(s) (stopped_at=None, zero-leak=0) |
| `157_profiler_per_node_percentiles_and_throughput` | profiler | PASS | 1003 | profiler verified 12 runs across 3 node(s) (p50=67us p95=102us max=102us) |
| `158_profiler_branching_etl_flamegraph_breakdown` | profiler | PASS | 150 | profiler verified 6 runs across 4 node(s) (p50=13us p95=24us max=24us) |
| `159_webhook_linear_hmac_sha256_verify_and_replay` | webhooks-verify | PASS | 103 | 2 nodes, 2 error(s) routed |
| `160_webhook_shopify_hmac_sha256_base64_verify` | webhooks-verify | PASS | 72 | 2 nodes, 2 error(s) routed |
| `161_webhook_slack_v0_official_vector_and_replay_guard` | webhooks-verify | PASS | 89 | 2 nodes, 2 error(s) routed |
| `162_webhook_twilio_hmac_sha1_official_vector_sorted_params` | webhooks-verify | PASS | 82 | 2 nodes, 1 error(s) routed |
| `163_webhook_ed25519_signature_live_server_verify` | server | PASS | 7514 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `164_webhook_multi_provider_live_server_routing` | server | PASS | 11347 | 8 live webhook round-trip(s) + 4 SQLite execution(s) verified |
| `165_oauth2_auto_refresh_on_401_and_sqlite_persist` | oauth2 | PASS | 514592 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (2 node(s)) |
| `166_oauth2_refresh_token_rotation_chained_nodes` | oauth2 | PASS | 436165 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (3 node(s)) |
| `167_oauth2_refresh_zero_secret_leak_in_history_and_debug` | security | PASS | 1066111 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (2 node(s)) |
| `168_oauth2_refresh_failure_and_ssrf_token_url_guard` | security | PASS | 610552 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (0 node(s)) |
| `169_yaml_parse_and_serialize_roundtrip` | formats | PASS | 128 | 4 node run(s), exact output match |
| `170_yaml_malformed_and_depth_cap_rejection` | security | PASS | 63 | 2 nodes, 3 error(s) routed |
| `171_toml_parse_and_serialize_roundtrip` | formats | PASS | 118 | 4 node run(s), exact output match |
| `172_toml_malformed_duplicate_key_and_depth_cap` | security | PASS | 60 | 2 nodes, 2 error(s) routed |
| `173_xml_hardened_roundtrip_attrs_cdata_entities` | formats | PASS | 102 | 4 node run(s), exact output match |
| `174_xml_xxe_doctype_and_depth_cap_rejection` | security | PASS | 58 | 2 nodes, 3 error(s) routed |
| `175_format_pipeline_yaml_to_toml_to_xml_roundtrip` | formats | PASS | 117 | 6 node run(s), exact output match |
| `176_fts5_execution_search_and_ranking` | fts5-search | PASS | 3864 | FTS5 search verified 4 query(ies) over 2 persisted execution(s) |
| `177_fts5_execution_search_secret_redaction` | security | PASS | 3600 | FTS5 search verified 4 query(ies) over 2 persisted execution(s) |
| `178_fts5_execution_search_multitenant_rest_api` | server | PASS | 5630 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `179_e2e_shopify_webhook_yaml_transform_oauth2_sync` | e2e-pass9 | PASS | 18089 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `180_e2e_slack_v0_command_toml_xml_and_fts5_search` | e2e-pass9 | PASS | 5504 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `181_e2e_twilio_linear_webhooks_to_sql_and_redacted_debug` | e2e-pass9 | PASS | 295 | debugger verified 4 step(s) (stopped_at=Some("ReParseYaml"), zero-leak=1) |
| `182_e2e_full_pass9_governance_observability_pipeline` | e2e-pass9 | PASS | 708 | profiler verified 8 runs across 6 node(s) (p50=57us p95=177us max=177us) |
| `183_api_v1_x_n8n_api_key_auth_and_scopes` | api-v1 | PASS | 3500 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `184_api_v1_workflows_crud_and_activate_deactivate` | api-v1 | PASS | 7441 | 11 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `185_api_v1_workflows_cursor_pagination_and_filters` | api-v1 | PASS | 5981 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `186_api_v1_tags_crud_and_workflow_tags_assignment` | api-v1 | PASS | 4596 | 10 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `187_api_v1_executions_list_paginate_get_and_delete` | api-v1 | PASS | 7195 | 8 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `188_api_v1_executions_retry_failed_and_reject_success` | api-v1 | PASS | 5610 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `189_api_v1_credentials_crud_pagination_and_zero_secret_leak` | api-v1 | PASS | 5214 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `190_api_v1_audit_risk_report_live_findings` | security | PASS | 6095 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `191_api_v1_multitenant_control_plane_isolation` | security | PASS | 3771 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `192_api_v1_dlq_idempotent_replay_and_purge_http` | resilience | PASS | 11821 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `193_circuit_breaker_closed_to_open_trip_and_short_circuit` | resilience | PASS | 15671 | resilience scenario verified across 4 step(s) |
| `194_circuit_breaker_open_to_half_open_probe_to_closed` | resilience | PASS | 20829 | resilience scenario verified across 5 step(s) |
| `195_circuit_breaker_half_open_probe_failure_reopens` | resilience | PASS | 15690 | resilience scenario verified across 4 step(s) |
| `196_circuit_breaker_on_error_continue_error_output_fallback` | resilience | PASS | 132 | resilience scenario verified across 2 step(s) |
| `197_circuit_breaker_isolated_keys_across_nodes` | resilience | PASS | 81 | resilience scenario verified across 2 step(s) |
| `198_bulkhead_bounded_concurrency_cap_and_rejection` | resilience | PASS | 100389 | bulkhead 'bh-198' verified (ok=2, rejected=3, peak=2, active=0) |
| `199_bulkhead_raii_permit_release_on_node_error` | resilience | PASS | 105 | resilience scenario verified across 2 step(s) |
| `200_bulkhead_acquire_timeout_queueing_and_success` | resilience | PASS | 75474 | bulkhead 'bh-200' verified (ok=3, rejected=0, peak=1, active=0) |
| `201_dlq_idempotent_replay_zero_double_delivery` | resilience | PASS | 5840 | persistent DLQ capture + idempotent replay (zero double-delivery) + purge verified |
| `202_dlq_circuit_open_capture_recovery_and_purge` | resilience | PASS | 5745 | persistent DLQ capture + idempotent replay (zero double-delivery) + purge verified |
| `203_e2e_16node_ecommerce_order_fulfillment_saga` | e2e-pass10 | PASS | 7935 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `204_e2e_18node_saas_billing_dunning_and_error_workflow` | e2e-pass10 | PASS | 5987 | 18 nodes, 1 HTTP req(s) verified |
| `205_e2e_17node_incident_response_slack_linear_oauth2_rag` | e2e-pass10 | PASS | 29595 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `206_e2e_16node_gdpr_data_export_csv_xlsx_zip_s3_archive` | e2e-pass10 | PASS | 15901 | 16 nodes, 1 HTTP req(s) verified |
| `207_e2e_15node_multi_channel_webhook_dedupe_queue_etl` | e2e-pass10 | PASS | 9332 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `208_e2e_19node_resilient_circuit_breaker_bulkhead_dlq_suite` | e2e-pass10 | PASS | 6116 | 18 nodes, 1 HTTP req(s) verified |
| `209_e2e_16node_api_v1_controlled_canary_deploy_and_audit` | e2e-pass10 | PASS | 22097 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `210_e2e_18node_supply_chain_xml_edi_toml_yaml_sql_pipeline` | e2e-pass10 | PASS | 1743 | 18 node run(s), exact output match |
| `211_e2e_17node_ai_customer_support_router_sse_template_crm` | e2e-pass10 | PASS | 15089 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `212_e2e_20node_enterprise_revops_oauth2_hmac_xml_yaml_redis_s3` | e2e-pass10 | PASS | 43757 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `213_sse_live_execution_event_stream_lifecycle` | sse-stream | PASS | 6773 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `214_sse_stream_last_event_id_resume` | sse-stream | PASS | 8006 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `215_sse_stream_execution_error_lifecycle` | sse-stream | PASS | 7662 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `216_sse_stream_strict_secret_redaction` | sse-stream | PASS | 8128 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `217_sse_stream_tenant_isolation_and_scope_rbac` | sse-stream | PASS | 6432 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `218_sse_stream_retry_execution_continuity` | sse-stream | PASS | 13128 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `219_webhook_capture_list_and_inspect_redacted_auth` | webhook-replay | PASS | 8879 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `220_webhook_replay_dry_run_vs_apply_updated_workflow` | webhook-replay | PASS | 15036 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `221_webhook_capture_header_auth_redacted_replay` | webhook-replay | PASS | 8825 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `222_webhook_capture_failed_execution_and_replay_recovery` | webhook-replay | PASS | 11440 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `223_webhook_capture_tenant_isolation_and_pagination` | webhook-replay | PASS | 11829 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `224_webhook_capture_multiple_replays_counter_tracking` | webhook-replay | PASS | 11739 | 4 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `225_secrets_env_provider_and_expr_interpolation` | secrets | PASS | 5483 | 2 nodes, 1 HTTP req(s) verified |
| `226_secrets_vault_kv2_live_http_client_and_ttl_cache` | secrets | PASS | 5593 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `227_secrets_vault_kv2_nested_path_and_hash_field` | secrets | PASS | 10554 | 3 external-secrets / atomic key-rotation assertion(s) verified |
| `228_secrets_aws_secrets_manager_sigv4_live_mock` | secrets | PASS | 16151 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `229_secrets_aws_sigv4_ttl_cache_hit_and_expiry` | secrets | PASS | 10932 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `230_secrets_workflow_vault_aws_env_wire_delivery_zero_leak` | secrets | PASS | 21199 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `231_secrets_rotate_atomic_multitenant_and_wrong_key_rollback` | secrets | PASS | 3503 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `232_secrets_rotate_live_server_zero_downtime_api` | secrets | PASS | 7821 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `233_schedule_6field_seconds_named_days_months_and_macros` | schedule-engine | PASS | 86 | 6 DST-aware cron schedule & misfire case(s) verified |
| `234_schedule_dst_spring_forward_gap_adjustment` | schedule-engine | PASS | 25 | 2 DST-aware cron schedule & misfire case(s) verified |
| `235_schedule_dst_fall_back_zero_double_fire` | schedule-engine | PASS | 30 | 2 DST-aware cron schedule & misfire case(s) verified |
| `236_schedule_fixed_offsets_southern_hemisphere_and_leap_year` | schedule-engine | PASS | 57 | 5 DST-aware cron schedule & misfire case(s) verified |
| `237_schedule_misfire_policies_skip_run_once_catch_up` | schedule-engine | PASS | 269 | 3 DST-aware cron schedule & misfire case(s) verified |
| `238_schedule_live_server_cron_misfire_ticks` | schedule-engine | PASS | 7844 | 2 deterministic cron tick(s) (3 live + dry-run verified) |
| `239_schedule_api_v1_next_and_trigger_node_dst_misfire` | schedule-engine | PASS | 5228 | 2 live webhook round-trip(s) + 0 SQLite execution(s) verified |
| `240_e2e_pass11_sse_stream_external_secrets_webhook_replay` | e2e-pass11 | PASS | 31883 | 5 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `241_e2e_pass11_zero_downtime_key_rotation_saas_billing` | e2e-pass11 | PASS | 14639 | 4 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `242_e2e_pass11_cron_dst_misfire_reporting_pipeline` | e2e-pass11 | PASS | 311 | 4 node run(s), exact output match |
| `243_e2e_pass11_vault_env_secrets_sqlite_yaml_etl_pipeline` | e2e-pass11 | PASS | 22064 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `244_e2e_pass11_full_control_plane_sse_replay_rotate_schedule_audit` | e2e-pass11 | PASS | 14912 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `245_graphql_typed_query_variables_custom_headers` | graphql-client | PASS | 5489 | 2 nodes, 1 HTTP req(s) verified |
| `246_graphql_mutation_nested_input_and_data_path` | graphql-client | PASS | 5424 | 2 nodes, 1 HTTP req(s) verified |
| `247_graphql_cursor_pagination_pageinfo_multi_page` | graphql-client | PASS | 16229 | 2 nodes, 3 HTTP req(s) verified |
| `248_graphql_pagination_max_pages_and_duplicate_cursor_guard` | graphql-client | PASS | 21038 | 3 nodes, 4 HTTP req(s) verified |
| `249_graphql_errors_detection_fail_vs_partial_data` | graphql-client | PASS | 6313 | 3 nodes, 2 HTTP req(s) verified |
| `250_graphql_oauth2_401_auto_refresh_zero_leak` | graphql-client | PASS | 17698 | 2 nodes, 1 HTTP req(s) verified |
| `251_graphql_api_key_auth_get_method_and_503_retry` | graphql-client | PASS | 22325 | 3 nodes, 3 HTTP req(s) verified |
| `252_graphql_ssrf_metadata_and_private_ip_blocked` | graphql-client | PASS | 85 | guard/error matched expected 'SSRF blocked' |
| `253_protobuf_v3_all_scalar_wire_types_roundtrip` | protobuf-codec | PASS | 161 | 3 node run(s), exact output match |
| `254_protobuf_v3_zigzag_sint32_sint64_wire_bytes` | protobuf-codec | PASS | 81 | 3 node run(s), exact output match |
| `255_protobuf_v3_nested_messages_and_packed_repeated` | protobuf-codec | PASS | 132 | 3 node run(s), exact output match |
| `256_protobuf_v3_unknown_field_preservation_roundtrip` | protobuf-codec | PASS | 128 | 6 node run(s), exact output match |
| `257_protobuf_v3_binary_property_and_webhook_pipeline` | protobuf-codec | PASS | 13092 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `258_protobuf_v3_schemaless_raw_wire_and_inspect` | protobuf-codec | PASS | 131 | 4 node run(s), exact output match |
| `259_protobuf_v3_malformed_varint_and_wire_rejection` | protobuf-codec | PASS | 62 | 2 nodes, 5 error(s) routed |
| `260_protobuf_v3_depth_cap_and_size_cap_dos_defense` | protobuf-codec | PASS | 66 | 3 nodes, 2 error(s) routed |
| `261_metering_usage_api_per_tenant_and_per_workflow_counters` | tenant-metering | PASS | 9428 | 4 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `262_metering_monthly_execution_quota_429_and_rollover` | tenant-metering | PASS | 13061 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `263_metering_webhook_token_bucket_429_and_refill` | tenant-metering | PASS | 15372 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `264_metering_api_rate_limit_429_isolated_per_tenant` | tenant-metering | PASS | 9820 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `265_metering_concurrency_cap_429_and_raii_release` | tenant-metering | PASS | 9637 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `266_metering_usage_api_tenant_isolation_and_rbac_scopes` | tenant-metering | PASS | 15408 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `267_metering_prometheus_metrics_tenant_counters_and_gauges` | tenant-metering | PASS | 10976 | 4 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `268_metering_persisted_sqlite_counters_survive_server_restart` | tenant-metering | PASS | 1327202 | 2 pre-restart + 2 post-restart persisted HTTP round-trip(s) verified |
| `269_lint_sarif_hardcoded_secrets_and_zero_leak` | workflow-lint-sarif | PASS | 1826 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `270_lint_sarif_ssrf_static_metadata_rfc1918_and_dynamic_urls` | workflow-lint-sarif | PASS | 330 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `271_lint_sarif_unauthenticated_production_webhook` | workflow-lint-sarif | PASS | 246 | 3 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `272_lint_sarif_missing_http_timeout_and_retry` | workflow-lint-sarif | PASS | 261 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `273_lint_sarif_unreachable_and_orphan_nodes` | workflow-lint-sarif | PASS | 180 | 1 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `274_lint_sarif_unbounded_loop_cycles_vs_bounded_loops` | workflow-lint-sarif | PASS | 267 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `275_lint_sarif_clean_hardened_workflow_and_schema_envelope` | workflow-lint-sarif | PASS | 149 | 1 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `276_e2e_pass12_graphql_pagination_protobuf_sqlite_pipeline` | e2e-pass12 | PASS | 10878 | 5 nodes, 2 HTTP req(s) verified |
| `277_e2e_pass12_multitenant_webhook_graphql_oauth2_protobuf_usage` | e2e-pass12 | PASS | 18016 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `278_e2e_pass12_tenant_governance_burst_quota_rollover_audit` | e2e-pass12 | PASS | 9731 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `279_e2e_pass12_sarif_security_gate_remediation_and_execution` | e2e-pass12 | PASS | 5866 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `280_e2e_pass12_flagship_control_plane_graphql_protobuf_metering_metrics` | e2e-pass12 | PASS | 21486 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
