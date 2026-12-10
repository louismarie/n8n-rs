# Parity Scoreboard — n8n-rs

Upstream target: `n8n-io/n8n (TypeScript/Node.js)`

**Recorded Corpus Score:** `244/244` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_set_and_if_branching` | branching | PASS | 416 | 3 node run(s), exact output match |
| `02_merge_and_aggregate` | merge | PASS | 85 | 4 node run(s), exact output match |
| `03_if_v2_and_or_regex` | branching | PASS | 1771 | 3 node run(s), exact output match |
| `04_switch_multi_output_fallback` | branching | PASS | 166 | 6 node run(s), exact output match |
| `05_complex_expressions` | expressions | PASS | 232 | 2 node run(s), exact output match |
| `06_set_v3_and_legacy_keep_only` | transform | PASS | 83 | 3 node run(s), exact output match |
| `07_merge_combine_by_field` | merge | PASS | 149 | 5 node run(s), exact output match |
| `08_merge_choose_branch` | merge | PASS | 78 | 5 node run(s), exact output match |
| `09_etl_split_filter_sort_limit_aggregate` | etl | PASS | 195 | 6 node run(s), exact output match |
| `10_remove_duplicates` | etl | PASS | 73 | 2 node run(s), exact output match |
| `11_split_in_batches_loop` | loop | PASS | 155 | 9 node run(s), exact output match |
| `12_disabled_node_passthrough` | workflow-meta | PASS | 42 | 3 node run(s), exact output match |
| `13_pin_data_override` | workflow-meta | PASS | 50 | 2 node run(s), exact output match |
| `14_continue_on_fail_and_error_output` | error-handling | PASS | 94 | 5 nodes, 2 error(s) routed |
| `15_webhook_and_noop` | triggers | PASS | 82 | 4 node run(s), exact output match |
| `16_http_request_mock_server` | http-io | PASS | 19116 | 4 nodes, 3 HTTP req(s) verified |
| `17_code_node_all_items` | code-sandbox | PASS | 1003 | 2 node run(s), exact output match |
| `18_code_node_each_item` | code-sandbox | PASS | 302 | 2 node run(s), exact output match |
| `19_code_node_sandbox_timeout` | code-sandbox | PASS | 147 | 3 nodes, 1 error(s) routed |
| `20_schedule_trigger_cron` | triggers | PASS | 232 | 2 node run(s), exact output match |
| `21_respond_to_webhook` | http-io | PASS | 116 | 3 nodes, webhook response verified |
| `22_execute_workflow_subworkflow` | subworkflow | PASS | 165 | 3 node run(s), exact output match |
| `23_execute_workflow_cycle_guard` | subworkflow | PASS | 141 | guard/error matched expected 'sub-workflow recursion depth limit (3) exceeded' |
| `24_datetime_operations` | datetime | PASS | 137 | 5 node run(s), exact output match |
| `25_crypto_hmac_webhook_sig` | crypto | PASS | 277 | 6 node run(s), exact output match |
| `26_html_extraction` | parsing | PASS | 142 | 3 node run(s), exact output match |
| `27_xml_roundtrip` | parsing | PASS | 94 | 3 node run(s), exact output match |
| `28_csv_extract_and_build` | parsing | PASS | 149 | 4 node run(s), exact output match |
| `29_compare_datasets_4way` | merge | PASS | 197 | 8 node run(s), exact output match |
| `30_encrypted_credentials_http_mock` | security | PASS | 15960 | 3 nodes, 2 HTTP req(s) verified |
| `31_live_webhook_server_roundtrip` | server | PASS | 13349 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `32_wait_node_pipeline` | flow | PASS | 1435 | 3 node run(s), exact output match |
| `33_sql_parameterized_etl` | sql | PASS | 579 | 4 node run(s), exact output match |
| `34_binary_gzip_compression_roundtrip` | binary | PASS | 220 | 5 node run(s), exact output match |
| `35_binary_zip_archive_roundtrip` | binary | PASS | 163 | 5 node run(s), exact output match |
| `36_summarize_groupby_aggregations` | etl | PASS | 112 | 2 node run(s), exact output match |
| `37_rename_keys_item_lists_edit_fields` | transform | PASS | 250 | 6 node run(s), exact output match |
| `38_expression_helpers_luxon_env_vars` | expressions | PASS | 178 | 3 node run(s), exact output match |
| `39_error_trigger_workflow_routing` | error-handling | PASS | 182 | 2 nodes, 1 error(s) routed |
| `40_email_send_mock_sink_and_markdown_newsletter` | messaging | PASS | 4893 | 5 node run(s), exact output match |
| `41_jwt_hs256_sign_verify_auth` | security | PASS | 164 | 4 nodes, 1 error(s) routed |
| `42_http_request_retry_503_backoff` | http-io | PASS | 52491 | 2 nodes, 3 HTTP req(s) verified |
| `43_webhook_hmac_sha256_auth` | security | PASS | 16742 | 6 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `44_cron_scheduler_deterministic_tick` | scheduler | PASS | 8014 | 4 deterministic cron tick(s) (3 live + dry-run verified) |
| `45_ecommerce_order_sync_10_node_saas` | saas-e2e | PASS | 36384 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `46_postgres_url_and_named_bindings` | sql | PASS | 587 | 4 node run(s), exact output match |
| `47_execute_workflow_ab_cycle_rejection` | subworkflow | PASS | 76 | guard/error matched expected 'sub-workflow cycle detected at node 'CallBackToA': wf-a -> wf-b -> wf-a' |
| `48_execute_workflow_each_item_context` | subworkflow | PASS | 160 | 3 node run(s), exact output match |
| `49_compare_datasets_fuzzy_and_mix` | merge | PASS | 209 | 4 node run(s), exact output match |
| `50_html_css_scraping_advanced` | parsing | PASS | 112 | 2 node run(s), exact output match |
| `51_graphql_query_and_mutation` | http-io | PASS | 16492 | 3 nodes, 2 HTTP req(s) verified |
| `52_wait_resume_webhook_token` | server | PASS | 17368 | 2 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `53_ssrf_blocklist_private_and_metadata` | security | PASS | 296 | 3 nodes, 8 HTTP req(s) verified |
| `54_ssrf_redirect_to_metadata_blocked` | security | PASS | 979 | guard/error matched expected 'SSRF blocked request to 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'' |
| `55_http_response_byte_cap_guard` | security | PASS | 1377 | guard/error matched expected 'http response exceeded maximum allowed size (512 bytes)' |
| `56_code_node_array_object_helpers` | code-sandbox | PASS | 2509 | 2 node run(s), exact output match |
| `57_code_node_prototype_pollution_immune` | security | PASS | 200 | 2 node run(s), exact output match |
| `58_code_node_oom_and_regex_dos_defense` | security | PASS | 13853 | 4 nodes, 2 error(s) routed |
| `59_credential_key_rotation_and_zero_leak` | security | PASS | 7316 | 3 nodes, 1 HTTP req(s) verified |
| `60_execution_queue_concurrency_and_retry` | queue | PASS | 6784 | 4 concurrent jobs + failed-node retry ('GateStep') verified |
| `61_postgres_crud_returning_and_tx_rollback` | sql | PASS | 762 | 6 nodes, 1 error(s) routed |
| `62_ai_agent_multi_turn_tool_calling` | ai-agent | PASS | 24786 | 3 nodes, 4 HTTP req(s) verified |
| `63_ai_agent_max_iterations_loop_guard` | ai-agent | PASS | 11385 | 3 nodes, 3 HTTP req(s) verified |
| `64_ai_agent_subworkflow_tool_and_templates` | ai-agent | PASS | 10819 | 2 nodes, 2 HTTP req(s) verified |
| `65_rag_text_splitter_recursive_chunks` | ai-rag | PASS | 198 | 3 node run(s), exact output match |
| `66_rag_embeddings_and_vector_store_topk` | ai-rag | PASS | 363 | 6 node run(s), exact output match |
| `67_rag_end_to_end_openai_grounded_answer` | ai-rag | PASS | 21380 | 7 nodes, 4 HTTP req(s) verified |
| `68_ai_agent_vector_store_tool_rag` | ai-rag | PASS | 10894 | 5 nodes, 2 HTTP req(s) verified |
| `69_webhook_multipart_binary_upload` | server | PASS | 8793 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `70_webhook_multipart_413_size_cap` | security | PASS | 6909 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `71_http_request_multipart_binary_upload` | http-io | PASS | 5545 | 3 nodes, 1 HTTP req(s) verified |
| `72_observability_healthz_readyz_prometheus_metrics` | observability | PASS | 11506 | 6 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `73_postgres_batch_upsert_and_join_etl` | sql | PASS | 738 | 3 node run(s), exact output match |
| `74_postgres_error_trigger_dead_letter_routing` | error-handling | PASS | 672 | 2 nodes, 1 error(s) routed |
| `75_complex_compare_merge_subworkflow_fanout` | saas-e2e | PASS | 320 | 10 node run(s), exact output match |
| `76_ai_embeddings_ssrf_and_credential_zero_leak` | security | PASS | 4233 | 3 nodes, 1 HTTP req(s) verified |
| `77_jmespath_filter_projection_pipe_sort` | expressions | PASS | 183 | 2 node run(s), exact output match |
| `78_jmespath_flatten_builtins_multiselect` | expressions | PASS | 188 | 2 node run(s), exact output match |
| `79_expr_input_all_first_last_item_json` | expressions | PASS | 1247 | 2 node run(s), exact output match |
| `80_expr_cross_node_refs_and_item_index` | expressions | PASS | 201 | 3 node run(s), exact output match |
| `81_expr_run_index_execution_and_workflow_meta` | expressions | PASS | 183 | 8 node run(s), exact output match |
| `82_aws_s3_sigv4_canonical_signing_vector` | integrations-s3 | PASS | 12123 | 3 nodes, 2 HTTP req(s) verified |
| `83_aws_s3_crud_put_list_head_delete` | integrations-s3 | PASS | 26778 | 7 nodes, 5 HTTP req(s) verified |
| `84_aws_s3_binary_payload_roundtrip` | integrations-s3 | PASS | 10789 | 5 nodes, 2 HTTP req(s) verified |
| `85_aws_s3_ssrf_and_credential_zero_leak` | security | PASS | 3916 | guard/error matched expected 'SSRF blocked' |
| `86_stripe_customers_and_charges_form_encoded` | integrations-stripe | PASS | 12009 | 3 nodes, 2 HTTP req(s) verified |
| `87_stripe_payment_intents_and_invoices` | integrations-stripe | PASS | 23006 | 5 nodes, 4 HTTP req(s) verified |
| `88_stripe_webhook_replay_window_accept_and_reject` | integrations-stripe | PASS | 110 | 2 nodes, 2 error(s) routed |
| `89_stripe_live_webhook_server_replay_guard` | server | PASS | 13001 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `90_github_issues_and_comments_live_mock` | integrations-github | PASS | 7410 | 4 nodes, 3 HTTP req(s) verified |
| `91_github_pull_requests_and_releases_live_mock` | integrations-github | PASS | 15958 | 4 nodes, 3 HTTP req(s) verified |
| `92_github_webhook_x_hub_signature_256` | integrations-github | PASS | 100 | 2 nodes, 1 error(s) routed |
| `93_slack_post_update_and_reactions_live_mock` | integrations-slack | PASS | 18295 | 5 nodes, 4 HTTP req(s) verified |
| `94_slack_block_kit_json_builder` | integrations-slack | PASS | 6178 | 2 nodes, 1 HTTP req(s) verified |
| `95_redis_resp2_kv_set_ex_get_incr_del` | integrations-redis | PASS | 11719 | 7 node run(s), exact output match |
| `96_redis_resp3_hash_list_and_pubsub` | integrations-redis | PASS | 14359 | 6 node run(s), exact output match |
| `97_redis_auth_and_error_routing` | integrations-redis | PASS | 19290 | 3 nodes, 1 error(s) routed |
| `98_jmespath_cross_node_aggregation_pipeline` | expressions | PASS | 141 | 3 node run(s), exact output match |
| `99_github_slack_s3_incident_automation` | saas-e2e | PASS | 6357 | 5 nodes, 3 HTTP req(s) verified |
| `100_e2e_stripe_pg_redis_s3_ai_slack_pipeline` | saas-e2e | PASS | 24013 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `101_integrations_ssrf_and_encrypted_cred_zero_leak` | security | PASS | 3255 | guard/error matched expected 'SSRF blocked' |
| `102_ai_agent_sse_streaming_assembly` | ai-agent-sse | PASS | 5783 | 2 nodes, 1 HTTP req(s) verified |
| `103_ai_agent_sse_streaming_tool_calls` | ai-agent-sse | PASS | 5806 | 2 nodes, 2 HTTP req(s) verified |
| `104_ai_agent_sse_stream_token_and_byte_caps` | security | PASS | 10975 | 5 nodes, 2 HTTP req(s) verified |
| `105_webhook_token_bucket_rate_limit_429` | server-rate-limit | PASS | 18365 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `106_webhook_per_route_isolated_rate_limits` | server-rate-limit | PASS | 9599 | 4 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `107_dlq_capture_secret_redaction_and_http_replay` | dlq | PASS | 12908 | 5 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `108_dlq_full_replay_and_failed_replay_tracking` | dlq | PASS | 21674 | 3 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `109_rss_feed_read_rss2_live_http_mock` | rss-atom | PASS | 2783 | 2 nodes, 1 HTTP req(s) verified |
| `110_rss_feed_read_atom1_inline_and_namespaces` | rss-atom | PASS | 166 | 2 node run(s), exact output match |
| `111_rss_feed_read_malformed_xml_and_xxe_safety` | security | PASS | 134 | 5 nodes, 2 HTTP req(s) verified |
| `112_spreadsheet_xlsx_write_and_read_roundtrip` | spreadsheet-xlsx | PASS | 938 | 3 node run(s), exact output match |
| `113_spreadsheet_xlsx_multi_sheet_workbook` | spreadsheet-xlsx | PASS | 2251 | 4 node run(s), exact output match |
| `114_spreadsheet_xlsx_formula_injection_sanitization` | security | PASS | 2896 | 4 node run(s), exact output match |
| `115_spreadsheet_xlsx_zip_bomb_16mib_rejection` | security | PASS | 34091 | guard/error matched expected '16 MiB' |
| `116_datetime_business_days_and_holidays` | datetime | PASS | 188 | 4 node run(s), exact output match |
| `117_datetime_round_start_end_and_iana_timezones` | datetime | PASS | 110 | 6 node run(s), exact output match |
| `118_split_in_batches_loop_over_items_v3` | flow-control | PASS | 161 | 11 node run(s), exact output match |
| `119_respond_to_webhook_binary_xlsx_download` | server-binary | PASS | 5945 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `120_respond_to_webhook_custom_status_headers_and_redirect` | server-binary | PASS | 5343 | 3 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `121_e2e_rss_to_xlsx_to_sse_ai_agent_pipeline` | e2e-pass7 | PASS | 6191 | 11 nodes, 2 HTTP req(s) verified |
| `122_e2e_webhook_rate_limit_dlq_recovery_and_metrics` | e2e-pass7 | PASS | 6610 | 5 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `123_workflow_versioning_immutable_history_and_sha256` | versioning | PASS | 3528 | 4 revision save(s) + semantic diff/rollback/audit verified |
| `124_workflow_semantic_diff_nodes_edges_and_params` | versioning | PASS | 2993 | 2 revision save(s) + semantic diff/rollback/audit verified |
| `125_workflow_diff_breaking_trigger_webhook_credential` | versioning | PASS | 3186 | 2 revision save(s) + semantic diff/rollback/audit verified |
| `126_workflow_rollback_immutable_audit_and_live_api` | versioning | PASS | 7874 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `127_multitenant_workflow_and_execution_isolation` | multi-tenant | PASS | 6131 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `128_multitenant_credential_crypto_and_dlq_isolation` | multi-tenant | PASS | 9559 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `129_multitenant_rbac_viewer_executor_editor_enforcement` | multi-tenant | PASS | 10555 | 10 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `130_webhook_idempotency_key_dedup_no_side_effect_replay` | idempotency | PASS | 11164 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `131_webhook_idempotency_key_payload_mismatch_409` | idempotency | PASS | 9382 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `132_webhook_idempotency_key_ttl_expiry_and_reexec` | idempotency | PASS | 12228 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `133_crypto_ed25519_rfc8032_sign_and_verify_vectors` | crypto | PASS | 4249 | 4 node run(s), exact output match |
| `134_crypto_ed25519_tamper_and_malleability_rejection` | security | PASS | 1435 | 3 node run(s), exact output match |
| `135_crypto_aes_256_gcm_encrypt_decrypt_aad_and_tamper` | crypto | PASS | 301 | 7 nodes, 1 error(s) routed |
| `136_crypto_pbkdf2_sha256_sha512_and_hmac_sha512` | crypto | PASS | 115 | 6 node run(s), exact output match |
| `137_compression_zlib_deflate_and_levels_roundtrip` | binary | PASS | 228 | 8 node run(s), exact output match |
| `138_template_handlebars_escaping_and_raw_stache` | templating | PASS | 99 | 3 node run(s), exact output match |
| `139_template_handlebars_loops_conditionals_helpers_partials` | templating | PASS | 190 | 3 node run(s), exact output match |
| `140_markdown_gfm_tables_tasks_strikethrough_and_xss_guard` | templating | PASS | 98 | 3 node run(s), exact output match |
| `141_template_to_markdown_to_email_report_pipeline` | templating | PASS | 165 | 4 node run(s), exact output match |
| `142_merge_combine_by_sql_joins_and_aggregations` | sql-transform | PASS | 667 | 4 node run(s), exact output match |
| `143_merge_and_filter_sql_readonly_injection_guard` | security | PASS | 479 | 4 nodes, 2 error(s) routed |
| `144_filter_sql_mode_where_clause_dual_output` | sql-transform | PASS | 270 | 4 node run(s), exact output match |
| `145_dedupe_persistent_cross_execution_sqlite_window` | dedupe | PASS | 791261 | 3 cross-execution SQLite WAL run(s) verified |
| `146_durable_queue_publish_consume_ack_priority` | durable-queue | PASS | 1403 | 6 node run(s), exact output match |
| `147_durable_queue_visibility_timeout_redelivery_and_stale_ack` | durable-queue | PASS | 749 | 7 node run(s), exact output match |
| `148_durable_queue_nack_max_deliveries_auto_dlq_and_requeue` | durable-queue | PASS | 1352 | 11 node run(s), exact output match |
| `149_durable_queue_visibility_expiry_auto_dlq` | durable-queue | PASS | 1051 | 6 node run(s), exact output match |
| `150_e2e_idempotent_signed_webhook_to_durable_queue_and_template_email` | e2e-pass8 | PASS | 6026 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `151_e2e_multitenant_versioned_deploy_diff_rollback_and_idempotency` | e2e-pass8 | PASS | 8189 | 8 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `152_e2e_sql_merge_aes_gcm_compress_and_ed25519_attestation` | e2e-pass8 | PASS | 1048 | 10 node run(s), exact output match |
| `153_debugger_breakpoint_item_snapshots_and_halt` | debugger | PASS | 107 | debugger verified 2 step(s) (stopped_at=Some("EnrichOrder"), zero-leak=0) |
| `154_debugger_expression_traces_and_branch_routing` | debugger | PASS | 83 | debugger verified 4 step(s) (stopped_at=None, zero-leak=0) |
| `155_debugger_strict_secret_redaction_zero_leak` | security | PASS | 2192 | debugger verified 2 step(s) (stopped_at=Some("CopyHeaders"), zero-leak=4) |
| `156_debugger_multi_node_loop_and_error_capture` | debugger | PASS | 174 | debugger verified 7 step(s) (stopped_at=None, zero-leak=0) |
| `157_profiler_per_node_percentiles_and_throughput` | profiler | PASS | 1277 | profiler verified 12 runs across 3 node(s) (p50=91us p95=106us max=106us) |
| `158_profiler_branching_etl_flamegraph_breakdown` | profiler | PASS | 183 | profiler verified 6 runs across 4 node(s) (p50=19us p95=24us max=24us) |
| `159_webhook_linear_hmac_sha256_verify_and_replay` | webhooks-verify | PASS | 101 | 2 nodes, 2 error(s) routed |
| `160_webhook_shopify_hmac_sha256_base64_verify` | webhooks-verify | PASS | 79 | 2 nodes, 2 error(s) routed |
| `161_webhook_slack_v0_official_vector_and_replay_guard` | webhooks-verify | PASS | 123 | 2 nodes, 2 error(s) routed |
| `162_webhook_twilio_hmac_sha1_official_vector_sorted_params` | webhooks-verify | PASS | 98 | 2 nodes, 1 error(s) routed |
| `163_webhook_ed25519_signature_live_server_verify` | server | PASS | 6094 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `164_webhook_multi_provider_live_server_routing` | server | PASS | 14671 | 8 live webhook round-trip(s) + 4 SQLite execution(s) verified |
| `165_oauth2_auto_refresh_on_401_and_sqlite_persist` | oauth2 | PASS | 607420 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (2 node(s)) |
| `166_oauth2_refresh_token_rotation_chained_nodes` | oauth2 | PASS | 268440 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (3 node(s)) |
| `167_oauth2_refresh_zero_secret_leak_in_history_and_debug` | security | PASS | 343315 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (2 node(s)) |
| `168_oauth2_refresh_failure_and_ssrf_token_url_guard` | security | PASS | 330847 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (0 node(s)) |
| `169_yaml_parse_and_serialize_roundtrip` | formats | PASS | 143 | 4 node run(s), exact output match |
| `170_yaml_malformed_and_depth_cap_rejection` | security | PASS | 68 | 2 nodes, 3 error(s) routed |
| `171_toml_parse_and_serialize_roundtrip` | formats | PASS | 99 | 4 node run(s), exact output match |
| `172_toml_malformed_duplicate_key_and_depth_cap` | security | PASS | 49 | 2 nodes, 2 error(s) routed |
| `173_xml_hardened_roundtrip_attrs_cdata_entities` | formats | PASS | 1544 | 4 node run(s), exact output match |
| `174_xml_xxe_doctype_and_depth_cap_rejection` | security | PASS | 66 | 2 nodes, 3 error(s) routed |
| `175_format_pipeline_yaml_to_toml_to_xml_roundtrip` | formats | PASS | 123 | 6 node run(s), exact output match |
| `176_fts5_execution_search_and_ranking` | fts5-search | PASS | 6043 | FTS5 search verified 4 query(ies) over 2 persisted execution(s) |
| `177_fts5_execution_search_secret_redaction` | security | PASS | 8392 | FTS5 search verified 4 query(ies) over 2 persisted execution(s) |
| `178_fts5_execution_search_multitenant_rest_api` | server | PASS | 15242 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `179_e2e_shopify_webhook_yaml_transform_oauth2_sync` | e2e-pass9 | PASS | 45191 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `180_e2e_slack_v0_command_toml_xml_and_fts5_search` | e2e-pass9 | PASS | 12987 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `181_e2e_twilio_linear_webhooks_to_sql_and_redacted_debug` | e2e-pass9 | PASS | 314 | debugger verified 4 step(s) (stopped_at=Some("ReParseYaml"), zero-leak=1) |
| `182_e2e_full_pass9_governance_observability_pipeline` | e2e-pass9 | PASS | 1169 | profiler verified 8 runs across 6 node(s) (p50=122us p95=155us max=155us) |
| `183_api_v1_x_n8n_api_key_auth_and_scopes` | api-v1 | PASS | 18058 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `184_api_v1_workflows_crud_and_activate_deactivate` | api-v1 | PASS | 35670 | 11 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `185_api_v1_workflows_cursor_pagination_and_filters` | api-v1 | PASS | 27592 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `186_api_v1_tags_crud_and_workflow_tags_assignment` | api-v1 | PASS | 14346 | 10 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `187_api_v1_executions_list_paginate_get_and_delete` | api-v1 | PASS | 10527 | 8 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `188_api_v1_executions_retry_failed_and_reject_success` | api-v1 | PASS | 8887 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `189_api_v1_credentials_crud_pagination_and_zero_secret_leak` | api-v1 | PASS | 5630 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `190_api_v1_audit_risk_report_live_findings` | security | PASS | 5835 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `191_api_v1_multitenant_control_plane_isolation` | security | PASS | 6192 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `192_api_v1_dlq_idempotent_replay_and_purge_http` | resilience | PASS | 23026 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `193_circuit_breaker_closed_to_open_trip_and_short_circuit` | resilience | PASS | 5979 | resilience scenario verified across 4 step(s) |
| `194_circuit_breaker_open_to_half_open_probe_to_closed` | resilience | PASS | 21578 | resilience scenario verified across 5 step(s) |
| `195_circuit_breaker_half_open_probe_failure_reopens` | resilience | PASS | 17104 | resilience scenario verified across 4 step(s) |
| `196_circuit_breaker_on_error_continue_error_output_fallback` | resilience | PASS | 104 | resilience scenario verified across 2 step(s) |
| `197_circuit_breaker_isolated_keys_across_nodes` | resilience | PASS | 86 | resilience scenario verified across 2 step(s) |
| `198_bulkhead_bounded_concurrency_cap_and_rejection` | resilience | PASS | 100537 | bulkhead 'bh-198' verified (ok=2, rejected=3, peak=2, active=0) |
| `199_bulkhead_raii_permit_release_on_node_error` | resilience | PASS | 143 | resilience scenario verified across 2 step(s) |
| `200_bulkhead_acquire_timeout_queueing_and_success` | resilience | PASS | 76892 | bulkhead 'bh-200' verified (ok=3, rejected=0, peak=1, active=0) |
| `201_dlq_idempotent_replay_zero_double_delivery` | resilience | PASS | 6769 | persistent DLQ capture + idempotent replay (zero double-delivery) + purge verified |
| `202_dlq_circuit_open_capture_recovery_and_purge` | resilience | PASS | 12478 | persistent DLQ capture + idempotent replay (zero double-delivery) + purge verified |
| `203_e2e_16node_ecommerce_order_fulfillment_saga` | e2e-pass10 | PASS | 20423 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `204_e2e_18node_saas_billing_dunning_and_error_workflow` | e2e-pass10 | PASS | 7759 | 18 nodes, 1 HTTP req(s) verified |
| `205_e2e_17node_incident_response_slack_linear_oauth2_rag` | e2e-pass10 | PASS | 45041 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `206_e2e_16node_gdpr_data_export_csv_xlsx_zip_s3_archive` | e2e-pass10 | PASS | 11614 | 16 nodes, 1 HTTP req(s) verified |
| `207_e2e_15node_multi_channel_webhook_dedupe_queue_etl` | e2e-pass10 | PASS | 16178 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `208_e2e_19node_resilient_circuit_breaker_bulkhead_dlq_suite` | e2e-pass10 | PASS | 1760 | 18 nodes, 1 HTTP req(s) verified |
| `209_e2e_16node_api_v1_controlled_canary_deploy_and_audit` | e2e-pass10 | PASS | 28878 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `210_e2e_18node_supply_chain_xml_edi_toml_yaml_sql_pipeline` | e2e-pass10 | PASS | 2876 | 18 node run(s), exact output match |
| `211_e2e_17node_ai_customer_support_router_sse_template_crm` | e2e-pass10 | PASS | 31526 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `212_e2e_20node_enterprise_revops_oauth2_hmac_xml_yaml_redis_s3` | e2e-pass10 | PASS | 56768 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `213_sse_live_execution_event_stream_lifecycle` | sse-stream | PASS | 17374 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `214_sse_stream_last_event_id_resume` | sse-stream | PASS | 15557 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `215_sse_stream_execution_error_lifecycle` | sse-stream | PASS | 20644 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `216_sse_stream_strict_secret_redaction` | sse-stream | PASS | 19806 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `217_sse_stream_tenant_isolation_and_scope_rbac` | sse-stream | PASS | 28159 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `218_sse_stream_retry_execution_continuity` | sse-stream | PASS | 21416 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `219_webhook_capture_list_and_inspect_redacted_auth` | webhook-replay | PASS | 13583 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `220_webhook_replay_dry_run_vs_apply_updated_workflow` | webhook-replay | PASS | 27818 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `221_webhook_capture_header_auth_redacted_replay` | webhook-replay | PASS | 21373 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `222_webhook_capture_failed_execution_and_replay_recovery` | webhook-replay | PASS | 18872 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `223_webhook_capture_tenant_isolation_and_pagination` | webhook-replay | PASS | 34557 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `224_webhook_capture_multiple_replays_counter_tracking` | webhook-replay | PASS | 18123 | 4 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `225_secrets_env_provider_and_expr_interpolation` | secrets | PASS | 5634 | 2 nodes, 1 HTTP req(s) verified |
| `226_secrets_vault_kv2_live_http_client_and_ttl_cache` | secrets | PASS | 5708 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `227_secrets_vault_kv2_nested_path_and_hash_field` | secrets | PASS | 10638 | 3 external-secrets / atomic key-rotation assertion(s) verified |
| `228_secrets_aws_secrets_manager_sigv4_live_mock` | secrets | PASS | 11027 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `229_secrets_aws_sigv4_ttl_cache_hit_and_expiry` | secrets | PASS | 10828 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `230_secrets_workflow_vault_aws_env_wire_delivery_zero_leak` | secrets | PASS | 25342 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `231_secrets_rotate_atomic_multitenant_and_wrong_key_rollback` | secrets | PASS | 12634 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `232_secrets_rotate_live_server_zero_downtime_api` | secrets | PASS | 18077 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `233_schedule_6field_seconds_named_days_months_and_macros` | schedule-engine | PASS | 91 | 6 DST-aware cron schedule & misfire case(s) verified |
| `234_schedule_dst_spring_forward_gap_adjustment` | schedule-engine | PASS | 26 | 2 DST-aware cron schedule & misfire case(s) verified |
| `235_schedule_dst_fall_back_zero_double_fire` | schedule-engine | PASS | 23 | 2 DST-aware cron schedule & misfire case(s) verified |
| `236_schedule_fixed_offsets_southern_hemisphere_and_leap_year` | schedule-engine | PASS | 61 | 5 DST-aware cron schedule & misfire case(s) verified |
| `237_schedule_misfire_policies_skip_run_once_catch_up` | schedule-engine | PASS | 254 | 3 DST-aware cron schedule & misfire case(s) verified |
| `238_schedule_live_server_cron_misfire_ticks` | schedule-engine | PASS | 7206 | 2 deterministic cron tick(s) (3 live + dry-run verified) |
| `239_schedule_api_v1_next_and_trigger_node_dst_misfire` | schedule-engine | PASS | 6532 | 2 live webhook round-trip(s) + 0 SQLite execution(s) verified |
| `240_e2e_pass11_sse_stream_external_secrets_webhook_replay` | e2e-pass11 | PASS | 34638 | 5 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `241_e2e_pass11_zero_downtime_key_rotation_saas_billing` | e2e-pass11 | PASS | 16267 | 4 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `242_e2e_pass11_cron_dst_misfire_reporting_pipeline` | e2e-pass11 | PASS | 1003 | 4 node run(s), exact output match |
| `243_e2e_pass11_vault_env_secrets_sqlite_yaml_etl_pipeline` | e2e-pass11 | PASS | 29439 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `244_e2e_pass11_full_control_plane_sse_replay_rotate_schedule_audit` | e2e-pass11 | PASS | 18341 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
