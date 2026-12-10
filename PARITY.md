# Parity Scoreboard — n8n-rs

Upstream target: `n8n-io/n8n (TypeScript/Node.js)`

**Recorded Corpus Score:** `350/350` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_set_and_if_branching` | branching | PASS | 370 | 3 node run(s), exact output match |
| `02_merge_and_aggregate` | merge | PASS | 124 | 4 node run(s), exact output match |
| `03_if_v2_and_or_regex` | branching | PASS | 1252 | 3 node run(s), exact output match |
| `04_switch_multi_output_fallback` | branching | PASS | 163 | 6 node run(s), exact output match |
| `05_complex_expressions` | expressions | PASS | 252 | 2 node run(s), exact output match |
| `06_set_v3_and_legacy_keep_only` | transform | PASS | 73 | 3 node run(s), exact output match |
| `07_merge_combine_by_field` | merge | PASS | 103 | 5 node run(s), exact output match |
| `08_merge_choose_branch` | merge | PASS | 65 | 5 node run(s), exact output match |
| `09_etl_split_filter_sort_limit_aggregate` | etl | PASS | 188 | 6 node run(s), exact output match |
| `10_remove_duplicates` | etl | PASS | 56 | 2 node run(s), exact output match |
| `11_split_in_batches_loop` | loop | PASS | 144 | 9 node run(s), exact output match |
| `12_disabled_node_passthrough` | workflow-meta | PASS | 2432 | 3 node run(s), exact output match |
| `13_pin_data_override` | workflow-meta | PASS | 74 | 2 node run(s), exact output match |
| `14_continue_on_fail_and_error_output` | error-handling | PASS | 84 | 5 nodes, 2 error(s) routed |
| `15_webhook_and_noop` | triggers | PASS | 78 | 4 node run(s), exact output match |
| `16_http_request_mock_server` | http-io | PASS | 22074 | 4 nodes, 3 HTTP req(s) verified |
| `17_code_node_all_items` | code-sandbox | PASS | 878 | 2 node run(s), exact output match |
| `18_code_node_each_item` | code-sandbox | PASS | 2303 | 2 node run(s), exact output match |
| `19_code_node_sandbox_timeout` | code-sandbox | PASS | 150 | 3 nodes, 1 error(s) routed |
| `20_schedule_trigger_cron` | triggers | PASS | 216 | 2 node run(s), exact output match |
| `21_respond_to_webhook` | http-io | PASS | 101 | 3 nodes, webhook response verified |
| `22_execute_workflow_subworkflow` | subworkflow | PASS | 148 | 3 node run(s), exact output match |
| `23_execute_workflow_cycle_guard` | subworkflow | PASS | 181 | guard/error matched expected 'sub-workflow recursion depth limit (3) exceeded' |
| `24_datetime_operations` | datetime | PASS | 146 | 5 node run(s), exact output match |
| `25_crypto_hmac_webhook_sig` | crypto | PASS | 253 | 6 node run(s), exact output match |
| `26_html_extraction` | parsing | PASS | 114 | 3 node run(s), exact output match |
| `27_xml_roundtrip` | parsing | PASS | 107 | 3 node run(s), exact output match |
| `28_csv_extract_and_build` | parsing | PASS | 115 | 4 node run(s), exact output match |
| `29_compare_datasets_4way` | merge | PASS | 150 | 8 node run(s), exact output match |
| `30_encrypted_credentials_http_mock` | security | PASS | 24149 | 3 nodes, 2 HTTP req(s) verified |
| `31_live_webhook_server_roundtrip` | server | PASS | 22095 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `32_wait_node_pipeline` | flow | PASS | 4210 | 3 node run(s), exact output match |
| `33_sql_parameterized_etl` | sql | PASS | 512 | 4 node run(s), exact output match |
| `34_binary_gzip_compression_roundtrip` | binary | PASS | 2448 | 5 node run(s), exact output match |
| `35_binary_zip_archive_roundtrip` | binary | PASS | 234 | 5 node run(s), exact output match |
| `36_summarize_groupby_aggregations` | etl | PASS | 109 | 2 node run(s), exact output match |
| `37_rename_keys_item_lists_edit_fields` | transform | PASS | 244 | 6 node run(s), exact output match |
| `38_expression_helpers_luxon_env_vars` | expressions | PASS | 173 | 3 node run(s), exact output match |
| `39_error_trigger_workflow_routing` | error-handling | PASS | 184 | 2 nodes, 1 error(s) routed |
| `40_email_send_mock_sink_and_markdown_newsletter` | messaging | PASS | 12753 | 5 node run(s), exact output match |
| `41_jwt_hs256_sign_verify_auth` | security | PASS | 154 | 4 nodes, 1 error(s) routed |
| `42_http_request_retry_503_backoff` | http-io | PASS | 50644 | 2 nodes, 3 HTTP req(s) verified |
| `43_webhook_hmac_sha256_auth` | security | PASS | 45474 | 6 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `44_cron_scheduler_deterministic_tick` | scheduler | PASS | 29047 | 4 deterministic cron tick(s) (3 live + dry-run verified) |
| `45_ecommerce_order_sync_10_node_saas` | saas-e2e | PASS | 74221 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `46_postgres_url_and_named_bindings` | sql | PASS | 756 | 4 node run(s), exact output match |
| `47_execute_workflow_ab_cycle_rejection` | subworkflow | PASS | 97 | guard/error matched expected 'sub-workflow cycle detected at node 'CallBackToA': wf-a -> wf-b -> wf-a' |
| `48_execute_workflow_each_item_context` | subworkflow | PASS | 205 | 3 node run(s), exact output match |
| `49_compare_datasets_fuzzy_and_mix` | merge | PASS | 252 | 4 node run(s), exact output match |
| `50_html_css_scraping_advanced` | parsing | PASS | 5408 | 2 node run(s), exact output match |
| `51_graphql_query_and_mutation` | http-io | PASS | 28026 | 3 nodes, 2 HTTP req(s) verified |
| `52_wait_resume_webhook_token` | server | PASS | 36770 | 2 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `53_ssrf_blocklist_private_and_metadata` | security | PASS | 229 | 3 nodes, 8 HTTP req(s) verified |
| `54_ssrf_redirect_to_metadata_blocked` | security | PASS | 5559 | guard/error matched expected 'SSRF blocked request to 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'' |
| `55_http_response_byte_cap_guard` | security | PASS | 1587 | guard/error matched expected 'http response exceeded maximum allowed size (512 bytes)' |
| `56_code_node_array_object_helpers` | code-sandbox | PASS | 4872 | 2 node run(s), exact output match |
| `57_code_node_prototype_pollution_immune` | security | PASS | 171 | 2 node run(s), exact output match |
| `58_code_node_oom_and_regex_dos_defense` | security | PASS | 32599 | 4 nodes, 2 error(s) routed |
| `59_credential_key_rotation_and_zero_leak` | security | PASS | 22364 | 3 nodes, 1 HTTP req(s) verified |
| `60_execution_queue_concurrency_and_retry` | queue | PASS | 20055 | 4 concurrent jobs + failed-node retry ('GateStep') verified |
| `61_postgres_crud_returning_and_tx_rollback` | sql | PASS | 1722 | 6 nodes, 1 error(s) routed |
| `62_ai_agent_multi_turn_tool_calling` | ai-agent | PASS | 43027 | 3 nodes, 4 HTTP req(s) verified |
| `63_ai_agent_max_iterations_loop_guard` | ai-agent | PASS | 16007 | 3 nodes, 3 HTTP req(s) verified |
| `64_ai_agent_subworkflow_tool_and_templates` | ai-agent | PASS | 11866 | 2 nodes, 2 HTTP req(s) verified |
| `65_rag_text_splitter_recursive_chunks` | ai-rag | PASS | 192 | 3 node run(s), exact output match |
| `66_rag_embeddings_and_vector_store_topk` | ai-rag | PASS | 381 | 6 node run(s), exact output match |
| `67_rag_end_to_end_openai_grounded_answer` | ai-rag | PASS | 16356 | 7 nodes, 4 HTTP req(s) verified |
| `68_ai_agent_vector_store_tool_rag` | ai-rag | PASS | 11405 | 5 nodes, 2 HTTP req(s) verified |
| `69_webhook_multipart_binary_upload` | server | PASS | 22495 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `70_webhook_multipart_413_size_cap` | security | PASS | 19129 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `71_http_request_multipart_binary_upload` | http-io | PASS | 4673 | 3 nodes, 1 HTTP req(s) verified |
| `72_observability_healthz_readyz_prometheus_metrics` | observability | PASS | 57801 | 6 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `73_postgres_batch_upsert_and_join_etl` | sql | PASS | 3845 | 3 node run(s), exact output match |
| `74_postgres_error_trigger_dead_letter_routing` | error-handling | PASS | 3638 | 2 nodes, 1 error(s) routed |
| `75_complex_compare_merge_subworkflow_fanout` | saas-e2e | PASS | 336 | 10 node run(s), exact output match |
| `76_ai_embeddings_ssrf_and_credential_zero_leak` | security | PASS | 18810 | 3 nodes, 1 HTTP req(s) verified |
| `77_jmespath_filter_projection_pipe_sort` | expressions | PASS | 208 | 2 node run(s), exact output match |
| `78_jmespath_flatten_builtins_multiselect` | expressions | PASS | 205 | 2 node run(s), exact output match |
| `79_expr_input_all_first_last_item_json` | expressions | PASS | 334 | 2 node run(s), exact output match |
| `80_expr_cross_node_refs_and_item_index` | expressions | PASS | 923 | 3 node run(s), exact output match |
| `81_expr_run_index_execution_and_workflow_meta` | expressions | PASS | 208 | 8 node run(s), exact output match |
| `82_aws_s3_sigv4_canonical_signing_vector` | integrations-s3 | PASS | 12846 | 3 nodes, 2 HTTP req(s) verified |
| `83_aws_s3_crud_put_list_head_delete` | integrations-s3 | PASS | 30462 | 7 nodes, 5 HTTP req(s) verified |
| `84_aws_s3_binary_payload_roundtrip` | integrations-s3 | PASS | 10240 | 5 nodes, 2 HTTP req(s) verified |
| `85_aws_s3_ssrf_and_credential_zero_leak` | security | PASS | 8298 | guard/error matched expected 'SSRF blocked' |
| `86_stripe_customers_and_charges_form_encoded` | integrations-stripe | PASS | 9870 | 3 nodes, 2 HTTP req(s) verified |
| `87_stripe_payment_intents_and_invoices` | integrations-stripe | PASS | 29697 | 5 nodes, 4 HTTP req(s) verified |
| `88_stripe_webhook_replay_window_accept_and_reject` | integrations-stripe | PASS | 123 | 2 nodes, 2 error(s) routed |
| `89_stripe_live_webhook_server_replay_guard` | server | PASS | 25593 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `90_github_issues_and_comments_live_mock` | integrations-github | PASS | 21068 | 4 nodes, 3 HTTP req(s) verified |
| `91_github_pull_requests_and_releases_live_mock` | integrations-github | PASS | 16930 | 4 nodes, 3 HTTP req(s) verified |
| `92_github_webhook_x_hub_signature_256` | integrations-github | PASS | 96 | 2 nodes, 1 error(s) routed |
| `93_slack_post_update_and_reactions_live_mock` | integrations-slack | PASS | 25882 | 5 nodes, 4 HTTP req(s) verified |
| `94_slack_block_kit_json_builder` | integrations-slack | PASS | 4509 | 2 nodes, 1 HTTP req(s) verified |
| `95_redis_resp2_kv_set_ex_get_incr_del` | integrations-redis | PASS | 21385 | 7 node run(s), exact output match |
| `96_redis_resp3_hash_list_and_pubsub` | integrations-redis | PASS | 17024 | 6 node run(s), exact output match |
| `97_redis_auth_and_error_routing` | integrations-redis | PASS | 23863 | 3 nodes, 1 error(s) routed |
| `98_jmespath_cross_node_aggregation_pipeline` | expressions | PASS | 223 | 3 node run(s), exact output match |
| `99_github_slack_s3_incident_automation` | saas-e2e | PASS | 17323 | 5 nodes, 3 HTTP req(s) verified |
| `100_e2e_stripe_pg_redis_s3_ai_slack_pipeline` | saas-e2e | PASS | 67130 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `101_integrations_ssrf_and_encrypted_cred_zero_leak` | security | PASS | 11468 | guard/error matched expected 'SSRF blocked' |
| `102_ai_agent_sse_streaming_assembly` | ai-agent-sse | PASS | 3238 | 2 nodes, 1 HTTP req(s) verified |
| `103_ai_agent_sse_streaming_tool_calls` | ai-agent-sse | PASS | 10703 | 2 nodes, 2 HTTP req(s) verified |
| `104_ai_agent_sse_stream_token_and_byte_caps` | security | PASS | 12536 | 5 nodes, 2 HTTP req(s) verified |
| `105_webhook_token_bucket_rate_limit_429` | server-rate-limit | PASS | 46518 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `106_webhook_per_route_isolated_rate_limits` | server-rate-limit | PASS | 28211 | 4 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `107_dlq_capture_secret_redaction_and_http_replay` | dlq | PASS | 36265 | 5 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `108_dlq_full_replay_and_failed_replay_tracking` | dlq | PASS | 41520 | 3 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `109_rss_feed_read_rss2_live_http_mock` | rss-atom | PASS | 3673 | 2 nodes, 1 HTTP req(s) verified |
| `110_rss_feed_read_atom1_inline_and_namespaces` | rss-atom | PASS | 126 | 2 node run(s), exact output match |
| `111_rss_feed_read_malformed_xml_and_xxe_safety` | security | PASS | 113 | 5 nodes, 2 HTTP req(s) verified |
| `112_spreadsheet_xlsx_write_and_read_roundtrip` | spreadsheet-xlsx | PASS | 827 | 3 node run(s), exact output match |
| `113_spreadsheet_xlsx_multi_sheet_workbook` | spreadsheet-xlsx | PASS | 8233 | 4 node run(s), exact output match |
| `114_spreadsheet_xlsx_formula_injection_sanitization` | security | PASS | 2019 | 4 node run(s), exact output match |
| `115_spreadsheet_xlsx_zip_bomb_16mib_rejection` | security | PASS | 63616 | guard/error matched expected '16 MiB' |
| `116_datetime_business_days_and_holidays` | datetime | PASS | 132 | 4 node run(s), exact output match |
| `117_datetime_round_start_end_and_iana_timezones` | datetime | PASS | 136 | 6 node run(s), exact output match |
| `118_split_in_batches_loop_over_items_v3` | flow-control | PASS | 183 | 11 node run(s), exact output match |
| `119_respond_to_webhook_binary_xlsx_download` | server-binary | PASS | 15564 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `120_respond_to_webhook_custom_status_headers_and_redirect` | server-binary | PASS | 20952 | 3 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `121_e2e_rss_to_xlsx_to_sse_ai_agent_pipeline` | e2e-pass7 | PASS | 8557 | 11 nodes, 2 HTTP req(s) verified |
| `122_e2e_webhook_rate_limit_dlq_recovery_and_metrics` | e2e-pass7 | PASS | 47894 | 5 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `123_workflow_versioning_immutable_history_and_sha256` | versioning | PASS | 14660 | 4 revision save(s) + semantic diff/rollback/audit verified |
| `124_workflow_semantic_diff_nodes_edges_and_params` | versioning | PASS | 6148 | 2 revision save(s) + semantic diff/rollback/audit verified |
| `125_workflow_diff_breaking_trigger_webhook_credential` | versioning | PASS | 7221 | 2 revision save(s) + semantic diff/rollback/audit verified |
| `126_workflow_rollback_immutable_audit_and_live_api` | versioning | PASS | 46841 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `127_multitenant_workflow_and_execution_isolation` | multi-tenant | PASS | 29948 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `128_multitenant_credential_crypto_and_dlq_isolation` | multi-tenant | PASS | 44063 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `129_multitenant_rbac_viewer_executor_editor_enforcement` | multi-tenant | PASS | 43803 | 10 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `130_webhook_idempotency_key_dedup_no_side_effect_replay` | idempotency | PASS | 22673 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `131_webhook_idempotency_key_payload_mismatch_409` | idempotency | PASS | 22460 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `132_webhook_idempotency_key_ttl_expiry_and_reexec` | idempotency | PASS | 32831 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `133_crypto_ed25519_rfc8032_sign_and_verify_vectors` | crypto | PASS | 12077 | 4 node run(s), exact output match |
| `134_crypto_ed25519_tamper_and_malleability_rejection` | security | PASS | 2220 | 3 node run(s), exact output match |
| `135_crypto_aes_256_gcm_encrypt_decrypt_aad_and_tamper` | crypto | PASS | 269 | 7 nodes, 1 error(s) routed |
| `136_crypto_pbkdf2_sha256_sha512_and_hmac_sha512` | crypto | PASS | 121 | 6 node run(s), exact output match |
| `137_compression_zlib_deflate_and_levels_roundtrip` | binary | PASS | 235 | 8 node run(s), exact output match |
| `138_template_handlebars_escaping_and_raw_stache` | templating | PASS | 142 | 3 node run(s), exact output match |
| `139_template_handlebars_loops_conditionals_helpers_partials` | templating | PASS | 121 | 3 node run(s), exact output match |
| `140_markdown_gfm_tables_tasks_strikethrough_and_xss_guard` | templating | PASS | 77 | 3 node run(s), exact output match |
| `141_template_to_markdown_to_email_report_pipeline` | templating | PASS | 138 | 4 node run(s), exact output match |
| `142_merge_combine_by_sql_joins_and_aggregations` | sql-transform | PASS | 626 | 4 node run(s), exact output match |
| `143_merge_and_filter_sql_readonly_injection_guard` | security | PASS | 420 | 4 nodes, 2 error(s) routed |
| `144_filter_sql_mode_where_clause_dual_output` | sql-transform | PASS | 281 | 4 node run(s), exact output match |
| `145_dedupe_persistent_cross_execution_sqlite_window` | dedupe | PASS | 220147 | 3 cross-execution SQLite WAL run(s) verified |
| `146_durable_queue_publish_consume_ack_priority` | durable-queue | PASS | 1787 | 6 node run(s), exact output match |
| `147_durable_queue_visibility_timeout_redelivery_and_stale_ack` | durable-queue | PASS | 1750 | 7 node run(s), exact output match |
| `148_durable_queue_nack_max_deliveries_auto_dlq_and_requeue` | durable-queue | PASS | 1835 | 11 node run(s), exact output match |
| `149_durable_queue_visibility_expiry_auto_dlq` | durable-queue | PASS | 1272 | 6 node run(s), exact output match |
| `150_e2e_idempotent_signed_webhook_to_durable_queue_and_template_email` | e2e-pass8 | PASS | 13356 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `151_e2e_multitenant_versioned_deploy_diff_rollback_and_idempotency` | e2e-pass8 | PASS | 29684 | 8 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `152_e2e_sql_merge_aes_gcm_compress_and_ed25519_attestation` | e2e-pass8 | PASS | 1870 | 10 node run(s), exact output match |
| `153_debugger_breakpoint_item_snapshots_and_halt` | debugger | PASS | 200 | debugger verified 2 step(s) (stopped_at=Some("EnrichOrder"), zero-leak=0) |
| `154_debugger_expression_traces_and_branch_routing` | debugger | PASS | 143 | debugger verified 4 step(s) (stopped_at=None, zero-leak=0) |
| `155_debugger_strict_secret_redaction_zero_leak` | security | PASS | 7840 | debugger verified 2 step(s) (stopped_at=Some("CopyHeaders"), zero-leak=4) |
| `156_debugger_multi_node_loop_and_error_capture` | debugger | PASS | 217 | debugger verified 7 step(s) (stopped_at=None, zero-leak=0) |
| `157_profiler_per_node_percentiles_and_throughput` | profiler | PASS | 1049 | profiler verified 12 runs across 3 node(s) (p50=70us p95=98us max=98us) |
| `158_profiler_branching_etl_flamegraph_breakdown` | profiler | PASS | 166 | profiler verified 6 runs across 4 node(s) (p50=15us p95=24us max=24us) |
| `159_webhook_linear_hmac_sha256_verify_and_replay` | webhooks-verify | PASS | 107 | 2 nodes, 2 error(s) routed |
| `160_webhook_shopify_hmac_sha256_base64_verify` | webhooks-verify | PASS | 96 | 2 nodes, 2 error(s) routed |
| `161_webhook_slack_v0_official_vector_and_replay_guard` | webhooks-verify | PASS | 116 | 2 nodes, 2 error(s) routed |
| `162_webhook_twilio_hmac_sha1_official_vector_sorted_params` | webhooks-verify | PASS | 104 | 2 nodes, 1 error(s) routed |
| `163_webhook_ed25519_signature_live_server_verify` | server | PASS | 18127 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `164_webhook_multi_provider_live_server_routing` | server | PASS | 47864 | 8 live webhook round-trip(s) + 4 SQLite execution(s) verified |
| `165_oauth2_auto_refresh_on_401_and_sqlite_persist` | oauth2 | PASS | 460151 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (2 node(s)) |
| `166_oauth2_refresh_token_rotation_chained_nodes` | oauth2 | PASS | 313829 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (3 node(s)) |
| `167_oauth2_refresh_zero_secret_leak_in_history_and_debug` | security | PASS | 279176 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (2 node(s)) |
| `168_oauth2_refresh_failure_and_ssrf_token_url_guard` | security | PASS | 319496 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (0 node(s)) |
| `169_yaml_parse_and_serialize_roundtrip` | formats | PASS | 134 | 4 node run(s), exact output match |
| `170_yaml_malformed_and_depth_cap_rejection` | security | PASS | 724 | 2 nodes, 3 error(s) routed |
| `171_toml_parse_and_serialize_roundtrip` | formats | PASS | 108 | 4 node run(s), exact output match |
| `172_toml_malformed_duplicate_key_and_depth_cap` | security | PASS | 47 | 2 nodes, 2 error(s) routed |
| `173_xml_hardened_roundtrip_attrs_cdata_entities` | formats | PASS | 90 | 4 node run(s), exact output match |
| `174_xml_xxe_doctype_and_depth_cap_rejection` | security | PASS | 1356 | 2 nodes, 3 error(s) routed |
| `175_format_pipeline_yaml_to_toml_to_xml_roundtrip` | formats | PASS | 126 | 6 node run(s), exact output match |
| `176_fts5_execution_search_and_ranking` | fts5-search | PASS | 6773 | FTS5 search verified 4 query(ies) over 2 persisted execution(s) |
| `177_fts5_execution_search_secret_redaction` | security | PASS | 6992 | FTS5 search verified 4 query(ies) over 2 persisted execution(s) |
| `178_fts5_execution_search_multitenant_rest_api` | server | PASS | 21227 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `179_e2e_shopify_webhook_yaml_transform_oauth2_sync` | e2e-pass9 | PASS | 32187 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `180_e2e_slack_v0_command_toml_xml_and_fts5_search` | e2e-pass9 | PASS | 26379 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `181_e2e_twilio_linear_webhooks_to_sql_and_redacted_debug` | e2e-pass9 | PASS | 311 | debugger verified 4 step(s) (stopped_at=Some("ReParseYaml"), zero-leak=1) |
| `182_e2e_full_pass9_governance_observability_pipeline` | e2e-pass9 | PASS | 1185 | profiler verified 8 runs across 6 node(s) (p50=120us p95=158us max=158us) |
| `183_api_v1_x_n8n_api_key_auth_and_scopes` | api-v1 | PASS | 28685 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `184_api_v1_workflows_crud_and_activate_deactivate` | api-v1 | PASS | 49455 | 11 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `185_api_v1_workflows_cursor_pagination_and_filters` | api-v1 | PASS | 31697 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `186_api_v1_tags_crud_and_workflow_tags_assignment` | api-v1 | PASS | 55051 | 10 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `187_api_v1_executions_list_paginate_get_and_delete` | api-v1 | PASS | 30649 | 8 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `188_api_v1_executions_retry_failed_and_reject_success` | api-v1 | PASS | 28573 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `189_api_v1_credentials_crud_pagination_and_zero_secret_leak` | api-v1 | PASS | 23414 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `190_api_v1_audit_risk_report_live_findings` | security | PASS | 22565 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `191_api_v1_multitenant_control_plane_isolation` | security | PASS | 40202 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `192_api_v1_dlq_idempotent_replay_and_purge_http` | resilience | PASS | 29072 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `193_circuit_breaker_closed_to_open_trip_and_short_circuit` | resilience | PASS | 22906 | resilience scenario verified across 4 step(s) |
| `194_circuit_breaker_open_to_half_open_probe_to_closed` | resilience | PASS | 23515 | resilience scenario verified across 5 step(s) |
| `195_circuit_breaker_half_open_probe_failure_reopens` | resilience | PASS | 11031 | resilience scenario verified across 4 step(s) |
| `196_circuit_breaker_on_error_continue_error_output_fallback` | resilience | PASS | 124 | resilience scenario verified across 2 step(s) |
| `197_circuit_breaker_isolated_keys_across_nodes` | resilience | PASS | 88 | resilience scenario verified across 2 step(s) |
| `198_bulkhead_bounded_concurrency_cap_and_rejection` | resilience | PASS | 103433 | bulkhead 'bh-198' verified (ok=2, rejected=3, peak=2, active=0) |
| `199_bulkhead_raii_permit_release_on_node_error` | resilience | PASS | 142 | resilience scenario verified across 2 step(s) |
| `200_bulkhead_acquire_timeout_queueing_and_success` | resilience | PASS | 76009 | bulkhead 'bh-200' verified (ok=3, rejected=0, peak=1, active=0) |
| `201_dlq_idempotent_replay_zero_double_delivery` | resilience | PASS | 18178 | persistent DLQ capture + idempotent replay (zero double-delivery) + purge verified |
| `202_dlq_circuit_open_capture_recovery_and_purge` | resilience | PASS | 19621 | persistent DLQ capture + idempotent replay (zero double-delivery) + purge verified |
| `203_e2e_16node_ecommerce_order_fulfillment_saga` | e2e-pass10 | PASS | 36385 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `204_e2e_18node_saas_billing_dunning_and_error_workflow` | e2e-pass10 | PASS | 14016 | 18 nodes, 1 HTTP req(s) verified |
| `205_e2e_17node_incident_response_slack_linear_oauth2_rag` | e2e-pass10 | PASS | 102183 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `206_e2e_16node_gdpr_data_export_csv_xlsx_zip_s3_archive` | e2e-pass10 | PASS | 29723 | 16 nodes, 1 HTTP req(s) verified |
| `207_e2e_15node_multi_channel_webhook_dedupe_queue_etl` | e2e-pass10 | PASS | 46521 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `208_e2e_19node_resilient_circuit_breaker_bulkhead_dlq_suite` | e2e-pass10 | PASS | 12450 | 18 nodes, 1 HTTP req(s) verified |
| `209_e2e_16node_api_v1_controlled_canary_deploy_and_audit` | e2e-pass10 | PASS | 100319 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `210_e2e_18node_supply_chain_xml_edi_toml_yaml_sql_pipeline` | e2e-pass10 | PASS | 1679 | 18 node run(s), exact output match |
| `211_e2e_17node_ai_customer_support_router_sse_template_crm` | e2e-pass10 | PASS | 79854 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `212_e2e_20node_enterprise_revops_oauth2_hmac_xml_yaml_redis_s3` | e2e-pass10 | PASS | 99618 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `213_sse_live_execution_event_stream_lifecycle` | sse-stream | PASS | 32829 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `214_sse_stream_last_event_id_resume` | sse-stream | PASS | 11508 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `215_sse_stream_execution_error_lifecycle` | sse-stream | PASS | 21888 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `216_sse_stream_strict_secret_redaction` | sse-stream | PASS | 18504 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `217_sse_stream_tenant_isolation_and_scope_rbac` | sse-stream | PASS | 23757 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `218_sse_stream_retry_execution_continuity` | sse-stream | PASS | 25968 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `219_webhook_capture_list_and_inspect_redacted_auth` | webhook-replay | PASS | 26210 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `220_webhook_replay_dry_run_vs_apply_updated_workflow` | webhook-replay | PASS | 46493 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `221_webhook_capture_header_auth_redacted_replay` | webhook-replay | PASS | 34807 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `222_webhook_capture_failed_execution_and_replay_recovery` | webhook-replay | PASS | 32417 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `223_webhook_capture_tenant_isolation_and_pagination` | webhook-replay | PASS | 44094 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `224_webhook_capture_multiple_replays_counter_tracking` | webhook-replay | PASS | 59677 | 4 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `225_secrets_env_provider_and_expr_interpolation` | secrets | PASS | 3525 | 2 nodes, 1 HTTP req(s) verified |
| `226_secrets_vault_kv2_live_http_client_and_ttl_cache` | secrets | PASS | 6856 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `227_secrets_vault_kv2_nested_path_and_hash_field` | secrets | PASS | 8283 | 3 external-secrets / atomic key-rotation assertion(s) verified |
| `228_secrets_aws_secrets_manager_sigv4_live_mock` | secrets | PASS | 18997 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `229_secrets_aws_sigv4_ttl_cache_hit_and_expiry` | secrets | PASS | 12118 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `230_secrets_workflow_vault_aws_env_wire_delivery_zero_leak` | secrets | PASS | 35656 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `231_secrets_rotate_atomic_multitenant_and_wrong_key_rollback` | secrets | PASS | 7207 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `232_secrets_rotate_live_server_zero_downtime_api` | secrets | PASS | 15942 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `233_schedule_6field_seconds_named_days_months_and_macros` | schedule-engine | PASS | 83 | 6 DST-aware cron schedule & misfire case(s) verified |
| `234_schedule_dst_spring_forward_gap_adjustment` | schedule-engine | PASS | 24 | 2 DST-aware cron schedule & misfire case(s) verified |
| `235_schedule_dst_fall_back_zero_double_fire` | schedule-engine | PASS | 22 | 2 DST-aware cron schedule & misfire case(s) verified |
| `236_schedule_fixed_offsets_southern_hemisphere_and_leap_year` | schedule-engine | PASS | 72 | 5 DST-aware cron schedule & misfire case(s) verified |
| `237_schedule_misfire_policies_skip_run_once_catch_up` | schedule-engine | PASS | 3526 | 3 DST-aware cron schedule & misfire case(s) verified |
| `238_schedule_live_server_cron_misfire_ticks` | schedule-engine | PASS | 16372 | 2 deterministic cron tick(s) (3 live + dry-run verified) |
| `239_schedule_api_v1_next_and_trigger_node_dst_misfire` | schedule-engine | PASS | 15103 | 2 live webhook round-trip(s) + 0 SQLite execution(s) verified |
| `240_e2e_pass11_sse_stream_external_secrets_webhook_replay` | e2e-pass11 | PASS | 69206 | 5 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `241_e2e_pass11_zero_downtime_key_rotation_saas_billing` | e2e-pass11 | PASS | 37906 | 4 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `242_e2e_pass11_cron_dst_misfire_reporting_pipeline` | e2e-pass11 | PASS | 2997 | 4 node run(s), exact output match |
| `243_e2e_pass11_vault_env_secrets_sqlite_yaml_etl_pipeline` | e2e-pass11 | PASS | 54918 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `244_e2e_pass11_full_control_plane_sse_replay_rotate_schedule_audit` | e2e-pass11 | PASS | 59676 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `245_graphql_typed_query_variables_custom_headers` | graphql-client | PASS | 8853 | 2 nodes, 1 HTTP req(s) verified |
| `246_graphql_mutation_nested_input_and_data_path` | graphql-client | PASS | 2491 | 2 nodes, 1 HTTP req(s) verified |
| `247_graphql_cursor_pagination_pageinfo_multi_page` | graphql-client | PASS | 11080 | 2 nodes, 3 HTTP req(s) verified |
| `248_graphql_pagination_max_pages_and_duplicate_cursor_guard` | graphql-client | PASS | 17212 | 3 nodes, 4 HTTP req(s) verified |
| `249_graphql_errors_detection_fail_vs_partial_data` | graphql-client | PASS | 5791 | 3 nodes, 2 HTTP req(s) verified |
| `250_graphql_oauth2_401_auto_refresh_zero_leak` | graphql-client | PASS | 31681 | 2 nodes, 1 HTTP req(s) verified |
| `251_graphql_api_key_auth_get_method_and_503_retry` | graphql-client | PASS | 25787 | 3 nodes, 3 HTTP req(s) verified |
| `252_graphql_ssrf_metadata_and_private_ip_blocked` | graphql-client | PASS | 124 | guard/error matched expected 'SSRF blocked' |
| `253_protobuf_v3_all_scalar_wire_types_roundtrip` | protobuf-codec | PASS | 176 | 3 node run(s), exact output match |
| `254_protobuf_v3_zigzag_sint32_sint64_wire_bytes` | protobuf-codec | PASS | 92 | 3 node run(s), exact output match |
| `255_protobuf_v3_nested_messages_and_packed_repeated` | protobuf-codec | PASS | 144 | 3 node run(s), exact output match |
| `256_protobuf_v3_unknown_field_preservation_roundtrip` | protobuf-codec | PASS | 145 | 6 node run(s), exact output match |
| `257_protobuf_v3_binary_property_and_webhook_pipeline` | protobuf-codec | PASS | 25220 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `258_protobuf_v3_schemaless_raw_wire_and_inspect` | protobuf-codec | PASS | 145 | 4 node run(s), exact output match |
| `259_protobuf_v3_malformed_varint_and_wire_rejection` | protobuf-codec | PASS | 73 | 2 nodes, 5 error(s) routed |
| `260_protobuf_v3_depth_cap_and_size_cap_dos_defense` | protobuf-codec | PASS | 72 | 3 nodes, 2 error(s) routed |
| `261_metering_usage_api_per_tenant_and_per_workflow_counters` | tenant-metering | PASS | 49042 | 4 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `262_metering_monthly_execution_quota_429_and_rollover` | tenant-metering | PASS | 70489 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `263_metering_webhook_token_bucket_429_and_refill` | tenant-metering | PASS | 73170 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `264_metering_api_rate_limit_429_isolated_per_tenant` | tenant-metering | PASS | 59302 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `265_metering_concurrency_cap_429_and_raii_release` | tenant-metering | PASS | 31035 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `266_metering_usage_api_tenant_isolation_and_rbac_scopes` | tenant-metering | PASS | 35188 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `267_metering_prometheus_metrics_tenant_counters_and_gauges` | tenant-metering | PASS | 34849 | 4 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `268_metering_persisted_sqlite_counters_survive_server_restart` | tenant-metering | PASS | 681001 | 2 pre-restart + 2 post-restart persisted HTTP round-trip(s) verified |
| `269_lint_sarif_hardcoded_secrets_and_zero_leak` | workflow-lint-sarif | PASS | 4617 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `270_lint_sarif_ssrf_static_metadata_rfc1918_and_dynamic_urls` | workflow-lint-sarif | PASS | 1268 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `271_lint_sarif_unauthenticated_production_webhook` | workflow-lint-sarif | PASS | 972 | 3 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `272_lint_sarif_missing_http_timeout_and_retry` | workflow-lint-sarif | PASS | 2075 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `273_lint_sarif_unreachable_and_orphan_nodes` | workflow-lint-sarif | PASS | 994 | 1 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `274_lint_sarif_unbounded_loop_cycles_vs_bounded_loops` | workflow-lint-sarif | PASS | 1068 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `275_lint_sarif_clean_hardened_workflow_and_schema_envelope` | workflow-lint-sarif | PASS | 251 | 1 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `276_e2e_pass12_graphql_pagination_protobuf_sqlite_pipeline` | e2e-pass12 | PASS | 13423 | 5 nodes, 2 HTTP req(s) verified |
| `277_e2e_pass12_multitenant_webhook_graphql_oauth2_protobuf_usage` | e2e-pass12 | PASS | 51633 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `278_e2e_pass12_tenant_governance_burst_quota_rollover_audit` | e2e-pass12 | PASS | 30292 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `279_e2e_pass12_sarif_security_gate_remediation_and_execution` | e2e-pass12 | PASS | 2917 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `280_e2e_pass12_flagship_control_plane_graphql_protobuf_metering_metrics` | e2e-pass12 | PASS | 32710 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `281_cluster_lock_free_sql_invariants_and_atomic_claim` | cluster-queue | PASS | 1415 | lock-free SQL invariants & atomic claim/complete verified |
| `282_cluster_concurrent_multi_worker_zero_double_execution` | cluster-queue | PASS | 239249 | 8 competing workers completed 32 jobs with 0 double-executions |
| `283_cluster_lease_heartbeat_renewal_and_expiry_guard` | cluster-queue | PASS | 1211 | lease heartbeat renewal & expiry fencing verified |
| `284_cluster_dead_worker_lease_expiry_takeover` | cluster-queue | PASS | 2465 | dead-worker lease-expiry takeover verified |
| `285_cluster_zombie_worker_stale_lease_fencing_rejected` | cluster-queue | PASS | 3343 | zombie worker stale-lease fencing strictly verified |
| `286_cluster_idempotent_complete_and_dedupe_enqueue` | cluster-queue | PASS | 4119 | idempotent completion & tenant-scoped dedupe enqueue verified |
| `287_cluster_priority_ordering_and_delayed_available_at` | cluster-queue | PASS | 5135 | priority ordering & delayed available_at scheduling verified |
| `288_cluster_retry_backoff_and_max_attempts_dead_letter` | cluster-queue | PASS | 2657 | cluster retry backoff & max_attempts dead-letter verified |
| `289_cluster_reap_exhausted_leases_and_cancel_queued` | cluster-queue | PASS | 1684 | exhausted-lease reaper & atomic queued cancel verified |
| `290_cluster_worker_pool_heartbeat_and_otlp_consumer_trace` | cluster-queue | PASS | 132517 | worker background heartbeat & OTLP consumer trace (4 spans) verified |
| `291_otlp_w3c_traceparent_strict_parse_and_rejection` | opentelemetry-otlp | PASS | 24 | 12 W3C traceparent parse/reject case(s) verified |
| `292_otlp_workflow_and_node_span_tree_timings` | opentelemetry-otlp | PASS | 407 | OTLP/JSON resourceSpans (4 spans, 3 parent-child links) verified |
| `293_otlp_http_request_w3c_traceparent_propagation` | opentelemetry-otlp | PASS | 1101 | OTLP/JSON resourceSpans (4 spans, 3 parent-child links) verified |
| `294_otlp_graphql_w3c_traceparent_and_operation_span` | opentelemetry-otlp | PASS | 6465 | OTLP/JSON resourceSpans (5 spans, 4 parent-child links) verified |
| `295_otlp_subworkflow_nested_parent_child_span_links` | opentelemetry-otlp | PASS | 8946 | OTLP/JSON resourceSpans (7 spans, 6 parent-child links) verified |
| `296_otlp_error_status_and_error_workflow_span_link` | opentelemetry-otlp | PASS | 385 | OTLP/JSON resourceSpans (6 spans, 5 parent-child links) verified |
| `297_otlp_strict_secret_redaction_zero_leak` | opentelemetry-otlp | PASS | 12456 | OTLP/JSON resourceSpans (4 spans, 3 parent-child links) verified |
| `298_otlp_webhook_server_ingress_egress_and_api_v1_traces` | opentelemetry-otlp | PASS | 20401 | live webhook W3C traceparent + /api/v1/traces (5 spans, tenant isolated) verified |
| `299_otlp_http_collector_flush_and_ssrf_guard` | opentelemetry-otlp | PASS | 1821 | OTLP/JSON HTTP collector flush (3 spans) + SSRF metadata block verified |
| `300_otlp_malformed_incoming_webhook_traceparent_recovery` | opentelemetry-otlp | PASS | 40474 | live webhook W3C traceparent + /api/v1/traces (4 spans, tenant isolated) verified |
| `301_chaos_http_500_retry_recovery_proven` | chaos-fault-injection | PASS | 10166 | chaos experiment verified (1 run(s), 2 injection(s), verdict PASS) |
| `302_chaos_http_429_rate_limit_retry_and_headers` | chaos-fault-injection | PASS | 11520 | chaos experiment verified (1 run(s), 1 injection(s), verdict PASS) |
| `303_chaos_timeout_triggers_retry_and_exhaustion_dlq` | chaos-fault-injection | PASS | 19565 | chaos experiment verified (1 run(s), 2 injection(s), verdict PASS) |
| `304_chaos_corrupt_json_fails_cleanly_no_panic` | chaos-fault-injection | PASS | 80 | chaos experiment verified (1 run(s), 1 injection(s), verdict PASS) |
| `305_chaos_circuit_breaker_trips_open_across_runs` | chaos-fault-injection | PASS | 119 | chaos experiment verified (4 run(s), 2 injection(s), verdict PASS) |
| `306_chaos_error_workflow_routing_under_timeout` | chaos-fault-injection | PASS | 106 | chaos experiment verified (1 run(s), 1 injection(s), verdict PASS) |
| `307_chaos_graphql_http_500_and_429_resilience` | chaos-fault-injection | PASS | 10728 | chaos experiment verified (1 run(s), 2 injection(s), verdict PASS) |
| `308_chaos_non_http_node_and_warmup_skip` | chaos-fault-injection | PASS | 3057 | chaos experiment verified (2 run(s), 1 injection(s), verdict PASS) |
| `309_chaos_dlq_capture_secret_zero_leak` | chaos-fault-injection | PASS | 22916 | chaos experiment verified (1 run(s), 1 injection(s), verdict PASS) |
| `310_chaos_multi_fault_experiment_with_otlp_trace` | chaos-fault-injection | PASS | 6825 | chaos experiment verified (1 run(s), 2 injection(s), verdict PASS) |
| `311_e2e_pass13_cluster_multi_worker_takeover_and_otlp_tree` | e2e-pass13 | PASS | 276505 | 12 jobs, 2 takeovers, 0 double-execs, 48 OTLP spans verified |
| `312_e2e_pass13_webhook_subworkflow_graphql_otlp_collector_flush` | e2e-pass13 | PASS | 30911 | webhook -> GraphQL -> sub-workflow -> HTTP -> OTLP collector flush (10 spans, 0 leaks) verified |
| `313_e2e_pass13_chaos_resilience_matrix_retry_cb_errwf_dlq` | e2e-pass13 | PASS | 10144 | 4-way chaos resilience matrix (retry, circuit-breaker, error-workflow, DLQ) verified |
| `314_e2e_pass13_cluster_worker_chaos_retry_dead_letter_recovery` | e2e-pass13 | PASS | 35259 | cluster worker chaos transient-retry & permanent dead-letter verified |
| `315_e2e_pass13_flagship_distributed_cluster_otlp_chaos_control_plane` | e2e-pass13 | PASS | 286345 | Pass 13 flagship control plane (18 cluster jobs, 2 takeovers, 4 webhook OTLP spans, chaos CB+DLQ) verified |
| `316_canary_deterministic_weight_split_and_sticky_idempotency` | canary-rollout | PASS | 265317 | deterministic 50/50 split (stable=14, canary=16) + 100% sticky retries verified |
| `317_canary_weight_boundaries_zero_and_hundred` | canary-rollout | PASS | 92122 | weight_pct=0 (100% stable) and weight_pct=100 (100% canary) verified |
| `318_canary_auto_rollback_on_error_budget_breach` | canary-rollout | PASS | 64017 | canary auto-rollback tripped on sample 5/5 (0% canary, Prometheus counter + retry recovered on stable v1) |
| `319_canary_min_samples_guard_prevents_premature_rollback` | canary-rollout | PASS | 41 | min_samples guard & healthy canary window (16.67% <= 25%) verified |
| `320_canary_p95_latency_and_separate_track_windows` | canary-rollout | PASS | 1187 | separate stable/canary p95 windows & p95 latency budget auto-rollback verified |
| `321_canary_manual_promote_switches_stable_version` | canary-rollout | PASS | 40366 | inline canary staged -> promoted -> live traffic switched 100% to v2 |
| `322_canary_manual_rollback_restores_stable_and_audits` | canary-rollout | PASS | 33005 | manual canary rollback immediately restored v1 stable traffic |
| `323_canary_multi_tenant_isolation_and_rbac_scopes` | canary-rollout | PASS | 30784 | multi-tenant isolation (404 cross-tenant) & RBAC (viewer GET 200 / POST 403) verified |
| `324_canary_sqlite_persistence_survives_server_restart` | canary-rollout | PASS | 517077 | SQLite canary rollout & window stats survived server restart cleanly |
| `325_canary_cron_schedule_split_and_invalid_policy_rejection` | canary-rollout | PASS | 27290 | cron canary auto-rollback on tick 2 + tick 3 recovery on stable + invalid weight 400 verified |
| `326_sql_transform_group_by_having_order_by_typed_rows` | sql-transform | PASS | 417 | 2 node run(s), exact output match |
| `327_sql_transform_window_functions_rank_running_total_lag` | sql-transform | PASS | 386 | 2 node run(s), exact output match |
| `328_sql_transform_cte_self_join_and_case_when` | sql-transform | PASS | 285 | 2 node run(s), exact output match |
| `329_sql_transform_multi_input_join_and_additional_tables` | sql-transform | PASS | 1691 | 4 node run(s), exact output match |
| `330_sql_transform_typed_booleans_nested_json_extract_and_nulls` | sql-transform | PASS | 5504 | 2 node run(s), exact output match |
| `331_sql_transform_bound_named_and_positional_parameters` | sql-transform | PASS | 572 | 3 node run(s), exact output match |
| `332_sql_transform_empty_input_and_max_rows_guard` | sql-transform | PASS | 231 | guard/error matched expected 'execution item limit (2) exceeded' |
| `333_sql_transform_sandbox_blocks_attach_and_multi_statement` | sql-transform | PASS | 45 | guard/error matched expected 'multi-statement SQL blocked' |
| `334_sql_transform_sandbox_blocks_pragma_and_load_extension` | sql-transform | PASS | 36 | guard/error matched expected 'forbidden SQL keyword 'LOAD_EXTENSION'' |
| `335_sql_transform_sandbox_blocks_pragma_while_allowing_string_literals_and_replace` | sql-transform | PASS | 229 | 3 nodes, 1 error(s) routed |
| `336_schema_validate_type_required_properties_dual_output` | schema-validate | PASS | 106 | 4 node run(s), exact output match |
| `337_schema_validate_additional_properties_false_and_schema` | schema-validate | PASS | 84 | 4 node run(s), exact output match |
| `338_schema_validate_numeric_bounds_min_max_exclusive_multiple_of` | schema-validate | PASS | 118 | 4 node run(s), exact output match |
| `339_schema_validate_string_unicode_lengths_pattern_and_format` | schema-validate | PASS | 272 | 4 node run(s), exact output match |
| `340_schema_validate_enum_and_const_exact_matching` | schema-validate | PASS | 608 | 4 node run(s), exact output match |
| `341_schema_validate_combinators_oneof_anyof_allof_not` | schema-validate | PASS | 138 | 4 node run(s), exact output match |
| `342_schema_validate_arrays_items_prefix_items_unique_and_rfc6901_escaping` | schema-validate | PASS | 116 | 4 node run(s), exact output match |
| `343_schema_validate_local_defs_ref_and_if_then_else` | schema-validate | PASS | 633 | 4 node run(s), exact output match |
| `344_schema_validate_target_field_merge_mode_and_fail_on_invalid` | schema-validate | PASS | 100 | 4 node run(s), exact output match |
| `345_schema_validate_external_ref_blocked_and_boolean_schema` | schema-validate | PASS | 48 | guard/error matched expected 'only local '#/' refs are allowed' |
| `346_e2e_pass14_schema_gate_to_sql_transform_analytical_pipeline` | e2e-pass14 | PASS | 546 | 4 node run(s), exact output match |
| `347_e2e_pass14_live_webhook_canary_schema_sql_pipeline_promote` | e2e-pass14 | PASS | 130490 | live canary SchemaValidate+SqlTransform split (v1=5, v2=11) + promote verified |
| `348_e2e_pass14_live_canary_auto_rollback_dlq_and_otlp_trace` | e2e-pass14 | PASS | 44600 | canary auto-rollback + 3 DLQ captures + valid OTLP span tags + v1 structured 422 recovery verified |
| `349_e2e_pass14_canary_sql_sandbox_defense_and_multi_tenant_metrics` | e2e-pass14 | PASS | 17721 | multi-tenant canary isolation + SqlTransform ATTACH/PRAGMA block + SchemaValidate + Prometheus verified |
| `350_e2e_pass14_flagship_canary_sql_schema_full_stack` | e2e-pass14 | PASS | 1142618 | Pass 14 flagship: v2 auto-rollback -> v1 recovery -> v3 SchemaValidate+SqlTransform promote -> OTLP + SQLite audit verified |
