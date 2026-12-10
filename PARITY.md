# Parity Scoreboard — n8n-rs

Upstream target: `n8n-io/n8n (TypeScript/Node.js)`

**Recorded Corpus Score:** `315/315` (100.0%)

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_set_and_if_branching` | branching | PASS | 355 | 3 node run(s), exact output match |
| `02_merge_and_aggregate` | merge | PASS | 67 | 4 node run(s), exact output match |
| `03_if_v2_and_or_regex` | branching | PASS | 1414 | 3 node run(s), exact output match |
| `04_switch_multi_output_fallback` | branching | PASS | 149 | 6 node run(s), exact output match |
| `05_complex_expressions` | expressions | PASS | 247 | 2 node run(s), exact output match |
| `06_set_v3_and_legacy_keep_only` | transform | PASS | 80 | 3 node run(s), exact output match |
| `07_merge_combine_by_field` | merge | PASS | 104 | 5 node run(s), exact output match |
| `08_merge_choose_branch` | merge | PASS | 65 | 5 node run(s), exact output match |
| `09_etl_split_filter_sort_limit_aggregate` | etl | PASS | 185 | 6 node run(s), exact output match |
| `10_remove_duplicates` | etl | PASS | 108 | 2 node run(s), exact output match |
| `11_split_in_batches_loop` | loop | PASS | 609 | 9 node run(s), exact output match |
| `12_disabled_node_passthrough` | workflow-meta | PASS | 47 | 3 node run(s), exact output match |
| `13_pin_data_override` | workflow-meta | PASS | 50 | 2 node run(s), exact output match |
| `14_continue_on_fail_and_error_output` | error-handling | PASS | 83 | 5 nodes, 2 error(s) routed |
| `15_webhook_and_noop` | triggers | PASS | 85 | 4 node run(s), exact output match |
| `16_http_request_mock_server` | http-io | PASS | 11168 | 4 nodes, 3 HTTP req(s) verified |
| `17_code_node_all_items` | code-sandbox | PASS | 958 | 2 node run(s), exact output match |
| `18_code_node_each_item` | code-sandbox | PASS | 245 | 2 node run(s), exact output match |
| `19_code_node_sandbox_timeout` | code-sandbox | PASS | 120 | 3 nodes, 1 error(s) routed |
| `20_schedule_trigger_cron` | triggers | PASS | 188 | 2 node run(s), exact output match |
| `21_respond_to_webhook` | http-io | PASS | 107 | 3 nodes, webhook response verified |
| `22_execute_workflow_subworkflow` | subworkflow | PASS | 134 | 3 node run(s), exact output match |
| `23_execute_workflow_cycle_guard` | subworkflow | PASS | 106 | guard/error matched expected 'sub-workflow recursion depth limit (3) exceeded' |
| `24_datetime_operations` | datetime | PASS | 133 | 5 node run(s), exact output match |
| `25_crypto_hmac_webhook_sig` | crypto | PASS | 196 | 6 node run(s), exact output match |
| `26_html_extraction` | parsing | PASS | 114 | 3 node run(s), exact output match |
| `27_xml_roundtrip` | parsing | PASS | 84 | 3 node run(s), exact output match |
| `28_csv_extract_and_build` | parsing | PASS | 120 | 4 node run(s), exact output match |
| `29_compare_datasets_4way` | merge | PASS | 152 | 8 node run(s), exact output match |
| `30_encrypted_credentials_http_mock` | security | PASS | 12170 | 3 nodes, 2 HTTP req(s) verified |
| `31_live_webhook_server_roundtrip` | server | PASS | 9855 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `32_wait_node_pipeline` | flow | PASS | 1172 | 3 node run(s), exact output match |
| `33_sql_parameterized_etl` | sql | PASS | 612 | 4 node run(s), exact output match |
| `34_binary_gzip_compression_roundtrip` | binary | PASS | 259 | 5 node run(s), exact output match |
| `35_binary_zip_archive_roundtrip` | binary | PASS | 231 | 5 node run(s), exact output match |
| `36_summarize_groupby_aggregations` | etl | PASS | 131 | 2 node run(s), exact output match |
| `37_rename_keys_item_lists_edit_fields` | transform | PASS | 265 | 6 node run(s), exact output match |
| `38_expression_helpers_luxon_env_vars` | expressions | PASS | 193 | 3 node run(s), exact output match |
| `39_error_trigger_workflow_routing` | error-handling | PASS | 225 | 2 nodes, 1 error(s) routed |
| `40_email_send_mock_sink_and_markdown_newsletter` | messaging | PASS | 3372 | 5 node run(s), exact output match |
| `41_jwt_hs256_sign_verify_auth` | security | PASS | 175 | 4 nodes, 1 error(s) routed |
| `42_http_request_retry_503_backoff` | http-io | PASS | 51954 | 2 nodes, 3 HTTP req(s) verified |
| `43_webhook_hmac_sha256_auth` | security | PASS | 17647 | 6 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `44_cron_scheduler_deterministic_tick` | scheduler | PASS | 10112 | 4 deterministic cron tick(s) (3 live + dry-run verified) |
| `45_ecommerce_order_sync_10_node_saas` | saas-e2e | PASS | 32818 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `46_postgres_url_and_named_bindings` | sql | PASS | 599 | 4 node run(s), exact output match |
| `47_execute_workflow_ab_cycle_rejection` | subworkflow | PASS | 73 | guard/error matched expected 'sub-workflow cycle detected at node 'CallBackToA': wf-a -> wf-b -> wf-a' |
| `48_execute_workflow_each_item_context` | subworkflow | PASS | 145 | 3 node run(s), exact output match |
| `49_compare_datasets_fuzzy_and_mix` | merge | PASS | 203 | 4 node run(s), exact output match |
| `50_html_css_scraping_advanced` | parsing | PASS | 115 | 2 node run(s), exact output match |
| `51_graphql_query_and_mutation` | http-io | PASS | 11653 | 3 nodes, 2 HTTP req(s) verified |
| `52_wait_resume_webhook_token` | server | PASS | 11162 | 2 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `53_ssrf_blocklist_private_and_metadata` | security | PASS | 223 | 3 nodes, 8 HTTP req(s) verified |
| `54_ssrf_redirect_to_metadata_blocked` | security | PASS | 5498 | guard/error matched expected 'SSRF blocked request to 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'' |
| `55_http_response_byte_cap_guard` | security | PASS | 1350 | guard/error matched expected 'http response exceeded maximum allowed size (512 bytes)' |
| `56_code_node_array_object_helpers` | code-sandbox | PASS | 2066 | 2 node run(s), exact output match |
| `57_code_node_prototype_pollution_immune` | security | PASS | 182 | 2 node run(s), exact output match |
| `58_code_node_oom_and_regex_dos_defense` | security | PASS | 12930 | 4 nodes, 2 error(s) routed |
| `59_credential_key_rotation_and_zero_leak` | security | PASS | 6285 | 3 nodes, 1 HTTP req(s) verified |
| `60_execution_queue_concurrency_and_retry` | queue | PASS | 5986 | 4 concurrent jobs + failed-node retry ('GateStep') verified |
| `61_postgres_crud_returning_and_tx_rollback` | sql | PASS | 607 | 6 nodes, 1 error(s) routed |
| `62_ai_agent_multi_turn_tool_calling` | ai-agent | PASS | 22024 | 3 nodes, 4 HTTP req(s) verified |
| `63_ai_agent_max_iterations_loop_guard` | ai-agent | PASS | 15789 | 3 nodes, 3 HTTP req(s) verified |
| `64_ai_agent_subworkflow_tool_and_templates` | ai-agent | PASS | 10689 | 2 nodes, 2 HTTP req(s) verified |
| `65_rag_text_splitter_recursive_chunks` | ai-rag | PASS | 117 | 3 node run(s), exact output match |
| `66_rag_embeddings_and_vector_store_topk` | ai-rag | PASS | 211 | 6 node run(s), exact output match |
| `67_rag_end_to_end_openai_grounded_answer` | ai-rag | PASS | 21417 | 7 nodes, 4 HTTP req(s) verified |
| `68_ai_agent_vector_store_tool_rag` | ai-rag | PASS | 10906 | 5 nodes, 2 HTTP req(s) verified |
| `69_webhook_multipart_binary_upload` | server | PASS | 10153 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `70_webhook_multipart_413_size_cap` | security | PASS | 9561 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `71_http_request_multipart_binary_upload` | http-io | PASS | 1410 | 3 nodes, 1 HTTP req(s) verified |
| `72_observability_healthz_readyz_prometheus_metrics` | observability | PASS | 11662 | 6 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `73_postgres_batch_upsert_and_join_etl` | sql | PASS | 727 | 3 node run(s), exact output match |
| `74_postgres_error_trigger_dead_letter_routing` | error-handling | PASS | 656 | 2 nodes, 1 error(s) routed |
| `75_complex_compare_merge_subworkflow_fanout` | saas-e2e | PASS | 283 | 10 node run(s), exact output match |
| `76_ai_embeddings_ssrf_and_credential_zero_leak` | security | PASS | 5460 | 3 nodes, 1 HTTP req(s) verified |
| `77_jmespath_filter_projection_pipe_sort` | expressions | PASS | 193 | 2 node run(s), exact output match |
| `78_jmespath_flatten_builtins_multiselect` | expressions | PASS | 203 | 2 node run(s), exact output match |
| `79_expr_input_all_first_last_item_json` | expressions | PASS | 292 | 2 node run(s), exact output match |
| `80_expr_cross_node_refs_and_item_index` | expressions | PASS | 218 | 3 node run(s), exact output match |
| `81_expr_run_index_execution_and_workflow_meta` | expressions | PASS | 212 | 8 node run(s), exact output match |
| `82_aws_s3_sigv4_canonical_signing_vector` | integrations-s3 | PASS | 10777 | 3 nodes, 2 HTTP req(s) verified |
| `83_aws_s3_crud_put_list_head_delete` | integrations-s3 | PASS | 26496 | 7 nodes, 5 HTTP req(s) verified |
| `84_aws_s3_binary_payload_roundtrip` | integrations-s3 | PASS | 10828 | 5 nodes, 2 HTTP req(s) verified |
| `85_aws_s3_ssrf_and_credential_zero_leak` | security | PASS | 3636 | guard/error matched expected 'SSRF blocked' |
| `86_stripe_customers_and_charges_form_encoded` | integrations-stripe | PASS | 10593 | 3 nodes, 2 HTTP req(s) verified |
| `87_stripe_payment_intents_and_invoices` | integrations-stripe | PASS | 20912 | 5 nodes, 4 HTTP req(s) verified |
| `88_stripe_webhook_replay_window_accept_and_reject` | integrations-stripe | PASS | 112 | 2 nodes, 2 error(s) routed |
| `89_stripe_live_webhook_server_replay_guard` | server | PASS | 5208 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `90_github_issues_and_comments_live_mock` | integrations-github | PASS | 16070 | 4 nodes, 3 HTTP req(s) verified |
| `91_github_pull_requests_and_releases_live_mock` | integrations-github | PASS | 15748 | 4 nodes, 3 HTTP req(s) verified |
| `92_github_webhook_x_hub_signature_256` | integrations-github | PASS | 92 | 2 nodes, 1 error(s) routed |
| `93_slack_post_update_and_reactions_live_mock` | integrations-slack | PASS | 17042 | 5 nodes, 4 HTTP req(s) verified |
| `94_slack_block_kit_json_builder` | integrations-slack | PASS | 5439 | 2 nodes, 1 HTTP req(s) verified |
| `95_redis_resp2_kv_set_ex_get_incr_del` | integrations-redis | PASS | 16733 | 7 node run(s), exact output match |
| `96_redis_resp3_hash_list_and_pubsub` | integrations-redis | PASS | 23361 | 6 node run(s), exact output match |
| `97_redis_auth_and_error_routing` | integrations-redis | PASS | 6498 | 3 nodes, 1 error(s) routed |
| `98_jmespath_cross_node_aggregation_pipeline` | expressions | PASS | 223 | 3 node run(s), exact output match |
| `99_github_slack_s3_incident_automation` | saas-e2e | PASS | 16138 | 5 nodes, 3 HTTP req(s) verified |
| `100_e2e_stripe_pg_redis_s3_ai_slack_pipeline` | saas-e2e | PASS | 34838 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `101_integrations_ssrf_and_encrypted_cred_zero_leak` | security | PASS | 4185 | guard/error matched expected 'SSRF blocked' |
| `102_ai_agent_sse_streaming_assembly` | ai-agent-sse | PASS | 923 | 2 nodes, 1 HTTP req(s) verified |
| `103_ai_agent_sse_streaming_tool_calls` | ai-agent-sse | PASS | 5942 | 2 nodes, 2 HTTP req(s) verified |
| `104_ai_agent_sse_stream_token_and_byte_caps` | security | PASS | 10805 | 5 nodes, 2 HTTP req(s) verified |
| `105_webhook_token_bucket_rate_limit_429` | server-rate-limit | PASS | 12217 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `106_webhook_per_route_isolated_rate_limits` | server-rate-limit | PASS | 13006 | 4 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `107_dlq_capture_secret_redaction_and_http_replay` | dlq | PASS | 10683 | 5 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `108_dlq_full_replay_and_failed_replay_tracking` | dlq | PASS | 12463 | 3 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `109_rss_feed_read_rss2_live_http_mock` | rss-atom | PASS | 854 | 2 nodes, 1 HTTP req(s) verified |
| `110_rss_feed_read_atom1_inline_and_namespaces` | rss-atom | PASS | 133 | 2 node run(s), exact output match |
| `111_rss_feed_read_malformed_xml_and_xxe_safety` | security | PASS | 119 | 5 nodes, 2 HTTP req(s) verified |
| `112_spreadsheet_xlsx_write_and_read_roundtrip` | spreadsheet-xlsx | PASS | 1437 | 3 node run(s), exact output match |
| `113_spreadsheet_xlsx_multi_sheet_workbook` | spreadsheet-xlsx | PASS | 1755 | 4 node run(s), exact output match |
| `114_spreadsheet_xlsx_formula_injection_sanitization` | security | PASS | 837 | 4 node run(s), exact output match |
| `115_spreadsheet_xlsx_zip_bomb_16mib_rejection` | security | PASS | 38255 | guard/error matched expected '16 MiB' |
| `116_datetime_business_days_and_holidays` | datetime | PASS | 139 | 4 node run(s), exact output match |
| `117_datetime_round_start_end_and_iana_timezones` | datetime | PASS | 124 | 6 node run(s), exact output match |
| `118_split_in_batches_loop_over_items_v3` | flow-control | PASS | 179 | 11 node run(s), exact output match |
| `119_respond_to_webhook_binary_xlsx_download` | server-binary | PASS | 7601 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `120_respond_to_webhook_custom_status_headers_and_redirect` | server-binary | PASS | 9393 | 3 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `121_e2e_rss_to_xlsx_to_sse_ai_agent_pipeline` | e2e-pass7 | PASS | 10703 | 11 nodes, 2 HTTP req(s) verified |
| `122_e2e_webhook_rate_limit_dlq_recovery_and_metrics` | e2e-pass7 | PASS | 14605 | 5 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `123_workflow_versioning_immutable_history_and_sha256` | versioning | PASS | 4116 | 4 revision save(s) + semantic diff/rollback/audit verified |
| `124_workflow_semantic_diff_nodes_edges_and_params` | versioning | PASS | 3682 | 2 revision save(s) + semantic diff/rollback/audit verified |
| `125_workflow_diff_breaking_trigger_webhook_credential` | versioning | PASS | 3423 | 2 revision save(s) + semantic diff/rollback/audit verified |
| `126_workflow_rollback_immutable_audit_and_live_api` | versioning | PASS | 10795 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `127_multitenant_workflow_and_execution_isolation` | multi-tenant | PASS | 6792 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `128_multitenant_credential_crypto_and_dlq_isolation` | multi-tenant | PASS | 16436 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `129_multitenant_rbac_viewer_executor_editor_enforcement` | multi-tenant | PASS | 10562 | 10 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `130_webhook_idempotency_key_dedup_no_side_effect_replay` | idempotency | PASS | 8034 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `131_webhook_idempotency_key_payload_mismatch_409` | idempotency | PASS | 8511 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `132_webhook_idempotency_key_ttl_expiry_and_reexec` | idempotency | PASS | 12503 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `133_crypto_ed25519_rfc8032_sign_and_verify_vectors` | crypto | PASS | 3359 | 4 node run(s), exact output match |
| `134_crypto_ed25519_tamper_and_malleability_rejection` | security | PASS | 1068 | 3 node run(s), exact output match |
| `135_crypto_aes_256_gcm_encrypt_decrypt_aad_and_tamper` | crypto | PASS | 248 | 7 nodes, 1 error(s) routed |
| `136_crypto_pbkdf2_sha256_sha512_and_hmac_sha512` | crypto | PASS | 110 | 6 node run(s), exact output match |
| `137_compression_zlib_deflate_and_levels_roundtrip` | binary | PASS | 229 | 8 node run(s), exact output match |
| `138_template_handlebars_escaping_and_raw_stache` | templating | PASS | 75 | 3 node run(s), exact output match |
| `139_template_handlebars_loops_conditionals_helpers_partials` | templating | PASS | 113 | 3 node run(s), exact output match |
| `140_markdown_gfm_tables_tasks_strikethrough_and_xss_guard` | templating | PASS | 66 | 3 node run(s), exact output match |
| `141_template_to_markdown_to_email_report_pipeline` | templating | PASS | 126 | 4 node run(s), exact output match |
| `142_merge_combine_by_sql_joins_and_aggregations` | sql-transform | PASS | 509 | 4 node run(s), exact output match |
| `143_merge_and_filter_sql_readonly_injection_guard` | security | PASS | 395 | 4 nodes, 2 error(s) routed |
| `144_filter_sql_mode_where_clause_dual_output` | sql-transform | PASS | 245 | 4 node run(s), exact output match |
| `145_dedupe_persistent_cross_execution_sqlite_window` | dedupe | PASS | 133242 | 3 cross-execution SQLite WAL run(s) verified |
| `146_durable_queue_publish_consume_ack_priority` | durable-queue | PASS | 1711 | 6 node run(s), exact output match |
| `147_durable_queue_visibility_timeout_redelivery_and_stale_ack` | durable-queue | PASS | 1279 | 7 node run(s), exact output match |
| `148_durable_queue_nack_max_deliveries_auto_dlq_and_requeue` | durable-queue | PASS | 1566 | 11 node run(s), exact output match |
| `149_durable_queue_visibility_expiry_auto_dlq` | durable-queue | PASS | 1370 | 6 node run(s), exact output match |
| `150_e2e_idempotent_signed_webhook_to_durable_queue_and_template_email` | e2e-pass8 | PASS | 9234 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `151_e2e_multitenant_versioned_deploy_diff_rollback_and_idempotency` | e2e-pass8 | PASS | 11625 | 8 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `152_e2e_sql_merge_aes_gcm_compress_and_ed25519_attestation` | e2e-pass8 | PASS | 2105 | 10 node run(s), exact output match |
| `153_debugger_breakpoint_item_snapshots_and_halt` | debugger | PASS | 207 | debugger verified 2 step(s) (stopped_at=Some("EnrichOrder"), zero-leak=0) |
| `154_debugger_expression_traces_and_branch_routing` | debugger | PASS | 204 | debugger verified 4 step(s) (stopped_at=None, zero-leak=0) |
| `155_debugger_strict_secret_redaction_zero_leak` | security | PASS | 3869 | debugger verified 2 step(s) (stopped_at=Some("CopyHeaders"), zero-leak=4) |
| `156_debugger_multi_node_loop_and_error_capture` | debugger | PASS | 215 | debugger verified 7 step(s) (stopped_at=None, zero-leak=0) |
| `157_profiler_per_node_percentiles_and_throughput` | profiler | PASS | 1108 | profiler verified 12 runs across 3 node(s) (p50=82us p95=124us max=124us) |
| `158_profiler_branching_etl_flamegraph_breakdown` | profiler | PASS | 115 | profiler verified 6 runs across 4 node(s) (p50=9us p95=18us max=18us) |
| `159_webhook_linear_hmac_sha256_verify_and_replay` | webhooks-verify | PASS | 84 | 2 nodes, 2 error(s) routed |
| `160_webhook_shopify_hmac_sha256_base64_verify` | webhooks-verify | PASS | 56 | 2 nodes, 2 error(s) routed |
| `161_webhook_slack_v0_official_vector_and_replay_guard` | webhooks-verify | PASS | 74 | 2 nodes, 2 error(s) routed |
| `162_webhook_twilio_hmac_sha1_official_vector_sorted_params` | webhooks-verify | PASS | 160 | 2 nodes, 1 error(s) routed |
| `163_webhook_ed25519_signature_live_server_verify` | server | PASS | 10787 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `164_webhook_multi_provider_live_server_routing` | server | PASS | 14355 | 8 live webhook round-trip(s) + 4 SQLite execution(s) verified |
| `165_oauth2_auto_refresh_on_401_and_sqlite_persist` | oauth2 | PASS | 618876 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (2 node(s)) |
| `166_oauth2_refresh_token_rotation_chained_nodes` | oauth2 | PASS | 429921 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (3 node(s)) |
| `167_oauth2_refresh_zero_secret_leak_in_history_and_debug` | security | PASS | 495532 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (2 node(s)) |
| `168_oauth2_refresh_failure_and_ssrf_token_url_guard` | security | PASS | 2768568 | OAuth2 401 refresh + encrypted SQLite persistence + zero-leak verified (0 node(s)) |
| `169_yaml_parse_and_serialize_roundtrip` | formats | PASS | 179 | 4 node run(s), exact output match |
| `170_yaml_malformed_and_depth_cap_rejection` | security | PASS | 89 | 2 nodes, 3 error(s) routed |
| `171_toml_parse_and_serialize_roundtrip` | formats | PASS | 161 | 4 node run(s), exact output match |
| `172_toml_malformed_duplicate_key_and_depth_cap` | security | PASS | 55 | 2 nodes, 2 error(s) routed |
| `173_xml_hardened_roundtrip_attrs_cdata_entities` | formats | PASS | 103 | 4 node run(s), exact output match |
| `174_xml_xxe_doctype_and_depth_cap_rejection` | security | PASS | 58 | 2 nodes, 3 error(s) routed |
| `175_format_pipeline_yaml_to_toml_to_xml_roundtrip` | formats | PASS | 123 | 6 node run(s), exact output match |
| `176_fts5_execution_search_and_ranking` | fts5-search | PASS | 12127 | FTS5 search verified 4 query(ies) over 2 persisted execution(s) |
| `177_fts5_execution_search_secret_redaction` | security | PASS | 20755 | FTS5 search verified 4 query(ies) over 2 persisted execution(s) |
| `178_fts5_execution_search_multitenant_rest_api` | server | PASS | 13995 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `179_e2e_shopify_webhook_yaml_transform_oauth2_sync` | e2e-pass9 | PASS | 44746 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `180_e2e_slack_v0_command_toml_xml_and_fts5_search` | e2e-pass9 | PASS | 34645 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `181_e2e_twilio_linear_webhooks_to_sql_and_redacted_debug` | e2e-pass9 | PASS | 495 | debugger verified 4 step(s) (stopped_at=Some("ReParseYaml"), zero-leak=1) |
| `182_e2e_full_pass9_governance_observability_pipeline` | e2e-pass9 | PASS | 1428 | profiler verified 8 runs across 6 node(s) (p50=124us p95=245us max=245us) |
| `183_api_v1_x_n8n_api_key_auth_and_scopes` | api-v1 | PASS | 7617 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `184_api_v1_workflows_crud_and_activate_deactivate` | api-v1 | PASS | 16561 | 11 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `185_api_v1_workflows_cursor_pagination_and_filters` | api-v1 | PASS | 19786 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `186_api_v1_tags_crud_and_workflow_tags_assignment` | api-v1 | PASS | 12009 | 10 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `187_api_v1_executions_list_paginate_get_and_delete` | api-v1 | PASS | 24477 | 8 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `188_api_v1_executions_retry_failed_and_reject_success` | api-v1 | PASS | 14555 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `189_api_v1_credentials_crud_pagination_and_zero_secret_leak` | api-v1 | PASS | 14772 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `190_api_v1_audit_risk_report_live_findings` | security | PASS | 8731 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `191_api_v1_multitenant_control_plane_isolation` | security | PASS | 9504 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `192_api_v1_dlq_idempotent_replay_and_purge_http` | resilience | PASS | 14317 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `193_circuit_breaker_closed_to_open_trip_and_short_circuit` | resilience | PASS | 16127 | resilience scenario verified across 4 step(s) |
| `194_circuit_breaker_open_to_half_open_probe_to_closed` | resilience | PASS | 22059 | resilience scenario verified across 5 step(s) |
| `195_circuit_breaker_half_open_probe_failure_reopens` | resilience | PASS | 16570 | resilience scenario verified across 4 step(s) |
| `196_circuit_breaker_on_error_continue_error_output_fallback` | resilience | PASS | 95 | resilience scenario verified across 2 step(s) |
| `197_circuit_breaker_isolated_keys_across_nodes` | resilience | PASS | 81 | resilience scenario verified across 2 step(s) |
| `198_bulkhead_bounded_concurrency_cap_and_rejection` | resilience | PASS | 100678 | bulkhead 'bh-198' verified (ok=2, rejected=3, peak=2, active=0) |
| `199_bulkhead_raii_permit_release_on_node_error` | resilience | PASS | 131 | resilience scenario verified across 2 step(s) |
| `200_bulkhead_acquire_timeout_queueing_and_success` | resilience | PASS | 75767 | bulkhead 'bh-200' verified (ok=3, rejected=0, peak=1, active=0) |
| `201_dlq_idempotent_replay_zero_double_delivery` | resilience | PASS | 11779 | persistent DLQ capture + idempotent replay (zero double-delivery) + purge verified |
| `202_dlq_circuit_open_capture_recovery_and_purge` | resilience | PASS | 11165 | persistent DLQ capture + idempotent replay (zero double-delivery) + purge verified |
| `203_e2e_16node_ecommerce_order_fulfillment_saga` | e2e-pass10 | PASS | 13306 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `204_e2e_18node_saas_billing_dunning_and_error_workflow` | e2e-pass10 | PASS | 1736 | 18 nodes, 1 HTTP req(s) verified |
| `205_e2e_17node_incident_response_slack_linear_oauth2_rag` | e2e-pass10 | PASS | 53202 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `206_e2e_16node_gdpr_data_export_csv_xlsx_zip_s3_archive` | e2e-pass10 | PASS | 11251 | 16 nodes, 1 HTTP req(s) verified |
| `207_e2e_15node_multi_channel_webhook_dedupe_queue_etl` | e2e-pass10 | PASS | 24180 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `208_e2e_19node_resilient_circuit_breaker_bulkhead_dlq_suite` | e2e-pass10 | PASS | 1342 | 18 nodes, 1 HTTP req(s) verified |
| `209_e2e_16node_api_v1_controlled_canary_deploy_and_audit` | e2e-pass10 | PASS | 15652 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `210_e2e_18node_supply_chain_xml_edi_toml_yaml_sql_pipeline` | e2e-pass10 | PASS | 2597 | 18 node run(s), exact output match |
| `211_e2e_17node_ai_customer_support_router_sse_template_crm` | e2e-pass10 | PASS | 16893 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `212_e2e_20node_enterprise_revops_oauth2_hmac_xml_yaml_redis_s3` | e2e-pass10 | PASS | 41491 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `213_sse_live_execution_event_stream_lifecycle` | sse-stream | PASS | 7425 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `214_sse_stream_last_event_id_resume` | sse-stream | PASS | 6903 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `215_sse_stream_execution_error_lifecycle` | sse-stream | PASS | 7680 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `216_sse_stream_strict_secret_redaction` | sse-stream | PASS | 6445 | 2 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `217_sse_stream_tenant_isolation_and_scope_rbac` | sse-stream | PASS | 7161 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `218_sse_stream_retry_execution_continuity` | sse-stream | PASS | 8028 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `219_webhook_capture_list_and_inspect_redacted_auth` | webhook-replay | PASS | 7463 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `220_webhook_replay_dry_run_vs_apply_updated_workflow` | webhook-replay | PASS | 9928 | 4 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `221_webhook_capture_header_auth_redacted_replay` | webhook-replay | PASS | 6995 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `222_webhook_capture_failed_execution_and_replay_recovery` | webhook-replay | PASS | 7712 | 3 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `223_webhook_capture_tenant_isolation_and_pagination` | webhook-replay | PASS | 8374 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `224_webhook_capture_multiple_replays_counter_tracking` | webhook-replay | PASS | 9675 | 4 live webhook round-trip(s) + 3 SQLite execution(s) verified |
| `225_secrets_env_provider_and_expr_interpolation` | secrets | PASS | 5337 | 2 nodes, 1 HTTP req(s) verified |
| `226_secrets_vault_kv2_live_http_client_and_ttl_cache` | secrets | PASS | 10535 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `227_secrets_vault_kv2_nested_path_and_hash_field` | secrets | PASS | 5805 | 3 external-secrets / atomic key-rotation assertion(s) verified |
| `228_secrets_aws_secrets_manager_sigv4_live_mock` | secrets | PASS | 15978 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `229_secrets_aws_sigv4_ttl_cache_hit_and_expiry` | secrets | PASS | 10566 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `230_secrets_workflow_vault_aws_env_wire_delivery_zero_leak` | secrets | PASS | 13267 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `231_secrets_rotate_atomic_multitenant_and_wrong_key_rollback` | secrets | PASS | 2901 | 4 external-secrets / atomic key-rotation assertion(s) verified |
| `232_secrets_rotate_live_server_zero_downtime_api` | secrets | PASS | 7073 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `233_schedule_6field_seconds_named_days_months_and_macros` | schedule-engine | PASS | 96 | 6 DST-aware cron schedule & misfire case(s) verified |
| `234_schedule_dst_spring_forward_gap_adjustment` | schedule-engine | PASS | 29 | 2 DST-aware cron schedule & misfire case(s) verified |
| `235_schedule_dst_fall_back_zero_double_fire` | schedule-engine | PASS | 29 | 2 DST-aware cron schedule & misfire case(s) verified |
| `236_schedule_fixed_offsets_southern_hemisphere_and_leap_year` | schedule-engine | PASS | 57 | 5 DST-aware cron schedule & misfire case(s) verified |
| `237_schedule_misfire_policies_skip_run_once_catch_up` | schedule-engine | PASS | 320 | 3 DST-aware cron schedule & misfire case(s) verified |
| `238_schedule_live_server_cron_misfire_ticks` | schedule-engine | PASS | 8195 | 2 deterministic cron tick(s) (3 live + dry-run verified) |
| `239_schedule_api_v1_next_and_trigger_node_dst_misfire` | schedule-engine | PASS | 4461 | 2 live webhook round-trip(s) + 0 SQLite execution(s) verified |
| `240_e2e_pass11_sse_stream_external_secrets_webhook_replay` | e2e-pass11 | PASS | 23282 | 5 live webhook round-trip(s) + 2 SQLite execution(s) verified |
| `241_e2e_pass11_zero_downtime_key_rotation_saas_billing` | e2e-pass11 | PASS | 12301 | 4 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `242_e2e_pass11_cron_dst_misfire_reporting_pipeline` | e2e-pass11 | PASS | 322 | 4 node run(s), exact output match |
| `243_e2e_pass11_vault_env_secrets_sqlite_yaml_etl_pipeline` | e2e-pass11 | PASS | 14943 | 3 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `244_e2e_pass11_full_control_plane_sse_replay_rotate_schedule_audit` | e2e-pass11 | PASS | 8881 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `245_graphql_typed_query_variables_custom_headers` | graphql-client | PASS | 5445 | 2 nodes, 1 HTTP req(s) verified |
| `246_graphql_mutation_nested_input_and_data_path` | graphql-client | PASS | 465 | 2 nodes, 1 HTTP req(s) verified |
| `247_graphql_cursor_pagination_pageinfo_multi_page` | graphql-client | PASS | 16011 | 2 nodes, 3 HTTP req(s) verified |
| `248_graphql_pagination_max_pages_and_duplicate_cursor_guard` | graphql-client | PASS | 21042 | 3 nodes, 4 HTTP req(s) verified |
| `249_graphql_errors_detection_fail_vs_partial_data` | graphql-client | PASS | 10542 | 3 nodes, 2 HTTP req(s) verified |
| `250_graphql_oauth2_401_auto_refresh_zero_leak` | graphql-client | PASS | 16565 | 2 nodes, 1 HTTP req(s) verified |
| `251_graphql_api_key_auth_get_method_and_503_retry` | graphql-client | PASS | 16759 | 3 nodes, 3 HTTP req(s) verified |
| `252_graphql_ssrf_metadata_and_private_ip_blocked` | graphql-client | PASS | 125 | guard/error matched expected 'SSRF blocked' |
| `253_protobuf_v3_all_scalar_wire_types_roundtrip` | protobuf-codec | PASS | 244 | 3 node run(s), exact output match |
| `254_protobuf_v3_zigzag_sint32_sint64_wire_bytes` | protobuf-codec | PASS | 171 | 3 node run(s), exact output match |
| `255_protobuf_v3_nested_messages_and_packed_repeated` | protobuf-codec | PASS | 190 | 3 node run(s), exact output match |
| `256_protobuf_v3_unknown_field_preservation_roundtrip` | protobuf-codec | PASS | 193 | 6 node run(s), exact output match |
| `257_protobuf_v3_binary_property_and_webhook_pipeline` | protobuf-codec | PASS | 4966 | 1 live webhook round-trip(s) + 1 SQLite execution(s) verified |
| `258_protobuf_v3_schemaless_raw_wire_and_inspect` | protobuf-codec | PASS | 106 | 4 node run(s), exact output match |
| `259_protobuf_v3_malformed_varint_and_wire_rejection` | protobuf-codec | PASS | 58 | 2 nodes, 5 error(s) routed |
| `260_protobuf_v3_depth_cap_and_size_cap_dos_defense` | protobuf-codec | PASS | 61 | 3 nodes, 2 error(s) routed |
| `261_metering_usage_api_per_tenant_and_per_workflow_counters` | tenant-metering | PASS | 7637 | 4 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `262_metering_monthly_execution_quota_429_and_rollover` | tenant-metering | PASS | 11733 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `263_metering_webhook_token_bucket_429_and_refill` | tenant-metering | PASS | 8845 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `264_metering_api_rate_limit_429_isolated_per_tenant` | tenant-metering | PASS | 6309 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `265_metering_concurrency_cap_429_and_raii_release` | tenant-metering | PASS | 5647 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `266_metering_usage_api_tenant_isolation_and_rbac_scopes` | tenant-metering | PASS | 7031 | 6 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `267_metering_prometheus_metrics_tenant_counters_and_gauges` | tenant-metering | PASS | 6495 | 4 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `268_metering_persisted_sqlite_counters_survive_server_restart` | tenant-metering | PASS | 532277 | 2 pre-restart + 2 post-restart persisted HTTP round-trip(s) verified |
| `269_lint_sarif_hardcoded_secrets_and_zero_leak` | workflow-lint-sarif | PASS | 2716 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `270_lint_sarif_ssrf_static_metadata_rfc1918_and_dynamic_urls` | workflow-lint-sarif | PASS | 488 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `271_lint_sarif_unauthenticated_production_webhook` | workflow-lint-sarif | PASS | 359 | 3 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `272_lint_sarif_missing_http_timeout_and_retry` | workflow-lint-sarif | PASS | 446 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `273_lint_sarif_unreachable_and_orphan_nodes` | workflow-lint-sarif | PASS | 273 | 1 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `274_lint_sarif_unbounded_loop_cycles_vs_bounded_loops` | workflow-lint-sarif | PASS | 423 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `275_lint_sarif_clean_hardened_workflow_and_schema_envelope` | workflow-lint-sarif | PASS | 220 | 1 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `276_e2e_pass12_graphql_pagination_protobuf_sqlite_pipeline` | e2e-pass12 | PASS | 11091 | 5 nodes, 2 HTTP req(s) verified |
| `277_e2e_pass12_multitenant_webhook_graphql_oauth2_protobuf_usage` | e2e-pass12 | PASS | 19248 | 3 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `278_e2e_pass12_tenant_governance_burst_quota_rollover_audit` | e2e-pass12 | PASS | 8786 | 7 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `279_e2e_pass12_sarif_security_gate_remediation_and_execution` | e2e-pass12 | PASS | 5843 | 2 SARIF 2.1.0 workflow security & reliability lint case(s) verified |
| `280_e2e_pass12_flagship_control_plane_graphql_protobuf_metering_metrics` | e2e-pass12 | PASS | 14586 | 5 live multi-tenant/idempotent HTTP round-trip(s) verified |
| `281_cluster_lock_free_sql_invariants_and_atomic_claim` | cluster-queue | PASS | 1261 | lock-free SQL invariants & atomic claim/complete verified |
| `282_cluster_concurrent_multi_worker_zero_double_execution` | cluster-queue | PASS | 112064 | 8 competing workers completed 32 jobs with 0 double-executions |
| `283_cluster_lease_heartbeat_renewal_and_expiry_guard` | cluster-queue | PASS | 1058 | lease heartbeat renewal & expiry fencing verified |
| `284_cluster_dead_worker_lease_expiry_takeover` | cluster-queue | PASS | 1078 | dead-worker lease-expiry takeover verified |
| `285_cluster_zombie_worker_stale_lease_fencing_rejected` | cluster-queue | PASS | 968 | zombie worker stale-lease fencing strictly verified |
| `286_cluster_idempotent_complete_and_dedupe_enqueue` | cluster-queue | PASS | 979 | idempotent completion & tenant-scoped dedupe enqueue verified |
| `287_cluster_priority_ordering_and_delayed_available_at` | cluster-queue | PASS | 1376 | priority ordering & delayed available_at scheduling verified |
| `288_cluster_retry_backoff_and_max_attempts_dead_letter` | cluster-queue | PASS | 1380 | cluster retry backoff & max_attempts dead-letter verified |
| `289_cluster_reap_exhausted_leases_and_cancel_queued` | cluster-queue | PASS | 893 | exhausted-lease reaper & atomic queued cancel verified |
| `290_cluster_worker_pool_heartbeat_and_otlp_consumer_trace` | cluster-queue | PASS | 132934 | worker background heartbeat & OTLP consumer trace (4 spans) verified |
| `291_otlp_w3c_traceparent_strict_parse_and_rejection` | opentelemetry-otlp | PASS | 18 | 12 W3C traceparent parse/reject case(s) verified |
| `292_otlp_workflow_and_node_span_tree_timings` | opentelemetry-otlp | PASS | 304 | OTLP/JSON resourceSpans (4 spans, 3 parent-child links) verified |
| `293_otlp_http_request_w3c_traceparent_propagation` | opentelemetry-otlp | PASS | 5649 | OTLP/JSON resourceSpans (4 spans, 3 parent-child links) verified |
| `294_otlp_graphql_w3c_traceparent_and_operation_span` | opentelemetry-otlp | PASS | 10945 | OTLP/JSON resourceSpans (5 spans, 4 parent-child links) verified |
| `295_otlp_subworkflow_nested_parent_child_span_links` | opentelemetry-otlp | PASS | 5750 | OTLP/JSON resourceSpans (7 spans, 6 parent-child links) verified |
| `296_otlp_error_status_and_error_workflow_span_link` | opentelemetry-otlp | PASS | 499 | OTLP/JSON resourceSpans (6 spans, 5 parent-child links) verified |
| `297_otlp_strict_secret_redaction_zero_leak` | opentelemetry-otlp | PASS | 5586 | OTLP/JSON resourceSpans (4 spans, 3 parent-child links) verified |
| `298_otlp_webhook_server_ingress_egress_and_api_v1_traces` | opentelemetry-otlp | PASS | 7523 | live webhook W3C traceparent + /api/v1/traces (5 spans, tenant isolated) verified |
| `299_otlp_http_collector_flush_and_ssrf_guard` | opentelemetry-otlp | PASS | 5423 | OTLP/JSON HTTP collector flush (3 spans) + SSRF metadata block verified |
| `300_otlp_malformed_incoming_webhook_traceparent_recovery` | opentelemetry-otlp | PASS | 6052 | live webhook W3C traceparent + /api/v1/traces (4 spans, tenant isolated) verified |
| `301_chaos_http_500_retry_recovery_proven` | chaos-fault-injection | PASS | 5367 | chaos experiment verified (1 run(s), 2 injection(s), verdict PASS) |
| `302_chaos_http_429_rate_limit_retry_and_headers` | chaos-fault-injection | PASS | 5314 | chaos experiment verified (1 run(s), 1 injection(s), verdict PASS) |
| `303_chaos_timeout_triggers_retry_and_exhaustion_dlq` | chaos-fault-injection | PASS | 4564 | chaos experiment verified (1 run(s), 2 injection(s), verdict PASS) |
| `304_chaos_corrupt_json_fails_cleanly_no_panic` | chaos-fault-injection | PASS | 70 | chaos experiment verified (1 run(s), 1 injection(s), verdict PASS) |
| `305_chaos_circuit_breaker_trips_open_across_runs` | chaos-fault-injection | PASS | 105 | chaos experiment verified (4 run(s), 2 injection(s), verdict PASS) |
| `306_chaos_error_workflow_routing_under_timeout` | chaos-fault-injection | PASS | 103 | chaos experiment verified (1 run(s), 1 injection(s), verdict PASS) |
| `307_chaos_graphql_http_500_and_429_resilience` | chaos-fault-injection | PASS | 5572 | chaos experiment verified (1 run(s), 2 injection(s), verdict PASS) |
| `308_chaos_non_http_node_and_warmup_skip` | chaos-fault-injection | PASS | 1148 | chaos experiment verified (2 run(s), 1 injection(s), verdict PASS) |
| `309_chaos_dlq_capture_secret_zero_leak` | chaos-fault-injection | PASS | 6119 | chaos experiment verified (1 run(s), 1 injection(s), verdict PASS) |
| `310_chaos_multi_fault_experiment_with_otlp_trace` | chaos-fault-injection | PASS | 5841 | chaos experiment verified (1 run(s), 2 injection(s), verdict PASS) |
| `311_e2e_pass13_cluster_multi_worker_takeover_and_otlp_tree` | e2e-pass13 | PASS | 217633 | 12 jobs, 2 takeovers, 0 double-execs, 48 OTLP spans verified |
| `312_e2e_pass13_webhook_subworkflow_graphql_otlp_collector_flush` | e2e-pass13 | PASS | 15851 | webhook -> GraphQL -> sub-workflow -> HTTP -> OTLP collector flush (10 spans, 0 leaks) verified |
| `313_e2e_pass13_chaos_resilience_matrix_retry_cb_errwf_dlq` | e2e-pass13 | PASS | 8890 | 4-way chaos resilience matrix (retry, circuit-breaker, error-workflow, DLQ) verified |
| `314_e2e_pass13_cluster_worker_chaos_retry_dead_letter_recovery` | e2e-pass13 | PASS | 13114 | cluster worker chaos transient-retry & permanent dead-letter verified |
| `315_e2e_pass13_flagship_distributed_cluster_otlp_chaos_control_plane` | e2e-pass13 | PASS | 194875 | Pass 13 flagship control plane (18 cluster jobs, 2 takeovers, 4 webhook OTLP spans, chaos CB+DLQ) verified |
