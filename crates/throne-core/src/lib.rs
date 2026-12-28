//! `throne-core` — shared engine for `throne-cli` and `throne-tray`.
//!
//! Provides offline-testable primitives for:
//! - Proxy URI & base64 subscription parsing (`parser`)
//! - IPv4 CIDR collapsing & Valve SDR rule-set compilation (`cidr`)
//! - Safe routing config validation (`routing`)
//! - Honest UDP grading & node scoring (`scoring`)
//! - Isolated sing-box benchmarking (`benchmark`)
//! - sing-box 1.14+ config generation with strict `config_sig` verification (`generator`)
//! - WAL-safe Throne 1.4.5 SQLite sync with collision guards (`throne_db`)
//! - Monitoring state diffs, OS file locking & status snapshots (`state`, `hourly`)
//! - Environment diagnostics (`doctor`), CSP-hardened HTML reports (`status_html`), and leak scanning (`leaks`)
//! - Standalone VPN runtime engine (`runtime_config`, `system_proxy`, `elevation`, `clash_api`, `vpn_controller`, `subscriptions`)

pub mod autostart;
pub mod benchmark;
pub mod cidr;
pub mod clash_api;
pub mod doctor;
pub mod elevation;
pub mod error;
pub mod generator;
pub mod hourly;
pub mod leaks;
pub mod parser;
pub mod paths;
pub mod routing;
pub mod runtime_config;
pub mod scoring;
pub mod state;
pub mod status_html;
pub mod subscriptions;
pub mod system_proxy;
pub mod throne_db;
pub mod vpn_controller;

// Top-level re-exports for ergonomic consumption by `throne-cli` and `throne-tray`.
pub use autostart::{
    format_autostart_command, format_autostart_command_with_drive_type, sync_windows_autostart,
    AutostartBackend, MemoryAutostartRegistry, WindowsAutostartRegistry, AUTOSTART_REG_SUBKEY,
    AUTOSTART_VALUE_NAME, MAX_AUTOSTART_COMMAND_UTF16_LEN, WIN32_DRIVE_FIXED,
    WIN32_DRIVE_NO_ROOT_DIR, WIN32_DRIVE_REMOTE, WIN32_DRIVE_REMOVABLE, WIN32_DRIVE_UNKNOWN,
};
pub use benchmark::{
    benchmark_temp_config_dir, cleanup_orphaned_temp_configs_in, quick_ping_nodes,
    quick_ping_nodes_with_runner, run_benchmark, run_benchmark_with_runner, BenchRunner,
    BenchRunnerOutput, BenchmarkMode, BenchmarkOptions, BenchmarkReport, BypassCheck,
    QuickPingOptions, QuickPingReport, QuickPingResult, QuickPingRunner, RawNodeMeasurement,
    SingBoxBenchRunner, SingBoxQuickPingRunner,
};
pub use cidr::{
    aggregate_relays_to_cidrs, build_valve_rule_set_json, cidr_to_range, collapse_cidrs,
    extract_relay_ips_from_sdr_json, ip_to_u32, range_to_cidrs, subtract_cidrs, u32_to_ip,
    update_valve_sdr_rules, update_valve_sdr_rules_with_cancel, write_valve_sdr_artifacts,
    write_valve_sdr_artifacts_with_cancel, ValveAppStat, ValveSdrMeta, ValveSdrUpdateResult,
    VALVE_CORE_CIDRS, VALVE_SDR_APPS,
};
pub use doctor::{
    format_doctor_report, run_doctor, run_doctor_with_env, run_preflight_for_all,
    run_preflight_for_all_with_env, CheckStatus, DoctorCheck, DoctorEnv, DoctorFix, DoctorOptions,
    DoctorReport, PreflightResult,
};
pub use error::{CoreError, Result};
pub use generator::{
    assert_no_config_sig_mismatches, build_candidate_lookup, build_sing_box_config,
    build_sing_box_config_with_groups, generate_all_configs, CandidateLookup,
    ConfigValidationChecks, GenerateConfigsOptions, GeneratedConfigsSummary, SingBoxPreset,
};
pub use hourly::{
    run_hourly_check, run_hourly_check_with_deps, HourlyCheckOptions, HourlyDeps, HourlyRunSummary,
};
pub use leaks::{check_files_for_leaks, scan_content_for_leaks, LeakFinding, LeakScanReport};
pub use parser::{
    build_candidate_signature, decode_subscription_text, filter_candidates,
    is_placeholder_candidate, is_valid_proxy_host, load_candidates_from_source,
    load_nodes_from_nekobox, load_nodes_from_uri_file, parse_hysteria2_uri,
    parse_mport_to_server_ports, parse_proxy_uri_list, parse_shadowsocks_uri, parse_trojan_uri,
    parse_tuic_uri, parse_vless_uri, parse_vmess_uri, strip_metric_prefix, to_share_link,
    to_sing_box_outbound, try_decode_base64_subscription_text, validate_raw_profile, LoadedNodes,
    NodeCandidate, ParseOptions, ParsedUriList, ProxyProtocol, RawBean, RawProfile,
    SkippedBreakdown, VlessStream, ALLOWED_SHADOWSOCKS_METHODS, MAX_PARSED_NODE_CANDIDATES,
};
pub use paths::{
    atomic_write, default_base_dir, detect_physical_interface, detect_physical_interface_from_list,
    ensure_dir, find_sing_box_exe, find_throne_dir, is_symlink_or_reparse_point_metadata,
    is_unc_or_network_path, open_local_regular_file_verified,
    reject_reparse_points_in_existing_ancestors, reject_reparse_points_in_path_components,
    reject_symlink_or_reparse_point, resolve_config_path, resolve_node_source, resolve_out_dir,
    resolve_sing_box_exe, resolve_stable_base_dir_for_exe, run_command_cancellable,
    validate_local_path_syntax, validate_local_regular_file_no_symlink,
    validate_sing_box_executable_path, validate_sing_box_path_syntax, verify_open_file_handle,
    verify_open_handle_metadata, with_windows_spawn_lock, JobBoundChild, NetworkAdapter,
    NodeSource, PhysicalInterface, DEFAULT_SUBPROCESS_TIMEOUT,
};
pub use routing::{
    default_routing_layers, load_routing_config, merge_routing_config, normalize_direct_dns,
    normalize_remote_dns, sync_legacy_routing_fields_from_layers, validate_routing_layers,
    DefaultRouteAction, LayerOutbound, NodeFilterConfig, RoutingConfig, RoutingLayer, RoutingMode,
    RoutingOverrides, RuleSetConfig, DEFAULT_DIRECT_PROCESS_NAMES, DEFAULT_PRIVATE_CIDRS,
    MAX_ROUTING_ARRAY_ENTRIES, MAX_ROUTING_LAYERS,
};
pub use scoring::{
    classify_udp_quality, compute_udp_stats, format_node_tag, format_node_tag_from_result,
    rank_benchmark_results, score_node, BenchNodeResult, NodeScores, RankedPools, UdpGrade,
    UdpQuality, UdpStats,
};
pub use state::{
    acquire_lock, append_bounded_log, collect_status, collect_status_with_context,
    diff_hourly_state, format_hourly_log_line, format_status_report, is_pid_alive,
    read_hourly_state, release_lock, should_refresh_valve_sdr, write_hourly_state_atomic,
    HourlyDiffResult, HourlyHistoryEntry, HourlyRunStatus, HourlyState, LockAcquireResult,
    LogWriteMeta, NodeDiffItem, SchedulerSnapshot, StatusNodeRow, StatusSnapshot, TrackedNodeState,
    ValveStatusSnapshot, HOURLY_LAST_RUN_FILE, HOURLY_LOCK_FILE, HOURLY_LOG_FILE,
    HOURLY_STATE_FILE,
};
pub use status_html::{
    escape_html, mask_subscription_url, redact_public_text,
    redact_secrets_preserving_local_diagnostics, render_status_html,
    render_status_html_from_snapshot, write_status_dashboard, write_status_html_report,
    StatusHtmlInput, StatusHtmlResult,
};
pub use clash_api::{ClashApiClient, LiveConnection, TrafficStats};
pub use elevation::{
    format_windows_command_line_args, is_elevated, quote_windows_arg, relaunch_elevated,
};
pub use runtime_config::{
    allocate_ephemeral_loopback_port, build_live_sing_box_config, build_routing_v2_sections,
    build_routing_v2_sections_with_layer_targets, compute_tun_route_exclude_address,
    generate_clash_secret, layer_group_outbound_tag, load_inline_valve_cidrs,
    rebind_clash_api_port, resolve_layer_outbounds, verify_route_rule_outbounds_exist,
    write_live_runtime_config, BuiltRoutingSections, GeneratedLiveConfig, LiveConfigOptions,
    LiveProfile, ResolvedLayerOutbounds, ValveRuleMode, DEFAULT_MIXED_PORT, DEFAULT_TUN_MTU,
    LAN_ALLOWED_SOURCE_CIDRS, MAX_UNBENCHMARKED_URLTEST_NODES,
};
pub use subscriptions::{
    derive_legacy_subscription_id, fetch_subscription_url, fetch_subscription_url_with_lookup,
    fetch_subscription_with_info, fetch_subscription_with_info_and_lookup, import_nodes_from_text,
    import_nodes_from_throne_db, import_nodes_from_throne_db_with_sigs, is_forbidden_ssrf_ip,
    load_app_settings, load_node_sources, normalize_subscription_ids,
    parse_subscription_body_bounded, parse_subscription_userinfo, remove_nodes_by_config_sigs,
    resolve_and_pin_subscription_url, resolve_subscription_redirect, save_app_settings,
    save_node_sources, save_routing_config, theme_mode_for_preset, validate_app_settings,
    validate_appearance_settings, validate_custom_groups, validate_subscription_url,
    validate_subscriptions, AppSettings, AppearanceSettings, BackgroundSettings, CustomGroup,
    DnsLookup, FetchedSubscription, ImportNodesSummary, NodeOwner, NodeSourceKind,
    NodeSourceRecord, PinnedSsrfResolver, SubscriptionEntry, SubscriptionUserInfo,
    SystemDnsLookup, UiMode, ALLOWED_ACCENT_COLORS, ALLOWED_BACKGROUND_KINDS,
    ALLOWED_BACKGROUND_PRESETS, ALLOWED_THEME_PRESETS, APP_SETTINGS_FILE, MAX_BACKGROUND_BLUR_PX,
    MAX_BACKGROUND_IMAGE_BYTES, MAX_BACKGROUND_OVERLAY_OPACITY, MAX_BACKGROUND_POS_PCT,
    MAX_BACKGROUND_SCALE_PCT, MAX_BACKGROUND_SURFACE_OPACITY, MAX_CUSTOM_GROUPS,
    MAX_GROUP_NAME_CHARS, MAX_GROUP_NODE_SIGS, MAX_IMPORT_TEXT_BYTES, MAX_SUBSCRIPTION_BYTES,
    MIN_BACKGROUND_SCALE_PCT, MIN_BACKGROUND_SURFACE_OPACITY, NODE_SOURCES_FILE,
};
pub use system_proxy::{
    MemoryProxyRegistry, ProxyBackupFile, ProxyRegistryBackend, ProxyRegistrySnapshot,
    SystemProxyManager, WindowsProxyRegistry, DEFAULT_PROXY_OVERRIDE,
};
pub use throne_db::{
    create_consistent_db_snapshot, install_throne_profiles, is_throne_running,
    populate_throne_database, query_throne_process_info, InstallThroneOptions, PopulateDbOptions,
    ThroneDbSummary, ThroneProcessInfo, ThroneVerificationSummary,
};
pub use vpn_controller::{
    is_tun_interface_conflict, parse_log_line, strip_ansi_codes, LaunchedProcess, LogEntry,
    LogLevel, ManagedProcess, ProcessLauncher, RealSingBoxLauncher, VpnConnectRequest,
    VpnController, VpnRuntimeSnapshot, VpnState, LOG_RING_CAPACITY, MAX_VPN_LOG_BYTES,
    TRAFFIC_HISTORY_CAPACITY, TUN_CONFLICT_HINT, VPN_LOG_FILE,
};
