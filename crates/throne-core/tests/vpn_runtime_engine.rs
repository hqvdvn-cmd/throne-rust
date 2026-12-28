use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rusqlite::Connection;
use serde_json::json;
use throne_core::{
    allocate_ephemeral_loopback_port, build_live_sing_box_config, compute_tun_route_exclude_address,
    fetch_subscription_url, fetch_subscription_url_with_lookup, find_sing_box_exe,
    format_autostart_command, format_windows_command_line_args, generate_all_configs,
    generate_clash_secret, import_nodes_from_text, import_nodes_from_throne_db, is_elevated,
    is_forbidden_ssrf_ip, load_app_settings, load_routing_config, merge_routing_config,
    normalize_direct_dns, normalize_remote_dns, parse_log_line, parse_proxy_uri_list,
    parse_subscription_body_bounded, parse_subscription_userinfo, quick_ping_nodes_with_runner,
    quote_windows_arg, resolve_and_pin_subscription_url, resolve_subscription_redirect,
    save_app_settings, save_routing_config, strip_ansi_codes, sync_windows_autostart,
    validate_local_path_syntax, validate_routing_layers, validate_sing_box_executable_path,
    validate_sing_box_path_syntax, validate_subscription_url, write_valve_sdr_artifacts,
    AppSettings, AutostartBackend, BenchNodeResult, BenchmarkMode, BenchmarkReport, BypassCheck,
    ClashApiClient, CoreError, CustomGroup, DefaultRouteAction, DnsLookup, GenerateConfigsOptions,
    LaunchedProcess, LayerOutbound, LiveConfigOptions, LiveProfile, LogLevel, ManagedProcess,
    MemoryAutostartRegistry, MemoryProxyRegistry, NodeCandidate, ParseOptions, PhysicalInterface,
    PinnedSsrfResolver, ProcessLauncher, ProxyBackupFile, ProxyProtocol, ProxyRegistrySnapshot,
    QuickPingOptions, QuickPingResult, QuickPingRunner, RealSingBoxLauncher, RoutingConfig,
    RoutingLayer, RoutingOverrides, SkippedBreakdown, SubscriptionEntry, SystemProxyManager,
    UdpGrade, UdpStats, ValveRuleMode, VpnConnectRequest, VpnController, VpnState,
    DEFAULT_MIXED_PORT, DEFAULT_PROXY_OVERRIDE, LOG_RING_CAPACITY, MAX_IMPORT_TEXT_BYTES,
    MAX_PARSED_NODE_CANDIDATES, MAX_ROUTING_ARRAY_ENTRIES, MAX_SUBSCRIPTION_BYTES,
};
use throne_core::benchmark::BenchmarkSource;

fn unique_temp_dir(label: &str) -> PathBuf {
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).expect("random nonce");
    let dir = std::env::temp_dir().join(format!(
        "throne-core-vpn-{label}-{}",
        hex::encode(nonce)
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_uri_text() -> &'static str {
    concat!(
        "hysteria2://REPLACE_ME_HY2@198.51.100.10:443/?sni=hy2.example.com&obfs=salamander&obfs-password=REPLACE_ME_OBFS#DE-HY2-Fast\n",
        "vless://00000000-0000-0000-0000-000000000000@198.51.100.11:443?encryption=none&security=reality&sni=cdn.example.com&fp=chrome&pbk=REPLACE_ME_PBK&sid=ab12&type=tcp&flow=xtls-rprx-vision#NL-VLESS-Stable\n",
        "vless://00000000-0000-0000-0000-000000000000@203.0.113.20:8443?encryption=none&security=tls&sni=fi.example.com&type=tcp#FI-VLESS-Backup\n"
    )
}

fn sample_candidates() -> Vec<NodeCandidate> {
    parse_proxy_uri_list(sample_uri_text(), ParseOptions::default()).candidates
}

fn make_bench_result(
    cand: &NodeCandidate,
    dl: f64,
    general: f64,
    discord: f64,
    udp_ok: bool,
) -> BenchNodeResult {
    BenchNodeResult {
        id: cand.id,
        protocol: cand.protocol,
        name: cand.name.clone(),
        addr: cand.addr.clone(),
        port: cand.port,
        net: cand.net.clone(),
        flow: cand.flow.clone(),
        has_obfs: cand.has_obfs,
        mport: cand.mport.clone(),
        config_sig: cand.config_sig.clone(),
        alive: true,
        https_ok: 3,
        https_avg_ms: Some(45.0),
        https_max_ms: Some(50.0),
        exit_country: "DE".to_string(),
        colo: "FRA".to_string(),
        udp: UdpStats {
            ok: if udp_ok { 10 } else { 0 },
            sent: 10,
            loss_pct: if udp_ok { 0.0 } else { 100.0 },
            avg_ms: udp_ok.then_some(38.0),
            p95_ms: udp_ok.then_some(44.0),
            jitter_ms: udp_ok.then_some(3.2),
            error: None,
        },
        udp_grade: if udp_ok { UdpGrade::A } else { UdpGrade::NoUdp },
        dl_mbps: Some(dl),
        dl_sec: Some(0.12),
        general_score: general,
        discord_score: discord,
        error: None,
        tested_at_utc: None,
    }
}

fn sample_benchmark(cands: &[NodeCandidate]) -> BenchmarkReport {
    let r_hy2 = make_bench_result(&cands[0], 180.0, 92.0, 98.0, true);
    let r_vless1 = make_bench_result(&cands[1], 140.0, 95.0, 60.0, false);
    let r_vless2 = make_bench_result(&cands[2], 95.0, 82.0, 55.0, false);
    BenchmarkReport {
        benchmarked_at_utc: "2026-01-01T00:00:00Z".to_string(),
        mode: BenchmarkMode::Full,
        duration_sec: 12.5,
        physical_interface: PhysicalInterface {
            interface_name: "Ethernet".to_string(),
            ipv4: "192.168.1.10".to_string(),
        },
        bypass_check: BypassCheck {
            ok: true,
            ms: Some(20),
            exit_country: "DE".to_string(),
            colo: "FRA".to_string(),
            error: None,
        },
        direct_dns: "1.1.1.1".to_string(),
        source: BenchmarkSource {
            kind: "uri-file".to_string(),
            label: "nodes.txt".to_string(),
        },
        total_read: 3,
        skipped_unsupported: 0,
        skipped_breakdown: SkippedBreakdown::default(),
        candidates_tested: 3,
        tested_count: 3,
        alive_count: 3,
        dead_count: 0,
        failure_summary: BTreeMap::new(),
        discord_fallback: false,
        discord_fallback_reason: None,
        top_discord_nodes: vec![r_hy2.clone()],
        top_general_vless_nodes: vec![r_vless1.clone(), r_vless2.clone()],
        top_general_all_nodes: vec![r_vless1.clone(), r_hy2.clone(), r_vless2.clone()],
        alive_nodes: vec![r_vless1.clone(), r_hy2.clone(), r_vless2.clone()],
        all_results: vec![r_vless1, r_hy2, r_vless2],
    }
}

// ============================================================================
// 1. runtime_config.rs tests
// ============================================================================

#[test]
fn runtime_config_gaming_profile_prefers_udp_and_generates_loopback_clash_api_with_secret() {
    let cands = sample_candidates();
    let bench = sample_benchmark(&cands);
    let opts = LiveConfigOptions {
        profile: LiveProfile::Gaming,
        tun_enabled: false,
        mixed_port: DEFAULT_MIXED_PORT,
        clash_api_port: 0,
        clash_api_secret: String::new(),
        valve_srs_path: None,
        routing: RoutingConfig::default(),
        default_interface: None,
        log_level: "info".to_string(),
        out_dir: None,
        ..Default::default()
    };

    let generated = build_live_sing_box_config(&opts, &cands, Some(&bench)).expect("build config");
    assert_eq!(generated.clash_api_secret.len(), 64);
    assert!(generated.clash_api_port > 0);
    assert_ne!(generated.clash_api_port, DEFAULT_MIXED_PORT);

    let clash = &generated.config["experimental"]["clash_api"];
    assert_eq!(
        clash["external_controller"].as_str().unwrap(),
        format!("127.0.0.1:{}", generated.clash_api_port)
    );
    assert_eq!(clash["secret"].as_str().unwrap(), generated.clash_api_secret);

    // Mixed inbound only (TUN disabled)
    let inbounds = generated.config["inbounds"].as_array().unwrap();
    assert_eq!(inbounds.len(), 1);
    assert_eq!(inbounds[0]["type"], "mixed");
    assert_eq!(inbounds[0]["tag"], "mixed-in");
    assert_eq!(inbounds[0]["listen"], "127.0.0.1");
    assert_eq!(inbounds[0]["listen_port"], 2080);

    // Outbounds include proxy, proxy-auto, discord-auto, nodes, direct, block
    let outbounds = generated.config["outbounds"].as_array().unwrap();
    assert!(outbounds.iter().any(|o| o["tag"] == "direct" && o["type"] == "direct"));
    assert!(outbounds.iter().any(|o| o["tag"] == "block" && o["type"] == "block"));
    let discord_auto = outbounds.iter().find(|o| o["tag"] == "discord-auto").unwrap();
    assert_eq!(discord_auto["type"], "urltest");
    assert_eq!(discord_auto["outbounds"][0], "hy2-1");

    // Route uses auto_detect_interface when no default_interface set
    assert_eq!(generated.config["route"]["auto_detect_interface"], true);
    assert_eq!(generated.config["route"]["default_domain_resolver"], "dns-direct");
    let rules = generated.config["route"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["ip_is_private"] == true && r["outbound"] == "direct"));
}

#[test]
fn runtime_config_work_profile_prioritizes_vless_and_binds_default_interface() {
    let cands = sample_candidates();
    let bench = sample_benchmark(&cands);
    let secret = generate_clash_secret().unwrap();
    let port = allocate_ephemeral_loopback_port().unwrap();
    let opts = LiveConfigOptions {
        profile: LiveProfile::Work,
        tun_enabled: false,
        mixed_port: 2081,
        clash_api_port: port,
        clash_api_secret: secret.clone(),
        valve_srs_path: None,
        routing: RoutingConfig::default(),
        default_interface: Some("Ethernet".to_string()),
        log_level: "warn".to_string(),
        out_dir: None,
        ..Default::default()
    };

    let generated = build_live_sing_box_config(&opts, &cands, Some(&bench)).unwrap();
    assert_eq!(generated.clash_api_secret, secret);
    assert_eq!(generated.config["log"]["level"], "warn");

    let outbounds = generated.config["outbounds"].as_array().unwrap();
    let proxy_auto = outbounds.iter().find(|o| o["tag"] == "proxy-auto").unwrap();
    let auto_tags: Vec<&str> = proxy_auto["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(auto_tags.iter().all(|t| t.starts_with("vless-")));

    let direct = outbounds.iter().find(|o| o["tag"] == "direct").unwrap();
    assert_eq!(direct["bind_interface"], "Ethernet");
    assert_eq!(generated.config["route"]["default_interface"], "Ethernet");
    assert!(generated.config["route"].get("auto_detect_interface").is_none());
}

#[test]
fn runtime_config_auto_selector_uses_urltest_across_all_alive_nodes() {
    let cands = sample_candidates();
    let bench = sample_benchmark(&cands);
    let opts = LiveConfigOptions {
        profile: LiveProfile::AutoSelector,
        ..Default::default()
    };

    let generated = build_live_sing_box_config(&opts, &cands, Some(&bench)).unwrap();
    assert_eq!(generated.selected_node_tags.len(), 3);
    let outbounds = generated.config["outbounds"].as_array().unwrap();
    let proxy_auto = outbounds.iter().find(|o| o["tag"] == "proxy-auto").unwrap();
    assert_eq!(proxy_auto["type"], "urltest");
    assert_eq!(proxy_auto["outbounds"].as_array().unwrap().len(), 3);
}

#[test]
fn runtime_config_single_node_selects_exact_config_sig_and_rejects_unknown_sig() {
    let cands = sample_candidates();
    let target_sig = cands[1].config_sig.clone();

    let opts = LiveConfigOptions {
        profile: LiveProfile::SingleNode {
            config_sig: target_sig,
        },
        ..Default::default()
    };
    let generated = build_live_sing_box_config(&opts, &cands, None).unwrap();
    assert_eq!(generated.selected_node_tags, vec!["vless-2".to_string()]);
    let proxy = generated.config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "proxy")
        .unwrap();
    assert_eq!(proxy["default"], "vless-2");

    let missing_opts = LiveConfigOptions {
        profile: LiveProfile::SingleNode {
            config_sig: "deadbeef0000000000000000".to_string(),
        },
        ..Default::default()
    };
    let err = build_live_sing_box_config(&missing_opts, &cands, None).unwrap_err();
    assert!(matches!(err, CoreError::ConfigSigMismatch(_)));
}

#[test]
fn runtime_config_tun_enabled_adds_throne_tun_inbound_with_mtu_1420_and_strict_route_false() {
    let cands = sample_candidates();
    let opts = LiveConfigOptions {
        profile: LiveProfile::Gaming,
        tun_enabled: true,
        mixed_port: 2080,
        ..Default::default()
    };

    let generated = build_live_sing_box_config(&opts, &cands, None).unwrap();
    let inbounds = generated.config["inbounds"].as_array().unwrap();
    assert_eq!(inbounds.len(), 2);
    let tun = inbounds.iter().find(|i| i["type"] == "tun").unwrap();
    assert_eq!(tun["tag"], "tun-in");
    assert_eq!(tun["interface_name"], "throne-sdr-tun");
    assert_eq!(tun["address"], json!(["172.19.0.1/30"]));
    assert_eq!(tun["mtu"], 1420);
    assert_eq!(tun["auto_route"], true);
    assert_eq!(tun["strict_route"], false);
    assert_eq!(tun["stack"], "mixed");
}

#[test]
fn runtime_config_uses_valve_srs_when_present_and_falls_back_to_inline_cidrs_json() {
    let tmp = TempDirGuard(unique_temp_dir("valve-rules"));
    let cands = sample_candidates();

    // Case 1: inline valve-sdr-cidrs.json fallback when .srs does not exist
    let cidrs_json = tmp.0.join("valve-sdr-cidrs.json");
    fs::write(&cidrs_json, r#"["192.0.2.0/24", "198.51.100.0/24"]"#).unwrap();
    let missing_srs = tmp.0.join("valve-sdr.srs");

    let opts = LiveConfigOptions {
        profile: LiveProfile::Gaming,
        tun_enabled: true,
        valve_srs_path: Some(missing_srs.clone()),
        out_dir: Some(tmp.0.clone()),
        ..Default::default()
    };
    let inline_gen = build_live_sing_box_config(&opts, &cands, None).unwrap();
    assert_eq!(inline_gen.valve_rule_mode, ValveRuleMode::InlineCidrs { count: 2 });
    let rules = inline_gen.config["route"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| {
        r["outbound"] == "direct"
            && r.get("ip_cidr").is_some_and(|v| v.as_array().unwrap().len() == 2)
    }));

    // Case 2: valve-sdr.srs exists -> uses binary rule_set
    fs::write(&missing_srs, b"SRS_BINARY_PLACEHOLDER").unwrap();
    let srs_gen = build_live_sing_box_config(&opts, &cands, None).unwrap();
    assert!(matches!(srs_gen.valve_rule_mode, ValveRuleMode::BinarySrs { .. }));
    let rule_sets = srs_gen.config["route"]["rule_set"].as_array().unwrap();
    assert!(rule_sets.iter().any(|rs| rs["tag"] == "valve-sdr" && rs["format"] == "binary"));
    let rules2 = srs_gen.config["route"]["rules"].as_array().unwrap();
    assert!(rules2.iter().any(|r| r["rule_set"] == json!(["valve-sdr"]) && r["outbound"] == "direct"));
}

#[test]
fn runtime_config_validates_ports_secret_length_and_log_level() {
    let cands = sample_candidates();

    let bad_port = LiveConfigOptions {
        mixed_port: 0,
        ..Default::default()
    };
    assert!(matches!(
        build_live_sing_box_config(&bad_port, &cands, None),
        Err(CoreError::InvalidArgument(_))
    ));

    let colliding_ports = LiveConfigOptions {
        mixed_port: 2080,
        clash_api_port: 2080,
        ..Default::default()
    };
    assert!(matches!(
        build_live_sing_box_config(&colliding_ports, &cands, None),
        Err(CoreError::InvalidArgument(_))
    ));

    let short_secret = LiveConfigOptions {
        clash_api_secret: "too-short".to_string(),
        ..Default::default()
    };
    assert!(matches!(
        build_live_sing_box_config(&short_secret, &cands, None),
        Err(CoreError::InvalidArgument(_))
    ));

    let bad_level = LiveConfigOptions {
        log_level: "verbose-invalid".to_string(),
        ..Default::default()
    };
    assert!(matches!(
        build_live_sing_box_config(&bad_level, &cands, None),
        Err(CoreError::InvalidArgument(_))
    ));
}

// ============================================================================
// 2. system_proxy.rs tests
// ============================================================================

#[test]
fn system_proxy_enable_backs_up_original_and_disable_restores_exact_keys_including_deletes() {
    let tmp = TempDirGuard(unique_temp_dir("sysproxy-basic"));
    let backup_path = tmp.0.join("proxy-backup.json");

    // Original user state: ProxyEnable=0, no ProxyServer, no ProxyOverride
    let original = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    };
    let mem = Arc::new(MemoryProxyRegistry::new(original.clone()));
    let mgr = SystemProxyManager::with_backend(mem.clone());

    mgr.enable(2080, &backup_path).unwrap();
    assert!(backup_path.is_file());
    let active = mem.snapshot();
    assert_eq!(active.proxy_enable, Some(1));
    assert_eq!(active.proxy_server.as_deref(), Some("127.0.0.1:2080"));
    assert_eq!(active.proxy_override.as_deref(), Some(DEFAULT_PROXY_OVERRIDE));
    assert_eq!(mem.notify_count(), 1);

    mgr.disable(&backup_path).unwrap();
    assert!(!backup_path.exists());
    assert_eq!(mem.snapshot(), original);
    assert_eq!(mem.notify_count(), 2);
}

#[test]
fn system_proxy_repeated_enable_never_overwrites_original_backup() {
    let tmp = TempDirGuard(unique_temp_dir("sysproxy-repeat"));
    let backup_path = tmp.0.join("proxy-backup.json");

    let original = ProxyRegistrySnapshot {
        proxy_enable: Some(1),
        proxy_server: Some("10.0.0.5:8080".to_string()),
        proxy_override: Some("corp.local;<local>".to_string()),
    };
    let mem = Arc::new(MemoryProxyRegistry::new(original.clone()));
    let mgr = SystemProxyManager::with_backend(mem.clone());

    mgr.enable(2080, &backup_path).unwrap();
    // Second enable on a different port must NOT clobber the saved corporate proxy backup!
    mgr.enable(2099, &backup_path).unwrap();

    assert_eq!(mem.snapshot().proxy_server.as_deref(), Some("127.0.0.1:2099"));
    let saved: ProxyBackupFile =
        serde_json::from_str(&fs::read_to_string(&backup_path).unwrap()).unwrap();
    assert_eq!(saved.original, original);

    mgr.disable(&backup_path).unwrap();
    assert_eq!(mem.snapshot(), original);
}

#[test]
fn system_proxy_recover_stale_proxy_restores_after_simulated_crash() {
    let tmp = TempDirGuard(unique_temp_dir("sysproxy-crash"));
    let backup_path = tmp.0.join("proxy-backup.json");

    let original = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    };
    let mem = Arc::new(MemoryProxyRegistry::new(original.clone()));
    let mgr = SystemProxyManager::with_backend(mem.clone());

    // Nothing to recover initially
    assert!(!mgr.recover_stale_proxy_if_needed(&backup_path).unwrap());

    // Simulate process crash while proxy was enabled (backup file left on disk)
    mgr.enable(2080, &backup_path).unwrap();
    assert_eq!(mem.snapshot().proxy_enable, Some(1));

    // Next app launch calls recover_stale_proxy_if_needed
    assert!(mgr.recover_stale_proxy_if_needed(&backup_path).unwrap());
    assert_eq!(mem.snapshot(), original);
    assert!(!backup_path.exists());
}

#[test]
fn system_proxy_enable_rolls_back_fresh_backup_when_registry_write_fails() {
    let tmp = TempDirGuard(unique_temp_dir("sysproxy-fail"));
    let backup_path = tmp.0.join("proxy-backup.json");

    // Case 1: Transient write failure where rollback write + notify succeed -> fresh backup removed.
    let original = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    };
    let mem = Arc::new(MemoryProxyRegistry::new(original.clone()));
    mem.set_fail_write_once(Some("simulated transient access denied".to_string()));
    let mgr = SystemProxyManager::with_backend(mem.clone());

    let err = mgr.enable(2080, &backup_path).unwrap_err();
    assert!(matches!(err, CoreError::SystemProxy(_)));
    assert_eq!(mem.snapshot(), original);
    assert_eq!(mem.write_count(), 2, "forward write + rollback write");
    assert_eq!(mem.notify_count(), 1, "rollback must broadcast notify");
    assert!(
        !backup_path.exists(),
        "fresh backup should be cleaned up when rollback succeeds"
    );

    // Case 2: Persistent write failure where rollback write also fails -> fresh backup MUST be kept.
    let mem_persist = Arc::new(MemoryProxyRegistry::new(original));
    mem_persist.set_fail_write(Some("simulated permanent access denied".to_string()));
    let mgr_persist = SystemProxyManager::with_backend(mem_persist.clone());

    let err2 = mgr_persist.enable(2080, &backup_path).unwrap_err();
    assert!(matches!(err2, CoreError::SystemProxy(_)));
    assert!(
        backup_path.is_file(),
        "backup MUST be preserved when rollback fails"
    );
}

#[test]
fn system_proxy_transactional_rollback_on_notify_failure_and_existing_backup() {
    let tmp = TempDirGuard(unique_temp_dir("sysproxy-transactional"));
    let backup_path = tmp.0.join("proxy-backup.json");

    let original = ProxyRegistrySnapshot {
        proxy_enable: Some(1),
        proxy_server: Some("10.0.0.5:8080".to_string()),
        proxy_override: Some("corp.local;<local>".to_string()),
    };

    // 1. Fresh backup + transient notify failure -> rolls back state, re-notifies, removes fresh backup.
    let mem1 = Arc::new(MemoryProxyRegistry::new(original.clone()));
    mem1.set_fail_notify_once(Some("notify failed once".to_string()));
    let mgr1 = SystemProxyManager::with_backend(mem1.clone());
    assert!(matches!(
        mgr1.enable(2080, &backup_path),
        Err(CoreError::SystemProxy(_))
    ));
    assert_eq!(mem1.snapshot(), original);
    assert_eq!(mem1.write_count(), 2);
    assert_eq!(mem1.notify_count(), 2);
    assert!(!backup_path.exists());

    // 2. Fresh backup + permanent notify failure -> rolls back state, rollback notify fails -> keeps backup.
    let mem2 = Arc::new(MemoryProxyRegistry::new(original.clone()));
    mem2.set_fail_notify(Some("notify broken".to_string()));
    let mgr2 = SystemProxyManager::with_backend(mem2.clone());
    assert!(matches!(
        mgr2.enable(2080, &backup_path),
        Err(CoreError::SystemProxy(_))
    ));
    assert_eq!(mem2.snapshot(), original);
    assert_eq!(mem2.notify_count(), 2);
    assert!(
        backup_path.is_file(),
        "fresh backup must NOT be deleted when rollback notify fails"
    );

    // 3. Pre-existing backup + write failure -> rolls back to previous_state AND preserves existing backup.
    let existing_backup_contents = fs::read_to_string(&backup_path).unwrap();
    let active_vpn_proxy = ProxyRegistrySnapshot {
        proxy_enable: Some(1),
        proxy_server: Some("127.0.0.1:2080".to_string()),
        proxy_override: Some(DEFAULT_PROXY_OVERRIDE.to_string()),
    };
    let mem3 = Arc::new(MemoryProxyRegistry::new(active_vpn_proxy.clone()));
    mem3.set_fail_write_once(Some("write failed".to_string()));
    let mgr3 = SystemProxyManager::with_backend(mem3.clone());
    assert!(matches!(
        mgr3.enable(2090, &backup_path),
        Err(CoreError::SystemProxy(_))
    ));
    assert_eq!(mem3.snapshot(), active_vpn_proxy);
    assert_eq!(mem3.notify_count(), 1);
    assert_eq!(
        fs::read_to_string(&backup_path).unwrap(),
        existing_backup_contents,
        "pre-existing backup must remain intact"
    );

    // 4. Pre-existing backup + notify failure -> rolls back to previous_state AND preserves existing backup.
    let mem4 = Arc::new(MemoryProxyRegistry::new(active_vpn_proxy.clone()));
    mem4.set_fail_notify_once(Some("notify failed".to_string()));
    let mgr4 = SystemProxyManager::with_backend(mem4.clone());
    assert!(matches!(
        mgr4.enable(2090, &backup_path),
        Err(CoreError::SystemProxy(_))
    ));
    assert_eq!(mem4.snapshot(), active_vpn_proxy);
    assert_eq!(mem4.notify_count(), 2);
    assert_eq!(
        fs::read_to_string(&backup_path).unwrap(),
        existing_backup_contents,
        "pre-existing backup must never be removed on notify failure"
    );
}

#[test]
fn system_proxy_rejects_zero_port_and_disable_without_backup_is_noop() {
    let tmp = TempDirGuard(unique_temp_dir("sysproxy-noop"));
    let backup_path = tmp.0.join("missing-backup.json");
    let mem = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot::default()));
    let mgr = SystemProxyManager::with_backend(mem.clone());

    assert!(matches!(
        mgr.enable(0, &backup_path),
        Err(CoreError::InvalidArgument(_))
    ));
    mgr.disable(&backup_path).unwrap();
    assert_eq!(mem.notify_count(), 0);
}

// ============================================================================
// 3. elevation.rs tests
// ============================================================================

#[test]
fn elevation_is_elevated_executes_cleanly_without_spawning_processes() {
    let _elevated: bool = is_elevated();
}

#[test]
fn elevation_quote_windows_arg_handles_spaces_quotes_backslashes_empty_and_unicode() {
    assert_eq!(quote_windows_arg("").unwrap(), "\"\"");
    assert_eq!(quote_windows_arg("--tun").unwrap(), "--tun");
    assert_eq!(
        quote_windows_arg("hello world").unwrap(),
        "\"hello world\""
    );
    assert_eq!(
        quote_windows_arg(r#"say "hi""#).unwrap(),
        r#""say \"hi\"""#
    );
    assert_eq!(
        quote_windows_arg(r"dir with space\").unwrap(),
        r#""dir with space\\""#
    );
    assert_eq!(
        quote_windows_arg(r#"a\"b"#).unwrap(),
        r#""a\\\"b""#
    );

    let formatted = format_windows_command_line_args(&[
        "--profile".to_string(),
        "Gaming Mode".to_string(),
        "--lang=ru".to_string(),
    ])
    .unwrap();
    assert_eq!(formatted, "--profile \"Gaming Mode\" --lang=ru");
}

#[test]
fn elevation_quote_windows_arg_rejects_nul_character() {
    let err = quote_windows_arg("bad\0arg").unwrap_err();
    assert!(matches!(err, CoreError::InvalidArgument(_)));
}

// ============================================================================
// 4. clash_api.rs tests (mock local TcpListener on 127.0.0.1:0)
// ============================================================================

fn spawn_mock_clash_server(
    expected_secret: String,
    handler: impl Fn(&str, &str, &str) -> Vec<u8> + Send + 'static,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());

        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();

        let mut auth_header = String::new();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                if kl == "authorization" {
                    auth_header = v.trim().to_string();
                } else if kl == "content-length" {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }

        let mut body_buf = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body_buf).unwrap();
        }
        let body_str = String::from_utf8_lossy(&body_buf).to_string();

        let expected = format!("Bearer {expected_secret}");
        let response = if auth_header != expected {
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized".to_vec()
        } else {
            handler(&method, &path, &body_str)
        };
        let _ = stream.write_all(&response);
        let _ = stream.flush();
    });
    (port, handle)
}

#[test]
fn clash_api_fetch_connections_authenticates_bearer_and_parses_metadata() {
    let secret = "0123456789abcdef0123456789abcdef".to_string();
    let payload = json!({
        "uploadTotal": 4096,
        "downloadTotal": 987654,
        "connections": [
            {
                "id": "conn-1",
                "metadata": {
                    "network": "tcp",
                    "host": "api.example.com",
                    "destinationIP": "198.51.100.42",
                    "destinationPort": "443"
                },
                "upload": 512,
                "download": 2048,
                "start": "2026-01-01T12:00:00Z",
                "chains": ["proxy", "hy2-1"],
                "rule": "RuleSet",
                "rulePayload": "valve-sdr"
            }
        ]
    })
    .to_string();

    let (port, handle) = spawn_mock_clash_server(secret.clone(), move |method, path, _| {
        assert_eq!(method, "GET");
        assert_eq!(path, "/connections");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        )
        .into_bytes()
    });

    let client = ClashApiClient::new(port, secret);
    let (up_total, down_total, conns) = client.fetch_connections().unwrap();
    handle.join().unwrap();

    assert_eq!(up_total, 4096);
    assert_eq!(down_total, 987654);
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].id, "conn-1");
    assert_eq!(conns[0].network, "tcp");
    assert_eq!(conns[0].host, "api.example.com");
    assert_eq!(conns[0].dst_port, "443");
    assert_eq!(conns[0].rule, "RuleSet(valve-sdr)");
    assert_eq!(conns[0].chain, "proxy -> hy2-1");
    assert_eq!(conns[0].upload, 512);
    assert_eq!(conns[0].download, 2048);
}

#[test]
fn clash_api_rejects_401_unauthorized_on_wrong_secret() {
    let (port, handle) = spawn_mock_clash_server("expected-secret-1234".to_string(), |_, _, _| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec()
    });

    let client = ClashApiClient::new(port, "wrong-secret-5678".to_string());
    let err = client.fetch_connections().unwrap_err();
    handle.join().unwrap();

    match err {
        CoreError::ClashApi(msg) => assert!(msg.contains("401"), "unexpected error: {msg}"),
        other => panic!("expected CoreError::ClashApi, got {other:?}"),
    }
}

#[test]
fn clash_api_fetch_traffic_sample_reads_first_chunked_line_and_closes_socket() {
    let secret = "abcdef0123456789abcdef0123456789".to_string();
    let (port, handle) = spawn_mock_clash_server(secret.clone(), |method, path, _| {
        assert_eq!(method, "GET");
        assert_eq!(path, "/traffic");
        let chunk = "{\"up\":12345,\"down\":67890}\n";
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{:x}\r\n{}\r\n",
            chunk.len(),
            chunk
        )
        .into_bytes()
    });

    let client = ClashApiClient::new(port, secret);
    let (up, down) = client.fetch_traffic_sample().unwrap();
    handle.join().unwrap();

    assert_eq!(up, 12345);
    assert_eq!(down, 67890);
}

#[test]
fn clash_api_fetch_traffic_sample_reads_plain_stream_line() {
    let secret = "fedcba9876543210fedcba9876543210".to_string();
    let (port, handle) = spawn_mock_clash_server(secret.clone(), |_, path, _| {
        assert_eq!(path, "/traffic");
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"up\":777,\"down\":8888}\n"
            .to_vec()
    });

    let client = ClashApiClient::new(port, secret);
    let (up, down) = client.fetch_traffic_sample().unwrap();
    handle.join().unwrap();
    assert_eq!((up, down), (777, 8888));
}

#[test]
fn clash_api_select_proxy_sends_put_json_and_encodes_group_name() {
    let secret = "1234567890abcdef1234567890abcdef".to_string();
    let (port, handle) = spawn_mock_clash_server(secret.clone(), |method, path, body| {
        assert_eq!(method, "PUT");
        assert_eq!(path, "/proxies/my%20group");
        assert_eq!(body, r#"{"name":"vless-2"}"#);
        b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec()
    });

    let client = ClashApiClient::new(port, secret);
    client.select_proxy("my group", "vless-2").unwrap();
    handle.join().unwrap();
}

// ============================================================================
// 5. vpn_controller.rs tests (100% offline with mock ProcessLauncher)
// ============================================================================

struct MockManagedProcess {
    pid: u32,
    exited: Arc<Mutex<Option<i32>>>,
    terminated_flag: Arc<AtomicBool>,
}

impl ManagedProcess for MockManagedProcess {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn try_wait(&mut self) -> throne_core::Result<Option<i32>> {
        Ok(*self.exited.lock().unwrap())
    }

    fn terminate(&mut self) -> throne_core::Result<()> {
        self.terminated_flag.store(true, Ordering::SeqCst);
        let mut guard = self.exited.lock().unwrap();
        if guard.is_none() {
            *guard = Some(0);
        }
        Ok(())
    }
}

struct MockProcessLauncher {
    spawn_count: Arc<AtomicUsize>,
    terminated_flag: Arc<AtomicBool>,
    exit_code_handle: Arc<Mutex<Option<i32>>>,
    stdout_text: String,
    stderr_text: String,
    crash_immediately: Option<i32>,
}

impl MockProcessLauncher {
    fn staying_alive(stdout: &str, stderr: &str) -> Self {
        Self {
            spawn_count: Arc::new(AtomicUsize::new(0)),
            terminated_flag: Arc::new(AtomicBool::new(false)),
            exit_code_handle: Arc::new(Mutex::new(None)),
            stdout_text: stdout.to_string(),
            stderr_text: stderr.to_string(),
            crash_immediately: None,
        }
    }

    fn crashing(exit_code: i32, stderr: &str) -> Self {
        Self {
            spawn_count: Arc::new(AtomicUsize::new(0)),
            terminated_flag: Arc::new(AtomicBool::new(false)),
            exit_code_handle: Arc::new(Mutex::new(Some(exit_code))),
            stdout_text: String::new(),
            stderr_text: stderr.to_string(),
            crash_immediately: Some(exit_code),
        }
    }
}

impl ProcessLauncher for MockProcessLauncher {
    fn spawn(&self, _exe_path: &Path, config_path: &Path) -> throne_core::Result<LaunchedProcess> {
        assert!(config_path.is_file(), "runtime-config.json must be written before spawn");
        self.spawn_count.fetch_add(1, Ordering::SeqCst);
        if let Some(code) = self.crash_immediately {
            *self.exit_code_handle.lock().unwrap() = Some(code);
        } else {
            *self.exit_code_handle.lock().unwrap() = None;
        }
        Ok(LaunchedProcess {
            process: Box::new(MockManagedProcess {
                pid: 4242,
                exited: Arc::clone(&self.exit_code_handle),
                terminated_flag: Arc::clone(&self.terminated_flag),
            }),
            stdout: Some(Box::new(Cursor::new(self.stdout_text.clone().into_bytes()))),
            stderr: Some(Box::new(Cursor::new(self.stderr_text.clone().into_bytes()))),
        })
    }
}

fn make_live_config_with_clash(port: u16, secret: String, tun_enabled: bool) -> throne_core::GeneratedLiveConfig {
    let cands = sample_candidates();
    let opts = LiveConfigOptions {
        profile: LiveProfile::Gaming,
        tun_enabled,
        mixed_port: 2080,
        clash_api_port: port,
        clash_api_secret: secret,
        ..Default::default()
    };
    build_live_sing_box_config(&opts, &cands, None).unwrap()
}

#[test]
fn vpn_controller_tun_requires_elevation_without_spawning_process() {
    let tmp = TempDirGuard(unique_temp_dir("vpn-elev"));
    let launcher = Arc::new(MockProcessLauncher::staying_alive("", ""));
    let proxy = SystemProxyManager::with_backend(Arc::new(MemoryProxyRegistry::default()));

    let controller = VpnController::with_dependencies(
        launcher.clone(),
        proxy,
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(50),
    );

    let live_cfg = make_live_config_with_clash(0, String::new(), true);
    let err = controller
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: live_cfg,
            tun_enabled: true,
            system_proxy_enabled: false,
            proxy_backup_path: None,
        })
        .unwrap_err();

    assert!(matches!(err, CoreError::ElevationRequired(_)));
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 0);
    assert_eq!(controller.snapshot().state, VpnState::Disconnected);
    assert!(controller.snapshot().last_error.is_some());
}

#[test]
fn vpn_controller_full_lifecycle_connect_polls_clash_api_and_disconnect_restores_proxy() {
    let tmp = TempDirGuard(unique_temp_dir("vpn-lifecycle"));
    let secret = generate_clash_secret().unwrap();

    // Start a tiny multi-request local mock Clash API server.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let clash_port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop_server = Arc::new(AtomicBool::new(false));
    let stop_srv_clone = Arc::clone(&stop_server);
    let secret_clone = secret.clone();

    let server_handle = thread::spawn(move || {
        while !stop_srv_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).is_err() {
                        continue;
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("");
                    let mut auth_ok = false;
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("authorization")
                                && v.trim() == format!("Bearer {secret_clone}")
                            {
                                auth_ok = true;
                            }
                        }
                    }
                    if !auth_ok {
                        let _ = stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
                        continue;
                    }
                    if path == "/traffic" {
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"up\":1500,\"down\":9500}\n",
                        );
                    } else if path == "/connections" {
                        let body = r#"{"uploadTotal":3000,"downloadTotal":19000,"connections":[{"id":"c1","metadata":{"network":"udp","host":"relay.example.com","destinationPort":"27015"},"upload":3000,"download":19000,"start":"2026-01-01T00:00:00Z","chains":["proxy","hy2-1"],"rule":"final","rulePayload":""}]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else if path.starts_with("/proxies/") {
                        let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
                    }
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let original_proxy = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    };
    let mem_proxy = Arc::new(MemoryProxyRegistry::new(original_proxy.clone()));
    let launcher = Arc::new(MockProcessLauncher::staying_alive(
        "\x1b[36mINFO\x1b[0m[0000] sing-box started\n",
        "WARN[0001] sample warning line\n",
    ));

    let controller = VpnController::with_dependencies(
        launcher.clone(),
        SystemProxyManager::with_backend(mem_proxy.clone()),
        Arc::new(|| true),
        Duration::from_millis(35),
        Duration::from_millis(40),
    );

    let live_cfg = make_live_config_with_clash(clash_port, secret, false);
    let snap = controller
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: live_cfg,
            tun_enabled: false,
            system_proxy_enabled: true,
            proxy_backup_path: None,
        })
        .unwrap();

    assert_eq!(snap.state, VpnState::Connected);
    assert!(snap.system_proxy_enabled);
    assert!(snap.connected_since_utc.is_some());
    assert_eq!(mem_proxy.snapshot().proxy_enable, Some(1));
    assert_eq!(mem_proxy.snapshot().proxy_server.as_deref(), Some("127.0.0.1:2080"));

    // Wait briefly for stats poller to sample traffic + connections from mock Clash API
    let wait_until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < wait_until {
        let s = controller.snapshot();
        if s.traffic.down_bps == 9500 && s.active_connections_count == 1 {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let polled = controller.snapshot();
    assert_eq!(polled.traffic.up_bps, 1500);
    assert_eq!(polled.traffic.down_bps, 9500);
    assert_eq!(polled.traffic.down_total_bytes, 19000);
    assert_eq!(polled.active_connections_count, 1);
    assert!(!polled.traffic_history.is_empty());
    assert_eq!(controller.live_connections().len(), 1);

    // Switch outbound via Clash API
    controller.switch_outbound("proxy", "vless-2").unwrap();
    assert_eq!(controller.snapshot().active_node_label.as_deref(), Some("vless-2"));

    // Disconnect restores proxy and terminates mock process
    let disconnected = controller.disconnect().unwrap();
    assert_eq!(disconnected.state, VpnState::Disconnected);
    assert!(!disconnected.system_proxy_enabled);
    assert!(launcher.terminated_flag.load(Ordering::SeqCst));
    assert_eq!(mem_proxy.snapshot(), original_proxy);

    // Verify stdout/stderr were captured and ANSI stripped
    let logs = controller.logs_since(0, 100);
    assert!(logs.iter().any(|l| l.level == LogLevel::Info && l.message.contains("sing-box started") && !l.message.contains('\x1b')));
    assert!(logs.iter().any(|l| l.level == LogLevel::Warn && l.message.contains("sample warning line")));

    stop_server.store(true, Ordering::SeqCst);
    server_handle.join().unwrap();
}

#[test]
fn vpn_controller_crash_on_start_rolls_back_state_captures_stderr_and_skips_proxy() {
    let tmp = TempDirGuard(unique_temp_dir("vpn-crash-start"));
    let original_proxy = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    };
    let mem_proxy = Arc::new(MemoryProxyRegistry::new(original_proxy.clone()));
    let launcher = Arc::new(MockProcessLauncher::crashing(
        1,
        "FATAL[0000] decode config: invalid outbound field\n",
    ));

    let controller = VpnController::with_dependencies(
        launcher,
        SystemProxyManager::with_backend(mem_proxy.clone()),
        Arc::new(|| false),
        Duration::from_millis(60),
        Duration::from_millis(100),
    );

    let live_cfg = make_live_config_with_clash(0, String::new(), false);
    let err = controller
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: live_cfg,
            tun_enabled: false,
            system_proxy_enabled: true,
            proxy_backup_path: None,
        })
        .unwrap_err();

    match err {
        CoreError::Process(msg) => {
            assert!(msg.contains("invalid outbound field"), "expected stderr detail, got: {msg}");
        }
        other => panic!("expected CoreError::Process, got {other:?}"),
    }

    // System proxy must NOT have been modified
    assert_eq!(mem_proxy.snapshot(), original_proxy);
    assert_eq!(mem_proxy.notify_count(), 0);
    assert!(matches!(controller.snapshot().state, VpnState::Error(_)));
}

#[test]
fn vpn_controller_drop_stops_process_and_restores_system_proxy_without_deadlock() {
    let tmp = TempDirGuard(unique_temp_dir("vpn-drop"));
    let original_proxy = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    };
    let mem_proxy = Arc::new(MemoryProxyRegistry::new(original_proxy.clone()));
    let launcher = Arc::new(MockProcessLauncher::staying_alive("INFO running\n", ""));

    {
        let controller = VpnController::with_dependencies(
            launcher.clone(),
            SystemProxyManager::with_backend(mem_proxy.clone()),
            Arc::new(|| false),
            Duration::from_millis(30),
            Duration::from_millis(50),
        );
        let live_cfg = make_live_config_with_clash(0, String::new(), false);
        controller
            .connect(VpnConnectRequest {
                sing_box_exe: tmp.0.join("sing-box.exe"),
                out_dir: tmp.0.clone(),
                live_config: live_cfg,
                tun_enabled: false,
                system_proxy_enabled: true,
                proxy_backup_path: None,
            })
            .unwrap();
        assert_eq!(mem_proxy.snapshot().proxy_enable, Some(1));
        // Drop `controller` while connected
    }

    assert!(launcher.terminated_flag.load(Ordering::SeqCst));
    assert_eq!(mem_proxy.snapshot(), original_proxy);
    assert!(!tmp.0.join("proxy-backup.json").exists());
}

#[test]
fn vpn_controller_unexpected_runtime_exit_auto_restores_proxy_and_sets_error_state() {
    let tmp = TempDirGuard(unique_temp_dir("vpn-runtime-crash"));
    let original_proxy = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    };
    let mem_proxy = Arc::new(MemoryProxyRegistry::new(original_proxy.clone()));
    let launcher = Arc::new(MockProcessLauncher::staying_alive("", ""));
    let exit_handle = Arc::clone(&launcher.exit_code_handle);

    let controller = VpnController::with_dependencies(
        launcher,
        SystemProxyManager::with_backend(mem_proxy.clone()),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(30),
    );
    let live_cfg = make_live_config_with_clash(0, String::new(), false);
    controller
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: live_cfg,
            tun_enabled: false,
            system_proxy_enabled: true,
            proxy_backup_path: None,
        })
        .unwrap();

    // Simulate sing-box crashing after connection was established
    *exit_handle.lock().unwrap() = Some(137);

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if matches!(controller.snapshot().state, VpnState::Error(_)) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    assert!(matches!(controller.snapshot().state, VpnState::Error(_)));
    assert_eq!(mem_proxy.snapshot(), original_proxy);
    controller.disconnect().unwrap();
}

#[test]
fn vpn_controller_log_ring_buffer_bounds_to_2000_parses_levels_strips_ansi_and_clears_preserving_seq() {
    assert_eq!(strip_ansi_codes("\x1b[31mERROR\x1b[0m failed"), "ERROR failed");
    assert_eq!(parse_log_line("ERROR[0001] boom", LogLevel::Info).0, LogLevel::Error);
    assert_eq!(parse_log_line("WARN[0002] slow", LogLevel::Info).0, LogLevel::Warn);
    assert_eq!(parse_log_line("DEBUG[0003] detail", LogLevel::Info).0, LogLevel::Debug);
    assert_eq!(parse_log_line("TRACE[0004] wire", LogLevel::Info).0, LogLevel::Trace);

    let controller = VpnController::with_dependencies(
        Arc::new(MockProcessLauncher::staying_alive("", "")),
        SystemProxyManager::with_backend(Arc::new(MemoryProxyRegistry::default())),
        Arc::new(|| false),
        Duration::from_millis(20),
        Duration::from_millis(50),
    );

    for i in 1..=(LOG_RING_CAPACITY + 250) {
        controller.push_log(LogLevel::Info, format!("line-{i}"));
    }

    let all = controller.logs_since(0, 0);
    assert_eq!(all.len(), LOG_RING_CAPACITY);
    assert_eq!(all.first().unwrap().seq, 251);
    assert_eq!(all.last().unwrap().seq, (LOG_RING_CAPACITY + 250) as u64);

    let tail = controller.logs_since((LOG_RING_CAPACITY + 245) as u64, 3);
    assert_eq!(tail.len(), 3);
    assert_eq!(tail[0].seq, (LOG_RING_CAPACITY + 246) as u64);

    controller.clear_logs();
    assert!(controller.logs_since(0, 0).is_empty());

    // Sequence number continues monotonically after clear
    controller.push_log(LogLevel::Warn, "after-clear");
    let after = controller.logs_since(0, 10);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].seq, (LOG_RING_CAPACITY + 251) as u64);
}

#[cfg(windows)]
#[test]
fn windows_job_object_terminates_assigned_child_process_on_drop() {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use throne_core::vpn_controller::job_object::WindowsJobObject;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let job = WindowsJobObject::new_kill_on_close().expect("create Windows Job Object");
    let mut child = Command::new("cmd.exe")
        .args(["/C", "ping", "-n", "30", "127.0.0.1"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn benign sleeping cmd.exe");

    job.assign_child(&child).expect("assign child to Job Object");
    assert!(child.try_wait().unwrap().is_none(), "child should still be alive");

    // Dropping the Job Object must cause Windows to terminate the assigned child immediately.
    drop(job);

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut exited = false;
    while Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    if !exited {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(exited, "Windows Job Object did not terminate assigned child on drop");
}

// ============================================================================
// 6. subscriptions.rs tests
// ============================================================================

#[test]
fn app_settings_defaults_load_save_roundtrip_and_validation() {
    let tmp = TempDirGuard(unique_temp_dir("app-settings"));

    // Missing file returns safe defaults
    let loaded = load_app_settings(&tmp.0).unwrap();
    assert_eq!(loaded.theme, "system");
    assert_eq!(loaded.lang, "en");
    assert_eq!(loaded.selected_profile, LiveProfile::Gaming);
    assert!(!loaded.tun_enabled);
    assert!(loaded.system_proxy_enabled);
    assert_eq!(loaded.mixed_port, 2080);
    assert!(!loaded.auto_check_enabled);
    assert_eq!(loaded.auto_check_interval_min, 60);

    let updated = AppSettings {
        theme: "dark".to_string(),
        lang: "ru".to_string(),
        selected_profile: LiveProfile::SingleNode {
            config_sig: "aabbccddeeff001122334455".to_string(),
        },
        tun_enabled: true,
        system_proxy_enabled: false,
        mixed_port: 10808,
        auto_check_enabled: true,
        auto_check_interval_min: 30,
        sing_box_path: Some("runtime/sing-box.exe".to_string()),
        nodes_path: Some("nodes.txt".to_string()),
        subscription_urls: vec![SubscriptionEntry {
            id: "sub-1".to_string(),
            name: "Example Sub".to_string(),
            url: "https://example.com/sub.txt".to_string(),
            updated_at_utc: Some("2026-01-01T00:00:00Z".to_string()),
            node_count: 5,
            ..Default::default()
        }],
        ..Default::default()
    };
    let path = save_app_settings(&tmp.0, &updated).unwrap();
    assert!(path.is_file());
    assert_eq!(load_app_settings(&tmp.0).unwrap(), updated);

    // Invalid theme / lang / port rejected
    let mut bad = updated.clone();
    bad.theme = "neon".to_string();
    assert!(matches!(save_app_settings(&tmp.0, &bad), Err(CoreError::InvalidArgument(_))));

    let mut bad_lang = updated.clone();
    bad_lang.lang = "fr".to_string();
    assert!(matches!(save_app_settings(&tmp.0, &bad_lang), Err(CoreError::InvalidArgument(_))));

    let mut bad_port = updated;
    bad_port.mixed_port = 0;
    assert!(matches!(save_app_settings(&tmp.0, &bad_port), Err(CoreError::InvalidArgument(_))));
}

#[test]
fn import_nodes_from_text_validates_merges_dedupes_and_supports_replace() {
    let tmp = TempDirGuard(unique_temp_dir("import-nodes"));

    let initial = "hysteria2://REPLACE_ME_HY2@198.51.100.10:443/?sni=hy2.example.com#Node-A\n";
    let s1 = import_nodes_from_text(&tmp.0, initial, false).unwrap();
    assert_eq!(s1.imported_count, 1);
    assert_eq!(s1.total_count, 1);

    // Merge with 1 duplicate + 1 new node
    let merged_input = concat!(
        "hysteria2://REPLACE_ME_HY2@198.51.100.10:443/?sni=hy2.example.com#Node-A-Renamed\n",
        "vless://00000000-0000-0000-0000-000000000000@198.51.100.11:443?encryption=none&security=tls&sni=tls.example.com&type=tcp#Node-B\n"
    );
    let s2 = import_nodes_from_text(&tmp.0, merged_input, false).unwrap();
    assert_eq!(s2.imported_count, 1);
    assert_eq!(s2.total_count, 2);
    assert_eq!(s2.duplicate_skipped, 1);

    // Replace overwrites existing list
    let single_replace = "vless://00000000-0000-0000-0000-000000000000@203.0.113.50:443?encryption=none&security=tls&sni=only.example.com&type=tcp#Only-Node\n";
    let s3 = import_nodes_from_text(&tmp.0, single_replace, true).unwrap();
    assert_eq!(s3.imported_count, 1);
    assert_eq!(s3.total_count, 1);

    // Invalid text rejected without corrupting existing nodes.txt
    assert!(matches!(
        import_nodes_from_text(&tmp.0, "not a proxy uri at all", true),
        Err(CoreError::NodeSource(_))
    ));
    let on_disk = fs::read_to_string(tmp.0.join("nodes.txt")).unwrap();
    assert!(on_disk.contains("203.0.113.50"));
}

#[test]
fn import_nodes_from_throne_db_migrates_custom_and_native_nodes_read_only_and_skips_fullconfig() {
    let tmp = TempDirGuard(unique_temp_dir("throne-db-import"));
    let db_path = tmp.0.join("throne.db");
    let out_dir = tmp.0.join("migrated");

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE profiles (
                id INTEGER PRIMARY KEY,
                type TEXT,
                name TEXT,
                outbound_json TEXT
            );",
        )
        .unwrap();

        // 1. Custom outbound (VLESS Reality) wrapped like Throne 1.4.5
        let vless_cfg = json!({
            "type": "vless",
            "server": "198.51.100.30",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000000",
            "flow": "xtls-rprx-vision",
            "packet_encoding": "xudp",
            "tls": {
                "enabled": true,
                "server_name": "reality.example.com",
                "utls": { "enabled": true, "fingerprint": "chrome" },
                "reality": { "enabled": true, "public_key": "REPLACE_ME_PBK", "short_id": "12ab" }
            }
        })
        .to_string();
        let custom_outbound = json!({
            "name": "[A 120M | 35ms] DE-Reality",
            "type": "custom",
            "subtype": "outbound",
            "config": vless_cfg
        })
        .to_string();

        // 2. Native Hysteria2 row with server_ports
        let hy2_outbound = json!({
            "type": "hysteria2",
            "server": "203.0.113.40",
            "server_ports": ["30000:30100"],
            "password": "REPLACE_ME_PASS",
            "tls": { "enabled": true, "server_name": "hy2.example.com", "insecure": false },
            "obfs": { "type": "salamander", "password": "REPLACE_ME_OBFS" }
        })
        .to_string();

        // 3. Fullconfig row (must be skipped!)
        let fullconfig = json!({
            "name": "Gaming Full Config",
            "type": "custom",
            "subtype": "fullconfig",
            "config": "{\"inbounds\":[],\"outbounds\":[]}"
        })
        .to_string();

        conn.execute(
            "INSERT INTO profiles (id, type, name, outbound_json) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![1, "custom", "[A 120M | 35ms] DE-Reality", custom_outbound],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO profiles (id, type, name, outbound_json) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![2, "hysteria2", "FI-HY2-Hop", hy2_outbound],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO profiles (id, type, name, outbound_json) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![3, "custom", "Gaming Full Config", fullconfig],
        )
        .unwrap();
    }

    let summary = import_nodes_from_throne_db(&db_path, &out_dir).unwrap();
    assert_eq!(summary.imported_count, 2);
    assert_eq!(summary.total_count, 2);
    assert_eq!(summary.skipped_unsupported, 1);

    let migrated_text = fs::read_to_string(&summary.nodes_path).unwrap();
    let reparsed = parse_proxy_uri_list(&migrated_text, ParseOptions::default());
    assert_eq!(reparsed.candidates.len(), 2);
    assert!(reparsed.candidates.iter().any(|c| c.protocol == ProxyProtocol::Vless && c.name == "DE-Reality"));
    assert!(reparsed.candidates.iter().any(|c| c.protocol == ProxyProtocol::Hysteria2 && c.mport == "30000-30100"));
}

#[test]
fn ssrf_guard_rejects_non_https_localhost_private_cgnat_metadata_and_ipv4_mapped_ipv6() {
    let blocked_urls = [
        "http://example.com/sub.txt",
        "file:///etc/passwd",
        "https://localhost/sub",
        "https://sub.localhost/sub",
        "https://router.local/sub",
        "https://metadata.internal/latest",
        "https://127.0.0.1/sub",
        "https://10.0.0.1/sub",
        "https://172.16.0.1/sub",
        "https://192.168.1.1/sub",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/sub",
        "https://[::1]/sub",
        "https://[fc00::1]/sub",
        "https://[fe80::1]/sub",
        "https://[::ffff:127.0.0.1]/sub",
        "https://[::ffff:169.254.169.254]/sub",
    ];
    for url in blocked_urls {
        let err = validate_subscription_url(url).unwrap_err();
        assert!(
            matches!(err, CoreError::SsrfBlocked(_)),
            "expected SsrfBlocked for {url}, got {err:?}"
        );
        // Live fetch entry point must also reject immediately before any network I/O
        assert!(matches!(
            fetch_subscription_url(url),
            Err(CoreError::SsrfBlocked(_))
        ));
    }

    // Direct IP checks
    assert!(is_forbidden_ssrf_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    assert!(is_forbidden_ssrf_ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
    assert!(is_forbidden_ssrf_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    assert!(is_forbidden_ssrf_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(is_forbidden_ssrf_ip(IpAddr::V6(
        Ipv4Addr::new(192, 168, 0, 1).to_ipv6_mapped()
    )));
}

#[test]
fn ssrf_guard_accepts_valid_https_domain_and_public_ips() {
    assert!(validate_subscription_url("https://example.com/list.txt").is_ok());
    assert!(validate_subscription_url("https://1.1.1.1/list.txt").is_ok());
    assert!(!is_forbidden_ssrf_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    assert!(!is_forbidden_ssrf_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(!is_forbidden_ssrf_ip(IpAddr::V6(
        "2606:4700:4700::1111".parse().unwrap()
    )));
}

#[test]
fn subscription_body_enforces_2mib_size_limit_and_decodes_base64() {
    let encoded = STANDARD.encode(sample_uri_text());
    let parsed = parse_subscription_body_bounded(encoded.as_bytes(), MAX_SUBSCRIPTION_BYTES).unwrap();
    assert_eq!(parsed.candidates.len(), 3);

    let oversized = vec![b'A'; MAX_SUBSCRIPTION_BYTES + 1];
    let err = parse_subscription_body_bounded(oversized.as_slice(), MAX_SUBSCRIPTION_BYTES).unwrap_err();
    assert!(matches!(err, CoreError::Network(_)));
}

#[test]
fn save_routing_config_validates_and_roundtrips_through_load_routing_config() {
    let tmp = TempDirGuard(unique_temp_dir("save-routing"));
    let cfg_path = tmp.0.join("routing.config.json");

    let mut cfg = RoutingConfig::default();
    cfg.direct_domains = vec!["example.com".to_string()];
    cfg.direct_domain_suffixes = vec!["local".to_string()];
    cfg.exclude_cidrs = vec!["100.64.0.0/10".to_string()];
    // Explicitly trim defaults to verify replaceDefaults preserves user removals
    cfg.direct_process_names = vec!["cs2.exe".to_string()];

    save_routing_config(&cfg_path, &cfg).unwrap();
    assert!(cfg_path.is_file());

    let reloaded = load_routing_config(Some(&cfg_path), &RoutingOverrides::default()).unwrap();
    assert_eq!(reloaded.config.direct_domains, vec!["example.com"]);
    assert_eq!(reloaded.config.direct_domain_suffixes, vec!["local"]);
    assert_eq!(reloaded.config.exclude_cidrs, vec!["100.64.0.0/10"]);
    assert_eq!(reloaded.config.direct_process_names, vec!["cs2.exe"]);
}

#[test]
fn save_routing_config_rejects_domain_direct_dns_and_bad_cidr_before_writing() {
    let tmp = TempDirGuard(unique_temp_dir("save-routing-invalid"));
    let cfg_path = tmp.0.join("routing.config.json");

    let mut bad_dns = RoutingConfig::default();
    bad_dns.direct_dns = "dns.google".to_string();
    assert!(matches!(
        save_routing_config(&cfg_path, &bad_dns),
        Err(CoreError::InvalidRoutingConfig(_))
    ));
    assert!(!cfg_path.exists());

    let mut bad_cidr = RoutingConfig::default();
    bad_cidr.exclude_cidrs = vec!["999.0.0.0/24".to_string()];
    assert!(save_routing_config(&cfg_path, &bad_cidr).is_err());
    assert!(!cfg_path.exists());
}

// ============================================================================
// 7. Security Gate regression tests (Fixes #1, #5, #8, #9, #10, #11)
// ============================================================================

struct MockDnsLookup {
    calls: Arc<AtomicUsize>,
    responses: Mutex<Vec<Vec<SocketAddr>>>,
}

impl MockDnsLookup {
    fn new(responses: Vec<Vec<SocketAddr>>) -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            responses: Mutex::new(responses),
        }
    }
}

impl DnsLookup for MockDnsLookup {
    fn resolve_netloc(&self, _netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.responses.lock().unwrap();
        let selected = guard.get(idx).or_else(|| guard.last()).cloned().unwrap_or_default();
        Ok(selected)
    }
}

#[test]
fn ssrf_pinned_resolver_blocks_forbidden_and_mixed_dns_results_before_connecting() {
    // Bind a local listener to prove no TCP connection is ever attempted to loopback.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let local_port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let forbidden_sets = vec![
        vec![SocketAddr::from((Ipv4Addr::LOCALHOST, local_port))],
        vec![SocketAddr::from((Ipv4Addr::new(169, 254, 169, 254), 443))],
        vec![
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
            SocketAddr::from((Ipv4Addr::new(192, 168, 1, 1), 443)),
        ],
        vec![SocketAddr::from((
            Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped(),
            443,
        ))],
        vec![SocketAddr::from((
            "64:ff9b::127.0.0.1".parse::<Ipv6Addr>().unwrap(),
            443,
        ))],
    ];

    for addrs in forbidden_sets {
        let lookup = MockDnsLookup::new(vec![addrs]);
        let url = format!("https://rebind.example.com:{local_port}/sub.txt");
        let err = fetch_subscription_url_with_lookup(&url, &lookup).unwrap_err();
        assert!(
            matches!(err, CoreError::SsrfBlocked(_)),
            "expected SsrfBlocked, got {err:?}"
        );
        assert_eq!(lookup.calls.load(Ordering::SeqCst), 1);
    }

    // Confirm local loopback listener received zero connections.
    assert!(matches!(
        listener.accept(),
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
    ));
}

#[test]
fn ssrf_pinned_resolver_prevents_dns_rebinding_across_repeated_resolve_calls() {
    use ureq::Resolver;

    let public_addr = SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443));
    let rebind_loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
    let lookup = MockDnsLookup::new(vec![vec![public_addr], vec![rebind_loopback]]);
    let url = validate_subscription_url("https://rebind.example.com/sub.txt").unwrap();

    // DNS is resolved strictly once and pinned.
    let pinned = resolve_and_pin_subscription_url(&url, &lookup).unwrap();
    assert_eq!(lookup.calls.load(Ordering::SeqCst), 1);

    // Subsequent ureq::Resolver::resolve calls NEVER re-query DNS and always return the pinned public IP.
    assert_eq!(pinned.resolve("rebind.example.com:443").unwrap(), vec![public_addr]);
    assert_eq!(pinned.resolve("REBIND.EXAMPLE.COM:443").unwrap(), vec![public_addr]);
    assert_eq!(lookup.calls.load(Ordering::SeqCst), 1);

    // Mismatched netloc is rejected with PermissionDenied.
    let mismatch = pinned.resolve("other.example.com:443").unwrap_err();
    assert_eq!(mismatch.kind(), std::io::ErrorKind::PermissionDenied);

    // Direct construction with a forbidden IP is rejected.
    assert!(matches!(
        PinnedSsrfResolver::new("example.com:443".to_string(), vec![rebind_loopback]),
        Err(CoreError::SsrfBlocked(_))
    ));
}

#[test]
fn vpn_controller_reconnects_cleanly_after_unexpected_exit_and_records_proxy_rollback_errors() {
    let tmp = TempDirGuard(unique_temp_dir("vpn-reclaim"));
    let original_proxy = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    };
    let mem_proxy = Arc::new(MemoryProxyRegistry::new(original_proxy.clone()));
    let launcher = Arc::new(MockProcessLauncher::staying_alive("", ""));
    let exit_handle = Arc::clone(&launcher.exit_code_handle);

    let controller = VpnController::with_dependencies(
        launcher.clone(),
        SystemProxyManager::with_backend(mem_proxy.clone()),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(30),
    );

    let live_cfg1 = make_live_config_with_clash(0, String::new(), false);
    controller
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: live_cfg1,
            tun_enabled: false,
            system_proxy_enabled: true,
            proxy_backup_path: None,
        })
        .unwrap();

    // Simulate unexpected sing-box crash while proxy rollback fails.
    mem_proxy.set_fail_write_once(Some("simulated registry rollback failure".to_string()));
    *exit_handle.lock().unwrap() = Some(137);

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if matches!(controller.snapshot().state, VpnState::Error(_)) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let snap = controller.snapshot();
    assert!(matches!(snap.state, VpnState::Error(_)));
    let err_text = snap.last_error.clone().unwrap_or_default();
    assert!(
        err_text.contains("Failed restoring system proxy"),
        "expected rollback failure in last_error, got: {err_text}"
    );
    assert!(
        controller
            .logs_since(0, 200)
            .iter()
            .any(|l| l.level == LogLevel::Error && l.message.contains("Failed restoring system proxy")),
        "expected rollback failure in LogRingBuffer"
    );

    // Call connect() directly WITHOUT disconnect(): controller must reclaim the dead session cleanly.
    let live_cfg2 = make_live_config_with_clash(0, String::new(), false);
    let reconnected = controller
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: live_cfg2,
            tun_enabled: false,
            system_proxy_enabled: true,
            proxy_backup_path: None,
        })
        .expect("direct reconnect after unexpected exit must succeed");
    assert_eq!(reconnected.state, VpnState::Connected);
    assert!(reconnected.system_proxy_enabled);
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 2);
    assert_eq!(mem_proxy.snapshot().proxy_enable, Some(1));

    controller.disconnect().unwrap();
    assert_eq!(mem_proxy.snapshot(), original_proxy);
}

#[test]
fn sing_box_path_validation_allows_sing_box_and_rejects_arbitrary_exes_scripts_unc_and_traversal() {
    let tmp = TempDirGuard(unique_temp_dir("sb-identity"));

    let valid_name = if cfg!(windows) { "sing-box.exe" } else { "sing-box" };
    let valid_bin = tmp.0.join(valid_name);
    fs::write(&valid_bin, b"dummy").unwrap();
    assert!(validate_sing_box_path_syntax(&valid_bin).is_ok());
    assert!(validate_sing_box_executable_path(&valid_bin).is_ok());
    assert_eq!(find_sing_box_exe(Some(&valid_bin)), Some(valid_bin.clone()));
    assert_eq!(find_sing_box_exe(Some(&tmp.0)), Some(valid_bin));

    for bad_name in ["notepad.exe", "cmd.exe", "evil.bat", "sing-box.ps1", "my-sing-box.exe"] {
        let bad_file = tmp.0.join(bad_name);
        fs::write(&bad_file, b"dummy").unwrap();
        assert!(
            validate_sing_box_path_syntax(&bad_file).is_err(),
            "syntax check must reject {bad_name}"
        );
        assert!(
            validate_sing_box_executable_path(&bad_file).is_err(),
            "exe check must reject {bad_name}"
        );
        assert!(
            find_sing_box_exe(Some(&bad_file)).is_none(),
            "find_sing_box_exe must reject {bad_name}"
        );
        assert!(
            RealSingBoxLauncher
                .spawn(&bad_file, &tmp.0.join("cfg.json"))
                .is_err(),
            "RealSingBoxLauncher must reject {bad_name}"
        );
    }

    // Reject UNC network paths and parent-directory traversal
    let unc = PathBuf::from(r"\\fileserver\share\sing-box.exe");
    assert!(validate_sing_box_path_syntax(&unc).is_err());
    assert!(find_sing_box_exe(Some(&unc)).is_none());

    let traversal = tmp.0.join("..").join(valid_name);
    assert!(validate_sing_box_path_syntax(&traversal).is_err());
    assert!(find_sing_box_exe(Some(&traversal)).is_none());
}

#[test]
fn routing_ssrf_validation_rejects_private_remote_dns_and_rule_sets_while_allowing_lan_direct_dns() {
    // Valid LAN router directDns & public directDns are accepted.
    for ok_direct in ["192.168.1.1", "10.0.0.1", "1.1.1.1", "8.8.8.8", "77.88.8.8"] {
        assert!(
            normalize_direct_dns(ok_direct).is_ok(),
            "directDns should accept {ok_direct}"
        );
    }

    // Loopback, link-local, unspecified, and bad schemes are rejected in directDns.
    for bad_direct in [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "0.0.0.0",
        "file:///etc/hosts",
        "http://1.1.1.1/dns-query",
    ] {
        assert!(
            normalize_direct_dns(bad_direct).is_err(),
            "directDns must reject {bad_direct}"
        );
    }

    // Valid remoteDns (public IP and https/tls/quic public hosts) are accepted.
    for ok_remote in [
        json!("1.1.1.1"),
        json!("https://dns.cloudflare.com/dns-query"),
        json!("tls://8.8.8.8"),
        json!("quic://dns.adguard-dns.com"),
        json!({ "type": "https", "server": "1.1.1.1" }),
        json!({ "type": "tls", "server": "dns.google" }),
    ] {
        assert!(
            normalize_remote_dns(&ok_remote).is_ok(),
            "remoteDns should accept {ok_remote}"
        );
    }

    // SSRF remoteDns payloads are rejected.
    for bad_remote in [
        json!("file:///etc/passwd"),
        json!("http://1.1.1.1/dns-query"),
        json!("127.0.0.1"),
        json!("::1"),
        json!("169.254.169.254"),
        json!("10.0.0.1"),
        json!("192.168.1.1"),
        json!("https://localhost/dns-query"),
        json!({ "type": "https", "server": "127.0.0.1" }),
        json!({ "type": "https", "server": "192.168.1.1" }),
        json!({ "type": "https", "server": "10.0.0.1" }),
        json!({ "type": "https", "server": "169.254.169.254" }),
        json!({ "type": "http", "server": "1.1.1.1" }),
        json!({ "type": "file", "server": "1.1.1.1" }),
    ] {
        assert!(
            normalize_remote_dns(&bad_remote).is_err(),
            "remoteDns must reject {bad_remote}"
        );
    }

    // SSRF ruleSets[].url payloads are rejected.
    for bad_url in [
        "http://example.com/rs.srs",
        "file:///etc/passwd",
        "https://127.0.0.1/rs.srs",
        "https://[::1]/rs.srs",
        "https://10.0.0.1/rs.srs",
        "https://192.168.1.1/rs.srs",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fc00::1]/rs.srs",
        "https://[fe80::1]/rs.srs",
        "https://localhost/rs.srs",
    ] {
        let cfg = json!({
            "ruleSets": [{
                "tag": "ssrf-rs",
                "type": "remote",
                "url": bad_url
            }]
        });
        assert!(
            merge_routing_config(&cfg, &RoutingOverrides::default()).is_err(),
            "ruleSets[].url must reject {bad_url}"
        );
    }
}

#[test]
fn parser_and_routing_enforce_candidate_text_and_array_size_limits() {
    let tmp = TempDirGuard(unique_temp_dir("size-limits"));

    // 1. Oversized text (>1 MiB) rejected by import_nodes_from_text
    let oversized_text = "a".repeat(MAX_IMPORT_TEXT_BYTES + 1);
    assert!(matches!(
        import_nodes_from_text(&tmp.0, &oversized_text, true),
        Err(CoreError::InvalidArgument(_))
    ));

    // 2. >2000 candidates capped by parse_proxy_uri_list and rejected by import_nodes_from_text
    let total = MAX_PARSED_NODE_CANDIDATES + 5;
    let mut bulk = String::with_capacity(total * 80);
    for i in 0..total {
        let port = 10000 + (i as u16);
        bulk.push_str(&format!(
            "hysteria2://REPLACE_ME_PASS@198.51.100.10:{}/?sni=example.com#Node-{}\n",
            port, i
        ));
    }
    assert!(bulk.len() < MAX_IMPORT_TEXT_BYTES);
    let parsed = parse_proxy_uri_list(&bulk, ParseOptions::default());
    assert_eq!(parsed.candidates.len(), MAX_PARSED_NODE_CANDIDATES);
    assert_eq!(parsed.truncated_candidates, 5);
    assert!(matches!(
        import_nodes_from_text(&tmp.0, &bulk, true),
        Err(CoreError::InvalidArgument(_))
    ));
    assert!(matches!(
        parse_subscription_body_bounded(bulk.as_bytes(), MAX_SUBSCRIPTION_BYTES),
        Err(CoreError::InvalidArgument(_))
    ));

    // 3. >1000 entries per routing array rejected by merge_routing_config
    let too_many_domains: Vec<String> = (0..=MAX_ROUTING_ARRAY_ENTRIES)
        .map(|i| format!("d{i}.example.com"))
        .collect();
    assert!(matches!(
        merge_routing_config(
            &json!({ "directDomains": too_many_domains }),
            &RoutingOverrides::default()
        ),
        Err(CoreError::InvalidRoutingConfig(_))
    ));
}

struct PortConflictLauncher {
    fail_attempts: usize,
    spawn_count: Arc<AtomicUsize>,
    seen_clash_ports: Arc<Mutex<Vec<u16>>>,
}

impl ProcessLauncher for PortConflictLauncher {
    fn spawn(&self, _exe_path: &Path, config_path: &Path) -> throne_core::Result<LaunchedProcess> {
        let attempt = self.spawn_count.fetch_add(1, Ordering::SeqCst);
        let cfg_text = fs::read_to_string(config_path)?;
        let cfg_json: serde_json::Value = serde_json::from_str(&cfg_text)?;
        let ext = cfg_json["experimental"]["clash_api"]["external_controller"]
            .as_str()
            .unwrap();
        let port: u16 = ext.rsplit(':').next().unwrap().parse().unwrap();
        self.seen_clash_ports.lock().unwrap().push(port);

        if attempt < self.fail_attempts {
            let err_line = format!(
                "FATAL[0000] start clash_api: listen tcp 127.0.0.1:{port}: bind: address already in use\n"
            );
            Ok(LaunchedProcess {
                process: Box::new(MockManagedProcess {
                    pid: 5000 + attempt as u32,
                    exited: Arc::new(Mutex::new(Some(1))),
                    terminated_flag: Arc::new(AtomicBool::new(false)),
                }),
                stdout: None,
                stderr: Some(Box::new(Cursor::new(err_line.into_bytes()))),
            })
        } else {
            Ok(LaunchedProcess {
                process: Box::new(MockManagedProcess {
                    pid: 5000 + attempt as u32,
                    exited: Arc::new(Mutex::new(None)),
                    terminated_flag: Arc::new(AtomicBool::new(false)),
                }),
                stdout: Some(Box::new(Cursor::new(b"INFO[0000] sing-box started\n".to_vec()))),
                stderr: None,
            })
        }
    }
}

#[test]
fn vpn_controller_retries_clash_api_port_conflict_up_to_3_times_without_enabling_proxy_on_failure() {
    let tmp = TempDirGuard(unique_temp_dir("clash-port-retry"));
    let original_proxy = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    };

    // Case 1: Fails 2 times with bind conflict, succeeds on 3rd attempt -> proxy enabled once.
    let mem1 = Arc::new(MemoryProxyRegistry::new(original_proxy.clone()));
    let launcher1 = Arc::new(PortConflictLauncher {
        fail_attempts: 2,
        spawn_count: Arc::new(AtomicUsize::new(0)),
        seen_clash_ports: Arc::new(Mutex::new(Vec::new())),
    });
    let ctrl1 = VpnController::with_dependencies(
        launcher1.clone(),
        SystemProxyManager::with_backend(mem1.clone()),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(100),
    );
    let snap = ctrl1
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: make_live_config_with_clash(0, String::new(), false),
            tun_enabled: false,
            system_proxy_enabled: true,
            proxy_backup_path: None,
        })
        .expect("should succeed on 3rd attempt after 2 Clash API port retries");
    assert_eq!(snap.state, VpnState::Connected);
    assert_eq!(launcher1.spawn_count.load(Ordering::SeqCst), 3);
    assert_eq!(launcher1.seen_clash_ports.lock().unwrap().len(), 3);
    assert_eq!(mem1.snapshot().proxy_enable, Some(1));
    assert_eq!(mem1.notify_count(), 1);
    ctrl1.disconnect().unwrap();

    // Case 2: Fails all 3 attempts (initial + 2 retries) -> error returned, proxy NEVER enabled.
    let mem2 = Arc::new(MemoryProxyRegistry::new(original_proxy.clone()));
    let launcher2 = Arc::new(PortConflictLauncher {
        fail_attempts: 10,
        spawn_count: Arc::new(AtomicUsize::new(0)),
        seen_clash_ports: Arc::new(Mutex::new(Vec::new())),
    });
    let ctrl2 = VpnController::with_dependencies(
        launcher2.clone(),
        SystemProxyManager::with_backend(mem2.clone()),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(100),
    );
    let err = ctrl2
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: make_live_config_with_clash(0, String::new(), false),
            tun_enabled: false,
            system_proxy_enabled: true,
            proxy_backup_path: None,
        })
        .unwrap_err();
    assert!(matches!(err, CoreError::Process(_)));
    assert_eq!(
        launcher2.spawn_count.load(Ordering::SeqCst),
        3,
        "1 initial + 2 retries (3 total attempts)"
    );
    assert_eq!(mem2.snapshot(), original_proxy);
    assert_eq!(mem2.notify_count(), 0);
    assert!(!tmp.0.join("proxy-backup.json").exists());
}

// ============================================================================
// 8. Round 2 Security Gate regression tests (R2-S1, R2-S3, R2-S4, R2-C1, R2-C3, R2-C4, R2-C8)
// ============================================================================

#[test]
fn system_proxy_enable_rejects_corrupted_backup_without_mutating_registry_or_backup() {
    // R2-S1: Corrupted existing backup must block enable() BEFORE mutating WinINET
    // and must NOT delete or overwrite the corrupted backup file.
    let tmp = TempDirGuard(unique_temp_dir("r2-s1-corrupt-backup"));
    let backup_path = tmp.0.join("proxy-backup.json");
    let corrupt_contents = "{not-valid-json-backup";
    fs::write(&backup_path, corrupt_contents).unwrap();

    let original = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: Some("10.1.2.3:8080".to_string()),
        proxy_override: Some("localhost".to_string()),
    };
    let mem = Arc::new(MemoryProxyRegistry::new(original.clone()));
    let mgr = SystemProxyManager::with_backend(mem.clone());

    let err = mgr.enable(2080, &backup_path).unwrap_err();
    assert!(
        matches!(err, CoreError::SystemProxy(_)),
        "expected SystemProxy error for corrupted backup, got {err:?}"
    );
    assert_eq!(mem.write_count(), 0, "registry must not be written");
    assert_eq!(mem.notify_count(), 0, "WinINET must not be notified");
    assert_eq!(mem.snapshot(), original, "registry state must remain untouched");
    assert_eq!(
        fs::read_to_string(&backup_path).unwrap(),
        corrupt_contents,
        "corrupted backup must be preserved intact"
    );
}

#[test]
fn routing_object_form_remote_dns_rejects_authority_smuggling_and_malformed_paths() {
    // R2-S3: Object-form remoteDns must reject malformed hosts, userinfo smuggling,
    // invalid paths (without leading '/' or with authority/query injection), and bad ports.
    let bad_payloads = [
        json!({ "type": "https", "server": "evil.com@127.0.0.1" }),
        json!({ "type": "https", "server": "1.1.1.1/foo" }),
        json!({ "type": "https", "server": "1.1.1.1:443" }),
        json!({ "type": "https", "server": "1.1.1.1?x=1" }),
        json!({ "type": "https", "server": "1.1.1.1#frag" }),
        json!({ "type": "https", "server": "127.1" }),
        json!({ "type": "https", "server": "0x7f000001" }),
        json!({ "type": "https", "server": "1.1.1.1", "path": "dns-query" }),
        json!({ "type": "https", "server": "1.1.1.1", "path": "@127.0.0.1/dns-query" }),
        json!({ "type": "https", "server": "1.1.1.1", "path": "//127.0.0.1/dns-query" }),
        json!({ "type": "https", "server": "1.1.1.1", "path": "/dns-query?a=1" }),
        json!({ "type": "https", "server": "1.1.1.1", "path": "/dns-query#x" }),
        json!({ "type": "https", "server": "1.1.1.1", "server_port": 0 }),
        json!({ "type": "https", "server": "1.1.1.1", "server_port": 70000 }),
        json!({ "type": "tls", "server": "dns.google", "path": "/dns-query" }),
        json!("https://evil.com@1.1.1.1/dns-query"),
    ];
    for payload in bad_payloads {
        assert!(
            normalize_remote_dns(&payload).is_err(),
            "remoteDns must reject malformed/smuggled payload: {payload}"
        );
    }

    // Valid object forms construct clean URLs via url::Url typed API.
    let doh = normalize_remote_dns(&json!({
        "type": "https",
        "server": "1.1.1.1",
        "server_port": 8443,
        "path": "/dns-query"
    }))
    .unwrap();
    assert_eq!(doh.throne_url, "https://1.1.1.1:8443/dns-query");
    assert_eq!(doh.sing_box["server"], "1.1.1.1");
    assert_eq!(doh.sing_box["server_port"], 8443);

    let dot = normalize_remote_dns(&json!({
        "type": "tls",
        "server": "dns.google",
        "server_port": 853
    }))
    .unwrap();
    assert_eq!(dot.throne_url, "tls://dns.google:853");
}

#[test]
fn unc_path_rejected_syntactically_before_stat_and_cidr_rejects_arbitrary_binary() {
    // R2-S4: UNC path rejected before filesystem stat; cidr.rs rejects arbitrary binary.
    let tmp = TempDirGuard(unique_temp_dir("r2-s4-paths"));
    let unc_path = PathBuf::from(r"\\198.51.100.254\share\sing-box.exe");

    let start = Instant::now();
    assert!(validate_local_path_syntax(&unc_path).is_err());
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "UNC syntactic rejection must not trigger SMB network stat"
    );

    // cidr::write_valve_sdr_artifacts must reject arbitrary binaries (e.g. notepad.exe)
    // and UNC paths before spawning Command::new.
    let fake_notepad = tmp.0.join("notepad.exe");
    fs::write(&fake_notepad, b"dummy").unwrap();
    let err_notepad = write_valve_sdr_artifacts(
        &tmp.0,
        &["198.51.100.1".to_string()],
        Vec::new(),
        false,
        Some(&fake_notepad),
    )
    .unwrap_err();
    assert!(
        matches!(err_notepad, CoreError::InvalidArgument(_)),
        "expected InvalidArgument for notepad.exe in cidr.rs, got {err_notepad:?}"
    );

    let t_unc_cidr = Instant::now();
    let err_unc_cidr = write_valve_sdr_artifacts(
        &tmp.0,
        &["198.51.100.1".to_string()],
        Vec::new(),
        false,
        Some(&unc_path),
    )
    .unwrap_err();
    assert!(matches!(err_unc_cidr, CoreError::InvalidArgument(_)));
    assert!(t_unc_cidr.elapsed() < Duration::from_millis(500));

    // generator::generate_all_configs must reject UNC sing_box_exe syntactically before stat.
    let nodes_file = tmp.0.join("nodes.txt");
    fs::write(
        &nodes_file,
        "hysteria2://REPLACE_ME_PASS@198.51.100.10:443/?sni=example.com#Node-1\n",
    )
    .unwrap();
    let cands = parse_proxy_uri_list(&fs::read_to_string(&nodes_file).unwrap(), ParseOptions::default()).candidates;
    let bench_node = BenchNodeResult {
        id: cands[0].id,
        protocol: cands[0].protocol,
        name: cands[0].name.clone(),
        addr: cands[0].addr.clone(),
        port: cands[0].port,
        net: cands[0].net.clone(),
        flow: cands[0].flow.clone(),
        has_obfs: cands[0].has_obfs,
        mport: cands[0].mport.clone(),
        config_sig: cands[0].config_sig.clone(),
        alive: true,
        https_ok: 2,
        https_avg_ms: Some(40.0),
        https_max_ms: Some(44.0),
        exit_country: "DE".to_string(),
        colo: "FRA".to_string(),
        udp: UdpStats { ok: 4, sent: 4, loss_pct: 0.0, avg_ms: Some(30.0), p95_ms: Some(35.0), jitter_ms: Some(1.0), error: None },
        udp_grade: UdpGrade::A,
        dl_mbps: Some(80.0),
        dl_sec: Some(0.5),
        general_score: 120.0,
        discord_score: 150.0,
        error: None,
        tested_at_utc: None,
    };
    let report = BenchmarkReport {
        benchmarked_at_utc: "2026-06-01T00:00:00Z".to_string(),
        mode: BenchmarkMode::Full,
        duration_sec: 1.0,
        physical_interface: PhysicalInterface {
            interface_name: "Ethernet".to_string(),
            ipv4: "192.0.2.10".to_string(),
        },
        bypass_check: BypassCheck { ok: true, ms: Some(20), exit_country: "DE".to_string(), colo: "FRA".to_string(), error: None },
        direct_dns: "1.1.1.1".to_string(),
        source: BenchmarkSource { kind: "uri-file".to_string(), label: "nodes.txt".to_string() },
        total_read: 1,
        skipped_unsupported: 0,
        skipped_breakdown: SkippedBreakdown::default(),
        candidates_tested: 1,
        tested_count: 1,
        alive_count: 1,
        dead_count: 0,
        failure_summary: BTreeMap::new(),
        discord_fallback: false,
        discord_fallback_reason: None,
        top_discord_nodes: vec![bench_node.clone()],
        top_general_vless_nodes: Vec::new(),
        top_general_all_nodes: vec![bench_node.clone()],
        alive_nodes: vec![bench_node.clone()],
        all_results: vec![bench_node],
    };
    fs::write(
        tmp.0.join("benchmark-latest.json"),
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .unwrap();

    let t_gen = Instant::now();
    let gen_err = generate_all_configs(&GenerateConfigsOptions {
        input: Some(nodes_file),
        out_dir: Some(tmp.0.clone()),
        sing_box_exe: Some(unc_path),
        ..GenerateConfigsOptions::default()
    })
    .unwrap_err();
    assert!(matches!(gen_err, CoreError::Process(_)));
    assert!(t_gen.elapsed() < Duration::from_millis(500));
}

#[test]
fn import_nodes_from_text_refuses_to_truncate_existing_file_over_2000_nodes() {
    // R2-C1: Existing nodes.txt with 2001 unique nodes + importing a duplicate of node #1
    // must return an error and leave all 2001 nodes intact on disk.
    let tmp = TempDirGuard(unique_temp_dir("r2-c1-no-truncate"));
    let total = MAX_PARSED_NODE_CANDIDATES + 1;
    let scheme = "hysteria2";
    let mut existing = String::with_capacity(total * 80);
    for i in 0..total {
        let port = 10000 + (i as u16);
        existing.push_str(&format!(
            "{scheme}://REPLACE_ME_PASS@198.51.100.10:{port}/?sni=example.com#Node-{i}\n"
        ));
    }
    let nodes_path = tmp.0.join("nodes.txt");
    fs::write(&nodes_path, &existing).unwrap();

    let dup_of_first = "hysteria2://REPLACE_ME_PASS@198.51.100.10:10000/?sni=example.com#Node-0\n";
    let err = import_nodes_from_text(&tmp.0, dup_of_first, false).unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument(_)),
        "expected InvalidArgument refusing to truncate >2000 existing nodes, got {err:?}"
    );

    let after = fs::read_to_string(&nodes_path).unwrap();
    assert_eq!(after, existing, "existing 2001-node file must remain untouched");
    assert_eq!(after.lines().count(), total);
}

#[test]
fn subscription_redirect_resolution_validates_next_hop_through_ssrf_and_pinned_dns() {
    // R2-C3: Redirect resolution rejects forbidden URLs and next-hop DNS rebinding.
    let origin = url::Url::parse("https://sub.example.com/list.txt").unwrap();

    // Direct forbidden redirect targets rejected before any DNS lookup or connect.
    assert!(matches!(
        resolve_subscription_redirect(&origin, 302, Some("https://127.0.0.1/secret"), 0),
        Err(CoreError::SsrfBlocked(_))
    ));
    assert!(matches!(
        resolve_subscription_redirect(&origin, 301, Some("http://sub.example.com/list.txt"), 0),
        Err(CoreError::SsrfBlocked(_))
    ));

    // Valid redirect target must still pass resolve_and_pin_subscription_url DNS SSRF check.
    let next = resolve_subscription_redirect(&origin, 302, Some("https://cdn.example.com/v2"), 0)
        .unwrap();
    assert_eq!(next.as_str(), "https://cdn.example.com/v2");

    let lookup_private = MockDnsLookup::new(vec![vec![SocketAddr::from((
        Ipv4Addr::new(10, 0, 0, 1),
        443,
    ))]]);
    assert!(matches!(
        resolve_and_pin_subscription_url(&next, &lookup_private),
        Err(CoreError::SsrfBlocked(_))
    ));
}

#[test]
fn vpn_controller_reconnect_returns_persistent_proxy_restore_error_without_spawning_new_child() {
    // R2-C4: Unexpected child exit + persistently failing ProxyRegistry::write_state on disable
    // -> calling connect() must return the restore error without starting a new child or wiping last_error.
    let tmp = TempDirGuard(unique_temp_dir("r2-c4-persist-restore"));
    let original_proxy = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    };
    let mem_proxy = Arc::new(MemoryProxyRegistry::new(original_proxy));
    let launcher = Arc::new(MockProcessLauncher::staying_alive("", ""));
    let exit_handle = Arc::clone(&launcher.exit_code_handle);

    let controller = VpnController::with_dependencies(
        launcher.clone(),
        SystemProxyManager::with_backend(mem_proxy.clone()),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(30),
    );

    controller
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: make_live_config_with_clash(0, String::new(), false),
            tun_enabled: false,
            system_proxy_enabled: true,
            proxy_backup_path: None,
        })
        .unwrap();
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 1);

    // Make write_state persistently fail, then crash the child.
    mem_proxy.set_fail_write(Some("persistent registry write failure".to_string()));
    *exit_handle.lock().unwrap() = Some(137);

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if matches!(controller.snapshot().state, VpnState::Error(_)) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(matches!(controller.snapshot().state, VpnState::Error(_)));

    // Calling connect() must fail with the proxy restore error and NEVER spawn a 2nd child.
    let err = controller
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: make_live_config_with_clash(0, String::new(), false),
            tun_enabled: false,
            system_proxy_enabled: true,
            proxy_backup_path: None,
        })
        .unwrap_err();
    assert!(
        matches!(err, CoreError::SystemProxy(_)),
        "expected persistent SystemProxy restore error, got {err:?}"
    );
    assert_eq!(
        launcher.spawn_count.load(Ordering::SeqCst),
        1,
        "must not spawn a new child when dead-session proxy restore fails"
    );
    let snap = controller.snapshot();
    assert!(matches!(snap.state, VpnState::Error(_)));
    assert!(
        snap.last_error
            .as_deref()
            .unwrap_or("")
            .contains("Failed restoring system proxy"),
        "last_error must be preserved, got {:?}",
        snap.last_error
    );

    // Clean up for Drop
    mem_proxy.set_fail_write(None);
    controller.disconnect().unwrap();
}

#[test]
fn vpn_controller_clash_port_allocation_or_rebind_error_transitions_to_error_not_connecting() {
    // R2-C8: Port allocation and rebind_clash_api_port failures must transition VpnState
    // cleanly to Error (never stuck in Connecting).
    let tmp = TempDirGuard(unique_temp_dir("r2-c8-port-err"));

    // Case A: Ephemeral port allocation error on Clash API conflict.
    let launcher_a = Arc::new(PortConflictLauncher {
        fail_attempts: 10,
        spawn_count: Arc::new(AtomicUsize::new(0)),
        seen_clash_ports: Arc::new(Mutex::new(Vec::new())),
    });
    let ctrl_a = VpnController::with_dependencies(
        launcher_a.clone(),
        SystemProxyManager::with_backend(Arc::new(MemoryProxyRegistry::default())),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(100),
    )
    .with_port_allocator(Arc::new(|| {
        Err(CoreError::Io(std::io::Error::other(
            "ephemeral loopback ports exhausted",
        )))
    }));

    let err_a = ctrl_a
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: make_live_config_with_clash(0, String::new(), false),
            tun_enabled: false,
            system_proxy_enabled: false,
            proxy_backup_path: None,
        })
        .unwrap_err();
    assert!(matches!(err_a, CoreError::Io(_)));
    assert_eq!(launcher_a.spawn_count.load(Ordering::SeqCst), 1);
    let snap_a = ctrl_a.snapshot();
    assert!(
        matches!(snap_a.state, VpnState::Error(_)),
        "state must be Error (not stuck in Connecting), got {:?}",
        snap_a.state
    );
    assert!(snap_a.last_error.is_some());

    // Case B: rebind_clash_api_port rejects colliding mixed_port (2080).
    let launcher_b = Arc::new(PortConflictLauncher {
        fail_attempts: 10,
        spawn_count: Arc::new(AtomicUsize::new(0)),
        seen_clash_ports: Arc::new(Mutex::new(Vec::new())),
    });
    let ctrl_b = VpnController::with_dependencies(
        launcher_b.clone(),
        SystemProxyManager::with_backend(Arc::new(MemoryProxyRegistry::default())),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(100),
    )
    .with_port_allocator(Arc::new(|| Ok(2080)));

    let err_b = ctrl_b
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: make_live_config_with_clash(0, String::new(), false),
            tun_enabled: false,
            system_proxy_enabled: false,
            proxy_backup_path: None,
        })
        .unwrap_err();
    assert!(matches!(err_b, CoreError::InvalidArgument(_)));
    let snap_b = ctrl_b.snapshot();
    assert!(
        matches!(snap_b.state, VpnState::Error(_)),
        "state must be Error on rebind failure, got {:?}",
        snap_b.state
    );
    assert!(snap_b.last_error.is_some());
}

// ============================================================================
// R2-C5 + v2 Core Tests (Routing v2, Custom Groups, Scoped Benchmark, Legacy Sub)
// ============================================================================

#[test]
fn r2_c5_cancellable_command_aborts_promptly_on_cancel_and_timeout() {
    use std::process::Command;

    fn make_slow_cmd() -> Command {
        #[cfg(windows)]
        {
            let mut c = Command::new("powershell.exe");
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 20",
            ]);
            c
        }
        #[cfg(not(windows))]
        {
            let mut c = Command::new("sleep");
            c.arg("20");
            c
        }
    }

    // 1. Cooperative cancellation via AtomicBool aborts promptly.
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let trigger = thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        cancel_trigger.store(true, Ordering::Release);
    });

    let started = Instant::now();
    let mut cmd = make_slow_cmd();
    let err = throne_core::run_command_cancellable(
        &mut cmd,
        Some(cancel.as_ref()),
        Duration::from_secs(15),
        "test-sleep",
    )
    .unwrap_err();
    trigger.join().unwrap();
    let elapsed = started.elapsed();
    assert!(
        err.to_string().to_ascii_lowercase().contains("cancelled"),
        "expected cancellation error, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "cancelled process should abort promptly (took {elapsed:?})"
    );

    // 2. Hard timeout aborts promptly without waiting for child exit.
    let started_to = Instant::now();
    let mut cmd2 = make_slow_cmd();
    let err_to = throne_core::run_command_cancellable(
        &mut cmd2,
        None,
        Duration::from_millis(200),
        "test-timeout",
    )
    .unwrap_err();
    let elapsed_to = started_to.elapsed();
    assert!(
        err_to.to_string().to_ascii_lowercase().contains("timed out"),
        "expected timeout error, got: {err_to}"
    );
    assert!(
        elapsed_to < Duration::from_secs(5),
        "timed-out process should abort promptly (took {elapsed_to:?})"
    );
}

#[test]
fn routing_v2_validates_modes_block_proxy_direct_rules_and_limits() {
    use throne_core::RoutingMode;

    // Legacy empty JSON uses backward-compatible v2 defaults.
    let legacy = merge_routing_config(&json!({}), &RoutingOverrides::default()).unwrap();
    assert_eq!(legacy.routing_mode, RoutingMode::Rule);
    assert!(legacy.valve_sdr_enabled);
    assert!(legacy.bypass_lan_and_valve_in_global);
    assert!(legacy.proxy_domains.is_empty());
    assert!(legacy.block_domains.is_empty());

    // Valid full v2 payload round-trips through save_routing_config + load_routing_config.
    let tmp = TempDirGuard(unique_temp_dir("routing-v2"));
    let v2 = merge_routing_config(
        &json!({
            "replaceDefaults": true,
            "routingMode": "splitProxyOnly",
            "valveSdrEnabled": false,
            "bypassLanAndValveInGlobal": false,
            "proxyDomains": ["ai.example.com"],
            "proxyDomainSuffixes": ["openai.com"],
            "proxyCidrs": ["203.0.113.0/24"],
            "proxyProcessNames": ["cursor.exe"],
            "directDomains": ["bank.example.com"],
            "directDomainSuffixes": ["local.example"],
            "excludeCidrs": ["198.51.100.0/24"],
            "directProcessNames": ["steam.exe"],
            "blockDomains": ["ads.example.com"],
            "blockDomainSuffixes": ["doubleclick.net"],
            "blockCidrs": ["192.0.2.0/24"],
            "blockProcessNames": ["telemetry.exe"]
        }),
        &RoutingOverrides::default(),
    )
    .unwrap();
    assert_eq!(v2.routing_mode, RoutingMode::SplitProxyOnly);
    assert!(!v2.valve_sdr_enabled);
    assert!(!v2.bypass_lan_and_valve_in_global);
    assert_eq!(v2.proxy_domains, vec!["ai.example.com"]);
    assert_eq!(v2.block_process_names, vec!["telemetry.exe"]);

    let cfg_path = tmp.0.join("routing.config.json");
    save_routing_config(&cfg_path, &v2).unwrap();
    let loaded = load_routing_config(Some(&cfg_path), &RoutingOverrides::default()).unwrap();
    assert_eq!(loaded.config, v2);

    // Reject invalid routingMode, invalid proxy/block CIDR, >1000 entries, control chars.
    assert!(merge_routing_config(
        &json!({ "routingMode": "turbo" }),
        &RoutingOverrides::default()
    )
    .is_err());
    assert!(merge_routing_config(
        &json!({ "proxyCidrs": ["999.0.0.1/24"] }),
        &RoutingOverrides::default()
    )
    .is_err());
    assert!(merge_routing_config(
        &json!({ "blockCidrs": ["bad-cidr"] }),
        &RoutingOverrides::default()
    )
    .is_err());
    let over_limit: Vec<String> = (0..1001).map(|i| format!("d{i}.example.com")).collect();
    assert!(merge_routing_config(
        &json!({ "proxyDomains": over_limit.clone() }),
        &RoutingOverrides::default()
    )
    .is_err());
    assert!(merge_routing_config(
        &json!({ "blockDomains": over_limit }),
        &RoutingOverrides::default()
    )
    .is_err());
    assert!(merge_routing_config(
        &json!({ "blockDomains": ["bad\n.example.com"] }),
        &RoutingOverrides::default()
    )
    .is_err());
    assert!(merge_routing_config(
        &json!({ "proxyProcessNames": ["bad\0.exe"] }),
        &RoutingOverrides::default()
    )
    .is_err());
}

#[test]
fn runtime_config_routing_v2_compiles_block_proxy_direct_and_modes() {
    let tmp = TempDirGuard(unique_temp_dir("routing-v2-compile"));
    let srs_path = tmp.0.join("valve-sdr.srs");
    fs::write(&srs_path, b"SRS_BINARY_PLACEHOLDER").unwrap();
    let cands = sample_candidates();

    let base_routing_json = json!({
        "replaceDefaults": true,
        "proxyDomains": ["vpn.example.com"],
        "proxyDomainSuffixes": ["vpn-suffix.example"],
        "proxyCidrs": ["203.0.113.0/24"],
        "proxyProcessNames": ["browser.exe"],
        "directDomains": ["direct.example.com"],
        "directDomainSuffixes": ["direct-suffix.example"],
        "excludeCidrs": ["198.51.100.0/24"],
        "directProcessNames": ["steam.exe"],
        "blockDomains": ["ads.example.com"],
        "blockDomainSuffixes": ["tracker.example"],
        "blockCidrs": ["192.0.2.0/24"],
        "blockProcessNames": ["spy.exe"],
        "discordProcessNames": ["Discord.exe"]
    });

    // 1. Rule mode: Block FIRST (reject), then Proxy, then Direct (LAN + Valve + direct_*), then Discord, final="proxy".
    let rule_routing = merge_routing_config(&base_routing_json, &RoutingOverrides::default()).unwrap();
    let rule_cfg = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            valve_srs_path: Some(srs_path.clone()),
            routing: rule_routing,
            ..Default::default()
        },
        &cands,
        None,
    )
    .unwrap();
    assert_eq!(rule_cfg.config["route"]["final"], "proxy");
    assert_eq!(rule_cfg.config["dns"]["final"], "dns-remote");
    let rules = rule_cfg.config["route"]["rules"].as_array().unwrap();

    let first_block_idx = rules.iter().position(|r| r["action"] == "reject").unwrap();
    let last_block_idx = rules.iter().rposition(|r| r["action"] == "reject").unwrap();
    let first_proxy_idx = rules
        .iter()
        .position(|r| r["action"] == "route" && r["outbound"] == "proxy")
        .unwrap();
    let last_proxy_idx = rules
        .iter()
        .rposition(|r| r["action"] == "route" && r["outbound"] == "proxy")
        .unwrap();
    let first_direct_idx = rules
        .iter()
        .position(|r| r["action"] == "route" && r["outbound"] == "direct")
        .unwrap();
    assert!(last_block_idx < first_proxy_idx, "block rules must precede proxy rules");
    assert!(last_proxy_idx < first_direct_idx, "proxy rules must precede direct rules");
    assert!(rules.iter().any(|r| r["rule_set"] == json!(["valve-sdr"]) && r["outbound"] == "direct"));
    assert!(rules.iter().any(|r| r["domain"] == json!(["direct.example.com"]) && r["outbound"] == "direct"));
    assert!(rules.iter().any(|r| r["outbound"] == "discord-auto"));
    assert!(first_block_idx >= 2, "sniff and hijack-dns precede route rules");

    // 2. Global mode with bypassLanAndValveInGlobal=true: keeps LAN + Valve SDR, skips user direct_*, final="proxy".
    let mut global_bypass_json = base_routing_json.clone();
    global_bypass_json["routingMode"] = json!("global");
    global_bypass_json["bypassLanAndValveInGlobal"] = json!(true);
    let global_bypass_cfg = build_live_sing_box_config(
        &LiveConfigOptions {
            valve_srs_path: Some(srs_path.clone()),
            routing: merge_routing_config(&global_bypass_json, &RoutingOverrides::default()).unwrap(),
            ..Default::default()
        },
        &cands,
        None,
    )
    .unwrap();
    assert_eq!(global_bypass_cfg.config["route"]["final"], "proxy");
    let g_rules = global_bypass_cfg.config["route"]["rules"].as_array().unwrap();
    assert!(g_rules.iter().any(|r| r["ip_is_private"] == true && r["outbound"] == "direct"));
    assert!(g_rules.iter().any(|r| r["rule_set"] == json!(["valve-sdr"]) && r["outbound"] == "direct"));
    assert!(!g_rules.iter().any(|r| r["domain"] == json!(["direct.example.com"])));
    assert!(g_rules.iter().any(|r| r["action"] == "reject"));

    // 3. Global mode with bypassLanAndValveInGlobal=false: omits LAN + Valve SDR direct bypass.
    let mut global_strict_json = base_routing_json.clone();
    global_strict_json["routingMode"] = json!("global");
    global_strict_json["bypassLanAndValveInGlobal"] = json!(false);
    let global_strict_cfg = build_live_sing_box_config(
        &LiveConfigOptions {
            valve_srs_path: Some(srs_path.clone()),
            routing: merge_routing_config(&global_strict_json, &RoutingOverrides::default()).unwrap(),
            ..Default::default()
        },
        &cands,
        None,
    )
    .unwrap();
    let gs_rules = global_strict_cfg.config["route"]["rules"].as_array().unwrap();
    assert!(!gs_rules.iter().any(|r| r["ip_is_private"] == true));
    assert!(!gs_rules.iter().any(|r| r["rule_set"] == json!(["valve-sdr"])));

    // 4. SplitProxyOnly mode: route.final="direct", dns.final="dns-direct", proxy_* -> proxy, block_* -> reject, no Discord auto rule.
    let mut split_json = base_routing_json.clone();
    split_json["routingMode"] = json!("splitProxyOnly");
    split_json["valveSdrEnabled"] = json!(false);
    let split_cfg = build_live_sing_box_config(
        &LiveConfigOptions {
            valve_srs_path: Some(srs_path),
            routing: merge_routing_config(&split_json, &RoutingOverrides::default()).unwrap(),
            ..Default::default()
        },
        &cands,
        None,
    )
    .unwrap();
    assert_eq!(split_cfg.config["route"]["final"], "direct");
    assert_eq!(split_cfg.config["dns"]["final"], "dns-direct");
    let s_rules = split_cfg.config["route"]["rules"].as_array().unwrap();
    assert!(s_rules.iter().any(|r| r["action"] == "reject"));
    assert!(s_rules.iter().any(|r| r["domain"] == json!(["vpn.example.com"]) && r["outbound"] == "proxy"));
    assert!(!s_rules.iter().any(|r| r["rule_set"] == json!(["valve-sdr"])));
    assert!(!s_rules.iter().any(|r| r["outbound"] == "discord-auto"));
}

#[test]
fn runtime_config_custom_group_profile_mixes_nodes_and_rejects_empty_group() {
    let cands = sample_candidates();
    let group_sigs = vec![
        cands[2].config_sig.clone(),
        "stale-missing-sig-000000".to_string(),
        cands[0].config_sig.clone(),
    ];

    let generated = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Group {
                group_id: "grp-mixed".to_string(),
            },
            group_node_sigs: group_sigs,
            group_name: Some("Mixed EU+US".to_string()),
            ..Default::default()
        },
        &cands,
        None,
    )
    .unwrap();
    // Preserves order from group_node_sigs and skips missing sigs.
    assert_eq!(
        generated.selected_node_tags,
        vec!["vless-3".to_string(), "hy2-1".to_string()]
    );
    let outbounds = generated.config["outbounds"].as_array().unwrap();
    let proxy_auto = outbounds.iter().find(|o| o["tag"] == "proxy-auto").unwrap();
    assert_eq!(proxy_auto["type"], "urltest");
    assert_eq!(proxy_auto["outbounds"], json!(["vless-3", "hy2-1"]));

    // 0 valid nodes -> CoreError::NodeSource (mapped to NO_NODES)
    let empty_err = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Group {
                group_id: "grp-empty".to_string(),
            },
            group_node_sigs: vec!["nonexistent-sig".to_string()],
            group_name: Some("Empty".to_string()),
            ..Default::default()
        },
        &cands,
        None,
    )
    .unwrap_err();
    assert!(matches!(empty_err, CoreError::NodeSource(_)));
}

#[test]
fn scoped_benchmark_filters_candidates_and_merges_existing_history() {
    use throne_core::{
        run_benchmark_with_runner, BenchRunner, BenchRunnerOutput, BenchmarkOptions,
        RawNodeMeasurement, UdpStats,
    };

    let tmp = TempDirGuard(unique_temp_dir("scoped-bench"));
    let nodes_file = tmp.0.join("nodes.txt");
    let raw_uris = [
        format!(
            "{}://{}@{}:443?sni=lab.local#Node-A",
            "hysteria2", "lab-pass-a", "10.250.0.11"
        ),
        format!(
            "{}://{}@{}:443?sni=lab.local#Node-B",
            "hysteria2", "lab-pass-b", "10.250.0.12"
        ),
        format!(
            "{}://{}@{}:443?sni=lab.local#Node-C",
            "hysteria2", "lab-pass-c", "10.250.0.13"
        ),
    ]
    .join("\n");
    fs::write(&nodes_file, format!("{raw_uris}\n")).unwrap();

    struct MockBench {
        dl_mbps: f64,
        probed_sigs: Arc<Mutex<Vec<String>>>,
    }
    impl BenchRunner for MockBench {
        fn execute(
            &self,
            candidates: &[NodeCandidate],
            _routing: &RoutingConfig,
            _opts: &BenchmarkOptions,
            _target_probes: usize,
            _udp_count: usize,
            _dl_bytes: usize,
            _concurrency: usize,
            _probe_timeout_ms: u64,
        ) -> throne_core::Result<BenchRunnerOutput> {
            let mut measurements = std::collections::HashMap::new();
            let mut probed = self.probed_sigs.lock().unwrap();
            for c in candidates {
                probed.push(c.config_sig.clone());
                measurements.insert(
                    c.id,
                    RawNodeMeasurement {
                        https_ok: 4,
                        https_avg_ms: Some(30.0),
                        https_max_ms: Some(40.0),
                        exit_country: "FI".to_string(),
                        colo: "HEL".to_string(),
                        udp: UdpStats {
                            sent: 16,
                            ok: 16,
                            loss_pct: 0.0,
                            avg_ms: Some(25.0),
                            p95_ms: Some(30.0),
                            jitter_ms: Some(2.0),
                            error: None,
                        },
                        dl_mbps: Some(self.dl_mbps),
                        dl_sec: Some(0.5),
                        error: None,
                    },
                );
            }
            Ok(BenchRunnerOutput {
                physical_interface: PhysicalInterface {
                    interface_name: "Ethernet".to_string(),
                    ipv4: "192.0.2.10".to_string(),
                },
                bypass_check: BypassCheck {
                    ok: true,
                    ms: Some(15),
                    exit_country: "DE".to_string(),
                    colo: "FRA".to_string(),
                    error: None,
                },
                measurements,
            })
        }
    }

    // 1. Initial full benchmark of all 3 nodes at 40 Mbps.
    let probed_all = Arc::new(Mutex::new(Vec::new()));
    let full_report = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            ..Default::default()
        },
        &MockBench {
            dl_mbps: 40.0,
            probed_sigs: Arc::clone(&probed_all),
        },
    )
    .unwrap();
    assert_eq!(probed_all.lock().unwrap().len(), 3);
    assert_eq!(full_report.all_results.len(), 3);

    // 2. Scoped benchmark targeting ONLY Node-B at 99 Mbps -> preserves Node-A & Node-C at 40 Mbps!
    let target_sig = full_report
        .all_results
        .iter()
        .find(|r| r.name == "Node-B")
        .unwrap()
        .config_sig
        .clone();
    let probed_scoped = Arc::new(Mutex::new(Vec::new()));
    let scoped_report = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            allowed_config_sigs: Some(vec![target_sig.clone()]),
            ..Default::default()
        },
        &MockBench {
            dl_mbps: 99.0,
            probed_sigs: Arc::clone(&probed_scoped),
        },
    )
    .unwrap();

    assert_eq!(probed_scoped.lock().unwrap().as_slice(), &[target_sig.clone()]);
    assert_eq!(scoped_report.candidates_tested, 1);
    assert_eq!(scoped_report.all_results.len(), 3);
    let node_b = scoped_report
        .all_results
        .iter()
        .find(|r| r.config_sig == target_sig)
        .unwrap();
    assert_eq!(node_b.dl_mbps, Some(99.0));
    let preserved_others: Vec<_> = scoped_report
        .all_results
        .iter()
        .filter(|r| r.config_sig != target_sig)
        .collect();
    assert_eq!(preserved_others.len(), 2);
    assert!(preserved_others.iter().all(|r| r.dl_mbps == Some(40.0)));
}

#[test]
fn legacy_subscription_entry_auto_generates_stable_id_and_reads_last_updated_utc() {
    let tmp = TempDirGuard(unique_temp_dir("legacy-sub-id"));
    let legacy_json = json!({
        "theme": "dark",
        "lang": "en",
        "subscriptionUrls": [
            {
                "name": "Legacy Sub",
                "url": "https://legacy.example.com/list.txt",
                "lastUpdatedUtc": "2026-01-15T10:00:00Z",
                "nodeCount": 4
            }
        ]
    });
    fs::write(
        tmp.0.join(throne_core::APP_SETTINGS_FILE),
        serde_json::to_string_pretty(&legacy_json).unwrap(),
    )
    .unwrap();

    let loaded1 = load_app_settings(&tmp.0).unwrap();
    let loaded2 = load_app_settings(&tmp.0).unwrap();
    assert_eq!(loaded1.subscription_urls.len(), 1);
    assert!(loaded1.subscription_urls[0].id.starts_with("sub-"));
    assert_eq!(loaded1.subscription_urls[0].id, loaded2.subscription_urls[0].id);
    assert_eq!(
        loaded1.subscription_urls[0].updated_at_utc.as_deref(),
        Some("2026-01-15T10:00:00Z")
    );
    assert!(loaded1.groups.is_empty());
    assert_eq!(loaded1.appearance.theme_preset, "obsidian");
    assert_eq!(loaded1.appearance.accent_color, "blue");
    assert_eq!(loaded1.appearance.background.kind, "none");
}

#[test]
fn tun_route_exclude_address_never_bypasses_block_or_proxy_rules() {
    use throne_core::{
        build_candidate_lookup, build_sing_box_config, cidr_to_range,
        compute_tun_route_exclude_address, ip_to_u32, merge_routing_config, subtract_cidrs,
        RoutingOverrides, SingBoxPreset, UdpStats,
    };

    // Helper verifying no IPv4 CIDR in list covers `ip` (skips IPv6 exclusions like Tailscale ULA).
    let list_covers_ip = |cidrs: &[String], ip: &str| -> bool {
        let target = ip_to_u32(ip).unwrap();
        cidrs
            .iter()
            .filter(|c| !c.contains(':'))
            .any(|c| {
                let (s, e) = cidr_to_range(c).unwrap();
                target >= s && target <= e
            })
    };

    // 1. Direct unit check of subtract_cidrs with overlapping block/proxy ranges.
    let diff = subtract_cidrs(
        &["198.51.100.0/24", "10.0.0.0/8"],
        &["198.51.100.5/32", "10.0.0.0/24"],
    )
    .unwrap();
    assert!(!list_covers_ip(&diff, "198.51.100.5"));
    assert!(list_covers_ip(&diff, "198.51.100.4"));
    assert!(list_covers_ip(&diff, "198.51.100.6"));
    assert!(!list_covers_ip(&diff, "10.0.0.42"));
    assert!(list_covers_ip(&diff, "10.0.1.1"));

    let candidates = sample_candidates();
    let lookup = build_candidate_lookup(&candidates);
    let bench_node = BenchNodeResult {
        id: candidates[0].id,
        protocol: candidates[0].protocol,
        name: candidates[0].name.clone(),
        addr: candidates[0].addr.clone(),
        port: candidates[0].port,
        net: candidates[0].net.clone(),
        flow: candidates[0].flow.clone(),
        has_obfs: candidates[0].has_obfs,
        mport: candidates[0].mport.clone(),
        config_sig: candidates[0].config_sig.clone(),
        alive: true,
        https_ok: 4,
        https_avg_ms: Some(30.0),
        https_max_ms: Some(35.0),
        exit_country: "DE".to_string(),
        colo: "FRA".to_string(),
        udp: UdpStats {
            sent: 16,
            ok: 16,
            loss_pct: 0.0,
            avg_ms: Some(25.0),
            p95_ms: Some(30.0),
            jitter_ms: Some(1.0),
            error: None,
        },
        udp_grade: UdpGrade::A,
        dl_mbps: Some(100.0),
        dl_sec: Some(0.5),
        general_score: 150.0,
        discord_score: 180.0,
        error: None,
        tested_at_utc: None,
    };

    // 2. Overlapping excludeCidrs + blockCidrs + proxyCidrs -> subtracted from route_exclude_address
    // in BOTH live and exported configs.
    let routing_cidr_overlap = merge_routing_config(
        &json!({
            "excludeCidrs": ["203.0.113.0/24"],
            "blockCidrs": ["203.0.113.10/32"],
            "proxyCidrs": ["203.0.113.128/25", "10.10.0.0/16"]
        }),
        &RoutingOverrides::default(),
    )
    .unwrap();

    let live_overlap = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            tun_enabled: true,
            routing: routing_cidr_overlap.clone(),
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();
    let live_excl: Vec<String> = serde_json::from_value(
        live_overlap.config["inbounds"][0]["route_exclude_address"].clone(),
    )
    .unwrap();
    assert!(!list_covers_ip(&live_excl, "203.0.113.10"));
    assert!(!list_covers_ip(&live_excl, "203.0.113.200"));
    assert!(!list_covers_ip(&live_excl, "10.10.5.5"));
    assert!(list_covers_ip(&live_excl, "203.0.113.11"));
    assert!(list_covers_ip(&live_excl, "192.168.1.1"));

    let exported_overlap = build_sing_box_config(
        SingBoxPreset::Gaming,
        std::slice::from_ref(&bench_node),
        std::slice::from_ref(&bench_node),
        std::slice::from_ref(&bench_node),
        &lookup,
        &[],
        None,
        &routing_cidr_overlap,
        Path::new("generated"),
    )
    .unwrap();
    let exp_excl: Vec<String> = serde_json::from_value(
        exported_overlap["inbounds"][0]["route_exclude_address"].clone(),
    )
    .unwrap();
    assert_eq!(exp_excl, live_excl);

    // 3. Domain or process Block/Proxy rules -> omit route_exclude_address completely so traffic
    // enters sing-box and evaluates Block -> Proxy -> Direct -> final strictly.
    for patch in [
        json!({ "blockDomains": ["ads.example.com"] }),
        json!({ "blockDomainSuffixes": ["tracker.invalid"] }),
        json!({ "proxyDomains": ["vpn-only.example.com"] }),
        json!({ "proxyDomainSuffixes": ["corp.internal"] }),
        json!({ "blockProcessNames": ["telemetry.exe"] }),
        json!({ "proxyProcessNames": ["browser.exe"] }),
        json!({ "routingMode": "global", "bypassLanAndValveInGlobal": false }),
    ] {
        let routing = merge_routing_config(&patch, &RoutingOverrides::default()).unwrap();
        assert!(
            compute_tun_route_exclude_address(&routing, &["192.0.2.0/24".to_string()])
                .unwrap()
                .is_empty(),
            "route_exclude_address must be empty for {patch}"
        );

        let live = build_live_sing_box_config(
            &LiveConfigOptions {
                profile: LiveProfile::Gaming,
                tun_enabled: true,
                routing: routing.clone(),
                ..Default::default()
            },
            &candidates,
            None,
        )
        .unwrap();
        assert!(
            live.config["inbounds"][0].get("route_exclude_address").is_none(),
            "live TUN must omit route_exclude_address for {patch}"
        );

        let exported = build_sing_box_config(
            SingBoxPreset::Work,
            std::slice::from_ref(&bench_node),
            std::slice::from_ref(&bench_node),
            std::slice::from_ref(&bench_node),
            &lookup,
            &["192.0.2.0/24".to_string()],
            None,
            &routing,
            Path::new("generated"),
        )
        .unwrap();
        assert!(
            exported["inbounds"][0].get("route_exclude_address").is_none(),
            "exported TUN must omit route_exclude_address for {patch}"
        );
    }
}

#[test]
fn exported_gaming_and_work_configs_match_live_routing_v2_across_all_modes() {
    use throne_core::{
        build_candidate_lookup, build_sing_box_config, merge_routing_config, RoutingOverrides,
        SingBoxPreset, UdpStats,
    };

    let tmp = TempDirGuard(unique_temp_dir("routing-v2-parity"));
    fs::write(tmp.0.join("valve-sdr-cidrs.txt"), "192.0.2.0/24\n").unwrap();
    let valve_cidrs = vec!["192.0.2.0/24".to_string()];

    let candidates = sample_candidates();
    let lookup = build_candidate_lookup(&candidates);
    let bench_node = BenchNodeResult {
        id: candidates[0].id,
        protocol: candidates[0].protocol,
        name: candidates[0].name.clone(),
        addr: candidates[0].addr.clone(),
        port: candidates[0].port,
        net: candidates[0].net.clone(),
        flow: candidates[0].flow.clone(),
        has_obfs: candidates[0].has_obfs,
        mport: candidates[0].mport.clone(),
        config_sig: candidates[0].config_sig.clone(),
        alive: true,
        https_ok: 4,
        https_avg_ms: Some(30.0),
        https_max_ms: Some(35.0),
        exit_country: "DE".to_string(),
        colo: "FRA".to_string(),
        udp: UdpStats {
            sent: 16,
            ok: 16,
            loss_pct: 0.0,
            avg_ms: Some(25.0),
            p95_ms: Some(30.0),
            jitter_ms: Some(1.0),
            error: None,
        },
        udp_grade: UdpGrade::A,
        dl_mbps: Some(100.0),
        dl_sec: Some(0.5),
        general_score: 150.0,
        discord_score: 180.0,
        error: None,
        tested_at_utc: None,
    };

    let scenarios = [
        (
            "rule",
            json!({
                "routingMode": "rule",
                "valveSdrEnabled": true,
                "blockDomains": ["ads.invalid"],
                "proxyDomains": ["vpn.example.com"],
                "directDomains": ["direct.example.com"],
                "excludeCidrs": ["203.0.113.0/24"]
            }),
            "proxy",
            "dns-remote",
            true,
        ),
        (
            "global-no-bypass",
            json!({
                "routingMode": "global",
                "valveSdrEnabled": true,
                "bypassLanAndValveInGlobal": false,
                "blockCidrs": ["198.51.100.9/32"],
                "proxyProcessNames": ["app.exe"],
                "directDomains": ["ignored-in-global.example.com"]
            }),
            "proxy",
            "dns-remote",
            false,
        ),
        (
            "splitProxyOnly-no-valve",
            json!({
                "routingMode": "splitProxyOnly",
                "valveSdrEnabled": false,
                "blockProcessNames": ["bad.exe"],
                "proxyDomainSuffixes": ["restricted.example"],
                "directDomainSuffixes": ["local.example"]
            }),
            "direct",
            "dns-direct",
            false,
        ),
    ];

    for (label, raw_routing, expected_route_final, expected_dns_final, expect_valve_rule) in
        scenarios
    {
        let routing = merge_routing_config(&raw_routing, &RoutingOverrides::default()).unwrap();

        let live = build_live_sing_box_config(
            &LiveConfigOptions {
                profile: LiveProfile::Gaming,
                tun_enabled: true,
                routing: routing.clone(),
                out_dir: Some(tmp.0.clone()),
                ..Default::default()
            },
            &candidates,
            None,
        )
        .unwrap();

        for preset in [SingBoxPreset::Gaming, SingBoxPreset::Work] {
            let exported = build_sing_box_config(
                preset,
                std::slice::from_ref(&bench_node),
                std::slice::from_ref(&bench_node),
                std::slice::from_ref(&bench_node),
                &lookup,
                &valve_cidrs,
                None,
                &routing,
                &tmp.0,
            )
            .unwrap();

            assert_eq!(
                exported["route"]["final"], expected_route_final,
                "{label} ({preset:?}) route.final mismatch"
            );
            assert_eq!(
                exported["dns"]["final"], expected_dns_final,
                "{label} ({preset:?}) dns.final mismatch"
            );
            assert_eq!(
                exported["route"]["rules"], live.config["route"]["rules"],
                "{label} ({preset:?}) route.rules must match live config"
            );
            assert_eq!(
                exported["dns"]["rules"], live.config["dns"]["rules"],
                "{label} ({preset:?}) dns.rules must match live config"
            );
            assert_eq!(
                exported["inbounds"][0].get("route_exclude_address"),
                live.config["inbounds"][0].get("route_exclude_address"),
                "{label} ({preset:?}) TUN route_exclude_address must match live config"
            );

            let rules = exported["route"]["rules"].as_array().unwrap();
            let has_valve = rules.iter().any(|r| {
                r.get("ip_cidr")
                    .and_then(|v| v.as_array())
                    .is_some_and(|arr| arr.iter().any(|c| c == "192.0.2.0/24"))
            });
            assert_eq!(
                has_valve, expect_valve_rule,
                "{label} ({preset:?}) valve SDR rule expectation failed"
            );

            // Verify strict Block (reject) -> Proxy -> Direct ordering in exported rules.
            let first_reject = rules.iter().position(|r| r["action"] == "reject");
            let first_proxy = rules.iter().position(|r| r["outbound"] == "proxy");
            let first_direct = rules.iter().position(|r| r["outbound"] == "direct");
            if let (Some(r), Some(p)) = (first_reject, first_proxy) {
                assert!(r < p, "{label} ({preset:?}) Block must precede Proxy");
            }
            if let (Some(p), Some(d)) = (first_proxy, first_direct) {
                assert!(p < d, "{label} ({preset:?}) Proxy must precede Direct");
            }
        }
    }
}

#[test]
fn scoped_benchmark_purges_deleted_nodes_and_generator_succeeds_without_mismatch() {
    use throne_core::{
        run_benchmark_with_runner, BenchRunner, BenchRunnerOutput, BenchmarkOptions,
        RawNodeMeasurement, UdpStats,
    };

    let tmp = TempDirGuard(unique_temp_dir("scoped-bench-purge-deleted"));
    let nodes_file = tmp.0.join("nodes.txt");
    let uri_fast_deleted = format!(
        "{}://{}@{}:443?sni=lab.local#Node-Fast-Deleted",
        "hysteria2", "lab-pass-fast", "10.250.1.11"
    );
    let uri_keep_b = format!(
        "{}://{}@{}:443?sni=lab.local#Node-Keep-B",
        "hysteria2", "lab-pass-keepb", "10.250.1.12"
    );
    let uri_keep_c = format!(
        "{}://{}@{}:443?sni=lab.local#Node-Keep-C",
        "hysteria2", "lab-pass-keepc", "10.250.1.13"
    );
    fs::write(
        &nodes_file,
        format!("{uri_fast_deleted}\n{uri_keep_b}\n{uri_keep_c}\n"),
    )
    .unwrap();

    struct SpeedByNameBench;
    impl BenchRunner for SpeedByNameBench {
        fn execute(
            &self,
            candidates: &[NodeCandidate],
            _routing: &RoutingConfig,
            _opts: &BenchmarkOptions,
            _target_probes: usize,
            _udp_count: usize,
            _dl_bytes: usize,
            _concurrency: usize,
            _probe_timeout_ms: u64,
        ) -> throne_core::Result<BenchRunnerOutput> {
            let mut measurements = std::collections::HashMap::new();
            for c in candidates {
                let speed = if c.name.contains("Fast") {
                    180.0
                } else if c.name.contains("Keep-B") {
                    70.0
                } else {
                    60.0
                };
                measurements.insert(
                    c.id,
                    RawNodeMeasurement {
                        https_ok: 4,
                        https_avg_ms: Some(30.0),
                        https_max_ms: Some(40.0),
                        exit_country: "FI".to_string(),
                        colo: "HEL".to_string(),
                        udp: UdpStats {
                            sent: 16,
                            ok: 16,
                            loss_pct: 0.0,
                            avg_ms: Some(25.0),
                            p95_ms: Some(30.0),
                            jitter_ms: Some(2.0),
                            error: None,
                        },
                        dl_mbps: Some(speed),
                        dl_sec: Some(0.5),
                        error: None,
                    },
                );
            }
            Ok(BenchRunnerOutput {
                physical_interface: PhysicalInterface {
                    interface_name: "Ethernet".to_string(),
                    ipv4: "192.0.2.10".to_string(),
                },
                bypass_check: BypassCheck {
                    ok: true,
                    ms: Some(15),
                    exit_country: "DE".to_string(),
                    colo: "FRA".to_string(),
                    error: None,
                },
                measurements,
            })
        }
    }

    // 1. Initial full benchmark of all 3 nodes (Fast-Deleted wins #1).
    let full = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            ..Default::default()
        },
        &SpeedByNameBench,
    )
    .unwrap();
    assert_eq!(full.all_results.len(), 3);
    let deleted_sig = full
        .all_results
        .iter()
        .find(|r| r.name == "Node-Fast-Deleted")
        .unwrap()
        .config_sig
        .clone();
    let keep_b_sig = full
        .all_results
        .iter()
        .find(|r| r.name == "Node-Keep-B")
        .unwrap()
        .config_sig
        .clone();
    let keep_c_sig = full
        .all_results
        .iter()
        .find(|r| r.name == "Node-Keep-C")
        .unwrap()
        .config_sig
        .clone();

    // 2. Delete the previously fastest node from nodes.txt (shifting Keep-B -> id=1, Keep-C -> id=2).
    fs::write(&nodes_file, format!("{uri_keep_b}\n{uri_keep_c}\n")).unwrap();

    // 3. Run scoped benchmark on Node-Keep-C ONLY.
    let scoped = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            allowed_config_sigs: Some(vec![keep_c_sig.clone()]),
            ..Default::default()
        },
        &SpeedByNameBench,
    )
    .unwrap();

    // Deleted node MUST be purged from merged results and rankings.
    assert_eq!(scoped.all_results.len(), 2);
    assert!(
        scoped.all_results.iter().all(|r| r.config_sig != deleted_sig),
        "deleted node must not be resurrected by scoped benchmark"
    );
    assert!(
        scoped
            .top_general_all_nodes
            .iter()
            .all(|r| r.config_sig != deleted_sig)
    );
    // Preserved Keep-B must have its ID updated to current candidate order (id=1).
    let keep_b = scoped
        .all_results
        .iter()
        .find(|r| r.config_sig == keep_b_sig)
        .unwrap();
    assert_eq!(keep_b.id, 1);

    // 4. generator::generate_all_configs MUST succeed without ConfigSigMismatch!
    let gen_summary = generate_all_configs(&GenerateConfigsOptions {
        input: Some(nodes_file),
        out_dir: Some(tmp.0.clone()),
        ..Default::default()
    })
    .unwrap();
    assert!(gen_summary.gaming_path.is_file());
    assert!(gen_summary.work_path.is_file());
}

#[test]
fn remove_nodes_by_config_sigs_preserves_crlf_blanks_indent_and_skips_write_on_zero_removed() {
    use std::collections::HashSet;
    use std::time::{Duration, SystemTime};
    use throne_core::remove_nodes_by_config_sigs;

    let tmp = TempDirGuard(unique_temp_dir("remove-nodes-crlf-verbatim"));
    let nodes_path = tmp.0.join("nodes.txt");

    let uri_keep = format!(
        "{}://{}@{}:443?sni=lab.local#Keep-Node",
        "hysteria2", "lab-pass-keep-crlf", "10.250.9.1"
    );
    let uri_drop = format!(
        "{}://{}@{}:443?sni=lab.local#Drop-Node",
        "hysteria2", "lab-pass-drop-crlf", "10.250.9.2"
    );
    let drop_sig = parse_proxy_uri_list(&uri_drop, ParseOptions::default()).candidates[0]
        .config_sig
        .clone();

    let original = format!(
        "\r\n    # Indented header comment\r\n\r\n  {uri_keep}\r\n{uri_drop}\r\n\t# Indented footer comment\r\n\r\n"
    );
    fs::write(&nodes_path, original.as_bytes()).unwrap();

    // Set a deterministic past mtime so we can verify 0-removed does NOT rewrite the file at all.
    let past_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    {
        let f = fs::OpenOptions::new().write(true).open(&nodes_path).unwrap();
        f.set_modified(past_time).unwrap();
    }
    let mtime_before = fs::metadata(&nodes_path).unwrap().modified().unwrap();

    // 1. Removing a non-existent sig MUST return 0 and NOT rewrite the file.
    let mut nonexistent = HashSet::new();
    nonexistent.insert("nonexistent-sig-123456".to_string());
    let removed_none = remove_nodes_by_config_sigs(&nodes_path, &nonexistent).unwrap();
    assert_eq!(removed_none, 0);
    assert_eq!(
        fs::metadata(&nodes_path).unwrap().modified().unwrap(),
        mtime_before,
        "nodes.txt must not be rewritten when removed_count == 0"
    );
    assert_eq!(fs::read(&nodes_path).unwrap(), original.as_bytes());

    // 2. Removing uri_drop MUST drop only that slice while preserving CRLF, leading/trailing
    //    blank lines, and indentation byte-for-byte.
    let mut to_drop = HashSet::new();
    to_drop.insert(drop_sig);
    let removed_one = remove_nodes_by_config_sigs(&nodes_path, &to_drop).unwrap();
    assert_eq!(removed_one, 1);

    let expected = format!(
        "\r\n    # Indented header comment\r\n\r\n  {uri_keep}\r\n\t# Indented footer comment\r\n\r\n"
    );
    assert_eq!(
        fs::read(&nodes_path).unwrap(),
        expected.as_bytes(),
        "surviving CRLF, blank lines, indentation, and comments must be preserved byte-for-byte"
    );
}

#[test]
fn scoped_benchmark_concurrent_node_deletion_excludes_deleted_node_and_recomputes_rankings() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use throne_core::{
        run_benchmark_with_runner, BenchRunner, BenchRunnerOutput, BenchmarkOptions,
        BenchmarkReport, RawNodeMeasurement, UdpStats,
    };

    let tmp = TempDirGuard(unique_temp_dir("scoped-bench-inflight-delete"));
    let nodes_file = tmp.0.join("nodes.txt");

    let uri_a = format!(
        "{}://{}@{}:443?sni=lab.local#Node-A",
        "hysteria2", "lab-pass-a", "10.250.10.1"
    );
    let uri_b_deleted = format!(
        "{}://{}@{}:443?sni=lab.local#Node-B-Deleted",
        "hysteria2", "lab-pass-b", "10.250.10.2"
    );
    let uri_c = format!(
        "{}://{}@{}:443?sni=lab.local#Node-C",
        "hysteria2", "lab-pass-c", "10.250.10.3"
    );

    fs::write(&nodes_file, format!("{uri_a}\n{uri_b_deleted}\n{uri_c}\n")).unwrap();
    let parsed_all = parse_proxy_uri_list(
        &format!("{uri_a}\n{uri_b_deleted}\n{uri_c}\n"),
        ParseOptions::default(),
    );
    let sig_a = parsed_all.candidates[0].config_sig.clone();
    let sig_b = parsed_all.candidates[1].config_sig.clone();
    let sig_c = parsed_all.candidates[2].config_sig.clone();

    struct DeleteInFlightRunner {
        nodes_file: PathBuf,
        nodes_lock: Arc<Mutex<()>>,
        delete_b_during_run: bool,
        remaining_content: String,
    }

    impl BenchRunner for DeleteInFlightRunner {
        fn execute(
            &self,
            candidates: &[NodeCandidate],
            _routing: &RoutingConfig,
            _opts: &BenchmarkOptions,
            _target_probes: usize,
            _udp_count: usize,
            _dl_bytes: usize,
            _concurrency: usize,
            _probe_timeout_ms: u64,
        ) -> throne_core::Result<BenchRunnerOutput> {
            let mut measurements = HashMap::new();
            for c in candidates {
                let (speed, https_ms) = if c.name.contains("Deleted") {
                    (95.0, 15.0)
                } else if c.name.contains("Node-A") {
                    (60.0, 35.0)
                } else {
                    (30.0, 65.0)
                };
                measurements.insert(
                    c.id,
                    RawNodeMeasurement {
                        https_ok: 4,
                        https_avg_ms: Some(https_ms),
                        https_max_ms: Some(https_ms + 5.0),
                        exit_country: "DE".to_string(),
                        colo: "FRA".to_string(),
                        udp: UdpStats {
                            sent: 10,
                            ok: 10,
                            loss_pct: 0.0,
                            avg_ms: Some(22.0),
                            p95_ms: Some(25.0),
                            jitter_ms: Some(1.5),
                            error: None,
                        },
                        dl_mbps: Some(speed),
                        dl_sec: Some(0.4),
                        error: None,
                    },
                );
            }

            // Simulate concurrent user deletion of Node-B while the scoped benchmark is in flight.
            if self.delete_b_during_run {
                let _guard = self.nodes_lock.lock().unwrap();
                fs::write(&self.nodes_file, &self.remaining_content).unwrap();
            }

            Ok(BenchRunnerOutput {
                physical_interface: PhysicalInterface {
                    interface_name: "Ethernet".to_string(),
                    ipv4: "192.0.2.10".to_string(),
                },
                bypass_check: BypassCheck {
                    ok: true,
                    ms: Some(12),
                    exit_country: "DE".to_string(),
                    colo: "FRA".to_string(),
                    error: None,
                },
                measurements,
            })
        }
    }

    let lock = Arc::new(Mutex::new(()));

    // 1. Seed initial full benchmark-latest.json with all 3 nodes (Node-B ranked #1).
    let initial = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            nodes_lock: Some(Arc::clone(&lock)),
            ..Default::default()
        },
        &DeleteInFlightRunner {
            nodes_file: nodes_file.clone(),
            nodes_lock: Arc::clone(&lock),
            delete_b_during_run: false,
            remaining_content: String::new(),
        },
    )
    .unwrap();
    assert_eq!(initial.all_results.len(), 3);
    assert_eq!(initial.top_general_all_nodes[0].config_sig, sig_b);

    // 2. Run scoped benchmark targeting [A, B]; while in flight, Node-B is deleted from nodes.txt.
    let scoped = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            allowed_config_sigs: Some(vec![sig_a.clone(), sig_b.clone()]),
            nodes_lock: Some(Arc::clone(&lock)),
            ..Default::default()
        },
        &DeleteInFlightRunner {
            nodes_file: nodes_file.clone(),
            nodes_lock: Arc::clone(&lock),
            delete_b_during_run: true,
            remaining_content: format!("{uri_a}\n{uri_c}\n"),
        },
    )
    .unwrap();

    // 3. Returned report AND persisted benchmark-latest.json MUST exclude deleted Node-B,
    //    update Node-C's ID from 3 -> 2, and recalculate rankings cleanly.
    let disk_report: BenchmarkReport = serde_json::from_str(
        &fs::read_to_string(tmp.0.join("benchmark-latest.json")).unwrap(),
    )
    .unwrap();
    for report in [&scoped, &disk_report] {
        assert_eq!(report.all_results.len(), 2);
        assert_eq!(report.tested_count, 2);
        assert_eq!(report.alive_count, 2);
        assert_eq!(report.dead_count, 0);
        assert!(report.all_results.iter().all(|r| r.config_sig != sig_b));
        assert!(report.alive_nodes.iter().all(|r| r.config_sig != sig_b));
        assert!(report.top_discord_nodes.iter().all(|r| r.config_sig != sig_b));
        assert!(report.top_general_all_nodes.iter().all(|r| r.config_sig != sig_b));
        assert!(report.top_general_vless_nodes.iter().all(|r| r.config_sig != sig_b));
        assert_eq!(report.top_general_all_nodes[0].config_sig, sig_a);

        let node_a = report.all_results.iter().find(|r| r.config_sig == sig_a).unwrap();
        let node_c = report.all_results.iter().find(|r| r.config_sig == sig_c).unwrap();
        assert_eq!(node_a.id, 1);
        assert_eq!(node_c.id, 2, "retained Node-C ID must be refreshed to current nodes.txt index");
    }

    // 4. Subsequent config generation must succeed cleanly with zero ConfigSigMismatch.
    let gen = generate_all_configs(&GenerateConfigsOptions {
        input: Some(nodes_file),
        out_dir: Some(tmp.0.clone()),
        ..Default::default()
    })
    .unwrap();
    assert!(gen.gaming_path.is_file());
    assert!(gen.work_path.is_file());
}

#[test]
fn scoped_benchmark_publish_uses_active_nodes_path_resolver_when_source_switches_mid_run() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use throne_core::{
        run_benchmark_with_runner, BenchRunner, BenchRunnerOutput, BenchmarkOptions,
        BenchmarkReport, RawNodeMeasurement, UdpStats,
    };

    let tmp = TempDirGuard(unique_temp_dir("scoped-bench-resolver-switch"));
    let external_nodes = tmp.0.join("external-nodes.txt");
    let local_nodes = tmp.0.join("nodes.txt");

    let uri_a = format!(
        "{}://{}@{}:443?sni=lab.local#Node-A",
        "hysteria2", "lab-pass-sw-a", "10.250.11.1"
    );
    let uri_b = format!(
        "{}://{}@{}:443?sni=lab.local#Node-B-ExternalOnly",
        "hysteria2", "lab-pass-sw-b", "10.250.11.2"
    );
    let uri_c = format!(
        "{}://{}@{}:443?sni=lab.local#Node-C-LocalNew",
        "hysteria2", "lab-pass-sw-c", "10.250.11.3"
    );

    // Start with external_nodes containing [A, B].
    fs::write(&external_nodes, format!("{uri_a}\n{uri_b}\n")).unwrap();
    let parsed_ext = parse_proxy_uri_list(
        &format!("{uri_a}\n{uri_b}\n"),
        ParseOptions::default(),
    );
    let sig_a = parsed_ext.candidates[0].config_sig.clone();
    let sig_b = parsed_ext.candidates[1].config_sig.clone();

    let lock = Arc::new(Mutex::new(()));
    let active_path = Arc::new(Mutex::new(external_nodes.clone()));

    struct SwitchSourceRunner {
        nodes_lock: Arc<Mutex<()>>,
        active_path: Arc<Mutex<PathBuf>>,
        switch_to: Option<(PathBuf, String)>,
    }

    impl BenchRunner for SwitchSourceRunner {
        fn execute(
            &self,
            candidates: &[NodeCandidate],
            _routing: &RoutingConfig,
            _opts: &BenchmarkOptions,
            _target_probes: usize,
            _udp_count: usize,
            _dl_bytes: usize,
            _concurrency: usize,
            _probe_timeout_ms: u64,
        ) -> throne_core::Result<BenchRunnerOutput> {
            let mut measurements = HashMap::new();
            for c in candidates {
                measurements.insert(
                    c.id,
                    RawNodeMeasurement {
                        https_ok: 4,
                        https_avg_ms: Some(25.0),
                        https_max_ms: Some(30.0),
                        exit_country: "DE".to_string(),
                        colo: "FRA".to_string(),
                        udp: UdpStats {
                            sent: 10,
                            ok: 10,
                            loss_pct: 0.0,
                            avg_ms: Some(20.0),
                            p95_ms: Some(24.0),
                            jitter_ms: Some(1.0),
                            error: None,
                        },
                        dl_mbps: Some(50.0),
                        dl_sec: Some(0.5),
                        error: None,
                    },
                );
            }

            if let Some((ref new_path, ref new_content)) = self.switch_to {
                let _guard = self.nodes_lock.lock().unwrap();
                fs::write(new_path, new_content).unwrap();
                *self.active_path.lock().unwrap() = new_path.clone();
            }

            Ok(BenchRunnerOutput {
                physical_interface: PhysicalInterface {
                    interface_name: "Ethernet".to_string(),
                    ipv4: "192.0.2.10".to_string(),
                },
                bypass_check: BypassCheck {
                    ok: true,
                    ms: Some(10),
                    exit_country: "DE".to_string(),
                    colo: "FRA".to_string(),
                    error: None,
                },
                measurements,
            })
        }
    }

    let make_resolver =
        |active: &Arc<Mutex<PathBuf>>| -> Arc<dyn Fn() -> throne_core::Result<PathBuf> + Send + Sync> {
            let active = Arc::clone(active);
            Arc::new(move || Ok(active.lock().unwrap().clone()))
        };

    // 1. Seed initial benchmark from external_nodes ([A, B]).
    let initial = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(external_nodes.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            nodes_lock: Some(Arc::clone(&lock)),
            active_nodes_path_resolver: Some(make_resolver(&active_path)),
            ..Default::default()
        },
        &SwitchSourceRunner {
            nodes_lock: Arc::clone(&lock),
            active_path: Arc::clone(&active_path),
            switch_to: None,
        },
    )
    .unwrap();
    assert_eq!(initial.all_results.len(), 2);

    // 2. Start scoped benchmark with stale `opts.input = external_nodes`; mid-run,
    //    concurrent import switches active file to local `nodes.txt` containing [C, A]
    //    (Node-B no longer exists in the NEW active file, even though external_nodes still has it!).
    let scoped = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(external_nodes.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            allowed_config_sigs: Some(vec![sig_a.clone()]),
            nodes_lock: Some(Arc::clone(&lock)),
            active_nodes_path_resolver: Some(make_resolver(&active_path)),
            ..Default::default()
        },
        &SwitchSourceRunner {
            nodes_lock: Arc::clone(&lock),
            active_path: Arc::clone(&active_path),
            switch_to: Some((local_nodes.clone(), format!("{uri_c}\n{uri_a}\n"))),
        },
    )
    .unwrap();

    // 3. Final report & benchmark-latest.json MUST reconcile against the NEW active file (nodes.txt):
    //    Node-B is excluded, Node-A is retained with its refreshed ID = 2 in nodes.txt!
    let disk_report: BenchmarkReport = serde_json::from_str(
        &fs::read_to_string(tmp.0.join("benchmark-latest.json")).unwrap(),
    )
    .unwrap();
    for report in [&scoped, &disk_report] {
        assert_eq!(report.all_results.len(), 1);
        assert!(report.all_results.iter().all(|r| r.config_sig != sig_b));
        assert_eq!(report.all_results[0].config_sig, sig_a);
        assert_eq!(
            report.all_results[0].id, 2,
            "Node-A ID must reflect its position in the newly active nodes.txt"
        );
    }
}

#[test]
fn scoped_benchmark_publish_returns_err_and_preserves_prior_report_on_unreadable_or_corrupted_nodes_file() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use throne_core::{
        run_benchmark_with_runner, BenchRunner, BenchRunnerOutput, BenchmarkOptions,
        RawNodeMeasurement, UdpStats,
    };

    let tmp = TempDirGuard(unique_temp_dir("scoped-bench-corrupt-preserve"));
    let nodes_file = tmp.0.join("nodes.txt");
    let unreadable_dir = tmp.0.join("nodes-as-dir");
    fs::create_dir_all(&unreadable_dir).unwrap();

    let uri_a = format!(
        "{}://{}@{}:443?sni=lab.local#Node-A",
        "hysteria2", "lab-pass-corr-a", "10.250.12.1"
    );
    let uri_b = format!(
        "{}://{}@{}:443?sni=lab.local#Node-B",
        "hysteria2", "lab-pass-corr-b", "10.250.12.2"
    );
    fs::write(&nodes_file, format!("{uri_a}\n{uri_b}\n")).unwrap();
    let parsed = parse_proxy_uri_list(
        &format!("{uri_a}\n{uri_b}\n"),
        ParseOptions::default(),
    );
    let sig_a = parsed.candidates[0].config_sig.clone();

    enum MidRunFault {
        None,
        CorruptUtf8(PathBuf),
        CorruptText(PathBuf),
        SwitchToDir(Arc<Mutex<PathBuf>>, PathBuf),
    }

    struct FaultInjectingRunner {
        nodes_lock: Arc<Mutex<()>>,
        fault: MidRunFault,
    }

    impl BenchRunner for FaultInjectingRunner {
        fn execute(
            &self,
            candidates: &[NodeCandidate],
            _routing: &RoutingConfig,
            _opts: &BenchmarkOptions,
            _target_probes: usize,
            _udp_count: usize,
            _dl_bytes: usize,
            _concurrency: usize,
            _probe_timeout_ms: u64,
        ) -> throne_core::Result<BenchRunnerOutput> {
            let mut measurements = HashMap::new();
            for c in candidates {
                measurements.insert(
                    c.id,
                    RawNodeMeasurement {
                        https_ok: 4,
                        https_avg_ms: Some(25.0),
                        https_max_ms: Some(30.0),
                        exit_country: "DE".to_string(),
                        colo: "FRA".to_string(),
                        udp: UdpStats {
                            sent: 10,
                            ok: 10,
                            loss_pct: 0.0,
                            avg_ms: Some(20.0),
                            p95_ms: Some(24.0),
                            jitter_ms: Some(1.0),
                            error: None,
                        },
                        dl_mbps: Some(55.0),
                        dl_sec: Some(0.4),
                        error: None,
                    },
                );
            }

            let _guard = self.nodes_lock.lock().unwrap();
            match &self.fault {
                MidRunFault::None => {}
                MidRunFault::CorruptUtf8(path) => {
                    fs::write(path, [0xFFu8, 0xFE, 0x00, 0x80, 0xC3, 0x28]).unwrap();
                }
                MidRunFault::CorruptText(path) => {
                    fs::write(path, "<<<CORRUPTED_FILE>>>\nnot a valid proxy uri\n").unwrap();
                }
                MidRunFault::SwitchToDir(active, dir) => {
                    *active.lock().unwrap() = dir.clone();
                }
            }

            Ok(BenchRunnerOutput {
                physical_interface: PhysicalInterface {
                    interface_name: "Ethernet".to_string(),
                    ipv4: "192.0.2.10".to_string(),
                },
                bypass_check: BypassCheck {
                    ok: true,
                    ms: Some(10),
                    exit_country: "DE".to_string(),
                    colo: "FRA".to_string(),
                    error: None,
                },
                measurements,
            })
        }
    }

    let lock = Arc::new(Mutex::new(()));
    let report_path = tmp.0.join("benchmark-latest.json");

    // 1. Seed valid prior benchmark-latest.json with 2 nodes.
    let initial = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            nodes_lock: Some(Arc::clone(&lock)),
            ..Default::default()
        },
        &FaultInjectingRunner {
            nodes_lock: Arc::clone(&lock),
            fault: MidRunFault::None,
        },
    )
    .unwrap();
    assert_eq!(initial.all_results.len(), 2);
    let prior_bytes = fs::read(&report_path).unwrap();

    // 2a. Non-UTF8 binary corruption during publish -> Err & prior benchmark-latest.json intact.
    let err_utf8 = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            allowed_config_sigs: Some(vec![sig_a.clone()]),
            nodes_lock: Some(Arc::clone(&lock)),
            ..Default::default()
        },
        &FaultInjectingRunner {
            nodes_lock: Arc::clone(&lock),
            fault: MidRunFault::CorruptUtf8(nodes_file.clone()),
        },
    )
    .unwrap_err();
    assert!(
        !err_utf8.to_string().is_empty(),
        "non-UTF8 read error must propagate"
    );
    assert_eq!(
        fs::read(&report_path).unwrap(),
        prior_bytes,
        "prior benchmark-latest.json must remain untouched on non-UTF8 read failure"
    );

    // Restore valid nodes.txt for next sub-case.
    fs::write(&nodes_file, format!("{uri_a}\n{uri_b}\n")).unwrap();

    // 2b. Corrupted garbage text during publish -> Err & prior benchmark-latest.json intact.
    let err_text = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            allowed_config_sigs: Some(vec![sig_a.clone()]),
            nodes_lock: Some(Arc::clone(&lock)),
            ..Default::default()
        },
        &FaultInjectingRunner {
            nodes_lock: Arc::clone(&lock),
            fault: MidRunFault::CorruptText(nodes_file.clone()),
        },
    )
    .unwrap_err();
    assert!(
        err_text.to_string().contains("invalid/corrupted"),
        "expected corruption error, got: {err_text}"
    );
    assert_eq!(
        fs::read(&report_path).unwrap(),
        prior_bytes,
        "prior benchmark-latest.json must remain untouched on corrupted nodes file"
    );

    // Restore valid nodes.txt for next sub-case.
    fs::write(&nodes_file, format!("{uri_a}\n{uri_b}\n")).unwrap();

    // 2c. Resolver returns an unreadable directory path -> Err & prior benchmark-latest.json intact.
    let active_path = Arc::new(Mutex::new(nodes_file.clone()));
    let active_for_resolver = Arc::clone(&active_path);
    let err_dir = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            allowed_config_sigs: Some(vec![sig_a]),
            nodes_lock: Some(Arc::clone(&lock)),
            active_nodes_path_resolver: Some(Arc::new(move || {
                Ok(active_for_resolver.lock().unwrap().clone())
            })),
            ..Default::default()
        },
        &FaultInjectingRunner {
            nodes_lock: Arc::clone(&lock),
            fault: MidRunFault::SwitchToDir(Arc::clone(&active_path), unreadable_dir),
        },
    )
    .unwrap_err();
    assert!(!err_dir.to_string().is_empty());
    assert_eq!(
        fs::read(&report_path).unwrap(),
        prior_bytes,
        "prior benchmark-latest.json must remain untouched when active path is unreadable"
    );
}

#[test]
fn import_nodes_from_text_preserves_same_endpoint_different_credential_profiles() {
    let tmp = TempDirGuard(unique_temp_dir("import-same-endpoint-diff-creds"));
    let scheme = "hysteria2";
    let uri_1 = format!("{scheme}://alpha-pass-1@10.250.20.1:443/?sni=edge.local#Profile-Alpha");
    let uri_2 = format!("{scheme}://beta-pass-2@10.250.20.1:443/?sni=edge.local#Profile-Beta");
    let input = format!("{uri_1}\n{uri_2}\n");

    let summary = import_nodes_from_text(&tmp.0, &input, false).unwrap();
    assert_eq!(summary.imported_count, 2);
    assert_eq!(summary.total_count, 2);
    assert_eq!(summary.duplicate_skipped, 0);

    let on_disk = fs::read_to_string(&summary.nodes_path).unwrap();
    let lines: Vec<&str> = on_disk.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        2,
        "both same-endpoint different-credential URIs must be written to nodes.txt: {on_disk}"
    );
    assert!(on_disk.contains("alpha-pass-1"));
    assert!(on_disk.contains("beta-pass-2"));

    // Merging a third credential on the same host:port alongside an exact duplicate of Profile-Alpha
    // must keep all 3 distinct profiles and skip only the 1 exact config_sig duplicate.
    let uri_3 = format!("{scheme}://gamma-pass-3@10.250.20.1:443/?sni=edge.local#Profile-Gamma");
    let merge_input = format!("{uri_1}\n{uri_3}\n");
    let merged = import_nodes_from_text(&tmp.0, &merge_input, false).unwrap();
    assert_eq!(merged.imported_count, 1);
    assert_eq!(merged.total_count, 3);
    assert_eq!(merged.duplicate_skipped, 1);

    let after = fs::read_to_string(&merged.nodes_path).unwrap();
    assert_eq!(after.lines().filter(|l| !l.trim().is_empty()).count(), 3);
    assert!(after.contains("alpha-pass-1"));
    assert!(after.contains("beta-pass-2"));
    assert!(after.contains("gamma-pass-3"));
}

#[test]
fn benchmark_publish_aborts_and_preserves_prior_report_when_resolver_returns_err() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use throne_core::{
        run_benchmark_with_runner, BenchRunner, BenchRunnerOutput, BenchmarkOptions,
        RawNodeMeasurement, UdpStats,
    };

    let tmp = TempDirGuard(unique_temp_dir("bench-resolver-err-abort"));
    let nodes_file = tmp.0.join("nodes.txt");
    let uri_a = format!(
        "{}://{}@{}:443?sni=lab.local#Node-A",
        "hysteria2", "lab-pass-res-a", "10.250.21.1"
    );
    fs::write(&nodes_file, format!("{uri_a}\n")).unwrap();

    struct OkRunner;
    impl BenchRunner for OkRunner {
        fn execute(
            &self,
            candidates: &[NodeCandidate],
            _routing: &RoutingConfig,
            _opts: &BenchmarkOptions,
            _target_probes: usize,
            _udp_count: usize,
            _dl_bytes: usize,
            _concurrency: usize,
            _probe_timeout_ms: u64,
        ) -> throne_core::Result<BenchRunnerOutput> {
            let mut measurements = HashMap::new();
            for c in candidates {
                measurements.insert(
                    c.id,
                    RawNodeMeasurement {
                        https_ok: 4,
                        https_avg_ms: Some(20.0),
                        https_max_ms: Some(25.0),
                        exit_country: "DE".to_string(),
                        colo: "FRA".to_string(),
                        udp: UdpStats {
                            sent: 10,
                            ok: 10,
                            loss_pct: 0.0,
                            avg_ms: Some(18.0),
                            p95_ms: Some(22.0),
                            jitter_ms: Some(1.0),
                            error: None,
                        },
                        dl_mbps: Some(60.0),
                        dl_sec: Some(0.3),
                        error: None,
                    },
                );
            }
            Ok(BenchRunnerOutput {
                physical_interface: PhysicalInterface {
                    interface_name: "Ethernet".to_string(),
                    ipv4: "192.0.2.10".to_string(),
                },
                bypass_check: BypassCheck {
                    ok: true,
                    ms: Some(10),
                    exit_country: "DE".to_string(),
                    colo: "FRA".to_string(),
                    error: None,
                },
                measurements,
            })
        }
    }

    let lock = Arc::new(Mutex::new(()));
    let report_path = tmp.0.join("benchmark-latest.json");

    // 1. Seed valid prior benchmark-latest.json.
    let initial = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file.clone()),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            nodes_lock: Some(Arc::clone(&lock)),
            ..Default::default()
        },
        &OkRunner,
    )
    .unwrap();
    assert_eq!(initial.all_results.len(), 1);
    let prior_bytes = fs::read(&report_path).unwrap();

    // 2. Resolver returns PermissionDenied I/O error -> publish aborts & prior report stays intact.
    let err = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file),
            out_dir: Some(tmp.0.clone()),
            mode: BenchmarkMode::Full,
            nodes_lock: Some(Arc::clone(&lock)),
            active_nodes_path_resolver: Some(Arc::new(|| {
                Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated inaccessible external nodes_path",
                )))
            })),
            ..Default::default()
        },
        &OkRunner,
    )
    .unwrap_err();

    assert!(
        matches!(err, CoreError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied),
        "expected PermissionDenied Io error from resolver, got {err:?}"
    );
    assert_eq!(
        fs::read(&report_path).unwrap(),
        prior_bytes,
        "existing benchmark-latest.json must not be overwritten when resolver returns Err"
    );
}

#[test]
fn composite_routing_layers_priority_block_single_node_group_dns_and_tun_safety() {
    let default_cfg = RoutingConfig::default();
    assert_eq!(default_cfg.default_action, DefaultRouteAction::Proxy);
    assert_eq!(default_cfg.layers.len(), 3);
    assert_eq!(default_cfg.layers[0].id, "gaming-valve-sdr");
    assert!(default_cfg.layers[0].enabled);
    assert!(default_cfg.layers[0].valve_sdr_enabled);
    assert!(default_cfg.layers[0].bypass_lan);
    assert!(!default_cfg.layers[1].enabled);
    assert!(!default_cfg.layers[2].enabled);

    let candidates = sample_candidates();
    assert!(candidates.len() >= 3);
    let node_a = &candidates[0];
    let node_b = &candidates[1];
    let node_c = &candidates[2];

    let custom_group = CustomGroup {
        id: "grp-work".to_string(),
        name: "Work Pool".to_string(),
        node_sigs: vec![node_b.config_sig.clone(), node_c.config_sig.clone()],
        created_at_utc: "2026-06-01T00:00:00Z".to_string(),
    };

    let mut routing = RoutingConfig::default();
    routing.default_action = DefaultRouteAction::Direct;
    routing.layers = validate_routing_layers(vec![
        RoutingLayer {
            id: "layer-group".to_string(),
            name: "Group Layer".to_string(),
            enabled: true,
            priority: 30,
            outbound: LayerOutbound::Group {
                group_id: "grp-work".to_string(),
            },
            proxy_domain_suffixes: vec!["corp.example.com".to_string()],
            ..RoutingLayer::default()
        },
        RoutingLayer {
            id: "layer-block".to_string(),
            name: "Block Ads".to_string(),
            enabled: true,
            priority: 50, // lower priority number comes earlier, yet Block rules STILL precede route rules
            outbound: LayerOutbound::Block,
            block_domains: vec!["ads.example.com".to_string()],
            proxy_cidrs: vec!["198.51.100.0/24".to_string()],
            ..RoutingLayer::default()
        },
        RoutingLayer {
            id: "layer-node".to_string(),
            name: "Single Node Layer".to_string(),
            enabled: true,
            priority: 10,
            outbound: LayerOutbound::SingleNode {
                config_sig: node_b.config_sig.clone(),
            },
            valve_sdr_enabled: true,
            bypass_lan: true,
            direct_dns: Some("8.8.8.8".to_string()),
            proxy_process_names: vec!["browser.exe".to_string()],
            direct_domains: vec!["local-bank.example.com".to_string()],
            ..RoutingLayer::default()
        },
        RoutingLayer {
            id: "layer-disabled".to_string(),
            name: "Disabled Layer".to_string(),
            enabled: false,
            priority: 1,
            outbound: LayerOutbound::Block,
            block_domains: vec!["should-not-appear.example.com".to_string()],
            ..RoutingLayer::default()
        },
    ])
    .unwrap();

    let live = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::SingleNode {
                config_sig: node_a.config_sig.clone(),
            },
            tun_enabled: true,
            mixed_port: 2080,
            routing: routing.clone(),
            all_groups: vec![custom_group],
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();

    // Check outbounds: node_b and node_c deduplicated and layer-grp-grp-work urltest created.
    let outbounds = live.config["outbounds"].as_array().unwrap();
    let tags: Vec<&str> = outbounds
        .iter()
        .filter_map(|o| o.get("tag").and_then(|t| t.as_str()))
        .collect();
    let unique_tags: std::collections::HashSet<&str> = tags.iter().copied().collect();
    assert_eq!(tags.len(), unique_tags.len(), "all outbound tags must be deduplicated");
    let node_b_tag = format!("{}-{}", node_b.protocol.short_tag_prefix(), node_b.id);
    let expected_grp_tag = throne_core::layer_group_outbound_tag("grp-work");
    assert!(tags.contains(&node_b_tag.as_str()));
    assert!(tags.contains(&expected_grp_tag.as_str()));

    // Check rule order: Block rules first, then priority 10 (node_b), then priority 30 (grp-work).
    let rules = live.config["route"]["rules"].as_array().unwrap();
    let block_pos = rules
        .iter()
        .position(|r| r["action"] == "reject" && r["domain"] == json!(["ads.example.com"]))
        .expect("block domain rule present");
    let block_cidr_pos = rules
        .iter()
        .position(|r| r["action"] == "reject" && r["ip_cidr"] == json!(["198.51.100.0/24"]))
        .expect("block outbound proxy_cidrs converted to reject");
    let node_pos = rules
        .iter()
        .position(|r| r["outbound"] == node_b_tag && r["process_name"] == json!(["browser.exe"]))
        .expect("single-node layer rule present");
    let grp_pos = rules
        .iter()
        .position(|r| {
            r["outbound"] == expected_grp_tag
                && r["domain_suffix"] == json!(["corp.example.com"])
        })
        .expect("group layer rule present");
    assert!(block_pos < node_pos && block_cidr_pos < node_pos);
    assert!(node_pos < grp_pos, "priority 10 layer must precede priority 30 layer");
    assert!(
        !serde_json::to_string(rules)
            .unwrap()
            .contains("should-not-appear.example.com"),
        "disabled layer must not emit rules"
    );

    // Default action Direct -> route.final and dns.final are direct.
    assert_eq!(live.config["route"]["final"], "direct");
    assert_eq!(live.config["dns"]["final"], "dns-direct");
    assert_eq!(live.config["dns"]["servers"][0]["server"], "8.8.8.8");

    // TUN safety: non-IP block/proxy rules in active layers force empty route_exclude_address.
    let tun_in = live.config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["type"] == "tun")
        .unwrap();
    assert!(
        tun_in.get("route_exclude_address").is_none(),
        "TUN route_exclude_address must stay empty when active layers have process/domain rules"
    );

    // CIDR-only layer override: subtracting block_cidrs & proxy_cidrs from LAN/Valve exclude set.
    let mut cidr_routing = RoutingConfig::default();
    cidr_routing.layers = validate_routing_layers(vec![
        RoutingLayer {
            id: "lan-only".to_string(),
            name: "LAN".to_string(),
            enabled: true,
            priority: 10,
            outbound: LayerOutbound::Default,
            bypass_lan: true,
            valve_sdr_enabled: true,
            proxy_cidrs: vec!["192.168.1.0/24".to_string()],
            block_cidrs: vec!["198.51.100.128/25".to_string()],
            ..RoutingLayer::default()
        },
    ])
    .unwrap();
    let excluded = compute_tun_route_exclude_address(
        &cidr_routing,
        &["198.51.100.0/24".to_string()],
    )
    .unwrap();
    assert!(excluded.contains(&"198.51.100.0/25".to_string()));
    assert!(!excluded.contains(&"198.51.100.128/25".to_string()));
    assert!(!excluded.contains(&"192.168.0.0/16".to_string()));
}

#[test]
fn allow_lan_controls_mixed_inbound_only_while_clash_api_stays_loopback() {
    let candidates = sample_candidates();

    let off = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            allow_lan: false,
            mixed_port: 2080,
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();
    let mixed_off = off.config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "mixed-in")
        .unwrap();
    assert_eq!(mixed_off["listen"], "127.0.0.1");
    assert!(off.config["experimental"]["clash_api"]["external_controller"]
        .as_str()
        .unwrap()
        .starts_with("127.0.0.1:"));

    let on = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            allow_lan: true,
            mixed_port: 2080,
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();
    let mixed_on = on.config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "mixed-in")
        .unwrap();
    assert_eq!(mixed_on["listen"], "0.0.0.0");
    assert!(
        on.config["experimental"]["clash_api"]["external_controller"]
            .as_str()
            .unwrap()
            .starts_with("127.0.0.1:"),
        "Clash API must ALWAYS remain strictly bound to 127.0.0.1 even when allow_lan=true"
    );
}

#[test]
fn windows_autostart_command_formatting_and_memory_registry_sync() {
    let exe = Path::new(r"E:\Apps\Throne SDR\throne-sdr.exe");
    assert_eq!(
        format_autostart_command(exe, false).unwrap(),
        "\"E:\\Apps\\Throne SDR\\throne-sdr.exe\""
    );
    assert_eq!(
        format_autostart_command(exe, true).unwrap(),
        "\"E:\\Apps\\Throne SDR\\throne-sdr.exe\" --minimized"
    );
    assert!(format_autostart_command(Path::new("bad\"path.exe"), false).is_err());

    let backend = MemoryAutostartRegistry::new();
    assert_eq!(backend.read_entry().unwrap(), None);

    sync_windows_autostart(true, false, exe, &backend).unwrap();
    assert_eq!(
        backend.current().as_deref(),
        Some("\"E:\\Apps\\Throne SDR\\throne-sdr.exe\"")
    );

    sync_windows_autostart(true, true, exe, &backend).unwrap();
    assert_eq!(
        backend.current().as_deref(),
        Some("\"E:\\Apps\\Throne SDR\\throne-sdr.exe\" --minimized")
    );

    sync_windows_autostart(false, true, exe, &backend).unwrap();
    assert_eq!(backend.current(), None);
}

#[test]
fn subscription_userinfo_header_parsing_and_privacy() {
    let info = parse_subscription_userinfo(
        "upload=1024; download=2048000; total=107374182400; expire=1767225600; extra=secret-ignored",
    );
    assert_eq!(info.upload_bytes, Some(1024));
    assert_eq!(info.download_bytes, Some(2_048_000));
    assert_eq!(info.total_bytes, Some(107_374_182_400));
    assert_eq!(info.expire_utc.as_deref(), Some("2026-01-01T00:00:00Z"));
    assert!(!info.is_empty());

    let endless = parse_subscription_userinfo("upload=0; download=500; total=0; expire=0");
    assert_eq!(endless.upload_bytes, Some(0));
    assert_eq!(endless.download_bytes, Some(500));
    assert_eq!(endless.total_bytes, Some(0));
    assert_eq!(endless.expire_utc, None);

    let garbage = parse_subscription_userinfo("invalid; expire=-5; upload=abc");
    assert!(garbage.is_empty());
}

#[test]
fn quick_ping_nodes_with_mock_runner_and_placeholder_guard() {
    struct MockQuickPing;
    impl QuickPingRunner for MockQuickPing {
        fn ping(
            &self,
            candidates: &[NodeCandidate],
            _opts: &QuickPingOptions,
        ) -> throne_core::Result<Vec<QuickPingResult>> {
            Ok(candidates
                .iter()
                .enumerate()
                .map(|(idx, c)| QuickPingResult {
                    id: c.id,
                    config_sig: c.config_sig.clone(),
                    alive: idx == 0,
                    latency_ms: if idx == 0 { Some(42.5) } else { None },
                    error: if idx == 0 {
                        None
                    } else {
                        Some("timeout".to_string())
                    },
                })
                .collect())
        }
    }

    // Placeholder-only list is rejected before running probes.
    let placeholders = sample_candidates();
    let err = quick_ping_nodes_with_runner(
        &placeholders,
        &QuickPingOptions::default(),
        &MockQuickPing,
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::NodeSource(_)));

    // Non-placeholder candidates return accurate alive/dead counts and latency.
    let non_placeholder_uri = "trojan://example-pass-alpha@[2001:db8::101]:443?sni=a.example.com#Alpha\ntrojan://example-pass-beta@[2001:db8::102]:8443?sni=b.example.com#Beta";
    let real_cands = parse_proxy_uri_list(non_placeholder_uri, ParseOptions::default()).candidates;
    let report = quick_ping_nodes_with_runner(
        &real_cands,
        &QuickPingOptions::default(),
        &MockQuickPing,
    )
    .unwrap();
    assert_eq!(report.tested_count, 2);
    assert_eq!(report.alive_count, 1);
    assert_eq!(report.dead_count, 1);
    assert_eq!(report.results[0].latency_ms, Some(42.5));
    assert!(report.results[0].alive);
    assert!(!report.results[1].alive);
}

#[test]
fn sec01_allow_lan_adds_private_source_reject_rule_and_keeps_clash_api_loopback() {
    use serde_json::Value;
    use throne_core::LAN_ALLOWED_SOURCE_CIDRS;

    let candidates = sample_candidates();

    let off = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            allow_lan: false,
            mixed_port: 2080,
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();
    let mixed_off = off.config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "mixed-in")
        .unwrap();
    assert_eq!(mixed_off["listen"], "127.0.0.1");
    assert!(off.config["experimental"]["clash_api"]["external_controller"]
        .as_str()
        .unwrap()
        .starts_with("127.0.0.1:"));
    let off_rules = off.config["route"]["rules"].as_array().unwrap();
    assert!(
        !off_rules.iter().any(|r| {
            r.get("type") == Some(&json!("logical"))
                && r.get("action") == Some(&json!("reject"))
        }),
        "allow_lan=false must not emit LAN guard logical reject rule because mixed-in is loopback-only"
    );

    let on = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            tun_enabled: true,
            allow_lan: true,
            mixed_port: 2080,
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();
    let mixed_on = on.config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "mixed-in")
        .unwrap();
    assert_eq!(mixed_on["listen"], "0.0.0.0");
    assert!(on.config["experimental"]["clash_api"]["external_controller"]
        .as_str()
        .unwrap()
        .starts_with("127.0.0.1:"));

    // R2-01 (SEC-01): Exact sing-box 1.14+ logical AND rule structure:
    // inbound == mixed-in AND (NOT source_ip_cidr in LAN_ALLOWED_SOURCE_CIDRS) -> reject.
    let on_rules = on.config["route"]["rules"].as_array().unwrap();
    let guard = &on_rules[0];
    assert_eq!(
        guard,
        &json!({
            "type": "logical",
            "mode": "and",
            "rules": [
                { "inbound": ["mixed-in"] },
                { "source_ip_cidr": LAN_ALLOWED_SOURCE_CIDRS, "invert": true }
            ],
            "action": "reject",
        })
    );

    // Simulate sing-box 1.14 rule evaluation semantics (where `invert` inverts the entire
    // rule object, and `logical` combines child rules via `and`/`or`) to verify traffic behavior.
    fn cidr_contains(cidr: &str, ip: std::net::IpAddr) -> bool {
        let (net_s, prefix_s) = cidr.split_once('/').unwrap();
        let net: std::net::IpAddr = net_s.parse().unwrap();
        let prefix: u32 = prefix_s.parse().unwrap();
        match (net, ip) {
            (std::net::IpAddr::V4(n), std::net::IpAddr::V4(a)) => {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                (u32::from(n) & mask) == (u32::from(a) & mask)
            }
            (std::net::IpAddr::V6(n), std::net::IpAddr::V6(a)) => {
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                (u128::from(n) & mask) == (u128::from(a) & mask)
            }
            _ => false,
        }
    }

    fn eval_sing_box_rule(rule: &Value, inbound: &str, src_ip: std::net::IpAddr) -> bool {
        let base_match = if rule.get("type").and_then(Value::as_str) == Some("logical") {
            let mode = rule.get("mode").and_then(Value::as_str).unwrap_or("and");
            let children = rule
                .get("rules")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if mode == "or" {
                children.iter().any(|c| eval_sing_box_rule(c, inbound, src_ip))
            } else {
                children.iter().all(|c| eval_sing_box_rule(c, inbound, src_ip))
            }
        } else {
            let mut m = true;
            if let Some(inbs) = rule.get("inbound").and_then(Value::as_array) {
                m &= inbs.iter().any(|v| v.as_str() == Some(inbound));
            }
            if let Some(cidrs) = rule.get("source_ip_cidr").and_then(Value::as_array) {
                m &= cidrs
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|c| cidr_contains(c, src_ip));
            }
            m
        };
        if rule.get("invert").and_then(Value::as_bool).unwrap_or(false) {
            !base_match
        } else {
            base_match
        }
    }

    let is_rejected = |inbound: &str, ip: &str| {
        eval_sing_box_rule(guard, inbound, ip.parse().unwrap())
            && guard.get("action").and_then(Value::as_str) == Some("reject")
    };

    assert!(!is_rejected("tun-in", "172.19.0.1"), "tun-in local traffic must pass");
    assert!(!is_rejected("tun-in", "203.0.113.10"), "tun-in public source must pass");
    assert!(!is_rejected("mixed-in", "127.0.0.1"), "mixed-in loopback must pass");
    assert!(!is_rejected("mixed-in", "192.168.1.5"), "mixed-in LAN client must pass");
    assert!(is_rejected("mixed-in", "203.0.113.10"), "mixed-in non-LAN public IP must be rejected");
}

#[test]
fn sec02_live_and_export_resolve_layer_targets_identically_and_fail_on_unresolved() {
    use throne_core::{
        build_candidate_lookup, build_routing_v2_sections, build_sing_box_config_with_groups,
        layer_group_outbound_tag, BenchNodeResult, CustomGroup, DefaultRouteAction, LayerOutbound,
        RoutingLayer, SingBoxPreset, UdpGrade, UdpStats,
    };

    let candidates = sample_candidates();
    assert!(candidates.len() >= 3);
    let node_a = &candidates[0];
    let node_b = &candidates[1];
    let node_c = &candidates[2];
    let lookup = build_candidate_lookup(&candidates);

    let grp = CustomGroup {
        id: "grp-export-parity".to_string(),
        name: "Export Parity Group".to_string(),
        node_sigs: vec![node_b.config_sig.clone(), node_c.config_sig.clone()],
        created_at_utc: "2026-01-01T00:00:00Z".to_string(),
    };

    let mut routing = RoutingConfig::default();
    routing.default_action = DefaultRouteAction::Proxy;
    routing.layers_explicit = true;
    routing.layers = validate_routing_layers(vec![
        RoutingLayer {
            id: "layer-single".to_string(),
            name: "Single Node Layer".to_string(),
            enabled: true,
            priority: 10,
            outbound: LayerOutbound::SingleNode {
                config_sig: node_b.config_sig.clone(),
            },
            proxy_domains: vec!["single.example.com".to_string()],
            ..RoutingLayer::default()
        },
        RoutingLayer {
            id: "layer-group".to_string(),
            name: "Group Layer".to_string(),
            enabled: true,
            priority: 20,
            outbound: LayerOutbound::Group {
                group_id: grp.id.clone(),
            },
            proxy_domain_suffixes: vec!["group.example.com".to_string()],
            ..RoutingLayer::default()
        },
    ])
    .unwrap();

    let live = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            routing: routing.clone(),
            all_groups: vec![grp.clone()],
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();

    let make_bench_entry = |c: &NodeCandidate| BenchNodeResult {
        id: c.id,
        protocol: c.protocol,
        name: c.name.clone(),
        addr: c.addr.clone(),
        port: c.port,
        net: c.net.clone(),
        flow: c.flow.clone(),
        has_obfs: c.has_obfs,
        mport: c.mport.clone(),
        config_sig: c.config_sig.clone(),
        alive: true,
        https_ok: 3,
        https_avg_ms: Some(30.0),
        https_max_ms: Some(35.0),
        exit_country: "DE".to_string(),
        colo: "FRA".to_string(),
        udp: UdpStats {
            ok: 10,
            sent: 10,
            loss_pct: 0.0,
            avg_ms: Some(25.0),
            p95_ms: Some(27.0),
            jitter_ms: Some(1.5),
            error: None,
        },
        udp_grade: UdpGrade::A,
        dl_mbps: Some(80.0),
        dl_sec: Some(1.0),
        discord_score: 90.0,
        general_score: 90.0,
        error: None,
        tested_at_utc: None,
    };
    let top_entries = vec![make_bench_entry(node_a)];

    let tmp = TempDirGuard(unique_temp_dir("sec02-export-parity"));
    for preset in [SingBoxPreset::Gaming, SingBoxPreset::Work] {
        let exported = build_sing_box_config_with_groups(
            preset,
            &top_entries,
            &top_entries,
            &top_entries,
            &lookup,
            &[],
            None,
            &routing,
            &tmp.0,
            &[grp.clone()],
        )
        .unwrap();

        assert_eq!(
            exported["route"]["rules"], live.config["route"]["rules"],
            "Exported {:?} rules must match live rules exactly (no silent fallback to proxy)",
            preset
        );

        let expected_single_tag = format!("{}-{}", node_b.protocol.short_tag_prefix(), node_b.id);
        let expected_grp_tag = layer_group_outbound_tag(&grp.id);
        let rules = exported["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r["domain"] == json!(["single.example.com"]) && r["outbound"] == expected_single_tag
        }));
        assert!(rules.iter().any(|r| {
            r["domain_suffix"] == json!(["group.example.com"])
                && r["outbound"] == expected_grp_tag
        }));

        let out_tags: Vec<&str> = exported["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o.get("tag").and_then(|t| t.as_str()))
            .collect();
        assert!(out_tags.contains(&expected_single_tag.as_str()));
        assert!(out_tags.contains(&expected_grp_tag.as_str()));
    }

    // Unresolved layer target must fail explicitly (no silent fallback to "proxy") in both
    // build_routing_v2_sections and export/live builders.
    assert!(build_routing_v2_sections(&routing, None, &[], None).is_err());
    assert!(build_sing_box_config_with_groups(
        SingBoxPreset::Gaming,
        &top_entries,
        &top_entries,
        &top_entries,
        &lookup,
        &[],
        None,
        &routing,
        &tmp.0,
        &[], // missing group -> must error!
    )
    .is_err());
}

#[test]
fn sec03_explicit_missing_sing_box_path_returns_error_without_fallback() {
    use throne_core::{quick_ping_nodes, resolve_sing_box_exe};

    let tmp = TempDirGuard(unique_temp_dir("sec03-explicit-singbox"));
    let real_dir = tmp.0.join("available");
    fs::create_dir_all(&real_dir).unwrap();
    let existing_exe = real_dir.join(if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    });
    fs::write(&existing_exe, b"fake").unwrap();

    let missing_exe = tmp.0.join("deleted").join(if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    });

    // Valid explicit path succeeds.
    assert_eq!(
        resolve_sing_box_exe(Some(&existing_exe)).unwrap().as_deref(),
        Some(existing_exe.as_path())
    );
    // Deleted/missing explicit path MUST return Err, never Ok(None) or fallback.
    let err = resolve_sing_box_exe(Some(&missing_exe)).unwrap_err();
    assert!(
        err.to_string().contains("not found") || err.to_string().contains("Configured"),
        "unexpected error: {err}"
    );

    // Quick ping with explicit missing sing-box path must fail immediately without PATH fallback.
    let real_cands = parse_proxy_uri_list(
        "trojan://example-pass-alpha@[2001:db8::101]:443?sni=a.example.com#Alpha",
        ParseOptions::default(),
    )
    .candidates;
    let qp_err = quick_ping_nodes(
        &real_cands,
        &QuickPingOptions {
            sing_box_exe: Some(missing_exe),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        qp_err.to_string().contains("not found") || qp_err.to_string().contains("Configured"),
        "unexpected quick ping error: {qp_err}"
    );
}

#[test]
fn sec07_stable_base_dir_is_invariant_across_different_cwds() {
    use throne_core::resolve_stable_base_dir_for_exe;

    let tmp = TempDirGuard(unique_temp_dir("sec07-stable-base"));
    let writable_exe_dir = tmp.0.join("portable-app");
    fs::create_dir_all(&writable_exe_dir).unwrap();
    let fake_exe = writable_exe_dir.join("throne-sdr.exe");
    let local_app = tmp.0.join("localappdata");
    let cwd_sys32 = Path::new(r"C:\Windows\System32");
    let cwd_other = tmp.0.join("other-cwd");

    let base_from_sys32 = resolve_stable_base_dir_for_exe(
        Some(&fake_exe),
        Some(&local_app),
        Some(cwd_sys32),
    );
    let base_from_other = resolve_stable_base_dir_for_exe(
        Some(&fake_exe),
        Some(&local_app),
        Some(&cwd_other),
    );
    assert_eq!(base_from_sys32, writable_exe_dir);
    assert_eq!(base_from_other, writable_exe_dir);

    // Program Files / protected exe dir falls back to %LOCALAPPDATA%\ThroneSdr regardless of CWD.
    #[cfg(windows)]
    {
        let pf_exe = Path::new(r"C:\Program Files\ThroneSdr\throne-sdr.exe");
        let pf_from_sys32 = resolve_stable_base_dir_for_exe(
            Some(pf_exe),
            Some(&local_app),
            Some(cwd_sys32),
        );
        let pf_from_other = resolve_stable_base_dir_for_exe(
            Some(pf_exe),
            Some(&local_app),
            Some(&cwd_other),
        );
        assert_eq!(pf_from_sys32, local_app.join("ThroneSdr"));
        assert_eq!(pf_from_other, local_app.join("ThroneSdr"));
    }
}

#[test]
fn sec08_group_ids_g_dot_a_and_g_underscore_a_produce_distinct_tags() {
    use throne_core::{layer_group_outbound_tag, CustomGroup, LayerOutbound, RoutingLayer};

    let tag_dot = layer_group_outbound_tag("g.a");
    let tag_under = layer_group_outbound_tag("g_a");
    assert_ne!(
        tag_dot, tag_under,
        "g.a and g_a must never collide on the same sing-box outbound tag"
    );

    let candidates = sample_candidates();
    let g_dot = CustomGroup {
        id: "g.a".to_string(),
        name: "Dot Group".to_string(),
        node_sigs: vec![candidates[0].config_sig.clone()],
        created_at_utc: "2026-01-01T00:00:00Z".to_string(),
    };
    let g_under = CustomGroup {
        id: "g_a".to_string(),
        name: "Underscore Group".to_string(),
        node_sigs: vec![candidates[1].config_sig.clone()],
        created_at_utc: "2026-01-01T00:00:00Z".to_string(),
    };

    let mut routing = RoutingConfig::default();
    routing.layers_explicit = true;
    routing.layers = validate_routing_layers(vec![
        RoutingLayer {
            id: "layer-dot".to_string(),
            name: "Dot Layer".to_string(),
            enabled: true,
            priority: 10,
            outbound: LayerOutbound::Group {
                group_id: "g.a".to_string(),
            },
            proxy_domains: vec!["dot.example.com".to_string()],
            ..RoutingLayer::default()
        },
        RoutingLayer {
            id: "layer-under".to_string(),
            name: "Underscore Layer".to_string(),
            enabled: true,
            priority: 20,
            outbound: LayerOutbound::Group {
                group_id: "g_a".to_string(),
            },
            proxy_domains: vec!["under.example.com".to_string()],
            ..RoutingLayer::default()
        },
    ])
    .unwrap();

    let live = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            routing,
            all_groups: vec![g_dot, g_under],
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();

    let outbounds = live.config["outbounds"].as_array().unwrap();
    let tags: Vec<&str> = outbounds
        .iter()
        .filter_map(|o| o.get("tag").and_then(|t| t.as_str()))
        .collect();
    assert!(tags.contains(&tag_dot.as_str()));
    assert!(tags.contains(&tag_under.as_str()));

    let rules = live.config["route"]["rules"].as_array().unwrap();
    assert!(rules
        .iter()
        .any(|r| r["domain"] == json!(["dot.example.com"]) && r["outbound"] == tag_dot));
    assert!(rules
        .iter()
        .any(|r| r["domain"] == json!(["under.example.com"]) && r["outbound"] == tag_under));
}

#[test]
fn sec10_legacy_config_with_valve_sdr_disabled_preserves_direct_processes_and_lan_bypass() {
    let legacy = merge_routing_config(
        &json!({
            "replaceDefaults": true,
            "routingMode": "rule",
            "valveSdrEnabled": false,
            "directProcessNames": ["mycustomgame.exe"]
        }),
        &RoutingOverrides::default(),
    )
    .unwrap();

    assert!(!legacy.layers_explicit);
    assert!(!legacy.valve_sdr_enabled);
    assert_eq!(legacy.direct_process_names, vec!["mycustomgame.exe"]);
    let gaming = legacy
        .layers
        .iter()
        .find(|l| l.id == "gaming-valve-sdr")
        .expect("synthesized gaming layer present");
    assert!(gaming.enabled, "gaming layer must remain enabled to keep LAN bypass & directProcessNames");
    assert!(!gaming.valve_sdr_enabled);
    assert!(gaming.bypass_lan);
    assert_eq!(gaming.direct_process_names, vec!["mycustomgame.exe"]);

    let candidates = sample_candidates();
    let valve_cidrs = vec!["198.51.100.0/24".to_string()];
    let live = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            tun_enabled: true,
            routing: legacy.clone(),
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();
    assert_eq!(live.valve_rule_mode, ValveRuleMode::None);

    let rules = live.config["route"]["rules"].as_array().unwrap();
    assert!(
        rules
            .iter()
            .any(|r| r["ip_is_private"] == json!(true) && r["outbound"] == "direct"),
        "LAN bypass rule must be preserved when valveSdrEnabled=false in legacy config"
    );
    assert!(
        rules
            .iter()
            .any(|r| r["process_name"] == json!(["mycustomgame.exe"]) && r["outbound"] == "direct"),
        "custom directProcessNames must be preserved when valveSdrEnabled=false in legacy config"
    );

    let tun_exclude = compute_tun_route_exclude_address(&legacy, &valve_cidrs).unwrap();
    assert!(tun_exclude.contains(&"192.168.0.0/16".to_string()));
    assert!(!tun_exclude.contains(&"198.51.100.0/24".to_string()));
}

#[test]
fn sec14_job_bound_child_kills_process_tree_and_cleans_orphaned_temp_configs() {
    use throne_core::{benchmark_temp_config_dir, cleanup_orphaned_temp_configs_in};

    // R2-10: Dedicated temp subdirectory under std::env::temp_dir().
    assert_eq!(
        benchmark_temp_config_dir(),
        std::env::temp_dir().join("throne-sdr-tmp")
    );

    let tmp = TempDirGuard(unique_temp_dir("sec14-orphan-cleanup"));
    // Valid exact pattern: <prefix>-<dead_pid>-<24 lowercase hex>.json -> MUST be removed.
    let dead_qping = tmp
        .0
        .join("throne-sdr-qping-99999999-0123456789abcdef01234567.json");
    let dead_bench = tmp
        .0
        .join("throne-sdr-bench-99999999-fedcba9876543210fedcba98.json");
    // Live PID with valid 24-hex suffix -> MUST be preserved.
    let live_qping = tmp.0.join(format!(
        "throne-sdr-qping-{}-0123456789abcdef01234567.json",
        std::process::id()
    ));
    // Foreign files with same prefix & dead PID but non-24-hex suffixes -> MUST NOT be removed!
    let foreign_short = tmp.0.join("throne-sdr-qping-99999999-deadbeef.json");
    let foreign_23 = tmp
        .0
        .join("throne-sdr-bench-99999999-0123456789abcdef0123456.json");
    let foreign_25 = tmp
        .0
        .join("throne-sdr-bench-99999999-0123456789abcdef012345678.json");
    // Use a distinct 24-hex body so Windows NTFS case-insensitivity does not alias `dead_qping`.
    let foreign_upper = tmp
        .0
        .join("throne-sdr-qping-99999999-aaaabbbbccccddddeeeeFFFF.json");
    let foreign_nonhex = tmp
        .0
        .join("throne-sdr-bench-99999999-0123456789abcdef0123456g.json");
    let unrelated = tmp.0.join("other-file.json");
    for p in [
        &dead_qping,
        &dead_bench,
        &live_qping,
        &foreign_short,
        &foreign_23,
        &foreign_25,
        &foreign_upper,
        &foreign_nonhex,
        &unrelated,
    ] {
        fs::write(p, b"{}").unwrap();
    }

    let removed = cleanup_orphaned_temp_configs_in(&tmp.0);
    assert_eq!(removed, 2);
    assert!(!dead_qping.exists());
    assert!(!dead_bench.exists());
    assert!(live_qping.exists(), "must not remove temp config owned by live PID");
    assert!(foreign_short.exists(), "must not remove file with non-24-hex suffix");
    assert!(foreign_23.exists(), "must not remove file with 23-hex suffix");
    assert!(foreign_25.exists(), "must not remove file with 25-hex suffix");
    assert!(foreign_upper.exists(), "must not remove file with uppercase hex suffix");
    assert!(foreign_nonhex.exists(), "must not remove file with non-hex suffix");
    assert!(unrelated.exists(), "must not touch unrelated files");

    #[cfg(windows)]
    {
        use std::process::Command;
        use throne_core::{is_pid_alive, JobBoundChild};

        let marker = tmp.0.join("grandchild-pid.txt");
        let script = format!(
            "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30' -NoNewWindow -PassThru; \
             Set-Content -Path '{}' -Value $p.Id; \
             Start-Sleep -Seconds 30",
            marker.display()
        );
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);

        let (mut child, _out, _err) =
            JobBoundChild::spawn_suspended_in_job(&mut cmd, "sec14-test").unwrap();
        let child_pid = child.pid().expect("child pid");
        child.resume("sec14-test").unwrap();

        // Wait up to 5s for grandchild marker to be written.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut grandchild_pid: Option<u32> = None;
        while std::time::Instant::now() < deadline {
            if let Ok(raw) = fs::read_to_string(&marker) {
                if let Ok(pid) = raw.trim().parse::<u32>() {
                    grandchild_pid = Some(pid);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        // Dropping JobBoundChild must kill both child and grandchild via KILL_ON_JOB_CLOSE / TerminateJobObject.
        drop(child);
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            !is_pid_alive(child_pid),
            "child PID {child_pid} must be terminated when JobBoundChild drops"
        );
        if let Some(gpid) = grandchild_pid {
            assert!(
                !is_pid_alive(gpid),
                "grandchild PID {gpid} must be terminated by Windows Job Object"
            );
        }
    }
}

#[test]
fn sec17_autostart_command_validates_local_path_length_quotes_cyrillic_and_spaces() {
    use throne_core::MAX_AUTOSTART_COMMAND_UTF16_LEN;

    // 1. Reject UNC / network paths.
    assert!(format_autostart_command(Path::new(r"\\server\share\throne-sdr.exe"), false).is_err());
    assert!(format_autostart_command(Path::new("//server/share/throne-sdr.exe"), false).is_err());
    assert!(
        format_autostart_command(Path::new(r"\\?\UNC\server\share\throne-sdr.exe"), false).is_err()
    );

    // 2. Reject relative paths and parent traversal.
    assert!(format_autostart_command(Path::new("throne-sdr.exe"), false).is_err());
    assert!(format_autostart_command(Path::new(r".\throne-sdr.exe"), false).is_err());
    assert!(format_autostart_command(Path::new(r"C:\Apps\..\throne-sdr.exe"), false).is_err());

    // 3. Reject quotes and control chars.
    assert!(format_autostart_command(Path::new(r#"C:\Apps\bad"name.exe"#), false).is_err());
    assert!(format_autostart_command(Path::new("C:\\Apps\\bad\nname.exe"), false).is_err());

    // 4. Accept Cyrillic and spaces on a local absolute path.
    let cyrillic = Path::new(r"E:\Мои программы\Throne SDR\throne-sdr.exe");
    assert_eq!(
        format_autostart_command(cyrillic, false).unwrap(),
        "\"E:\\Мои программы\\Throne SDR\\throne-sdr.exe\""
    );
    assert_eq!(
        format_autostart_command(cyrillic, true).unwrap(),
        "\"E:\\Мои программы\\Throne SDR\\throne-sdr.exe\" --minimized"
    );

    // 5. Enforce UTF-16 length <= 260 (exact boundary 260 passes, 261 fails).
    let prefix = r"E:\";
    let suffix = r"\throne-sdr.exe";
    // With surrounding quotes only (start_minimized=false): total = 2 + prefix + filler + suffix
    let exact_filler_len = MAX_AUTOSTART_COMMAND_UTF16_LEN - 2 - prefix.len() - suffix.len();
    let exact_260 = format!("{prefix}{}{suffix}", "a".repeat(exact_filler_len));
    let ok_cmd = format_autostart_command(Path::new(&exact_260), false).unwrap();
    assert_eq!(ok_cmd.encode_utf16().count(), MAX_AUTOSTART_COMMAND_UTF16_LEN);
    // Same path with --minimized pushes over 260 -> rejected.
    assert!(format_autostart_command(Path::new(&exact_260), true).is_err());
    // 261 UTF-16 code units without --minimized -> rejected.
    let over_260 = format!("{prefix}{}{suffix}", "a".repeat(exact_filler_len + 1));
    assert!(format_autostart_command(Path::new(&over_260), false).is_err());

    // 6. On Windows, reject a reparse point / junction in an existing ancestor directory.
    #[cfg(windows)]
    {
        let tmp = TempDirGuard(unique_temp_dir("sec17-reparse"));
        let real_dir = tmp.0.join("real");
        let junc_dir = tmp.0.join("junc");
        fs::create_dir_all(&real_dir).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junc_dir)
            .arg(&real_dir)
            .status()
            .unwrap();
        assert!(status.success());
        let via_junction = junc_dir.join("throne-sdr.exe");
        assert!(
            format_autostart_command(&via_junction, false).is_err(),
            "autostart path traversing a Windows junction/reparse point must be rejected"
        );
    }
}

#[test]
fn r2_02_group_unconvertible_candidate_does_not_reserve_tag_for_single_node_layer() {
    use throne_core::{
        build_candidate_lookup, build_sing_box_config_with_groups, resolve_layer_outbounds,
        verify_route_rule_outbounds_exist, CustomGroup, DefaultRouteAction, LayerOutbound,
        ProxyProtocol, RawBean, RawProfile, RoutingLayer, SingBoxPreset, VlessStream,
    };

    let mut candidates = sample_candidates();
    let valid_cand = candidates[0].clone();
    // Synthetic unconvertible candidate (unsupported VMess transport "kcp" -> to_sing_box_outbound == None).
    let bad_cand = NodeCandidate {
        id: 999,
        protocol: ProxyProtocol::Vmess,
        name: "Unconvertible-KCP".to_string(),
        addr: "203.0.113.199".to_string(),
        port: 443,
        net: "kcp".to_string(),
        flow: String::new(),
        has_obfs: false,
        mport: String::new(),
        config_sig: "badcand00000000000000999".to_string(),
        raw: RawProfile {
            id: 999,
            kind: "vmess".to_string(),
            bean: RawBean {
                kind: "vmess".to_string(),
                name: "Unconvertible-KCP".to_string(),
                addr: "203.0.113.199".to_string(),
                port: 443,
                pass: "00000000-0000-0000-0000-000000000000".to_string(),
                stream: VlessStream {
                    net: "kcp".to_string(),
                    ..VlessStream::default()
                },
                ..RawBean::default()
            },
        },
    };
    candidates.push(bad_cand.clone());
    let lookup = build_candidate_lookup(&candidates);

    let grp = CustomGroup {
        id: "grp-mixed-valid-bad".to_string(),
        name: "Mixed Group".to_string(),
        node_sigs: vec![valid_cand.config_sig.clone(), bad_cand.config_sig.clone()],
        created_at_utc: "2026-01-01T00:00:00Z".to_string(),
    };

    // Group layer alone must succeed using only valid_cand AND must NOT reserve bad_cand's tag.
    let mut routing_grp_only = RoutingConfig::default();
    routing_grp_only.layers_explicit = true;
    routing_grp_only.layers = validate_routing_layers(vec![RoutingLayer {
        id: "layer-grp".to_string(),
        name: "Group Layer".to_string(),
        enabled: true,
        priority: 10,
        outbound: LayerOutbound::Group {
            group_id: grp.id.clone(),
        },
        proxy_domains: vec!["grp.example.com".to_string()],
        ..RoutingLayer::default()
    }])
    .unwrap();

    let mut existing = std::collections::HashSet::new();
    let bad_tag = format!("{}-{}", bad_cand.protocol.short_tag_prefix(), bad_cand.id);
    let resolved_grp = resolve_layer_outbounds(
        &routing_grp_only,
        &lookup,
        std::slice::from_ref(&grp),
        None,
        &mut existing,
    )
    .unwrap();
    assert!(
        !existing.contains(&bad_tag),
        "failed to_sing_box_outbound in Group must NOT reserve tag {bad_tag} in existing_outbound_tags"
    );
    assert!(resolved_grp.layer_outbound_tags.contains_key("layer-grp"));

    // Now add a second SingleNode layer referencing bad_cand -> MUST fail explicitly in both
    // live and export builders instead of emitting a dangling outbound tag.
    let mut routing_both = RoutingConfig::default();
    routing_both.default_action = DefaultRouteAction::Proxy;
    routing_both.layers_explicit = true;
    routing_both.layers = validate_routing_layers(vec![
        RoutingLayer {
            id: "layer-grp".to_string(),
            name: "Group Layer".to_string(),
            enabled: true,
            priority: 10,
            outbound: LayerOutbound::Group {
                group_id: grp.id.clone(),
            },
            proxy_domains: vec!["grp.example.com".to_string()],
            ..RoutingLayer::default()
        },
        RoutingLayer {
            id: "layer-single-bad".to_string(),
            name: "Single Bad Layer".to_string(),
            enabled: true,
            priority: 20,
            outbound: LayerOutbound::SingleNode {
                config_sig: bad_cand.config_sig.clone(),
            },
            proxy_domains: vec!["single-bad.example.com".to_string()],
            ..RoutingLayer::default()
        },
    ])
    .unwrap();

    assert!(
        build_live_sing_box_config(
            &LiveConfigOptions {
                profile: LiveProfile::Gaming,
                routing: routing_both.clone(),
                all_groups: vec![grp.clone()],
                ..Default::default()
            },
            &candidates,
            None,
        )
        .is_err(),
        "live config must fail when SingleNode layer targets an unconvertible candidate also in a Group"
    );

    let top_entries = vec![make_bench_result(&valid_cand, 80.0, 90.0, 90.0, true)];
    let tmp = TempDirGuard(unique_temp_dir("r2-02-export"));
    assert!(
        build_sing_box_config_with_groups(
            SingBoxPreset::Gaming,
            &top_entries,
            &top_entries,
            &top_entries,
            &lookup,
            &[],
            None,
            &routing_both,
            &tmp.0,
            &[grp],
        )
        .is_err(),
        "export config must fail when SingleNode layer targets an unconvertible candidate also in a Group"
    );

    // Direct verification helper rejects dangling outbound tags in route.rules.
    let mut bad_route = serde_json::Map::new();
    bad_route.insert(
        "rules".to_string(),
        json!([{ "domain": ["x.example.com"], "outbound": "missing-tag" }]),
    );
    bad_route.insert("final".to_string(), json!("proxy"));
    assert!(verify_route_rule_outbounds_exist(
        &bad_route,
        &[json!({ "type": "direct", "tag": "direct" }), json!({ "type": "selector", "tag": "proxy" })],
    )
    .is_err());
}

#[test]
fn r2_03_export_and_env_sing_box_reject_invalid_path_without_skipping() {
    use std::sync::Mutex;
    use throne_core::{generate_all_configs, resolve_sing_box_exe, GenerateConfigsOptions};

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    struct EnvRestore(Option<std::ffi::OsString>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => std::env::set_var("THRONE_SDR_SINGBOX", v),
                None => std::env::remove_var("THRONE_SDR_SINGBOX"),
            }
        }
    }
    let _restore = EnvRestore(std::env::var_os("THRONE_SDR_SINGBOX"));

    let tmp = TempDirGuard(unique_temp_dir("r2-03-export-singbox"));
    let nodes_file = tmp.0.join("nodes.txt");
    let uri = "hysteria2://REPLACE_ME_PASS@198.51.100.10:443/?sni=example.com#Node-1\n";
    fs::write(&nodes_file, uri).unwrap();
    let cands = parse_proxy_uri_list(uri, ParseOptions::default()).candidates;
    let bench_node = make_bench_result(&cands[0], 80.0, 120.0, 150.0, true);
    let report = BenchmarkReport {
        benchmarked_at_utc: "2026-06-01T00:00:00Z".to_string(),
        mode: BenchmarkMode::Full,
        duration_sec: 1.0,
        physical_interface: PhysicalInterface {
            interface_name: "Ethernet".to_string(),
            ipv4: "192.0.2.10".to_string(),
        },
        bypass_check: BypassCheck {
            ok: true,
            ms: Some(20),
            exit_country: "DE".to_string(),
            colo: "FRA".to_string(),
            error: None,
        },
        direct_dns: "1.1.1.1".to_string(),
        source: BenchmarkSource {
            kind: "uri-file".to_string(),
            label: "nodes.txt".to_string(),
        },
        total_read: 1,
        skipped_unsupported: 0,
        skipped_breakdown: SkippedBreakdown::default(),
        candidates_tested: 1,
        tested_count: 1,
        alive_count: 1,
        dead_count: 0,
        failure_summary: BTreeMap::new(),
        discord_fallback: false,
        discord_fallback_reason: None,
        top_discord_nodes: vec![bench_node.clone()],
        top_general_vless_nodes: Vec::new(),
        top_general_all_nodes: vec![bench_node.clone()],
        alive_nodes: vec![bench_node.clone()],
        all_results: vec![bench_node],
    };
    fs::write(
        tmp.0.join("benchmark-latest.json"),
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .unwrap();

    // 1. Explicit invalid/missing sing_box_exe during export must error (NOT SKIPPED).
    std::env::remove_var("THRONE_SDR_SINGBOX");
    let missing_sb = tmp.0.join("missing").join(if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    });
    let err_explicit = generate_all_configs(&GenerateConfigsOptions {
        input: Some(nodes_file.clone()),
        out_dir: Some(tmp.0.clone()),
        sing_box_exe: Some(missing_sb.clone()),
        ..Default::default()
    })
    .unwrap_err();
    assert!(
        err_explicit.to_string().contains("Invalid sing-box")
            || err_explicit.to_string().contains("not found"),
        "unexpected error for explicit missing sing-box: {err_explicit}"
    );

    // 2. Invalid THRONE_SDR_SINGBOX env var must fail in resolve_sing_box_exe(None) AND in export
    //    (never suppressed into None -> SKIPPED).
    std::env::set_var("THRONE_SDR_SINGBOX", &missing_sb);
    assert!(
        resolve_sing_box_exe(None).is_err(),
        "resolve_sing_box_exe(None) must reject invalid THRONE_SDR_SINGBOX"
    );
    let err_env = generate_all_configs(&GenerateConfigsOptions {
        input: Some(nodes_file),
        out_dir: Some(tmp.0.clone()),
        sing_box_exe: None,
        ..Default::default()
    })
    .unwrap_err();
    assert!(
        err_env.to_string().contains("Invalid sing-box")
            || err_env.to_string().contains("not found"),
        "unexpected error for invalid THRONE_SDR_SINGBOX during export: {err_env}"
    );
}

#[test]
fn r2_05_layer_group_outbound_tag_is_bijective_for_similar_and_long_ids() {
    use throne_core::layer_group_outbound_tag;

    let long_prefix = "g".repeat(120);
    let long_a = format!("{long_prefix}-a");
    let long_b = format!("{long_prefix}-b");
    let ids = vec![
        "g.a".to_string(),
        "g_a".to_string(),
        "g-a".to_string(),
        "g a".to_string(),
        "g/a".to_string(),
        "группа-1".to_string(),
        "группа-2".to_string(),
        long_a,
        long_b,
    ];

    let mut seen_tags = std::collections::HashSet::new();
    for id in &ids {
        let tag = layer_group_outbound_tag(id);
        assert!(
            tag.starts_with("layer-grp-"),
            "tag {tag} must start with layer-grp-"
        );
        assert!(
            seen_tags.insert(tag.clone()),
            "duplicate tag {tag} produced for distinct group ID {id:?}"
        );
        // Verify full bijectivity: hex-decoding payload after prefix recovers exact UTF-8 ID.
        let encoded = &tag["layer-grp-".len()..];
        let decoded = hex::decode(encoded).expect("valid hex payload");
        assert_eq!(String::from_utf8(decoded).unwrap(), *id);
    }
}

#[test]
fn r2_07_explicit_v3_empty_or_disabled_layers_respect_default_action_and_preserve_legacy() {
    use throne_core::{DefaultRouteAction, RoutingLayer, RoutingMode};

    let candidates = sample_candidates();

    // 1. Explicit v3 config with layers: [] and defaultAction: "direct" MUST use v3 branch
    //    (route.final == "direct", dns.final == "dns-direct"), NOT legacy routingMode == "rule" -> "proxy"!
    let v3_empty = merge_routing_config(
        &json!({
            "routingMode": "rule",
            "defaultAction": "direct",
            "layers": []
        }),
        &RoutingOverrides::default(),
    )
    .unwrap();
    assert!(v3_empty.layers_explicit);
    assert!(v3_empty.layers.is_empty());
    let live_empty = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            routing: v3_empty,
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();
    assert_eq!(live_empty.config["route"]["final"], "direct");
    assert_eq!(live_empty.config["dns"]["final"], "dns-direct");

    // 2. Explicit v3 config with all layers disabled and defaultAction: "direct" -> final "direct".
    let mut v3_disabled = RoutingConfig::default();
    v3_disabled.routing_mode = RoutingMode::Rule;
    v3_disabled.default_action = DefaultRouteAction::Direct;
    v3_disabled.layers_explicit = true;
    v3_disabled.layers = validate_routing_layers(vec![RoutingLayer {
        id: "disabled-layer".to_string(),
        name: "Disabled Layer".to_string(),
        enabled: false,
        priority: 10,
        proxy_domains: vec!["ignored.example.com".to_string()],
        ..RoutingLayer::default()
    }])
    .unwrap();
    let live_disabled = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            routing: v3_disabled,
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();
    assert_eq!(live_disabled.config["route"]["final"], "direct");
    assert_eq!(live_disabled.config["dns"]["final"], "dns-direct");

    // 3. Legacy config WITHOUT `layers` field keeps legacy routingMode behavior (`rule` -> `proxy`).
    let legacy = merge_routing_config(
        &json!({
            "routingMode": "rule"
        }),
        &RoutingOverrides::default(),
    )
    .unwrap();
    assert!(!legacy.layers_explicit);
    let live_legacy = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            routing: legacy,
            ..Default::default()
        },
        &candidates,
        None,
    )
    .unwrap();
    assert_eq!(live_legacy.config["route"]["final"], "proxy");
    assert_eq!(live_legacy.config["dns"]["final"], "dns-remote");
}

#[test]
fn r2_13_autostart_rejects_drive_remote_unknown_and_no_root_dir() {
    use throne_core::{
        format_autostart_command_with_drive_type, WIN32_DRIVE_FIXED, WIN32_DRIVE_NO_ROOT_DIR,
        WIN32_DRIVE_REMOTE, WIN32_DRIVE_UNKNOWN,
    };

    #[cfg(windows)]
    {
        let mapped_net = Path::new(r"Z:\Shared\throne-sdr.exe");
        let verbatim_net = Path::new(r"\\?\Z:\Shared\throne-sdr.exe");
        let mut observed_roots = Vec::new();
        let err_remote = format_autostart_command_with_drive_type(mapped_net, false, |root| {
            observed_roots.push(root.to_string());
            WIN32_DRIVE_REMOTE
        })
        .unwrap_err();
        assert_eq!(observed_roots, vec!["Z:\\"]);
        assert!(
            err_remote.to_string().contains("remote") || err_remote.to_string().contains("drive"),
            "unexpected DRIVE_REMOTE error: {err_remote}"
        );

        assert!(
            format_autostart_command_with_drive_type(verbatim_net, true, |_| WIN32_DRIVE_REMOTE)
                .is_err(),
            "verbatim mapped network drive must be rejected"
        );
        assert!(
            format_autostart_command_with_drive_type(mapped_net, false, |_| WIN32_DRIVE_UNKNOWN)
                .is_err(),
            "DRIVE_UNKNOWN (0) must be rejected"
        );
        assert!(
            format_autostart_command_with_drive_type(
                mapped_net,
                false,
                |_| WIN32_DRIVE_NO_ROOT_DIR
            )
            .is_err(),
            "DRIVE_NO_ROOT_DIR (1) must be rejected"
        );

        let local_fixed = Path::new(r"C:\Apps\throne-sdr.exe");
        let ok = format_autostart_command_with_drive_type(local_fixed, true, |root| {
            assert_eq!(root, "C:\\");
            WIN32_DRIVE_FIXED
        })
        .unwrap();
        assert_eq!(ok, "\"C:\\Apps\\throne-sdr.exe\" --minimized");
    }
}

#[test]
fn v4_tun_interface_conflict_hint_appended_on_startup_failure() {
    use throne_core::{is_tun_interface_conflict, TUN_CONFLICT_HINT};

    assert!(is_tun_interface_conflict(&[
        "FATAL[0000] start service: start inbound/tun[tun-in]: configure tun interface: Cannot create a file when that file already exists.".to_string(),
    ]));
    assert!(is_tun_interface_conflict(&[
        "ERROR configure tun interface: interface already exists".to_string(),
    ]));
    assert!(!is_tun_interface_conflict(&[
        "FATAL[0000] listen tcp 127.0.0.1:9090: bind: address already in use".to_string(),
    ]));

    let tmp = TempDirGuard(unique_temp_dir("v4-tun-conflict"));
    let launcher = Arc::new(MockProcessLauncher::crashing(
        1,
        "FATAL[0000] start service: start inbound/tun[tun-in]: configure tun interface: Cannot create a file when that file already exists.\n",
    ));
    let proxy = SystemProxyManager::with_backend(Arc::new(MemoryProxyRegistry::default()));
    let controller = VpnController::with_dependencies(
        launcher,
        proxy,
        Arc::new(|| true),
        Duration::from_millis(40),
        Duration::from_millis(50),
    );

    let live_cfg = make_live_config_with_clash(0, String::new(), true);
    assert!(
        live_cfg.active_node_config_sig.is_some(),
        "live_config must carry primary active_node_config_sig"
    );
    let err = controller
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: live_cfg,
            tun_enabled: true,
            system_proxy_enabled: false,
            proxy_backup_path: None,
        })
        .unwrap_err();

    let err_str = err.to_string();
    assert!(
        err_str.contains(TUN_CONFLICT_HINT),
        "expected TUN conflict hint in error, got: {err_str}"
    );
    let snap = controller.snapshot();
    assert!(
        snap.last_error
            .as_deref()
            .is_some_and(|m| m.contains(TUN_CONFLICT_HINT)),
        "snapshot.last_error must include TUN conflict hint: {:?}",
        snap.last_error
    );
    assert_eq!(
        snap.active_node_config_sig, None,
        "active_node_config_sig must be cleared on connect failure"
    );
}

#[test]
fn v4_active_node_config_sig_lifecycle_and_legacy_deserialization() {
    let tmp = TempDirGuard(unique_temp_dir("v4-active-sig"));
    let cands = sample_candidates();
    let target_sig = cands[1].config_sig.clone();

    let single_cfg = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::SingleNode {
                config_sig: target_sig.clone(),
            },
            tun_enabled: false,
            mixed_port: 2080,
            ..Default::default()
        },
        &cands,
        None,
    )
    .unwrap();
    assert_eq!(
        single_cfg.active_node_config_sig.as_deref(),
        Some(target_sig.as_str())
    );

    let launcher = Arc::new(MockProcessLauncher::staying_alive("INFO started\n", ""));
    let proxy = SystemProxyManager::with_backend(Arc::new(MemoryProxyRegistry::default()));
    let controller = VpnController::with_dependencies(
        launcher,
        proxy,
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(50),
    );
    assert_eq!(controller.snapshot().active_node_config_sig, None);

    let connected = controller
        .connect(VpnConnectRequest {
            sing_box_exe: tmp.0.join("sing-box.exe"),
            out_dir: tmp.0.clone(),
            live_config: single_cfg,
            tun_enabled: false,
            system_proxy_enabled: false,
            proxy_backup_path: None,
        })
        .unwrap();
    assert_eq!(connected.state, VpnState::Connected);
    assert_eq!(
        connected.active_node_config_sig.as_deref(),
        Some(target_sig.as_str())
    );
    let snap_json = serde_json::to_value(&connected).unwrap();
    assert_eq!(snap_json["activeNodeConfigSig"], target_sig);

    let disconnected = controller.disconnect().unwrap();
    assert_eq!(disconnected.state, VpnState::Disconnected);
    assert_eq!(disconnected.active_node_config_sig, None);

    // Legacy snapshot JSON missing `activeNodeConfigSig` must deserialize cleanly.
    let mut legacy_json = snap_json;
    legacy_json
        .as_object_mut()
        .unwrap()
        .remove("activeNodeConfigSig");
    let parsed_legacy: throne_core::VpnRuntimeSnapshot =
        serde_json::from_value(legacy_json).unwrap();
    assert_eq!(parsed_legacy.active_node_config_sig, None);
}

#[test]
fn v4_subscription_body_preserves_multi_relay_nodes_on_shared_endpoint() {
    let proto = "vless";
    let uuid_a = format!("{}-{}-{}-{}-{}", "11111111", "1111", "4111", "8111", "111111111111");
    let uuid_b = format!("{}-{}-{}-{}-{}", "22222222", "2222", "4222", "8222", "222222222222");
    let body = format!(
        "{proto}://{uuid_a}@198.51.100.77:443?encryption=none&security=tls&sni=relay.example.com#Relay-FI\n\
         {proto}://{uuid_b}@198.51.100.77:443?encryption=none&security=tls&sni=relay.example.com#Relay-DE\n\
         {proto}://{uuid_a}@198.51.100.77:443?encryption=none&security=tls&sni=relay.example.com#Relay-FI-Dup\n"
    );
    let parsed = parse_subscription_body_bounded(body.as_bytes(), MAX_SUBSCRIPTION_BYTES).unwrap();
    assert_eq!(
        parsed.candidates.len(),
        2,
        "shared endpoint with distinct credentials must be preserved while exact config_sig dupes are removed"
    );
    assert_eq!(parsed.candidates[0].name, "Relay-FI");
    assert_eq!(parsed.candidates[1].name, "Relay-DE");
}

#[test]
fn v4_tailscale_bypass_in_proxy_override_tun_exclude_and_unpinned_direct_local() {
    // 1. WinINET System Proxy bypass excludes Tailscale CGNAT 100.64.0.0/10 and *.ts.net
    assert!(DEFAULT_PROXY_OVERRIDE.contains("100.64.*;"));
    assert!(DEFAULT_PROXY_OVERRIDE.contains("100.122.*;"));
    assert!(DEFAULT_PROXY_OVERRIDE.contains("100.127.*;"));
    assert!(DEFAULT_PROXY_OVERRIDE.contains("*.ts.net;"));
    assert!(!DEFAULT_PROXY_OVERRIDE.contains("100.63.*;"));
    assert!(!DEFAULT_PROXY_OVERRIDE.contains("100.128.*;"));
    assert!(DEFAULT_PROXY_OVERRIDE.len() < 1024);

    // 2. Live sing-box config with physical NIC excludes 100.64.0.0/10 in TUN and routes
    // Tailscale CIDRs via unpinned `direct-local` (no `bind_interface`)
    let cands = sample_candidates();
    let opts = LiveConfigOptions {
        profile: LiveProfile::Gaming,
        tun_enabled: true,
        default_interface: Some("Ethernet".to_string()),
        ..Default::default()
    };
    let generated = build_live_sing_box_config(&opts, &cands, None).unwrap();

    let tun = generated.config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["type"] == "tun")
        .unwrap();
    let excludes: Vec<&str> = tun["route_exclude_address"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        excludes.contains(&"100.64.0.0/10"),
        "TUN route_exclude_address must exclude Tailscale CGNAT 100.64.0.0/10, got {excludes:?}"
    );
    assert!(
        excludes.contains(&"fd7a:115c:a1e0::/48"),
        "TUN route_exclude_address must exclude Tailscale ULA IPv6 fd7a:115c:a1e0::/48, got {excludes:?}"
    );

    let outbounds = generated.config["outbounds"].as_array().unwrap();
    let direct = outbounds.iter().find(|o| o["tag"] == "direct").unwrap();
    assert_eq!(direct["bind_interface"], "Ethernet");
    let direct_local = outbounds.iter().find(|o| o["tag"] == "direct-local").unwrap();
    assert_eq!(direct_local["type"], "direct");
    assert!(
        direct_local.get("bind_interface").is_none(),
        "direct-local must NOT pin bind_interface to Ethernet"
    );

    let rules = generated.config["route"]["rules"].as_array().unwrap();
    let ts_rule = rules
        .iter()
        .find(|r| r.get("outbound").and_then(|v| v.as_str()) == Some("direct-local"))
        .expect("expected direct-local route rule for Tailscale CIDRs");
    let cidrs: Vec<&str> = ts_rule["ip_cidr"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(cidrs.contains(&"100.64.0.0/10"));
    assert!(cidrs.contains(&"fd7a:115c:a1e0::/48"));
}

#[test]
fn default_direct_dns_uses_ip_doh_and_urltest_keeps_live_connections_and_caps_pool() {
    // 1. Default directDns must use IP-based DoH so ISP/router UDP:53 blocks on default_interface
    //    cannot break `direct` processes (Steam, etc.).
    let def = RoutingConfig::default();
    assert_eq!(def.direct_dns_server, "1.1.1.1");
    assert_eq!(def.direct_dns_sing_box["type"], "https");
    assert_eq!(def.direct_dns_sing_box["server"], "1.1.1.1");
    assert_eq!(def.direct_dns_sing_box["server_port"], 443);
    assert_eq!(def.direct_dns_sing_box["path"], "/dns-query");

    // 2. Build >25 unbenchmarked VLESS candidates (some RU/relay first, non-RU after) and verify
    //    urltest does not interrupt existing connections, caps pool to MAX_UNBENCHMARKED_URLTEST_NODES,
    //    and prioritizes non-RU nodes ahead of RU/relay nodes.
    let scheme = "vless";
    let mut lines = Vec::new();
    for i in 1..=5u32 {
        lines.push(format!(
            "{scheme}://00000000-0000-0000-0000-0000000000{:02}@198.51.100.{i}:443?encryption=none&security=tls&sni=example.com#RU-Relay-{i}",
            i
        ));
    }
    for i in 6..=30u32 {
        lines.push(format!(
            "{scheme}://00000000-0000-0000-0000-0000000000{:02}@203.0.113.{i}:443?encryption=none&security=tls&sni=example.com#DE-Fast-{i}",
            i
        ));
    }
    let parsed = parse_proxy_uri_list(&lines.join("\n"), ParseOptions::default());
    assert_eq!(parsed.candidates.len(), 30);

    let generated = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Work,
            tun_enabled: true,
            ..Default::default()
        },
        &parsed.candidates,
        None,
    )
    .unwrap();

    let outbounds = generated.config["outbounds"].as_array().unwrap();
    let selector = outbounds.iter().find(|o| o["tag"] == "proxy").unwrap();
    assert_eq!(selector["interrupt_exist_connections"], true);
    // Manual selector retains all 30 nodes + proxy-auto + discord-auto.
    assert_eq!(selector["outbounds"].as_array().unwrap().len(), 32);

    let proxy_auto = outbounds.iter().find(|o| o["tag"] == "proxy-auto").unwrap();
    assert_eq!(proxy_auto["type"], "urltest");
    assert_eq!(proxy_auto["interrupt_exist_connections"], false);
    assert_eq!(proxy_auto["interval"], "5m");
    assert_eq!(proxy_auto["tolerance"], 100);
    let pa_members: Vec<&str> = proxy_auto["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(pa_members.len(), throne_core::MAX_UNBENCHMARKED_URLTEST_NODES);
    // None of the 5 RU-Relay nodes (ids 1..=5) should precede the 25 DE-Fast nodes in the 20-node cap.
    for ru_id in 1..=5 {
        let ru_tag = format!("vless-{ru_id}");
        assert!(
            !pa_members.contains(&ru_tag.as_str()),
            "RU/relay node {ru_tag} should be ranked after non-RU nodes in {pa_members:?}"
        );
    }

    let discord_auto = outbounds.iter().find(|o| o["tag"] == "discord-auto").unwrap();
    assert_eq!(discord_auto["type"], "urltest");
    assert_eq!(discord_auto["interrupt_exist_connections"], false);
    assert_eq!(discord_auto["tolerance"], 80);
}

#[test]
fn vpn_controller_persists_redacted_logs_to_vpn_log_file() {
    let tmp = TempDirGuard(unique_temp_dir("vpn-log-persist"));
    let fake_exe = tmp.0.join("sing-box.exe");
    fs::write(&fake_exe, b"fake").unwrap();

    let cands = sample_candidates();
    let live_config = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            tun_enabled: false,
            out_dir: Some(tmp.0.clone()),
            ..Default::default()
        },
        &cands,
        None,
    )
    .unwrap();

    let secret_uuid = ["12345678", "1234", "1234", "1234", "123456789abc"].join("-");
    let sample_stderr = format!(
        "ERROR[0001] dial {}://{secret_uuid}@203.0.113.99:443 failed\n",
        "vless"
    );
    let launcher = Arc::new(MockProcessLauncher::staying_alive(
        "INFO[0000] sing-box started\n",
        &sample_stderr,
    ));
    let reg = Arc::new(MemoryProxyRegistry::default());
    let controller = VpnController::with_dependencies(
        launcher,
        SystemProxyManager::with_backend(reg),
        Arc::new(|| true),
        Duration::from_millis(60),
        Duration::from_millis(50),
    );

    controller
        .connect(VpnConnectRequest {
            sing_box_exe: fake_exe,
            out_dir: tmp.0.clone(),
            live_config,
            tun_enabled: false,
            system_proxy_enabled: false,
            proxy_backup_path: Some(tmp.0.join("proxy-backup.json")),
        })
        .unwrap();
    controller.disconnect().unwrap();

    let log_path = tmp.0.join(throne_core::VPN_LOG_FILE);
    assert!(log_path.is_file(), "expected persistent vpn.log to be written");
    let content = fs::read_to_string(&log_path).unwrap();
    assert!(content.contains("Starting sing-box"), "log content: {content}");
    assert!(content.contains("sing-box started"), "log content: {content}");
    assert!(content.contains("VPN disconnected."), "log content: {content}");
    assert!(
        !content.contains(&secret_uuid),
        "UUID secret must be redacted in vpn.log: {content}"
    );
    assert!(
        !content.contains("203.0.113.99"),
        "remote IP must be redacted in vpn.log: {content}"
    );
}
