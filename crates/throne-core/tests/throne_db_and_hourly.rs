use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use rusqlite::{Connection, OpenFlags};
use serde_json::json;
use throne_core::{
    acquire_lock, append_bounded_log, build_candidate_lookup, compute_udp_stats,
    create_consistent_db_snapshot, diff_hourly_state, format_hourly_log_line,
    merge_routing_config, parse_proxy_uri_list, populate_throne_database, read_hourly_state,
    release_lock, run_hourly_check_with_deps, should_refresh_valve_sdr, BenchNodeResult,
    BenchmarkMode, BenchmarkOptions, BenchmarkReport, BypassCheck, ConfigValidationChecks,
    GenerateConfigsOptions, GeneratedConfigsSummary, HourlyCheckOptions, HourlyDeps,
    HourlyRunStatus, InstallThroneOptions, ParseOptions, PhysicalInterface, PopulateDbOptions,
    ProxyProtocol, RoutingConfig, RoutingOverrides, SkippedBreakdown, ThroneDbSummary, UdpGrade,
    ValveSdrUpdateResult, HOURLY_LAST_RUN_FILE, HOURLY_LOG_FILE, HOURLY_STATE_FILE,
};

fn create_wal_throne_db(db_path: &Path) {
    let conn = Connection::open(db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         CREATE TABLE groups (
             id INTEGER PRIMARY KEY,
             name TEXT NOT NULL DEFAULT '',
             profiles_json TEXT NOT NULL DEFAULT '[]',
             route_id INTEGER NOT NULL DEFAULT -1,
             updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
         );
         CREATE TABLE groups_order (
             group_id INTEGER NOT NULL PRIMARY KEY,
             display_order INTEGER NOT NULL
         );
         CREATE TABLE profiles (
             id INTEGER PRIMARY KEY,
             type TEXT NOT NULL,
             name TEXT,
             gid INTEGER NOT NULL DEFAULT 0,
             latency INTEGER NOT NULL DEFAULT 0,
             latency_at INTEGER NOT NULL DEFAULT 0,
             dl_speed TEXT,
             ul_speed TEXT,
             test_country TEXT,
             ip_out TEXT,
             outbound_json TEXT NOT NULL,
             traffic_dl INTEGER NOT NULL DEFAULT 0,
             traffic_up INTEGER NOT NULL DEFAULT 0,
             endpoint_json TEXT NOT NULL DEFAULT '{}',
             service_checks TEXT NOT NULL DEFAULT '',
             updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
             FOREIGN KEY(gid) REFERENCES groups(id) ON DELETE CASCADE
         );
         CREATE TABLE route_profiles (
             id INTEGER PRIMARY KEY,
             name TEXT NOT NULL DEFAULT '',
             default_outbound_id INTEGER NOT NULL DEFAULT -1,
             is_raw INTEGER NOT NULL DEFAULT 0,
             raw_route TEXT NOT NULL DEFAULT '',
             prevent_modifications INTEGER NOT NULL DEFAULT 0,
             is_remote INTEGER NOT NULL DEFAULT 0,
             remote_url TEXT NOT NULL DEFAULT '',
             auto_update INTEGER NOT NULL DEFAULT 0,
             remote_last_update INTEGER NOT NULL DEFAULT 0,
             endpoint_profile_ids TEXT NOT NULL DEFAULT '[]',
             inner_hop_endpoint_ids TEXT NOT NULL DEFAULT '[]',
             dns_json TEXT NOT NULL DEFAULT '',
             custom_dns INTEGER NOT NULL DEFAULT 0,
             source_gid INTEGER NOT NULL DEFAULT -1,
             remote_rules TEXT,
             display_order INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE route_rules (
             route_profile_id INTEGER NOT NULL,
             rule_order INTEGER NOT NULL,
             name TEXT NOT NULL DEFAULT '',
             type INTEGER NOT NULL DEFAULT 0,
             ip_cidr_json TEXT,
             ip_is_private INTEGER NOT NULL DEFAULT 0,
             process_name_json TEXT,
             process_path_regex_json TEXT,
             domain_json TEXT,
             domain_suffix_json TEXT,
             rule_set_json TEXT,
             outbound_id INTEGER NOT NULL DEFAULT -2,
             action TEXT NOT NULL DEFAULT 'route',
             disabled INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (route_profile_id, rule_order),
             FOREIGN KEY(route_profile_id) REFERENCES route_profiles(id) ON DELETE CASCADE
         );
         CREATE TABLE entity_ids (
             profile_last_id INTEGER NOT NULL DEFAULT 0,
             group_last_id INTEGER NOT NULL DEFAULT 0,
             route_profile_last_id INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE settings (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );
         INSERT INTO entity_ids VALUES (0, 0, 0);",
    )
    .unwrap();
}

fn make_report(ts: &str, nodes: Vec<BenchNodeResult>, bypass_ok: bool) -> BenchmarkReport {
    let alive_nodes: Vec<BenchNodeResult> = nodes.iter().filter(|n| n.alive).cloned().collect();
    let tested = nodes.len();
    let alive = alive_nodes.len();
    BenchmarkReport {
        benchmarked_at_utc: ts.to_string(),
        mode: BenchmarkMode::Hourly,
        duration_sec: 12.5,
        physical_interface: PhysicalInterface {
            interface_name: "Ethernet".to_string(),
            ipv4: "192.168.1.10".to_string(),
        },
        bypass_check: BypassCheck {
            ok: bypass_ok,
            ms: bypass_ok.then_some(20),
            exit_country: if bypass_ok { "DE".to_string() } else { String::new() },
            colo: if bypass_ok { "FRA".to_string() } else { String::new() },
            error: (!bypass_ok).then(|| "connect timeout".to_string()),
        },
        direct_dns: "1.1.1.1".to_string(),
        source: throne_core::benchmark::BenchmarkSource {
            kind: "uri".to_string(),
            label: "nodes.txt".to_string(),
        },
        total_read: tested,
        skipped_unsupported: 0,
        skipped_breakdown: SkippedBreakdown::default(),
        candidates_tested: tested,
        tested_count: tested,
        alive_count: alive,
        dead_count: tested.saturating_sub(alive),
        failure_summary: Default::default(),
        discord_fallback: false,
        discord_fallback_reason: None,
        top_discord_nodes: alive_nodes.clone(),
        top_general_vless_nodes: alive_nodes.clone(),
        top_general_all_nodes: alive_nodes.clone(),
        alive_nodes,
        all_results: nodes,
    }
}

#[test]
fn throne_db_protects_default_group_user_profiles_foreign_and_empty_routes() {
    let tmp = std::env::temp_dir().join(format!("throne-rs-db-guard-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("throne.db");
    create_wal_throne_db(&db_path);

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "INSERT INTO groups (id, name, profiles_json, route_id) VALUES (1, 'Default', '[]', -1);
             INSERT INTO groups (id, name, profiles_json, route_id) VALUES (2, 'SDR Toolkit', '[500]', -1);
             INSERT INTO groups_order VALUES (1, 1), (2, 2);
             INSERT INTO profiles (
                 id, type, name, gid, latency, latency_at, dl_speed, ul_speed,
                 test_country, ip_out, outbound_json, traffic_dl, traffic_up,
                 endpoint_json, service_checks, updated_at
             ) VALUES (500, 'vless', 'My Personal Server', 2, 0, 0, '', '', '', '', '{\"type\":\"vless\"}', 12345, 6789, '{}', '', 0);
             INSERT INTO route_profiles (id, name, display_order) VALUES (9, 'Foreign Route', 9);
             INSERT INTO route_rules VALUES (9, 0, 'My Custom User Rule', 0, '[]', 0, '[]', '[]', '[]', '[]', '[]', -2, 'route', 0);
             INSERT INTO route_profiles (id, name, display_order) VALUES (10, 'Empty Collision', 10);
             UPDATE entity_ids SET profile_last_id = 500, group_last_id = 2, route_profile_last_id = 10;",
        )
        .unwrap();
    }

    let uri = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=de.example.com&fp=chrome&pbk=REPLACE_ME_1&type=tcp&packetEncoding=xudp#%5B95Mbps%7CUDP%201.5ms%5D%20%5BDE%5D%20Frankfurt";
    let parsed = parse_proxy_uri_list(uri, ParseOptions::default());
    let cand = &parsed.candidates[0];
    let lookup = build_candidate_lookup(&parsed.candidates);
    let node_res = BenchNodeResult {
        id: cand.id,
        protocol: ProxyProtocol::Vless,
        name: cand.name.clone(),
        addr: cand.addr.clone(),
        port: cand.port,
        net: cand.net.clone(),
        flow: cand.flow.clone(),
        has_obfs: false,
        mport: String::new(),
        config_sig: cand.config_sig.clone(),
        alive: true,
        https_ok: 4,
        https_avg_ms: Some(42.0),
        https_max_ms: Some(45.0),
        exit_country: "DE".to_string(),
        colo: "FRA".to_string(),
        udp: compute_udp_stats(&[40.0, 41.5, 40.0, 41.5], 4),
        udp_grade: UdpGrade::A,
        dl_mbps: Some(95.0),
        dl_sec: Some(0.5),
        general_score: 150.0,
        discord_score: 180.0,
        error: None,
        tested_at_utc: None,
    };
    let bench = make_report("2026-06-01T10:00:00.000Z", vec![node_res], true);

    // 1. Default group collision must fail
    let default_cfg = merge_routing_config(&json!({ "throneGroupName": "Default" }), &RoutingOverrides::default()).unwrap();
    let e1 = populate_throne_database(
        &db_path,
        &PopulateDbOptions {
            bench: &bench,
            valve_cidrs: &[],
            lookup: &lookup,
            ordered_nodes: None,
            routing_config: &default_cfg,
            out_dir: &tmp,
            preserve_active_session: false,
            gaming_config_raw: Some("{}".to_string()),
            work_config_raw: Some("{}".to_string()),
            auto_selector_pool_limit: 9,
        },
    )
    .unwrap_err();
    assert!(e1.to_string().contains("collides with primary Throne group"));

    // 2. Foreign route collision must fail
    let foreign_cfg = merge_routing_config(&json!({ "throneRouteName": "Foreign Route" }), &RoutingOverrides::default()).unwrap();
    let e2 = populate_throne_database(
        &db_path,
        &PopulateDbOptions {
            bench: &bench,
            valve_cidrs: &[],
            lookup: &lookup,
            ordered_nodes: None,
            routing_config: &foreign_cfg,
            out_dir: &tmp,
            preserve_active_session: false,
            gaming_config_raw: Some("{}".to_string()),
            work_config_raw: Some("{}".to_string()),
            auto_selector_pool_limit: 9,
        },
    )
    .unwrap_err();
    assert!(e2.to_string().contains("user-defined rules"));

    // 3. Unknown empty route collision must ALSO fail
    let empty_cfg = merge_routing_config(&json!({ "throneRouteName": "Empty Collision" }), &RoutingOverrides::default()).unwrap();
    let e3 = populate_throne_database(
        &db_path,
        &PopulateDbOptions {
            bench: &bench,
            valve_cidrs: &[],
            lookup: &lookup,
            ordered_nodes: None,
            routing_config: &empty_cfg,
            out_dir: &tmp,
            preserve_active_session: false,
            gaming_config_raw: Some("{}".to_string()),
            work_config_raw: Some("{}".to_string()),
            auto_selector_pool_limit: 9,
        },
    )
    .unwrap_err();
    assert!(e3.to_string().contains("not owned"));

    // 4. Normal update preserves user profile #500, avoids double prefixes, and is idempotent
    let normal_cfg = RoutingConfig::default();
    let r1 = populate_throne_database(
        &db_path,
        &PopulateDbOptions {
            bench: &bench,
            valve_cidrs: &["198.51.100.0/24".to_string()],
            lookup: &lookup,
            ordered_nodes: None,
            routing_config: &normal_cfg,
            out_dir: &tmp,
            preserve_active_session: false,
            gaming_config_raw: Some("{}".to_string()),
            work_config_raw: Some("{}".to_string()),
            auto_selector_pool_limit: 9,
        },
    )
    .unwrap();
    assert_eq!(r1.preserved_user_profile_count, 1);
    assert_eq!(r1.integrity_check, "ok");

    let r2 = populate_throne_database(
        &db_path,
        &PopulateDbOptions {
            bench: &bench,
            valve_cidrs: &["198.51.100.0/24".to_string()],
            lookup: &lookup,
            ordered_nodes: None,
            routing_config: &normal_cfg,
            out_dir: &tmp,
            preserve_active_session: false,
            gaming_config_raw: Some("{}".to_string()),
            work_config_raw: Some("{}".to_string()),
            auto_selector_pool_limit: 9,
        },
    )
    .unwrap();
    assert_eq!(r2.updated_in_place_count, 1);
    assert_eq!(r2.inserted_count, 0);

    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (uname, utraffic): (String, i64) = conn
        .query_row("SELECT name, traffic_dl FROM profiles WHERE id = 500", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(uname, "My Personal Server");
    assert_eq!(utraffic, 12345);

    let (mname, mul): (String, String) = conn
        .query_row(
            "SELECT name, ul_speed FROM profiles WHERE gid = 2 AND id != 500",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(mname, "[A 95M | JIT 1.5ms] [DE] Frankfurt");
    assert_eq!(mul, "");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn throne_db_preserves_live_session_marks_offline_active_profile_and_vacuum_into_works() {
    let tmp = std::env::temp_dir().join(format!("throne-rs-live-db-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("throne.db");
    create_wal_throne_db(&db_path);

    let uris = [
        "vless://00000000-0000-0000-0000-000000000000@198.51.100.11:443?security=reality&pbk=REPLACE_ME_11&type=tcp#EU-DE-1",
        "vless://00000000-0000-0000-0000-000000000000@198.51.100.12:443?security=reality&pbk=REPLACE_ME_12&type=tcp#EU-NL-2",
        "vless://00000000-0000-0000-0000-000000000000@198.51.100.13:443?security=reality&pbk=REPLACE_ME_13&type=tcp#US-VA-3",
    ]
    .join("\n");
    let parsed = parse_proxy_uri_list(&uris, ParseOptions::default());
    let lookup = build_candidate_lookup(&parsed.candidates);
    let routing = RoutingConfig::default();

    let mk = |idx: usize, alive: bool, dl: f64, score: f64| -> BenchNodeResult {
        let c = &parsed.candidates[idx];
        BenchNodeResult {
            id: c.id,
            protocol: c.protocol,
            name: c.name.clone(),
            addr: c.addr.clone(),
            port: c.port,
            net: c.net.clone(),
            flow: String::new(),
            has_obfs: false,
            mport: String::new(),
            config_sig: c.config_sig.clone(),
            alive,
            https_ok: if alive { 4 } else { 0 },
            https_avg_ms: alive.then_some(45.0),
            https_max_ms: alive.then_some(50.0),
            exit_country: "DE".to_string(),
            colo: "FRA".to_string(),
            udp: if alive {
                compute_udp_stats(&[40.0, 41.0, 40.5, 41.0], 4)
            } else {
                compute_udp_stats(&[], 4)
            },
            udp_grade: if alive { UdpGrade::A } else { UdpGrade::NoUdp },
            dl_mbps: alive.then_some(dl),
            dl_sec: alive.then_some(0.5),
            general_score: score,
            discord_score: score,
            error: None,
            tested_at_utc: None,
        }
    };

    let bench1 = make_report(
        "2026-06-01T10:00:00.000Z",
        vec![mk(0, true, 92.0, 140.0), mk(1, true, 80.0, 120.0), mk(2, true, 65.0, 95.0)],
        true,
    );
    let r1 = populate_throne_database(
        &db_path,
        &PopulateDbOptions {
            bench: &bench1,
            valve_cidrs: &["192.0.2.0/24".to_string()],
            lookup: &lookup,
            ordered_nodes: None,
            routing_config: &routing,
            out_dir: &tmp,
            preserve_active_session: false,
            gaming_config_raw: Some(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#.to_string()),
            work_config_raw: Some(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#.to_string()),
            auto_selector_pool_limit: 9,
        },
    )
    .unwrap();
    assert_eq!(r1.inserted_count, 3);

    // Simulate active Throne session on US-VA-3
    let us_id: i64 = {
        let conn = Connection::open(&db_path).unwrap();
        let id: i64 = conn
            .query_row(
                "SELECT id FROM profiles WHERE gid = ?1 AND name LIKE '%US-VA-3%'",
                [r1.top_group_id],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE profiles SET traffic_dl = 987654, traffic_up = 456789 WHERE id = ?1",
            [id],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('remember_id', ?1)",
            [id.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('current_group', ?1)",
            [r1.top_group_id.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('tun_mode_enabled', 'true')",
            [],
        )
        .unwrap();
        id
    };

    // Run 2: US-VA-3 and EU-NL-2 go offline while US-VA-3 is active
    let bench2 = make_report(
        "2026-06-01T11:00:00.000Z",
        vec![mk(0, true, 96.0, 150.0), mk(1, false, 0.0, -1.0), mk(2, false, 0.0, -1.0)],
        true,
    );
    let r2 = populate_throne_database(
        &db_path,
        &PopulateDbOptions {
            bench: &bench2,
            valve_cidrs: &["192.0.2.0/24".to_string()],
            lookup: &lookup,
            ordered_nodes: None,
            routing_config: &routing,
            out_dir: &tmp,
            preserve_active_session: true,
            gaming_config_raw: Some(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#.to_string()),
            work_config_raw: Some(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#.to_string()),
            auto_selector_pool_limit: 9,
        },
    )
    .unwrap();
    assert_eq!(r2.updated_in_place_count, 1);
    assert_eq!(r2.removed_dead_count, 1);
    assert!(r2.active_profile_preserved_offline);
    assert_eq!(r2.active_profile_id_preserved, us_id);
    assert_eq!(r2.gaming_profile_id, r1.gaming_profile_id);
    assert_eq!(r2.work_profile_id, r1.work_profile_id);
    assert_eq!(r2.auto_selector_profile_id, r1.auto_selector_profile_id);

    // Atomic WAL-safe VACUUM INTO snapshot
    let snap_path = tmp.join("snapshot.db");
    create_consistent_db_snapshot(&db_path, &snap_path).unwrap();
    let snap = Connection::open_with_flags(&snap_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let integrity: String = snap.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
    assert_eq!(integrity, "ok");

    let (name, lat, dl, up): (String, i64, i64, i64) = snap
        .query_row(
            "SELECT name, latency, traffic_dl, traffic_up FROM profiles WHERE id = ?1",
            [us_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert!(name.starts_with("[OFFLINE] "));
    assert_eq!(lat, -1);
    assert_eq!(dl, 987654);
    assert_eq!(up, 456789);

    let tun_en: String = snap
        .query_row("SELECT value FROM settings WHERE key = 'tun_mode_enabled'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tun_en, "true");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn diff_hourly_state_tracks_revived_fallen_by_config_sig_and_caps_history_at_48() {
    let mk_node = |id: u32, sig: &str, name: &str, alive: bool| BenchNodeResult {
        id,
        protocol: ProxyProtocol::Vless,
        name: name.to_string(),
        addr: "198.51.100.1".to_string(),
        port: 443,
        net: "tcp".to_string(),
        flow: String::new(),
        has_obfs: false,
        mport: String::new(),
        config_sig: sig.to_string(),
        alive,
        https_ok: if alive { 2 } else { 0 },
        https_avg_ms: alive.then_some(45.0),
        https_max_ms: alive.then_some(50.0),
        exit_country: "DE".to_string(),
        colo: "FRA".to_string(),
        udp: compute_udp_stats(if alive { &[40.0, 41.0] } else { &[] }, 4),
        udp_grade: if alive { UdpGrade::A } else { UdpGrade::NoUdp },
        dl_mbps: alive.then_some(85.0),
        dl_sec: alive.then_some(0.4),
        general_score: if alive { 120.0 } else { -1.0 },
        discord_score: if alive { 150.0 } else { -1.0 },
        error: None,
        tested_at_utc: None,
    };

    let rep1 = make_report(
        "2026-06-01T10:00:00.000Z",
        vec![
            mk_node(1, "sig-eu", "EU-1", true),
            mk_node(2, "sig-us", "US-1", false),
            mk_node(3, "sig-jp", "JP-1", true),
        ],
        true,
    );
    let d1 = diff_hourly_state(None, &rep1, HourlyRunStatus::Ok);
    assert!(!d1.has_previous);
    assert!(d1.revived.is_empty());
    assert!(d1.fallen.is_empty());

    // Shift numeric IDs on run 2 while keeping config_sig identical
    let rep2 = make_report(
        "2026-06-01T11:00:00.000Z",
        vec![
            mk_node(10, "sig-eu", "EU-1", true),
            mk_node(20, "sig-us", "US-1", true),
            mk_node(30, "sig-jp", "JP-1", false),
        ],
        true,
    );
    let d2 = diff_hourly_state(Some(&d1.next_state), &rep2, HourlyRunStatus::Ok);
    assert!(d2.has_previous);
    assert_eq!(d2.revived.len(), 1);
    assert_eq!(d2.revived[0].key, "sig-us");
    assert_eq!(d2.fallen.len(), 1);
    assert_eq!(d2.fallen[0].key, "sig-jp");
    assert_eq!(
        d2.next_state.nodes["sig-jp"].last_alive_at.as_deref(),
        Some("2026-06-01T10:00:00.000Z")
    );

    // Run 60 times -> history must stay capped at 48
    let mut state = d2.next_state;
    for _ in 0..60 {
        let next = diff_hourly_state(Some(&state), &rep2, HourlyRunStatus::Ok);
        state = next.next_state;
    }
    assert_eq!(state.history.len(), 48);
}

#[test]
fn bounded_log_pid_lock_and_valve_freshness_work() {
    let tmp = std::env::temp_dir().join(format!("throne-rs-log-lock-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // Bounded log
    let log_path = tmp.join("hourly-check.log");
    for i in 1..=15 {
        let entry = format!("[2026-06-01T10:00:00Z] run={i} payload={}", "x".repeat(40));
        append_bounded_log(&log_path, &entry, 5, 240).unwrap();
    }
    let raw = fs::read_to_string(&log_path).unwrap();
    assert!(raw.len() <= 240);
    assert!(raw.contains("run=15"));

    // PID lock: live current PID blocks, dead stale PID recovers
    let lock_path = tmp.join("hourly-check.lock");
    let first = acquire_lock(&lock_path).unwrap();
    assert!(first.acquired);
    let blocked = acquire_lock(&lock_path).unwrap();
    assert!(!blocked.acquired);
    assert_eq!(blocked.owner_pid, std::process::id());
    release_lock(&lock_path);
    assert!(!lock_path.exists());

    fs::write(&lock_path, r#"{"pid":99999999,"startedAt":"2026-01-01T00:00:00Z"}"#).unwrap();
    let recovered = acquire_lock(&lock_path).unwrap();
    assert!(recovered.acquired);
    release_lock(&lock_path);

    // Valve SDR freshness
    assert!(should_refresh_valve_sdr(&tmp, 24 * 60 * 60 * 1000));
    fs::write(tmp.join("valve-sdr-cidrs.txt"), "198.51.100.0/24\n").unwrap();
    fs::write(
        tmp.join("valve-sdr-meta.json"),
        json!({
            "updatedAtUtc": "2020-01-01T00:00:00.000Z",
            "apps": [],
            "uniqueRelayIps": 1,
            "sdrCollapsedCidrs": 1,
            "totalCidrs": 1,
            "compiledSrs": false,
            "files": { "jsonPath": "valve-sdr.json", "srsPath": null, "txtPath": "valve-sdr-cidrs.txt" }
        })
        .to_string(),
    )
    .unwrap();
    assert!(should_refresh_valve_sdr(&tmp, 24 * 60 * 60 * 1000));

    // Log line formatting
    let err_line = format_hourly_log_line(
        "2026-06-01T12:00:00.000Z",
        0.0,
        None,
        HourlyRunStatus::Empty,
        &[],
        &[],
        None,
        "",
        &[],
        Some("line1\nline2"),
    );
    assert!(err_line.contains("ERROR: line1 line2"));

    let _ = fs::remove_dir_all(&tmp);
}

struct MockHourlyDeps {
    report: BenchmarkReport,
    build_calls: AtomicUsize,
    db_calls: AtomicUsize,
    fail_on_build: bool,
}

impl HourlyDeps for MockHourlyDeps {
    fn refresh_valve(&self, _out_dir: &Path, _sing_box_exe: Option<&Path>) -> throne_core::Result<ValveSdrUpdateResult> {
        unreachable!("refresh_valve disabled in test")
    }
    fn benchmark(&self, _opts: &BenchmarkOptions) -> throne_core::Result<BenchmarkReport> {
        Ok(self.report.clone())
    }
    fn generate_configs(&self, opts: &GenerateConfigsOptions) -> throne_core::Result<GeneratedConfigsSummary> {
        self.build_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_on_build {
            panic!("generate_configs must NOT be called during NO-NETWORK or DEGRADED");
        }
        let out = opts.out_dir.clone().unwrap_or_else(|| PathBuf::from("."));
        Ok(GeneratedConfigsSummary {
            gaming_path: out.join("singbox-gaming.json"),
            work_path: out.join("singbox-work.json"),
            share_path: out.join("throne-top-nodes.txt"),
            all_share_path: out.join("throne-all-nodes.txt"),
            guide_path: out.join("throne-setup-guide.md"),
            node_count: 2,
            alive_total: 2,
            vless_count: 2,
            valve_cidr_count: 0,
            checks: ConfigValidationChecks {
                gaming: "PASS".to_string(),
                work: "PASS".to_string(),
            },
            warnings: Vec::new(),
            discord_fallback: false,
        })
    }
    fn find_throne(&self, _explicit_dir: Option<&Path>) -> Option<PathBuf> {
        None
    }
    fn install_throne(&self, _opts: &InstallThroneOptions) -> throne_core::Result<ThroneDbSummary> {
        self.db_calls.fetch_add(1, Ordering::SeqCst);
        panic!("install_throne must NOT be called during NO-NETWORK or DEGRADED");
    }
}

#[test]
fn run_hourly_check_handles_no_network_and_degraded_without_overwriting_configs() {
    let tmp = std::env::temp_dir().join(format!("throne-rs-hourly-outage-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let out_dir = tmp.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let gaming_path = out_dir.join("singbox-gaming.json");
    fs::write(&gaming_path, r#"{"sentinel":"working-config"}"#).unwrap();

    let alive_nodes = vec![
        BenchNodeResult {
            id: 1,
            protocol: ProxyProtocol::Vless,
            name: "EU-DE-1".to_string(),
            addr: "198.51.100.1".to_string(),
            port: 443,
            net: "tcp".to_string(),
            flow: String::new(),
            has_obfs: false,
            mport: String::new(),
            config_sig: "sig-1".to_string(),
            alive: true,
            https_ok: 2,
            https_avg_ms: Some(40.0),
            https_max_ms: Some(44.0),
            exit_country: "DE".to_string(),
            colo: "FRA".to_string(),
            udp: compute_udp_stats(&[40.0, 41.5], 4),
            udp_grade: UdpGrade::A,
            dl_mbps: Some(90.0),
            dl_sec: Some(0.4),
            general_score: 140.0,
            discord_score: 170.0,
            error: None,
            tested_at_utc: None,
        },
        BenchNodeResult {
            id: 2,
            protocol: ProxyProtocol::Vless,
            name: "EU-NL-2".to_string(),
            addr: "198.51.100.2".to_string(),
            port: 443,
            net: "tcp".to_string(),
            flow: String::new(),
            has_obfs: false,
            mport: String::new(),
            config_sig: "sig-2".to_string(),
            alive: true,
            https_ok: 2,
            https_avg_ms: Some(48.0),
            https_max_ms: Some(52.0),
            exit_country: "NL".to_string(),
            colo: "AMS".to_string(),
            udp: compute_udp_stats(&[45.0, 47.0], 4),
            udp_grade: UdpGrade::A,
            dl_mbps: Some(80.0),
            dl_sec: Some(0.5),
            general_score: 120.0,
            discord_score: 150.0,
            error: None,
            tested_at_utc: None,
        },
    ];

    // Run 1: healthy baseline
    let deps1 = MockHourlyDeps {
        report: make_report("2026-06-01T10:00:00.000Z", alive_nodes.clone(), true),
        build_calls: AtomicUsize::new(0),
        db_calls: AtomicUsize::new(0),
        fail_on_build: false,
    };
    let r1 = run_hourly_check_with_deps(
        &HourlyCheckOptions {
            out_dir: Some(out_dir.clone()),
            refresh_valve: false,
            update_db: false,
            ..HourlyCheckOptions::default()
        },
        &deps1,
    )
    .unwrap();
    assert_eq!(r1.status, HourlyRunStatus::Ok);
    assert_eq!(deps1.build_calls.load(Ordering::SeqCst), 1);

    // Run 2: NO-NETWORK (0 alive + bypass failed) -> retains working config + alive history
    let dead_nodes: Vec<BenchNodeResult> = alive_nodes
        .iter()
        .map(|n| {
            let mut d = n.clone();
            d.alive = false;
            d.dl_mbps = Some(0.0);
            d
        })
        .collect();
    let deps2 = MockHourlyDeps {
        report: make_report("2026-06-01T11:00:00.000Z", dead_nodes.clone(), false),
        build_calls: AtomicUsize::new(0),
        db_calls: AtomicUsize::new(0),
        fail_on_build: true,
    };
    let r2 = run_hourly_check_with_deps(
        &HourlyCheckOptions {
            out_dir: Some(out_dir.clone()),
            refresh_valve: false,
            update_db: true,
            ..HourlyCheckOptions::default()
        },
        &deps2,
    )
    .unwrap();
    assert_eq!(r2.status, HourlyRunStatus::NoNetwork);
    assert!(r2.no_network);
    let outage = fs::read_to_string(out_dir.join("status.html")).unwrap();
    assert_eq!(outage.matches(">CACHED</span>").count(), 2);
    assert!(outage.contains("90 Mbps") && outage.contains("80 Mbps"));
    assert!(!outage.contains(">OFFLINE</span>"));
    assert!(outage.contains("No-Network"));
    assert!(r2.configs_retained);
    assert_eq!(deps2.db_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read_to_string(&gaming_path).unwrap(), r#"{"sentinel":"working-config"}"#);

    let st_after_nonet = read_hourly_state(&out_dir).unwrap();
    assert_eq!(st_after_nonet.last_status, HourlyRunStatus::NoNetwork);
    assert!(st_after_nonet.nodes["sig-1"].alive, "Alive history must survive NO-NETWORK");
    assert_eq!(
        st_after_nonet.nodes["sig-1"].last_alive_at.as_deref(),
        Some("2026-06-01T10:00:00.000Z")
    );
    assert!(fs::read_to_string(out_dir.join(HOURLY_LOG_FILE)).unwrap().contains("NO-NETWORK"));
    assert!(out_dir.join(HOURLY_LAST_RUN_FILE).is_file());

    // Run 3: DEGRADED (0 alive + bypass OK) -> saves fallen state, retains working config
    let deps3 = MockHourlyDeps {
        report: make_report("2026-06-01T12:00:00.000Z", dead_nodes, true),
        build_calls: AtomicUsize::new(0),
        db_calls: AtomicUsize::new(0),
        fail_on_build: true,
    };
    let r3 = run_hourly_check_with_deps(
        &HourlyCheckOptions {
            out_dir: Some(out_dir.clone()),
            refresh_valve: false,
            update_db: true,
            ..HourlyCheckOptions::default()
        },
        &deps3,
    )
    .unwrap();
    assert_eq!(r3.status, HourlyRunStatus::Degraded);
    assert_eq!(r3.fallen_count, 2);
    let degraded = fs::read_to_string(out_dir.join("status.html")).unwrap();
    assert_eq!(degraded.matches(">OFFLINE</span>").count(), 2);
    assert!(!degraded.contains(">CACHED</span>"));
    assert!(r3.configs_retained);
    assert_eq!(fs::read_to_string(&gaming_path).unwrap(), r#"{"sentinel":"working-config"}"#);

    let st_after_deg = read_hourly_state(&out_dir).unwrap();
    assert_eq!(st_after_deg.history.len(), 3);
    assert!(!st_after_deg.nodes["sig-1"].alive);
    assert!(out_dir.join(HOURLY_STATE_FILE).is_file());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn hourly_diff_summary_and_logs_redact_secrets_from_revived_fallen_and_warnings() {
    // R2-S2: Secrets embedded in node names (revived/fallen) and warnings must be redacted
    // before serialization into HourlyRunSummary, hourly-check-state.json, and log files.
    let tmp = std::env::temp_dir().join(format!("throne-rs-hourly-redact-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let out_dir = tmp.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let secret_uuid = "11111111-1111-1111-1111-111111111111";
    let secret_ip = "203.0.113.88";
    let secret_tok = "REPLACE_ME_TOP_SECRET_777";
    let warn_tok = "REPLACE_ME_WARN_SECRET_999";
    let scheme = "vless";
    let secret_name = format!(
        "EU {scheme}://{secret_uuid}@{secret_ip}:443?token={secret_tok}#leak {secret_uuid} {secret_ip} ?token={secret_tok}"
    );

    let make_secret_node = |alive: bool| BenchNodeResult {
        id: 1,
        protocol: ProxyProtocol::Vless,
        name: secret_name.clone(),
        addr: secret_ip.to_string(),
        port: 443,
        net: "tcp".to_string(),
        flow: String::new(),
        has_obfs: false,
        mport: String::new(),
        config_sig: "sig-secret-1".to_string(),
        alive,
        https_ok: if alive { 2 } else { 0 },
        https_avg_ms: alive.then_some(45.0),
        https_max_ms: alive.then_some(50.0),
        exit_country: "DE".to_string(),
        colo: "FRA".to_string(),
        udp: compute_udp_stats(if alive { &[40.0, 41.0] } else { &[] }, 4),
        udp_grade: if alive { UdpGrade::A } else { UdpGrade::NoUdp },
        dl_mbps: Some(if alive { 90.0 } else { 0.0 }),
        dl_sec: alive.then_some(0.4),
        general_score: if alive { 140.0 } else { -1.0 },
        discord_score: if alive { 170.0 } else { -1.0 },
        error: None,
        tested_at_utc: None,
    };

    let make_rep = |ts: &str, alive: bool| {
        let mut rep = make_report(ts, vec![make_secret_node(alive)], true);
        rep.discord_fallback = true;
        rep.discord_fallback_reason = Some(format!(
            "Fallback from {scheme}://{secret_uuid}@{secret_ip}:443?token={warn_tok}"
        ));
        rep
    };

    // Run 1: alive
    let d1 = MockHourlyDeps {
        report: make_rep("2026-06-02T10:00:00.000Z", true),
        build_calls: AtomicUsize::new(0),
        db_calls: AtomicUsize::new(0),
        fail_on_build: false,
    };
    let s1 = run_hourly_check_with_deps(
        &HourlyCheckOptions {
            out_dir: Some(out_dir.clone()),
            refresh_valve: false,
            update_db: false,
            ..HourlyCheckOptions::default()
        },
        &d1,
    )
    .unwrap();

    // Run 2: dead (triggers fallen)
    let d2 = MockHourlyDeps {
        report: make_rep("2026-06-02T11:00:00.000Z", false),
        build_calls: AtomicUsize::new(0),
        db_calls: AtomicUsize::new(0),
        fail_on_build: true,
    };
    let s2 = run_hourly_check_with_deps(
        &HourlyCheckOptions {
            out_dir: Some(out_dir.clone()),
            refresh_valve: false,
            update_db: false,
            ..HourlyCheckOptions::default()
        },
        &d2,
    )
    .unwrap();
    assert_eq!(s2.fallen_count, 1);

    // Run 3: alive again (triggers revived)
    let d3 = MockHourlyDeps {
        report: make_rep("2026-06-02T12:00:00.000Z", true),
        build_calls: AtomicUsize::new(0),
        db_calls: AtomicUsize::new(0),
        fail_on_build: false,
    };
    let s3 = run_hourly_check_with_deps(
        &HourlyCheckOptions {
            out_dir: Some(out_dir.clone()),
            refresh_valve: false,
            update_db: false,
            ..HourlyCheckOptions::default()
        },
        &d3,
    )
    .unwrap();
    assert_eq!(s3.revived_count, 1);

    let log_contents = fs::read_to_string(out_dir.join(HOURLY_LOG_FILE)).unwrap();
    let last_run_contents = fs::read_to_string(out_dir.join(HOURLY_LAST_RUN_FILE)).unwrap();
    let state_contents = fs::read_to_string(out_dir.join(HOURLY_STATE_FILE)).unwrap();
    let summaries_json = format!(
        "{}\n{}\n{}",
        serde_json::to_string(&s1).unwrap(),
        serde_json::to_string(&s2).unwrap(),
        serde_json::to_string(&s3).unwrap()
    );

    for (label, text) in [
        ("HourlyRunSummary JSON", summaries_json.as_str()),
        ("hourly-check.log", log_contents.as_str()),
        ("hourly-last-run.txt", last_run_contents.as_str()),
        ("hourly-check-state.json", state_contents.as_str()),
    ] {
        for forbidden in ["vless://", secret_uuid, secret_ip, secret_tok, warn_tok] {
            assert!(
                !text.contains(forbidden),
                "{label} leaked secret marker '{forbidden}': {text}"
            );
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn hourly_and_benchmark_abort_promptly_when_cancel_flag_is_set() {
    // R2-C5: Pre-cancelled and mid-run cancelled benchmark/hourly checks must abort immediately.
    let tmp = std::env::temp_dir().join(format!("throne-rs-hourly-cancel-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let out_dir = tmp.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    // 1. Pre-cancelled run_hourly_check_with_deps never invokes benchmark or generate_configs.
    let pre_cancel = Arc::new(AtomicBool::new(true));
    let deps_pre = MockHourlyDeps {
        report: make_report("2026-06-03T10:00:00.000Z", Vec::new(), true),
        build_calls: AtomicUsize::new(0),
        db_calls: AtomicUsize::new(0),
        fail_on_build: true,
    };
    let err_pre = run_hourly_check_with_deps(
        &HourlyCheckOptions {
            out_dir: Some(out_dir.clone()),
            refresh_valve: false,
            update_db: false,
            cancel: Some(pre_cancel),
            ..HourlyCheckOptions::default()
        },
        &deps_pre,
    )
    .unwrap_err();
    assert!(err_pre.to_string().to_ascii_lowercase().contains("cancel"));
    assert_eq!(deps_pre.build_calls.load(Ordering::SeqCst), 0);

    // 2. Mid-run cancel toggled during benchmark aborts before generate_configs / install_throne.
    struct CancellingBenchDeps {
        cancel: Arc<AtomicBool>,
        bench_calls: AtomicUsize,
        build_calls: AtomicUsize,
    }
    impl HourlyDeps for CancellingBenchDeps {
        fn refresh_valve(&self, _out_dir: &Path, _sing_box_exe: Option<&Path>) -> throne_core::Result<ValveSdrUpdateResult> {
            unreachable!()
        }
        fn benchmark(&self, opts: &BenchmarkOptions) -> throne_core::Result<BenchmarkReport> {
            self.bench_calls.fetch_add(1, Ordering::SeqCst);
            assert!(opts.cancel.is_some(), "cancel flag must be threaded into BenchmarkOptions");
            self.cancel.store(true, Ordering::Release);
            Ok(make_report("2026-06-03T11:00:00.000Z", Vec::new(), true))
        }
        fn generate_configs(&self, _opts: &GenerateConfigsOptions) -> throne_core::Result<GeneratedConfigsSummary> {
            self.build_calls.fetch_add(1, Ordering::SeqCst);
            panic!("generate_configs must not execute after cancel");
        }
        fn find_throne(&self, _explicit_dir: Option<&Path>) -> Option<PathBuf> {
            None
        }
        fn install_throne(&self, _opts: &InstallThroneOptions) -> throne_core::Result<ThroneDbSummary> {
            panic!("install_throne must not execute after cancel");
        }
    }

    let mid_cancel = Arc::new(AtomicBool::new(false));
    let deps_mid = CancellingBenchDeps {
        cancel: Arc::clone(&mid_cancel),
        bench_calls: AtomicUsize::new(0),
        build_calls: AtomicUsize::new(0),
    };
    let err_mid = run_hourly_check_with_deps(
        &HourlyCheckOptions {
            out_dir: Some(out_dir.clone()),
            refresh_valve: false,
            update_db: false,
            cancel: Some(mid_cancel),
            ..HourlyCheckOptions::default()
        },
        &deps_mid,
    )
    .unwrap_err();
    assert!(err_mid.to_string().to_ascii_lowercase().contains("cancel"));
    assert_eq!(deps_mid.bench_calls.load(Ordering::SeqCst), 1);
    assert_eq!(deps_mid.build_calls.load(Ordering::SeqCst), 0);

    // 3. run_benchmark_with_runner aborts before calling runner when cancel is already true.
    let nodes_file = tmp.join("nodes.txt");
    let bench_scheme = "hysteria2";
    fs::write(
        &nodes_file,
        format!("{bench_scheme}://lab_test_token@10.200.0.10:443/?sni=lab.local#Node-1\n"),
    )
    .unwrap();
    struct PanicRunner;
    impl throne_core::BenchRunner for PanicRunner {
        fn execute(
            &self,
            _: &[throne_core::NodeCandidate],
            _: &throne_core::RoutingConfig,
            _: &BenchmarkOptions,
            _: usize,
            _: usize,
            _: usize,
            _: usize,
            _: u64,
        ) -> throne_core::Result<throne_core::BenchRunnerOutput> {
            panic!("runner must not execute when cancel is set");
        }
    }
    let bench_err = throne_core::run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_file),
            out_dir: Some(out_dir),
            cancel: Some(Arc::new(AtomicBool::new(true))),
            ..BenchmarkOptions::default()
        },
        &PanicRunner,
    )
    .unwrap_err();
    assert!(bench_err.to_string().to_ascii_lowercase().contains("cancel"));

    let _ = fs::remove_dir_all(&tmp);
}
