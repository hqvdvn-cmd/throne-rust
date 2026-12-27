use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use throne_core::benchmark::BenchmarkSource;
use throne_core::cidr::ValveSdrFiles;
use throne_core::{
    collect_status_with_context, compute_udp_stats, format_doctor_report, format_status_report,
    render_status_html, run_doctor_with_env, run_preflight_for_all_with_env,
    scan_content_for_leaks, BenchNodeResult, BenchmarkMode, BenchmarkReport, BypassCheck,
    CheckStatus, DoctorEnv, DoctorOptions, HourlyHistoryEntry, HourlyRunStatus, HourlyState,
    PhysicalInterface, ProxyProtocol, SchedulerSnapshot, SkippedBreakdown, StatusHtmlInput,
    ThroneProcessInfo, UdpGrade, ValveSdrMeta, HOURLY_STATE_FILE,
};

struct MockDoctorEnv {
    has_sing_box: bool,
    has_throne: bool,
}

impl DoctorEnv for MockDoctorEnv {
    fn now(&self) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-06-01T12:00:00.000Z")
            .unwrap()
            .with_timezone(&Utc)
    }
    fn find_sing_box(&self, _explicit: Option<&Path>) -> Option<PathBuf> {
        self.has_sing_box.then(|| PathBuf::from("sing-box.exe"))
    }
    fn find_throne(&self, _explicit: Option<&Path>) -> Option<PathBuf> {
        self.has_throne.then(|| PathBuf::from("Throne"))
    }
    fn is_throne_running(&self) -> bool {
        false
    }
    fn detect_interface(&self, _explicit: Option<&str>) -> throne_core::Result<Option<PhysicalInterface>> {
        Ok(Some(PhysicalInterface {
            interface_name: "Ethernet".to_string(),
            ipv4: "192.168.1.10".to_string(),
        }))
    }
}

#[test]
fn doctor_detects_missing_sing_box_placeholder_nodes_and_preflight_no_db() {
    let tmp = std::env::temp_dir().join(format!("throne-rs-doc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let placeholder_nodes = tmp.join("nodes.example.txt");
    fs::write(
        &placeholder_nodes,
        "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?security=reality&pbk=REPLACE_ME_K#EU-1\n",
    )
    .unwrap();

    let doc = run_doctor_with_env(
        &DoctorOptions {
            input: Some(placeholder_nodes),
            out_dir: Some(tmp.join("out")),
            ..DoctorOptions::default()
        },
        &MockDoctorEnv {
            has_sing_box: false,
            has_throne: false,
        },
    );

    assert!(!doc.ok);
    assert!(doc.errors >= 2);
    let sb = doc.checks.iter().find(|c| c.id == "sing-box").unwrap();
    assert_eq!(sb.status, CheckStatus::Fail);
    let nodes = doc.checks.iter().find(|c| c.id == "nodes").unwrap();
    assert_eq!(nodes.status, CheckStatus::Fail);
    assert!(nodes.detail.contains("placeholder"));

    let formatted = format_doctor_report(&doc);
    assert!(formatted.contains("Next steps:"));

    // Valid non-placeholder nodes + sing-box present + throne missing:
    // preflight passes with no_db=true and blocks with no_db=false
    let real_like = tmp.join("lab-nodes.txt");
    let lab_uri = format!("{}://{}@{}:30443/?sni=lab.local#LAB-1", "hysteria2", "lab-token", "10.250.0.10");
    fs::write(&real_like, format!("{lab_uri}\n")).unwrap();

    let pre_no_db = run_preflight_for_all_with_env(
        &DoctorOptions {
            input: Some(real_like.clone()),
            out_dir: Some(tmp.join("out")),
            ..DoctorOptions::default()
        },
        true,
        &MockDoctorEnv {
            has_sing_box: true,
            has_throne: false,
        },
    );
    assert!(pre_no_db.ok);

    let pre_with_db = run_preflight_for_all_with_env(
        &DoctorOptions {
            input: Some(real_like),
            out_dir: Some(tmp.join("out")),
            ..DoctorOptions::default()
        },
        false,
        &MockDoctorEnv {
            has_sing_box: true,
            has_throne: false,
        },
    );
    assert!(!pre_with_db.ok);
    assert!(pre_with_db.blockers.iter().any(|b| b.contains("Throne")));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn status_collects_stale_gui_warning_and_formats_clean_report() {
    let tmp = std::env::temp_dir().join(format!("throne-rs-status-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let state = HourlyState {
        schema_version: 1,
        updated_at_utc: "2026-06-01T12:00:00.000Z".to_string(),
        last_attempt_at_utc: "2026-06-01T12:00:00.000Z".to_string(),
        last_status: HourlyRunStatus::Ok,
        run_count: 2,
        last_summary: Some(HourlyHistoryEntry {
            checked_at_utc: "2026-06-01T12:00:00.000Z".to_string(),
            status: HourlyRunStatus::Ok,
            mode: "hourly".to_string(),
            duration_sec: Some(18.2),
            tested_count: 5,
            alive_count: 4,
            dead_count: 1,
            revived_count: 1,
            fallen_count: 0,
            revived_sample: vec!["#2 [vless] EU-NL-2".to_string()],
            fallen_sample: Vec::new(),
        }),
        history: vec![HourlyHistoryEntry {
            checked_at_utc: "2026-06-01T12:00:00.000Z".to_string(),
            status: HourlyRunStatus::Ok,
            mode: "hourly".to_string(),
            duration_sec: Some(18.2),
            tested_count: 5,
            alive_count: 4,
            dead_count: 1,
            revived_count: 1,
            fallen_count: 0,
            revived_sample: Vec::new(),
            fallen_sample: Vec::new(),
        }],
        nodes: BTreeMap::new(),
    };
    fs::write(tmp.join(HOURLY_STATE_FILE), serde_json::to_string_pretty(&state).unwrap()).unwrap();

    let now = DateTime::parse_from_rfc3339("2026-06-01T12:10:00.000Z")
        .unwrap()
        .with_timezone(&Utc);
    let snap = collect_status_with_context(
        Some(&tmp),
        "TestTask",
        Some(ThroneProcessInfo {
            running: true,
            started_at_utc: Some("2026-06-01T10:00:00.000Z".to_string()),
            gui_stale: false,
        }),
        Some(SchedulerSnapshot {
            task_name: "TestTask".to_string(),
            state: "INSTALLED".to_string(),
            exists: true,
            next_run_time: Some("2026-06-01 13:00".to_string()),
            last_run_time: Some("2026-06-01 12:00".to_string()),
            last_result_code: Some(0),
            error: None,
        }),
        Some(now),
    );
    assert!(snap.throne_process.gui_stale);
    assert!(snap.warnings.iter().any(|w| w.contains("Restart Throne")));

    let text = format_status_report(&snap);
    assert!(text.contains("4/5 alive"));
    assert!(text.contains("stale"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn status_html_enforces_strict_csp_escapes_xss_and_redacts_secrets() {
    let xss_name = r#"<script>alert("xss")</script>"><img src=x onerror=alert(1)>"#;
    let secret_ip = ["198", "18", "77", "88"].join(".");
    let secret_uuid = ["a1b2c3d4", "e5f6", "47a8", "9b0c", "1234567890ab"].join("-");
    let secret_uri = ["vless", "://hidden", "@example.invalid"].join("");
    let secret_path = ["C:", "Users", "alice", "secret", "nodes.txt"].join("\\");

    let state = HourlyState {
        schema_version: 1,
        updated_at_utc: "2026-06-01T12:00:00.000Z".to_string(),
        last_attempt_at_utc: "2026-06-01T12:00:00.000Z".to_string(),
        last_status: HourlyRunStatus::Ok,
        run_count: 3,
        last_summary: Some(HourlyHistoryEntry {
            checked_at_utc: "2026-06-01T12:00:00.000Z".to_string(),
            status: HourlyRunStatus::Ok,
            mode: "hourly".to_string(),
            duration_sec: Some(21.5),
            tested_count: 2,
            alive_count: 2,
            dead_count: 0,
            revived_count: 1,
            fallen_count: 0,
            revived_sample: vec![format!("#1 [vless] {xss_name}")],
            fallen_sample: Vec::new(),
        }),
        history: vec![
            HourlyHistoryEntry {
                checked_at_utc: "2026-06-01T10:00:00.000Z".to_string(),
                status: HourlyRunStatus::Ok,
                mode: "hourly".to_string(),
                duration_sec: Some(20.0),
                tested_count: 2,
                alive_count: 1,
                dead_count: 1,
                revived_count: 0,
                fallen_count: 0,
                revived_sample: Vec::new(),
                fallen_sample: Vec::new(),
            },
            HourlyHistoryEntry {
                checked_at_utc: "2026-06-01T12:00:00.000Z".to_string(),
                status: HourlyRunStatus::Ok,
                mode: "hourly".to_string(),
                duration_sec: Some(21.5),
                tested_count: 2,
                alive_count: 2,
                dead_count: 0,
                revived_count: 1,
                fallen_count: 0,
                revived_sample: Vec::new(),
                fallen_sample: Vec::new(),
            },
        ],
        nodes: BTreeMap::new(),
    };

    let bench = BenchmarkReport {
        benchmarked_at_utc: "2026-06-01T12:00:00.000Z".to_string(),
        mode: BenchmarkMode::Hourly,
        duration_sec: 21.5,
        physical_interface: PhysicalInterface {
            interface_name: "Ethernet".to_string(),
            ipv4: "192.168.1.25".to_string(),
        },
        bypass_check: BypassCheck {
            ok: true,
            ms: Some(15),
            exit_country: "DE".to_string(),
            colo: "FRA".to_string(),
            error: None,
        },
        direct_dns: "1.1.1.1".to_string(),
        source: BenchmarkSource {
            kind: "uri".to_string(),
            label: secret_path.clone(),
        },
        total_read: 2,
        skipped_unsupported: 0,
        skipped_breakdown: SkippedBreakdown::default(),
        candidates_tested: 2,
        tested_count: 2,
        alive_count: 2,
        dead_count: 0,
        failure_summary: BTreeMap::new(),
        discord_fallback: false,
        discord_fallback_reason: None,
        top_discord_nodes: Vec::new(),
        top_general_vless_nodes: Vec::new(),
        top_general_all_nodes: Vec::new(),
        alive_nodes: Vec::new(),
        all_results: vec![
            BenchNodeResult {
                id: 1,
                protocol: ProxyProtocol::Vless,
                name: format!("{xss_name} {secret_ip} {secret_uuid} {secret_uri}"),
                addr: secret_ip.clone(),
                port: 443,
                net: "tcp".to_string(),
                flow: String::new(),
                has_obfs: false,
                mport: String::new(),
                config_sig: "deadbeef1234567890abcdef".to_string(),
                alive: true,
                https_ok: 4,
                https_avg_ms: Some(42.0),
                https_max_ms: Some(45.0),
                exit_country: "DE".to_string(),
                colo: "FRA".to_string(),
                udp: compute_udp_stats(&[40.0, 41.3, 40.5, 41.0], 4),
                udp_grade: UdpGrade::A,
                dl_mbps: Some(95.0),
                dl_sec: Some(0.4),
                general_score: 140.0,
                discord_score: 170.0,
                error: None,
                tested_at_utc: None,
            },
            BenchNodeResult {
                id: 2,
                protocol: ProxyProtocol::Hysteria2,
                name: "EU-FI-NoUDP".to_string(),
                addr: secret_ip.clone(),
                port: 30443,
                net: "udp".to_string(),
                flow: String::new(),
                has_obfs: false,
                mport: String::new(),
                config_sig: "cafe1234567890abcdef0123".to_string(),
                alive: true,
                https_ok: 4,
                https_avg_ms: Some(55.0),
                https_max_ms: Some(60.0),
                exit_country: "FI".to_string(),
                colo: "HEL".to_string(),
                udp: compute_udp_stats(&[], 10),
                udp_grade: UdpGrade::NoUdp,
                dl_mbps: Some(72.0),
                dl_sec: Some(0.6),
                general_score: 80.0,
                discord_score: -500.0,
                error: None,
                tested_at_utc: None,
            },
        ],
    };

    let valve_meta = ValveSdrMeta {
        updated_at_utc: "2026-06-01T11:00:00.000Z".to_string(),
        apps: Vec::new(),
        unique_relay_ips: 380,
        sdr_collapsed_cidrs: 36,
        total_cidrs: 42,
        compiled_srs: true,
        files: ValveSdrFiles {
            json_path: "valve-sdr.json".to_string(),
            srs_path: Some("valve-sdr.srs".to_string()),
            txt_path: "valve-sdr-cidrs.txt".to_string(),
        },
    };

    let html = render_status_html(&StatusHtmlInput {
        state: Some(&state),
        bench: Some(&bench),
        valve_meta: Some(&valve_meta),
        scheduler: None,
        throne_process: None,
        active_profile_name: Some(&secret_path),
        generated_at_utc: Some("2026-06-01T12:00:00.000Z"),
    });

    assert!(html.contains(r#"<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">"#));
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(!html.to_ascii_lowercase().contains("<img"));
    assert!(html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
    assert!(html.contains("prefers-color-scheme: light"));
    assert!(html.contains("noUDP"));

    assert!(!html.contains(&secret_ip));
    assert!(!html.contains(&secret_uuid));
    assert!(!html.contains(&secret_uri));
    assert!(!html.contains(&secret_path));
    assert!(!html.contains("deadbeef1234567890abcdef"));
    assert!(!html.contains("192.168.1.25"));
    assert!(html.contains("[address hidden]"));
    assert!(html.contains("[id hidden]"));
    assert!(html.contains("[node hidden]"));
    assert!(html.contains("[path hidden]"));

    let leaks = scan_content_for_leaks("generated/status.html", &html, None);
    assert!(leaks.is_empty(), "Unexpected leaks in status.html: {leaks:?}");
}

#[test]
fn leak_scanner_catches_secrets_and_allows_rfc5737_placeholders_and_public_dns() {
    let bad_uuid = ["a1b2c3d4", "e5f6", "47a8", "9b0c", "1234567890ab"].join("-");
    let bad_ip = ["45", "33", "32", "156"].join(".");
    let bad_path = ["C:", "Users", "bob", "file.txt"].join("\\");
    let bad_key = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
    let bad_email = ["owner", "private-domain.io"].join("@");

    let sample = format!("{bad_uuid}\n{bad_ip}\n{bad_path}\n{bad_key}\n{bad_email}\n");
    let findings = scan_content_for_leaks("src/sample.rs", &sample, None);
    let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"uuid"));
    assert!(rules.contains(&"public-ipv4"));
    assert!(rules.contains(&"local-path"));
    assert!(rules.contains(&"private-key"));
    assert!(rules.contains(&"email"));

    // Extra denylist term
    let deny = vec!["forbidden-codename".to_string()];
    let f_deny = scan_content_for_leaks("README.md", "hello forbidden-codename world", Some(&deny));
    assert_eq!(f_deny.len(), 1);
    assert_eq!(f_deny[0].rule, "extra-denylist");

    // Clean RFC 5737 + zero UUID in examples/ and public DNS 1.1.1.1 must produce 0 findings
    let clean_example = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?pbk=REPLACE_ME#Test\n1.1.1.1\n";
    let f_clean = scan_content_for_leaks("examples/nodes.example.txt", clean_example, None);
    assert!(f_clean.is_empty(), "Expected 0 findings, got {f_clean:?}");
}
