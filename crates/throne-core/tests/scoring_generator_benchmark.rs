use std::collections::HashMap;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use throne_core::benchmark::{parse_cloudflare_trace, summarize_probe_failures};
use throne_core::{
    build_candidate_lookup, build_sing_box_config, classify_udp_quality, compute_udp_stats,
    format_node_tag, generate_all_configs, parse_proxy_uri_list, rank_benchmark_results,
    run_benchmark_with_runner, score_node, BenchNodeResult, BenchRunner, BenchRunnerOutput,
    BenchmarkMode, BenchmarkOptions, BypassCheck, GenerateConfigsOptions, NodeCandidate,
    ParseOptions, PhysicalInterface, ProxyProtocol, RawNodeMeasurement, RoutingConfig,
    SingBoxPreset, UdpGrade, UdpStats,
};

const URI_VLESS_A: &str = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=vless-a.example.com&fp=chrome&pbk=REPLACE_ME_A&sid=aaaa&type=tcp&packetEncoding=xudp#EU-DE-Vless";
const URI_HY2_B: &str = "hysteria2://REPLACE_ME_B@198.51.100.20:30443/?sni=hy2-b.example.com#EU-FI-Hy2";
const URI_VLESS_MODIFIED: &str = "vless://00000000-0000-0000-0000-000000000000@203.0.113.99:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=vless-new.example.com&fp=chrome&pbk=REPLACE_ME_NEW&sid=bbbb&type=tcp&packetEncoding=xudp#EU-DE-Vless";

#[test]
fn honest_udp_stats_and_grading_never_produce_fake_zero_jitter_or_grade_a() {
    // 1 of 10 UDP packets -> 90% loss, jitter MUST be None (never 0.0)
    let one_of_ten = compute_udp_stats(&[45.2], 10);
    assert_eq!(one_of_ten.ok, 1);
    assert_eq!(one_of_ten.sent, 10);
    assert_eq!(one_of_ten.loss_pct, 90.0);
    assert_eq!(one_of_ten.jitter_ms, None);

    let q_one = classify_udp_quality(&one_of_ten);
    assert_eq!(q_one.grade, UdpGrade::D);
    assert!(!q_one.reliable);
    assert_eq!(q_one.jitter_ms, None);

    let tag_one = format_node_tag(Some(95.0), Some(42.0), &one_of_ten, "EU-DE-1");
    assert!(!tag_one.contains("0ms"), "Must not show 0ms: {tag_one}");
    assert!(!tag_one.starts_with("[A "), "Must not be Grade A: {tag_one}");
    assert!(tag_one.contains("LOSS 90%"));

    // 50% loss even with low jitter must NOT be Grade A or B
    let half_loss = classify_udp_quality(&UdpStats {
        ok: 5,
        sent: 10,
        loss_pct: 50.0,
        avg_ms: Some(40.0),
        p95_ms: Some(42.0),
        jitter_ms: Some(1.1),
        error: None,
    });
    assert_eq!(half_loss.grade, UdpGrade::D);
    assert!(!half_loss.reliable);

    // Total UDP loss -> noUDP + explicit HTTPS tag
    let no_udp = compute_udp_stats(&[], 10);
    let q_no = classify_udp_quality(&no_udp);
    assert_eq!(q_no.grade, UdpGrade::NoUdp);
    let tag_no = format_node_tag(Some(88.0), Some(49.0), &no_udp, "[DE] Berlin");
    assert_eq!(tag_no, "[noUDP 88M | HTTPS 49ms] [DE] Berlin");

    // Grade A, B, C checks
    let grade_a = classify_udp_quality(&compute_udp_stats(&[40.0, 41.5, 40.5, 41.0], 4));
    assert_eq!(grade_a.grade, UdpGrade::A);
    assert!(grade_a.reliable);

    let grade_b = classify_udp_quality(&UdpStats {
        ok: 10,
        sent: 10,
        loss_pct: 0.0,
        avg_ms: Some(50.0),
        p95_ms: Some(65.0),
        jitter_ms: Some(10.0),
        error: None,
    });
    assert_eq!(grade_b.grade, UdpGrade::B);

    let grade_c = classify_udp_quality(&UdpStats {
        ok: 9,
        sent: 10,
        loss_pct: 10.0,
        avg_ms: Some(60.0),
        p95_ms: Some(90.0),
        jitter_ms: Some(22.0),
        error: None,
    });
    assert_eq!(grade_c.grade, UdpGrade::C);

    // Scoring heavily penalizes 1/10 fake-zero UDP vs 10/10 clean UDP
    let good = score_node(
        2,
        Some(42.0),
        Some(95.0),
        &UdpStats {
            ok: 10,
            sent: 10,
            loss_pct: 0.0,
            avg_ms: Some(44.0),
            p95_ms: Some(46.0),
            jitter_ms: Some(1.2),
            error: None,
        },
    )
    .unwrap();
    let bad = score_node(
        2,
        Some(42.0),
        Some(95.0),
        &UdpStats {
            ok: 1,
            sent: 10,
            loss_pct: 90.0,
            avg_ms: Some(45.0),
            p95_ms: Some(45.0),
            jitter_ms: Some(0.0),
            error: None,
        },
    )
    .unwrap();
    assert!(good.discord_score > bad.discord_score + 500.0);
    assert!(score_node(1, Some(40.0), Some(90.0), &no_udp).is_none());
}

#[test]
fn discord_fallback_triggers_when_no_node_passes_udp_filter() {
    let node = BenchNodeResult {
        id: 1,
        protocol: ProxyProtocol::Vless,
        name: "EU-NoUDP".to_string(),
        addr: "203.0.113.10".to_string(),
        port: 443,
        net: "tcp".to_string(),
        flow: String::new(),
        has_obfs: false,
        mport: String::new(),
        config_sig: "sig-noudp".to_string(),
        alive: true,
        https_ok: 4,
        https_avg_ms: Some(40.0),
        https_max_ms: Some(45.0),
        exit_country: "DE".to_string(),
        colo: "FRA".to_string(),
        udp: compute_udp_stats(&[], 10),
        udp_grade: UdpGrade::NoUdp,
        dl_mbps: Some(85.0),
        dl_sec: Some(0.5),
        general_score: 50.0,
        discord_score: -500.0,
        error: None,
        tested_at_utc: None,
    };
    let ranked = rank_benchmark_results(&[node], 5);
    assert!(ranked.discord_fallback);
    assert!(ranked.discord_fallback_reason.is_some());
    assert_eq!(ranked.top_discord_nodes.len(), 1);
    assert_eq!(ranked.top_discord_nodes[0].id, 1);
}

#[test]
fn config_sig_preserves_winner_across_row_reordering_and_rejects_substitution() {
    let orig = parse_proxy_uri_list(&format!("{URI_VLESS_A}\n{URI_HY2_B}"), ParseOptions::default()).candidates;
    let vless_orig = &orig[0];
    assert_eq!(vless_orig.id, 1);

    // Reorder: Hy2 is now id=1, VLESS is now id=2, config_sig stays identical
    let reordered = parse_proxy_uri_list(&format!("{URI_HY2_B}\n{URI_VLESS_A}"), ParseOptions::default()).candidates;
    let reordered_lookup = build_candidate_lookup(&reordered);

    let winner = BenchNodeResult {
        id: vless_orig.id,
        protocol: vless_orig.protocol,
        name: vless_orig.name.clone(),
        addr: vless_orig.addr.clone(),
        port: vless_orig.port,
        net: vless_orig.net.clone(),
        flow: vless_orig.flow.clone(),
        has_obfs: false,
        mport: String::new(),
        config_sig: vless_orig.config_sig.clone(),
        alive: true,
        https_ok: 4,
        https_avg_ms: Some(42.0),
        https_max_ms: Some(48.0),
        exit_country: "DE".to_string(),
        colo: "FRA".to_string(),
        udp: compute_udp_stats(&[40.0, 41.2, 40.8, 41.0], 4),
        udp_grade: UdpGrade::A,
        dl_mbps: Some(95.0),
        dl_sec: Some(0.42),
        general_score: 150.0,
        discord_score: 180.0,
        error: None,
        tested_at_utc: None,
    };

    let cfg = build_sing_box_config(
        SingBoxPreset::Gaming,
        std::slice::from_ref(&winner),
        std::slice::from_ref(&winner),
        std::slice::from_ref(&winner),
        &reordered_lookup,
        &["198.51.100.0/24".to_string()],
        None,
        &RoutingConfig::default(),
        std::path::Path::new("generated"),
    )
    .unwrap();

    let outbounds = cfg["outbounds"].as_array().unwrap();
    let proxy_auto = outbounds.iter().find(|o| o["tag"] == "proxy-auto").unwrap();
    assert_eq!(proxy_auto["outbounds"], serde_json::json!(["vless-2"]));
    let resolved_ob = outbounds.iter().find(|o| o["tag"] == "vless-2").unwrap();
    assert_eq!(resolved_ob["server"], "203.0.113.10");

    // Substitute node at same position -> MUST fail with ConfigSigMismatch
    let replaced = parse_proxy_uri_list(&format!("{URI_VLESS_MODIFIED}\n{URI_HY2_B}"), ParseOptions::default()).candidates;
    let replaced_lookup = build_candidate_lookup(&replaced);
    let err = build_sing_box_config(
        SingBoxPreset::Gaming,
        std::slice::from_ref(&winner),
        std::slice::from_ref(&winner),
        std::slice::from_ref(&winner),
        &replaced_lookup,
        &[],
        None,
        &RoutingConfig::default(),
        std::path::Path::new("generated"),
    )
    .unwrap_err();
    assert!(err.to_string().to_ascii_lowercase().contains("configsig"));
}

struct MockBenchRunner {
    calls: AtomicUsize,
}

impl BenchRunner for MockBenchRunner {
    fn execute(
        &self,
        candidates: &[NodeCandidate],
        _routing_config: &RoutingConfig,
        _opts: &BenchmarkOptions,
        _target_probes: usize,
        udp_count: usize,
        _dl_bytes: usize,
        _concurrency: usize,
        _probe_timeout_ms: u64,
    ) -> throne_core::Result<BenchRunnerOutput> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut measurements = HashMap::new();
        for c in candidates {
            measurements.insert(
                c.id,
                RawNodeMeasurement {
                    https_ok: 4,
                    https_avg_ms: Some(38.0),
                    https_max_ms: Some(44.0),
                    exit_country: "DE".to_string(),
                    colo: "FRA".to_string(),
                    udp: compute_udp_stats(&[40.0, 41.0, 40.5, 41.2], udp_count.min(4)),
                    dl_mbps: Some(92.5),
                    dl_sec: Some(0.45),
                    error: None,
                },
            );
        }
        Ok(BenchRunnerOutput {
            physical_interface: PhysicalInterface {
                interface_name: "Ethernet".to_string(),
                ipv4: "192.168.1.20".to_string(),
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

#[test]
fn benchmark_blocks_placeholder_sources_before_spawning_and_runs_with_mock_runner() {
    let tmp = std::env::temp_dir().join(format!("throne-rs-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // 1. Placeholder-only file must be blocked BEFORE runner executes
    let placeholder_file = tmp.join("placeholders.txt");
    fs::write(&placeholder_file, format!("{URI_VLESS_A}\n{URI_HY2_B}\n")).unwrap();

    let runner = MockBenchRunner {
        calls: AtomicUsize::new(0),
    };
    let err = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(placeholder_file),
            out_dir: Some(tmp.join("out")),
            mode: BenchmarkMode::Hourly,
            ..BenchmarkOptions::default()
        },
        &runner,
    )
    .unwrap_err();
    assert!(err.to_string().to_ascii_lowercase().contains("placeholder"));
    assert_eq!(runner.calls.load(Ordering::SeqCst), 0, "Runner must NOT be invoked on placeholders");

    // 2. Non-placeholder test fixture (using RFC 1918 local lab address + non-placeholder token) runs end-to-end and generates configs
    let lab_file = tmp.join("lab.txt");
    let lab_uri = format!("{}://{}@{}:30443/?sni=lab.local#LAB-DE-01", "hysteria2", "lab-fixture-token", "10.250.0.10");
    fs::write(&lab_file, format!("{lab_uri}\n")).unwrap();

    let report = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(lab_file.clone()),
            out_dir: Some(tmp.join("out")),
            mode: BenchmarkMode::Full,
            ..BenchmarkOptions::default()
        },
        &runner,
    )
    .unwrap();
    assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
    assert_eq!(report.alive_count, 1);
    assert!(tmp.join("out/benchmark-latest.json").is_file());

    let gen = generate_all_configs(&GenerateConfigsOptions {
        input: Some(lab_file.clone()),
        out_dir: Some(tmp.join("out")),
        skip_sing_box_validation: true,
        ..GenerateConfigsOptions::default()
    })
    .unwrap();
    assert_eq!(gen.node_count, 1);
    assert!(gen.gaming_path.is_file());
    assert!(gen.work_path.is_file());
    assert!(gen.share_path.is_file());

    // A validator that cannot launch must not replace an earlier working set.
    for path in [&gen.gaming_path, &gen.work_path, &gen.share_path, &gen.all_share_path] {
        fs::write(path, "previous").unwrap();
    }
    let invalid = tmp.join("invalid-validator.exe");
    fs::write(&invalid, []).unwrap();
    let err = generate_all_configs(&GenerateConfigsOptions {
        input: Some(lab_file),
        out_dir: Some(tmp.join("out")),
        sing_box_exe: Some(invalid),
        ..GenerateConfigsOptions::default()
    }).unwrap_err();
    assert!(matches!(err, throne_core::CoreError::Process(_)));
    for path in [&gen.gaming_path, &gen.work_path, &gen.share_path, &gen.all_share_path] {
        assert_eq!(fs::read_to_string(path).unwrap(), "previous");
    }

    // Bench-only snapshots must not claim success when the last probe failed.
    let mut failed = report;
    failed.alive_count = 0;
    for (bypass_ok, expected) in [(true, "degraded"), (false, "no-network")] {
        failed.bypass_check.ok = bypass_ok;
        fs::write(tmp.join("out/benchmark-latest.json"), serde_json::to_vec(&failed).unwrap()).unwrap();
        let status = throne_core::collect_status_with_context(
            Some(&tmp.join("out")), "", Some(Default::default()), None, None,
        );
        assert_eq!(status.status.as_str(), expected);
        assert!(status.top_nodes.is_empty());
    }


    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn parses_cloudflare_trace_and_summarizes_probe_failures() {
    let (loc, colo) = parse_cloudflare_trace("fl=123f45\nh=one.one.one.one\ncolo=FRA\nloc=DE\n");
    assert_eq!(loc, "DE");
    assert_eq!(colo, "FRA");

    let summary = summarize_probe_failures(&[
        Some("https timeout"),
        Some("connect timeout"),
        Some("socks5 reply error code 5"),
        Some("tls handshake failed"),
        Some("unexpected eof"),
        None,
    ]);
    assert_eq!(summary.get("timeout"), Some(&2));
    assert_eq!(summary.get("socks reply 5"), Some(&1));
    assert_eq!(summary.get("tls"), Some(&1));
    assert_eq!(summary.get("eof/reset"), Some(&1));
}

#[test]
fn generator_and_runtime_config_emit_identical_inline_valve_cidrs_from_json_only() {
    use throne_core::{build_live_sing_box_config, LiveConfigOptions, LiveProfile};

    let tmp = std::env::temp_dir().join(format!(
        "throne-rs-valve-json-parity-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);

    let extract_valve_direct_cidrs = |cfg: &serde_json::Value| -> Option<Vec<String>> {
        cfg["route"]["rules"]
            .as_array()?
            .iter()
            .find(|r| {
                r.get("outbound").and_then(|v| v.as_str()) == Some("direct")
                    && r.get("ip_cidr").and_then(|v| v.as_array()).is_some()
            })
            .and_then(|r| r.get("ip_cidr").and_then(|v| v.as_array()))
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
    };

    let lab_uri = format!(
        "{}://{}@{}:30443/?sni=lab.local#LAB-DE-VALVE",
        "hysteria2", "lab-fixture-valve", "10.250.0.55"
    );

    // Test BOTH JSON artifact formats (valve-sdr-cidrs.json AND valve-sdr.json) with NO .txt and NO .srs.
    for (case_name, json_filename, json_body) in [
        (
            "cidrs-json",
            "valve-sdr-cidrs.json",
            serde_json::json!({
                "cidrs": ["198.51.100.0/25", "198.51.100.128/25", "203.0.113.0/24"]
            }),
        ),
        (
            "ruleset-json",
            "valve-sdr.json",
            serde_json::json!({
                "version": 3,
                "rules": [{ "ip_cidr": ["198.51.100.0/25", "198.51.100.128/25", "203.0.113.0/24"] }]
            }),
        ),
    ] {
        let case_dir = tmp.join(case_name);
        let out_dir = case_dir.join("out");
        fs::create_dir_all(&out_dir).unwrap();

        let nodes_path = case_dir.join("nodes.txt");
        fs::write(&nodes_path, format!("{lab_uri}\n")).unwrap();
        fs::write(
            out_dir.join(json_filename),
            serde_json::to_string_pretty(&json_body).unwrap(),
        )
        .unwrap();
        assert!(!out_dir.join("valve-sdr-cidrs.txt").exists());
        assert!(!out_dir.join("valve-sdr.srs").exists());

        let runner = MockBenchRunner {
            calls: AtomicUsize::new(0),
        };
        let report = run_benchmark_with_runner(
            &BenchmarkOptions {
                input: Some(nodes_path.clone()),
                out_dir: Some(out_dir.clone()),
                mode: BenchmarkMode::Full,
                ..BenchmarkOptions::default()
            },
            &runner,
        )
        .unwrap();

        let candidates = parse_proxy_uri_list(&lab_uri, ParseOptions::default()).candidates;
        let live = build_live_sing_box_config(
            &LiveConfigOptions {
                profile: LiveProfile::Gaming,
                routing: RoutingConfig::default(),
                out_dir: Some(out_dir.clone()),
                valve_srs_path: Some(out_dir.join("valve-sdr.srs")),
                clash_api_port: 19191,
                clash_api_secret: "test-secret-0123456789abcdef".to_string(),
                ..LiveConfigOptions::default()
            },
            &candidates,
            Some(&report),
        )
        .unwrap();

        let gen = generate_all_configs(&GenerateConfigsOptions {
            input: Some(nodes_path.clone()),
            out_dir: Some(out_dir.clone()),
            skip_sing_box_validation: true,
            ..GenerateConfigsOptions::default()
        })
        .unwrap();

        let gaming_cfg: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&gen.gaming_path).unwrap()).unwrap();
        let work_cfg: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&gen.work_path).unwrap()).unwrap();

        let live_cidrs = extract_valve_direct_cidrs(&live.config)
            .expect("live runtime config must emit inline Valve SDR ip_cidr rule");
        let gaming_cidrs = extract_valve_direct_cidrs(&gaming_cfg)
            .expect("exported Gaming config must emit inline Valve SDR ip_cidr rule");
        let work_cidrs = extract_valve_direct_cidrs(&work_cfg)
            .expect("exported Work config must emit inline Valve SDR ip_cidr rule");

        assert_eq!(live_cidrs, vec!["198.51.100.0/24", "203.0.113.0/24"]);
        assert_eq!(gaming_cidrs, live_cidrs);
        assert_eq!(work_cidrs, live_cidrs);
        assert_eq!(gen.valve_cidr_count, live_cidrs.len());

        // When routing.valve_sdr_enabled = false, neither live nor exported configs emit Valve CIDRs.
        let disabled_routing_path = case_dir.join("routing-disabled.json");
        fs::write(
            &disabled_routing_path,
            serde_json::json!({ "valveSdrEnabled": false }).to_string(),
        )
        .unwrap();
        let mut disabled_routing = RoutingConfig::default();
        disabled_routing.valve_sdr_enabled = false;
        let live_disabled = build_live_sing_box_config(
            &LiveConfigOptions {
                profile: LiveProfile::Gaming,
                routing: disabled_routing,
                out_dir: Some(out_dir.clone()),
                valve_srs_path: Some(out_dir.join("valve-sdr.srs")),
                clash_api_port: 19192,
                clash_api_secret: "test-secret-0123456789abcdef".to_string(),
                ..LiveConfigOptions::default()
            },
            &candidates,
            Some(&report),
        )
        .unwrap();
        let gen_disabled = generate_all_configs(&GenerateConfigsOptions {
            input: Some(nodes_path),
            config_path: Some(disabled_routing_path),
            out_dir: Some(out_dir),
            skip_sing_box_validation: true,
            ..GenerateConfigsOptions::default()
        })
        .unwrap();
        let gaming_disabled: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&gen_disabled.gaming_path).unwrap()).unwrap();
        let work_disabled: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&gen_disabled.work_path).unwrap()).unwrap();
        assert_eq!(gen_disabled.valve_cidr_count, 0);
        assert!(extract_valve_direct_cidrs(&live_disabled.config).is_none());
        assert!(extract_valve_direct_cidrs(&gaming_disabled).is_none());
        assert!(extract_valve_direct_cidrs(&work_disabled).is_none());
    }

    let _ = fs::remove_dir_all(&tmp);
}
