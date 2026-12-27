use std::fs;
use std::path::Path;

use serde_json::json;
use throne_core::{
    build_candidate_lookup, build_candidate_signature, build_sing_box_config, classify_udp_quality,
    collapse_cidrs, compute_udp_stats, format_node_tag, merge_routing_config, parse_hysteria2_uri,
    parse_mport_to_server_ports, parse_proxy_uri_list, parse_vless_uri, range_to_cidrs,
    render_status_html, scan_content_for_leaks, to_share_link, BenchNodeResult, HourlyRunStatus,
    ParseOptions, ProxyProtocol, RoutingConfig, RoutingOverrides, SingBoxPreset, StatusHtmlInput,
    UdpGrade, UdpStats,
};

#[test]
fn vless_share_link_roundtrip_preserves_reality_ws_grpc_and_ipv6() {
    let v6_reality = "vless://00000000-0000-0000-0000-000000000000@[2001:db8::42]:8443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=r.example.com&fp=firefox&pbk=REPLACE_ME_KEY&sid=12ab&type=tcp&packetEncoding=xudp#V6-Reality";
    let parsed = parse_vless_uri(v6_reality, 1).unwrap().unwrap();
    let link = to_share_link(&parsed.raw, None).unwrap();
    assert!(link.contains("@[2001:db8::42]:8443?"));
    let again = parse_vless_uri(&link, 2).unwrap().unwrap();
    assert_eq!(again.config_sig, parsed.config_sig);
    assert_eq!(again.addr, "2001:db8::42");

    let ws_uri = "vless://00000000-0000-0000-0000-000000000000@203.0.113.22:443?security=tls&type=ws&path=%2Fchat&host=cdn.example.com&sni=cdn.example.com#WS-Node";
    let ws = parse_vless_uri(ws_uri, 3).unwrap().unwrap();
    let ws_link = to_share_link(&ws.raw, Some("Custom Label")).unwrap();
    let ws_again = parse_vless_uri(&ws_link, 4).unwrap().unwrap();
    assert_eq!(ws_again.config_sig, ws.config_sig);
    assert_eq!(ws_again.name, "Custom Label");
}

#[test]
fn config_sig_changes_when_port_sni_or_pbk_changes_but_not_on_label_change() {
    let base = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?security=reality&sni=a.example.com&pbk=REPLACE_ME_1&sid=aa#LabelOne";
    let renamed = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?security=reality&sni=a.example.com&pbk=REPLACE_ME_1&sid=aa#DifferentLabel";
    let diff_port = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:8443?security=reality&sni=a.example.com&pbk=REPLACE_ME_1&sid=aa#LabelOne";
    let diff_pbk = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?security=reality&sni=a.example.com&pbk=REPLACE_ME_2&sid=aa#LabelOne";

    let c_base = parse_vless_uri(base, 1).unwrap().unwrap();
    let c_ren = parse_vless_uri(renamed, 99).unwrap().unwrap();
    let c_port = parse_vless_uri(diff_port, 1).unwrap().unwrap();
    let c_pbk = parse_vless_uri(diff_pbk, 1).unwrap().unwrap();

    assert_eq!(build_candidate_signature(&c_base.raw), c_ren.config_sig);
    assert_ne!(c_base.config_sig, c_port.config_sig);
    assert_ne!(c_base.config_sig, c_pbk.config_sig);
}

#[test]
fn parse_mport_ignores_inverted_or_zero_ranges() {
    assert_eq!(parse_mport_to_server_ports("0,31000-30000,443,1000:1010"), vec!["443:443", "1000:1010"]);
}

#[test]
fn parse_hysteria2_supports_user_colon_password_auth() {
    let uri = "hysteria2://REPLACE_ME_USER:REPLACE_ME_SECRET@198.51.100.30:443/?sni=hy.example.com#AuthPair";
    let c = parse_hysteria2_uri(uri, 1).unwrap().unwrap();
    assert_eq!(c.raw.bean.password, "REPLACE_ME_USER:REPLACE_ME_SECRET");
}

#[test]
fn parse_proxy_uri_list_allows_non_tcp_vless_when_option_enabled() {
    let ws = "vless://00000000-0000-0000-0000-000000000000@203.0.113.15:443?security=tls&type=ws&path=/ws#WS";
    let strict = parse_proxy_uri_list(ws, ParseOptions::default());
    assert_eq!(strict.candidates.len(), 0);
    assert_eq!(strict.skipped_breakdown.unsupported_transport, 1);

    let relaxed = parse_proxy_uri_list(
        ws,
        ParseOptions {
            dedupe_by_endpoint: true,
            include_non_tcp_vless: true,
        },
    );
    assert_eq!(relaxed.candidates.len(), 1);
}

#[test]
fn collapse_cidrs_handles_empty_disjoint_and_range_decomposition() {
    let empty: Vec<&str> = Vec::new();
    assert!(collapse_cidrs(&empty).unwrap().is_empty());

    let disjoint = collapse_cidrs(&["198.51.100.0/24", "203.0.113.0/24"]).unwrap();
    assert_eq!(disjoint, vec!["198.51.100.0/24", "203.0.113.0/24"]);

    let rng = range_to_cidrs(0xc6336400, 0xc6336403);
    assert_eq!(rng, vec!["198.51.100.0/30"]);
}

#[test]
fn routing_validates_remote_and_local_rule_sets() {
    let cfg = merge_routing_config(
        &json!({
            "ruleSets": [
                { "tag": "geo-direct", "type": "remote", "url": "https://example.com/rs.srs", "outbound": "direct", "dnsDirect": true },
                { "tag": "local-rs", "type": "local", "path": "rules/local.srs", "outbound": "proxy" }
            ]
        }),
        &RoutingOverrides::default(),
    )
    .unwrap();
    assert_eq!(cfg.rule_sets.len(), 2);
    assert_eq!(cfg.rule_sets[0].download_detour.as_deref(), Some("proxy-auto"));
    assert!(cfg.rule_sets[0].dns_direct);
    assert_eq!(cfg.rule_sets[1].outbound, "proxy");

    // Missing url on remote rule set must fail
    assert!(merge_routing_config(
        &json!({ "ruleSets": [{ "tag": "bad", "type": "remote" }] }),
        &RoutingOverrides::default()
    )
    .is_err());

    // Missing path on local rule set must fail
    assert!(merge_routing_config(
        &json!({ "ruleSets": [{ "tag": "bad", "type": "local" }] }),
        &RoutingOverrides::default()
    )
    .is_err());
}

#[test]
fn work_preset_prioritizes_vless_pool_and_includes_custom_rule_sets_and_dns_rules() {
    let vless_uri = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?security=reality&pbk=REPLACE_ME_1&type=tcp#EU-VLESS";
    let hy2_uri = "hysteria2://REPLACE_ME_PASS@198.51.100.20:30443/?sni=hy.example.com#EU-HY2";
    let list = parse_proxy_uri_list(&format!("{vless_uri}\n{hy2_uri}"), ParseOptions::default());
    let lookup = build_candidate_lookup(&list.candidates);

    let vless_res = BenchNodeResult {
        id: list.candidates[0].id,
        protocol: ProxyProtocol::Vless,
        name: "EU-VLESS".to_string(),
        addr: "203.0.113.10".to_string(),
        port: 443,
        net: "tcp".to_string(),
        flow: String::new(),
        has_obfs: false,
        mport: String::new(),
        config_sig: list.candidates[0].config_sig.clone(),
        alive: true,
        https_ok: 4,
        https_avg_ms: Some(45.0),
        https_max_ms: Some(50.0),
        exit_country: "DE".to_string(),
        colo: "FRA".to_string(),
        udp: compute_udp_stats(&[40.0, 41.0, 40.5, 41.0], 4),
        udp_grade: UdpGrade::A,
        dl_mbps: Some(80.0),
        dl_sec: Some(0.5),
        general_score: 110.0,
        discord_score: 160.0,
        error: None,
        tested_at_utc: None,
    };
    let hy2_res = BenchNodeResult {
        id: list.candidates[1].id,
        protocol: ProxyProtocol::Hysteria2,
        name: "EU-HY2".to_string(),
        addr: "198.51.100.20".to_string(),
        port: 30443,
        net: "udp".to_string(),
        flow: String::new(),
        has_obfs: false,
        mport: String::new(),
        config_sig: list.candidates[1].config_sig.clone(),
        alive: true,
        https_ok: 4,
        https_avg_ms: Some(35.0),
        https_max_ms: Some(40.0),
        exit_country: "FI".to_string(),
        colo: "HEL".to_string(),
        udp: compute_udp_stats(&[35.0, 36.0, 35.5, 36.0], 4),
        udp_grade: UdpGrade::A,
        dl_mbps: Some(115.0),
        dl_sec: Some(0.35),
        general_score: 155.0,
        discord_score: 185.0,
        error: None,
        tested_at_utc: None,
    };

    let routing = merge_routing_config(
        &json!({
            "directDomains": ["direct.example.com"],
            "directDomainSuffixes": ["local"],
            "ruleSets": [
                { "tag": "custom-direct", "type": "remote", "url": "https://example.com/rs.srs", "outbound": "direct", "dnsDirect": true }
            ]
        }),
        &RoutingOverrides::default(),
    )
    .unwrap();

    let work_cfg = build_sing_box_config(
        SingBoxPreset::Work,
        std::slice::from_ref(&hy2_res),
        &[hy2_res.clone(), vless_res.clone()],
        std::slice::from_ref(&vless_res),
        &lookup,
        &["198.51.100.0/24".to_string()],
        None,
        &routing,
        Path::new("generated"),
    )
    .unwrap();

    let outbounds = work_cfg["outbounds"].as_array().unwrap();
    let proxy_auto = outbounds.iter().find(|o| o["tag"] == "proxy-auto").unwrap();
    assert_eq!(proxy_auto["outbounds"], json!(["vless-1"]));
    let discord_auto = outbounds.iter().find(|o| o["tag"] == "discord-auto").unwrap();
    assert_eq!(discord_auto["outbounds"], json!(["hy2-2"]));
    assert!(work_cfg["dns"]["rules"].as_array().unwrap().len() >= 3);
}

#[test]
fn format_node_tag_handles_partial_loss_with_jitter_and_missing_dl() {
    let udp = UdpStats {
        ok: 19,
        sent: 20,
        loss_pct: 5.0,
        avg_ms: Some(48.0),
        p95_ms: Some(55.0),
        jitter_ms: Some(6.25),
        error: None,
    };
    let q = classify_udp_quality(&udp);
    assert_eq!(q.grade, UdpGrade::B);
    let tag = format_node_tag(None, Some(50.0), &udp, "EU-Node");
    assert_eq!(tag, "[B HTTPS | JIT 6.25ms L5%] EU-Node");
}

#[test]
fn status_html_renders_empty_degraded_and_no_network_states_cleanly() {
    let empty_html = render_status_html(&StatusHtmlInput {
        state: None,
        bench: None,
        valve_meta: None,
        scheduler: None,
        throne_process: None,
        active_profile_name: None,
        generated_at_utc: Some("2026-06-01T12:00:00.000Z"),
    });
    assert!(empty_html.contains("class=\"health empty\""));
    assert!(empty_html.contains("No benchmarked nodes recorded yet."));

    let no_net_state = throne_core::HourlyState {
        schema_version: 1,
        updated_at_utc: "2026-06-01T11:00:00.000Z".to_string(),
        last_attempt_at_utc: "2026-06-01T12:00:00.000Z".to_string(),
        last_status: HourlyRunStatus::NoNetwork,
        run_count: 1,
        last_summary: None,
        history: Vec::new(),
        nodes: Default::default(),
    };
    let no_net_html = render_status_html(&StatusHtmlInput {
        state: Some(&no_net_state),
        bench: None,
        valve_meta: None,
        scheduler: None,
        throne_process: None,
        active_profile_name: None,
        generated_at_utc: Some("2026-06-01T12:00:00.000Z"),
    });
    assert!(no_net_html.contains("class=\"health no-network\""));
    assert!(no_net_html.contains("No-Network"));
}

#[test]
fn leak_scanner_detects_subscription_url_and_obfs_secret() {
    let sub_line = ["https://panel.realhost.net/", "sub/v1?token=", "supersecretvalue123"].join("");
    let obfs_line = ["obfs-", "password=", "MyVerySecretObfsKey1234"].join("");
    let content = format!("{sub_line}\n{obfs_line}");
    let findings = scan_content_for_leaks("src/config.rs", &content, None);
    let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"subscription-url"));
    assert!(rules.contains(&"obfs-password"));
}

#[test]
fn routing_config_rejects_non_object_root_and_bad_direct_process_regex() {
    assert!(merge_routing_config(&json!([]), &RoutingOverrides::default()).is_err());
    assert!(merge_routing_config(
        &json!({ "directProcessPathRegex": ["(unclosed"] }),
        &RoutingOverrides::default()
    )
    .is_err());
    let def = RoutingConfig::default();
    assert_eq!(def.direct_dns_server, "1.1.1.1");
}

#[test]
fn build_sing_box_config_errors_on_zero_valid_outbounds() {
    let lookup = build_candidate_lookup(&[]);
    let err = build_sing_box_config(
        SingBoxPreset::Gaming,
        &[],
        &[],
        &[],
        &lookup,
        &[],
        None,
        &RoutingConfig::default(),
        Path::new("generated"),
    )
    .unwrap_err();
    assert!(err.to_string().contains("0 alive/valid outbounds"));
}

#[test]
fn temp_dir_cleanup_sanity_for_config_generation_missing_bench() {
    let tmp = std::env::temp_dir().join(format!("throne-rs-nobench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let err = throne_core::generate_all_configs(&throne_core::GenerateConfigsOptions {
        out_dir: Some(tmp.clone()),
        ..Default::default()
    })
    .unwrap_err();
    assert!(err.to_string().contains("benchmark-latest.json"));
    let _ = fs::remove_dir_all(&tmp);
}
