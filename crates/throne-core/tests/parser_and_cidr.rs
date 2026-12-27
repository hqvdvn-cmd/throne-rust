use std::fs;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::json;
use throne_core::{
    aggregate_relays_to_cidrs, build_valve_rule_set_json, cidr_to_range, collapse_cidrs,
    decode_subscription_text, detect_physical_interface_from_list, extract_relay_ips_from_sdr_json,
    filter_candidates, ip_to_u32, is_placeholder_candidate, load_nodes_from_nekobox,
    merge_routing_config, normalize_direct_dns, normalize_remote_dns, parse_hysteria2_uri,
    parse_mport_to_server_ports, parse_proxy_uri_list, parse_shadowsocks_uri, parse_trojan_uri,
    parse_tuic_uri, parse_vless_uri, parse_vmess_uri, strip_metric_prefix,
    to_share_link, to_sing_box_outbound, u32_to_ip, write_valve_sdr_artifacts, NetworkAdapter,
    NodeFilterConfig, ParseOptions, ProxyProtocol, RoutingOverrides, ValveAppStat,
};

const URI_VLESS_REALITY: &str = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=node.example.com&fp=chrome&pbk=REPLACE_ME_PBK&sid=abcd&type=tcp&packetEncoding=xudp#EU-DE-Reality";
const URI_VLESS_WS: &str = "vless://00000000-0000-0000-0000-000000000000@203.0.113.11:443?security=tls&sni=ws.example.com&type=ws&path=%2Fws&host=ws.example.com#EU-WS";
const URI_VLESS_GRPC: &str = "vless://00000000-0000-0000-0000-000000000000@203.0.113.12:443?security=tls&sni=grpc.example.com&type=grpc&serviceName=tunSvc#EU-GRPC";
const URI_HY2: &str = "hy2://REPLACE_ME_PASS@198.51.100.20:30443/?sni=hy.example.com&obfs=salamander&obfs-password=REPLACE_ME_OBFS&mport=30000-31000,32000&up=50&down=200#EU-FI-Hy2";
const URI_HY2_IPV6: &str = "hysteria2://REPLACE_ME_PASS@[2001:db8::10]:443/?sni=v6.example.com#EU-V6-Hy2";

#[test]
fn parses_vless_variants_and_rejects_reality_without_pbk() {
    let c = parse_vless_uri(URI_VLESS_REALITY, 1)
        .unwrap()
        .expect("valid vless reality");
    assert_eq!(c.protocol, ProxyProtocol::Vless);
    assert_eq!(c.addr, "203.0.113.10");
    assert_eq!(c.port, 443);
    assert_eq!(c.net, "tcp");
    assert_eq!(c.flow, "xtls-rprx-vision");
    assert_eq!(c.name, "EU-DE-Reality");
    assert_eq!(c.config_sig.len(), 24);
    assert!(is_placeholder_candidate(&c));

    let ob = to_sing_box_outbound(&c.raw, "vless-1").expect("outbound");
    assert_eq!(ob["type"], "vless");
    assert_eq!(ob["tls"]["reality"]["enabled"], true);
    assert_eq!(ob["tls"]["reality"]["public_key"], "REPLACE_ME_PBK");

    let ws = parse_vless_uri(URI_VLESS_WS, 2).unwrap().expect("ws");
    let ws_ob = to_sing_box_outbound(&ws.raw, "vless-2").expect("ws outbound");
    assert_eq!(ws_ob["transport"]["type"], "ws");
    assert_eq!(ws_ob["transport"]["path"], "/ws");
    assert_eq!(ws_ob["transport"]["headers"]["Host"], "ws.example.com");

    let grpc = parse_vless_uri(URI_VLESS_GRPC, 3).unwrap().expect("grpc");
    let grpc_ob = to_sing_box_outbound(&grpc.raw, "vless-3").expect("grpc outbound");
    assert_eq!(grpc_ob["transport"]["type"], "grpc");
    assert_eq!(grpc_ob["transport"]["service_name"], "tunSvc");

    // Reality without pbk must return None
    let broken = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?security=reality#Bad";
    assert!(parse_vless_uri(broken, 4).unwrap().is_none());
}

#[test]
fn parses_hysteria2_mport_ipv6_and_share_link_brackets() {
    let hy = parse_hysteria2_uri(URI_HY2, 1).unwrap().expect("hy2");
    assert_eq!(hy.protocol, ProxyProtocol::Hysteria2);
    assert_eq!(hy.port, 30443);
    assert!(hy.has_obfs);
    assert_eq!(hy.mport, "30000-31000,32000");

    let ports = parse_mport_to_server_ports(&hy.mport);
    assert_eq!(ports, vec!["30000:31000", "32000:32000"]);

    let ob = to_sing_box_outbound(&hy.raw, "hy2-1").expect("hy2 outbound");
    assert_eq!(ob["server_ports"], json!(["30000:31000", "32000:32000"]));
    assert_eq!(ob["obfs"]["type"], "salamander");
    assert_eq!(ob["up_mbps"], 50);
    assert_eq!(ob["down_mbps"], 200);

    let v6 = parse_hysteria2_uri(URI_HY2_IPV6, 2).unwrap().expect("v6");
    assert_eq!(v6.addr, "2001:db8::10");
    let share = to_share_link(&v6.raw, Some("[A 90M | JIT 1.2ms] EU-V6")).expect("share link");
    assert!(share.contains("@[2001:db8::10]:443/"));
    let reparsed = parse_hysteria2_uri(&share, 99).unwrap().expect("reparse v6");
    assert_eq!(reparsed.addr, "2001:db8::10");
    assert_eq!(reparsed.config_sig, v6.config_sig);
}

#[test]
fn decodes_base64_and_url_safe_subscriptions_and_tracks_skipped_breakdown() {
    let raw = [
        "# comment line",
        URI_VLESS_REALITY,
        URI_VLESS_REALITY, // duplicate endpoint
        URI_VLESS_WS,      // non-tcp transport
        "ssr://REPLACE_ME@example.com:443",
        "not-a-valid-line",
        URI_HY2,
    ]
    .join("\n");

    let b64 = STANDARD.encode(raw.as_bytes());
    let decoded = decode_subscription_text(&b64);
    assert!(decoded.contains("vless://"));

    let url_safe = URL_SAFE_NO_PAD.encode(raw.as_bytes());
    assert!(decode_subscription_text(&url_safe).contains("hy2://"));

    let parsed = parse_proxy_uri_list(&b64, ParseOptions::default());
    assert_eq!(parsed.total_read, 6);
    assert_eq!(parsed.candidates.len(), 2);
    assert_eq!(parsed.skipped_breakdown.duplicate_endpoint, 1);
    assert_eq!(parsed.skipped_breakdown.unsupported_transport, 1);
    assert_eq!(parsed.skipped_breakdown.unsupported_protocol, 1);
    assert_eq!(parsed.skipped_breakdown.invalid_uri, 1);
    assert!(parsed.all_placeholders);
}

#[test]
fn filters_candidates_by_include_and_exclude_regex() {
    let list = parse_proxy_uri_list(&format!("{URI_VLESS_REALITY}\n{URI_HY2}"), ParseOptions::default());
    let filtered = filter_candidates(
        &list.candidates,
        &NodeFilterConfig {
            include_regex: vec!["EU-".to_string()],
            exclude_regex: vec!["FI".to_string()],
        },
    )
    .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "EU-DE-Reality");
}

#[test]
fn strip_metric_prefix_removes_stacked_prefixes_and_preserves_user_tags() {
    assert_eq!(strip_metric_prefix("[OFFLINE] [DE] Frankfurt"), "[DE] Frankfurt");
    assert_eq!(
        strip_metric_prefix("[A 95M | JIT 1.5ms] [noUDP 80M | HTTPS 48ms] [DE] Frankfurt"),
        "[DE] Frankfurt"
    );
    assert_eq!(strip_metric_prefix("[D 50M | LOSS 90%] [OFFLINE] EU-DE-1"), "EU-DE-1");
    assert_eq!(strip_metric_prefix("[95Mbps|UDP 1.5ms] [FI] Helsinki"), "[FI] Helsinki");
}

#[test]
fn cidr_parsing_collapsing_and_valve_sdr_offline_artifacts() {
    assert_eq!(u32_to_ip(ip_to_u32("198.51.100.42").unwrap()), "198.51.100.42");
    assert!(ip_to_u32("999.0.0.1").is_err());
    assert!(cidr_to_range("198.51.100.0/33").is_err());

    let collapsed = collapse_cidrs(&[
        "198.51.100.0/25",
        "198.51.100.128/25",
        "198.51.100.64/26", // overlapping
    ])
    .unwrap();
    assert_eq!(collapsed, vec!["198.51.100.0/24"]);

    let sdr_json = json!({
        "revision": 42,
        "pops": {
            "fra": { "relays": [ { "ipv4": "198.51.100.1" }, { "ipv4": "198.51.100.2" } ] },
            "sto": { "relays": [ { "ipv4": "203.0.113.5" }, { "ipv4": "invalid-ip" } ] }
        }
    });
    let ips = extract_relay_ips_from_sdr_json(&sdr_json);
    assert_eq!(ips.len(), 3);
    let agg = aggregate_relays_to_cidrs(&ips, 24).unwrap();
    assert_eq!(agg, vec!["198.51.100.0/24", "203.0.113.0/24"]);

    let rs = build_valve_rule_set_json(&agg);
    assert_eq!(rs["version"], 3);
    assert_eq!(rs["rules"][0]["ip_cidr"], json!(["198.51.100.0/24", "203.0.113.0/24"]));

    let tmp = std::env::temp_dir().join(format!("throne-rs-valve-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let res = write_valve_sdr_artifacts(
        &tmp,
        &ips,
        vec![ValveAppStat {
            app_id: 1422450,
            name: "Deadlock".to_string(),
            revision: Some(42),
            relay_count: 3,
        }],
        true,
        None,
    )
    .unwrap();
    assert!(!res.meta.compiled_srs);
    assert!(res.meta.total_cidrs >= 8);
    assert!(tmp.join("valve-sdr.json").is_file());
    assert!(tmp.join("valve-sdr-cidrs.txt").is_file());
    assert!(tmp.join("valve-sdr-meta.json").is_file());
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn routing_config_validates_dns_cidrs_and_regexes() {
    // Rejects bare domain name in directDns
    assert!(normalize_direct_dns("dns.google").is_err());
    assert!(normalize_direct_dns("https://dns.google/dns-query").is_err());

    // Accepts IPv4, IPv6, DoH IP, DoT IP
    let d4 = normalize_direct_dns("1.1.1.1").unwrap();
    assert_eq!(d4.server, "1.1.1.1");
    assert_eq!(d4.throne_url, "udp://1.1.1.1");

    let d6 = normalize_direct_dns("2606:4700:4700::1111").unwrap();
    assert_eq!(d6.throne_url, "udp://[2606:4700:4700::1111]");

    let doh = normalize_direct_dns("https://1.1.1.1/dns-query").unwrap();
    assert_eq!(doh.sing_box["type"], "https");
    assert_eq!(doh.sing_box["path"], "/dns-query");

    let dot = normalize_direct_dns("tls://1.1.1.1:853").unwrap();
    assert_eq!(dot.sing_box["type"], "tls");
    assert_eq!(dot.sing_box["server_port"], 853);

    let rem = normalize_remote_dns(&json!("https://1.1.1.1/dns-query")).unwrap();
    assert_eq!(rem.sing_box["detour"], "proxy-auto");

    // Rejects invalid CIDR and invalid regex
    assert!(merge_routing_config(&json!({ "excludeCidrs": ["not-a-cidr"] }), &RoutingOverrides::default()).is_err());
    assert!(merge_routing_config(&json!({ "nodeFilter": { "includeRegex": ["[unclosed"] } }), &RoutingOverrides::default()).is_err());

    // Accepts valid defaults and replaceDefaults
    let cfg = merge_routing_config(
        &json!({ "replaceDefaults": true, "directProcessNames": ["game.exe"] }),
        &RoutingOverrides::default(),
    )
    .unwrap();
    assert_eq!(cfg.direct_process_names, vec!["game.exe"]);
}

#[test]
fn physical_interface_detection_skips_virtualbox_and_honors_route_and_explicit() {
    let adapters = vec![
        NetworkAdapter {
            name: "VirtualBox Host-Only Network".to_string(),
            ipv4: "192.168.56.1".to_string(),
            is_loopback: false,
        },
        NetworkAdapter {
            name: "Host-Only Renamed".to_string(),
            ipv4: "192.168.56.2".to_string(),
            is_loopback: false,
        },
        NetworkAdapter {
            name: "Wi-Fi".to_string(),
            ipv4: "10.0.0.42".to_string(),
            is_loopback: false,
        },
        NetworkAdapter {
            name: "Ethernet 2".to_string(),
            ipv4: "192.168.1.50".to_string(),
            is_loopback: false,
        },
    ];

    let by_route = detect_physical_interface_from_list(&adapters, None, Some("Wi-Fi"))
        .unwrap()
        .unwrap();
    assert_eq!(by_route.interface_name, "Wi-Fi");

    let explicit = detect_physical_interface_from_list(&adapters, Some("ethernet 2"), None)
        .unwrap()
        .unwrap();
    assert_eq!(explicit.interface_name, "Ethernet 2");
    assert_eq!(explicit.ipv4, "192.168.1.50");

    assert!(detect_physical_interface_from_list(&adapters, Some("MissingNIC"), None).is_err());
}

#[test]
fn loads_candidates_from_nekobox_directory() {
    let tmp = std::env::temp_dir().join(format!("throne-rs-neko-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("groups")).unwrap();
    fs::create_dir_all(tmp.join("profiles")).unwrap();

    fs::write(
        tmp.join("groups/1.json"),
        json!({ "name": "TestGroup", "order": [10] }).to_string(),
    )
    .unwrap();
    fs::write(
        tmp.join("profiles/10.json"),
        json!({
            "id": 10,
            "type": "vless",
            "bean": {
                "type": "vless",
                "name": "EU-Neko-10",
                "addr": "203.0.113.55",
                "port": 443,
                "pass": "00000000-0000-0000-0000-000000000000",
                "stream": { "net": "tcp", "sec": "tls", "pbk": "REPLACE_ME_K", "sni": "neko.example.com" }
            }
        })
        .to_string(),
    )
    .unwrap();

    let loaded = load_nodes_from_nekobox(&tmp, Some("TestGroup"), ParseOptions::default()).unwrap();
    assert_eq!(loaded.candidates.len(), 1);
    assert_eq!(loaded.candidates[0].raw.bean.stream.sec, "reality");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn parser_handles_multibyte_utf8_hy2_and_short_strings_without_panicking() {
    // R2-C2: Multibyte UTF-8 characters crossing byte offsets 6 and 8 must never panic.
    let inputs = [
        "hy2://юзер:REPLACE_ME_PASS@example.com:443#node",
        "hy2://aюзер:REPLACE_ME_PASS@example.com:443#mid-char-8",
        "hy2://🛡:REPLACE_ME_PASS@example.com:443#emoji-4byte",
        "HY2://日本語:REPLACE_ME_PASS@example.com:443#upper-scheme",
    ];
    let list_text = format!(
        "{}\nюзер123456\nабв\n🛡🛡\n",
        inputs.join("\n")
    );

    let parsed = parse_proxy_uri_list(&list_text, ParseOptions::default());
    assert_eq!(parsed.candidates.len(), 1, "deduped by same endpoint example.com:443");
    assert_eq!(parsed.candidates[0].protocol, ProxyProtocol::Hysteria2);

    // Parse each individually without dedupe to verify all 4 parse cleanly.
    for uri in inputs {
        let single = parse_proxy_uri_list(uri, ParseOptions::default());
        assert_eq!(single.candidates.len(), 1, "expected 1 parsed candidate for {uri}");
        assert_eq!(single.candidates[0].protocol, ProxyProtocol::Hysteria2);
    }

    // Direct parse_hysteria2_uri on multibyte non-URI strings where byte 6 lands mid-char.
    for non_uri in ["юзер123456", "абвгд", "🛡🛡🛡"] {
        assert!(parse_hysteria2_uri(non_uri, 1).is_err());
    }
}

#[test]
fn parses_trojan_shadowsocks_vmess_tuic_with_stable_sigs_outbounds_and_share_roundtrip() {
    // 1. Trojan (TCP + TLS + SNI + ALPN) and WS variant
    let trojan_uri = "trojan://REPLACE_ME_TROJAN_PASS@203.0.113.30:443?security=tls&sni=tr.example.com&fp=chrome&alpn=h2,http/1.1&type=ws&path=%2Ftr&host=tr.example.com#DE-Trojan";
    let trojan_renamed = "trojan://REPLACE_ME_TROJAN_PASS@203.0.113.30:443?security=tls&sni=tr.example.com&fp=chrome&alpn=h2,http/1.1&type=ws&path=%2Ftr&host=tr.example.com#Different-Label";
    let tr = parse_trojan_uri(trojan_uri, 1).unwrap().expect("trojan parsed");
    let tr2 = parse_trojan_uri(trojan_renamed, 9).unwrap().expect("trojan renamed");
    assert_eq!(tr.protocol, ProxyProtocol::Trojan);
    assert_eq!(tr.protocol.short_tag_prefix(), "trojan");
    assert_eq!(tr.config_sig, tr2.config_sig, "label change must not change config_sig");
    assert!(is_placeholder_candidate(&tr));

    let tr_ob = to_sing_box_outbound(&tr.raw, "trojan-1").expect("trojan outbound");
    assert_eq!(tr_ob["type"], "trojan");
    assert_eq!(tr_ob["server"], "203.0.113.30");
    assert_eq!(tr_ob["server_port"], 443);
    assert_eq!(tr_ob["password"], "REPLACE_ME_TROJAN_PASS");
    assert_eq!(tr_ob["tls"]["enabled"], true);
    assert_eq!(tr_ob["tls"]["server_name"], "tr.example.com");
    assert_eq!(tr_ob["transport"]["type"], "ws");
    assert_eq!(tr_ob["transport"]["path"], "/tr");

    let tr_share = to_share_link(&tr.raw, Some("DE-Trojan")).expect("trojan share link");
    let tr_reparsed = parse_trojan_uri(&tr_share, 2).unwrap().expect("trojan roundtrip");
    assert_eq!(tr_reparsed.config_sig, tr.config_sig);

    // 2. Shadowsocks SIP002 (base64 userinfo) + Legacy full-base64
    let ss_sip_userinfo = URL_SAFE_NO_PAD.encode(b"aes-256-gcm:REPLACE_ME_SS_PASS");
    let ss_sip_uri = format!(
        "ss://{}@203.0.113.31:8388/?plugin=obfs-local%3Bobfs%3Dhttp#NL-SS-SIP",
        ss_sip_userinfo
    );
    let ss_legacy_b64 = STANDARD.encode(b"chacha20-ietf-poly1305:REPLACE_ME_SS_LEG@198.51.100.32:8443");
    let ss_legacy_uri = format!("ss://{}#FI-SS-Legacy", ss_legacy_b64);

    let ss_sip = parse_shadowsocks_uri(&ss_sip_uri, 3).unwrap().expect("ss sip002");
    assert_eq!(ss_sip.protocol, ProxyProtocol::Shadowsocks);
    assert_eq!(ss_sip.addr, "203.0.113.31");
    assert_eq!(ss_sip.port, 8388);
    assert_eq!(ss_sip.raw.bean.method, "aes-256-gcm");
    assert_eq!(ss_sip.raw.bean.plugin, "obfs-local");
    assert_eq!(ss_sip.raw.bean.plugin_opts, "obfs=http");
    assert!(ss_sip.has_obfs);

    let ss_ob = to_sing_box_outbound(&ss_sip.raw, "ss-3").expect("ss outbound");
    assert_eq!(ss_ob["type"], "shadowsocks");
    assert_eq!(ss_ob["method"], "aes-256-gcm");
    assert_eq!(ss_ob["plugin"], "obfs-local");
    assert_eq!(ss_ob["plugin_opts"], "obfs=http");

    let ss_share = to_share_link(&ss_sip.raw, Some("NL-SS-SIP")).expect("ss share");
    let ss_reparsed = parse_shadowsocks_uri(&ss_share, 4).unwrap().expect("ss roundtrip");
    assert_eq!(ss_reparsed.config_sig, ss_sip.config_sig);

    let ss_leg = parse_shadowsocks_uri(&ss_legacy_uri, 5).unwrap().expect("ss legacy");
    assert_eq!(ss_leg.protocol, ProxyProtocol::Shadowsocks);
    assert_eq!(ss_leg.addr, "198.51.100.32");
    assert_eq!(ss_leg.port, 8443);
    assert_eq!(ss_leg.raw.bean.method, "chacha20-ietf-poly1305");
    assert_ne!(ss_leg.config_sig, ss_sip.config_sig);

    // 3. VMess base64 JSON
    let vmess_json = serde_json::json!({
        "v": "2",
        "ps": "US-VMess-WS",
        "add": "203.0.113.33",
        "port": "443",
        "id": "00000000-0000-0000-0000-000000000000",
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "host": "vm.example.com",
        "path": "/vmess",
        "tls": "tls",
        "sni": "vm.example.com"
    });
    let vmess_uri = format!(
        "vmess://{}",
        STANDARD.encode(vmess_json.to_string().as_bytes())
    );
    let vm = parse_vmess_uri(&vmess_uri, 6).unwrap().expect("vmess parsed");
    assert_eq!(vm.protocol, ProxyProtocol::Vmess);
    assert_eq!(vm.name, "US-VMess-WS");
    assert_eq!(vm.addr, "203.0.113.33");
    assert_eq!(vm.port, 443);
    assert!(is_placeholder_candidate(&vm));

    let vm_ob = to_sing_box_outbound(&vm.raw, "vmess-6").expect("vmess outbound");
    assert_eq!(vm_ob["type"], "vmess");
    assert_eq!(vm_ob["uuid"], "00000000-0000-0000-0000-000000000000");
    assert_eq!(vm_ob["security"], "auto");
    assert_eq!(vm_ob["alter_id"], 0);
    assert_eq!(vm_ob["tls"]["enabled"], true);
    assert_eq!(vm_ob["transport"]["type"], "ws");
    assert_eq!(vm_ob["transport"]["path"], "/vmess");

    let vm_share = to_share_link(&vm.raw, None).expect("vmess share");
    let vm_reparsed = parse_vmess_uri(&vm_share, 7).unwrap().expect("vmess roundtrip");
    assert_eq!(vm_reparsed.config_sig, vm.config_sig);

    // 4. TUIC
    let tuic_uri = "tuic://00000000-0000-0000-0000-000000000000:REPLACE_ME_TUIC_PASS@203.0.113.34:443?congestion_control=bbr&alpn=h3&sni=tuic.example.com&udp_relay_mode=native#JP-TUIC";
    let tu = parse_tuic_uri(tuic_uri, 8).unwrap().expect("tuic parsed");
    assert_eq!(tu.protocol, ProxyProtocol::Tuic);
    assert_eq!(tu.net, "udp");
    assert_eq!(tu.raw.bean.congestion_control, "bbr");
    assert_eq!(tu.raw.bean.udp_relay_mode, "native");
    assert_eq!(tu.raw.bean.alpn, vec!["h3".to_string()]);
    assert!(is_placeholder_candidate(&tu));

    let tu_ob = to_sing_box_outbound(&tu.raw, "tuic-8").expect("tuic outbound");
    assert_eq!(tu_ob["type"], "tuic");
    assert_eq!(tu_ob["uuid"], "00000000-0000-0000-0000-000000000000");
    assert_eq!(tu_ob["password"], "REPLACE_ME_TUIC_PASS");
    assert_eq!(tu_ob["congestion_control"], "bbr");
    assert_eq!(tu_ob["udp_relay_mode"], "native");
    assert_eq!(tu_ob["tls"]["alpn"], serde_json::json!(["h3"]));

    let tu_share = to_share_link(&tu.raw, Some("JP-TUIC")).expect("tuic share");
    let tu_reparsed = parse_tuic_uri(&tu_share, 9).unwrap().expect("tuic roundtrip");
    assert_eq!(tu_reparsed.config_sig, tu.config_sig);

    // 5. Combined list parsing includes all 4 new protocols cleanly
    let combined = [trojan_uri, &ss_sip_uri, &ss_legacy_uri, &vmess_uri, tuic_uri].join("\n");
    let parsed = parse_proxy_uri_list(&combined, ParseOptions::default());
    assert_eq!(parsed.candidates.len(), 5);
    assert_eq!(parsed.skipped_unsupported, 0);
}

#[test]
fn sec11_rejects_invalid_ss_methods_tuic_uuid_modes_and_unsupported_transports() {
    use throne_core::ALLOWED_SHADOWSOCKS_METHODS;

    // 1. Shadowsocks method allowlist
    for bad_method in ["rc4-md5", "aes-256-cfb", "chacha20", "evil-cipher"] {
        let userinfo = URL_SAFE_NO_PAD.encode(format!("{bad_method}:REPLACE_ME_PASS").as_bytes());
        let uri = format!("ss://{}@203.0.113.50:8388#BadSS", userinfo);
        assert!(
            parse_shadowsocks_uri(&uri, 1).unwrap().is_none(),
            "SS method {bad_method} must be rejected"
        );
    }
    for good_method in ALLOWED_SHADOWSOCKS_METHODS {
        let uri = if good_method.starts_with("2022-blake3-") {
            format!("ss://{}:REPLACE_ME_KEY@203.0.113.50:8388#GoodSS", good_method)
        } else {
            let ui = URL_SAFE_NO_PAD.encode(format!("{good_method}:REPLACE_ME_PASS").as_bytes());
            format!("ss://{}@203.0.113.50:8388#GoodSS", ui)
        };
        let parsed = parse_shadowsocks_uri(&uri, 1)
            .unwrap()
            .unwrap_or_else(|| panic!("allowed SS method {good_method} must parse"));
        assert!(to_sing_box_outbound(&parsed.raw, "ss-1").is_some());
    }

    // 2. TUIC strict UUID, udp_relay_mode (native|quic), congestion_control (cubic|new_reno|bbr)
    assert!(parse_tuic_uri(
        "tuic://not-a-valid-uuid:REPLACE_ME@203.0.113.51:443?congestion_control=bbr#BadUuid",
        1
    )
    .unwrap()
    .is_none());
    assert!(parse_tuic_uri(
        "tuic://00000000-0000-0000-0000-000000000000:REPLACE_ME@203.0.113.51:443?udp_relay_mode=tcp#BadRelay",
        1
    )
    .unwrap()
    .is_none());
    assert!(parse_tuic_uri(
        "tuic://00000000-0000-0000-0000-000000000000:REPLACE_ME@203.0.113.51:443?congestion_control=reno#BadCC",
        1
    )
    .unwrap()
    .is_none());
    for (cc, relay) in [("cubic", "native"), ("new_reno", "quic"), ("bbr", "")] {
        let q = if relay.is_empty() {
            format!("congestion_control={cc}")
        } else {
            format!("congestion_control={cc}&udp_relay_mode={relay}")
        };
        let uri = format!(
            "tuic://00000000-0000-0000-0000-000000000000:REPLACE_ME@203.0.113.51:443?{q}#OkTuic"
        );
        let parsed = parse_tuic_uri(&uri, 2).unwrap().expect("valid TUIC");
        assert!(to_sing_box_outbound(&parsed.raw, "tuic-2").is_some());
    }

    // 3. VMess rejects unsupported transports (no silent TCP fallback)
    for bad_net in ["kcp", "quic", "xhttp", "splithttp", "httpupgrade"] {
        let payload = json!({
            "v": "2",
            "ps": "BadVMess",
            "add": "203.0.113.52",
            "port": "443",
            "id": "00000000-0000-0000-0000-000000000000",
            "net": bad_net,
            "tls": "tls"
        });
        let uri = format!("vmess://{}", STANDARD.encode(payload.to_string().as_bytes()));
        assert!(
            parse_vmess_uri(&uri, 3).unwrap().is_none(),
            "VMess unsupported transport {bad_net} must be rejected"
        );
    }

    // 4. Trojan rejects unsupported transports (no silent TCP fallback)
    for bad_net in ["kcp", "quic", "xhttp", "splithttp", "h2"] {
        let uri = format!(
            "trojan://REPLACE_ME@203.0.113.53:443?security=tls&type={bad_net}#BadTrojan"
        );
        assert!(
            parse_trojan_uri(&uri, 4).unwrap().is_none(),
            "Trojan unsupported transport {bad_net} must be rejected"
        );
    }
}

#[test]
fn sec12_rejects_control_chars_in_hosts_and_preserves_one_node_per_line_invariant() {
    // Legacy SS with CRLF injected in host must be rejected.
    let legacy_raw = format!(
        "aes-256-gcm:REPLACE_ME\x40evil.example.com\r\n{}://00000000-0000-0000-0000-000000000000\x40203.0.113.99:443:8388",
        "vless"
    );
    let bad_legacy_ss = format!(
        "ss://{}#Injected",
        STANDARD.encode(legacy_raw.as_bytes())
    );
    assert!(parse_shadowsocks_uri(&bad_legacy_ss, 1).unwrap().is_none());

    // SIP002 SS with space or control char in host must be rejected.
    let good_ui = URL_SAFE_NO_PAD.encode(b"aes-256-gcm:REPLACE_ME");
    assert!(
        parse_shadowsocks_uri(&format!("ss://{}@bad host.example.com:8388#Bad", good_ui), 2)
            .unwrap()
            .is_none()
    );

    // VMess JSON with CRLF / slash / query in `add` must be rejected.
    for bad_host in [
        "evil.example.com\r\nsecond",
        "evil.example.com/path",
        "evil.example.com?q=1",
        "evil.example.com#frag",
        "bad host",
    ] {
        let payload = json!({
            "v": "2",
            "ps": "BadHost",
            "add": bad_host,
            "port": "443",
            "id": "00000000-0000-0000-0000-000000000000",
            "net": "tcp"
        });
        let uri = format!("vmess://{}", STANDARD.encode(payload.to_string().as_bytes()));
        assert!(
            parse_vmess_uri(&uri, 3).unwrap().is_none(),
            "VMess bad host {bad_host:?} must be rejected"
        );
    }

    // Even if a RawProfile is manually constructed with CRLF in addr, to_share_link &
    // to_sing_box_outbound refuse it; valid profiles with CRLF in label always serialize to 1 line.
    let mut valid = parse_vless_uri(URI_VLESS_REALITY, 1).unwrap().unwrap();
    let link_with_nl_label = to_share_link(&valid.raw, Some("Line1\r\nLine2")).unwrap();
    assert!(!link_with_nl_label.contains('\r') && !link_with_nl_label.contains('\n'));
    assert_eq!(link_with_nl_label.lines().count(), 1);

    valid.raw.bean.addr = "bad.example.com\r\ninjected".to_string();
    assert!(to_share_link(&valid.raw, None).is_none());
    assert!(to_sing_box_outbound(&valid.raw, "vless-bad").is_none());
}

#[test]
fn sec13_shadowsocks_2022_uses_sip002_plain_percent_encoded_userinfo() {
    // Shadowsocks 2022 method with base64/EIH characters (+, /, =, :) in password.
    let raw_pass = "uJj8+abc/def=:userKey+123/456=";
    let encoded_pass = raw_pass
        .replace('%', "%25")
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
        .replace(':', "%3A");
    let uri = format!(
        "ss://2022-blake3-aes-128-gcm:{}@203.0.113.60:8388#SS2022-Node",
        encoded_pass
    );
    let parsed = parse_shadowsocks_uri(&uri, 1)
        .unwrap()
        .expect("SS2022 URI must parse");
    assert_eq!(parsed.raw.bean.method, "2022-blake3-aes-128-gcm");
    assert_eq!(parsed.raw.bean.password, raw_pass);

    let serialized = to_share_link(&parsed.raw, Some("SS2022-Node")).expect("serialize SS2022");
    assert!(
        serialized.starts_with(&format!("{}://2022-blake3-aes-128-gcm:", "ss")),
        "SS 2022 to_share_link must use plain SIP002 method:percent-encoded-password (got {serialized})"
    );
    assert!(
        !serialized.contains('\r') && !serialized.contains('\n'),
        "serialized link must be single line"
    );
    let reparsed = parse_shadowsocks_uri(&serialized, 2)
        .unwrap()
        .expect("roundtrip SS2022");
    assert_eq!(reparsed.raw.bean.method, "2022-blake3-aes-128-gcm");
    assert_eq!(reparsed.raw.bean.password, raw_pass);
    assert_eq!(reparsed.config_sig, parsed.config_sig);

    // Standard AEAD method continues using base64url userinfo per SIP002.
    let std_ui = URL_SAFE_NO_PAD.encode(b"aes-256-gcm:REPLACE_ME_STD");
    let std_uri = format!("ss://{}@203.0.113.61:8388#Std-SS", std_ui);
    let std_parsed = parse_shadowsocks_uri(&std_uri, 3).unwrap().unwrap();
    let std_share = to_share_link(&std_parsed.raw, Some("Std-SS")).unwrap();
    assert!(
        std_share.starts_with(&format!("ss://{}@", std_ui)),
        "Standard SS method must keep SIP002 base64url userinfo (got {std_share})"
    );
}

#[test]
fn r2_08_nekobox_and_to_share_link_enforce_shared_raw_profile_validation() {
    use std::fs;
    use throne_core::{load_nodes_from_nekobox, validate_raw_profile, RawBean, RawProfile, VlessStream};

    // 1. Direct to_share_link / to_sing_box_outbound / validate_raw_profile reject invalid TUIC UUID
    //    and unsupported VMess transport.
    let bad_tuic = RawProfile {
        id: 10,
        kind: "tuic".to_string(),
        bean: RawBean {
            kind: "tuic".to_string(),
            name: "BadTuic".to_string(),
            addr: "203.0.113.71".to_string(),
            port: 443,
            pass: "not-a-uuid".to_string(),
            password: "REPLACE_ME_PASS".to_string(),
            congestion_control: "bbr".to_string(),
            ..RawBean::default()
        },
    };
    assert!(!validate_raw_profile(&bad_tuic));
    assert!(to_share_link(&bad_tuic, None).is_none());
    assert!(to_sing_box_outbound(&bad_tuic, "tuic-10").is_none());

    let bad_vmess = RawProfile {
        id: 11,
        kind: "vmess".to_string(),
        bean: RawBean {
            kind: "vmess".to_string(),
            name: "BadVMess".to_string(),
            addr: "203.0.113.72".to_string(),
            port: 443,
            pass: "00000000-0000-0000-0000-000000000000".to_string(),
            stream: VlessStream {
                net: "kcp".to_string(),
                sec: "tls".to_string(),
                ..VlessStream::default()
            },
            ..RawBean::default()
        },
    };
    assert!(!validate_raw_profile(&bad_vmess));
    assert!(to_share_link(&bad_vmess, None).is_none());
    assert!(to_sing_box_outbound(&bad_vmess, "vmess-11").is_none());

    // 2. NekoBox directory import must reject bad TUIC UUID and unsupported VMess transport
    //    while still importing valid TUIC and VMess profiles cleanly.
    let dir = std::env::temp_dir().join(format!(
        "throne-r2-08-nekobox-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let groups_dir = dir.join("groups");
    let profiles_dir = dir.join("profiles");
    fs::create_dir_all(&groups_dir).unwrap();
    fs::create_dir_all(&profiles_dir).unwrap();

    fs::write(
        groups_dir.join("0.json"),
        json!({ "id": 0, "name": "TestGroup", "order": [1, 2, 3, 4] }).to_string(),
    )
    .unwrap();

    // Profile 1: TUIC with invalid UUID -> must be skipped.
    fs::write(
        profiles_dir.join("1.json"),
        json!({
            "id": 1,
            "type": "tuic",
            "bean": {
                "type": "tuic",
                "name": "Bad-TUIC-UUID",
                "addr": "203.0.113.81",
                "port": 443,
                "pass": "invalid-uuid-value",
                "password": "REPLACE_ME_PASS",
                "congestionControl": "bbr"
            }
        })
        .to_string(),
    )
    .unwrap();

    // Profile 2: VMess with unsupported transport ("kcp") -> must be skipped.
    fs::write(
        profiles_dir.join("2.json"),
        json!({
            "id": 2,
            "type": "vmess",
            "bean": {
                "type": "vmess",
                "name": "Bad-VMess-KCP",
                "addr": "203.0.113.82",
                "port": 443,
                "pass": "00000000-0000-0000-0000-000000000000",
                "stream": { "net": "kcp", "sec": "tls" }
            }
        })
        .to_string(),
    )
    .unwrap();

    // Profile 3: Valid TUIC -> must be accepted.
    fs::write(
        profiles_dir.join("3.json"),
        json!({
            "id": 3,
            "type": "tuic",
            "bean": {
                "type": "tuic",
                "name": "Valid-TUIC",
                "addr": "203.0.113.83",
                "port": 443,
                "pass": "00000000-0000-0000-0000-000000000000",
                "password": "REPLACE_ME_PASS",
                "congestionControl": "bbr",
                "udpRelayMode": "native"
            }
        })
        .to_string(),
    )
    .unwrap();

    // Profile 4: Valid VMess WS -> must be accepted.
    fs::write(
        profiles_dir.join("4.json"),
        json!({
            "id": 4,
            "type": "vmess",
            "bean": {
                "type": "vmess",
                "name": "Valid-VMess-WS",
                "addr": "203.0.113.84",
                "port": 443,
                "pass": "00000000-0000-0000-0000-000000000000",
                "stream": { "net": "ws", "sec": "tls", "path": "/ws" }
            }
        })
        .to_string(),
    )
    .unwrap();

    let loaded = load_nodes_from_nekobox(&dir, Some("TestGroup"), ParseOptions::default()).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(loaded.total_read, 4);
    assert_eq!(loaded.candidates.len(), 2);
    assert_eq!(loaded.skipped_unsupported, 2);
    assert_eq!(loaded.skipped_breakdown.invalid_uri, 1);
    assert_eq!(loaded.skipped_breakdown.unsupported_transport, 1);
    assert_eq!(loaded.candidates[0].name, "Valid-TUIC");
    assert_eq!(loaded.candidates[1].name, "Valid-VMess-WS");
    assert_eq!(loaded.candidates[1].net, "ws");
}

#[test]
fn r2_09_vmess_and_ss_reject_untrimmed_host_spaces_and_newlines() {
    // 1. VMess JSON with leading/trailing spaces or newline/tab in `add` MUST be rejected
    //    before any trimming occurs.
    for bad_add in [
        " example.com",
        "example.com ",
        " example.com ",
        "example.com\n",
        "\nexample.com",
        "example.com\r",
        "\texample.com",
    ] {
        let payload = json!({
            "v": "2",
            "ps": "UntrimmedHost",
            "add": bad_add,
            "port": "443",
            "id": "00000000-0000-0000-0000-000000000000",
            "net": "tcp"
        });
        let uri = format!("vmess://{}", STANDARD.encode(payload.to_string().as_bytes()));
        assert!(
            parse_vmess_uri(&uri, 1).unwrap().is_none(),
            "VMess host {bad_add:?} must be rejected without trimming"
        );
    }

    // 2. Shadowsocks SIP002 & legacy base64 with leading/trailing space or newline in host/port
    //    MUST be rejected without trimming.
    let good_ui = URL_SAFE_NO_PAD.encode(b"aes-256-gcm:REPLACE_ME_PASS");
    for bad_sip002 in [
        format!("ss://{}@ example.com:8388#LeadingSpace", good_ui),
        format!("ss://{}@example.com :8388#TrailingSpace", good_ui),
        format!("ss://{}@example.com: 8388#PortSpace", good_ui),
        format!("ss://{}@example.com\n:8388#NewlineHost", good_ui),
    ] {
        assert!(
            parse_shadowsocks_uri(&bad_sip002, 2).unwrap().is_none(),
            "SIP002 SS URI {bad_sip002:?} must be rejected"
        );
    }

    for bad_legacy_inner in [
        "aes-256-gcm:REPLACE_ME_PASS@ example.com:8388",
        "aes-256-gcm:REPLACE_ME_PASS@example.com :8388",
        "aes-256-gcm:REPLACE_ME_PASS@ example.com :8388",
        "aes-256-gcm:REPLACE_ME_PASS@example.com\n:8388",
        "aes-256-gcm:REPLACE_ME_PASS@example.com:8388\n",
        "aes-256-gcm:REPLACE_ME_PASS@\texample.com:8388",
    ] {
        let uri = format!("ss://{}#LegacyBad", STANDARD.encode(bad_legacy_inner.as_bytes()));
        assert!(
            parse_shadowsocks_uri(&uri, 3).unwrap().is_none(),
            "Legacy SS payload {bad_legacy_inner:?} must be rejected"
        );
    }
}
