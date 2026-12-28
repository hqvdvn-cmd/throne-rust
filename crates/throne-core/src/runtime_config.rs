use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::benchmark::BenchmarkReport;
use crate::cidr::{collapse_cidrs, subtract_cidrs};
use crate::error::{CoreError, Result};
use crate::generator::{
    assert_no_config_sig_mismatches, build_candidate_lookup, is_alive_node_result,
    resolve_candidate_for_entry, select_top_vless_nodes, CandidateLookup,
};
use crate::parser::{strip_metric_prefix, to_sing_box_outbound, NodeCandidate, ProxyProtocol};
use crate::paths::{atomic_write, ensure_dir, path_to_forward_slashes};
use crate::routing::{
    default_routing_layers, normalize_direct_dns, DefaultRouteAction, LayerOutbound, RoutingConfig,
    RoutingLayer, RoutingMode, DEFAULT_PRIVATE_CIDRS, DEFAULT_TAILSCALE_CIDRS,
};
use crate::scoring::BenchNodeResult;
use crate::status_html::redact_public_text;
use crate::subscriptions::CustomGroup;

pub const DEFAULT_MIXED_PORT: u16 = 2080;
pub const DEFAULT_TUN_MTU: u32 = 1420;
pub const MAX_UNBENCHMARKED_URLTEST_NODES: usize = 20;
const CLASH_SECRET_BYTES: usize = 32;
const MIN_CLASH_SECRET_LEN: usize = 16;

/// Private/LAN source CIDRs allowed to reach `mixed-in` when `allow_lan` is enabled.
/// Any client outside these ranges is explicitly rejected at the top of `route.rules`.
pub const LAN_ALLOWED_SOURCE_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
];

/// Live runtime profile selection for the embedded sing-box VPN engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum LiveProfile {
    #[default]
    Gaming,
    Work,
    AutoSelector,
    SingleNode {
        #[serde(rename = "configSig")]
        config_sig: String,
    },
    Group {
        #[serde(rename = "groupId")]
        group_id: String,
    },
}

impl LiveProfile {
    pub fn kind_str(&self) -> &'static str {
        match self {
            LiveProfile::Gaming => "gaming",
            LiveProfile::Work => "work",
            LiveProfile::AutoSelector => "autoSelector",
            LiveProfile::SingleNode { .. } => "singleNode",
            LiveProfile::Group { .. } => "group",
        }
    }
}

/// How Valve SDR bypass rules were embedded into the generated live config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "camelCase")]
pub enum ValveRuleMode {
    BinarySrs { path: PathBuf },
    InlineCidrs { count: usize },
    None,
}

/// Options controlling live `sing-box 1.14+` runtime config generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveConfigOptions {
    pub profile: LiveProfile,
    pub tun_enabled: bool,
    pub mixed_port: u16,
    pub clash_api_port: u16,
    pub clash_api_secret: String,
    pub valve_srs_path: Option<PathBuf>,
    pub routing: RoutingConfig,
    pub default_interface: Option<String>,
    pub log_level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_node_sigs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_groups: Vec<CustomGroup>,
}

impl Default for LiveConfigOptions {
    fn default() -> Self {
        Self {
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
            group_node_sigs: Vec::new(),
            group_name: None,
            allow_lan: false,
            all_groups: Vec::new(),
        }
    }
}

/// Result of generating a live `sing-box 1.14+` configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct GeneratedLiveConfig {
    pub config: Value,
    pub profile: LiveProfile,
    pub mixed_port: u16,
    pub clash_api_port: u16,
    pub clash_api_secret: String,
    pub selected_node_tags: Vec<String>,
    pub active_node_label: String,
    pub active_node_config_sig: Option<String>,
    pub valve_rule_mode: ValveRuleMode,
}

/// Generate a cryptographically random 32-byte (64 lowercase hex characters) Clash API secret.
pub fn generate_clash_secret() -> Result<String> {
    let mut buf = [0u8; CLASH_SECRET_BYTES];
    getrandom::getrandom(&mut buf)
        .map_err(|e| CoreError::Process(format!("Failed to generate random Clash API secret: {e}")))?;
    Ok(hex::encode(buf))
}

/// Allocate an available ephemeral TCP port strictly on `127.0.0.1`.
pub fn allocate_ephemeral_loopback_port() -> Result<u16> {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
    Ok(listener.local_addr()?.port())
}

/// Update `experimental.clash_api.external_controller` inside a prepared `GeneratedLiveConfig`
/// to bind a freshly allocated ephemeral loopback port (used for startup port-conflict retries).
pub fn rebind_clash_api_port(live_config: &mut GeneratedLiveConfig, new_port: u16) -> Result<()> {
    if new_port == 0 {
        return Err(CoreError::InvalidArgument(
            "clash_api_port must be non-zero (1..=65535).".to_string(),
        ));
    }
    if new_port == live_config.mixed_port {
        return Err(CoreError::InvalidArgument(format!(
            "clash_api_port ({new_port}) must differ from mixed_port ({}).",
            live_config.mixed_port
        )));
    }
    live_config.clash_api_port = new_port;
    if let Some(clash) = live_config
        .config
        .get_mut("experimental")
        .and_then(|e| e.get_mut("clash_api"))
        .and_then(|c| c.as_object_mut())
    {
        clash.insert(
            "external_controller".to_string(),
            json!(format!("127.0.0.1:{new_port}")),
        );
    }
    Ok(())
}

fn validate_log_level(level: &str) -> Result<&'static str> {
    match level.trim().to_ascii_lowercase().as_str() {
        "" | "info" => Ok("info"),
        "trace" => Ok("trace"),
        "debug" => Ok("debug"),
        "warn" | "warning" => Ok("warn"),
        "error" => Ok("error"),
        "fatal" => Ok("fatal"),
        "panic" => Ok("panic"),
        other => Err(CoreError::InvalidArgument(format!(
            "Unsupported sing-box log_level \"{other}\". Expected trace, debug, info, warn, error, fatal, or panic."
        ))),
    }
}

fn parse_cidrs_from_json_value(val: &Value) -> Vec<String> {
    if let Some(arr) = val.as_array() {
        return arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(obj) = val.as_object() {
        if let Some(arr) = obj.get("cidrs").and_then(|v| v.as_array()) {
            return arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(rules) = obj.get("rules").and_then(|v| v.as_array()) {
            let mut out = Vec::new();
            for rule in rules {
                if let Some(arr) = rule.get("ip_cidr").and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            out.push(s.to_string());
                        }
                    }
                }
            }
            return out;
        }
    }
    Vec::new()
}

/// Load and collapse inline Valve SDR CIDRs from the first available artifact across `search_dirs`
/// using the canonical priority order: `valve-sdr-cidrs.json` -> `valve-sdr.json` -> `valve-sdr-cidrs.txt`.
pub fn load_inline_valve_cidrs(search_dirs: &[&Path]) -> Result<Vec<String>> {
    for dir in search_dirs {
        let cidrs_json = dir.join("valve-sdr-cidrs.json");
        if cidrs_json.is_file() {
            let raw = fs::read_to_string(&cidrs_json)?;
            let val: Value = serde_json::from_str(&raw)?;
            let parsed = parse_cidrs_from_json_value(&val);
            if !parsed.is_empty() {
                return collapse_cidrs(&parsed);
            }
        }
    }

    for dir in search_dirs {
        let rules_json = dir.join("valve-sdr.json");
        if rules_json.is_file() {
            let raw = fs::read_to_string(&rules_json)?;
            let val: Value = serde_json::from_str(&raw)?;
            let parsed = parse_cidrs_from_json_value(&val);
            if !parsed.is_empty() {
                return collapse_cidrs(&parsed);
            }
        }
    }

    for dir in search_dirs {
        let txt_path = dir.join("valve-sdr-cidrs.txt");
        if txt_path.is_file() {
            let parsed: Vec<String> = fs::read_to_string(&txt_path)?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if !parsed.is_empty() {
                return collapse_cidrs(&parsed);
            }
        }
    }

    Ok(Vec::new())
}

struct SelectedOutbounds {
    node_outbounds: Vec<Value>,
    all_node_tags: Vec<String>,
    proxy_auto_tags: Vec<String>,
    discord_auto_tags: Vec<String>,
    active_node_label: String,
    active_node_config_sig: Option<String>,
    is_single_node: bool,
}

fn select_outbounds_for_profile(
    profile: &LiveProfile,
    candidates: &[NodeCandidate],
    benchmark: Option<&BenchmarkReport>,
    group_node_sigs: &[String],
    group_name: Option<&str>,
) -> Result<SelectedOutbounds> {
    let lookup = build_candidate_lookup(candidates);

    match profile {
        LiveProfile::SingleNode { config_sig } => {
            let sig = config_sig.trim();
            if sig.is_empty() {
                return Err(CoreError::InvalidArgument(
                    "SingleNode profile requires a non-empty config_sig.".to_string(),
                ));
            }
            let cand = lookup.by_sig.get(sig).ok_or_else(|| {
                CoreError::ConfigSigMismatch(format!(
                    "Node with configSig \"{sig}\" was not found in the current node list."
                ))
            })?;
            let short_tag = format!("{}-{}", cand.protocol.short_tag_prefix(), cand.id);
            let ob = to_sing_box_outbound(&cand.raw, &short_tag).ok_or_else(|| {
                CoreError::NodeSource(format!(
                    "Failed to convert node \"{}\" to a sing-box outbound.",
                    cand.name
                ))
            })?;
            let clean = strip_metric_prefix(&redact_public_text(&cand.name));
            let label = if clean.trim().is_empty() {
                short_tag.clone()
            } else {
                clean.trim().to_string()
            };
            Ok(SelectedOutbounds {
                node_outbounds: vec![ob],
                all_node_tags: vec![short_tag.clone()],
                proxy_auto_tags: vec![short_tag.clone()],
                discord_auto_tags: vec![short_tag],
                active_node_label: label,
                active_node_config_sig: (!cand.config_sig.is_empty())
                    .then(|| cand.config_sig.clone()),
                is_single_node: true,
            })
        }
        LiveProfile::Group { group_id } => {
            let gid = group_id.trim();
            if gid.is_empty() {
                return Err(CoreError::InvalidArgument(
                    "Group profile requires a non-empty groupId.".to_string(),
                ));
            }
            let mut node_outbounds = Vec::new();
            let mut all_node_tags = Vec::new();
            let mut first_config_sig: Option<String> = None;
            let mut seen_sigs = HashSet::new();
            let mut seen_tags = HashSet::new();

            for raw_sig in group_node_sigs {
                let sig = raw_sig.trim();
                if sig.is_empty() || !seen_sigs.insert(sig.to_string()) {
                    continue;
                }
                let Some(cand) = lookup.by_sig.get(sig) else {
                    continue;
                };
                let short_tag = format!("{}-{}", cand.protocol.short_tag_prefix(), cand.id);
                if !seen_tags.insert(short_tag.clone()) {
                    continue;
                }
                let Some(ob) = to_sing_box_outbound(&cand.raw, &short_tag) else {
                    continue;
                };
                if first_config_sig.is_none() && !cand.config_sig.is_empty() {
                    first_config_sig = Some(cand.config_sig.clone());
                }
                node_outbounds.push(ob);
                all_node_tags.push(short_tag);
            }

            if all_node_tags.is_empty() {
                return Err(CoreError::NodeSource(format!(
                    "Custom group \"{gid}\" has 0 valid nodes available."
                )));
            }

            let display_name = group_name
                .map(|n| redact_public_text(n))
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| gid.to_string());
            let active_node_label = format!("{} ({} nodes)", display_name, all_node_tags.len());

            Ok(SelectedOutbounds {
                node_outbounds,
                proxy_auto_tags: all_node_tags.clone(),
                discord_auto_tags: all_node_tags.clone(),
                all_node_tags,
                active_node_label,
                active_node_config_sig: first_config_sig,
                is_single_node: false,
            })
        }
        LiveProfile::Gaming | LiveProfile::Work | LiveProfile::AutoSelector => {
            if let Some(bench) = benchmark {
                select_from_benchmark(profile, bench, &lookup)
            } else {
                select_from_candidates_only(profile, candidates)
            }
        }
    }
}

fn select_from_benchmark(
    profile: &LiveProfile,
    bench: &BenchmarkReport,
    lookup: &crate::generator::CandidateLookup,
) -> Result<SelectedOutbounds> {
    let top_limit = 5usize;
    let top_discord: Vec<BenchNodeResult> = bench
        .top_discord_nodes
        .iter()
        .take(top_limit)
        .cloned()
        .collect();
    let top_general: Vec<BenchNodeResult> = bench
        .top_general_all_nodes
        .iter()
        .take(top_limit)
        .cloned()
        .collect();
    let top_vless = select_top_vless_nodes(bench, top_limit);

    let mut all_alive: Vec<BenchNodeResult> = if !bench.alive_nodes.is_empty() {
        bench.alive_nodes.clone()
    } else {
        bench
            .all_results
            .iter()
            .filter(|r| is_alive_node_result(r))
            .cloned()
            .collect()
    };
    all_alive.sort_by(|a, b| b.general_score.total_cmp(&a.general_score));

    let mut selected_entries: Vec<BenchNodeResult> = Vec::new();
    match profile {
        LiveProfile::Gaming => {
            selected_entries.extend_from_slice(&top_discord);
            selected_entries.extend_from_slice(&top_general);
            if selected_entries.is_empty() {
                selected_entries.extend(all_alive.iter().take(top_limit).cloned());
            }
        }
        LiveProfile::Work => {
            selected_entries.extend_from_slice(&top_vless);
            selected_entries.extend_from_slice(&top_general);
            if selected_entries.is_empty() {
                selected_entries.extend(all_alive.iter().take(top_limit).cloned());
            }
        }
        LiveProfile::AutoSelector => {
            selected_entries.extend(all_alive.iter().cloned());
            if selected_entries.is_empty() {
                selected_entries.extend_from_slice(&top_general);
                selected_entries.extend_from_slice(&top_discord);
            }
        }
        LiveProfile::SingleNode { .. } | LiveProfile::Group { .. } => unreachable!(),
    }

    assert_no_config_sig_mismatches(
        &selected_entries,
        lookup,
        &format!("buildLiveConfig:{}", profile.kind_str()),
    )?;

    let entry_key = |n: &BenchNodeResult| -> String {
        if !n.config_sig.is_empty() {
            format!("sig:{}", n.config_sig)
        } else {
            format!("id:{}", n.id)
        }
    };

    let mut node_outbounds = Vec::new();
    let mut tag_by_key = HashMap::new();
    let mut sig_by_tag = HashMap::new();
    let mut seen_keys = HashSet::new();
    let mut all_node_tags = Vec::new();
    let mut primary_label = String::new();

    for entry in &selected_entries {
        let key = entry_key(entry);
        if !seen_keys.insert(key.clone()) {
            continue;
        }
        let Some(cand) = resolve_candidate_for_entry(entry, lookup) else {
            continue;
        };
        let short_tag = format!("{}-{}", cand.protocol.short_tag_prefix(), cand.id);
        let Some(ob) = to_sing_box_outbound(&cand.raw, &short_tag) else {
            continue;
        };
        if primary_label.is_empty() {
            let clean = strip_metric_prefix(&redact_public_text(&cand.name));
            primary_label = if clean.trim().is_empty() {
                short_tag.clone()
            } else {
                clean.trim().to_string()
            };
        }
        if !cand.config_sig.is_empty() {
            sig_by_tag.insert(short_tag.clone(), cand.config_sig.clone());
        }
        node_outbounds.push(ob);
        tag_by_key.insert(key, short_tag.clone());
        all_node_tags.push(short_tag);
    }

    if all_node_tags.is_empty() {
        return Err(CoreError::Benchmark(
            "0 alive/valid outbounds available to build live sing-box config.".to_string(),
        ));
    }

    let discord_tags: Vec<String> = top_discord
        .iter()
        .filter_map(|n| tag_by_key.get(&entry_key(n)).cloned())
        .collect();
    let general_tags: Vec<String> = top_general
        .iter()
        .filter_map(|n| tag_by_key.get(&entry_key(n)).cloned())
        .collect();
    let vless_tags: Vec<String> = top_vless
        .iter()
        .filter_map(|n| tag_by_key.get(&entry_key(n)).cloned())
        .collect();

    let proxy_auto_tags = match profile {
        LiveProfile::Work if !vless_tags.is_empty() => vless_tags,
        LiveProfile::Gaming if !discord_tags.is_empty() => {
            let mut tags = discord_tags.clone();
            for t in &general_tags {
                if !tags.contains(t) {
                    tags.push(t.clone());
                }
            }
            tags
        }
        LiveProfile::AutoSelector => all_node_tags.clone(),
        _ if !general_tags.is_empty() => general_tags,
        _ => all_node_tags.clone(),
    };

    let discord_auto_tags = if !discord_tags.is_empty() {
        discord_tags
    } else {
        proxy_auto_tags.clone()
    };

    let active_node_label = match profile {
        LiveProfile::Gaming => format!("Gaming Auto ({} nodes)", proxy_auto_tags.len()),
        LiveProfile::Work => format!("Work Stable ({} nodes)", proxy_auto_tags.len()),
        LiveProfile::AutoSelector => format!("Auto Selector ({} nodes)", all_node_tags.len()),
        LiveProfile::SingleNode { .. } | LiveProfile::Group { .. } => primary_label,
    };
    let active_node_config_sig = proxy_auto_tags
        .first()
        .and_then(|t| sig_by_tag.get(t).cloned())
        .or_else(|| all_node_tags.first().and_then(|t| sig_by_tag.get(t).cloned()));

    Ok(SelectedOutbounds {
        node_outbounds,
        all_node_tags,
        proxy_auto_tags,
        discord_auto_tags,
        active_node_label,
        active_node_config_sig,
        is_single_node: false,
    })
}

fn is_likely_ru_or_relay_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if name.contains("🇷🇺")
        || lower.contains("russia")
        || lower.contains("moscow")
        || lower.contains("москва")
        || lower.contains("питер")
        || lower.contains("спб")
        || lower.contains("bridge")
        || lower.contains("relay")
    {
        return true;
    }
    lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|tok| matches!(tok, "ru" | "rus" | "рф"))
}

fn select_from_candidates_only(
    profile: &LiveProfile,
    candidates: &[NodeCandidate],
) -> Result<SelectedOutbounds> {
    let mut ordered: Vec<&NodeCandidate> = candidates.iter().collect();
    match profile {
        LiveProfile::Gaming => {
            // Prefer UDP-native (Hysteria2, TUIC) and non-RU/relay nodes first, then TCP/TLS protocols.
            ordered.sort_by_key(|c| {
                let proto_rank = match c.protocol {
                    ProxyProtocol::Hysteria2 => 0u8,
                    ProxyProtocol::Tuic => 1u8,
                    ProxyProtocol::Vless => 2u8,
                    ProxyProtocol::Trojan => 3u8,
                    ProxyProtocol::Vmess => 4u8,
                    ProxyProtocol::Shadowsocks => 5u8,
                };
                (proto_rank, u8::from(is_likely_ru_or_relay_name(&c.name)))
            });
        }
        LiveProfile::Work => {
            // Prefer VLESS/Trojan (TCP/Reality stability) and non-RU/relay nodes first, then VMess/SS, then UDP protocols.
            ordered.sort_by_key(|c| {
                let proto_rank = match c.protocol {
                    ProxyProtocol::Vless => 0u8,
                    ProxyProtocol::Trojan => 1u8,
                    ProxyProtocol::Vmess => 2u8,
                    ProxyProtocol::Shadowsocks => 3u8,
                    ProxyProtocol::Hysteria2 => 4u8,
                    ProxyProtocol::Tuic => 5u8,
                };
                (proto_rank, u8::from(is_likely_ru_or_relay_name(&c.name)))
            });
        }
        LiveProfile::AutoSelector => {
            ordered.sort_by_key(|c| u8::from(is_likely_ru_or_relay_name(&c.name)));
        }
        LiveProfile::SingleNode { .. } | LiveProfile::Group { .. } => unreachable!(),
    }

    let mut node_outbounds = Vec::new();
    let mut all_node_tags = Vec::new();
    let mut hy2_tags = Vec::new();
    let mut vless_tags = Vec::new();
    let mut sig_by_tag = HashMap::new();
    let mut seen_tags = HashSet::new();

    for cand in ordered {
        let short_tag = format!("{}-{}", cand.protocol.short_tag_prefix(), cand.id);
        if !seen_tags.insert(short_tag.clone()) {
            continue;
        }
        let Some(ob) = to_sing_box_outbound(&cand.raw, &short_tag) else {
            continue;
        };
        if !cand.config_sig.is_empty() {
            sig_by_tag.insert(short_tag.clone(), cand.config_sig.clone());
        }
        if cand.protocol == ProxyProtocol::Hysteria2 {
            hy2_tags.push(short_tag.clone());
        } else {
            vless_tags.push(short_tag.clone());
        }
        node_outbounds.push(ob);
        all_node_tags.push(short_tag);
    }

    if all_node_tags.is_empty() {
        return Err(CoreError::NodeSource(
            "0 valid proxy candidates available to build live sing-box config.".to_string(),
        ));
    }

    let mut proxy_auto_tags = match profile {
        LiveProfile::Work if !vless_tags.is_empty() => vless_tags,
        _ => all_node_tags.clone(),
    };
    proxy_auto_tags.truncate(MAX_UNBENCHMARKED_URLTEST_NODES);

    let mut discord_auto_tags = match profile {
        LiveProfile::Gaming if !hy2_tags.is_empty() => hy2_tags,
        _ => proxy_auto_tags.clone(),
    };
    discord_auto_tags.truncate(MAX_UNBENCHMARKED_URLTEST_NODES);

    let active_node_label = match profile {
        LiveProfile::Gaming => format!("Gaming Auto ({} nodes)", proxy_auto_tags.len()),
        LiveProfile::Work => format!("Work Stable ({} nodes)", proxy_auto_tags.len()),
        LiveProfile::AutoSelector => format!("Auto Selector ({} nodes)", all_node_tags.len()),
        LiveProfile::SingleNode { .. } | LiveProfile::Group { .. } => all_node_tags[0].clone(),
    };
    let active_node_config_sig = proxy_auto_tags
        .first()
        .and_then(|t| sig_by_tag.get(t).cloned())
        .or_else(|| all_node_tags.first().and_then(|t| sig_by_tag.get(t).cloned()));

    Ok(SelectedOutbounds {
        node_outbounds,
        all_node_tags,
        proxy_auto_tags,
        discord_auto_tags,
        active_node_label,
        active_node_config_sig,
        is_single_node: false,
    })
}

/// Shared Routing v2 output consumed by both live (`runtime_config.rs`) and exported
/// (`generator.rs`) sing-box 1.14+ configuration builders.
#[derive(Debug, Clone)]
pub struct BuiltRoutingSections {
    pub route_section: Map<String, Value>,
    pub dns_section: Map<String, Value>,
    pub tun_route_exclude_address: Vec<String>,
    pub valve_rule_mode: ValveRuleMode,
}

pub(crate) fn use_legacy_flat_mode(routing: &RoutingConfig) -> bool {
    if routing.layers_explicit {
        return false;
    }
    if routing.layers.is_empty() {
        return true;
    }
    routing.default_action == DefaultRouteAction::Proxy
        && routing.layers == default_routing_layers()
}

fn sorted_enabled_layers(routing: &RoutingConfig) -> Vec<&RoutingLayer> {
    let mut items: Vec<(usize, &RoutingLayer)> = routing
        .layers
        .iter()
        .enumerate()
        .filter(|(_, l)| l.enabled)
        .collect();
    items.sort_by_key(|(idx, l)| (l.priority, *idx));
    items.into_iter().map(|(_, l)| l).collect()
}

/// Build a mathematically bijective (lossless, reversible), deterministic sing-box outbound tag
/// for a routing layer targeting custom group `raw_group_id` by hex-encoding all UTF-8 bytes
/// of `raw_group_id`: `layer-grp-<lowercase-hex(raw_group_id)>`.
///
/// Because `raw_group_id -> hex` is bijective, two distinct group IDs can never collide on the
/// same outbound tag.
pub fn layer_group_outbound_tag(raw_group_id: &str) -> String {
    format!("layer-grp-{}", hex::encode(raw_group_id.as_bytes()))
}

/// Resolved extra sing-box outbounds and layer-id -> outbound-tag map produced by
/// [`resolve_layer_outbounds`] and shared by live and exported config builders.
#[derive(Debug, Clone, Default)]
pub struct ResolvedLayerOutbounds {
    pub extra_outbounds: Vec<Value>,
    pub layer_outbound_tags: HashMap<String, String>,
}

/// Resolve every enabled composite routing layer's target outbound (`Default`, `Direct`,
/// `Block`, `SingleNode`, `Group`) identically for live runtime and exported configs.
///
/// Fails explicitly if an enabled layer references an unknown node/group, a group with
/// zero valid nodes, or triggers an outbound tag collision.
pub fn resolve_layer_outbounds(
    routing: &RoutingConfig,
    lookup: &CandidateLookup,
    all_groups: &[CustomGroup],
    active_group_fallback: Option<(&str, &[String])>,
    existing_outbound_tags: &mut HashSet<String>,
) -> Result<ResolvedLayerOutbounds> {
    let mut result = ResolvedLayerOutbounds::default();
    if use_legacy_flat_mode(routing) {
        return Ok(result);
    }

    let mut group_id_to_tag: HashMap<String, String> = HashMap::new();
    let mut tag_to_group_id: HashMap<String, String> = HashMap::new();

    for layer in sorted_enabled_layers(routing) {
        match &layer.outbound {
            LayerOutbound::Default => {
                result
                    .layer_outbound_tags
                    .insert(layer.id.clone(), "proxy".to_string());
            }
            LayerOutbound::Direct => {
                result
                    .layer_outbound_tags
                    .insert(layer.id.clone(), "direct".to_string());
            }
            LayerOutbound::Block => {}
            LayerOutbound::SingleNode { config_sig } => {
                let sig = config_sig.trim();
                let cand = lookup.by_sig.get(sig).ok_or_else(|| {
                    CoreError::ConfigSigMismatch(format!(
                        "Routing layer \"{}\" references unknown node configSig \"{sig}\".",
                        layer.id
                    ))
                })?;
                let node_tag = format!("{}-{}", cand.protocol.short_tag_prefix(), cand.id);
                if !existing_outbound_tags.contains(&node_tag) {
                    let ob = to_sing_box_outbound(&cand.raw, &node_tag).ok_or_else(|| {
                        CoreError::NodeSource(format!(
                            "Failed to build sing-box outbound for node referenced by routing layer \"{}\".",
                            layer.id
                        ))
                    })?;
                    result.extra_outbounds.push(ob);
                    existing_outbound_tags.insert(node_tag.clone());
                }
                result
                    .layer_outbound_tags
                    .insert(layer.id.clone(), node_tag);
            }
            LayerOutbound::Group { group_id } => {
                let gid = group_id.trim();
                if let Some(existing_tag) = group_id_to_tag.get(gid) {
                    result
                        .layer_outbound_tags
                        .insert(layer.id.clone(), existing_tag.clone());
                    continue;
                }

                let group_sigs: Vec<String> = all_groups
                    .iter()
                    .find(|g| g.id == gid)
                    .map(|g| g.node_sigs.clone())
                    .or_else(|| {
                        active_group_fallback.and_then(|(active_gid, sigs)| {
                            (active_gid == gid).then(|| sigs.to_vec())
                        })
                    })
                    .ok_or_else(|| {
                        CoreError::NodeSource(format!(
                            "Routing layer \"{}\" references unknown group \"{gid}\".",
                            layer.id
                        ))
                    })?;

                let mut member_tags: Vec<String> = Vec::new();
                let mut seen_member_tags: HashSet<String> = HashSet::new();
                for raw_sig in &group_sigs {
                    let sig = raw_sig.trim();
                    if sig.is_empty() {
                        continue;
                    }
                    let Some(cand) = lookup.by_sig.get(sig) else {
                        continue;
                    };
                    let node_tag = format!("{}-{}", cand.protocol.short_tag_prefix(), cand.id);
                    if !seen_member_tags.insert(node_tag.clone()) {
                        continue;
                    }
                    if !existing_outbound_tags.contains(&node_tag) {
                        let Some(ob) = to_sing_box_outbound(&cand.raw, &node_tag) else {
                            continue;
                        };
                        result.extra_outbounds.push(ob);
                        existing_outbound_tags.insert(node_tag.clone());
                    }
                    member_tags.push(node_tag);
                }

                if member_tags.is_empty() {
                    return Err(CoreError::NodeSource(format!(
                        "Routing layer \"{}\" references group \"{gid}\" with 0 valid nodes.",
                        layer.id
                    )));
                }

                let grp_tag = layer_group_outbound_tag(gid);
                if let Some(other_gid) = tag_to_group_id.get(&grp_tag) {
                    if other_gid != gid {
                        return Err(CoreError::InvalidRoutingConfig(format!(
                            "Routing layer group tag collision between \"{other_gid}\" and \"{gid}\" (tag \"{grp_tag}\")."
                        )));
                    }
                }
                if !existing_outbound_tags.insert(grp_tag.clone()) {
                    return Err(CoreError::InvalidRoutingConfig(format!(
                        "Routing layer group outbound tag \"{grp_tag}\" collides with an existing outbound tag."
                    )));
                }
                result.extra_outbounds.push(json!({
                    "type": "urltest",
                    "tag": grp_tag,
                    "outbounds": member_tags,
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": "5m",
                    "tolerance": 100,
                    "interrupt_exist_connections": false,
                }));
                group_id_to_tag.insert(gid.to_string(), grp_tag.clone());
                tag_to_group_id.insert(grp_tag.clone(), gid.to_string());
                result.layer_outbound_tags.insert(layer.id.clone(), grp_tag);
            }
        }
    }

    Ok(result)
}

/// Compute TUN `route_exclude_address` safely so L3 TUN bypass can never circumvent higher-priority
/// Block, Proxy, or active composite layer rules (`Block -> Layer/Proxy -> Direct -> final`).
///
/// - When `routingMode == Global` and `bypassLanAndValveInGlobal == false` (legacy mode), returns empty.
/// - When any process- or domain-based Block or Proxy rules are configured in flat fields OR any
///   enabled routing layer, returns empty so traffic enters `sing-box` and evaluates rules in strict order.
/// - Otherwise subtracts all `blockCidrs` and `proxyCidrs` (flat + enabled layers) from the Direct
///   exclusion set (LAN private CIDRs + `excludeCidrs` + layer `directCidrs` + `inline_valve_cidrs`).
pub fn compute_tun_route_exclude_address(
    routing: &RoutingConfig,
    inline_valve_cidrs: &[String],
) -> Result<Vec<String>> {
    let legacy_mode = use_legacy_flat_mode(routing);
    let is_global = routing.routing_mode == RoutingMode::Global;

    if legacy_mode {
        let bypass_lan = !is_global || routing.bypass_lan_and_valve_in_global;
        let apply_valve_sdr =
            routing.valve_sdr_enabled && (!is_global || routing.bypass_lan_and_valve_in_global);

        if is_global && !routing.bypass_lan_and_valve_in_global {
            return Ok(Vec::new());
        }

        let has_non_ip_block_or_proxy = !routing.block_process_names.is_empty()
            || !routing.proxy_process_names.is_empty()
            || !routing.block_domains.is_empty()
            || !routing.block_domain_suffixes.is_empty()
            || !routing.proxy_domains.is_empty()
            || !routing.proxy_domain_suffixes.is_empty();
        if has_non_ip_block_or_proxy {
            return Ok(Vec::new());
        }

        let mut exclude_input: Vec<String> = Vec::new();
        if bypass_lan {
            exclude_input.extend(DEFAULT_PRIVATE_CIDRS.iter().map(|s| s.to_string()));
        }
        if !is_global {
            exclude_input.extend(routing.exclude_cidrs.iter().cloned());
        }
        if apply_valve_sdr {
            exclude_input.extend(inline_valve_cidrs.iter().cloned());
        }

        let mut override_cidrs: Vec<String> = Vec::new();
        override_cidrs.extend(routing.block_cidrs.iter().cloned());
        override_cidrs.extend(routing.proxy_cidrs.iter().cloned());

        let mut result = subtract_cidrs(&exclude_input, &override_cidrs)?;
        if bypass_lan && override_cidrs.iter().all(|c| !c.contains(':')) {
            result.push("fd7a:115c:a1e0::/48".to_string());
        }
        return Ok(result);
    }

    let enabled_layers = sorted_enabled_layers(routing);
    let bypass_lan = routing.bypass_lan || enabled_layers.iter().any(|l| l.bypass_lan);
    let apply_valve_sdr = enabled_layers.iter().any(|l| l.valve_sdr_enabled);

    let has_non_ip_override = !routing.block_process_names.is_empty()
        || !routing.proxy_process_names.is_empty()
        || !routing.block_domains.is_empty()
        || !routing.block_domain_suffixes.is_empty()
        || !routing.proxy_domains.is_empty()
        || !routing.proxy_domain_suffixes.is_empty()
        || enabled_layers.iter().any(|l| {
            !l.block_process_names.is_empty()
                || !l.block_domains.is_empty()
                || !l.block_domain_suffixes.is_empty()
                || (!matches!(l.outbound, LayerOutbound::Direct)
                    && (!l.proxy_process_names.is_empty()
                        || !l.proxy_domains.is_empty()
                        || !l.proxy_domain_suffixes.is_empty()))
        });
    if has_non_ip_override {
        return Ok(Vec::new());
    }

    let mut exclude_input: Vec<String> = Vec::new();
    if bypass_lan {
        exclude_input.extend(DEFAULT_PRIVATE_CIDRS.iter().map(|s| s.to_string()));
    }
    if !is_global {
        exclude_input.extend(routing.exclude_cidrs.iter().cloned());
    }
    for layer in &enabled_layers {
        exclude_input.extend(layer.direct_cidrs.iter().cloned());
        if matches!(layer.outbound, LayerOutbound::Direct) {
            exclude_input.extend(layer.proxy_cidrs.iter().cloned());
        }
    }
    if apply_valve_sdr {
        exclude_input.extend(inline_valve_cidrs.iter().cloned());
    }

    let mut override_cidrs: Vec<String> = Vec::new();
    override_cidrs.extend(routing.block_cidrs.iter().cloned());
    override_cidrs.extend(routing.proxy_cidrs.iter().cloned());
    for layer in &enabled_layers {
        override_cidrs.extend(layer.block_cidrs.iter().cloned());
        if !matches!(layer.outbound, LayerOutbound::Direct) {
            override_cidrs.extend(layer.proxy_cidrs.iter().cloned());
        }
    }

    let mut result = subtract_cidrs(&exclude_input, &override_cidrs)?;
    if bypass_lan && override_cidrs.iter().all(|c| !c.contains(':')) {
        result.push("fd7a:115c:a1e0::/48".to_string());
    }
    Ok(result)
}

/// Shared Routing v2 rule, DNS, and TUN `route_exclude_address` builder used by both live
/// runtime configs (`build_live_sing_box_config`) and exported Gaming/Work configs
/// (`generator::build_sing_box_config`).
pub fn build_routing_v2_sections(
    routing: &RoutingConfig,
    valve_srs_path: Option<&Path>,
    inline_valve_cidrs: &[String],
    default_interface: Option<&str>,
) -> Result<BuiltRoutingSections> {
    build_routing_v2_sections_with_layer_targets(
        routing,
        valve_srs_path,
        inline_valve_cidrs,
        default_interface,
        &HashMap::new(),
    )
}

pub fn build_routing_v2_sections_with_layer_targets(
    routing: &RoutingConfig,
    valve_srs_path: Option<&Path>,
    inline_valve_cidrs: &[String],
    default_interface: Option<&str>,
    layer_outbound_tags: &HashMap<String, String>,
) -> Result<BuiltRoutingSections> {
    let legacy_mode = use_legacy_flat_mode(routing);
    let enabled_layers = if legacy_mode {
        Vec::new()
    } else {
        sorted_enabled_layers(routing)
    };

    let is_global = routing.routing_mode == RoutingMode::Global;
    let is_split_proxy_only = if legacy_mode {
        routing.routing_mode == RoutingMode::SplitProxyOnly
    } else {
        routing.default_action == DefaultRouteAction::Direct
    };
    let bypass_lan = if legacy_mode {
        !is_global || routing.bypass_lan_and_valve_in_global
    } else {
        routing.bypass_lan || enabled_layers.iter().any(|l| l.bypass_lan)
    };
    let apply_valve_sdr = if legacy_mode {
        routing.valve_sdr_enabled && (!is_global || routing.bypass_lan_and_valve_in_global)
    } else {
        enabled_layers.iter().any(|l| l.valve_sdr_enabled)
    };

    let srs_exists = apply_valve_sdr && valve_srs_path.is_some_and(|p| p.is_file());
    let valve_rule_mode = if srs_exists {
        ValveRuleMode::BinarySrs {
            path: valve_srs_path.unwrap().to_path_buf(),
        }
    } else if apply_valve_sdr && !inline_valve_cidrs.is_empty() {
        ValveRuleMode::InlineCidrs {
            count: inline_valve_cidrs.len(),
        }
    } else {
        ValveRuleMode::None
    };

    let mut rule_sets: Vec<Value> = Vec::new();
    if let ValveRuleMode::BinarySrs { ref path } = valve_rule_mode {
        rule_sets.push(json!({
            "tag": "valve-sdr",
            "type": "local",
            "format": "binary",
            "path": path_to_forward_slashes(path),
        }));
    }

    let mut direct_rule_set_tags: Vec<String> = Vec::new();
    let mut dns_direct_rule_set_tags: Vec<String> = Vec::new();
    let mut custom_outbound_rule_sets: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for rs in &routing.rule_sets {
        let mut entry = Map::new();
        entry.insert("tag".to_string(), json!(rs.tag));
        entry.insert("type".to_string(), json!(rs.kind));
        entry.insert("format".to_string(), json!(rs.format));
        if let Some(ref url) = rs.url {
            entry.insert("url".to_string(), json!(url));
        }
        if let Some(ref p) = rs.path {
            entry.insert("path".to_string(), json!(p.replace('\\', "/")));
        }
        if let Some(ref detour) = rs.download_detour {
            entry.insert("download_detour".to_string(), json!(detour));
        }
        if let Some(ref interval) = rs.update_interval {
            entry.insert("update_interval".to_string(), json!(interval));
        }
        rule_sets.push(Value::Object(entry));

        if rs.outbound == "direct" {
            direct_rule_set_tags.push(rs.tag.clone());
        } else if !rs.outbound.is_empty() {
            custom_outbound_rule_sets
                .entry(rs.outbound.clone())
                .or_default()
                .push(rs.tag.clone());
        }
        if rs.dns_direct {
            dns_direct_rule_set_tags.push(rs.tag.clone());
        }
    }

    let tun_route_exclude_address = compute_tun_route_exclude_address(routing, inline_valve_cidrs)?;

    // Build route rules (sing-box 1.14+ schema).
    // Ordering: sniff + hijack-dns -> 1. Block (reject) -> 2. Always VPN (proxy) -> 3. Always Direct -> Discord (Rule mode).
    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
    ];

    // 1. Block (Reject) rules FIRST
    if !routing.block_domains.is_empty() {
        route_rules.push(json!({
            "domain": routing.block_domains,
            "action": "reject",
        }));
    }
    if !routing.block_domain_suffixes.is_empty() {
        route_rules.push(json!({
            "domain_suffix": routing.block_domain_suffixes,
            "action": "reject",
        }));
    }
    if !routing.block_cidrs.is_empty() {
        route_rules.push(json!({
            "ip_cidr": routing.block_cidrs,
            "action": "reject",
        }));
    }
    if !routing.block_process_names.is_empty() {
        route_rules.push(json!({
            "process_name": routing.block_process_names,
            "action": "reject",
        }));
    }

    // 1b. Active composite layers' Block (Reject) rules in priority order
    for layer in &enabled_layers {
        if !layer.block_domains.is_empty() {
            route_rules.push(json!({
                "domain": layer.block_domains,
                "action": "reject",
            }));
        }
        if !layer.block_domain_suffixes.is_empty() {
            route_rules.push(json!({
                "domain_suffix": layer.block_domain_suffixes,
                "action": "reject",
            }));
        }
        if !layer.block_cidrs.is_empty() {
            route_rules.push(json!({
                "ip_cidr": layer.block_cidrs,
                "action": "reject",
            }));
        }
        if !layer.block_process_names.is_empty() {
            route_rules.push(json!({
                "process_name": layer.block_process_names,
                "action": "reject",
            }));
        }
        if matches!(layer.outbound, LayerOutbound::Block) {
            if !layer.proxy_domains.is_empty() {
                route_rules.push(json!({
                    "domain": layer.proxy_domains,
                    "action": "reject",
                }));
            }
            if !layer.proxy_domain_suffixes.is_empty() {
                route_rules.push(json!({
                    "domain_suffix": layer.proxy_domain_suffixes,
                    "action": "reject",
                }));
            }
            if !layer.proxy_cidrs.is_empty() {
                route_rules.push(json!({
                    "ip_cidr": layer.proxy_cidrs,
                    "action": "reject",
                }));
            }
            if !layer.proxy_process_names.is_empty() {
                route_rules.push(json!({
                    "process_name": layer.proxy_process_names,
                    "action": "reject",
                }));
            }
        }
    }

    // 2. Always VPN (Proxy) rules
    if !routing.proxy_domains.is_empty() {
        route_rules.push(json!({
            "domain": routing.proxy_domains,
            "action": "route",
            "outbound": "proxy",
        }));
    }
    if !routing.proxy_domain_suffixes.is_empty() {
        route_rules.push(json!({
            "domain_suffix": routing.proxy_domain_suffixes,
            "action": "route",
            "outbound": "proxy",
        }));
    }
    if !routing.proxy_cidrs.is_empty() {
        route_rules.push(json!({
            "ip_cidr": routing.proxy_cidrs,
            "action": "route",
            "outbound": "proxy",
        }));
    }
    if !routing.proxy_process_names.is_empty() {
        route_rules.push(json!({
            "process_name": routing.proxy_process_names,
            "action": "route",
            "outbound": "proxy",
        }));
    }

    // 2b. Active composite layers' targeted outbound & direct rules in priority order
    let mut layer_covered_direct_procs: HashSet<String> = HashSet::new();
    for layer in &enabled_layers {
        if !matches!(layer.outbound, LayerOutbound::Block) {
            let target_outbound = match &layer.outbound {
                LayerOutbound::Default => layer_outbound_tags
                    .get(&layer.id)
                    .map(String::as_str)
                    .unwrap_or("proxy"),
                LayerOutbound::Direct => layer_outbound_tags
                    .get(&layer.id)
                    .map(String::as_str)
                    .unwrap_or("direct"),
                LayerOutbound::SingleNode { config_sig } => layer_outbound_tags
                    .get(&layer.id)
                    .map(String::as_str)
                    .ok_or_else(|| {
                        CoreError::InvalidRoutingConfig(format!(
                            "Routing layer \"{}\" targets SingleNode \"{config_sig}\" which was not resolved to an outbound tag.",
                            layer.id
                        ))
                    })?,
                LayerOutbound::Group { group_id } => layer_outbound_tags
                    .get(&layer.id)
                    .map(String::as_str)
                    .ok_or_else(|| {
                        CoreError::InvalidRoutingConfig(format!(
                            "Routing layer \"{}\" targets Group \"{group_id}\" which was not resolved to an outbound tag.",
                            layer.id
                        ))
                    })?,
                LayerOutbound::Block => unreachable!(),
            };
            if !layer.proxy_domains.is_empty() {
                route_rules.push(json!({
                    "domain": layer.proxy_domains,
                    "action": "route",
                    "outbound": target_outbound,
                }));
            }
            if !layer.proxy_domain_suffixes.is_empty() {
                route_rules.push(json!({
                    "domain_suffix": layer.proxy_domain_suffixes,
                    "action": "route",
                    "outbound": target_outbound,
                }));
            }
            if !layer.proxy_cidrs.is_empty() {
                route_rules.push(json!({
                    "ip_cidr": layer.proxy_cidrs,
                    "action": "route",
                    "outbound": target_outbound,
                }));
            }
            if !layer.proxy_process_names.is_empty() {
                route_rules.push(json!({
                    "process_name": layer.proxy_process_names,
                    "action": "route",
                    "outbound": target_outbound,
                }));
            }
        }
        if !layer.direct_domains.is_empty() {
            route_rules.push(json!({
                "domain": layer.direct_domains,
                "action": "route",
                "outbound": "direct",
            }));
        }
        if !layer.direct_domain_suffixes.is_empty() {
            route_rules.push(json!({
                "domain_suffix": layer.direct_domain_suffixes,
                "action": "route",
                "outbound": "direct",
            }));
        }
        if !layer.direct_cidrs.is_empty() {
            route_rules.push(json!({
                "ip_cidr": layer.direct_cidrs,
                "action": "route",
                "outbound": "direct",
            }));
        }
        if !layer.direct_process_names.is_empty() {
            for p in &layer.direct_process_names {
                layer_covered_direct_procs.insert(p.clone());
            }
            route_rules.push(json!({
                "process_name": layer.direct_process_names,
                "action": "route",
                "outbound": "direct",
            }));
        }
    }

    // 3. Always Direct rules (LAN/private, Tailscale CGNAT/ULA via unpinned direct-local, Valve SDR, and user direct_* rules)
    if bypass_lan {
        route_rules.push(json!({
            "ip_cidr": DEFAULT_TAILSCALE_CIDRS,
            "action": "route",
            "outbound": "direct-local",
        }));
        route_rules.push(json!({
            "ip_is_private": true,
            "action": "route",
            "outbound": "direct",
        }));
    }

    if apply_valve_sdr {
        match &valve_rule_mode {
            ValveRuleMode::BinarySrs { .. } => {
                route_rules.push(json!({
                    "rule_set": ["valve-sdr"],
                    "action": "route",
                    "outbound": "direct",
                }));
            }
            ValveRuleMode::InlineCidrs { .. } => {
                route_rules.push(json!({
                    "ip_cidr": inline_valve_cidrs,
                    "action": "route",
                    "outbound": "direct",
                }));
            }
            ValveRuleMode::None => {}
        }
    }

    if !is_global {
        if !routing.exclude_cidrs.is_empty() {
            route_rules.push(json!({
                "ip_cidr": routing.exclude_cidrs,
                "action": "route",
                "outbound": "direct",
            }));
        }
        if !routing.direct_process_names.is_empty() {
            let remaining: Vec<String> = if legacy_mode {
                routing.direct_process_names.clone()
            } else {
                routing
                    .direct_process_names
                    .iter()
                    .filter(|p| !layer_covered_direct_procs.contains(*p))
                    .cloned()
                    .collect()
            };
            if !remaining.is_empty() && legacy_mode {
                route_rules.push(json!({
                    "process_name": remaining,
                    "action": "route",
                    "outbound": "direct",
                }));
            }
        }
        if !routing.direct_process_path_regex.is_empty() {
            route_rules.push(json!({
                "process_path_regex": routing.direct_process_path_regex,
                "action": "route",
                "outbound": "direct",
            }));
        }
        if !routing.direct_domains.is_empty() {
            route_rules.push(json!({
                "domain": routing.direct_domains,
                "action": "route",
                "outbound": "direct",
            }));
        }
        if !routing.direct_domain_suffixes.is_empty() {
            route_rules.push(json!({
                "domain_suffix": routing.direct_domain_suffixes,
                "action": "route",
                "outbound": "direct",
            }));
        }
        if !direct_rule_set_tags.is_empty() {
            route_rules.push(json!({
                "rule_set": direct_rule_set_tags,
                "action": "route",
                "outbound": "direct",
            }));
        }
        for (outbound_tag, tags) in custom_outbound_rule_sets {
            route_rules.push(json!({
                "rule_set": tags,
                "action": "route",
                "outbound": outbound_tag,
            }));
        }
    }

    if routing.routing_mode == RoutingMode::Rule {
        if !routing.discord_process_names.is_empty() {
            route_rules.push(json!({
                "process_name": routing.discord_process_names,
                "action": "route",
                "outbound": "discord-auto",
            }));
        }
        if !routing.discord_domain_suffixes.is_empty() {
            route_rules.push(json!({
                "domain_suffix": routing.discord_domain_suffixes,
                "action": "route",
                "outbound": "discord-auto",
            }));
        }
        if !routing.discord_ip_cidrs.is_empty() {
            route_rules.push(json!({
                "ip_cidr": routing.discord_ip_cidrs,
                "action": "route",
                "outbound": "discord-auto",
            }));
        }
    }

    let route_final = if is_split_proxy_only { "direct" } else { "proxy" };

    let mut route_section = Map::new();
    route_section.insert("rules".to_string(), Value::Array(route_rules));
    if !rule_sets.is_empty() {
        route_section.insert("rule_set".to_string(), Value::Array(rule_sets));
    }
    route_section.insert("final".to_string(), json!(route_final));
    route_section.insert("default_domain_resolver".to_string(), json!("dns-direct"));
    if let Some(iface) = default_interface.map(str::trim).filter(|s| !s.is_empty()) {
        route_section.insert("default_interface".to_string(), json!(iface));
    } else {
        route_section.insert("auto_detect_interface".to_string(), json!(true));
    }

    let mut dns_rules: Vec<Value> = Vec::new();
    if !routing.proxy_domains.is_empty() {
        dns_rules.push(json!({
            "domain": routing.proxy_domains,
            "action": "route",
            "server": "dns-remote",
        }));
    }
    if !routing.proxy_domain_suffixes.is_empty() {
        dns_rules.push(json!({
            "domain_suffix": routing.proxy_domain_suffixes,
            "action": "route",
            "server": "dns-remote",
        }));
    }
    for layer in &enabled_layers {
        if !matches!(layer.outbound, LayerOutbound::Block) {
            let dns_server = if matches!(layer.outbound, LayerOutbound::Direct) {
                "dns-direct"
            } else {
                "dns-remote"
            };
            if !layer.proxy_domains.is_empty() {
                dns_rules.push(json!({
                    "domain": layer.proxy_domains,
                    "action": "route",
                    "server": dns_server,
                }));
            }
            if !layer.proxy_domain_suffixes.is_empty() {
                dns_rules.push(json!({
                    "domain_suffix": layer.proxy_domain_suffixes,
                    "action": "route",
                    "server": dns_server,
                }));
            }
        }
        if !layer.direct_domains.is_empty() {
            dns_rules.push(json!({
                "domain": layer.direct_domains,
                "action": "route",
                "server": "dns-direct",
            }));
        }
        if !layer.direct_domain_suffixes.is_empty() {
            dns_rules.push(json!({
                "domain_suffix": layer.direct_domain_suffixes,
                "action": "route",
                "server": "dns-direct",
            }));
        }
    }
    if !is_global {
        if !routing.direct_domains.is_empty() {
            dns_rules.push(json!({
                "domain": routing.direct_domains,
                "action": "route",
                "server": "dns-direct",
            }));
        }
        if !routing.direct_domain_suffixes.is_empty() {
            dns_rules.push(json!({
                "domain_suffix": routing.direct_domain_suffixes,
                "action": "route",
                "server": "dns-direct",
            }));
        }
        if !dns_direct_rule_set_tags.is_empty() {
            dns_rules.push(json!({
                "rule_set": dns_direct_rule_set_tags,
                "action": "route",
                "server": "dns-direct",
            }));
        }
    }

    let dns_final = if is_split_proxy_only {
        "dns-direct"
    } else {
        "dns-remote"
    };

    let effective_direct_dns_sing_box = enabled_layers
        .iter()
        .find_map(|l| l.direct_dns.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .map(normalize_direct_dns)
        .transpose()?
        .map(|n| n.sing_box)
        .unwrap_or_else(|| routing.direct_dns_sing_box.clone());

    let mut dns_section = Map::new();
    dns_section.insert(
        "servers".to_string(),
        json!([
            effective_direct_dns_sing_box,
            routing.remote_dns_sing_box,
        ]),
    );
    if !dns_rules.is_empty() {
        dns_section.insert("rules".to_string(), Value::Array(dns_rules));
    }
    dns_section.insert("final".to_string(), json!(dns_final));
    dns_section.insert("strategy".to_string(), json!("prefer_ipv4"));
    dns_section.insert("independent_cache".to_string(), json!(true));
    dns_section.insert("optimistic".to_string(), json!(true));

    Ok(BuiltRoutingSections {
        route_section,
        dns_section,
        tun_route_exclude_address,
        valve_rule_mode,
    })
}

/// Generate a live `sing-box 1.14+` runtime JSON configuration for the selected profile.
///
/// Guarantees:
/// - `mixed` inbound always bound strictly to `127.0.0.1:<mixed_port>`.
/// - Optional `tun` inbound (`throne-sdr-tun`, `172.19.0.1/30`, MTU 1420, `auto_route`, `strict_route: false`, `stack: "mixed"`).
/// - `experimental.clash_api` bound strictly to `127.0.0.1:<clash_api_port>` with a cryptographically strong secret.
/// - Valve SDR bypass via `valve-sdr.srs` (if present) or inline `ip_cidr` from `valve-sdr-cidrs.json` / `valve-sdr.json` / `valve-sdr-cidrs.txt`.
pub fn build_live_sing_box_config(
    opts: &LiveConfigOptions,
    candidates: &[NodeCandidate],
    benchmark: Option<&BenchmarkReport>,
) -> Result<GeneratedLiveConfig> {
    if opts.mixed_port == 0 {
        return Err(CoreError::InvalidArgument(
            "mixed_port must be non-zero (1..=65535).".to_string(),
        ));
    }

    let log_level = validate_log_level(&opts.log_level)?;

    let clash_api_port = if opts.clash_api_port == 0 {
        allocate_ephemeral_loopback_port()?
    } else {
        opts.clash_api_port
    };
    if clash_api_port == opts.mixed_port {
        return Err(CoreError::InvalidArgument(format!(
            "clash_api_port ({clash_api_port}) must differ from mixed_port ({}).",
            opts.mixed_port
        )));
    }

    let clash_api_secret = if opts.clash_api_secret.trim().is_empty() {
        generate_clash_secret()?
    } else {
        let s = opts.clash_api_secret.trim().to_string();
        if s.len() < MIN_CLASH_SECRET_LEN {
            return Err(CoreError::InvalidArgument(format!(
                "clash_api_secret must be at least {MIN_CLASH_SECRET_LEN} characters long."
            )));
        }
        if s.contains('\r') || s.contains('\n') {
            return Err(CoreError::InvalidArgument(
                "clash_api_secret must not contain CR or LF characters.".to_string(),
            ));
        }
        s
    };

    let selected = select_outbounds_for_profile(
        &opts.profile,
        candidates,
        benchmark,
        &opts.group_node_sigs,
        opts.group_name.as_deref(),
    )?;

    let routing = &opts.routing;
    let legacy_mode = use_legacy_flat_mode(routing);
    let is_global = routing.routing_mode == RoutingMode::Global;
    let apply_valve_sdr = if legacy_mode {
        routing.valve_sdr_enabled && (!is_global || routing.bypass_lan_and_valve_in_global)
    } else {
        routing
            .layers
            .iter()
            .any(|l| l.enabled && l.valve_sdr_enabled)
    };

    // Resolve any SingleNode or Group outbounds referenced by active composite routing layers,
    // deduplicating against primary selected outbounds and across layers.
    let mut existing_outbound_tags: HashSet<String> = selected.all_node_tags.iter().cloned().collect();
    for reserved in ["proxy", "proxy-auto", "discord-auto", "direct", "block"] {
        existing_outbound_tags.insert(reserved.to_string());
    }
    let lookup = build_candidate_lookup(candidates);
    let active_group_fallback = match &opts.profile {
        LiveProfile::Group { group_id } => Some((group_id.as_str(), opts.group_node_sigs.as_slice())),
        _ => None,
    };
    let resolved_layers = resolve_layer_outbounds(
        routing,
        &lookup,
        &opts.all_groups,
        active_group_fallback,
        &mut existing_outbound_tags,
    )?;
    let layer_extra_outbounds = resolved_layers.extra_outbounds;
    let layer_outbound_tags = resolved_layers.layer_outbound_tags;

    // Resolve Valve SDR rules: prefer binary `.srs` if present, otherwise inline CIDRs from JSON/TXT.
    let mut search_dirs: Vec<&Path> = Vec::new();
    if let Some(ref srs) = opts.valve_srs_path {
        if let Some(parent) = srs.parent() {
            if !parent.as_os_str().is_empty() {
                search_dirs.push(parent);
            }
        }
    }
    if let Some(ref out_dir) = opts.out_dir {
        search_dirs.push(out_dir.as_path());
    }

    let inline_valve_cidrs = if apply_valve_sdr {
        load_inline_valve_cidrs(&search_dirs)?
    } else {
        Vec::new()
    };

    let default_iface_trimmed = opts
        .default_interface
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let routing_sections = build_routing_v2_sections_with_layer_targets(
        routing,
        opts.valve_srs_path.as_deref(),
        &inline_valve_cidrs,
        default_iface_trimmed.as_deref(),
        &layer_outbound_tags,
    )?;

    // Build inbounds: mixed inbound (127.0.0.1 by default, 0.0.0.0 only when allow_lan=true),
    // plus optional TUN. Clash API ALWAYS stays strictly on 127.0.0.1.
    let mut inbounds: Vec<Value> = Vec::new();
    if opts.tun_enabled {
        let mut tun_obj = Map::new();
        tun_obj.insert("type".to_string(), json!("tun"));
        tun_obj.insert("tag".to_string(), json!("tun-in"));
        tun_obj.insert("interface_name".to_string(), json!("throne-sdr-tun"));
        tun_obj.insert("address".to_string(), json!(["172.19.0.1/30"]));
        tun_obj.insert("mtu".to_string(), json!(DEFAULT_TUN_MTU));
        tun_obj.insert("auto_route".to_string(), json!(true));
        tun_obj.insert("strict_route".to_string(), json!(false));
        tun_obj.insert("stack".to_string(), json!("mixed"));
        if !routing_sections.tun_route_exclude_address.is_empty() {
            tun_obj.insert(
                "route_exclude_address".to_string(),
                json!(routing_sections.tun_route_exclude_address),
            );
        }
        inbounds.push(Value::Object(tun_obj));
    }
    let mixed_listen = if opts.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    inbounds.push(json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": mixed_listen,
        "listen_port": opts.mixed_port,
    }));

    // Build outbounds: selector + proxy-auto + discord-auto + nodes + direct + block.
    let mut outbounds: Vec<Value> = Vec::new();
    let default_proxy_target = if selected.is_single_node {
        selected.all_node_tags[0].clone()
    } else {
        "proxy-auto".to_string()
    };

    let mut proxy_selector_members: Vec<String> = Vec::new();
    if !selected.is_single_node {
        proxy_selector_members.push("proxy-auto".to_string());
        proxy_selector_members.push("discord-auto".to_string());
    }
    proxy_selector_members.extend(selected.all_node_tags.iter().cloned());

    outbounds.push(json!({
        "type": "selector",
        "tag": "proxy",
        "outbounds": proxy_selector_members,
        "default": default_proxy_target,
        "interrupt_exist_connections": true,
    }));

    if selected.is_single_node {
        // Keep proxy-auto & discord-auto valid for remote DNS / rule-set detours and discord rules.
        outbounds.push(json!({
            "type": "selector",
            "tag": "proxy-auto",
            "outbounds": selected.proxy_auto_tags,
            "default": selected.all_node_tags[0],
            "interrupt_exist_connections": true,
        }));
        outbounds.push(json!({
            "type": "selector",
            "tag": "discord-auto",
            "outbounds": selected.discord_auto_tags,
            "default": selected.all_node_tags[0],
            "interrupt_exist_connections": true,
        }));
    } else {
        outbounds.push(json!({
            "type": "urltest",
            "tag": "proxy-auto",
            "outbounds": selected.proxy_auto_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m",
            "tolerance": 100,
            "interrupt_exist_connections": false,
        }));
        outbounds.push(json!({
            "type": "urltest",
            "tag": "discord-auto",
            "outbounds": selected.discord_auto_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m",
            "tolerance": 80,
            "interrupt_exist_connections": false,
        }));
    }

    outbounds.extend(selected.node_outbounds);
    outbounds.extend(layer_extra_outbounds);

    let mut direct_outbound = Map::new();
    direct_outbound.insert("type".to_string(), json!("direct"));
    direct_outbound.insert("tag".to_string(), json!("direct"));
    if let Some(ref iface) = default_iface_trimmed {
        direct_outbound.insert("bind_interface".to_string(), json!(iface));
    }
    outbounds.push(Value::Object(direct_outbound));
    // Unpinned direct outbound (no `bind_interface`) used exclusively for overlay/local mesh
    // CIDRs such as Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) so the OS routing table
    // delivers them to the virtual tunnel adapter instead of the physical Ethernet NIC.
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct-local",
    }));
    outbounds.push(json!({
        "type": "block",
        "tag": "block",
    }));

    let mut route_section = routing_sections.route_section;
    if opts.allow_lan {
        // SEC-01: When mixed-in binds 0.0.0.0 for LAN sharing, keep loopback system proxy
        // working without credentials while rejecting any client on `mixed-in` outside
        // private/LAN CIDRs at the very top of `route.rules` (before sniff and hijack-dns).
        // Must use a sing-box logical AND rule because top-level `invert: true` would invert
        // the entire rule (`NOT (mixed-in AND LAN)`) and reject all `tun-in` traffic.
        let lan_guard_rule = json!({
            "type": "logical",
            "mode": "and",
            "rules": [
                { "inbound": ["mixed-in"] },
                { "source_ip_cidr": LAN_ALLOWED_SOURCE_CIDRS, "invert": true }
            ],
            "action": "reject",
        });
        if let Some(rules) = route_section
            .get_mut("rules")
            .and_then(Value::as_array_mut)
        {
            rules.insert(0, lan_guard_rule);
        } else {
            route_section.insert("rules".to_string(), Value::Array(vec![lan_guard_rule]));
        }
    }
    verify_route_rule_outbounds_exist(&route_section, &outbounds)?;
    let dns_section = routing_sections.dns_section;
    let valve_rule_mode = routing_sections.valve_rule_mode;

    // Experimental: strictly loopback Clash API with random secret + optional cache_file.
    let mut experimental = Map::new();
    if let Some(ref out_dir) = opts.out_dir {
        experimental.insert(
            "cache_file".to_string(),
            json!({
                "enabled": true,
                "path": path_to_forward_slashes(&out_dir.join("cache-live.db")),
            }),
        );
    }
    experimental.insert(
        "clash_api".to_string(),
        json!({
            "external_controller": format!("127.0.0.1:{clash_api_port}"),
            "secret": clash_api_secret,
        }),
    );

    let config = json!({
        "log": {
            "level": log_level,
            "timestamp": true,
        },
        "dns": Value::Object(dns_section),
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": Value::Object(route_section),
        "experimental": Value::Object(experimental),
    });

    Ok(GeneratedLiveConfig {
        config,
        profile: opts.profile.clone(),
        mixed_port: opts.mixed_port,
        clash_api_port,
        clash_api_secret,
        selected_node_tags: selected.all_node_tags,
        active_node_label: selected.active_node_label,
        active_node_config_sig: selected.active_node_config_sig,
        valve_rule_mode,
    })
}

/// Atomically write a live `sing-box` JSON config to `out_dir/runtime-config.json`.
pub fn write_live_runtime_config(out_dir: &Path, config: &Value) -> Result<PathBuf> {
    ensure_dir(out_dir)?;
    let path = out_dir.join("runtime-config.json");
    let body = format!("{}\n", serde_json::to_string_pretty(config)?);
    atomic_write(&path, body.as_bytes())?;
    Ok(path)
}

fn verify_rules_slice_outbounds(rules: &[Value], available: &HashSet<&str>) -> Result<()> {
    for rule in rules {
        if let Some(ob) = rule.get("outbound").and_then(Value::as_str) {
            if !available.contains(ob) {
                return Err(CoreError::InvalidRoutingConfig(format!(
                    "route.rules references non-existent outbound tag \"{ob}\"."
                )));
            }
        }
        if let Some(nested) = rule.get("rules").and_then(Value::as_array) {
            verify_rules_slice_outbounds(nested, available)?;
        }
    }
    Ok(())
}

/// Verify that every outbound tag referenced in `route.rules` (and `route.final`) is actually
/// present in `outbounds`.
pub fn verify_route_rule_outbounds_exist(
    route_section: &Map<String, Value>,
    outbounds: &[Value],
) -> Result<()> {
    let available: HashSet<&str> = outbounds
        .iter()
        .filter_map(|o| o.get("tag").and_then(Value::as_str))
        .collect();
    if let Some(rules) = route_section.get("rules").and_then(Value::as_array) {
        verify_rules_slice_outbounds(rules, &available)?;
    }
    if let Some(final_ob) = route_section.get("final").and_then(Value::as_str) {
        if !available.contains(final_ob) {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "route.final references non-existent outbound tag \"{final_ob}\"."
            )));
        }
    }
    Ok(())
}
