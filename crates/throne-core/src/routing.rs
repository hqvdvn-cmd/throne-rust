use std::collections::HashSet;
use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use crate::cidr::cidr_to_range;
use crate::error::{CoreError, Result};
use crate::paths::resolve_config_path;
use crate::subscriptions::{is_forbidden_ssrf_ip, validate_subscription_url};

pub const MAX_ROUTING_ARRAY_ENTRIES: usize = 1000;
pub const MAX_ROUTING_LAYERS: usize = 32;

pub const DEFAULT_PRIVATE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Tailscale CGNAT (RFC 6598) IPv4 and ULA IPv6 ranges routed via the OS routing table
/// (unpinned `direct-local`) so local mesh peers such as `100.x.x.x` remain reachable while VPN is on.
pub const DEFAULT_TAILSCALE_CIDRS: &[&str] = &["100.64.0.0/10", "fd7a:115c:a1e0::/48"];

pub const DEFAULT_THRONE_EXTRA_PRIVATE_RANGES: &[&str] = &[
    "224.0.0.0/4",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

pub const DEFAULT_THRONE_GROUP_NAME: &str = "SDR Toolkit";
pub const DEFAULT_THRONE_ROUTE_NAME: &str = "SDR Toolkit — Valve L3 Bypass";
pub const DEFAULT_DIRECT_DNS: &str = "https://1.1.1.1/dns-query";

pub const DEFAULT_DIRECT_PROCESS_NAMES: &[&str] = &[
    "deadlock.exe",
    "cs2.exe",
    "dota2.exe",
    "steam.exe",
    "steamwebhelper.exe",
];

pub const DEFAULT_DISCORD_PROCESS_NAMES: &[&str] = &["Discord.exe", "discord.exe"];

pub const DEFAULT_DISCORD_DOMAIN_SUFFIXES: &[&str] = &[
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "discord.gg",
    "discord.media",
    "discordcdn.com",
    "discordstatus.com",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedDirectDns {
    pub sing_box: Value,
    pub server: String,
    pub throne_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedRemoteDns {
    pub sing_box: Value,
    pub throne_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetConfig {
    pub tag: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "download_detour", skip_serializing_if = "Option::is_none")]
    pub download_detour: Option<String>,
    #[serde(rename = "update_interval", skip_serializing_if = "Option::is_none")]
    pub update_interval: Option<String>,
    pub outbound: String,
    pub dns_direct: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeFilterConfig {
    #[serde(default)]
    pub include_regex: Vec<String>,
    #[serde(default)]
    pub exclude_regex: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingOverrides {
    pub direct_dns: Option<String>,
    pub include_regex: Vec<String>,
    pub exclude_regex: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RoutingMode {
    #[default]
    Rule,
    Global,
    SplitProxyOnly,
}

/// Fallback route action when no rule matches in multi-layer routing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DefaultRouteAction {
    #[default]
    Proxy,
    Direct,
}

/// Target outbound for a composite [`RoutingLayer`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum LayerOutbound {
    #[default]
    Default,
    Direct,
    Block,
    SingleNode {
        #[serde(rename = "configSig")]
        config_sig: String,
    },
    Group {
        #[serde(rename = "groupId")]
        group_id: String,
    },
}

/// Composable routing layer that can be enabled alongside other layers in priority order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingLayer {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub outbound: LayerOutbound,
    #[serde(default)]
    pub valve_sdr_enabled: bool,
    #[serde(default)]
    pub bypass_lan: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_dns: Option<String>,
    #[serde(default)]
    pub proxy_domains: Vec<String>,
    #[serde(default)]
    pub proxy_domain_suffixes: Vec<String>,
    #[serde(default)]
    pub proxy_cidrs: Vec<String>,
    #[serde(default)]
    pub proxy_process_names: Vec<String>,
    #[serde(default)]
    pub direct_domains: Vec<String>,
    #[serde(default)]
    pub direct_domain_suffixes: Vec<String>,
    #[serde(default)]
    pub direct_cidrs: Vec<String>,
    #[serde(default)]
    pub direct_process_names: Vec<String>,
    #[serde(default)]
    pub block_domains: Vec<String>,
    #[serde(default)]
    pub block_domain_suffixes: Vec<String>,
    #[serde(default)]
    pub block_cidrs: Vec<String>,
    #[serde(default)]
    pub block_process_names: Vec<String>,
}

impl Default for RoutingLayer {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            priority: 100,
            outbound: LayerOutbound::Default,
            valve_sdr_enabled: false,
            bypass_lan: false,
            direct_dns: None,
            proxy_domains: Vec::new(),
            proxy_domain_suffixes: Vec::new(),
            proxy_cidrs: Vec::new(),
            proxy_process_names: Vec::new(),
            direct_domains: Vec::new(),
            direct_domain_suffixes: Vec::new(),
            direct_cidrs: Vec::new(),
            direct_process_names: Vec::new(),
            block_domains: Vec::new(),
            block_domain_suffixes: Vec::new(),
            block_cidrs: Vec::new(),
            block_process_names: Vec::new(),
        }
    }
}

/// Built-in 3 default routing layers for fresh/empty configurations:
/// 1. Gaming · Valve SDR (enabled, Valve SDR + LAN bypass + default game processes direct)
/// 2. Split · Apps (disabled)
/// 3. Block list (disabled)
pub fn default_routing_layers() -> Vec<RoutingLayer> {
    vec![
        RoutingLayer {
            id: "gaming-valve-sdr".to_string(),
            name: "Gaming · Valve SDR".to_string(),
            enabled: true,
            priority: 10,
            outbound: LayerOutbound::Default,
            valve_sdr_enabled: true,
            bypass_lan: true,
            direct_process_names: DEFAULT_DIRECT_PROCESS_NAMES
                .iter()
                .map(|s| s.to_string())
                .collect(),
            ..RoutingLayer::default()
        },
        RoutingLayer {
            id: "split-apps".to_string(),
            name: "Split · Apps".to_string(),
            enabled: false,
            priority: 20,
            outbound: LayerOutbound::Default,
            valve_sdr_enabled: false,
            bypass_lan: false,
            ..RoutingLayer::default()
        },
        RoutingLayer {
            id: "block-list".to_string(),
            name: "Block list".to_string(),
            enabled: false,
            priority: 5,
            outbound: LayerOutbound::Block,
            valve_sdr_enabled: false,
            bypass_lan: false,
            ..RoutingLayer::default()
        },
    ]
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingConfig {
    #[serde(default)]
    pub routing_mode: RoutingMode,
    #[serde(default)]
    pub default_action: DefaultRouteAction,
    #[serde(default)]
    pub layers: Vec<RoutingLayer>,
    #[serde(default)]
    pub layers_explicit: bool,
    #[serde(default = "default_true")]
    pub valve_sdr_enabled: bool,
    #[serde(default = "default_true")]
    pub bypass_lan: bool,
    #[serde(default = "default_true")]
    pub bypass_lan_and_valve_in_global: bool,
    pub throne_group_name: String,
    pub throne_route_name: String,
    pub direct_dns: String,
    pub direct_dns_server: String,
    pub direct_dns_sing_box: Value,
    pub direct_dns_throne_url: String,
    pub remote_dns: Value,
    pub remote_dns_sing_box: Value,
    pub remote_dns_throne_url: String,
    #[serde(default)]
    pub proxy_domains: Vec<String>,
    #[serde(default)]
    pub proxy_domain_suffixes: Vec<String>,
    #[serde(default)]
    pub proxy_cidrs: Vec<String>,
    #[serde(default)]
    pub proxy_process_names: Vec<String>,
    pub direct_process_names: Vec<String>,
    pub direct_process_path_regex: Vec<String>,
    pub direct_domains: Vec<String>,
    pub direct_domain_suffixes: Vec<String>,
    pub exclude_cidrs: Vec<String>,
    #[serde(default)]
    pub block_domains: Vec<String>,
    #[serde(default)]
    pub block_domain_suffixes: Vec<String>,
    #[serde(default)]
    pub block_cidrs: Vec<String>,
    #[serde(default)]
    pub block_process_names: Vec<String>,
    pub discord_process_names: Vec<String>,
    pub discord_domain_suffixes: Vec<String>,
    pub discord_ip_cidrs: Vec<String>,
    pub rule_sets: Vec<RuleSetConfig>,
    pub node_filter: NodeFilterConfig,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        merge_routing_config(&json!({}), &RoutingOverrides::default())
            .expect("built-in default routing config must be valid")
    }
}

#[derive(Debug, Clone)]
pub struct LoadedRoutingConfig {
    pub config_path: Option<PathBuf>,
    pub config: RoutingConfig,
}

fn dedupe_strings(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let val = item.trim().to_string();
        if val.is_empty() || !seen.insert(val.clone()) {
            continue;
        }
        out.push(val);
    }
    out
}

fn validate_routing_domains(items: &[String], field: &str) -> Result<()> {
    for item in items {
        if item.chars().any(|c| c.is_control() || c.is_whitespace())
            || item.contains("://")
            || item.contains('/')
            || item.contains('\\')
            || item.contains('?')
            || item.contains('#')
            || item.contains('@')
        {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "Invalid domain entry in \"{field}\": \"{item}\"."
            )));
        }
    }
    Ok(())
}

fn validate_routing_process_names(items: &[String], field: &str) -> Result<()> {
    for item in items {
        if item.chars().any(|c| c.is_control()) {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "Invalid process name in \"{field}\": control characters are not allowed."
            )));
        }
    }
    Ok(())
}

fn extract_bool_field(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    default_val: bool,
) -> Result<bool> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(default_val),
        Some(v) => v.as_bool().ok_or_else(|| {
            CoreError::InvalidRoutingConfig(format!("\"{field}\" must be a boolean."))
        }),
    }
}

fn extract_default_action(
    obj: &serde_json::Map<String, Value>,
    routing_mode: RoutingMode,
) -> Result<DefaultRouteAction> {
    match obj.get("defaultAction") {
        None | Some(Value::Null) => Ok(if routing_mode == RoutingMode::SplitProxyOnly {
            DefaultRouteAction::Direct
        } else {
            DefaultRouteAction::Proxy
        }),
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                CoreError::InvalidRoutingConfig(
                    "\"defaultAction\" must be \"proxy\" or \"direct\".".to_string(),
                )
            })?;
            match s.trim() {
                "proxy" => Ok(DefaultRouteAction::Proxy),
                "direct" => Ok(DefaultRouteAction::Direct),
                other => Err(CoreError::InvalidRoutingConfig(format!(
                    "Invalid \"defaultAction\" (\"{other}\"). Expected \"proxy\" or \"direct\"."
                ))),
            }
        }
    }
}

fn clean_layer_list(items: Vec<String>, field: &str) -> Result<Vec<String>> {
    if items.len() > MAX_ROUTING_ARRAY_ENTRIES {
        return Err(CoreError::InvalidRoutingConfig(format!(
            "\"{field}\" exceeds maximum of {MAX_ROUTING_ARRAY_ENTRIES} entries (got {}).",
            items.len()
        )));
    }
    Ok(dedupe_strings(items))
}

/// Validate and normalize a list of composite [`RoutingLayer`] entries.
pub fn validate_routing_layers(layers: Vec<RoutingLayer>) -> Result<Vec<RoutingLayer>> {
    if layers.len() > MAX_ROUTING_LAYERS {
        return Err(CoreError::InvalidRoutingConfig(format!(
            "\"layers\" exceeds maximum of {MAX_ROUTING_LAYERS} entries (got {}).",
            layers.len()
        )));
    }

    let mut seen_ids = HashSet::new();
    let mut normalized = Vec::with_capacity(layers.len());

    for (idx, mut layer) in layers.into_iter().enumerate() {
        let id = layer.id.trim().to_string();
        if id.is_empty() || id.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "layers[{idx}].id must be a non-empty identifier without whitespace or control characters."
            )));
        }
        if !seen_ids.insert(id.clone()) {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "Duplicate routing layer id \"{id}\"."
            )));
        }
        layer.id = id;

        let name = layer.name.trim().to_string();
        if name.is_empty() || name.chars().any(|c| c.is_control()) {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "layers[{idx}].name must be a non-empty string without control characters."
            )));
        }
        layer.name = name;

        match &mut layer.outbound {
            LayerOutbound::SingleNode { config_sig } => {
                let sig = config_sig.trim().to_string();
                if sig.is_empty() || sig.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(CoreError::InvalidRoutingConfig(format!(
                        "layers[{idx}].outbound.configSig must be a non-empty identifier."
                    )));
                }
                *config_sig = sig;
            }
            LayerOutbound::Group { group_id } => {
                let gid = group_id.trim().to_string();
                if gid.is_empty() || gid.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(CoreError::InvalidRoutingConfig(format!(
                        "layers[{idx}].outbound.groupId must be a non-empty identifier."
                    )));
                }
                *group_id = gid;
            }
            LayerOutbound::Default | LayerOutbound::Direct | LayerOutbound::Block => {}
        }

        if let Some(ref raw_dns) = layer.direct_dns {
            let trimmed = raw_dns.trim().to_string();
            if trimmed.is_empty() {
                layer.direct_dns = None;
            } else {
                normalize_direct_dns(&trimmed)?;
                layer.direct_dns = Some(trimmed);
            }
        }

        layer.proxy_domains = clean_layer_list(layer.proxy_domains, "layers[].proxyDomains")?;
        layer.proxy_domain_suffixes =
            clean_layer_list(layer.proxy_domain_suffixes, "layers[].proxyDomainSuffixes")?;
        layer.proxy_cidrs = clean_layer_list(layer.proxy_cidrs, "layers[].proxyCidrs")?;
        layer.proxy_process_names =
            clean_layer_list(layer.proxy_process_names, "layers[].proxyProcessNames")?;

        layer.direct_domains = clean_layer_list(layer.direct_domains, "layers[].directDomains")?;
        layer.direct_domain_suffixes = clean_layer_list(
            layer.direct_domain_suffixes,
            "layers[].directDomainSuffixes",
        )?;
        layer.direct_cidrs = clean_layer_list(layer.direct_cidrs, "layers[].directCidrs")?;
        layer.direct_process_names =
            clean_layer_list(layer.direct_process_names, "layers[].directProcessNames")?;

        layer.block_domains = clean_layer_list(layer.block_domains, "layers[].blockDomains")?;
        layer.block_domain_suffixes =
            clean_layer_list(layer.block_domain_suffixes, "layers[].blockDomainSuffixes")?;
        layer.block_cidrs = clean_layer_list(layer.block_cidrs, "layers[].blockCidrs")?;
        layer.block_process_names =
            clean_layer_list(layer.block_process_names, "layers[].blockProcessNames")?;

        validate_routing_domains(&layer.proxy_domains, "layers[].proxyDomains")?;
        validate_routing_domains(&layer.proxy_domain_suffixes, "layers[].proxyDomainSuffixes")?;
        validate_routing_domains(&layer.direct_domains, "layers[].directDomains")?;
        validate_routing_domains(&layer.direct_domain_suffixes, "layers[].directDomainSuffixes")?;
        validate_routing_domains(&layer.block_domains, "layers[].blockDomains")?;
        validate_routing_domains(&layer.block_domain_suffixes, "layers[].blockDomainSuffixes")?;

        validate_routing_process_names(&layer.proxy_process_names, "layers[].proxyProcessNames")?;
        validate_routing_process_names(&layer.direct_process_names, "layers[].directProcessNames")?;
        validate_routing_process_names(&layer.block_process_names, "layers[].blockProcessNames")?;

        for cidr in layer
            .proxy_cidrs
            .iter()
            .chain(layer.direct_cidrs.iter())
            .chain(layer.block_cidrs.iter())
        {
            cidr_to_range(cidr)?;
        }

        normalized.push(layer);
    }

    Ok(normalized)
}

/// Synchronize legacy flat routing flags (`routing_mode`, `valve_sdr_enabled`,
/// `bypass_lan_and_valve_in_global`) with `default_action`, global `bypass_lan`, and active `layers`.
pub fn sync_legacy_routing_fields_from_layers(config: &mut RoutingConfig) {
    config.routing_mode = match config.default_action {
        DefaultRouteAction::Proxy => RoutingMode::Rule,
        DefaultRouteAction::Direct => RoutingMode::SplitProxyOnly,
    };
    let any_valve = config.layers.iter().any(|l| l.enabled && l.valve_sdr_enabled);
    let any_lan = config.bypass_lan || config.layers.iter().any(|l| l.enabled && l.bypass_lan);
    if !config.layers.is_empty() {
        config.valve_sdr_enabled = any_valve;
    }
    config.bypass_lan_and_valve_in_global = any_valve || any_lan;
}

fn extract_routing_mode(obj: &serde_json::Map<String, Value>) -> Result<RoutingMode> {
    match obj.get("routingMode") {
        None | Some(Value::Null) => Ok(RoutingMode::Rule),
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                CoreError::InvalidRoutingConfig(
                    "\"routingMode\" must be \"rule\", \"global\", or \"splitProxyOnly\"."
                        .to_string(),
                )
            })?;
            match s.trim() {
                "rule" => Ok(RoutingMode::Rule),
                "global" => Ok(RoutingMode::Global),
                "splitProxyOnly" => Ok(RoutingMode::SplitProxyOnly),
                other => Err(CoreError::InvalidRoutingConfig(format!(
                    "Invalid \"routingMode\" (\"{other}\"). Expected \"rule\", \"global\", or \"splitProxyOnly\"."
                ))),
            }
        }
    }
}

fn extract_string_array(obj: &serde_json::Map<String, Value>, field: &str) -> Result<Option<Vec<String>>> {
    let Some(val) = obj.get(field) else {
        return Ok(None);
    };
    let arr = val.as_array().ok_or_else(|| {
        CoreError::InvalidRoutingConfig(format!("\"{field}\" must be an array of strings."))
    })?;
    if arr.len() > MAX_ROUTING_ARRAY_ENTRIES {
        return Err(CoreError::InvalidRoutingConfig(format!(
            "\"{field}\" exceeds maximum of {MAX_ROUTING_ARRAY_ENTRIES} entries (got {}).",
            arr.len()
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            CoreError::InvalidRoutingConfig(format!("\"{field}\" must be an array of strings."))
        })?;
        if s.chars().any(|c| c.is_control()) {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "\"{field}\" entries must not contain control characters."
            )));
        }
        out.push(s.to_string());
    }
    Ok(Some(out))
}

fn is_ip_address(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

fn is_forbidden_direct_dns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                return is_forbidden_direct_dns_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

fn validate_remote_dns_host(server: &str) -> Result<String> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidRoutingConfig(
            "\"remoteDns\" must contain a non-empty server host.".to_string(),
        ));
    }
    if trimmed.contains("://")
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('%')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CoreError::InvalidRoutingConfig(format!(
            "\"remoteDns.server\" (\"{server}\") must be a bare public IP or hostname."
        )));
    }

    let has_open_bracket = trimmed.starts_with('[');
    let has_close_bracket = trimmed.ends_with(']');
    if has_open_bracket != has_close_bracket {
        return Err(CoreError::InvalidRoutingConfig(format!(
            "\"remoteDns.server\" (\"{server}\") has mismatched IPv6 brackets."
        )));
    }
    let host = if has_open_bracket {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if host.is_empty() || host.contains('[') || host.contains(']') {
        return Err(CoreError::InvalidRoutingConfig(format!(
            "\"remoteDns.server\" (\"{server}\") must be a bare public IP or hostname."
        )));
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_forbidden_ssrf_ip(ip) {
            return Err(CoreError::SsrfBlocked(format!(
                "\"remoteDns.server\" IP {ip} is in a loopback/private/link-local/reserved range."
            )));
        }
        return Ok(ip.to_string());
    }

    if has_open_bracket || host.contains(':') {
        return Err(CoreError::InvalidRoutingConfig(format!(
            "\"remoteDns.server\" (\"{server}\") must be a bare public IP or hostname without embedded port."
        )));
    }

    let parsed_host = url::Host::parse(host).map_err(|_| {
        CoreError::InvalidRoutingConfig(format!(
            "\"remoteDns.server\" (\"{server}\") is not a valid hostname or IP address."
        ))
    })?;
    match parsed_host {
        url::Host::Ipv4(v4) => {
            if is_forbidden_ssrf_ip(IpAddr::V4(v4)) {
                return Err(CoreError::SsrfBlocked(format!(
                    "\"remoteDns.server\" IP {v4} is in a loopback/private/link-local/reserved range."
                )));
            }
            Ok(v4.to_string())
        }
        url::Host::Ipv6(v6) => {
            if is_forbidden_ssrf_ip(IpAddr::V6(v6)) {
                return Err(CoreError::SsrfBlocked(format!(
                    "\"remoteDns.server\" IP {v6} is in a loopback/private/link-local/reserved range."
                )));
            }
            Ok(v6.to_string())
        }
        url::Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
            {
                return Err(CoreError::SsrfBlocked(format!(
                    "\"remoteDns.server\" host \"{host}\" is a forbidden local/internal hostname."
                )));
            }
            Ok(domain)
        }
    }
}

fn validate_remote_dns_path(path: &str) -> Result<String> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.contains('@')
        || path.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CoreError::InvalidRoutingConfig(format!(
            "\"remoteDns.path\" (\"{path}\") must start with '/' and contain no query, fragment, userinfo, or whitespace."
        )));
    }
    Ok(path.to_string())
}

/// Normalize and validate `directDns`.
/// Rejects bare domain names (sing-box 1.14 requires an IP for `default_domain_resolver`),
/// loopback/link-local/unspecified IPs, and disallowed schemes, while allowing public DNS
/// (`1.1.1.1`, `8.8.8.8`, `77.88.8.8`) and standard local router LAN DNS (`192.168.1.1`, etc.).
pub fn normalize_direct_dns(direct_dns: &str) -> Result<NormalizedDirectDns> {
    let raw = direct_dns.trim();
    if raw.is_empty() {
        return Err(CoreError::InvalidRoutingConfig(
            "\"directDns\" must be a non-empty string.".to_string(),
        ));
    }

    if raw.contains("://") {
        let u = Url::parse(raw).map_err(|e| {
            CoreError::InvalidRoutingConfig(format!(
                "\"directDns\" (\"{raw}\") is not a valid URL: {e}"
            ))
        })?;
        let scheme = u.scheme().to_ascii_lowercase();
        let allowed_schemes = ["udp", "tcp", "https", "tls"];
        if !allowed_schemes.contains(&scheme.as_str()) {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "\"directDns\" scheme \"{scheme}\" is unsupported; use udp://, tcp://, tls://, or https://."
            )));
        }
        let host_raw = u.host_str().unwrap_or("");
        let server = host_raw.trim_start_matches('[').trim_end_matches(']').to_string();
        if !is_ip_address(&server) {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "\"directDns\" must point to an IP address instead of a domain name (\"{server}\"). Use an IP such as \"1.1.1.1\" or \"https://1.1.1.1/dns-query\" (sing-box 1.14 requires an IP for default_domain_resolver)."
            )));
        }
        let ip: IpAddr = server.parse().expect("validated IP");
        if is_forbidden_direct_dns_ip(ip) {
            return Err(CoreError::SsrfBlocked(format!(
                "\"directDns\" IP {ip} is loopback/link-local/unspecified and not allowed."
            )));
        }

        let mut sb = serde_json::Map::new();
        sb.insert("type".to_string(), json!(scheme));
        sb.insert("tag".to_string(), json!("dns-direct"));
        sb.insert("server".to_string(), json!(server));
        if let Some(port) = u.port() {
            sb.insert("server_port".to_string(), json!(port));
        } else if scheme == "https" {
            sb.insert("server_port".to_string(), json!(443));
        }
        if scheme == "https" {
            let path = if u.path().is_empty() || u.path() == "/" {
                "/dns-query"
            } else {
                u.path()
            };
            sb.insert("path".to_string(), json!(path));
        }

        return Ok(NormalizedDirectDns {
            sing_box: Value::Object(sb),
            server,
            throne_url: raw.to_string(),
        });
    }

    let server = raw.trim_start_matches('[').trim_end_matches(']').to_string();
    if !is_ip_address(&server) {
        return Err(CoreError::InvalidRoutingConfig(format!(
            "\"directDns\" must be an IP address instead of a domain name (\"{raw}\"). Use an IP such as \"1.1.1.1\" or \"https://1.1.1.1/dns-query\" (sing-box 1.14 requires an IP for default_domain_resolver)."
        )));
    }
    let ip: IpAddr = server.parse().expect("validated IP");
    if is_forbidden_direct_dns_ip(ip) {
        return Err(CoreError::SsrfBlocked(format!(
            "\"directDns\" IP {ip} is loopback/link-local/unspecified and not allowed."
        )));
    }
    let throne_host = if server.contains(':') {
        format!("[{server}]")
    } else {
        server.clone()
    };

    Ok(NormalizedDirectDns {
        sing_box: json!({
            "type": "udp",
            "tag": "dns-direct",
            "server": server,
        }),
        server,
        throne_url: format!("udp://{throne_host}"),
    })
}

pub fn normalize_remote_dns(remote_dns: &Value) -> Result<NormalizedRemoteDns> {
    const ALLOWED_REMOTE_DNS_SCHEMES: &[&str] = &["https", "tls", "quic"];

    if let Some(s) = remote_dns.as_str() {
        let raw = s.trim();
        if raw.is_empty() {
            return Err(CoreError::InvalidRoutingConfig(
                "\"remoteDns\" must be a non-empty string or object.".to_string(),
            ));
        }
        let full = if raw.contains("://") {
            raw.to_string()
        } else {
            let bare = validate_remote_dns_host(raw)?;
            if bare.contains(':') {
                format!("https://[{bare}]/dns-query")
            } else {
                format!("https://{bare}/dns-query")
            }
        };
        let u = Url::parse(&full).map_err(|e| {
            CoreError::InvalidRoutingConfig(format!(
                "\"remoteDns\" (\"{raw}\") is not a valid URL: {e}"
            ))
        })?;
        if !u.username().is_empty() || u.password().is_some() {
            return Err(CoreError::InvalidRoutingConfig(
                "\"remoteDns\" URL must not contain userinfo credentials.".to_string(),
            ));
        }
        let kind = u.scheme().to_ascii_lowercase();
        if !ALLOWED_REMOTE_DNS_SCHEMES.contains(&kind.as_str()) {
            return Err(CoreError::SsrfBlocked(format!(
                "\"remoteDns\" scheme \"{kind}\" is not allowed; use https://, tls://, or quic://."
            )));
        }
        let raw_host = u.host_str().unwrap_or("");
        let server = validate_remote_dns_host(raw_host)?;

        let mut sb = serde_json::Map::new();
        sb.insert("type".to_string(), json!(kind));
        sb.insert("tag".to_string(), json!("dns-remote"));
        sb.insert("server".to_string(), json!(server));
        if let Some(port) = u.port() {
            sb.insert("server_port".to_string(), json!(port));
        }
        let path_val = u.path();
        if kind == "https" && !path_val.is_empty() && path_val != "/" && path_val != "/dns-query" {
            sb.insert("path".to_string(), json!(path_val));
        }
        sb.insert("detour".to_string(), json!("proxy-auto"));

        let throne_url = if raw.contains("://") {
            raw.to_string()
        } else if server.contains(':') {
            format!("https://[{server}]/dns-query")
        } else {
            format!("https://{server}/dns-query")
        };

        return Ok(NormalizedRemoteDns {
            sing_box: Value::Object(sb),
            throne_url,
        });
    }

    if let Some(obj) = remote_dns.as_object() {
        let kind = obj
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("https")
            .to_ascii_lowercase();
        if !ALLOWED_REMOTE_DNS_SCHEMES.contains(&kind.as_str()) {
            return Err(CoreError::SsrfBlocked(format!(
                "\"remoteDns.type\" \"{kind}\" is not allowed; use https, tls, or quic."
            )));
        }
        let raw_server = obj
            .get("server")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if raw_server.is_empty() {
            return Err(CoreError::InvalidRoutingConfig(
                "\"remoteDns.server\" must be a non-empty string.".to_string(),
            ));
        }
        let server = validate_remote_dns_host(raw_server)?;

        let server_port = match obj.get("server_port") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let p = v.as_u64().ok_or_else(|| {
                    CoreError::InvalidRoutingConfig(
                        "\"remoteDns.server_port\" must be an integer between 1 and 65535."
                            .to_string(),
                    )
                })?;
                if p == 0 || p > u64::from(u16::MAX) {
                    return Err(CoreError::InvalidRoutingConfig(format!(
                        "\"remoteDns.server_port\" ({p}) must be between 1 and 65535."
                    )));
                }
                Some(p as u16)
            }
        };
        let path_val = match obj.get("path") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let raw_path = v.as_str().ok_or_else(|| {
                    CoreError::InvalidRoutingConfig(
                        "\"remoteDns.path\" must be a string.".to_string(),
                    )
                })?;
                let trimmed = raw_path.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(validate_remote_dns_path(trimmed)?)
                }
            }
        };
        if kind != "https" && path_val.is_some() {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "\"remoteDns.path\" is only valid for https remoteDns, not \"{kind}\"."
            )));
        }
        let detour = obj
            .get("detour")
            .and_then(|v| v.as_str())
            .unwrap_or("proxy-auto")
            .to_string();

        // Construct the URL strictly through `url::Url`'s typed API, then re-parse
        // and re-validate the parsed host and authority against SSRF rules.
        let mut built_url = Url::parse(&format!("{kind}://placeholder.invalid")).map_err(|e| {
            CoreError::InvalidRoutingConfig(format!(
                "Failed constructing \"remoteDns\" URL for scheme \"{kind}\": {e}"
            ))
        })?;
        let host_for_url = if server.contains(':') {
            format!("[{server}]")
        } else {
            server.clone()
        };
        built_url.set_host(Some(&host_for_url)).map_err(|e| {
            CoreError::InvalidRoutingConfig(format!(
                "\"remoteDns.server\" (\"{raw_server}\") is not a valid URL host: {e}"
            ))
        })?;
        if let Some(port) = server_port {
            built_url.set_port(Some(port)).map_err(|_| {
                CoreError::InvalidRoutingConfig(format!(
                    "\"remoteDns.server_port\" ({port}) is invalid."
                ))
            })?;
        }
        if kind == "https" {
            built_url.set_path(path_val.as_deref().unwrap_or("/dns-query"));
        }

        let reparsed = Url::parse(built_url.as_str()).map_err(|e| {
            CoreError::InvalidRoutingConfig(format!(
                "Constructed \"remoteDns\" URL is invalid: {e}"
            ))
        })?;
        if !ALLOWED_REMOTE_DNS_SCHEMES.contains(&reparsed.scheme())
            || !reparsed.username().is_empty()
            || reparsed.password().is_some()
            || reparsed.query().is_some()
            || reparsed.fragment().is_some()
        {
            return Err(CoreError::InvalidRoutingConfig(
                "Constructed \"remoteDns\" URL failed authority/component validation.".to_string(),
            ));
        }
        let verified_server = validate_remote_dns_host(reparsed.host_str().unwrap_or(""))?;

        let mut sb = serde_json::Map::new();
        sb.insert("type".to_string(), json!(kind));
        sb.insert("tag".to_string(), json!("dns-remote"));
        sb.insert("server".to_string(), json!(verified_server));
        if let Some(port) = server_port {
            sb.insert("server_port".to_string(), json!(port));
        }
        if let Some(ref p) = path_val {
            sb.insert("path".to_string(), json!(p));
        }
        sb.insert("detour".to_string(), json!(detour));

        let throne_url = reparsed.as_str().to_string();

        return Ok(NormalizedRemoteDns {
            sing_box: Value::Object(sb),
            throne_url,
        });
    }

    Err(CoreError::InvalidRoutingConfig(
        "\"remoteDns\" must be a sing-box 1.14 DNS object or URL string.".to_string(),
    ))
}

fn validate_rule_sets(val: &Value) -> Result<Vec<RuleSetConfig>> {
    let arr = val.as_array().ok_or_else(|| {
        CoreError::InvalidRoutingConfig("\"ruleSets\" must be an array.".to_string())
    })?;
    if arr.len() > MAX_ROUTING_ARRAY_ENTRIES {
        return Err(CoreError::InvalidRoutingConfig(format!(
            "\"ruleSets\" exceeds maximum of {MAX_ROUTING_ARRAY_ENTRIES} entries (got {}).",
            arr.len()
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            CoreError::InvalidRoutingConfig(format!("ruleSets[{idx}] must be an object."))
        })?;
        let tag = obj
            .get("tag")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::InvalidRoutingConfig(format!(
                    "ruleSets[{idx}] must have a non-empty string \"tag\"."
                ))
            })?
            .to_string();

        let url_opt = obj
            .get("url")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let path_opt = obj
            .get("path")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let kind = match obj.get("type").and_then(|v| v.as_str()) {
            Some(t) => t.to_string(),
            None => {
                if url_opt.is_some() {
                    "remote".to_string()
                } else {
                    "local".to_string()
                }
            }
        };
        if kind != "remote" && kind != "local" {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "ruleSets[{idx}].type must be \"remote\" or \"local\"."
            )));
        }
        if kind == "remote" {
            let raw_url = url_opt.as_deref().unwrap_or("").trim();
            if raw_url.is_empty() {
                return Err(CoreError::InvalidRoutingConfig(format!(
                    "remote ruleSets[{idx}] requires \"url\"."
                )));
            }
            validate_subscription_url(raw_url)?;
        } else if let Some(ref raw_url) = url_opt {
            if !raw_url.trim().is_empty() {
                validate_subscription_url(raw_url)?;
            }
        }
        if kind == "local" && path_opt.as_deref().unwrap_or("").is_empty() {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "local ruleSets[{idx}] requires \"path\"."
            )));
        }

        let format = obj
            .get("format")
            .and_then(|v| v.as_str())
            .unwrap_or("binary")
            .to_string();
        let download_detour = obj
            .get("download_detour")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| {
                if kind == "remote" {
                    Some("proxy-auto".to_string())
                } else {
                    None
                }
            });
        let update_interval = obj
            .get("update_interval")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| {
                if kind == "remote" {
                    Some("7d".to_string())
                } else {
                    None
                }
            });
        let outbound = obj
            .get("outbound")
            .and_then(|v| v.as_str())
            .unwrap_or("direct")
            .to_string();
        let dns_direct = obj
            .get("dnsDirect")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        out.push(RuleSetConfig {
            tag,
            kind,
            format,
            url: url_opt,
            path: path_opt,
            download_detour,
            update_interval,
            outbound,
            dns_direct,
        });
    }
    Ok(out)
}

/// Merge user JSON config with universal safe defaults and CLI overrides,
/// validating all CIDRs, DNS endpoints, rule sets, and regexes.
pub fn merge_routing_config(user_config: &Value, overrides: &RoutingOverrides) -> Result<RoutingConfig> {
    let obj = user_config.as_object().ok_or_else(|| {
        CoreError::InvalidRoutingConfig("root JSON value must be an object.".to_string())
    })?;

    let replace_defaults = obj
        .get("replaceDefaults")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let merge_list = |base: &[&str], field: &str| -> Result<Vec<String>> {
        let base_vec: Vec<String> = base.iter().map(|s| s.to_string()).collect();
        let merged = match extract_string_array(obj, field)? {
            None => base_vec,
            Some(extra) => {
                if replace_defaults {
                    dedupe_strings(extra)
                } else {
                    dedupe_strings(base_vec.into_iter().chain(extra))
                }
            }
        };
        if merged.len() > MAX_ROUTING_ARRAY_ENTRIES {
            return Err(CoreError::InvalidRoutingConfig(format!(
                "\"{field}\" exceeds maximum of {MAX_ROUTING_ARRAY_ENTRIES} entries (got {}).",
                merged.len()
            )));
        }
        Ok(merged)
    };

    let throne_group_name = obj
        .get("throneGroupName")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_THRONE_GROUP_NAME)
        .to_string();

    let throne_route_name = obj
        .get("throneRouteName")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_THRONE_ROUTE_NAME)
        .to_string();

    let direct_dns_raw = overrides
        .direct_dns
        .as_deref()
        .or_else(|| obj.get("directDns").and_then(|v| v.as_str()))
        .unwrap_or(DEFAULT_DIRECT_DNS)
        .to_string();
    let direct_dns_parsed = normalize_direct_dns(&direct_dns_raw)?;

    let default_remote_dns = json!({ "type": "https", "server": "1.1.1.1" });
    let remote_dns_val = obj
        .get("remoteDns")
        .cloned()
        .unwrap_or(default_remote_dns);
    let remote_dns_parsed = normalize_remote_dns(&remote_dns_val)?;

    let routing_mode = extract_routing_mode(obj)?;
    let default_action = extract_default_action(obj, routing_mode)?;
    let valve_sdr_enabled = extract_bool_field(obj, "valveSdrEnabled", true)?;
    let bypass_lan_and_valve_in_global =
        extract_bool_field(obj, "bypassLanAndValveInGlobal", true)?;
    let explicit_bypass_lan = match obj.get("bypassLan") {
        None | Some(Value::Null) => None,
        Some(_) => Some(extract_bool_field(obj, "bypassLan", true)?),
    };

    let proxy_domains = merge_list(&[], "proxyDomains")?;
    let proxy_domain_suffixes = merge_list(&[], "proxyDomainSuffixes")?;
    let proxy_cidrs = merge_list(&[], "proxyCidrs")?;
    let proxy_process_names = merge_list(&[], "proxyProcessNames")?;

    let direct_process_names = merge_list(DEFAULT_DIRECT_PROCESS_NAMES, "directProcessNames")?;
    let direct_process_path_regex = merge_list(&[], "directProcessPathRegex")?;
    let direct_domains = merge_list(&[], "directDomains")?;
    let direct_domain_suffixes = merge_list(&[], "directDomainSuffixes")?;
    let exclude_cidrs = merge_list(&[], "excludeCidrs")?;

    let block_domains = merge_list(&[], "blockDomains")?;
    let block_domain_suffixes = merge_list(&[], "blockDomainSuffixes")?;
    let block_cidrs = merge_list(&[], "blockCidrs")?;
    let block_process_names = merge_list(&[], "blockProcessNames")?;

    let discord_process_names = merge_list(DEFAULT_DISCORD_PROCESS_NAMES, "discordProcessNames")?;
    let discord_domain_suffixes = merge_list(DEFAULT_DISCORD_DOMAIN_SUFFIXES, "discordDomainSuffixes")?;
    let discord_ip_cidrs = merge_list(&[], "discordIpCidrs")?;

    validate_routing_domains(&proxy_domains, "proxyDomains")?;
    validate_routing_domains(&proxy_domain_suffixes, "proxyDomainSuffixes")?;
    validate_routing_domains(&direct_domains, "directDomains")?;
    validate_routing_domains(&direct_domain_suffixes, "directDomainSuffixes")?;
    validate_routing_domains(&block_domains, "blockDomains")?;
    validate_routing_domains(&block_domain_suffixes, "blockDomainSuffixes")?;
    validate_routing_domains(&discord_domain_suffixes, "discordDomainSuffixes")?;

    validate_routing_process_names(&proxy_process_names, "proxyProcessNames")?;
    validate_routing_process_names(&direct_process_names, "directProcessNames")?;
    validate_routing_process_names(&block_process_names, "blockProcessNames")?;
    validate_routing_process_names(&discord_process_names, "discordProcessNames")?;

    for cidr in exclude_cidrs
        .iter()
        .chain(discord_ip_cidrs.iter())
        .chain(proxy_cidrs.iter())
        .chain(block_cidrs.iter())
    {
        cidr_to_range(cidr)?;
    }

    for pat in &direct_process_path_regex {
        Regex::new(pat).map_err(|e| {
            CoreError::InvalidRoutingConfig(format!(
                "Invalid regex in directProcessPathRegex (\"{pat}\"): {e}"
            ))
        })?;
    }

    let rule_sets = match obj.get("ruleSets") {
        Some(v) => validate_rule_sets(v)?,
        None => Vec::new(),
    };

    let mut nf_include = Vec::new();
    let mut nf_exclude = Vec::new();
    if let Some(nf_val) = obj.get("nodeFilter") {
        let nf_obj = nf_val.as_object().ok_or_else(|| {
            CoreError::InvalidRoutingConfig("\"nodeFilter\" must be an object.".to_string())
        })?;
        if let Some(inc) = extract_string_array(nf_obj, "includeRegex")? {
            nf_include.extend(inc);
        }
        if let Some(exc) = extract_string_array(nf_obj, "excludeRegex")? {
            nf_exclude.extend(exc);
        }
    }
    nf_include.extend(overrides.include_regex.iter().cloned());
    nf_exclude.extend(overrides.exclude_regex.iter().cloned());

    let include_regex = dedupe_strings(nf_include);
    let exclude_regex = dedupe_strings(nf_exclude);

    for pat in include_regex.iter().chain(exclude_regex.iter()) {
        Regex::new(&format!("(?i){pat}")).map_err(|e| {
            CoreError::InvalidRoutingConfig(format!(
                "Invalid regex in nodeFilter (\"{pat}\"): {e}"
            ))
        })?;
    }

    let (layers, layers_explicit) = match obj.get("layers") {
        None | Some(Value::Null) => {
            let mut defaults = default_routing_layers();
            let is_global = routing_mode == RoutingMode::Global;
            let apply_valve_sdr =
                valve_sdr_enabled && (!is_global || bypass_lan_and_valve_in_global);
            let bypass_lan = !is_global || bypass_lan_and_valve_in_global;
            let gaming_direct_procs = if is_global {
                Vec::new()
            } else {
                direct_process_names.clone()
            };
            if let Some(gaming) = defaults.first_mut() {
                gaming.valve_sdr_enabled = apply_valve_sdr;
                gaming.bypass_lan = bypass_lan;
                gaming.direct_process_names = gaming_direct_procs;
                gaming.enabled =
                    apply_valve_sdr || bypass_lan || !gaming.direct_process_names.is_empty();
            }
            (defaults, false)
        }
        Some(v) => {
            let raw_layers: Vec<RoutingLayer> = serde_json::from_value(v.clone()).map_err(|e| {
                CoreError::InvalidRoutingConfig(format!("Invalid \"layers\" array: {e}"))
            })?;
            let explicit_flag = obj
                .get("layersExplicit")
                .and_then(|b| b.as_bool())
                .unwrap_or(true);
            (validate_routing_layers(raw_layers)?, explicit_flag)
        }
    };

    let bypass_lan = match explicit_bypass_lan {
        Some(val) => val,
        None => {
            if layers_explicit {
                layers.iter().any(|l| l.enabled && l.bypass_lan)
            } else {
                routing_mode != RoutingMode::Global || bypass_lan_and_valve_in_global
            }
        }
    };

    Ok(RoutingConfig {
        routing_mode,
        default_action,
        layers,
        layers_explicit,
        valve_sdr_enabled,
        bypass_lan,
        bypass_lan_and_valve_in_global,
        throne_group_name,
        throne_route_name,
        direct_dns: direct_dns_raw,
        direct_dns_server: direct_dns_parsed.server,
        direct_dns_sing_box: direct_dns_parsed.sing_box,
        direct_dns_throne_url: direct_dns_parsed.throne_url,
        remote_dns: remote_dns_val,
        remote_dns_sing_box: remote_dns_parsed.sing_box,
        remote_dns_throne_url: remote_dns_parsed.throne_url,
        proxy_domains,
        proxy_domain_suffixes,
        proxy_cidrs,
        proxy_process_names,
        direct_process_names,
        direct_process_path_regex,
        direct_domains,
        direct_domain_suffixes,
        exclude_cidrs,
        block_domains,
        block_domain_suffixes,
        block_cidrs,
        block_process_names,
        discord_process_names,
        discord_domain_suffixes,
        discord_ip_cidrs,
        rule_sets,
        node_filter: NodeFilterConfig {
            include_regex,
            exclude_regex,
        },
    })
}

pub fn load_routing_config(
    explicit_config_path: Option<&Path>,
    overrides: &RoutingOverrides,
) -> Result<LoadedRoutingConfig> {
    let has_explicit = explicit_config_path.is_some()
        || env::var("THRONE_SDR_CONFIG")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
    let resolved = resolve_config_path(explicit_config_path);

    if has_explicit {
        match &resolved {
            Some(p) if p.exists() => {}
            other => {
                let source = if explicit_config_path.is_some() {
                    "--config"
                } else {
                    "THRONE_SDR_CONFIG"
                };
                return Err(CoreError::InvalidRoutingConfig(format!(
                    "Routing config file ({source}) not found: {}",
                    other
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<none>".to_string())
                )));
            }
        }
    }

    let user_val = if let Some(ref p) = resolved {
        if p.exists() {
            let text = fs::read_to_string(p)?;
            serde_json::from_str::<Value>(&text).map_err(|e| {
                CoreError::InvalidRoutingConfig(format!(
                    "Failed to parse routing config JSON at {}: {e}",
                    p.display()
                ))
            })?
        } else {
            json!({})
        }
    } else {
        json!({})
    };

    let config = merge_routing_config(&user_val, overrides)?;
    Ok(LoadedRoutingConfig {
        config_path: resolved.filter(|p| p.exists()),
        config,
    })
}
