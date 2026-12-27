use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use url::{Host, Url};

use crate::error::{CoreError, Result};
use crate::paths::{resolve_node_source, NodeSource};
use crate::routing::NodeFilterConfig;

/// Strict allowlist of Shadowsocks encryption methods supported by sing-box 1.14+.
pub const ALLOWED_SHADOWSOCKS_METHODS: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
];

/// Validate a proxy server host across all 6 protocols: must be a valid IPv4/IPv6 address or
/// a valid DNS hostname without control characters, whitespace, `#`, `?`, `/`, `\`, `@`, `%`, or brackets.
pub fn is_valid_proxy_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '#' | '?' | '/' | '\\' | '@' | '%' | '[' | ']' | '"' | '\'' | ';' | ','
            )
    }) {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    if host.contains(':') {
        return false;
    }
    match Host::parse(host) {
        Ok(Host::Ipv4(_) | Host::Ipv6(_)) => true,
        Ok(Host::Domain(domain)) => {
            if domain.is_empty()
                || domain.len() > 253
                || domain.starts_with('.')
                || domain.ends_with('.')
                || domain.contains("..")
            {
                return false;
            }
            domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            })
        }
        Err(_) => false,
    }
}

fn is_valid_shadowsocks_method(method: &str) -> bool {
    ALLOWED_SHADOWSOCKS_METHODS
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(method))
}

fn is_valid_uuid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_valid_tuic_udp_relay_mode(mode: &str) -> bool {
    mode.is_empty() || matches!(mode, "native" | "quic")
}

fn is_valid_tuic_congestion_control(cc: &str) -> bool {
    matches!(cc, "cubic" | "new_reno" | "bbr")
}

fn is_supported_trojan_transport(net: &str) -> bool {
    net.is_empty() || matches!(net, "tcp" | "ws" | "grpc")
}

fn is_supported_vmess_transport(net: &str) -> bool {
    net.is_empty() || matches!(net, "tcp" | "ws" | "grpc" | "http" | "h2")
}

/// Shared strict validator for [`RawProfile`] across all 6 supported proxy protocols and
/// every entry point (URI parsers, NekoBox/Throne DB importers, `to_share_link`, and
/// `to_sing_box_outbound`).
///
/// Validates raw `addr` without trimming so leading/trailing whitespace or control characters
/// are always rejected.
pub fn validate_raw_profile(profile: &RawProfile) -> bool {
    let kind = if !profile.kind.is_empty() {
        profile.kind.as_str()
    } else {
        profile.bean.kind.as_str()
    };
    let b = &profile.bean;
    if !is_valid_proxy_host(&b.addr) || b.port == 0 {
        return false;
    }

    match kind {
        "vless" => {
            if b.pass.is_empty() {
                return false;
            }
            if b.stream.sec == "reality" && b.stream.pbk.is_empty() {
                return false;
            }
            true
        }
        "hysteria2" => !b.password.is_empty() || !b.pass.is_empty(),
        "trojan" => {
            if b.password.is_empty() && b.pass.is_empty() {
                return false;
            }
            is_supported_trojan_transport(&b.stream.net.to_ascii_lowercase())
        }
        "shadowsocks" | "ss" => {
            if b.password.is_empty() && b.pass.is_empty() {
                return false;
            }
            if b.method.is_empty()
                || b.method.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return false;
            }
            is_valid_shadowsocks_method(&b.method)
        }
        "vmess" => {
            if b.pass.is_empty() {
                return false;
            }
            is_supported_vmess_transport(&b.stream.net.to_ascii_lowercase())
        }
        "tuic" => {
            let cc = if b.congestion_control.is_empty() {
                "bbr"
            } else {
                b.congestion_control.as_str()
            };
            is_valid_uuid(&b.pass)
                && is_valid_tuic_congestion_control(cc)
                && is_valid_tuic_udp_relay_mode(&b.udp_relay_mode)
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    Vless,
    Hysteria2,
    Trojan,
    Shadowsocks,
    Vmess,
    Tuic,
}

impl ProxyProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProxyProtocol::Vless => "vless",
            ProxyProtocol::Hysteria2 => "hysteria2",
            ProxyProtocol::Trojan => "trojan",
            ProxyProtocol::Shadowsocks => "shadowsocks",
            ProxyProtocol::Vmess => "vmess",
            ProxyProtocol::Tuic => "tuic",
        }
    }

    pub fn short_tag_prefix(&self) -> &'static str {
        match self {
            ProxyProtocol::Vless => "vless",
            ProxyProtocol::Hysteria2 => "hy2",
            ProxyProtocol::Trojan => "trojan",
            ProxyProtocol::Shadowsocks => "ss",
            ProxyProtocol::Vmess => "vmess",
            ProxyProtocol::Tuic => "tuic",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VlessStream {
    #[serde(default = "default_tcp")]
    pub net: String,
    #[serde(default)]
    pub sec: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub utls: String,
    #[serde(default)]
    pub pbk: String,
    #[serde(default)]
    pub sid: String,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
}

fn default_tcp() -> String {
    "tcp".to_string()
}

fn default_xudp() -> String {
    "xudp".to_string()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawBean {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub pass: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default = "default_xudp")]
    pub packet_encoding: String,
    #[serde(default)]
    pub stream: VlessStream,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default)]
    pub obfs_type: String,
    #[serde(default)]
    pub obfs_password: String,
    #[serde(default)]
    pub mport: String,
    #[serde(default)]
    pub upload_mbps: u32,
    #[serde(default)]
    pub download_mbps: u32,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub plugin: String,
    #[serde(default)]
    pub plugin_opts: String,
    #[serde(default)]
    pub alter_id: u16,
    #[serde(default)]
    pub security: String,
    #[serde(default)]
    pub congestion_control: String,
    #[serde(default)]
    pub udp_relay_mode: String,
    #[serde(default)]
    pub alpn: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawProfile {
    pub id: u32,
    #[serde(rename = "type")]
    pub kind: String,
    pub bean: RawBean,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeCandidate {
    pub id: u32,
    #[serde(rename = "type")]
    pub protocol: ProxyProtocol,
    pub name: String,
    pub addr: String,
    pub port: u16,
    pub net: String,
    pub flow: String,
    pub has_obfs: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mport: String,
    pub config_sig: String,
    #[serde(skip_serializing)]
    pub raw: RawProfile,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedBreakdown {
    pub unsupported_protocol: usize,
    pub unsupported_transport: usize,
    pub invalid_uri: usize,
    pub duplicate_endpoint: usize,
}

pub const MAX_PARSED_NODE_CANDIDATES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedUriList {
    pub total_read: usize,
    pub skipped_unsupported: usize,
    pub skipped_breakdown: SkippedBreakdown,
    pub invalid_lines: Vec<usize>,
    pub placeholder_count: usize,
    pub all_placeholders: bool,
    #[serde(default)]
    pub truncated_candidates: usize,
    pub candidates: Vec<NodeCandidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoadedNodes {
    pub source_kind: String,
    pub source_label: String,
    pub group_name: Option<String>,
    pub total_read: usize,
    pub total_before_filter: usize,
    pub excluded_by_filter: usize,
    pub skipped_unsupported: usize,
    pub skipped_breakdown: SkippedBreakdown,
    pub invalid_lines: Vec<usize>,
    pub placeholder_count: usize,
    pub all_placeholders: bool,
    pub candidates: Vec<NodeCandidate>,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseOptions {
    pub dedupe_by_endpoint: bool,
    pub include_non_tcp_vless: bool,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            dedupe_by_endpoint: true,
            include_non_tcp_vless: false,
        }
    }
}

fn toolkit_prefix_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(
            r"(?i)^(?:\[(?:OFFLINE|NOT TESTED|OUT OF TOP)\]|\[(?:(?:[ABCD]|noUDP)\s+)?(?:\d+(?:\.\d+)?(?:M|Mbps)|HTTPS)(?:\s*\|\s*[^\]]+|\s+[^\]]+)?\]|\[(?:[ABCD]|noUDP)\s*\|\s*[^\]]+\])\s*",
        )
        .expect("valid toolkit prefix regex")
    });
    &RE
}

fn placeholder_host_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(
            r"(?i)^(?:192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+|example\.com|example\.org|example\.net|.*\.example\.(?:com|org|net))$",
        )
        .expect("valid placeholder host regex")
    });
    &RE
}

fn placeholder_cred_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(?i)(?:REPLACE_ME|0{8}-0{4}-0{4}-0{4}-0{12}|1{8}-1{4}-1{4}-1{4}-1{12})")
            .expect("valid placeholder cred regex")
    });
    &RE
}

fn any_proxy_uri_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(?i)(?:vless|hysteria2|hy2|vmess|trojan|ss|ssr|tuic)://")
            .expect("valid proxy uri regex")
    });
    &RE
}

fn supported_uri_prefix_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(?i)^(?:vless|hysteria2|hy2|trojan|ss|vmess|tuic)://")
            .expect("valid supported uri prefix regex")
    });
    &RE
}

/// Remove one or more toolkit-generated metric/status prefixes while preserving user tags like `[DE]`.
pub fn strip_metric_prefix(name: &str) -> String {
    let re = toolkit_prefix_re();
    let mut s = name.trim().to_string();
    loop {
        if let Some(m) = re.find(&s) {
            if m.start() == 0 && m.end() > 0 {
                s = s[m.end()..].trim().to_string();
                continue;
            }
        }
        break;
    }
    s
}

/// Detect RFC 5737 / example.com / REPLACE_ME / zero-UUID placeholder entries.
pub fn is_placeholder_candidate(c: &NodeCandidate) -> bool {
    let addr = c.addr.trim();
    if placeholder_host_re().is_match(addr) {
        return true;
    }
    let b = &c.raw.bean;
    let s = &b.stream;
    let creds = [
        b.pass.as_str(),
        b.password.as_str(),
        s.pbk.as_str(),
        s.sid.as_str(),
        b.obfs_password.as_str(),
    ]
    .into_iter()
    .filter(|v| !v.is_empty())
    .collect::<Vec<_>>()
    .join(" ");
    placeholder_cred_re().is_match(&creds)
}

/// Compute a stable 24-hex-char SHA-256 signature from proxy connection parameters (independent of row ID or label).
pub fn build_candidate_signature(raw: &RawProfile) -> String {
    let b = &raw.bean;
    let s = &b.stream;
    let kind = if !raw.kind.is_empty() {
        raw.kind.as_str()
    } else {
        b.kind.as_str()
    };
    let secret = if !b.password.is_empty() {
        b.password.as_str()
    } else {
        b.pass.as_str()
    };
    let sni = if !b.sni.is_empty() {
        b.sni.as_str()
    } else {
        s.sni.as_str()
    };
    let insecure = b.allow_insecure || s.insecure;
    let base_parts = [
        kind,
        b.addr.as_str(),
        &b.port.to_string(),
        b.mport.as_str(),
        secret,
        sni,
        s.net.as_str(),
        s.path.as_str(),
        s.host.as_str(),
        b.flow.as_str(),
        b.obfs_type.as_str(),
        b.obfs_password.as_str(),
        s.pbk.as_str(),
        s.sid.as_str(),
        if insecure { "true" } else { "false" },
    ];
    let material = if matches!(kind, "vless" | "hysteria2") {
        // Keep exact legacy signature material for VLESS and Hysteria2 so existing
        // config_sigs in nodes.txt, groups, and benchmark-latest.json stay identical.
        base_parts.join("|")
    } else {
        let alpn_joined = b.alpn.join(",");
        let aid_str = b.alter_id.to_string();
        let mut parts: Vec<&str> = base_parts.to_vec();
        parts.extend_from_slice(&[
            b.pass.as_str(),
            b.password.as_str(),
            b.method.as_str(),
            b.plugin.as_str(),
            b.plugin_opts.as_str(),
            b.security.as_str(),
            aid_str.as_str(),
            b.congestion_control.as_str(),
            b.udp_relay_mode.as_str(),
            alpn_joined.as_str(),
            s.sec.as_str(),
            s.utls.as_str(),
        ]);
        parts.join("|")
    };

    let digest = Sha256::digest(material.as_bytes());
    hex::encode(digest)[..24].to_string()
}

/// Parse Hysteria2 `mport` port-hopping syntax (`30000-31000,32000`) into sing-box `server_ports` (`30000:31000`).
pub fn parse_mport_to_server_ports(mport: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_part in mport.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a_str, b_str)) = part.split_once('-').or_else(|| part.split_once(':')) {
            if let (Ok(a), Ok(b)) = (a_str.trim().parse::<u16>(), b_str.trim().parse::<u16>()) {
                if a >= 1 && a <= b {
                    out.push(format!("{a}:{b}"));
                }
            }
            continue;
        }
        if let Ok(p) = part.parse::<u16>() {
            if p >= 1 {
                out.push(format!("{p}:{p}"));
            }
        }
    }
    out
}

/// Attempt to decode base64-encoded subscription text into plain URI text.
///
/// Returns `Some(decoded)` ONLY when `text` contains no plain proxy URIs and successfully
/// decodes as standard or URL-safe base64 into UTF-8 containing at least one proxy URI.
/// Returns `None` for plain-text documents so callers can preserve original formatting verbatim.
pub fn try_decode_base64_subscription_text(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let any_re = any_proxy_uri_re();
    if any_re.is_match(trimmed) {
        return None;
    }

    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 16
        || !compact
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
    {
        return None;
    }

    let normalized = compact.replace('-', "+").replace('_', "/");
    let pad_len = (4 - (normalized.len() % 4)) % 4;
    let padded = format!("{}{}", normalized, "=".repeat(pad_len));

    let decoded_bytes = STANDARD
        .decode(padded.as_bytes())
        .or_else(|_| URL_SAFE.decode(compact.as_bytes()))
        .or_else(|_| URL_SAFE_NO_PAD.decode(compact.as_bytes()));

    if let Ok(bytes) = decoded_bytes {
        if let Ok(decoded) = String::from_utf8(bytes) {
            if any_re.is_match(&decoded) {
                return Some(decoded);
            }
        }
    }
    None
}

/// Auto-detect and decode base64-encoded subscriptions (standard or URL-safe) into plain URI lines.
pub fn decode_subscription_text(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    try_decode_base64_subscription_text(trimmed).unwrap_or_else(|| trimmed.to_string())
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn parse_mbps(val: Option<&str>) -> u32 {
    let Some(raw) = val else {
        return 0;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let num_part: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if num_part.is_empty() {
        return 0;
    }
    match num_part.parse::<f64>() {
        Ok(n) if n.is_finite() && n > 0.0 => n.round() as u32,
        _ => 0,
    }
}

fn query_map(u: &Url) -> Vec<(String, String)> {
    u.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn query_get<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// Parse a `vless://` URI into a normalized `NodeCandidate`.
pub fn parse_vless_uri(uri: &str, id: u32) -> Result<Option<NodeCandidate>> {
    let trimmed = uri.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Ok(None);
    }
    let u = Url::parse(trimmed)?;
    if !u.scheme().eq_ignore_ascii_case("vless") {
        return Err(CoreError::NodeSource("Not a vless:// URI".to_string()));
    }

    let uuid = percent_decode(u.username());
    let addr = u
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = u.port().unwrap_or(443);
    if uuid.is_empty() || addr.is_empty() || !is_valid_proxy_host(&addr) || port == 0 {
        return Ok(None);
    }

    let params = query_map(&u);
    let net = query_get(&params, "type")
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let raw_pbk = query_get(&params, "pbk").unwrap_or("").trim().to_string();
    let raw_sid = query_get(&params, "sid").unwrap_or("").trim().to_string();
    let security = query_get(&params, "security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| {
            if !raw_pbk.is_empty() {
                "reality".to_string()
            } else {
                "none".to_string()
            }
        });
    if security == "reality" && raw_pbk.is_empty() {
        return Ok(None);
    }

    let (sec, pbk, sid) = match security.as_str() {
        "reality" => ("reality".to_string(), raw_pbk, raw_sid),
        "tls" => ("tls".to_string(), String::new(), String::new()),
        _ => (String::new(), String::new(), String::new()),
    };

    let flow = query_get(&params, "flow").unwrap_or("").to_string();
    let sni = query_get(&params, "sni")
        .or_else(|| query_get(&params, "peer"))
        .unwrap_or("")
        .to_string();
    let fp = query_get(&params, "fp").unwrap_or("").to_string();
    let insecure_val = query_get(&params, "insecure")
        .or_else(|| query_get(&params, "allowInsecure"))
        .unwrap_or("")
        .to_ascii_lowercase();
    let insecure = insecure_val == "1" || insecure_val == "true";
    let packet_encoding = query_get(&params, "packetEncoding")
        .filter(|s| !s.is_empty())
        .unwrap_or("xudp")
        .to_string();
    let service_name = query_get(&params, "serviceName").unwrap_or("").to_string();
    let ws_path = query_get(&params, "path").unwrap_or("").to_string();
    let ws_host = query_get(&params, "host").unwrap_or("").to_string();
    let name = u
        .fragment()
        .map(percent_decode)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("vless-{id}"));

    let raw = RawProfile {
        id,
        kind: "vless".to_string(),
        bean: RawBean {
            kind: "vless".to_string(),
            name: name.clone(),
            addr: addr.clone(),
            port,
            pass: uuid,
            flow: flow.clone(),
            packet_encoding,
            stream: VlessStream {
                net: net.clone(),
                sec,
                sni,
                utls: fp,
                pbk,
                sid,
                insecure,
                path: if net == "grpc" { service_name } else { ws_path },
                host: ws_host,
            },
            ..RawBean::default()
        },
    };

    if !validate_raw_profile(&raw) {
        return Ok(None);
    }

    let config_sig = build_candidate_signature(&raw);
    Ok(Some(NodeCandidate {
        id,
        protocol: ProxyProtocol::Vless,
        name,
        addr,
        port,
        net,
        flow,
        has_obfs: false,
        mport: String::new(),
        config_sig,
        raw,
    }))
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Parse a `hysteria2://` or `hy2://` URI into a normalized `NodeCandidate`.
pub fn parse_hysteria2_uri(uri: &str, id: u32) -> Result<Option<NodeCandidate>> {
    let trimmed = uri.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Ok(None);
    }
    let normalized = if starts_with_ignore_ascii_case(trimmed, "hy2://") {
        format!("hysteria2://{}", &trimmed[6..])
    } else {
        trimmed.to_string()
    };

    let u = Url::parse(&normalized)?;
    if !u.scheme().eq_ignore_ascii_case("hysteria2") {
        return Err(CoreError::NodeSource(
            "Not a hysteria2:// or hy2:// URI".to_string(),
        ));
    }

    let user = percent_decode(u.username());
    let password = match u.password() {
        Some(p) if !p.is_empty() => format!("{}:{}", user, percent_decode(p)),
        _ => user,
    };
    let addr = u
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = u.port().unwrap_or(443);
    if password.is_empty() || addr.is_empty() || !is_valid_proxy_host(&addr) || port == 0 {
        return Ok(None);
    }

    let params = query_map(&u);
    let sni = query_get(&params, "sni").unwrap_or("").to_string();
    let insecure_val = query_get(&params, "insecure")
        .or_else(|| query_get(&params, "allowInsecure"))
        .unwrap_or("")
        .to_ascii_lowercase();
    let allow_insecure = insecure_val == "1" || insecure_val == "true";
    let obfs = query_get(&params, "obfs")
        .unwrap_or("")
        .to_ascii_lowercase();
    let obfs_password = query_get(&params, "obfs-password")
        .unwrap_or("")
        .to_string();
    let obfs_type = if !obfs.is_empty() {
        obfs
    } else if !obfs_password.is_empty() {
        "salamander".to_string()
    } else {
        String::new()
    };
    let mport = query_get(&params, "mport").unwrap_or("").to_string();
    let upload_mbps = parse_mbps(
        query_get(&params, "up").or_else(|| query_get(&params, "upmbps")),
    );
    let download_mbps = parse_mbps(
        query_get(&params, "down").or_else(|| query_get(&params, "downmbps")),
    );
    let name = u
        .fragment()
        .map(percent_decode)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("hysteria2-{id}"));

    let has_obfs = !obfs_password.is_empty();
    let raw = RawProfile {
        id,
        kind: "hysteria2".to_string(),
        bean: RawBean {
            kind: "hysteria2".to_string(),
            name: name.clone(),
            addr: addr.clone(),
            port,
            password,
            sni,
            allow_insecure,
            obfs_type,
            obfs_password,
            mport: mport.clone(),
            upload_mbps,
            download_mbps,
            stream: VlessStream {
                net: String::new(),
                ..VlessStream::default()
            },
            ..RawBean::default()
        },
    };

    if !validate_raw_profile(&raw) {
        return Ok(None);
    }

    let config_sig = build_candidate_signature(&raw);
    Ok(Some(NodeCandidate {
        id,
        protocol: ProxyProtocol::Hysteria2,
        name,
        addr,
        port,
        net: "udp".to_string(),
        flow: String::new(),
        has_obfs,
        mport,
        config_sig,
        raw,
    }))
}

fn decode_base64_flexible(raw: &str) -> Option<Vec<u8>> {
    let compact: String = raw.trim().chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    let normalized = compact.replace('-', "+").replace('_', "/");
    let pad_len = (4 - (normalized.len() % 4)) % 4;
    let padded = format!("{}{}", normalized, "=".repeat(pad_len));
    STANDARD
        .decode(padded.as_bytes())
        .or_else(|_| URL_SAFE.decode(compact.as_bytes()))
        .or_else(|_| URL_SAFE_NO_PAD.decode(compact.as_bytes()))
        .ok()
}

fn parse_alpn_csv(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Parse a `trojan://` URI into a normalized `NodeCandidate`.
pub fn parse_trojan_uri(uri: &str, id: u32) -> Result<Option<NodeCandidate>> {
    let trimmed = uri.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Ok(None);
    }
    let u = Url::parse(trimmed)?;
    if !u.scheme().eq_ignore_ascii_case("trojan") {
        return Err(CoreError::NodeSource("Not a trojan:// URI".to_string()));
    }

    let user = percent_decode(u.username());
    let password = match u.password() {
        Some(p) if !p.is_empty() => format!("{}:{}", user, percent_decode(p)),
        _ => user,
    };
    let addr = u
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = u.port().unwrap_or(443);
    if password.is_empty() || addr.is_empty() || !is_valid_proxy_host(&addr) || port == 0 {
        return Ok(None);
    }

    let params = query_map(&u);
    let net = query_get(&params, "type")
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    if !is_supported_trojan_transport(&net) {
        return Ok(None);
    }
    let security = query_get(&params, "security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "tls".to_string());
    let sec = if security == "none" {
        String::new()
    } else {
        "tls".to_string()
    };
    let sni = query_get(&params, "sni")
        .or_else(|| query_get(&params, "peer"))
        .unwrap_or("")
        .to_string();
    let fp = query_get(&params, "fp").unwrap_or("").to_string();
    let insecure_val = query_get(&params, "insecure")
        .or_else(|| query_get(&params, "allowInsecure"))
        .unwrap_or("")
        .to_ascii_lowercase();
    let insecure = insecure_val == "1" || insecure_val == "true";
    let alpn = parse_alpn_csv(query_get(&params, "alpn"));
    let service_name = query_get(&params, "serviceName").unwrap_or("").to_string();
    let ws_path = query_get(&params, "path").unwrap_or("").to_string();
    let ws_host = query_get(&params, "host").unwrap_or("").to_string();
    let name = u
        .fragment()
        .map(percent_decode)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("trojan-{id}"));

    let raw = RawProfile {
        id,
        kind: "trojan".to_string(),
        bean: RawBean {
            kind: "trojan".to_string(),
            name: name.clone(),
            addr: addr.clone(),
            port,
            password,
            sni: sni.clone(),
            allow_insecure: insecure,
            alpn,
            stream: VlessStream {
                net: net.clone(),
                sec,
                sni,
                utls: fp,
                insecure,
                path: if net == "grpc" { service_name } else { ws_path },
                host: ws_host,
                ..VlessStream::default()
            },
            ..RawBean::default()
        },
    };

    if !validate_raw_profile(&raw) {
        return Ok(None);
    }

    let config_sig = build_candidate_signature(&raw);
    Ok(Some(NodeCandidate {
        id,
        protocol: ProxyProtocol::Trojan,
        name,
        addr,
        port,
        net,
        flow: String::new(),
        has_obfs: false,
        mport: String::new(),
        config_sig,
        raw,
    }))
}

fn split_host_port(host_port: &str) -> Option<(String, u16)> {
    // SEC-12: Do NOT trim host_port, host, or port before validation so leading/trailing
    // whitespace and control characters (e.g. " example.com:8388" or "example.com\n:8388")
    // are strictly rejected rather than silently stripped.
    if host_port.is_empty() {
        return None;
    }
    if let Some(rest) = host_port.strip_prefix('[') {
        let (host, after) = rest.split_once("]:")?;
        if !after.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = after.parse::<u16>().ok()?;
        if host.is_empty() || !is_valid_proxy_host(host) || port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    let (host, port_str) = host_port.rsplit_once(':')?;
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if host.is_empty() || host.contains(':') || !is_valid_proxy_host(host) || port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// Parse a Shadowsocks `ss://` URI (both SIP002 and legacy full-base64 formats).
pub fn parse_shadowsocks_uri(uri: &str, id: u32) -> Result<Option<NodeCandidate>> {
    let trimmed = uri.trim();
    if !starts_with_ignore_ascii_case(trimmed, "ss://") {
        return Err(CoreError::NodeSource("Not an ss:// URI".to_string()));
    }
    let rest = &trimmed[5..];
    let (before_frag, frag_opt) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let name = frag_opt
        .map(percent_decode)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("ss-{id}"));

    let (authority_and_path, query_opt) = match before_frag.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (before_frag, None),
    };
    let authority = authority_and_path.trim_end_matches('/');

    let mut plugin = String::new();
    let mut plugin_opts = String::new();
    if let Some(q) = query_opt {
        for part in q.split('&') {
            if let Some((k, v)) = part.split_once('=') {
                if k == "plugin" {
                    let decoded_plugin = percent_decode(v);
                    if let Some((pname, popts)) = decoded_plugin.split_once(';') {
                        plugin = pname.trim().to_string();
                        plugin_opts = popts.trim().to_string();
                    } else {
                        plugin = decoded_plugin.trim().to_string();
                    }
                }
            }
        }
    }

    let (method, password, addr, port) = if let Some((userinfo_raw, host_port_raw)) =
        authority.rsplit_once('@')
    {
        // SIP002: userinfo is either base64(method:password) or plain method:password
        let (addr, port) = match split_host_port(host_port_raw) {
            Some(pair) => pair,
            None => return Ok(None),
        };
        let userinfo_decoded_pct = percent_decode(userinfo_raw);
        let (m, p) = if let Some((m, p)) = userinfo_decoded_pct.split_once(':') {
            (m.to_string(), p.to_string())
        } else {
            let Some(bytes) = decode_base64_flexible(&userinfo_decoded_pct) else {
                return Ok(None);
            };
            let Ok(text) = String::from_utf8(bytes) else {
                return Ok(None);
            };
            let Some((m, p)) = text.split_once(':') else {
                return Ok(None);
            };
            (m.to_string(), p.to_string())
        };
        (m, p, addr, port)
    } else {
        // Legacy format: base64-encoded "method:password@host:port" after the scheme prefix.
        let Some(bytes) = decode_base64_flexible(authority) else {
            return Ok(None);
        };
        let Ok(decoded) = String::from_utf8(bytes) else {
            return Ok(None);
        };
        let Some((creds, host_port)) = decoded.rsplit_once('@') else {
            return Ok(None);
        };
        let Some((m, p)) = creds.split_once(':') else {
            return Ok(None);
        };
        let Some((addr, port)) = split_host_port(host_port) else {
            return Ok(None);
        };
        (m.to_string(), p.to_string(), addr, port)
    };

    let method = method.trim().to_ascii_lowercase();
    if method.is_empty()
        || !is_valid_shadowsocks_method(&method)
        || password.is_empty()
        || addr.is_empty()
        || !is_valid_proxy_host(&addr)
        || port == 0
    {
        return Ok(None);
    }

    let has_obfs = !plugin.is_empty();
    let raw = RawProfile {
        id,
        kind: "shadowsocks".to_string(),
        bean: RawBean {
            kind: "shadowsocks".to_string(),
            name: name.clone(),
            addr: addr.clone(),
            port,
            password,
            method,
            plugin,
            plugin_opts,
            stream: VlessStream {
                net: "tcp".to_string(),
                ..VlessStream::default()
            },
            ..RawBean::default()
        },
    };

    if !validate_raw_profile(&raw) {
        return Ok(None);
    }

    let config_sig = build_candidate_signature(&raw);
    Ok(Some(NodeCandidate {
        id,
        protocol: ProxyProtocol::Shadowsocks,
        name,
        addr,
        port,
        net: "tcp".to_string(),
        flow: String::new(),
        has_obfs,
        mport: String::new(),
        config_sig,
        raw,
    }))
}

fn json_field_as_raw_string(obj: &Map<String, Value>, key: &str) -> String {
    match obj.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn json_field_as_string(obj: &Map<String, Value>, key: &str) -> String {
    match obj.get(key) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn json_field_as_u16(obj: &Map<String, Value>, key: &str) -> Option<u16> {
    match obj.get(key) {
        Some(Value::Number(n)) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Some(Value::String(s)) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

/// Parse a `vmess://` base64 JSON URI into a normalized `NodeCandidate`.
pub fn parse_vmess_uri(uri: &str, id: u32) -> Result<Option<NodeCandidate>> {
    let trimmed = uri.trim();
    if !starts_with_ignore_ascii_case(trimmed, "vmess://") {
        return Err(CoreError::NodeSource("Not a vmess:// URI".to_string()));
    }
    let payload_b64 = trimmed[8..].split('#').next().unwrap_or("").trim();
    let Some(bytes) = decode_base64_flexible(payload_b64) else {
        return Ok(None);
    };
    let Ok(json_str) = String::from_utf8(bytes) else {
        return Ok(None);
    };
    let Ok(val) = serde_json::from_str::<Value>(&json_str) else {
        return Ok(None);
    };
    let Some(obj) = val.as_object() else {
        return Ok(None);
    };

    // SEC-12: Validate the raw `add` host string BEFORE any trimming/normalization so
    // leading/trailing spaces or control characters (e.g. "example.com\n") are rejected.
    let addr = json_field_as_raw_string(obj, "add");
    let port = json_field_as_u16(obj, "port").unwrap_or(0);
    let uuid = json_field_as_string(obj, "id");
    if addr.is_empty() || !is_valid_proxy_host(&addr) || port == 0 || uuid.is_empty() {
        return Ok(None);
    }

    let alter_id = json_field_as_u16(obj, "aid").unwrap_or(0);
    let scy = json_field_as_string(obj, "scy");
    let security = if scy.is_empty() {
        "auto".to_string()
    } else {
        scy
    };
    let net_raw = json_field_as_string(obj, "net").to_ascii_lowercase();
    let net = if net_raw.is_empty() {
        "tcp".to_string()
    } else {
        net_raw
    };
    if !is_supported_vmess_transport(&net) {
        return Ok(None);
    }
    let host = json_field_as_string(obj, "host");
    let path = json_field_as_string(obj, "path");
    let tls_flag = json_field_as_string(obj, "tls").to_ascii_lowercase();
    let sec = if tls_flag == "tls" || tls_flag == "1" || tls_flag == "true" {
        "tls".to_string()
    } else {
        String::new()
    };
    let sni_raw = json_field_as_string(obj, "sni");
    let sni = if !sni_raw.is_empty() {
        sni_raw
    } else if !host.is_empty() && sec == "tls" {
        host.clone()
    } else {
        String::new()
    };
    let fp = json_field_as_string(obj, "fp");
    let alpn = parse_alpn_csv(obj.get("alpn").and_then(|v| v.as_str()));
    let insecure = obj
        .get("allowInsecure")
        .or_else(|| obj.get("insecure"))
        .map(|v| match v {
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_u64() == Some(1),
            Value::String(s) => s.eq_ignore_ascii_case("true") || s.trim() == "1",
            _ => false,
        })
        .unwrap_or(false);
    let ps = json_field_as_string(obj, "ps");
    let name = if ps.is_empty() {
        format!("vmess-{id}")
    } else {
        ps
    };

    let raw = RawProfile {
        id,
        kind: "vmess".to_string(),
        bean: RawBean {
            kind: "vmess".to_string(),
            name: name.clone(),
            addr: addr.clone(),
            port,
            pass: uuid,
            alter_id,
            security,
            sni: sni.clone(),
            allow_insecure: insecure,
            alpn,
            stream: VlessStream {
                net: net.clone(),
                sec,
                sni,
                utls: fp,
                insecure,
                path,
                host,
                ..VlessStream::default()
            },
            ..RawBean::default()
        },
    };

    if !validate_raw_profile(&raw) {
        return Ok(None);
    }

    let config_sig = build_candidate_signature(&raw);
    Ok(Some(NodeCandidate {
        id,
        protocol: ProxyProtocol::Vmess,
        name,
        addr,
        port,
        net,
        flow: String::new(),
        has_obfs: false,
        mport: String::new(),
        config_sig,
        raw,
    }))
}

/// Parse a `tuic://` URI into a normalized `NodeCandidate`.
pub fn parse_tuic_uri(uri: &str, id: u32) -> Result<Option<NodeCandidate>> {
    let trimmed = uri.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Ok(None);
    }
    let u = Url::parse(trimmed)?;
    if !u.scheme().eq_ignore_ascii_case("tuic") {
        return Err(CoreError::NodeSource("Not a tuic:// URI".to_string()));
    }

    let uuid = percent_decode(u.username());
    let password = u.password().map(percent_decode).unwrap_or_default();
    let addr = u
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = u.port().unwrap_or(443);
    if !is_valid_uuid(&uuid) || addr.is_empty() || !is_valid_proxy_host(&addr) || port == 0 {
        return Ok(None);
    }

    let params = query_map(&u);
    let sni = query_get(&params, "sni").unwrap_or("").to_string();
    let insecure_val = query_get(&params, "allow_insecure")
        .or_else(|| query_get(&params, "allowInsecure"))
        .or_else(|| query_get(&params, "insecure"))
        .unwrap_or("")
        .to_ascii_lowercase();
    let allow_insecure = insecure_val == "1" || insecure_val == "true";
    let congestion_control = query_get(&params, "congestion_control")
        .or_else(|| query_get(&params, "congestion"))
        .filter(|s| !s.is_empty())
        .unwrap_or("bbr")
        .to_ascii_lowercase();
    if !is_valid_tuic_congestion_control(&congestion_control) {
        return Ok(None);
    }
    let udp_relay_mode = query_get(&params, "udp_relay_mode")
        .unwrap_or("")
        .to_ascii_lowercase();
    if !is_valid_tuic_udp_relay_mode(&udp_relay_mode) {
        return Ok(None);
    }
    let alpn = parse_alpn_csv(query_get(&params, "alpn"));
    let name = u
        .fragment()
        .map(percent_decode)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("tuic-{id}"));

    let raw = RawProfile {
        id,
        kind: "tuic".to_string(),
        bean: RawBean {
            kind: "tuic".to_string(),
            name: name.clone(),
            addr: addr.clone(),
            port,
            pass: uuid,
            password,
            sni,
            allow_insecure,
            congestion_control,
            udp_relay_mode,
            alpn,
            stream: VlessStream {
                net: "udp".to_string(),
                sec: "tls".to_string(),
                ..VlessStream::default()
            },
            ..RawBean::default()
        },
    };

    if !validate_raw_profile(&raw) {
        return Ok(None);
    }

    let config_sig = build_candidate_signature(&raw);
    Ok(Some(NodeCandidate {
        id,
        protocol: ProxyProtocol::Tuic,
        name,
        addr,
        port,
        net: "udp".to_string(),
        flow: String::new(),
        has_obfs: false,
        mport: String::new(),
        config_sig,
        raw,
    }))
}

/// Parse a multi-line proxy URI list (plain text or base64 subscription) with full breakdown stats.
pub fn parse_proxy_uri_list(text: &str, opts: ParseOptions) -> ParsedUriList {
    let decoded = decode_subscription_text(text);
    let supported_re = supported_uri_prefix_re();
    let any_re = any_proxy_uri_re();

    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    let mut total_read = 0usize;
    let mut skipped_unsupported = 0usize;
    let mut skipped_breakdown = SkippedBreakdown::default();
    let mut invalid_lines = Vec::new();
    let mut truncated_candidates = 0usize;
    let mut next_id: u32 = 1;

    for (idx, raw_line) in decoded.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        total_read += 1;

        if !supported_re.is_match(line) {
            skipped_unsupported += 1;
            if any_re.is_match(line) {
                skipped_breakdown.unsupported_protocol += 1;
            } else {
                skipped_breakdown.invalid_uri += 1;
                invalid_lines.push(line_num);
            }
            continue;
        }

        let parsed = if starts_with_ignore_ascii_case(line, "vless://") {
            parse_vless_uri(line, next_id).ok().flatten()
        } else if starts_with_ignore_ascii_case(line, "hysteria2://")
            || starts_with_ignore_ascii_case(line, "hy2://")
        {
            parse_hysteria2_uri(line, next_id).ok().flatten()
        } else if starts_with_ignore_ascii_case(line, "trojan://") {
            parse_trojan_uri(line, next_id).ok().flatten()
        } else if starts_with_ignore_ascii_case(line, "ss://") {
            parse_shadowsocks_uri(line, next_id).ok().flatten()
        } else if starts_with_ignore_ascii_case(line, "vmess://") {
            parse_vmess_uri(line, next_id).ok().flatten()
        } else if starts_with_ignore_ascii_case(line, "tuic://") {
            parse_tuic_uri(line, next_id).ok().flatten()
        } else {
            None
        };

        let Some(cand) = parsed else {
            skipped_unsupported += 1;
            skipped_breakdown.invalid_uri += 1;
            invalid_lines.push(line_num);
            continue;
        };

        if cand.protocol == ProxyProtocol::Vless
            && !opts.include_non_tcp_vless
            && cand.net != "tcp"
        {
            skipped_unsupported += 1;
            skipped_breakdown.unsupported_transport += 1;
            continue;
        }

        let ep_key = if cand.mport.is_empty() {
            format!("{}:{}:{}", cand.protocol.as_str(), cand.addr, cand.port)
        } else {
            format!(
                "{}:{}:{}:{}",
                cand.protocol.as_str(),
                cand.addr,
                cand.port,
                cand.mport
            )
        };
        if opts.dedupe_by_endpoint && !seen.insert(ep_key) {
            skipped_breakdown.duplicate_endpoint += 1;
            continue;
        }

        if candidates.len() >= MAX_PARSED_NODE_CANDIDATES {
            truncated_candidates += 1;
            continue;
        }

        next_id += 1;
        candidates.push(cand);
    }

    let placeholder_count = candidates
        .iter()
        .filter(|c| is_placeholder_candidate(c))
        .count();
    let all_placeholders = !candidates.is_empty() && placeholder_count == candidates.len();

    ParsedUriList {
        total_read,
        skipped_unsupported,
        skipped_breakdown,
        invalid_lines,
        placeholder_count,
        all_placeholders,
        truncated_candidates,
        candidates,
    }
}

pub fn load_nodes_from_uri_file(file_path: &Path, opts: ParseOptions) -> Result<LoadedNodes> {
    if !file_path.exists() {
        return Err(CoreError::NodeSource(format!(
            "Proxy URI file not found: {}",
            file_path.display()
        )));
    }
    let text = fs::read_to_string(file_path)?;
    let parsed = parse_proxy_uri_list(&text, opts);
    let label = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("nodes.txt")
        .to_string();
    let total_before_filter = parsed.candidates.len();
    Ok(LoadedNodes {
        source_kind: "uri".to_string(),
        source_label: label,
        group_name: None,
        total_read: parsed.total_read,
        total_before_filter,
        excluded_by_filter: 0,
        skipped_unsupported: parsed.skipped_unsupported,
        skipped_breakdown: parsed.skipped_breakdown,
        invalid_lines: parsed.invalid_lines,
        placeholder_count: parsed.placeholder_count,
        all_placeholders: parsed.all_placeholders,
        candidates: parsed.candidates,
    })
}

pub fn load_nodes_from_nekobox(
    nekobox_dir: &Path,
    group_name: Option<&str>,
    opts: ParseOptions,
) -> Result<LoadedNodes> {
    let groups_dir = nekobox_dir.join("groups");
    let profiles_dir = nekobox_dir.join("profiles");
    if !groups_dir.is_dir() || !profiles_dir.is_dir() {
        return Err(CoreError::NodeSource(format!(
            "Invalid NekoBox config directory (missing groups/ or profiles/): {}",
            nekobox_dir.display()
        )));
    }

    let mut group_files: Vec<(u32, std::path::PathBuf)> = Vec::new();
    for entry in fs::read_dir(&groups_dir)?.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(stem) = name.strip_suffix(".json") {
            if let Ok(num) = stem.parse::<u32>() {
                group_files.push((num, entry.path()));
            }
        }
    }
    group_files.sort_by_key(|(n, _)| *n);

    let mut matched_groups = Vec::new();
    for (_, path) in group_files {
        let data: Value = serde_json::from_str(&fs::read_to_string(&path)?)?;
        let gname = data.get("name").and_then(|v| v.as_str()).unwrap_or("");
        match group_name {
            Some(target) if !gname.eq_ignore_ascii_case(target) => continue,
            _ => matched_groups.push(data),
        }
    }

    if let Some(target) = group_name {
        if matched_groups.is_empty() {
            return Err(CoreError::NodeSource(format!(
                "NekoBox group \"{target}\" not found in {}",
                groups_dir.display()
            )));
        }
    }

    let mut ordered_ids = Vec::new();
    let mut seen_ids = HashSet::new();
    for g in matched_groups {
        if let Some(arr) = g.get("order").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(id) = item.as_u64().map(|x| x as u32) {
                    if seen_ids.insert(id) {
                        ordered_ids.push(id);
                    }
                }
            }
        }
    }

    let mut seen_eps = HashSet::new();
    let mut candidates = Vec::new();
    let mut total_read = 0usize;
    let mut skipped_unsupported = 0usize;
    let mut skipped_breakdown = SkippedBreakdown::default();

    for id in ordered_ids {
        let p_path = profiles_dir.join(format!("{id}.json"));
        if !p_path.is_file() {
            continue;
        }
        total_read += 1;
        let raw_val: Value = serde_json::from_str(&fs::read_to_string(&p_path)?)?;
        let mut raw: RawProfile = match serde_json::from_value(raw_val) {
            Ok(r) => r,
            Err(_) => {
                skipped_unsupported += 1;
                skipped_breakdown.invalid_uri += 1;
                continue;
            }
        };
        let proto_str = if !raw.kind.is_empty() {
            raw.kind.as_str()
        } else {
            raw.bean.kind.as_str()
        };
        let protocol = match proto_str {
            "vless" => ProxyProtocol::Vless,
            "hysteria2" => ProxyProtocol::Hysteria2,
            "trojan" => ProxyProtocol::Trojan,
            "shadowsocks" | "ss" => ProxyProtocol::Shadowsocks,
            "vmess" => ProxyProtocol::Vmess,
            "tuic" => ProxyProtocol::Tuic,
            _ => {
                skipped_unsupported += 1;
                skipped_breakdown.unsupported_protocol += 1;
                continue;
            }
        };

        if protocol == ProxyProtocol::Shadowsocks {
            raw.kind = "shadowsocks".to_string();
            raw.bean.kind = "shadowsocks".to_string();
            raw.bean.method = raw.bean.method.to_ascii_lowercase();
        }
        if protocol == ProxyProtocol::Vless
            && raw.bean.stream.sec == "tls"
            && !raw.bean.stream.pbk.is_empty()
        {
            raw.bean.stream.sec = "reality".to_string();
        }
        if !raw.bean.stream.net.is_empty() {
            raw.bean.stream.net = raw.bean.stream.net.to_ascii_lowercase();
        }
        if !raw.bean.congestion_control.is_empty() {
            raw.bean.congestion_control = raw.bean.congestion_control.to_ascii_lowercase();
        }
        if !raw.bean.udp_relay_mode.is_empty() {
            raw.bean.udp_relay_mode = raw.bean.udp_relay_mode.to_ascii_lowercase();
        }

        // SEC-11 & SEC-12: Enforce shared RawProfile validation on NekoBox imports before
        // accepting any NodeCandidate (rejecting invalid hosts, invalid TUIC UUIDs/modes,
        // unsupported VMess/Trojan transports, invalid Shadowsocks methods, etc.).
        if !validate_raw_profile(&raw) {
            skipped_unsupported += 1;
            let is_bad_transport = (protocol == ProxyProtocol::Vmess
                && !is_supported_vmess_transport(&raw.bean.stream.net))
                || (protocol == ProxyProtocol::Trojan
                    && !is_supported_trojan_transport(&raw.bean.stream.net));
            if is_bad_transport {
                skipped_breakdown.unsupported_transport += 1;
            } else {
                skipped_breakdown.invalid_uri += 1;
            }
            continue;
        }

        let net = match protocol {
            ProxyProtocol::Vless | ProxyProtocol::Trojan | ProxyProtocol::Vmess => {
                if raw.bean.stream.net.is_empty() {
                    "tcp".to_string()
                } else {
                    raw.bean.stream.net.clone()
                }
            }
            ProxyProtocol::Shadowsocks => "tcp".to_string(),
            ProxyProtocol::Hysteria2 | ProxyProtocol::Tuic => "udp".to_string(),
        };

        if protocol == ProxyProtocol::Vless && !opts.include_non_tcp_vless && net != "tcp" {
            skipped_unsupported += 1;
            skipped_breakdown.unsupported_transport += 1;
            continue;
        }

        let mport = raw.bean.mport.clone();
        let ep_key = if mport.is_empty() {
            format!("{}:{}:{}", protocol.as_str(), raw.bean.addr, raw.bean.port)
        } else {
            format!(
                "{}:{}:{}:{}",
                protocol.as_str(),
                raw.bean.addr,
                raw.bean.port,
                mport
            )
        };
        if opts.dedupe_by_endpoint && !seen_eps.insert(ep_key) {
            skipped_breakdown.duplicate_endpoint += 1;
            continue;
        }

        let name = if raw.bean.name.is_empty() {
            format!("{}-{}", protocol.as_str(), raw.id)
        } else {
            raw.bean.name.clone()
        };
        let config_sig = build_candidate_signature(&raw);
        candidates.push(NodeCandidate {
            id: raw.id,
            protocol,
            name,
            addr: raw.bean.addr.clone(),
            port: raw.bean.port,
            net,
            flow: raw.bean.flow.clone(),
            has_obfs: !raw.bean.obfs_password.is_empty(),
            mport,
            config_sig,
            raw,
        });
    }

    let placeholder_count = candidates
        .iter()
        .filter(|c| is_placeholder_candidate(c))
        .count();
    let all_placeholders = !candidates.is_empty() && placeholder_count == candidates.len();
    let total_before_filter = candidates.len();

    Ok(LoadedNodes {
        source_kind: "nekobox".to_string(),
        source_label: group_name.unwrap_or("all-groups").to_string(),
        group_name: group_name.map(|s| s.to_string()),
        total_read,
        total_before_filter,
        excluded_by_filter: 0,
        skipped_unsupported,
        skipped_breakdown,
        invalid_lines: Vec::new(),
        placeholder_count,
        all_placeholders,
        candidates,
    })
}

/// Filter candidates by case-insensitive `include_regex` and `exclude_regex`.
pub fn filter_candidates(
    nodes: &[NodeCandidate],
    filter: &NodeFilterConfig,
) -> Result<Vec<NodeCandidate>> {
    if filter.include_regex.is_empty() && filter.exclude_regex.is_empty() {
        return Ok(nodes.to_vec());
    }
    let mut inc = Vec::with_capacity(filter.include_regex.len());
    for pat in &filter.include_regex {
        inc.push(Regex::new(&format!("(?i){pat}"))?);
    }
    let mut exc = Vec::with_capacity(filter.exclude_regex.len());
    for pat in &filter.exclude_regex {
        exc.push(Regex::new(&format!("(?i){pat}"))?);
    }

    let out = nodes
        .iter()
        .filter(|n| {
            if !inc.is_empty() && !inc.iter().any(|re| re.is_match(&n.name)) {
                return false;
            }
            if exc.iter().any(|re| re.is_match(&n.name)) {
                return false;
            }
            true
        })
        .cloned()
        .collect();
    Ok(out)
}

pub fn load_candidates_from_source(
    input: Option<&Path>,
    nekobox_dir: Option<&Path>,
    group_name: Option<&str>,
    node_filter: Option<&NodeFilterConfig>,
    opts: ParseOptions,
) -> Result<LoadedNodes> {
    let source = resolve_node_source(input, nekobox_dir, group_name).ok_or_else(|| {
        CoreError::NodeSource(
            "No node source configured. Provide --input <nodes.txt> (or THRONE_SDR_INPUT / ./nodes.txt) or --nekobox-dir <dir> (or THRONE_SDR_NEKOBOX_DIR).".to_string(),
        )
    })?;

    let mut loaded = match source {
        NodeSource::UriFile { file_path } => load_nodes_from_uri_file(&file_path, opts)?,
        NodeSource::NekoBox {
            config_dir,
            group_name,
        } => load_nodes_from_nekobox(&config_dir, group_name.as_deref(), opts)?,
    };

    if let Some(nf) = node_filter {
        let before = loaded.candidates.len();
        let filtered = filter_candidates(&loaded.candidates, nf)?;
        let placeholders = filtered
            .iter()
            .filter(|c| is_placeholder_candidate(c))
            .count();
        loaded.total_before_filter = before;
        loaded.excluded_by_filter = before.saturating_sub(filtered.len());
        loaded.placeholder_count = placeholders;
        loaded.all_placeholders = !filtered.is_empty() && placeholders == filtered.len();
        loaded.candidates = filtered;
    }

    Ok(loaded)
}

/// Convert a `RawProfile` into a sing-box 1.14+ outbound JSON object.
pub fn to_sing_box_outbound(profile: &RawProfile, tag: &str) -> Option<Value> {
    if !validate_raw_profile(profile) {
        return None;
    }
    let kind = if !profile.kind.is_empty() {
        profile.kind.as_str()
    } else {
        profile.bean.kind.as_str()
    };
    let b = &profile.bean;

    if kind == "vless" {
        let s = &b.stream;
        let mut outbound = Map::new();
        outbound.insert("type".to_string(), json!("vless"));
        outbound.insert("tag".to_string(), json!(tag));
        outbound.insert("server".to_string(), json!(b.addr));
        outbound.insert("server_port".to_string(), json!(b.port));
        outbound.insert("uuid".to_string(), json!(b.pass));
        outbound.insert(
            "packet_encoding".to_string(),
            json!(if b.packet_encoding.is_empty() {
                "xudp"
            } else {
                b.packet_encoding.as_str()
            }),
        );
        if !b.flow.is_empty() {
            outbound.insert("flow".to_string(), json!(b.flow));
        }

        if s.sec == "tls" || s.sec == "reality" {
            let mut tls = Map::new();
            tls.insert("enabled".to_string(), json!(true));
            tls.insert(
                "server_name".to_string(),
                json!(if s.sni.is_empty() {
                    b.addr.as_str()
                } else {
                    s.sni.as_str()
                }),
            );
            tls.insert("insecure".to_string(), json!(s.insecure));
            tls.insert(
                "utls".to_string(),
                json!({
                    "enabled": true,
                    "fingerprint": if s.utls.is_empty() { "chrome" } else { s.utls.as_str() }
                }),
            );
            if s.sec == "reality" && !s.pbk.is_empty() {
                tls.insert(
                    "reality".to_string(),
                    json!({
                        "enabled": true,
                        "public_key": s.pbk,
                        "short_id": s.sid
                    }),
                );
            }
            outbound.insert("tls".to_string(), Value::Object(tls));
        }

        if s.net == "grpc" {
            outbound.insert(
                "transport".to_string(),
                json!({
                    "type": "grpc",
                    "service_name": s.path
                }),
            );
        } else if s.net == "ws" {
            let mut tr = Map::new();
            tr.insert("type".to_string(), json!("ws"));
            tr.insert(
                "path".to_string(),
                json!(if s.path.is_empty() { "/" } else { s.path.as_str() }),
            );
            if !s.host.is_empty() {
                tr.insert("headers".to_string(), json!({ "Host": s.host }));
            }
            outbound.insert("transport".to_string(), Value::Object(tr));
        }

        return Some(Value::Object(outbound));
    }

    if kind == "hysteria2" {
        let server_ports = parse_mport_to_server_ports(&b.mport);
        let mut outbound = Map::new();
        outbound.insert("type".to_string(), json!("hysteria2"));
        outbound.insert("tag".to_string(), json!(tag));
        outbound.insert("server".to_string(), json!(b.addr));
        if !server_ports.is_empty() {
            outbound.insert("server_ports".to_string(), json!(server_ports));
        } else {
            outbound.insert("server_port".to_string(), json!(b.port));
        }
        let secret = if !b.password.is_empty() {
            b.password.as_str()
        } else {
            b.pass.as_str()
        };
        outbound.insert("password".to_string(), json!(secret));
        outbound.insert(
            "tls".to_string(),
            json!({
                "enabled": true,
                "server_name": if b.sni.is_empty() { b.addr.as_str() } else { b.sni.as_str() },
                "insecure": b.allow_insecure
            }),
        );
        if b.upload_mbps > 0 {
            outbound.insert("up_mbps".to_string(), json!(b.upload_mbps));
        }
        if b.download_mbps > 0 {
            outbound.insert("down_mbps".to_string(), json!(b.download_mbps));
        }
        if !b.obfs_password.is_empty() {
            outbound.insert(
                "obfs".to_string(),
                json!({
                    "type": if b.obfs_type.is_empty() { "salamander" } else { b.obfs_type.as_str() },
                    "password": b.obfs_password
                }),
            );
        }
        return Some(Value::Object(outbound));
    }

    if kind == "trojan" {
        let s = &b.stream;
        if !is_supported_trojan_transport(&s.net) {
            return None;
        }
        let mut outbound = Map::new();
        outbound.insert("type".to_string(), json!("trojan"));
        outbound.insert("tag".to_string(), json!(tag));
        outbound.insert("server".to_string(), json!(b.addr));
        outbound.insert("server_port".to_string(), json!(b.port));
        let secret = if !b.password.is_empty() {
            b.password.as_str()
        } else {
            b.pass.as_str()
        };
        outbound.insert("password".to_string(), json!(secret));
        if s.sec != "none" && !s.sec.is_empty() {
            let sni = if !s.sni.is_empty() {
                s.sni.as_str()
            } else if !b.sni.is_empty() {
                b.sni.as_str()
            } else {
                b.addr.as_str()
            };
            let mut tls = Map::new();
            tls.insert("enabled".to_string(), json!(true));
            tls.insert("server_name".to_string(), json!(sni));
            tls.insert("insecure".to_string(), json!(b.allow_insecure || s.insecure));
            if !s.utls.is_empty() {
                tls.insert(
                    "utls".to_string(),
                    json!({ "enabled": true, "fingerprint": s.utls }),
                );
            }
            if !b.alpn.is_empty() {
                tls.insert("alpn".to_string(), json!(b.alpn));
            }
            outbound.insert("tls".to_string(), Value::Object(tls));
        }
        if s.net == "grpc" {
            outbound.insert(
                "transport".to_string(),
                json!({
                    "type": "grpc",
                    "service_name": s.path
                }),
            );
        } else if s.net == "ws" {
            let mut tr = Map::new();
            tr.insert("type".to_string(), json!("ws"));
            tr.insert(
                "path".to_string(),
                json!(if s.path.is_empty() { "/" } else { s.path.as_str() }),
            );
            if !s.host.is_empty() {
                tr.insert("headers".to_string(), json!({ "Host": s.host }));
            }
            outbound.insert("transport".to_string(), Value::Object(tr));
        }
        return Some(Value::Object(outbound));
    }

    if kind == "shadowsocks" {
        let method_lc = b.method.trim().to_ascii_lowercase();
        if !is_valid_shadowsocks_method(&method_lc) {
            return None;
        }
        let mut outbound = Map::new();
        outbound.insert("type".to_string(), json!("shadowsocks"));
        outbound.insert("tag".to_string(), json!(tag));
        outbound.insert("server".to_string(), json!(b.addr));
        outbound.insert("server_port".to_string(), json!(b.port));
        outbound.insert("method".to_string(), json!(method_lc));
        let secret = if !b.password.is_empty() {
            b.password.as_str()
        } else {
            b.pass.as_str()
        };
        outbound.insert("password".to_string(), json!(secret));
        if !b.plugin.is_empty() {
            outbound.insert("plugin".to_string(), json!(b.plugin));
            if !b.plugin_opts.is_empty() {
                outbound.insert("plugin_opts".to_string(), json!(b.plugin_opts));
            }
        }
        return Some(Value::Object(outbound));
    }

    if kind == "vmess" {
        let s = &b.stream;
        if !is_supported_vmess_transport(&s.net) {
            return None;
        }
        let mut outbound = Map::new();
        outbound.insert("type".to_string(), json!("vmess"));
        outbound.insert("tag".to_string(), json!(tag));
        outbound.insert("server".to_string(), json!(b.addr));
        outbound.insert("server_port".to_string(), json!(b.port));
        outbound.insert("uuid".to_string(), json!(b.pass));
        outbound.insert(
            "security".to_string(),
            json!(if b.security.is_empty() { "auto" } else { b.security.as_str() }),
        );
        outbound.insert("alter_id".to_string(), json!(b.alter_id));
        if s.sec == "tls" {
            let sni = if !s.sni.is_empty() {
                s.sni.as_str()
            } else if !b.sni.is_empty() {
                b.sni.as_str()
            } else {
                b.addr.as_str()
            };
            let mut tls = Map::new();
            tls.insert("enabled".to_string(), json!(true));
            tls.insert("server_name".to_string(), json!(sni));
            tls.insert("insecure".to_string(), json!(b.allow_insecure || s.insecure));
            if !s.utls.is_empty() {
                tls.insert(
                    "utls".to_string(),
                    json!({ "enabled": true, "fingerprint": s.utls }),
                );
            }
            if !b.alpn.is_empty() {
                tls.insert("alpn".to_string(), json!(b.alpn));
            }
            outbound.insert("tls".to_string(), Value::Object(tls));
        }
        if s.net == "ws" {
            let mut tr = Map::new();
            tr.insert("type".to_string(), json!("ws"));
            tr.insert(
                "path".to_string(),
                json!(if s.path.is_empty() { "/" } else { s.path.as_str() }),
            );
            if !s.host.is_empty() {
                tr.insert("headers".to_string(), json!({ "Host": s.host }));
            }
            outbound.insert("transport".to_string(), Value::Object(tr));
        } else if s.net == "grpc" {
            outbound.insert(
                "transport".to_string(),
                json!({
                    "type": "grpc",
                    "service_name": s.path
                }),
            );
        } else if s.net == "http" || s.net == "h2" {
            let mut tr = Map::new();
            tr.insert("type".to_string(), json!("http"));
            if !s.host.is_empty() {
                tr.insert("host".to_string(), json!([s.host]));
            }
            if !s.path.is_empty() {
                tr.insert("path".to_string(), json!(s.path));
            }
            outbound.insert("transport".to_string(), Value::Object(tr));
        }
        return Some(Value::Object(outbound));
    }

    if kind == "tuic" {
        let cc = if b.congestion_control.is_empty() {
            "bbr"
        } else {
            b.congestion_control.as_str()
        };
        if !is_valid_uuid(&b.pass)
            || !is_valid_tuic_congestion_control(cc)
            || !is_valid_tuic_udp_relay_mode(&b.udp_relay_mode)
        {
            return None;
        }
        let mut outbound = Map::new();
        outbound.insert("type".to_string(), json!("tuic"));
        outbound.insert("tag".to_string(), json!(tag));
        outbound.insert("server".to_string(), json!(b.addr));
        outbound.insert("server_port".to_string(), json!(b.port));
        outbound.insert("uuid".to_string(), json!(b.pass));
        if !b.password.is_empty() {
            outbound.insert("password".to_string(), json!(b.password));
        }
        outbound.insert(
            "congestion_control".to_string(),
            json!(if b.congestion_control.is_empty() {
                "bbr"
            } else {
                b.congestion_control.as_str()
            }),
        );
        if !b.udp_relay_mode.is_empty() {
            outbound.insert("udp_relay_mode".to_string(), json!(b.udp_relay_mode));
        }
        let mut tls = Map::new();
        tls.insert("enabled".to_string(), json!(true));
        tls.insert(
            "server_name".to_string(),
            json!(if b.sni.is_empty() {
                b.addr.as_str()
            } else {
                b.sni.as_str()
            }),
        );
        tls.insert("insecure".to_string(), json!(b.allow_insecure));
        if !b.alpn.is_empty() {
            tls.insert("alpn".to_string(), json!(b.alpn));
        }
        outbound.insert("tls".to_string(), Value::Object(tls));
        return Some(Value::Object(outbound));
    }

    None
}

/// Serialize a `RawProfile` back into a shareable single-line proxy URI (with IPv6 brackets).
/// Guarantees the "1 node = 1 line" invariant (no CR/LF in output) and valid host.
pub fn to_share_link(profile: &RawProfile, custom_label: Option<&str>) -> Option<String> {
    let link = to_share_link_inner(profile, custom_label)?;
    if link.contains('\r') || link.contains('\n') {
        return None;
    }
    Some(link)
}

fn to_share_link_inner(profile: &RawProfile, custom_label: Option<&str>) -> Option<String> {
    if !validate_raw_profile(profile) {
        return None;
    }
    let kind = if !profile.kind.is_empty() {
        profile.kind.as_str()
    } else {
        profile.bean.kind.as_str()
    };
    let b = &profile.bean;
    let label_raw = custom_label
        .filter(|s| !s.is_empty())
        .or_else(|| (!b.name.is_empty()).then_some(b.name.as_str()))
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{kind}-{}", profile.id));
    let label = percent_encode_component(&label_raw);

    let host = if b.addr.contains(':') && !b.addr.starts_with('[') {
        format!("[{}]", b.addr)
    } else {
        b.addr.clone()
    };

    if kind == "vless" {
        let s = &b.stream;
        let mut params: Vec<(&str, String)> = vec![
            ("encryption", "none".to_string()),
            (
                "type",
                if s.net.is_empty() {
                    "tcp".to_string()
                } else {
                    s.net.clone()
                },
            ),
            (
                "packetEncoding",
                if b.packet_encoding.is_empty() {
                    "xudp".to_string()
                } else {
                    b.packet_encoding.clone()
                },
            ),
        ];
        if !b.flow.is_empty() {
            params.push(("flow", b.flow.clone()));
        }
        if s.sec == "reality" && !s.pbk.is_empty() {
            params.push(("security", "reality".to_string()));
            params.push(("pbk", s.pbk.clone()));
            if !s.sid.is_empty() {
                params.push(("sid", s.sid.clone()));
            }
        } else if s.sec == "tls" {
            params.push(("security", "tls".to_string()));
        }
        if !s.sni.is_empty() {
            params.push(("sni", s.sni.clone()));
        }
        if !s.utls.is_empty() {
            params.push(("fp", s.utls.clone()));
        }
        if s.insecure {
            params.push(("insecure", "1".to_string()));
        }
        if s.net == "grpc" && !s.path.is_empty() {
            params.push(("serviceName", s.path.clone()));
        }
        if s.net == "ws" && !s.path.is_empty() {
            params.push(("path", s.path.clone()));
        }
        if !s.host.is_empty() {
            params.push(("host", s.host.clone()));
        }

        let qs = params
            .into_iter()
            .map(|(k, v)| format!("{k}={}", percent_encode_component(&v)))
            .collect::<Vec<_>>()
            .join("&");

        return Some(format!(
            "vless://{}@{}:{}?{}#{}",
            percent_encode_component(&b.pass),
            host,
            b.port,
            qs,
            label
        ));
    }

    if kind == "hysteria2" {
        let mut params: Vec<(&str, String)> = Vec::new();
        if !b.sni.is_empty() {
            params.push(("sni", b.sni.clone()));
        }
        if b.allow_insecure {
            params.push(("insecure", "1".to_string()));
        }
        if !b.obfs_password.is_empty() {
            params.push((
                "obfs",
                if b.obfs_type.is_empty() {
                    "salamander".to_string()
                } else {
                    b.obfs_type.clone()
                },
            ));
            params.push(("obfs-password", b.obfs_password.clone()));
        }
        if !b.mport.is_empty() {
            params.push(("mport", b.mport.clone()));
        }
        if b.upload_mbps > 0 {
            params.push(("up", b.upload_mbps.to_string()));
        }
        if b.download_mbps > 0 {
            params.push(("down", b.download_mbps.to_string()));
        }
        let qs = params
            .into_iter()
            .map(|(k, v)| format!("{k}={}", percent_encode_component(&v)))
            .collect::<Vec<_>>()
            .join("&");
        let qs_suffix = if qs.is_empty() {
            String::new()
        } else {
            format!("?{qs}")
        };
        let secret = if !b.password.is_empty() {
            b.password.as_str()
        } else {
            b.pass.as_str()
        };
        return Some(format!(
            "hysteria2://{}@{}:{}/{}#{}",
            percent_encode_component(secret),
            host,
            b.port,
            qs_suffix,
            label
        ));
    }

    if kind == "trojan" {
        let s = &b.stream;
        let secret = if !b.password.is_empty() {
            b.password.as_str()
        } else {
            b.pass.as_str()
        };
        let mut params: Vec<(&str, String)> = Vec::new();
        if s.sec.is_empty() {
            params.push(("security", "none".to_string()));
        } else {
            params.push(("security", "tls".to_string()));
        }
        if !s.net.is_empty() && s.net != "tcp" {
            params.push(("type", s.net.clone()));
        }
        let sni = if !s.sni.is_empty() { &s.sni } else { &b.sni };
        if !sni.is_empty() {
            params.push(("sni", sni.clone()));
        }
        if !s.utls.is_empty() {
            params.push(("fp", s.utls.clone()));
        }
        if b.allow_insecure || s.insecure {
            params.push(("allowInsecure", "1".to_string()));
        }
        if !b.alpn.is_empty() {
            params.push(("alpn", b.alpn.join(",")));
        }
        if s.net == "grpc" && !s.path.is_empty() {
            params.push(("serviceName", s.path.clone()));
        } else if s.net == "ws" && !s.path.is_empty() {
            params.push(("path", s.path.clone()));
        }
        if !s.host.is_empty() {
            params.push(("host", s.host.clone()));
        }
        let qs = params
            .into_iter()
            .map(|(k, v)| format!("{k}={}", percent_encode_component(&v)))
            .collect::<Vec<_>>()
            .join("&");
        let qs_suffix = if qs.is_empty() {
            String::new()
        } else {
            format!("?{qs}")
        };
        return Some(format!(
            "trojan://{}@{}:{}{}#{}",
            percent_encode_component(secret),
            host,
            b.port,
            qs_suffix,
            label
        ));
    }

    if kind == "shadowsocks" {
        let method_lc = b.method.trim().to_ascii_lowercase();
        if !is_valid_shadowsocks_method(&method_lc) {
            return None;
        }
        let secret = if !b.password.is_empty() {
            b.password.as_str()
        } else {
            b.pass.as_str()
        };
        let userinfo = if method_lc.starts_with("2022-blake3-") {
            // SIP002 for Shadowsocks 2022: plain percent-encoded "method:password" (no base64).
            format!(
                "{}:{}",
                percent_encode_component(&method_lc),
                percent_encode_component(secret)
            )
        } else {
            URL_SAFE_NO_PAD.encode(format!("{}:{}", method_lc, secret).as_bytes())
        };
        let plugin_qs = if !b.plugin.is_empty() {
            let full_plugin = if b.plugin_opts.is_empty() {
                b.plugin.clone()
            } else {
                format!("{};{}", b.plugin, b.plugin_opts)
            };
            format!("/?plugin={}", percent_encode_component(&full_plugin))
        } else {
            String::new()
        };
        let link = format!("ss://{}@{}:{}{}#{}", userinfo, host, b.port, plugin_qs, label);
        return (!link.contains('\r') && !link.contains('\n')).then_some(link);
    }

    if kind == "vmess" {
        let s = &b.stream;
        let mut obj = Map::new();
        obj.insert("v".to_string(), json!("2"));
        obj.insert("ps".to_string(), json!(label_raw));
        obj.insert("add".to_string(), json!(b.addr));
        obj.insert("port".to_string(), json!(b.port.to_string()));
        obj.insert("id".to_string(), json!(b.pass));
        obj.insert("aid".to_string(), json!(b.alter_id.to_string()));
        obj.insert(
            "scy".to_string(),
            json!(if b.security.is_empty() { "auto" } else { b.security.as_str() }),
        );
        obj.insert(
            "net".to_string(),
            json!(if s.net.is_empty() { "tcp" } else { s.net.as_str() }),
        );
        obj.insert("type".to_string(), json!("none"));
        obj.insert("host".to_string(), json!(s.host));
        obj.insert("path".to_string(), json!(s.path));
        obj.insert("tls".to_string(), json!(s.sec));
        let sni = if !s.sni.is_empty() { &s.sni } else { &b.sni };
        if !sni.is_empty() {
            obj.insert("sni".to_string(), json!(sni));
        }
        if !s.utls.is_empty() {
            obj.insert("fp".to_string(), json!(s.utls));
        }
        if !b.alpn.is_empty() {
            obj.insert("alpn".to_string(), json!(b.alpn.join(",")));
        }
        if b.allow_insecure || s.insecure {
            obj.insert("allowInsecure".to_string(), json!(true));
        }
        let encoded = STANDARD.encode(serde_json::to_string(&Value::Object(obj)).ok()?.as_bytes());
        return Some(format!("vmess://{}", encoded));
    }

    if kind == "tuic" {
        let mut params: Vec<(&str, String)> = Vec::new();
        if !b.congestion_control.is_empty() {
            params.push(("congestion_control", b.congestion_control.clone()));
        }
        if !b.alpn.is_empty() {
            params.push(("alpn", b.alpn.join(",")));
        }
        if !b.sni.is_empty() {
            params.push(("sni", b.sni.clone()));
        }
        if !b.udp_relay_mode.is_empty() {
            params.push(("udp_relay_mode", b.udp_relay_mode.clone()));
        }
        if b.allow_insecure {
            params.push(("allow_insecure", "1".to_string()));
        }
        let qs = params
            .into_iter()
            .map(|(k, v)| format!("{k}={}", percent_encode_component(&v)))
            .collect::<Vec<_>>()
            .join("&");
        let qs_suffix = if qs.is_empty() {
            String::new()
        } else {
            format!("?{qs}")
        };
        let auth = if b.password.is_empty() {
            percent_encode_component(&b.pass)
        } else {
            format!(
                "{}:{}",
                percent_encode_component(&b.pass),
                percent_encode_component(&b.password)
            )
        };
        return Some(format!(
            "tuic://{}@{}:{}{}#{}",
            auth, host, b.port, qs_suffix, label
        ));
    }

    None
}
