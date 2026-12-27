use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::{Host, Url};

use crate::error::{CoreError, Result};
use crate::parser::{
    build_candidate_signature, is_valid_proxy_host, parse_hysteria2_uri, parse_proxy_uri_list,
    parse_shadowsocks_uri, parse_trojan_uri, parse_tuic_uri, parse_vless_uri, parse_vmess_uri,
    strip_metric_prefix, to_share_link, try_decode_base64_subscription_text, validate_raw_profile,
    ParseOptions, ParsedUriList, RawBean, RawProfile, VlessStream, MAX_PARSED_NODE_CANDIDATES,
};
use crate::paths::{atomic_write, ensure_dir};
use crate::routing::{merge_routing_config, RoutingConfig, RoutingOverrides};
use crate::runtime_config::{LiveProfile, DEFAULT_MIXED_PORT};

pub const APP_SETTINGS_FILE: &str = "app-settings.json";
pub const NODE_SOURCES_FILE: &str = "node-sources.json";
pub const MAX_SUBSCRIPTION_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_IMPORT_TEXT_BYTES: usize = 1 * 1024 * 1024;
pub const MAX_CUSTOM_GROUPS: usize = 64;
pub const MAX_GROUP_NODE_SIGS: usize = 500;
pub const MAX_GROUP_NAME_CHARS: usize = 80;
pub const MAX_BACKGROUND_IMAGE_BYTES: usize = 15 * 1024 * 1024;
pub const MAX_BACKGROUND_BLUR_PX: u8 = 32;
pub const MAX_BACKGROUND_OVERLAY_OPACITY: u8 = 85;
pub const MIN_BACKGROUND_SURFACE_OPACITY: u8 = 45;
pub const MAX_BACKGROUND_SURFACE_OPACITY: u8 = 100;
pub const MIN_BACKGROUND_SCALE_PCT: u16 = 100;
pub const MAX_BACKGROUND_SCALE_PCT: u16 = 250;
pub const MAX_BACKGROUND_POS_PCT: u8 = 100;

pub const ALLOWED_THEME_PRESETS: &[&str] = &[
    "obsidian", "midnight", "nord", "mocha", "daylight", "paper",
];
pub const ALLOWED_ACCENT_COLORS: &[&str] = &[
    "blue", "cyan", "emerald", "violet", "amber", "rose",
];
pub const ALLOWED_BACKGROUND_KINDS: &[&str] = &["none", "gradient", "image"];
pub const ALLOWED_BACKGROUND_PRESETS: &[&str] = &[
    "aurora",
    "mesh-indigo",
    "carbon-grid",
    "sunset-mist",
    "ocean-deep",
    "",
];
const SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_SUBSCRIPTION_REDIRECTS: usize = 3;

fn default_theme() -> String {
    "system".to_string()
}

fn default_lang() -> String {
    "en".to_string()
}

fn default_true() -> bool {
    true
}

fn default_mixed_port() -> u16 {
    DEFAULT_MIXED_PORT
}

fn default_auto_check_interval() -> u32 {
    60
}

fn default_theme_preset() -> String {
    "obsidian".to_string()
}

fn default_accent_color() -> String {
    "blue".to_string()
}

fn default_bg_kind() -> String {
    "none".to_string()
}

fn default_bg_preset_id() -> String {
    "aurora".to_string()
}

fn default_bg_blur_px() -> u8 {
    14
}

fn default_bg_overlay_opacity() -> u8 {
    52
}

fn default_bg_surface_opacity() -> u8 {
    82
}

fn default_bg_scale_pct() -> u16 {
    100
}

fn default_bg_pos_pct() -> u8 {
    50
}

/// Origin category for an imported proxy node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NodeSourceKind {
    Subscription,
    #[default]
    Manual,
    ThroneDb,
}

/// Single ownership attribution entry for a proxy node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeOwner {
    pub source_kind: NodeSourceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_name: Option<String>,
}

impl NodeOwner {
    pub fn manual() -> Self {
        Self {
            source_kind: NodeSourceKind::Manual,
            subscription_id: None,
            subscription_name: None,
        }
    }

    pub fn throne_db() -> Self {
        Self {
            source_kind: NodeSourceKind::ThroneDb,
            subscription_id: None,
            subscription_name: None,
        }
    }

    pub fn subscription(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            source_kind: NodeSourceKind::Subscription,
            subscription_id: Some(id.into()),
            subscription_name: Some(name.into()),
        }
    }

    fn matches_identity(&self, other: &Self) -> bool {
        match (self.source_kind, other.source_kind) {
            (NodeSourceKind::Subscription, NodeSourceKind::Subscription) => {
                self.subscription_id == other.subscription_id
            }
            (a, b) => a == b,
        }
    }
}

/// Per-node source attribution stored in `out_dir/node-sources.json`, keyed by `config_sig`.
///
/// Supports multiple owners per `config_sig` (e.g. `Manual` + `Subscription`, or `Sub A` + `Sub B`)
/// with backward-compatible deserialization from legacy single-owner records lacking `owners`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeSourceRecord {
    pub source_kind: NodeSourceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<NodeOwner>,
}

impl NodeSourceRecord {
    pub fn from_owner(owner: NodeOwner) -> Self {
        let mut rec = Self {
            source_kind: owner.source_kind,
            subscription_id: owner.subscription_id.clone(),
            subscription_name: owner.subscription_name.clone(),
            owners: vec![owner],
        };
        rec.sync_primary_from_owners();
        rec
    }

    /// Return the normalized list of owners, synthesizing the legacy single owner when `owners` is empty.
    pub fn effective_owners(&self) -> Vec<NodeOwner> {
        if !self.owners.is_empty() {
            return self.owners.clone();
        }
        vec![NodeOwner {
            source_kind: self.source_kind,
            subscription_id: self.subscription_id.clone(),
            subscription_name: self.subscription_name.clone(),
        }]
    }

    /// Returns `true` if `sub_id` is one of this node's owners.
    pub fn has_subscription_owner(&self, sub_id: &str) -> bool {
        self.effective_owners().iter().any(|o| {
            o.source_kind == NodeSourceKind::Subscription
                && o.subscription_id.as_deref() == Some(sub_id)
        })
    }

    /// Add an owner while preserving all existing owners (deduplicated by owner identity).
    pub fn add_owner(&mut self, owner: NodeOwner) {
        if self.owners.is_empty() {
            self.owners = self.effective_owners();
        }
        if let Some(existing) = self.owners.iter_mut().find(|o| o.matches_identity(&owner)) {
            if owner.subscription_name.is_some() {
                existing.subscription_name = owner.subscription_name;
            }
        } else {
            self.owners.push(owner);
        }
        self.sync_primary_from_owners();
    }

    /// Remove `sub_id` from this node's owners list. Returns `true` if 0 owners remain
    /// (meaning the node is now eligible for deletion from `nodes.txt` and groups).
    pub fn remove_subscription_owner(&mut self, sub_id: &str) -> bool {
        if self.owners.is_empty() {
            self.owners = self.effective_owners();
        }
        self.owners.retain(|o| {
            !(o.source_kind == NodeSourceKind::Subscription
                && o.subscription_id.as_deref() == Some(sub_id))
        });
        if self.owners.is_empty() {
            true
        } else {
            self.sync_primary_from_owners();
            false
        }
    }

    /// Detach `sub_id` when deleting a subscription with `removeNodes=false`:
    /// removes `sub_id` from owners and converts to `Manual` only if no other owner remains.
    pub fn detach_subscription_owner(&mut self, sub_id: &str) {
        if self.remove_subscription_owner(sub_id) {
            self.owners.push(NodeOwner::manual());
            self.sync_primary_from_owners();
        }
    }

    pub fn sync_primary_from_owners(&mut self) {
        if let Some(primary) = self.owners.first() {
            self.source_kind = primary.source_kind;
            self.subscription_id = primary.subscription_id.clone();
            self.subscription_name = primary.subscription_name.clone();
        }
    }
}

/// User-defined node group mixing nodes from any subscriptions or manual imports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomGroup {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub node_sigs: Vec<String>,
    #[serde(default)]
    pub created_at_utc: String,
}

/// Wallpaper / backdrop appearance settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundSettings {
    #[serde(default = "default_bg_kind")]
    pub kind: String,
    #[serde(default = "default_bg_preset_id")]
    pub preset_id: String,
    #[serde(default)]
    pub has_custom_image: bool,
    #[serde(default)]
    pub image_version: u64,
    #[serde(default = "default_bg_blur_px")]
    pub blur_px: u8,
    #[serde(default = "default_bg_overlay_opacity")]
    pub overlay_opacity: u8,
    #[serde(default = "default_bg_surface_opacity")]
    pub surface_opacity: u8,
    #[serde(default = "default_bg_scale_pct", alias = "imageScale")]
    pub scale_pct: u16,
    #[serde(default = "default_bg_pos_pct", alias = "imagePosX")]
    pub pos_x_pct: u8,
    #[serde(default = "default_bg_pos_pct", alias = "imagePosY")]
    pub pos_y_pct: u8,
}

impl Default for BackgroundSettings {
    fn default() -> Self {
        Self {
            kind: default_bg_kind(),
            preset_id: default_bg_preset_id(),
            has_custom_image: false,
            image_version: 0,
            blur_px: default_bg_blur_px(),
            overlay_opacity: default_bg_overlay_opacity(),
            surface_opacity: default_bg_surface_opacity(),
            scale_pct: default_bg_scale_pct(),
            pos_x_pct: default_bg_pos_pct(),
            pos_y_pct: default_bg_pos_pct(),
        }
    }
}

/// Theme preset, accent color, and custom background configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppearanceSettings {
    #[serde(default = "default_theme_preset")]
    pub theme_preset: String,
    #[serde(default = "default_accent_color")]
    pub accent_color: String,
    #[serde(default)]
    pub background: BackgroundSettings,
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme_preset: default_theme_preset(),
            accent_color: default_accent_color(),
            background: BackgroundSettings::default(),
        }
    }
}

/// Map a validated theme preset name to its coarse `"light"` / `"dark"` mode.
pub fn theme_mode_for_preset(preset: &str) -> &'static str {
    match preset {
        "daylight" | "paper" => "light",
        _ => "dark",
    }
}

/// Generate a stable deterministic fallback ID for a legacy subscription entry lacking `id`.
pub fn derive_legacy_subscription_id(url: &str, index: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.trim().as_bytes());
    hasher.update(b":");
    hasher.update(index.to_string().as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("sub-{}", &digest[..12])
}

/// Desktop UI presentation mode (Lite default for clean 1-click usage, Advanced for full power controls).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UiMode {
    #[default]
    Lite,
    Advanced,
}

/// Parsed privacy-safe traffic quota & expiration metadata from HTTP `subscription-userinfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionUserInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_utc: Option<String>,
}

impl SubscriptionUserInfo {
    pub fn is_empty(&self) -> bool {
        self.upload_bytes.is_none()
            && self.download_bytes.is_none()
            && self.total_bytes.is_none()
            && self.expire_utc.is_none()
    }
}

/// Parse an HTTP `subscription-userinfo` header (`upload=...; download=...; total=...; expire=...`).
///
/// Privacy-safe: extracts only unsigned byte counters and an ISO-8601 UTC expiration timestamp.
pub fn parse_subscription_userinfo(header: &str) -> SubscriptionUserInfo {
    let mut info = SubscriptionUserInfo::default();
    for raw_part in header.split(';') {
        let part = raw_part.trim();
        let Some((raw_key, raw_val)) = part.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        match key.as_str() {
            "upload" => {
                if let Ok(n) = val.parse::<u64>() {
                    info.upload_bytes = Some(n);
                }
            }
            "download" => {
                if let Ok(n) = val.parse::<u64>() {
                    info.download_bytes = Some(n);
                }
            }
            "total" => {
                if let Ok(n) = val.parse::<u64>() {
                    info.total_bytes = Some(n);
                }
            }
            "expire" => {
                if let Ok(ts) = val.parse::<i64>() {
                    if ts > 0 {
                        if let Some(dt) = DateTime::<Utc>::from_timestamp(ts, 0) {
                            info.expire_utc =
                                Some(dt.to_rfc3339_opts(SecondsFormat::Secs, true));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    info
}

/// Combined result of fetching a subscription URL: parsed node list plus optional `subscription-userinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedSubscription {
    pub parsed: ParsedUriList,
    pub user_info: Option<SubscriptionUserInfo>,
}

/// Stored proxy subscription URL metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionEntry {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default, alias = "lastUpdatedUtc", skip_serializing_if = "Option::is_none")]
    pub updated_at_utc: Option<String>,
    #[serde(default)]
    pub node_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_utc: Option<String>,
}

/// Persistent GUI / standalone app configuration saved atomically in `out_dir/app-settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_lang")]
    pub lang: String,
    #[serde(default)]
    pub ui_mode: UiMode,
    #[serde(default)]
    pub selected_profile: LiveProfile,
    #[serde(default)]
    pub tun_enabled: bool,
    #[serde(default = "default_true")]
    pub system_proxy_enabled: bool,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default)]
    pub auto_check_enabled: bool,
    #[serde(default = "default_auto_check_interval")]
    pub auto_check_interval_min: u32,
    #[serde(default)]
    pub start_with_windows: bool,
    #[serde(default)]
    pub start_minimized: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray_on_close: bool,
    #[serde(default)]
    pub auto_connect_on_start: bool,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sing_box_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes_path: Option<String>,
    #[serde(default)]
    pub subscription_urls: Vec<SubscriptionEntry>,
    #[serde(default)]
    pub groups: Vec<CustomGroup>,
    #[serde(default)]
    pub appearance: AppearanceSettings,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            lang: default_lang(),
            ui_mode: UiMode::Lite,
            selected_profile: LiveProfile::Gaming,
            tun_enabled: false,
            system_proxy_enabled: true,
            mixed_port: DEFAULT_MIXED_PORT,
            auto_check_enabled: false,
            auto_check_interval_min: DEFAULT_AUTO_CHECK_INTERVAL_MIN,
            start_with_windows: false,
            start_minimized: false,
            minimize_to_tray_on_close: true,
            auto_connect_on_start: false,
            allow_lan: false,
            sing_box_path: None,
            nodes_path: None,
            subscription_urls: Vec::new(),
            groups: Vec::new(),
            appearance: AppearanceSettings::default(),
        }
    }
}

const DEFAULT_AUTO_CHECK_INTERVAL_MIN: u32 = 60;

/// Summary returned after importing proxy nodes into `nodes.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportNodesSummary {
    pub nodes_path: PathBuf,
    pub imported_count: usize,
    pub total_count: usize,
    pub duplicate_skipped: usize,
    pub skipped_unsupported: usize,
    pub placeholder_count: usize,
}

pub fn validate_custom_groups(groups: &[CustomGroup]) -> Result<()> {
    if groups.len() > MAX_CUSTOM_GROUPS {
        return Err(CoreError::InvalidArgument(format!(
            "Custom groups exceed maximum of {MAX_CUSTOM_GROUPS} (got {}).",
            groups.len()
        )));
    }
    let mut seen_ids = HashSet::new();
    for g in groups {
        let id = g.id.trim();
        if id.is_empty() || !seen_ids.insert(id.to_string()) {
            return Err(CoreError::InvalidArgument(format!(
                "Custom group id \"{}\" is empty or duplicated.",
                g.id
            )));
        }
        let name = g.name.trim();
        if name.is_empty()
            || name.chars().count() > MAX_GROUP_NAME_CHARS
            || name.chars().any(|c| c.is_control())
        {
            return Err(CoreError::InvalidArgument(format!(
                "Custom group name must be 1..={MAX_GROUP_NAME_CHARS} printable characters."
            )));
        }
        if g.node_sigs.len() > MAX_GROUP_NODE_SIGS {
            return Err(CoreError::InvalidArgument(format!(
                "Custom group \"{name}\" exceeds maximum of {MAX_GROUP_NODE_SIGS} nodes (got {}).",
                g.node_sigs.len()
            )));
        }
    }
    Ok(())
}

pub fn validate_appearance_settings(appearance: &AppearanceSettings) -> Result<()> {
    if !ALLOWED_THEME_PRESETS.contains(&appearance.theme_preset.as_str()) {
        return Err(CoreError::InvalidArgument(format!(
            "Invalid themePreset \"{}\".",
            appearance.theme_preset
        )));
    }
    if !ALLOWED_ACCENT_COLORS.contains(&appearance.accent_color.as_str()) {
        return Err(CoreError::InvalidArgument(format!(
            "Invalid accentColor \"{}\".",
            appearance.accent_color
        )));
    }
    let bg = &appearance.background;
    if !ALLOWED_BACKGROUND_KINDS.contains(&bg.kind.as_str()) {
        return Err(CoreError::InvalidArgument(format!(
            "Invalid background.kind \"{}\".",
            bg.kind
        )));
    }
    if !ALLOWED_BACKGROUND_PRESETS.contains(&bg.preset_id.as_str()) {
        return Err(CoreError::InvalidArgument(format!(
            "Invalid background.presetId \"{}\".",
            bg.preset_id
        )));
    }
    if bg.blur_px > MAX_BACKGROUND_BLUR_PX {
        return Err(CoreError::InvalidArgument(format!(
            "background.blurPx must be between 0 and {MAX_BACKGROUND_BLUR_PX} (got {}).",
            bg.blur_px
        )));
    }
    if bg.overlay_opacity > MAX_BACKGROUND_OVERLAY_OPACITY {
        return Err(CoreError::InvalidArgument(format!(
            "background.overlayOpacity must be between 0 and {MAX_BACKGROUND_OVERLAY_OPACITY} (got {}).",
            bg.overlay_opacity
        )));
    }
    if !(MIN_BACKGROUND_SURFACE_OPACITY..=MAX_BACKGROUND_SURFACE_OPACITY)
        .contains(&bg.surface_opacity)
    {
        return Err(CoreError::InvalidArgument(format!(
            "background.surfaceOpacity must be between {MIN_BACKGROUND_SURFACE_OPACITY} and {MAX_BACKGROUND_SURFACE_OPACITY} (got {}).",
            bg.surface_opacity
        )));
    }
    if !(MIN_BACKGROUND_SCALE_PCT..=MAX_BACKGROUND_SCALE_PCT).contains(&bg.scale_pct) {
        return Err(CoreError::InvalidArgument(format!(
            "background.scalePct must be between {MIN_BACKGROUND_SCALE_PCT} and {MAX_BACKGROUND_SCALE_PCT} (got {}).",
            bg.scale_pct
        )));
    }
    if bg.pos_x_pct > MAX_BACKGROUND_POS_PCT {
        return Err(CoreError::InvalidArgument(format!(
            "background.posXPct must be between 0 and {MAX_BACKGROUND_POS_PCT} (got {}).",
            bg.pos_x_pct
        )));
    }
    if bg.pos_y_pct > MAX_BACKGROUND_POS_PCT {
        return Err(CoreError::InvalidArgument(format!(
            "background.posYPct must be between 0 and {MAX_BACKGROUND_POS_PCT} (got {}).",
            bg.pos_y_pct
        )));
    }
    Ok(())
}

/// Validate that all subscription entries have non-empty, whitespace/control-free, unique IDs.
pub fn validate_subscriptions(subs: &[SubscriptionEntry]) -> Result<()> {
    let mut seen_ids = HashSet::new();
    for entry in subs {
        let id = entry.id.trim();
        if id.is_empty() {
            return Err(CoreError::InvalidArgument(
                "Subscription id cannot be empty.".to_string(),
            ));
        }
        if id.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(CoreError::InvalidArgument(format!(
                "Invalid subscription id \"{}\": whitespace and control characters are not allowed.",
                entry.id
            )));
        }
        if !seen_ids.insert(id.to_string()) {
            return Err(CoreError::InvalidArgument(format!(
                "Duplicate subscription id \"{id}\"."
            )));
        }
    }
    Ok(())
}

/// Normalize subscription IDs before persistence:
/// - Rejects any duplicate non-empty IDs or IDs containing whitespace/control chars.
/// - Assigns stable, unique backend-generated IDs for entries with empty IDs.
pub fn normalize_subscription_ids(subs: &mut [SubscriptionEntry]) -> Result<()> {
    let mut seen_ids = HashSet::new();
    for entry in subs.iter_mut() {
        let trimmed = entry.id.trim().to_string();
        if !trimmed.is_empty() {
            if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(CoreError::InvalidArgument(format!(
                    "Invalid subscription id \"{}\": whitespace and control characters are not allowed.",
                    entry.id
                )));
            }
            if !seen_ids.insert(trimmed.clone()) {
                return Err(CoreError::InvalidArgument(format!(
                    "Duplicate subscription id \"{trimmed}\"."
                )));
            }
            entry.id = trimmed;
        } else {
            entry.id.clear();
        }
    }

    for (idx, entry) in subs.iter_mut().enumerate() {
        if entry.id.is_empty() {
            let mut salt = idx;
            let mut candidate = derive_legacy_subscription_id(&entry.url, salt);
            while !seen_ids.insert(candidate.clone()) {
                salt = salt.saturating_add(1);
                candidate = derive_legacy_subscription_id(&entry.url, salt);
            }
            entry.id = candidate;
        }
    }

    validate_subscriptions(subs)
}

pub fn validate_app_settings(settings: &AppSettings) -> Result<()> {
    match settings.theme.as_str() {
        "system" | "dark" | "light" => {}
        other => {
            return Err(CoreError::InvalidArgument(format!(
                "Invalid theme \"{other}\". Expected \"system\", \"dark\", or \"light\"."
            )));
        }
    }
    match settings.lang.as_str() {
        "en" | "ru" => {}
        other => {
            return Err(CoreError::InvalidArgument(format!(
                "Invalid lang \"{other}\". Expected \"en\" or \"ru\"."
            )));
        }
    }
    if settings.mixed_port == 0 {
        return Err(CoreError::InvalidArgument(
            "mixed_port must be non-zero (1..=65535).".to_string(),
        ));
    }
    if settings.auto_check_interval_min == 0 {
        return Err(CoreError::InvalidArgument(
            "auto_check_interval_min must be at least 1 minute.".to_string(),
        ));
    }
    validate_subscriptions(&settings.subscription_urls)?;
    validate_custom_groups(&settings.groups)?;
    validate_appearance_settings(&settings.appearance)?;
    Ok(())
}

/// Load `out_dir/app-settings.json`, returning safe defaults if the file does not yet exist.
/// Auto-generates stable unique IDs for any legacy subscription entries missing `id`.
pub fn load_app_settings(out_dir: &Path) -> Result<AppSettings> {
    let path = out_dir.join(APP_SETTINGS_FILE);
    if !path.exists() {
        return Ok(AppSettings::default());
    }
    let raw = fs::read_to_string(&path)?;
    let mut settings: AppSettings = serde_json::from_str(&raw)?;
    normalize_subscription_ids(&mut settings.subscription_urls)?;
    validate_app_settings(&settings)?;
    Ok(settings)
}

/// Validate and atomically save `AppSettings` into `out_dir/app-settings.json`.
pub fn save_app_settings(out_dir: &Path, settings: &AppSettings) -> Result<PathBuf> {
    validate_app_settings(settings)?;
    ensure_dir(out_dir)?;
    let path = out_dir.join(APP_SETTINGS_FILE);
    let body = format!("{}\n", serde_json::to_string_pretty(settings)?);
    atomic_write(&path, body.as_bytes())?;
    Ok(path)
}

/// Load `out_dir/node-sources.json`, returning an empty map if missing or unreadable.
pub fn load_node_sources(out_dir: &Path) -> Result<BTreeMap<String, NodeSourceRecord>> {
    let path = out_dir.join(NODE_SOURCES_FILE);
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(&path)?;
    let map: BTreeMap<String, NodeSourceRecord> = serde_json::from_str(&raw)?;
    Ok(map)
}

/// Atomically persist `out_dir/node-sources.json`.
pub fn save_node_sources(
    out_dir: &Path,
    sources: &BTreeMap<String, NodeSourceRecord>,
) -> Result<PathBuf> {
    ensure_dir(out_dir)?;
    let path = out_dir.join(NODE_SOURCES_FILE);
    let body = format!("{}\n", serde_json::to_string_pretty(sources)?);
    atomic_write(&path, body.as_bytes())?;
    Ok(path)
}

/// Parse and import proxy URIs (or base64 subscription text) into `out_dir/nodes.txt`.
///
/// When `replace == false`, existing nodes in `out_dir/nodes.txt` are preserved and
/// merged with deduplication by `config_sig`.
pub fn import_nodes_from_text(
    out_dir: &Path,
    text: &str,
    replace: bool,
) -> Result<ImportNodesSummary> {
    if text.len() > MAX_IMPORT_TEXT_BYTES {
        return Err(CoreError::InvalidArgument(format!(
            "Import text exceeds maximum allowed size of {MAX_IMPORT_TEXT_BYTES} bytes."
        )));
    }
    let parse_opts = ParseOptions {
        dedupe_by_endpoint: false,
        ..ParseOptions::default()
    };
    let parsed = parse_proxy_uri_list(text, parse_opts);
    if parsed.truncated_candidates > 0 {
        return Err(CoreError::InvalidArgument(format!(
            "Input exceeds maximum of {MAX_PARSED_NODE_CANDIDATES} proxy node candidates."
        )));
    }
    if parsed.candidates.is_empty() {
        return Err(CoreError::NodeSource(
            "No valid proxy nodes (vless / hysteria2 / trojan / ss / vmess / tuic) found in input text.".to_string(),
        ));
    }

    ensure_dir(out_dir)?;
    let nodes_path = out_dir.join("nodes.txt");

    let mut final_lines: Vec<String> = Vec::new();
    let mut seen_sigs: HashSet<String> = HashSet::new();
    let mut duplicate_skipped = parsed.skipped_breakdown.duplicate_endpoint;
    let mut imported_count = 0usize;

    if !replace && nodes_path.is_file() {
        let existing_raw = fs::read_to_string(&nodes_path)?;
        let existing_parsed = parse_proxy_uri_list(&existing_raw, parse_opts);
        if existing_parsed.truncated_candidates > 0 {
            return Err(CoreError::InvalidArgument(format!(
                "Existing nodes file exceeds maximum of {MAX_PARSED_NODE_CANDIDATES} proxy node candidates ({} truncated); refusing to overwrite.",
                existing_parsed.truncated_candidates
            )));
        }
        for cand in existing_parsed.candidates {
            if seen_sigs.insert(cand.config_sig.clone()) {
                if let Some(link) = to_share_link(&cand.raw, Some(&cand.name)) {
                    final_lines.push(link);
                }
            }
        }
    }

    for cand in &parsed.candidates {
        if !seen_sigs.insert(cand.config_sig.clone()) {
            duplicate_skipped += 1;
            continue;
        }
        if final_lines.len() >= MAX_PARSED_NODE_CANDIDATES {
            return Err(CoreError::InvalidArgument(format!(
                "Total node count would exceed maximum of {MAX_PARSED_NODE_CANDIDATES} nodes."
            )));
        }
        if let Some(link) = to_share_link(&cand.raw, Some(&cand.name)) {
            final_lines.push(link);
            imported_count += 1;
        }
    }

    let body = if final_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", final_lines.join("\n"))
    };
    atomic_write(&nodes_path, body.as_bytes())?;

    Ok(ImportNodesSummary {
        nodes_path,
        imported_count,
        total_count: final_lines.len(),
        duplicate_skipped,
        skipped_unsupported: parsed.skipped_unsupported,
        placeholder_count: parsed.placeholder_count,
    })
}

/// Surgically remove only URI lines whose `config_sig` is in `sigs_to_remove` from `nodes_path`,
/// refusing to rewrite files exceeding `MAX_PARSED_NODE_CANDIDATES` (`truncated_candidates > 0`)
/// and preserving all comments, blank lines, and non-deleted lines verbatim.
pub fn remove_nodes_by_config_sigs(
    nodes_path: &Path,
    sigs_to_remove: &HashSet<String>,
) -> Result<usize> {
    if sigs_to_remove.is_empty() || !nodes_path.is_file() {
        return Ok(0);
    }
    let raw = fs::read_to_string(nodes_path)?;
    let parsed = parse_proxy_uri_list(
        &raw,
        ParseOptions {
            dedupe_by_endpoint: false,
            ..ParseOptions::default()
        },
    );
    if parsed.truncated_candidates > 0 {
        return Err(CoreError::InvalidArgument(format!(
            "Existing nodes file exceeds maximum of {MAX_PARSED_NODE_CANDIDATES} proxy node candidates ({} truncated); refusing to rewrite and truncate nodes.",
            parsed.truncated_candidates
        )));
    }

    let decoded_b64 = try_decode_base64_subscription_text(&raw);
    let source_text: &str = decoded_b64.as_deref().unwrap_or(raw.as_str());

    let mut kept_slices: Vec<&str> = Vec::new();
    let mut removed_count = 0usize;

    for slice in source_text.split_inclusive('\n') {
        let trimmed = slice.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            kept_slices.push(slice);
            continue;
        }
        let parsed_line = if trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("vless://"))
        {
            parse_vless_uri(trimmed, 1).ok().flatten()
        } else if trimmed
            .get(..12)
            .is_some_and(|p| p.eq_ignore_ascii_case("hysteria2://"))
            || trimmed
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case("hy2://"))
        {
            parse_hysteria2_uri(trimmed, 1).ok().flatten()
        } else if trimmed
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("trojan://"))
        {
            parse_trojan_uri(trimmed, 1).ok().flatten()
        } else if trimmed
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("ss://"))
        {
            parse_shadowsocks_uri(trimmed, 1).ok().flatten()
        } else if trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("vmess://"))
        {
            parse_vmess_uri(trimmed, 1).ok().flatten()
        } else if trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("tuic://"))
        {
            parse_tuic_uri(trimmed, 1).ok().flatten()
        } else {
            None
        };

        if let Some(cand) = parsed_line {
            if sigs_to_remove.contains(&cand.config_sig) {
                removed_count += 1;
                continue;
            }
        }
        kept_slices.push(slice);
    }

    if removed_count == 0 {
        return Ok(0);
    }

    let body: String = kept_slices.concat();
    atomic_write(nodes_path, body.as_bytes())?;
    Ok(removed_count)
}

fn server_ports_value_to_mport(val: &Value) -> String {
    let Some(arr) = val.as_array() else {
        return String::new();
    };
    let parts: Vec<String> = arr
        .iter()
        .filter_map(|v| v.as_str())
        .map(|s| s.trim().replace(':', "-"))
        .filter(|s| !s.is_empty())
        .collect();
    parts.join(",")
}

fn sing_box_or_bean_to_raw_profile(id: u32, row_name: &str, val: &Value) -> Option<RawProfile> {
    let obj = val.as_object()?;
    let raw_type = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let kind = match raw_type.as_str() {
        "vless" => "vless",
        "hysteria2" | "hy2" => "hysteria2",
        _ => return None,
    };

    let clean_name = strip_metric_prefix(row_name);
    let name = if clean_name.is_empty() {
        format!("{kind}-{id}")
    } else {
        clean_name
    };

    // Detect whether this JSON uses sing-box outbound fields (`server`/`server_port`) or NekoBox bean fields (`addr`/`port`).
    if let Some(server) = obj.get("server").and_then(|v| v.as_str()) {
        // SEC-12: Validate raw server host string BEFORE any trimming/normalization.
        if !is_valid_proxy_host(server) {
            return None;
        }
        let server_port = obj
            .get("server_port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);

        if kind == "vless" {
            let uuid = obj.get("uuid").and_then(|v| v.as_str())?.trim();
            if uuid.is_empty() || server_port == 0 {
                return None;
            }
            let flow = obj
                .get("flow")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let packet_encoding = obj
                .get("packet_encoding")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("xudp")
                .to_string();

            let mut stream = VlessStream {
                net: "tcp".to_string(),
                ..Default::default()
            };

            if let Some(tls) = obj.get("tls").and_then(|v| v.as_object()) {
                let enabled = tls
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if enabled {
                    stream.sec = "tls".to_string();
                    stream.sni = tls
                        .get("server_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    stream.insecure = tls
                        .get("insecure")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if let Some(utls) = tls.get("utls").and_then(|v| v.as_object()) {
                        if utls.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
                            stream.utls = utls
                                .get("fingerprint")
                                .and_then(|v| v.as_str())
                                .unwrap_or("chrome")
                                .to_string();
                        }
                    }
                    if let Some(reality) = tls.get("reality").and_then(|v| v.as_object()) {
                        if reality
                            .get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                        {
                            let pbk = reality
                                .get("public_key")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .trim();
                            if pbk.is_empty() {
                                return None;
                            }
                            stream.sec = "reality".to_string();
                            stream.pbk = pbk.to_string();
                            stream.sid = reality
                                .get("short_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                        }
                    }
                }
            }

            if let Some(tr) = obj.get("transport").and_then(|v| v.as_object()) {
                let tr_type = tr
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("tcp")
                    .to_ascii_lowercase();
                stream.net = tr_type.clone();
                if tr_type == "grpc" {
                    stream.path = tr
                        .get("service_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                } else if tr_type == "ws" {
                    stream.path = tr
                        .get("path")
                        .and_then(|v| v.as_str())
                        .unwrap_or("/")
                        .to_string();
                    stream.host = tr
                        .get("headers")
                        .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                }
            }

            let raw = RawProfile {
                id,
                kind: "vless".to_string(),
                bean: RawBean {
                    kind: "vless".to_string(),
                    name,
                    addr: server.to_string(),
                    port: server_port,
                    pass: uuid.to_string(),
                    flow,
                    packet_encoding,
                    stream,
                    ..Default::default()
                },
            };
            return validate_raw_profile(&raw).then_some(raw);
        }

        if kind == "hysteria2" {
            let password = obj.get("password").and_then(|v| v.as_str())?.trim();
            if password.is_empty() {
                return None;
            }
            let mport = obj
                .get("server_ports")
                .map(server_ports_value_to_mport)
                .unwrap_or_default();
            let port = if server_port > 0 {
                server_port
            } else if !mport.is_empty() {
                // Derive fallback base port from first port range start.
                mport
                    .split([',', '-'])
                    .next()
                    .and_then(|s| s.trim().parse::<u16>().ok())
                    .unwrap_or(443)
            } else {
                return None;
            };
            let tls = obj.get("tls").and_then(|v| v.as_object());
            let sni = tls
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let allow_insecure = tls
                .and_then(|t| t.get("insecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let obfs = obj.get("obfs").and_then(|v| v.as_object());
            let obfs_type = obfs
                .and_then(|o| o.get("type"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let obfs_password = obfs
                .and_then(|o| o.get("password"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let upload_mbps = obj
                .get("up_mbps")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let download_mbps = obj
                .get("down_mbps")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);

            let raw = RawProfile {
                id,
                kind: "hysteria2".to_string(),
                bean: RawBean {
                    kind: "hysteria2".to_string(),
                    name,
                    addr: server.to_string(),
                    port,
                    password: password.to_string(),
                    sni,
                    allow_insecure,
                    obfs_type,
                    obfs_password,
                    mport,
                    upload_mbps,
                    download_mbps,
                    ..Default::default()
                },
            };
            return validate_raw_profile(&raw).then_some(raw);
        }
    }

    // Fallback: NekoBox/Throne bean JSON schema (`addr`, `port`, `pass`/`password`).
    if let Ok(mut bean) = serde_json::from_value::<RawBean>(val.clone()) {
        bean.kind = kind.to_string();
        bean.name = name;
        let raw = RawProfile {
            id,
            kind: kind.to_string(),
            bean,
        };
        if validate_raw_profile(&raw) {
            return Some(raw);
        }
    }

    None
}

/// Read-only one-click migration of existing proxy nodes from a Throne / NekoBox
/// `throne.db` SQLite database into `out_dir/nodes.txt`.
///
/// Opens `throne_db_path` strictly with `SQLITE_OPEN_READ_ONLY` so the legacy database
/// is never modified.
pub fn import_nodes_from_throne_db(
    throne_db_path: &Path,
    out_dir: &Path,
) -> Result<ImportNodesSummary> {
    import_nodes_from_throne_db_with_sigs(throne_db_path, out_dir).map(|(summary, _)| summary)
}

/// Same as `import_nodes_from_throne_db`, also returning the deduplicated `config_sig` list
/// for every supported node extracted from `throne.db` (including nodes already present in
/// `out_dir/nodes.txt`) so callers can attach `NodeOwner::ThroneDb` without losing co-owners.
pub fn import_nodes_from_throne_db_with_sigs(
    throne_db_path: &Path,
    out_dir: &Path,
) -> Result<(ImportNodesSummary, Vec<String>)> {
    if !throne_db_path.is_file() {
        return Err(CoreError::NodeSource(format!(
            "Throne database not found at {}",
            throne_db_path.display()
        )));
    }

    let conn = Connection::open_with_flags(
        throne_db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_millis(5000))?;

    let mut stmt = conn.prepare(
        "SELECT id, COALESCE(type, ''), COALESCE(name, ''), COALESCE(outbound_json, '') FROM profiles ORDER BY id ASC",
    )?;

    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;

    let mut extracted_uris: Vec<String> = Vec::new();
    let mut seen_sigs: HashSet<String> = HashSet::new();
    let mut skipped_unsupported = 0usize;
    let mut duplicate_skipped = 0usize;

    for row_res in rows {
        let (row_id, row_type, row_name, outbound_json) = row_res?;
        let Ok(outer) = serde_json::from_str::<Value>(&outbound_json) else {
            skipped_unsupported += 1;
            continue;
        };

        let inner_val = if row_type.eq_ignore_ascii_case("custom") {
            let subtype = outer
                .get("subtype")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if subtype != "outbound" {
                skipped_unsupported += 1;
                continue;
            }
            let Some(cfg_str) = outer.get("config").and_then(|v| v.as_str()) else {
                skipped_unsupported += 1;
                continue;
            };
            match serde_json::from_str::<Value>(cfg_str) {
                Ok(v) => v,
                Err(_) => {
                    skipped_unsupported += 1;
                    continue;
                }
            }
        } else {
            // Native row: ensure `type` field is present on JSON object if only stored in column.
            let mut v = outer;
            if let Some(obj) = v.as_object_mut() {
                if !obj.contains_key("type") && !row_type.is_empty() {
                    obj.insert("type".to_string(), json!(row_type));
                }
            }
            v
        };

        let uid = u32::try_from(row_id).unwrap_or(0);
        let Some(raw_profile) = sing_box_or_bean_to_raw_profile(uid, &row_name, &inner_val) else {
            skipped_unsupported += 1;
            continue;
        };

        let sig = build_candidate_signature(&raw_profile);
        if !seen_sigs.insert(sig) {
            duplicate_skipped += 1;
            continue;
        }
        if let Some(uri) = to_share_link(&raw_profile, Some(&raw_profile.bean.name)) {
            if extracted_uris.len() >= MAX_PARSED_NODE_CANDIDATES {
                return Err(CoreError::InvalidArgument(format!(
                    "Throne database exceeds maximum of {MAX_PARSED_NODE_CANDIDATES} supported proxy nodes."
                )));
            }
            extracted_uris.push(uri);
        } else {
            skipped_unsupported += 1;
        }
    }

    if extracted_uris.is_empty() {
        return Err(CoreError::NodeSource(format!(
            "No supported VLESS or Hysteria2 nodes found in {}",
            throne_db_path.display()
        )));
    }

    let joined = extracted_uris.join("\n");
    let parsed_extracted = parse_proxy_uri_list(
        &joined,
        ParseOptions {
            dedupe_by_endpoint: false,
            ..ParseOptions::default()
        },
    );
    let extracted_sigs: Vec<String> = parsed_extracted
        .candidates
        .into_iter()
        .map(|c| c.config_sig)
        .collect();

    let mut summary = import_nodes_from_text(out_dir, &joined, false)?;
    summary.skipped_unsupported += skipped_unsupported;
    summary.duplicate_skipped += duplicate_skipped;
    Ok((summary, extracted_sigs))
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // 0.0.0.0/8 ("this network")
        || o[0] == 0
        // 100.64.0.0/10 (CGNAT / RFC 6598)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // RFC 6890 IETF protocol assignments (/24)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // RFC 2544 benchmarking (/15)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4 (reserved)
        || o[0] >= 240
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4()) {
        return is_forbidden_ipv4(v4);
    }
    let segs = ip.segments();
    // 64:ff9b::/96 (NAT64 well-known prefix embedding IPv4 in low 32 bits)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        if is_forbidden_ipv4(embedded) {
            return true;
        }
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // fc00::/7 (unique local / private)
        || (segs[0] & 0xfe00) == 0xfc00
        // fe80::/10 (link-local)
        || (segs[0] & 0xffc0) == 0xfe80
        // 2001:db8::/32 (documentation)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}

/// Returns `true` if `ip` is loopback, RFC 1918 private, link-local, CGNAT, multicast,
/// IPv4-mapped private IPv6, or otherwise forbidden as an outbound subscription target (SSRF guard).
pub fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

/// Validate a subscription URL syntactically and against static SSRF rules:
/// - Strictly `https://` scheme
/// - Rejects `localhost`, `*.localhost`, `*.local`, `*.internal`
/// - Rejects literal loopback / private / link-local / CGNAT / reserved IP addresses.
pub fn validate_subscription_url(raw_url: &str) -> Result<Url> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidArgument(
            "Subscription URL cannot be empty.".to_string(),
        ));
    }
    let parsed = Url::parse(trimmed)?;
    if !parsed.scheme().eq_ignore_ascii_case("https") {
        return Err(CoreError::SsrfBlocked(format!(
            "Subscription URL must use https:// (rejected scheme \"{}\").",
            parsed.scheme()
        )));
    }
    let host = parsed.host().ok_or_else(|| {
        CoreError::InvalidArgument("Subscription URL is missing a host.".to_string())
    })?;

    match host {
        Host::Ipv4(v4) => {
            if is_forbidden_ssrf_ip(IpAddr::V4(v4)) {
                return Err(CoreError::SsrfBlocked(format!(
                    "Subscription target IP {v4} is in a private/loopback/reserved range."
                )));
            }
        }
        Host::Ipv6(v6) => {
            if is_forbidden_ssrf_ip(IpAddr::V6(v6)) {
                return Err(CoreError::SsrfBlocked(format!(
                    "Subscription target IP [{v6}] is in a private/loopback/reserved range."
                )));
            }
        }
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
            {
                return Err(CoreError::SsrfBlocked(format!(
                    "Subscription host \"{domain}\" is a forbidden local/internal hostname."
                )));
            }
            // Catch unusual IP representations parsed as Domain.
            if let Ok(ip) = lower.parse::<IpAddr>() {
                if is_forbidden_ssrf_ip(ip) {
                    return Err(CoreError::SsrfBlocked(format!(
                        "Subscription target IP {ip} is in a private/loopback/reserved range."
                    )));
                }
            }
        }
    }

    Ok(parsed)
}

/// Injectable DNS lookup abstraction used to resolve a subscription target once per hop
/// and pin the validated socket addresses into `ureq`, preventing DNS rebinding SSRF.
pub trait DnsLookup: Send + Sync {
    fn resolve_netloc(&self, netloc: &str) -> io::Result<Vec<SocketAddr>>;
}

/// Default OS DNS resolver backed by `ToSocketAddrs`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDnsLookup;

impl DnsLookup for SystemDnsLookup {
    fn resolve_netloc(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        netloc.to_socket_addrs().map(|iter| iter.collect())
    }
}

/// Custom `ureq::Resolver` that returns ONLY a pre-validated, pinned list of public `SocketAddr`s
/// for a single expected `host:port` without ever triggering a second DNS query.
///
/// Original `Host` header and TLS SNI are preserved by `ureq`.
#[derive(Debug, Clone)]
pub struct PinnedSsrfResolver {
    expected_netloc: String,
    pinned_addrs: Vec<SocketAddr>,
}

impl PinnedSsrfResolver {
    pub fn new(expected_netloc: String, addrs: Vec<SocketAddr>) -> Result<Self> {
        if addrs.is_empty() {
            return Err(CoreError::Network(format!(
                "DNS resolution returned no addresses for {expected_netloc}."
            )));
        }
        for sock in &addrs {
            if is_forbidden_ssrf_ip(sock.ip()) {
                return Err(CoreError::SsrfBlocked(format!(
                    "Subscription target \"{expected_netloc}\" resolved to forbidden IP {}.",
                    sock.ip()
                )));
            }
        }
        Ok(Self {
            expected_netloc,
            pinned_addrs: addrs,
        })
    }

    pub fn pinned_addrs(&self) -> &[SocketAddr] {
        &self.pinned_addrs
    }
}

impl ureq::Resolver for PinnedSsrfResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        if !netloc.eq_ignore_ascii_case(&self.expected_netloc) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SSRF pinned resolver rejected unexpected netloc \"{netloc}\" (expected \"{}\")",
                    self.expected_netloc
                ),
            ));
        }
        for sock in &self.pinned_addrs {
            if is_forbidden_ssrf_ip(sock.ip()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("SSRF pinned resolver blocked forbidden IP {}", sock.ip()),
                ));
            }
        }
        Ok(self.pinned_addrs.clone())
    }
}

/// Resolve a validated subscription URL ONCE through `lookup`, reject if ANY resolved IP
/// falls in a forbidden SSRF range, and return a pinned `ureq::Resolver`.
pub fn resolve_and_pin_subscription_url(
    url: &Url,
    lookup: &dyn DnsLookup,
) -> Result<PinnedSsrfResolver> {
    let host_str = url.host_str().ok_or_else(|| {
        CoreError::InvalidArgument("Subscription URL is missing a host.".to_string())
    })?;
    let port = url.port_or_known_default().unwrap_or(443);
    let netloc = format!("{host_str}:{port}");
    let addrs = lookup.resolve_netloc(&netloc).map_err(|e| {
        CoreError::Network(format!("DNS resolution failed for {host_str}: {e}"))
    })?;
    PinnedSsrfResolver::new(netloc, addrs)
}

/// Read up to `max_bytes` from a subscription response body and parse base64 / URI nodes.
pub fn parse_subscription_body_bounded<R: Read>(
    reader: R,
    max_bytes: usize,
) -> Result<ParsedUriList> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| CoreError::Network(format!("Failed reading subscription response: {e}")))?;
    if buf.len() > max_bytes {
        return Err(CoreError::Network(format!(
            "Subscription response exceeded maximum allowed size of {} bytes.",
            max_bytes
        )));
    }
    let text = String::from_utf8_lossy(&buf);
    let mut parsed = parse_proxy_uri_list(
        &text,
        ParseOptions {
            dedupe_by_endpoint: false,
            ..ParseOptions::default()
        },
    );
    if parsed.truncated_candidates > 0 {
        return Err(CoreError::InvalidArgument(format!(
            "Subscription exceeds maximum of {MAX_PARSED_NODE_CANDIDATES} proxy node candidates."
        )));
    }
    let mut seen_sigs = HashSet::new();
    parsed
        .candidates
        .retain(|c| !c.config_sig.is_empty() && seen_sigs.insert(c.config_sig.clone()));
    Ok(parsed)
}

/// Validate and resolve an HTTP 3xx redirect hop for a subscription request.
///
/// Enforces redirect hop limits, requires a `Location` header, resolves relative targets
/// against `current_url`, and validates the target URL through [`validate_subscription_url`]
/// (HTTPS-only + SSRF host checks).
pub fn resolve_subscription_redirect(
    current_url: &Url,
    status: u16,
    location: Option<&str>,
    hop: usize,
) -> Result<Url> {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Err(CoreError::Network(format!(
            "Subscription server returned unsupported HTTP {status} redirect."
        )));
    }
    if hop >= MAX_SUBSCRIPTION_REDIRECTS {
        return Err(CoreError::Network(
            "Subscription URL exceeded maximum redirect count.".to_string(),
        ));
    }
    let loc = location
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::Network(format!(
                "Subscription redirect HTTP {status} missing Location header."
            ))
        })?;
    let next_url = current_url.join(loc)?;
    validate_subscription_url(next_url.as_str())
}

enum SubscriptionHopOutcome {
    Redirect(Url),
    Body(FetchedSubscription),
}

fn process_subscription_response(
    current_url: &Url,
    resp: ureq::Response,
    hop: usize,
) -> Result<SubscriptionHopOutcome> {
    let status = resp.status();
    if (300..400).contains(&status) {
        let next_url =
            resolve_subscription_redirect(current_url, status, resp.header("location"), hop)?;
        return Ok(SubscriptionHopOutcome::Redirect(next_url));
    }

    if let Some(cl_header) = resp.header("content-length") {
        if let Ok(cl) = cl_header.trim().parse::<usize>() {
            if cl > MAX_SUBSCRIPTION_BYTES {
                return Err(CoreError::Network(format!(
                    "Subscription Content-Length ({cl} bytes) exceeds 2 MiB limit."
                )));
            }
        }
    }

    let user_info = resp
        .header("subscription-userinfo")
        .map(parse_subscription_userinfo)
        .filter(|u| !u.is_empty());

    let parsed = parse_subscription_body_bounded(resp.into_reader(), MAX_SUBSCRIPTION_BYTES)?;
    Ok(SubscriptionHopOutcome::Body(FetchedSubscription {
        parsed,
        user_info,
    }))
}

/// Fetch a proxy subscription over HTTPS with DNS-rebinding-proof pinned IP resolution,
/// 15s timeout, manual redirect re-validation, and a hard 2 MiB response size limit.
pub fn fetch_subscription_url(url: &str) -> Result<ParsedUriList> {
    fetch_subscription_with_info_and_lookup(url, &SystemDnsLookup).map(|f| f.parsed)
}

/// Fetch a proxy subscription over HTTPS and also return parsed `subscription-userinfo` metadata.
pub fn fetch_subscription_with_info(url: &str) -> Result<FetchedSubscription> {
    fetch_subscription_with_info_and_lookup(url, &SystemDnsLookup)
}

/// Fetch a proxy subscription using an injectable [`DnsLookup`] (resolving DNS strictly once
/// per hop and passing only the validated pinned `SocketAddr` list to `ureq`).
pub fn fetch_subscription_url_with_lookup(
    url: &str,
    lookup: &dyn DnsLookup,
) -> Result<ParsedUriList> {
    fetch_subscription_with_info_and_lookup(url, lookup).map(|f| f.parsed)
}

/// Fetch a proxy subscription + optional `subscription-userinfo` using an injectable [`DnsLookup`].
pub fn fetch_subscription_with_info_and_lookup(
    url: &str,
    lookup: &dyn DnsLookup,
) -> Result<FetchedSubscription> {
    let mut current_url = validate_subscription_url(url)?;

    for hop in 0..=MAX_SUBSCRIPTION_REDIRECTS {
        let pinned_resolver = resolve_and_pin_subscription_url(&current_url, lookup)?;
        let agent = ureq::AgentBuilder::new()
            .timeout(SUBSCRIPTION_TIMEOUT)
            .redirects(0)
            .user_agent("throne-sdr-toolkit/2.0")
            .resolver(pinned_resolver)
            .build();

        // In ureq 2.x with `.redirects(0)`, HTTP 3xx returns `Ok(resp)` (not `Err(Status)`).
        let resp = match agent.get(current_url.as_str()).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => {
                return Err(CoreError::Network(format!(
                    "Subscription server returned HTTP {code}."
                )));
            }
            Err(ureq::Error::Transport(t)) => {
                return Err(CoreError::Network(format!(
                    "Failed to fetch subscription: {t}"
                )));
            }
        };

        match process_subscription_response(&current_url, resp, hop)? {
            SubscriptionHopOutcome::Redirect(next_url) => {
                current_url = next_url;
                continue;
            }
            SubscriptionHopOutcome::Body(fetched) => return Ok(fetched),
        }
    }

    Err(CoreError::Network(
        "Subscription URL exceeded maximum redirect count.".to_string(),
    ))
}

/// Validate and atomically save a `RoutingConfig` to `path` (e.g. `routing.config.json`)
/// in the user-editable schema consumed by `load_routing_config`.
pub fn save_routing_config(path: &Path, config: &RoutingConfig) -> Result<()> {
    let payload = json!({
        "replaceDefaults": true,
        "routingMode": config.routing_mode,
        "defaultAction": config.default_action,
        "layers": config.layers,
        "layersExplicit": config.layers_explicit,
        "valveSdrEnabled": config.valve_sdr_enabled,
        "bypassLan": config.bypass_lan,
        "bypassLanAndValveInGlobal": config.bypass_lan_and_valve_in_global,
        "throneGroupName": config.throne_group_name,
        "throneRouteName": config.throne_route_name,
        "directDns": config.direct_dns,
        "remoteDns": config.remote_dns,
        "proxyDomains": config.proxy_domains,
        "proxyDomainSuffixes": config.proxy_domain_suffixes,
        "proxyCidrs": config.proxy_cidrs,
        "proxyProcessNames": config.proxy_process_names,
        "directProcessNames": config.direct_process_names,
        "directProcessPathRegex": config.direct_process_path_regex,
        "directDomains": config.direct_domains,
        "directDomainSuffixes": config.direct_domain_suffixes,
        "excludeCidrs": config.exclude_cidrs,
        "blockDomains": config.block_domains,
        "blockDomainSuffixes": config.block_domain_suffixes,
        "blockCidrs": config.block_cidrs,
        "blockProcessNames": config.block_process_names,
        "discordProcessNames": config.discord_process_names,
        "discordDomainSuffixes": config.discord_domain_suffixes,
        "discordIpCidrs": config.discord_ip_cidrs,
        "ruleSets": config.rule_sets,
        "nodeFilter": {
            "includeRegex": config.node_filter.include_regex,
            "excludeRegex": config.node_filter.exclude_regex,
        }
    });

    // Validate full schema (DNS IP check, CIDRs, regexes, ruleSets) before touching disk.
    merge_routing_config(&payload, &RoutingOverrides::default())?;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir(parent)?;
        }
    }
    let body = format!("{}\n", serde_json::to_string_pretty(&payload)?);
    atomic_write(path, body.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpListener};
    use std::thread;

    use super::*;

    fn serve_single_http_response(response: &'static str) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (port, handle)
    }

    #[test]
    fn ureq_redirects_zero_returns_ok_302_and_blocks_ssrf_redirect_targets() {
        let origin = Url::parse("https://sub.example.com/list.txt").unwrap();

        // 1. 302 redirect to loopback https://127.0.0.1/secret -> ureq returns Ok(resp),
        //    process_subscription_response must catch 3xx on Ok(resp) and block SSRF.
        let (port1, h1) = serve_single_http_response(
            "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let agent = ureq::AgentBuilder::new().redirects(0).build();
        let resp1 = agent
            .get(&format!("http://127.0.0.1:{port1}/list.txt"))
            .call()
            .expect("ureq 2.x with redirects(0) returns Ok(resp) for 302");
        assert_eq!(resp1.status(), 302);
        let err1 = process_subscription_response(&origin, resp1, 0).err().unwrap();
        h1.join().unwrap();
        assert!(
            matches!(err1, CoreError::SsrfBlocked(_)),
            "expected SsrfBlocked on loopback 302 redirect, got {err1:?}"
        );

        // 2. 302 downgrade redirect to http://example.com/sub -> blocked as SSRF.
        let (port2, h2) = serve_single_http_response(
            "HTTP/1.1 302 Found\r\nLocation: http://example.com/sub\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let resp2 = agent
            .get(&format!("http://127.0.0.1:{port2}/list.txt"))
            .call()
            .expect("ureq 2.x returns Ok(resp) for 302");
        let err2 = process_subscription_response(&origin, resp2, 0).err().unwrap();
        h2.join().unwrap();
        assert!(
            matches!(err2, CoreError::SsrfBlocked(_)),
            "expected SsrfBlocked on http:// downgrade redirect, got {err2:?}"
        );

        // 3. Valid relative 302 redirect resolves against current_url.
        let (port3, h3) = serve_single_http_response(
            "HTTP/1.1 302 Found\r\nLocation: /v2/nodes.txt\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let resp3 = agent
            .get(&format!("http://127.0.0.1:{port3}/list.txt"))
            .call()
            .expect("ureq 2.x returns Ok(resp) for 302");
        let outcome = process_subscription_response(&origin, resp3, 0).unwrap();
        h3.join().unwrap();
        match outcome {
            SubscriptionHopOutcome::Redirect(next) => {
                assert_eq!(next.as_str(), "https://sub.example.com/v2/nodes.txt");
            }
            SubscriptionHopOutcome::Body(_) => panic!("expected Redirect outcome"),
        }

        // 4. Exceeding MAX_SUBSCRIPTION_REDIRECTS returns Network error.
        let (port4, h4) = serve_single_http_response(
            "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let resp4 = agent
            .get(&format!("http://127.0.0.1:{port4}/list.txt"))
            .call()
            .expect("ureq 2.x returns Ok(resp) for 302");
        let err4 = process_subscription_response(&origin, resp4, MAX_SUBSCRIPTION_REDIRECTS)
            .err()
            .unwrap();
        h4.join().unwrap();
        assert!(matches!(err4, CoreError::Network(_)));
    }

    #[test]
    fn background_framing_defaults_and_validation() {
        let mut appearance = AppearanceSettings::default();
        assert_eq!(appearance.background.scale_pct, 100);
        assert_eq!(appearance.background.pos_x_pct, 50);
        assert_eq!(appearance.background.pos_y_pct, 50);
        assert!(validate_appearance_settings(&appearance).is_ok());

        let serialized = serde_json::to_value(&appearance.background).unwrap();
        assert_eq!(serialized["scalePct"], 100);
        assert_eq!(serialized["posXPct"], 50);
        assert_eq!(serialized["posYPct"], 50);

        appearance.background.scale_pct = 250;
        appearance.background.pos_x_pct = 0;
        appearance.background.pos_y_pct = 100;
        assert!(validate_appearance_settings(&appearance).is_ok());

        // Legacy JSON missing new framing fields must deserialize with defaults.
        let legacy: BackgroundSettings = serde_json::from_str(
            r#"{"kind":"image","presetId":"aurora","hasCustomImage":true,"imageVersion":3,"blurPx":3,"overlayOpacity":44,"surfaceOpacity":77}"#,
        )
        .unwrap();
        assert_eq!(legacy.scale_pct, 100);
        assert_eq!(legacy.pos_x_pct, 50);
        assert_eq!(legacy.pos_y_pct, 50);

        // Out-of-range values rejected.
        appearance.background.scale_pct = 99;
        assert!(validate_appearance_settings(&appearance).is_err());
        appearance.background.scale_pct = 251;
        assert!(validate_appearance_settings(&appearance).is_err());
        appearance.background.scale_pct = 150;
        appearance.background.pos_x_pct = 101;
        assert!(validate_appearance_settings(&appearance).is_err());
        appearance.background.pos_x_pct = 50;
        appearance.background.pos_y_pct = 101;
        assert!(validate_appearance_settings(&appearance).is_err());
    }
}
