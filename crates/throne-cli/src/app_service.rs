//! Testable application state and IPC service backing the unified desktop shell.
//!
//! All 19 IPC commands run against the real `throne-core` VPN runtime engine, routing
//! validator, subscription importer, Valve SDR updater, benchmark/hourly runner, and
//! diagnostics engine. No stubs, no placeholder responses, and no credential leaks in UI DTOs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
#[cfg(windows)]
use std::path::{Component, Prefix};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use throne_core::{
    atomic_write, build_live_sing_box_config, collect_status_with_context,
    default_base_dir, detect_physical_interface, ensure_dir, fetch_subscription_with_info,
    find_throne_dir, format_autostart_command, generate_clash_secret,
    import_nodes_from_text, import_nodes_from_throne_db_with_sigs,
    is_symlink_or_reparse_point_metadata, is_unc_or_network_path, load_app_settings,
    load_node_sources, load_routing_config, mask_subscription_url, merge_routing_config,
    normalize_direct_dns, normalize_subscription_ids, open_local_regular_file_verified,
    parse_proxy_uri_list, query_throne_process_info,
    quick_ping_nodes, quick_ping_nodes_with_runner, redact_public_text,
    redact_secrets_preserving_local_diagnostics, reject_reparse_points_in_existing_ancestors,
    reject_reparse_points_in_path_components, relaunch_elevated, remove_nodes_by_config_sigs,
    resolve_config_path, resolve_sing_box_exe, run_doctor, run_doctor_with_env, run_hourly_check,
    save_app_settings, save_node_sources, save_routing_config, strip_metric_prefix,
    sync_legacy_routing_fields_from_layers, sync_windows_autostart, theme_mode_for_preset,
    to_share_link, to_sing_box_outbound, update_valve_sdr_rules_with_cancel,
    validate_appearance_settings,
    validate_custom_groups, validate_local_path_syntax, validate_routing_layers,
    validate_sing_box_executable_path, validate_sing_box_path_syntax, validate_subscriptions,
    write_live_runtime_config, AppSettings, AutostartBackend, BenchmarkMode, BenchmarkReport,
    CoreError, CustomGroup, DefaultRouteAction, DoctorEnv, DoctorOptions, DoctorReport,
    HourlyCheckOptions, HourlyRunSummary, ImportNodesSummary, LayerOutbound, LiveConfigOptions,
    LiveConnection, LiveProfile, LogEntry, LogLevel, MemoryAutostartRegistry, NodeCandidate,
    NodeOwner, NodeSourceKind, NodeSourceRecord, ParseOptions, ParsedUriList, PhysicalInterface,
    ProxyProtocol, QuickPingOptions, QuickPingReport, QuickPingResult, QuickPingRunner,
    RoutingConfig, RoutingLayer, RoutingOverrides, SchedulerSnapshot, StatusSnapshot,
    SubscriptionEntry, SubscriptionUserInfo, ThroneProcessInfo, UdpGrade, UiMode, ValveSdrMeta,
    VpnConnectRequest, VpnController, VpnRuntimeSnapshot, VpnState, WindowsAutostartRegistry,
    MAX_BACKGROUND_IMAGE_BYTES, MAX_CUSTOM_GROUPS, MAX_GROUP_NAME_CHARS, MAX_GROUP_NODE_SIGS,
    MAX_IMPORT_TEXT_BYTES,
};

pub const PROXY_BACKUP_FILE: &str = "system-proxy-backup.json";
pub const DEFAULT_INITIAL_LOG_LIMIT: usize = 300;
pub const MAX_LOGS_SINCE_LIMIT: usize = 500;
pub const MAX_IPC_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_OVERSIZED_ID_SCAN_BYTES: usize = 512;
const MAX_EXTRACTED_IPC_ID_BYTES: usize = 128;
pub const MIN_MIXED_PORT: u16 = 1024;
pub const MIN_AUTO_CHECK_INTERVAL_MIN: u32 = 5;
pub const MAX_AUTO_CHECK_INTERVAL_MIN: u32 = 1440;

/// Atomic busy flags preventing concurrent duplicate execution of long-running operations.
#[derive(Debug, Default)]
pub struct BusyFlags {
    pub benchmark: AtomicBool,
    pub hourly: AtomicBool,
    pub sdr: AtomicBool,
    pub doctor: AtomicBool,
    pub subscription: AtomicBool,
    pub connecting: AtomicBool,
    pub ping: AtomicBool,
}

impl BusyFlags {
    pub fn snapshot(&self) -> BusySnapshot {
        BusySnapshot {
            benchmark: self.benchmark.load(Ordering::Acquire),
            hourly: self.hourly.load(Ordering::Acquire),
            sdr: self.sdr.load(Ordering::Acquire),
            doctor: self.doctor.load(Ordering::Acquire),
            subscription: self.subscription.load(Ordering::Acquire),
            connecting: self.connecting.load(Ordering::Acquire),
            ping: self.ping.load(Ordering::Acquire),
        }
    }

    pub fn any_busy(&self) -> bool {
        self.benchmark.load(Ordering::Acquire)
            || self.hourly.load(Ordering::Acquire)
            || self.sdr.load(Ordering::Acquire)
            || self.doctor.load(Ordering::Acquire)
            || self.subscription.load(Ordering::Acquire)
            || self.connecting.load(Ordering::Acquire)
            || self.ping.load(Ordering::Acquire)
    }

    pub fn check_busy(&self) -> bool {
        self.benchmark.load(Ordering::Acquire)
            || self.hourly.load(Ordering::Acquire)
            || self.ping.load(Ordering::Acquire)
    }
}

/// Serializable point-in-time view of [`BusyFlags`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BusySnapshot {
    pub benchmark: bool,
    pub hourly: bool,
    pub sdr: bool,
    pub doctor: bool,
    pub subscription: bool,
    pub connecting: bool,
    #[serde(default)]
    pub ping: bool,
}

/// RAII guard that releases an `AtomicBool` busy flag even on early return or panic.
struct BusyGuard<'a>(&'a AtomicBool);

impl<'a> BusyGuard<'a> {
    fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(flag))
    }
}

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Privacy-safe proxy node row sent to the desktop UI.
///
/// Strictly omits server IPs, hostnames, ports, UUIDs, passwords, public keys, and raw URIs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiNodeRow {
    pub id: u32,
    pub config_sig: String,
    pub protocol: ProxyProtocol,
    pub name: String,
    pub region: String,
    #[serde(default)]
    pub source_kind: NodeSourceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_grade: Option<UdpGrade>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dl_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub https_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_loss_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_jitter_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alive: Option<bool>,
}

/// Privacy-safe subscription summary exposed in [`AppStatePayload::subscriptions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiSubscriptionRow {
    pub id: String,
    pub name: String,
    pub masked_url: String,
    pub node_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_utc: Option<String>,
}

/// Complete state snapshot returned by `getFullState` / `snapshot` and state-mutating commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStatePayload {
    pub vpn: VpnRuntimeSnapshot,
    pub status: StatusSnapshot,
    pub settings: AppSettings,
    pub routing: RoutingConfig,
    pub physical_nic: Option<String>,
    pub nodes: Vec<UiNodeRow>,
    #[serde(default)]
    pub subscriptions: Vec<UiSubscriptionRow>,
    #[serde(default)]
    pub groups: Vec<CustomGroup>,
    pub logs: Vec<LogEntry>,
    pub connections: Vec<LiveConnection>,
    pub doctor: Option<DoctorReport>,
    pub busy: BusySnapshot,
    pub is_elevated: bool,
    pub out_dir: String,
}

/// Optional scope filter for `runBenchmark`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkScope {
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub node_sigs: Option<Vec<String>>,
}

/// Partial background update accepted by `setAppearance`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartialBackgroundSettings {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub preset_id: Option<String>,
    #[serde(default)]
    pub blur_px: Option<u8>,
    #[serde(default)]
    pub overlay_opacity: Option<u8>,
    #[serde(default)]
    pub surface_opacity: Option<u8>,
    #[serde(default, alias = "imageScale")]
    pub scale_pct: Option<u16>,
    #[serde(default, alias = "imagePosX")]
    pub pos_x_pct: Option<u8>,
    #[serde(default, alias = "imagePosY")]
    pub pos_y_pct: Option<u8>,
}

/// Partial appearance update accepted by `setAppearance`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartialAppearanceSettings {
    #[serde(default)]
    pub theme_preset: Option<String>,
    #[serde(default)]
    pub accent_color: Option<String>,
    #[serde(default)]
    pub background: Option<PartialBackgroundSettings>,
}

/// Flexible profile input accepted by `connect`, `switchProfile`, and `saveSettings`.
///
/// Supports either a tagged `LiveProfile` object (`{"kind":"gaming"}`,
/// `{"kind":"singleNode","configSig":"..."}`, `{"kind":"group","groupId":"..."}`) or a
/// string shorthand (`"gaming"`, `"work"`, `"auto"`, `"autoSelector"`, `"singleNode"`, `"group"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ProfileInput {
    Structured(LiveProfile),
    Name(String),
}

impl ProfileInput {
    pub fn resolve(
        self,
        fallback_config_sig: Option<&str>,
    ) -> std::result::Result<LiveProfile, ServiceError> {
        self.resolve_with_group(fallback_config_sig, None)
    }

    pub fn resolve_with_group(
        self,
        fallback_config_sig: Option<&str>,
        fallback_group_id: Option<&str>,
    ) -> std::result::Result<LiveProfile, ServiceError> {
        match self {
            ProfileInput::Structured(p) => {
                match &p {
                    LiveProfile::SingleNode { config_sig } if config_sig.trim().is_empty() => {
                        return Err(ServiceError::new(
                            "INVALID_ARGUMENT",
                            "singleNode profile requires a non-empty configSig.",
                        ));
                    }
                    LiveProfile::Group { group_id } if group_id.trim().is_empty() => {
                        return Err(ServiceError::new(
                            "INVALID_ARGUMENT",
                            "group profile requires a non-empty groupId.",
                        ));
                    }
                    _ => {}
                }
                Ok(p)
            }
            ProfileInput::Name(raw) => {
                parse_profile_name_with_group(&raw, fallback_config_sig, fallback_group_id)
            }
        }
    }
}

/// Parse a string profile name (`gaming`, `work`, `auto`, `autoSelector`, `singleNode`, `group`).
pub fn parse_profile_name(
    raw: &str,
    config_sig: Option<&str>,
) -> std::result::Result<LiveProfile, ServiceError> {
    parse_profile_name_with_group(raw, config_sig, None)
}

pub fn parse_profile_name_with_group(
    raw: &str,
    config_sig: Option<&str>,
    group_id: Option<&str>,
) -> std::result::Result<LiveProfile, ServiceError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "gaming" | "gaming+discord" => Ok(LiveProfile::Gaming),
        "work" | "work-stable" | "workstable" => Ok(LiveProfile::Work),
        "auto" | "autoselector" | "auto-selector" | "auto_selector" => {
            Ok(LiveProfile::AutoSelector)
        }
        "singlenode" | "single-node" | "single_node" | "single" => {
            let sig = config_sig.map(str::trim).unwrap_or("");
            if sig.is_empty() {
                return Err(ServiceError::new(
                    "INVALID_ARGUMENT",
                    "singleNode profile requires a non-empty configSig.",
                ));
            }
            Ok(LiveProfile::SingleNode {
                config_sig: sig.to_string(),
            })
        }
        "group" | "customgroup" | "custom-group" | "custom_group" => {
            let gid = group_id.map(str::trim).unwrap_or("");
            if gid.is_empty() {
                return Err(ServiceError::new(
                    "INVALID_ARGUMENT",
                    "group profile requires a non-empty groupId.",
                ));
            }
            Ok(LiveProfile::Group {
                group_id: gid.to_string(),
            })
        }
        other => Err(ServiceError::new(
            "INVALID_ARGUMENT",
            format!(
                "Unknown profile \"{other}\". Expected gaming, work, autoSelector, singleNode, or group."
            ),
        )),
    }
}

/// Partial settings update accepted by `saveSettings`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartialAppSettings {
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub ui_mode: Option<UiMode>,
    #[serde(default)]
    pub selected_profile: Option<ProfileInput>,
    #[serde(default)]
    pub tun_enabled: Option<bool>,
    #[serde(default)]
    pub system_proxy_enabled: Option<bool>,
    #[serde(default)]
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub auto_check_enabled: Option<bool>,
    #[serde(default)]
    pub auto_check_interval_min: Option<u32>,
    #[serde(default)]
    pub start_with_windows: Option<bool>,
    #[serde(default)]
    pub start_minimized: Option<bool>,
    #[serde(default)]
    pub minimize_to_tray_on_close: Option<bool>,
    #[serde(default)]
    pub auto_connect_on_start: Option<bool>,
    #[serde(default)]
    pub allow_lan: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable_string")]
    pub sing_box_path: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable_string")]
    pub nodes_path: Option<Option<String>>,
    #[serde(default)]
    pub subscription_urls: Option<Vec<SubscriptionEntry>>,
}

fn deserialize_optional_nullable_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

/// Strongly typed IPC command enum.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "payload", rename_all = "camelCase")]
pub enum IpcCommand {
    #[serde(alias = "snapshot")]
    GetFullState,
    Connect {
        #[serde(default)]
        profile: Option<ProfileInput>,
        #[serde(default, rename = "configSig")]
        config_sig: Option<String>,
        #[serde(default, rename = "groupId")]
        group_id: Option<String>,
    },
    Disconnect,
    SwitchProfile {
        profile: ProfileInput,
        #[serde(default, rename = "configSig")]
        config_sig: Option<String>,
        #[serde(default, rename = "groupId")]
        group_id: Option<String>,
    },
    SetTun {
        enabled: bool,
    },
    SetSystemProxy {
        enabled: bool,
    },
    RelaunchElevated,
    RunBenchmark {
        #[serde(default, rename = "groupId")]
        group_id: Option<String>,
        #[serde(default, rename = "subscriptionId")]
        subscription_id: Option<String>,
        #[serde(default, rename = "nodeSigs")]
        node_sigs: Option<Vec<String>>,
    },
    RunHourly,
    UpdateValveSdr,
    FetchSubscription {
        #[serde(default)]
        name: Option<String>,
        url: String,
    },
    RefreshSubscription {
        id: String,
    },
    DeleteSubscription {
        id: String,
        #[serde(default, rename = "removeNodes")]
        remove_nodes: bool,
    },
    CreateGroup {
        name: String,
        #[serde(default, rename = "nodeSigs")]
        node_sigs: Vec<String>,
    },
    RenameGroup {
        id: String,
        name: String,
    },
    DeleteGroup {
        id: String,
    },
    DeleteNode {
        #[serde(rename = "configSig", alias = "config_sig")]
        config_sig: String,
    },
    SetGroupNodes {
        id: String,
        #[serde(rename = "nodeSigs")]
        node_sigs: Vec<String>,
    },
    ImportNodesText {
        text: String,
        #[serde(default)]
        replace: bool,
    },
    ImportThroneDb {
        #[serde(default)]
        path: Option<String>,
    },
    SaveRouting {
        config: Value,
    },
    SaveSettings {
        settings: PartialAppSettings,
    },
    SetLanguage {
        lang: String,
    },
    SetTheme {
        theme: String,
    },
    SetAppearance {
        appearance: PartialAppearanceSettings,
    },
    SetBackgroundImagePath {
        path: String,
    },
    PickBackgroundImage,
    ClearBackgroundImage,
    SetAutoCheck {
        enabled: bool,
    },
    RunDoctor,
    LogsSince {
        #[serde(default, rename = "afterSeq")]
        after_seq: u64,
        #[serde(default)]
        limit: Option<usize>,
    },
    ClearLogs,
    FetchConnections,
    OpenOutputFolder,
    SetUiMode {
        mode: UiMode,
    },
    PingNodes {
        #[serde(default, rename = "groupId")]
        group_id: Option<String>,
        #[serde(default, rename = "subscriptionId")]
        subscription_id: Option<String>,
        #[serde(default, rename = "nodeSigs")]
        node_sigs: Option<Vec<String>>,
    },
    ImportFromClipboard,
    SaveRoutingLayers {
        #[serde(rename = "defaultAction")]
        default_action: DefaultRouteAction,
        layers: Vec<RoutingLayer>,
        #[serde(default, rename = "bypassLan")]
        bypass_lan: Option<bool>,
        #[serde(default, rename = "directDns")]
        direct_dns: Option<String>,
    },
    ToggleRoutingLayer {
        id: String,
        enabled: bool,
    },
    ListRunningProcesses,
    PickProcessExecutable,
}

impl IpcCommand {
    /// Commands that may block on network, subprocess startup, file dialogs, or disk I/O and
    /// must run off the desktop UI event loop.
    pub fn runs_in_background(&self) -> bool {
        matches!(
            self,
            IpcCommand::Connect { .. }
                | IpcCommand::Disconnect
                | IpcCommand::SwitchProfile { .. }
                | IpcCommand::SetTun { .. }
                | IpcCommand::SetSystemProxy { .. }
                | IpcCommand::RunBenchmark { .. }
                | IpcCommand::PingNodes { .. }
                | IpcCommand::RunHourly
                | IpcCommand::UpdateValveSdr
                | IpcCommand::FetchSubscription { .. }
                | IpcCommand::RefreshSubscription { .. }
                | IpcCommand::DeleteNode { .. }
                | IpcCommand::ImportNodesText { .. }
                | IpcCommand::ImportFromClipboard
                | IpcCommand::ImportThroneDb { .. }
                | IpcCommand::SetBackgroundImagePath { .. }
                | IpcCommand::PickBackgroundImage
                | IpcCommand::RunDoctor
                | IpcCommand::FetchConnections
                | IpcCommand::ListRunningProcesses
                | IpcCommand::PickProcessExecutable
                | IpcCommand::RelaunchElevated
        )
    }
}

/// Incoming JSON IPC message envelope from WebView2.
#[derive(Debug, Clone)]
pub struct IpcEnvelope {
    pub id: String,
    pub command: IpcCommand,
}

#[derive(Debug, Deserialize)]
struct RawIpcEnvelope {
    #[serde(default)]
    id: String,
    cmd: String,
    #[serde(default)]
    payload: Value,
}

/// Parse a JSON string literal starting at byte offset `start` (which must point to `'"'`)
/// inside `s`. Returns `Some((raw_quoted_slice, next_byte_index))` if a complete string
/// literal is found within `s`, or `None` if truncated.
fn scan_json_string_literal(s: &str, start: usize) -> Option<(&str, usize)> {
    let rest = s.get(start..)?.strip_prefix('"')?;
    let mut escaped = false;
    for (rel_idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => {
                let end = start + 1 + rel_idx + 1;
                return Some((&s[start..end], end));
            }
            _ => {}
        }
    }
    None
}

fn skip_json_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

/// Best-effort bounded JSON-depth-aware scan of only the first 512 bytes of an oversized
/// IPC body for a top-level `"id":"..."` key at object depth `1`, without parsing or
/// allocating the full payload and without splitting UTF-8 codepoints.
///
/// Nested keys (e.g. `"payload":{"subscriptionUrls":[{"id":"sub-1"}]}`) and string values
/// containing `"id"` are strictly ignored.
pub fn extract_bounded_ipc_id(raw: &str) -> Option<String> {
    let limit = raw.floor_char_boundary(raw.len().min(MAX_OVERSIZED_ID_SCAN_BYTES));
    let head = &raw[..limit];
    let bytes = head.as_bytes();

    let mut i = skip_json_ws(bytes, 0);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;

    let mut depth: usize = 1;
    let mut expecting_root_key = true;

    while i < bytes.len() {
        if depth == 1 {
            i = skip_json_ws(bytes, i);
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'}' => break,
                b',' => {
                    expecting_root_key = true;
                    i += 1;
                }
                b':' => {
                    expecting_root_key = false;
                    i += 1;
                }
                b'{' | b'[' => {
                    expecting_root_key = false;
                    depth += 1;
                    i += 1;
                }
                b'"' => {
                    let (quoted, next_i) = scan_json_string_literal(head, i)?;
                    i = next_i;
                    if expecting_root_key {
                        expecting_root_key = false;
                        if let Ok(key) = serde_json::from_str::<String>(quoted) {
                            if key == "id" {
                                i = skip_json_ws(bytes, i);
                                if bytes.get(i) != Some(&b':') {
                                    return None;
                                }
                                i = skip_json_ws(bytes, i + 1);
                                if bytes.get(i) != Some(&b'"') {
                                    return None;
                                }
                                let (val_quoted, _) = scan_json_string_literal(head, i)?;
                                if val_quoted.len().saturating_sub(2) > MAX_EXTRACTED_IPC_ID_BYTES {
                                    return None;
                                }
                                if let Ok(id) = serde_json::from_str::<String>(val_quoted) {
                                    if !id.is_empty() {
                                        return Some(id);
                                    }
                                }
                                return None;
                            }
                        }
                    }
                }
                _ => {
                    // Advance one UTF-8 character for primitive tokens (numbers, booleans, null).
                    let ch = head[i..].chars().next()?;
                    i += ch.len_utf8();
                }
            }
        } else {
            match bytes[i] {
                b'"' => {
                    let (_, next_i) = scan_json_string_literal(head, i)?;
                    i = next_i;
                }
                b'{' | b'[' => {
                    depth += 1;
                    i += 1;
                }
                b'}' | b']' => {
                    depth -= 1;
                    i += 1;
                }
                _ => {
                    let ch = head[i..].chars().next()?;
                    i += ch.len_utf8();
                }
            }
        }
    }
    None
}

/// Parse an incoming IPC JSON message while tolerating omitted, `null`, or `{}` payloads
/// for parameterless commands as well as direct or wrapped `saveRouting`/`saveSettings` objects.
pub fn parse_ipc_envelope(raw: &str) -> std::result::Result<IpcEnvelope, (String, ServiceError)> {
    if raw.len() > MAX_IPC_ENVELOPE_BYTES {
        return Err((
            extract_bounded_ipc_id(raw).unwrap_or_default(),
            ServiceError::new(
                "PAYLOAD_TOO_LARGE",
                format!("IPC JSON envelope exceeds maximum size of {MAX_IPC_ENVELOPE_BYTES} bytes."),
            ),
        ));
    }
    let env: RawIpcEnvelope = serde_json::from_str(raw).map_err(|e| {
        (
            String::new(),
            ServiceError::new("INVALID_PAYLOAD", format!("Invalid IPC JSON envelope: {e}")),
        )
    })?;
    let id = env.id.clone();
    let payload = match env.payload {
        Value::Null => json!({}),
        other => other,
    };

    let map_payload_err = |e: serde_json::Error| {
        (
            id.clone(),
            ServiceError::new("INVALID_PAYLOAD", format!("Invalid payload for {}: {e}", env.cmd)),
        )
    };

    let command = match env.cmd.as_str() {
        "getFullState" | "snapshot" => IpcCommand::GetFullState,
        "connect" => {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct P {
                #[serde(default)]
                profile: Option<ProfileInput>,
                #[serde(default)]
                config_sig: Option<String>,
                #[serde(default)]
                group_id: Option<String>,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::Connect {
                profile: p.profile,
                config_sig: p.config_sig,
                group_id: p.group_id,
            }
        }
        "disconnect" => IpcCommand::Disconnect,
        "switchProfile" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                profile: ProfileInput,
                #[serde(default)]
                config_sig: Option<String>,
                #[serde(default)]
                group_id: Option<String>,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::SwitchProfile {
                profile: p.profile,
                config_sig: p.config_sig,
                group_id: p.group_id,
            }
        }
        "setTun" => {
            #[derive(Deserialize)]
            struct P {
                enabled: bool,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::SetTun { enabled: p.enabled }
        }
        "setSystemProxy" => {
            #[derive(Deserialize)]
            struct P {
                enabled: bool,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::SetSystemProxy { enabled: p.enabled }
        }
        "relaunchElevated" => IpcCommand::RelaunchElevated,
        "runBenchmark" => {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct P {
                #[serde(default)]
                group_id: Option<String>,
                #[serde(default)]
                subscription_id: Option<String>,
                #[serde(default)]
                node_sigs: Option<Vec<String>>,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::RunBenchmark {
                group_id: p.group_id,
                subscription_id: p.subscription_id,
                node_sigs: p.node_sigs,
            }
        }
        "runHourly" => IpcCommand::RunHourly,
        "updateValveSdr" => IpcCommand::UpdateValveSdr,
        "fetchSubscription" => {
            #[derive(Deserialize)]
            struct P {
                #[serde(default)]
                name: Option<String>,
                url: String,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::FetchSubscription {
                name: p.name,
                url: p.url,
            }
        }
        "refreshSubscription" => {
            #[derive(Deserialize)]
            struct P {
                id: String,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::RefreshSubscription { id: p.id }
        }
        "deleteSubscription" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                id: String,
                #[serde(default)]
                remove_nodes: bool,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::DeleteSubscription {
                id: p.id,
                remove_nodes: p.remove_nodes,
            }
        }
        "createGroup" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                name: String,
                #[serde(default)]
                node_sigs: Vec<String>,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::CreateGroup {
                name: p.name,
                node_sigs: p.node_sigs,
            }
        }
        "renameGroup" => {
            #[derive(Deserialize)]
            struct P {
                id: String,
                name: String,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::RenameGroup {
                id: p.id,
                name: p.name,
            }
        }
        "deleteGroup" => {
            #[derive(Deserialize)]
            struct P {
                id: String,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::DeleteGroup { id: p.id }
        }
        "deleteNode" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                #[serde(alias = "config_sig")]
                config_sig: String,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::DeleteNode {
                config_sig: p.config_sig,
            }
        }
        "setGroupNodes" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                id: String,
                node_sigs: Vec<String>,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::SetGroupNodes {
                id: p.id,
                node_sigs: p.node_sigs,
            }
        }
        "importNodesText" => {
            #[derive(Deserialize)]
            struct P {
                text: String,
                #[serde(default)]
                replace: bool,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::ImportNodesText {
                text: p.text,
                replace: p.replace,
            }
        }
        "importThroneDb" => {
            #[derive(Deserialize, Default)]
            struct P {
                #[serde(default)]
                path: Option<String>,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::ImportThroneDb { path: p.path }
        }
        "saveRouting" => {
            let config = if let Some(inner) = payload.get("config") {
                inner.clone()
            } else {
                payload
            };
            IpcCommand::SaveRouting { config }
        }
        "saveSettings" => {
            let inner = if let Some(s) = payload.get("settings") {
                s.clone()
            } else {
                payload
            };
            let settings: PartialAppSettings =
                serde_json::from_value(inner).map_err(map_payload_err)?;
            IpcCommand::SaveSettings { settings }
        }
        "setLanguage" => {
            #[derive(Deserialize)]
            struct P {
                lang: String,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::SetLanguage { lang: p.lang }
        }
        "setTheme" => {
            #[derive(Deserialize)]
            struct P {
                theme: String,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::SetTheme { theme: p.theme }
        }
        "setAppearance" => {
            let inner = if let Some(a) = payload.get("appearance") {
                a.clone()
            } else {
                payload
            };
            let appearance: PartialAppearanceSettings =
                serde_json::from_value(inner).map_err(map_payload_err)?;
            IpcCommand::SetAppearance { appearance }
        }
        "setBackgroundImagePath" => {
            #[derive(Deserialize)]
            struct P {
                path: String,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::SetBackgroundImagePath { path: p.path }
        }
        "pickBackgroundImage" => IpcCommand::PickBackgroundImage,
        "clearBackgroundImage" => IpcCommand::ClearBackgroundImage,
        "setAutoCheck" => {
            #[derive(Deserialize)]
            struct P {
                enabled: bool,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::SetAutoCheck { enabled: p.enabled }
        }
        "runDoctor" => IpcCommand::RunDoctor,
        "logsSince" => {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct P {
                #[serde(default)]
                after_seq: u64,
                #[serde(default)]
                limit: Option<usize>,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::LogsSince {
                after_seq: p.after_seq,
                limit: p.limit,
            }
        }
        "clearLogs" => IpcCommand::ClearLogs,
        "fetchConnections" => IpcCommand::FetchConnections,
        "openOutputFolder" => IpcCommand::OpenOutputFolder,
        "setUiMode" => {
            #[derive(Deserialize)]
            struct P {
                mode: UiMode,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::SetUiMode { mode: p.mode }
        }
        "pingNodes" => {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct P {
                #[serde(default)]
                group_id: Option<String>,
                #[serde(default)]
                subscription_id: Option<String>,
                #[serde(default)]
                node_sigs: Option<Vec<String>>,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::PingNodes {
                group_id: p.group_id,
                subscription_id: p.subscription_id,
                node_sigs: p.node_sigs,
            }
        }
        "importFromClipboard" => IpcCommand::ImportFromClipboard,
        "saveRoutingLayers" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct P {
                #[serde(default)]
                default_action: DefaultRouteAction,
                layers: Vec<RoutingLayer>,
                #[serde(default)]
                bypass_lan: Option<bool>,
                #[serde(default)]
                direct_dns: Option<String>,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::SaveRoutingLayers {
                default_action: p.default_action,
                layers: p.layers,
                bypass_lan: p.bypass_lan,
                direct_dns: p.direct_dns,
            }
        }
        "toggleRoutingLayer" => {
            #[derive(Deserialize)]
            struct P {
                id: String,
                enabled: bool,
            }
            let p: P = serde_json::from_value(payload).map_err(map_payload_err)?;
            IpcCommand::ToggleRoutingLayer {
                id: p.id,
                enabled: p.enabled,
            }
        }
        "listRunningProcesses" => IpcCommand::ListRunningProcesses,
        "pickProcessExecutable" => IpcCommand::PickProcessExecutable,
        other => {
            return Err((
                id,
                ServiceError::new("INVALID_COMMAND", format!("Unknown IPC command \"{other}\".")),
            ));
        }
    };

    Ok(IpcEnvelope { id, command })
}

/// Structured service error returned over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceError {
    pub code: String,
    pub message: String,
}

impl ServiceError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        let raw = message.into();
        Self {
            code: code.into(),
            message: redact_public_text(&raw),
        }
    }

    pub fn from_core(err: CoreError) -> Self {
        let code = match &err {
            CoreError::ElevationRequired(_) => "ELEVATION_REQUIRED",
            CoreError::SsrfBlocked(_) => "SSRF_BLOCKED",
            CoreError::InvalidArgument(_)
            | CoreError::InvalidRoutingConfig(_)
            | CoreError::InvalidCidr(_)
            | CoreError::Regex(_)
            | CoreError::Url(_) => "INVALID_ARGUMENT",
            CoreError::NodeSource(_) => "NO_NODES",
            CoreError::VpnState(_)
            | CoreError::ClashApi(_)
            | CoreError::SystemProxy(_)
            | CoreError::Process(_) => "VPN_ERROR",
            CoreError::Network(_) => "NETWORK_ERROR",
            CoreError::Benchmark(_) | CoreError::ConfigSigMismatch(_) => "BENCHMARK_ERROR",
            CoreError::Io(_) => "IO_ERROR",
            _ => "INTERNAL_ERROR",
        };
        Self::new(code, redact_public_text(&err.to_string()))
    }
}

/// Wire reply sent back to WebView2 via `window.__throneReceive(json)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcReply {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

impl IpcReply {
    pub fn ok(id: impl Into<String>, payload: Value) -> Self {
        Self {
            id: id.into(),
            ok: true,
            code: None,
            error: None,
            payload: Some(payload),
        }
    }

    pub fn err(id: impl Into<String>, err: ServiceError) -> Self {
        Self {
            id: id.into(),
            ok: false,
            code: Some(err.code),
            error: Some(err.message),
            payload: None,
        }
    }
}

/// Side effects reported by [`AppService::execute_command`] so the desktop shell can
/// synchronize the Win32 tray icon, language, scheduler, or initiate clean shutdown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandEffects {
    pub quit_app: bool,
    pub refresh_tray: bool,
    pub broadcast_state: bool,
}

/// Outcome of executing an IPC command through [`AppService`].
#[derive(Debug, Clone)]
pub struct CommandOutcome {
    pub reply: IpcReply,
    pub effects: CommandEffects,
}

struct IsolatedDoctorEnv {
    sing_box: Option<PathBuf>,
    nic: Option<PhysicalInterface>,
}

impl DoctorEnv for IsolatedDoctorEnv {
    fn find_sing_box(&self, explicit: Option<&Path>) -> Option<PathBuf> {
        explicit
            .map(Path::to_path_buf)
            .filter(|p| p.is_file())
            .or_else(|| self.sing_box.clone())
    }

    fn find_throne(&self, _explicit: Option<&Path>) -> Option<PathBuf> {
        None
    }

    fn is_throne_running(&self) -> bool {
        false
    }

    fn detect_interface(&self, _explicit: Option<&str>) -> throne_core::Result<Option<PhysicalInterface>> {
        Ok(self.nic.clone())
    }
}

/// Resolve the active `nodes.txt` path (explicit setting -> `out_dir/nodes.txt` -> `base_dir/nodes.txt`).
fn resolve_active_nodes_file(
    settings: &Mutex<AppSettings>,
    out_dir: &Path,
    base_dir: &Path,
    isolated: bool,
) -> Option<PathBuf> {
    let configured = settings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .nodes_path
        .clone()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(path_str) = configured {
        let p = PathBuf::from(path_str);
        let full = if p.is_absolute() {
            p
        } else {
            base_dir.join(p)
        };
        if full.is_file() {
            return Some(full);
        }
    }
    let in_out = out_dir.join("nodes.txt");
    if in_out.is_file() {
        return Some(in_out);
    }
    if !isolated {
        let in_base = base_dir.join("nodes.txt");
        if in_base.is_file() {
            return Some(in_base);
        }
    }
    None
}

/// Strictly resolve the active `nodes.txt` path for benchmark publication, refusing to mask
/// non-`NotFound` filesystem/permission errors or non-regular-file targets (e.g. a directory)
/// behind `Path::is_file()`.
///
/// - Configured external `nodes_path`:
///   - `Ok(m)` with `m.is_file()` -> `Ok(p)`
///   - `Ok(m)` with `!m.is_file()` -> `Err(CoreError::Io(...))`
///   - `Err(e)` with `ErrorKind::NotFound` -> fall back to local `out_dir/nodes.txt` (or `base_dir/nodes.txt`)
///   - Any other `Err(e)` (e.g. `PermissionDenied` / inaccessible path) -> `Err(CoreError::Io(e))`
fn resolve_active_nodes_file_strict(
    settings: &Mutex<AppSettings>,
    out_dir: &Path,
    base_dir: &Path,
    isolated: bool,
) -> throne_core::Result<PathBuf> {
    let configured = settings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .nodes_path
        .clone()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(path_str) = configured {
        let p = PathBuf::from(path_str);
        let full = if p.is_absolute() {
            p
        } else {
            base_dir.join(p)
        };
        match fs::metadata(&full) {
            Ok(m) if m.is_file() => return Ok(full),
            Ok(_) => {
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "Configured nodes_path is not a regular file: {}",
                        full.display()
                    ),
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(CoreError::Io(e)),
        }
    }

    let in_out = out_dir.join("nodes.txt");
    match fs::metadata(&in_out) {
        Ok(m) if m.is_file() => return Ok(in_out),
        Ok(_) => {
            return Err(CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Active nodes file path is not a regular file: {}",
                    in_out.display()
                ),
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CoreError::Io(e)),
    }

    if !isolated {
        let in_base = base_dir.join("nodes.txt");
        match fs::metadata(&in_base) {
            Ok(m) if m.is_file() => return Ok(in_base),
            Ok(_) => {
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "Active nodes file path is not a regular file: {}",
                        in_base.display()
                    ),
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(CoreError::Io(e)),
        }
    }

    Ok(in_out)
}

#[derive(Debug, Clone)]
struct QuickPingCacheEntry {
    result: QuickPingResult,
    generation: u64,
    recorded_at_utc: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct MetricsCacheState {
    quick_pings: HashMap<String, QuickPingCacheEntry>,
    last_bench_gen_by_sig: HashMap<String, u64>,
    last_full_bench_gen: u64,
}

#[derive(Debug, Clone)]
struct CachedCandidates {
    path: PathBuf,
    content_sha256: [u8; 32],
    candidates: Vec<NodeCandidate>,
    /// Pre-sanitized `(clean_name, inferred_region)` parallel to `candidates` so repeated
    /// `full_state()` calls skip re-running redaction regexes across 400+ unchanged nodes.
    ui_meta: Vec<(String, String)>,
}

const THRONE_PROCESS_CACHE_TTL: Duration = Duration::from_secs(5);

/// Core stateful application service bridging WebView2 IPC + Win32 tray with `throne-core`.
pub struct AppService {
    out_dir: PathBuf,
    base_dir: PathBuf,
    isolated: bool,
    controller: Arc<VpnController>,
    settings: Arc<Mutex<AppSettings>>,
    node_sources: Mutex<BTreeMap<String, NodeSourceRecord>>,
    nodes_lock: Arc<Mutex<()>>,
    background_lock: Mutex<()>,
    busy: BusyFlags,
    last_doctor: Mutex<Option<DoctorReport>>,
    auto_check_enabled: AtomicBool,
    cached_nic: Mutex<Option<Option<String>>>,
    candidates_cache: Mutex<Option<CachedCandidates>>,
    throne_process_cache: Mutex<Option<(Instant, ThroneProcessInfo)>>,
    shutting_down: Arc<AtomicBool>,
    startup_warnings: Mutex<Vec<String>>,
    autostart: Arc<dyn AutostartBackend>,
    metrics_gen: AtomicU64,
    metrics_cache: Mutex<MetricsCacheState>,
    vpn_op_gen: AtomicU64,
    /// Serializes `vpn_op_gen` reservations against final `selected_profile`/`tun_enabled`
    /// commits (fast critical section only — NEVER held across slow controller I/O).
    vpn_op_commit_lock: Mutex<()>,
    /// Serializes controller `disconnect()` transitions across background VPN workers so a
    /// superseded `setTun`/`switchProfile`/`disconnect` cannot interleave teardown with a newer
    /// lifecycle transition while keeping UI-thread `reserve_vpn_op_gen()` non-blocking.
    vpn_lifecycle_lock: Mutex<()>,
    clipboard_override: Mutex<Option<String>>,
    running_processes_override: Mutex<Option<Vec<RunningProcessEntry>>>,
    picked_executable_override: Mutex<Option<Option<String>>>,
    process_icon_cache: Mutex<ProcessIconCache>,
}

/// In-memory bounded PNG cache for process icons together with the currently active snapshot's
/// pinned keys (`<= MAX_RUNNING_PROCESSES = 400 < MAX_PROCESS_ICON_CACHE = 512`) so neither
/// `pickProcessExecutable` nor concurrent refreshes can evict a process whose `hasIcon` is `true`.
#[derive(Debug, Default)]
pub struct ProcessIconCache {
    pub entries: HashMap<String, Option<Vec<u8>>>,
    pub pinned_keys: std::collections::HashSet<String>,
}

impl ProcessIconCache {
    pub fn set_pinned_keys(&mut self, keys: std::collections::HashSet<String>) {
        self.pinned_keys = keys;
    }

    /// Insert into the bounded icon cache while preserving `pinned_keys` and `extra_keep`.
    /// When `preserve_existing_some` is true, a `None` insertion never overwrites an existing `Some(png)`.
    pub fn insert_preserving(
        &mut self,
        key: String,
        png: Option<Vec<u8>>,
        extra_keep: Option<&std::collections::HashSet<String>>,
        preserve_existing_some: bool,
    ) -> bool {
        if preserve_existing_some && png.is_none() {
            if let Some(Some(_)) = self.entries.get(&key) {
                return true;
            }
        }
        if self.entries.len() >= MAX_PROCESS_ICON_CACHE && !self.entries.contains_key(&key) {
            // 1. Prefer evicting entries outside both pinned_keys and extra_keep.
            let victim = self
                .entries
                .keys()
                .find(|k| {
                    !self.pinned_keys.contains(*k)
                        && extra_keep.map_or(true, |ek| !ek.contains(*k))
                })
                .cloned()
                // 2. Fallback (e.g. concurrent refresh union > 512): evict something not in extra_keep.
                .or_else(|| {
                    self.entries
                        .keys()
                        .find(|k| extra_keep.map_or(true, |ek| !ek.contains(*k)))
                        .cloned()
                });
            if let Some(v) = victim {
                self.entries.remove(&v);
            }
        }
        let has_icon = png.is_some();
        self.entries.insert(key, png);
        has_icon
    }

    /// Atomically pin `active_keys` and publish all icon entries for the snapshot (both Phase-1
    /// cached hits retained locally and Phase-2 newly extracted icons), guaranteeing that every
    /// item marked `has_icon = true` is present in `entries` even if another concurrent refresh
    /// rotated `pinned_keys` between Phase 1 and Phase 2.
    pub fn publish_snapshot(
        &mut self,
        items: &mut [RunningProcessEntry],
        snapshot_icons: Vec<(usize, String, Option<Vec<u8>>)>,
    ) {
        let active_keys: std::collections::HashSet<String> =
            items.iter().map(|i| i.name.to_lowercase()).collect();
        self.set_pinned_keys(active_keys.clone());
        for (idx, key, png) in snapshot_icons {
            let has_icon = self.insert_preserving(key, png, Some(&active_keys), true);
            if let Some(item) = items.get_mut(idx) {
                item.has_icon = has_icon;
            }
        }
    }
}

/// Deduplicated running application/process entry exposed to the Routing Layer process picker.
/// Intentionally omits window titles, full disk paths, and command-line arguments to prevent
/// leaking private URLs, document paths, or secrets into the WebView.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningProcessEntry {
    pub name: String,
    pub has_window: bool,
    pub instance_count: u32,
    #[serde(default)]
    pub has_icon: bool,
}

impl AppService {
    /// Create a production `AppService` backed by the given output directory and `VpnController`.
    pub fn new(out_dir: PathBuf, controller: Arc<VpnController>) -> Self {
        let base_dir = default_base_dir();
        let settings = load_app_settings(&out_dir).unwrap_or_default();
        let node_sources = load_node_sources(&out_dir).unwrap_or_default();
        let auto_check = settings.auto_check_enabled;
        Self {
            out_dir,
            base_dir,
            isolated: false,
            controller,
            settings: Arc::new(Mutex::new(settings)),
            node_sources: Mutex::new(node_sources),
            nodes_lock: Arc::new(Mutex::new(())),
            background_lock: Mutex::new(()),
            busy: BusyFlags::default(),
            last_doctor: Mutex::new(None),
            auto_check_enabled: AtomicBool::new(auto_check),
            cached_nic: Mutex::new(None),
            candidates_cache: Mutex::new(None),
            throne_process_cache: Mutex::new(None),
            shutting_down: Arc::new(AtomicBool::new(false)),
            startup_warnings: Mutex::new(Vec::new()),
            autostart: Arc::new(WindowsAutostartRegistry),
            metrics_gen: AtomicU64::new(0),
            metrics_cache: Mutex::new(MetricsCacheState::default()),
            vpn_op_gen: AtomicU64::new(0),
            vpn_op_commit_lock: Mutex::new(()),
            vpn_lifecycle_lock: Mutex::new(()),
            clipboard_override: Mutex::new(None),
            running_processes_override: Mutex::new(None),
            picked_executable_override: Mutex::new(None),
            process_icon_cache: Mutex::new(ProcessIconCache::default()),
        }
    }

    /// Create an isolated `AppService` for hermetic offline tests.
    ///
    /// Never probes host PowerShell adapters, host `PATH`, host Throne processes, host Registry, or
    /// workspace files outside `out_dir`.
    pub fn new_isolated(
        out_dir: PathBuf,
        controller: Arc<VpnController>,
        physical_nic: Option<String>,
    ) -> Self {
        let settings = load_app_settings(&out_dir).unwrap_or_default();
        let node_sources = load_node_sources(&out_dir).unwrap_or_default();
        let auto_check = settings.auto_check_enabled;
        Self {
            base_dir: out_dir.clone(),
            out_dir,
            isolated: true,
            controller,
            settings: Arc::new(Mutex::new(settings)),
            node_sources: Mutex::new(node_sources),
            nodes_lock: Arc::new(Mutex::new(())),
            background_lock: Mutex::new(()),
            busy: BusyFlags::default(),
            last_doctor: Mutex::new(None),
            auto_check_enabled: AtomicBool::new(auto_check),
            cached_nic: Mutex::new(Some(physical_nic)),
            candidates_cache: Mutex::new(None),
            throne_process_cache: Mutex::new(None),
            shutting_down: Arc::new(AtomicBool::new(false)),
            startup_warnings: Mutex::new(Vec::new()),
            autostart: Arc::new(MemoryAutostartRegistry::new()),
            metrics_gen: AtomicU64::new(0),
            metrics_cache: Mutex::new(MetricsCacheState::default()),
            vpn_op_gen: AtomicU64::new(0),
            vpn_op_commit_lock: Mutex::new(()),
            vpn_lifecycle_lock: Mutex::new(()),
            clipboard_override: Mutex::new(None),
            running_processes_override: Mutex::new(None),
            picked_executable_override: Mutex::new(None),
            process_icon_cache: Mutex::new(ProcessIconCache::default()),
        }
    }

    /// Inject a custom autostart registry backend (used by hermetic tests).
    pub fn with_autostart_backend(mut self, backend: Arc<dyn AutostartBackend>) -> Self {
        self.autostart = backend;
        self
    }

    /// Override clipboard content in isolated tests so tests never read or modify the host clipboard.
    pub fn set_clipboard_override(&self, text: Option<String>) {
        *self.clipboard_override.lock().unwrap() = text;
    }

    /// Override running process list in isolated tests so tests never depend on host processes.
    pub fn set_running_processes_override(&self, list: Option<Vec<RunningProcessEntry>>) {
        *self.running_processes_override.lock().unwrap() = list;
    }

    /// Override `.exe` file dialog selection in isolated tests (`Some(Some(path))` = picked,
    /// `Some(None)` = cancelled, `None` = clear override).
    pub fn set_picked_executable_override(&self, picked: Option<Option<String>>) {
        *self.picked_executable_override.lock().unwrap() = picked;
    }

    /// Retrieve cached 32x32 PNG icon bytes for a validated `.exe` process name (case-insensitive).
    pub fn get_process_icon_png(&self, process_name: &str) -> Option<Vec<u8>> {
        let valid = extract_valid_process_exe_name(process_name, false).ok()?;
        let key = valid.to_lowercase();
        let cache = self.process_icon_cache.lock().unwrap();
        cache.entries.get(&key).and_then(|v| v.clone())
    }

    /// Pin active snapshot keys so subsequent single insertions (e.g. from `pickProcessExecutable`)
    /// never evict any active `hasIcon: true` process.
    pub fn set_pinned_process_icon_keys(&self, keys: std::collections::HashSet<String>) {
        let mut cache = self.process_icon_cache.lock().unwrap();
        cache.set_pinned_keys(keys);
    }

    /// Insert or clear a cached process icon entry (also used by hermetic tests).
    /// Preserves all currently pinned snapshot keys stored under the same mutex.
    pub fn set_process_icon_cache_entry(&self, process_name: &str, png: Option<Vec<u8>>) {
        let Ok(valid) = extract_valid_process_exe_name(process_name, false) else {
            return;
        };
        let key = valid.to_lowercase();
        let mut cache = self.process_icon_cache.lock().unwrap();
        let _ = cache.insert_preserving(key, png, None, false);
    }

    /// Cache an icon extracted from `pickProcessExecutable` without overwriting an already-cached
    /// valid PNG with `None`. Returns whether a valid icon is cached after the update.
    pub fn cache_picked_process_icon(&self, process_name: &str, png: Option<Vec<u8>>) -> bool {
        let Ok(valid) = extract_valid_process_exe_name(process_name, false) else {
            return false;
        };
        let key = valid.to_lowercase();
        let mut cache = self.process_icon_cache.lock().unwrap();
        cache.insert_preserving(key, png, None, true)
    }

    /// Returns `true` if at least one valid proxy candidate is currently available.
    pub fn has_nodes(&self) -> bool {
        !self.load_candidates().is_empty()
    }

    pub fn out_dir(&self) -> &Path {
        &self.out_dir
    }

    pub fn nodes_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.nodes_lock)
    }

    pub fn controller(&self) -> &Arc<VpnController> {
        &self.controller
    }

    /// Signal application shutdown across both `AppService` and `VpnController` so no
    /// in-flight or late worker can spawn `sing-box` or enable the Windows system proxy.
    pub fn begin_shutdown(&self) {
        {
            let _lock = self.vpn_op_commit_lock.lock().unwrap();
            self.vpn_op_gen.fetch_add(1, Ordering::SeqCst);
            self.shutting_down.store(true, Ordering::SeqCst);
        }
        self.controller.signal_shutdown();
    }

    /// Monotonic VPN operation generation incremented on connect, disconnect, profile switch,
    /// and shutdown to cancel superseded in-flight connection preparations.
    pub fn vpn_op_gen(&self) -> u64 {
        self.vpn_op_gen.load(Ordering::SeqCst)
    }

    /// Synchronously reserve the next VPN operation generation at command acceptance time
    /// (BEFORE spawning a background worker thread) so any later `disconnect` or `switchProfile`
    /// deterministically supersedes an accepted-but-not-yet-started `connect`.
    pub fn reserve_vpn_op_gen(&self) -> u64 {
        let _lock = self.vpn_op_commit_lock.lock().unwrap();
        self.vpn_op_gen.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Atomically check whether startup auto-connect is still eligible (`vpn_op_gen == 0`,
    /// not shutting down, and `Disconnected`) and reserve its generation synchronously before
    /// spawning the worker thread.
    pub fn try_reserve_auto_connect_gen(&self) -> Option<u64> {
        let _lock = self.vpn_op_commit_lock.lock().unwrap();
        if self.is_shutting_down()
            || self.vpn_op_gen.load(Ordering::SeqCst) != 0
            || !matches!(self.controller.snapshot().state, VpnState::Disconnected)
        {
            return None;
        }
        Some(self.vpn_op_gen.fetch_add(1, Ordering::SeqCst) + 1)
    }

    /// Returns `true` only if no user disconnect/connect/profile-switch has occurred yet and
    /// the VPN controller is still `Disconnected` (prevents startup auto-connect race).
    pub fn should_auto_connect_on_start(&self) -> bool {
        !self.is_shutting_down()
            && self.vpn_op_gen.load(Ordering::SeqCst) == 0
            && matches!(self.controller.snapshot().state, VpnState::Disconnected)
    }

    /// Allocate a monotonic generation token for quick-ping / benchmark / hourly metric writes.
    pub fn begin_metrics_generation(&self) -> u64 {
        self.metrics_gen.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Commit quick-ping results for `generation`, refusing to overwrite fresher benchmark,
    /// hourly, or newer quick-ping entries.
    pub fn record_quick_ping_results(&self, generation: u64, results: &[QuickPingResult]) {
        let now = Utc::now();
        let mut state = self.metrics_cache.lock().unwrap();
        for item in results {
            if item.config_sig.is_empty() {
                continue;
            }
            let sig_bench_gen = state
                .last_bench_gen_by_sig
                .get(&item.config_sig)
                .copied()
                .unwrap_or(0);
            let floor_gen = state.last_full_bench_gen.max(sig_bench_gen);
            if generation < floor_gen {
                continue;
            }
            if let Some(existing) = state.quick_pings.get(&item.config_sig) {
                if existing.generation > generation {
                    continue;
                }
            }
            state.quick_pings.insert(
                item.config_sig.clone(),
                QuickPingCacheEntry {
                    result: item.clone(),
                    generation,
                    recorded_at_utc: now,
                },
            );
        }
    }

    /// Invalidate stale quick-ping cache entries superseded by a benchmark or hourly run at
    /// `generation`. When `tested_sigs` is `Some`, only those actually-tested signatures are
    /// invalidated; when `None` (full benchmark or hourly check), all older entries are cleared.
    pub fn invalidate_quick_pings_after_benchmark(
        &self,
        generation: u64,
        tested_sigs: Option<&[String]>,
    ) {
        let mut state = self.metrics_cache.lock().unwrap();
        if let Some(sigs) = tested_sigs {
            for sig in sigs {
                if sig.is_empty() {
                    continue;
                }
                let entry_gen = state.last_bench_gen_by_sig.entry(sig.clone()).or_insert(0);
                if generation > *entry_gen {
                    *entry_gen = generation;
                }
                if let Some(existing) = state.quick_pings.get(sig) {
                    if existing.generation <= generation {
                        state.quick_pings.remove(sig);
                    }
                }
            }
        } else {
            if generation > state.last_full_bench_gen {
                state.last_full_bench_gen = generation;
            }
            state
                .quick_pings
                .retain(|_, existing| existing.generation > generation);
        }
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire) || self.controller.is_shutting_down()
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutting_down)
    }

    pub fn startup_warnings(&self) -> Vec<String> {
        self.startup_warnings.lock().unwrap().clone()
    }

    pub fn proxy_backup_path(&self) -> PathBuf {
        self.out_dir.join(PROXY_BACKUP_FILE)
    }

    pub fn recover_stale_proxy(&self) -> throne_core::Result<bool> {
        match self.controller.recover_stale_proxy(&self.proxy_backup_path()) {
            Ok(recovered) => {
                self.startup_warnings
                    .lock()
                    .unwrap()
                    .retain(|w| !w.contains("stale system proxy"));
                Ok(recovered)
            }
            Err(err) => {
                let warning = redact_public_text(&format!(
                    "Failed to recover stale system proxy settings (backup kept for retry): {err}"
                ));
                let mut warnings = self.startup_warnings.lock().unwrap();
                if !warnings.contains(&warning) {
                    warnings.push(warning);
                }
                Err(err)
            }
        }
    }

    pub fn is_elevated(&self) -> bool {
        self.controller.snapshot().is_elevated
    }

    pub fn busy_snapshot(&self) -> BusySnapshot {
        self.busy.snapshot()
    }

    pub fn any_busy(&self) -> bool {
        self.busy.any_busy()
    }

    pub fn is_check_busy(&self) -> bool {
        self.busy.check_busy()
    }

    pub fn auto_check_enabled(&self) -> bool {
        self.auto_check_enabled.load(Ordering::Acquire)
    }

    pub fn auto_check_interval(&self) -> Duration {
        let mins = self
            .settings
            .lock()
            .unwrap()
            .auto_check_interval_min
            .clamp(MIN_AUTO_CHECK_INTERVAL_MIN, MAX_AUTO_CHECK_INTERVAL_MIN);
        Duration::from_secs(u64::from(mins) * 60)
    }

    pub fn settings_snapshot(&self) -> AppSettings {
        self.settings.lock().unwrap().clone()
    }

    pub fn is_russian(&self) -> bool {
        self.settings
            .lock()
            .unwrap()
            .lang
            .eq_ignore_ascii_case("ru")
    }

    pub fn physical_nic(&self) -> Option<String> {
        let mut guard = self.cached_nic.lock().unwrap();
        if let Some(ref cached) = *guard {
            return cached.clone();
        }
        let detected = detect_physical_interface(None)
            .ok()
            .flatten()
            .map(|p| p.interface_name);
        *guard = Some(detected.clone());
        detected
    }

    pub fn refresh_physical_nic(&self) -> Option<String> {
        if self.isolated {
            return self.physical_nic();
        }
        let detected = detect_physical_interface(None)
            .ok()
            .flatten()
            .map(|p| p.interface_name);
        *self.cached_nic.lock().unwrap() = Some(detected.clone());
        detected
    }

    /// Resolve the active `nodes.txt` path (explicit setting -> `out_dir/nodes.txt` -> `base_dir/nodes.txt`).
    pub fn resolved_nodes_file(&self) -> Option<PathBuf> {
        resolve_active_nodes_file(&self.settings, &self.out_dir, &self.base_dir, self.isolated)
    }

    /// Return a live resolver callback suitable for `BenchmarkOptions::active_nodes_path_resolver`
    /// that strictly re-evaluates the active nodes file under `nodes_lock` during benchmark publication.
    pub fn active_nodes_path_resolver(
        &self,
    ) -> Arc<dyn Fn() -> throne_core::Result<PathBuf> + Send + Sync> {
        let settings = Arc::clone(&self.settings);
        let out_dir = self.out_dir.clone();
        let base_dir = self.base_dir.clone();
        let isolated = self.isolated;
        Arc::new(move || resolve_active_nodes_file_strict(&settings, &out_dir, &base_dir, isolated))
    }

    fn resolved_routing_path(&self) -> Option<PathBuf> {
        let in_out = self.out_dir.join("routing.config.json");
        if in_out.is_file() {
            return Some(in_out);
        }
        if !self.isolated {
            let in_base = self.base_dir.join("routing.config.json");
            if in_base.is_file() {
                return Some(in_base);
            }
            return resolve_config_path(None);
        }
        None
    }

    fn writable_routing_path(&self) -> PathBuf {
        self.out_dir.join("routing.config.json")
    }

    fn load_routing_strict(&self) -> std::result::Result<RoutingConfig, ServiceError> {
        let in_out = self.out_dir.join("routing.config.json");
        match fs::symlink_metadata(&in_out) {
            Ok(_) => {
                return load_routing_config(Some(&in_out), &RoutingOverrides::default())
                    .map(|loaded| loaded.config)
                    .map_err(|err| {
                        ServiceError::new(
                            "INVALID_ROUTING_CONFIG",
                            format!("Routing configuration (routing.config.json) is invalid or unreadable: {err}"),
                        )
                    });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ServiceError::new(
                    "INVALID_ROUTING_CONFIG",
                    format!("Failed to access routing.config.json: {e}"),
                ));
            }
        }

        if !self.isolated {
            let in_base = self.base_dir.join("routing.config.json");
            match fs::symlink_metadata(&in_base) {
                Ok(_) => {
                    return load_routing_config(Some(&in_base), &RoutingOverrides::default())
                        .map(|loaded| loaded.config)
                        .map_err(|err| {
                            ServiceError::new(
                                "INVALID_ROUTING_CONFIG",
                                format!("Routing configuration (routing.config.json) is invalid or unreadable: {err}"),
                            )
                        });
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(ServiceError::new(
                        "INVALID_ROUTING_CONFIG",
                        format!("Failed to access routing.config.json: {e}"),
                    ));
                }
            }

            if let Some(resolved) = resolve_config_path(None) {
                return load_routing_config(Some(&resolved), &RoutingOverrides::default())
                    .map(|loaded| loaded.config)
                    .map_err(|err| {
                        ServiceError::new(
                            "INVALID_ROUTING_CONFIG",
                            format!("Routing configuration is invalid or unreadable: {err}"),
                        )
                    });
            }
        }

        Ok(RoutingConfig::default())
    }

    /// Strictly resolve `sing-box` executable path.
    ///
    /// - Returns `Ok(None)` ONLY when `singBoxPath` is unconfigured and auto-discovery finds none.
    /// - Returns `Err(SING_BOX_INVALID)` immediately when `singBoxPath` IS explicitly configured
    ///   but points to a missing, deleted, UNC, traversal, or disallowed binary — NEVER falling
    ///   back to `runtime/` or `PATH`.
    fn resolved_sing_box_path(&self) -> std::result::Result<Option<PathBuf>, ServiceError> {
        let configured = self
            .settings
            .lock()
            .unwrap()
            .sing_box_path
            .clone()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if let Some(path_str) = configured {
            let p = PathBuf::from(&path_str);
            validate_local_path_syntax(&p).map_err(|e| {
                ServiceError::new(
                    "SING_BOX_MISSING",
                    format!("Configured sing-box path is invalid: {e}"),
                )
            })?;
            let full = if p.is_absolute() {
                p.clone()
            } else {
                self.base_dir.join(&p)
            };
            if validate_sing_box_path_syntax(&p).is_err() {
                if !self.isolated && full.is_dir() {
                    return resolve_sing_box_exe(Some(&full)).map_err(|e| {
                        ServiceError::new(
                            "SING_BOX_MISSING",
                            format!("Configured sing-box directory is invalid: {e}"),
                        )
                    });
                }
                return Err(ServiceError::new(
                    "SING_BOX_MISSING",
                    format!(
                        "Configured sing-box path \"{path_str}\" is not a valid sing-box executable."
                    ),
                ));
            }
            if self.isolated {
                return validate_sing_box_executable_path(&full)
                    .map(Some)
                    .map_err(|e| {
                        ServiceError::new(
                            "SING_BOX_MISSING",
                            format!("Configured sing-box executable is unavailable: {e}"),
                        )
                    });
            }
            return resolve_sing_box_exe(Some(&full)).map_err(|e| {
                ServiceError::new(
                    "SING_BOX_MISSING",
                    format!("Configured sing-box executable is unavailable: {e}"),
                )
            });
        }

        if self.isolated {
            let candidate = self.out_dir.join("sing-box.exe");
            return Ok(validate_sing_box_executable_path(&candidate).ok());
        }

        // SEC-03: Propagate invalid THRONE_SDR_SINGBOX errors rather than suppressing to None.
        resolve_sing_box_exe(None).map_err(|e| {
            ServiceError::new(
                "SING_BOX_MISSING",
                format!("Configured sing-box executable is invalid or unavailable: {e}"),
            )
        })
    }

    /// Return the set of `config_sig` values produced by parsing `raw` with
    /// `dedupe_by_endpoint = false` (preserving multi-relay nodes sharing an ingress `host:port`),
    /// strict non-empty `config_sig` deduplication, and `to_sing_box_outbound` conversion checks
    /// matching `load_candidates()` and `connect`.
    fn live_valid_sigs_from_text(raw: &str) -> HashSet<String> {
        let mut seen = HashSet::new();
        parse_proxy_uri_list(
            raw,
            ParseOptions {
                dedupe_by_endpoint: false,
                ..ParseOptions::default()
            },
        )
        .candidates
        .into_iter()
        .filter(|c| {
            !c.config_sig.is_empty()
                && seen.insert(c.config_sig.clone())
                && to_sing_box_outbound(&c.raw, "check").is_some()
        })
        .map(|c| c.config_sig)
        .collect()
    }

    /// Return the set of `config_sig` values currently present in the active node source that
    /// also convert cleanly to valid sing-box outbounds.
    fn live_valid_candidate_sigs(&self) -> HashSet<String> {
        self.load_candidates()
            .into_iter()
            .filter(|c| !c.config_sig.is_empty() && to_sing_box_outbound(&c.raw, "check").is_some())
            .map(|c| c.config_sig)
            .collect()
    }

    /// Simulate the exact post-operation `nodes.txt` content written by `import_nodes_from_text`
    /// so layer dependency checks see the exact same candidate set (including endpoint
    /// deduplication and active-source switch from external `nodesPath`) that `connect` will use.
    fn simulate_import_nodes_post_op_sigs(
        &self,
        parsed_incoming: &ParsedUriList,
        replace: bool,
    ) -> HashSet<String> {
        let mut final_lines: Vec<String> = Vec::new();
        let mut seen_sigs: HashSet<String> = HashSet::new();

        if !replace {
            for cand in self.load_local_nodes_candidates() {
                if seen_sigs.insert(cand.config_sig.clone()) {
                    if let Some(link) = to_share_link(&cand.raw, Some(&cand.name)) {
                        final_lines.push(link);
                    }
                }
            }
        }

        for cand in &parsed_incoming.candidates {
            if seen_sigs.insert(cand.config_sig.clone()) {
                if let Some(link) = to_share_link(&cand.raw, Some(&cand.name)) {
                    final_lines.push(link);
                }
            }
        }

        if final_lines.is_empty() {
            return HashSet::new();
        }
        let body = format!("{}\n", final_lines.join("\n"));
        Self::live_valid_sigs_from_text(&body)
    }

    /// Simulate the exact post-deletion active candidate set after removing `removed_sigs` from
    /// local `out_dir/nodes.txt` (matching `connect`'s active-source resolution and
    /// `ParseOptions::default()` endpoint deduplication).
    fn simulate_delete_sigs_post_op_sigs(
        &self,
        removed_sigs: &HashSet<String>,
        pre_live_sigs: &HashSet<String>,
    ) -> HashSet<String> {
        let local_path = self.local_nodes_path();
        let active_is_local = self
            .resolved_nodes_file()
            .is_some_and(|active| active == local_path);
        if !active_is_local {
            return pre_live_sigs.clone();
        }
        let surviving_lines: Vec<String> = self
            .load_local_nodes_candidates()
            .into_iter()
            .filter(|c| !removed_sigs.contains(&c.config_sig))
            .filter_map(|c| to_share_link(&c.raw, Some(&c.name)))
            .collect();
        if surviving_lines.is_empty() {
            return HashSet::new();
        }
        let body = format!("{}\n", surviving_lines.join("\n"));
        Self::live_valid_sigs_from_text(&body)
    }

    fn enabled_layers_referencing_group(
        &self,
        group_id: &str,
    ) -> std::result::Result<Vec<String>, ServiceError> {
        let routing = self.load_routing_strict()?;
        let mut names = Vec::new();
        for layer in &routing.layers {
            if !layer.enabled {
                continue;
            }
            if matches!(
                &layer.outbound,
                LayerOutbound::Group { group_id: gid } if gid == group_id
            ) {
                let label = if layer.name.trim().is_empty() {
                    layer.id.clone()
                } else {
                    layer.name.clone()
                };
                names.push(label);
            }
        }
        Ok(names)
    }

    /// Check enabled routing layers whose targets would lose all live valid candidates after
    /// transitioning from `pre_live_sigs` to `post_live_sigs` (and removing `removed_from_groups`
    /// from group memberships), using the exact same active-source and endpoint-dedup candidate
    /// semantics as `connect`.
    fn enabled_layers_broken_by_transition(
        &self,
        pre_live_sigs: &HashSet<String>,
        post_live_sigs: &HashSet<String>,
        removed_from_groups: &HashSet<String>,
        groups: &[CustomGroup],
    ) -> std::result::Result<Vec<String>, ServiceError> {
        let routing = self.load_routing_strict()?;
        let mut names = Vec::new();
        for layer in &routing.layers {
            if !layer.enabled {
                continue;
            }
            let affected = match &layer.outbound {
                LayerOutbound::SingleNode { config_sig } => {
                    !post_live_sigs.contains(config_sig)
                        && (pre_live_sigs.contains(config_sig)
                            || removed_from_groups.contains(config_sig))
                }
                LayerOutbound::Group { group_id } => groups
                    .iter()
                    .find(|g| g.id == *group_id)
                    .is_some_and(|g| {
                        let post_live = g
                            .node_sigs
                            .iter()
                            .filter(|sig| {
                                !removed_from_groups.contains(*sig)
                                    && post_live_sigs.contains(*sig)
                            })
                            .count();
                        let pre_live = g
                            .node_sigs
                            .iter()
                            .filter(|sig| pre_live_sigs.contains(*sig))
                            .count();
                        let touches_removed = g
                            .node_sigs
                            .iter()
                            .any(|sig| removed_from_groups.contains(sig));
                        post_live == 0 && (pre_live > 0 || touches_removed)
                    }),
                LayerOutbound::Default | LayerOutbound::Direct | LayerOutbound::Block => false,
            };
            if affected {
                let label = if layer.name.trim().is_empty() {
                    layer.id.clone()
                } else {
                    layer.name.clone()
                };
                names.push(label);
            }
        }
        Ok(names)
    }

    fn local_nodes_path(&self) -> PathBuf {
        self.out_dir.join("nodes.txt")
    }

    /// Load candidates strictly from the exact local mutable `out_dir/nodes.txt` file
    /// (never falling back to an external configured `nodesPath` or `base_dir/nodes.txt`).
    fn load_local_nodes_candidates(&self) -> Vec<NodeCandidate> {
        let path = self.local_nodes_path();
        if !path.is_file() {
            return Vec::new();
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            return Vec::new();
        };
        parse_proxy_uri_list(
            &raw,
            ParseOptions {
                dedupe_by_endpoint: false,
                ..ParseOptions::default()
            },
        )
        .candidates
    }

    fn invalidate_candidates_cache(&self) {
        *self.candidates_cache.lock().unwrap() = None;
    }

    fn load_candidates_with_ui_meta(&self) -> (Vec<NodeCandidate>, Vec<(String, String)>) {
        let Some(path) = self.resolved_nodes_file() else {
            self.invalidate_candidates_cache();
            return (Vec::new(), Vec::new());
        };
        let Ok(raw) = fs::read_to_string(&path) else {
            self.invalidate_candidates_cache();
            return (Vec::new(), Vec::new());
        };
        let content_sha256: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
        if let Some(ref cached) = *self.candidates_cache.lock().unwrap() {
            if cached.path == path && cached.content_sha256 == content_sha256 {
                return (cached.candidates.clone(), cached.ui_meta.clone());
            }
        }
        let mut seen_sigs = HashSet::new();
        let parsed: Vec<NodeCandidate> = parse_proxy_uri_list(
            &raw,
            ParseOptions {
                dedupe_by_endpoint: false,
                ..ParseOptions::default()
            },
        )
        .candidates
        .into_iter()
        .filter(|c| !c.config_sig.is_empty() && seen_sigs.insert(c.config_sig.clone()))
        .collect();
        let ui_meta: Vec<(String, String)> = parsed
            .iter()
            .map(|c| {
                let clean = sanitize_ui_node_name(&c.name, c.protocol, c.id);
                let region = infer_region_from_node_name(&clean);
                (clean, region)
            })
            .collect();
        *self.candidates_cache.lock().unwrap() = Some(CachedCandidates {
            path,
            content_sha256,
            candidates: parsed.clone(),
            ui_meta: ui_meta.clone(),
        });
        (parsed, ui_meta)
    }

    fn load_candidates(&self) -> Vec<NodeCandidate> {
        self.load_candidates_with_ui_meta().0
    }

    fn load_latest_benchmark(&self) -> Option<BenchmarkReport> {
        for name in ["benchmark-latest.json", "benchmark.json"] {
            let path = self.out_dir.join(name);
            if path.is_file() {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok(report) = serde_json::from_str::<BenchmarkReport>(&raw) {
                        return Some(report);
                    }
                }
            }
        }
        None
    }

    fn collect_status_snapshot(&self) -> StatusSnapshot {
        if self.isolated {
            collect_status_with_context(
                Some(&self.out_dir),
                "",
                Some(ThroneProcessInfo::default()),
                Some(SchedulerSnapshot::default()),
                None,
            )
        } else {
            let now = Instant::now();
            let throne_proc = {
                let mut cache = self.throne_process_cache.lock().unwrap();
                if let Some((checked_at, ref info)) = *cache {
                    if now.duration_since(checked_at) < THRONE_PROCESS_CACHE_TTL {
                        info.clone()
                    } else {
                        let fresh = query_throne_process_info();
                        *cache = Some((now, fresh.clone()));
                        fresh
                    }
                } else {
                    let fresh = query_throne_process_info();
                    *cache = Some((now, fresh.clone()));
                    fresh
                }
            };
            collect_status_with_context(
                Some(&self.out_dir),
                "ThroneSdrToolkitHourlyCheck",
                Some(throne_proc),
                None,
                None,
            )
        }
    }

    fn build_ui_nodes(
        &self,
        candidates: &[NodeCandidate],
        ui_meta: &[(String, String)],
        benchmark: Option<&BenchmarkReport>,
        status: &StatusSnapshot,
        sources: &BTreeMap<String, NodeSourceRecord>,
        sub_names: &HashMap<&str, String>,
    ) -> Vec<UiNodeRow> {
        let mut bench_by_sig = HashMap::new();
        let mut bench_by_id = HashMap::new();
        if let Some(b) = benchmark {
            for r in &b.all_results {
                if !r.config_sig.is_empty() {
                    bench_by_sig.insert(r.config_sig.as_str(), r);
                }
                bench_by_id.insert(r.id, r);
            }
        }

        let mut status_by_id = HashMap::new();
        for s in &status.nodes {
            status_by_id.insert(s.id, s);
        }

        let bench_timestamp = benchmark.and_then(|b| {
            DateTime::parse_from_rfc3339(&b.benchmarked_at_utc)
                .ok()
                .map(|dt| dt.with_timezone(&Utc))
        });
        let quick_pings = self.metrics_cache.lock().unwrap().quick_pings.clone();

        candidates
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                let (clean_name, inferred_region) = match ui_meta.get(idx) {
                    Some((clean, region)) => (clean.clone(), region.clone()),
                    None => {
                        let clean = sanitize_ui_node_name(&c.name, c.protocol, c.id);
                        let region = infer_region_from_node_name(&clean);
                        (clean, region)
                    }
                };
                let (source_kind, subscription_id, subscription_name) =
                    if let Some(rec) = sources.get(&c.config_sig) {
                        let resolved_sub_name = rec
                            .subscription_id
                            .as_deref()
                            .and_then(|sid| sub_names.get(sid).cloned())
                            .or_else(|| {
                                rec.subscription_name
                                    .as_deref()
                                    .map(redact_public_text)
                            });
                        (rec.source_kind, rec.subscription_id.clone(), resolved_sub_name)
                    } else {
                        (NodeSourceKind::Manual, None, None)
                    };

                let matched_bench = bench_by_sig
                    .get(c.config_sig.as_str())
                    .copied()
                    .or_else(|| bench_by_id.get(&c.id).copied());
                let mut row = if let Some(b) = matched_bench {
                    let udp_loss = if b.udp.sent > 0 {
                        Some(b.udp.loss_pct)
                    } else {
                        None
                    };
                    let region = {
                        let r = redact_public_text(&b.exit_country);
                        if r.trim().is_empty() {
                            inferred_region.clone()
                        } else {
                            r
                        }
                    };
                    UiNodeRow {
                        id: c.id,
                        config_sig: c.config_sig.clone(),
                        protocol: c.protocol,
                        name: clean_name,
                        region,
                        source_kind,
                        subscription_id,
                        subscription_name,
                        udp_grade: Some(b.udp_grade),
                        dl_mbps: b.dl_mbps,
                        https_ms: b.https_avg_ms,
                        udp_loss_pct: udp_loss,
                        udp_jitter_ms: b.udp.jitter_ms,
                        alive: Some(b.alive),
                    }
                } else if let Some(s) = status_by_id.get(&c.id) {
                    let region = {
                        let r = redact_public_text(&s.exit_country);
                        if r.trim().is_empty() {
                            inferred_region.clone()
                        } else {
                            r
                        }
                    };
                    UiNodeRow {
                        id: c.id,
                        config_sig: c.config_sig.clone(),
                        protocol: c.protocol,
                        name: clean_name,
                        region,
                        source_kind,
                        subscription_id,
                        subscription_name,
                        udp_grade: Some(s.udp_grade),
                        dl_mbps: s.dl_mbps,
                        https_ms: s.https_avg_ms,
                        udp_loss_pct: s.udp_loss_pct,
                        udp_jitter_ms: s.udp_jitter_ms,
                        alive: Some(s.alive),
                    }
                } else {
                    UiNodeRow {
                        id: c.id,
                        config_sig: c.config_sig.clone(),
                        protocol: c.protocol,
                        name: clean_name,
                        region: inferred_region,
                        source_kind,
                        subscription_id,
                        subscription_name,
                        udp_grade: None,
                        dl_mbps: None,
                        https_ms: None,
                        udp_loss_pct: None,
                        udp_jitter_ms: None,
                        alive: None,
                    }
                };

                // SEC-15: Compare quick-ping recency strictly against the per-node benchmark
                // timestamp (`b.tested_at_utc`, falling back to `report.benchmarked_at_utc` only
                // for legacy reports lacking per-node timestamps) so scoped benchmarks on other
                // nodes never suppress a fresher quick ping for an untouched node.
                let node_bench_timestamp = matched_bench.and_then(|b| {
                    b.tested_at_utc
                        .as_deref()
                        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                        .map(|dt| dt.with_timezone(&Utc))
                        .or(bench_timestamp)
                });
                if let Some(qp_entry) = quick_pings.get(&c.config_sig) {
                    let bench_is_newer = node_bench_timestamp
                        .is_some_and(|bts| bts > qp_entry.recorded_at_utc);
                    if !bench_is_newer {
                        row.alive = Some(qp_entry.result.alive);
                        if qp_entry.result.alive {
                            row.https_ms = qp_entry.result.latency_ms;
                        } else {
                            row.https_ms = None;
                        }
                    }
                }
                row
            })
            .collect()
    }

    fn recent_logs(&self, max_count: usize) -> Vec<LogEntry> {
        let mut all = self.controller.logs_since(0, 0);
        if all.len() > max_count {
            let drop_n = all.len() - max_count;
            all.drain(..drop_n);
        }
        all
    }

    /// Build a complete `AppStatePayload` for initial hydration or post-mutation updates.
    pub fn full_state(&self) -> AppStatePayload {
        let mut vpn = self.controller.snapshot();
        vpn.active_node_label = vpn.active_node_label.map(|l| redact_public_text(&l));
        vpn.last_error = vpn.last_error.map(|e| redact_public_text(&e));
        if let VpnState::Error(ref msg) = vpn.state {
            vpn.state = VpnState::Error(redact_public_text(msg));
        }

        let mut status = self.collect_status_snapshot();
        for w in self.startup_warnings() {
            if !status.warnings.contains(&w) {
                status.warnings.push(w);
            }
        }

        let mut settings = self.settings_snapshot();
        for entry in &mut settings.subscription_urls {
            entry.name = redact_public_text(&entry.name);
            entry.url = mask_subscription_url(&entry.url);
        }
        for group in &mut settings.groups {
            group.name = redact_public_text(&group.name);
        }
        settings.appearance.background.has_custom_image =
            find_active_background_image(&self.out_dir).is_some();

        let routing = match self.load_routing_strict() {
            Ok(cfg) => cfg,
            Err(err) => {
                let warn = redact_public_text(&format!(
                    "Routing configuration (routing.config.json) is corrupted or unreadable; fix or re-save routing before connecting: {}",
                    err.message
                ));
                if !status.warnings.contains(&warn) {
                    status.warnings.push(warn);
                }
                RoutingConfig::default()
            }
        };
        let physical_nic = self.physical_nic();
        let (candidates, ui_meta) = self.load_candidates_with_ui_meta();
        let benchmark = self.load_latest_benchmark();
        let sources = self.node_sources.lock().unwrap().clone();

        let mut live_sub_counts: HashMap<String, usize> = HashMap::new();
        for cand in &candidates {
            if let Some(rec) = sources.get(&cand.config_sig) {
                for owner in rec.effective_owners() {
                    if owner.source_kind == NodeSourceKind::Subscription {
                        if let Some(sid) = owner.subscription_id {
                            *live_sub_counts.entry(sid).or_insert(0) += 1;
                        }
                    }
                }
            }
        }

        let subscriptions: Vec<UiSubscriptionRow> = settings
            .subscription_urls
            .iter()
            .map(|entry| {
                let live_count = live_sub_counts.get(&entry.id).copied().unwrap_or(0);
                let node_count = if live_count > 0 {
                    live_count
                } else {
                    entry.node_count
                };
                UiSubscriptionRow {
                    id: entry.id.clone(),
                    name: entry.name.clone(),
                    masked_url: entry.url.clone(),
                    node_count,
                    updated_at_utc: entry.updated_at_utc.clone(),
                    upload_bytes: entry.upload_bytes,
                    download_bytes: entry.download_bytes,
                    total_bytes: entry.total_bytes,
                    expire_utc: entry.expire_utc.clone(),
                }
            })
            .collect();

        let groups = settings.groups.clone();

        let sub_names: HashMap<&str, String> = settings
            .subscription_urls
            .iter()
            .map(|e| (e.id.as_str(), e.name.clone()))
            .collect();
        let nodes = self.build_ui_nodes(
            &candidates,
            &ui_meta,
            benchmark.as_ref(),
            &status,
            &sources,
            &sub_names,
        );
        let logs = self.recent_logs(DEFAULT_INITIAL_LOG_LIMIT);
        let connections = self
            .controller
            .live_connections()
            .into_iter()
            .map(sanitize_live_connection)
            .collect();
        let doctor = self
            .last_doctor
            .lock()
            .unwrap()
            .clone()
            .map(sanitize_doctor_report);
        let busy = self.busy_snapshot();
        let is_elevated = vpn.is_elevated;
        let out_dir = self.out_dir.display().to_string();

        AppStatePayload {
            vpn,
            status,
            settings,
            routing,
            physical_nic,
            nodes,
            subscriptions,
            groups,
            logs,
            connections,
            doctor,
            busy,
            is_elevated,
            out_dir,
        }
    }

    /// Execute a parsed IPC command synchronously (call on a background thread for
    /// [`IpcCommand::runs_in_background`] commands).
    pub fn execute_command(&self, envelope: IpcEnvelope) -> CommandOutcome {
        self.execute_command_with_vpn_gen(envelope, None)
    }

    /// Execute a parsed IPC command with an optional VPN operation generation token that was
    /// reserved synchronously on the dispatcher thread prior to spawning the worker.
    pub fn execute_command_with_vpn_gen(
        &self,
        envelope: IpcEnvelope,
        pre_reserved_vpn_gen: Option<u64>,
    ) -> CommandOutcome {
        let id = envelope.id;
        match envelope.command {
            IpcCommand::GetFullState => CommandOutcome {
                reply: IpcReply::ok(id, serde_json::to_value(self.full_state()).unwrap_or_default()),
                effects: CommandEffects::default(),
            },
            IpcCommand::Connect {
                profile,
                config_sig,
                group_id,
            } => {
                let res = match pre_reserved_vpn_gen {
                    Some(expected_gen) => self.connect_with_gen(
                        profile,
                        config_sig.as_deref(),
                        group_id.as_deref(),
                        expected_gen,
                    ),
                    None => self.connect_with_group(
                        profile,
                        config_sig.as_deref(),
                        group_id.as_deref(),
                    ),
                };
                match res {
                    Ok(state) => CommandOutcome {
                        reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: true,
                        },
                    },
                    Err(e) => CommandOutcome {
                        reply: IpcReply::err(id, e),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: false,
                        },
                    },
                }
            }
            IpcCommand::Disconnect => {
                let res = match pre_reserved_vpn_gen {
                    Some(expected_gen) => self.disconnect_with_gen(expected_gen),
                    None => self.disconnect(),
                };
                match res {
                    Ok(state) => CommandOutcome {
                        reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: true,
                        },
                    },
                    Err(e) => CommandOutcome {
                        reply: IpcReply::err(id, e),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: false,
                        },
                    },
                }
            }
            IpcCommand::SwitchProfile {
                profile,
                config_sig,
                group_id,
            } => {
                let res = match pre_reserved_vpn_gen {
                    Some(expected_gen) => self.switch_profile_with_gen(
                        profile,
                        config_sig.as_deref(),
                        group_id.as_deref(),
                        expected_gen,
                    ),
                    None => self.switch_profile_with_group(
                        profile,
                        config_sig.as_deref(),
                        group_id.as_deref(),
                    ),
                };
                match res {
                    Ok(state) => CommandOutcome {
                        reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: true,
                        },
                    },
                    Err(e) => CommandOutcome {
                        reply: IpcReply::err(id, e),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: false,
                        },
                    },
                }
            }
            IpcCommand::SetTun { enabled } => {
                let res = match pre_reserved_vpn_gen {
                    Some(gen) => self.set_tun_with_gen(enabled, gen),
                    None => self.set_tun(enabled),
                };
                match res {
                    Ok(state) => CommandOutcome {
                        reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: true,
                        },
                    },
                    Err(e) => CommandOutcome {
                        reply: IpcReply::err(id, e),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: false,
                        },
                    },
                }
            }
            IpcCommand::SetSystemProxy { enabled } => match self.set_system_proxy(enabled) {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: false,
                    },
                },
            },
            IpcCommand::RelaunchElevated => match self.relaunch_elevated_now() {
                Ok(()) => CommandOutcome {
                    reply: IpcReply::ok(id, json!({ "relaunching": true })),
                    effects: CommandEffects {
                        quit_app: true,
                        refresh_tray: true,
                        broadcast_state: false,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::RunBenchmark {
                group_id,
                subscription_id,
                node_sigs,
            } => match self.run_benchmark_scoped(BenchmarkScope {
                group_id,
                subscription_id,
                node_sigs,
            }) {
                Ok((summary, state)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "summary": summary,
                            "state": state,
                        }),
                    ),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: false,
                    },
                },
            },
            IpcCommand::RunHourly => match self.run_hourly() {
                Ok((summary, state)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "summary": summary,
                            "state": state,
                        }),
                    ),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: false,
                    },
                },
            },
            IpcCommand::UpdateValveSdr => match self.update_valve_sdr() {
                Ok((meta, state)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "meta": meta,
                            "state": state,
                        }),
                    ),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: false,
                    },
                },
            },
            IpcCommand::FetchSubscription { name, url } => {
                match self.fetch_subscription(name.as_deref(), &url) {
                    Ok((summary, state)) => CommandOutcome {
                        reply: IpcReply::ok(
                            id,
                            json!({
                                "summary": summary,
                                "state": state,
                            }),
                        ),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: true,
                        },
                    },
                    Err(e) => CommandOutcome {
                        reply: IpcReply::err(id, e),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: false,
                        },
                    },
                }
            }
            IpcCommand::RefreshSubscription { id: sub_id } => {
                match self.refresh_subscription(&sub_id) {
                    Ok((summary, state)) => CommandOutcome {
                        reply: IpcReply::ok(
                            id,
                            json!({
                                "summary": summary,
                                "state": state,
                            }),
                        ),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: true,
                        },
                    },
                    Err(e) => CommandOutcome {
                        reply: IpcReply::err(id, e),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: false,
                        },
                    },
                }
            }
            IpcCommand::DeleteSubscription {
                id: sub_id,
                remove_nodes,
            } => match self.delete_subscription(&sub_id, remove_nodes) {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::CreateGroup { name, node_sigs } => {
                match self.create_group(&name, node_sigs) {
                    Ok((group, state)) => CommandOutcome {
                        reply: IpcReply::ok(
                            id,
                            json!({
                                "group": group,
                                "state": state,
                            }),
                        ),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: false,
                            broadcast_state: true,
                        },
                    },
                    Err(e) => CommandOutcome {
                        reply: IpcReply::err(id, e),
                        effects: CommandEffects::default(),
                    },
                }
            }
            IpcCommand::RenameGroup { id: group_id, name } => {
                match self.rename_group(&group_id, &name) {
                    Ok(state) => CommandOutcome {
                        reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: false,
                            broadcast_state: true,
                        },
                    },
                    Err(e) => CommandOutcome {
                        reply: IpcReply::err(id, e),
                        effects: CommandEffects::default(),
                    },
                }
            }
            IpcCommand::DeleteGroup { id: group_id } => match self.delete_group(&group_id) {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::DeleteNode { config_sig } => match self.delete_node(&config_sig) {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::SetGroupNodes {
                id: group_id,
                node_sigs,
            } => match self.set_group_nodes(&group_id, node_sigs) {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: false,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::ImportNodesText { text, replace } => {
                match self.import_nodes_text(&text, replace) {
                    Ok((summary, state)) => CommandOutcome {
                        reply: IpcReply::ok(
                            id,
                            json!({
                                "summary": summary,
                                "state": state,
                            }),
                        ),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: true,
                            broadcast_state: true,
                        },
                    },
                    Err(e) => CommandOutcome {
                        reply: IpcReply::err(id, e),
                        effects: CommandEffects::default(),
                    },
                }
            }
            IpcCommand::ImportThroneDb { path } => match self.import_throne_db(path.as_deref()) {
                Ok((summary, state)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "summary": summary,
                            "state": state,
                        }),
                    ),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::SaveRouting { config } => match self.save_routing(config) {
                Ok((routing, state)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "routing": routing,
                            "state": state,
                        }),
                    ),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: false,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::SaveSettings { settings } => match self.save_partial_settings(settings) {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::SetLanguage { lang } => match self.set_language(&lang) {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::SetTheme { theme } => match self.set_theme(&theme) {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: false,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::SetAppearance { appearance } => match self.set_appearance(appearance) {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: false,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::SetBackgroundImagePath { path } => {
                match self.set_background_image_path(&path) {
                    Ok(state) => CommandOutcome {
                        reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                        effects: CommandEffects {
                            quit_app: false,
                            refresh_tray: false,
                            broadcast_state: true,
                        },
                    },
                    Err(e) => CommandOutcome {
                        reply: IpcReply::err(id, e),
                        effects: CommandEffects::default(),
                    },
                }
            }
            IpcCommand::PickBackgroundImage => match self.pick_background_image() {
                Ok((cancelled, state)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "cancelled": cancelled,
                            "state": state,
                        }),
                    ),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: false,
                        broadcast_state: !cancelled,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::ClearBackgroundImage => match self.clear_background_image() {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: false,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::SetAutoCheck { enabled } => match self.set_auto_check(enabled) {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::RunDoctor => match self.run_doctor() {
                Ok((report, state)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "report": report,
                            "state": state,
                        }),
                    ),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: false,
                    },
                },
            },
            IpcCommand::LogsSince { after_seq, limit } => {
                let capped = limit
                    .unwrap_or(MAX_LOGS_SINCE_LIMIT)
                    .clamp(1, MAX_LOGS_SINCE_LIMIT);
                let logs = self.controller.logs_since(after_seq, capped);
                let last_seq = logs.last().map(|l| l.seq).unwrap_or(after_seq);
                CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "logs": logs,
                            "lastSeq": last_seq,
                        }),
                    ),
                    effects: CommandEffects::default(),
                }
            }
            IpcCommand::ClearLogs => {
                self.controller.clear_logs();
                CommandOutcome {
                    reply: IpcReply::ok(id, json!({ "cleared": true })),
                    effects: CommandEffects::default(),
                }
            }
            IpcCommand::FetchConnections => {
                let connections = self.fetch_connections();
                CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "count": connections.len(),
                            "connections": connections,
                        }),
                    ),
                    effects: CommandEffects::default(),
                }
            }
            IpcCommand::OpenOutputFolder => match self.open_output_folder() {
                Ok(path) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "opened": true,
                            "path": path.display().to_string(),
                        }),
                    ),
                    effects: CommandEffects::default(),
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::SetUiMode { mode } => match self.set_ui_mode(mode) {
                Ok(state) => CommandOutcome {
                    reply: IpcReply::ok(id, serde_json::to_value(state).unwrap_or_default()),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: false,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::PingNodes {
                group_id,
                subscription_id,
                node_sigs,
            } => match self.ping_nodes_scoped(BenchmarkScope {
                group_id,
                subscription_id,
                node_sigs,
            }) {
                Ok((report, state)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "report": report,
                            "state": state,
                        }),
                    ),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: false,
                    },
                },
            },
            IpcCommand::ImportFromClipboard => match self.import_from_clipboard() {
                Ok((result_payload, state)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "result": result_payload,
                            "state": state,
                        }),
                    ),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: true,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::SaveRoutingLayers {
                default_action,
                layers,
                bypass_lan,
                direct_dns,
            } => match self.save_routing_layers_with_globals(
                default_action,
                layers,
                bypass_lan,
                direct_dns,
            ) {
                Ok((routing, state)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "routing": routing,
                            "state": state,
                        }),
                    ),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: false,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::ToggleRoutingLayer {
                id: layer_id,
                enabled,
            } => match self.toggle_routing_layer(&layer_id, enabled) {
                Ok((routing, state)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "routing": routing,
                            "state": state,
                        }),
                    ),
                    effects: CommandEffects {
                        quit_app: false,
                        refresh_tray: false,
                        broadcast_state: true,
                    },
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::ListRunningProcesses => match self.list_running_processes() {
                Ok(processes) => CommandOutcome {
                    reply: IpcReply::ok(id, json!({ "processes": processes })),
                    effects: CommandEffects::default(),
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
            IpcCommand::PickProcessExecutable => match self.pick_process_executable() {
                Ok((cancelled, name, has_icon)) => CommandOutcome {
                    reply: IpcReply::ok(
                        id,
                        json!({
                            "cancelled": cancelled,
                            "name": name,
                            "hasIcon": has_icon,
                        }),
                    ),
                    effects: CommandEffects::default(),
                },
                Err(e) => CommandOutcome {
                    reply: IpcReply::err(id, e),
                    effects: CommandEffects::default(),
                },
            },
        }
    }

    pub fn connect(
        &self,
        profile_input: Option<ProfileInput>,
        config_sig: Option<&str>,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        self.connect_with_group(profile_input, config_sig, None)
    }

    pub fn connect_with_group(
        &self,
        profile_input: Option<ProfileInput>,
        config_sig: Option<&str>,
        group_id: Option<&str>,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        let expected_gen = self.reserve_vpn_op_gen();
        self.connect_with_gen(profile_input, config_sig, group_id, expected_gen)
    }

    /// Connect using a VPN operation generation token that was reserved synchronously when the
    /// command was accepted. Aborts cleanly without spawning `sing-box` or overwriting
    /// `selected_profile` if any newer `disconnect`, `switch_profile`, `connect`, `set_tun`, or
    /// shutdown has already advanced `vpn_op_gen`.
    pub fn connect_with_gen(
        &self,
        profile_input: Option<ProfileInput>,
        config_sig: Option<&str>,
        group_id: Option<&str>,
        expected_gen: u64,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        self.connect_with_gen_inner(profile_input, config_sig, group_id, expected_gen, None)
    }

    fn connect_with_gen_inner(
        &self,
        profile_input: Option<ProfileInput>,
        config_sig: Option<&str>,
        group_id: Option<&str>,
        expected_gen: u64,
        held_lifecycle_guard: Option<&std::sync::MutexGuard<'_, ()>>,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        let is_superseded = || self.vpn_op_gen.load(Ordering::SeqCst) != expected_gen;

        if self.is_shutting_down() {
            return Err(ServiceError::new(
                "SHUTTING_DOWN",
                "Application is shutting down.",
            ));
        }
        if is_superseded() {
            self.controller.push_log(
                LogLevel::Info,
                "Superseded VPN connect cancelled before starting.",
            );
            return Ok(self.full_state());
        }

        // R3-01-SEC-1: Acquire `vpn_lifecycle_lock` BEFORE `BusyGuard` (reusing caller's lock
        // when invoked from `set_tun_with_gen` / `switch_profile_with_gen`) so the entire
        // sequence `check generation -> write config -> teardown -> controller.connect ->
        // final commit/rollback` is strictly serialized against `disconnect_with_gen` with zero
        // window for a stale operation to launch `sing-box` after a newer `disconnect` completes.
        // `BusyGuard` is declared after `_owned_lifecycle_guard` so it drops before the lock is
        // released, preventing spurious `TASK_BUSY` races on waiting transitions.
        let _owned_lifecycle_guard = if held_lifecycle_guard.is_none() {
            Some(self.vpn_lifecycle_lock.lock().unwrap())
        } else {
            None
        };

        if self.is_shutting_down() {
            return Err(ServiceError::new(
                "SHUTTING_DOWN",
                "Application is shutting down.",
            ));
        }
        if is_superseded() {
            self.controller.push_log(
                LogLevel::Info,
                "Superseded VPN connect cancelled after acquiring lifecycle lock.",
            );
            return Ok(self.full_state());
        }

        let _guard = BusyGuard::try_acquire(&self.busy.connecting).ok_or_else(|| {
            ServiceError::new("TASK_BUSY", "A VPN connection change is already in progress.")
        })?;

        if is_superseded() {
            self.controller.push_log(
                LogLevel::Info,
                "Superseded VPN connect cancelled before preparation.",
            );
            return Ok(self.full_state());
        }

        let current_settings = self.settings_snapshot();
        let explicit_profile_requested = profile_input.is_some()
            || config_sig.map(str::trim).is_some_and(|s| !s.is_empty())
            || group_id.map(str::trim).is_some_and(|s| !s.is_empty());

        let target_profile = match profile_input {
            Some(input) => input.resolve_with_group(config_sig, group_id)?,
            None => {
                if let Some(gid) = group_id.map(str::trim).filter(|s| !s.is_empty()) {
                    LiveProfile::Group {
                        group_id: gid.to_string(),
                    }
                } else if let Some(sig) = config_sig.map(str::trim).filter(|s| !s.is_empty()) {
                    LiveProfile::SingleNode {
                        config_sig: sig.to_string(),
                    }
                } else {
                    current_settings.selected_profile.clone()
                }
            }
        };

        let candidates = self.load_candidates();
        if candidates.is_empty() {
            return Err(ServiceError::new(
                "NO_NODES",
                "No nodes configured. Import a subscription, paste URIs, or import from Throne DB.",
            ));
        }

        let (group_node_sigs, group_name) = if let LiveProfile::Group { ref group_id } = target_profile
        {
            let group = current_settings
                .groups
                .iter()
                .find(|g| g.id == *group_id)
                .ok_or_else(|| {
                    ServiceError::new(
                        "NO_NODES",
                        format!("Custom group \"{group_id}\" not found or has no valid nodes."),
                    )
                })?;
            if group.node_sigs.is_empty() {
                return Err(ServiceError::new(
                    "NO_NODES",
                    format!("Custom group \"{}\" has 0 nodes.", group.name),
                ));
            }
            (group.node_sigs.clone(), Some(group.name.clone()))
        } else {
            (Vec::new(), None)
        };

        if current_settings.tun_enabled && !self.is_elevated() {
            return Err(ServiceError::new(
                "ELEVATION_REQUIRED",
                "TUN mode requires Administrator privileges.",
            ));
        }

        let sing_box_exe = self.resolved_sing_box_path()?.ok_or_else(|| {
            ServiceError::new(
                "SING_BOX_MISSING",
                "sing-box executable not found. Place sing-box.exe in ./runtime/ or configure its path in Settings.",
            )
        })?;

        let routing = self.load_routing_strict()?;
        let benchmark = self.load_latest_benchmark();
        let live_opts = LiveConfigOptions {
            profile: target_profile.clone(),
            tun_enabled: current_settings.tun_enabled,
            mixed_port: current_settings.mixed_port,
            clash_api_port: 0,
            clash_api_secret: String::new(),
            valve_srs_path: Some(self.out_dir.join("valve-sdr.srs")),
            routing,
            default_interface: self.physical_nic(),
            log_level: "info".to_string(),
            out_dir: Some(self.out_dir.clone()),
            group_node_sigs,
            group_name,
            allow_lan: current_settings.allow_lan,
            all_groups: current_settings.groups.clone(),
        };

        let live_config = match build_live_sing_box_config(
            &live_opts,
            &candidates,
            benchmark.as_ref(),
        ) {
            Ok(cfg) => cfg,
            Err(CoreError::ConfigSigMismatch(_)) | Err(CoreError::Benchmark(_))
                if benchmark.is_some() =>
            {
                self.controller.push_log(
                    LogLevel::Warn,
                    "Latest benchmark does not match current nodes.txt; building live config directly from current nodes.",
                );
                build_live_sing_box_config(&live_opts, &candidates, None)
                    .map_err(ServiceError::from_core)?
            }
            Err(e) => return Err(ServiceError::from_core(e)),
        };

        if self.is_shutting_down() {
            return Err(ServiceError::new(
                "SHUTTING_DOWN",
                "Application is shutting down.",
            ));
        }
        if is_superseded() {
            self.controller.push_log(
                LogLevel::Info,
                "Superseded VPN connect cancelled before writing runtime config.",
            );
            return Ok(self.full_state());
        }

        write_live_runtime_config(&self.out_dir, &live_config.config)
            .map_err(ServiceError::from_core)?;

        if self.is_shutting_down() {
            return Err(ServiceError::new(
                "SHUTTING_DOWN",
                "Application is shutting down.",
            ));
        }
        if is_superseded() {
            self.controller.push_log(
                LogLevel::Info,
                "Superseded VPN connect cancelled before launch.",
            );
            return Ok(self.full_state());
        }

        if matches!(
            self.controller.snapshot().state,
            VpnState::Connected | VpnState::Connecting | VpnState::Error(_)
        ) {
            self.controller
                .disconnect()
                .map_err(ServiceError::from_core)?;
        }

        if self.is_shutting_down() {
            return Err(ServiceError::new(
                "SHUTTING_DOWN",
                "Application is shutting down.",
            ));
        }
        if is_superseded() {
            self.controller.push_log(
                LogLevel::Info,
                "Superseded VPN connect cancelled before launch.",
            );
            return Ok(self.full_state());
        }

        self.controller
            .connect(VpnConnectRequest {
                sing_box_exe,
                out_dir: self.out_dir.clone(),
                live_config,
                tun_enabled: current_settings.tun_enabled,
                system_proxy_enabled: current_settings.system_proxy_enabled,
                proxy_backup_path: Some(self.proxy_backup_path()),
            })
            .map_err(ServiceError::from_core)?;

        // SEC-16: Synchronize the final generation check and `selected_profile` persistence
        // under the same `vpn_op_commit_lock` critical section used by `disconnect` and
        // `switch_profile` so there is zero race window between generation verification and
        // saving `selected_profile`.
        let final_state = {
            let _commit_guard = self.vpn_op_commit_lock.lock().unwrap();
            if self.is_shutting_down() {
                Err(ServiceError::new(
                    "SHUTTING_DOWN",
                    "Application is shutting down.",
                ))
            } else if is_superseded() {
                Ok(true)
            } else {
                // R2-C6: Only persist `selected_profile` when `connect` received an explicit
                // profile argument; never overwrite a concurrent `switch_profile`.
                if explicit_profile_requested {
                    self.update_settings_and_save(|s| {
                        s.selected_profile = target_profile;
                    })?;
                }
                Ok(false)
            }
        };

        match final_state {
            Err(shutdown_err) => {
                let _ = self.controller.disconnect();
                return Err(shutdown_err);
            }
            Ok(true) => {
                let _ = self.controller.disconnect();
                self.controller.push_log(
                    LogLevel::Info,
                    "Superseded VPN connect stopped immediately after launch.",
                );
                return Ok(self.full_state());
            }
            Ok(false) => {}
        }

        Ok(self.full_state())
    }

    pub fn disconnect(&self) -> std::result::Result<AppStatePayload, ServiceError> {
        let expected_gen = self.reserve_vpn_op_gen();
        self.disconnect_with_gen(expected_gen)
    }

    pub fn disconnect_with_gen(
        &self,
        expected_gen: u64,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        let _lifecycle_guard = self.vpn_lifecycle_lock.lock().unwrap();
        if self.vpn_op_gen.load(Ordering::SeqCst) != expected_gen {
            return Ok(self.full_state());
        }
        self.controller
            .disconnect()
            .map_err(ServiceError::from_core)?;
        Ok(self.full_state())
    }

    pub fn switch_profile(
        &self,
        profile_input: ProfileInput,
        config_sig: Option<&str>,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        self.switch_profile_with_group(profile_input, config_sig, None)
    }

    pub fn switch_profile_with_group(
        &self,
        profile_input: ProfileInput,
        config_sig: Option<&str>,
        group_id: Option<&str>,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        let expected_gen = self.reserve_vpn_op_gen();
        self.switch_profile_with_gen(profile_input, config_sig, group_id, expected_gen)
    }

    pub fn switch_profile_with_gen(
        &self,
        profile_input: ProfileInput,
        config_sig: Option<&str>,
        group_id: Option<&str>,
        expected_gen: u64,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        let profile = profile_input.resolve_with_group(config_sig, group_id)?;

        // SEC-16: Atomically verify generation and persist `selected_profile` under
        // `vpn_op_commit_lock` so an in-flight `connect_with_gen` can never overwrite the new
        // profile and a delayed older `switch_profile` can never clobber a newer one.
        let was_connected = {
            let _commit_guard = self.vpn_op_commit_lock.lock().unwrap();
            if self.vpn_op_gen.load(Ordering::SeqCst) != expected_gen {
                return Ok(self.full_state());
            }
            let connected = matches!(self.controller.snapshot().state, VpnState::Connected);
            self.update_settings_and_save(|s| {
                s.selected_profile = profile.clone();
            })?;
            connected
        };
        self.controller.push_log(
            LogLevel::Info,
            format!("Profile selected: {}", profile.kind_str()),
        );

        if was_connected {
            let lifecycle_guard = self.vpn_lifecycle_lock.lock().unwrap();
            if self.vpn_op_gen.load(Ordering::SeqCst) == expected_gen {
                self.controller
                    .disconnect()
                    .map_err(ServiceError::from_core)?;
                return self.connect_with_gen_inner(
                    Some(ProfileInput::Structured(profile)),
                    None,
                    None,
                    expected_gen,
                    Some(&lifecycle_guard),
                );
            }
        }

        Ok(self.full_state())
    }

    pub fn set_tun(&self, enabled: bool) -> std::result::Result<AppStatePayload, ServiceError> {
        let expected_gen = self.reserve_vpn_op_gen();
        self.set_tun_with_gen(enabled, expected_gen)
    }

    /// Toggle TUN mode using a synchronously reserved VPN operation generation so a superseded
    /// `setTun` worker can never disconnect or reconnect VPN after a newer `disconnect`,
    /// `switchProfile`, `connect`, or `setTun` command.
    pub fn set_tun_with_gen(
        &self,
        enabled: bool,
        expected_gen: u64,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        if enabled && !self.is_elevated() {
            return Err(ServiceError::new(
                "ELEVATION_REQUIRED",
                "TUN mode requires Administrator privileges.",
            ));
        }

        let (was_connected, prev, auto_disabled_system_proxy) = {
            let _commit_guard = self.vpn_op_commit_lock.lock().unwrap();
            if self.vpn_op_gen.load(Ordering::SeqCst) != expected_gen {
                return Ok(self.full_state());
            }
            let connected = matches!(self.controller.snapshot().state, VpnState::Connected);
            let mut prev = false;
            let mut disabled_proxy = false;
            self.update_settings_and_save(|s| {
                prev = s.tun_enabled;
                s.tun_enabled = enabled;
                if enabled && !prev && s.system_proxy_enabled {
                    s.system_proxy_enabled = false;
                    disabled_proxy = true;
                }
            })?;
            (connected, prev, disabled_proxy)
        };
        self.controller.push_log(
            LogLevel::Info,
            format!("TUN mode {}.", if enabled { "enabled" } else { "disabled" }),
        );
        if auto_disabled_system_proxy {
            self.controller.push_log(
                LogLevel::Info,
                "System proxy disabled automatically while TUN mode is active to prevent duplicate routing (re-enable manually if needed).",
            );
        }

        if was_connected && prev != enabled {
            let lifecycle_guard = self.vpn_lifecycle_lock.lock().unwrap();
            if self.vpn_op_gen.load(Ordering::SeqCst) == expected_gen {
                self.controller
                    .disconnect()
                    .map_err(ServiceError::from_core)?;
                return self.connect_with_gen_inner(
                    None,
                    None,
                    None,
                    expected_gen,
                    Some(&lifecycle_guard),
                );
            }
        }

        Ok(self.full_state())
    }

    pub fn set_system_proxy(
        &self,
        enabled: bool,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        let is_connected = matches!(self.controller.snapshot().state, VpnState::Connected);
        if is_connected {
            self.controller
                .set_system_proxy(enabled)
                .map_err(ServiceError::from_core)?;
        } else {
            self.controller.push_log(
                LogLevel::Info,
                format!(
                    "System proxy preference set to {}.",
                    if enabled { "enabled" } else { "disabled" }
                ),
            );
        }

        self.update_settings_and_save(|s| {
            s.system_proxy_enabled = enabled;
        })?;

        Ok(self.full_state())
    }

    pub fn relaunch_elevated_now(&self) -> std::result::Result<(), ServiceError> {
        let _ = self.controller.disconnect();
        relaunch_elevated(&[]).map_err(ServiceError::from_core)
    }

    pub fn run_benchmark(
        &self,
    ) -> std::result::Result<(HourlyRunSummary, AppStatePayload), ServiceError> {
        self.run_benchmark_scoped(BenchmarkScope::default())
    }

    pub fn run_benchmark_scoped(
        &self,
        scope: BenchmarkScope,
    ) -> std::result::Result<(HourlyRunSummary, AppStatePayload), ServiceError> {
        let _guard = BusyGuard::try_acquire(&self.busy.benchmark).ok_or_else(|| {
            ServiceError::new("TASK_BUSY", "A full benchmark is already running.")
        })?;
        let allowed_sigs = self.resolve_benchmark_scope(&scope)?;
        let bench_gen = self.begin_metrics_generation();
        self.run_check_mode_with_gen(BenchmarkMode::Full, allowed_sigs, bench_gen)
    }

    pub fn ping_nodes_scoped(
        &self,
        scope: BenchmarkScope,
    ) -> std::result::Result<(QuickPingReport, AppStatePayload), ServiceError> {
        self.ping_nodes_with_runner(scope, None)
    }

    /// Execute a fast parallel URL-test (`generate_204`) real-delay ping using either the real
    /// `sing-box` runner (`runner == None`) or an injected offline [`QuickPingRunner`].
    pub fn ping_nodes_with_runner(
        &self,
        scope: BenchmarkScope,
        runner: Option<&dyn QuickPingRunner>,
    ) -> std::result::Result<(QuickPingReport, AppStatePayload), ServiceError> {
        if self.is_shutting_down() {
            return Err(ServiceError::new(
                "SHUTTING_DOWN",
                "Application is shutting down.",
            ));
        }
        let _guard = BusyGuard::try_acquire(&self.busy.ping).ok_or_else(|| {
            ServiceError::new("TASK_BUSY", "A quick node ping is already running.")
        })?;

        let ping_gen = self.begin_metrics_generation();
        let allowed_sigs = self.resolve_benchmark_scope(&scope)?;
        let mut candidates = self.load_candidates();
        if let Some(ref allowed) = allowed_sigs {
            let set: HashSet<&str> = allowed.iter().map(String::as_str).collect();
            candidates.retain(|c| set.contains(c.config_sig.as_str()));
        }
        if candidates.is_empty() {
            return Err(ServiceError::new(
                "NO_NODES",
                "No nodes available to ping.",
            ));
        }

        let sing_box_exe = self.resolved_sing_box_path()?;
        let routing = self.load_routing_strict()?;
        let opts = QuickPingOptions {
            sing_box_exe,
            interface_name: self.physical_nic(),
            routing,
            timeout_ms: 3500,
            concurrency: 24,
            cancel: Some(self.shutdown_flag()),
        };

        self.controller.push_log(
            LogLevel::Info,
            format!("Starting quick URL-test ping for {} node(s)...", candidates.len()),
        );

        let report = match runner {
            Some(r) => quick_ping_nodes_with_runner(&candidates, &opts, r),
            None => quick_ping_nodes(&candidates, &opts),
        }
        .map_err(|err| {
            self.controller
                .push_log(LogLevel::Error, format!("Quick ping failed: {err}"));
            ServiceError::from_core(err)
        })?;

        self.record_quick_ping_results(ping_gen, &report.results);

        self.controller.push_log(
            LogLevel::Info,
            format!(
                "Quick ping finished in {:.1}s | alive={}/{}",
                report.duration_sec, report.alive_count, report.tested_count
            ),
        );

        Ok((report, self.full_state()))
    }

    pub fn resolve_benchmark_scope(
        &self,
        scope: &BenchmarkScope,
    ) -> std::result::Result<Option<Vec<String>>, ServiceError> {
        let mut combined: Option<Vec<String>> = None;

        let intersect = |acc: Option<Vec<String>>, next: Vec<String>| -> Vec<String> {
            match acc {
                None => next,
                Some(prev) => {
                    let set: HashSet<&str> = next.iter().map(String::as_str).collect();
                    prev.into_iter().filter(|s| set.contains(s.as_str())).collect()
                }
            }
        };

        if let Some(ref raw_gid) = scope.group_id {
            let gid = raw_gid.trim();
            if !gid.is_empty() {
                let settings = self.settings_snapshot();
                let group = settings
                    .groups
                    .iter()
                    .find(|g| g.id == gid)
                    .ok_or_else(|| {
                        ServiceError::new("NOT_FOUND", format!("Custom group \"{gid}\" not found."))
                    })?;
                if group.node_sigs.is_empty() {
                    return Err(ServiceError::new(
                        "NO_NODES",
                        format!("Custom group \"{}\" has no nodes to benchmark.", group.name),
                    ));
                }
                combined = Some(intersect(combined, group.node_sigs.clone()));
            }
        }

        if let Some(ref raw_sid) = scope.subscription_id {
            let sid = raw_sid.trim();
            if !sid.is_empty() {
                let settings = self.settings_snapshot();
                if !settings.subscription_urls.iter().any(|s| s.id == sid) {
                    return Err(ServiceError::new(
                        "NOT_FOUND",
                        format!("Subscription \"{sid}\" not found."),
                    ));
                }
                let sources = self.node_sources.lock().unwrap().clone();
                let sub_sigs: Vec<String> = self
                    .load_candidates()
                    .into_iter()
                    .filter(|c| {
                        sources
                            .get(&c.config_sig)
                            .is_some_and(|rec| rec.has_subscription_owner(sid))
                    })
                    .map(|c| c.config_sig)
                    .collect();
                if sub_sigs.is_empty() {
                    return Err(ServiceError::new(
                        "NO_NODES",
                        format!("Subscription \"{sid}\" has no nodes to benchmark."),
                    ));
                }
                combined = Some(intersect(combined, sub_sigs));
            }
        }

        if let Some(ref raw_sigs) = scope.node_sigs {
            let cleaned = normalize_node_sigs(raw_sigs)?;
            if cleaned.is_empty() {
                return Err(ServiceError::new(
                    "NO_NODES",
                    "Requested nodeSigs scope is empty.",
                ));
            }
            combined = Some(intersect(combined, cleaned));
        }

        if let Some(ref list) = combined {
            if list.is_empty() {
                return Err(ServiceError::new(
                    "NO_NODES",
                    "No nodes matched the requested benchmark scope.",
                ));
            }
        }

        Ok(combined)
    }

    pub fn run_hourly(
        &self,
    ) -> std::result::Result<(HourlyRunSummary, AppStatePayload), ServiceError> {
        let _guard = BusyGuard::try_acquire(&self.busy.hourly).ok_or_else(|| {
            ServiceError::new("TASK_BUSY", "An hourly check is already running.")
        })?;
        let hourly_gen = self.begin_metrics_generation();
        self.run_check_mode_with_gen(BenchmarkMode::Hourly, None, hourly_gen)
    }

    fn run_check_mode_with_gen(
        &self,
        mode: BenchmarkMode,
        allowed_config_sigs: Option<Vec<String>>,
        metrics_gen: u64,
    ) -> std::result::Result<(HourlyRunSummary, AppStatePayload), ServiceError> {
        if self.is_shutting_down() {
            return Err(ServiceError::new(
                "SHUTTING_DOWN",
                "Application is shutting down.",
            ));
        }

        let sing_box_exe = self.resolved_sing_box_path()?;

        let label = match mode {
            BenchmarkMode::Full => "full benchmark",
            BenchmarkMode::Hourly => "hourly check",
        };
        self.controller
            .push_log(LogLevel::Info, format!("Starting {label}..."));

        let res = run_hourly_check(&HourlyCheckOptions {
            input: self.resolved_nodes_file(),
            config_path: self.resolved_routing_path(),
            out_dir: Some(self.out_dir.clone()),
            sing_box_exe,
            mode,
            refresh_valve: true,
            update_db: false,
            verify_dump: false,
            allowed_config_sigs: allowed_config_sigs.clone(),
            cancel: Some(self.shutdown_flag()),
            nodes_lock: Some(Arc::clone(&self.nodes_lock)),
            active_nodes_path_resolver: Some(self.active_nodes_path_resolver()),
            ..Default::default()
        });

        match res {
            Ok(summary) => {
                if summary.skipped {
                    let msg = summary
                        .reason
                        .clone()
                        .unwrap_or_else(|| "Check skipped because another run is active.".into());
                    self.controller.push_log(LogLevel::Warn, msg);
                } else {
                    self.invalidate_quick_pings_after_benchmark(
                        metrics_gen,
                        allowed_config_sigs.as_deref(),
                    );
                    self.controller.push_log(
                        LogLevel::Info,
                        format!(
                            "Finished {label} in {:.1}s | status={} | alive={}/{} (+{} -{})",
                            summary.duration_sec,
                            summary.status.as_str(),
                            summary.alive_count,
                            summary.tested_count,
                            summary.revived_count,
                            summary.fallen_count
                        ),
                    );
                }
                Ok((summary, self.full_state()))
            }
            Err(err) => {
                self.controller
                    .push_log(LogLevel::Error, format!("{label} failed: {err}"));
                Err(ServiceError::from_core(err))
            }
        }
    }

    pub fn update_valve_sdr(
        &self,
    ) -> std::result::Result<(ValveSdrMeta, AppStatePayload), ServiceError> {
        if self.is_shutting_down() {
            return Err(ServiceError::new(
                "SHUTTING_DOWN",
                "Application is shutting down.",
            ));
        }
        let _guard = BusyGuard::try_acquire(&self.busy.sdr).ok_or_else(|| {
            ServiceError::new("TASK_BUSY", "Valve SDR update is already running.")
        })?;

        self.controller
            .push_log(LogLevel::Info, "Updating Valve SDR relay CIDRs...");
        let sing_box = self.resolved_sing_box_path()?;
        match update_valve_sdr_rules_with_cancel(
            Some(&self.out_dir),
            sing_box.as_deref(),
            true,
            Some(self.shutting_down.as_ref()),
        ) {
            Ok(res) => {
                self.controller.push_log(
                    LogLevel::Info,
                    format!(
                        "Valve SDR updated: {} relays -> {} CIDRs (srs={})",
                        res.meta.unique_relay_ips,
                        res.meta.total_cidrs,
                        if res.meta.compiled_srs {
                            "compiled"
                        } else {
                            "skipped"
                        }
                    ),
                );
                Ok((res.meta, self.full_state()))
            }
            Err(err) => {
                self.controller
                    .push_log(LogLevel::Error, format!("Valve SDR update failed: {err}"));
                Err(ServiceError::from_core(err))
            }
        }
    }

    pub fn fetch_subscription(
        &self,
        name: Option<&str>,
        url: &str,
    ) -> std::result::Result<(ImportNodesSummary, AppStatePayload), ServiceError> {
        let _guard = BusyGuard::try_acquire(&self.busy.subscription).ok_or_else(|| {
            ServiceError::new("TASK_BUSY", "Subscription fetch is already running.")
        })?;

        let trimmed_url = url.trim();
        let host_label = url::Url::parse(trimmed_url)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| "subscription".to_string());

        self.controller.push_log(
            LogLevel::Info,
            format!("Fetching subscription from {host_label}..."),
        );

        let fetched = fetch_subscription_with_info(trimmed_url).map_err(|err| {
            self.controller
                .push_log(LogLevel::Error, format!("Subscription fetch failed: {err}"));
            ServiceError::from_core(err)
        })?;

        self.apply_fetched_subscription_nodes_with_info(
            None,
            name,
            trimmed_url,
            &host_label,
            fetched.parsed,
            fetched.user_info,
        )
    }

    /// Persist nodes parsed from a subscription response, updating `subscription_urls` and
    /// `node_sources` attribution atomically. Exposed for deterministic offline testing.
    pub fn apply_fetched_subscription_nodes(
        &self,
        existing_sub_id: Option<&str>,
        name: Option<&str>,
        trimmed_url: &str,
        host_label: &str,
        parsed: ParsedUriList,
    ) -> std::result::Result<(ImportNodesSummary, AppStatePayload), ServiceError> {
        self.apply_fetched_subscription_nodes_with_info(
            existing_sub_id,
            name,
            trimmed_url,
            host_label,
            parsed,
            None,
        )
    }

    /// Persist nodes parsed from a subscription response along with optional parsed
    /// `subscription-userinfo` traffic/expiration metadata.
    pub fn apply_fetched_subscription_nodes_with_info(
        &self,
        existing_sub_id: Option<&str>,
        name: Option<&str>,
        trimmed_url: &str,
        host_label: &str,
        parsed: ParsedUriList,
        user_info: Option<SubscriptionUserInfo>,
    ) -> std::result::Result<(ImportNodesSummary, AppStatePayload), ServiceError> {
        let _nodes_guard = self.nodes_lock.lock().unwrap();

        let links: Vec<String> = parsed
            .candidates
            .iter()
            .filter_map(|c| to_share_link(&c.raw, Some(&c.name)))
            .collect();
        if links.is_empty() {
            return Err(ServiceError::new(
                "NO_NODES",
                "Subscription contained no supported proxy nodes.",
            ));
        }

        // Re-verify inside the settings lock BEFORE mutating nodes.txt that a refreshed
        // subscription still exists so concurrent deletion can never be resurrected.
        if let Some(target_id) = existing_sub_id {
            let still_exists = self
                .settings
                .lock()
                .unwrap()
                .subscription_urls
                .iter()
                .any(|e| e.id == target_id);
            if !still_exists {
                return Err(ServiceError::new(
                    "NOT_FOUND",
                    format!("Subscription \"{target_id}\" was deleted while refreshing."),
                ));
            }
        }

        // Snapshot pre-existing nodes directly from the exact local `out_dir/nodes.txt` being
        // mutated (NOT `resolved_nodes_file()` which prefers an external `nodesPath`) so any
        // legacy untracked manual node in local nodes.txt retains its Manual owner alongside
        // the new subscription owner.
        let preexisting_sigs: HashSet<String> = self
            .load_local_nodes_candidates()
            .into_iter()
            .map(|c| c.config_sig)
            .collect();

        let summary = import_nodes_from_text(&self.out_dir, &links.join("\n"), false)
            .map_err(ServiceError::from_core)?;
        self.invalidate_candidates_cache();

        let display_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| host_label.to_string());
        let now_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let imported_from_sub = parsed.candidates.len();

        let mut assigned_sub_id = String::new();
        let mut assigned_sub_name = display_name.clone();

        self.try_update_settings_and_save(|s| {
            s.nodes_path = None;
            let apply_user_info = |entry: &mut SubscriptionEntry, info: &Option<SubscriptionUserInfo>| {
                if let Some(ref ui) = info {
                    entry.upload_bytes = ui.upload_bytes;
                    entry.download_bytes = ui.download_bytes;
                    entry.total_bytes = ui.total_bytes;
                    entry.expire_utc = ui.expire_utc.clone();
                }
            };
            if let Some(target_id) = existing_sub_id {
                let entry = s
                    .subscription_urls
                    .iter_mut()
                    .find(|e| e.id == target_id)
                    .ok_or_else(|| {
                        ServiceError::new(
                            "NOT_FOUND",
                            format!("Subscription \"{target_id}\" was deleted while refreshing."),
                        )
                    })?;
                if name.is_some_and(|n| !n.trim().is_empty()) {
                    entry.name = display_name.clone();
                }
                entry.updated_at_utc = Some(now_utc.clone());
                entry.node_count = imported_from_sub;
                apply_user_info(entry, &user_info);
                assigned_sub_id = entry.id.clone();
                assigned_sub_name = entry.name.clone();
            } else if let Some(entry) = s
                .subscription_urls
                .iter_mut()
                .find(|e| e.url == trimmed_url)
            {
                if name.is_some_and(|n| !n.trim().is_empty()) {
                    entry.name = display_name.clone();
                }
                entry.updated_at_utc = Some(now_utc.clone());
                entry.node_count = imported_from_sub;
                apply_user_info(entry, &user_info);
                assigned_sub_id = entry.id.clone();
                assigned_sub_name = entry.name.clone();
            } else {
                let id = generate_entity_id("sub");
                assigned_sub_id = id.clone();
                assigned_sub_name = display_name.clone();
                let mut entry = SubscriptionEntry {
                    id,
                    name: display_name,
                    url: trimmed_url.to_string(),
                    updated_at_utc: Some(now_utc),
                    node_count: imported_from_sub,
                    ..SubscriptionEntry::default()
                };
                apply_user_info(&mut entry, &user_info);
                s.subscription_urls.push(entry);
            }
            Ok(())
        })?;

        self.update_node_sources(|sources| {
            let sub_owner = NodeOwner::subscription(
                assigned_sub_id.clone(),
                assigned_sub_name.clone(),
            );
            for cand in &parsed.candidates {
                let entry = sources.entry(cand.config_sig.clone()).or_insert_with(|| {
                    if preexisting_sigs.contains(&cand.config_sig) {
                        NodeSourceRecord::from_owner(NodeOwner::manual())
                    } else {
                        NodeSourceRecord::from_owner(sub_owner.clone())
                    }
                });
                entry.add_owner(sub_owner.clone());
            }
        })?;

        self.controller.push_log(
            LogLevel::Info,
            format!(
                "Subscription {host_label}: +{} new nodes (total {})",
                summary.imported_count, summary.total_count
            ),
        );

        Ok((summary, self.full_state()))
    }

    pub fn refresh_subscription(
        &self,
        id: &str,
    ) -> std::result::Result<(ImportNodesSummary, AppStatePayload), ServiceError> {
        let _guard = BusyGuard::try_acquire(&self.busy.subscription).ok_or_else(|| {
            ServiceError::new("TASK_BUSY", "Subscription fetch is already running.")
        })?;

        let sub_id = id.trim();
        if sub_id.is_empty() {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                "Subscription id cannot be empty.",
            ));
        }

        let entry = self
            .settings_snapshot()
            .subscription_urls
            .into_iter()
            .find(|e| e.id == sub_id)
            .ok_or_else(|| {
                ServiceError::new("NOT_FOUND", format!("Subscription \"{sub_id}\" not found."))
            })?;

        let trimmed_url = entry.url.trim().to_string();
        let host_label = url::Url::parse(&trimmed_url)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| "subscription".to_string());

        self.controller.push_log(
            LogLevel::Info,
            format!("Refreshing subscription from {host_label}..."),
        );

        let fetched = fetch_subscription_with_info(&trimmed_url).map_err(|err| {
            self.controller
                .push_log(LogLevel::Error, format!("Subscription refresh failed: {err}"));
            ServiceError::from_core(err)
        })?;

        self.apply_fetched_subscription_nodes_with_info(
            Some(sub_id),
            Some(&entry.name),
            &trimmed_url,
            &host_label,
            fetched.parsed,
            fetched.user_info,
        )
    }

    pub fn delete_subscription(
        &self,
        id: &str,
        remove_nodes: bool,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        let _busy_guard = BusyGuard::try_acquire(&self.busy.subscription).ok_or_else(|| {
            ServiceError::new("TASK_BUSY", "Subscription operation is already running.")
        })?;
        let _nodes_guard = self.nodes_lock.lock().unwrap();

        let sub_id = id.trim();
        if sub_id.is_empty() {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                "Subscription id cannot be empty.",
            ));
        }

        let exists = self
            .settings_snapshot()
            .subscription_urls
            .iter()
            .any(|e| e.id == sub_id);
        if !exists {
            return Err(ServiceError::new(
                "NOT_FOUND",
                format!("Subscription \"{sub_id}\" not found."),
            ));
        }

        // Only delete a node from nodes.txt and custom groups if removing `sub_id` leaves
        // it with 0 remaining owners (preserving Manual, ThroneDb, or other-subscription nodes).
        let removed_sigs: HashSet<String> = if remove_nodes {
            let sources = self.node_sources.lock().unwrap();
            sources
                .iter()
                .filter_map(|(sig, rec)| {
                    if !rec.has_subscription_owner(sub_id) {
                        return None;
                    }
                    let mut simulated = rec.clone();
                    if simulated.remove_subscription_owner(sub_id) {
                        Some(sig.clone())
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            HashSet::new()
        };

        if remove_nodes && !removed_sigs.is_empty() {
            let current_settings = self.settings_snapshot();
            let pre_live_sigs = self.live_valid_candidate_sigs();
            let post_live_sigs =
                self.simulate_delete_sigs_post_op_sigs(&removed_sigs, &pre_live_sigs);
            let dependent_layers = self.enabled_layers_broken_by_transition(
                &pre_live_sigs,
                &post_live_sigs,
                &removed_sigs,
                &current_settings.groups,
            )?;
            if !dependent_layers.is_empty() {
                return Err(ServiceError::new(
                    "LAYER_DEPENDENCY",
                    format!(
                        "Cannot delete subscription \"{sub_id}\" and its nodes: referenced by enabled routing layer(s): {}. Disable or update those layers first.",
                        dependent_layers.join(", ")
                    ),
                ));
            }
            let nodes_path = self.out_dir.join("nodes.txt");
            remove_nodes_by_config_sigs(&nodes_path, &removed_sigs)
                .map_err(ServiceError::from_core)?;
            self.invalidate_candidates_cache();
        }

        self.update_node_sources(|sources| {
            if remove_nodes {
                let mut zero_owner_sigs = Vec::new();
                for (sig, rec) in sources.iter_mut() {
                    if rec.has_subscription_owner(sub_id)
                        && rec.remove_subscription_owner(sub_id)
                    {
                        zero_owner_sigs.push(sig.clone());
                    }
                }
                for sig in zero_owner_sigs {
                    sources.remove(&sig);
                }
            } else {
                for rec in sources.values_mut() {
                    if rec.has_subscription_owner(sub_id) {
                        rec.detach_subscription_owner(sub_id);
                    }
                }
            }
        })?;

        self.try_update_settings_and_save(|s| {
            s.subscription_urls.retain(|e| e.id != sub_id);
            if remove_nodes && !removed_sigs.is_empty() {
                for g in &mut s.groups {
                    g.node_sigs.retain(|sig| !removed_sigs.contains(sig));
                }
                if let LiveProfile::SingleNode { ref config_sig } = s.selected_profile {
                    if removed_sigs.contains(config_sig) {
                        s.selected_profile = LiveProfile::AutoSelector;
                    }
                }
            }
            Ok(())
        })?;

        self.controller.push_log(
            LogLevel::Info,
            format!(
                "Deleted subscription \"{sub_id}\"{}.",
                if remove_nodes {
                    format!(" and removed {} node(s)", removed_sigs.len())
                } else {
                    String::new()
                }
            ),
        );

        Ok(self.full_state())
    }

    pub fn create_group(
        &self,
        name: &str,
        node_sigs: Vec<String>,
    ) -> std::result::Result<(CustomGroup, AppStatePayload), ServiceError> {
        let trimmed_name = validate_group_name(name)?;
        let deduped_sigs = normalize_node_sigs(&node_sigs)?;

        let mut created: Option<CustomGroup> = None;
        self.try_update_settings_and_save(|s| {
            if s.groups.len() >= MAX_CUSTOM_GROUPS {
                return Err(ServiceError::new(
                    "INVALID_ARGUMENT",
                    format!("Maximum of {MAX_CUSTOM_GROUPS} custom groups reached."),
                ));
            }
            let group = CustomGroup {
                id: generate_entity_id("grp"),
                name: trimmed_name.clone(),
                node_sigs: deduped_sigs.clone(),
                created_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            };
            s.groups.push(group.clone());
            created = Some(group);
            Ok(())
        })?;

        let mut safe_group = created.expect("group created");
        safe_group.name = redact_public_text(&safe_group.name);
        self.controller.push_log(
            LogLevel::Info,
            format!("Created custom group \"{}\".", safe_group.name),
        );
        Ok((safe_group, self.full_state()))
    }

    pub fn rename_group(
        &self,
        id: &str,
        name: &str,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        let gid = id.trim();
        if gid.is_empty() {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                "Group id cannot be empty.",
            ));
        }
        let trimmed_name = validate_group_name(name)?;

        self.try_update_settings_and_save(|s| {
            let group = s
                .groups
                .iter_mut()
                .find(|g| g.id == gid)
                .ok_or_else(|| {
                    ServiceError::new("NOT_FOUND", format!("Custom group \"{gid}\" not found."))
                })?;
            group.name = trimmed_name.clone();
            Ok(())
        })?;

        Ok(self.full_state())
    }

    pub fn delete_group(&self, id: &str) -> std::result::Result<AppStatePayload, ServiceError> {
        let gid = id.trim();
        if gid.is_empty() {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                "Group id cannot be empty.",
            ));
        }

        let dependent_layers = self.enabled_layers_referencing_group(gid)?;
        if !dependent_layers.is_empty() {
            return Err(ServiceError::new(
                "LAYER_DEPENDENCY",
                format!(
                    "Cannot delete group \"{gid}\": referenced by enabled routing layer(s): {}. Disable or update those layers first.",
                    dependent_layers.join(", ")
                ),
            ));
        }

        self.try_update_settings_and_save(|s| {
            let before = s.groups.len();
            s.groups.retain(|g| g.id != gid);
            if s.groups.len() == before {
                return Err(ServiceError::new(
                    "NOT_FOUND",
                    format!("Custom group \"{gid}\" not found."),
                ));
            }
            if matches!(
                s.selected_profile,
                LiveProfile::Group { ref group_id } if group_id == gid
            ) {
                s.selected_profile = LiveProfile::AutoSelector;
            }
            Ok(())
        })?;

        Ok(self.full_state())
    }

    /// Delete a single node by `config_sig` from local `nodes.txt`, `node_sources`, and custom
    /// groups, resetting `selected_profile` to `AutoSelector` if that node was selected.
    ///
    /// Serializes against VPN lifecycle transitions (`vpn_lifecycle_lock -> nodes_lock`),
    /// rejects active/connecting nodes (`NODE_ACTIVE`), rejects deletion when an external
    /// `nodesPath` is active (`EXTERNAL_NODES_SOURCE`), rejects breaking enabled `SingleNode` /
    /// `Group` routing layers (`LAYER_DEPENDENCY`), and rolls back prior file writes if a
    /// subsequent persistence step fails.
    pub fn delete_node(&self, config_sig: &str) -> std::result::Result<AppStatePayload, ServiceError> {
        // Strict global lock order: `vpn_lifecycle_lock -> nodes_lock -> node_sources / settings`.
        let _lifecycle_guard = self.vpn_lifecycle_lock.lock().unwrap();
        let _nodes_guard = self.nodes_lock.lock().unwrap();

        let sig = config_sig.trim();
        if sig.is_empty() || sig.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                "Node configSig cannot be empty or invalid.",
            ));
        }

        // Refuse to delete any server that is or could be actively used by an in-flight VPN
        // connection (SingleNode, active Group member, or any node while an automatic urltest
        // profile such as Gaming/Work/AutoSelector is connected/connecting).
        let current_settings = self.settings_snapshot();
        let vpn_snap = self.controller.snapshot();
        let vpn_in_flight = matches!(
            vpn_snap.state,
            VpnState::Connected | VpnState::Connecting | VpnState::Stopping
        );
        let is_active_node = vpn_in_flight
            && (vpn_snap.active_node_config_sig.as_deref() == Some(sig)
                || match &vpn_snap.active_profile {
                    LiveProfile::SingleNode { config_sig } => config_sig == sig,
                    LiveProfile::Group { group_id } => current_settings
                        .groups
                        .iter()
                        .find(|g| g.id == *group_id)
                        .is_some_and(|g| g.node_sigs.iter().any(|s| s == sig)),
                    LiveProfile::Gaming | LiveProfile::Work | LiveProfile::AutoSelector => true,
                });
        if is_active_node {
            return Err(ServiceError::new(
                "NODE_ACTIVE",
                "Cannot delete this server while VPN is connected or connecting to it. Disconnect first.",
            ));
        }

        // Check configured `nodesPath` directly BEFORE any `resolved_nodes_file()` fallback so
        // an inaccessible or missing external path never silently falls back to mutating local
        // `nodes.txt`.
        let nodes_path = self.local_nodes_path();
        if let Some(configured_raw) = current_settings
            .nodes_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let configured_path = PathBuf::from(configured_raw);
            let same_as_local = match (configured_path.canonicalize(), nodes_path.canonicalize()) {
                (Ok(a), Ok(b)) => a == b,
                _ => configured_path == nodes_path,
            };
            if !same_as_local {
                return Err(ServiceError::new(
                    "EXTERNAL_NODES_SOURCE",
                    "Cannot delete individual servers while an external nodes file path is configured. Edit the external file or clear nodesPath in Settings.",
                ));
            }
        }

        let exists_local = self
            .load_local_nodes_candidates()
            .iter()
            .any(|c| c.config_sig == sig);
        if !exists_local {
            return Err(ServiceError::new(
                "NOT_FOUND",
                format!("Node \"{sig}\" not found in local nodes.txt."),
            ));
        }

        let mut removed_sigs = HashSet::new();
        removed_sigs.insert(sig.to_string());

        let pre_live_sigs = self.live_valid_candidate_sigs();
        let post_live_sigs =
            self.simulate_delete_sigs_post_op_sigs(&removed_sigs, &pre_live_sigs);
        let dependent_layers = self.enabled_layers_broken_by_transition(
            &pre_live_sigs,
            &post_live_sigs,
            &removed_sigs,
            &current_settings.groups,
        )?;
        if !dependent_layers.is_empty() {
            return Err(ServiceError::new(
                "LAYER_DEPENDENCY",
                format!(
                    "Cannot delete node \"{sig}\": referenced by enabled routing layer(s): {}. Disable or update those layers first.",
                    dependent_layers.join(", ")
                ),
            ));
        }

        // Snapshot all files strictly before mutating so non-NotFound read errors abort early
        // (never misinterpreting an unreadable file as absent) and rollback errors are surfaced.
        let orig_nodes_bytes = fs::read(&nodes_path).map_err(|e| {
            ServiceError::new(
                "IO_ERROR",
                format!("Failed to snapshot local nodes.txt before deleting node: {e}"),
            )
        })?;
        let sources_path = self.out_dir.join(throne_core::NODE_SOURCES_FILE);
        let orig_sources_bytes = match fs::read(&sources_path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(ServiceError::new(
                    "IO_ERROR",
                    format!("Failed to snapshot node-sources.json before deleting node: {e}"),
                ));
            }
        };
        let orig_sources_map = self.node_sources.lock().unwrap().clone();

        remove_nodes_by_config_sigs(&nodes_path, &removed_sigs).map_err(ServiceError::from_core)?;
        self.invalidate_candidates_cache();

        if let Err(err) = self.update_node_sources(|sources| {
            sources.remove(sig);
        }) {
            *self.node_sources.lock().unwrap() = orig_sources_map;
            self.invalidate_candidates_cache();
            if let Err(rb_err) = atomic_write(&nodes_path, &orig_nodes_bytes) {
                return Err(ServiceError::new(
                    "DESYNC_ERROR",
                    format!(
                        "{}; additionally failed to roll back nodes.txt: {rb_err}",
                        err.message
                    ),
                ));
            }
            return Err(err);
        }

        if let Err(err) = self.try_update_settings_and_save(|s| {
            for g in &mut s.groups {
                g.node_sigs.retain(|item| item != sig);
            }
            if let LiveProfile::SingleNode { ref config_sig } = s.selected_profile {
                if config_sig == sig {
                    s.selected_profile = LiveProfile::AutoSelector;
                }
            }
            Ok(())
        }) {
            *self.node_sources.lock().unwrap() = orig_sources_map;
            self.invalidate_candidates_cache();
            let mut rb_errors = Vec::new();
            if let Err(e) = atomic_write(&nodes_path, &orig_nodes_bytes) {
                rb_errors.push(format!("nodes.txt: {e}"));
            }
            match orig_sources_bytes {
                Some(ref bytes) => {
                    if let Err(e) = atomic_write(&sources_path, bytes) {
                        rb_errors.push(format!("node-sources.json: {e}"));
                    }
                }
                None => {
                    if let Err(e) = fs::remove_file(&sources_path) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            rb_errors.push(format!("remove node-sources.json: {e}"));
                        }
                    }
                }
            }
            if !rb_errors.is_empty() {
                return Err(ServiceError::new(
                    "DESYNC_ERROR",
                    format!(
                        "{}; additionally failed to roll back: {}",
                        err.message,
                        rb_errors.join(", ")
                    ),
                ));
            }
            return Err(err);
        }

        self.metrics_cache.lock().unwrap().quick_pings.remove(sig);

        self.controller
            .push_log(LogLevel::Info, format!("Deleted node \"{sig}\"."));
        Ok(self.full_state())
    }

    pub fn set_group_nodes(
        &self,
        id: &str,
        node_sigs: Vec<String>,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        let _nodes_guard = self.nodes_lock.lock().unwrap();
        let gid = id.trim();
        if gid.is_empty() {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                "Group id cannot be empty.",
            ));
        }
        let deduped_sigs = normalize_node_sigs(&node_sigs)?;

        let dependent_layers = self.enabled_layers_referencing_group(gid)?;
        if !dependent_layers.is_empty() {
            let avail = self.live_valid_candidate_sigs();
            let valid_count = deduped_sigs
                .iter()
                .filter(|s| avail.contains(s.as_str()))
                .count();
            if deduped_sigs.is_empty() || valid_count == 0 {
                return Err(ServiceError::new(
                    "LAYER_DEPENDENCY",
                    format!(
                        "Cannot set group \"{gid}\" without any live valid candidate nodes: referenced by enabled routing layer(s): {}. Disable or update those layers first.",
                        dependent_layers.join(", ")
                    ),
                ));
            }
        }

        self.try_update_settings_and_save(|s| {
            let group = s
                .groups
                .iter_mut()
                .find(|g| g.id == gid)
                .ok_or_else(|| {
                    ServiceError::new("NOT_FOUND", format!("Custom group \"{gid}\" not found."))
                })?;
            group.node_sigs = deduped_sigs.clone();
            Ok(())
        })?;

        Ok(self.full_state())
    }

    pub fn import_nodes_text(
        &self,
        text: &str,
        replace: bool,
    ) -> std::result::Result<(ImportNodesSummary, AppStatePayload), ServiceError> {
        let _nodes_guard = self.nodes_lock.lock().unwrap();
        if text.len() > MAX_IMPORT_TEXT_BYTES {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                format!("Import text exceeds maximum allowed size of {MAX_IMPORT_TEXT_BYTES} bytes."),
            ));
        }
        let parsed = parse_proxy_uri_list(
            text,
            ParseOptions {
                dedupe_by_endpoint: false,
                ..ParseOptions::default()
            },
        );
        // R3-02: Compute the exact post-operation active candidate set using the same
        // serialization and `ParseOptions::default()` endpoint-deduplication semantics as
        // `connect`, checking active layers even when switching away from an external `nodesPath`
        // (both `replace=true` and `replace=false` clear `settings.nodes_path`).
        let current_settings = self.settings_snapshot();
        if replace || current_settings.nodes_path.is_some() {
            let pre_live_sigs = self.live_valid_candidate_sigs();
            let post_live_sigs = self.simulate_import_nodes_post_op_sigs(&parsed, replace);
            let empty_removed: HashSet<String> = HashSet::new();
            let dependent_layers = self.enabled_layers_broken_by_transition(
                &pre_live_sigs,
                &post_live_sigs,
                &empty_removed,
                &current_settings.groups,
            )?;
            if !dependent_layers.is_empty() {
                return Err(ServiceError::new(
                    "LAYER_DEPENDENCY",
                    format!(
                        "Cannot replace nodes.txt: removed node(s) are referenced by enabled routing layer(s): {}. Disable or update those layers first.",
                        dependent_layers.join(", ")
                    ),
                ));
            }
        }
        let summary = import_nodes_from_text(&self.out_dir, text, replace)
            .map_err(ServiceError::from_core)?;
        self.invalidate_candidates_cache();

        self.update_node_sources(|sources| {
            if replace {
                sources.clear();
            }
            for cand in &parsed.candidates {
                sources
                    .entry(cand.config_sig.clone())
                    .and_modify(|rec| rec.add_owner(NodeOwner::manual()))
                    .or_insert_with(|| NodeSourceRecord::from_owner(NodeOwner::manual()));
            }
        })?;

        let _ = self.update_settings_and_save(|s| s.nodes_path = None);
        self.controller.push_log(
            LogLevel::Info,
            format!(
                "Imported {} nodes into nodes.txt (total {}, duplicates skipped {})",
                summary.imported_count, summary.total_count, summary.duplicate_skipped
            ),
        );
        Ok((summary, self.full_state()))
    }

    /// Read text from the Windows clipboard (`CF_UNICODETEXT`, bounded by `MAX_IMPORT_TEXT_BYTES`)
    /// and auto-import either as a subscription (single `http(s)://` URL, validated via SSRF guard)
    /// or as proxy URIs / base64 text.
    pub fn import_from_clipboard(
        &self,
    ) -> std::result::Result<(Value, AppStatePayload), ServiceError> {
        let text = if let Some(overridden) = self.clipboard_override.lock().unwrap().clone() {
            overridden
        } else if self.isolated {
            return Err(ServiceError::new(
                "CLIPBOARD_EMPTY",
                "Clipboard is empty or does not contain text.",
            ));
        } else {
            read_clipboard_text_windows()?
        };
        self.import_from_clipboard_text(&text)
    }

    /// Auto-detect and import clipboard text: single `http(s)://` URL -> `fetch_subscription`,
    /// otherwise -> `import_nodes_text`.
    pub fn import_from_clipboard_text(
        &self,
        raw_text: &str,
    ) -> std::result::Result<(Value, AppStatePayload), ServiceError> {
        if raw_text.len() > MAX_IMPORT_TEXT_BYTES {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                format!(
                    "Clipboard text exceeds maximum allowed size of {MAX_IMPORT_TEXT_BYTES} bytes."
                ),
            ));
        }
        let trimmed = raw_text.trim();
        if trimmed.is_empty() {
            return Err(ServiceError::new(
                "CLIPBOARD_EMPTY",
                "Clipboard is empty or does not contain text.",
            ));
        }

        if is_single_http_url(trimmed) {
            let (summary, state) = self.fetch_subscription(None, trimmed)?;
            Ok((
                json!({
                    "kind": "subscription",
                    "summary": summary,
                }),
                state,
            ))
        } else {
            let (summary, state) = self.import_nodes_text(trimmed, false)?;
            Ok((
                json!({
                    "kind": "nodes",
                    "summary": summary,
                }),
                state,
            ))
        }
    }

    pub fn import_throne_db(
        &self,
        explicit_path: Option<&str>,
    ) -> std::result::Result<(ImportNodesSummary, AppStatePayload), ServiceError> {
        let _nodes_guard = self.nodes_lock.lock().unwrap();
        let db_path = self.resolve_throne_db_path(explicit_path).ok_or_else(|| {
            ServiceError::new(
                "THRONE_DB_MISSING",
                "throne.db not found. Provide a path to throne.db or place Throne in ./runtime/Throne.",
            )
        })?;

        // Snapshot pre-existing nodes directly from local `out_dir/nodes.txt` (not external
        // `nodesPath`) before merging DB nodes.
        let preexisting_sigs: HashSet<String> = self
            .load_local_nodes_candidates()
            .into_iter()
            .map(|c| c.config_sig)
            .collect();

        let (summary, extracted_sigs) = import_nodes_from_throne_db_with_sigs(&db_path, &self.out_dir)
            .map_err(ServiceError::from_core)?;
        self.invalidate_candidates_cache();
        let _ = self.update_settings_and_save(|s| s.nodes_path = None);

        // Attach NodeOwner::ThroneDb to EVERY extracted DB node signature, preserving existing
        // owners (e.g. Subscription co-owners) and untracked local Manual pre-existing owners.
        self.update_node_sources(|sources| {
            for sig in &extracted_sigs {
                let entry = sources.entry(sig.clone()).or_insert_with(|| {
                    if preexisting_sigs.contains(sig) {
                        NodeSourceRecord::from_owner(NodeOwner::manual())
                    } else {
                        NodeSourceRecord::from_owner(NodeOwner::throne_db())
                    }
                });
                entry.add_owner(NodeOwner::throne_db());
            }
        })?;

        self.controller.push_log(
            LogLevel::Info,
            format!(
                "Imported {} nodes from Throne DB (total {})",
                summary.imported_count, summary.total_count
            ),
        );
        Ok((summary, self.full_state()))
    }

    fn resolve_throne_db_path(&self, explicit: Option<&str>) -> Option<PathBuf> {
        if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            let p = PathBuf::from(raw);
            let full = if p.is_absolute() {
                p
            } else {
                self.base_dir.join(p)
            };
            if full.is_file() {
                return Some(full);
            }
            if full.is_dir() {
                let nested = full.join("config").join("throne.db");
                if nested.is_file() {
                    return Some(nested);
                }
                let direct = full.join("throne.db");
                if direct.is_file() {
                    return Some(direct);
                }
            }
            return None;
        }

        if self.isolated {
            let local = self.out_dir.join("throne.db");
            return local.is_file().then_some(local);
        }

        if let Some(throne_dir) = find_throne_dir(None) {
            let db = throne_dir.join("config").join("throne.db");
            if db.is_file() {
                return Some(db);
            }
        }

        for env_key in ["LOCALAPPDATA", "APPDATA"] {
            if let Some(base) = std::env::var_os(env_key).map(PathBuf::from) {
                let db = base.join("Throne").join("config").join("throne.db");
                if db.is_file() {
                    return Some(db);
                }
            }
        }

        None
    }

    pub fn save_routing(
        &self,
        raw_config: Value,
    ) -> std::result::Result<(RoutingConfig, AppStatePayload), ServiceError> {
        let Some(raw_obj) = raw_config.as_object() else {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                "Routing config payload must be a JSON object.",
            ));
        };

        // SEC-05 & SEC-06: When `layers` is omitted from a legacy saveRouting request, load
        // existing config strictly (defaulting only on NotFound) so corrupted files are never
        // silently overwritten and existing v3 layers/defaultAction are preserved intact.
        // An explicit full v3 payload containing `layers` may still overwrite a corrupted file
        // for user-initiated recovery.
        let has_layers_in_req = matches!(raw_obj.get("layers"), Some(v) if !v.is_null());
        let has_default_action_in_req =
            matches!(raw_obj.get("defaultAction"), Some(v) if !v.is_null());
        let has_bypass_lan_in_req =
            matches!(raw_obj.get("bypassLan"), Some(v) if !v.is_null());
        let existing = if has_layers_in_req {
            None
        } else {
            Some(self.load_routing_strict()?)
        };

        let mut routing: RoutingConfig =
            match serde_json::from_value::<RoutingConfig>(raw_config.clone()) {
                Ok(full) => {
                    // Re-validate derived fields (DNS IP, CIDRs, regexes, ruleSets) via merge_routing_config.
                    let mut normalized_payload = serde_json::Map::new();
                    normalized_payload.insert("replaceDefaults".to_string(), json!(true));
                    normalized_payload
                        .insert("routingMode".to_string(), json!(full.routing_mode));
                    if has_default_action_in_req {
                        normalized_payload
                            .insert("defaultAction".to_string(), json!(full.default_action));
                    }
                    if has_layers_in_req {
                        normalized_payload.insert("layers".to_string(), json!(full.layers));
                    }
                    normalized_payload
                        .insert("valveSdrEnabled".to_string(), json!(full.valve_sdr_enabled));
                    if has_bypass_lan_in_req {
                        normalized_payload.insert("bypassLan".to_string(), json!(full.bypass_lan));
                    }
                    normalized_payload.insert(
                        "bypassLanAndValveInGlobal".to_string(),
                        json!(full.bypass_lan_and_valve_in_global),
                    );
                    normalized_payload
                        .insert("throneGroupName".to_string(), json!(full.throne_group_name));
                    normalized_payload
                        .insert("throneRouteName".to_string(), json!(full.throne_route_name));
                    normalized_payload.insert("directDns".to_string(), json!(full.direct_dns));
                    normalized_payload.insert("remoteDns".to_string(), json!(full.remote_dns));
                    normalized_payload
                        .insert("proxyDomains".to_string(), json!(full.proxy_domains));
                    normalized_payload.insert(
                        "proxyDomainSuffixes".to_string(),
                        json!(full.proxy_domain_suffixes),
                    );
                    normalized_payload.insert("proxyCidrs".to_string(), json!(full.proxy_cidrs));
                    normalized_payload.insert(
                        "proxyProcessNames".to_string(),
                        json!(full.proxy_process_names),
                    );
                    normalized_payload.insert(
                        "directProcessNames".to_string(),
                        json!(full.direct_process_names),
                    );
                    normalized_payload.insert(
                        "directProcessPathRegex".to_string(),
                        json!(full.direct_process_path_regex),
                    );
                    normalized_payload
                        .insert("directDomains".to_string(), json!(full.direct_domains));
                    normalized_payload.insert(
                        "directDomainSuffixes".to_string(),
                        json!(full.direct_domain_suffixes),
                    );
                    normalized_payload.insert("excludeCidrs".to_string(), json!(full.exclude_cidrs));
                    normalized_payload
                        .insert("blockDomains".to_string(), json!(full.block_domains));
                    normalized_payload.insert(
                        "blockDomainSuffixes".to_string(),
                        json!(full.block_domain_suffixes),
                    );
                    normalized_payload.insert("blockCidrs".to_string(), json!(full.block_cidrs));
                    normalized_payload.insert(
                        "blockProcessNames".to_string(),
                        json!(full.block_process_names),
                    );
                    normalized_payload.insert(
                        "discordProcessNames".to_string(),
                        json!(full.discord_process_names),
                    );
                    normalized_payload.insert(
                        "discordDomainSuffixes".to_string(),
                        json!(full.discord_domain_suffixes),
                    );
                    normalized_payload
                        .insert("discordIpCidrs".to_string(), json!(full.discord_ip_cidrs));
                    normalized_payload.insert("ruleSets".to_string(), json!(full.rule_sets));
                    normalized_payload.insert(
                        "nodeFilter".to_string(),
                        json!({
                            "includeRegex": full.node_filter.include_regex,
                            "excludeRegex": full.node_filter.exclude_regex,
                        }),
                    );
                    merge_routing_config(
                        &Value::Object(normalized_payload),
                        &RoutingOverrides::default(),
                    )
                    .map_err(ServiceError::from_core)?
                }
                Err(_) => {
                    // Accept user-editable partial routing config objects as well.
                    merge_routing_config(&raw_config, &RoutingOverrides::default())
                        .map_err(ServiceError::from_core)?
                }
            };

        if let Some(existing) = existing {
            if existing.layers_explicit {
                routing.layers = existing.layers;
                routing.layers_explicit = true;
                if !has_default_action_in_req {
                    routing.default_action = existing.default_action;
                }
                if !has_bypass_lan_in_req {
                    routing.bypass_lan = existing.bypass_lan;
                }
                sync_legacy_routing_fields_from_layers(&mut routing);
            } else if !has_bypass_lan_in_req {
                routing.bypass_lan = existing.bypass_lan;
            }
        }

        let path = self.writable_routing_path();
        save_routing_config(&path, &routing).map_err(ServiceError::from_core)?;
        self.controller
            .push_log(LogLevel::Info, "Routing configuration saved.");
        Ok((routing, self.full_state()))
    }

    /// Save composite routing layers and `defaultAction`, validating all layers and syncing legacy fields.
    pub fn save_routing_layers(
        &self,
        default_action: DefaultRouteAction,
        layers: Vec<RoutingLayer>,
    ) -> std::result::Result<(RoutingConfig, AppStatePayload), ServiceError> {
        self.save_routing_layers_with_globals(default_action, layers, None, None)
    }

    /// Save composite routing layers, `defaultAction`, and optional global `bypassLan` / `directDns`
    /// overrides, validating all layers and DNS addresses before persisting atomically.
    pub fn save_routing_layers_with_globals(
        &self,
        default_action: DefaultRouteAction,
        layers: Vec<RoutingLayer>,
        bypass_lan: Option<bool>,
        direct_dns: Option<String>,
    ) -> std::result::Result<(RoutingConfig, AppStatePayload), ServiceError> {
        let validated = validate_routing_layers(layers).map_err(ServiceError::from_core)?;
        // SEC-05: Never overwrite a corrupted routing.config.json with defaults.
        let mut routing = self.load_routing_strict()?;

        if let Some(raw_dns) = direct_dns {
            let trimmed = raw_dns.trim();
            let effective_dns = if trimmed.is_empty() {
                throne_core::routing::DEFAULT_DIRECT_DNS
            } else {
                trimmed
            };
            let normalized =
                normalize_direct_dns(effective_dns).map_err(ServiceError::from_core)?;
            routing.direct_dns = effective_dns.to_string();
            routing.direct_dns_server = normalized.server;
            routing.direct_dns_sing_box = normalized.sing_box;
            routing.direct_dns_throne_url = normalized.throne_url;
        }

        routing.default_action = default_action;
        routing.layers = validated;
        routing.layers_explicit = true;

        if let Some(bl) = bypass_lan {
            routing.bypass_lan = bl;
            if !bl {
                for layer in &mut routing.layers {
                    layer.bypass_lan = false;
                }
            }
        }

        sync_legacy_routing_fields_from_layers(&mut routing);

        let path = self.writable_routing_path();
        save_routing_config(&path, &routing).map_err(ServiceError::from_core)?;
        self.controller
            .push_log(LogLevel::Info, "Routing layers saved.");
        Ok((routing, self.full_state()))
    }

    /// Toggle a single routing layer's `enabled` state by `id`, persisting atomically.
    pub fn toggle_routing_layer(
        &self,
        layer_id: &str,
        enabled: bool,
    ) -> std::result::Result<(RoutingConfig, AppStatePayload), ServiceError> {
        let target_id = layer_id.trim();
        if target_id.is_empty() {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                "Routing layer id cannot be empty.",
            ));
        }
        // SEC-05: Never overwrite a corrupted routing.config.json with defaults.
        let mut routing = self.load_routing_strict()?;
        let Some(layer) = routing.layers.iter_mut().find(|l| l.id == target_id) else {
            return Err(ServiceError::new(
                "NOT_FOUND",
                format!("Routing layer \"{target_id}\" not found."),
            ));
        };
        layer.enabled = enabled;
        routing.layers_explicit = true;
        sync_legacy_routing_fields_from_layers(&mut routing);

        let path = self.writable_routing_path();
        save_routing_config(&path, &routing).map_err(ServiceError::from_core)?;
        self.controller.push_log(
            LogLevel::Info,
            format!(
                "Routing layer \"{target_id}\" {}.",
                if enabled { "enabled" } else { "disabled" }
            ),
        );
        Ok((routing, self.full_state()))
    }

    pub fn set_ui_mode(&self, mode: UiMode) -> std::result::Result<AppStatePayload, ServiceError> {
        self.update_settings_and_save(|s| s.ui_mode = mode)?;
        Ok(self.full_state())
    }

    pub fn save_partial_settings(
        &self,
        patch: PartialAppSettings,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        if patch.tun_enabled == Some(true) && !self.is_elevated() {
            return Err(ServiceError::new(
                "ELEVATION_REQUIRED",
                "TUN mode requires Administrator privileges.",
            ));
        }

        // Maintain global lock order `nodes_lock -> settings` whenever `nodes_path` changes so
        // external/local source switches serialize cleanly against benchmark publish and node edits.
        let _nodes_guard = patch
            .nodes_path
            .as_ref()
            .map(|_| self.nodes_lock.lock().unwrap_or_else(|e| e.into_inner()));

        // SEC-04: Validate full settings snapshot BEFORE any disk or registry mutation,
        // persist JSON first, then sync HKCU Run with compensating JSON rollback on failure.
        {
            let mut guard = self.settings.lock().unwrap();
            let prev = guard.clone();
            let mut next = guard.clone();
            let prev_start_with_windows = next.start_with_windows;
            let prev_start_minimized = next.start_minimized;

            if let Some(theme) = patch.theme {
                next.theme = theme.trim().to_ascii_lowercase();
            }
            if let Some(lang) = patch.lang {
                next.lang = lang.trim().to_ascii_lowercase();
            }
            if let Some(ui_mode) = patch.ui_mode {
                next.ui_mode = ui_mode;
            }
            if let Some(profile) = patch.selected_profile {
                next.selected_profile = profile.resolve(None)?;
            }
            if let Some(tun) = patch.tun_enabled {
                next.tun_enabled = tun;
            }
            if let Some(proxy) = patch.system_proxy_enabled {
                next.system_proxy_enabled = proxy;
            }
            if let Some(port) = patch.mixed_port {
                next.mixed_port = port;
            }
            if let Some(auto) = patch.auto_check_enabled {
                next.auto_check_enabled = auto;
            }
            if let Some(interval) = patch.auto_check_interval_min {
                next.auto_check_interval_min = interval;
            }
            if let Some(start_win) = patch.start_with_windows {
                next.start_with_windows = start_win;
            }
            if let Some(start_min) = patch.start_minimized {
                next.start_minimized = start_min;
            }
            if let Some(min_tray) = patch.minimize_to_tray_on_close {
                next.minimize_to_tray_on_close = min_tray;
            }
            if let Some(auto_conn) = patch.auto_connect_on_start {
                next.auto_connect_on_start = auto_conn;
            }
            if let Some(allow_lan) = patch.allow_lan {
                next.allow_lan = allow_lan;
            }
            if let Some(sb) = patch.sing_box_path {
                let trimmed = sb.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                if let Some(ref path_str) = trimmed {
                    validate_sing_box_path_syntax(Path::new(path_str))
                        .map_err(ServiceError::from_core)?;
                }
                next.sing_box_path = trimmed;
            }
            if let Some(np) = patch.nodes_path {
                next.nodes_path = np.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            }
            if let Some(subs) = patch.subscription_urls {
                let existing_by_id: HashMap<String, (String, String)> = next
                    .subscription_urls
                    .iter()
                    .map(|e| (e.id.clone(), (e.name.clone(), e.url.clone())))
                    .collect();
                let mut unmasked: Vec<SubscriptionEntry> = subs
                    .into_iter()
                    .map(|mut entry| {
                        let trimmed_id = entry.id.trim().to_string();
                        if !trimmed_id.is_empty() {
                            if let Some((orig_name, orig_url)) = existing_by_id.get(&trimmed_id) {
                                if entry.url == mask_subscription_url(orig_url) {
                                    entry.url = orig_url.clone();
                                }
                                if entry.name == redact_public_text(orig_name) {
                                    entry.name = orig_name.clone();
                                }
                            }
                        }
                        entry.id = trimmed_id;
                        entry
                    })
                    .collect();
                normalize_subscription_ids(&mut unmasked).map_err(ServiceError::from_core)?;
                next.subscription_urls = unmasked;
            }

            // 1. Validate full settings snapshot FIRST (before touching disk or registry).
            validate_gui_settings(&next)?;

            let autostart_changed = next.start_with_windows != prev_start_with_windows
                || (next.start_with_windows && next.start_minimized != prev_start_minimized);
            let autostart_exe = if autostart_changed {
                let exe_path = std::env::current_exe().map_err(|e| {
                    ServiceError::new(
                        "IO_ERROR",
                        format!("Failed to resolve current executable path for autostart: {e}"),
                    )
                })?;
                if next.start_with_windows {
                    // Pre-validate autostart command before touching disk.
                    format_autostart_command(&exe_path, next.start_minimized)
                        .map_err(ServiceError::from_core)?;
                }
                Some(exe_path)
            } else {
                None
            };

            // 2. Persist JSON first (if disk write fails, registry stays untouched).
            save_app_settings(&self.out_dir, &next).map_err(ServiceError::from_core)?;

            // 3. Synchronize HKCU Run with compensating JSON rollback on failure.
            if let Some(ref exe_path) = autostart_exe {
                if let Err(reg_err) = sync_windows_autostart(
                    next.start_with_windows,
                    next.start_minimized,
                    exe_path,
                    self.autostart.as_ref(),
                ) {
                    if let Err(rollback_err) = save_app_settings(&self.out_dir, &prev) {
                        return Err(ServiceError::new(
                            "AUTOSTART_DESYNC",
                            format!(
                                "Autostart registry update failed ({reg_err}) AND compensating rollback of app-settings.json failed ({rollback_err}); disk settings and Windows registry may be out of sync."
                            ),
                        ));
                    }
                    return Err(ServiceError::from_core(reg_err));
                }
            }

            self.auto_check_enabled
                .store(next.auto_check_enabled, Ordering::Release);
            *guard = next;
        }
        drop(_nodes_guard);

        self.controller
            .push_log(LogLevel::Info, "Application settings saved.");
        Ok(self.full_state())
    }

    pub fn set_language(&self, lang: &str) -> std::result::Result<AppStatePayload, ServiceError> {
        let normalized = lang.trim().to_ascii_lowercase();
        if !matches!(normalized.as_str(), "en" | "ru") {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                format!("Unsupported language \"{lang}\". Expected \"en\" or \"ru\"."),
            ));
        }
        self.update_settings_and_save(|s| s.lang = normalized)?;
        Ok(self.full_state())
    }

    pub fn set_theme(&self, theme: &str) -> std::result::Result<AppStatePayload, ServiceError> {
        let normalized = theme.trim().to_ascii_lowercase();
        if !matches!(normalized.as_str(), "system" | "dark" | "light") {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                format!("Unsupported theme \"{theme}\". Expected \"system\", \"dark\", or \"light\"."),
            ));
        }
        self.update_settings_and_save(|s| s.theme = normalized)?;
        Ok(self.full_state())
    }

    pub fn set_appearance(
        &self,
        patch: PartialAppearanceSettings,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        self.try_update_settings_and_save(|s| {
            if let Some(preset) = patch.theme_preset {
                let normalized = preset.trim().to_ascii_lowercase();
                s.appearance.theme_preset = normalized.clone();
                s.theme = theme_mode_for_preset(&normalized).to_string();
            }
            if let Some(accent) = patch.accent_color {
                s.appearance.accent_color = accent.trim().to_ascii_lowercase();
            }
            if let Some(bg) = patch.background {
                if let Some(kind) = bg.kind {
                    s.appearance.background.kind = kind.trim().to_ascii_lowercase();
                }
                if let Some(preset_id) = bg.preset_id {
                    s.appearance.background.preset_id = preset_id.trim().to_ascii_lowercase();
                }
                if let Some(blur_px) = bg.blur_px {
                    s.appearance.background.blur_px = blur_px;
                }
                if let Some(overlay_opacity) = bg.overlay_opacity {
                    s.appearance.background.overlay_opacity = overlay_opacity;
                }
                if let Some(surface_opacity) = bg.surface_opacity {
                    s.appearance.background.surface_opacity = surface_opacity;
                }
                if let Some(scale_pct) = bg.scale_pct {
                    s.appearance.background.scale_pct = scale_pct;
                }
                if let Some(pos_x_pct) = bg.pos_x_pct {
                    s.appearance.background.pos_x_pct = pos_x_pct;
                }
                if let Some(pos_y_pct) = bg.pos_y_pct {
                    s.appearance.background.pos_y_pct = pos_y_pct;
                }
            }
            Ok(())
        })?;
        Ok(self.full_state())
    }

    pub fn set_background_image_path(
        &self,
        raw_path: &str,
    ) -> std::result::Result<AppStatePayload, ServiceError> {
        let _bg_guard = self.background_lock.lock().unwrap();
        let trimmed = raw_path.trim();
        let src = Path::new(trimmed);

        // Open ONCE with FILE_FLAG_OPEN_REPARSE_POINT after walking ancestor components, verify
        // the open handle's attributes & final path, and read directly from that same handle.
        let (file, _verified_src, file_size) =
            open_local_regular_file_verified(src, None).map_err(|err| match err {
                CoreError::Io(_) => ServiceError::new(
                    "INVALID_ARGUMENT",
                    "Selected background image file does not exist or cannot be read.",
                ),
                other => ServiceError::from_core(other),
            })?;
        if file_size > MAX_BACKGROUND_IMAGE_BYTES as u64 {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                format!(
                    "Background image exceeds maximum size of {} MiB.",
                    MAX_BACKGROUND_IMAGE_BYTES / (1024 * 1024)
                ),
            ));
        }

        let mut bytes =
            Vec::with_capacity(file_size.min(MAX_BACKGROUND_IMAGE_BYTES as u64) as usize);
        file.take((MAX_BACKGROUND_IMAGE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| {
                ServiceError::new(
                    "IO_ERROR",
                    "Failed to read selected background image file.",
                )
            })?;

        if bytes.len() > MAX_BACKGROUND_IMAGE_BYTES {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                format!(
                    "Background image exceeds maximum size of {} MiB.",
                    MAX_BACKGROUND_IMAGE_BYTES / (1024 * 1024)
                ),
            ));
        }

        let Some((ext, _mime)) = detect_background_image_format(&bytes) else {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                "Unsupported background image format. Only PNG, JPEG, and WEBP images are allowed.",
            ));
        };

        let bg_dir = self.out_dir.join("backgrounds");
        validate_local_path_syntax(&bg_dir).map_err(ServiceError::from_core)?;
        reject_reparse_points_in_existing_ancestors(&bg_dir).map_err(ServiceError::from_core)?;
        match fs::symlink_metadata(&bg_dir) {
            Ok(dir_meta) => {
                if is_symlink_or_reparse_point_metadata(&dir_meta) || !dir_meta.is_dir() {
                    return Err(ServiceError::new(
                        "INVALID_ARGUMENT",
                        "Background storage directory must be a regular local directory (not a symlink or junction).",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                ensure_dir(&bg_dir).map_err(ServiceError::from_core)?;
            }
            Err(e) => {
                return Err(ServiceError::new(
                    "IO_ERROR",
                    format!("Failed to inspect background directory: {e}"),
                ));
            }
        }
        let canon_bg_dir = validate_background_storage_dir(&bg_dir)?;

        let dest = canon_bg_dir.join(format!("active.{ext}"));
        if let Ok(dest_meta) = fs::symlink_metadata(&dest) {
            if is_symlink_or_reparse_point_metadata(&dest_meta) || !dest_meta.is_file() {
                return Err(ServiceError::new(
                    "INVALID_ARGUMENT",
                    "Active background target must not be a symlink, reparse point, or directory.",
                ));
            }
        }
        atomic_write(&dest, &bytes).map_err(ServiceError::from_core)?;

        for other_ext in ["png", "jpg", "webp"] {
            if other_ext != ext {
                let old = canon_bg_dir.join(format!("active.{other_ext}"));
                remove_file_if_exists(&old)?;
            }
        }

        self.try_update_settings_and_save(|s| {
            s.appearance.background.kind = "image".to_string();
            s.appearance.background.has_custom_image = true;
            s.appearance.background.scale_pct = 100;
            s.appearance.background.pos_x_pct = 50;
            s.appearance.background.pos_y_pct = 50;
            s.appearance.background.image_version =
                s.appearance.background.image_version.saturating_add(1);
            Ok(())
        })?;

        self.controller
            .push_log(LogLevel::Info, "Custom background image updated.");
        Ok(self.full_state())
    }

    pub fn pick_background_image(
        &self,
    ) -> std::result::Result<(bool, AppStatePayload), ServiceError> {
        #[cfg(windows)]
        {
            if self.isolated {
                return Ok((true, self.full_state()));
            }
            match pick_background_image_windows()? {
                Some(selected) => {
                    let state = self.set_background_image_path(&selected)?;
                    Ok((false, state))
                }
                None => Ok((true, self.full_state())),
            }
        }
        #[cfg(not(windows))]
        {
            Ok((true, self.full_state()))
        }
    }

    /// List currently running `.exe` processes on the host (deduplicated, sorted with visible-window
    /// applications first, without local filesystem paths or command-line arguments).
    pub fn list_running_processes(
        &self,
    ) -> std::result::Result<Vec<RunningProcessEntry>, ServiceError> {
        if let Some(ref override_list) = *self.running_processes_override.lock().unwrap() {
            return Ok(override_list.clone());
        }
        if self.isolated {
            return Ok(Vec::new());
        }
        #[cfg(windows)]
        {
            list_running_processes_windows(&self.process_icon_cache)
        }
        #[cfg(not(windows))]
        {
            Ok(Vec::new())
        }
    }

    /// Open a native `.exe` file dialog and return ONLY the validated executable file name
    /// (e.g. `game.exe`) plus whether an application icon was cached, never leaking full disk paths.
    pub fn pick_process_executable(
        &self,
    ) -> std::result::Result<(bool, Option<String>, bool), ServiceError> {
        let is_ru = self.is_russian();
        if let Some(ref override_pick) = *self.picked_executable_override.lock().unwrap() {
            return match override_pick {
                Some(raw_path) => {
                    let name = extract_valid_process_exe_name(raw_path, is_ru)?;
                    let has_icon = self.get_process_icon_png(&name).is_some();
                    Ok((false, Some(name), has_icon))
                }
                None => Ok((true, None, false)),
            };
        }
        if self.isolated {
            return Ok((true, None, false));
        }
        #[cfg(windows)]
        {
            match pick_process_executable_windows(is_ru)? {
                Some(raw_path) => {
                    let name = extract_valid_process_exe_name(&raw_path, is_ru)?;
                    let icon_png = extract_exe_icon_png_windows(Path::new(&raw_path));
                    let has_icon = self.cache_picked_process_icon(&name, icon_png);
                    Ok((false, Some(name), has_icon))
                }
                None => Ok((true, None, false)),
            }
        }
        #[cfg(not(windows))]
        {
            Ok((true, None, false))
        }
    }

    pub fn clear_background_image(&self) -> std::result::Result<AppStatePayload, ServiceError> {
        let _bg_guard = self.background_lock.lock().unwrap();
        let bg_dir = self.out_dir.join("backgrounds");
        validate_local_path_syntax(&bg_dir).map_err(ServiceError::from_core)?;
        reject_reparse_points_in_existing_ancestors(&bg_dir).map_err(ServiceError::from_core)?;
        match fs::symlink_metadata(&bg_dir) {
            Ok(dir_meta) => {
                if is_symlink_or_reparse_point_metadata(&dir_meta) || !dir_meta.is_dir() {
                    return Err(ServiceError::new(
                        "INVALID_ARGUMENT",
                        "Background storage directory must be a regular local directory (not a symlink or junction).",
                    ));
                }
                let canon_bg_dir = validate_background_storage_dir(&bg_dir)?;
                for ext in ["png", "jpg", "webp"] {
                    let p = canon_bg_dir.join(format!("active.{ext}"));
                    remove_file_if_exists(&p)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ServiceError::new(
                    "IO_ERROR",
                    format!("Failed to inspect background directory: {e}"),
                ));
            }
        }

        self.try_update_settings_and_save(|s| {
            s.appearance.background.has_custom_image = false;
            s.appearance.background.scale_pct = 100;
            s.appearance.background.pos_x_pct = 50;
            s.appearance.background.pos_y_pct = 50;
            if s.appearance.background.kind == "image" {
                s.appearance.background.kind = "none".to_string();
            }
            s.appearance.background.image_version =
                s.appearance.background.image_version.saturating_add(1);
            Ok(())
        })?;

        self.controller
            .push_log(LogLevel::Info, "Custom background image cleared.");
        Ok(self.full_state())
    }

    pub fn set_auto_check(&self, enabled: bool) -> std::result::Result<AppStatePayload, ServiceError> {
        self.update_settings_and_save(|s| s.auto_check_enabled = enabled)?;
        self.auto_check_enabled.store(enabled, Ordering::Release);
        self.controller.push_log(
            LogLevel::Info,
            format!(
                "Auto-check {}.",
                if enabled { "enabled" } else { "disabled" }
            ),
        );
        Ok(self.full_state())
    }

    pub fn run_doctor(&self) -> std::result::Result<(DoctorReport, AppStatePayload), ServiceError> {
        let _guard = BusyGuard::try_acquire(&self.busy.doctor).ok_or_else(|| {
            ServiceError::new("TASK_BUSY", "Doctor diagnostic is already running.")
        })?;

        let configured_sb = self
            .settings
            .lock()
            .unwrap()
            .sing_box_path
            .clone()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let resolved_sb = self.resolved_sing_box_path();
        let doctor_sb_opt = match &resolved_sb {
            Ok(Some(p)) => Some(p.clone()),
            Ok(None) => None,
            Err(_) => configured_sb,
        };

        let opts = DoctorOptions {
            input: self.resolved_nodes_file(),
            config_path: self.resolved_routing_path(),
            out_dir: Some(self.out_dir.clone()),
            sing_box_exe: doctor_sb_opt,
            ..Default::default()
        };

        let report = if self.isolated {
            let env = IsolatedDoctorEnv {
                sing_box: resolved_sb.ok().flatten(),
                nic: self.physical_nic().map(|name| PhysicalInterface {
                    interface_name: name,
                    ipv4: "192.0.2.10".to_string(),
                }),
            };
            run_doctor_with_env(&opts, &env)
        } else {
            let _ = self.refresh_physical_nic();
            run_doctor(&opts)
        };

        let report = sanitize_doctor_report(report);
        self.controller.push_log(
            LogLevel::Info,
            format!(
                "Doctor completed: {} errors, {} warnings",
                report.errors, report.warnings
            ),
        );
        *self.last_doctor.lock().unwrap() = Some(report.clone());
        Ok((report, self.full_state()))
    }

    pub fn fetch_connections(&self) -> Vec<LiveConnection> {
        let conns = if matches!(self.controller.snapshot().state, VpnState::Connected) {
            match self.controller.fetch_live_connections() {
                Ok(c) => c,
                Err(_) => self.controller.live_connections(),
            }
        } else {
            self.controller.live_connections()
        };
        conns.into_iter().map(sanitize_live_connection).collect()
    }

    pub fn open_output_folder(&self) -> std::result::Result<PathBuf, ServiceError> {
        ensure_dir(&self.out_dir).map_err(ServiceError::from_core)?;
        let validated = validate_local_directory(&self.out_dir)
            .map_err(|e| ServiceError::new("IO_ERROR", e.to_string()))?;
        #[cfg(windows)]
        {
            if !self.isolated {
                open_local_directory_windows(&validated)
                    .map_err(|e| ServiceError::new("IO_ERROR", e.to_string()))?;
            }
        }
        Ok(validated)
    }

    /// Serialize every settings read-modify-write through a single lock spanning
    /// load -> mutate -> validate -> disk write -> in-memory commit so concurrent
    /// mutations can never drop each other's updates.
    fn try_update_settings_and_save(
        &self,
        mutate: impl FnOnce(&mut AppSettings) -> std::result::Result<(), ServiceError>,
    ) -> std::result::Result<(), ServiceError> {
        let mut guard = self.settings.lock().unwrap();
        let mut next = guard.clone();
        mutate(&mut next)?;
        validate_gui_settings(&next)?;
        save_app_settings(&self.out_dir, &next).map_err(ServiceError::from_core)?;
        self.auto_check_enabled
            .store(next.auto_check_enabled, Ordering::Release);
        *guard = next;
        Ok(())
    }

    fn update_settings_and_save(
        &self,
        mutate: impl FnOnce(&mut AppSettings),
    ) -> std::result::Result<(), ServiceError> {
        self.try_update_settings_and_save(|s| {
            mutate(s);
            Ok(())
        })
    }

    fn update_node_sources(
        &self,
        mutate: impl FnOnce(&mut BTreeMap<String, NodeSourceRecord>),
    ) -> std::result::Result<(), ServiceError> {
        let mut guard = self.node_sources.lock().unwrap();
        let mut next = guard.clone();
        mutate(&mut next);
        save_node_sources(&self.out_dir, &next).map_err(ServiceError::from_core)?;
        *guard = next;
        Ok(())
    }
}

fn generate_entity_id(prefix: &str) -> String {
    match generate_clash_secret() {
        Ok(hex_str) => format!("{prefix}-{}", &hex_str[..12]),
        Err(_) => format!("{prefix}-{}", Utc::now().timestamp_millis()),
    }
}

fn validate_group_name(raw: &str) -> std::result::Result<String, ServiceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_GROUP_NAME_CHARS
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            format!("Group name must be 1..={MAX_GROUP_NAME_CHARS} printable characters."),
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_node_sigs(raw: &[String]) -> std::result::Result<Vec<String>, ServiceError> {
    if raw.len() > MAX_GROUP_NODE_SIGS {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            format!("Group exceeds maximum of {MAX_GROUP_NODE_SIGS} nodeSigs."),
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::new();
    for item in raw {
        let sig = item.trim();
        if sig.is_empty() {
            continue;
        }
        if sig.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                "Invalid configSig in nodeSigs.",
            ));
        }
        if seen.insert(sig.to_string()) {
            out.push(sig.to_string());
        }
    }
    if out.len() > MAX_GROUP_NODE_SIGS {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            format!("Group exceeds maximum of {MAX_GROUP_NODE_SIGS} nodeSigs."),
        ));
    }
    Ok(out)
}

/// Detect supported image format strictly from magic bytes (PNG, JPEG, WEBP).
pub fn detect_background_image_format(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some(("png", "image/png"));
    }
    if bytes.len() >= 3 && &bytes[..3] == b"\xFF\xD8\xFF" {
        return Some(("jpg", "image/jpeg"));
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("webp", "image/webp"));
    }
    None
}

fn remove_file_if_exists(path: &Path) -> std::result::Result<(), ServiceError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ServiceError::new(
            "IO_ERROR",
            format!("Failed to remove background image file: {e}"),
        )),
    }
}

fn validate_background_storage_dir(bg_dir: &Path) -> std::result::Result<PathBuf, ServiceError> {
    validate_local_path_syntax(bg_dir).map_err(ServiceError::from_core)?;
    reject_reparse_points_in_path_components(bg_dir).map_err(ServiceError::from_core)?;
    let dir_meta = fs::symlink_metadata(bg_dir).map_err(|e| {
        ServiceError::new(
            "IO_ERROR",
            format!("Failed to inspect background directory: {e}"),
        )
    })?;
    if is_symlink_or_reparse_point_metadata(&dir_meta) || !dir_meta.is_dir() {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            "Background storage directory must be a regular local directory (not a symlink or junction).",
        ));
    }
    let canon_bg_dir = fs::canonicalize(bg_dir).map_err(|e| {
        ServiceError::new(
            "IO_ERROR",
            format!("Failed to canonicalize background directory: {e}"),
        )
    })?;
    if is_unc_or_network_path(&canon_bg_dir) {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            "Background storage directory resolved to a disallowed UNC/network path.",
        ));
    }
    reject_reparse_points_in_path_components(&canon_bg_dir).map_err(ServiceError::from_core)?;
    Ok(canon_bg_dir)
}

/// Locate the validated active custom background file under `<out_dir>/backgrounds/active.{png,jpg,webp}`,
/// rejecting symlinks, ancestor junctions/reparse points, UNC targets, and paths escaping `<out_dir>/backgrounds`.
pub fn find_active_background_image(out_dir: &Path) -> Option<(PathBuf, &'static str)> {
    let bg_dir = out_dir.join("backgrounds");
    let canon_bg_dir = validate_background_storage_dir(&bg_dir).ok()?;
    for (ext, mime) in [
        ("png", "image/png"),
        ("jpg", "image/jpeg"),
        ("webp", "image/webp"),
    ] {
        let candidate = bg_dir.join(format!("active.{ext}"));
        let Ok((_file, verified_path, _size)) =
            open_local_regular_file_verified(&candidate, Some(&canon_bg_dir))
        else {
            continue;
        };
        return Some((verified_path, mime));
    }
    None
}

/// Open, verify, and read the active custom background asset strictly from `<out_dir>/backgrounds/active.*`
/// using a single open handle (`FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` +
/// `GetFinalPathNameByHandleW`) so there is no check-then-open TOCTOU window.
pub fn load_active_background_image(out_dir: &Path) -> Option<(Vec<u8>, &'static str)> {
    let bg_dir = out_dir.join("backgrounds");
    let canon_bg_dir = validate_background_storage_dir(&bg_dir).ok()?;
    for ext in ["png", "jpg", "webp"] {
        let candidate = bg_dir.join(format!("active.{ext}"));
        let Ok((file, _verified_path, file_size)) =
            open_local_regular_file_verified(&candidate, Some(&canon_bg_dir))
        else {
            continue;
        };
        if file_size > MAX_BACKGROUND_IMAGE_BYTES as u64 {
            return None;
        }
        let mut bytes = Vec::with_capacity(file_size as usize);
        file.take((MAX_BACKGROUND_IMAGE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > MAX_BACKGROUND_IMAGE_BYTES {
            return None;
        }
        let (_, mime) = detect_background_image_format(&bytes)?;
        return Some((bytes, mime));
    }
    None
}

/// Interpret the return value of Win32 `GetOpenFileNameW` together with `CommDlgExtendedError()`.
///
/// Returns `Ok(None)` ONLY when the user cancelled (`ok == 0 && comm_dlg_error == 0`).
/// Any non-zero `comm_dlg_error` is propagated as an `IO_ERROR` rather than disguised as cancel.
pub fn interpret_open_file_dialog_result_with_label(
    ok: i32,
    comm_dlg_error: u32,
    file_buf: &[u16],
    dialog_failed_prefix: &str,
) -> std::result::Result<Option<String>, ServiceError> {
    if ok == 0 {
        if comm_dlg_error == 0 {
            return Ok(None);
        }
        return Err(ServiceError::new(
            "IO_ERROR",
            format!("{dialog_failed_prefix} (CommDlgExtendedError=0x{comm_dlg_error:04X})."),
        ));
    }
    let len = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    let path = String::from_utf16_lossy(&file_buf[..len]);
    let trimmed = path.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

pub fn interpret_open_file_dialog_result(
    ok: i32,
    comm_dlg_error: u32,
    file_buf: &[u16],
) -> std::result::Result<Option<String>, ServiceError> {
    interpret_open_file_dialog_result_with_label(
        ok,
        comm_dlg_error,
        file_buf,
        "Background image file dialog failed",
    )
}

#[cfg(windows)]
fn pick_background_image_windows() -> std::result::Result<Option<String>, ServiceError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        CommDlgExtendedError, GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
        OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    let filter: Vec<u16> = "Images (*.png;*.jpg;*.jpeg;*.webp)\0*.png;*.jpg;*.jpeg;*.webp\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Select Background Image\0".encode_utf16().collect();
    let mut file_buf = vec![0u16; 4096];

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = null_mut();
    ofn.lpstrFilter = filter.as_ptr();
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    let comm_dlg_error = if ok == 0 {
        unsafe { CommDlgExtendedError() }
    } else {
        0
    };
    interpret_open_file_dialog_result(ok, comm_dlg_error, &file_buf)
}

const MAX_RUNNING_PROCESSES: usize = 400;
const MAX_PROCESS_NAME_CHARS: usize = 128;
const MAX_PROCESS_ICON_CACHE: usize = 512;
const PROCESS_ICON_SIZE: u32 = 32;

/// Convert a 32-bit top-down BGRA DIB buffer (plus optional `DI_MASK` DIB buffer for legacy
/// non-alpha icons, including pure-black silhouettes) into straight 32-bit RGBA pixels.
/// Returns `None` if no opaque/visible pixel remains.
pub fn convert_icon_dib_to_rgba(bgra: &[u8], mask_dib: Option<&[u8]>) -> Option<Vec<u8>> {
    if bgra.is_empty() || !bgra.len().is_multiple_of(4) {
        return None;
    }
    let has_alpha = bgra.chunks_exact(4).any(|px| px[3] != 0);
    let mut rgba = vec![0u8; bgra.len()];
    if has_alpha {
        for (src, dst) in bgra.chunks_exact(4).zip(rgba.chunks_exact_mut(4)) {
            let a = src[3];
            if a == 0 {
                dst.copy_from_slice(&[0, 0, 0, 0]);
            } else if a == 255 {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = 255;
            } else {
                // DrawIconEx writes premultiplied RGB onto zeroed DIB; unpremultiply for straight RGBA PNG.
                let a_u32 = a as u32;
                dst[0] = (((src[2] as u32) * 255 + a_u32 / 2) / a_u32).min(255) as u8;
                dst[1] = (((src[1] as u32) * 255 + a_u32 / 2) / a_u32).min(255) as u8;
                dst[2] = (((src[0] as u32) * 255 + a_u32 / 2) / a_u32).min(255) as u8;
                dst[3] = a;
            }
        }
    } else {
        // Legacy non-alpha icon (including all-black silhouettes): derive opacity from DI_MASK.
        let valid_mask = mask_dib.filter(|m| m.len() == bgra.len());
        for (i, (src, dst)) in bgra
            .chunks_exact(4)
            .zip(rgba.chunks_exact_mut(4))
            .enumerate()
        {
            let opaque = match valid_mask {
                Some(m) => m[i * 4] == 0,
                None => src[0] != 0 || src[1] != 0 || src[2] != 0,
            };
            if opaque {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = 255;
            }
        }
    }

    if rgba.chunks_exact(4).any(|px| px[3] != 0) {
        Some(rgba)
    } else {
        None
    }
}

/// Encode a 32-bit RGBA pixel buffer into a valid, self-contained PNG image using uncompressed
/// zlib stored blocks (zero external dependencies, fast for small 32x32 application icons).
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || width > 256 || height > 256 {
        return None;
    }
    let expected = (width as usize).checked_mul(height as usize)?.checked_mul(4)?;
    if rgba.len() != expected {
        return None;
    }

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in bytes {
            crc ^= b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn push_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        let crc = crc32(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    let stride = (width as usize) * 4;
    let mut raw = Vec::with_capacity((stride + 1) * (height as usize));
    for y in 0..(height as usize) {
        raw.push(0); // Filter type 0 (None)
        raw.extend_from_slice(&rgba[y * stride..(y + 1) * stride]);
    }

    // Zlib stream: CMF=0x78 (deflate, 32K window), FLG=0x01 (no dict, FCHECK valid: 0x7801 % 31 == 0)
    let mut zlib = Vec::with_capacity(raw.len() + 32);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut offset = 0usize;
    while offset < raw.len() {
        let chunk_len = (raw.len() - offset).min(65535);
        let is_last = offset + chunk_len == raw.len();
        zlib.push(if is_last { 0x01 } else { 0x00 });
        let len_u16 = chunk_len as u16;
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&(!len_u16).to_le_bytes());
        zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
        offset += chunk_len;
    }
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in &raw {
        s1 = (s1 + b as u32) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    let adler32 = (s2 << 16) | s1;
    zlib.extend_from_slice(&adler32.to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type RGBA
    ihdr[10] = 0; // compression
    ihdr[11] = 0; // filter
    ihdr[12] = 0; // interlace
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    Some(png)
}

/// Extract and validate an `.exe` process name from either a bare filename or a full filesystem path.
/// Only the basename (e.g. `deadlock.exe`, `Яндекс Музыка.exe`) is returned so local paths are
/// never exposed to the UI or stored in `routing.config.json`.
/// Commas are rejected so a selected filename can never split into multiple rules if passed through
/// comma-delimited rule parsers.
pub fn extract_valid_process_exe_name(
    raw_path_or_name: &str,
    is_russian: bool,
) -> std::result::Result<String, ServiceError> {
    let trimmed = raw_path_or_name.trim();
    let basename = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .trim();
    let invalid = || {
        ServiceError::new(
            "INVALID_ARGUMENT",
            if is_russian {
                "Выберите исполняемый файл с расширением .exe (без запятых и спецсимволов)."
            } else {
                "Select a valid executable file ending with .exe (without commas or special characters)."
            },
        )
    };
    if basename.is_empty()
        || basename.chars().count() > MAX_PROCESS_NAME_CHARS
        || basename.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    ',' | '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
                )
        })
    {
        return Err(invalid());
    }
    let lower = basename.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").ok_or_else(invalid)?;
    if stem.trim().is_empty() || stem.trim_matches('.').is_empty() {
        return Err(invalid());
    }
    Ok(basename.to_string())
}

/// Filter, deduplicate (case-insensitively), and sort raw `(exe_name, has_visible_window)` tuples.
/// Applications with visible top-level windows come first, then background processes alphabetically.
pub fn aggregate_running_processes(raw: &[(String, bool)]) -> Vec<RunningProcessEntry> {
    use std::collections::BTreeMap;

    struct Acc {
        name: String,
        has_window: bool,
        instance_count: u32,
    }

    let mut grouped: BTreeMap<String, Acc> = BTreeMap::new();
    for (raw_name, has_win) in raw {
        let Ok(valid_name) = extract_valid_process_exe_name(raw_name, false) else {
            continue;
        };
        let key = valid_name.to_lowercase();
        let entry = grouped.entry(key).or_insert_with(|| Acc {
            name: valid_name.clone(),
            has_window: false,
            instance_count: 0,
        });
        entry.instance_count = entry.instance_count.saturating_add(1);
        if *has_win {
            entry.has_window = true;
        }
    }

    let mut items: Vec<RunningProcessEntry> = grouped
        .into_values()
        .map(|acc| RunningProcessEntry {
            name: acc.name,
            has_window: acc.has_window,
            instance_count: acc.instance_count,
            has_icon: false,
        })
        .collect();

    items.sort_by(|a, b| {
        b.has_window
            .cmp(&a.has_window)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    items.truncate(MAX_RUNNING_PROCESSES);
    items
}

#[cfg(windows)]
fn query_process_image_path_windows(pid: u32) -> Option<PathBuf> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return None;
    }
    struct ProcGuard(HANDLE);
    impl Drop for ProcGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let _guard = ProcGuard(handle);

    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 || len == 0 {
        return None;
    }
    let path_str = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
    if path_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(path_str))
    }
}

#[cfg(windows)]
fn hicon_to_rgba_png_windows(hicon: windows_sys::Win32::UI::WindowsAndMessaging::HICON) -> Option<Vec<u8>> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, GetDC, ReleaseDC,
        SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{DrawIconEx, DI_MASK, DI_NORMAL};

    const HGDI_ERROR_PTR: *mut std::ffi::c_void = (-1isize) as *mut std::ffi::c_void;

    if hicon.is_null() {
        return None;
    }

    struct ScreenDcGuard(HDC);
    impl Drop for ScreenDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    ReleaseDC(null_mut(), self.0);
                }
            }
        }
    }
    struct MemDcGuard(HDC);
    impl Drop for MemDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteDC(self.0);
                }
            }
        }
    }
    struct BitmapGuard(HBITMAP);
    impl Drop for BitmapGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteObject(self.0 as _);
                }
            }
        }
    }

    let size = PROCESS_ICON_SIZE as i32;
    let pixel_count = (PROCESS_ICON_SIZE as usize) * (PROCESS_ICON_SIZE as usize);
    let byte_len = pixel_count * 4;

    let render_dib = |flags: u32, fill_byte: u8| -> Option<Vec<u8>> {
        let screen_dc = ScreenDcGuard(unsafe { GetDC(null_mut()) });
        if screen_dc.0.is_null() {
            return None;
        }
        let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size,
            biHeight: -size, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };
        // Declare BitmapGuard BEFORE MemDcGuard so Reverse-Order Drop ALWAYS deletes mem_dc
        // before DeleteObject(hbmp), preventing GDI leaks even if restoring SelectObject fails.
        let mut bits_ptr: *mut std::ffi::c_void = null_mut();
        let hbmp = BitmapGuard(unsafe {
            CreateDIBSection(
                screen_dc.0,
                &bmi,
                DIB_RGB_COLORS,
                &mut bits_ptr,
                null_mut(),
                0,
            )
        });
        if hbmp.0.is_null() || bits_ptr.is_null() {
            return None;
        }
        let mem_dc = MemDcGuard(unsafe { CreateCompatibleDC(screen_dc.0) });
        if mem_dc.0.is_null() {
            return None;
        }

        // Initialize raw DIB memory without holding any live &mut [u8] across GDI calls.
        unsafe {
            std::ptr::write_bytes(bits_ptr as *mut u8, fill_byte, byte_len);
        }

        let old_obj = unsafe { SelectObject(mem_dc.0, hbmp.0 as _) };
        if old_obj.is_null() || old_obj == HGDI_ERROR_PTR {
            return None;
        }
        let drew = unsafe { DrawIconEx(mem_dc.0, 0, 0, hicon, size, size, 0, null_mut(), flags) };
        let flushed = unsafe { GdiFlush() };
        let restored = unsafe { SelectObject(mem_dc.0, old_obj) };
        if drew == 0 || flushed == 0 || restored.is_null() || restored == HGDI_ERROR_PTR {
            return None;
        }
        // Only construct an immutable slice after GdiFlush() completes and bitmap is deselected.
        let bytes = unsafe { std::slice::from_raw_parts(bits_ptr as *const u8, byte_len).to_vec() };
        Some(bytes)
    };

    let bgra = render_dib(DI_NORMAL, 0)?;
    let has_alpha = bgra.chunks_exact(4).any(|px| px[3] != 0);
    let mask = if has_alpha {
        None
    } else {
        render_dib(DI_MASK, 0xFF)
    };
    let rgba = convert_icon_dib_to_rgba(&bgra, mask.as_deref())?;
    encode_rgba_png(PROCESS_ICON_SIZE, PROCESS_ICON_SIZE, &rgba)
}

#[cfg(windows)]
fn extract_exe_icon_png_windows(exe_path: &Path) -> Option<Vec<u8>> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::UI::Shell::ExtractIconExW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, HICON};

    struct IconGuard(HICON);
    impl Drop for IconGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DestroyIcon(self.0);
                }
            }
        }
    }

    let wide: Vec<u16> = exe_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut large: HICON = null_mut();
    let mut small: HICON = null_mut();
    let count = unsafe { ExtractIconExW(wide.as_ptr(), 0, &mut large, &mut small, 1) };
    let _large_guard = IconGuard(large);
    let _small_guard = IconGuard(small);
    if count == 0 || count == u32::MAX {
        return None;
    }
    let chosen = if !large.is_null() { large } else { small };
    hicon_to_rgba_png_windows(chosen)
}

#[cfg(windows)]
fn list_running_processes_windows(
    icon_cache: &Mutex<ProcessIconCache>,
) -> std::result::Result<Vec<RunningProcessEntry>, ServiceError> {
    use std::collections::HashSet;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_NO_MORE_FILES, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindow, GetWindowTextLengthW, GetWindowThreadProcessId, GW_OWNER,
        IsWindowVisible,
    };

    struct SnapGuard(HANDLE);
    impl Drop for SnapGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    unsafe extern "system" fn enum_windows_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
        if lparam == 0 {
            return 1;
        }
        unsafe {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            if !GetWindow(hwnd, GW_OWNER).is_null() {
                return 1;
            }
            // Check only that the window has a non-empty title length without ever reading
            // or exposing the title contents (prevents leaking URLs/document paths/secrets).
            if GetWindowTextLengthW(hwnd) <= 0 {
                return 1;
            }
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid != 0 {
                let set = &mut *(lparam as *mut HashSet<u32>);
                set.insert(pid);
            }
        }
        1
    }

    let mut windowed_pids: HashSet<u32> = HashSet::new();
    let enum_ok = unsafe {
        EnumWindows(
            Some(enum_windows_cb),
            (&mut windowed_pids as *mut HashSet<u32>) as LPARAM,
        )
    };
    if enum_ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(ServiceError::new(
            "IO_ERROR",
            format!("Failed to enumerate visible Windows application windows (Win32 error {code})."),
        ));
    }

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        let code = unsafe { GetLastError() };
        return Err(ServiceError::new(
            "IO_ERROR",
            format!("Failed to snapshot running Windows processes (Win32 error {code})."),
        ));
    }
    let _guard = SnapGuard(snap);

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    let mut raw: Vec<(String, bool)> = Vec::new();
    // Map lowercase exe name -> representative PID (preferring a PID with a visible window)
    // solely for in-process icon extraction; paths are never retained or exposed.
    let mut pid_by_key: HashMap<String, (u32, bool)> = HashMap::new();
    if unsafe { Process32FirstW(snap, &mut entry) } == 0 {
        let code = unsafe { GetLastError() };
        if code != ERROR_NO_MORE_FILES {
            return Err(ServiceError::new(
                "IO_ERROR",
                format!("Failed to read first running Windows process (Win32 error {code})."),
            ));
        }
    } else {
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            let has_window = windowed_pids.contains(&entry.th32ProcessID);
            if let Ok(valid) = extract_valid_process_exe_name(&name, false) {
                let key = valid.to_lowercase();
                match pid_by_key.get(&key) {
                    None => {
                        pid_by_key.insert(key, (entry.th32ProcessID, has_window));
                    }
                    Some(&(_, prev_win)) if has_window && !prev_win => {
                        pid_by_key.insert(key, (entry.th32ProcessID, true));
                    }
                    _ => {}
                }
            }
            raw.push((name, has_window));
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                let code = unsafe { GetLastError() };
                if code != ERROR_NO_MORE_FILES {
                    return Err(ServiceError::new(
                        "IO_ERROR",
                        format!("Failed to enumerate running Windows processes (Win32 error {code})."),
                    ));
                }
                break;
            }
        }
    }

    let mut items = aggregate_running_processes(&raw);
    // Phase 1: snapshot any cached PNGs locally (so concurrent eviction cannot drop our hits)
    // and collect missing keys to extract outside the mutex.
    let mut snapshot_icons: Vec<(usize, String, Option<Vec<u8>>)> = Vec::with_capacity(items.len());
    let mut missing: Vec<(usize, String)> = Vec::new();
    {
        let guard = icon_cache.lock().unwrap();
        for (idx, item) in items.iter().enumerate() {
            let key = item.name.to_lowercase();
            if let Some(opt) = guard.entries.get(&key) {
                snapshot_icons.push((idx, key, opt.clone()));
            } else {
                missing.push((idx, key));
            }
        }
    }
    // Phase 2: extract missing icons outside lock, then atomically pin + publish the whole snapshot.
    for (idx, key) in missing {
        let extracted = pid_by_key
            .get(&key)
            .and_then(|&(pid, _)| query_process_image_path_windows(pid))
            .and_then(|path| extract_exe_icon_png_windows(&path));
        snapshot_icons.push((idx, key, extracted));
    }
    {
        let mut guard = icon_cache.lock().unwrap();
        guard.publish_snapshot(&mut items, snapshot_icons);
    }

    Ok(items)
}

#[cfg(windows)]
fn pick_process_executable_windows(
    is_russian: bool,
) -> std::result::Result<Option<String>, ServiceError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        CommDlgExtendedError, GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
        OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    let filter: Vec<u16> = if is_russian {
        "Приложения (*.exe)\0*.exe\0Все файлы (*.*)\0*.*\0\0"
    } else {
        "Applications (*.exe)\0*.exe\0All Files (*.*)\0*.*\0\0"
    }
    .encode_utf16()
    .collect();
    let title: Vec<u16> = if is_russian {
        "Выберите приложение (.exe)\0"
    } else {
        "Select Application (.exe)\0"
    }
    .encode_utf16()
    .collect();
    let mut file_buf = vec![0u16; 4096];

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = null_mut();
    ofn.lpstrFilter = filter.as_ptr();
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    let comm_dlg_error = if ok == 0 {
        unsafe { CommDlgExtendedError() }
    } else {
        0
    };
    let prefix = if is_russian {
        "Не удалось открыть диалог выбора приложения"
    } else {
        "Executable file dialog failed"
    };
    interpret_open_file_dialog_result_with_label(ok, comm_dlg_error, &file_buf, prefix)
}

/// Strict GUI settings validator (`mixed_port >= 1024`, `auto_check_interval_min` in `5..=1440`,
/// `theme` in `system|dark|light`, `lang` in `en|ru`).
pub fn validate_gui_settings(settings: &AppSettings) -> std::result::Result<(), ServiceError> {
    if !matches!(settings.theme.as_str(), "system" | "dark" | "light") {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            format!(
                "Invalid theme \"{}\". Expected \"system\", \"dark\", or \"light\".",
                settings.theme
            ),
        ));
    }
    if !matches!(settings.lang.as_str(), "en" | "ru") {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            format!(
                "Invalid lang \"{}\". Expected \"en\" or \"ru\".",
                settings.lang
            ),
        ));
    }
    if settings.mixed_port < MIN_MIXED_PORT {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            format!(
                "mixedPort must be between {MIN_MIXED_PORT} and 65535 (got {}).",
                settings.mixed_port
            ),
        ));
    }
    if !(MIN_AUTO_CHECK_INTERVAL_MIN..=MAX_AUTO_CHECK_INTERVAL_MIN)
        .contains(&settings.auto_check_interval_min)
    {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            format!(
                "autoCheckIntervalMin must be between {MIN_AUTO_CHECK_INTERVAL_MIN} and {MAX_AUTO_CHECK_INTERVAL_MIN} (got {}).",
                settings.auto_check_interval_min
            ),
        ));
    }
    validate_subscriptions(&settings.subscription_urls).map_err(ServiceError::from_core)?;
    validate_custom_groups(&settings.groups).map_err(ServiceError::from_core)?;
    validate_appearance_settings(&settings.appearance).map_err(ServiceError::from_core)?;
    Ok(())
}

fn sanitize_live_connection(mut conn: LiveConnection) -> LiveConnection {
    conn.host = redact_secrets_preserving_local_diagnostics(&conn.host);
    conn.rule = redact_secrets_preserving_local_diagnostics(&conn.rule);
    conn.chain = redact_secrets_preserving_local_diagnostics(&conn.chain);
    conn
}

fn sanitize_doctor_report(mut report: DoctorReport) -> DoctorReport {
    for check in &mut report.checks {
        check.detail = redact_secrets_preserving_local_diagnostics(&check.detail);
        check.fix = check
            .fix
            .as_deref()
            .map(redact_secrets_preserving_local_diagnostics);
    }
    for fix in &mut report.fixes {
        fix.fix = redact_secrets_preserving_local_diagnostics(&fix.fix);
    }
    report
}

fn sanitize_ui_node_name(raw_name: &str, protocol: ProxyProtocol, id: u32) -> String {
    let redacted = redact_public_text(raw_name);
    let stripped = strip_metric_prefix(&redacted);
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        format!("{}-{id}", protocol.short_tag_prefix())
    } else {
        trimmed.to_string()
    }
}

/// Infer an ISO 3166-1 alpha-2 country/region code from a node display name when no live
/// benchmark/status exit country is recorded yet (e.g. Unicode flag emojis `🇫🇮` -> `FI`,
/// localized Russian/English country or city names, or delimited ISO tokens).
pub fn infer_region_from_node_name(name: &str) -> String {
    // 1. Unicode Regional Indicator Symbol pairs (U+1F1E6..=U+1F1FF -> 'A'..='Z')
    let chars: Vec<char> = name.chars().collect();
    for pair in chars.windows(2) {
        let a = pair[0] as u32;
        let b = pair[1] as u32;
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let c1 = (b'A' + (a - 0x1F1E6) as u8) as char;
            let c2 = (b'A' + (b - 0x1F1E6) as u8) as char;
            let code = format!("{c1}{c2}");
            if code != "EU" {
                return code;
            }
        }
    }

    // 2. Common Russian & English country / major hub city names (case-insensitive)
    let lower = name.to_lowercase();
    const NAME_MAP: &[(&str, &str)] = &[
        ("финляндия", "FI"),
        ("finland", "FI"),
        ("helsinki", "FI"),
        ("германия", "DE"),
        ("germany", "DE"),
        ("frankfurt", "DE"),
        ("нидерланды", "NL"),
        ("голландия", "NL"),
        ("netherlands", "NL"),
        ("amsterdam", "NL"),
        ("швеция", "SE"),
        ("sweden", "SE"),
        ("stockholm", "SE"),
        ("великобритания", "GB"),
        ("англия", "GB"),
        ("united kingdom", "GB"),
        ("britain", "GB"),
        ("london", "GB"),
        ("франция", "FR"),
        ("france", "FR"),
        ("paris", "FR"),
        ("польша", "PL"),
        ("poland", "PL"),
        ("warsaw", "PL"),
        ("соединенные штаты", "US"),
        ("соединённые штаты", "US"),
        ("united states", "US"),
        ("америка", "US"),
        ("сша", "US"),
        ("new york", "US"),
        ("los angeles", "US"),
        ("dallas", "US"),
        ("ashburn", "US"),
        ("япония", "JP"),
        ("japan", "JP"),
        ("tokyo", "JP"),
        ("сингапур", "SG"),
        ("singapore", "SG"),
        ("турция", "TR"),
        ("turkey", "TR"),
        ("turkiye", "TR"),
        ("türkiye", "TR"),
        ("istanbul", "TR"),
        ("латвия", "LV"),
        ("latvia", "LV"),
        ("riga", "LV"),
        ("литва", "LT"),
        ("lithuania", "LT"),
        ("vilnius", "LT"),
        ("эстония", "EE"),
        ("estonia", "EE"),
        ("tallinn", "EE"),
        ("швейцария", "CH"),
        ("switzerland", "CH"),
        ("zurich", "CH"),
        ("австрия", "AT"),
        ("austria", "AT"),
        ("vienna", "AT"),
        ("чехия", "CZ"),
        ("czech", "CZ"),
        ("prague", "CZ"),
        ("норвегия", "NO"),
        ("norway", "NO"),
        ("oslo", "NO"),
        ("испания", "ES"),
        ("spain", "ES"),
        ("madrid", "ES"),
        ("италия", "IT"),
        ("italy", "IT"),
        ("milan", "IT"),
        ("канада", "CA"),
        ("canada", "CA"),
        ("toronto", "CA"),
        ("гонконг", "HK"),
        ("hong kong", "HK"),
        ("hongkong", "HK"),
        ("корея", "KR"),
        ("korea", "KR"),
        ("seoul", "KR"),
        ("казахстан", "KZ"),
        ("kazakhstan", "KZ"),
        ("almaty", "KZ"),
        ("россия", "RU"),
        ("russia", "RU"),
        ("moscow", "RU"),
        ("беларусь", "BY"),
        ("белоруссия", "BY"),
        ("belarus", "BY"),
        ("minsk", "BY"),
        ("минск", "BY"),
        ("украина", "UA"),
        ("ukraine", "UA"),
        ("kyiv", "UA"),
        ("молдова", "MD"),
        ("moldova", "MD"),
        ("ирландия", "IE"),
        ("ireland", "IE"),
        ("dublin", "IE"),
        ("люксембург", "LU"),
        ("luxembourg", "LU"),
        ("болгария", "BG"),
        ("bulgaria", "BG"),
        ("sofia", "BG"),
        ("румыния", "RO"),
        ("romania", "RO"),
        ("bucharest", "RO"),
        ("венгрия", "HU"),
        ("hungary", "HU"),
        ("budapest", "HU"),
        ("сербия", "RS"),
        ("serbia", "RS"),
        ("belgrade", "RS"),
        ("израиль", "IL"),
        ("israel", "IL"),
        ("оаэ", "AE"),
        ("эмираты", "AE"),
        ("united arab emirates", "AE"),
        ("dubai", "AE"),
        ("бразилия", "BR"),
        ("brazil", "BR"),
        ("австралия", "AU"),
        ("australia", "AU"),
        ("sydney", "AU"),
        ("дания", "DK"),
        ("denmark", "DK"),
        ("бельгия", "BE"),
        ("belgium", "BE"),
        ("португалия", "PT"),
        ("portugal", "PT"),
        ("греция", "GR"),
        ("greece", "GR"),
        ("кипр", "CY"),
        ("cyprus", "CY"),
        ("индия", "IN"),
        ("india", "IN"),
        ("тайвань", "TW"),
        ("taiwan", "TW"),
        ("грузия", "GE"),
        ("georgia", "GE"),
        ("армения", "AM"),
        ("armenia", "AM"),
        ("словакия", "SK"),
        ("slovakia", "SK"),
        ("хорватия", "HR"),
        ("croatia", "HR"),
        ("исландия", "IS"),
        ("iceland", "IS"),
        ("таиланд", "TH"),
        ("тайланд", "TH"),
        ("thailand", "TH"),
        ("вьетнам", "VN"),
        ("vietnam", "VN"),
    ];
    for (needle, code) in NAME_MAP {
        if lower.contains(needle) {
            return (*code).to_string();
        }
    }

    // 3. Standalone delimited country abbreviations: case-insensitive `USA`/`UK`/`UAE` plus
    // strictly uppercase ASCII ISO-2 tokens (uppercase avoids false positives on English words
    // such as "in", "at", "no", "us", "is", "be", "am", "it").
    const ISO_CODES: &[&str] = &[
        "FI", "DE", "NL", "SE", "GB", "UK", "FR", "PL", "US", "JP", "SG", "TR", "LV", "LT", "EE",
        "CH", "AT", "CZ", "NO", "ES", "IT", "CA", "HK", "KR", "KZ", "RU", "UA", "BY", "MD", "IE",
        "LU", "BG", "RO", "HU", "RS", "IL", "AE", "BR", "AU", "DK", "BE", "PT", "GR", "CY", "IN",
        "TW", "GE", "AM", "SK", "HR", "IS", "TH", "VN",
    ];
    for token in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.eq_ignore_ascii_case("usa") {
            return "US".to_string();
        }
        if token.eq_ignore_ascii_case("uk") {
            return "GB".to_string();
        }
        if token.eq_ignore_ascii_case("uae") {
            return "AE".to_string();
        }
        if token.len() == 2 && token.bytes().all(|b| b.is_ascii_uppercase()) {
            if ISO_CODES.contains(&token) {
                return if token == "UK" {
                    "GB".to_string()
                } else {
                    token.to_string()
                };
            }
        }
    }

    String::new()
}

/// Validate that `dir` is an existing local filesystem directory (never a URL, UNC path,
/// executable, or shell metacharacter path) before passing to `ShellExecuteW`.
pub fn validate_local_directory(dir: &Path) -> std::io::Result<PathBuf> {
    let invalid = || std::io::Error::other("Expected an existing local output directory");
    let canonical = dir.canonicalize()?;
    if !canonical.is_dir() {
        return Err(invalid());
    }

    #[cfg(windows)]
    {
        let mut parts = canonical.components();
        let Some(Component::Prefix(prefix)) = parts.next() else {
            return Err(invalid());
        };
        let (Prefix::VerbatimDisk(letter) | Prefix::Disk(letter)) = prefix.kind() else {
            return Err(invalid());
        };
        let mut normal = PathBuf::from(format!("{}:\\", letter as char));
        for part in parts {
            match part {
                Component::RootDir => {}
                Component::Normal(name) if !name.to_string_lossy().ends_with([' ', '.']) => {
                    normal.push(name);
                }
                _ => return Err(invalid()),
            }
        }
        if normal.canonicalize()? != canonical {
            return Err(invalid());
        }
        Ok(normal)
    }

    #[cfg(not(windows))]
    {
        Ok(canonical)
    }
}

#[cfg(windows)]
fn open_local_directory_windows(dir: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let verb: Vec<u16> = "open".encode_utf16().chain([0]).collect();
    let path: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let rc = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            path.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    if rc <= 32 {
        return Err(std::io::Error::other(format!(
            "ShellExecuteW failed to open local folder (code {rc})"
        )));
    }
    Ok(())
}

/// Returns `true` if `text` is a single-line `http://` or `https://` URL without whitespace.
pub fn is_single_http_url(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    let has_scheme = trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
    has_scheme && url::Url::parse(trimmed).is_ok()
}

/// Strictly decode a Win32 `CF_UNICODETEXT` UTF-16LE byte buffer:
/// - Rejects empty buffers (`CLIPBOARD_EMPTY`)
/// - Rejects odd byte lengths (`INVALID_ARGUMENT`)
/// - Requires an explicit NUL terminator (`0x0000`) within the bounded inspection window
/// - Rejects invalid UTF-16 (unpaired surrogates) via `String::from_utf16` (no lossy replacement)
/// - Enforces `max_utf8_bytes` limit on the decoded UTF-8 string
pub fn decode_win32_unicode_clipboard_bytes(
    raw_bytes: &[u8],
    max_utf8_bytes: usize,
) -> std::result::Result<String, ServiceError> {
    if raw_bytes.is_empty() {
        return Err(ServiceError::new("CLIPBOARD_EMPTY", "Clipboard is empty."));
    }
    if raw_bytes.len() % std::mem::size_of::<u16>() != 0 {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            "Clipboard UTF-16 buffer has odd byte length.",
        ));
    }

    let total_u16 = raw_bytes.len() / std::mem::size_of::<u16>();
    let max_u16_units = max_utf8_bytes.saturating_add(1);
    let inspect_u16 = total_u16.min(max_u16_units);

    let mut units = Vec::with_capacity(inspect_u16.min(4096));
    let mut found_nul = false;
    for chunk in raw_bytes.chunks_exact(2).take(inspect_u16) {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            found_nul = true;
            break;
        }
        units.push(code);
    }

    if !found_nul {
        if total_u16 > max_u16_units {
            return Err(ServiceError::new(
                "INVALID_ARGUMENT",
                format!(
                    "Clipboard text exceeds maximum allowed size of {max_utf8_bytes} bytes."
                ),
            ));
        }
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            "Clipboard UTF-16 buffer is missing a NUL terminator.",
        ));
    }

    let decoded = String::from_utf16(&units).map_err(|_| {
        ServiceError::new("INVALID_ARGUMENT", "Clipboard contains invalid UTF-16 text.")
    })?;
    if decoded.len() > max_utf8_bytes {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            format!("Clipboard text exceeds maximum allowed size of {max_utf8_bytes} bytes."),
        ));
    }
    Ok(decoded)
}

#[cfg(windows)]
fn read_clipboard_text_windows() -> std::result::Result<String, ServiceError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, OpenClipboard,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

    const CF_UNICODETEXT: u32 = 13;

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    struct GlobalLockGuard {
        handle: *mut std::ffi::c_void,
    }
    impl Drop for GlobalLockGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = GlobalUnlock(self.handle);
            }
        }
    }

    let opened = unsafe { OpenClipboard(null_mut()) };
    if opened == 0 {
        return Err(ServiceError::new(
            "IO_ERROR",
            "Could not open Windows clipboard.",
        ));
    }
    let _clipboard_guard = ClipboardGuard;

    let handle = unsafe { GetClipboardData(CF_UNICODETEXT) };
    if handle.is_null() {
        return Err(ServiceError::new(
            "CLIPBOARD_EMPTY",
            "Clipboard does not contain Unicode text.",
        ));
    }

    let raw_handle = handle as *mut std::ffi::c_void;
    let byte_size = unsafe { GlobalSize(raw_handle) };
    if byte_size == 0 {
        return Err(ServiceError::new(
            "CLIPBOARD_EMPTY",
            "Clipboard is empty.",
        ));
    }
    if byte_size % std::mem::size_of::<u16>() != 0 {
        return Err(ServiceError::new(
            "INVALID_ARGUMENT",
            "Clipboard UTF-16 buffer has odd byte length.",
        ));
    }

    let ptr = unsafe { GlobalLock(raw_handle) } as *const u8;
    if ptr.is_null() {
        return Err(ServiceError::new(
            "IO_ERROR",
            "Failed to lock Windows clipboard memory.",
        ));
    }
    // RAII guard ensures GlobalUnlock runs before CloseClipboard on every exit or unwind path.
    let _lock_guard = GlobalLockGuard { handle: raw_handle };

    // Bound inspection window so huge clipboard blobs cannot trigger unbounded reads.
    let max_inspect_bytes = MAX_IMPORT_TEXT_BYTES
        .saturating_add(1)
        .saturating_mul(std::mem::size_of::<u16>());
    let truncated = byte_size > max_inspect_bytes;
    let slice_len = byte_size.min(max_inspect_bytes);
    let raw_bytes = unsafe { std::slice::from_raw_parts(ptr, slice_len) };

    match decode_win32_unicode_clipboard_bytes(raw_bytes, MAX_IMPORT_TEXT_BYTES) {
        Ok(decoded) => Ok(decoded),
        Err(err) if truncated && err.message.contains("missing a NUL terminator") => {
            Err(ServiceError::new(
                "INVALID_ARGUMENT",
                format!(
                    "Clipboard text exceeds maximum allowed size of {MAX_IMPORT_TEXT_BYTES} bytes."
                ),
            ))
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(windows))]
fn read_clipboard_text_windows() -> std::result::Result<String, ServiceError> {
    Err(ServiceError::new(
        "UNSUPPORTED",
        "Clipboard import is only available on Windows.",
    ))
}
