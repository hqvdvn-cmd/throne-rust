use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use regex::Regex;
use rusqlite::{params, Connection, ErrorCode, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::benchmark::BenchmarkReport;
use crate::error::{CoreError, Result};
use crate::generator::{
    assert_no_config_sig_mismatches, build_candidate_lookup, find_bench_stat, is_alive_node_result,
    resolve_candidate_for_entry, select_top_vless_nodes, CandidateLookup,
};
use crate::parser::{
    load_candidates_from_source, strip_metric_prefix, to_sing_box_outbound, ParseOptions,
};
use crate::paths::{
    ensure_dir, find_throne_dir, hide_window, resolve_out_dir, resolve_sing_box_exe,
    with_windows_spawn_lock,
};
use crate::routing::{
    load_routing_config, RoutingConfig, RoutingOverrides, DEFAULT_PRIVATE_CIDRS,
    DEFAULT_THRONE_EXTRA_PRIVATE_RANGES,
};
use crate::scoring::{format_node_tag_from_result, BenchNodeResult};

const TOOLKIT_MANAGED_IDS_KEY: &str = "sdr_toolkit_managed_profile_ids";
const TOOLKIT_MANAGED_ROUTE_KEY: &str = "sdr_toolkit_managed_route_id";
const AUTO_SELECTOR_NAME: &str = "Auto Selector — Top Benchmarked (Native GUI)";

const MANAGED_DEFAULT_PROFILES: &[(&str, &str, &str)] = &[
    (
        "gaming",
        "Gaming + Discord (Auto + Valve L3)",
        "singbox-gaming.json",
    ),
    (
        "work",
        "Work Stable (Auto VLESS XUDP + Valve L3)",
        "singbox-work.json",
    ),
];

const TOOLKIT_ROUTE_RULE_NAMES: &[&str] = &[
    "LAN & Private IPs Direct",
    "Valve SDR (Deadlock/CS2/Dota2) L3 TUN Bypass",
    "Direct Processes (Valve/Steam & Custom)",
    "Direct Domains & Rule Sets",
];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThroneProcessInfo {
    pub running: bool,
    pub started_at_utc: Option<String>,
    #[serde(default)]
    pub gui_stale: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThroneVerificationSummary {
    pub status: String,
    #[serde(default)]
    pub dumped_profiles: usize,
    #[serde(default)]
    pub dumped_routes: usize,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub native_tun_valve_exclude_count: usize,
    #[serde(default)]
    pub sing_box_checked_profile_ids: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThroneDbSummary {
    pub db_path: PathBuf,
    pub journal_mode: String,
    pub db_status: String,
    pub preserve_active_session: bool,
    pub throne_running: bool,
    pub active_profile_id_preserved: i64,
    pub active_profile_name_preserved: String,
    pub active_profile_preserved_offline: bool,
    pub default_group_id: i64,
    pub default_group_name: String,
    pub top_group_id: i64,
    pub top_group_name: String,
    pub preserved_user_profile_count: usize,
    pub route_profile_id: i64,
    pub gaming_profile_id: i64,
    pub work_profile_id: i64,
    pub auto_selector_profile_id: i64,
    pub top_node_count: usize,
    pub updated_in_place_count: usize,
    pub inserted_count: usize,
    pub removed_dead_count: usize,
    pub valve_cidr_count: usize,
    pub integrity_check: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<ThroneVerificationSummary>,
}

pub struct PopulateDbOptions<'a> {
    pub bench: &'a BenchmarkReport,
    pub valve_cidrs: &'a [String],
    pub lookup: &'a CandidateLookup,
    pub ordered_nodes: Option<Vec<BenchNodeResult>>,
    pub routing_config: &'a RoutingConfig,
    pub out_dir: &'a Path,
    pub preserve_active_session: bool,
    pub gaming_config_raw: Option<String>,
    pub work_config_raw: Option<String>,
    pub auto_selector_pool_limit: usize,
}

#[derive(Debug, Clone, Default)]
pub struct InstallThroneOptions {
    pub input: Option<PathBuf>,
    pub nekobox_dir: Option<PathBuf>,
    pub group_name: Option<String>,
    pub config_path: Option<PathBuf>,
    pub out_dir: Option<PathBuf>,
    pub sing_box_exe: Option<PathBuf>,
    pub throne_dir: Option<PathBuf>,
    pub direct_dns: Option<String>,
    pub include_regex: Vec<String>,
    pub exclude_regex: Vec<String>,
    pub top_limit: usize,
    pub all_nodes: bool,
    pub verify_dump: bool,
    pub target_data_dir: Option<PathBuf>,
    pub preserve_active_session: Option<bool>,
}

pub fn is_throne_running() -> bool {
    query_throne_process_info().running
}

#[cfg(windows)]
fn process_info(exe: &str) -> ThroneProcessInfo {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::{FILETIME, INVALID_HANDLE_VALUE},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
                TH32CS_SNAPPROCESS,
            },
            Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
        },
    };

    fn started(pid: u32) -> Option<u64> {
        unsafe {
            let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if raw.is_null() {
                return None;
            }
            let process = OwnedHandle::from_raw_handle(raw);
            let mut times: [FILETIME; 4] = std::mem::zeroed();
            let [created, exit, kernel, user] = &mut times;
            if GetProcessTimes(process.as_raw_handle(), created, exit, kernel, user) == 0 {
                return None;
            }
            Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
        }
    }

    let mut info = ThroneProcessInfo::default();
    let mut earliest: Option<u64> = None;
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return info;
        }
        let snapshot = OwnedHandle::from_raw_handle(raw);
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
        while found != 0 {
            let name = &entry.szExeFile;
            let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
            if String::from_utf16_lossy(&name[..len]).eq_ignore_ascii_case(exe) {
                // A higher-integrity process may be visible but deny time queries.
                info.running = true;
                if let Some(time) = started(entry.th32ProcessID) {
                    earliest = Some(earliest.map_or(time, |old| old.min(time)));
                }
            }
            found = Process32NextW(snapshot.as_raw_handle(), &mut entry);
        }
    }
    info.started_at_utc = earliest.and_then(|ticks| {
        // FILETIME is in 100 ns units since 1601-01-01 UTC.
        let seconds = (ticks / 10_000_000) as i64 - 11_644_473_600;
        let nanos = (ticks % 10_000_000) as u32 * 100;
        chrono::DateTime::from_timestamp(seconds, nanos).map(|time| time.to_rfc3339())
    });
    info
}

#[cfg(windows)]
pub fn query_throne_process_info() -> ThroneProcessInfo {
    process_info("Throne.exe")
}

#[cfg(all(test, windows))]
#[test]
fn process_snapshot_finds_current_executable_and_utc_start() {
    let path = std::env::current_exe().unwrap();
    let name = path.file_name().unwrap().to_str().unwrap();
    let info = process_info(&name.to_ascii_uppercase());
    assert!(info.running);
    let time = chrono::DateTime::parse_from_rfc3339(&info.started_at_utc.unwrap()).unwrap();
    assert!(time <= Utc::now());
    assert!(Utc::now() - time.to_utc() < chrono::Duration::hours(1));
    assert!(!process_info("missing/invalid.exe").running);
}

#[cfg(not(windows))]
pub fn query_throne_process_info() -> ThroneProcessInfo {
    ThroneProcessInfo::default()
}

fn legacy_toolkit_name_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(
            r"(?i)^(?:\[OFFLINE\]|\[(?:(?:[ABCD]|noUDP)\s+)?(?:\d+(?:\.\d+)?(?:M|Mbps)|HTTPS)(?:\s*\|\s*[^\]]+|\s+[^\]]+)?\])\s",
        )
        .expect("valid legacy toolkit name regex")
    });
    &RE
}

struct ExistingProfileRow {
    id: i64,
    kind: String,
    name: String,
    outbound_json: String,
}

fn is_toolkit_managed_row(row: &ExistingProfileRow, known_ids: &HashSet<i64>) -> bool {
    if known_ids.contains(&row.id) {
        return true;
    }
    if row.kind != "custom" {
        return false;
    }
    if let Ok(ob) = serde_json::from_str::<Value>(&row.outbound_json) {
        let t = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let sub = ob.get("subtype").and_then(|v| v.as_str()).unwrap_or("");
        if t == "custom" && sub == "outbound" && legacy_toolkit_name_re().is_match(&row.name) {
            return true;
        }
    }
    false
}

fn read_json_id_set(conn: &Connection, key: &str) -> HashSet<i64> {
    let raw: Option<String> = conn
        .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0))
        .ok();
    let Some(val) = raw else {
        return HashSet::new();
    };
    serde_json::from_str::<Vec<i64>>(&val)
        .unwrap_or_default()
        .into_iter()
        .collect()
}

fn hash_config_string(config_str: &str) -> String {
    if config_str.is_empty() {
        return String::new();
    }
    let canonical = match serde_json::from_str::<Value>(config_str) {
        Ok(val) => serde_json::to_string(&val).unwrap_or_else(|_| config_str.to_string()),
        Err(_) => config_str.to_string(),
    };
    let digest = Sha256::digest(canonical.as_bytes());
    hex::encode(digest)[..24].to_string()
}

fn extract_outbound_config_hash(outbound_json: &str) -> String {
    let Ok(val) = serde_json::from_str::<Value>(outbound_json) else {
        return String::new();
    };
    match val.get("config").and_then(|v| v.as_str()) {
        Some(cfg) => hash_config_string(cfg),
        None => String::new(),
    }
}

fn begin_immediate_with_retry(conn: &Connection, max_retries: usize) -> Result<()> {
    for attempt in 0..max_retries {
        match conn.execute_batch("BEGIN IMMEDIATE;") {
            Ok(()) => return Ok(()),
            Err(e) => {
                let is_busy = matches!(
                    e.sqlite_error_code(),
                    Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                ) || e.to_string().to_ascii_lowercase().contains("database is locked");
                if !is_busy || attempt + 1 == max_retries {
                    return Err(CoreError::Sqlite(e));
                }
                thread::sleep(Duration::from_millis(150 * (attempt as u64 + 1)));
            }
        }
    }
    Ok(())
}

/// Create a WAL-safe, consistent standalone SQLite backup using `VACUUM INTO`.
pub fn create_consistent_db_snapshot(src_db_path: &Path, dest_db_path: &Path) -> Result<()> {
    // Never unlink the source, a previous backup, or the sidecars of a live DB.
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut path = dest_db_path.as_os_str().to_owned();
        path.push(suffix);
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(CoreError::DbGuard("Snapshot destination already in use".into())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    if let Some(parent) = dest_db_path.parent() {
        ensure_dir(parent)?;
    }

    let conn = Connection::open_with_flags(
        src_db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_millis(10_000))?;
    let destination = dest_db_path.to_str()
        .ok_or_else(|| CoreError::DbGuard("Invalid snapshot path".into()))?;
    conn.execute("VACUUM INTO ?1", [destination])?;
    Ok(())
}

fn upsert_setting(conn: &Connection, key: &str, value: &str, only_if_missing: bool) -> Result<()> {
    if only_if_missing {
        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
    } else {
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn upsert_profile(
    conn: &Connection,
    id: i64,
    kind: &str,
    name: &str,
    gid: i64,
    latency: i64,
    latency_at: i64,
    dl_speed: &str,
    ul_speed: &str,
    test_country: &str,
    ip_out: &str,
    outbound_json: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO profiles (
            id, type, name, gid, latency, latency_at, dl_speed, ul_speed,
            test_country, ip_out, outbound_json, traffic_dl, traffic_up,
            endpoint_json, service_checks, updated_at
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
            ?9, ?10, ?11, 0, 0,
            '{}', '', strftime('%s', 'now')
        )
        ON CONFLICT(id) DO UPDATE SET
            type = excluded.type,
            name = excluded.name,
            gid = excluded.gid,
            latency = excluded.latency,
            latency_at = excluded.latency_at,
            dl_speed = excluded.dl_speed,
            ul_speed = excluded.ul_speed,
            test_country = excluded.test_country,
            ip_out = excluded.ip_out,
            outbound_json = excluded.outbound_json,
            updated_at = strftime('%s', 'now')",
        params![
            id,
            kind,
            name,
            gid,
            latency,
            latency_at,
            dl_speed,
            ul_speed,
            test_country,
            ip_out,
            outbound_json,
        ],
    )?;
    Ok(())
}

/// WAL-safe transactional Throne 1.4.5 SQLite synchronizer.
/// - Reuses profile IDs in place by outbound config hash / stripped base name.
/// - Guards against `Default` group collisions, foreign user profiles, and foreign/empty route profiles.
/// - Preserves live active sessions (`remember_id`) by marking an offline active profile `[OFFLINE]` instead of deleting it.
pub fn populate_throne_database(
    db_path: &Path,
    opts: &PopulateDbOptions<'_>,
) -> Result<ThroneDbSummary> {
    let effective_entries: Vec<BenchNodeResult> = match &opts.ordered_nodes {
        Some(list) => list.clone(),
        None => {
            let mut list: Vec<BenchNodeResult> = if !opts.bench.alive_nodes.is_empty() {
                opts.bench.alive_nodes.clone()
            } else {
                opts.bench
                    .all_results
                    .iter()
                    .filter(|r| is_alive_node_result(r))
                    .cloned()
                    .collect()
            };
            list.sort_by(|a, b| b.general_score.total_cmp(&a.general_score));
            list
        }
    };

    assert_no_config_sig_mismatches(&effective_entries, opts.lookup, "throne")?;

    if effective_entries.is_empty() || effective_entries.iter().any(|entry| !entry.alive) {
        return Err(CoreError::DbGuard("Refusing to sync an empty or offline node pool".into()));
    }
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.busy_timeout(Duration::from_millis(10_000))?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;

    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap_or_default();

    let managed_group_name = opts.routing_config.throne_group_name.as_str();
    let managed_route_name = opts.routing_config.throne_route_name.as_str();
    let now_sec = Utc::now().timestamp();
    let auto_limit = if opts.auto_selector_pool_limit == 0 {
        9
    } else {
        opts.auto_selector_pool_limit
    };

    begin_immediate_with_retry(&conn, 4)?;

    let tx_res = (|| -> Result<ThroneDbSummary> {
        let active_profile_id: i64 = conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'remember_id'",
                [],
                |r| r.get::<_, String>(0),
            )
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(-1);

        let known_managed_ids = read_json_id_set(&conn, TOOLKIT_MANAGED_IDS_KEY);

        // 1. Ensure Default group exists
        let default_group: Option<(i64, String, String)> = conn
            .query_row(
                "SELECT id, name, profiles_json FROM groups ORDER BY id ASC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok();

        let (default_gid, default_group_name, default_profiles_json) = match default_group {
            Some(g) => g,
            None => {
                conn.execute(
                    "INSERT INTO groups (id, name, profiles_json, route_id) VALUES (1, 'Default', '[]', -1)",
                    [],
                )?;
                conn.execute(
                    "INSERT OR REPLACE INTO groups_order (group_id, display_order) VALUES (1, 1)",
                    [],
                )?;
                (1, "Default".to_string(), "[]".to_string())
            }
        };

        if managed_group_name
            .trim()
            .eq_ignore_ascii_case(default_group_name.trim())
        {
            return Err(CoreError::DbGuard(format!(
                "Managed group name \"{managed_group_name}\" collides with primary Throne group \"{default_group_name}\" (#{default_gid}). Configure a distinct \"throneGroupName\" in routing.config.json."
            )));
        }

        // 2. Ensure managed group exists
        let existing_top: Option<i64> = conn
            .query_row(
                "SELECT id FROM groups WHERE name = ?1",
                [managed_group_name],
                |r| r.get(0),
            )
            .ok();

        let top_gid = match existing_top {
            Some(id) => {
                if id == default_gid {
                    return Err(CoreError::DbGuard(format!(
                        "Managed group \"{managed_group_name}\" resolved to primary group #{default_gid}. Configure a distinct \"throneGroupName\"."
                    )));
                }
                id
            }
            None => {
                let max_gid: i64 =
                    conn.query_row("SELECT COALESCE(MAX(id), 0) FROM groups", [], |r| r.get(0))?;
                let new_gid = max_gid + 1;
                conn.execute(
                    "INSERT INTO groups (id, name, profiles_json, route_id) VALUES (?1, ?2, '[]', -1)",
                    params![new_gid, managed_group_name],
                )?;
                let max_order: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(display_order), 0) FROM groups_order",
                    [],
                    |r| r.get(0),
                )?;
                conn.execute(
                    "INSERT OR REPLACE INTO groups_order (group_id, display_order) VALUES (?1, ?2)",
                    params![new_gid, max_order + 1],
                )?;
                new_gid
            }
        };

        // Index existing managed rows vs foreign user rows in managed group
        let mut existing_by_hash: HashMap<String, i64> = HashMap::new();
        let mut existing_by_base_name: HashMap<String, i64> = HashMap::new();
        let mut existing_managed_rows: HashMap<i64, ExistingProfileRow> = HashMap::new();
        let mut preserved_user_profile_ids: Vec<i64> = Vec::new();

        {
            let mut stmt = conn.prepare(
                "SELECT id, type, COALESCE(name, ''), outbound_json FROM profiles WHERE gid = ?1",
            )?;
            let rows = stmt.query_map([top_gid], |r| {
                Ok(ExistingProfileRow {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    name: r.get(2)?,
                    outbound_json: r.get(3)?,
                })
            })?;
            for row_res in rows {
                let row = row_res?;
                if !is_toolkit_managed_row(&row, &known_managed_ids) {
                    preserved_user_profile_ids.push(row.id);
                    continue;
                }
                let h = extract_outbound_config_hash(&row.outbound_json);
                if !h.is_empty() {
                    existing_by_hash.entry(h).or_insert(row.id);
                }
                let bn = strip_metric_prefix(&row.name);
                if !bn.is_empty() {
                    existing_by_base_name.entry(bn).or_insert(row.id);
                }
                existing_managed_rows.insert(row.id, row);
            }
        }

        let entity_last: i64 = conn
            .query_row(
                "SELECT COALESCE(profile_last_id, 0) FROM entity_ids LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let max_prof: i64 =
            conn.query_row("SELECT COALESCE(MAX(id), 0) FROM profiles", [], |r| r.get(0))?;
        let mut next_profile_id = entity_last.max(max_prof);
        let mut alloc_profile_id = || -> i64 {
            next_profile_id += 1;
            next_profile_id
        };

        // 3. Upsert verified nodes into managed group in place
        let mut reused_ids: HashSet<i64> = HashSet::new();
        let mut top_profile_ids: Vec<i64> = Vec::new();
        let mut next_managed_ids: HashSet<i64> = HashSet::new();
        let mut updated_in_place_count = 0usize;
        let mut inserted_count = 0usize;
        let mut removed_dead_count = 0usize;
        let mut active_profile_preserved_offline = false;

        for entry in &effective_entries {
            let Some(c) = resolve_candidate_for_entry(entry, opts.lookup) else {
                continue;
            };
            let stat = find_bench_stat(opts.bench, entry);
            let Some(mut ob) = to_sing_box_outbound(&c.raw, "proxy") else {
                continue;
            };
            if let Some(obj) = ob.as_object_mut() {
                obj.remove("tag");
            }
            let config_str = serde_json::to_string(&ob)?;
            let cfg_hash = hash_config_string(&config_str);
            let base_name = strip_metric_prefix(&c.name);
            let clean_name = format_node_tag_from_result(stat, Some(&base_name));

            let mut chosen_pid = existing_by_hash
                .get(&cfg_hash)
                .copied()
                .filter(|id| !reused_ids.contains(id));
            if chosen_pid.is_none() {
                chosen_pid = existing_by_base_name
                    .get(&base_name)
                    .copied()
                    .filter(|id| !reused_ids.contains(id));
            }

            let pid = match chosen_pid {
                Some(id) => {
                    reused_ids.insert(id);
                    updated_in_place_count += 1;
                    id
                }
                None => {
                    let id = alloc_profile_id();
                    reused_ids.insert(id);
                    inserted_count += 1;
                    id
                }
            };

            let outbound_json = serde_json::to_string(&json!({
                "name": clean_name,
                "type": "custom",
                "subtype": "outbound",
                "config": config_str,
            }))?;

            let dl_speed = stat
                .dl_mbps
                .map(|m| format!("{m} Mbps"))
                .unwrap_or_default();
            let latency = stat.https_avg_ms.map(|ms| ms.round() as i64).unwrap_or(0);

            upsert_profile(
                &conn,
                pid,
                "custom",
                &clean_name,
                top_gid,
                latency,
                now_sec,
                &dl_speed,
                "",
                &stat.exit_country,
                "",
                &outbound_json,
            )?;

            top_profile_ids.push(pid);
            next_managed_ids.insert(pid);
        }

        if top_profile_ids.len() != effective_entries.len() {
            return Err(CoreError::DbGuard("Incomplete outbound pool, leaving profiles unchanged".into()));
        }

        // Remove dead/unlisted toolkit-owned profiles EXCEPT active remember_id
        let mut old_ids: Vec<i64> = existing_managed_rows.keys().copied().collect();
        old_ids.sort_unstable();
        for old_id in old_ids {
            if reused_ids.contains(&old_id) {
                continue;
            }
            if old_id == active_profile_id {
                active_profile_preserved_offline = true;
                let old_row = &existing_managed_rows[&old_id];
                let offline_name = if old_row.name.starts_with("[OFFLINE] ") {
                    old_row.name.clone()
                } else {
                    format!("[OFFLINE] {}", strip_metric_prefix(&old_row.name))
                };
                conn.execute(
                    "UPDATE profiles SET name = ?1, latency = -1, updated_at = strftime('%s', 'now') WHERE id = ?2",
                    params![offline_name, old_id],
                )?;
                top_profile_ids.push(old_id);
                next_managed_ids.insert(old_id);
                continue;
            }
            conn.execute("DELETE FROM profiles WHERE id = ?1", [old_id])?;
            removed_dead_count += 1;
        }

        let mut final_managed_order = top_profile_ids.clone();
        final_managed_order.extend_from_slice(&preserved_user_profile_ids);
        conn.execute(
            "UPDATE groups SET profiles_json = ?1, updated_at = strftime('%s', 'now') WHERE id = ?2",
            params![serde_json::to_string(&final_managed_order)?, top_gid],
        )?;

        let mut sorted_managed_ids: Vec<i64> = next_managed_ids.into_iter().collect();
        sorted_managed_ids.sort_unstable();
        upsert_setting(
            &conn,
            TOOLKIT_MANAGED_IDS_KEY,
            &serde_json::to_string(&sorted_managed_ids)?,
            false,
        )?;

        // 4. Upsert Gaming + Work CustomFullConfig + Native AutoSelector into Default group in place
        let mut existing_default_rows: Vec<(i64, String, String)> = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT id, type, COALESCE(name, '') FROM profiles WHERE gid = ?1")?;
            let rows = stmt.query_map([default_gid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            for r in rows {
                existing_default_rows.push(r?);
            }
        }

        let find_existing_default = |name: &str, type_filter: &str| -> Option<i64> {
            existing_default_rows
                .iter()
                .find(|(_, t, n)| n == name && t == type_filter)
                .map(|(id, _, _)| *id)
        };

        let mut managed_default_ids: Vec<i64> = Vec::new();
        let mut gaming_profile_id: i64 = -1;
        let mut work_profile_id: i64 = -1;

        for (role, prof_name, file_name) in MANAGED_DEFAULT_PROFILES {
            let cfg_raw = match *role {
                "gaming" => match &opts.gaming_config_raw {
                    Some(raw) => raw.clone(),
                    None => fs::read_to_string(opts.out_dir.join(file_name))?,
                },
                "work" => match &opts.work_config_raw {
                    Some(raw) => raw.clone(),
                    None => fs::read_to_string(opts.out_dir.join(file_name))?,
                },
                _ => fs::read_to_string(opts.out_dir.join(file_name))?,
            };
            let parsed_cfg: Value = serde_json::from_str(&cfg_raw)?;
            let cfg_minified = serde_json::to_string(&parsed_cfg)?;

            let pid = find_existing_default(prof_name, "custom").unwrap_or_else(&mut alloc_profile_id);
            if *role == "gaming" {
                gaming_profile_id = pid;
            }
            if *role == "work" {
                work_profile_id = pid;
            }

            let outbound_json = serde_json::to_string(&json!({
                "name": prof_name,
                "type": "custom",
                "subtype": "fullconfig",
                "config": cfg_minified,
            }))?;

            upsert_profile(
                &conn,
                pid,
                "custom",
                prof_name,
                default_gid,
                0,
                0,
                "",
                "",
                "",
                "",
                &outbound_json,
            )?;
            managed_default_ids.push(pid);
        }

        let alive_profile_ids: Vec<i64> = if active_profile_preserved_offline {
            top_profile_ids
                .iter()
                .copied()
                .filter(|id| *id != active_profile_id)
                .collect()
        } else {
            top_profile_ids.clone()
        };
        let auto_pool_ids: Vec<i64> = alive_profile_ids.into_iter().take(auto_limit).collect();

        let auto_selector_id = find_existing_default(AUTO_SELECTOR_NAME, "autoselector")
            .unwrap_or_else(&mut alloc_profile_id);
        let build_limit = auto_pool_ids.len().max(1).min(auto_limit);

        let auto_selector_json = serde_json::to_string(&json!({
            "name": AUTO_SELECTOR_NAME,
            "type": "autoselector",
            "gids": [top_gid],
            "gid": top_gid,
            "name_filter": "",
            "country_filter": "",
            "build_limit": build_limit,
            "test_url": "https://www.gstatic.com/generate_204",
            "connectivity_url": "",
            "interval_sec": 180,
            "tolerance_ms": 30,
            "max_rtt_ms": 0,
            "expected": 1,
            "interrupt_on_switch": true,
            "balance": false,
            "balance_mode": "rotate",
            "strategy": "latency",
            "tiers": [],
            "passive": false,
            "pool": auto_pool_ids,
            "pool_ranked_at": now_sec,
            "pinned_id": -1,
            "last_built": auto_pool_ids,
            "last_built_at": now_sec,
            "history": [],
        }))?;

        upsert_profile(
            &conn,
            auto_selector_id,
            "autoselector",
            AUTO_SELECTOR_NAME,
            default_gid,
            0,
            0,
            "",
            "",
            "",
            "",
            &auto_selector_json,
        )?;
        managed_default_ids.push(auto_selector_id);

        let managed_default_set: HashSet<i64> = managed_default_ids.iter().copied().collect();
        let existing_default_order: Vec<i64> =
            serde_json::from_str(&default_profiles_json).unwrap_or_default();
        let mut merged_default_order = managed_default_ids.clone();
        for id in existing_default_order {
            if managed_default_set.contains(&id) {
                continue;
            }
            let exists: bool = conn
                .query_row("SELECT 1 FROM profiles WHERE id = ?1", [id], |_| Ok(true))
                .unwrap_or(false);
            if exists {
                merged_default_order.push(id);
            }
        }
        conn.execute(
            "UPDATE groups SET profiles_json = ?1, updated_at = strftime('%s', 'now') WHERE id = ?2",
            params![serde_json::to_string(&merged_default_order)?, default_gid],
        )?;

        // 5. Create/update native RouteProfile (guard against foreign AND unknown empty routes)
        let known_route_id: Option<i64> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                [TOOLKIT_MANAGED_ROUTE_KEY],
                |r| r.get::<_, String>(0),
            )
            .ok()
            .and_then(|s| s.parse::<i64>().ok());

        let existing_route_id: Option<i64> = conn
            .query_row(
                "SELECT id FROM route_profiles WHERE name = ?1",
                [managed_route_name],
                |r| r.get(0),
            )
            .ok();

        let route_id = match existing_route_id {
            Some(rid) => {
                let mut stmt = conn.prepare(
                    "SELECT COALESCE(name, '') FROM route_rules WHERE route_profile_id = ?1",
                )?;
                let rule_names: Vec<String> = stmt
                    .query_map([rid], |r| r.get(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                let known_names: HashSet<&str> = TOOLKIT_ROUTE_RULE_NAMES.iter().copied().collect();
                let is_toolkit_owned = known_route_id == Some(rid)
                    || (!rule_names.is_empty()
                        && rule_names.iter().all(|n| known_names.contains(n.as_str())));
                if !is_toolkit_owned {
                    return Err(CoreError::DbGuard(format!(
                        "Route profile \"{managed_route_name}\" (#{rid}) contains user-defined rules (or is an unknown empty route) not owned by throne-sdr-toolkit. Choose a distinct \"throneRouteName\" in routing.config.json to avoid overwriting it."
                    )));
                }
                conn.execute("DELETE FROM route_rules WHERE route_profile_id = ?1", [rid])?;
                rid
            }
            None => {
                let max_rid: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(id), 0) FROM route_profiles",
                    [],
                    |r| r.get(0),
                )?;
                let new_rid = max_rid + 1;
                conn.execute(
                    "INSERT INTO route_profiles (
                        id, name, default_outbound_id, is_raw, raw_route, prevent_modifications,
                        is_remote, remote_url, auto_update, remote_last_update,
                        endpoint_profile_ids, inner_hop_endpoint_ids, dns_json, custom_dns,
                        source_gid, remote_rules, display_order
                    ) VALUES (?1, ?2, -1, 0, '', 0, 0, '', 0, 0, '[]', '[]', '', 0, -1, '[]', ?3)",
                    params![new_rid, managed_route_name, new_rid],
                )?;
                new_rid
            }
        };
        upsert_setting(&conn, TOOLKIT_MANAGED_ROUTE_KEY, &route_id.to_string(), false)?;

        let mut rule_order: i64 = 0;
        let insert_rule = |conn: &Connection,
                           order: &mut i64,
                           name: &str,
                           ip_cidr: &str,
                           ip_is_private: i64,
                           proc_names: &str,
                           proc_path_re: &str,
                           domains: &str,
                           domain_suffixes: &str,
                           rule_sets: &str|
         -> Result<()> {
            conn.execute(
                "INSERT INTO route_rules (
                    route_profile_id, rule_order, name, type,
                    ip_cidr_json, ip_is_private, process_name_json, process_path_regex_json,
                    domain_json, domain_suffix_json, rule_set_json, outbound_id, action, disabled
                ) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, ?8, ?9, ?10, -2, 'route', 0)",
                params![
                    route_id,
                    *order,
                    name,
                    ip_cidr,
                    ip_is_private,
                    proc_names,
                    proc_path_re,
                    domains,
                    domain_suffixes,
                    rule_sets,
                ],
            )?;
            *order += 1;
            Ok(())
        };

        insert_rule(
            &conn,
            &mut rule_order,
            "LAN & Private IPs Direct",
            &serde_json::to_string(&opts.routing_config.exclude_cidrs)?,
            1,
            "[]",
            "[]",
            "[]",
            "[]",
            "[]",
        )?;

        if !opts.valve_cidrs.is_empty() {
            insert_rule(
                &conn,
                &mut rule_order,
                "Valve SDR (Deadlock/CS2/Dota2) L3 TUN Bypass",
                &serde_json::to_string(opts.valve_cidrs)?,
                0,
                "[]",
                "[]",
                "[]",
                "[]",
                "[]",
            )?;
        }

        if !opts.routing_config.direct_process_names.is_empty()
            || !opts.routing_config.direct_process_path_regex.is_empty()
        {
            insert_rule(
                &conn,
                &mut rule_order,
                "Direct Processes (Valve/Steam & Custom)",
                "[]",
                0,
                &serde_json::to_string(&opts.routing_config.direct_process_names)?,
                &serde_json::to_string(&opts.routing_config.direct_process_path_regex)?,
                "[]",
                "[]",
                "[]",
            )?;
        }

        let direct_rs_tags: Vec<&str> = opts
            .routing_config
            .rule_sets
            .iter()
            .filter(|rs| rs.outbound == "direct")
            .map(|rs| rs.tag.as_str())
            .collect();
        if !opts.routing_config.direct_domains.is_empty()
            || !opts.routing_config.direct_domain_suffixes.is_empty()
            || !direct_rs_tags.is_empty()
        {
            insert_rule(
                &conn,
                &mut rule_order,
                "Direct Domains & Rule Sets",
                "[]",
                0,
                "[]",
                "[]",
                &serde_json::to_string(&opts.routing_config.direct_domains)?,
                &serde_json::to_string(&opts.routing_config.direct_domain_suffixes)?,
                &serde_json::to_string(&direct_rs_tags)?,
            )?;
        }

        // 6. Update entity_ids monotonically
        let max_group_id: i64 =
            conn.query_row("SELECT COALESCE(MAX(id), 0) FROM groups", [], |r| r.get(0))?;
        let max_route_id: i64 = conn.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM route_profiles",
            [],
            |r| r.get(0),
        )?;
        conn.execute(
            "UPDATE entity_ids
             SET profile_last_id = MAX(profile_last_id, ?1),
                 group_last_id = MAX(group_last_id, ?2),
                 route_profile_last_id = MAX(route_profile_last_id, ?3)",
            params![next_profile_id, max_group_id, max_route_id],
        )?;

        // 7. Apply global settings safely
        let active_still_exists = active_profile_id > 0
            && conn
                .query_row(
                    "SELECT 1 FROM profiles WHERE id = ?1",
                    [active_profile_id],
                    |_| Ok(true),
                )
                .unwrap_or(false);

        let mut vpn_private_ranges: Vec<String> = Vec::new();
        let mut seen_ranges = HashSet::new();
        for item in DEFAULT_PRIVATE_CIDRS
            .iter()
            .copied()
            .chain(opts.routing_config.exclude_cidrs.iter().map(String::as_str))
            .chain(DEFAULT_THRONE_EXTRA_PRIVATE_RANGES.iter().copied())
        {
            if seen_ranges.insert(item.to_string()) {
                vpn_private_ranges.push(item.to_string());
            }
        }
        let vpn_private_json = serde_json::to_string(&vpn_private_ranges)?;

        let optimal_defaults = [
            ("vpn_mtu", "1420"),
            ("enable_tun_routing", "true"),
            ("vpn_strict_route", "false"),
            ("disable_private_range_bypass", "false"),
            ("vpn_private_ranges", vpn_private_json.as_str()),
            ("dns_optimistic", "true"),
            ("dns_query_timeout", "3s"),
            ("direct_dns", opts.routing_config.direct_dns_throne_url.as_str()),
            ("direct_dns_disable_ipv6", "true"),
            ("remote_dns", opts.routing_config.remote_dns_throne_url.as_str()),
            ("remote_dns_disable_ipv6", "true"),
            ("log_level", "warn"),
        ];
        for (k, v) in optimal_defaults {
            upsert_setting(&conn, k, v, opts.preserve_active_session)?;
        }

        if !opts.preserve_active_session {
            upsert_setting(&conn, "current_route_id", &route_id.to_string(), false)?;
            upsert_setting(&conn, "current_group", &default_gid.to_string(), false)?;
            upsert_setting(&conn, "remember_enable", "false", false)?;
            upsert_setting(&conn, "remember_id", &gaming_profile_id.to_string(), false)?;
        } else {
            upsert_setting(&conn, "current_route_id", &route_id.to_string(), true)?;
            if !active_still_exists && active_profile_id <= 0 {
                upsert_setting(&conn, "remember_id", &gaming_profile_id.to_string(), true)?;
            }
        }

        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap_or_else(|_| "error".to_string());
        if integrity != "ok" {
            return Err(CoreError::DbGuard(format!(
                "SQLite integrity_check failed: {integrity}"
            )));
        }

        conn.execute_batch("COMMIT;")?;

        let final_remember_id: i64 = conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'remember_id'",
                [],
                |r| r.get::<_, String>(0),
            )
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(-1);

        let active_name: String = if final_remember_id > 0 {
            conn.query_row(
                "SELECT COALESCE(name, '') FROM profiles WHERE id = ?1",
                [final_remember_id],
                |r| r.get(0),
            )
            .unwrap_or_default()
        } else {
            String::new()
        };

        Ok(ThroneDbSummary {
            db_path: db_path.to_path_buf(),
            journal_mode,
            db_status: "DB COMMITTED".to_string(),
            preserve_active_session: opts.preserve_active_session,
            throne_running: false,
            active_profile_id_preserved: final_remember_id,
            active_profile_name_preserved: active_name,
            active_profile_preserved_offline,
            default_group_id: default_gid,
            default_group_name,
            top_group_id: top_gid,
            top_group_name: managed_group_name.to_string(),
            preserved_user_profile_count: preserved_user_profile_ids.len(),
            route_profile_id: route_id,
            gaming_profile_id,
            work_profile_id,
            auto_selector_profile_id: auto_selector_id,
            top_node_count: top_profile_ids.len(),
            updated_in_place_count,
            inserted_count,
            removed_dead_count,
            valve_cidr_count: opts.valve_cidrs.len(),
            integrity_check: integrity,
            verification: None,
        })
    })();

    if tx_res.is_err() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    tx_res
}

/// High-level installer into a Throne 1.4.5 directory (`config/throne.db`), with optional
/// WAL-safe `VACUUM INTO` snapshot + `Throne.exe -dump-configs` verification.
pub fn install_throne_profiles(opts: &InstallThroneOptions) -> Result<ThroneDbSummary> {
    let top_limit = if opts.top_limit == 0 { 5 } else { opts.top_limit };
    let resolved_out = resolve_out_dir(opts.out_dir.as_deref());
    let loaded_routing = load_routing_config(
        opts.config_path.as_deref(),
        &RoutingOverrides {
            direct_dns: opts.direct_dns.clone(),
            include_regex: opts.include_regex.clone(),
            exclude_regex: opts.exclude_regex.clone(),
        },
    )?;
    let routing_config = loaded_routing.config;

    let resolved_throne_dir = find_throne_dir(opts.throne_dir.as_deref()).ok_or_else(|| {
        CoreError::Process(
            "Throne directory not found. Extract Throne 1.4.5+ into ./runtime/Throne or pass --throne-dir / THRONE_SDR_THRONE_DIR.".to_string(),
        )
    })?;
    let throne_exe = resolved_throne_dir.join("Throne.exe");
    if !throne_exe.is_file() {
        return Err(CoreError::Process(format!(
            "Throne.exe not found at {}",
            throne_exe.display()
        )));
    }

    let bench_path = resolved_out.join("benchmark-latest.json");
    let gaming_path = resolved_out.join("singbox-gaming.json");
    let work_path = resolved_out.join("singbox-work.json");
    let valve_txt_path = resolved_out.join("valve-sdr-cidrs.txt");

    if !bench_path.exists() {
        return Err(CoreError::Benchmark(format!(
            "Missing benchmark report: {}. Run bench and generate first.",
            bench_path.display()
        )));
    }
    for req in [&gaming_path, &work_path] {
        if !req.exists() {
            return Err(CoreError::Benchmark(format!(
                "Missing generated config: {}. Run generate first.",
                req.display()
            )));
        }
    }

    let bench: BenchmarkReport = serde_json::from_str(&fs::read_to_string(&bench_path)?)?;
    let valve_cidrs: Vec<String> = if valve_txt_path.exists() {
        fs::read_to_string(&valve_txt_path)?
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    } else {
        Vec::new()
    };

    let loaded = load_candidates_from_source(
        opts.input.as_deref(),
        opts.nekobox_dir.as_deref(),
        opts.group_name.as_deref(),
        Some(&routing_config.node_filter),
        ParseOptions::default(),
    )?;
    let lookup = build_candidate_lookup(&loaded.candidates);

    let ordered_nodes = if opts.all_nodes {
        let mut all: Vec<BenchNodeResult> = if !bench.alive_nodes.is_empty() {
            bench.alive_nodes.clone()
        } else {
            bench
                .all_results
                .iter()
                .filter(|r| is_alive_node_result(r))
                .cloned()
                .collect()
        };
        all.sort_by(|a, b| b.general_score.total_cmp(&a.general_score));
        all
    } else {
        let mut list = Vec::new();
        let mut seen = HashSet::new();
        for n in bench
            .top_discord_nodes
            .iter()
            .take(top_limit)
            .chain(bench.top_general_all_nodes.iter().take(top_limit))
            .chain(select_top_vless_nodes(&bench, top_limit).iter())
        {
            let key = if !n.config_sig.is_empty() {
                format!("sig:{}", n.config_sig)
            } else {
                format!("id:{}", n.id)
            };
            if seen.insert(key) {
                list.push(n.clone());
            }
        }
        list
    };

    if ordered_nodes.is_empty() || ordered_nodes.iter().any(|entry| !entry.alive) {
        return Err(CoreError::DbGuard("No complete live node pool to install".into()));
    }
    let effective_data_dir = opts
        .target_data_dir
        .clone()
        .unwrap_or_else(|| resolved_throne_dir.clone());
    let db_path = effective_data_dir.join("config").join("throne.db");
    if !db_path.exists() {
        ensure_dir(&effective_data_dir.join("config"))?;
        let dump_init = resolved_out.join("throne-dump-init");
        ensure_dir(&dump_init)?;
        let mut cmd = Command::new(&throne_exe);
        hide_window(&mut cmd);
        cmd.current_dir(&resolved_throne_dir)
            .args(["-dump-configs"])
            .arg(&dump_init)
            .arg("-appdata")
            .arg(&effective_data_dir);
        let mut child = with_windows_spawn_lock(|| cmd.spawn())?;
        let status = child.wait()?;
        if !status.success() {
            return Err(CoreError::Process(
                "Throne.exe -dump-configs failed to initialize fresh throne.db".to_string(),
            ));
        }
    }

    let throne_running = is_throne_running();
    let effective_preserve = opts.preserve_active_session.unwrap_or(throne_running);

    let mut summary = populate_throne_database(
        &db_path,
        &PopulateDbOptions {
            bench: &bench,
            valve_cidrs: &valve_cidrs,
            lookup: &lookup,
            ordered_nodes: Some(ordered_nodes),
            routing_config: &routing_config,
            out_dir: &resolved_out,
            preserve_active_session: effective_preserve,
            gaming_config_raw: None,
            work_config_raw: None,
            auto_selector_pool_limit: 9,
        },
    )?;
    summary.throne_running = throne_running;

    if opts.verify_dump {
        summary.verification = Some(verify_dump(|| {
            let staging = crate::paths::ScratchDir::new(&resolved_out)?;
            let verify_data_dir = staging.0.join("throne-verify-copy");
            let verify_cfg_dir = verify_data_dir.join("config");
            ensure_dir(&verify_cfg_dir)?;
            create_consistent_db_snapshot(&db_path, &verify_cfg_dir.join("throne.db"))?;

            let dump_dir = staging.0.join("throne-dump-verify");
            ensure_dir(&dump_dir)?;

            let mut cmd = Command::new(&throne_exe);
            hide_window(&mut cmd);
            cmd.current_dir(&resolved_throne_dir)
                .arg("-dump-configs")
                .arg(&dump_dir)
                .arg("-appdata")
                .arg(&verify_data_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let child = with_windows_spawn_lock(|| cmd.spawn())?;
            let out = child.wait_with_output()?;
            if !out.status.success() {
                return Err(CoreError::DbVerificationFailed(format!(
                    "Throne.exe -dump-configs exited with status {}",
                    out.status
                )));
            }

            let manifest: Value = serde_json::from_str(&fs::read_to_string(dump_dir.join("manifest.json"))?)?;

            let mut errors = Vec::new();
            let profiles = manifest
                .get("profiles")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            for id in [summary.gaming_profile_id, summary.work_profile_id] {
                if !profiles.iter().any(|p| p.get("id").and_then(Value::as_i64) == Some(id)) {
                    errors.push(format!("Missing managed profile #{id} in dump"));
                }
            }
            for p in &profiles {
                let pid = p.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                let pname = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(err) = p
                    .get("config")
                    .and_then(|v| v.get("error"))
                    .and_then(|v| v.as_str())
                {
                    if !err.is_empty() {
                        errors.push(format!("profile #{pid} ({pname}) config: {err}"));
                    }
                }
                if let Some(err) = p
                    .get("tun")
                    .and_then(|v| v.get("error"))
                    .and_then(|v| v.as_str())
                {
                    if !err.is_empty() {
                        errors.push(format!("profile #{pid} ({pname}) tun: {err}"));
                    }
                }
            }
            let routes = manifest
                .get("routes")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if !routes.iter().any(|r| r.get("id").and_then(Value::as_i64) == Some(summary.route_profile_id)) {
                errors.push("Missing managed route in dump".into());
            }
            for r in &routes {
                let rid = r.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                let rname = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(err) = r.get("error").and_then(|v| v.as_str()) {
                    if !err.is_empty() {
                        errors.push(format!("route #{rid} ({rname}): {err}"));
                    }
                }
            }

            let mut sb_checked = Vec::new();
            if let Some(sb_exe) = resolve_sing_box_exe(opts.sing_box_exe.as_deref())? {
                for pid in [summary.gaming_profile_id, summary.work_profile_id] {
                    let dumped = dump_dir.join(format!("profile-{pid}.tun.json"));
                    if dumped.is_file() {
                        let raw: Value = serde_json::from_str(&fs::read_to_string(&dumped)?)?;
                        let inner = raw.get("singbox").unwrap_or(&raw);
                        let tmp_check = dump_dir.join(format!("check-{pid}.json"));
                        fs::write(&tmp_check, serde_json::to_string_pretty(inner)?)?;
                        let mut c = Command::new(&sb_exe);
                        hide_window(&mut c);
                        c.args(["check", "-c"])
                            .arg(&tmp_check)
                            .stdin(Stdio::null())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped());
                        let child = with_windows_spawn_lock(|| c.spawn())?;
                        let check_out = child.wait_with_output()?;
                        if !check_out.status.success() {
                            errors.push(format!(
                                "sing-box check failed for dumped profile #{pid}: {}",
                                String::from_utf8_lossy(&check_out.stderr).trim()
                            ));
                        } else {
                            sb_checked.push(pid);
                        }
                    } else {
                        errors.push(format!("Missing TUN dump for profile #{pid}"));
                    }
                }
            }

            if !errors.is_empty() {
                return Err(CoreError::DbVerificationFailed(errors.join("; ")));
            }
            Ok(ThroneVerificationSummary {
                status: "PASS".to_string(),
                dumped_profiles: profiles.len(),
                dumped_routes: routes.len(),
                errors,
                native_tun_valve_exclude_count: 0,
                sing_box_checked_profile_ids: sb_checked,
            })
        })?);
    } else {
        summary.verification = Some(ThroneVerificationSummary {
            status: "SKIPPED (--no-verify)".to_string(),
            dumped_profiles: 0,
            dumped_routes: 0,
            errors: Vec::new(),
            native_tun_valve_exclude_count: 0,
            sing_box_checked_profile_ids: Vec::new(),
        });
    }

    Ok(summary)
}

/// Every failure after the SQLite commit must explicitly report that it succeeded.
fn verify_dump<T>(verify: impl FnOnce() -> Result<T>) -> Result<T> {
    verify().map_err(|error| match error {
        CoreError::DbVerificationFailed(_) => error,
        other => CoreError::DbVerificationFailed(other.to_string()),
    })
}

#[test]
fn verify_dump_wraps_io_and_json_after_commit_once() {
    let missing = std::env::temp_dir().join(format!("missing-dump-{}", std::process::id()));
    for result in [
        verify_dump(|| {
            Ok(serde_json::from_str::<Value>(&fs::read_to_string(
                &missing,
            )?)?)
        }),
        verify_dump(|| Ok(serde_json::from_str::<Value>("{")?)),
        verify_dump(|| Err(CoreError::DbVerificationFailed("missing profile".into()))),
    ] {
        let error = result.unwrap_err();
        assert!(matches!(error, CoreError::DbVerificationFailed(_)));
        assert_eq!(error.to_string().matches("Database committed").count(), 1);
    }
}
