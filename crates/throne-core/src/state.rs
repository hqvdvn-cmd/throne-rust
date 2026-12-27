use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::benchmark::BenchmarkReport;
use crate::cidr::ValveSdrMeta;
use crate::error::Result;
use crate::parser::{strip_metric_prefix, ProxyProtocol};
use crate::paths::{atomic_write, ensure_dir, resolve_out_dir};
use crate::scoring::{classify_udp_quality, UdpGrade, UdpStats};
use crate::status_html::redact_public_text;
use crate::throne_db::{query_throne_process_info, ThroneDbSummary, ThroneProcessInfo};

pub const HOURLY_STATE_FILE: &str = "hourly-check-state.json";
pub const HOURLY_LOG_FILE: &str = "hourly-check.log";
pub const HOURLY_LAST_RUN_FILE: &str = "hourly-last-run.txt";
pub const HOURLY_LOCK_FILE: &str = "hourly-check.lock";
pub const DEFAULT_MAX_LOG_ENTRIES: usize = 200;
pub const DEFAULT_MAX_LOG_BYTES: usize = 256 * 1024;
pub const MAX_HISTORY_ENTRIES: usize = 48;
pub const VALVE_REFRESH_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HourlyRunStatus {
    Ok,
    Degraded,
    NoNetwork,
    Empty,
}

impl HourlyRunStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            HourlyRunStatus::Ok => "ok",
            HourlyRunStatus::Degraded => "degraded",
            HourlyRunStatus::NoNetwork => "no-network",
            HourlyRunStatus::Empty => "empty",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HourlyHistoryEntry {
    pub checked_at_utc: String,
    pub status: HourlyRunStatus,
    pub mode: String,
    pub duration_sec: Option<f64>,
    pub tested_count: usize,
    pub alive_count: usize,
    pub dead_count: usize,
    pub revived_count: usize,
    pub fallen_count: usize,
    #[serde(default)]
    pub revived_sample: Vec<String>,
    #[serde(default)]
    pub fallen_sample: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrackedNodeState {
    pub id: u32,
    pub name: String,
    #[serde(rename = "type")]
    pub protocol: ProxyProtocol,
    pub alive: bool,
    pub https_avg_ms: Option<f64>,
    pub dl_mbps: Option<f64>,
    pub udp_ok: Option<usize>,
    pub udp_sent: Option<usize>,
    pub udp_loss_pct: Option<f64>,
    pub udp_jitter_ms: Option<f64>,
    pub udp_grade: UdpGrade,
    #[serde(default)]
    pub exit_country: String,
    pub last_checked_at: String,
    pub last_alive_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HourlyState {
    pub schema_version: u32,
    pub updated_at_utc: String,
    pub last_attempt_at_utc: String,
    pub last_status: HourlyRunStatus,
    pub run_count: u64,
    pub last_summary: Option<HourlyHistoryEntry>,
    #[serde(default)]
    pub history: Vec<HourlyHistoryEntry>,
    #[serde(default)]
    pub nodes: BTreeMap<String, TrackedNodeState>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeDiffItem {
    pub id: u32,
    pub key: String,
    pub name: String,
    #[serde(rename = "type")]
    pub protocol: ProxyProtocol,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub https_avg_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dl_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exit_country: String,
}

#[derive(Debug, Clone)]
pub struct HourlyDiffResult {
    pub revived: Vec<NodeDiffItem>,
    pub fallen: Vec<NodeDiffItem>,
    pub next_state: HourlyState,
    pub has_previous: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockAcquireResult {
    pub acquired: bool,
    pub owner_pid: u32,
    pub started_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogWriteMeta {
    pub entries: usize,
    pub bytes: usize,
}

/// Sanitized public node row for CLI status, HTML status, and Windows system tray UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusNodeRow {
    pub id: u32,
    pub name: String,
    #[serde(rename = "type")]
    pub protocol: ProxyProtocol,
    pub alive: bool,
    pub dl_mbps: Option<f64>,
    pub https_avg_ms: Option<f64>,
    pub udp_loss_pct: Option<f64>,
    pub udp_jitter_ms: Option<f64>,
    pub udp_grade: UdpGrade,
    #[serde(default)]
    pub exit_country: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_alive_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValveStatusSnapshot {
    pub updated_at_utc: String,
    pub total_cidrs: usize,
    pub unique_relay_ips: usize,
    pub compiled_srs: bool,
    pub stale: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchedulerSnapshot {
    pub task_name: String,
    pub state: String,
    pub exists: bool,
    pub next_run_time: Option<String>,
    pub last_run_time: Option<String>,
    pub last_result_code: Option<i64>,
    pub error: Option<String>,
}

/// Unified, privacy-safe status snapshot consumed by `throne-cli`, `render_status_html`, and `throne-tray`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusSnapshot {
    pub generated_at_utc: String,
    pub status: HourlyRunStatus,
    pub has_state: bool,
    pub has_benchmark: bool,
    pub last_update_utc: Option<String>,
    pub last_attempt_utc: Option<String>,
    pub run_count: u64,
    pub last_summary: Option<HourlyHistoryEntry>,
    pub history: Vec<HourlyHistoryEntry>,
    pub nodes: Vec<StatusNodeRow>,
    pub top_nodes: Vec<StatusNodeRow>,
    pub discord_fallback: bool,
    pub discord_fallback_reason: Option<String>,
    pub valve: Option<ValveStatusSnapshot>,
    pub throne_process: ThroneProcessInfo,
    pub scheduler: SchedulerSnapshot,
    pub log_tail: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn sanitize_log_token(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Check whether a process ID is currently alive on the local machine.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, STILL_ACTIVE},
            System::Threading::{
                GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            },
        };
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return GetLastError() == ERROR_ACCESS_DENIED;
            }
            let mut code = 0;
            let ok = GetExitCodeProcess(process, &mut code);
            CloseHandle(process);
            ok != 0 && code == STILL_ACTIVE as u32
        }
    }
    #[cfg(not(windows))]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LockFilePayload {
    pid: u32,
    started_at: String,
}

pub(crate) struct LockDropGuard {
    path: PathBuf,
    metadata: Vec<u8>,
    // Keep the sidecar inode stable. The OS releases this lock even after a crash.
    _file: fs::File,
}

impl Drop for LockDropGuard {
    fn drop(&mut self) {
        // Remove the diagnostic metadata while the exclusive lock is still held.
        if fs::read(&self.path).is_ok_and(|bytes| bytes == self.metadata) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn try_hourly_lock(path: &Path) -> Result<(LockAcquireResult, Option<LockDropGuard>)> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Allow other contenders to open the file, but not to replace it.
        options.share_mode(0x01 | 0x02);
    }
    let file = options.open(path.with_added_extension("guard"))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            // Owner metadata may not have been published yet. Never use it to
            // decide ownership: the PID could have been reused after a crash.
            let owner = fs::read(path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<LockFilePayload>(&bytes).ok());
            return Ok((
                LockAcquireResult {
                    acquired: false,
                    owner_pid: owner.as_ref().map_or(0, |p| p.pid),
                    started_at: owner.map(|p| p.started_at),
                },
                None,
            ));
        }
        Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
    }

    let payload = LockFilePayload {
        pid: std::process::id(),
        started_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    let metadata = serde_json::to_vec(&payload)?;
    atomic_write(path, &metadata)?;
    Ok((
        LockAcquireResult {
            acquired: true,
            owner_pid: payload.pid,
            started_at: Some(payload.started_at),
        },
        Some(LockDropGuard {
            path: path.into(),
            metadata,
            _file: file,
        }),
    ))
}

// Preserve the explicit acquire/release API for callers that retain only the
// metadata. Hourly checks own their guard directly, outside this registry.
static EXPLICIT_LOCKS: Mutex<BTreeMap<PathBuf, LockDropGuard>> = Mutex::new(BTreeMap::new());

pub fn acquire_lock(lock_path: &Path) -> Result<LockAcquireResult> {
    let path = std::path::absolute(lock_path)?;
    let (result, guard) = try_hourly_lock(&path)?;
    if let Some(guard) = guard {
        EXPLICIT_LOCKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(path, guard);
    }
    Ok(result)
}

pub fn release_lock(lock_path: &Path) {
    if let Ok(path) = std::path::absolute(lock_path) {
        EXPLICIT_LOCKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&path);
    }
}

/// Compute revived/fallen transitions keyed by `config_sig`, capping history to 48 entries.
/// On `HourlyRunStatus::NoNetwork`, preserves prior node statuses and `last_alive_at` untouched.
pub fn diff_hourly_state(
    prev_state: Option<&HourlyState>,
    report: &BenchmarkReport,
    status: HourlyRunStatus,
) -> HourlyDiffResult {
    let prev_nodes = prev_state
        .map(|s| s.nodes.clone())
        .unwrap_or_default();
    let has_previous = !prev_nodes.is_empty();
    let now_iso = if report.benchmarked_at_utc.is_empty() {
        Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    } else {
        report.benchmarked_at_utc.clone()
    };

    let tested_count = if report.tested_count > 0 {
        report.tested_count
    } else {
        report.all_results.len()
    };
    let alive_count = report.alive_count;
    let dead_count = tested_count.saturating_sub(alive_count);

    let mut history = prev_state
        .map(|s| s.history.clone())
        .unwrap_or_default();
    let run_count = prev_state.map(|s| s.run_count).unwrap_or(0).saturating_add(1);

    if status == HourlyRunStatus::NoNetwork {
        let entry = HourlyHistoryEntry {
            checked_at_utc: now_iso.clone(),
            status: HourlyRunStatus::NoNetwork,
            mode: report.mode.as_str().to_string(),
            duration_sec: Some(report.duration_sec),
            tested_count,
            alive_count: 0,
            dead_count: tested_count,
            revived_count: 0,
            fallen_count: 0,
            revived_sample: Vec::new(),
            fallen_sample: Vec::new(),
        };
        history.push(entry.clone());
        if history.len() > MAX_HISTORY_ENTRIES {
            let drop_n = history.len() - MAX_HISTORY_ENTRIES;
            history.drain(0..drop_n);
        }
        let next_state = HourlyState {
            schema_version: 1,
            updated_at_utc: prev_state
                .map(|s| s.updated_at_utc.clone())
                .unwrap_or_else(|| now_iso.clone()),
            last_attempt_at_utc: now_iso,
            last_status: HourlyRunStatus::NoNetwork,
            run_count,
            last_summary: Some(entry),
            history,
            nodes: prev_nodes,
        };
        return HourlyDiffResult {
            revived: Vec::new(),
            fallen: Vec::new(),
            next_state,
            has_previous,
        };
    }

    let mut revived = Vec::new();
    let mut fallen = Vec::new();
    let mut next_nodes = BTreeMap::new();

    for r in &report.all_results {
        let key = if !r.config_sig.is_empty() {
            r.config_sig.clone()
        } else {
            r.id.to_string()
        };
        let prev = prev_nodes
            .get(&key)
            .or_else(|| prev_nodes.get(&r.id.to_string()));
        let redacted_name = redact_public_text(&r.name);
        let clean_name = strip_metric_prefix(&redacted_name);
        let display_name = if clean_name.is_empty() {
            redacted_name
        } else {
            clean_name
        };
        let safe_exit_country = redact_public_text(&r.exit_country);
        let udp_quality = classify_udp_quality(&r.udp);

        if let (true, Some(p)) = (has_previous, prev) {
            if !p.alive && r.alive {
                revived.push(NodeDiffItem {
                    id: r.id,
                    key: key.clone(),
                    name: display_name.clone(),
                    protocol: r.protocol,
                    https_avg_ms: r.https_avg_ms,
                    dl_mbps: r.dl_mbps,
                    exit_country: safe_exit_country.clone(),
                });
            } else if p.alive && !r.alive {
                fallen.push(NodeDiffItem {
                    id: r.id,
                    key: key.clone(),
                    name: display_name.clone(),
                    protocol: r.protocol,
                    https_avg_ms: None,
                    dl_mbps: None,
                    exit_country: String::new(),
                });
            }
        }

        let last_alive_at = if r.alive {
            Some(now_iso.clone())
        } else {
            prev.and_then(|p| p.last_alive_at.clone())
        };

        next_nodes.insert(
            key,
            TrackedNodeState {
                id: r.id,
                name: display_name,
                protocol: r.protocol,
                alive: r.alive,
                https_avg_ms: r.https_avg_ms,
                dl_mbps: r.dl_mbps,
                udp_ok: Some(r.udp.ok),
                udp_sent: Some(r.udp.sent),
                udp_loss_pct: Some(r.udp.loss_pct),
                udp_jitter_ms: udp_quality.jitter_ms,
                udp_grade: udp_quality.grade,
                exit_country: safe_exit_country,
                last_checked_at: now_iso.clone(),
                last_alive_at,
            },
        );
    }

    let entry = HourlyHistoryEntry {
        checked_at_utc: now_iso.clone(),
        status,
        mode: report.mode.as_str().to_string(),
        duration_sec: Some(report.duration_sec),
        tested_count,
        alive_count,
        dead_count,
        revived_count: revived.len(),
        fallen_count: fallen.len(),
        revived_sample: revived
            .iter()
            .take(15)
            .map(|n| format!("#{} [{}] {}", n.id, n.protocol.as_str(), redact_public_text(&n.name)))
            .collect(),
        fallen_sample: fallen
            .iter()
            .take(15)
            .map(|n| format!("#{} [{}] {}", n.id, n.protocol.as_str(), redact_public_text(&n.name)))
            .collect(),
    };

    history.push(entry.clone());
    if history.len() > MAX_HISTORY_ENTRIES {
        let drop_n = history.len() - MAX_HISTORY_ENTRIES;
        history.drain(0..drop_n);
    }

    let next_state = HourlyState {
        schema_version: 1,
        updated_at_utc: now_iso.clone(),
        last_attempt_at_utc: now_iso,
        last_status: status,
        run_count,
        last_summary: Some(entry),
        history,
        nodes: next_nodes,
    };

    HourlyDiffResult {
        revived,
        fallen,
        next_state,
        has_previous,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn format_hourly_log_line(
    checked_at_utc: &str,
    duration_sec: f64,
    report: Option<&BenchmarkReport>,
    status: HourlyRunStatus,
    revived: &[NodeDiffItem],
    fallen: &[NodeDiffItem],
    throne_result: Option<&ThroneDbSummary>,
    db_skip_reason: &str,
    warnings: &[String],
    error: Option<&str>,
) -> String {
    if let Some(err) = error {
        let clean = redact_public_text(err);
        let clipped: String = clean.chars().take(300).collect();
        return format!("[{checked_at_utc}] ERROR: {clipped}");
    }

    let Some(rep) = report else {
        return format!("[{checked_at_utc}] OK dur={duration_sec}s");
    };

    let tested = rep.tested_count;
    let alive = rep.alive_count;
    let dead = rep.dead_count;

    if status == HourlyRunStatus::NoNetwork {
        let reason = rep
            .bypass_check
            .error
            .as_deref()
            .map(|e| format!("({})", redact_public_text(e)))
            .unwrap_or_default();
        return format!(
            "[{checked_at_utc}] NO-NETWORK dur={duration_sec}s tested={tested} alive=0 bypass=FAIL{reason} | configs=KEPT | db=SKIP(no-network)"
        );
    }

    let tag = if status == HourlyRunStatus::Degraded {
        "DEGRADED"
    } else {
        "OK"
    };
    let bypass_str = if rep.bypass_check.ok {
        let loc = if rep.bypass_check.exit_country.is_empty() {
            "?".to_string()
        } else {
            redact_public_text(&rep.bypass_check.exit_country)
        };
        format!("bypass=OK({loc})")
    } else {
        "bypass=WARN".to_string()
    };

    let db_str = if let Some(tr) = throne_result {
        format!(
            "db=OK(running={},nodes={},keepId={})",
            if tr.throne_running { "yes" } else { "no" },
            tr.top_node_count,
            tr.active_profile_id_preserved
        )
    } else if !db_skip_reason.is_empty() {
        format!("db=SKIP({})", redact_public_text(db_skip_reason))
    } else {
        "db=SKIP".to_string()
    };

    let mut lines = vec![format!(
        "[{checked_at_utc}] {tag} dur={duration_sec}s tested={tested} alive={alive} dead={dead} | +revived={} -fallen={} | {bypass_str} | {db_str}",
        revived.len(),
        fallen.len()
    )];

    if !revived.is_empty() {
        let sample = revived
            .iter()
            .take(10)
            .map(|n| format!("#{}({}:{})", n.id, n.protocol.as_str(), redact_public_text(&n.name)))
            .collect::<Vec<_>>()
            .join("; ");
        let suffix = if revived.len() > 10 {
            format!(" (+{} more)", revived.len() - 10)
        } else {
            String::new()
        };
        lines.push(format!("  +REVIVED: {sample}{suffix}"));
    }

    if !fallen.is_empty() {
        let sample = fallen
            .iter()
            .take(10)
            .map(|n| format!("#{}({}:{})", n.id, n.protocol.as_str(), redact_public_text(&n.name)))
            .collect::<Vec<_>>()
            .join("; ");
        let suffix = if fallen.len() > 10 {
            format!(" (+{} more)", fallen.len() - 10)
        } else {
            String::new()
        };
        lines.push(format!("  -FALLEN: {sample}{suffix}"));
    }

    if !warnings.is_empty() {
        let joined = warnings
            .iter()
            .map(|w| redact_public_text(w))
            .collect::<Vec<_>>()
            .join(" | ");
        lines.push(format!("  WARN: {joined}"));
    }

    lines.join("\n")
}

/// Append a log entry while bounding both total entry count and byte size.
pub fn append_bounded_log(
    log_path: &Path,
    entry_text: &str,
    max_entries: usize,
    max_bytes: usize,
) -> Result<LogWriteMeta> {
    if let Some(parent) = log_path.parent() {
        ensure_dir(parent)?;
    }
    let sep = "\n---\n";
    let mut entries: Vec<String> = if log_path.exists() {
        let raw = fs::read_to_string(log_path)?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            Vec::new()
        } else {
            trimmed
                .split(sep)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        }
    } else {
        Vec::new()
    };

    entries.push(entry_text.trim().to_string());
    let cap_entries = max_entries.max(1);
    while entries.len() > cap_entries {
        entries.remove(0);
    }

    // Bound a single oversized entry too, without splitting a UTF-8 character.
    if max_bytes == 0 {
        atomic_write(log_path, b"")?;
        return Ok(LogWriteMeta { entries: 0, bytes: 0 });
    }
    if let Some(last) = entries.last_mut() {
        last.truncate(last.floor_char_boundary(max_bytes - 1));
    }
    let mut joined = format!("{}\n", entries.join(sep));
    while joined.len() > max_bytes && entries.len() > 1 {
        entries.remove(0);
        joined = format!("{}\n", entries.join(sep));
    }

    atomic_write(log_path, joined.as_bytes())?;
    Ok(LogWriteMeta {
        entries: entries.len(),
        bytes: joined.len(),
    })
}

pub fn should_refresh_valve_sdr(out_dir: &Path, max_age_ms: i64) -> bool {
    let meta_path = out_dir.join("valve-sdr-meta.json");
    let txt_path = out_dir.join("valve-sdr-cidrs.txt");
    if !meta_path.exists() || !txt_path.exists() {
        return true;
    }
    let Ok(raw) = fs::read_to_string(&meta_path) else {
        return true;
    };
    let Ok(meta) = serde_json::from_str::<ValveSdrMeta>(&raw) else {
        return true;
    };
    let Ok(ts) = DateTime::parse_from_rfc3339(&meta.updated_at_utc) else {
        return true;
    };
    let age_ms = Utc::now().signed_duration_since(ts.with_timezone(&Utc)).num_milliseconds();
    age_ms > max_age_ms
}

pub fn read_hourly_state(out_dir: &Path) -> Option<HourlyState> {
    let raw = fs::read_to_string(out_dir.join(HOURLY_STATE_FILE)).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn write_hourly_state_atomic(state_path: &Path, state: &HourlyState) -> Result<()> {
    if let Some(parent) = state_path.parent() {
        ensure_dir(parent)?;
    }
    atomic_write(state_path, format!("{}\n", serde_json::to_string_pretty(state)?).as_bytes())
}

pub fn write_last_run_summary(last_run_path: &Path, text: &str) {
    if let Some(parent) = last_run_path.parent() {
        let _ = ensure_dir(parent);
    }
    let _ = atomic_write(last_run_path, format!("{}\n", text.trim_end()).as_bytes());
}

pub fn read_log_tail(log_path: &Path, count: usize) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(log_path) else {
        return Vec::new();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let entries: Vec<String> = trimmed
        .split("\n---\n")
        .filter(|s| !s.is_empty())
        .map(|s| s.trim().to_string())
        .collect();
    let start = entries.len().saturating_sub(count);
    entries[start..].to_vec()
}

pub fn format_age(iso: Option<&str>, now: DateTime<Utc>) -> String {
    let Some(s) = iso else {
        return "—".to_string();
    };
    let Ok(ts) = DateTime::parse_from_rfc3339(s) else {
        return "—".to_string();
    };
    let secs = now.signed_duration_since(ts.with_timezone(&Utc)).num_seconds().max(0);
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86400 {
        format!("{}h {}m ago", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d ago", secs / 86400)
    }
}

pub fn format_duration(sec: Option<f64>) -> String {
    match sec {
        Some(v) if v.is_finite() => {
            if v < 60.0 {
                format!("{v:.1}s")
            } else {
                let mins = (v / 60.0).floor() as u64;
                let rem = v - (mins as f64 * 60.0);
                format!("{mins}m {rem:.0}s")
            }
        }
        _ => "—".to_string(),
    }
}

pub(crate) fn benchmark_status(bench: Option<&BenchmarkReport>) -> HourlyRunStatus {
    match bench {
        None => HourlyRunStatus::Empty,
        Some(b) if b.alive_count > 0 => HourlyRunStatus::Ok,
        Some(b) if b.tested_count == 0 => HourlyRunStatus::Empty,
        Some(b) if b.bypass_check.ok => HourlyRunStatus::Degraded,
        Some(_) => HourlyRunStatus::NoNetwork,
    }
}

fn public_history(mut entry: HourlyHistoryEntry) -> HourlyHistoryEntry {
    entry.mode = redact_public_text(&entry.mode);
    entry.checked_at_utc = redact_public_text(&entry.checked_at_utc);
    for label in entry.revived_sample.iter_mut().chain(&mut entry.fallen_sample) {
        *label = redact_public_text(label);
    }
    entry
}

/// Collect a complete, privacy-safe `StatusSnapshot` from disk artifacts (`hourly-check-state.json`,
/// `benchmark-latest.json`, `valve-sdr-meta.json`, `hourly-check.log`) and Throne process state.
pub fn collect_status_with_context(
    out_dir: Option<&Path>,
    task_name: &str,
    throne_process_override: Option<ThroneProcessInfo>,
    scheduler_override: Option<SchedulerSnapshot>,
    now_override: Option<DateTime<Utc>>,
) -> StatusSnapshot {
    let now = now_override.unwrap_or_else(Utc::now);
    let resolved_out = resolve_out_dir(out_dir);

    let state = read_hourly_state(&resolved_out);
    let bench: Option<BenchmarkReport> = fs::read_to_string(resolved_out.join("benchmark-latest.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let valve_meta: Option<ValveSdrMeta> = fs::read_to_string(resolved_out.join("valve-sdr-meta.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let log_tail = read_log_tail(&resolved_out.join(HOURLY_LOG_FILE), 5);

    let mut throne_process = throne_process_override.unwrap_or_else(query_throne_process_info);
    let scheduler = scheduler_override.unwrap_or_else(|| SchedulerSnapshot {
        task_name: task_name.to_string(),
        state: "MISSING".to_string(),
        exists: false,
        next_run_time: None,
        last_run_time: None,
        last_result_code: None,
        error: None,
    });

    let last_update_utc = state
        .as_ref()
        .map(|s| s.updated_at_utc.clone())
        .or_else(|| bench.as_ref().map(|b| b.benchmarked_at_utc.clone()));
    let last_attempt_utc = state
        .as_ref()
        .map(|s| s.last_attempt_at_utc.clone())
        .or_else(|| last_update_utc.clone());

    let mut warnings = Vec::new();
    if throne_process.running {
        if let (Some(started), Some(updated)) =
            (throne_process.started_at_utc.as_deref(), last_update_utc.as_deref())
        {
            if let (Ok(s_ts), Ok(u_ts)) = (
                DateTime::parse_from_rfc3339(started),
                DateTime::parse_from_rfc3339(updated),
            ) {
                if s_ts < u_ts {
                    throne_process.gui_stale = true;
                    warnings.push(
                        "Throne GUI started before the last update. Restart Throne to see new/revived nodes.".to_string(),
                    );
                }
            }
        } else if last_update_utc.is_some() {
            warnings.push(
                "Throne is running; newly added or revived nodes appear in the GUI after reopening Throne.".to_string(),
            );
        }
    }

    let overall_status = state
        .as_ref()
        .map(|s| s.last_status)
        .unwrap_or_else(|| benchmark_status(bench.as_ref()));

    if overall_status == HourlyRunStatus::NoNetwork {
        warnings.push(
            "Last check reported NO-NETWORK (direct bypass failed); previous configs and alive-node history were kept.".to_string(),
        );
    } else if overall_status == HourlyRunStatus::Degraded {
        warnings.push(
            "Last check reported DEGRADED (0 alive nodes); previous working configs were kept.".to_string(),
        );
    }

    if let Some(ref b) = bench {
        if b.discord_fallback {
            warnings.push(
                b.discord_fallback_reason
                    .clone()
                    .unwrap_or_else(|| "Discord UDP pool unavailable; fell back to general pool.".to_string()),
            );
        }
    }

    if let Some(ref last_att) = last_attempt_utc {
        if let Ok(ts) = DateTime::parse_from_rfc3339(last_att) {
            let age_ms = now.signed_duration_since(ts.with_timezone(&Utc)).num_milliseconds();
            if age_ms > 2 * 60 * 60 * 1000 {
                warnings.push(format!("Monitoring data is stale ({}).", format_age(Some(last_att), now)));
            }
        }
    }

    let valve = valve_meta.map(|vm| {
        let stale = DateTime::parse_from_rfc3339(&vm.updated_at_utc)
            .map(|ts| now.signed_duration_since(ts.with_timezone(&Utc)).num_milliseconds() > VALVE_REFRESH_MS)
            .unwrap_or(true);
        ValveStatusSnapshot {
            updated_at_utc: redact_public_text(&vm.updated_at_utc),
            total_cidrs: vm.total_cidrs,
            unique_relay_ips: vm.unique_relay_ips,
            compiled_srs: vm.compiled_srs,
            stale,
        }
    });

    let mut nodes: Vec<StatusNodeRow> = state
        .iter()
        .flat_map(|s| s.nodes.values())
        .map(|n| StatusNodeRow {
            id: n.id,
            name: redact_public_text(&strip_metric_prefix(&n.name)),
            protocol: n.protocol,
            alive: n.alive,
            dl_mbps: n.dl_mbps,
            https_avg_ms: n.https_avg_ms,
            udp_loss_pct: n.udp_loss_pct,
            udp_jitter_ms: n.udp_jitter_ms,
            udp_grade: n.udp_grade,
            exit_country: redact_public_text(&n.exit_country),
            last_alive_at: n.last_alive_at.as_deref().map(redact_public_text),
        })
        .collect();
    let public_row = |n: &crate::scoring::BenchNodeResult| {
        let q = classify_udp_quality(&n.udp);
        StatusNodeRow {
            id: n.id,
            name: redact_public_text(&strip_metric_prefix(&n.name)),
            protocol: n.protocol,
            alive: n.alive,
            dl_mbps: n.dl_mbps,
            https_avg_ms: n.https_avg_ms,
            udp_loss_pct: Some(n.udp.loss_pct),
            udp_jitter_ms: q.jitter_ms,
            udp_grade: q.grade,
            exit_country: redact_public_text(&n.exit_country),
            last_alive_at: None,
        }
    };
    if state.is_none() {
        nodes = bench.iter().flat_map(|b| &b.all_results).map(public_row).collect();
    }
    let mut top_nodes: Vec<_> = bench.iter()
        .filter(|b| state.as_ref().is_none_or(|s| s.last_attempt_at_utc == b.benchmarked_at_utc))
        .flat_map(|b| &b.top_general_all_nodes)
        .filter(|n| n.alive)
        .take(8)
        .map(public_row)
        .collect();
    if overall_status != HourlyRunStatus::Ok {
        top_nodes.clear();
    } else if top_nodes.is_empty() {
        top_nodes.extend(nodes.iter().filter(|n| n.alive).cloned());
        top_nodes.sort_by(|a, b| b.dl_mbps.unwrap_or_default().total_cmp(&a.dl_mbps.unwrap_or_default()));
        top_nodes.truncate(8);
    }

    StatusSnapshot {
        generated_at_utc: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        status: overall_status,
        has_state: state.is_some(),
        has_benchmark: bench.is_some(),
        last_update_utc: last_update_utc.as_deref().map(redact_public_text),
        last_attempt_utc: last_attempt_utc.as_deref().map(redact_public_text),
        run_count: state.as_ref().map(|s| s.run_count).unwrap_or(0),
        last_summary: state.as_ref().and_then(|s| s.last_summary.clone()).map(public_history),
        history: state.into_iter().flat_map(|s| s.history).map(public_history).collect(),
        nodes,
        top_nodes,
        discord_fallback: bench.as_ref().map(|b| b.discord_fallback).unwrap_or(false),
        discord_fallback_reason: bench
            .as_ref()
            .and_then(|b| b.discord_fallback_reason.as_deref()).map(redact_public_text),
        valve,
        throne_process,
        scheduler,
        log_tail: log_tail.iter().map(|s| redact_public_text(s)).collect(),
        warnings: warnings.iter().map(|s| redact_public_text(s)).collect(),
    }
}

pub fn collect_status(out_dir: Option<&Path>) -> StatusSnapshot {
    collect_status_with_context(out_dir, "ThroneSdrToolkitHourlyCheck", None, None, None)
}

pub fn format_status_report(status: &StatusSnapshot) -> String {
    let now = DateTime::parse_from_rfc3339(&status.generated_at_utc)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());

    let mut lines = vec![format!(
        "THRONE STATUS  {}",
        status.status.as_str().to_ascii_uppercase()
    )];

    if let Some(ref ls) = status.last_summary {
        lines.push(format!(
            "  {}/{} alive  |  {} offline  |  last {}",
            ls.alive_count,
            ls.tested_count,
            ls.dead_count,
            format_age(status.last_attempt_utc.as_deref(), now)
        ));
        lines.push(format!(
            "  Change        +{} revived  -{} fallen  |  {} · {}",
            ls.revived_count,
            ls.fallen_count,
            ls.mode,
            format_duration(ls.duration_sec)
        ));
    } else if status.has_benchmark {
        lines.push("  Benchmark available (no hourly state recorded yet)".to_string());
    } else {
        lines.push("  No check recorded yet — run `throne-sdr hourly`".to_string());
    }

    lines.push(format!(
        "  Throne GUI    {}",
        if status.throne_process.running {
            if status.throne_process.gui_stale {
                "Running (stale — restart to refresh)"
            } else {
                "Running"
            }
        } else {
            "Not running"
        }
    ));

    if let Some(ref v) = status.valve {
        lines.push(format!(
            "  Valve SDR     {} CIDRs ({}{})",
            v.total_cidrs,
            format_age(Some(&v.updated_at_utc), now),
            if v.stale { ", stale" } else { "" }
        ));
    }

    if !status.top_nodes.is_empty() {
        lines.push(String::new());
        lines.push("Top nodes:".to_string());
        for n in &status.top_nodes {
            let dl = n
                .dl_mbps
                .map(|m| format!("{m:.1}M"))
                .unwrap_or_else(|| "—".to_string());
            let https = n
                .https_avg_ms
                .map(|ms| format!("{}ms", ms.round() as i64))
                .unwrap_or_else(|| "—".to_string());
            let jit = n
                .udp_jitter_ms
                .map(|j| format!("{j:.1}ms"))
                .unwrap_or_else(|| "—".to_string());
            lines.push(format!(
                "  #{:<3} {:<26} {:<5} {:<5} {:>7}  HTTPS {:>6}  JIT {:>6}  {}",
                n.id,
                n.name.chars().take(26).collect::<String>(),
                n.protocol.short_tag_prefix().to_ascii_uppercase(),
                n.udp_grade.as_str(),
                dl,
                https,
                jit,
                if n.exit_country.is_empty() {
                    "—"
                } else {
                    n.exit_country.as_str()
                }
            ));
        }
    }

    if !status.warnings.is_empty() {
        lines.push(String::new());
        for w in &status.warnings {
            lines.push(format!("  WARN  {w}"));
        }
    }

    if !status.log_tail.is_empty() {
        lines.push(String::new());
        lines.push("Recent log:".to_string());
        for entry in status.log_tail.iter().rev().take(3).rev() {
            lines.push(format!("  {}", sanitize_log_token(entry)));
        }
    }

    lines.join("\n")
}

/// Helper to build a `UdpStats` from optional state fields.
pub fn udp_stats_from_tracked(n: &TrackedNodeState) -> UdpStats {
    UdpStats {
        ok: n.udp_ok.unwrap_or(0),
        sent: n.udp_sent.unwrap_or(0),
        loss_pct: n.udp_loss_pct.unwrap_or(100.0),
        avg_ms: None,
        p95_ms: None,
        jitter_ms: n.udp_jitter_ms,
        error: None,
    }
}
