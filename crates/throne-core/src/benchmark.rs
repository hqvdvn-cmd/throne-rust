use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{CoreError, Result};
use crate::parser::{
    load_candidates_from_source, to_sing_box_outbound, LoadedNodes, NodeCandidate, ParseOptions,
    SkippedBreakdown,
};
use crate::paths::{
    detect_physical_interface, ensure_dir, is_symlink_or_reparse_point_metadata,
    resolve_out_dir, resolve_sing_box_exe, JobBoundChild, PhysicalInterface,
};
use crate::routing::{load_routing_config, RoutingConfig, RoutingOverrides};
use crate::scoring::{
    classify_udp_quality, compute_udp_stats, rank_benchmark_results, round1, round2, score_node,
    BenchNodeResult, UdpStats,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BenchmarkMode {
    Full,
    Hourly,
}

impl BenchmarkMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            BenchmarkMode::Full => "full",
            BenchmarkMode::Hourly => "hourly",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BypassCheck {
    pub ok: bool,
    pub ms: Option<u64>,
    #[serde(default)]
    pub exit_country: String,
    #[serde(default)]
    pub colo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkSource {
    pub kind: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkReport {
    pub benchmarked_at_utc: String,
    pub mode: BenchmarkMode,
    pub duration_sec: f64,
    pub physical_interface: PhysicalInterface,
    pub bypass_check: BypassCheck,
    pub direct_dns: String,
    pub source: BenchmarkSource,
    pub total_read: usize,
    pub skipped_unsupported: usize,
    pub skipped_breakdown: SkippedBreakdown,
    pub candidates_tested: usize,
    pub tested_count: usize,
    pub alive_count: usize,
    pub dead_count: usize,
    #[serde(default)]
    pub failure_summary: BTreeMap<String, usize>,
    pub discord_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discord_fallback_reason: Option<String>,
    pub top_discord_nodes: Vec<BenchNodeResult>,
    pub top_general_vless_nodes: Vec<BenchNodeResult>,
    pub top_general_all_nodes: Vec<BenchNodeResult>,
    pub alive_nodes: Vec<BenchNodeResult>,
    pub all_results: Vec<BenchNodeResult>,
}

#[derive(Clone)]
pub struct BenchmarkOptions {
    pub input: Option<PathBuf>,
    pub nekobox_dir: Option<PathBuf>,
    pub group_name: Option<String>,
    pub config_path: Option<PathBuf>,
    pub out_dir: Option<PathBuf>,
    pub sing_box_exe: Option<PathBuf>,
    pub interface_name: Option<String>,
    pub direct_dns: Option<String>,
    pub include_regex: Vec<String>,
    pub exclude_regex: Vec<String>,
    pub top_limit: usize,
    pub mode: BenchmarkMode,
    pub dl_bytes: Option<usize>,
    pub concurrency: Option<usize>,
    pub probe_timeout_ms: Option<u64>,
    pub allowed_config_sigs: Option<Vec<String>>,
    pub cancel: Option<Arc<AtomicBool>>,
    /// Optional lock shared with concurrent `nodes.txt` mutations (`AppService::nodes_lock`)
    /// so `benchmark-latest.json` re-reads active nodes, reconciles IDs/deletions, and writes
    /// atomically without resurrecting concurrently deleted nodes.
    pub nodes_lock: Option<Arc<Mutex<()>>>,
    /// Optional resolver invoked under `nodes_lock` during final publication to fetch the
    /// CURRENT active nodes file path (e.g., if a concurrent import switched from an external
    /// `nodesPath` to local `out_dir/nodes.txt` while the benchmark was in flight).
    /// Returning `Err(...)` aborts publication without overwriting `benchmark-latest.json`.
    pub active_nodes_path_resolver: Option<Arc<dyn Fn() -> Result<PathBuf> + Send + Sync>>,
}

impl fmt::Debug for BenchmarkOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BenchmarkOptions")
            .field("input", &self.input)
            .field("nekobox_dir", &self.nekobox_dir)
            .field("group_name", &self.group_name)
            .field("config_path", &self.config_path)
            .field("out_dir", &self.out_dir)
            .field("sing_box_exe", &self.sing_box_exe)
            .field("interface_name", &self.interface_name)
            .field("direct_dns", &self.direct_dns)
            .field("include_regex", &self.include_regex)
            .field("exclude_regex", &self.exclude_regex)
            .field("top_limit", &self.top_limit)
            .field("mode", &self.mode)
            .field("dl_bytes", &self.dl_bytes)
            .field("concurrency", &self.concurrency)
            .field("probe_timeout_ms", &self.probe_timeout_ms)
            .field("allowed_config_sigs", &self.allowed_config_sigs)
            .field("cancel", &self.cancel.as_ref().map(|_| "<cancel>"))
            .field("nodes_lock", &self.nodes_lock.as_ref().map(|_| "<lock>"))
            .field(
                "active_nodes_path_resolver",
                &self
                    .active_nodes_path_resolver
                    .as_ref()
                    .map(|_| "<resolver>"),
            )
            .finish()
    }
}

impl Default for BenchmarkOptions {
    fn default() -> Self {
        Self {
            input: None,
            nekobox_dir: None,
            group_name: None,
            config_path: None,
            out_dir: None,
            sing_box_exe: None,
            interface_name: None,
            direct_dns: None,
            include_regex: Vec::new(),
            exclude_regex: Vec::new(),
            top_limit: 5,
            mode: BenchmarkMode::Full,
            dl_bytes: None,
            concurrency: None,
            probe_timeout_ms: None,
            allowed_config_sigs: None,
            cancel: None,
            nodes_lock: None,
            active_nodes_path_resolver: None,
        }
    }
}

fn is_cancelled(cancel: Option<&Arc<AtomicBool>>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Acquire))
}

fn check_cancelled(cancel: Option<&Arc<AtomicBool>>) -> Result<()> {
    if is_cancelled(cancel) {
        return Err(CoreError::Benchmark("Benchmark cancelled.".to_string()));
    }
    Ok(())
}

/// Raw per-node measurements produced by a `BenchRunner` implementation.
#[derive(Debug, Clone, Default)]
pub struct RawNodeMeasurement {
    pub https_ok: usize,
    pub https_avg_ms: Option<f64>,
    pub https_max_ms: Option<f64>,
    pub exit_country: String,
    pub colo: String,
    pub udp: UdpStats,
    pub dl_mbps: Option<f64>,
    pub dl_sec: Option<f64>,
    pub error: Option<String>,
}

/// Complete output from a `BenchRunner` execution before scoring/ranking.
#[derive(Debug, Clone)]
pub struct BenchRunnerOutput {
    pub physical_interface: PhysicalInterface,
    pub bypass_check: BypassCheck,
    pub measurements: HashMap<u32, RawNodeMeasurement>,
}

/// Injectable execution strategy for benchmarking (real isolated `sing-box` or offline mock).
pub trait BenchRunner {
    fn execute(
        &self,
        candidates: &[NodeCandidate],
        routing_config: &RoutingConfig,
        opts: &BenchmarkOptions,
        target_probes: usize,
        udp_count: usize,
        dl_bytes: usize,
        concurrency: usize,
        probe_timeout_ms: u64,
    ) -> Result<BenchRunnerOutput>;
}

/// Parse Cloudflare `/cdn-cgi/trace` response body for `loc=` and `colo=`.
pub fn parse_cloudflare_trace(body: &str) -> (String, String) {
    let mut loc = String::new();
    let mut colo = String::new();
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("loc=") {
            let trimmed = rest.trim();
            if trimmed.len() == 2 && trimmed.chars().all(|c| c.is_ascii_uppercase()) {
                loc = trimmed.to_string();
            }
        } else if let Some(rest) = line.strip_prefix("colo=") {
            let trimmed = rest.trim();
            if trimmed.len() == 3 && trimmed.chars().all(|c| c.is_ascii_uppercase()) {
                colo = trimmed.to_string();
            }
        }
    }
    (loc, colo)
}

pub fn summarize_probe_failures(errors: &[Option<&str>]) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for err_opt in errors {
        let Some(err) = err_opt else {
            continue;
        };
        if err.is_empty() {
            continue;
        }
        let lower = err.to_ascii_lowercase();
        let bucket = if lower.contains("timeout") || lower.contains("timed out") {
            "timeout".to_string()
        } else if let Some(pos) = lower.find("socks5 reply error code ") {
            let code: String = lower[pos + "socks5 reply error code ".len()..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if code.is_empty() {
                "socks reply".to_string()
            } else {
                format!("socks reply {code}")
            }
        } else if lower.contains("tls")
            || lower.contains("cert")
            || lower.contains("handshake")
            || lower.contains("ssl")
        {
            "tls".to_string()
        } else if lower.contains("eof")
            || lower.contains("reset")
            || lower.contains("closed")
            || lower.contains("incomplete")
        {
            "eof/reset".to_string()
        } else {
            "other".to_string()
        };
        *counts.entry(bucket).or_insert(0) += 1;
    }
    counts
}

pub fn build_benchmark_dns_server(routing_config: &RoutingConfig, phys: &PhysicalInterface) -> Value {
    let mut map = routing_config
        .direct_dns_sing_box
        .as_object()
        .cloned()
        .unwrap_or_default();
    map.insert("bind_interface".to_string(), json!(phys.interface_name));
    map.insert("inet4_bind_address".to_string(), json!(phys.ipv4));
    Value::Object(map)
}

/// Validate candidates before spawning any external benchmark process.
pub fn validate_candidates_for_benchmark(loaded: &LoadedNodes) -> Result<()> {
    if loaded.candidates.is_empty() {
        let sb = &loaded.skipped_breakdown;
        return Err(CoreError::NodeSource(format!(
            "No supported VLESS (TCP) or Hysteria2 candidates matched after filtering (read={}, skipped={}: unsupportedProtocol={}, ws/grpc={}, invalid={}, duplicates={}, filteredOut={}).",
            loaded.total_read,
            loaded.skipped_unsupported,
            sb.unsupported_protocol,
            sb.unsupported_transport,
            sb.invalid_uri,
            sb.duplicate_endpoint,
            loaded.excluded_by_filter
        )));
    }
    if loaded.all_placeholders {
        return Err(CoreError::NodeSource(format!(
            "Node source \"{}\" contains only example/placeholder entries (REPLACE_ME / RFC 5737 TEST-NET). Replace them with your own proxy URIs first.",
            loaded.source_label
        )));
    }
    Ok(())
}

/// Run the benchmark pipeline using any `BenchRunner` (real `SingBoxBenchRunner` or offline mock).
pub fn run_benchmark_with_runner(
    opts: &BenchmarkOptions,
    runner: &dyn BenchRunner,
) -> Result<BenchmarkReport> {
    check_cancelled(opts.cancel.as_ref())?;
    let is_hourly = opts.mode == BenchmarkMode::Hourly;
    let effective_dl_bytes = opts.dl_bytes.unwrap_or(if is_hourly { 2_000_000 } else { 5_000_000 });
    let effective_concurrency = opts.concurrency.unwrap_or(if is_hourly { 24 } else { 16 }).clamp(1, 64);
    let effective_probe_timeout = opts.probe_timeout_ms.unwrap_or(if is_hourly { 3000 } else { 4000 });
    let target_probes = if is_hourly { 2 } else { 4 };
    let udp_count = if is_hourly { 10 } else { 16 };
    let min_alive_mbps = if is_hourly { 1.0 } else { 5.0 };
    let top_limit = if opts.top_limit == 0 { 5 } else { opts.top_limit };

    let resolved_out = resolve_out_dir(opts.out_dir.as_deref());
    ensure_dir(&resolved_out)?;

    let loaded_routing = load_routing_config(
        opts.config_path.as_deref(),
        &RoutingOverrides {
            direct_dns: opts.direct_dns.clone(),
            include_regex: opts.include_regex.clone(),
            exclude_regex: opts.exclude_regex.clone(),
        },
    )?;
    let routing_config = loaded_routing.config;

    let mut loaded = load_candidates_from_source(
        opts.input.as_deref(),
        opts.nekobox_dir.as_deref(),
        opts.group_name.as_deref(),
        Some(&routing_config.node_filter),
        ParseOptions::default(),
    )?;

    let is_scoped = opts.allowed_config_sigs.is_some();
    if let Some(ref allowed_sigs) = opts.allowed_config_sigs {
        let allowed_set: std::collections::HashSet<&str> = allowed_sigs
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        let before = loaded.candidates.len();
        loaded
            .candidates
            .retain(|c| allowed_set.contains(c.config_sig.as_str()));
        loaded.excluded_by_filter += before.saturating_sub(loaded.candidates.len());
        loaded.all_placeholders = !loaded.candidates.is_empty()
            && loaded
                .candidates
                .iter()
                .all(crate::parser::is_placeholder_candidate);
    }

    // Block empty or placeholder-only sources BEFORE invoking runner / spawning sing-box
    validate_candidates_for_benchmark(&loaded)?;
    check_cancelled(opts.cancel.as_ref())?;

    let started = Instant::now();
    let run_out = runner.execute(
        &loaded.candidates,
        &routing_config,
        opts,
        target_probes,
        udp_count,
        effective_dl_bytes,
        effective_concurrency,
        effective_probe_timeout,
    )?;
    check_cancelled(opts.cancel.as_ref())?;

    let run_tested_at_utc = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut results = Vec::with_capacity(loaded.candidates.len());
    let mut err_refs: Vec<Option<String>> = Vec::with_capacity(loaded.candidates.len());

    for c in &loaded.candidates {
        let m = run_out
            .measurements
            .get(&c.id)
            .cloned()
            .unwrap_or_default();
        let alive = m.https_ok >= 2 && m.dl_mbps.unwrap_or(0.0) >= min_alive_mbps;
        let udp_quality = classify_udp_quality(&m.udp);
        let scores = if alive {
            score_node(m.https_ok, m.https_avg_ms, m.dl_mbps, &m.udp)
        } else {
            None
        };
        err_refs.push(m.error.clone());

        results.push(BenchNodeResult {
            id: c.id,
            protocol: c.protocol,
            name: c.name.clone(),
            addr: c.addr.clone(),
            port: c.port,
            net: c.net.clone(),
            flow: c.flow.clone(),
            has_obfs: c.has_obfs,
            mport: c.mport.clone(),
            config_sig: c.config_sig.clone(),
            alive,
            https_ok: m.https_ok,
            https_avg_ms: m.https_avg_ms,
            https_max_ms: m.https_max_ms,
            exit_country: m.exit_country,
            colo: m.colo,
            udp: m.udp,
            udp_grade: udp_quality.grade,
            dl_mbps: m.dl_mbps,
            dl_sec: m.dl_sec,
            general_score: scores.map(|s| s.general_score).unwrap_or(-1.0),
            discord_score: scores.map(|s| s.discord_score).unwrap_or(-1.0),
            error: m.error,
            tested_at_utc: Some(run_tested_at_utc.clone()),
        });
    }

    let err_slices: Vec<Option<&str>> = err_refs.iter().map(|e| e.as_deref()).collect();
    let failure_summary = summarize_probe_failures(&err_slices);

    let out_path = resolved_out.join("benchmark-latest.json");

    // Serialize final active-node reconciliation and atomic publication with concurrent
    // `nodes.txt` mutations so nodes deleted while the benchmark was in flight are never
    // resurrected into `benchmark-latest.json` or its rankings.
    let _publish_guard = opts
        .nodes_lock
        .as_ref()
        .map(|lock| lock.lock().unwrap_or_else(|e| e.into_inner()));

    let resolved_active_input: Option<PathBuf> = opts
        .active_nodes_path_resolver
        .as_ref()
        .map(|resolver| resolver())
        .transpose()?;
    let publish_input: Option<&Path> = resolved_active_input
        .as_deref()
        .or(opts.input.as_deref());

    let publish_input_missing = publish_input.is_some_and(|p| {
        matches!(
            fs::symlink_metadata(p),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        )
    });

    let fresh_active_id_by_sig: HashMap<String, u32> = if publish_input_missing {
        HashMap::new()
    } else {
        match load_candidates_from_source(
            publish_input,
            opts.nekobox_dir.as_deref(),
            opts.group_name.as_deref(),
            Some(&routing_config.node_filter),
            ParseOptions::default(),
        ) {
            Ok(fresh_loaded) => {
                if fresh_loaded.candidates.is_empty()
                    && fresh_loaded.total_read > 0
                    && fresh_loaded.total_before_filter == 0
                    && !fresh_loaded.invalid_lines.is_empty()
                {
                    return Err(CoreError::NodeSource(format!(
                        "Refusing to publish benchmark results: active node source ({}) contains only invalid/corrupted entries ({} invalid line(s)).",
                        fresh_loaded.source_label,
                        fresh_loaded.invalid_lines.len()
                    )));
                }
                fresh_loaded
                    .candidates
                    .into_iter()
                    .filter(|c| !c.config_sig.is_empty())
                    .map(|c| (c.config_sig, c.id))
                    .collect()
            }
            Err(CoreError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(CoreError::NodeSource(ref msg))
                if publish_input.is_none()
                    && opts.nekobox_dir.is_none()
                    && msg.starts_with("No node source configured") =>
            {
                HashMap::new()
            }
            Err(err) => return Err(err),
        }
    };

    // Filter freshly measured results against the current active nodes.txt map and refresh IDs.
    let mut reconciled_fresh: Vec<BenchNodeResult> = Vec::with_capacity(results.len());
    for mut r in results {
        if r.config_sig.is_empty() {
            reconciled_fresh.push(r);
        } else if let Some(&current_id) = fresh_active_id_by_sig.get(&r.config_sig) {
            r.id = current_id;
            reconciled_fresh.push(r);
        }
    }

    let merged_results = if is_scoped {
        let mut seen_sigs: std::collections::HashSet<String> = reconciled_fresh
            .iter()
            .filter(|r| !r.config_sig.is_empty())
            .map(|r| r.config_sig.clone())
            .collect();
        let mut combined = reconciled_fresh;
        if let Ok(prev_raw) = fs::read_to_string(&out_path) {
            if let Ok(prev_report) = serde_json::from_str::<BenchmarkReport>(&prev_raw) {
                let prev_report_ts = prev_report.benchmarked_at_utc.clone();
                for mut prev in prev_report.all_results {
                    if prev.config_sig.is_empty() {
                        continue;
                    }
                    if let Some(&current_id) = fresh_active_id_by_sig.get(&prev.config_sig) {
                        if seen_sigs.insert(prev.config_sig.clone()) {
                            prev.id = current_id;
                            // SEC-15: Preserve the untouched node's original measurement timestamp
                            // so a scoped benchmark on other nodes never stamps stale results as fresh.
                            if prev.tested_at_utc.is_none() && !prev_report_ts.is_empty() {
                                prev.tested_at_utc = Some(prev_report_ts.clone());
                            }
                            combined.push(prev);
                        }
                    }
                }
            }
        }
        combined
    } else {
        reconciled_fresh
    };

    let ranked = rank_benchmark_results(&merged_results, top_limit);

    let mut all_sorted = merged_results;
    all_sorted.sort_by(|a, b| b.general_score.total_cmp(&a.general_score));

    let duration_sec = round1(started.elapsed().as_secs_f64());
    let candidates_tested = loaded.candidates.len();
    let tested_count = all_sorted.len();
    let alive_count = ranked.alive_nodes.len();
    let dead_count = tested_count.saturating_sub(alive_count);

    let report = BenchmarkReport {
        benchmarked_at_utc: run_tested_at_utc,
        mode: opts.mode,
        duration_sec,
        physical_interface: run_out.physical_interface,
        bypass_check: run_out.bypass_check,
        direct_dns: routing_config.direct_dns_server.clone(),
        source: BenchmarkSource {
            kind: loaded.source_kind,
            label: loaded.source_label,
        },
        total_read: loaded.total_read,
        skipped_unsupported: loaded.skipped_unsupported,
        skipped_breakdown: loaded.skipped_breakdown,
        candidates_tested,
        tested_count,
        alive_count,
        dead_count,
        failure_summary,
        discord_fallback: ranked.discord_fallback,
        discord_fallback_reason: ranked.discord_fallback_reason,
        top_discord_nodes: ranked.top_discord_nodes,
        top_general_vless_nodes: ranked.top_general_vless_nodes,
        top_general_all_nodes: ranked.top_general_all_nodes,
        alive_nodes: ranked.alive_nodes,
        all_results: all_sorted,
    };

    crate::paths::atomic_write(
        &out_path,
        format!("{}\n", serde_json::to_string_pretty(&report)?).as_bytes(),
    )?;
    drop(_publish_guard);
    Ok(report)
}

/// Real isolated `sing-box` runner performing Stage 1 HTTPS probes, Stage 2a UDP STUN 1200B, and Stage 2b sequential DL.
#[derive(Debug, Default)]
pub struct SingBoxBenchRunner;

pub fn run_benchmark(opts: &BenchmarkOptions) -> Result<BenchmarkReport> {
    run_benchmark_with_runner(opts, &SingBoxBenchRunner)
}

/// Dedicated subdirectory under `std::env::temp_dir()` for ephemeral `sing-box` benchmark
/// and quick-ping configs (`<temp_dir>/throne-sdr-tmp`).
pub fn benchmark_temp_config_dir() -> PathBuf {
    std::env::temp_dir().join("throne-sdr-tmp")
}

fn ensure_benchmark_temp_config_dir() -> Result<PathBuf> {
    let dir = benchmark_temp_config_dir();
    if let Ok(meta) = fs::symlink_metadata(&dir) {
        if is_symlink_or_reparse_point_metadata(&meta) || !meta.is_dir() {
            return Err(CoreError::Benchmark(format!(
                "Temporary config directory \"{}\" is a symlink/reparse point or not a directory.",
                dir.display()
            )));
        }
    } else {
        ensure_dir(&dir)?;
    }
    Ok(dir)
}

/// Remove orphaned temporary benchmark/quick-ping config files matching the exact pattern
/// `<prefix>-<pid>-<24 lowercase hex chars>.json` (where `<prefix>` is `throne-sdr-qping` or
/// `throne-sdr-bench`) left behind by dead processes in `dir`.
/// Never follows symlinks or reparse points and never removes files belonging to alive PIDs
/// or files whose suffix does not match the exact 24 lowercase hex character token.
pub fn cleanup_orphaned_temp_configs_in(dir: &Path) -> usize {
    if let Ok(dir_meta) = fs::symlink_metadata(dir) {
        if is_symlink_or_reparse_point_metadata(&dir_meta) || !dir_meta.is_dir() {
            return 0;
        }
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let my_pid = std::process::id();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let rest = name_str
            .strip_prefix("throne-sdr-qping-")
            .or_else(|| name_str.strip_prefix("throne-sdr-bench-"));
        let Some(rest) = rest else {
            continue;
        };
        let Some(without_ext) = rest.strip_suffix(".json") else {
            continue;
        };
        let Some((pid_str, rand_hex)) = without_ext.split_once('-') else {
            continue;
        };
        if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if rand_hex.len() != 24
            || !rand_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            continue;
        }
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == my_pid || crate::state::is_pid_alive(pid) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse_point_metadata(&meta) || !meta.is_file() {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

struct ChildCleanupGuard {
    child: Arc<Mutex<Option<JobBoundChild>>>,
    stdout_drain: Option<thread::JoinHandle<()>>,
    stderr: Option<thread::JoinHandle<String>>,
    cancel_watcher_done: Arc<AtomicBool>,
    cancel_watcher: Option<thread::JoinHandle<()>>,
    cfg_path: PathBuf,
}

impl Drop for ChildCleanupGuard {
    fn drop(&mut self) {
        self.cancel_watcher_done.store(true, Ordering::Release);
        if let Some(watcher) = self.cancel_watcher.take() {
            let _ = watcher.join();
        }
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                child.kill_and_reap();
            }
        }
        if let Some(stdout_drain) = self.stdout_drain.take() {
            let _ = stdout_drain.join();
        }
        self.finish_stderr();
        let _ = fs::remove_file(&self.cfg_path);
    }
}

fn allocate_free_port() -> Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

fn random_hex(bytes_len: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes_len];
    getrandom::getrandom(&mut buf)
        .map_err(|e| CoreError::Benchmark(format!("Random source unavailable: {e}")))?;
    Ok(hex::encode(buf))
}

const STDERR_LIMIT: usize = 8192;

fn drain_stderr(mut pipe: impl Read) -> String {
    // Drain for the entire session so a full pipe cannot stall the child.
    let mut tail = Vec::with_capacity(STDERR_LIMIT);
    let mut buf = [0; 4096];
    let mut clipped = false;
    loop {
        let n = match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let discard = (tail.len() + n).saturating_sub(STDERR_LIMIT);
        if discard > 0 {
            clipped = true;
            tail.drain(..discard);
        }
        tail.extend_from_slice(&buf[..n]);
    }
    // Never print a truncated credential at the beginning of a partial line.
    let start = if clipped {
        tail.iter()
            .position(|&b| b == b'\n')
            .map_or(tail.len(), |n| n + 1)
    } else {
        0
    };
    // A parser may echo a credential assignment from an invalid config.
    static SECRET: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?i)\b(?:password|passwd|token|private[_-]?key|secret)["']?\s*[:=]"#)
            .unwrap()
    });
    String::from_utf8_lossy(&tail[start..])
        .lines()
        .map(|line| {
            let safe = SECRET.find(line).map_or(line, |m| &line[..m.start()]);
            crate::status_html::redact_public_text(safe)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

impl ChildCleanupGuard {
    fn new(cfg_path: PathBuf) -> Self {
        Self {
            child: Arc::new(Mutex::new(None)),
            stdout_drain: None,
            stderr: None,
            cancel_watcher_done: Arc::new(AtomicBool::new(false)),
            cancel_watcher: None,
            cfg_path,
        }
    }

    fn spawn(&mut self, cmd: &mut Command, cancel: Option<Arc<AtomicBool>>) -> Result<()> {
        check_cancelled(cancel.as_ref())?;
        // SEC-14: Spawn suspended inside a KILL_ON_JOB_CLOSE Windows Job Object before resuming,
        // so neither sing-box nor any grandchild can outlive this guard or a crashed parent.
        let (mut job_child, stdout_pipe, stderr_pipe) =
            JobBoundChild::spawn_suspended_in_job(cmd, "sing-box")?;

        if let Some(mut out_pipe) = stdout_pipe {
            self.stdout_drain = Some(
                thread::Builder::new()
                    .name("benchmark-stdout".into())
                    .spawn(move || {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = out_pipe.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                        }
                    })?,
            );
        }
        let err_pipe =
            stderr_pipe.ok_or_else(|| CoreError::Process("Missing child stderr pipe".into()))?;
        self.stderr = Some(
            thread::Builder::new()
                .name("benchmark-stderr".into())
                .spawn(move || drain_stderr(err_pipe))?,
        );

        job_child.resume("sing-box")?;
        *self.child.lock().expect("lock benchmark child") = Some(job_child);

        if let Some(cancel_flag) = cancel {
            let child_arc = Arc::clone(&self.child);
            let done_arc = Arc::clone(&self.cancel_watcher_done);
            self.cancel_watcher = Some(
                thread::Builder::new()
                    .name("benchmark-cancel".into())
                    .spawn(move || {
                        while !done_arc.load(Ordering::Acquire) {
                            if cancel_flag.load(Ordering::Acquire) {
                                if let Ok(mut guard) = child_arc.lock() {
                                    if let Some(ch) = guard.as_mut() {
                                        ch.kill_and_reap();
                                    }
                                }
                                break;
                            }
                            thread::sleep(Duration::from_millis(25));
                        }
                    })?,
            );
        }
        Ok(())
    }

    fn finish_stderr(&mut self) -> String {
        self.stderr
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or_default()
    }

    fn check_running(&mut self) -> Result<()> {
        let exited = {
            let mut guard = self.child.lock().expect("lock benchmark child");
            let child = guard.as_mut().expect("benchmark child started");
            child.try_wait()?
        };
        if let Some(status) = exited {
            let detail = self.finish_stderr();
            return Err(CoreError::Benchmark(format!(
                "Isolated sing-box exited during startup ({status}). {detail}"
            )));
        }
        Ok(())
    }

    fn wait_port_open(
        &mut self,
        port: u16,
        timeout: Duration,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            check_cancelled(cancel)?;
            self.check_running()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(CoreError::Benchmark(format!(
                    "Isolated sing-box failed to open SOCKS5 port within {timeout:?}."
                )));
            }
            if TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], port)),
                remaining.min(Duration::from_millis(100)),
            )
            .is_ok()
            {
                check_cancelled(cancel)?;
                return self.check_running();
            }
            thread::sleep(
                Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }
}

#[test]
fn stderr_is_bounded_and_redacts_complete_lines() {
    let output = format!(
        "{}\ninvalid option at 192.0.2.3\n",
        "a".repeat(STDERR_LIMIT * 8)
    );
    let detail = drain_stderr(output.as_bytes());
    assert_eq!(detail, "invalid option at [address hidden]");
    assert_eq!(
        drain_stderr(b"bad value: password=fixture".as_slice()),
        "bad value:"
    );
}

#[cfg(all(test, windows))]
#[test]
fn failed_child_reports_stderr_without_waiting_for_port_timeout() {
    let dir = crate::paths::ScratchDir::new(&std::env::temp_dir()).unwrap();
    let cfg_path = dir.0.join("fixture.json");
    fs::write(&cfg_path, "{}").unwrap();
    let mut guard = ChildCleanupGuard::new(cfg_path.clone());
    let mut fake = Command::new("cmd.exe");
    fake.args(["/D", "/C", "echo invalid outbound field 1>&2 & exit /b 19"]);
    let port = allocate_free_port().unwrap();
    let start = Instant::now();
    guard.spawn(&mut fake, None).unwrap();
    let error = guard
        .wait_port_open(port, Duration::from_secs(10), None)
        .unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(error.to_string().contains("invalid outbound field"));
    assert!(error.to_string().contains("19"));
    drop(guard);
    assert!(!cfg_path.exists());
}

#[cfg(all(test, windows))]
#[test]
fn wait_port_open_aborts_and_kills_child_promptly_on_cancel() {
    let dir = crate::paths::ScratchDir::new(&std::env::temp_dir()).unwrap();
    let cfg_path = dir.0.join("cancel-fixture.json");
    fs::write(&cfg_path, "{}").unwrap();
    let mut guard = ChildCleanupGuard::new(cfg_path.clone());
    // Spawn ping.exe directly (no cmd.exe wrapper) so killing the child immediately
    // releases its stderr pipe handle without an orphaned grandchild holding it open.
    let mut sleeper = Command::new("ping.exe");
    sleeper.args(["-n", "30", "127.0.0.1"]);
    let port = allocate_free_port().unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let trigger_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        cancel_trigger.store(true, Ordering::Release);
    });

    let start = Instant::now();
    guard.spawn(&mut sleeper, Some(Arc::clone(&cancel))).unwrap();
    let err = guard
        .wait_port_open(port, Duration::from_secs(10), Some(&cancel))
        .unwrap_err();
    trigger_handle.join().unwrap();

    drop(guard);
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "cancellation and child cleanup should abort promptly, took {:?}",
        start.elapsed()
    );
    assert!(
        err.to_string().to_ascii_lowercase().contains("cancel"),
        "expected cancellation error, got: {err}"
    );
    assert!(!cfg_path.exists());
}

fn socks5_handshake(
    socks_port: u16,
    cmd: u8,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    auth: Option<(&str, &str)>,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    let mut stream = TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], socks_port)),
        timeout,
    )?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    if let Some((user, pass)) = auth {
        stream.write_all(&[0x05, 0x01, 0x02])?;
        let mut greet = [0u8; 2];
        stream.read_exact(&mut greet)?;
        if greet != [0x05, 0x02] {
            return Err(std::io::Error::other("socks5 userpass rejected"));
        }
        let u = user.as_bytes();
        let p = pass.as_bytes();
        let mut req = Vec::with_capacity(3 + u.len() + p.len());
        req.push(0x01);
        req.push(u.len() as u8);
        req.extend_from_slice(u);
        req.push(p.len() as u8);
        req.extend_from_slice(p);
        stream.write_all(&req)?;
        let mut auth_rep = [0u8; 2];
        stream.read_exact(&mut auth_rep)?;
        if auth_rep[1] != 0x00 {
            return Err(std::io::Error::other("socks5 auth failed"));
        }
    } else {
        stream.write_all(&[0x05, 0x01, 0x00])?;
        let mut greet = [0u8; 2];
        stream.read_exact(&mut greet)?;
        if greet != [0x05, 0x00] {
            return Err(std::io::Error::other("socks5 no-auth rejected"));
        }
    }

    let mut req = vec![0x05, cmd, 0x00];
    if let Ok(ip4) = target_host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip4.octets());
    } else {
        let host_bytes = target_host.as_bytes();
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req)?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(std::io::Error::other(format!(
            "socks5 reply error code {}",
            hdr[1]
        )));
    }

    let bind_ip: IpAddr = match hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip)?;
            let v4 = Ipv4Addr::from(ip);
            if v4.is_unspecified() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V4(v4)
            }
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut skip = vec![0u8; len[0] as usize];
            stream.read_exact(&mut skip)?;
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        }
        0x04 => {
            let mut skip = [0u8; 16];
            stream.read_exact(&mut skip)?;
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        }
        _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf)?;
    let bind_port = u16::from_be_bytes(port_buf);

    Ok((stream, SocketAddr::new(bind_ip, bind_port)))
}

#[allow(deprecated)]
fn tls_client_config() -> Arc<ClientConfig> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("valid default TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    )
}

struct HttpsProbeResponse {
    ttfb_ms: f64,
    total_ms: f64,
    body_bytes: usize,
    body_text: String,
}

fn https_get_over_socks(
    tls_cfg: &Arc<ClientConfig>,
    socks_port: u16,
    host: &str,
    req_path: &str,
    timeout: Duration,
    read_body: bool,
    capture_text: bool,
    auth: (&str, &str),
) -> std::io::Result<HttpsProbeResponse> {
    let t0 = Instant::now();
    let (tcp, _) = socks5_handshake(socks_port, 0x01, host, 443, timeout, Some(auth))?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| std::io::Error::other(format!("invalid tls server name: {e}")))?;
    let conn = ClientConnection::new(Arc::clone(tls_cfg), server_name)
        .map_err(|e| std::io::Error::other(format!("tls init failed: {e}")))?;
    let mut tls = StreamOwned::new(conn, tcp);

    let req = format!(
        "GET {req_path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: throne-sdr-toolkit/2.0\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())?;
    tls.flush()?;

    let mut ttfb_ms: Option<f64> = None;
    let mut head_buf: Vec<u8> = Vec::new();
    let mut body_buf: Vec<u8> = Vec::new();
    let mut headers_done = false;
    let mut body_bytes = 0usize;
    let mut chunk = [0u8; 16384];

    loop {
        if t0.elapsed() > timeout {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "https timeout",
            ));
        }
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if ttfb_ms.is_none() {
                    ttfb_ms = Some(t0.elapsed().as_secs_f64() * 1000.0);
                }
                let data = &chunk[..n];
                if !headers_done {
                    head_buf.extend_from_slice(data);
                    if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let status = head_buf[..pos].split(|b| *b == b' ').nth(1);
                        if !matches!(status, Some([b'2', b'0'..=b'9', b'0'..=b'9'])) {
                            return Err(std::io::Error::other("HTTP probe returned a non-success status"));
                        }
                        headers_done = true;
                        let tail = &head_buf[pos + 4..];
                        body_bytes += tail.len();
                        if capture_text {
                            body_buf.extend_from_slice(tail);
                        }
                        if !read_body && !capture_text {
                            break;
                        }
                    }
                } else {
                    body_bytes += n;
                    if capture_text {
                        body_buf.extend_from_slice(data);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && headers_done => break,
            Err(e) => return Err(e),
        }
    }

    if !headers_done {
        return Err(std::io::Error::other("incomplete http response"));
    }

    let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let body_text = if capture_text {
        String::from_utf8_lossy(&body_buf).into_owned()
    } else {
        String::new()
    };

    Ok(HttpsProbeResponse {
        ttfb_ms: ttfb_ms.unwrap_or(total_ms),
        total_ms,
        body_bytes,
        body_text,
    })
}

fn build_stun_binding_packet(tx_id: &[u8; 12], target_size: usize) -> Vec<u8> {
    let pad_payload_len = target_size.saturating_sub(24);
    let aligned_len = pad_payload_len - (pad_payload_len % 4);
    let attr_len = if aligned_len > 0 { 4 + aligned_len } else { 0 };
    let mut buf = vec![0u8; 20 + attr_len];
    buf[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    buf[2..4].copy_from_slice(&(attr_len as u16).to_be_bytes());
    buf[4..8].copy_from_slice(&0x2112a442u32.to_be_bytes());
    buf[8..20].copy_from_slice(tx_id);
    if aligned_len > 0 {
        buf[20..22].copy_from_slice(&0x8022u16.to_be_bytes());
        buf[22..24].copy_from_slice(&(aligned_len as u16).to_be_bytes());
        buf[24..24 + aligned_len].fill(0x61);
    }
    buf
}

fn wrap_socks5_udp(target_host: &str, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00, 0x00];
    if let Ok(ip4) = target_host.parse::<Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip4.octets());
    } else {
        let host_bytes = target_host.as_bytes();
        out.push(0x03);
        out.push(host_bytes.len() as u8);
        out.extend_from_slice(host_bytes);
    }
    out.extend_from_slice(&target_port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn unwrap_socks5_udp_header_len(msg: &[u8]) -> Option<usize> {
    if msg.len() < 10 {
        return None;
    }
    match msg[3] {
        0x01 => Some(10),
        0x03 => {
            let len = msg[4] as usize;
            (msg.len() >= 7 + len).then_some(7 + len)
        }
        0x04 => (msg.len() >= 22).then_some(22),
        _ => None,
    }
}

fn udp_stun_test_over_socks(
    socks_port: u16,
    count: usize,
    interval_ms: u64,
    packet_size: usize,
    auth: (&str, &str),
    cancel: Option<&Arc<AtomicBool>>,
) -> UdpStats {
    if is_cancelled(cancel) {
        return UdpStats {
            sent: count,
            loss_pct: 100.0,
            error: Some("cancelled".into()),
            ..Default::default()
        };
    }
    let (_ctrl, relay_addr) = match socks5_handshake(
        socks_port,
        0x03,
        "0.0.0.0",
        0,
        Duration::from_millis(3500),
        Some(auth),
    ) {
        Ok(pair) => pair,
        Err(e) => {
            return UdpStats {
                ok: 0,
                sent: count,
                loss_pct: 100.0,
                avg_ms: None,
                p95_ms: None,
                jitter_ms: None,
                error: Some(e.to_string()),
            };
        }
    };

    let Ok(udp) = UdpSocket::bind(("127.0.0.1", 0)) else {
        return UdpStats {
            ok: 0,
            sent: count,
            loss_pct: 100.0,
            avg_ms: None,
            p95_ms: None,
            jitter_ms: None,
            error: Some("failed to bind local UDP socket".to_string()),
        };
    };
    if udp.set_nonblocking(true).is_err() || !relay_addr.ip().is_loopback() {
        return UdpStats { sent: count, loss_pct: 100.0,
            error: Some("Invalid local UDP relay".into()), ..Default::default() };
    }

    let mut pending: HashMap<[u8; 12], Instant> = HashMap::new();
    let mut rtts: Vec<f64> = Vec::new();
    let mut recv_buf = [0u8; 2048];

    let drain_recv = |udp: &UdpSocket,
                      pending: &mut HashMap<[u8; 12], Instant>,
                      rtts: &mut Vec<f64>,
                      buf: &mut [u8]| {
        while let Ok((n, source)) = udp.recv_from(buf) {
            if source != relay_addr { continue; }
            let msg = &buf[..n];
            if let Some(hdr_len) = unwrap_socks5_udp_header_len(msg) {
                if msg.len() >= hdr_len + 20 {
                    let stun = &msg[hdr_len..];
                    if u16::from_be_bytes([stun[0], stun[1]]) == 0x0101 {
                        let mut key = [0u8; 12];
                        key.copy_from_slice(&stun[8..20]);
                        if let Some(sent_at) = pending.remove(&key) {
                            rtts.push(sent_at.elapsed().as_secs_f64() * 1000.0);
                        }
                    }
                }
            }
        }
    };

    for _ in 0..count {
        if is_cancelled(cancel) {
            return UdpStats {
                sent: count,
                loss_pct: 100.0,
                error: Some("cancelled".into()),
                ..Default::default()
            };
        }
        let mut tx_id = [0u8; 12];
        if getrandom::getrandom(&mut tx_id).is_err() {
            return UdpStats { sent: count, loss_pct: 100.0,
                error: Some("Random source unavailable".into()), ..Default::default() };
        }
        let pkt = build_stun_binding_packet(&tx_id, packet_size);
        let dgram = wrap_socks5_udp("stun.l.google.com", 19302, &pkt);
        pending.insert(tx_id, Instant::now());
        let _ = udp.send_to(&dgram, relay_addr);
        thread::sleep(Duration::from_millis(interval_ms));
        drain_recv(&udp, &mut pending, &mut rtts, &mut recv_buf);
    }

    let wait_until = Instant::now() + Duration::from_millis(600);
    while Instant::now() < wait_until && !pending.is_empty() && !is_cancelled(cancel) {
        drain_recv(&udp, &mut pending, &mut rtts, &mut recv_buf);
        thread::sleep(Duration::from_millis(15));
    }

    compute_udp_stats(&rtts, count)
}

impl BenchRunner for SingBoxBenchRunner {
    fn execute(
        &self,
        candidates: &[NodeCandidate],
        routing_config: &RoutingConfig,
        opts: &BenchmarkOptions,
        target_probes: usize,
        udp_count: usize,
        dl_bytes: usize,
        concurrency: usize,
        probe_timeout_ms: u64,
    ) -> Result<BenchRunnerOutput> {
        check_cancelled(opts.cancel.as_ref())?;
        let sb_exe = resolve_sing_box_exe(opts.sing_box_exe.as_deref())?.ok_or_else(|| {
            CoreError::Benchmark(
                "sing-box executable not found. Place sing-box.exe in ./runtime/sing-box, add it to PATH, or pass --sing-box / THRONE_SDR_SINGBOX.".to_string(),
            )
        })?;
        let tmp_dir = ensure_benchmark_temp_config_dir()?;
        let _ = cleanup_orphaned_temp_configs_in(&tmp_dir);

        let phys = detect_physical_interface(opts.interface_name.as_deref())?.ok_or_else(|| {
            CoreError::Benchmark(
                "Could not detect physical IPv4 Ethernet/Wi-Fi interface. Pass --interface <name> (or set THRONE_SDR_INTERFACE).".to_string(),
            )
        })?;

        let socks_port = allocate_free_port()?;
        let auth_pass = random_hex(16)?;
        let direct_user = "u-direct";

        let mut users = vec![json!({ "username": direct_user, "password": auth_pass })];
        let mut outbounds = vec![json!({
            "type": "direct",
            "tag": "direct",
            "bind_interface": phys.interface_name,
            "inet4_bind_address": phys.ipv4,
        })];
        let mut rules = vec![json!({ "auth_user": [direct_user], "outbound": "direct" })];

        let mut active: Vec<(NodeCandidate, String)> = Vec::new();
        for c in candidates {
            let out_tag = format!("out-{}", c.id);
            let Some(mut ob) = to_sing_box_outbound(&c.raw, &out_tag) else {
                continue;
            };
            if let Some(obj) = ob.as_object_mut() {
                obj.insert("bind_interface".to_string(), json!(phys.interface_name));
                obj.insert("inet4_bind_address".to_string(), json!(phys.ipv4));
            }
            let user = format!("n-{}", c.id);
            users.push(json!({ "username": user, "password": auth_pass }));
            outbounds.push(ob);
            rules.push(json!({ "auth_user": [user], "outbound": out_tag }));
            active.push((c.clone(), user));
        }

        if active.is_empty() {
            return Err(CoreError::Benchmark(
                "Could not build any valid sing-box outbounds from candidates.".to_string(),
            ));
        }

        let sb_config = json!({
            "log": { "level": "error" },
            "dns": {
                "servers": [build_benchmark_dns_server(routing_config, &phys)],
            },
            "inbounds": [
                {
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": socks_port,
                    "users": users,
                }
            ],
            "outbounds": outbounds,
            "route": {
                "rules": rules,
                "final": "direct",
                "default_domain_resolver": "dns-direct",
            }
        });

        let tmp_cfg = tmp_dir.join(format!(
            "throne-sdr-bench-{}-{}.json",
            std::process::id(),
            random_hex(12)?
        ));
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&tmp_cfg)?;
        let mut guard = ChildCleanupGuard::new(tmp_cfg);
        serde_json::to_writer(&mut file, &sb_config)?;
        drop(file);

        let mut cmd = Command::new(&sb_exe);
        cmd.args(["run", "-c"]).arg(&guard.cfg_path);
        guard.spawn(&mut cmd, opts.cancel.clone())?;
        guard.wait_port_open(socks_port, Duration::from_secs(10), opts.cancel.as_ref())?;
        check_cancelled(opts.cancel.as_ref())?;

        let tls_cfg = tls_client_config();
        let bypass_check = match https_get_over_socks(
            &tls_cfg,
            socks_port,
            "one.one.one.one",
            "/cdn-cgi/trace",
            Duration::from_millis(4500),
            false,
            true,
            (direct_user, &auth_pass),
        ) {
            Ok(dir) => {
                let (exit_country, colo) = parse_cloudflare_trace(&dir.body_text);
                BypassCheck {
                    ok: true,
                    ms: Some(dir.ttfb_ms.round() as u64),
                    exit_country,
                    colo,
                    error: None,
                }
            }
            Err(e) => BypassCheck {
                ok: false,
                ms: None,
                exit_country: String::new(),
                colo: String::new(),
                error: Some(e.to_string()),
            },
        };

        // Stage 1: concurrent HTTPS probes
        let queue = Arc::new(Mutex::new(active.clone()));
        let stage1: Arc<Mutex<HashMap<u32, RawNodeMeasurement>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let probe_timeout = Duration::from_millis(probe_timeout_ms);
        let inter_delay = Duration::from_millis(if opts.mode == BenchmarkMode::Hourly {
            40
        } else {
            80
        });

        let workers = concurrency.min(active.len()).max(1);
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let q = Arc::clone(&queue);
            let s1 = Arc::clone(&stage1);
            let tls = Arc::clone(&tls_cfg);
            let pass = auth_pass.clone();
            let cancel = opts.cancel.clone();
            handles.push(thread::spawn(move || loop {
                if is_cancelled(cancel.as_ref()) {
                    break;
                }
                let next = {
                    let mut guard = q.lock().expect("lock queue");
                    guard.pop()
                };
                let Some((cand, user)) = next else {
                    break;
                };
                let mut ttfbs = Vec::new();
                let mut exit_country = String::new();
                let mut colo = String::new();
                let mut last_err = String::new();

                for attempt in 0..target_probes {
                    if is_cancelled(cancel.as_ref()) {
                        break;
                    }
                    match https_get_over_socks(
                        &tls,
                        socks_port,
                        "one.one.one.one",
                        "/cdn-cgi/trace",
                        probe_timeout,
                        false,
                        attempt == 0,
                        (&user, &pass),
                    ) {
                        Ok(resp) => {
                            ttfbs.push(resp.ttfb_ms);
                            if attempt == 0 && !resp.body_text.is_empty() {
                                let (loc, col) = parse_cloudflare_trace(&resp.body_text);
                                exit_country = loc;
                                colo = col;
                            }
                        }
                        Err(e) => {
                            last_err = e.to_string();
                            if attempt == 0 && last_err.to_ascii_lowercase().contains("timeout") {
                                break;
                            }
                            if attempt == 0 && ttfbs.is_empty() {
                                break;
                            }
                        }
                    }
                    if attempt + 1 < target_probes && !is_cancelled(cancel.as_ref()) {
                        thread::sleep(inter_delay);
                    }
                }
                if is_cancelled(cancel.as_ref()) {
                    break;
                }

                let https_avg_ms = if ttfbs.is_empty() {
                    None
                } else {
                    Some(round1(ttfbs.iter().sum::<f64>() / ttfbs.len() as f64))
                };
                let https_max_ms = ttfbs
                    .iter()
                    .copied()
                    .reduce(f64::max)
                    .map(round1);

                let m = RawNodeMeasurement {
                    https_ok: ttfbs.len(),
                    https_avg_ms,
                    https_max_ms,
                    exit_country,
                    colo,
                    udp: UdpStats::default(),
                    dl_mbps: None,
                    dl_sec: None,
                    error: if ttfbs.is_empty() && !last_err.is_empty() {
                        Some(last_err)
                    } else {
                        None
                    },
                };
                s1.lock().expect("lock stage1").insert(cand.id, m);
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        check_cancelled(opts.cancel.as_ref())?;

        let mut measurements = Arc::try_unwrap(stage1)
            .expect("stage1 arc")
            .into_inner()
            .expect("stage1 mutex");

        let mut reachable: Vec<(NodeCandidate, String)> = active
            .into_iter()
            .filter(|(c, _)| measurements.get(&c.id).map(|m| m.https_ok).unwrap_or(0) >= 2)
            .collect();
        reachable.sort_by(|(a, _), (b, _)| {
            let ta = measurements
                .get(&a.id)
                .and_then(|m| m.https_avg_ms)
                .unwrap_or(9999.0);
            let tb = measurements
                .get(&b.id)
                .and_then(|m| m.https_avg_ms)
                .unwrap_or(9999.0);
            ta.total_cmp(&tb)
        });

        // Stage 2a: concurrent UDP STUN 1200B probes
        if !reachable.is_empty() {
            let udp_queue = Arc::new(Mutex::new(reachable.clone()));
            let udp_results: Arc<Mutex<HashMap<u32, UdpStats>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let udp_workers = reachable.len().min(8);
            let mut u_handles = Vec::with_capacity(udp_workers);
            for _ in 0..udp_workers {
                let q = Arc::clone(&udp_queue);
                let out = Arc::clone(&udp_results);
                let pass = auth_pass.clone();
                let cancel = opts.cancel.clone();
                u_handles.push(thread::spawn(move || loop {
                    if is_cancelled(cancel.as_ref()) {
                        break;
                    }
                    let next = {
                        let mut guard = q.lock().expect("lock udp queue");
                        guard.pop()
                    };
                    let Some((cand, user)) = next else {
                        break;
                    };
                    let stats = udp_stun_test_over_socks(
                        socks_port,
                        udp_count,
                        55,
                        1200,
                        (&user, &pass),
                        cancel.as_ref(),
                    );
                    if is_cancelled(cancel.as_ref()) {
                        break;
                    }
                    out.lock().expect("lock udp results").insert(cand.id, stats);
                }));
            }
            for h in u_handles {
                let _ = h.join();
            }
            check_cancelled(opts.cancel.as_ref())?;
            for (id, udp) in Arc::try_unwrap(udp_results)
                .expect("udp arc")
                .into_inner()
                .expect("udp mutex")
            {
                if let Some(m) = measurements.get_mut(&id) {
                    m.udp = udp;
                }
            }
        }

        // Stage 2b: sequential DL speed test to avoid bandwidth contention
        let dl_path = format!("/__down?bytes={dl_bytes}");
        for (cand, user) in &reachable {
            check_cancelled(opts.cancel.as_ref())?;
            let (dl_mbps, dl_sec) = match https_get_over_socks(
                &tls_cfg,
                socks_port,
                "speed.cloudflare.com",
                &dl_path,
                Duration::from_secs(9),
                true,
                false,
                (user, &auth_pass),
            ) {
                Ok(resp) if resp.total_ms > 0.0 => {
                    let sec = round2(resp.total_ms / 1000.0);
                    let mbps = round1(((resp.body_bytes as f64) * 8.0 / (resp.total_ms / 1000.0)) / 1e6);
                    (Some(mbps), Some(sec))
                }
                _ => (Some(0.0), None),
            };
            check_cancelled(opts.cancel.as_ref())?;
            if let Some(m) = measurements.get_mut(&cand.id) {
                m.dl_mbps = dl_mbps;
                m.dl_sec = dl_sec;
            }
        }

        Ok(BenchRunnerOutput {
            physical_interface: phys,
            bypass_check,
            measurements,
        })
    }
}

/// Per-node result from a fast URL-test (`generate_204`) real-delay ping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickPingResult {
    pub id: u32,
    pub config_sig: String,
    pub alive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregated report returned by [`quick_ping_nodes`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickPingReport {
    pub pinged_at_utc: String,
    pub duration_sec: f64,
    pub tested_count: usize,
    pub alive_count: usize,
    pub dead_count: usize,
    pub results: Vec<QuickPingResult>,
}

/// Options for [`quick_ping_nodes`].
#[derive(Clone)]
pub struct QuickPingOptions {
    pub sing_box_exe: Option<PathBuf>,
    pub interface_name: Option<String>,
    pub routing: RoutingConfig,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for QuickPingOptions {
    fn default() -> Self {
        Self {
            sing_box_exe: None,
            interface_name: None,
            routing: RoutingConfig::default(),
            timeout_ms: 3500,
            concurrency: 24,
            cancel: None,
        }
    }
}

impl fmt::Debug for QuickPingOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuickPingOptions")
            .field("sing_box_exe", &self.sing_box_exe)
            .field("interface_name", &self.interface_name)
            .field("timeout_ms", &self.timeout_ms)
            .field("concurrency", &self.concurrency)
            .field("cancel", &self.cancel.as_ref().map(|_| "<cancel>"))
            .finish()
    }
}

/// Injectable execution strategy for fast URL-test real-delay pings (real `sing-box` or offline mock).
pub trait QuickPingRunner: Send + Sync {
    fn ping(
        &self,
        candidates: &[NodeCandidate],
        opts: &QuickPingOptions,
    ) -> Result<Vec<QuickPingResult>>;
}

/// Real isolated `sing-box` fast URL-test (`https://www.gstatic.com/generate_204`) runner.
/// Performs a single lightweight HTTPS probe per node with short timeout (no file downloads, no UDP stress).
#[derive(Debug, Default, Clone, Copy)]
pub struct SingBoxQuickPingRunner;

impl QuickPingRunner for SingBoxQuickPingRunner {
    fn ping(
        &self,
        candidates: &[NodeCandidate],
        opts: &QuickPingOptions,
    ) -> Result<Vec<QuickPingResult>> {
        check_cancelled(opts.cancel.as_ref())?;
        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        let sb_exe = resolve_sing_box_exe(opts.sing_box_exe.as_deref())?.ok_or_else(|| {
            CoreError::Benchmark(
                "sing-box executable not found. Place sing-box.exe in ./runtime/sing-box, add it to PATH, or configure it in Settings.".to_string(),
            )
        })?;
        let tmp_dir = ensure_benchmark_temp_config_dir()?;
        let _ = cleanup_orphaned_temp_configs_in(&tmp_dir);

        let phys = detect_physical_interface(opts.interface_name.as_deref())?.ok_or_else(|| {
            CoreError::Benchmark(
                "Could not detect physical IPv4 Ethernet/Wi-Fi interface for quick ping.".to_string(),
            )
        })?;

        let socks_port = allocate_free_port()?;
        let auth_pass = random_hex(16)?;

        let mut users = Vec::with_capacity(candidates.len());
        let mut outbounds = vec![json!({
            "type": "direct",
            "tag": "direct",
            "bind_interface": phys.interface_name,
            "inet4_bind_address": phys.ipv4,
        })];
        let mut rules = Vec::with_capacity(candidates.len());

        let mut active: Vec<(usize, NodeCandidate, String)> = Vec::new();
        for (idx, c) in candidates.iter().enumerate() {
            let out_tag = format!("qp-out-{}", c.id);
            let Some(mut ob) = to_sing_box_outbound(&c.raw, &out_tag) else {
                continue;
            };
            if let Some(obj) = ob.as_object_mut() {
                obj.insert("bind_interface".to_string(), json!(phys.interface_name));
                obj.insert("inet4_bind_address".to_string(), json!(phys.ipv4));
            }
            let user = format!("qp-{}", c.id);
            users.push(json!({ "username": user, "password": auth_pass }));
            outbounds.push(ob);
            rules.push(json!({ "auth_user": [user], "outbound": out_tag }));
            active.push((idx, c.clone(), user));
        }

        if active.is_empty() {
            return Err(CoreError::Benchmark(
                "Could not build any valid sing-box outbounds for quick ping.".to_string(),
            ));
        }

        let sb_config = json!({
            "log": { "level": "error" },
            "dns": {
                "servers": [build_benchmark_dns_server(&opts.routing, &phys)],
            },
            "inbounds": [
                {
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": socks_port,
                    "users": users,
                }
            ],
            "outbounds": outbounds,
            "route": {
                "rules": rules,
                "final": "direct",
                "default_domain_resolver": "dns-direct",
            }
        });

        let tmp_cfg = tmp_dir.join(format!(
            "throne-sdr-qping-{}-{}.json",
            std::process::id(),
            random_hex(12)?
        ));
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&tmp_cfg)?;
        let mut guard = ChildCleanupGuard::new(tmp_cfg);
        serde_json::to_writer(&mut file, &sb_config)?;
        drop(file);

        let mut cmd = Command::new(&sb_exe);
        cmd.args(["run", "-c"]).arg(&guard.cfg_path);
        guard.spawn(&mut cmd, opts.cancel.clone())?;
        guard.wait_port_open(socks_port, Duration::from_secs(10), opts.cancel.as_ref())?;
        check_cancelled(opts.cancel.as_ref())?;

        let tls_cfg = tls_client_config();
        let timeout = Duration::from_millis(opts.timeout_ms.clamp(500, 10_000));
        let workers = opts.concurrency.clamp(1, 64).min(active.len()).max(1);

        let queue = Arc::new(Mutex::new(active));
        let results_map: Arc<Mutex<HashMap<usize, QuickPingResult>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let q = Arc::clone(&queue);
            let out = Arc::clone(&results_map);
            let tls = Arc::clone(&tls_cfg);
            let pass = auth_pass.clone();
            let cancel = opts.cancel.clone();
            handles.push(thread::spawn(move || loop {
                if is_cancelled(cancel.as_ref()) {
                    break;
                }
                let next = {
                    let mut g = q.lock().expect("lock quick ping queue");
                    g.pop()
                };
                let Some((idx, cand, user)) = next else {
                    break;
                };
                let item = match https_get_over_socks(
                    &tls,
                    socks_port,
                    "www.gstatic.com",
                    "/generate_204",
                    timeout,
                    false,
                    false,
                    (&user, &pass),
                ) {
                    Ok(resp) => QuickPingResult {
                        id: cand.id,
                        config_sig: cand.config_sig,
                        alive: true,
                        latency_ms: Some(round1(resp.ttfb_ms)),
                        error: None,
                    },
                    Err(e) => QuickPingResult {
                        id: cand.id,
                        config_sig: cand.config_sig,
                        alive: false,
                        latency_ms: None,
                        error: Some(crate::status_html::redact_public_text(&e.to_string())),
                    },
                };
                out.lock().expect("lock quick ping results").insert(idx, item);
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        check_cancelled(opts.cancel.as_ref())?;

        let mut map = Arc::try_unwrap(results_map)
            .expect("quick ping map arc")
            .into_inner()
            .expect("quick ping map mutex");

        let mut ordered = Vec::with_capacity(candidates.len());
        for (idx, c) in candidates.iter().enumerate() {
            if let Some(res) = map.remove(&idx) {
                ordered.push(res);
            } else {
                ordered.push(QuickPingResult {
                    id: c.id,
                    config_sig: c.config_sig.clone(),
                    alive: false,
                    latency_ms: None,
                    error: Some("unsupported outbound".to_string()),
                });
            }
        }
        Ok(ordered)
    }
}

/// Run a fast parallel URL-test (`generate_204`) real-delay ping over `candidates` using any [`QuickPingRunner`].
pub fn quick_ping_nodes_with_runner(
    candidates: &[NodeCandidate],
    opts: &QuickPingOptions,
    runner: &dyn QuickPingRunner,
) -> Result<QuickPingReport> {
    check_cancelled(opts.cancel.as_ref())?;
    if candidates.is_empty() {
        return Err(CoreError::NodeSource(
            "No proxy candidates available to ping.".to_string(),
        ));
    }
    if candidates.iter().all(crate::parser::is_placeholder_candidate) {
        return Err(CoreError::NodeSource(
            "Node list contains only example/placeholder entries. Replace them with real proxy URIs first.".to_string(),
        ));
    }
    let started = Instant::now();
    let results = runner.ping(candidates, opts)?;
    check_cancelled(opts.cancel.as_ref())?;
    let tested_count = results.len();
    let alive_count = results.iter().filter(|r| r.alive).count();
    let dead_count = tested_count.saturating_sub(alive_count);

    Ok(QuickPingReport {
        pinged_at_utc: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        duration_sec: round1(started.elapsed().as_secs_f64()),
        tested_count,
        alive_count,
        dead_count,
        results,
    })
}

/// Run a fast parallel URL-test (`generate_204`) real-delay ping over `candidates` using isolated `sing-box`.
pub fn quick_ping_nodes(
    candidates: &[NodeCandidate],
    opts: &QuickPingOptions,
) -> Result<QuickPingReport> {
    quick_ping_nodes_with_runner(candidates, opts, &SingBoxQuickPingRunner)
}
