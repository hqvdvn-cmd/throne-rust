use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::benchmark::{run_benchmark, BenchmarkMode, BenchmarkOptions, BenchmarkReport, BypassCheck};
use crate::cidr::{
    update_valve_sdr_rules, update_valve_sdr_rules_with_cancel, ValveSdrMeta, ValveSdrUpdateResult,
};
use crate::error::{CoreError, Result};
use crate::generator::{generate_all_configs, GenerateConfigsOptions, GeneratedConfigsSummary};
use crate::paths::{ensure_dir, find_throne_dir, resolve_out_dir};
use crate::scoring::round1;
use crate::state::{
    try_hourly_lock, append_bounded_log, diff_hourly_state, format_hourly_log_line,
    read_hourly_state, should_refresh_valve_sdr, write_hourly_state_atomic,
    write_last_run_summary, HourlyRunStatus, LogWriteMeta, NodeDiffItem, DEFAULT_MAX_LOG_BYTES,
    DEFAULT_MAX_LOG_ENTRIES, HOURLY_LAST_RUN_FILE, HOURLY_LOCK_FILE, HOURLY_LOG_FILE,
    HOURLY_STATE_FILE, VALVE_REFRESH_MS,
};
use crate::status_html::{redact_public_text, write_status_html_report, StatusHtmlInput};
use crate::throne_db::{install_throne_profiles, InstallThroneOptions, ThroneDbSummary};

#[derive(Clone)]
pub struct HourlyCheckOptions {
    pub input: Option<PathBuf>,
    pub nekobox_dir: Option<PathBuf>,
    pub group_name: Option<String>,
    pub config_path: Option<PathBuf>,
    pub out_dir: Option<PathBuf>,
    pub sing_box_exe: Option<PathBuf>,
    pub throne_dir: Option<PathBuf>,
    pub interface_name: Option<String>,
    pub direct_dns: Option<String>,
    pub include_regex: Vec<String>,
    pub exclude_regex: Vec<String>,
    pub top_limit: usize,
    pub all_nodes: bool,
    pub concurrency: Option<usize>,
    pub mode: BenchmarkMode,
    pub refresh_valve: bool,
    pub update_db: bool,
    pub verify_dump: bool,
    pub allowed_config_sigs: Option<Vec<String>>,
    pub cancel: Option<Arc<AtomicBool>>,
    pub nodes_lock: Option<Arc<Mutex<()>>>,
    pub active_nodes_path_resolver: Option<Arc<dyn Fn() -> Result<PathBuf> + Send + Sync>>,
}

impl fmt::Debug for HourlyCheckOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HourlyCheckOptions")
            .field("input", &self.input)
            .field("nekobox_dir", &self.nekobox_dir)
            .field("group_name", &self.group_name)
            .field("config_path", &self.config_path)
            .field("out_dir", &self.out_dir)
            .field("sing_box_exe", &self.sing_box_exe)
            .field("throne_dir", &self.throne_dir)
            .field("interface_name", &self.interface_name)
            .field("direct_dns", &self.direct_dns)
            .field("include_regex", &self.include_regex)
            .field("exclude_regex", &self.exclude_regex)
            .field("top_limit", &self.top_limit)
            .field("all_nodes", &self.all_nodes)
            .field("concurrency", &self.concurrency)
            .field("mode", &self.mode)
            .field("refresh_valve", &self.refresh_valve)
            .field("update_db", &self.update_db)
            .field("verify_dump", &self.verify_dump)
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

impl Default for HourlyCheckOptions {
    fn default() -> Self {
        Self {
            input: None,
            nekobox_dir: None,
            group_name: None,
            config_path: None,
            out_dir: None,
            sing_box_exe: None,
            throne_dir: None,
            interface_name: None,
            direct_dns: None,
            include_regex: Vec::new(),
            exclude_regex: Vec::new(),
            top_limit: 5,
            all_nodes: true,
            concurrency: None,
            mode: BenchmarkMode::Hourly,
            refresh_valve: true,
            update_db: true,
            verify_dump: true,
            allowed_config_sigs: None,
            cancel: None,
            nodes_lock: None,
            active_nodes_path_resolver: None,
        }
    }
}

fn check_hourly_cancelled(cancel: Option<&Arc<AtomicBool>>) -> Result<()> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Err(CoreError::Benchmark("Hourly check cancelled.".to_string()));
    }
    Ok(())
}

fn redact_bypass_check(mut check: BypassCheck) -> BypassCheck {
    check.exit_country = redact_public_text(&check.exit_country);
    check.colo = redact_public_text(&check.colo);
    check.error = check.error.as_deref().map(redact_public_text);
    check
}

fn redact_diff_items(mut items: Vec<NodeDiffItem>) -> Vec<NodeDiffItem> {
    for item in &mut items {
        item.name = redact_public_text(&item.name);
        item.exit_country = redact_public_text(&item.exit_country);
    }
    items
}

fn redact_warnings(warnings: Vec<String>) -> Vec<String> {
    warnings.into_iter().map(|w| redact_public_text(&w)).collect()
}

/// Complete structured result returned by `run_hourly_check` (for `throne-cli` and `throne-tray`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HourlyRunSummary {
    pub skipped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
    pub status: HourlyRunStatus,
    pub no_network: bool,
    pub configs_retained: bool,
    pub checked_at_utc: String,
    pub duration_sec: f64,
    pub has_previous_state: bool,
    pub valve_refreshed: bool,
    pub tested_count: usize,
    pub alive_count: usize,
    pub dead_count: usize,
    pub bypass_check: BypassCheck,
    pub revived_count: usize,
    pub fallen_count: usize,
    pub revived: Vec<NodeDiffItem>,
    pub fallen: Vec<NodeDiffItem>,
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_result: Option<GeneratedConfigsSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub throne_result: Option<ThroneDbSummary>,
    pub db_skip_reason: String,
    pub state_path: PathBuf,
    pub log_path: PathBuf,
    pub last_run_path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_meta: Option<LogWriteMeta>,
}

/// Injectable dependencies for deterministic offline testing of `run_hourly_check`.
pub trait HourlyDeps {
    fn refresh_valve(&self, out_dir: &Path, sing_box_exe: Option<&Path>) -> Result<ValveSdrUpdateResult>;
    fn refresh_valve_with_cancel(
        &self,
        out_dir: &Path,
        sing_box_exe: Option<&Path>,
        cancel: Option<&AtomicBool>,
    ) -> Result<ValveSdrUpdateResult> {
        let _ = cancel;
        self.refresh_valve(out_dir, sing_box_exe)
    }
    fn benchmark(&self, opts: &BenchmarkOptions) -> Result<BenchmarkReport>;
    fn generate_configs(&self, opts: &GenerateConfigsOptions) -> Result<GeneratedConfigsSummary>;
    fn find_throne(&self, explicit_dir: Option<&Path>) -> Option<PathBuf>;
    fn install_throne(&self, opts: &InstallThroneOptions) -> Result<ThroneDbSummary>;
}

#[derive(Debug, Default)]
pub struct LiveHourlyDeps;

impl HourlyDeps for LiveHourlyDeps {
    fn refresh_valve(&self, out_dir: &Path, sing_box_exe: Option<&Path>) -> Result<ValveSdrUpdateResult> {
        update_valve_sdr_rules(Some(out_dir), sing_box_exe, true)
    }

    fn refresh_valve_with_cancel(
        &self,
        out_dir: &Path,
        sing_box_exe: Option<&Path>,
        cancel: Option<&AtomicBool>,
    ) -> Result<ValveSdrUpdateResult> {
        update_valve_sdr_rules_with_cancel(Some(out_dir), sing_box_exe, true, cancel)
    }

    fn benchmark(&self, opts: &BenchmarkOptions) -> Result<BenchmarkReport> {
        run_benchmark(opts)
    }

    fn generate_configs(&self, opts: &GenerateConfigsOptions) -> Result<GeneratedConfigsSummary> {
        generate_all_configs(opts)
    }

    fn find_throne(&self, explicit_dir: Option<&Path>) -> Option<PathBuf> {
        find_throne_dir(explicit_dir)
    }

    fn install_throne(&self, opts: &InstallThroneOptions) -> Result<ThroneDbSummary> {
        install_throne_profiles(opts)
    }
}

fn try_refresh_status_html(
    out_dir: &Path,
    state: &crate::state::HourlyState,
    report: &BenchmarkReport,
    valve_meta: Option<&ValveSdrMeta>,
) -> Option<PathBuf> {
    let loaded_valve: Option<ValveSdrMeta> = if valve_meta.is_some() {
        valve_meta.cloned()
    } else {
        fs::read_to_string(out_dir.join("valve-sdr-meta.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    };
    let res = write_status_html_report(
        Some(out_dir),
        None,
        &StatusHtmlInput {
            state: Some(state),
            bench: Some(report),
            valve_meta: loaded_valve.as_ref(),
            scheduler: None,
            throne_process: None,
            active_profile_name: None,
            generated_at_utc: None,
        },
    )
    .ok()?;
    Some(res.html_path)
}

/// Run an hourly check with live OS/network dependencies.
pub fn run_hourly_check(opts: &HourlyCheckOptions) -> Result<HourlyRunSummary> {
    run_hourly_check_with_deps(opts, &LiveHourlyDeps)
}

/// Run an hourly check with injectable dependencies (for offline tests or custom tray orchestration).
pub fn run_hourly_check_with_deps(
    opts: &HourlyCheckOptions,
    deps: &dyn HourlyDeps,
) -> Result<HourlyRunSummary> {
    check_hourly_cancelled(opts.cancel.as_ref())?;
    let resolved_out = resolve_out_dir(opts.out_dir.as_deref());
    ensure_dir(&resolved_out)?;

    let lock_path = resolved_out.join(HOURLY_LOCK_FILE);
    let state_path = resolved_out.join(HOURLY_STATE_FILE);
    let log_path = resolved_out.join(HOURLY_LOG_FILE);
    let last_run_path = resolved_out.join(HOURLY_LAST_RUN_FILE);

    let (lock, guard) = try_hourly_lock(&lock_path)?;
    let Some(_lock_guard) = guard else {
        let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let owner_pid = (lock.owner_pid != 0).then_some(lock.owner_pid);
        let owner = owner_pid.map(|pid| format!(" (PID {pid})")).unwrap_or_default();
        let msg = format!("Skipped: another hourly check is already running{owner}.");
        // A contender must not race the owner writing its log and last-run summary.
        let log_meta = None;
        return Ok(HourlyRunSummary {
            skipped: true,
            reason: Some(msg),
            owner_pid,
            status: HourlyRunStatus::Ok,
            no_network: false,
            configs_retained: true,
            checked_at_utc: now_iso,
            duration_sec: 0.0,
            has_previous_state: state_path.exists(),
            valve_refreshed: false,
            tested_count: 0,
            alive_count: 0,
            dead_count: 0,
            bypass_check: BypassCheck::default(),
            revived_count: 0,
            fallen_count: 0,
            revived: Vec::new(),
            fallen: Vec::new(),
            warnings: Vec::new(),
            build_result: None,
            throne_result: None,
            db_skip_reason: "locked".to_string(),
            state_path: state_path.clone(),
            log_path: log_path.clone(),
            last_run_path: last_run_path.clone(),
            html_path: None,
            log_meta,
        });
    };

    let started = Instant::now();
    let mut warnings: Vec<String> = Vec::new();
    let mut transcript: Vec<String> = Vec::new();

    let run_result: Result<HourlyRunSummary> = (|| {
        check_hourly_cancelled(opts.cancel.as_ref())?;
        let mut valve_meta: Option<ValveSdrMeta> = None;
        if opts.refresh_valve && should_refresh_valve_sdr(&resolved_out, VALVE_REFRESH_MS) {
            transcript.push("Refreshing Valve SDR CIDRs (>24h old or missing)...".to_string());
            match deps.refresh_valve_with_cancel(
                &resolved_out,
                opts.sing_box_exe.as_deref(),
                opts.cancel.as_deref(),
            ) {
                Ok(v) => valve_meta = Some(v.meta),
                Err(e) => {
                    check_hourly_cancelled(opts.cancel.as_ref())?;
                    let w = redact_public_text(&format!(
                        "Valve SDR refresh failed (continuing with cached CIDRs): {e}"
                    ));
                    warnings.push(w.clone());
                    transcript.push(w);
                }
            }
        }
        check_hourly_cancelled(opts.cancel.as_ref())?;

        let bench_opts = BenchmarkOptions {
            input: opts.input.clone(),
            nekobox_dir: opts.nekobox_dir.clone(),
            group_name: opts.group_name.clone(),
            config_path: opts.config_path.clone(),
            out_dir: Some(resolved_out.clone()),
            sing_box_exe: opts.sing_box_exe.clone(),
            interface_name: opts.interface_name.clone(),
            direct_dns: opts.direct_dns.clone(),
            include_regex: opts.include_regex.clone(),
            exclude_regex: opts.exclude_regex.clone(),
            top_limit: opts.top_limit,
            mode: opts.mode,
            dl_bytes: None,
            concurrency: opts.concurrency,
            probe_timeout_ms: None,
            allowed_config_sigs: opts.allowed_config_sigs.clone(),
            cancel: opts.cancel.clone(),
            nodes_lock: opts.nodes_lock.clone(),
            active_nodes_path_resolver: opts.active_nodes_path_resolver.clone(),
        };
        let report = deps.benchmark(&bench_opts)?;
        check_hourly_cancelled(opts.cancel.as_ref())?;

        if report.discord_fallback {
            warnings.push(redact_public_text(
                report
                    .discord_fallback_reason
                    .as_deref()
                    .unwrap_or("Discord UDP pool unavailable; fell back to general pool."),
            ));
        }

        let prev_state = read_hourly_state(&resolved_out);
        let is_no_network = report.alive_count == 0 && !report.bypass_check.ok;
        let is_degraded = report.alive_count == 0 && report.bypass_check.ok;
        let run_status = if is_no_network {
            HourlyRunStatus::NoNetwork
        } else if is_degraded {
            HourlyRunStatus::Degraded
        } else {
            HourlyRunStatus::Ok
        };

        let diff = diff_hourly_state(prev_state.as_ref(), &report, run_status);

        if is_no_network {
            warnings.push(
                "NO-NETWORK detected (0 alive nodes and direct bypass failed). Retained working configs, Throne DB, and alive-node history.".to_string(),
            );
            write_hourly_state_atomic(&state_path, &diff.next_state)?;
            let html_path = try_refresh_status_html(
                &resolved_out,
                &diff.next_state,
                &report,
                valve_meta.as_ref(),
            );
            let total_dur = round1(started.elapsed().as_secs_f64());
            let log_line = format_hourly_log_line(
                &report.benchmarked_at_utc,
                total_dur,
                Some(&report),
                HourlyRunStatus::NoNetwork,
                &[],
                &[],
                None,
                "no-network",
                &warnings,
                None,
            );
            let log_meta = append_bounded_log(
                &log_path,
                &log_line,
                DEFAULT_MAX_LOG_ENTRIES,
                DEFAULT_MAX_LOG_BYTES,
            )?;
            transcript.push(log_line);
            write_last_run_summary(&last_run_path, &transcript.join("\n"));

            return Ok(HourlyRunSummary {
                skipped: false,
                reason: None,
                owner_pid: None,
                status: HourlyRunStatus::NoNetwork,
                no_network: true,
                configs_retained: true,
                checked_at_utc: report.benchmarked_at_utc,
                duration_sec: total_dur,
                has_previous_state: diff.has_previous,
                valve_refreshed: valve_meta.is_some(),
                tested_count: report.tested_count,
                alive_count: 0,
                dead_count: report.tested_count,
                bypass_check: redact_bypass_check(report.bypass_check),
                revived_count: 0,
                fallen_count: 0,
                revived: Vec::new(),
                fallen: Vec::new(),
                warnings: redact_warnings(warnings),
                build_result: None,
                throne_result: None,
                db_skip_reason: "no-network".to_string(),
                state_path: state_path.clone(),
                log_path: log_path.clone(),
                last_run_path: last_run_path.clone(),
                html_path,
                log_meta: Some(log_meta),
            });
        }

        if is_degraded {
            warnings.push(
                "DEGRADED: 0 proxy nodes alive while direct network is reachable. Saved monitoring state and retained previous working configs.".to_string(),
            );
            write_hourly_state_atomic(&state_path, &diff.next_state)?;
            let html_path = try_refresh_status_html(
                &resolved_out,
                &diff.next_state,
                &report,
                valve_meta.as_ref(),
            );
            let total_dur = round1(started.elapsed().as_secs_f64());
            let log_line = format_hourly_log_line(
                &report.benchmarked_at_utc,
                total_dur,
                Some(&report),
                HourlyRunStatus::Degraded,
                &diff.revived,
                &diff.fallen,
                None,
                "0-alive",
                &warnings,
                None,
            );
            let log_meta = append_bounded_log(
                &log_path,
                &log_line,
                DEFAULT_MAX_LOG_ENTRIES,
                DEFAULT_MAX_LOG_BYTES,
            )?;
            transcript.push(log_line);
            write_last_run_summary(&last_run_path, &transcript.join("\n"));

            let safe_revived = redact_diff_items(diff.revived);
            let safe_fallen = redact_diff_items(diff.fallen);
            return Ok(HourlyRunSummary {
                skipped: false,
                reason: None,
                owner_pid: None,
                status: HourlyRunStatus::Degraded,
                no_network: false,
                configs_retained: true,
                checked_at_utc: report.benchmarked_at_utc,
                duration_sec: total_dur,
                has_previous_state: diff.has_previous,
                valve_refreshed: valve_meta.is_some(),
                tested_count: report.tested_count,
                alive_count: 0,
                dead_count: report.tested_count,
                bypass_check: redact_bypass_check(report.bypass_check),
                revived_count: safe_revived.len(),
                fallen_count: safe_fallen.len(),
                revived: safe_revived,
                fallen: safe_fallen,
                warnings: redact_warnings(warnings),
                build_result: None,
                throne_result: None,
                db_skip_reason: "0-alive".to_string(),
                state_path: state_path.clone(),
                log_path: log_path.clone(),
                last_run_path: last_run_path.clone(),
                html_path,
                log_meta: Some(log_meta),
            });
        }

        check_hourly_cancelled(opts.cancel.as_ref())?;
        // Persist benchmark state before build/DB steps so diffs survive downstream failures
        write_hourly_state_atomic(&state_path, &diff.next_state)?;

        check_hourly_cancelled(opts.cancel.as_ref())?;
        let build_result = deps.generate_configs(&GenerateConfigsOptions {
            input: opts.input.clone(),
            nekobox_dir: opts.nekobox_dir.clone(),
            group_name: opts.group_name.clone(),
            config_path: opts.config_path.clone(),
            out_dir: Some(resolved_out.clone()),
            sing_box_exe: opts.sing_box_exe.clone(),
            throne_dir: opts.throne_dir.clone(),
            direct_dns: opts.direct_dns.clone(),
            include_regex: opts.include_regex.clone(),
            exclude_regex: opts.exclude_regex.clone(),
            top_limit: opts.top_limit,
            cancel: opts.cancel.clone(),
            skip_sing_box_validation: false,
        })?;
        warnings.extend(build_result.warnings.iter().map(|w| redact_public_text(w)));

        check_hourly_cancelled(opts.cancel.as_ref())?;
        let mut throne_result = None;
        let mut db_skip_reason = String::new();
        if !opts.update_db {
            db_skip_reason = "disabled".to_string();
        } else {
            let explicit_throne = opts.throne_dir.is_some()
                || std::env::var("THRONE_SDR_THRONE_DIR")
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false);
            let detected = deps.find_throne(opts.throne_dir.as_deref());
            if detected.is_none() && !explicit_throne {
                db_skip_reason = "no-throne".to_string();
            } else {
                throne_result = Some(deps.install_throne(&InstallThroneOptions {
                    input: opts.input.clone(),
                    nekobox_dir: opts.nekobox_dir.clone(),
                    group_name: opts.group_name.clone(),
                    config_path: opts.config_path.clone(),
                    out_dir: Some(resolved_out.clone()),
                    sing_box_exe: opts.sing_box_exe.clone(),
                    throne_dir: opts.throne_dir.clone(),
                    direct_dns: opts.direct_dns.clone(),
                    include_regex: opts.include_regex.clone(),
                    exclude_regex: opts.exclude_regex.clone(),
                    top_limit: opts.top_limit,
                    all_nodes: opts.all_nodes,
                    verify_dump: opts.verify_dump,
                    target_data_dir: None,
                    preserve_active_session: Some(true),
                })?);
            }
        }

        let html_path = try_refresh_status_html(
            &resolved_out,
            &diff.next_state,
            &report,
            valve_meta.as_ref(),
        );
        let total_dur = round1(started.elapsed().as_secs_f64());
        let log_line = format_hourly_log_line(
            &report.benchmarked_at_utc,
            total_dur,
            Some(&report),
            HourlyRunStatus::Ok,
            &diff.revived,
            &diff.fallen,
            throne_result.as_ref(),
            &db_skip_reason,
            &warnings,
            None,
        );
        let log_meta = append_bounded_log(
            &log_path,
            &log_line,
            DEFAULT_MAX_LOG_ENTRIES,
            DEFAULT_MAX_LOG_BYTES,
        )?;
        transcript.push(log_line);
        write_last_run_summary(&last_run_path, &transcript.join("\n"));

        let safe_revived = redact_diff_items(diff.revived);
        let safe_fallen = redact_diff_items(diff.fallen);
        let safe_warnings = redact_warnings(warnings);
        let mut safe_build = build_result;
        safe_build.warnings = redact_warnings(safe_build.warnings);

        Ok(HourlyRunSummary {
            skipped: false,
            reason: None,
            owner_pid: None,
            status: HourlyRunStatus::Ok,
            no_network: false,
            configs_retained: false,
            checked_at_utc: report.benchmarked_at_utc,
            duration_sec: total_dur,
            has_previous_state: diff.has_previous,
            valve_refreshed: valve_meta.is_some(),
            tested_count: report.tested_count,
            alive_count: report.alive_count,
            dead_count: report.dead_count,
            bypass_check: redact_bypass_check(report.bypass_check),
            revived_count: safe_revived.len(),
            fallen_count: safe_fallen.len(),
            revived: safe_revived,
            fallen: safe_fallen,
            warnings: safe_warnings,
            build_result: Some(safe_build),
            throne_result,
            db_skip_reason,
            state_path: state_path.clone(),
            log_path: log_path.clone(),
            last_run_path: last_run_path.clone(),
            html_path,
            log_meta: Some(log_meta),
        })
    })();

    if let Err(ref e) = run_result {
        let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let err_line = format_hourly_log_line(
            &now_iso,
            0.0,
            None,
            HourlyRunStatus::Empty,
            &[],
            &[],
            None,
            "",
            &[],
            Some(&e.to_string()),
        );
        let _ = append_bounded_log(
            &log_path,
            &err_line,
            DEFAULT_MAX_LOG_ENTRIES,
            DEFAULT_MAX_LOG_BYTES,
        );
        transcript.push(err_line);
        write_last_run_summary(&last_run_path, &transcript.join("\n"));
    }

    run_result
}
