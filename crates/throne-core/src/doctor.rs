use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::cidr::ValveSdrMeta;
use crate::error::Result;
use crate::parser::{load_candidates_from_source, ParseOptions};
use crate::paths::{
    detect_physical_interface, find_sing_box_exe, find_throne_dir, resolve_node_source,
    resolve_out_dir, PhysicalInterface,
};
use crate::routing::{load_routing_config, RoutingOverrides};
use crate::state::{
    format_age, read_hourly_state, HourlyRunStatus, HOURLY_STATE_FILE, VALVE_REFRESH_MS,
};
use crate::throne_db::is_throne_running;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Info,
}

impl CheckStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CheckStatus::Ok => "OK",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheck {
    pub id: String,
    pub label: String,
    pub status: CheckStatus,
    pub detail: String,
    pub fix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorFix {
    pub id: String,
    pub status: CheckStatus,
    pub fix: String,
}

/// Offline environment diagnostic report consumed by `throne-cli` and `throne-tray`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub ok: bool,
    pub checked_at_utc: String,
    pub errors: usize,
    pub warnings: usize,
    pub checks: Vec<DoctorCheck>,
    pub fixes: Vec<DoctorFix>,
}

#[derive(Debug, Clone, Default)]
pub struct DoctorOptions {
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
}

/// Injectable environment probes so `doctor` stays 100% offline & deterministic in tests.
pub trait DoctorEnv {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
    fn find_sing_box(&self, explicit: Option<&Path>) -> Option<PathBuf> {
        find_sing_box_exe(explicit)
    }
    fn find_throne(&self, explicit: Option<&Path>) -> Option<PathBuf> {
        find_throne_dir(explicit)
    }
    fn is_throne_running(&self) -> bool {
        is_throne_running()
    }
    fn detect_interface(&self, explicit: Option<&str>) -> Result<Option<PhysicalInterface>> {
        detect_physical_interface(explicit)
    }
}

#[derive(Debug, Default)]
pub struct LiveDoctorEnv;

impl DoctorEnv for LiveDoctorEnv {}

#[derive(Debug, Clone)]
pub struct PreflightResult {
    pub ok: bool,
    pub blockers: Vec<String>,
    pub doctor: DoctorReport,
}

pub fn run_doctor(opts: &DoctorOptions) -> DoctorReport {
    run_doctor_with_env(opts, &LiveDoctorEnv)
}

pub fn run_doctor_with_env(opts: &DoctorOptions, env: &dyn DoctorEnv) -> DoctorReport {
    let now = env.now();
    let resolved_out = resolve_out_dir(opts.out_dir.as_deref());
    let mut checks = Vec::new();

    // 1. Runtime & bundled SQLite check (in-memory check, never touches live DB)
    let sqlite_ver = rusqlite::version();
    checks.push(DoctorCheck {
        id: "runtime".to_string(),
        label: "Runtime".to_string(),
        status: CheckStatus::Ok,
        detail: format!("throne-sdr v{} (bundled SQLite {sqlite_ver})", env!("CARGO_PKG_VERSION")),
        fix: None,
    });

    // 2. sing-box executable (existence check only, zero spawning)
    if let Some(sb_path) = env.find_sing_box(opts.sing_box_exe.as_deref()) {
        let name = sb_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("sing-box");
        checks.push(DoctorCheck {
            id: "sing-box".to_string(),
            label: "sing-box".to_string(),
            status: CheckStatus::Ok,
            detail: format!("Found ({name})"),
            fix: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "sing-box".to_string(),
            label: "sing-box".to_string(),
            status: CheckStatus::Fail,
            detail: "sing-box executable not found".to_string(),
            fix: Some("Extract sing-box.exe to runtime/sing-box/sing-box.exe or pass --sing-box <path>".to_string()),
        });
    }

    // 3. Routing config
    let routing_res = load_routing_config(
        opts.config_path.as_deref(),
        &RoutingOverrides {
            direct_dns: opts.direct_dns.clone(),
            include_regex: opts.include_regex.clone(),
            exclude_regex: opts.exclude_regex.clone(),
        },
    );
    let routing_cfg = match routing_res {
        Ok(loaded) => {
            let detail = match loaded.config_path {
                Some(p) => format!(
                    "Custom config ({}, direct DNS {})",
                    p.file_name().and_then(|s| s.to_str()).unwrap_or("routing.config.json"),
                    loaded.config.direct_dns_server
                ),
                None => format!(
                    "Built-in defaults (direct DNS {})",
                    loaded.config.direct_dns_server
                ),
            };
            checks.push(DoctorCheck {
                id: "routing".to_string(),
                label: "Routing".to_string(),
                status: CheckStatus::Ok,
                detail,
                fix: None,
            });
            Some(loaded.config)
        }
        Err(e) => {
            checks.push(DoctorCheck {
                id: "routing".to_string(),
                label: "Routing".to_string(),
                status: CheckStatus::Fail,
                detail: e.to_string(),
                fix: Some("Fix routing.config.json or copy examples/routing.example.json".to_string()),
            });
            None
        }
    };

    // 4. Nodes source & placeholder detection
    let source = resolve_node_source(
        opts.input.as_deref(),
        opts.nekobox_dir.as_deref(),
        opts.group_name.as_deref(),
    );
    if source.is_none() {
        checks.push(DoctorCheck {
            id: "nodes".to_string(),
            label: "Nodes".to_string(),
            status: CheckStatus::Fail,
            detail: "No node source configured (nodes.txt is missing)".to_string(),
            fix: Some("Copy examples/nodes.example.txt to nodes.txt and replace placeholder entries with your own proxy URIs".to_string()),
        });
    } else {
        match load_candidates_from_source(
            opts.input.as_deref(),
            opts.nekobox_dir.as_deref(),
            opts.group_name.as_deref(),
            routing_cfg.as_ref().map(|r| &r.node_filter),
            ParseOptions::default(),
        ) {
            Ok(loaded) => {
                let sb = &loaded.skipped_breakdown;
                let filter_part = if loaded.excluded_by_filter > 0 {
                    format!(", filtered={}", loaded.excluded_by_filter)
                } else {
                    String::new()
                };
                let funnel = format!(
                    "read={}, eligible={}, skipped={} (ws/grpc={}, unsupported={}, invalid={}, dup={}{filter_part})",
                    loaded.total_read,
                    loaded.candidates.len(),
                    loaded.skipped_unsupported,
                    sb.unsupported_transport,
                    sb.unsupported_protocol,
                    sb.invalid_uri,
                    sb.duplicate_endpoint
                );

                if loaded.candidates.is_empty() {
                    checks.push(DoctorCheck {
                        id: "nodes".to_string(),
                        label: "Nodes".to_string(),
                        status: CheckStatus::Fail,
                        detail: format!("{}: 0 eligible candidates ({funnel})", loaded.source_label),
                        fix: Some("Add valid vless:// (TCP) or hysteria2:// / hy2:// URIs to nodes.txt or adjust --include/--exclude filters".to_string()),
                    });
                } else if loaded.all_placeholders {
                    checks.push(DoctorCheck {
                        id: "nodes".to_string(),
                        label: "Nodes".to_string(),
                        status: CheckStatus::Fail,
                        detail: format!(
                            "{}: contains only example placeholder entries ({}/{})",
                            loaded.source_label,
                            loaded.placeholder_count,
                            loaded.candidates.len()
                        ),
                        fix: Some("Edit nodes.txt and replace REPLACE_ME / RFC 5737 example URIs with your own proxy nodes".to_string()),
                    });
                } else if loaded.placeholder_count > 0 {
                    checks.push(DoctorCheck {
                        id: "nodes".to_string(),
                        label: "Nodes".to_string(),
                        status: CheckStatus::Warn,
                        detail: format!(
                            "{}: {funnel}; {} placeholder entry(s) still present",
                            loaded.source_label, loaded.placeholder_count
                        ),
                        fix: Some("Remove example placeholder lines from nodes.txt".to_string()),
                    });
                } else {
                    checks.push(DoctorCheck {
                        id: "nodes".to_string(),
                        label: "Nodes".to_string(),
                        status: CheckStatus::Ok,
                        detail: format!("{}: {funnel}", loaded.source_label),
                        fix: None,
                    });
                }
            }
            Err(e) => {
                checks.push(DoctorCheck {
                    id: "nodes".to_string(),
                    label: "Nodes".to_string(),
                    status: CheckStatus::Fail,
                    detail: e.to_string(),
                    fix: Some("Verify --input / nodes.txt path and file permissions".to_string()),
                });
            }
        }
    }

    // 5. Physical interface
    match env.detect_interface(opts.interface_name.as_deref()) {
        Ok(Some(phys)) => {
            checks.push(DoctorCheck {
                id: "interface".to_string(),
                label: "Network".to_string(),
                status: CheckStatus::Ok,
                detail: format!("{} ({})", phys.interface_name, phys.ipv4),
                fix: None,
            });
        }
        Ok(None) => {
            checks.push(DoctorCheck {
                id: "interface".to_string(),
                label: "Network".to_string(),
                status: CheckStatus::Fail,
                detail: "Could not detect physical IPv4 Ethernet/Wi-Fi adapter".to_string(),
                fix: Some("Pass --interface <adapter-name> or set THRONE_SDR_INTERFACE".to_string()),
            });
        }
        Err(e) => {
            checks.push(DoctorCheck {
                id: "interface".to_string(),
                label: "Network".to_string(),
                status: CheckStatus::Fail,
                detail: e.to_string(),
                fix: Some("Pass a valid adapter name with --interface <adapter-name>".to_string()),
            });
        }
    }

    // 6. Throne installation check (never opens live throne.db)
    if let Some(tdir) = env.find_throne(opts.throne_dir.as_deref()) {
        let has_db = tdir.join("config").join("throne.db").exists();
        let running = env.is_throne_running();
        checks.push(DoctorCheck {
            id: "throne".to_string(),
            label: "Throne".to_string(),
            status: CheckStatus::Ok,
            detail: format!(
                "Found (throne.db={}, running={})",
                if has_db { "present" } else { "will initialize" },
                if running { "yes" } else { "no" }
            ),
            fix: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "throne".to_string(),
            label: "Throne".to_string(),
            status: CheckStatus::Warn,
            detail: "Throne.exe not found (optional for bench/generate; required for throne)".to_string(),
            fix: Some("Extract Throne 1.4.5+ to runtime/Throne/ or pass --throne-dir <dir> (or use --no-db)".to_string()),
        });
    }

    // 7. Valve SDR freshness
    let valve_meta_path = resolved_out.join("valve-sdr-meta.json");
    let valve_txt_path = resolved_out.join("valve-sdr-cidrs.txt");
    if valve_meta_path.exists() && valve_txt_path.exists() {
        match fs::read_to_string(&valve_meta_path)
            .ok()
            .and_then(|s| serde_json::from_str::<ValveSdrMeta>(&s).ok())
        {
            Some(meta) => {
                let stale = DateTime::parse_from_rfc3339(&meta.updated_at_utc)
                    .map(|ts| now.signed_duration_since(ts.with_timezone(&Utc)).num_milliseconds() > VALVE_REFRESH_MS)
                    .unwrap_or(true);
                checks.push(DoctorCheck {
                    id: "valve-sdr".to_string(),
                    label: "Valve SDR".to_string(),
                    status: if stale { CheckStatus::Warn } else { CheckStatus::Ok },
                    detail: format!(
                        "{} CIDRs, updated {}{}",
                        meta.total_cidrs,
                        format_age(Some(&meta.updated_at_utc), now),
                        if stale { " (stale >24h)" } else { "" }
                    ),
                    fix: if stale {
                        Some("Run: throne-sdr update-sdr".to_string())
                    } else {
                        None
                    },
                });
            }
            None => {
                checks.push(DoctorCheck {
                    id: "valve-sdr".to_string(),
                    label: "Valve SDR".to_string(),
                    status: CheckStatus::Warn,
                    detail: "valve-sdr-meta.json is unreadable".to_string(),
                    fix: Some("Run: throne-sdr update-sdr".to_string()),
                });
            }
        }
    } else {
        checks.push(DoctorCheck {
            id: "valve-sdr".to_string(),
            label: "Valve SDR".to_string(),
            status: CheckStatus::Warn,
            detail: "Not fetched yet".to_string(),
            fix: Some("Run: throne-sdr update-sdr".to_string()),
        });
    }

    // 8. Hourly state freshness
    let state_path = resolved_out.join(HOURLY_STATE_FILE);
    if state_path.exists() {
        match read_hourly_state(&resolved_out) {
            Some(state) => {
                let last_ts = state.last_attempt_at_utc.as_str();
                let stale = DateTime::parse_from_rfc3339(last_ts)
                    .map(|ts| now.signed_duration_since(ts.with_timezone(&Utc)).num_milliseconds() > 2 * 60 * 60 * 1000)
                    .unwrap_or(true);
                let bad_status = matches!(
                    state.last_status,
                    HourlyRunStatus::NoNetwork | HourlyRunStatus::Degraded
                );
                let counts = state
                    .last_summary
                    .as_ref()
                    .map(|ls| format!("{}/{}", ls.alive_count, ls.tested_count))
                    .unwrap_or_else(|| "?/?".to_string());
                checks.push(DoctorCheck {
                    id: "hourly-state".to_string(),
                    label: "Hourly state".to_string(),
                    status: if bad_status || stale {
                        CheckStatus::Warn
                    } else {
                        CheckStatus::Ok
                    },
                    detail: format!(
                        "{counts} alive, status={}, last run {}",
                        state.last_status.as_str(),
                        format_age(Some(last_ts), now)
                    ),
                    fix: if bad_status || stale {
                        Some("Run: throne-sdr hourly".to_string())
                    } else {
                        None
                    },
                });
            }
            None => {
                checks.push(DoctorCheck {
                    id: "hourly-state".to_string(),
                    label: "Hourly state".to_string(),
                    status: CheckStatus::Warn,
                    detail: "hourly-check-state.json is unreadable".to_string(),
                    fix: Some("Run: throne-sdr hourly".to_string()),
                });
            }
        }
    } else {
        checks.push(DoctorCheck {
            id: "hourly-state".to_string(),
            label: "Hourly state".to_string(),
            status: CheckStatus::Info,
            detail: "No hourly state yet".to_string(),
            fix: Some("Run: throne-sdr hourly".to_string()),
        });
    }

    let errors = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    let warnings = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();
    let fixes = checks
        .iter()
        .filter_map(|c| {
            if matches!(c.status, CheckStatus::Fail | CheckStatus::Warn) {
                c.fix.as_ref().map(|fix| DoctorFix {
                    id: c.id.clone(),
                    status: c.status,
                    fix: fix.clone(),
                })
            } else {
                None
            }
        })
        .collect();

    DoctorReport {
        ok: errors == 0,
        checked_at_utc: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        errors,
        warnings,
        checks,
        fixes,
    }
}

pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut lines = vec![
        "throne-sdr-toolkit | Environment check".to_string(),
        String::new(),
    ];
    for c in &report.checks {
        lines.push(format!("  {:<4}  {:<13}  {}", c.status.as_str(), c.label, c.detail));
    }
    lines.push(String::new());
    lines.push(format!(
        "{} error(s), {} warning(s)",
        report.errors, report.warnings
    ));
    if !report.fixes.is_empty() {
        lines.push(String::new());
        lines.push("Next steps:".to_string());
        for (idx, f) in report.fixes.iter().enumerate() {
            lines.push(format!("  {}. [{}] {}", idx + 1, f.id, f.fix));
        }
    }
    lines.join("\n")
}

pub fn run_preflight_for_all(opts: &DoctorOptions, no_db: bool) -> PreflightResult {
    run_preflight_for_all_with_env(opts, no_db, &LiveDoctorEnv)
}

pub fn run_preflight_for_all_with_env(
    opts: &DoctorOptions,
    no_db: bool,
    env: &dyn DoctorEnv,
) -> PreflightResult {
    let doc = run_doctor_with_env(opts, env);
    let mut required: HashSet<&str> = ["runtime", "sing-box", "routing", "nodes", "interface"]
        .into_iter()
        .collect();
    if !no_db {
        required.insert("throne");
    }

    let mut blockers = Vec::new();
    for c in &doc.checks {
        if !required.contains(c.id.as_str()) {
            continue;
        }
        if c.status == CheckStatus::Fail || (c.id == "throne" && !no_db && c.status != CheckStatus::Ok) {
            let suffix = c
                .fix
                .as_deref()
                .map(|f| format!(" -> {f}"))
                .unwrap_or_default();
            blockers.push(format!("{}: {}{suffix}", c.label, c.detail));
        }
    }

    PreflightResult {
        ok: blockers.is_empty(),
        blockers,
        doctor: doc,
    }
}
