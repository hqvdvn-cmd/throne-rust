#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use serde_json::json;
use throne_core::{
    check_files_for_leaks, collect_status, format_doctor_report, format_status_report,
    generate_all_configs, install_throne_profiles,
    run_benchmark, run_doctor, run_hourly_check, run_preflight_for_all, update_valve_sdr_rules,
    write_status_dashboard, BenchmarkMode, BenchmarkOptions, DoctorOptions,
    GenerateConfigsOptions, HourlyCheckOptions, HourlyRunStatus, InstallThroneOptions,
};

#[cfg(windows)]
mod desktop;

#[derive(Debug, Parser)]
#[command(
    name = "throne-sdr",
    version,
    about = "Valve SDR L3 TUN bypass, proxy benchmarker, sing-box config builder & Throne 1.4.5 sync"
)]
struct Cli {
    /// Emit a single JSON document to stdout
    #[arg(long, global = true)]
    json: bool,

    /// Suppress non-essential progress output
    #[arg(long, global = true)]
    quiet: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Args, Default)]
struct CommonSourceArgs {
    /// Proxy URI file (plain text or base64 subscription)
    #[arg(short = 'i', long)]
    input: Option<PathBuf>,

    /// Legacy NekoBox 4.x config/ directory
    #[arg(long = "nekobox-dir")]
    nekobox_dir: Option<PathBuf>,

    /// NekoBox group name (omit to read all groups)
    #[arg(short = 'g', long)]
    group: Option<String>,

    /// Routing config JSON (default: ./routing.config.json if present)
    #[arg(short = 'c', long)]
    config: Option<PathBuf>,

    /// Path to sing-box executable (default: ./runtime/ or PATH)
    #[arg(long = "sing-box")]
    sing_box: Option<PathBuf>,

    /// Path to Throne 1.4.5 directory containing Throne.exe
    #[arg(long = "throne-dir")]
    throne_dir: Option<PathBuf>,

    /// Output directory for generated artifacts (default: ./generated)
    #[arg(short = 'o', long)]
    out: Option<PathBuf>,

    /// Explicit physical IPv4 network adapter name
    #[arg(long)]
    interface: Option<String>,

    /// Override direct DNS server (IPv4/IPv6/DoH/DoT, default: 1.1.1.1)
    #[arg(long = "direct-dns")]
    direct_dns: Option<String>,

    /// Keep only nodes matching regex (repeatable)
    #[arg(long = "include")]
    include: Vec<String>,

    /// Drop nodes matching regex (repeatable)
    #[arg(long = "exclude")]
    exclude: Vec<String>,

    /// Max top nodes per pool (1-50, default: 5)
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u16).range(1..=50))]
    top: u16,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Check environment, sing-box, nodes.txt, routing, Throne, Valve SDR, and hourly state (offline)
    Doctor {
        #[command(flatten)]
        common: CommonSourceArgs,
    },

    /// Show monitoring summary, history trend, top nodes, and optional static HTML report
    Status {
        /// Output directory containing generated state/benchmark artifacts
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,

        /// Write static CSP-hardened zero-script HTML status report (default: <out>/status.html)
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        html: Option<String>,
    },

    /// Fetch live Valve SDR relays (Deadlock, CS2, Dota 2) and compile valve-sdr.srs
    #[command(name = "update-sdr", visible_alias = "valve")]
    UpdateSdr {
        /// Output directory (default: ./generated)
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,

        /// Path to sing-box executable for compiling valve-sdr.srs
        #[arg(long = "sing-box")]
        sing_box: Option<PathBuf>,

        /// Exclude Valve AS32590 fallback core ranges
        #[arg(long = "no-core-as")]
        no_core_as: bool,
    },

    /// Run isolated end-to-end benchmark (HTTPS + 1200B UDP STUN + sequential DL)
    Bench {
        #[command(flatten)]
        common: CommonSourceArgs,

        /// Stage 1 HTTPS probe concurrency (1-64)
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=64))]
        concurrency: Option<u16>,

        /// Use faster hourly probe profile (2x HTTPS, 10x UDP, 2MB DL)
        #[arg(long, conflicts_with = "full")]
        hourly: bool,

        /// Use full benchmark profile (4x HTTPS, 16x UDP, 5MB DL)
        #[arg(long, conflicts_with = "hourly")]
        full: bool,
    },

    /// Generate & validate sing-box 1.14+ configs and Throne share links
    #[command(name = "generate", visible_alias = "build")]
    Generate {
        #[command(flatten)]
        common: CommonSourceArgs,
    },

    /// Install profiles, native AutoSelector & Valve L3 route into Throne 1.4.5 throne.db
    Throne {
        #[command(flatten)]
        common: CommonSourceArgs,

        /// Install all alive nodes into the managed Throne group
        #[arg(long = "all-nodes")]
        all_nodes: bool,

        /// Skip Throne.exe -dump-configs post-commit verification
        #[arg(long = "no-verify")]
        no_verify: bool,
    },

    /// Run fast full-source check, revived/fallen diff, bounded log & live-safe DB update
    Hourly {
        #[command(flatten)]
        common: CommonSourceArgs,

        /// Stage 1 HTTPS probe concurrency (1-64)
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=64))]
        concurrency: Option<u16>,

        /// Use full benchmark profile instead of fast hourly profile
        #[arg(long)]
        full: bool,

        /// Skip daily Valve SDR refresh
        #[arg(long = "no-valve")]
        no_valve: bool,

        /// Skip throne.db update
        #[arg(long = "no-db")]
        no_db: bool,

        /// Skip Throne.exe -dump-configs verification
        #[arg(long = "no-verify")]
        no_verify: bool,
    },

    /// Scan repository files for accidental credentials, UUIDs, local paths, or public IPs
    #[command(name = "check-leaks")]
    CheckLeaks {
        /// Root directory to scan (default: current working directory)
        #[arg(long)]
        root: Option<PathBuf>,
    },

    /// Run update-sdr -> bench -> generate -> throne (pass --no-db to skip Throne DB)
    All {
        #[command(flatten)]
        common: CommonSourceArgs,

        /// Stage 1 HTTPS probe concurrency (1-64)
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=64))]
        concurrency: Option<u16>,

        /// Install all alive nodes into the managed Throne group
        #[arg(long = "all-nodes")]
        all_nodes: bool,

        /// Skip Valve SDR refresh
        #[arg(long = "no-valve")]
        no_valve: bool,

        /// Skip Throne DB installation
        #[arg(long = "no-db")]
        no_db: bool,

        /// Skip Throne.exe -dump-configs verification
        #[arg(long = "no-verify")]
        no_verify: bool,
    },
}

fn to_doctor_opts(c: &CommonSourceArgs) -> DoctorOptions {
    DoctorOptions {
        input: c.input.clone(),
        nekobox_dir: c.nekobox_dir.clone(),
        group_name: c.group.clone(),
        config_path: c.config.clone(),
        out_dir: c.out.clone(),
        sing_box_exe: c.sing_box.clone(),
        throne_dir: c.throne_dir.clone(),
        interface_name: c.interface.clone(),
        direct_dns: c.direct_dns.clone(),
        include_regex: c.include.clone(),
        exclude_regex: c.exclude.clone(),
    }
}

fn print_json<T: serde::Serialize>(val: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(val).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Doctor { common } => {
            let report = run_doctor(&to_doctor_opts(&common));
            if cli.json {
                print_json(&report)?;
            } else {
                println!("{}", format_doctor_report(&report));
            }
            Ok(if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }

        Commands::Status { out, html } => {
            let snapshot = collect_status(out.as_deref());
            if let Some(html_arg) = html {
                let custom_path = if html_arg.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(html_arg))
                };

                let res = write_status_dashboard(&snapshot, out.as_deref(), custom_path.as_deref())
                    .map_err(|e| e.to_string())?;

                if cli.json {
                    print_json(&json!({
                        "htmlPath": res.html_path,
                        "bytes": res.bytes,
                        "status": snapshot.status,
                        "generatedAtUtc": snapshot.generated_at_utc,
                    }))?;
                } else {
                    println!(
                        "HTML status report written: {} ({} B)",
                        res.html_path.display(),
                        res.bytes
                    );
                }
                return Ok(ExitCode::SUCCESS);
            }

            if cli.json {
                print_json(&snapshot)?;
            } else {
                println!("{}", format_status_report(&snapshot));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::UpdateSdr {
            out,
            sing_box,
            no_core_as,
        } => {
            let res = update_valve_sdr_rules(out.as_deref(), sing_box.as_deref(), !no_core_as)
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res.meta)?;
            } else {
                println!(
                    "Valve SDR: {} relays -> {} CIDRs (srs={})",
                    res.meta.unique_relay_ips,
                    res.meta.total_cidrs,
                    if res.meta.compiled_srs {
                        "compiled"
                    } else {
                        "skipped — sing-box not found"
                    }
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Bench {
            common,
            concurrency,
            hourly,
            full: _,
        } => {
            let mode = if hourly {
                BenchmarkMode::Hourly
            } else {
                BenchmarkMode::Full
            };
            let report = run_benchmark(&BenchmarkOptions {
                input: common.input,
                nekobox_dir: common.nekobox_dir,
                group_name: common.group,
                config_path: common.config,
                out_dir: common.out,
                sing_box_exe: common.sing_box,
                interface_name: common.interface,
                direct_dns: common.direct_dns,
                include_regex: common.include,
                exclude_regex: common.exclude,
                top_limit: common.top as usize,
                mode,
                dl_bytes: None,
                concurrency: concurrency.map(|c| c as usize),
                probe_timeout_ms: None,
                allowed_config_sigs: None,
                cancel: None,
                nodes_lock: None,
                active_nodes_path_resolver: None,
            })
            .map_err(|e| e.to_string())?;

            if cli.json {
                print_json(&report)?;
            } else {
                if report.discord_fallback {
                    if let Some(ref reason) = report.discord_fallback_reason {
                        println!("WARN: {reason}");
                    }
                }
                println!(
                    "Benchmark ({}) completed in {}s | tested={} alive={} dead={}",
                    report.mode.as_str(),
                    report.duration_sec,
                    report.tested_count,
                    report.alive_count,
                    report.dead_count
                );
                for n in &report.top_general_all_nodes {
                    println!(
                        "  #{:<3} {:<28} {:<5} {:<5} {:>6} Mbps  score={}",
                        n.id,
                        n.name.chars().take(28).collect::<String>(),
                        n.protocol.short_tag_prefix().to_ascii_uppercase(),
                        n.udp_grade.as_str(),
                        n.dl_mbps
                            .map(|m| format!("{m:.1}"))
                            .unwrap_or_else(|| "—".to_string()),
                        n.general_score
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Generate { common } => {
            let summary = generate_all_configs(&GenerateConfigsOptions {
                input: common.input,
                nekobox_dir: common.nekobox_dir,
                group_name: common.group,
                config_path: common.config,
                out_dir: common.out,
                sing_box_exe: common.sing_box,
                throne_dir: common.throne_dir,
                direct_dns: common.direct_dns,
                include_regex: common.include,
                exclude_regex: common.exclude,
                top_limit: common.top as usize,
                cancel: None,
                skip_sing_box_validation: false,
            })
            .map_err(|e| e.to_string())?;

            if cli.json {
                print_json(&summary)?;
            } else {
                println!(
                    "Generated configs: gaming={}, work={} | top={}, alive={}, vless={}, valveCidrs={}",
                    summary.checks.gaming,
                    summary.checks.work,
                    summary.node_count,
                    summary.alive_total,
                    summary.vless_count,
                    summary.valve_cidr_count
                );
                for w in &summary.warnings {
                    println!("WARN: {w}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Throne {
            common,
            all_nodes,
            no_verify,
        } => {
            let summary = install_throne_profiles(&InstallThroneOptions {
                input: common.input,
                nekobox_dir: common.nekobox_dir,
                group_name: common.group,
                config_path: common.config,
                out_dir: common.out,
                sing_box_exe: common.sing_box,
                throne_dir: common.throne_dir,
                direct_dns: common.direct_dns,
                include_regex: common.include,
                exclude_regex: common.exclude,
                top_limit: common.top as usize,
                all_nodes,
                verify_dump: !no_verify,
                target_data_dir: None,
                preserve_active_session: None,
            })
            .map_err(|e| e.to_string())?;

            if cli.json {
                print_json(&summary)?;
            } else {
                println!(
                    "Throne DB: {} | integrity={} | verify={} | nodes={} (updated={}, added={}, removed={})",
                    summary.db_status,
                    summary.integrity_check,
                    summary
                        .verification
                        .as_ref()
                        .map(|v| v.status.as_str())
                        .unwrap_or("—"),
                    summary.top_node_count,
                    summary.updated_in_place_count,
                    summary.inserted_count,
                    summary.removed_dead_count
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Hourly {
            common,
            concurrency,
            full,
            no_valve,
            no_db,
            no_verify,
        } => {
            let mode = if full {
                BenchmarkMode::Full
            } else {
                BenchmarkMode::Hourly
            };
            let res = run_hourly_check(&HourlyCheckOptions {
                input: common.input,
                nekobox_dir: common.nekobox_dir,
                group_name: common.group,
                config_path: common.config,
                out_dir: common.out,
                sing_box_exe: common.sing_box,
                throne_dir: common.throne_dir,
                interface_name: common.interface,
                direct_dns: common.direct_dns,
                include_regex: common.include,
                exclude_regex: common.exclude,
                top_limit: common.top as usize,
                all_nodes: true,
                concurrency: concurrency.map(|c| c as usize),
                mode,
                refresh_valve: !no_valve,
                update_db: !no_db,
                verify_dump: !no_verify,
                allowed_config_sigs: None,
                cancel: None,
                nodes_lock: None,
                active_nodes_path_resolver: None,
            })
            .map_err(|e| e.to_string())?;

            if cli.json {
                print_json(&res)?;
            } else if res.skipped {
                println!("{}", res.reason.as_deref().unwrap_or("Skipped."));
            } else {
                let badge = match res.status {
                    HourlyRunStatus::NoNetwork => "NO-NETWORK",
                    HourlyRunStatus::Degraded => "DEGRADED",
                    _ => "OK",
                };
                println!(
                    "[{badge}] Done in {}s | tested={} alive={} dead={} | +revived={} -fallen={}",
                    res.duration_sec,
                    res.tested_count,
                    res.alive_count,
                    res.dead_count,
                    res.revived_count,
                    res.fallen_count
                );
                for w in &res.warnings {
                    println!("WARN: {w}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::CheckLeaks { root } => {
            let root_dir = root.unwrap_or_else(|| {
                std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
            });
            if !root_dir.is_dir() {
                return Err("The scan root must be an existing directory.".into());
            }
            let report = check_files_for_leaks(&root_dir, None, None);
            if cli.json {
                print_json(&report)?;
            } else {
                println!(
                    "Leak check: {} file(s) scanned, {} finding(s)",
                    report.checked_files,
                    report.findings.len()
                );
                for f in &report.findings {
                    println!("  [{rule}] {file}:{line} -> {sample}", rule = f.rule, file = f.file, line = f.line, sample = f.sample);
                }
            }
            Ok(if report.findings.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }

        Commands::All {
            common,
            concurrency,
            all_nodes,
            no_valve,
            no_db,
            no_verify,
        } => {
            let pre = run_preflight_for_all(&to_doctor_opts(&common), no_db);
            if !pre.ok {
                return Err(format!(
                    "Preflight failed before running \"all\":\n  - {}",
                    pre.blockers.join("\n  - ")
                ));
            }

            let valve_meta = if no_valve {
                None
            } else {
                Some(
                    update_valve_sdr_rules(
                        common.out.as_deref(),
                        common.sing_box.as_deref(),
                        true,
                    )
                    .map_err(|e| e.to_string())?
                    .meta,
                )
            };

            let bench_report = run_benchmark(&BenchmarkOptions {
                input: common.input.clone(),
                nekobox_dir: common.nekobox_dir.clone(),
                group_name: common.group.clone(),
                config_path: common.config.clone(),
                out_dir: common.out.clone(),
                sing_box_exe: common.sing_box.clone(),
                interface_name: common.interface.clone(),
                direct_dns: common.direct_dns.clone(),
                include_regex: common.include.clone(),
                exclude_regex: common.exclude.clone(),
                top_limit: common.top as usize,
                mode: BenchmarkMode::Full,
                dl_bytes: None,
                concurrency: concurrency.map(|c| c as usize),
                probe_timeout_ms: None,
                allowed_config_sigs: None,
                cancel: None,
                nodes_lock: None,
                active_nodes_path_resolver: None,
            })
            .map_err(|e| e.to_string())?;

            let build_summary = generate_all_configs(&GenerateConfigsOptions {
                input: common.input.clone(),
                nekobox_dir: common.nekobox_dir.clone(),
                group_name: common.group.clone(),
                config_path: common.config.clone(),
                out_dir: common.out.clone(),
                sing_box_exe: common.sing_box.clone(),
                throne_dir: common.throne_dir.clone(),
                direct_dns: common.direct_dns.clone(),
                include_regex: common.include.clone(),
                exclude_regex: common.exclude.clone(),
                top_limit: common.top as usize,
                cancel: None,
                skip_sing_box_validation: false,
            })
            .map_err(|e| e.to_string())?;

            let throne_summary = if no_db {
                None
            } else {
                Some(
                    install_throne_profiles(&InstallThroneOptions {
                        input: common.input,
                        nekobox_dir: common.nekobox_dir,
                        group_name: common.group,
                        config_path: common.config,
                        out_dir: common.out,
                        sing_box_exe: common.sing_box,
                        throne_dir: common.throne_dir,
                        direct_dns: common.direct_dns,
                        include_regex: common.include,
                        exclude_regex: common.exclude,
                        top_limit: common.top as usize,
                        all_nodes,
                        verify_dump: !no_verify,
                        target_data_dir: None,
                        preserve_active_session: None,
                    })
                    .map_err(|e| e.to_string())?,
                )
            };

            let payload = json!({
                "valve": valve_meta,
                "bench": {
                    "benchmarkedAtUtc": bench_report.benchmarked_at_utc,
                    "testedCount": bench_report.tested_count,
                    "aliveCount": bench_report.alive_count,
                    "deadCount": bench_report.dead_count,
                    "discordFallback": bench_report.discord_fallback,
                },
                "build": build_summary,
                "throne": throne_summary,
                "dbSkipped": no_db,
                "dbSkipReason": if no_db { Some("--no-db") } else { None },
            });

            if cli.json {
                print_json(&payload)?;
            } else if !cli.quiet {
                println!(
                    "Done: {}/{} alive | gaming={}, work={} | {}",
                    bench_report.alive_count,
                    bench_report.tested_count,
                    build_summary.checks.gaming,
                    build_summary.checks.work,
                    if no_db {
                        "DB SKIPPED (--no-db)".to_string()
                    } else {
                        format!(
                            "Throne DB={} (nodes={})",
                            throne_summary
                                .as_ref()
                                .map(|t| t.integrity_check.as_str())
                                .unwrap_or("ok"),
                            throne_summary
                                .as_ref()
                                .map(|t| t.top_node_count)
                                .unwrap_or(0)
                        )
                    }
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let gui = args.is_empty()
        || args.iter().any(|arg| arg == "--gui" || arg == "--minimized");
    if gui {
        #[cfg(windows)]
        {
            return match desktop::run(args.iter().any(|arg| arg == "--minimized")) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        #[cfg(not(windows))]
        {
            eprintln!("The desktop GUI requires Windows.");
            return ExitCode::FAILURE;
        }
    }
    #[cfg(windows)]
    attach_parent_console();
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn attach_parent_console() {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::Console::{AttachConsole, GetStdHandle, SetStdHandle, ATTACH_PARENT_PROCESS, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        // GUI-subsystem processes do not inherit usable CRT handles. Rebind both streams
        // explicitly after attaching so Clap and application output reach the parent shell.
        // Test runners and redirected shells already provide pipe handles. Preserving them
        // keeps machine-readable stdout available while the GUI-subsystem path gets CONOUT$.
        let current = GetStdHandle(STD_OUTPUT_HANDLE);
        if current.is_null() || current == INVALID_HANDLE_VALUE {
            let console = "CONOUT$".encode_utf16().chain([0]).collect::<Vec<_>>();
            let handle = CreateFileW(
                console.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null_mut(),
                OPEN_EXISTING,
                0,
                null_mut(),
            );
            if handle != INVALID_HANDLE_VALUE {
                let _ = SetStdHandle(STD_OUTPUT_HANDLE, handle);
                let _ = SetStdHandle(STD_ERROR_HANDLE, handle);
            }
        }
    }
}
