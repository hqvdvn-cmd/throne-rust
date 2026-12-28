use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::benchmark::BenchmarkReport;
use crate::error::{CoreError, Result};
use crate::parser::{
    load_candidates_from_source, strip_metric_prefix, to_share_link, to_sing_box_outbound,
    NodeCandidate, ParseOptions, ProxyProtocol,
};
use crate::paths::{
    ensure_dir, find_throne_dir, path_to_forward_slashes, resolve_out_dir, resolve_sing_box_exe,
    run_command_cancellable, DEFAULT_SUBPROCESS_TIMEOUT,
};
use crate::routing::{load_routing_config, RoutingConfig, RoutingMode, RoutingOverrides};
use crate::runtime_config::{
    build_routing_v2_sections_with_layer_targets, load_inline_valve_cidrs, resolve_layer_outbounds,
    use_legacy_flat_mode, verify_route_rule_outbounds_exist,
};
use crate::scoring::{format_node_tag_from_result, BenchNodeResult};
use crate::subscriptions::{load_app_settings, CustomGroup};

/// Dual-index lookup table supporting strict `config_sig` matching with legacy ID fallback.
#[derive(Debug, Clone, Default)]
pub struct CandidateLookup {
    pub by_id: HashMap<u32, NodeCandidate>,
    pub by_sig: HashMap<String, NodeCandidate>,
}

pub fn build_candidate_lookup(candidates: &[NodeCandidate]) -> CandidateLookup {
    let mut lookup = CandidateLookup::default();
    for c in candidates {
        lookup.by_id.insert(c.id, c.clone());
        if !c.config_sig.is_empty() {
            lookup
                .by_sig
                .entry(c.config_sig.clone())
                .or_insert_with(|| c.clone());
        }
    }
    lookup
}

pub fn resolve_candidate_for_entry<'a>(
    entry: &BenchNodeResult,
    lookup: &'a CandidateLookup,
) -> Option<&'a NodeCandidate> {
    if !entry.config_sig.is_empty() {
        return lookup.by_sig.get(&entry.config_sig);
    }
    let legacy = lookup.by_id.get(&entry.id)?;
    if legacy.protocol != entry.protocol {
        return None;
    }
    Some(legacy)
}

pub fn find_bench_stat<'a>(
    bench: &'a BenchmarkReport,
    entry: &'a BenchNodeResult,
) -> &'a BenchNodeResult {
    if !entry.config_sig.is_empty() {
        if let Some(found) = bench
            .all_results
            .iter()
            .find(|r| !r.config_sig.is_empty() && r.config_sig == entry.config_sig)
        {
            return found;
        }
    }
    if let Some(found) = bench.all_results.iter().find(|r| r.id == entry.id) {
        return found;
    }
    entry
}

/// Fail fast if any benchmarked entry with a `config_sig` no longer exists in the current node source.
pub fn assert_no_config_sig_mismatches(
    entries: &[BenchNodeResult],
    lookup: &CandidateLookup,
    context_label: &str,
) -> Result<()> {
    let mismatches: Vec<&BenchNodeResult> = entries
        .iter()
        .filter(|e| !e.config_sig.is_empty() && !lookup.by_sig.contains_key(&e.config_sig))
        .collect();

    if !mismatches.is_empty() {
        let sample = mismatches
            .iter()
            .take(5)
            .map(|m| {
                let clean = strip_metric_prefix(&m.name);
                format!(
                    "#{} {}",
                    m.id,
                    if clean.is_empty() { "unnamed" } else { &clean }
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        return Err(CoreError::ConfigSigMismatch(format!(
            "Benchmark report does not match the current node source ({context_label}): {} benchmarked node(s) ({sample}) no longer match by configSig. Re-run benchmark first.",
            mismatches.len()
        )));
    }
    Ok(())
}

pub fn is_alive_node_result(r: &BenchNodeResult) -> bool {
    r.alive || (r.https_ok >= 2 && r.dl_mbps.unwrap_or(0.0) > 5.0)
}

pub fn select_top_vless_nodes(bench: &BenchmarkReport, limit: usize) -> Vec<BenchNodeResult> {
    if !bench.top_general_vless_nodes.is_empty() {
        return bench
            .top_general_vless_nodes
            .iter()
            .take(limit)
            .cloned()
            .collect();
    }
    let mut vless: Vec<BenchNodeResult> = bench
        .all_results
        .iter()
        .filter(|r| r.protocol == ProxyProtocol::Vless && is_alive_node_result(r))
        .cloned()
        .collect();
    vless.sort_by(|a, b| b.general_score.total_cmp(&a.general_score));
    vless.into_iter().take(limit).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingBoxPreset {
    Gaming,
    Work,
}

impl SingBoxPreset {
    pub fn as_str(&self) -> &'static str {
        match self {
            SingBoxPreset::Gaming => "gaming",
            SingBoxPreset::Work => "work",
        }
    }
}

/// Build a sing-box 1.14+ full TUN + mixed config for either the `gaming` or `work` preset,
/// resolving custom groups from `<out_dir>/app-settings.json` when composite routing layers
/// target custom groups.
#[allow(clippy::too_many_arguments)]
pub fn build_sing_box_config(
    preset: SingBoxPreset,
    top_discord_nodes: &[BenchNodeResult],
    top_general_nodes: &[BenchNodeResult],
    top_vless_nodes: &[BenchNodeResult],
    lookup: &CandidateLookup,
    valve_cidrs: &[String],
    valve_srs_path: Option<&Path>,
    routing_config: &RoutingConfig,
    out_dir: &Path,
) -> Result<Value> {
    let all_groups = load_app_settings(out_dir)
        .map(|s| s.groups)
        .unwrap_or_default();
    build_sing_box_config_with_groups(
        preset,
        top_discord_nodes,
        top_general_nodes,
        top_vless_nodes,
        lookup,
        valve_cidrs,
        valve_srs_path,
        routing_config,
        out_dir,
        &all_groups,
    )
}

/// Build a sing-box 1.14+ full TUN + mixed config with explicit `all_groups` for resolving
/// composite routing layers targeting `SingleNode` or `Group` identically to live runtime.
#[allow(clippy::too_many_arguments)]
pub fn build_sing_box_config_with_groups(
    preset: SingBoxPreset,
    top_discord_nodes: &[BenchNodeResult],
    top_general_nodes: &[BenchNodeResult],
    top_vless_nodes: &[BenchNodeResult],
    lookup: &CandidateLookup,
    valve_cidrs: &[String],
    valve_srs_path: Option<&Path>,
    routing_config: &RoutingConfig,
    out_dir: &Path,
    all_groups: &[CustomGroup],
) -> Result<Value> {
    let mut all_selected: Vec<BenchNodeResult> = Vec::new();
    all_selected.extend_from_slice(top_discord_nodes);
    all_selected.extend_from_slice(top_general_nodes);
    all_selected.extend_from_slice(top_vless_nodes);

    assert_no_config_sig_mismatches(
        &all_selected,
        lookup,
        &format!("buildSingBoxConfig:{}", preset.as_str()),
    )?;

    let entry_key = |n: &BenchNodeResult| -> String {
        if !n.config_sig.is_empty() {
            format!("sig:{}", n.config_sig)
        } else {
            format!("id:{}", n.id)
        }
    };

    let mut node_outbounds: Vec<Value> = Vec::new();
    let mut tag_by_key: HashMap<String, String> = HashMap::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut all_node_tags: Vec<String> = Vec::new();

    for n in &all_selected {
        let key = entry_key(n);
        if !seen_keys.insert(key.clone()) {
            continue;
        }
        let Some(c) = resolve_candidate_for_entry(n, lookup) else {
            continue;
        };
        let short_tag = format!("{}-{}", c.protocol.short_tag_prefix(), c.id);
        let Some(ob) = to_sing_box_outbound(&c.raw, &short_tag) else {
            continue;
        };
        node_outbounds.push(ob);
        tag_by_key.insert(key, short_tag.clone());
        all_node_tags.push(short_tag);
    }

    if all_node_tags.is_empty() {
        return Err(CoreError::Benchmark(
            "0 alive/valid outbounds available to build sing-box config. Check nodes.txt or re-run benchmark.".to_string(),
        ));
    }

    let discord_tags: Vec<String> = top_discord_nodes
        .iter()
        .filter_map(|n| tag_by_key.get(&entry_key(n)).cloned())
        .collect();
    let general_tags: Vec<String> = top_general_nodes
        .iter()
        .filter_map(|n| tag_by_key.get(&entry_key(n)).cloned())
        .collect();
    let vless_tags: Vec<String> = top_vless_nodes
        .iter()
        .filter_map(|n| tag_by_key.get(&entry_key(n)).cloned())
        .collect();

    let proxy_auto_tags = if preset == SingBoxPreset::Work && !vless_tags.is_empty() {
        vless_tags
    } else if !general_tags.is_empty() {
        general_tags
    } else {
        all_node_tags.clone()
    };

    let mut existing_outbound_tags: HashSet<String> = all_node_tags.iter().cloned().collect();
    for reserved in ["proxy", "proxy-auto", "discord-auto", "direct", "block"] {
        existing_outbound_tags.insert(reserved.to_string());
    }
    let resolved_layers = resolve_layer_outbounds(
        routing_config,
        lookup,
        all_groups,
        None,
        &mut existing_outbound_tags,
    )?;

    let routing_sections = build_routing_v2_sections_with_layer_targets(
        routing_config,
        valve_srs_path,
        valve_cidrs,
        None,
        &resolved_layers.layer_outbound_tags,
    )?;
    let route_section = routing_sections.route_section;
    let dns_section = routing_sections.dns_section;

    let mut proxy_selector_outbounds = vec!["proxy-auto".to_string(), "discord-auto".to_string()];
    proxy_selector_outbounds.extend(all_node_tags.iter().cloned());

    let discord_auto_outbounds = if discord_tags.is_empty() {
        all_node_tags
    } else {
        discord_tags
    };

    let mut outbounds: Vec<Value> = vec![
        json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": proxy_selector_outbounds,
            "default": "proxy-auto",
            "interrupt_exist_connections": true,
        }),
        json!({
            "type": "urltest",
            "tag": "proxy-auto",
            "outbounds": proxy_auto_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m",
            "tolerance": 100,
            "interrupt_exist_connections": false,
        }),
        json!({
            "type": "urltest",
            "tag": "discord-auto",
            "outbounds": discord_auto_outbounds,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "5m",
            "tolerance": 80,
            "interrupt_exist_connections": false,
        }),
    ];
    outbounds.extend(node_outbounds);
    outbounds.extend(resolved_layers.extra_outbounds);
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct",
    }));
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct-local",
    }));
    outbounds.push(json!({
        "type": "block",
        "tag": "block",
    }));

    verify_route_rule_outbounds_exist(&route_section, &outbounds)?;

    let mut tun_inbound = Map::new();
    tun_inbound.insert("type".to_string(), json!("tun"));
    tun_inbound.insert("tag".to_string(), json!("tun-in"));
    tun_inbound.insert("interface_name".to_string(), json!("throne-sdr-tun"));
    tun_inbound.insert("address".to_string(), json!(["172.19.0.1/30"]));
    tun_inbound.insert("mtu".to_string(), json!(1420));
    tun_inbound.insert("auto_route".to_string(), json!(true));
    tun_inbound.insert("strict_route".to_string(), json!(false));
    if !routing_sections.tun_route_exclude_address.is_empty() {
        tun_inbound.insert(
            "route_exclude_address".to_string(),
            json!(routing_sections.tun_route_exclude_address),
        );
    }

    let cache_path = path_to_forward_slashes(&out_dir.join(format!("cache-{}.db", preset.as_str())));

    Ok(json!({
        "log": {
            "level": "warn",
            "timestamp": true,
        },
        "dns": Value::Object(dns_section),
        "inbounds": [
            Value::Object(tun_inbound),
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 2080,
            }
        ],
        "outbounds": outbounds,
        "route": Value::Object(route_section),
        "experimental": {
            "cache_file": {
                "enabled": true,
                "path": cache_path,
            },
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
            }
        }
    }))
}

#[derive(Debug, Clone, Default)]
pub struct GenerateConfigsOptions {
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
    pub cancel: Option<Arc<AtomicBool>>,
    /// Explicitly skip `sing-box check -c` validation (for deterministic offline unit tests
    /// without invoking any host `sing-box` binary or weakening configured-path validation).
    pub skip_sing_box_validation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigValidationChecks {
    pub gaming: String,
    pub work: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedConfigsSummary {
    pub gaming_path: PathBuf,
    pub work_path: PathBuf,
    pub share_path: PathBuf,
    pub all_share_path: PathBuf,
    pub guide_path: PathBuf,
    pub node_count: usize,
    pub alive_total: usize,
    pub vless_count: usize,
    pub valve_cidr_count: usize,
    pub checks: ConfigValidationChecks,
    pub warnings: Vec<String>,
    pub discord_fallback: bool,
}

/// Generate `singbox-gaming.json`, `singbox-work.json`, share links, and setup guide
/// from `benchmark-latest.json` and the configured node source.
pub fn generate_all_configs(opts: &GenerateConfigsOptions) -> Result<GeneratedConfigsSummary> {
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

    let bench_path = resolved_out.join("benchmark-latest.json");
    if !bench_path.exists() {
        return Err(CoreError::Benchmark(format!(
            "benchmark-latest.json not found in {}. Run benchmark first.",
            resolved_out.display()
        )));
    }
    let bench: BenchmarkReport = serde_json::from_str(&fs::read_to_string(&bench_path)?)?;

    let valve_srs_path = resolved_out.join("valve-sdr.srs");
    let is_global = routing_config.routing_mode == RoutingMode::Global;
    let apply_valve_sdr = if use_legacy_flat_mode(&routing_config) {
        routing_config.valve_sdr_enabled
            && (!is_global || routing_config.bypass_lan_and_valve_in_global)
    } else {
        routing_config
            .layers
            .iter()
            .any(|l| l.enabled && l.valve_sdr_enabled)
    };
    let valve_cidrs: Vec<String> = if apply_valve_sdr {
        load_inline_valve_cidrs(&[resolved_out.as_path()])?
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

    let top_discord: Vec<BenchNodeResult> = bench
        .top_discord_nodes
        .iter()
        .take(top_limit)
        .cloned()
        .collect();
    let top_general: Vec<BenchNodeResult> = bench
        .top_general_all_nodes
        .iter()
        .take(top_limit)
        .cloned()
        .collect();
    let top_vless = select_top_vless_nodes(&bench, top_limit);

    let mut check_entries = Vec::new();
    check_entries.extend_from_slice(&top_discord);
    check_entries.extend_from_slice(&top_general);
    check_entries.extend_from_slice(&top_vless);
    assert_no_config_sig_mismatches(&check_entries, &lookup, "build")?;

    let gaming_cfg = build_sing_box_config(
        SingBoxPreset::Gaming,
        &top_discord,
        &top_general,
        &top_vless,
        &lookup,
        &valve_cidrs,
        Some(&valve_srs_path),
        &routing_config,
        &resolved_out,
    )?;

    let work_cfg = build_sing_box_config(
        SingBoxPreset::Work,
        &top_discord,
        &top_general,
        &top_vless,
        &lookup,
        &valve_cidrs,
        Some(&valve_srs_path),
        &routing_config,
        &resolved_out,
    )?;

    let gaming_path = resolved_out.join("singbox-gaming.json");
    let work_path = resolved_out.join("singbox-work.json");
    let staging = crate::paths::ScratchDir::new(&resolved_out)?;
    let staged_gaming = staging.0.join("singbox-gaming.json");
    let staged_work = staging.0.join("singbox-work.json");
    fs::write(&staged_gaming, format!("{}\n", serde_json::to_string_pretty(&gaming_cfg)?))?;
    fs::write(&staged_work, format!("{}\n", serde_json::to_string_pretty(&work_cfg)?))?;

    let mut ordered_entries = Vec::new();
    let mut seen_keys = HashSet::new();
    for n in check_entries {
        let k = if !n.config_sig.is_empty() {
            format!("sig:{}", n.config_sig)
        } else {
            format!("id:{}", n.id)
        };
        if seen_keys.insert(k) {
            ordered_entries.push(n);
        }
    }

    let mut share_lines = Vec::new();
    let mut summary_rows = Vec::new();
    for entry in &ordered_entries {
        let Some(c) = resolve_candidate_for_entry(entry, &lookup) else {
            continue;
        };
        let stat = find_bench_stat(&bench, entry);
        let tag = format_node_tag_from_result(stat, Some(&c.name));
        if let Some(link) = to_share_link(&c.raw, Some(&tag)) {
            share_lines.push(link);
        }
        let safe_name = strip_metric_prefix(&c.name)
            .replace(['\r', '\n', '|'], "·");
        let dl_str = stat
            .dl_mbps
            .map(|v| format!("{v} Mbps"))
            .unwrap_or_else(|| "—".to_string());
        let https_str = stat
            .https_avg_ms
            .map(|v| format!("{v} ms"))
            .unwrap_or_else(|| "—".to_string());
        let udp_loss = format!("{}%", stat.udp.loss_pct);
        let udp_p95 = stat
            .udp
            .p95_ms
            .map(|v| format!("{v} ms"))
            .unwrap_or_else(|| "—".to_string());
        let udp_jit = stat
            .udp
            .jitter_ms
            .map(|v| format!("{v} ms"))
            .unwrap_or_else(|| "—".to_string());
        summary_rows.push(format!(
            "| #{} | {} | {} | {} | {} | {} / {} / {} |",
            c.id,
            c.protocol.as_str(),
            safe_name,
            dl_str,
            https_str,
            udp_loss,
            udp_p95,
            udp_jit
        ));
    }

    let share_path = resolved_out.join("throne-top-nodes.txt");
    let share_body = if share_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", share_lines.join("\n"))
    };

    let mut all_alive: Vec<BenchNodeResult> = if !bench.alive_nodes.is_empty() {
        bench.alive_nodes.clone()
    } else {
        bench
            .all_results
            .iter()
            .filter(|r| is_alive_node_result(r))
            .cloned()
            .collect()
    };
    all_alive.sort_by(|a, b| b.general_score.total_cmp(&a.general_score));

    let mut all_share_lines = Vec::new();
    let mut stale_skipped = 0usize;
    for stat in &all_alive {
        if let Some(c) = resolve_candidate_for_entry(stat, &lookup) {
            let tag = format_node_tag_from_result(stat, Some(&c.name));
            if let Some(link) = to_share_link(&c.raw, Some(&tag)) {
                all_share_lines.push(link);
            }
        } else if !stat.config_sig.is_empty() {
            stale_skipped += 1;
        }
    }
    let all_share_path = resolved_out.join("throne-all-nodes.txt");
    let all_share_body = if all_share_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", all_share_lines.join("\n"))
    };

    let mut warnings = Vec::new();
    let validated_sb = if opts.skip_sing_box_validation {
        None
    } else {
        resolve_sing_box_exe(opts.sing_box_exe.as_deref())
            .map_err(|e| CoreError::Process(format!("Invalid sing-box executable: {e}")))?
    };
    let checks = if let Some(sb_exe) = validated_sb {
        for (label, cfg_path) in [("gaming", &staged_gaming), ("work", &staged_work)] {
            let mut cmd = Command::new(&sb_exe);
            cmd.args(["check", "-c"]).arg(cfg_path);
            let out = run_command_cancellable(
                &mut cmd,
                opts.cancel.as_deref(),
                DEFAULT_SUBPROCESS_TIMEOUT,
                &format!("sing-box check ({label})"),
            )?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                return Err(CoreError::Process(format!(
                    "sing-box check ({label}) failed: {}",
                    stderr.trim()
                )));
            }
        }
        ConfigValidationChecks {
            gaming: "PASS".to_string(),
            work: "PASS".to_string(),
        }
    } else {
        warnings.push("sing-box binary not found; config validation was SKIPPED.".to_string());
        ConfigValidationChecks {
            gaming: "SKIPPED (sing-box not found)".to_string(),
            work: "SKIPPED (sing-box not found)".to_string(),
        }
    };

    // A failed validation must leave both working configs and share lists intact.
    fs::rename(staged_gaming, &gaming_path)?;
    fs::rename(staged_work, &work_path)?;
    crate::paths::atomic_write(&share_path, share_body.as_bytes())?;
    crate::paths::atomic_write(&all_share_path, all_share_body.as_bytes())?;

    if stale_skipped > 0 {
        warnings.push(format!(
            "{stale_skipped} non-top alive node(s) from benchmark-latest.json no longer exist in current node source."
        ));
    }
    if bench.discord_fallback {
        warnings.push(
            bench
                .discord_fallback_reason
                .clone()
                .unwrap_or_else(|| "Discord UDP pool unavailable; fell back to general pool.".to_string()),
        );
    }

    let _detected_throne = find_throne_dir(opts.throne_dir.as_deref());
    let guide_path = resolved_out.join("throne-setup-guide.md");
    let warning_block = if bench.discord_fallback {
        format!(
            "\n> **Warning:** {}\n",
            bench
                .discord_fallback_reason
                .as_deref()
                .unwrap_or("No node passed the UDP STUN filter; discord-auto fell back to the general pool.")
        )
    } else {
        String::new()
    };

    let guide = format!(
        "# Throne 1.4.5 + throne-sdr-toolkit Setup Guide\n\nGenerated: {}\n{}\n## Benchmarked Top Nodes\n\n| ID | Type | Name | DL Speed | HTTPS avg | UDP 1200B (loss / p95 / jitter) |\n|---|---|---|---|---|---|\n{}\n\n## Quick Start\n\n- Gaming + Discord config: `singbox-gaming.json`\n- Work / VLESS stability config: `singbox-work.json`\n- Top share links: `throne-top-nodes.txt`\n- All alive share links: `throne-all-nodes.txt`\n- Valve SDR L3 bypass CIDRs: {}\n- Direct DNS: `{}` | Remote DNS: `{}`\n",
        Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        warning_block,
        summary_rows.join("\n"),
        valve_cidrs.len(),
        routing_config.direct_dns_server,
        routing_config.remote_dns_throne_url
    );
    fs::write(&guide_path, guide)?;

    Ok(GeneratedConfigsSummary {
        gaming_path,
        work_path,
        share_path,
        all_share_path,
        guide_path,
        node_count: ordered_entries.len(),
        alive_total: all_alive.len(),
        vless_count: top_vless.len(),
        valve_cidr_count: valve_cidrs.len(),
        checks,
        warnings,
        discord_fallback: bench.discord_fallback,
    })
}
