use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{CoreError, Result};
use crate::paths::{
    ensure_dir, resolve_out_dir, resolve_sing_box_exe, run_command_cancellable,
    validate_sing_box_executable_path, validate_sing_box_path_syntax, DEFAULT_SUBPROCESS_TIMEOUT,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValveSdrApp {
    pub app_id: u32,
    pub name: &'static str,
}

pub const VALVE_SDR_APPS: &[ValveSdrApp] = &[
    ValveSdrApp {
        app_id: 1422450,
        name: "Deadlock",
    },
    ValveSdrApp {
        app_id: 730,
        name: "CS2",
    },
    ValveSdrApp {
        app_id: 570,
        name: "Dota 2",
    },
];

/// Official Valve AS32590 core prefixes used as fallback/supplement.
pub const VALVE_CORE_CIDRS: &[&str] = &[
    "155.133.224.0/19",
    "162.254.192.0/21",
    "185.25.180.0/22",
    "205.196.6.0/24",
    "208.64.200.0/22",
    "208.78.164.0/22",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValveAppStat {
    pub app_id: u32,
    pub name: String,
    pub revision: Option<u64>,
    pub relay_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValveSdrFiles {
    pub json_path: String,
    pub srs_path: Option<String>,
    pub txt_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValveSdrMeta {
    pub updated_at_utc: String,
    pub apps: Vec<ValveAppStat>,
    pub unique_relay_ips: usize,
    pub sdr_collapsed_cidrs: usize,
    pub total_cidrs: usize,
    pub compiled_srs: bool,
    pub files: ValveSdrFiles,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValveSdrUpdateResult {
    pub meta: ValveSdrMeta,
    pub cidrs: Vec<String>,
}

/// Parse an IPv4 dotted-quad string into a big-endian `u32`.
pub fn ip_to_u32(ip: &str) -> Result<u32> {
    let trimmed = ip.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 4 {
        return Err(CoreError::InvalidCidr(format!("Invalid IPv4: {ip}")));
    }
    let mut n: u32 = 0;
    for part in parts {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return Err(CoreError::InvalidCidr(format!("Invalid IPv4 octet: {ip}")));
        }
        let v: u32 = part
            .parse()
            .map_err(|_| CoreError::InvalidCidr(format!("Invalid IPv4 octet: {ip}")))?;
        if v > 255 {
            return Err(CoreError::InvalidCidr(format!("IPv4 octet out of range: {ip}")));
        }
        n = (n << 8) | v;
    }
    Ok(n)
}

/// Format a `u32` back to an IPv4 dotted-quad string.
pub fn u32_to_ip(n: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (n >> 24) & 0xff,
        (n >> 16) & 0xff,
        (n >> 8) & 0xff,
        n & 0xff
    )
}

/// Convert an IPv4 CIDR string (or bare IPv4 treated as `/32`) to an inclusive `[start, end]` range.
pub fn cidr_to_range(cidr: &str) -> Result<(u32, u32)> {
    let trimmed = cidr.trim();
    let mut split = trimmed.split('/');
    let ip_str = split
        .next()
        .ok_or_else(|| CoreError::InvalidCidr(format!("Invalid CIDR: {cidr}")))?;
    let prefix_opt = split.next();
    if split.next().is_some() {
        return Err(CoreError::InvalidCidr(format!("Invalid CIDR: {cidr}")));
    }
    let prefix: u32 = match prefix_opt {
        None => 32,
        Some(p_str) => {
            if p_str.is_empty() || !p_str.chars().all(|c| c.is_ascii_digit()) {
                return Err(CoreError::InvalidCidr(format!("Invalid CIDR prefix: {cidr}")));
            }
            let p: u32 = p_str
                .parse()
                .map_err(|_| CoreError::InvalidCidr(format!("Invalid CIDR prefix: {cidr}")))?;
            if p > 32 {
                return Err(CoreError::InvalidCidr(format!("Invalid CIDR prefix: {cidr}")));
            }
            p
        }
    };

    let ip = ip_to_u32(ip_str)?;
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let start = ip & mask;
    let end = start | (!mask);
    Ok((start, end))
}

/// Decompose an inclusive IPv4 `[start, end]` range into minimal CIDR prefixes.
pub fn range_to_cidrs(start: u32, end: u32) -> Vec<String> {
    if start > end {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur: u64 = start as u64;
    let end64: u64 = end as u64;

    while cur <= end64 {
        let mut max_step: u64 = 1;
        while max_step * 2 <= end64 - cur + 1 && cur % (max_step * 2) == 0 {
            max_step *= 2;
        }
        let host_bits = max_step.trailing_zeros();
        let prefix = 32 - host_bits;
        out.push(format!("{}/{}", u32_to_ip(cur as u32), prefix));
        cur += max_step;
    }
    out
}

fn merge_cidr_ranges<S: AsRef<str>>(cidrs: &[S]) -> Result<Vec<(u32, u32)>> {
    if cidrs.is_empty() {
        return Ok(Vec::new());
    }
    let mut ranges: Vec<(u32, u32)> = Vec::with_capacity(cidrs.len());
    for c in cidrs {
        ranges.push(cidr_to_range(c.as_ref())?);
    }
    ranges.sort_unstable();

    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if (s as u64) <= (last.1 as u64) + 1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    Ok(merged)
}

/// Merge overlapping or adjacent IPv4 CIDRs and collapse them into minimal supernets.
pub fn collapse_cidrs<S: AsRef<str>>(cidrs: &[S]) -> Result<Vec<String>> {
    let merged = merge_cidr_ranges(cidrs)?;
    let mut result = Vec::new();
    for (s, e) in merged {
        result.extend(range_to_cidrs(s, e));
    }
    Ok(result)
}

/// Subtract `subtract` IPv4 CIDRs from `include` IPv4 CIDRs and return minimal collapsed prefixes.
///
/// Any IPv4 address present in `subtract` is guaranteed not to appear in the returned CIDRs.
pub fn subtract_cidrs<S1: AsRef<str>, S2: AsRef<str>>(
    include: &[S1],
    subtract: &[S2],
) -> Result<Vec<String>> {
    let inc_ranges = merge_cidr_ranges(include)?;
    if inc_ranges.is_empty() {
        return Ok(Vec::new());
    }
    let sub_ranges = merge_cidr_ranges(subtract)?;
    if sub_ranges.is_empty() {
        let mut out = Vec::new();
        for (s, e) in inc_ranges {
            out.extend(range_to_cidrs(s, e));
        }
        return Ok(out);
    }

    let mut remaining: Vec<(u32, u32)> = Vec::new();
    let mut sub_idx = 0usize;

    for (s, e) in inc_ranges {
        let mut cur_s = s;
        while sub_idx < sub_ranges.len() && sub_ranges[sub_idx].1 < cur_s {
            sub_idx += 1;
        }
        let mut j = sub_idx;
        let mut consumed = false;
        while j < sub_ranges.len() {
            let (sub_s, sub_e) = sub_ranges[j];
            if sub_s > e {
                break;
            }
            if sub_s > cur_s {
                remaining.push((cur_s, sub_s - 1));
            }
            if sub_e >= e {
                consumed = true;
                break;
            }
            cur_s = sub_e + 1;
            j += 1;
        }
        if !consumed && cur_s <= e {
            remaining.push((cur_s, e));
        }
    }

    let mut result = Vec::new();
    for (s, e) in remaining {
        result.extend(range_to_cidrs(s, e));
    }
    Ok(result)
}

/// Group individual IPv4 relay addresses into `/prefix_len` prefixes (default `/24`) and collapse supernets.
pub fn aggregate_relays_to_cidrs<S: AsRef<str>>(ipv4_list: &[S], prefix_len: u8) -> Result<Vec<String>> {
    let cidrs: Vec<String> = ipv4_list
        .iter()
        .map(|ip| format!("{}/{}", ip.as_ref().trim(), prefix_len))
        .collect();
    collapse_cidrs(&cidrs)
}

/// Extract unique IPv4 relay addresses from a Valve Steam `GetSDRConfig` JSON payload.
pub fn extract_relay_ips_from_sdr_json(sdr_json: &Value) -> Vec<String> {
    let mut ips = BTreeSet::new();
    if let Some(pops) = sdr_json.get("pops").and_then(|v| v.as_object()) {
        for pop in pops.values() {
            if let Some(relays) = pop.get("relays").and_then(|v| v.as_array()) {
                for relay in relays {
                    if let Some(ip) = relay.get("ipv4").and_then(|v| v.as_str()) {
                        if ip_to_u32(ip).is_ok() {
                            ips.insert(ip.to_string());
                        }
                    }
                }
            }
        }
    }
    ips.into_iter().collect()
}

/// Build a sing-box v3 headless rule-set JSON document from a list of IPv4 CIDRs.
pub fn build_valve_rule_set_json(cidrs: &[String]) -> Value {
    json!({
        "version": 3,
        "rules": [
            {
                "ip_cidr": cidrs
            }
        ]
    })
}

/// Write `valve-sdr.json`, `valve-sdr-cidrs.txt`, optionally compile `valve-sdr.srs`,
/// and write `valve-sdr-meta.json`. Pure/offline-friendly when fed pre-fetched app data.
pub fn write_valve_sdr_artifacts(
    out_dir: &Path,
    relay_ips: &[String],
    app_stats: Vec<ValveAppStat>,
    include_core_as: bool,
    sing_box_exe: Option<&Path>,
) -> Result<ValveSdrUpdateResult> {
    write_valve_sdr_artifacts_with_cancel(
        out_dir,
        relay_ips,
        app_stats,
        include_core_as,
        sing_box_exe,
        None,
    )
}

/// Cancellable variant of [`write_valve_sdr_artifacts`] that aborts `sing-box rule-set compile`
/// promptly on cancellation or timeout.
pub fn write_valve_sdr_artifacts_with_cancel(
    out_dir: &Path,
    relay_ips: &[String],
    app_stats: Vec<ValveAppStat>,
    include_core_as: bool,
    sing_box_exe: Option<&Path>,
    cancel: Option<&AtomicBool>,
) -> Result<ValveSdrUpdateResult> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(CoreError::Process("Valve SDR artifact update cancelled.".to_string()));
    }
    ensure_dir(out_dir)?;

    let sdr_cidrs = aggregate_relays_to_cidrs(relay_ips, 24)?;
    let mut to_combine = sdr_cidrs.clone();
    if include_core_as {
        to_combine.extend(VALVE_CORE_CIDRS.iter().map(|s| s.to_string()));
    }
    let combined_cidrs = collapse_cidrs(&to_combine)?;

    let rule_set_source = build_valve_rule_set_json(&combined_cidrs);

    let json_path = out_dir.join("valve-sdr.json");
    let srs_path = out_dir.join("valve-sdr.srs");
    let txt_path = out_dir.join("valve-sdr-cidrs.txt");
    let meta_path = out_dir.join("valve-sdr-meta.json");

    fs::write(
        &json_path,
        format!("{}\n", serde_json::to_string_pretty(&rule_set_source)?),
    )?;
    fs::write(&txt_path, format!("{}\n", combined_cidrs.join("\n")))?;

    let mut compiled_srs = false;
    if let Some(sb_exe) = sing_box_exe {
        // Validate syntax (local/non-UNC/non-traversal + strict sing-box basename) BEFORE any stat.
        validate_sing_box_path_syntax(sb_exe)?;
        if sb_exe.is_file() {
            let validated_exe = validate_sing_box_executable_path(sb_exe)?;
            let mut cmd = Command::new(&validated_exe);
            cmd.args(["rule-set", "compile", "--output"])
                .arg(&srs_path)
                .arg(&json_path);
            let out = run_command_cancellable(
                &mut cmd,
                cancel,
                DEFAULT_SUBPROCESS_TIMEOUT,
                "sing-box rule-set compile",
            )?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                return Err(CoreError::Process(format!(
                    "sing-box rule-set compile failed: {}",
                    stderr.trim()
                )));
            }
            compiled_srs = srs_path.is_file();
        }
    }

    let meta = ValveSdrMeta {
        updated_at_utc: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        apps: app_stats,
        unique_relay_ips: relay_ips.len(),
        sdr_collapsed_cidrs: sdr_cidrs.len(),
        total_cidrs: combined_cidrs.len(),
        compiled_srs,
        files: ValveSdrFiles {
            json_path: "valve-sdr.json".to_string(),
            srs_path: if compiled_srs {
                Some("valve-sdr.srs".to_string())
            } else {
                None
            },
            txt_path: "valve-sdr-cidrs.txt".to_string(),
        },
    };
    fs::write(&meta_path, format!("{}\n", serde_json::to_string_pretty(&meta)?))?;

    Ok(ValveSdrUpdateResult {
        meta,
        cidrs: combined_cidrs,
    })
}

/// Live fetch of Valve SDR relay configs for Deadlock, CS2, and Dota 2.
pub fn update_valve_sdr_rules(
    out_dir: Option<&Path>,
    sing_box_exe: Option<&Path>,
    include_core_as: bool,
) -> Result<ValveSdrUpdateResult> {
    update_valve_sdr_rules_with_cancel(out_dir, sing_box_exe, include_core_as, None)
}

/// Cancellable variant of [`update_valve_sdr_rules`].
pub fn update_valve_sdr_rules_with_cancel(
    out_dir: Option<&Path>,
    sing_box_exe: Option<&Path>,
    include_core_as: bool,
    cancel: Option<&AtomicBool>,
) -> Result<ValveSdrUpdateResult> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(CoreError::Process("Valve SDR update cancelled.".to_string()));
    }
    let resolved_out = resolve_out_dir(out_dir);
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(12))
        .user_agent("throne-sdr-toolkit/2.0")
        .build();

    let mut all_ips = BTreeSet::new();
    let mut app_stats = Vec::new();

    for app in VALVE_SDR_APPS {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(CoreError::Process("Valve SDR update cancelled.".to_string()));
        }
        let url = format!(
            "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1?appid={}",
            app.app_id
        );
        let resp = agent
            .get(&url)
            .call()
            .map_err(|e| CoreError::Network(format!("Failed to fetch {url}: {e}")))?;
        let data: Value = resp
            .into_json()
            .map_err(|e| CoreError::Network(format!("Failed to parse JSON from {url}: {e}")))?;
        let ips = extract_relay_ips_from_sdr_json(&data);
        for ip in &ips {
            all_ips.insert(ip.clone());
        }
        let revision = data.get("revision").and_then(|v| v.as_u64());
        app_stats.push(ValveAppStat {
            app_id: app.app_id,
            name: app.name.to_string(),
            revision,
            relay_count: ips.len(),
        });
    }

    let resolved_sb: Option<PathBuf> = resolve_sing_box_exe(sing_box_exe)?;
    let relay_vec: Vec<String> = all_ips.into_iter().collect();

    write_valve_sdr_artifacts_with_cancel(
        &resolved_out,
        &relay_vec,
        app_stats,
        include_core_as,
        resolved_sb.as_deref(),
        cancel,
    )
}
