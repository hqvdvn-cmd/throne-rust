use std::fmt;

use serde::{Deserialize, Serialize};

use crate::parser::{strip_metric_prefix, ProxyProtocol};

/// Measured UDP STUN probe statistics.
/// `jitter_ms` is strictly `None` whenever `ok < 2` so 1-packet samples never display fake 0 ms jitter.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpStats {
    #[serde(default)]
    pub ok: usize,
    #[serde(default)]
    pub sent: usize,
    #[serde(default = "default_loss_pct")]
    pub loss_pct: f64,
    #[serde(default)]
    pub avg_ms: Option<f64>,
    #[serde(default)]
    pub p95_ms: Option<f64>,
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn default_loss_pct() -> f64 {
    100.0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UdpGrade {
    A,
    B,
    C,
    D,
    #[serde(rename = "noUDP")]
    NoUdp,
}

impl UdpGrade {
    pub fn as_str(&self) -> &'static str {
        match self {
            UdpGrade::A => "A",
            UdpGrade::B => "B",
            UdpGrade::C => "C",
            UdpGrade::D => "D",
            UdpGrade::NoUdp => "noUDP",
        }
    }
}

impl fmt::Display for UdpGrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpQuality {
    pub grade: UdpGrade,
    pub reliable: bool,
    pub loss_pct: f64,
    pub jitter_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub ok: usize,
    pub sent: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeScores {
    pub general_score: f64,
    pub discord_score: f64,
}

/// Complete sanitized benchmark result for a single proxy node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchNodeResult {
    pub id: u32,
    #[serde(rename = "type")]
    pub protocol: ProxyProtocol,
    pub name: String,
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub net: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub has_obfs: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mport: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub config_sig: String,
    #[serde(default)]
    pub alive: bool,
    #[serde(default)]
    pub https_ok: usize,
    #[serde(default)]
    pub https_avg_ms: Option<f64>,
    #[serde(default)]
    pub https_max_ms: Option<f64>,
    #[serde(default)]
    pub exit_country: String,
    #[serde(default)]
    pub colo: String,
    #[serde(default)]
    pub udp: UdpStats,
    #[serde(default = "default_grade")]
    pub udp_grade: UdpGrade,
    #[serde(default)]
    pub dl_mbps: Option<f64>,
    #[serde(default)]
    pub dl_sec: Option<f64>,
    #[serde(default = "default_neg_score")]
    pub general_score: f64,
    #[serde(default = "default_neg_score")]
    pub discord_score: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Per-node RFC3339 UTC timestamp when this node was actually benchmarked.
    /// Preserved across scoped benchmark merges so untouched nodes keep their original timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tested_at_utc: Option<String>,
}

fn default_grade() -> UdpGrade {
    UdpGrade::NoUdp
}

fn default_neg_score() -> f64 {
    -1.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RankedPools {
    pub alive_nodes: Vec<BenchNodeResult>,
    pub top_discord_nodes: Vec<BenchNodeResult>,
    pub top_general_vless_nodes: Vec<BenchNodeResult>,
    pub top_general_all_nodes: Vec<BenchNodeResult>,
    pub discord_fallback: bool,
    pub discord_fallback_reason: Option<String>,
}

pub fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Compute honest UDP statistics from measured RTT samples (in ms) out of `count` sent packets.
/// Guarantees `jitter_ms` is `None` whenever `rtts.len() < 2`.
pub fn compute_udp_stats(rtts: &[f64], count: usize) -> UdpStats {
    let ok = rtts.len();
    if count == 0 || ok == 0 {
        return UdpStats {
            ok: 0,
            sent: count,
            loss_pct: 100.0,
            avg_ms: None,
            p95_ms: None,
            jitter_ms: None,
            error: None,
        };
    }

    let loss_pct = round1(((count.saturating_sub(ok)) as f64 / count as f64) * 100.0);
    let mut sorted = rtts.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let avg_ms = round1(rtts.iter().sum::<f64>() / ok as f64);
    let p95_idx = ((ok as f64) * 0.95).floor() as usize;
    let p95_ms = round1(sorted[p95_idx.min(ok - 1)]);

    let jitter_ms = if ok >= 2 {
        let mut diff_sum = 0.0;
        for w in rtts.windows(2) {
            diff_sum += (w[1] - w[0]).abs();
        }
        Some(round2(diff_sum / (ok - 1) as f64))
    } else {
        None
    };

    UdpStats {
        ok,
        sent: count,
        loss_pct,
        avg_ms: Some(avg_ms),
        p95_ms: Some(p95_ms),
        jitter_ms,
        error: None,
    }
}

/// Classify UDP quality honestly into A / B / C / D / noUDP.
/// Never awards A or B when `ok < 2` or `loss_pct >= 50%`.
pub fn classify_udp_quality(udp: &UdpStats) -> UdpQuality {
    let sent = udp.sent;
    let raw_loss = if udp.loss_pct.is_finite() {
        Some(udp.loss_pct)
    } else {
        None
    };
    let raw_jitter = udp.jitter_ms.filter(|v| v.is_finite());

    let ok = if udp.ok > 0 {
        udp.ok
    } else if sent > 0 && raw_loss.is_some() {
        let loss = raw_loss.unwrap();
        ((sent as f64) * (1.0 - loss / 100.0)).round().max(0.0) as usize
    } else if sent == 0 && raw_jitter.is_some() && raw_loss.map(|l| l < 100.0).unwrap_or(true) {
        // Legacy fixture without explicit sent/ok counts
        2
    } else {
        0
    };

    let loss_pct = raw_loss.unwrap_or_else(|| {
        if sent > 0 {
            round1(((sent.saturating_sub(ok)) as f64 / sent as f64) * 100.0)
        } else {
            100.0
        }
    });

    if (sent > 0 && (ok == 0 || loss_pct >= 100.0)) || (sent == 0 && raw_jitter.is_none()) {
        return UdpQuality {
            grade: UdpGrade::NoUdp,
            reliable: false,
            loss_pct: 100.0,
            jitter_ms: None,
            avg_ms: None,
            ok: 0,
            sent,
        };
    }

    // Fewer than 2 UDP responses or >= 50% loss cannot yield reliable jitter or Grade A/B/C
    if (sent > 0 && ok <= 1) || loss_pct >= 50.0 {
        return UdpQuality {
            grade: UdpGrade::D,
            reliable: false,
            loss_pct,
            jitter_ms: None,
            avg_ms: udp.avg_ms.filter(|v| v.is_finite()),
            ok,
            sent,
        };
    }

    let avg_ms = udp.avg_ms.filter(|v| v.is_finite());
    if loss_pct == 0.0 && raw_jitter.is_some_and(|j| j < 5.0) {
        return UdpQuality {
            grade: UdpGrade::A,
            reliable: true,
            loss_pct,
            jitter_ms: raw_jitter,
            avg_ms,
            ok,
            sent,
        };
    }
    if loss_pct <= 5.0 && raw_jitter.is_some_and(|j| j < 15.0) {
        return UdpQuality {
            grade: UdpGrade::B,
            reliable: true,
            loss_pct,
            jitter_ms: raw_jitter,
            avg_ms,
            ok,
            sent,
        };
    }
    if loss_pct <= 25.0 && raw_jitter.is_some_and(|j| j < 40.0) {
        return UdpQuality {
            grade: UdpGrade::C,
            reliable: true,
            loss_pct,
            jitter_ms: raw_jitter,
            avg_ms,
            ok,
            sent,
        };
    }

    UdpQuality {
        grade: UdpGrade::D,
        reliable: raw_jitter.is_some(),
        loss_pct,
        jitter_ms: raw_jitter,
        avg_ms,
        ok,
        sent,
    }
}

/// Score a node for both general browsing/download and Discord/voice low-jitter UDP pools.
/// Returns `None` if HTTPS liveness failed (`https_ok < 2`).
pub fn score_node(https_ok: usize, https_avg_ms: Option<f64>, dl_mbps: Option<f64>, udp: &UdpStats) -> Option<NodeScores> {
    if https_ok < 2 {
        return None;
    }
    let dl = dl_mbps.unwrap_or(0.0);
    let ttfb = https_avg_ms.unwrap_or(9999.0);
    let has_udp = udp.sent > 0;
    let udp_insufficient = has_udp && udp.ok <= 1;

    // Additional sample completeness penalty when partial UDP responses are received
    let sample_penalty = if has_udp && udp.ok < udp.sent && udp.ok > 0 {
        let missing_ratio = (udp.sent - udp.ok) as f64 / udp.sent as f64;
        missing_ratio * 20.0
    } else {
        0.0
    };

    let udp_loss = if has_udp { udp.loss_pct } else { 25.0 };
    let udp_jitter = if has_udp {
        if udp_insufficient {
            500.0
        } else {
            udp.jitter_ms.unwrap_or(500.0)
        }
    } else {
        80.0
    };
    let udp_p95 = if has_udp {
        if udp_insufficient {
            500.0
        } else {
            udp.p95_ms.unwrap_or(500.0)
        }
    } else {
        ttfb
    };

    let general_score = dl.min(120.0) * 1.4
        - ttfb * 0.25
        - udp_loss * 4.0
        - udp_jitter.min(200.0) * 0.8
        - sample_penalty;

    let discord_score = (if udp_loss == 0.0 && !udp_insufficient {
        100.0
    } else {
        -udp_loss * 6.0
    }) - udp_jitter.min(200.0) * 3.0
        - udp_p95.min(400.0) * 0.6
        + dl.min(100.0) * 0.6
        - sample_penalty * 2.0;

    Some(NodeScores {
        general_score: round1(general_score),
        discord_score: round1(discord_score),
    })
}

fn format_compact_float(v: f64) -> String {
    let rounded = round2(v);
    if (rounded - rounded.round()).abs() < 1e-9 {
        format!("{}", rounded.round() as i64)
    } else {
        let s = format!("{rounded:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Format a human-readable Throne/share-link metric tag prefix without double-stacking prefixes.
pub fn format_node_tag(
    dl_mbps: Option<f64>,
    https_avg_ms: Option<f64>,
    udp: &UdpStats,
    fallback_name: &str,
) -> String {
    let base_name = strip_metric_prefix(fallback_name);
    let dl_str = match dl_mbps {
        Some(v) if v.is_finite() => format!("{}M", format_compact_float(v)),
        _ => "HTTPS".to_string(),
    };
    let q = classify_udp_quality(udp);

    let prefix = if q.grade == UdpGrade::NoUdp {
        let https_part = match https_avg_ms {
            Some(ms) if ms.is_finite() => format!(" | HTTPS {}ms", ms.round() as i64),
            _ => String::new(),
        };
        format!("[noUDP {dl_str}{https_part}]")
    } else if !q.reliable || q.jitter_ms.is_none() {
        format!("[{} {dl_str} | LOSS {}%]", q.grade, q.loss_pct.round() as i64)
    } else if q.loss_pct > 0.0 {
        format!(
            "[{} {dl_str} | JIT {}ms L{}%]",
            q.grade,
            format_compact_float(q.jitter_ms.unwrap()),
            q.loss_pct.round() as i64
        )
    } else {
        format!(
            "[{} {dl_str} | JIT {}ms]",
            q.grade,
            format_compact_float(q.jitter_ms.unwrap())
        )
    };

    format!("{prefix} {base_name}").trim().to_string()
}

pub fn format_node_tag_from_result(stat: &BenchNodeResult, fallback_name: Option<&str>) -> String {
    let name = fallback_name
        .filter(|s| !s.is_empty())
        .unwrap_or(stat.name.as_str());
    format_node_tag(stat.dl_mbps, stat.https_avg_ms, &stat.udp, name)
}

/// Rank benchmarked nodes into General, VLESS, and Discord pools with explicit `discord_fallback`.
pub fn rank_benchmark_results(results: &[BenchNodeResult], top_limit: usize) -> RankedPools {
    let limit = top_limit.max(1);
    let mut alive_nodes: Vec<BenchNodeResult> =
        results.iter().filter(|r| r.alive).cloned().collect();
    alive_nodes.sort_by(|a, b| b.general_score.total_cmp(&a.general_score));

    let fast_pool: Vec<BenchNodeResult> = alive_nodes
        .iter()
        .filter(|r| r.dl_mbps.unwrap_or(0.0) > 5.0)
        .cloned()
        .collect();
    let primary_pool = if fast_pool.is_empty() {
        alive_nodes.clone()
    } else {
        fast_pool
    };

    let mut ranked_general = primary_pool.clone();
    ranked_general.sort_by(|a, b| b.general_score.total_cmp(&a.general_score));

    let mut ranked_discord: Vec<BenchNodeResult> = primary_pool
        .into_iter()
        .filter(|r| r.udp.sent > 0 && r.udp.ok >= 2 && r.udp.loss_pct <= 10.0)
        .collect();
    ranked_discord.sort_by(|a, b| b.discord_score.total_cmp(&a.discord_score));

    let discord_fallback = ranked_discord.is_empty() && !ranked_general.is_empty();
    let discord_fallback_reason = if discord_fallback {
        Some(
            "No alive node passed the UDP STUN filter (ok >= 2, loss <= 10%); fell back to general pool."
                .to_string(),
        )
    } else {
        None
    };

    let top_discord_nodes = if ranked_discord.is_empty() {
        ranked_general.iter().take(limit).cloned().collect()
    } else {
        ranked_discord.iter().take(limit).cloned().collect()
    };
    let top_general_vless_nodes = ranked_general
        .iter()
        .filter(|r| r.protocol == ProxyProtocol::Vless)
        .take(limit)
        .cloned()
        .collect();
    let top_general_all_nodes = ranked_general.iter().take(limit).cloned().collect();

    RankedPools {
        alive_nodes,
        top_discord_nodes,
        top_general_vless_nodes,
        top_general_all_nodes,
        discord_fallback,
        discord_fallback_reason,
    }
}
