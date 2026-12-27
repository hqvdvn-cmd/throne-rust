use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::benchmark::BenchmarkReport;
use crate::cidr::ValveSdrMeta;
use crate::error::Result;
use crate::parser::{strip_metric_prefix, ProxyProtocol};
use crate::paths::{absolutize, ensure_dir, resolve_out_dir};
use crate::scoring::{classify_udp_quality, UdpGrade};
use crate::state::{
    format_duration, udp_stats_from_tracked, HourlyHistoryEntry, HourlyRunStatus, HourlyState,
    SchedulerSnapshot, StatusSnapshot,
};
use crate::throne_db::ThroneProcessInfo;

/// Escape HTML special characters to neutralize XSS in every dynamic slot.
pub fn escape_html(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Apply the same privacy policy to public status, tooltips, and menus.
/// Redact before truncating a label so partial identifiers cannot escape.
pub fn redact_public_text(raw: &str) -> String {
    use std::sync::LazyLock;
    static PATTERNS: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
        [
            (r"(?i)[a-z][a-z0-9+.-]*://\S+", "[node hidden]"),
            (r"(?i)\bBearer\s+\S+", "Bearer [secret hidden]"),
            (
                r#"(?i)([?&](?:token|secret|password|pass|passwd|key|api[_-]?key|access[_-]?token|auth|pbk|sid|obfs-password)=)[^&\s"'<>]+"#,
                "${1}[secret hidden]",
            ),
            (
                r#"(?i)\b(token|secret|password|obfs-password|pbk)\s*[:=]\s*["']?[^\s"',;}\]]+["']?"#,
                "${1}=[secret hidden]",
            ),
            (r"(?i)\b[^\s/@:]+:[^\s/@]+@", "[credentials hidden]@"),
            // Spaces are valid inside paths. Preserve the diagnostic after ": ".
            (
                r#"(?i)(?:[a-z]:[\\/]|\\\\|/(?:users|home)/)[^:"<>|\r\n]*"#,
                "[path hidden]",
            ),
            (
                r"(?i)[a-f0-9]{8}(?:-?[a-f0-9]{4}){3}-?[a-f0-9]{12}",
                "[id hidden]",
            ),
            (r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", "[address hidden]"),
        ]
        .into_iter()
        .map(|(pattern, replacement)| (Regex::new(pattern).unwrap(), replacement))
        .collect()
    });
    let text = crate::state::sanitize_log_token(raw);
    let text = PATTERNS.iter().fold(text, |text, (re, replacement)| {
        re.replace_all(&text, *replacement).into_owned()
    });
    // Validate whole IPv6 candidates. In particular, "d::" and "::E" inside
    // std::io::Error are not addresses, nor is a standalone separator.
    static IPV6: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)(?:(?:[a-f0-9]{1,4}:){2,}[a-f0-9:]*|[a-f0-9]{0,4}::[a-f0-9:]*)(?:%[\w.-]+)?",
        )
        .unwrap()
    });
    IPV6.replace_all(&text, |caps: &regex::Captures<'_>| {
        let m = caps.get(0).unwrap();
        let token = m.as_str();
        let ip = token.split('%').next().unwrap();
        let embedded = text[..m.start()].ends_with(char::is_alphanumeric)
            || text[m.end()..].starts_with(char::is_alphanumeric);
        if ip == "::" || (embedded && !ip.contains(|c: char| c.is_ascii_digit())) {
            return token.to_string();
        }
        if ip.parse::<std::net::Ipv6Addr>().is_ok() {
            return "[address hidden]".to_string();
        }
        // Keep a trailing diagnostic colon, or a label ending in a hex letter.
        if ip
            .strip_suffix(':')
            .is_some_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok())
        {
            return "[address hidden]:".to_string();
        }
        if let Some((_, address)) = ip.split_once(':') {
            if address.parse::<std::net::Ipv6Addr>().is_ok() {
                return "[address hidden]".to_string();
            }
        }
        token.to_string()
    })
    .into_owned()
}

/// Strip proxy URIs, UUIDs, Bearer tokens, userinfo credentials, and query/key-value secrets
/// while preserving legitimate local diagnostic info (such as target domains like `discord.com`,
/// local DNS IPs like `1.1.1.1`, or adapter names in Doctor checks).
pub fn redact_secrets_preserving_local_diagnostics(raw: &str) -> String {
    use std::sync::LazyLock;
    static SECRET_PATTERNS: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
        [
            (
                r"(?i)(?:vless|hysteria2|hy2|vmess|trojan|ss|ssr|tuic)://\S+",
                "[node hidden]",
            ),
            (r"(?i)\bBearer\s+\S+", "Bearer [secret hidden]"),
            (
                r#"(?i)([?&](?:token|secret|password|pass|passwd|key|api[_-]?key|access[_-]?token|auth|pbk|sid|obfs-password)=)[^&\s"'<>]+"#,
                "${1}[secret hidden]",
            ),
            (
                r#"(?i)\b(token|secret|password|obfs-password|pbk)\s*[:=]\s*["']?[^\s"',;}\]]+["']?"#,
                "${1}=[secret hidden]",
            ),
            (r"(?i)\b[^\s/@:]+:[^\s/@]+@", "[credentials hidden]@"),
            (
                r"(?i)[a-f0-9]{8}(?:-?[a-f0-9]{4}){3}-?[a-f0-9]{12}",
                "[id hidden]",
            ),
        ]
        .into_iter()
        .map(|(pattern, replacement)| (Regex::new(pattern).unwrap(), replacement))
        .collect()
    });
    let text = crate::state::sanitize_log_token(raw);
    SECRET_PATTERNS.iter().fold(text, |text, (re, replacement)| {
        re.replace_all(&text, *replacement).into_owned()
    })
}

/// Mask userinfo, query string, and fragment from a subscription URL for public/UI display
/// (e.g. `https://user:pass@host/path?token=abc` -> `https://***@host/path?***`), while keeping
/// host and path readable. Falls back to [`redact_public_text`] if unparseable.
pub fn mask_subscription_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return redact_public_text(trimmed);
    };
    let scheme = parsed.scheme();
    let Some(host) = parsed.host_str() else {
        return redact_public_text(trimmed);
    };
    let has_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
    let userinfo = if has_userinfo { "***@" } else { "" };
    let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = parsed.path();
    let query_part = if parsed.query().is_some() { "?***" } else { "" };
    format!("{scheme}://{userinfo}{host}{port_part}{path}{query_part}")
}

fn public_node_name(raw_name: &str) -> String {
    let redacted = redact_public_text(raw_name);
    let stripped = strip_metric_prefix(&redacted);
    if stripped.is_empty() {
        "unnamed".to_string()
    } else {
        stripped
    }
}

fn fmt_utc_short(iso: Option<&str>) -> String {
    let Some(s) = iso else {
        return "&mdash;".to_string();
    };
    let Ok(ts) = DateTime::parse_from_rfc3339(s) else {
        return "&mdash;".to_string();
    };
    let formatted = ts.with_timezone(&Utc).format("%Y-%m-%d %H:%M UTC").to_string();
    escape_html(&formatted)
}

fn fmt_short_date(iso: &str) -> String {
    let Ok(ts) = DateTime::parse_from_rfc3339(iso) else {
        return String::new();
    };
    ts.with_timezone(&Utc).format("%m-%d %H:%M").to_string()
}

fn render_grade_badge(grade: UdpGrade) -> String {
    let cls = match grade {
        UdpGrade::A => "grade-a",
        UdpGrade::B => "grade-b",
        UdpGrade::C | UdpGrade::D => "grade-c",
        UdpGrade::NoUdp => "grade-noudp",
    };
    format!(
        "<span class=\"grade {cls}\">{}</span>",
        escape_html(grade.as_str())
    )
}

fn render_status_label(status: HourlyRunStatus) -> &'static str {
    match status {
        HourlyRunStatus::Ok => "Healthy",
        HourlyRunStatus::Degraded => "Degraded",
        HourlyRunStatus::NoNetwork => "No-Network",
        HourlyRunStatus::Empty => "No data",
    }
}

fn status_class(status: HourlyRunStatus) -> &'static str {
    match status {
        HourlyRunStatus::Ok => "healthy",
        HourlyRunStatus::Degraded => "degraded",
        HourlyRunStatus::NoNetwork => "no-network",
        HourlyRunStatus::Empty => "empty",
    }
}

fn build_trend_svg(history: &[HourlyHistoryEntry]) -> String {
    let slice = if history.len() > 48 {
        &history[history.len() - 48..]
    } else {
        history
    };
    if slice.is_empty() {
        return "<div class=\"empty-box\">No run history yet. Run <code>throne-sdr hourly</code> to populate the trend.</div>".to_string();
    }

    let width = 760.0_f64;
    let height = 210.0_f64;
    let (pad_top, pad_right, pad_bottom, pad_left) = (20.0, 20.0, 42.0, 44.0);
    let plot_w = width - pad_left - pad_right;
    let plot_h = height - pad_top - pad_bottom;

    let max_tested = slice
        .iter()
        .map(|p| p.tested_count.max(p.alive_count))
        .max()
        .unwrap_or(1)
        .max(1);
    let y_max = (max_tested as f64 / 5.0).ceil() * 5.0;

    let x_at = |i: usize| -> f64 {
        if slice.len() == 1 {
            pad_left + plot_w / 2.0
        } else {
            pad_left + (i as f64 / (slice.len() - 1) as f64) * plot_w
        }
    };
    let y_at = |val: f64| -> f64 { pad_top + plot_h - (val.max(0.0) / y_max) * plot_h };

    let alive_coords: Vec<(f64, f64)> = slice
        .iter()
        .enumerate()
        .map(|(i, p)| (x_at(i), y_at(p.alive_count as f64)))
        .collect();
    let tested_coords: Vec<(f64, f64)> = slice
        .iter()
        .enumerate()
        .map(|(i, p)| (x_at(i), y_at(p.tested_count as f64)))
        .collect();

    let path_for = |coords: &[(f64, f64)]| -> String {
        coords
            .iter()
            .enumerate()
            .map(|(i, (x, y))| format!("{}{x:.1},{y:.1}", if i == 0 { "M" } else { "L" }))
            .collect::<Vec<_>>()
            .join(" ")
    };

    let alive_path = path_for(&alive_coords);
    let tested_path = path_for(&tested_coords);
    let area_path = if alive_coords.len() > 1 {
        let last_x = alive_coords.last().unwrap().0;
        let first_x = alive_coords[0].0;
        let base_y = pad_top + plot_h;
        format!("{alive_path} L{last_x:.1},{base_y:.1} L{first_x:.1},{base_y:.1} Z")
    } else {
        String::new()
    };

    let ticks = [0usize, (y_max / 2.0).round() as usize, y_max as usize];
    let grid: String = ticks
        .iter()
        .map(|tick| {
            let y = y_at(*tick as f64);
            format!(
                "<line x1=\"{pad_left}\" y1=\"{y:.1}\" x2=\"{}\" y2=\"{y:.1}\" class=\"grid-line\" /><text x=\"{}\" y=\"{:.1}\" text-anchor=\"end\" class=\"axis-label\">{tick}</text>",
                width - pad_right,
                pad_left - 10.0,
                y + 4.0
            )
        })
        .collect();

    let radius = if slice.len() > 24 { "2.8" } else { "4" };
    let dots: String = slice
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let (x, y) = alive_coords[i];
            let cls = match p.status {
                HourlyRunStatus::NoNetwork => "dot-danger",
                HourlyRunStatus::Degraded => "dot-warn",
                _ => "dot-alive",
            };
            let ts_short = fmt_short_date(&p.checked_at_utc);
            let label = format!(
                "{ts_short} - {}/{} alive ({})",
                p.alive_count,
                p.tested_count,
                p.status.as_str()
            );
            format!(
                "<circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"{radius}\" class=\"{cls}\"><title>{}</title></circle>",
                escape_html(&label)
            )
        })
        .collect();

    let first_lbl = escape_html(&fmt_short_date(&slice[0].checked_at_utc));
    let last_lbl = escape_html(&fmt_short_date(&slice.last().unwrap().checked_at_utc));

    format!(
        "<svg viewBox=\"0 0 {width} {height}\" class=\"trend-svg\" role=\"img\" aria-label=\"Alive nodes over the last {} checks\">{grid}{}{}{}{dots}<text x=\"{pad_left}\" y=\"{}\" text-anchor=\"start\" class=\"axis-label\">{first_lbl}</text><text x=\"{}\" y=\"{}\" text-anchor=\"end\" class=\"axis-label\">{last_lbl}</text></svg>",
        slice.len(),
        if tested_coords.len() > 1 {
            format!("<path d=\"{tested_path}\" class=\"tested-line\" />")
        } else {
            String::new()
        },
        if !area_path.is_empty() {
            format!("<path d=\"{area_path}\" class=\"alive-area\" />")
        } else {
            String::new()
        },
        if alive_coords.len() > 1 {
            format!("<path d=\"{alive_path}\" class=\"alive-line\" />")
        } else {
            String::new()
        },
        height - 12.0,
        width - pad_right,
        height - 12.0,
    )
}

struct DisplayNode {
    name: String,
    kind: String,
    alive: bool,
    offline_preserved: bool,
    dl_mbps: Option<f64>,
    https_avg_ms: Option<f64>,
    udp_loss_pct: Option<f64>,
    udp_grade: UdpGrade,
    exit_country: String,
    sort_score: f64,
}

pub struct StatusHtmlInput<'a> {
    pub state: Option<&'a HourlyState>,
    pub bench: Option<&'a BenchmarkReport>,
    pub valve_meta: Option<&'a ValveSdrMeta>,
    pub scheduler: Option<&'a SchedulerSnapshot>,
    pub throne_process: Option<&'a ThroneProcessInfo>,
    pub active_profile_name: Option<&'a str>,
    pub generated_at_utc: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusHtmlResult {
    pub html_path: PathBuf,
    pub bytes: usize,
}

/// Render a zero-script, strict-CSP static HTML status page from `StatusHtmlInput`.
pub fn render_status_html(input: &StatusHtmlInput<'_>) -> String {
    let generated_owned = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let generated_at = input.generated_at_utc.unwrap_or(&generated_owned);

    let history = input.state.map(|s| s.history.as_slice()).unwrap_or(&[]);
    let last_summary = input.state.and_then(|s| s.last_summary.as_ref());
    let overall_status = input
        .state
        .map(|s| s.last_status)
        .unwrap_or_else(|| crate::state::benchmark_status(input.bench));

    let matching_bench = input.bench.filter(|b| {
        // An outage advances the attempt timestamp, but not the node measurements.
        overall_status != HourlyRunStatus::NoNetwork
            && input.state.is_none_or(|s| s.nodes.is_empty() || s.last_attempt_at_utc == b.benchmarked_at_utc)
    });
    let mut display_nodes: Vec<DisplayNode> = if let Some(b) = matching_bench {
        b.all_results
            .iter()
            .map(|r| {
                let q = classify_udp_quality(&r.udp);
                let country: String = r
                    .exit_country
                    .chars()
                    .filter(|c| c.is_ascii_alphabetic())
                    .take(4)
                    .collect::<String>()
                    .to_ascii_uppercase();
                DisplayNode {
                    name: public_node_name(&r.name),
                    kind: match r.protocol {
                        ProxyProtocol::Hysteria2 => "HY2".to_string(),
                        ProxyProtocol::Vless => "VLESS".to_string(),
                        ProxyProtocol::Trojan => "TROJAN".to_string(),
                        ProxyProtocol::Shadowsocks => "SS".to_string(),
                        ProxyProtocol::Vmess => "VMESS".to_string(),
                        ProxyProtocol::Tuic => "TUIC".to_string(),
                    },
                    alive: r.alive,
                    offline_preserved: r.name.to_ascii_uppercase().starts_with("[OFFLINE]"),
                    dl_mbps: r.dl_mbps,
                    https_avg_ms: r.https_avg_ms,
                    udp_loss_pct: Some(r.udp.loss_pct),
                    udp_grade: q.grade,
                    exit_country: country,
                    sort_score: if r.general_score > -1.0 {
                        r.general_score
                    } else {
                        r.dl_mbps.unwrap_or(-1.0)
                    },
                }
            })
            .collect()
    } else if let Some(st) = input.state {
        st.nodes
            .values()
            .map(|n| {
                let udp = udp_stats_from_tracked(n);
                let q = classify_udp_quality(&udp);
                let country: String = n
                    .exit_country
                    .chars()
                    .filter(|c| c.is_ascii_alphabetic())
                    .take(4)
                    .collect::<String>()
                    .to_ascii_uppercase();
                DisplayNode {
                    name: public_node_name(&n.name),
                    kind: match n.protocol {
                        ProxyProtocol::Hysteria2 => "HY2".to_string(),
                        ProxyProtocol::Vless => "VLESS".to_string(),
                        ProxyProtocol::Trojan => "TROJAN".to_string(),
                        ProxyProtocol::Shadowsocks => "SS".to_string(),
                        ProxyProtocol::Vmess => "VMESS".to_string(),
                        ProxyProtocol::Tuic => "TUIC".to_string(),
                    },
                    alive: n.alive,
                    offline_preserved: n.name.to_ascii_uppercase().starts_with("[OFFLINE]"),
                    dl_mbps: n.dl_mbps,
                    https_avg_ms: n.https_avg_ms,
                    udp_loss_pct: n.udp_loss_pct,
                    udp_grade: q.grade,
                    exit_country: country,
                    sort_score: n.dl_mbps.unwrap_or(-1.0),
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    display_nodes.sort_by(|a, b| {
        b.alive
            .cmp(&a.alive)
            .then_with(|| b.sort_score.total_cmp(&a.sort_score))
    });

    let counts = matching_bench.or(input.bench.filter(|_| input.state.is_none()));
    let alive_count = last_summary
        .map(|s| s.alive_count)
        .or_else(|| counts.map(|b| b.alive_count))
        .unwrap_or_else(|| display_nodes.iter().filter(|n| n.alive).count());
    let tested_count = last_summary
        .map(|s| s.tested_count)
        .or_else(|| counts.map(|b| b.tested_count))
        .unwrap_or(display_nodes.len());
    let dead_count = tested_count.saturating_sub(alive_count);
    let alive_pct = if tested_count > 0 {
        ((alive_count as f64 / tested_count as f64) * 100.0)
            .round()
            .clamp(0.0, 100.0) as u32
    } else {
        0
    };

    let duration_sec = last_summary
        .and_then(|s| s.duration_sec)
        .or_else(|| input.bench.map(|b| b.duration_sec));
    let mode = last_summary
        .map(|s| s.mode.as_str())
        .or_else(|| input.bench.map(|b| b.mode.as_str()))
        .unwrap_or("hourly");
    let last_checked_utc = input
        .state
        .map(|s| s.last_attempt_at_utc.as_str())
        .or_else(|| input.bench.map(|b| b.benchmarked_at_utc.as_str()));
    let revived_count = last_summary.map(|s| s.revived_count).unwrap_or(0);
    let fallen_count = last_summary.map(|s| s.fallen_count).unwrap_or(0);
    let best_node = display_nodes.iter().find(|n| n.alive && overall_status == HourlyRunStatus::Ok);

    let next_run = input
        .scheduler
        .and_then(|s| s.next_run_time.as_deref())
        .unwrap_or("Not scheduled");
    let running = input.throne_process.map(|p| p.running).unwrap_or(false);
    let gui_stale = input.throne_process.map(|p| p.gui_stale).unwrap_or(false);
    let active_profile = input
        .active_profile_name
        .unwrap_or(if running {
            "Throne is running"
        } else {
            "Profile not reported"
        });

    let health_detail = match overall_status {
        HourlyRunStatus::NoNetwork => {
            "Direct bypass failed. Existing configs and alive-node history were preserved.".to_string()
        }
        HourlyRunStatus::Degraded => {
            "Direct internet is reachable, but no proxy node passed the last check. Existing configs were preserved.".to_string()
        }
        HourlyRunStatus::Ok => format!("{alive_count} of {tested_count} nodes are ready for traffic."),
        HourlyRunStatus::Empty => "Run an hourly check to create the first report.".to_string(),
    };

    let mut warnings = Vec::new();
    if let Some(b) = matching_bench {
        if b.discord_fallback {
            warnings.push(redact_public_text(
                b.discord_fallback_reason
                    .as_deref()
                    .unwrap_or("Discord UDP pool unavailable. General pool used as fallback."),
            ));
        }
    }

    let cached = overall_status == HourlyRunStatus::NoNetwork;
    let node_rows_html = if display_nodes.is_empty() {
        "<tr><td colspan=\"7\" class=\"empty-row\">No benchmarked nodes recorded yet.</td></tr>"
            .to_string()
    } else {
        display_nodes
            .iter()
            .enumerate()
            .map(|(idx, n)| {
                let state_badge = if cached {
                    "<span class=\"state grade-c\">CACHED</span>"
                } else if n.offline_preserved || !n.alive {
                    "<span class=\"state state-offline\">OFFLINE</span>"
                } else {
                    "<span class=\"state state-alive\">ALIVE</span>"
                };
                let dl_cell = n
                    .dl_mbps
                    .map(|m| format!("{} Mbps", escape_html(&format!("{m}"))))
                    .unwrap_or_else(|| "&mdash;".to_string());
                let https_cell = n
                    .https_avg_ms
                    .map(|ms| format!("{} ms", ms.round() as i64))
                    .unwrap_or_else(|| "&mdash;".to_string());
                let loss_cell = n
                    .udp_loss_pct
                    .map(|l| format!("{}%", escape_html(&format!("{l}"))))
                    .unwrap_or_else(|| "&mdash;".to_string());
                let loc_part = if n.exit_country.is_empty() {
                    String::new()
                } else {
                    format!(" · {}", escape_html(&n.exit_country))
                };
                format!(
                    "<tr class=\"{}\"><td class=\"rank\">{}</td><td><div class=\"node-name\">{}</div><div class=\"node-type\">{}{loc_part}</div></td><td>{}</td><td class=\"numeric\">{dl_cell}</td><td class=\"numeric\">{https_cell}</td><td class=\"numeric\">{loss_cell}</td><td>{state_badge}</td></tr>",
                    if n.alive { "" } else { "row-offline" },
                    idx + 1,
                    escape_html(&n.name),
                    escape_html(&n.kind),
                    render_grade_badge(n.udp_grade),
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };

    let mut diff_items = Vec::new();
    if let Some(ls) = last_summary {
        for v in ls.revived_sample.iter().take(4) {
            diff_items.push(format!(
                "<li class=\"diff-up\"><span>+</span>{}</li>",
                escape_html(&redact_public_text(v))
            ));
        }
        for v in ls.fallen_sample.iter().take(4) {
            diff_items.push(format!(
                "<li class=\"diff-down\"><span>−</span>{}</li>",
                escape_html(&redact_public_text(v))
            ));
        }
    }
    let transitions = if diff_items.is_empty() {
        "<div class=\"empty-box\">No node transitions in the last run.</div>".to_string()
    } else {
        format!("<ul class=\"diff-list\">{}</ul>", diff_items.join(""))
    };

    let warnings_html = if warnings.is_empty() {
        String::new()
    } else {
        format!(
            "<div class=\"warning-stack\">{}</div>",
            warnings
                .iter()
                .map(|w| format!("<div class=\"warning\"><strong>NOTICE</strong>{}</div>", escape_html(w)))
                .collect::<Vec<_>>()
                .join("")
        )
    };

    let best_kpi_val = best_node
        .and_then(|n| n.dl_mbps)
        .map(|m| format!("{} Mbps", escape_html(&format!("{m}"))))
        .unwrap_or_else(|| "&mdash;".to_string());
    let best_kpi_sub = match best_node {
        Some(n) => {
            let latency_txt = match n.https_avg_ms {
                Some(ms) => format!("{} ms HTTPS", ms.round() as i64),
                None => "no HTTPS latency".to_string(),
            };
            format!("{} · {latency_txt}", escape_html(&n.name))
        }
        None => "No alive node".to_string(),
    };
    let valve_suffix = input
        .valve_meta
        .map(|vm| format!(" · {} Valve CIDRs", vm.total_cidrs))
        .unwrap_or_default();
    let run_count = input
        .state
        .map(|s| s.run_count as usize)
        .unwrap_or(history.len());

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>throne-sdr-toolkit — Status Report</title>
<style>
  :root {{ --bg:#0e131a; --surface:#151c25; --surface-raised:#1b2430; --line:#2b3847; --text:#edf3f8; --muted:#91a0b0; --accent:#7dc4ff; --accent-soft:rgba(125,196,255,.13); --ok:#5bd18b; --ok-soft:rgba(91,209,139,.14); --warn:#efb75b; --warn-soft:rgba(239,183,91,.14); --danger:#ff7f86; --danger-soft:rgba(255,127,134,.14); --purple:#c3a1ff; --purple-soft:rgba(195,161,255,.14); }}
  @media (prefers-color-scheme: light) {{ :root {{ --bg:#f4f7fa; --surface:#fff; --surface-raised:#f8fafc; --line:#d7e0e8; --text:#18222d; --muted:#5e6f80; --accent:#1769aa; --accent-soft:rgba(23,105,170,.10); --ok:#16794c; --ok-soft:rgba(22,121,76,.11); --warn:#9a6400; --warn-soft:rgba(154,100,0,.11); --danger:#b4232d; --danger-soft:rgba(180,35,45,.10); --purple:#7046b7; --purple-soft:rgba(112,70,183,.10); }} }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:30px 18px 48px; background:var(--bg); color:var(--text); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif; }}
  .page {{ max-width:1100px; margin:0 auto; }}
  .masthead {{ display:flex; align-items:flex-end; justify-content:space-between; gap:18px; padding-bottom:18px; border-bottom:1px solid var(--line); }}
  h1 {{ margin:0; font-size:21px; letter-spacing:-.02em; font-weight:700; }} .eyebrow {{ margin:0 0 5px; color:var(--accent); font-size:11px; font-weight:700; letter-spacing:.12em; text-transform:uppercase; }} .meta {{ margin-top:5px; color:var(--muted); font-size:12px; }} .report-meta {{ color:var(--muted); font-size:12px; text-align:right; white-space:nowrap; }}
  .health {{ display:flex; align-items:flex-start; gap:14px; margin:22px 0 16px; padding:18px 20px; border:1px solid var(--line); border-left:4px solid var(--accent); border-radius:12px; background:var(--surface); }} .health.healthy {{ border-left-color:var(--ok); }} .health.degraded {{ border-left-color:var(--warn); }} .health.no-network {{ border-left-color:var(--danger); }} .health.empty {{ border-left-color:var(--muted); }} .health-dot {{ width:11px; height:11px; margin-top:6px; border-radius:50%; background:var(--accent); box-shadow:0 0 0 5px var(--accent-soft); flex:0 0 auto; }} .healthy .health-dot {{ background:var(--ok); box-shadow:0 0 0 5px var(--ok-soft); }} .degraded .health-dot {{ background:var(--warn); box-shadow:0 0 0 5px var(--warn-soft); }} .no-network .health-dot {{ background:var(--danger); box-shadow:0 0 0 5px var(--danger-soft); }} .health h2 {{ margin:0; font-size:18px; letter-spacing:-.015em; }} .health p {{ margin:3px 0 0; color:var(--muted); }} .health-side {{ margin-left:auto; color:var(--muted); font-size:12px; text-align:right; white-space:nowrap; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin-bottom:16px; }} .card {{ min-width:0; padding:17px 18px; border:1px solid var(--line); border-radius:12px; background:var(--surface); }} .kpi-label {{ color:var(--muted); font-size:11px; font-weight:700; letter-spacing:.1em; text-transform:uppercase; }} .kpi-value {{ margin:5px 0 2px; font-size:25px; font-weight:700; letter-spacing:-.03em; font-variant-numeric:tabular-nums; }} .kpi-sub {{ color:var(--muted); font-size:12px; overflow-wrap:anywhere; }} .meter {{ height:5px; margin-top:10px; overflow:hidden; border-radius:99px; background:var(--surface-raised); }} .meter > span {{ display:block; height:100%; border-radius:inherit; background:var(--ok); }}
  .content-grid {{ display:grid; grid-template-columns:minmax(0,1.7fr) minmax(250px,.8fr); gap:12px; margin-bottom:16px; }} .card-title {{ display:flex; align-items:baseline; justify-content:space-between; gap:10px; margin-bottom:12px; }} .card-title h2 {{ margin:0; font-size:15px; }} .card-title span {{ color:var(--muted); font-size:12px; }}
  .trend-svg {{ display:block; width:100%; height:auto; }} .grid-line {{ stroke:var(--line); stroke-width:1; stroke-dasharray:3 4; }} .axis-label {{ fill:var(--muted); font:11px ui-monospace,SFMono-Regular,Consolas,monospace; }} .tested-line {{ fill:none; stroke:var(--muted); stroke-width:1.5; stroke-dasharray:5 4; opacity:.7; }} .alive-line {{ fill:none; stroke:var(--accent); stroke-width:2.5; stroke-linecap:round; stroke-linejoin:round; }} .alive-area {{ fill:var(--accent-soft); }} .dot-alive {{ fill:var(--accent); }} .dot-warn {{ fill:var(--warn); }} .dot-danger {{ fill:var(--danger); }} .legend {{ display:flex; gap:14px; color:var(--muted); font-size:11px; }} .legend i {{ display:inline-block; width:16px; margin-right:4px; border-top:2px solid currentColor; vertical-align:middle; }} .legend .dashed i {{ border-top-style:dashed; }}
  .diff-list {{ list-style:none; display:grid; gap:8px; padding:0; margin:0; }} .diff-list li {{ display:flex; gap:8px; padding:8px 9px; overflow-wrap:anywhere; border-radius:7px; background:var(--surface-raised); font-size:12px; }} .diff-list li span {{ font-weight:800; }} .diff-up {{ color:var(--ok); border-left:3px solid var(--ok); }} .diff-down {{ color:var(--danger); border-left:3px solid var(--danger); }}
  .node-card {{ padding:0; overflow:hidden; }} .node-card .card-title {{ margin:0; padding:17px 18px 12px; }} .table-wrap {{ overflow-x:auto; }} table {{ width:100%; border-collapse:collapse; font-size:13px; }} th {{ padding:9px 13px; border-top:1px solid var(--line); border-bottom:1px solid var(--line); color:var(--muted); font-size:10px; font-weight:700; letter-spacing:.09em; text-align:left; text-transform:uppercase; white-space:nowrap; }} td {{ padding:11px 13px; border-bottom:1px solid var(--line); vertical-align:middle; }} tbody tr:last-child td {{ border-bottom:0; }} tbody tr:hover {{ background:var(--surface-raised); }} .row-offline {{ opacity:.62; }} .rank,.numeric {{ color:var(--muted); font-variant-numeric:tabular-nums; text-align:right; white-space:nowrap; }} .rank {{ width:48px; }} .node-name {{ max-width:300px; overflow-wrap:anywhere; font-weight:650; }} .node-type {{ margin-top:2px; color:var(--muted); font-size:11px; }} .grade,.state {{ display:inline-block; min-width:42px; padding:2px 7px; border-radius:5px; font-size:10px; font-weight:800; letter-spacing:.04em; text-align:center; }} .grade-a,.state-alive {{ color:var(--ok); background:var(--ok-soft); }} .grade-b {{ color:var(--accent); background:var(--accent-soft); }} .grade-c {{ color:var(--warn); background:var(--warn-soft); }} .grade-noudp {{ color:var(--purple); background:var(--purple-soft); }} .state-offline {{ color:var(--danger); background:var(--danger-soft); }}
  .warning-stack {{ display:grid; gap:8px; margin-bottom:16px; }} .warning {{ padding:10px 13px; border:1px solid var(--warn); border-radius:8px; background:var(--warn-soft); color:var(--text); font-size:12px; }} .warning strong {{ margin-right:8px; color:var(--warn); font-size:10px; letter-spacing:.1em; }} .empty-box,.empty-row {{ color:var(--muted); text-align:center; }} .empty-box {{ padding:23px 12px; border-radius:8px; background:var(--surface-raised); font-size:12px; }} .empty-row {{ padding:24px; }} footer {{ display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-top:18px; padding-top:14px; border-top:1px solid var(--line); color:var(--muted); font-size:11px; }}
  @media (max-width:850px) {{ .kpis {{ grid-template-columns:repeat(2,minmax(0,1fr)); }} .content-grid {{ grid-template-columns:1fr; }} .report-meta {{ text-align:left; }} .masthead {{ align-items:flex-start; flex-direction:column; }} }}
  .warning,.kpi-value {{ overflow-wrap:anywhere; }} .legend > span:first-child {{ color:var(--accent); }}
  @media (max-width:560px) {{ body {{ padding:20px 11px 32px; }} .kpis {{ gap:8px; }} .card:not(.node-card) {{ padding:14px; }} .kpi-value {{ font-size:21px; }} .health {{ padding:15px; }} .health-side {{ display:none; }} th,td {{ padding-left:9px; padding-right:9px; }} .card-title {{ flex-wrap:wrap; }} }}
  @media (max-width:360px) {{ .kpis {{ grid-template-columns:1fr; }} }}
</style>
</head>
<body>
<main class="page">
  <header class="masthead"><div><p class="eyebrow">Operations snapshot</p><h1>throne-sdr-toolkit</h1><p class="meta">Static node health report · {mode} mode · {run_count} recorded checks</p></div><div class="report-meta">Generated {gen_short}<br>Last check {last_short}</div></header>
  <section class="health {status_cls}" aria-label="Overall health"><span class="health-dot" aria-hidden="true"></span><div><h2>{status_lbl}</h2><p>{health_det}</p>{stale_line}</div><div class="health-side">{alive_pct}% available<br>{dur_str} last run</div></section>
  <section class="kpis" aria-label="Key metrics">
    <article class="card"><div class="kpi-label">Alive nodes</div><div class="kpi-value">{alive_count} / {tested_count}</div><div class="kpi-sub">{dead_count} offline · {alive_pct}% available</div><div class="meter"><span style="width:{alive_pct}%"></span></div></article>
    <article class="card"><div class="kpi-label">Best route</div><div class="kpi-value">{best_kpi_val}</div><div class="kpi-sub">{best_kpi_sub}</div></article>
    <article class="card"><div class="kpi-label">Last check</div><div class="kpi-value">{last_short}</div><div class="kpi-sub">Next scheduled run · {next_run}</div></article>
    <article class="card"><div class="kpi-label">Active profile</div><div class="kpi-value">{active_state}</div><div class="kpi-sub">{active_prof}{valve_suffix}</div></article>
  </section>
  {warnings_html}
  <section class="content-grid"><article class="card"><div class="card-title"><h2>Availability trend</h2><div class="legend"><span><i></i>alive</span><span class="dashed"><i></i>tested</span></div></div>{trend_svg}</article><article class="card"><div class="card-title"><h2>Last run changes</h2><span>+{revived_count} / −{fallen_count}</span></div>{transitions}</article></section>
  <section class="card node-card"><div class="card-title"><h2>Ranked nodes</h2><span>{node_total} monitored · public labels only</span></div><div class="table-wrap"><table><thead><tr><th class="rank">#</th><th>Node</th><th>UDP</th><th class="numeric">Speed</th><th class="numeric">HTTPS</th><th class="numeric">Loss</th><th>State</th></tr></thead><tbody>{node_rows_html}</tbody></table></div></section>
  <footer><span>Zero-dependency static report · no scripts · no network requests</span><span>IP addresses, UUIDs, proxy URIs, and local paths are excluded</span></footer>
</main>
</body>
</html>
"#,
        mode = escape_html(&redact_public_text(mode)),
        run_count = run_count,
        gen_short = fmt_utc_short(Some(generated_at)),
        last_short = fmt_utc_short(last_checked_utc),
        status_cls = status_class(overall_status),
        status_lbl = escape_html(render_status_label(overall_status)),
        health_det = escape_html(&health_detail),
        stale_line = if gui_stale {
            "<p class=\"meta\">Throne GUI is stale. Restart it to load new or revived nodes.</p>"
        } else {
            ""
        },
        alive_pct = alive_pct,
        dur_str = escape_html(&format_duration(duration_sec)),
        alive_count = alive_count,
        tested_count = tested_count,
        dead_count = dead_count,
        best_kpi_val = best_kpi_val,
        best_kpi_sub = best_kpi_sub,
        next_run = escape_html(&redact_public_text(next_run)),
        active_state = match input.throne_process { Some(p) if p.running => "Running", Some(_) => "Stopped", None => "Unknown" },
        active_prof = escape_html(&redact_public_text(active_profile)),
        valve_suffix = escape_html(&valve_suffix),
        warnings_html = warnings_html,
        trend_svg = build_trend_svg(history),
        revived_count = revived_count,
        fallen_count = fallen_count,
        transitions = transitions,
        node_total = display_nodes.len(),
        node_rows_html = node_rows_html,
    )
}

fn with_status_input<T>(
    snapshot: &StatusSnapshot,
    out_dir: Option<&Path>,
    render: impl FnOnce(&StatusHtmlInput<'_>) -> T,
) -> T {
    let resolved_out = resolve_out_dir(out_dir);
    let state = crate::state::read_hourly_state(&resolved_out);
    let bench: Option<BenchmarkReport> = fs::read_to_string(resolved_out.join("benchmark-latest.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let valve_meta: Option<ValveSdrMeta> = fs::read_to_string(resolved_out.join("valve-sdr-meta.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    render(&StatusHtmlInput {
        state: state.as_ref(),
        bench: bench.as_ref(),
        valve_meta: valve_meta.as_ref(),
        scheduler: Some(&snapshot.scheduler),
        throne_process: Some(&snapshot.throne_process),
        active_profile_name: None,
        generated_at_utc: Some(&snapshot.generated_at_utc),
    })
}

/// Render disk artifacts with the process and scheduler context from the snapshot.
pub fn render_status_html_from_snapshot(snapshot: &StatusSnapshot, out_dir: Option<&Path>) -> String {
    with_status_input(snapshot, out_dir, render_status_html)
}

pub fn write_status_dashboard(
    snapshot: &StatusSnapshot,
    out_dir: Option<&Path>,
    html_path: Option<&Path>,
) -> Result<StatusHtmlResult> {
    with_status_input(snapshot, out_dir, |input| write_status_html_report(out_dir, html_path, input))
}

pub fn write_status_html_report(
    out_dir: Option<&Path>,
    html_path: Option<&Path>,
    input: &StatusHtmlInput<'_>,
) -> Result<StatusHtmlResult> {
    let resolved_out = resolve_out_dir(out_dir);
    let target_path = match html_path {
        Some(p) => absolutize(p),
        None => resolved_out.join("status.html"),
    };
    if let Some(parent) = target_path.parent() {
        ensure_dir(parent)?;
    }
    let html = render_status_html(input);
    let bytes = html.len();
    crate::paths::atomic_write(&target_path, html.as_bytes())?;
    Ok(StatusHtmlResult {
        html_path: target_path,
        bytes,
    })
}
