use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::cidr::{cidr_to_range, ip_to_u32, VALVE_CORE_CIDRS};
use crate::paths::{hide_window, with_windows_spawn_lock};

const PUBLIC_DNS_WHITELIST: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "77.88.88.8",
    "77.88.8.8",
    "9.9.9.9",
];

const NON_PUBLIC_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

const RFC5737_CIDRS: &[&str] = &["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakFinding {
    pub file: String,
    pub line: usize,
    pub rule: String,
    pub sample: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakScanReport {
    pub checked_files: usize,
    pub findings: Vec<LeakFinding>,
}

fn in_ranges(ip: u32, ranges: &[(u32, u32)]) -> bool {
    ranges.iter().any(|(s, e)| ip >= *s && ip <= *e)
}

fn is_placeholder_allowed_file(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    norm.starts_with("examples/")
        || norm.starts_with("tests/")
        || norm.contains("/tests/")
        || norm.eq_ignore_ascii_case("README.md")
        || (norm.starts_with("README.") && norm.ends_with(".md"))
}

fn is_valve_file(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    norm == "crates/throne-core/src/cidr.rs" || norm == "src/valve-sdr.mjs"
}

fn is_leaks_file(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    norm == "crates/throne-core/src/leaks.rs" || norm == "src/check-leaks.mjs"
}

fn is_synthetic_uuid(uuid: &str) -> bool {
    uuid.eq_ignore_ascii_case("00000000-0000-0000-0000-000000000000")
        || uuid.eq_ignore_ascii_case("11111111-1111-1111-1111-111111111111")
}

fn is_allowed_placeholder_uri(uri: &str, rel_path: &str, rfc5737_ranges: &[(u32, u32)]) -> bool {
    if uri.contains("${") || uri.contains("{}") {
        return true;
    }
    if !is_placeholder_allowed_file(rel_path) {
        return false;
    }
    if uri.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("vmess://"))
        || uri.get(..5).is_some_and(|s| s.eq_ignore_ascii_case("ss://"))
    {
        let up = uri.to_ascii_uppercase();
        if up.contains("REPLACE_ME") || up.contains("DUMMY") {
            return true;
        }
    }

    let normalized = if uri.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("hy2://")) {
        format!("hysteria2://{}", &uri[6..])
    } else {
        uri.to_string()
    };

    let Ok(u) = Url::parse(&normalized) else {
        return false;
    };
    let host = u
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let auth = format!("{}:{}", u.username(), u.password().unwrap_or(""));
    let is_safe_host = host == "example.com"
        || host.ends_with(".example.com")
        || host == "example.org"
        || host == "example.invalid"
        || host.starts_with("2001:db8:")
        || ip_to_u32(&host)
            .map(|n| in_ranges(n, rfc5737_ranges))
            .unwrap_or(false);
    let auth_lower = auth.to_ascii_lowercase();
    let is_safe_cred = auth_lower.contains("00000000-0000-0000-0000-000000000000")
        || auth_lower.contains("replace_me")
        || auth_lower.contains("dummy")
        || auth_lower.contains("example");
    is_safe_host && is_safe_cred
}

fn parse_extra_denylist(extra: Option<&[String]>) -> Vec<String> {
    if let Some(items) = extra {
        return items
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    env::var("THRONE_SDR_EXTRA_DENYLIST")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Scan a single file's text for proxy URIs, real UUIDs, obfs secrets, local paths, private keys, emails, and public IPv4s.
pub fn scan_content_for_leaks(
    rel_path: &str,
    content: &str,
    extra_denylist: Option<&[String]>,
) -> Vec<LeakFinding> {
    let proxy_uri_re =
        Regex::new(r#"(?i)\b(?:vless|hysteria2|hy2|vmess|trojan|ss|ssr|tuic)://[^\s"'`<>\)]+"#)
            .expect("proxy uri regex");
    let uuid_re =
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
            .expect("uuid regex");
    let obfs_re = Regex::new(r#"(?i)obfs-?password["'\s:=]+([A-Za-z0-9_+/=-]{10,})"#)
        .expect("obfs regex");
    let sub_url_re = Regex::new(r#"(?i)https?://[^\s"'`]*sub[^\s"'`]*(?:token|key|id)=[^\s"'`&]+"#)
        .expect("sub url regex");
    let priv_key_re =
        Regex::new(r"-{5}BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-{5}").expect("private key regex");
    let email_re =
        Regex::new(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b").expect("email regex");
    let ipv4_re = Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").expect("ipv4 regex");
    let local_path_res = [
        Regex::new(r"(?i)[A-Za-z]:[\\/]Users[\\/]").expect("win path regex"),
        Regex::new(r#"(?:^|[\s"'`(\[])/Users/[A-Za-z0-9._-]+"#).expect("mac path regex"),
        Regex::new(r#"(?:^|[\s"'`(\[])/home/[A-Za-z0-9._-]+"#).expect("linux path regex"),
    ];

    let non_public_ranges: Vec<(u32, u32)> = NON_PUBLIC_CIDRS
        .iter()
        .filter_map(|c| cidr_to_range(c).ok())
        .collect();
    let rfc5737_ranges: Vec<(u32, u32)> = RFC5737_CIDRS
        .iter()
        .filter_map(|c| cidr_to_range(c).ok())
        .collect();
    let valve_core_ranges: Vec<(u32, u32)> = VALVE_CORE_CIDRS
        .iter()
        .filter_map(|c| cidr_to_range(c).ok())
        .collect();
    let public_dns: HashSet<&str> = PUBLIC_DNS_WHITELIST.iter().copied().collect();

    let denylist_terms = parse_extra_denylist(extra_denylist);
    let mut findings = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        let line_num = idx + 1;

        for m in proxy_uri_re.find_iter(line) {
            let hit = m.as_str();
            if !is_allowed_placeholder_uri(hit, rel_path, &rfc5737_ranges) {
                findings.push(LeakFinding {
                    file: rel_path.to_string(),
                    line: line_num,
                    rule: "proxy-uri".to_string(),
                    sample: "[redacted]".into(),
                });
            }
        }

        for m in uuid_re.find_iter(line) {
            let hit = m.as_str();
            let allowed = is_synthetic_uuid(hit)
                && (is_placeholder_allowed_file(rel_path) || is_leaks_file(rel_path));
            if !allowed {
                findings.push(LeakFinding {
                    file: rel_path.to_string(),
                    line: line_num,
                    rule: "uuid".to_string(),
                    sample: "[redacted]".into(),
                });
            }
        }

        for cap in obfs_re.captures_iter(line) {
            let val = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let up = val.to_ascii_uppercase();
            if !up.contains("REPLACE_ME")
                && !up.contains("DUMMY")
                && !up.contains("EXAMPLE")
                && !val.contains("${")
            {
                findings.push(LeakFinding {
                    file: rel_path.to_string(),
                    line: line_num,
                    rule: "obfs-password".to_string(),
                    sample: "[redacted]".into(),
                });
            }
        }

        for m in sub_url_re.find_iter(line) {
            let hit = m.as_str();
            let lower = hit.to_ascii_lowercase();
            if !lower.contains("replace_me") && !lower.contains("example.com") {
                findings.push(LeakFinding {
                    file: rel_path.to_string(),
                    line: line_num,
                    rule: "subscription-url".to_string(),
                    sample: "[redacted]".into(),
                });
            }
        }

        if !is_leaks_file(rel_path) {
            for re in &local_path_res {
                if re.is_match(line) {
                    findings.push(LeakFinding {
                        file: rel_path.to_string(),
                        line: line_num,
                        rule: "local-path".to_string(),
                        sample: "[redacted]".into(),
                    });
                }
            }
        }

        if priv_key_re.is_match(line) {
            findings.push(LeakFinding {
                file: rel_path.to_string(),
                line: line_num,
                rule: "private-key".to_string(),
                sample: "[redacted]".into(),
            });
        }

        if !denylist_terms.is_empty() {
            let lower_line = line.to_ascii_lowercase();
            for term in &denylist_terms {
                if lower_line.contains(&term.to_ascii_lowercase()) {
                    findings.push(LeakFinding {
                        file: rel_path.to_string(),
                        line: line_num,
                        rule: "extra-denylist".to_string(),
                        sample: "[redacted]".into(),
                    });
                }
            }
        }

        for cap in email_re.captures_iter(line) {
            let domain = cap
                .get(1)
                .map(|m| m.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(
                domain.as_str(),
                "users.noreply.github.com" | "example.com" | "example.org" | "example.net"
            ) {
                continue;
            }
            findings.push(LeakFinding {
                file: rel_path.to_string(),
                line: line_num,
                rule: "email".to_string(),
                sample: "[redacted]".into(),
            });
        }

        for cap in ipv4_re.captures_iter(line) {
            let ip_str = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let Ok(ip_num) = ip_to_u32(ip_str) else {
                continue;
            };
            if in_ranges(ip_num, &non_public_ranges) {
                continue;
            }
            if public_dns.contains(ip_str) {
                continue;
            }
            if is_valve_file(rel_path) && in_ranges(ip_num, &valve_core_ranges) {
                continue;
            }
            findings.push(LeakFinding {
                file: rel_path.to_string(),
                line: line_num,
                rule: "public-ipv4".to_string(),
                sample: "[redacted]".into(),
            });
        }
    }

    findings
}

fn list_candidate_files(root_dir: &Path) -> Vec<String> {
    let mut cmd = Command::new("git");
    hide_window(&mut cmd);
    cmd.args(["-C"])
        .arg(root_dir)
        .args(["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Ok(out) = with_windows_spawn_lock(|| cmd.spawn())
        .and_then(|child| child.wait_with_output())
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let files: Vec<String> = text
                .split('\0')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            if !files.is_empty() {
                return files;
            }
        }
    }

    let ignored_dirs: HashSet<&str> = [
        ".git",
        "target",
        "node_modules",
        "generated",
        "runtime",
        "build",
        "dist",
    ]
    .into_iter()
    .collect();
    let ignored_exts: HashSet<&str> = [
        "exe", "dll", "zip", "dat", "srs", "db", "db-wal", "db-shm", "png", "jpg", "ico",
    ]
    .into_iter()
    .collect();

    let mut results = Vec::new();
    let mut stack = vec![root_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !ignored_dirs.contains(name.as_str()) {
                    stack.push(path);
                }
            } else if ft.is_file() {
                if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                    if ignored_exts.contains(ext.to_ascii_lowercase().as_str()) {
                        continue;
                    }
                }
                if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
                    if fname.eq_ignore_ascii_case("routing.config.json")
                        || fname.eq_ignore_ascii_case("nodes.txt")
                        || fname.eq_ignore_ascii_case(".env")
                        || fname.eq_ignore_ascii_case("Cargo.lock")
                    {
                        continue;
                    }
                }
                if let Ok(rel) = path.strip_prefix(root_dir) {
                    results.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    results.sort();
    results
}

/// Scan all tracked/unignored files in `root_dir` for accidental credential or PII leaks.
pub fn check_files_for_leaks(
    root_dir: &Path,
    files: Option<&[String]>,
    extra_denylist: Option<&[String]>,
) -> LeakScanReport {
    let rel_files: Vec<String> = match files {
        Some(f) => f.to_vec(),
        None => list_candidate_files(root_dir),
    };
    let mut findings = Vec::new();
    let mut checked_files = 0usize;

    for rel in rel_files {
        let full = root_dir.join(&rel);
        if !full.is_file() {
            continue;
        }
        let Ok(content) = fs::read_to_string(&full) else {
            continue;
        };
        checked_files += 1;
        findings.extend(scan_content_for_leaks(&rel, &content, extra_denylist));
    }

    LeakScanReport {
        checked_files,
        findings,
    }
}
