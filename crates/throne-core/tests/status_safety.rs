use std::fs;
use std::path::PathBuf;
use std::sync::Barrier;

use rusqlite::Connection;
use throne_core::*;

struct Fixture(PathBuf);

impl Fixture {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("throne-{label}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn existing_sqlite_source_backup_and_sidecars_are_never_removed() {
    let dir = Fixture::new("safe-snapshot");
    let source = dir.0.join("fixture.db");
    let backup = dir.0.join("snapshot.db");
    Connection::open(&source)
        .unwrap()
        .execute_batch("CREATE TABLE sample (n INTEGER);")
        .unwrap();
    let before = fs::read(&source).unwrap();
    assert!(create_consistent_db_snapshot(&source, &source).is_err());
    assert_eq!(fs::read(&source).unwrap(), before);
    create_consistent_db_snapshot(&source, &backup).unwrap();
    let bytes = fs::read(&backup).unwrap();
    assert!(create_consistent_db_snapshot(&source, &backup).is_err());
    assert_eq!(fs::read(&backup).unwrap(), bytes);
    let sidecar = dir.0.join("other.db-wal");
    fs::write(&sidecar, "keep").unwrap();
    assert!(create_consistent_db_snapshot(&source, &dir.0.join("other.db")).is_err());
    assert_eq!(fs::read_to_string(sidecar).unwrap(), "keep");
}

#[test]
fn simultaneous_lock_contenders_have_one_winner() {
    let dir = Fixture::new("concurrent-lock");
    let path = dir.0.join(HOURLY_LOCK_FILE);
    let start = Barrier::new(8);
    let winners = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    acquire_lock(&path).unwrap().acquired
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(|&won| won)
            .count()
    });
    assert_eq!(winners, 1);
    release_lock(&path);
    assert!(!path.exists());
}

#[test]
fn a_single_large_log_entry_respects_the_utf8_byte_limit() {
    let dir = Fixture::new("bounded-utf8");
    let path = dir.0.join(HOURLY_LOG_FILE);
    let meta = append_bounded_log(&path, "★".repeat(10).as_str(), 3, 9).unwrap();
    assert!(meta.bytes <= 9);
    assert_eq!(fs::read_to_string(&path).unwrap(), "★★\n");
    assert_eq!(append_bounded_log(&path, "text", 3, 0).unwrap().bytes, 0);
}

#[test]
fn public_snapshot_and_html_scrub_untrusted_metadata_and_cap_chart_at_48() {
    let dir = Fixture::new("public-dashboard");
    let id = ["01234567", "abcd", "abcd", "abcd", "0123456789ab"].join("-");
    let uri = format!("{}://private.invalid/subscription", "https");
    let label = format!("A <b> & ' \" x203.0.113.8z [2001:db8::ab] {uri} ref_{id}");
    let entry = HourlyHistoryEntry {
        checked_at_utc: label.clone(),
        status: HourlyRunStatus::Ok,
        mode: label.clone(),
        duration_sec: Some(12.0),
        tested_count: 1,
        alive_count: 1,
        dead_count: 0,
        revived_count: 1,
        fallen_count: 1,
        revived_sample: vec![label.clone()],
        fallen_sample: vec![label.clone()],
    };
    let state = HourlyState {
        schema_version: 1,
        updated_at_utc: "2026-01-02T03:04:05Z".into(),
        last_attempt_at_utc: "2026-01-02T03:04:05Z".into(),
        last_status: HourlyRunStatus::Ok,
        run_count: 57,
        last_summary: Some(entry.clone()),
        history: vec![entry; 57],
        nodes: Default::default(),
    };
    write_hourly_state_atomic(&dir.0.join(HOURLY_STATE_FILE), &state).unwrap();
    fs::write(dir.0.join(HOURLY_LOG_FILE), &label).unwrap();
    let mut snapshot = collect_status_with_context(
        Some(&dir.0),
        "",
        Some(ThroneProcessInfo::default()),
        None,
        None,
    );
    let json = serde_json::to_string(&snapshot).unwrap();
    snapshot.scheduler.next_run_time = Some(label.clone());
    let html = render_status_html_from_snapshot(&snapshot, Some(&dir.0));
    for raw in [&json, &html] {
        for marker in ["203.0.113.8", "2001:db8", &uri, &id] {
            assert!(!raw.contains(marker), "unredacted label");
        }
    }
    assert!(html.contains("A &lt;b&gt; &amp; &#39; &quot;"));
    assert_eq!(html.matches("<circle ").count(), 48);
    assert_eq!(html.matches("class=\"kpi-label\"").count(), 4);
    assert!(html.contains("max-width:560px"));
    assert!(html.contains("default-src 'none'; style-src 'unsafe-inline';"));
    assert!(!html.contains("<script"));
    assert_eq!(
        snapshot.last_update_utc.as_deref(),
        Some("2026-01-02T03:04:05Z")
    );
}

#[test]
fn scanner_reports_locations_without_echoing_credentials_or_panicking_on_unicode() {
    let token = format!("{}://🛡private", "hy2");
    let findings = scan_content_for_leaks("tests/input.txt", &token, None);
    assert!(findings.iter().any(|f| f.rule == "proxy-uri"));
    assert!(findings.iter().all(|f| f.sample == "[redacted]"));
}

#[test]
fn kernel_lock_outlives_metadata_and_recovers_reused_pid() {
    let dir = Fixture::new("reused-pid");
    let path = dir.0.join(HOURLY_LOCK_FILE);
    let stale = serde_json::json!({"pid": std::process::id(), "startedAt": "old"});
    fs::write(&path, stale.to_string()).unwrap();
    let recovered = acquire_lock(&path).unwrap();
    assert!(recovered.acquired);
    assert_ne!(recovered.started_at.as_deref(), Some("old"));
    fs::remove_file(&path).unwrap();
    assert!(!acquire_lock(&path).unwrap().acquired);
    release_lock(&path);
    assert!(acquire_lock(&path).unwrap().acquired);
    release_lock(&path);
    assert!(!path.exists());
}

#[test]
fn public_redaction_preserves_error_suffixes_and_double_colons() {
    let plain = "EU :: Germany · std::io::Error · 12:34:56";
    assert_eq!(redact_public_text(plain), plain);
    assert_eq!(
        redact_public_text("peer:2001:db8::ab: failed"),
        "peer:[address hidden]: failed"
    );
    assert!(!redact_public_text("node:2001:db8::ab").contains("db8"));
    let drive = format!(r"{}:\Test Folder\config.json", 'Z');
    let home = ["/home", "test", "config"].join("/");
    for path in [drive.as_str(), r"\\host\share\file", home.as_str()] {
        let diagnostic = format!("Failed at {path}: expected value at line 1");
        assert_eq!(
            redact_public_text(&diagnostic),
            "Failed at [path hidden]: expected value at line 1"
        );
    }
    for ip in [
        "2001:db8::ab",
        "::1",
        "fe80::a%42",
        "2001:db8:0:1:2:3:4:5",
        "abcd::",
    ] {
        assert_eq!(redact_public_text(&format!("[{ip}]")), "[[address hidden]]");
    }
}

#[test]
fn kernel_lock_released_when_child_exits_without_cleanup() {
    const CHILD: &str = "THRONE_TEST_LOCK_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let path = std::env::current_dir().unwrap().join(HOURLY_LOCK_FILE);
        assert!(acquire_lock(&path).unwrap().acquired);
        std::process::exit(0);
    }
    let dir = Fixture::new("lock-owner-exit");
    let path = dir.0.join(HOURLY_LOCK_FILE);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    paths::hide_window(&mut child);
    let output = child
        .current_dir(&dir.0)
        .env(CHILD, "1")
        .args([
            "--exact",
            "kernel_lock_released_when_child_exits_without_cleanup",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(path.is_file(), "child skipped the metadata cleanup");
    assert!(acquire_lock(&path).unwrap().acquired);
    fs::write(&path, "replaced").unwrap();
    release_lock(&path);
    assert_eq!(fs::read_to_string(path).unwrap(), "replaced");
}
