use std::fs;
use std::process::Command;

use serde_json::Value;

fn bin_exe() -> &'static str {
    env!("CARGO_BIN_EXE_throne-sdr")
}

#[test]
fn cli_help_lists_required_subcommands() {
    let out = Command::new(bin_exe()).arg("--help").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for cmd in [
        "doctor",
        "status",
        "bench",
        "generate",
        "update-sdr",
        "hourly",
        "check-leaks",
        "all",
    ] {
        assert!(stdout.contains(cmd), "Missing subcommand {cmd} in help");
    }
}

#[test]
fn cli_doctor_json_and_status_html_work_cleanly_offline() {
    let tmp = std::env::temp_dir().join(format!("throne-rs-cli-it-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let out_dir = tmp.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let placeholder = tmp.join("nodes.txt");
    fs::write(
        &placeholder,
        "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?security=reality&pbk=REPLACE_ME#Test\n",
    )
    .unwrap();

    // doctor --json should emit valid JSON with zero stderr
    let doc_out = Command::new(bin_exe())
        .args(["doctor", "--json", "--out"])
        .arg(&out_dir)
        .arg("--input")
        .arg(&placeholder)
        .output()
        .unwrap();
    assert!(doc_out.stderr.is_empty(), "Unexpected stderr: {}", String::from_utf8_lossy(&doc_out.stderr));
    let parsed: Value = serde_json::from_slice(&doc_out.stdout).expect("valid doctor json");
    assert!(parsed["checks"].is_array());
    assert_eq!(parsed["ok"], false);

    // status --json should emit valid JSON with zero stderr
    let st_out = Command::new(bin_exe())
        .args(["status", "--json", "--out"])
        .arg(&out_dir)
        .output()
        .unwrap();
    assert!(st_out.status.success());
    assert!(st_out.stderr.is_empty());
    let st_json: Value = serde_json::from_slice(&st_out.stdout).expect("valid status json");
    assert_eq!(st_json["status"], "empty");

    // status --html <path> writes CSP-hardened zero-script HTML
    let html_path = tmp.join("report.html");
    let html_out = Command::new(bin_exe())
        .args(["status", "--out"])
        .arg(&out_dir)
        .arg("--html")
        .arg(&html_path)
        .output()
        .unwrap();
    assert!(html_out.status.success());
    assert!(html_path.is_file());
    let html = fs::read_to_string(&html_path).unwrap();
    assert!(html.contains("default-src 'none'"));
    assert!(!html.to_ascii_lowercase().contains("<script"));

    // check-leaks on workspace root returns 0 findings
    let ws_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let leak_out = Command::new(bin_exe())
        .args(["check-leaks", "--json", "--root"])
        .arg(ws_root)
        .output()
        .unwrap();
    assert!(
        leak_out.status.success(),
        "check-leaks failed: {}",
        String::from_utf8_lossy(&leak_out.stdout)
    );
    let leak_json: Value = serde_json::from_slice(&leak_out.stdout).expect("valid leak json");
    assert_eq!(leak_json["findings"].as_array().unwrap().len(), 0);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_rejects_conflicting_or_out_of_range_flags_and_blocks_all_on_placeholders() {
    // --hourly and --full conflict
    let conflict = Command::new(bin_exe())
        .args(["bench", "--hourly", "--full"])
        .output()
        .unwrap();
    assert!(!conflict.status.success());

    // --top out of 1..=50 range
    let bad_top = Command::new(bin_exe())
        .args(["bench", "--top", "99"])
        .output()
        .unwrap();
    assert!(!bad_top.status.success());

    // all --no-db fails preflight cleanly on placeholder-only nodes without touching any DB
    let tmp = std::env::temp_dir().join(format!("throne-rs-cli-all-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let placeholder = tmp.join("nodes.txt");
    fs::write(
        &placeholder,
        "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?security=reality&pbk=REPLACE_ME#Test\n",
    )
    .unwrap();
    let all_out = Command::new(bin_exe())
        .args(["all", "--no-db", "--out"])
        .arg(tmp.join("out"))
        .arg("--input")
        .arg(&placeholder)
        .output()
        .unwrap();
    assert!(!all_out.status.success());
    let stderr = String::from_utf8_lossy(&all_out.stderr);
    assert!(stderr.contains("Preflight failed"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn check_leaks_rejects_nonexistent_roots_instead_of_reporting_zero_findings() {
    let missing = std::env::temp_dir().join(format!("missing-scan-root-{}", std::process::id()));
    let result = Command::new(bin_exe())
        .args(["check-leaks", "--json", "--root"])
        .arg(missing)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
}

#[test]
fn sec07_cli_default_out_dir_invariant_across_different_cwds() {
    let tmp = std::env::temp_dir().join(format!("throne-rs-sec07-cwd-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let app_dir = tmp.join("app");
    let cwd_a = tmp.join("cwd-a");
    let cwd_b = tmp.join("cwd-b");
    fs::create_dir_all(app_dir.join("generated")).unwrap();
    fs::create_dir_all(cwd_a.join("generated")).unwrap();
    fs::create_dir_all(cwd_b.join("generated")).unwrap();

    // Copy compiled throne-sdr binary into isolated writable app_dir.
    let copied_exe = app_dir.join(if cfg!(windows) {
        "throne-sdr.exe"
    } else {
        "throne-sdr"
    });
    fs::copy(bin_exe(), &copied_exe).unwrap();

    // Write distinct hourly-check-state.json markers in app_dir/generated vs cwd_a & cwd_b.
    let make_state = |status: &str| {
        serde_json::json!({
            "schemaVersion": 1,
            "updatedAtUtc": "2026-01-01T00:00:00Z",
            "lastAttemptAtUtc": "2026-01-01T00:00:00Z",
            "lastStatus": status,
            "runCount": 1,
            "lastSummary": {
                "checkedAtUtc": "2026-01-01T00:00:00Z",
                "status": status,
                "mode": "hourly",
                "durationSec": 1.0,
                "testedCount": 1,
                "aliveCount": 1,
                "deadCount": 0,
                "revivedCount": 0,
                "fallenCount": 0
            },
            "nodes": {},
            "history": []
        })
        .to_string()
    };
    fs::write(
        app_dir.join("generated").join("hourly-check-state.json"),
        make_state("ok"),
    )
    .unwrap();
    fs::write(
        cwd_a.join("generated").join("hourly-check-state.json"),
        make_state("degraded"),
    )
    .unwrap();
    fs::write(
        cwd_b.join("generated").join("hourly-check-state.json"),
        make_state("no-network"),
    )
    .unwrap();

    let run_from = |cwd: &std::path::Path| -> Value {
        let out = Command::new(&copied_exe)
            .args(["status", "--json"])
            .current_dir(cwd)
            .env_remove("THRONE_SDR_OUT")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "status --json failed from {}: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("valid status json")
    };

    let from_a = run_from(&cwd_a);
    let from_b = run_from(&cwd_b);
    assert_eq!(from_a["status"], "ok", "must read app_dir/generated, not cwd-a/generated");
    assert_eq!(from_b["status"], "ok", "must read app_dir/generated, not cwd-b/generated");

    let _ = fs::remove_dir_all(&tmp);
}
