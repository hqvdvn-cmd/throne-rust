//! Offline unit & integration tests for `AppService` IPC, VPN lifecycle,
//! privacy redaction, validation, and proxy backup/restore guarantees.
//!
//! Uses mock `ProcessLauncher` and `MemoryProxyRegistry` — never spawns `sing-box.exe`,
//! never touches the Windows registry, and never opens a user's real `throne.db`.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use serde_json::json;
use throne_cli::app_service::{
    parse_ipc_envelope, validate_local_directory, AppService, AppStatePayload, IpcCommand,
    IpcEnvelope, PROXY_BACKUP_FILE,
};
use throne_core::{
    LaunchedProcess, LiveProfile, LogLevel, ManagedProcess, MemoryProxyRegistry, ProcessLauncher,
    ProxyRegistrySnapshot, SystemProxyManager, VpnController, VpnState,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "throne-app-service-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct MockProcess {
    terminated: Arc<AtomicBool>,
}

impl ManagedProcess for MockProcess {
    fn pid(&self) -> u32 {
        4242
    }

    fn try_wait(&mut self) -> throne_core::Result<Option<i32>> {
        if self.terminated.load(Ordering::Acquire) {
            Ok(Some(0))
        } else {
            Ok(None)
        }
    }

    fn terminate(&mut self) -> throne_core::Result<()> {
        self.terminated.store(true, Ordering::Release);
        Ok(())
    }
}

struct MockLauncher {
    spawn_count: Arc<AtomicUsize>,
    last_config_json: Arc<std::sync::Mutex<Option<String>>>,
}

impl MockLauncher {
    fn new() -> Self {
        Self {
            spawn_count: Arc::new(AtomicUsize::new(0)),
            last_config_json: Arc::new(std::sync::Mutex::new(None)),
        }
    }
}

impl ProcessLauncher for MockLauncher {
    fn spawn(&self, _exe_path: &Path, config_path: &Path) -> throne_core::Result<LaunchedProcess> {
        self.spawn_count.fetch_add(1, Ordering::SeqCst);
        let raw = fs::read_to_string(config_path)?;
        *self.last_config_json.lock().unwrap() = Some(raw);
        let terminated = Arc::new(AtomicBool::new(false));
        let stdout = Box::new(Cursor::new(b"INFO[0000] sing-box started\n".to_vec()));
        Ok(LaunchedProcess {
            process: Box::new(MockProcess { terminated }),
            stdout: Some(stdout),
            stderr: None,
        })
    }
}

fn make_service(
    dir: &Path,
    elevated: bool,
) -> (AppService, Arc<MockLauncher>, Arc<MemoryProxyRegistry>) {
    let launcher = Arc::new(MockLauncher::new());
    let initial_proxy = ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    };
    let registry = Arc::new(MemoryProxyRegistry::new(initial_proxy));
    let proxy_mgr = SystemProxyManager::with_backend(registry.clone());
    let controller = Arc::new(VpnController::with_dependencies(
        launcher.clone(),
        proxy_mgr,
        Arc::new(move || elevated),
        Duration::from_millis(30),
        Duration::from_millis(200),
    ));
    let service = AppService::new_isolated(
        dir.to_path_buf(),
        controller,
        Some("Ethernet".to_string()),
    );
    (service, launcher, registry)
}

const SAMPLE_VLESS_URI: &str = "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?security=reality&sni=example.com&fp=chrome&pbk=REPLACE_ME_PUBLIC_KEY_123456&sid=abcd&type=tcp&flow=xtls-rprx-vision#Frankfurt%20Core%20203.0.113.10%2000000000-0000-0000-0000-000000000000";
const SAMPLE_HY2_URI: &str = "hysteria2://REPLACE_ME_PASS@198.51.100.20:443?sni=example.com&obfs=salamander&obfs-password=REPLACE_ME_OBFS#Tokyo%20Edge%2001";

fn write_dummy_sing_box(dir: &Path) -> PathBuf {
    let p = dir.join("sing-box.exe");
    fs::write(&p, b"mock-sing-box").unwrap();
    p
}

#[test]
fn get_full_state_redacts_ips_uuids_and_uris_from_ui_nodes() {
    let tmp = TempDir::new("redaction");
    let (service, _, _) = make_service(tmp.path(), false);

    let (summary, state) = service
        .import_nodes_text(&format!("{SAMPLE_VLESS_URI}\n{SAMPLE_HY2_URI}\n"), true)
        .expect("import sample nodes");
    assert_eq!(summary.imported_count, 2);
    assert_eq!(state.nodes.len(), 2);
    assert_eq!(state.physical_nic.as_deref(), Some("Ethernet"));

    let serialized_nodes = serde_json::to_string(&state.nodes).unwrap();
    assert!(!serialized_nodes.contains("203.0.113.10"));
    assert!(!serialized_nodes.contains("198.51.100.20"));
    assert!(!serialized_nodes.contains("00000000-0000-0000-0000-000000000000"));
    assert!(!serialized_nodes.contains("REPLACE_ME_PUBLIC_KEY"));
    assert!(!serialized_nodes.contains("REPLACE_ME_PASS"));
    assert!(!serialized_nodes.contains("REPLACE_ME_OBFS"));
    assert!(!serialized_nodes.contains("vless://"));
    assert!(!serialized_nodes.contains("hysteria2://"));

    for row in &state.nodes {
        assert!(!row.config_sig.is_empty());
        assert_eq!(row.config_sig.len(), 24);
    }

    // Verify Snapshot alias works via IPC envelope parser
    let env = parse_ipc_envelope(r#"{"id":"1","cmd":"snapshot","payload":{}}"#).unwrap();
    let outcome = service.execute_command(env);
    assert!(outcome.reply.ok);
    let parsed: AppStatePayload = serde_json::from_value(outcome.reply.payload.unwrap()).unwrap();
    assert_eq!(parsed.nodes.len(), 2);
}

#[test]
fn connect_error_codes_for_no_nodes_elevation_and_missing_sing_box() {
    let tmp = TempDir::new("connect-errors");
    let (service, _, _) = make_service(tmp.path(), false);

    // 1. 0 nodes -> NO_NODES
    let outcome = service.execute_command(IpcEnvelope {
        id: "c1".into(),
        command: IpcCommand::Connect {
            profile: None,
            config_sig: None,
            group_id: None,
        },
    });
    assert!(!outcome.reply.ok);
    assert_eq!(outcome.reply.code.as_deref(), Some("NO_NODES"));

    // Import a node so we pass NO_NODES
    service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();

    // 2. SetTun without elevation -> ELEVATION_REQUIRED and tun_enabled remains false
    let tun_res = service.execute_command(IpcEnvelope {
        id: "t1".into(),
        command: IpcCommand::SetTun { enabled: true },
    });
    assert!(!tun_res.reply.ok);
    assert_eq!(tun_res.reply.code.as_deref(), Some("ELEVATION_REQUIRED"));
    assert!(!service.settings_snapshot().tun_enabled);

    // 3. Missing sing-box -> SING_BOX_MISSING
    let missing_sb = service.execute_command(IpcEnvelope {
        id: "c2".into(),
        command: IpcCommand::Connect {
            profile: None,
            config_sig: None,
            group_id: None,
        },
    });
    assert!(!missing_sb.reply.ok);
    assert_eq!(missing_sb.reply.code.as_deref(), Some("SING_BOX_MISSING"));

    // 4. If persisted app-settings has tunEnabled=true while unelevated, Connect returns ELEVATION_REQUIRED
    let settings_json = json!({
        "theme": "dark",
        "lang": "en",
        "selectedProfile": { "kind": "gaming" },
        "tunEnabled": true,
        "systemProxyEnabled": true,
        "mixedPort": 2080,
        "autoCheckEnabled": false,
        "autoCheckIntervalMin": 60
    });
    fs::write(
        tmp.path().join("app-settings.json"),
        serde_json::to_string_pretty(&settings_json).unwrap(),
    )
    .unwrap();
    let (service_tun, _, _) = make_service(tmp.path(), false);
    let elev_err = service_tun.execute_command(IpcEnvelope {
        id: "c3".into(),
        command: IpcCommand::Connect {
            profile: None,
            config_sig: None,
            group_id: None,
        },
    });
    assert!(!elev_err.reply.ok);
    assert_eq!(elev_err.reply.code.as_deref(), Some("ELEVATION_REQUIRED"));
}

#[test]
fn connect_disconnect_switch_profile_and_live_system_proxy_lifecycle() {
    let tmp = TempDir::new("lifecycle");
    write_dummy_sing_box(tmp.path());
    let (service, launcher, registry) = make_service(tmp.path(), true);
    service
        .import_nodes_text(&format!("{SAMPLE_VLESS_URI}\n{SAMPLE_HY2_URI}\n"), true)
        .unwrap();

    // Connect with Gaming profile (system_proxy_enabled defaults to true)
    let connected = service
        .connect(
            Some(throne_cli::app_service::ProfileInput::Name("gaming".into())),
            None,
        )
        .expect("connect succeeds");
    assert_eq!(connected.vpn.state, VpnState::Connected);
    assert_eq!(connected.vpn.active_profile, LiveProfile::Gaming);
    assert!(connected.vpn.system_proxy_enabled);
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 1);

    // MemoryProxyRegistry was updated and backup file created
    assert_eq!(registry.snapshot().proxy_enable, Some(1));
    assert_eq!(
        registry.snapshot().proxy_server.as_deref(),
        Some("127.0.0.1:2080")
    );
    assert!(tmp.path().join(PROXY_BACKUP_FILE).is_file());

    // SetSystemProxy(false) while connected disables proxy LIVE without respawning sing-box
    let proxy_off = service.set_system_proxy(false).expect("disable live proxy");
    assert_eq!(proxy_off.vpn.state, VpnState::Connected);
    assert!(!proxy_off.vpn.system_proxy_enabled);
    assert!(!proxy_off.settings.system_proxy_enabled);
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 1);
    assert_eq!(registry.snapshot().proxy_enable, Some(0));
    assert!(!tmp.path().join(PROXY_BACKUP_FILE).exists());

    // SetSystemProxy(true) re-enables live proxy without reconnect
    let proxy_on = service.set_system_proxy(true).expect("enable live proxy");
    assert_eq!(proxy_on.vpn.state, VpnState::Connected);
    assert!(proxy_on.vpn.system_proxy_enabled);
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 1);
    assert_eq!(registry.snapshot().proxy_enable, Some(1));

    // SwitchProfile while connected reconnects with Work profile
    let switched = service
        .switch_profile(
            throne_cli::app_service::ProfileInput::Name("work".into()),
            None,
        )
        .expect("switch profile while connected");
    assert_eq!(switched.vpn.state, VpnState::Connected);
    assert_eq!(switched.vpn.active_profile, LiveProfile::Work);
    assert_eq!(switched.settings.selected_profile, LiveProfile::Work);
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 2);

    // SetTun(true) while elevated & connected reconnects with TUN enabled
    let tun_on = service.set_tun(true).expect("enable TUN when elevated");
    assert_eq!(tun_on.vpn.state, VpnState::Connected);
    assert!(tun_on.vpn.tun_enabled);
    assert!(tun_on.settings.tun_enabled);
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 3);

    // Disconnect terminates process and restores original proxy snapshot
    let disconnected = service.disconnect().expect("disconnect succeeds");
    assert_eq!(disconnected.vpn.state, VpnState::Disconnected);
    assert!(!disconnected.vpn.system_proxy_enabled);
    assert_eq!(registry.snapshot().proxy_enable, Some(0));
    assert_eq!(registry.snapshot().proxy_server, None);
    assert!(!tmp.path().join(PROXY_BACKUP_FILE).exists());
}

#[test]
fn settings_and_routing_validation_and_persistence() {
    let tmp = TempDir::new("settings-routing");
    let (service, _, _) = make_service(tmp.path(), false);

    // Reject mixedPort < 1024
    let bad_port = parse_ipc_envelope(
        r#"{"id":"s1","cmd":"saveSettings","payload":{"settings":{"mixedPort":80}}}"#,
    )
    .unwrap();
    let res = service.execute_command(bad_port);
    assert!(!res.reply.ok);
    assert_eq!(res.reply.code.as_deref(), Some("INVALID_ARGUMENT"));

    // Reject autoCheckIntervalMin outside 5..=1440
    let bad_interval = parse_ipc_envelope(
        r#"{"id":"s2","cmd":"saveSettings","payload":{"settings":{"autoCheckIntervalMin":2}}}"#,
    )
    .unwrap();
    let res = service.execute_command(bad_interval);
    assert!(!res.reply.ok);
    assert_eq!(res.reply.code.as_deref(), Some("INVALID_ARGUMENT"));

    // Accept valid settings patch
    let good_settings = parse_ipc_envelope(
        r#"{"id":"s3","cmd":"saveSettings","payload":{"settings":{"mixedPort":2088,"autoCheckIntervalMin":30,"autoCheckEnabled":true,"theme":"light","lang":"ru"}}}"#,
    )
    .unwrap();
    let res = service.execute_command(good_settings);
    assert!(res.reply.ok);
    assert!(service.auto_check_enabled());
    assert!(service.is_russian());
    assert_eq!(service.settings_snapshot().mixed_port, 2088);
    assert_eq!(service.settings_snapshot().auto_check_interval_min, 30);

    // Quick toggles
    service.set_language("en").unwrap();
    assert!(!service.is_russian());
    service.set_theme("dark").unwrap();
    assert_eq!(service.settings_snapshot().theme, "dark");
    service.set_auto_check(false).unwrap();
    assert!(!service.auto_check_enabled());

    // SaveRouting rejects invalid directDns (bare domain name)
    let bad_routing = parse_ipc_envelope(
        r#"{"id":"r1","cmd":"saveRouting","payload":{"config":{"directDns":"dns.example.com"}}}"#,
    )
    .unwrap();
    let res = service.execute_command(bad_routing);
    assert!(!res.reply.ok);
    assert_eq!(res.reply.code.as_deref(), Some("INVALID_ARGUMENT"));

    // SaveRouting accepts valid routing config and persists it
    let good_routing = parse_ipc_envelope(
        r#"{"id":"r2","cmd":"saveRouting","payload":{"config":{"directDns":"1.1.1.1","directDomains":["steampowered.com"],"excludeCidrs":["192.0.2.0/24"]}}}"#,
    )
    .unwrap();
    let res = service.execute_command(good_routing);
    assert!(res.reply.ok);
    assert!(tmp.path().join("routing.config.json").is_file());
    let state = service.full_state();
    assert!(state
        .routing
        .direct_domains
        .iter()
        .any(|d| d == "steampowered.com"));
}

#[test]
fn logs_doctor_ssrf_and_local_folder_guards() {
    let tmp = TempDir::new("logs-doctor");
    let (service, _, _) = make_service(tmp.path(), false);

    // LogsSince & ClearLogs
    service.controller().push_log(LogLevel::Info, "line one");
    service.controller().push_log(LogLevel::Warn, "line two");
    let logs_res = service.execute_command(
        parse_ipc_envelope(r#"{"id":"l1","cmd":"logsSince","payload":{"afterSeq":0}}"#).unwrap(),
    );
    assert!(logs_res.reply.ok);
    let payload = logs_res.reply.payload.unwrap();
    let logs = payload["logs"].as_array().unwrap();
    assert_eq!(logs.len(), 2);
    let last_seq = payload["lastSeq"].as_u64().unwrap();
    assert!(last_seq >= 2);

    let clear_res =
        service.execute_command(parse_ipc_envelope(r#"{"id":"l2","cmd":"clearLogs"}"#).unwrap());
    assert!(clear_res.reply.ok);
    assert!(service.controller().logs_since(0, 100).is_empty());

    // FetchConnections when disconnected returns empty list safely
    let conn_res = service.execute_command(
        parse_ipc_envelope(r#"{"id":"fc1","cmd":"fetchConnections"}"#).unwrap(),
    );
    assert!(conn_res.reply.ok);
    assert_eq!(conn_res.reply.payload.unwrap()["count"], 0);

    // RunDoctor caches report in full_state
    let doc_res =
        service.execute_command(parse_ipc_envelope(r#"{"id":"d1","cmd":"runDoctor"}"#).unwrap());
    assert!(doc_res.reply.ok);
    assert!(service.full_state().doctor.is_some());

    // FetchSubscription blocks SSRF targets offline before any network call
    let ssrf_res = service.execute_command(
        parse_ipc_envelope(
            r#"{"id":"sub1","cmd":"fetchSubscription","payload":{"url":"https://127.0.0.1/sub"}}"#,
        )
        .unwrap(),
    );
    assert!(!ssrf_res.reply.ok);
    assert_eq!(ssrf_res.reply.code.as_deref(), Some("SSRF_BLOCKED"));

    // OpenOutputFolder validates local directory
    let open_res = service.execute_command(
        parse_ipc_envelope(r#"{"id":"of1","cmd":"openOutputFolder"}"#).unwrap(),
    );
    assert!(open_res.reply.ok);
    assert!(validate_local_directory(tmp.path()).is_ok());
    assert!(validate_local_directory(&tmp.path().join("nonexistent-dir")).is_err());

    // Unknown command returns INVALID_COMMAND
    let err = parse_ipc_envelope(r#"{"id":"bad","cmd":"noSuchCommand"}"#).unwrap_err();
    assert_eq!(err.0, "bad");
    assert_eq!(err.1.code, "INVALID_COMMAND");

    // ImportThroneDb with missing path returns THRONE_DB_MISSING
    let db_err = service.execute_command(
        parse_ipc_envelope(
            r#"{"id":"db1","cmd":"importThroneDb","payload":{"path":"missing-throne.db"}}"#,
        )
        .unwrap(),
    );
    assert!(!db_err.reply.ok);
    assert_eq!(db_err.reply.code.as_deref(), Some("THRONE_DB_MISSING"));
}

#[test]
fn get_full_state_enriches_ui_nodes_with_latest_benchmark_metrics() {
    let tmp = TempDir::new("bench-enrich");
    let (service, _, _) = make_service(tmp.path(), false);
    let (_, initial) = service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();
    assert_eq!(initial.nodes.len(), 1);
    let sig = initial.nodes[0].config_sig.clone();

    let bench_json = json!({
        "benchmarkedAtUtc": "2026-12-26T12:00:00Z",
        "mode": "hourly",
        "durationSec": 4.2,
        "physicalInterface": { "interfaceName": "Ethernet", "ipv4": "192.0.2.10" },
        "bypassCheck": { "ok": true, "ms": 22, "exitCountry": "DE", "colo": "FRA" },
        "directDns": "1.1.1.1",
        "source": { "kind": "uri-file", "label": "nodes.txt" },
        "totalRead": 1,
        "skippedUnsupported": 0,
        "skippedBreakdown": {
            "unsupportedProtocol": 0,
            "unsupportedTransport": 0,
            "invalidUri": 0,
            "duplicateEndpoint": 0
        },
        "candidatesTested": 1,
        "testedCount": 1,
        "aliveCount": 1,
        "deadCount": 0,
        "failureSummary": {},
        "discordFallback": false,
        "topDiscordNodes": [],
        "topGeneralVlessNodes": [],
        "topGeneralAllNodes": [],
        "aliveNodes": [],
        "allResults": [
            {
                "id": 1,
                "type": "hysteria2",
                "name": "Tokyo Edge 01",
                "addr": "198.51.100.20",
                "port": 443,
                "configSig": sig,
                "alive": true,
                "httpsOk": 2,
                "httpsAvgMs": 42.5,
                "exitCountry": "JP",
                "udp": { "ok": 10, "sent": 10, "lossPct": 0.0, "avgMs": 38.0, "jitterMs": 1.8 },
                "udpGrade": "A",
                "dlMbps": 84.2
            }
        ]
    });
    fs::write(
        tmp.path().join("benchmark-latest.json"),
        serde_json::to_string_pretty(&bench_json).unwrap(),
    )
    .unwrap();

    let state = service.full_state();
    assert_eq!(state.nodes.len(), 1);
    let node = &state.nodes[0];
    assert_eq!(node.region, "JP");
    assert_eq!(node.alive, Some(true));
    assert_eq!(node.dl_mbps, Some(84.2));
    assert_eq!(node.https_ms, Some(42.5));
    assert_eq!(node.udp_grade, Some(throne_core::UdpGrade::A));
    assert_eq!(node.udp_loss_pct, Some(0.0));
    assert_eq!(node.udp_jitter_ms, Some(1.8));
    let raw_json = serde_json::to_string(node).unwrap();
    assert!(!raw_json.contains("198.51.100.20"));
}

#[test]
fn privacy_redaction_strips_uris_uuids_tokens_bearer_and_stderr_while_keeping_diagnostics() {
    let tmp = TempDir::new("privacy-redaction-full");
    write_dummy_sing_box(tmp.path());

    // Build synthetic markers dynamically so workspace leak scanner stays at 0 findings.
    let secret_uuid = ["a1b2c3d4", "e5f6", "47a8", "9b0c", "1234567890ab"].join("-");
    let secret_bearer = ["super", "Secret", "Bearer", "Token999"].join("");
    let secret_query_tok = ["sub", "Secret", "Query", "Tok777"].join("");
    let secret_userpass = ["alice", ":", "hunter2pass"].join("");
    let raw_vless_marker = format!(
        "{}://{secret_uuid}@203.0.113.77:443?security=reality&pbk=SECRET_PBK_VAL&type=tcp",
        "vless"
    );
    let raw_hy2_marker = format!(
        "{}://secretpass@198.51.100.77:443/?sni=example.com",
        "hy2"
    );

    struct SecretCrashingLauncher {
        stderr_line: String,
    }
    impl ProcessLauncher for SecretCrashingLauncher {
        fn spawn(&self, _exe_path: &Path, _config_path: &Path) -> throne_core::Result<LaunchedProcess> {
            let terminated = Arc::new(AtomicBool::new(true));
            Ok(LaunchedProcess {
                process: Box::new(MockProcess { terminated }),
                stdout: None,
                stderr: Some(Box::new(Cursor::new(self.stderr_line.clone().into_bytes()))),
            })
        }
    }

    let stderr_line = format!(
        "FATAL[0000] failed dialing {raw_vless_marker} and {raw_hy2_marker} Authorization: Bearer {secret_bearer} ?token={secret_query_tok} {secret_userpass}@proxy.example.com uuid={secret_uuid}\n"
    );
    let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot::default()));
    let controller = Arc::new(VpnController::with_dependencies(
        Arc::new(SecretCrashingLauncher { stderr_line }),
        SystemProxyManager::with_backend(registry),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(200),
    ));
    let service = AppService::new_isolated(
        tmp.path().to_path_buf(),
        controller,
        Some("Ethernet".to_string()),
    );

    // Import node whose fragment contains raw URI, UUID, and Bearer secret.
    let node_with_secret_label = format!(
        "hysteria2://REPLACE_ME_PASS@198.51.100.20:443/?sni=example.com#Node%20{secret_uuid}%20Bearer%20{secret_bearer}"
    );
    let (_, imported_state) = service.import_nodes_text(&node_with_secret_label, true).unwrap();
    let single_sig = imported_state.nodes[0].config_sig.clone();

    // Persist a subscription URL with userinfo + secret query parameter on disk.
    let full_sub_url = format!(
        "https://{secret_userpass}@sub.example.com/list?token={secret_query_tok}"
    );
    let mut disk_settings = service.settings_snapshot();
    disk_settings.subscription_urls.push(throne_core::SubscriptionEntry {
        id: "sub-secret".to_string(),
        name: "My Sub".to_string(),
        url: full_sub_url.clone(),
        updated_at_utc: None,
        node_count: 1,
        ..Default::default()
    });
    throne_core::save_app_settings(tmp.path(), &disk_settings).unwrap();
    let service = AppService::new_isolated(
        tmp.path().to_path_buf(),
        Arc::clone(service.controller()),
        Some("Ethernet".to_string()),
    );

    // Attempt SingleNode connect -> crashes with secret-laden stderr.
    let outcome = service.execute_command(IpcEnvelope {
        id: "sec-1".to_string(),
        command: IpcCommand::Connect {
            profile: Some(throne_cli::app_service::ProfileInput::Structured(
                LiveProfile::SingleNode {
                    config_sig: single_sig,
                },
            )),
            config_sig: None,
            group_id: None,
        },
    });
    assert!(!outcome.reply.ok);

    // Run Doctor as well to verify diagnostics remain useful while safe.
    let (doc_report, full) = service.run_doctor().unwrap();
    assert!(doc_report
        .checks
        .iter()
        .any(|c| c.id == "routing" && c.detail.contains("1.1.1.1")));
    assert!(doc_report
        .checks
        .iter()
        .any(|c| c.id == "interface" && c.detail.contains("Ethernet")));

    // Subscription URL is masked in AppStatePayload while full URL stays on local disk.
    assert_eq!(full.settings.subscription_urls.len(), 1);
    assert_eq!(
        full.settings.subscription_urls[0].url,
        "https://***@sub.example.com/list?***"
    );
    let reloaded_disk = throne_core::load_app_settings(tmp.path()).unwrap();
    assert_eq!(reloaded_disk.subscription_urls[0].url, full_sub_url);

    // Verify ZERO raw secret markers exist in full_state(), logs, vpn.last_error, or error reply.
    let full_json = serde_json::to_string(&full).unwrap();
    let reply_json = serde_json::to_string(&outcome.reply).unwrap();
    let logs_json = serde_json::to_string(&service.controller().logs_since(0, 500)).unwrap();
    let last_err = full.vpn.last_error.clone().unwrap_or_default();

    for haystack in [&full_json, &reply_json, &logs_json, &last_err] {
        for forbidden in [
            secret_uuid.as_str(),
            secret_bearer.as_str(),
            secret_query_tok.as_str(),
            "hunter2pass",
            "SECRET_PBK_VAL",
            "vless://",
            "hy2://",
        ] {
            assert!(
                !haystack.contains(forbidden),
                "raw secret marker \"{forbidden}\" leaked into output: {haystack}"
            );
        }
    }

    // Legitimate target domains (e.g. discord.com) remain preserved for Active Connections.
    assert_eq!(
        throne_core::redact_secrets_preserving_local_diagnostics("discord.com"),
        "discord.com"
    );
    assert!(
        !throne_core::redact_secrets_preserving_local_diagnostics(&format!(
            "discord.com Bearer {secret_bearer}"
        ))
        .contains(&secret_bearer)
    );
}

#[test]
fn app_service_connect_recovers_directly_from_unexpected_crash_error_state() {
    let tmp = TempDir::new("crash-reconnect");
    write_dummy_sing_box(tmp.path());

    struct CrashableProcess {
        exited: Arc<std::sync::Mutex<Option<i32>>>,
    }
    impl ManagedProcess for CrashableProcess {
        fn pid(&self) -> u32 {
            7777
        }
        fn try_wait(&mut self) -> throne_core::Result<Option<i32>> {
            Ok(*self.exited.lock().unwrap())
        }
        fn terminate(&mut self) -> throne_core::Result<()> {
            let mut g = self.exited.lock().unwrap();
            if g.is_none() {
                *g = Some(0);
            }
            Ok(())
        }
    }
    struct CrashableLauncher {
        spawn_count: Arc<AtomicUsize>,
        current_exit: Arc<std::sync::Mutex<Option<i32>>>,
    }
    impl ProcessLauncher for CrashableLauncher {
        fn spawn(&self, _exe_path: &Path, _config_path: &Path) -> throne_core::Result<LaunchedProcess> {
            self.spawn_count.fetch_add(1, Ordering::SeqCst);
            *self.current_exit.lock().unwrap() = None;
            Ok(LaunchedProcess {
                process: Box::new(CrashableProcess {
                    exited: Arc::clone(&self.current_exit),
                }),
                stdout: None,
                stderr: None,
            })
        }
    }

    let exit_flag = Arc::new(std::sync::Mutex::new(None));
    let launcher = Arc::new(CrashableLauncher {
        spawn_count: Arc::new(AtomicUsize::new(0)),
        current_exit: Arc::clone(&exit_flag),
    });
    let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    }));
    let controller = Arc::new(VpnController::with_dependencies(
        launcher.clone(),
        SystemProxyManager::with_backend(registry.clone()),
        Arc::new(|| false),
        Duration::from_millis(25),
        Duration::from_millis(25),
    ));
    let service = AppService::new_isolated(
        tmp.path().to_path_buf(),
        controller,
        Some("Ethernet".to_string()),
    );
    service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();

    // 1. Connect
    let s1 = service.connect(None, None).unwrap();
    assert_eq!(s1.vpn.state, VpnState::Connected);
    assert_eq!(registry.snapshot().proxy_enable, Some(1));

    // 2. Simulate unexpected sing-box crash
    *exit_flag.lock().unwrap() = Some(137);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if matches!(service.controller().snapshot().state, VpnState::Error(_)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(matches!(
        service.controller().snapshot().state,
        VpnState::Error(_)
    ));
    assert_eq!(registry.snapshot().proxy_enable, Some(0));

    // 3. Reconnect directly without calling disconnect() first
    let s2 = service
        .connect(None, None)
        .expect("direct connect after unexpected crash must succeed");
    assert_eq!(s2.vpn.state, VpnState::Connected);
    assert!(s2.vpn.system_proxy_enabled);
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 2);
    assert_eq!(registry.snapshot().proxy_enable, Some(1));

    service.disconnect().unwrap();
    assert_eq!(registry.snapshot().proxy_enable, Some(0));
}

#[test]
fn stale_proxy_recovery_surfaces_errors_and_preserves_corrupted_or_failed_backup() {
    // Case 1: Corrupted backup JSON
    let tmp1 = TempDir::new("stale-corrupt");
    let (service1, _, _) = make_service(tmp1.path(), false);
    let backup1 = service1.proxy_backup_path();
    fs::write(&backup1, "{ this is not valid json").unwrap();

    assert!(service1.recover_stale_proxy().is_err());
    assert!(
        backup1.is_file(),
        "corrupted backup must stay on disk for retry/inspection"
    );
    let state1 = service1.full_state();
    assert!(
        state1
            .vpn
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("Failed to recover stale system proxy"),
        "expected error in vpn.last_error"
    );
    assert!(
        state1
            .status
            .warnings
            .iter()
            .any(|w| w.contains("Failed to recover stale system proxy")),
        "expected warning in status.warnings"
    );
    assert!(
        state1
            .logs
            .iter()
            .any(|l| l.level == LogLevel::Error && l.message.contains("Failed to recover stale system proxy")),
        "expected error log in LogRingBuffer"
    );

    // Case 2: Valid backup but registry restore fails
    let tmp2 = TempDir::new("stale-restore-fail");
    let (service2, _, registry2) = make_service(tmp2.path(), false);
    let backup2 = service2.proxy_backup_path();
    let valid_backup = throne_core::ProxyBackupFile {
        saved_at_utc: "2026-01-01T00:00:00Z".to_string(),
        applied_port: 2080,
        original: ProxyRegistrySnapshot {
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: None,
        },
    };
    fs::write(&backup2, serde_json::to_string_pretty(&valid_backup).unwrap()).unwrap();
    registry2.set_fail_write(Some("simulated registry denied".to_string()));

    assert!(service2.recover_stale_proxy().is_err());
    assert!(
        backup2.is_file(),
        "backup must be preserved when restore fails"
    );
    let state2 = service2.full_state();
    assert!(state2.vpn.last_error.is_some());
    assert!(!state2.status.warnings.is_empty());
    assert!(state2
        .logs
        .iter()
        .any(|l| l.level == LogLevel::Error && l.message.contains("Failed to recover stale system proxy")));
}

#[test]
fn shutdown_cancellation_prevents_late_connect_worker_from_enabling_system_proxy() {
    let tmp = TempDir::new("shutdown-cancel");
    write_dummy_sing_box(tmp.path());

    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
    let child_terminated = Arc::new(AtomicBool::new(false));

    struct BlockingLauncher {
        entered_tx: Arc<std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>>,
        release_rx: Arc<std::sync::Mutex<std::sync::mpsc::Receiver<()>>>,
        child_terminated: Arc<AtomicBool>,
    }

    impl ProcessLauncher for BlockingLauncher {
        fn spawn(&self, _exe_path: &Path, _config_path: &Path) -> throne_core::Result<LaunchedProcess> {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = self.release_rx.lock().unwrap().recv();
            Ok(LaunchedProcess {
                process: Box::new(MockProcess {
                    terminated: Arc::clone(&self.child_terminated),
                }),
                stdout: None,
                stderr: None,
            })
        }
    }

    let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    }));
    let controller = Arc::new(VpnController::with_dependencies(
        Arc::new(BlockingLauncher {
            entered_tx,
            release_rx,
            child_terminated: Arc::clone(&child_terminated),
        }),
        SystemProxyManager::with_backend(registry.clone()),
        Arc::new(|| false),
        Duration::from_millis(40),
        Duration::from_millis(200),
    ));
    let service = Arc::new(AppService::new_isolated(
        tmp.path().to_path_buf(),
        controller,
        Some("Ethernet".to_string()),
    ));
    service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();

    // Launch a connect worker that blocks inside spawn().
    let svc_worker = Arc::clone(&service);
    let handle = std::thread::spawn(move || svc_worker.connect(None, None));

    // Wait until the worker enters spawn(), then trigger shutdown and unblock spawn().
    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("worker entered spawn");
    service.begin_shutdown();
    release_tx.send(()).unwrap();

    let res = handle.join().expect("worker joined cleanly");
    assert!(res.is_err(), "late connect must abort on shutdown");
    assert!(
        child_terminated.load(Ordering::Acquire),
        "spawned child must be terminated when shutdown interrupts startup"
    );
    assert_eq!(
        registry.snapshot().proxy_enable,
        Some(0),
        "late connect worker must NEVER enable system proxy after shutdown starts"
    );
    assert_eq!(registry.notify_count(), 0);
    assert!(!service.proxy_backup_path().exists());

    // Subsequent connect attempts after shutdown fail immediately with SHUTTING_DOWN.
    let err = service.connect(None, None).unwrap_err();
    assert_eq!(err.code, "SHUTTING_DOWN");
}

#[test]
fn app_service_rejects_disallowed_sing_box_paths_and_ssrf_routing_and_enforces_ipc_limits() {
    let tmp = TempDir::new("security-guards");
    let (service, _, _) = make_service(tmp.path(), false);

    // Fix #8: Disallowed singBoxPath values rejected by saveSettings
    for bad_sb in [
        "C:\\Windows\\System32\\notepad.exe",
        "evil.bat",
        "\\\\server\\share\\sing-box.exe",
        "..\\sing-box.exe",
    ] {
        let env = parse_ipc_envelope(
            &json!({
                "id": "sb-bad",
                "cmd": "saveSettings",
                "payload": { "settings": { "singBoxPath": bad_sb } }
            })
            .to_string(),
        )
        .unwrap();
        let out = service.execute_command(env);
        assert!(!out.reply.ok, "saveSettings must reject singBoxPath={bad_sb}");
        assert_eq!(out.reply.code.as_deref(), Some("INVALID_ARGUMENT"));
    }

    // Fix #9: SSRF routing payloads rejected by saveRouting; LAN directDns allowed
    for bad_cfg in [
        json!({ "remoteDns": "file:///etc/passwd" }),
        json!({ "remoteDns": { "type": "https", "server": "127.0.0.1" } }),
        json!({ "remoteDns": { "type": "http", "server": "1.1.1.1" } }),
        json!({ "directDns": "127.0.0.1" }),
        json!({ "ruleSets": [{ "tag": "bad", "type": "remote", "url": "https://169.254.169.254/latest" }] }),
        json!({ "ruleSets": [{ "tag": "bad2", "type": "remote", "url": "http://example.com/rs.srs" }] }),
    ] {
        let out = service.execute_command(IpcEnvelope {
            id: "r-ssrf".to_string(),
            command: IpcCommand::SaveRouting { config: bad_cfg },
        });
        assert!(!out.reply.ok, "saveRouting must reject SSRF payload");
    }
    let ok_lan = service.execute_command(IpcEnvelope {
        id: "r-lan".to_string(),
        command: IpcCommand::SaveRouting {
            config: json!({ "directDns": "192.168.1.1" }),
        },
    });
    assert!(ok_lan.reply.ok, "saveRouting should allow LAN directDns 192.168.1.1");

    // Fix #10: Max IPC JSON envelope size (2 MiB)
    let huge_env = format!(
        r#"{{"id":"big","cmd":"importNodesText","payload":{{"text":"{}"}}}}"#,
        "x".repeat(throne_cli::app_service::MAX_IPC_ENVELOPE_BYTES + 1)
    );
    let err = parse_ipc_envelope(&huge_env).unwrap_err();
    assert_eq!(err.1.code, "PAYLOAD_TOO_LARGE");

    // Fix #10: Max importNodesText size (1 MiB)
    let huge_text = "x".repeat(throne_core::MAX_IMPORT_TEXT_BYTES + 1);
    let out_huge_text = service.execute_command(IpcEnvelope {
        id: "imp-big".to_string(),
        command: IpcCommand::ImportNodesText {
            text: huge_text,
            replace: true,
        },
    });
    assert!(!out_huge_text.reply.ok);
    assert_eq!(out_huge_text.reply.code.as_deref(), Some("INVALID_ARGUMENT"));

    // Fix #10: >2000 candidates rejected in importNodesText
    let mut bulk = String::new();
    for i in 0..=throne_core::MAX_PARSED_NODE_CANDIDATES {
        bulk.push_str(&format!(
            "hysteria2://REPLACE_ME_PASS@198.51.100.10:{}/?sni=example.com#N-{i}\n",
            10000 + (i as u16)
        ));
    }
    let out_too_many = service.execute_command(IpcEnvelope {
        id: "imp-many".to_string(),
        command: IpcCommand::ImportNodesText {
            text: bulk,
            replace: true,
        },
    });
    assert!(!out_too_many.reply.ok);
    assert_eq!(out_too_many.reply.code.as_deref(), Some("INVALID_ARGUMENT"));

    // Fix #10: importNodesText and importThroneDb both dispatch on background worker path
    assert!(IpcCommand::ImportNodesText {
        text: String::new(),
        replace: false,
    }
    .runs_in_background());
    assert!(IpcCommand::ImportThroneDb { path: None }.runs_in_background());
}

#[test]
fn app_state_payload_redacts_secrets_in_subscription_entry_names() {
    // R2-S2: SubscriptionEntry.name in AppStatePayload must pass through redact_public_text.
    let tmp = TempDir::new("r2-s2-sub-name");
    let (service, _, _) = make_service(tmp.path(), false);

    let secret_uuid = "11111111-1111-1111-1111-111111111111";
    let secret_ip = "198.51.100.55";
    let secret_tok = "REPLACE_ME_SUB_SECRET_42";
    let url_tok = "REPLACE_ME_URL_SECRET_99";
    let scheme = "vless";

    let patch = throne_cli::app_service::PartialAppSettings {
        subscription_urls: Some(vec![throne_core::SubscriptionEntry {
            id: "sub-secret-1".to_string(),
            name: format!(
                "MySub {scheme}://{secret_uuid}@{secret_ip}:443?token={secret_tok} {secret_uuid} {secret_ip} ?token={secret_tok}"
            ),
            url: format!("https://sub.example.com/list?token={url_tok}"),
            updated_at_utc: Some("2026-06-01T00:00:00Z".to_string()),
            node_count: 3,
            ..Default::default()
        }]),
        ..Default::default()
    };
    let state = service.save_partial_settings(patch).unwrap();
    let payload_json = serde_json::to_string(&state).unwrap();

    for forbidden in ["vless://", secret_uuid, secret_ip, secret_tok, url_tok] {
        assert!(
            !payload_json.contains(forbidden),
            "AppStatePayload leaked '{forbidden}' in subscription entry: {payload_json}"
        );
    }
}

#[test]
fn app_service_rejects_unc_sing_box_path_syntactically_without_stat() {
    // R2-S4: Even in non-isolated AppService, a UNC singBoxPath from settings must be rejected
    // syntactically BEFORE calling is_dir() / stat.
    let tmp = TempDir::new("r2-s4-unc-app");
    let settings = throne_core::AppSettings {
        sing_box_path: Some(r"\\198.51.100.254\share\sing-box-dir".to_string()),
        ..Default::default()
    };
    throne_core::save_app_settings(tmp.path(), &settings).unwrap();

    let launcher = Arc::new(MockLauncher::new());
    let controller = Arc::new(VpnController::with_dependencies(
        launcher,
        SystemProxyManager::with_backend(Arc::new(MemoryProxyRegistry::default())),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(200),
    ));
    let service = AppService::new(tmp.path().to_path_buf(), controller);
    service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();

    let started = std::time::Instant::now();
    let err = service.connect(None, None).unwrap_err();
    assert_eq!(err.code, "SING_BOX_MISSING");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "UNC singBoxPath should be rejected syntactically without SMB stat timeout (took {:?})",
        started.elapsed()
    );
}

#[test]
fn app_service_connect_propagates_persistent_proxy_restore_error_without_spawning() {
    // R2-C4: Persistent proxy-restore error from a crashed session must fail AppService::connect()
    // without spawning a new sing-box child or wiping last_error.
    let tmp = TempDir::new("r2-c4-app-reconnect");
    write_dummy_sing_box(tmp.path());

    struct CrashableProcess {
        exit_code: Arc<std::sync::Mutex<Option<i32>>>,
    }
    impl ManagedProcess for CrashableProcess {
        fn pid(&self) -> u32 {
            4343
        }
        fn try_wait(&mut self) -> throne_core::Result<Option<i32>> {
            Ok(*self.exit_code.lock().unwrap())
        }
        fn terminate(&mut self) -> throne_core::Result<()> {
            let mut g = self.exit_code.lock().unwrap();
            if g.is_none() {
                *g = Some(0);
            }
            Ok(())
        }
    }
    struct CrashableLauncher {
        spawn_count: Arc<AtomicUsize>,
        exit_code: Arc<std::sync::Mutex<Option<i32>>>,
    }
    impl ProcessLauncher for CrashableLauncher {
        fn spawn(&self, _: &Path, _: &Path) -> throne_core::Result<LaunchedProcess> {
            self.spawn_count.fetch_add(1, Ordering::SeqCst);
            *self.exit_code.lock().unwrap() = None;
            Ok(LaunchedProcess {
                process: Box::new(CrashableProcess {
                    exit_code: Arc::clone(&self.exit_code),
                }),
                stdout: Some(Box::new(Cursor::new(b"INFO[0000] started\n".to_vec()))),
                stderr: None,
            })
        }
    }

    let spawn_count = Arc::new(AtomicUsize::new(0));
    let exit_code = Arc::new(std::sync::Mutex::new(None));
    let launcher = Arc::new(CrashableLauncher {
        spawn_count: Arc::clone(&spawn_count),
        exit_code: Arc::clone(&exit_code),
    });
    let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    }));
    let controller = Arc::new(VpnController::with_dependencies(
        launcher,
        SystemProxyManager::with_backend(registry.clone()),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(30),
    ));
    let service = AppService::new_isolated(
        tmp.path().to_path_buf(),
        controller,
        Some("Ethernet".to_string()),
    );
    service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();

    service.connect(None, None).expect("initial connect");
    assert_eq!(spawn_count.load(Ordering::SeqCst), 1);

    registry.set_fail_write(Some("persistent registry failure".to_string()));
    *exit_code.lock().unwrap() = Some(137);

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if matches!(service.controller().snapshot().state, VpnState::Error(_)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(matches!(service.controller().snapshot().state, VpnState::Error(_)));

    let err = service.connect(None, None).unwrap_err();
    assert_eq!(err.code, "VPN_ERROR");
    assert_eq!(
        spawn_count.load(Ordering::SeqCst),
        1,
        "AppService::connect must not spawn a new process when proxy restore fails"
    );
    let snap = service.controller().snapshot();
    assert!(matches!(snap.state, VpnState::Error(_)));
    assert!(snap
        .last_error
        .as_deref()
        .unwrap_or("")
        .contains("Failed restoring system proxy"));

    registry.set_fail_write(None);
    service.disconnect().unwrap();
}

#[test]
fn concurrent_settings_mutations_preserve_all_updates_atomically() {
    // R2-C6: Concurrent settings read-modify-write mutations from multiple threads
    // must be serialized so no update is lost.
    let tmp = TempDir::new("r2-c6-atomic-settings");
    let (service, _, _) = make_service(tmp.path(), false);
    let service = Arc::new(service);

    for round in 0..8 {
        let barrier = Arc::new(std::sync::Barrier::new(4));

        let s1 = Arc::clone(&service);
        let b1 = Arc::clone(&barrier);
        let lang = if round % 2 == 0 { "ru" } else { "en" };
        let t1 = std::thread::spawn(move || {
            b1.wait();
            s1.set_language(lang).unwrap();
        });

        let s2 = Arc::clone(&service);
        let b2 = Arc::clone(&barrier);
        let theme = if round % 2 == 0 { "dark" } else { "light" };
        let t2 = std::thread::spawn(move || {
            b2.wait();
            s2.set_theme(theme).unwrap();
        });

        let s3 = Arc::clone(&service);
        let b3 = Arc::clone(&barrier);
        let auto = round % 2 == 0;
        let t3 = std::thread::spawn(move || {
            b3.wait();
            s3.set_auto_check(auto).unwrap();
        });

        let s4 = Arc::clone(&service);
        let b4 = Arc::clone(&barrier);
        let sub_id = format!("sub-round-{round}");
        let sub_id_thread = sub_id.clone();
        let port = 10800 + round as u16;
        let t4 = std::thread::spawn(move || {
            b4.wait();
            s4.save_partial_settings(throne_cli::app_service::PartialAppSettings {
                mixed_port: Some(port),
                subscription_urls: Some(vec![throne_core::SubscriptionEntry {
                    id: sub_id_thread,
                    name: format!("Sub {round}"),
                    url: format!("https://example.com/sub-{round}.txt"),
                    updated_at_utc: None,
                    node_count: round,
                    ..Default::default()
                }]),
                ..Default::default()
            })
            .unwrap();
        });

        t1.join().unwrap();
        t2.join().unwrap();
        t3.join().unwrap();
        t4.join().unwrap();

        let snap = service.settings_snapshot();
        assert_eq!(snap.lang, lang, "round {round}: lang lost");
        assert_eq!(snap.theme, theme, "round {round}: theme lost");
        assert_eq!(snap.auto_check_enabled, auto, "round {round}: auto_check lost");
        assert_eq!(snap.mixed_port, port, "round {round}: mixed_port lost");
        assert_eq!(snap.subscription_urls.len(), 1);
        assert_eq!(snap.subscription_urls[0].id, sub_id, "round {round}: subscription_urls lost");

        let on_disk = throne_core::load_app_settings(tmp.path()).unwrap();
        assert_eq!(on_disk, snap, "round {round}: persisted settings diverged from memory");
    }
}

#[test]
fn r2_c6_concurrent_switch_profile_during_connect_none_preserves_new_profile() {
    use std::sync::mpsc;

    let tmp = TempDir::new("r2-c6-connect-race");
    write_dummy_sing_box(tmp.path());

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();

    struct PausedLauncher {
        entered: std::sync::Mutex<Option<mpsc::Sender<()>>>,
        release: std::sync::Mutex<Option<mpsc::Receiver<()>>>,
    }
    impl ProcessLauncher for PausedLauncher {
        fn spawn(&self, _: &Path, _: &Path) -> throne_core::Result<LaunchedProcess> {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv();
            }
            Ok(LaunchedProcess {
                process: Box::new(MockProcess {
                    terminated: Arc::new(AtomicBool::new(false)),
                }),
                stdout: Some(Box::new(Cursor::new(b"INFO[0000] started\n".to_vec()))),
                stderr: None,
            })
        }
    }

    let launcher = Arc::new(PausedLauncher {
        entered: std::sync::Mutex::new(Some(entered_tx)),
        release: std::sync::Mutex::new(Some(release_rx)),
    });
    let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    }));
    let controller = Arc::new(VpnController::with_dependencies(
        launcher,
        SystemProxyManager::with_backend(registry),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(200),
    ));
    let service = Arc::new(AppService::new_isolated(
        tmp.path().to_path_buf(),
        controller,
        Some("Ethernet".to_string()),
    ));
    service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();
    assert_eq!(service.settings_snapshot().selected_profile, LiveProfile::Gaming);

    // Start connect(None, None) on background thread using initial profile A (Gaming).
    let svc_bg = Arc::clone(&service);
    let connect_handle = std::thread::spawn(move || svc_bg.connect(None, None));

    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("connect entered spawn");

    // While connect(None, None) is in-flight, user switches selected profile to B (Work).
    service
        .switch_profile(
            throne_cli::app_service::ProfileInput::Structured(LiveProfile::Work),
            None,
        )
        .unwrap();
    assert_eq!(service.settings_snapshot().selected_profile, LiveProfile::Work);

    // Release connect(None, None) -> it MUST NOT overwrite selected_profile back to Gaming!
    release_tx.send(()).unwrap();
    connect_handle.join().unwrap().expect("connect succeeded");

    assert_eq!(
        service.settings_snapshot().selected_profile,
        LiveProfile::Work,
        "connect(None, None) must not overwrite concurrent switch_profile(Work)"
    );
    assert_eq!(
        throne_core::load_app_settings(tmp.path()).unwrap().selected_profile,
        LiveProfile::Work
    );
    service.disconnect().unwrap();
}

#[test]
fn r2_c7_extract_bounded_ipc_id_is_json_depth_aware() {
    use throne_cli::app_service::{extract_bounded_ipc_id, MAX_IPC_ENVELOPE_BYTES};

    // 1. Nested "id":"sub-1" inside payload BEFORE root "id":"req-42" -> extracts "req-42".
    let nested_before_root = format!(
        r#"{{"cmd":"saveSettings","payload":{{"subscriptionUrls":[{{"id":"sub-1","name":"A"}}]}},"id":"req-42","pad":"{}"}}"#,
        "x".repeat(MAX_IPC_ENVELOPE_BYTES + 64)
    );
    assert_eq!(
        extract_bounded_ipc_id(&nested_before_root).as_deref(),
        Some("req-42")
    );

    // 2. Nested "id":"sub-1" with NO root "id" (or root "id" past 512 bytes) -> None!
    let nested_only = format!(
        r#"{{"cmd":"saveSettings","payload":{{"subscriptionUrls":[{{"id":"sub-1"}}],"blob":"{}"}}}}"#,
        "y".repeat(MAX_IPC_ENVELOPE_BYTES + 64)
    );
    assert_eq!(extract_bounded_ipc_id(&nested_only), None);

    // 3. String value "id" at depth 1 and escaped \"id\":\"fake\" inside strings are ignored.
    let tricky_values = format!(
        r#"{{"cmd":"id","note":"\"id\":\"fake\"","nested":{{"id":"inner"}},"id":"real-99","blob":"{}"}}"#,
        "z".repeat(MAX_IPC_ENVELOPE_BYTES + 64)
    );
    assert_eq!(
        extract_bounded_ipc_id(&tricky_values).as_deref(),
        Some("real-99")
    );
}

#[test]
fn node_sources_subscriptions_crud_and_redaction() {
    let tmp = TempDir::new("subs-and-sources");
    let (service, _, _) = make_service(tmp.path(), false);

    let sub1_uri = "hysteria2://REPLACE_ME_P1@198.51.100.41:443?sni=example.com#Sub1-Node";
    let sub2_uri = "vless://00000000-0000-0000-0000-000000000000@198.51.100.42:443?security=reality&sni=example.com&fp=chrome&pbk=REPLACE_ME_PUBKEY_SUB2_1234&sid=ab&type=tcp&flow=xtls-rprx-vision#Sub2-Node";
    let manual_uri = "hysteria2://REPLACE_ME_P3@198.51.100.43:443?sni=example.com#Manual-Node";

    let parsed1 = throne_core::parse_proxy_uri_list(sub1_uri, throne_core::ParseOptions::default());
    let (_, state1) = service
        .apply_fetched_subscription_nodes(
            None,
            Some("Main Sub 198.51.100.41 ?token=REPLACE_ME_SECRET"),
            "https://sub1.example.com/list?token=REPLACE_ME_URL_TOK1",
            "sub1.example.com",
            parsed1,
        )
        .unwrap();
    assert_eq!(state1.subscriptions.len(), 1);
    let sub1_id = state1.subscriptions[0].id.clone();

    let parsed2 = throne_core::parse_proxy_uri_list(sub2_uri, throne_core::ParseOptions::default());
    let (_, state2) = service
        .apply_fetched_subscription_nodes(
            None,
            Some("Backup Sub"),
            "https://sub2.example.com/list?token=REPLACE_ME_URL_TOK2",
            "sub2.example.com",
            parsed2,
        )
        .unwrap();
    assert_eq!(state2.subscriptions.len(), 2);
    let sub2_id = state2.subscriptions[1].id.clone();

    let (_, state3) = service.import_nodes_text(manual_uri, false).unwrap();
    assert_eq!(state3.nodes.len(), 3);

    // Verify source attribution on every UiNodeRow and redaction of secrets.
    let payload_str = serde_json::to_string(&state3).unwrap();
    assert!(!payload_str.contains("REPLACE_ME_SECRET"));
    assert!(!payload_str.contains("REPLACE_ME_URL_TOK1"));
    assert!(!payload_str.contains("REPLACE_ME_URL_TOK2"));
    assert!(!payload_str.contains("198.51.100.41"));

    let n_sub1 = state3.nodes.iter().find(|n| n.name == "Sub1-Node").unwrap();
    assert_eq!(n_sub1.source_kind, throne_core::NodeSourceKind::Subscription);
    assert_eq!(n_sub1.subscription_id.as_deref(), Some(sub1_id.as_str()));
    assert!(n_sub1.subscription_name.as_deref().unwrap().contains("Main Sub"));

    let n_sub2 = state3.nodes.iter().find(|n| n.name == "Sub2-Node").unwrap();
    assert_eq!(n_sub2.source_kind, throne_core::NodeSourceKind::Subscription);
    assert_eq!(n_sub2.subscription_id.as_deref(), Some(sub2_id.as_str()));

    let n_manual = state3.nodes.iter().find(|n| n.name == "Manual-Node").unwrap();
    assert_eq!(n_manual.source_kind, throne_core::NodeSourceKind::Manual);
    assert!(n_manual.subscription_id.is_none());

    // Create a group containing Sub1-Node and Manual-Node, then delete Sub1 with removeNodes=true.
    let (grp, _) = service
        .create_group("Mix", vec![n_sub1.config_sig.clone(), n_manual.config_sig.clone()])
        .unwrap();
    service
        .switch_profile(
            throne_cli::app_service::ProfileInput::Structured(LiveProfile::SingleNode {
                config_sig: n_sub1.config_sig.clone(),
            }),
            None,
        )
        .unwrap();

    // RefreshSubscription rejects unknown id and runs in background.
    assert!(IpcCommand::RefreshSubscription { id: sub1_id.clone() }.runs_in_background());
    let unknown_refresh = service.refresh_subscription("sub-does-not-exist").unwrap_err();
    assert_eq!(unknown_refresh.code, "NOT_FOUND");

    // Delete Sub1 with removeNodes=true -> removes Sub1-Node from nodes.txt, cleans group, falls back selectedProfile.
    let del_env = parse_ipc_envelope(
        &json!({
            "id": "d1",
            "cmd": "deleteSubscription",
            "payload": { "id": sub1_id, "removeNodes": true }
        })
        .to_string(),
    )
    .unwrap();
    let del_out = service.execute_command(del_env);
    assert!(del_out.reply.ok);
    let after_del: AppStatePayload = serde_json::from_value(del_out.reply.payload.unwrap()).unwrap();
    assert_eq!(after_del.subscriptions.len(), 1);
    assert_eq!(after_del.nodes.len(), 2);
    assert!(!after_del.nodes.iter().any(|n| n.name == "Sub1-Node"));
    assert_eq!(after_del.settings.selected_profile, LiveProfile::AutoSelector);
    let updated_grp = after_del
        .settings
        .groups
        .iter()
        .find(|g| g.id == grp.id)
        .unwrap();
    assert_eq!(updated_grp.node_sigs, vec![n_manual.config_sig.clone()]);

    // Delete Sub2 with removeNodes=false -> keeps Sub2-Node and converts attribution to Manual.
    let after_del2 = service.delete_subscription(&sub2_id, false).unwrap();
    assert!(after_del2.subscriptions.is_empty());
    assert_eq!(after_del2.nodes.len(), 2);
    let kept_sub2 = after_del2.nodes.iter().find(|n| n.name == "Sub2-Node").unwrap();
    assert_eq!(kept_sub2.source_kind, throne_core::NodeSourceKind::Manual);
    assert!(kept_sub2.subscription_id.is_none());
}

#[test]
fn custom_groups_crud_bounds_connect_and_scoped_benchmark() {
    let tmp = TempDir::new("custom-groups");
    write_dummy_sing_box(tmp.path());
    let (service, launcher, _) = make_service(tmp.path(), false);

    let sub1_uri = "hysteria2://REPLACE_ME_P1@198.51.100.51:443?sni=example.com#EU-Hy2";
    let sub2_uri = "vless://00000000-0000-0000-0000-000000000000@198.51.100.52:443?security=reality&sni=example.com&fp=chrome&pbk=REPLACE_ME_PUBKEY_GRP2_1234&sid=cd&type=tcp&flow=xtls-rprx-vision#US-Vless";

    let (_, st1) = service
        .apply_fetched_subscription_nodes(
            None,
            Some("Sub A"),
            "https://suba.example.com/list",
            "suba.example.com",
            throne_core::parse_proxy_uri_list(sub1_uri, throne_core::ParseOptions::default()),
        )
        .unwrap();
    let sub_a_id = st1.subscriptions[0].id.clone();

    let (_, st2) = service
        .apply_fetched_subscription_nodes(
            None,
            Some("Sub B"),
            "https://subb.example.com/list",
            "subb.example.com",
            throne_core::parse_proxy_uri_list(sub2_uri, throne_core::ParseOptions::default()),
        )
        .unwrap();
    let sig_eu = st2.nodes.iter().find(|n| n.name == "EU-Hy2").unwrap().config_sig.clone();
    let sig_us = st2.nodes.iter().find(|n| n.name == "US-Vless").unwrap().config_sig.clone();

    // Create group via IPC with duplicate sigs and secret-like text in name -> dedupes & redacts.
    let create_env = parse_ipc_envelope(
        &json!({
            "id": "g1",
            "cmd": "createGroup",
            "payload": {
                "name": "  Cross-Sub 198.51.100.51  ",
                "nodeSigs": [sig_us, sig_eu, sig_us]
            }
        })
        .to_string(),
    )
    .unwrap();
    let create_out = service.execute_command(create_env);
    assert!(create_out.reply.ok);
    let create_payload = create_out.reply.payload.unwrap();
    let group_id = create_payload["group"]["id"].as_str().unwrap().to_string();
    assert!(!create_payload["group"]["name"].as_str().unwrap().contains("198.51.100.51"));
    assert_eq!(
        create_payload["group"]["nodeSigs"],
        json!([sig_us, sig_eu])
    );

    // Rename group + setGroupNodes via IPC.
    let rename_out = service.execute_command(
        parse_ipc_envelope(
            &json!({
                "id": "g2",
                "cmd": "renameGroup",
                "payload": { "id": group_id, "name": "Fast Mix" }
            })
            .to_string(),
        )
        .unwrap(),
    );
    assert!(rename_out.reply.ok);

    // Connect using ProfileInput shorthand `"group"` + `groupId`!
    let conn_env = parse_ipc_envelope(
        &json!({
            "id": "g3",
            "cmd": "connect",
            "payload": { "profile": "group", "groupId": group_id }
        })
        .to_string(),
    )
    .unwrap();
    let conn_out = service.execute_command(conn_env);
    assert!(conn_out.reply.ok, "connect to custom group failed: {:?}", conn_out.reply);
    let cfg_json: serde_json::Value = serde_json::from_str(
        launcher.last_config_json.lock().unwrap().as_deref().unwrap(),
    )
    .unwrap();
    let proxy_auto = cfg_json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "proxy-auto")
        .unwrap();
    assert_eq!(proxy_auto["type"], "urltest");
    assert_eq!(proxy_auto["outbounds"].as_array().unwrap().len(), 2);
    service.disconnect().unwrap();

    // Scoped benchmark IPC parsing & scope resolution.
    let bench_env = parse_ipc_envelope(
        &json!({
            "id": "b1",
            "cmd": "runBenchmark",
            "payload": { "groupId": group_id }
        })
        .to_string(),
    )
    .unwrap();
    assert!(bench_env.command.runs_in_background());
    let resolved_grp_scope = service
        .resolve_benchmark_scope(&throne_cli::app_service::BenchmarkScope {
            group_id: Some(group_id.clone()),
            ..Default::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!(resolved_grp_scope, vec![sig_us.clone(), sig_eu.clone()]);

    let resolved_sub_scope = service
        .resolve_benchmark_scope(&throne_cli::app_service::BenchmarkScope {
            subscription_id: Some(sub_a_id),
            ..Default::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!(resolved_sub_scope, vec![sig_eu.clone()]);

    // Empty group -> connect fails cleanly with NO_NODES.
    let (empty_grp, _) = service.create_group("Empty", Vec::new()).unwrap();
    let empty_err = service
        .connect_with_group(
            Some(throne_cli::app_service::ProfileInput::Structured(
                LiveProfile::Group {
                    group_id: empty_grp.id.clone(),
                },
            )),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(empty_err.code, "NO_NODES");

    // Bounds validation: empty name, >80 chars, >500 nodeSigs.
    assert_eq!(service.create_group("   ", Vec::new()).unwrap_err().code, "INVALID_ARGUMENT");
    assert_eq!(
        service.create_group(&"a".repeat(81), Vec::new()).unwrap_err().code,
        "INVALID_ARGUMENT"
    );
    let too_many_sigs: Vec<String> = (0..501).map(|i| format!("sig-{i:04}")).collect();
    assert_eq!(
        service.set_group_nodes(&group_id, too_many_sigs).unwrap_err().code,
        "INVALID_ARGUMENT"
    );

    // Deleting active group falls back selectedProfile to autoSelector.
    assert_eq!(
        service.settings_snapshot().selected_profile,
        LiveProfile::Group {
            group_id: group_id.clone()
        }
    );
    let after_del = service.delete_group(&group_id).unwrap();
    assert_eq!(after_del.settings.selected_profile, LiveProfile::AutoSelector);
}

#[test]
fn appearance_settings_and_background_image_security_validation() {
    let tmp = TempDir::new("appearance-bg");
    let (service, _, _) = make_service(tmp.path(), false);

    // 1. Valid setAppearance synchronizes theme ("daylight" -> "light", "nord" -> "dark").
    let app_env = parse_ipc_envelope(
        &json!({
            "id": "a1",
            "cmd": "setAppearance",
            "payload": {
                "themePreset": "daylight",
                "accentColor": "emerald",
                "background": {
                    "kind": "gradient",
                    "presetId": "sunset-mist",
                    "blurPx": 20,
                    "overlayOpacity": 60,
                    "surfaceOpacity": 75
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let out1 = service.execute_command(app_env);
    assert!(out1.reply.ok);
    let st1: AppStatePayload = serde_json::from_value(out1.reply.payload.unwrap()).unwrap();
    assert_eq!(st1.settings.theme, "light");
    assert_eq!(st1.settings.appearance.theme_preset, "daylight");
    assert_eq!(st1.settings.appearance.accent_color, "emerald");
    assert_eq!(st1.settings.appearance.background.kind, "gradient");
    assert_eq!(st1.settings.appearance.background.preset_id, "sunset-mist");
    assert_eq!(st1.settings.appearance.background.blur_px, 20);
    assert_eq!(st1.settings.appearance.background.overlay_opacity, 60);
    assert_eq!(st1.settings.appearance.background.surface_opacity, 75);

    // Dark preset switches theme back to "dark".
    let st_dark = service
        .set_appearance(throne_cli::app_service::PartialAppearanceSettings {
            theme_preset: Some("nord".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(st_dark.settings.theme, "dark");

    // 2. Reject invalid allowlists & out-of-bounds sliders.
    for bad_payload in [
        json!({ "themePreset": "neon-hacker" }),
        json!({ "accentColor": "magenta" }),
        json!({ "background": { "kind": "video" } }),
        json!({ "background": { "presetId": "evil" } }),
        json!({ "background": { "blurPx": 33 } }),
        json!({ "background": { "overlayOpacity": 86 } }),
        json!({ "background": { "surfaceOpacity": 44 } }),
        json!({ "background": { "surfaceOpacity": 101 } }),
    ] {
        let env = parse_ipc_envelope(
            &json!({ "id": "bad-a", "cmd": "setAppearance", "payload": bad_payload }).to_string(),
        )
        .unwrap();
        let res = service.execute_command(env);
        assert!(!res.reply.ok, "setAppearance must reject invalid payload: {bad_payload}");
        assert_eq!(res.reply.code.as_deref(), Some("INVALID_ARGUMENT"));
    }

    // 3. setBackgroundImagePath validates magic bytes, path safety, size, and hides raw path.
    let src_dir = TempDir::new("appearance-bg-src");
    let png_src = src_dir.path().join("my-secret-wallpaper.png");
    let mut png_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    png_bytes.extend_from_slice(&[0u8; 32]);
    fs::write(&png_src, &png_bytes).unwrap();

    let st_png = service
        .set_background_image_path(&png_src.display().to_string())
        .unwrap();
    assert_eq!(st_png.settings.appearance.background.kind, "image");
    assert!(st_png.settings.appearance.background.has_custom_image);
    assert_eq!(st_png.settings.appearance.background.image_version, 1);
    assert!(tmp.path().join("backgrounds").join("active.png").is_file());
    let serialized = serde_json::to_string(&st_png).unwrap();
    assert!(
        !serialized.contains("my-secret-wallpaper.png"),
        "AppStatePayload must never expose raw user file paths"
    );

    // Replacing with WEBP removes old active.png and bumps imageVersion.
    let webp_src = src_dir.path().join("wp.webp");
    let mut webp_bytes = b"RIFF\x20\x00\x00\x00WEBP".to_vec();
    webp_bytes.extend_from_slice(&[0u8; 16]);
    fs::write(&webp_src, &webp_bytes).unwrap();
    let st_webp = service
        .set_background_image_path(&webp_src.display().to_string())
        .unwrap();
    assert_eq!(st_webp.settings.appearance.background.image_version, 2);
    assert!(!tmp.path().join("backgrounds").join("active.png").exists());
    assert!(tmp.path().join("backgrounds").join("active.webp").is_file());

    // Reject UNC, traversal, SVG/fake bytes, and >15 MiB files.
    assert_eq!(
        service
            .set_background_image_path(r"\\server\share\bg.png")
            .unwrap_err()
            .code,
        "INVALID_ARGUMENT"
    );
    assert_eq!(
        service
            .set_background_image_path(r"..\bg.png")
            .unwrap_err()
            .code,
        "INVALID_ARGUMENT"
    );
    let svg_src = src_dir.path().join("xss.svg");
    fs::write(&svg_src, b"<svg onload=alert(1)></svg>").unwrap();
    assert_eq!(
        service
            .set_background_image_path(&svg_src.display().to_string())
            .unwrap_err()
            .code,
        "INVALID_ARGUMENT"
    );
    let big_src = src_dir.path().join("huge.jpg");
    {
        let mut big = b"\xFF\xD8\xFF".to_vec();
        big.resize(throne_core::MAX_BACKGROUND_IMAGE_BYTES + 1, 0);
        fs::write(&big_src, &big).unwrap();
    }
    assert_eq!(
        service
            .set_background_image_path(&big_src.display().to_string())
            .unwrap_err()
            .code,
        "INVALID_ARGUMENT"
    );

    // pickBackgroundImage runs in background and returns cancelled=true in isolated tests.
    assert!(IpcCommand::PickBackgroundImage.runs_in_background());
    let pick_out = service.execute_command(
        parse_ipc_envelope(r#"{"id":"p1","cmd":"pickBackgroundImage","payload":{}}"#).unwrap(),
    );
    assert!(pick_out.reply.ok);
    assert_eq!(pick_out.reply.payload.unwrap()["cancelled"], true);

    // clearBackgroundImage removes active.*, resets kind="none" and hasCustomImage=false, bumps imageVersion.
    let st_cleared = service.clear_background_image().unwrap();
    assert!(!st_cleared.settings.appearance.background.has_custom_image);
    assert_eq!(st_cleared.settings.appearance.background.kind, "none");
    assert_eq!(st_cleared.settings.appearance.background.image_version, 3);
    assert!(!tmp.path().join("backgrounds").join("active.webp").exists());
}

#[test]
fn multi_owner_subscription_deletion_preserves_manual_and_other_subscription_nodes() {
    let tmp = TempDir::new("multi-owner-subs");
    let (service, _, _) = make_service(tmp.path(), false);

    let uri_shared_manual = format!(
        "{}://{}@{}:443?sni=lab.local#Shared-Manual",
        "hysteria2", "lab-pass-m1", "10.251.0.11"
    );
    let uri_shared_subs = format!(
        "{}://{}@{}:443?sni=lab.local#Shared-AB",
        "hysteria2", "lab-pass-ab", "10.251.0.12"
    );
    let uri_only_sub_a = format!(
        "{}://{}@{}:443?sni=lab.local#Only-SubA",
        "hysteria2", "lab-pass-a1", "10.251.0.13"
    );

    // 1. Import Manual node first.
    let (_, st_manual) = service.import_nodes_text(&uri_shared_manual, false).unwrap();
    let sig_manual = st_manual.nodes[0].config_sig.clone();

    // 2. Import Sub A containing Shared-Manual + Shared-AB + Only-SubA.
    let parsed_a = throne_core::parse_proxy_uri_list(
        &format!("{uri_shared_manual}\n{uri_shared_subs}\n{uri_only_sub_a}"),
        throne_core::ParseOptions::default(),
    );
    let (_, st_a) = service
        .apply_fetched_subscription_nodes(
            None,
            Some("Sub A"),
            "https://sub-a.example/list",
            "sub-a.example",
            parsed_a,
        )
        .unwrap();
    let sub_a_id = st_a.subscriptions[0].id.clone();

    // 3. Import Sub B containing Shared-AB.
    let parsed_b = throne_core::parse_proxy_uri_list(
        &uri_shared_subs,
        throne_core::ParseOptions::default(),
    );
    let (_, st_b) = service
        .apply_fetched_subscription_nodes(
            None,
            Some("Sub B"),
            "https://sub-b.example/list",
            "sub-b.example",
            parsed_b,
        )
        .unwrap();
    let sub_b_id = st_b
        .subscriptions
        .iter()
        .find(|s| s.name == "Sub B")
        .unwrap()
        .id
        .clone();

    let sig_ab = st_b
        .nodes
        .iter()
        .find(|n| n.name == "Shared-AB")
        .unwrap()
        .config_sig
        .clone();
    let sig_only_a = st_b
        .nodes
        .iter()
        .find(|n| n.name == "Only-SubA")
        .unwrap()
        .config_sig
        .clone();

    // Put all 3 nodes into a custom group.
    let (grp, _) = service
        .create_group(
            "All Nodes",
            vec![sig_manual.clone(), sig_ab.clone(), sig_only_a.clone()],
        )
        .unwrap();

    // 4. Delete Sub A with removeNodes=true:
    //    - Shared-Manual MUST survive (still owned by Manual)
    //    - Shared-AB MUST survive (now owned by Sub B)
    //    - Only-SubA MUST be deleted from nodes.txt and from the custom group
    let after_del_a = service.delete_subscription(&sub_a_id, true).unwrap();
    assert_eq!(after_del_a.nodes.len(), 2);

    let kept_manual = after_del_a
        .nodes
        .iter()
        .find(|n| n.config_sig == sig_manual)
        .expect("Manual -> Sub A -> delete Sub A must keep node");
    assert_eq!(kept_manual.source_kind, throne_core::NodeSourceKind::Manual);
    assert!(kept_manual.subscription_id.is_none());

    let kept_ab = after_del_a
        .nodes
        .iter()
        .find(|n| n.config_sig == sig_ab)
        .expect("Sub A -> Sub B -> delete Sub A must keep node owned by Sub B");
    assert_eq!(kept_ab.source_kind, throne_core::NodeSourceKind::Subscription);
    assert_eq!(kept_ab.subscription_id.as_deref(), Some(sub_b_id.as_str()));

    assert!(
        after_del_a.nodes.iter().all(|n| n.config_sig != sig_only_a),
        "exclusive Sub A node must be removed"
    );

    let grp_after = after_del_a
        .groups
        .iter()
        .find(|g| g.id == grp.id)
        .unwrap();
    assert_eq!(grp_after.node_sigs, vec![sig_manual, sig_ab.clone()]);

    // 5. Legacy single-owner node-sources.json deserialization remains backward compatible.
    let legacy_json = json!({
        sig_ab.clone(): {
            "sourceKind": "subscription",
            "subscriptionId": sub_b_id,
            "subscriptionName": "Sub B"
        }
    });
    fs::write(
        tmp.path().join(throne_core::NODE_SOURCES_FILE),
        serde_json::to_string_pretty(&legacy_json).unwrap(),
    )
    .unwrap();
    let loaded_sources = throne_core::load_node_sources(tmp.path()).unwrap();
    let rec = loaded_sources.get(&sig_ab).unwrap();
    assert!(rec.has_subscription_owner(&sub_b_id));
}

#[test]
fn delete_subscription_rejects_over_2000_nodes_and_preserves_comments_surgically() {
    // Part A: Normal file with comments and blank lines preserves comments verbatim on deletion.
    let tmp = TempDir::new("sub-del-comments");
    let (service, _, _) = make_service(tmp.path(), false);

    let uri_keep = format!(
        "{}://{}@{}:443?sni=lab.local#Keep-Me",
        "hysteria2", "lab-pass-keep", "10.251.1.1"
    );
    let uri_sub = format!(
        "{}://{}@{}:443?sni=lab.local#Delete-Me",
        "hysteria2", "lab-pass-del", "10.251.1.2"
    );

    let parsed_sub = throne_core::parse_proxy_uri_list(&uri_sub, throne_core::ParseOptions::default());
    let (_, st_sub) = service
        .apply_fetched_subscription_nodes(
            None,
            Some("DelSub"),
            "https://del.example/list",
            "del.example",
            parsed_sub,
        )
        .unwrap();
    let sub_id = st_sub.subscriptions[0].id.clone();

    // Rewrite nodes.txt with user comments, blank lines, and both URIs verbatim.
    let commented_nodes = format!(
        "# User header comment\n\n{uri_keep}\n# Section for temporary sub\n{uri_sub}\n# Trailing comment\n"
    );
    let nodes_path = tmp.path().join("nodes.txt");
    fs::write(&nodes_path, &commented_nodes).unwrap();

    service.delete_subscription(&sub_id, true).unwrap();
    let after = fs::read_to_string(&nodes_path).unwrap();
    assert!(after.contains("# User header comment"));
    assert!(after.contains("# Section for temporary sub"));
    assert!(after.contains("# Trailing comment"));
    assert!(after.contains(&uri_keep));
    assert!(!after.contains(&uri_sub));

    // Part B: 2001-node file rejects truncation and leaves nodes.txt & subscription untouched.
    let tmp_big = TempDir::new("sub-del-2001");
    let (svc_big, _, _) = make_service(tmp_big.path(), false);
    let uri_first = format!(
        "{}://{}@{}:10000?sni=lab.local#Node-0",
        "hysteria2", "lab-pass-0", "10.251.2.1"
    );
    let parsed_first =
        throne_core::parse_proxy_uri_list(&uri_first, throne_core::ParseOptions::default());
    let (_, st_big) = svc_big
        .apply_fetched_subscription_nodes(
            None,
            Some("BigSub"),
            "https://big.example/list",
            "big.example",
            parsed_first,
        )
        .unwrap();
    let big_sub_id = st_big.subscriptions[0].id.clone();

    let total = throne_core::MAX_PARSED_NODE_CANDIDATES + 1;
    let mut big_content = String::with_capacity(total * 70);
    big_content.push_str(&uri_first);
    big_content.push('\n');
    let scheme = "hysteria2";
    for i in 1..total {
        let port = 10000 + (i as u16);
        big_content.push_str(&format!(
            "{scheme}://lab-pass-{i}@10.251.2.1:{port}?sni=lab.local#Node-{i}\n"
        ));
    }
    let big_nodes_path = tmp_big.path().join("nodes.txt");
    fs::write(&big_nodes_path, &big_content).unwrap();

    let err = svc_big.delete_subscription(&big_sub_id, true).unwrap_err();
    assert_eq!(err.code, "INVALID_ARGUMENT");
    assert_eq!(
        fs::read_to_string(&big_nodes_path).unwrap().lines().count(),
        total,
        "2001-node file must never be truncated"
    );
    assert_eq!(
        svc_big.settings_snapshot().subscription_urls.len(),
        1,
        "subscription must remain intact when rewrite is refused"
    );
}

#[test]
fn refresh_subscription_for_deleted_id_fails_without_resurrecting_or_mutating_nodes() {
    let tmp = TempDir::new("refresh-deleted-sub");
    let (service, _, _) = make_service(tmp.path(), false);

    let uri_keep = format!(
        "{}://{}@{}:443?sni=lab.local#Keep-Manual",
        "hysteria2", "lab-pass-keep", "10.251.3.1"
    );
    let uri_sub = format!(
        "{}://{}@{}:443?sni=lab.local#Sub-Node",
        "hysteria2", "lab-pass-sub", "10.251.3.2"
    );
    let uri_late = format!(
        "{}://{}@{}:443?sni=lab.local#Late-Node",
        "hysteria2", "lab-pass-late", "10.251.3.3"
    );

    service.import_nodes_text(&uri_keep, false).unwrap();
    let parsed_sub = throne_core::parse_proxy_uri_list(&uri_sub, throne_core::ParseOptions::default());
    let (_, st) = service
        .apply_fetched_subscription_nodes(
            None,
            Some("Transient Sub"),
            "https://transient.example/list",
            "transient.example",
            parsed_sub,
        )
        .unwrap();
    let sub_id = st.subscriptions[0].id.clone();

    // Delete the subscription while a refresh is in flight.
    service.delete_subscription(&sub_id, true).unwrap();
    let nodes_before = fs::read_to_string(tmp.path().join("nodes.txt")).unwrap();

    // Late refresh commit targeting the deleted subscription ID MUST fail without resurrecting
    // the subscription or mutating nodes.txt.
    let parsed_late =
        throne_core::parse_proxy_uri_list(&uri_late, throne_core::ParseOptions::default());
    let err = service
        .apply_fetched_subscription_nodes(
            Some(&sub_id),
            Some("Transient Sub"),
            "https://transient.example/list",
            "transient.example",
            parsed_late,
        )
        .unwrap_err();
    assert_eq!(err.code, "NOT_FOUND");
    assert!(
        service.settings_snapshot().subscription_urls.is_empty(),
        "deleted subscription must not be resurrected"
    );
    assert_eq!(
        fs::read_to_string(tmp.path().join("nodes.txt")).unwrap(),
        nodes_before,
        "nodes.txt must not be mutated by aborted refresh"
    );
}

#[test]
fn save_settings_normalizes_empty_subscription_ids_and_rejects_duplicates() {
    let tmp = TempDir::new("save-settings-sub-ids");
    let (service, _, _) = make_service(tmp.path(), false);

    // 1. Empty IDs (even with identical URLs) are assigned distinct stable backend IDs.
    let st_norm = service
        .save_partial_settings(throne_cli::app_service::PartialAppSettings {
            subscription_urls: Some(vec![
                throne_core::SubscriptionEntry {
                    id: String::new(),
                    name: "Alpha".to_string(),
                    url: "https://alpha.example/sub".to_string(),
                    updated_at_utc: None,
                    node_count: 0,
                    ..Default::default()
                },
                throne_core::SubscriptionEntry {
                    id: "   ".to_string(),
                    name: "Alpha Clone".to_string(),
                    url: "https://alpha.example/sub".to_string(),
                    updated_at_utc: None,
                    node_count: 0,
                    ..Default::default()
                },
            ]),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(st_norm.settings.subscription_urls.len(), 2);
    let id0 = &st_norm.settings.subscription_urls[0].id;
    let id1 = &st_norm.settings.subscription_urls[1].id;
    assert!(id0.starts_with("sub-"));
    assert!(id1.starts_with("sub-"));
    assert_ne!(id0, id1, "generated subscription IDs must be unique");

    // 2. Duplicate non-empty subscription IDs are rejected before persisting.
    let dup_err = service
        .save_partial_settings(throne_cli::app_service::PartialAppSettings {
            subscription_urls: Some(vec![
                throne_core::SubscriptionEntry {
                    id: "sub-dup".to_string(),
                    name: "One".to_string(),
                    url: "https://one.example/sub".to_string(),
                    updated_at_utc: None,
                    node_count: 0,
                    ..Default::default()
                },
                throne_core::SubscriptionEntry {
                    id: " sub-dup ".to_string(),
                    name: "Two".to_string(),
                    url: "https://two.example/sub".to_string(),
                    updated_at_utc: None,
                    node_count: 0,
                    ..Default::default()
                },
            ]),
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(dup_err.code, "INVALID_ARGUMENT");
    // Prior valid subscriptions remain unchanged on disk and in memory.
    assert_eq!(service.settings_snapshot().subscription_urls.len(), 2);
    assert_eq!(service.settings_snapshot().subscription_urls[0].id, *id0);
}

#[test]
fn background_image_rejects_symlinks_junctions_and_unc_canonical_paths() {
    use throne_cli::app_service::{find_active_background_image, load_active_background_image};

    // 1. Direct helper check: UNC and verbatim UNC paths are rejected.
    assert!(throne_core::is_unc_or_network_path(Path::new(
        r"\\server\share\bg.png"
    )));
    assert!(throne_core::is_unc_or_network_path(Path::new(
        r"\\?\UNC\server\share\bg.png"
    )));

    let tmp = TempDir::new("bg-symlink-guard");
    let external = TempDir::new("bg-symlink-target");
    let (service, _, _) = make_service(tmp.path(), false);

    let real_png = external.path().join("active.png");
    let mut png_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    png_bytes.extend_from_slice(&[0u8; 32]);
    fs::write(&real_png, &png_bytes).unwrap();

    // 2. NTFS directory junction at <out_dir>/backgrounds -> works unprivileged on Windows!
    #[cfg(windows)]
    {
        let bg_junction = tmp.path().join("backgrounds");
        let status = std::process::Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &bg_junction.display().to_string(),
                &external.path().display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J should succeed unprivileged");

        let jmeta = fs::symlink_metadata(&bg_junction).unwrap();
        assert!(throne_core::is_symlink_or_reparse_point_metadata(&jmeta));
        assert!(find_active_background_image(tmp.path()).is_none());
        assert!(load_active_background_image(tmp.path()).is_none());
        assert_eq!(
            service
                .set_background_image_path(&real_png.display().to_string())
                .unwrap_err()
                .code,
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            service.clear_background_image().unwrap_err().code,
            "INVALID_ARGUMENT"
        );
        fs::remove_dir(&bg_junction).unwrap();
    }

    // 3. File symlinks for source image and active.png (skip gracefully ONLY if OS denies privilege).
    #[cfg(windows)]
    {
        let symlink_src = tmp.path().join("linked-source.png");
        match std::os::windows::fs::symlink_file(&real_png, &symlink_src) {
            Ok(()) => {
                assert_eq!(
                    service
                        .set_background_image_path(&symlink_src.display().to_string())
                        .unwrap_err()
                        .code,
                    "INVALID_ARGUMENT"
                );
                let _ = fs::remove_file(&symlink_src);
            }
            Err(e) if e.raw_os_error() == Some(1314) || e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(e) => panic!("unexpected symlink_file error: {e}"),
        }

        let bg_dir = tmp.path().join("backgrounds");
        fs::create_dir_all(&bg_dir).unwrap();
        let active_link = bg_dir.join("active.png");
        match std::os::windows::fs::symlink_file(&real_png, &active_link) {
            Ok(()) => {
                assert!(find_active_background_image(tmp.path()).is_none());
                assert!(load_active_background_image(tmp.path()).is_none());
                assert_eq!(
                    service
                        .set_background_image_path(&real_png.display().to_string())
                        .unwrap_err()
                        .code,
                    "INVALID_ARGUMENT"
                );
                let _ = fs::remove_file(&active_link);
            }
            Err(e) if e.raw_os_error() == Some(1314) || e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(e) => panic!("unexpected active symlink_file error: {e}"),
        }
    }
}

#[test]
fn background_image_concurrent_updates_serialized_and_propagates_cleanup_errors() {
    let tmp = TempDir::new("bg-concurrent-and-err");
    let src_dir = TempDir::new("bg-concurrent-src");
    let (service, _, _) = make_service(tmp.path(), false);
    let service = Arc::new(service);

    let png_src = src_dir.path().join("one.png");
    let mut png_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    png_bytes.extend_from_slice(&[1u8; 32]);
    fs::write(&png_src, &png_bytes).unwrap();

    let webp_src = src_dir.path().join("two.webp");
    let mut webp_bytes = b"RIFF\x20\x00\x00\x00WEBP".to_vec();
    webp_bytes.extend_from_slice(&[2u8; 16]);
    fs::write(&webp_src, &webp_bytes).unwrap();

    // 1. Concurrent set (PNG), set (WEBP), and clear across threads must serialize cleanly.
    let mut handles = Vec::new();
    for i in 0..9 {
        let svc = Arc::clone(&service);
        let p_png = png_src.display().to_string();
        let p_webp = webp_src.display().to_string();
        handles.push(std::thread::spawn(move || {
            match i % 3 {
                0 => svc.set_background_image_path(&p_png).unwrap(),
                1 => svc.set_background_image_path(&p_webp).unwrap(),
                _ => svc.clear_background_image().unwrap(),
            };
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let bg_dir = tmp.path().join("backgrounds");
    let active_files: Vec<_> = ["active.png", "active.jpg", "active.webp"]
        .iter()
        .filter(|name| bg_dir.join(name).is_file())
        .collect();
    assert!(
        active_files.len() <= 1,
        "serialized background updates must never leave multiple active.* files: {active_files:?}"
    );
    let final_state = service.full_state();
    assert_eq!(
        final_state.settings.appearance.background.has_custom_image,
        !active_files.is_empty()
    );

    // 2. Non-NotFound fs::remove_file error (e.g. a directory named active.jpg) MUST propagate.
    fs::create_dir_all(bg_dir.join("active.jpg")).unwrap();
    let set_err = service
        .set_background_image_path(&png_src.display().to_string())
        .unwrap_err();
    assert_eq!(set_err.code, "IO_ERROR");
    let clear_err = service.clear_background_image().unwrap_err();
    assert_eq!(clear_err.code, "IO_ERROR");
    fs::remove_dir(bg_dir.join("active.jpg")).unwrap();
}

#[test]
fn corrupted_routing_config_blocks_connect_and_warns_in_full_state() {
    let tmp = TempDir::new("corrupted-routing");
    let (service, launcher, _) = make_service(tmp.path(), false);

    // Seed a valid node + fake sing-box.exe so connect() reaches routing loading.
    let uri = format!(
        "{}://{}@{}:443?sni=lab.local#Node-1",
        "hysteria2", "lab-pass-1", "10.251.4.1"
    );
    service.import_nodes_text(&uri, false).unwrap();
    fs::write(tmp.path().join("sing-box.exe"), b"fake").unwrap();

    // Corrupt routing.config.json on disk.
    fs::write(tmp.path().join("routing.config.json"), "{not-valid-json").unwrap();

    // full_state() must still succeed for UI recovery AND warn in status.warnings.
    let state = service.full_state();
    assert!(
        state
            .status
            .warnings
            .iter()
            .any(|w| w.contains("routing.config.json")),
        "expected routing corruption warning in status.warnings, got: {:?}",
        state.status.warnings
    );

    // connect() MUST fail explicitly instead of silently falling back to defaults!
    let err = service.connect(None, None).unwrap_err();
    assert_eq!(err.code, "INVALID_ROUTING_CONFIG");
    assert_eq!(
        launcher.spawn_count.load(Ordering::SeqCst),
        0,
        "sing-box must not be spawned when routing.config.json is corrupted"
    );

    // Legacy saveRouting without explicit layers must NOT overwrite a corrupted routing file.
    assert_eq!(
        service
            .save_routing(json!({ "routingMode": "rule" }))
            .unwrap_err()
            .code,
        "INVALID_ROUTING_CONFIG"
    );

    // Explicitly re-saving a full valid v3 routing payload clears the warning and allows connect().
    service
        .save_routing(json!({
            "routingMode": "rule",
            "layers": throne_core::default_routing_layers(),
        }))
        .unwrap();
    let recovered = service.full_state();
    assert!(
        recovered
            .status
            .warnings
            .iter()
            .all(|w| !w.contains("routing.config.json"))
    );
    let connected = service.connect(None, None).unwrap();
    assert_eq!(connected.vpn.state, VpnState::Connected);
    service.disconnect().unwrap();
}

#[test]
fn open_file_dialog_distinguishes_cancel_from_commdlg_errors() {
    use throne_cli::app_service::interpret_open_file_dialog_result;

    // Genuine user cancel: GetOpenFileNameW == 0 && CommDlgExtendedError == 0 -> Ok(None).
    assert_eq!(interpret_open_file_dialog_result(0, 0, &[]).unwrap(), None);

    // Non-zero CommDlgExtendedError (e.g. FNERR_BUFFERTOOSMALL = 0x3003) -> Err(IO_ERROR).
    let err = interpret_open_file_dialog_result(0, 0x3003, &[]).unwrap_err();
    assert_eq!(err.code, "IO_ERROR");
    assert!(err.message.contains("0x3003"), "unexpected msg: {}", err.message);

    // Successful selection returns trimmed UTF-16 path.
    let wide: Vec<u16> = "C:\\Users\\demo\\bg.png\0extra".encode_utf16().collect();
    assert_eq!(
        interpret_open_file_dialog_result(1, 0, &wide).unwrap(),
        Some("C:\\Users\\demo\\bg.png".to_string())
    );
}

#[test]
fn app_state_payload_mirrors_redacted_groups_at_top_level() {
    let tmp = TempDir::new("groups-mirror");
    let (service, _, _) = make_service(tmp.path(), false);

    let (_, st) = service
        .create_group("Gaming 198.51.100.77", vec!["sig-abc".to_string()])
        .unwrap();
    assert_eq!(st.groups.len(), 1);
    assert_eq!(st.groups, st.settings.groups);
    assert!(!st.groups[0].name.contains("198.51.100.77"));

    let as_json = serde_json::to_value(&st).unwrap();
    assert_eq!(as_json["groups"], as_json["settings"]["groups"]);
    assert_eq!(as_json["groups"][0]["nodeSigs"], json!(["sig-abc"]));
}

#[test]
fn external_nodes_path_subscription_import_preserves_untracked_local_manual_node() {
    let tmp = TempDir::new("ext-nodes-path-sub-manual");
    let ext_dir = TempDir::new("ext-nodes-path-other");
    let (service, _, _) = make_service(tmp.path(), false);

    let uri_external_only = format!(
        "{}://{}@{}:443?sni=lab.local#External-Only",
        "hysteria2", "lab-pass-ext1", "10.251.8.1"
    );
    let uri_local_manual = format!(
        "{}://{}@{}:443?sni=lab.local#Local-Untracked-Manual",
        "hysteria2", "lab-pass-loc1", "10.251.8.2"
    );
    let uri_sub_only = format!(
        "{}://{}@{}:443?sni=lab.local#Sub-Only",
        "hysteria2", "lab-pass-sub1", "10.251.8.3"
    );

    // 1. Configure an external nodesPath containing a DIFFERENT node.
    let ext_nodes_file = ext_dir.path().join("external-nodes.txt");
    fs::write(&ext_nodes_file, format!("{uri_external_only}\n")).unwrap();
    service
        .save_partial_settings(throne_cli::app_service::PartialAppSettings {
            nodes_path: Some(Some(ext_nodes_file.display().to_string())),
            ..Default::default()
        })
        .unwrap();

    // 2. Place an untracked manual node directly in local out_dir/nodes.txt (no node-sources.json).
    let local_nodes_file = tmp.path().join("nodes.txt");
    fs::write(&local_nodes_file, format!("{uri_local_manual}\n")).unwrap();
    let local_manual_sig = throne_core::parse_proxy_uri_list(
        &uri_local_manual,
        throne_core::ParseOptions::default(),
    )
    .candidates[0]
        .config_sig
        .clone();

    // 3. Import a subscription containing that SAME local manual node + a sub-only node.
    let parsed_sub = throne_core::parse_proxy_uri_list(
        &format!("{uri_local_manual}\n{uri_sub_only}"),
        throne_core::ParseOptions::default(),
    );
    let (_, st_after_sub) = service
        .apply_fetched_subscription_nodes(
            None,
            Some("Overlap Sub"),
            "https://overlap.example/list",
            "overlap.example",
            parsed_sub,
        )
        .unwrap();
    assert!(st_after_sub.settings.nodes_path.is_none());
    let sub_id = st_after_sub.subscriptions[0].id.clone();

    // 4. Deleting the subscription with removeNodes=true MUST preserve the local manual node!
    let st_after_del = service.delete_subscription(&sub_id, true).unwrap();
    assert_eq!(st_after_del.nodes.len(), 1);
    assert_eq!(st_after_del.nodes[0].config_sig, local_manual_sig);
    assert_eq!(
        st_after_del.nodes[0].source_kind,
        throne_core::NodeSourceKind::Manual
    );
    assert!(st_after_del.nodes[0].subscription_id.is_none());
    let disk_nodes = fs::read_to_string(&local_nodes_file).unwrap();
    assert!(disk_nodes.contains("10.251.8.2"));
    assert!(!disk_nodes.contains("10.251.8.3"));
}

#[test]
fn throne_db_import_preserves_subscription_co_owner_and_survives_subscription_deletion() {
    let tmp = TempDir::new("throne-db-co-owner");
    let (service, _, _) = make_service(tmp.path(), false);

    let uri_shared = format!(
        "{}://{}@{}:443?sni=lab.local#Shared-Sub-And-Db",
        "hysteria2", "lab-pass-shared", "10.251.9.1"
    );
    let uri_sub_only = format!(
        "{}://{}@{}:443?sni=lab.local#Only-Sub",
        "hysteria2", "lab-pass-subonly", "10.251.9.2"
    );

    // 1. Import subscription owning Shared + Only-Sub.
    let parsed_sub = throne_core::parse_proxy_uri_list(
        &format!("{uri_shared}\n{uri_sub_only}"),
        throne_core::ParseOptions::default(),
    );
    let shared_sig = parsed_sub.candidates[0].config_sig.clone();
    let sub_only_sig = parsed_sub.candidates[1].config_sig.clone();
    let (_, st_sub) = service
        .apply_fetched_subscription_nodes(
            None,
            Some("MySub"),
            "https://mysub.example/list",
            "mysub.example",
            parsed_sub,
        )
        .unwrap();
    let sub_id = st_sub.subscriptions[0].id.clone();

    // 2. Build an offline temporary throne.db containing the SAME Shared node + a DB-only node.
    let db_path = tmp.path().join("throne.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "CREATE TABLE profiles (id INTEGER PRIMARY KEY, type TEXT, name TEXT, outbound_json TEXT)",
            [],
        )
        .unwrap();
        let shared_outbound = json!({
            "type": "hysteria2",
            "server": "10.251.9.1",
            "server_port": 443,
            "password": "lab-pass-shared",
            "tls": { "enabled": true, "server_name": "lab.local", "insecure": false }
        });
        let db_only_outbound = json!({
            "type": "hysteria2",
            "server": "10.251.9.3",
            "server_port": 443,
            "password": "lab-pass-dbonly",
            "tls": { "enabled": true, "server_name": "lab.local", "insecure": false }
        });
        conn.execute(
            "INSERT INTO profiles (id, type, name, outbound_json) VALUES (1, 'hysteria2', 'Shared-Sub-And-Db', ?1)",
            [shared_outbound.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO profiles (id, type, name, outbound_json) VALUES (2, 'hysteria2', 'Only-Db', ?1)",
            [db_only_outbound.to_string()],
        )
        .unwrap();
    }

    // 3. Import from throne.db -> Shared node MUST gain ThroneDb co-owner alongside Subscription.
    let (_, st_db) = service
        .import_throne_db(Some(&db_path.display().to_string()))
        .unwrap();
    assert_eq!(st_db.nodes.len(), 3);

    let sources = throne_core::load_node_sources(tmp.path()).unwrap();
    let shared_rec = sources.get(&shared_sig).expect("shared node source record");
    assert!(
        shared_rec.has_subscription_owner(&sub_id),
        "existing subscription owner must be preserved"
    );
    assert!(
        shared_rec
            .effective_owners()
            .iter()
            .any(|o| o.source_kind == throne_core::NodeSourceKind::ThroneDb),
        "ThroneDb owner must be added even for duplicate node already owned by a subscription"
    );

    // 4. Delete the subscription with removeNodes=true -> Shared node MUST survive under ThroneDb!
    let st_after_del = service.delete_subscription(&sub_id, true).unwrap();
    assert_eq!(st_after_del.nodes.len(), 2);
    let kept_shared = st_after_del
        .nodes
        .iter()
        .find(|n| n.config_sig == shared_sig)
        .expect("node co-owned by ThroneDb must survive subscription deletion");
    assert_eq!(
        kept_shared.source_kind,
        throne_core::NodeSourceKind::ThroneDb
    );
    assert!(kept_shared.subscription_id.is_none());
    assert!(
        st_after_del
            .nodes
            .iter()
            .all(|n| n.config_sig != sub_only_sig),
        "subscription-exclusive node must be deleted"
    );
}

#[test]
fn background_image_rejects_ancestor_junction_for_upload_and_active_serving() {
    use throne_cli::app_service::{find_active_background_image, load_active_background_image};

    let mut png_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    png_bytes.extend_from_slice(&[7u8; 32]);

    // (a) Ancestor junction in source image upload path MUST be rejected.
    #[cfg(windows)]
    {
        let tmp = TempDir::new("bg-ancestor-src-out");
        let real_src_parent = TempDir::new("bg-ancestor-src-real");
        let nested_src_dir = real_src_parent.path().join("gallery");
        fs::create_dir_all(&nested_src_dir).unwrap();
        let real_img = nested_src_dir.join("wall.png");
        fs::write(&real_img, &png_bytes).unwrap();

        let link_host = TempDir::new("bg-ancestor-src-linkhost");
        let ancestor_junction = link_host.path().join("junc-parent");
        let status = std::process::Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &ancestor_junction.display().to_string(),
                &real_src_parent.path().display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J for source ancestor should succeed");

        let (service, _, _) = make_service(tmp.path(), false);
        let via_junction = ancestor_junction.join("gallery").join("wall.png");
        assert!(via_junction.is_file());
        let err = service
            .set_background_image_path(&via_junction.display().to_string())
            .unwrap_err();
        assert_eq!(err.code, "INVALID_ARGUMENT");

        let _ = fs::remove_dir(&ancestor_junction);
    }

    // (b) Ancestor junction in out_dir (above out_dir AND on out_dir itself) MUST be rejected
    //     for both /bg/active serving and upload/clear.
    #[cfg(windows)]
    {
        let real_root = TempDir::new("bg-ancestor-out-real");
        let real_out = real_root.path().join("workspace-out");
        let real_bg = real_out.join("backgrounds");
        fs::create_dir_all(&real_bg).unwrap();
        fs::write(real_bg.join("active.png"), &png_bytes).unwrap();

        // Sanity check: direct non-junction path succeeds.
        assert!(find_active_background_image(&real_out).is_some());
        assert_eq!(
            load_active_background_image(&real_out).unwrap().0,
            png_bytes
        );

        let junc_host = TempDir::new("bg-ancestor-out-junchost");
        let parent_junc = junc_host.path().join("linked-root");
        let status = std::process::Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &parent_junc.display().to_string(),
                &real_root.path().display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J for out_dir ancestor should succeed");

        let out_via_ancestor_junc = parent_junc.join("workspace-out");
        assert!(find_active_background_image(&out_via_ancestor_junc).is_none());
        assert!(load_active_background_image(&out_via_ancestor_junc).is_none());

        let src_dir = TempDir::new("bg-ancestor-valid-src");
        let valid_src = src_dir.path().join("clean.png");
        fs::write(&valid_src, &png_bytes).unwrap();
        let (svc_via_junc, _, _) = make_service(&out_via_ancestor_junc, false);
        assert_eq!(
            svc_via_junc
                .set_background_image_path(&valid_src.display().to_string())
                .unwrap_err()
                .code,
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            svc_via_junc.clear_background_image().unwrap_err().code,
            "INVALID_ARGUMENT"
        );

        let _ = fs::remove_dir(&parent_junc);
    }
}

#[test]
fn open_handle_verification_helper_rejects_reparse_point_out_of_root_and_unc() {
    use throne_core::{verify_open_file_handle, verify_open_handle_metadata};

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0080;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let req_dir = Path::new(r"\\?\C:\App\out\backgrounds");

    // 1. Reparse point attribute MUST be rejected.
    assert!(verify_open_handle_metadata(
        FILE_ATTRIBUTE_REPARSE_POINT,
        Path::new(r"\\?\C:\App\out\backgrounds\active.png"),
        Some(req_dir),
    )
    .is_err());

    // 2. Directory attribute MUST be rejected.
    assert!(verify_open_handle_metadata(
        FILE_ATTRIBUTE_DIRECTORY,
        Path::new(r"\\?\C:\App\out\backgrounds\active.png"),
        Some(req_dir),
    )
    .is_err());

    // 3. UNC final paths (including verbatim \\?\UNC\...) MUST be rejected.
    assert!(verify_open_handle_metadata(
        FILE_ATTRIBUTE_NORMAL,
        Path::new(r"\\?\UNC\server\share\backgrounds\active.png"),
        None,
    )
    .is_err());
    assert!(verify_open_handle_metadata(
        FILE_ATTRIBUTE_NORMAL,
        Path::new(r"\\server\share\active.png"),
        None,
    )
    .is_err());

    // 4. Out-of-root, sibling prefix collision, and nested subdir MUST be rejected.
    assert!(verify_open_handle_metadata(
        FILE_ATTRIBUTE_NORMAL,
        Path::new(r"\\?\C:\Evil\active.png"),
        Some(req_dir),
    )
    .is_err());
    assert!(verify_open_handle_metadata(
        FILE_ATTRIBUTE_NORMAL,
        Path::new(r"\\?\C:\App\out\backgrounds_evil\active.png"),
        Some(req_dir),
    )
    .is_err());
    assert!(verify_open_handle_metadata(
        FILE_ATTRIBUTE_NORMAL,
        Path::new(r"\\?\C:\App\out\backgrounds\nested\active.png"),
        Some(req_dir),
    )
    .is_err());

    // 5. Regular file directly inside required_parent_dir succeeds.
    assert!(verify_open_handle_metadata(
        FILE_ATTRIBUTE_NORMAL,
        Path::new(r"\\?\C:\App\out\backgrounds\active.png"),
        Some(req_dir),
    )
    .is_ok());

    // 6. Real open File handle verification on disk: rejects out-of-root handle, accepts in-root handle.
    let root_a = TempDir::new("open-handle-root-a");
    let root_b = TempDir::new("open-handle-root-b");
    let file_in_a = root_a.path().join("active.png");
    let file_in_b = root_b.path().join("active.png");
    fs::write(&file_in_a, b"\x89PNG\r\n\x1a\n1234").unwrap();
    fs::write(&file_in_b, b"\x89PNG\r\n\x1a\n5678").unwrap();

    let canon_a = fs::canonicalize(root_a.path()).unwrap();
    let f_a = fs::File::open(&file_in_a).unwrap();
    let (_, size_a) = verify_open_file_handle(&f_a, Some(&canon_a)).unwrap();
    assert_eq!(size_a, 12);

    let f_b = fs::File::open(&file_in_b).unwrap();
    #[cfg(windows)]
    assert!(
        verify_open_file_handle(&f_b, Some(&canon_a)).is_err(),
        "open handle pointing outside required root must be rejected"
    );
    let _ = f_b;
}

#[test]
fn background_image_accepts_cyrillic_directory_and_filename_without_panic() {
    use throne_cli::app_service::load_active_background_image;

    let tmp = TempDir::new("bg-cyrillic-out");
    let src_root = TempDir::new("bg-cyrillic-src");
    let cyrillic_dir = src_root.path().join("Фото");
    fs::create_dir_all(&cyrillic_dir).unwrap();

    let img_path = cyrillic_dir.join("фон.png");
    let mut png_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    png_bytes.extend_from_slice(&[42u8; 48]);
    fs::write(&img_path, &png_bytes).unwrap();

    // Direct UTF-8 boundary check where byte index 8 falls mid-character in Cyrillic path.
    assert!(!throne_core::is_unc_or_network_path(Path::new(
        r"E:\Фото\фон.png"
    )));
    assert!(!throne_core::is_unc_or_network_path(&img_path));

    let (service, _, _) = make_service(tmp.path(), false);
    let state = service
        .set_background_image_path(&img_path.display().to_string())
        .expect("Cyrillic directory and filename must validate and import without panic");
    assert!(state.settings.appearance.background.has_custom_image);

    let (loaded, mime) = load_active_background_image(tmp.path()).expect("active bg stored");
    assert_eq!(mime, "image/png");
    assert_eq!(loaded, png_bytes);
}

#[test]
fn throne_db_import_preserves_co_owner_for_same_endpoint_different_credentials() {
    let tmp = TempDir::new("throne-db-same-ep-co-owner");
    let (service, _, _) = make_service(tmp.path(), false);

    // Two distinct nodes sharing identical host:port (10.251.9.20:443) with different passwords.
    let uri_first = format!(
        "{}://{}@{}:443?sni=lab.local#SameEp-First",
        "hysteria2", "lab-pass-alpha", "10.251.9.20"
    );
    let uri_second = format!(
        "{}://{}@{}:443?sni=lab.local#SameEp-Second",
        "hysteria2", "lab-pass-beta", "10.251.9.20"
    );

    let parsed_both = throne_core::parse_proxy_uri_list(
        &format!("{uri_first}\n{uri_second}"),
        throne_core::ParseOptions {
            dedupe_by_endpoint: false,
            ..throne_core::ParseOptions::default()
        },
    );
    assert_eq!(parsed_both.candidates.len(), 2);
    let sig_first = parsed_both.candidates[0].config_sig.clone();
    let sig_second = parsed_both.candidates[1].config_sig.clone();
    assert_ne!(sig_first, sig_second);

    // 1. Second node already belongs to a subscription.
    let parsed_sub = throne_core::parse_proxy_uri_list(
        &uri_second,
        throne_core::ParseOptions::default(),
    );
    let (_, st_sub) = service
        .apply_fetched_subscription_nodes(
            None,
            Some("SameEpSub"),
            "https://sameep.example/list",
            "sameep.example",
            parsed_sub,
        )
        .unwrap();
    let sub_id = st_sub.subscriptions[0].id.clone();

    // 2. Build temporary throne.db containing BOTH nodes with identical host:port (first, then second).
    let db_path = tmp.path().join("throne.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "CREATE TABLE profiles (id INTEGER PRIMARY KEY, type TEXT, name TEXT, outbound_json TEXT)",
            [],
        )
        .unwrap();
        let first_outbound = json!({
            "type": "hysteria2",
            "server": "10.251.9.20",
            "server_port": 443,
            "password": "lab-pass-alpha",
            "tls": { "enabled": true, "server_name": "lab.local", "insecure": false }
        });
        let second_outbound = json!({
            "type": "hysteria2",
            "server": "10.251.9.20",
            "server_port": 443,
            "password": "lab-pass-beta",
            "tls": { "enabled": true, "server_name": "lab.local", "insecure": false }
        });
        conn.execute(
            "INSERT INTO profiles (id, type, name, outbound_json) VALUES (1, 'hysteria2', 'SameEp-First', ?1)",
            [first_outbound.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO profiles (id, type, name, outbound_json) VALUES (2, 'hysteria2', 'SameEp-Second', ?1)",
            [second_outbound.to_string()],
        )
        .unwrap();
    }

    // 3. Import throne.db -> BOTH sig_first AND sig_second MUST receive NodeOwner::ThroneDb.
    let _ = service
        .import_throne_db(Some(&db_path.display().to_string()))
        .unwrap();

    let sources = throne_core::load_node_sources(tmp.path()).unwrap();
    let rec_first = sources.get(&sig_first).expect("first node source record");
    let rec_second = sources.get(&sig_second).expect("second node source record");
    assert!(
        rec_first
            .effective_owners()
            .iter()
            .any(|o| o.source_kind == throne_core::NodeSourceKind::ThroneDb),
        "first DB node must receive ThroneDb owner"
    );
    assert!(
        rec_second.has_subscription_owner(&sub_id),
        "second node must keep existing Subscription owner"
    );
    assert!(
        rec_second
            .effective_owners()
            .iter()
            .any(|o| o.source_kind == throne_core::NodeSourceKind::ThroneDb),
        "second DB node sharing host:port with different password must ALSO receive ThroneDb co-owner"
    );

    // 4. Delete the subscription with removeNodes=true -> second node MUST be preserved under ThroneDb!
    let st_after_del = service.delete_subscription(&sub_id, true).unwrap();
    let sources_after = throne_core::load_node_sources(tmp.path()).unwrap();
    let rec_second_after = sources_after
        .get(&sig_second)
        .expect("second node must survive subscription deletion under ThroneDb co-owner");
    assert!(!rec_second_after.has_subscription_owner(&sub_id));
    assert!(rec_second_after
        .effective_owners()
        .iter()
        .any(|o| o.source_kind == throne_core::NodeSourceKind::ThroneDb));

    let disk_nodes = fs::read_to_string(tmp.path().join("nodes.txt")).unwrap();
    assert!(
        disk_nodes.contains("lab-pass-beta"),
        "second node URI must remain in nodes.txt after subscription deletion"
    );
    let kept_second = st_after_del
        .nodes
        .iter()
        .find(|n| n.config_sig == sig_second)
        .expect("second node must remain active in AppStatePayload");
    assert_eq!(
        kept_second.source_kind,
        throne_core::NodeSourceKind::ThroneDb
    );
    assert!(kept_second.subscription_id.is_none());
}

#[test]
fn app_service_active_nodes_path_resolver_tracks_import_switch_from_external_nodes_path() {
    let tmp = TempDir::new("resolver-switch-out");
    let ext_dir = TempDir::new("resolver-switch-ext");
    let ext_nodes = ext_dir.path().join("external-nodes.txt");

    let uri_ext = format!(
        "{}://{}@{}:443?sni=lab.local#External-Node",
        "hysteria2", "lab-pass-ext", "10.251.11.1"
    );
    let uri_local = format!(
        "{}://{}@{}:443?sni=lab.local#Local-Node",
        "hysteria2", "lab-pass-local", "10.251.11.2"
    );
    fs::write(&ext_nodes, format!("{uri_ext}\n")).unwrap();

    let (service, _, _) = make_service(tmp.path(), false);
    service
        .save_partial_settings(throne_cli::app_service::PartialAppSettings {
            nodes_path: Some(Some(ext_nodes.display().to_string())),
            ..Default::default()
        })
        .unwrap();

    let resolver = service.active_nodes_path_resolver();
    assert_eq!(resolver().unwrap(), ext_nodes);

    // Concurrent import switches active source from external nodesPath to local out_dir/nodes.txt.
    service.import_nodes_text(&uri_local, true).unwrap();
    assert_eq!(resolver().unwrap(), tmp.path().join("nodes.txt"));
}

#[test]
fn app_service_active_nodes_path_resolver_errors_on_directory_and_aborts_benchmark_publish() {
    use std::collections::HashMap;
    use throne_core::{
        run_benchmark_with_runner, BenchRunner, BenchRunnerOutput, BenchmarkMode, BenchmarkOptions,
        BypassCheck, CoreError, NodeCandidate, PhysicalInterface, RawNodeMeasurement,
        RoutingConfig, UdpStats,
    };

    let tmp = TempDir::new("resolver-dir-err-out");
    let dir_target = TempDir::new("resolver-dir-target");
    let local_nodes = tmp.path().join("nodes.txt");
    let uri_local = format!(
        "{}://{}@{}:443?sni=lab.local#Local-Node",
        "hysteria2", "lab-pass-dir-err", "10.251.12.1"
    );
    fs::write(&local_nodes, format!("{uri_local}\n")).unwrap();

    struct OkRunner;
    impl BenchRunner for OkRunner {
        fn execute(
            &self,
            candidates: &[NodeCandidate],
            _routing: &RoutingConfig,
            _opts: &BenchmarkOptions,
            _target_probes: usize,
            _udp_count: usize,
            _dl_bytes: usize,
            _concurrency: usize,
            _probe_timeout_ms: u64,
        ) -> throne_core::Result<BenchRunnerOutput> {
            let mut measurements = HashMap::new();
            for c in candidates {
                measurements.insert(
                    c.id,
                    RawNodeMeasurement {
                        https_ok: 4,
                        https_avg_ms: Some(22.0),
                        https_max_ms: Some(28.0),
                        exit_country: "DE".to_string(),
                        colo: "FRA".to_string(),
                        udp: UdpStats {
                            sent: 10,
                            ok: 10,
                            loss_pct: 0.0,
                            avg_ms: Some(19.0),
                            p95_ms: Some(23.0),
                            jitter_ms: Some(1.0),
                            error: None,
                        },
                        dl_mbps: Some(55.0),
                        dl_sec: Some(0.4),
                        error: None,
                    },
                );
            }
            Ok(BenchRunnerOutput {
                physical_interface: PhysicalInterface {
                    interface_name: "Ethernet".to_string(),
                    ipv4: "192.0.2.10".to_string(),
                },
                bypass_check: BypassCheck {
                    ok: true,
                    ms: Some(10),
                    exit_country: "DE".to_string(),
                    colo: "FRA".to_string(),
                    error: None,
                },
                measurements,
            })
        }
    }

    let (service, _, _) = make_service(tmp.path(), false);
    let report_path = tmp.path().join("benchmark-latest.json");

    // 1. Seed a valid benchmark-latest.json from local nodes.txt.
    let initial = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(local_nodes.clone()),
            out_dir: Some(tmp.path().to_path_buf()),
            mode: BenchmarkMode::Full,
            nodes_lock: Some(service.nodes_lock()),
            active_nodes_path_resolver: Some(service.active_nodes_path_resolver()),
            ..Default::default()
        },
        &OkRunner,
    )
    .unwrap();
    assert_eq!(initial.all_results.len(), 1);
    let prior_bytes = fs::read(&report_path).unwrap();

    // 2. Missing configured nodes_path (NotFound) still falls back cleanly to local nodes.txt.
    let missing_ext = tmp.path().join("does-not-exist.txt");
    service
        .save_partial_settings(throne_cli::app_service::PartialAppSettings {
            nodes_path: Some(Some(missing_ext.display().to_string())),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(service.active_nodes_path_resolver()().unwrap(), local_nodes);

    // 3. Configured nodes_path pointing to a directory must return Err(CoreError::Io)
    //    and abort benchmark publish WITHOUT overwriting benchmark-latest.json.
    service
        .save_partial_settings(throne_cli::app_service::PartialAppSettings {
            nodes_path: Some(Some(dir_target.path().display().to_string())),
            ..Default::default()
        })
        .unwrap();

    let resolver_err = service.active_nodes_path_resolver()().unwrap_err();
    assert!(
        matches!(resolver_err, CoreError::Io(_)),
        "expected CoreError::Io when nodes_path is a directory, got {resolver_err:?}"
    );

    let publish_err = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(local_nodes),
            out_dir: Some(tmp.path().to_path_buf()),
            mode: BenchmarkMode::Full,
            nodes_lock: Some(service.nodes_lock()),
            active_nodes_path_resolver: Some(service.active_nodes_path_resolver()),
            ..Default::default()
        },
        &OkRunner,
    )
    .unwrap_err();
    assert!(
        matches!(publish_err, CoreError::Io(_)),
        "expected CoreError::Io aborting publish, got {publish_err:?}"
    );
    assert_eq!(
        fs::read(&report_path).unwrap(),
        prior_bytes,
        "prior benchmark-latest.json must remain untouched when configured nodes_path is a directory"
    );
}

#[test]
fn save_partial_settings_nodes_path_serializes_with_nodes_lock_without_deadlock() {
    use std::sync::mpsc;
    use std::thread;

    let tmp = TempDir::new("save-settings-nodes-lock");
    let ext_a = tmp.path().join("ext-a.txt");
    let ext_b = tmp.path().join("ext-b.txt");
    let uri = format!(
        "{}://{}@{}:443?sni=lab.local#Node-Lock",
        "hysteria2", "lab-pass-lock", "10.251.13.1"
    );
    fs::write(&ext_a, format!("{uri}\n")).unwrap();
    fs::write(&ext_b, format!("{uri}\n")).unwrap();

    let (service, _, _) = make_service(tmp.path(), false);
    let service = Arc::new(service);

    // 1. Holding nodes_lock MUST block saveSettings when nodesPath is patched, then proceed on release.
    let lock = service.nodes_lock();
    let guard = lock.lock().unwrap();

    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let svc_for_worker = Arc::clone(&service);
    let ext_a_str = ext_a.display().to_string();
    let worker = thread::spawn(move || {
        started_tx.send(()).unwrap();
        let req = json!({
            "id": "save-nodes-path-1",
            "cmd": "saveSettings",
            "payload": { "settings": { "nodesPath": ext_a_str } }
        })
        .to_string();
        let env = parse_ipc_envelope(&req).unwrap();
        let outcome = svc_for_worker.execute_command(env);
        done_tx.send(outcome.reply.ok).unwrap();
    });

    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        done_rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "saveSettings updating nodesPath must wait for nodes_lock before mutating settings"
    );

    drop(guard);
    let ok = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    worker.join().unwrap();
    assert!(ok, "saveSettings should succeed after nodes_lock is released");
    assert_eq!(
        service.settings_snapshot().nodes_path.as_deref(),
        Some(ext_a.display().to_string().as_str())
    );

    // 2. Concurrent stress: saveSettings(nodesPath) vs nodes_lock -> active_nodes_path_resolver()
    //    (which acquires settings inside nodes_lock) must never deadlock.
    let svc_writer = Arc::clone(&service);
    let ext_a_loop = ext_a.display().to_string();
    let ext_b_loop = ext_b.display().to_string();
    let writer = thread::spawn(move || {
        for i in 0..20 {
            let next_path = if i % 2 == 0 {
                Some(ext_b_loop.clone())
            } else {
                Some(ext_a_loop.clone())
            };
            svc_writer
                .save_partial_settings(throne_cli::app_service::PartialAppSettings {
                    nodes_path: Some(next_path),
                    ..Default::default()
                })
                .unwrap();
        }
    });

    let svc_reader = Arc::clone(&service);
    let resolver = service.active_nodes_path_resolver();
    let reader = thread::spawn(move || {
        let lock = svc_reader.nodes_lock();
        for _ in 0..40 {
            let _g = lock.lock().unwrap();
            let resolved = resolver().unwrap();
            assert!(resolved == ext_a || resolved == ext_b);
        }
    });

    writer.join().unwrap();
    reader.join().unwrap();
}

#[test]
fn v3_ipc_set_ui_mode_routing_layers_settings_and_autostart() {
    let tmp = TempDir::new("v3-ipc-layers-settings");
    let autostart = Arc::new(throne_core::MemoryAutostartRegistry::new());
    let controller = Arc::new(VpnController::with_dependencies(
        Arc::new(MockLauncher::new()),
        SystemProxyManager::with_backend(Arc::new(MemoryProxyRegistry::default())),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(200),
    ));
    let service = AppService::new_isolated(
        tmp.path().to_path_buf(),
        controller,
        Some("Ethernet".to_string()),
    )
    .with_autostart_backend(Arc::clone(&autostart) as Arc<dyn throne_core::AutostartBackend>);

    // 1. Default settings expose uiMode=lite, minimizeToTrayOnClose=true, allowLan=false, 3 default layers.
    let init = service.full_state();
    assert_eq!(init.settings.ui_mode, throne_core::UiMode::Lite);
    assert!(init.settings.minimize_to_tray_on_close);
    assert!(!init.settings.allow_lan);
    assert!(!init.settings.start_with_windows);
    assert!(!init.settings.start_minimized);
    assert!(!init.settings.auto_connect_on_start);
    assert_eq!(init.routing.layers.len(), 3);

    // 2. setUiMode IPC switches between lite and advanced.
    let env = parse_ipc_envelope(r#"{"id":"u1","cmd":"setUiMode","payload":{"mode":"advanced"}}"#)
        .unwrap();
    let out = service.execute_command(env);
    assert!(out.reply.ok);
    assert_eq!(service.settings_snapshot().ui_mode, throne_core::UiMode::Advanced);

    // 3. saveSettings updates new Windows/tray/LAN flags and syncs HKCU Run via AutostartBackend.
    let env = parse_ipc_envelope(
        r#"{"id":"s1","cmd":"saveSettings","payload":{"startWithWindows":true,"startMinimized":true,"minimizeToTrayOnClose":false,"autoConnectOnStart":true,"allowLan":true,"uiMode":"lite"}}"#,
    )
    .unwrap();
    let out = service.execute_command(env);
    assert!(out.reply.ok, "saveSettings failed: {:?}", out.reply.error);
    let snap = service.settings_snapshot();
    assert_eq!(snap.ui_mode, throne_core::UiMode::Lite);
    assert!(snap.start_with_windows);
    assert!(snap.start_minimized);
    assert!(!snap.minimize_to_tray_on_close);
    assert!(snap.auto_connect_on_start);
    assert!(snap.allow_lan);
    let reg_cmd = autostart.current().expect("autostart registry written");
    assert!(reg_cmd.ends_with(" --minimized"));
    assert!(reg_cmd.starts_with('"'));

    // Disabling startWithWindows removes the registry entry.
    let env_off = parse_ipc_envelope(
        r#"{"id":"s2","cmd":"saveSettings","payload":{"startWithWindows":false}}"#,
    )
    .unwrap();
    assert!(service.execute_command(env_off).reply.ok);
    assert_eq!(autostart.current(), None);

    // 4. saveRoutingLayers and toggleRoutingLayer persist to routing.config.json.
    let env_layers = parse_ipc_envelope(
        r#"{"id":"rl1","cmd":"saveRoutingLayers","payload":{"defaultAction":"direct","layers":[{"id":"gaming-valve-sdr","name":"Gaming · Valve SDR","enabled":true,"priority":10,"outbound":{"kind":"default"},"valveSdrEnabled":true,"bypassLan":true,"directProcessNames":["deadlock.exe"]},{"id":"ads-block","name":"Block Ads","enabled":false,"priority":5,"outbound":{"kind":"block"},"blockDomainSuffixes":["ads.example.com"]}]}}"#,
    )
    .unwrap();
    let out_layers = service.execute_command(env_layers);
    assert!(out_layers.reply.ok, "saveRoutingLayers failed: {:?}", out_layers.reply.error);
    let st_layers = service.full_state();
    assert_eq!(st_layers.routing.default_action, throne_core::DefaultRouteAction::Direct);
    assert_eq!(st_layers.routing.layers.len(), 2);
    assert!(!st_layers.routing.layers[1].enabled);

    let env_toggle = parse_ipc_envelope(
        r#"{"id":"rl2","cmd":"toggleRoutingLayer","payload":{"id":"ads-block","enabled":true}}"#,
    )
    .unwrap();
    assert!(service.execute_command(env_toggle).reply.ok);
    let st_after = service.full_state();
    assert!(st_after.routing.layers.iter().find(|l| l.id == "ads-block").unwrap().enabled);

    let env_missing = parse_ipc_envelope(
        r#"{"id":"rl3","cmd":"toggleRoutingLayer","payload":{"id":"no-such-layer","enabled":true}}"#,
    )
    .unwrap();
    let out_missing = service.execute_command(env_missing);
    assert!(!out_missing.reply.ok);
    assert_eq!(out_missing.reply.code.as_deref(), Some("NOT_FOUND"));
}

#[test]
fn v3_ipc_ping_nodes_updates_ui_node_latency_and_alive() {
    struct MockQuickPing;
    impl throne_core::QuickPingRunner for MockQuickPing {
        fn ping(
            &self,
            candidates: &[throne_core::NodeCandidate],
            _opts: &throne_core::QuickPingOptions,
        ) -> throne_core::Result<Vec<throne_core::QuickPingResult>> {
            Ok(candidates
                .iter()
                .enumerate()
                .map(|(i, c)| throne_core::QuickPingResult {
                    id: c.id,
                    config_sig: c.config_sig.clone(),
                    alive: i == 0,
                    latency_ms: if i == 0 { Some(27.4) } else { None },
                    error: if i == 0 { None } else { Some("timeout".to_string()) },
                })
                .collect())
        }
    }

    let tmp = TempDir::new("v3-ipc-ping");
    let (service, _, _) = make_service(tmp.path(), false);

    // Non-placeholder test URIs (RFC 3849 IPv6 doc addresses so leak scanner stays clean).
    let nodes = "trojan://example-pass-one@[2001:db8::201]:443?sni=a.example.com#Node-One\ntrojan://example-pass-two@[2001:db8::202]:8443?sni=b.example.com#Node-Two";
    service.import_nodes_text(nodes, true).unwrap();

    // Verify pingNodes IPC envelope parses cleanly and runs in background.
    let env = parse_ipc_envelope(r#"{"id":"p1","cmd":"pingNodes","payload":{}}"#).unwrap();
    assert!(env.command.runs_in_background());

    let (report, state) = service
        .ping_nodes_with_runner(
            throne_cli::app_service::BenchmarkScope::default(),
            Some(&MockQuickPing),
        )
        .unwrap();
    assert_eq!(report.tested_count, 2);
    assert_eq!(report.alive_count, 1);
    assert_eq!(report.dead_count, 1);
    assert_eq!(state.nodes.len(), 2);
    assert_eq!(state.nodes[0].alive, Some(true));
    assert_eq!(state.nodes[0].https_ms, Some(27.4));
    assert_eq!(state.nodes[1].alive, Some(false));
    assert_eq!(state.nodes[1].https_ms, None);
}

#[test]
fn v3_ipc_import_from_clipboard_autodetects_nodes_and_enforces_ssrf_on_urls() {
    let tmp = TempDir::new("v3-ipc-clipboard");
    let (service, _, _) = make_service(tmp.path(), false);

    // 1. Empty clipboard -> CLIPBOARD_EMPTY.
    let env_empty = parse_ipc_envelope(r#"{"id":"c0","cmd":"importFromClipboard"}"#).unwrap();
    assert!(env_empty.command.runs_in_background());
    let out_empty = service.execute_command(env_empty);
    assert!(!out_empty.reply.ok);
    assert_eq!(out_empty.reply.code.as_deref(), Some("CLIPBOARD_EMPTY"));

    // 2. Multi-protocol proxy URIs in clipboard -> imported as nodes, secrets redacted from UiNodeRow.
    let vmess_payload = serde_json::json!({
        "v": "2",
        "ps": "VMess-Clip",
        "add": "203.0.113.41",
        "port": 443,
        "id": "00000000-0000-0000-0000-000000000000",
        "aid": 0,
        "scy": "auto",
        "net": "tcp",
        "tls": "tls"
    });
    let vmess_b64 = base64::engine::general_purpose::STANDARD
        .encode(vmess_payload.to_string().as_bytes());
    let clip_nodes = format!(
        "trojan://REPLACE_ME_SECRET_TR@203.0.113.40:443?sni=tr.example.com#Trojan-Clip\n\
         vmess://{}\n\
         tuic://00000000-0000-0000-0000-000000000000:REPLACE_ME_TUIC@203.0.113.42:443?sni=tuic.example.com#TUIC-Clip",
        vmess_b64
    );
    service.set_clipboard_override(Some(clip_nodes));
    let env_nodes = parse_ipc_envelope(r#"{"id":"c1","cmd":"importFromClipboard","payload":{}}"#)
        .unwrap();
    let out_nodes = service.execute_command(env_nodes);
    assert!(out_nodes.reply.ok, "importFromClipboard failed: {:?}", out_nodes.reply.error);
    let payload = out_nodes.reply.payload.unwrap();
    assert_eq!(payload["result"]["kind"], "nodes");
    assert_eq!(payload["result"]["summary"]["importedCount"], 3);

    let nodes_json = serde_json::to_string(&service.full_state().nodes).unwrap();
    for forbidden in [
        "REPLACE_ME_SECRET_TR",
        "REPLACE_ME_TUIC",
        "203.0.113.40",
        "203.0.113.41",
        "203.0.113.42",
        "00000000-0000-0000-0000-000000000000",
    ] {
        assert!(!nodes_json.contains(forbidden), "UiNodeRow leaked {forbidden}");
    }

    // 3. Single http(s):// URL in clipboard -> routed to fetchSubscription & blocked by SSRF guard.
    service.set_clipboard_override(Some("https://127.0.0.1/private-sub".to_string()));
    let env_ssrf = parse_ipc_envelope(r#"{"id":"c2","cmd":"importFromClipboard"}"#).unwrap();
    let out_ssrf = service.execute_command(env_ssrf);
    assert!(!out_ssrf.reply.ok);
    assert_eq!(out_ssrf.reply.code.as_deref(), Some("SSRF_BLOCKED"));
}

#[test]
fn v3_subscription_userinfo_persisted_and_exposed_safely_in_ui_subscription_row() {
    let tmp = TempDir::new("v3-sub-userinfo");
    let (service, _, _) = make_service(tmp.path(), false);

    let parsed = throne_core::parse_proxy_uri_list(
        SAMPLE_VLESS_URI,
        throne_core::ParseOptions::default(),
    );
    let user_info = throne_core::parse_subscription_userinfo(
        "upload=5242880; download=1073741824; total=10737418240; expire=1798761600",
    );
    let (_summary, state) = service
        .apply_fetched_subscription_nodes_with_info(
            None,
            Some("Happ Sub"),
            "https://sub.example.com/feed?token=REPLACE_ME_SECRET_TOKEN",
            "sub.example.com",
            parsed,
            Some(user_info),
        )
        .unwrap();

    assert_eq!(state.subscriptions.len(), 1);
    let row = &state.subscriptions[0];
    assert_eq!(row.upload_bytes, Some(5_242_880));
    assert_eq!(row.download_bytes, Some(1_073_741_824));
    assert_eq!(row.total_bytes, Some(10_737_418_240));
    assert_eq!(row.expire_utc.as_deref(), Some("2027-01-01T00:00:00Z"));
    assert!(!row.masked_url.contains("REPLACE_ME_SECRET_TOKEN"));
}

#[test]
fn sec03_app_service_rejects_missing_configured_sing_box_without_fallback_to_other_exe() {
    use throne_cli::app_service::{BenchmarkScope, PartialAppSettings};
    use throne_core::{NodeCandidate, QuickPingOptions, QuickPingResult, QuickPingRunner};

    let tmp = TempDir::new("sec03-app-singbox");
    // Place a valid sing-box.exe in out_dir (which would be picked up on fallback!).
    write_dummy_sing_box(tmp.path());

    let deleted_dir = tmp.path().join("removed-runtime");
    let missing_sb = deleted_dir.join("sing-box.exe");

    let (service, _, _) = make_service(tmp.path(), false);
    service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();
    service
        .save_partial_settings(PartialAppSettings {
            sing_box_path: Some(Some(missing_sb.to_string_lossy().to_string())),
            ..Default::default()
        })
        .unwrap();

    // 1. connect() must fail with SING_BOX_MISSING instead of falling back to out_dir/sing-box.exe.
    let conn_err = service.connect(None, None).unwrap_err();
    assert_eq!(conn_err.code, "SING_BOX_MISSING");

    // 2. ping_nodes_with_runner must fail before invoking runner (never fallback to PATH/out_dir).
    struct PanickingRunner;
    impl QuickPingRunner for PanickingRunner {
        fn ping(
            &self,
            _: &[NodeCandidate],
            _: &QuickPingOptions,
        ) -> throne_core::Result<Vec<QuickPingResult>> {
            panic!("runner must not be called when configured singBoxPath is missing");
        }
    }
    let ping_err = service
        .ping_nodes_with_runner(BenchmarkScope::default(), Some(&PanickingRunner))
        .unwrap_err();
    assert_eq!(ping_err.code, "SING_BOX_MISSING");

    // 3. run_benchmark must also fail immediately with SING_BOX_MISSING.
    let bench_err = service.run_benchmark().unwrap_err();
    assert_eq!(bench_err.code, "SING_BOX_MISSING");
}

#[test]
fn sec04_save_settings_validates_before_registry_and_rolls_back_json_on_registry_failure() {
    use throne_cli::app_service::PartialAppSettings;
    use throne_core::{load_app_settings, MemoryAutostartRegistry};

    let tmp = TempDir::new("sec04-settings-autostart");
    let mem_reg = Arc::new(MemoryAutostartRegistry::new());
    let launcher = Arc::new(MockLauncher::new());
    let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    }));
    let controller = Arc::new(VpnController::with_dependencies(
        launcher,
        SystemProxyManager::with_backend(registry),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(200),
    ));
    let service = AppService::new_isolated(
        tmp.path().to_path_buf(),
        controller,
        Some("Ethernet".to_string()),
    )
    .with_autostart_backend(Arc::clone(&mem_reg) as Arc<dyn throne_core::AutostartBackend>);

    // 1. Invalid mixedPort (< 1024) + startWithWindows=true -> must fail BEFORE touching HKCU Run.
    let err = service
        .save_partial_settings(PartialAppSettings {
            mixed_port: Some(80),
            start_with_windows: Some(true),
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(err.code, "INVALID_ARGUMENT");
    assert_eq!(
        mem_reg.current(),
        None,
        "HKCU Run registry must remain untouched when validate_gui_settings fails"
    );
    assert_eq!(service.settings_snapshot().mixed_port, 2080);
    assert!(!service.settings_snapshot().start_with_windows);

    // 2. Registry write failure -> JSON must be rolled back to previous settings and memory unchanged.
    mem_reg.set_fail_writes(true);
    let err_reg = service
        .save_partial_settings(PartialAppSettings {
            mixed_port: Some(2081),
            start_with_windows: Some(true),
            ..Default::default()
        })
        .unwrap_err();
    assert!(!err_reg.message.is_empty());
    assert_eq!(mem_reg.current(), None);
    let persisted = load_app_settings(tmp.path()).unwrap();
    assert_eq!(
        persisted.mixed_port, 2080,
        "app-settings.json must be rolled back after registry write failure"
    );
    assert!(!persisted.start_with_windows);
    assert_eq!(service.settings_snapshot().mixed_port, 2080);
    assert!(!service.settings_snapshot().start_with_windows);

    // 3. Disk JSON write failure -> registry must not be touched.
    mem_reg.set_fail_writes(false);
    let settings_file = tmp.path().join(throne_core::APP_SETTINGS_FILE);
    let _ = fs::remove_file(&settings_file);
    fs::create_dir(&settings_file).unwrap(); // make atomic_write rename fail on Windows
    let err_disk = service
        .save_partial_settings(PartialAppSettings {
            start_with_windows: Some(true),
            ..Default::default()
        })
        .unwrap_err();
    assert!(!err_disk.message.is_empty());
    assert_eq!(
        mem_reg.current(),
        None,
        "HKCU Run registry must not be mutated when saving app-settings.json fails"
    );
    let _ = fs::remove_dir(&settings_file);
}

#[test]
fn sec05_save_routing_layers_and_toggle_preserve_corrupted_file_byte_for_byte() {
    use throne_core::{default_routing_layers, DefaultRouteAction};

    let tmp = TempDir::new("sec05-corrupt-routing");
    let (service, _, _) = make_service(tmp.path(), false);

    let routing_path = tmp.path().join("routing.config.json");
    let corrupted_bytes = b"{corrupted-routing-config-do-not-overwrite!!!\n";
    fs::write(&routing_path, corrupted_bytes).unwrap();

    let err_save = service
        .save_routing_layers(DefaultRouteAction::Proxy, default_routing_layers())
        .unwrap_err();
    assert_eq!(err_save.code, "INVALID_ROUTING_CONFIG");
    assert_eq!(
        fs::read(&routing_path).unwrap(),
        corrupted_bytes,
        "saveRoutingLayers must not overwrite corrupted routing.config.json"
    );

    let err_toggle = service
        .toggle_routing_layer("gaming-valve-sdr", false)
        .unwrap_err();
    assert_eq!(err_toggle.code, "INVALID_ROUTING_CONFIG");
    assert_eq!(
        fs::read(&routing_path).unwrap(),
        corrupted_bytes,
        "toggleRoutingLayer must not overwrite corrupted routing.config.json"
    );
}

#[test]
fn sec06_legacy_save_routing_preserves_v3_layers_and_default_action() {
    use throne_core::{
        load_routing_config, DefaultRouteAction, LayerOutbound, RoutingLayer, RoutingOverrides,
    };

    let tmp = TempDir::new("sec06-legacy-save-routing");
    let (service, _, _) = make_service(tmp.path(), false);

    // 1. Save custom v3 layers including a protective Block layer + DefaultRouteAction::Direct.
    let v3_layers = vec![
        RoutingLayer {
            id: "protect-block".to_string(),
            name: "Protective Block Layer".to_string(),
            enabled: true,
            priority: 1,
            outbound: LayerOutbound::Block,
            block_domain_suffixes: vec!["telemetry.example.com".to_string()],
            ..RoutingLayer::default()
        },
        RoutingLayer {
            id: "gaming-valve-sdr".to_string(),
            name: "Gaming · Valve SDR".to_string(),
            enabled: true,
            priority: 10,
            outbound: LayerOutbound::Default,
            valve_sdr_enabled: true,
            bypass_lan: true,
            direct_process_names: vec!["cs2.exe".to_string()],
            ..RoutingLayer::default()
        },
    ];
    service
        .save_routing_layers(DefaultRouteAction::Direct, v3_layers.clone())
        .unwrap();

    // 2. Call legacy saveRouting WITHOUT `layers` or `defaultAction`.
    let (saved, state) = service
        .save_routing(json!({
            "directDns": "8.8.8.8",
            "directDomains": ["direct.example.org"]
        }))
        .unwrap();
    assert_eq!(saved.direct_dns, "8.8.8.8");
    assert_eq!(saved.default_action, DefaultRouteAction::Direct);
    assert_eq!(saved.layers.len(), 2);
    assert_eq!(saved.layers[0].id, "protect-block");
    assert!(saved.layers[0].enabled);
    assert_eq!(
        saved.layers[0].block_domain_suffixes,
        vec!["telemetry.example.com".to_string()]
    );
    assert_eq!(state.routing.layers.len(), 2);

    // 3. Reload directly from disk to verify persistence.
    let reloaded = load_routing_config(
        Some(&tmp.path().join("routing.config.json")),
        &RoutingOverrides::default(),
    )
    .unwrap()
    .config;
    assert_eq!(reloaded.direct_dns, "8.8.8.8");
    assert_eq!(reloaded.default_action, DefaultRouteAction::Direct);
    assert!(reloaded.layers_explicit);
    assert_eq!(reloaded.layers, v3_layers);
}

#[test]
fn sec09_blocks_deleting_or_emptying_group_or_subscription_referenced_by_enabled_layer() {
    use throne_core::{DefaultRouteAction, LayerOutbound, RoutingLayer};

    let tmp = TempDir::new("sec09-layer-deps");
    let (service, _, _) = make_service(tmp.path(), false);

    // Import a subscription with one node.
    let parsed = throne_core::parse_proxy_uri_list(
        SAMPLE_VLESS_URI,
        throne_core::ParseOptions::default(),
    );
    let (_, state) = service
        .apply_fetched_subscription_nodes_with_info(
            None,
            Some("Work Sub"),
            "https://sub.example.com/work",
            "sub.example.com",
            parsed,
            None,
        )
        .unwrap();
    let sub_id = state.subscriptions[0].id.clone();
    let node_sig = state.nodes[0].config_sig.clone();

    // Create a group containing that node.
    let (group, _) = service
        .create_group("Work Nodes", vec![node_sig.clone()])
        .unwrap();

    // Enable two layers: one targeting the Group, one targeting SingleNode.
    service
        .save_routing_layers(
            DefaultRouteAction::Proxy,
            vec![
                RoutingLayer {
                    id: "layer-grp".to_string(),
                    name: "Corp Group Layer".to_string(),
                    enabled: true,
                    priority: 10,
                    outbound: LayerOutbound::Group {
                        group_id: group.id.clone(),
                    },
                    proxy_domains: vec!["corp.example.com".to_string()],
                    ..RoutingLayer::default()
                },
                RoutingLayer {
                    id: "layer-single".to_string(),
                    name: "Pinned Single Layer".to_string(),
                    enabled: true,
                    priority: 20,
                    outbound: LayerOutbound::SingleNode {
                        config_sig: node_sig.clone(),
                    },
                    proxy_domains: vec!["pinned.example.com".to_string()],
                    ..RoutingLayer::default()
                },
            ],
        )
        .unwrap();

    // 1. Deleting referenced group is rejected with layer name.
    let err_del_grp = service.delete_group(&group.id).unwrap_err();
    assert_eq!(err_del_grp.code, "LAYER_DEPENDENCY");
    assert!(
        err_del_grp.message.contains("Corp Group Layer"),
        "error should list dependent layer name: {}",
        err_del_grp.message
    );

    // 2. Emptying referenced group is rejected with layer name.
    let err_empty_grp = service.set_group_nodes(&group.id, Vec::new()).unwrap_err();
    assert_eq!(err_empty_grp.code, "LAYER_DEPENDENCY");
    assert!(err_empty_grp.message.contains("Corp Group Layer"));

    // 3. Deleting subscription with remove_nodes=true is rejected with both layer names.
    let err_del_sub = service.delete_subscription(&sub_id, true).unwrap_err();
    assert_eq!(err_del_sub.code, "LAYER_DEPENDENCY");
    assert!(err_del_sub.message.contains("Corp Group Layer"));
    assert!(err_del_sub.message.contains("Pinned Single Layer"));
    // Verify subscription and nodes were NOT deleted.
    assert_eq!(service.full_state().subscriptions.len(), 1);
    assert_eq!(service.full_state().nodes.len(), 1);

    // 4. After disabling both dependent layers, deletions succeed cleanly.
    service.toggle_routing_layer("layer-grp", false).unwrap();
    service.toggle_routing_layer("layer-single", false).unwrap();
    service.delete_group(&group.id).unwrap();
    service.delete_subscription(&sub_id, true).unwrap();
    assert!(service.full_state().groups.is_empty());
    assert!(service.full_state().subscriptions.is_empty());
}

#[test]
fn sec15_quick_ping_cache_respects_generations_scoped_invalidation_and_both_completion_orders() {
    use throne_core::{
        BenchNodeResult, BenchmarkMode, BenchmarkReport, BypassCheck, QuickPingResult,
        SkippedBreakdown, UdpGrade, UdpStats,
    };

    let tmp = TempDir::new("sec15-metrics-cache");
    let (service, _, _) = make_service(tmp.path(), false);
    let two_nodes = format!("{SAMPLE_VLESS_URI}\n{SAMPLE_HY2_URI}");
    service.import_nodes_text(&two_nodes, true).unwrap();
    let initial_nodes = service.full_state().nodes;
    assert_eq!(initial_nodes.len(), 2);
    let sig_a = initial_nodes[0].config_sig.clone();
    let sig_b = initial_nodes[1].config_sig.clone();

    let make_bench_report = |ms_a: f64, ms_b: f64, ts: &str| BenchmarkReport {
        benchmarked_at_utc: ts.to_string(),
        mode: BenchmarkMode::Full,
        duration_sec: 1.0,
        physical_interface: throne_core::PhysicalInterface {
            interface_name: "Ethernet".to_string(),
            ipv4: "192.0.2.10".to_string(),
        },
        bypass_check: BypassCheck {
            ok: true,
            ms: Some(10),
            exit_country: "DE".to_string(),
            colo: "FRA".to_string(),
            error: None,
        },
        direct_dns: "1.1.1.1".to_string(),
        source: throne_core::benchmark::BenchmarkSource {
            kind: "uri".to_string(),
            label: "nodes.txt".to_string(),
        },
        total_read: 2,
        skipped_unsupported: 0,
        skipped_breakdown: SkippedBreakdown::default(),
        candidates_tested: 2,
        tested_count: 2,
        alive_count: 2,
        dead_count: 0,
        failure_summary: std::collections::BTreeMap::new(),
        discord_fallback: false,
        discord_fallback_reason: None,
        top_discord_nodes: Vec::new(),
        top_general_vless_nodes: Vec::new(),
        top_general_all_nodes: Vec::new(),
        alive_nodes: Vec::new(),
        all_results: vec![
            BenchNodeResult {
                id: initial_nodes[0].id,
                protocol: initial_nodes[0].protocol,
                name: initial_nodes[0].name.clone(),
                addr: "203.0.113.10".to_string(),
                port: 443,
                net: "tcp".to_string(),
                flow: String::new(),
                has_obfs: false,
                mport: String::new(),
                config_sig: sig_a.clone(),
                alive: true,
                https_ok: 3,
                https_avg_ms: Some(ms_a),
                https_max_ms: Some(ms_a + 5.0),
                exit_country: "DE".to_string(),
                colo: "FRA".to_string(),
                udp: UdpStats::default(),
                udp_grade: UdpGrade::A,
                dl_mbps: Some(80.0),
                dl_sec: Some(1.0),
                discord_score: 90.0,
                general_score: 90.0,
                error: None,
                tested_at_utc: None,
            },
            BenchNodeResult {
                id: initial_nodes[1].id,
                protocol: initial_nodes[1].protocol,
                name: initial_nodes[1].name.clone(),
                addr: "198.51.100.20".to_string(),
                port: 30443,
                net: "udp".to_string(),
                flow: String::new(),
                has_obfs: false,
                mport: String::new(),
                config_sig: sig_b.clone(),
                alive: true,
                https_ok: 3,
                https_avg_ms: Some(ms_b),
                https_max_ms: Some(ms_b + 5.0),
                exit_country: "FI".to_string(),
                colo: "HEL".to_string(),
                udp: UdpStats::default(),
                udp_grade: UdpGrade::A,
                dl_mbps: Some(85.0),
                dl_sec: Some(1.0),
                discord_score: 92.0,
                general_score: 92.0,
                error: None,
                tested_at_utc: None,
            },
        ],
    };

    // Write baseline benchmark (past timestamp so newer pings apply normally).
    let baseline = make_bench_report(100.0, 200.0, "2026-01-01T00:00:00Z");
    fs::write(
        tmp.path().join("benchmark-latest.json"),
        serde_json::to_string(&baseline).unwrap(),
    )
    .unwrap();

    // Order 1: ping starts first (gen 1), benchmark starts second (gen 2) and finishes BEFORE ping.
    let gen_old_ping = service.begin_metrics_generation();
    let gen_newer_bench = service.begin_metrics_generation();
    service.invalidate_quick_pings_after_benchmark(gen_newer_bench, None);
    service.record_quick_ping_results(
        gen_old_ping,
        &[QuickPingResult {
            id: initial_nodes[0].id,
            config_sig: sig_a.clone(),
            alive: false,
            latency_ms: None,
            error: Some("stale timeout".to_string()),
        }],
    );
    let nodes_after_o1 = service.full_state().nodes;
    let row_a = nodes_after_o1.iter().find(|n| n.config_sig == sig_a).unwrap();
    assert_eq!(row_a.alive, Some(true), "stale ping finishing late must not overwrite newer bench");
    assert_eq!(row_a.https_ms, Some(100.0));

    // Order 2: bench starts first (gen 3), ping starts second (gen 4) and finishes BEFORE bench.
    let gen_older_bench = service.begin_metrics_generation();
    let gen_newer_ping = service.begin_metrics_generation();
    service.record_quick_ping_results(
        gen_newer_ping,
        &[
            QuickPingResult {
                id: initial_nodes[0].id,
                config_sig: sig_a.clone(),
                alive: true,
                latency_ms: Some(33.0),
                error: None,
            },
            QuickPingResult {
                id: initial_nodes[1].id,
                config_sig: sig_b.clone(),
                alive: true,
                latency_ms: Some(44.0),
                error: None,
            },
        ],
    );
    // Older bench finishes later -> must NOT erase newer quick pings (gen 4 > gen 3).
    service.invalidate_quick_pings_after_benchmark(gen_older_bench, None);
    let nodes_after_o2 = service.full_state().nodes;
    assert_eq!(
        nodes_after_o2
            .iter()
            .find(|n| n.config_sig == sig_a)
            .unwrap()
            .https_ms,
        Some(33.0)
    );
    assert_eq!(
        nodes_after_o2
            .iter()
            .find(|n| n.config_sig == sig_b)
            .unwrap()
            .https_ms,
        Some(44.0)
    );

    // Scoped benchmark invalidates ONLY sig_a, preserving sig_b's quick ping cache.
    let gen_scoped = service.begin_metrics_generation();
    service.invalidate_quick_pings_after_benchmark(gen_scoped, Some(&[sig_a.clone()]));
    let nodes_after_scoped = service.full_state().nodes;
    assert_eq!(
        nodes_after_scoped
            .iter()
            .find(|n| n.config_sig == sig_a)
            .unwrap()
            .https_ms,
        Some(100.0),
        "scoped benchmark must invalidate tested sig_a"
    );
    assert_eq!(
        nodes_after_scoped
            .iter()
            .find(|n| n.config_sig == sig_b)
            .unwrap()
            .https_ms,
        Some(44.0),
        "scoped benchmark must preserve untouched sig_b quick ping"
    );

    // Full hourly check clears remaining stale quick pings.
    let gen_hourly = service.begin_metrics_generation();
    service.invalidate_quick_pings_after_benchmark(gen_hourly, None);
    let nodes_after_hourly = service.full_state().nodes;
    assert_eq!(
        nodes_after_hourly
            .iter()
            .find(|n| n.config_sig == sig_b)
            .unwrap()
            .https_ms,
        Some(200.0),
        "fresh hourly check must clear stale quick ping cache"
    );
}

#[test]
fn sec16_connect_race_with_disconnect_and_switch_profile_cancels_cleanly() {
    use std::sync::mpsc;

    let tmp = TempDir::new("sec16-vpn-op-gen");
    write_dummy_sing_box(tmp.path());

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let terminated_flag = Arc::new(AtomicBool::new(false));
    let terminated_for_launcher = Arc::clone(&terminated_flag);

    struct BarrierLauncher {
        entered: std::sync::Mutex<Option<mpsc::Sender<()>>>,
        release: std::sync::Mutex<Option<mpsc::Receiver<()>>>,
        terminated: Arc<AtomicBool>,
    }
    impl ProcessLauncher for BarrierLauncher {
        fn spawn(&self, _: &Path, _: &Path) -> throne_core::Result<LaunchedProcess> {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv();
            }
            Ok(LaunchedProcess {
                process: Box::new(MockProcess {
                    terminated: Arc::clone(&self.terminated),
                }),
                stdout: Some(Box::new(Cursor::new(b"INFO[0000] started\n".to_vec()))),
                stderr: None,
            })
        }
    }

    let launcher = Arc::new(BarrierLauncher {
        entered: std::sync::Mutex::new(Some(entered_tx)),
        release: std::sync::Mutex::new(Some(release_rx)),
        terminated: terminated_for_launcher,
    });
    let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    }));
    let controller = Arc::new(VpnController::with_dependencies(
        launcher,
        SystemProxyManager::with_backend(registry),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(200),
    ));
    let service = Arc::new(AppService::new_isolated(
        tmp.path().to_path_buf(),
        controller,
        Some("Ethernet".to_string()),
    ));
    service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();
    assert!(service.should_auto_connect_on_start());

    // Start connect(Gaming) on background thread and pause inside spawn.
    let svc_bg = Arc::clone(&service);
    let handle = std::thread::spawn(move || {
        svc_bg.connect(
            Some(throne_cli::app_service::ProfileInput::Structured(
                LiveProfile::Gaming,
            )),
            None,
        )
    });

    entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("connect entered spawn");

    // While connect(Gaming) is mid-launch, user switches profile to Work (bumps vpn_op_gen).
    let gen_before = service.vpn_op_gen();
    service
        .switch_profile(
            throne_cli::app_service::ProfileInput::Structured(LiveProfile::Work),
            None,
        )
        .unwrap();
    assert!(service.vpn_op_gen() > gen_before);
    assert!(!service.should_auto_connect_on_start());

    // Release the superseded connect(Gaming) -> it MUST immediately disconnect the stale process
    // and NOT overwrite selected_profile back to Gaming.
    release_tx.send(()).unwrap();
    let result = handle.join().unwrap().unwrap();
    assert_eq!(
        result.vpn.state,
        VpnState::Disconnected,
        "superseded connect must tear down stale process immediately"
    );
    assert!(
        terminated_flag.load(Ordering::SeqCst),
        "stale sing-box process must be terminated"
    );
    assert_eq!(service.settings_snapshot().selected_profile, LiveProfile::Work);
}

#[test]
fn r2_03_app_service_rejects_invalid_env_sing_box_without_fallback() {
    use std::sync::Mutex;
    use throne_cli::app_service::BenchmarkScope;
    use throne_core::{NodeCandidate, QuickPingOptions, QuickPingResult, QuickPingRunner};

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    struct EnvRestore(Option<std::ffi::OsString>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => std::env::set_var("THRONE_SDR_SINGBOX", v),
                None => std::env::remove_var("THRONE_SDR_SINGBOX"),
            }
        }
    }
    let _restore = EnvRestore(std::env::var_os("THRONE_SDR_SINGBOX"));

    let tmp = TempDir::new("r2-03-env-singbox");
    let invalid_sb = tmp.path().join("nonexistent-env").join(if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    });
    std::env::set_var("THRONE_SDR_SINGBOX", &invalid_sb);

    let launcher = Arc::new(MockLauncher::new());
    let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    }));
    let controller = Arc::new(VpnController::with_dependencies(
        launcher,
        SystemProxyManager::with_backend(registry),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(200),
    ));
    let service = AppService::new(tmp.path().to_path_buf(), controller);
    service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();

    struct PanickingRunner;
    impl QuickPingRunner for PanickingRunner {
        fn ping(
            &self,
            _: &[NodeCandidate],
            _: &QuickPingOptions,
        ) -> throne_core::Result<Vec<QuickPingResult>> {
            panic!("runner must not execute when THRONE_SDR_SINGBOX is invalid");
        }
    }
    let err = service
        .ping_nodes_with_runner(BenchmarkScope::default(), Some(&PanickingRunner))
        .unwrap_err();
    assert_eq!(err.code, "SING_BOX_MISSING");
}

#[test]
fn r2_04_save_settings_reports_combined_desync_error_on_double_failure() {
    use throne_cli::app_service::PartialAppSettings;
    use throne_core::{AutostartBackend, CoreError, APP_SETTINGS_FILE};

    struct DoubleFailAutostartBackend {
        settings_path: PathBuf,
    }
    impl AutostartBackend for DoubleFailAutostartBackend {
        fn read_entry(&self) -> throne_core::Result<Option<String>> {
            Ok(None)
        }
        fn write_entry(&self, _command: &str) -> throne_core::Result<()> {
            // Sabotage compensating rollback of app-settings.json by replacing it with a non-empty directory.
            let _ = fs::remove_file(&self.settings_path);
            fs::create_dir_all(&self.settings_path).unwrap();
            fs::write(self.settings_path.join("blocker"), b"x").unwrap();
            Err(CoreError::SystemProxy(
                "Simulated HKCU Run write failure".to_string(),
            ))
        }
        fn delete_entry(&self) -> throne_core::Result<()> {
            Ok(())
        }
    }

    let tmp = TempDir::new("r2-04-double-fail");
    let settings_path = tmp.path().join(APP_SETTINGS_FILE);
    let backend = Arc::new(DoubleFailAutostartBackend {
        settings_path: settings_path.clone(),
    });
    let launcher = Arc::new(MockLauncher::new());
    let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    }));
    let controller = Arc::new(VpnController::with_dependencies(
        launcher,
        SystemProxyManager::with_backend(registry),
        Arc::new(|| false),
        Duration::from_millis(30),
        Duration::from_millis(200),
    ));
    let service = AppService::new_isolated(
        tmp.path().to_path_buf(),
        controller,
        Some("Ethernet".to_string()),
    )
    .with_autostart_backend(backend);

    let err = service
        .save_partial_settings(PartialAppSettings {
            mixed_port: Some(2085),
            start_with_windows: Some(true),
            ..Default::default()
        })
        .unwrap_err();
    let _ = fs::remove_dir_all(&settings_path);

    assert_eq!(err.code, "AUTOSTART_DESYNC");
    assert!(
        err.message.contains("Simulated HKCU Run write failure"),
        "combined error must include original registry error: {}",
        err.message
    );
    assert!(
        err.message.contains("rollback") && err.message.contains("out of sync"),
        "combined error must explicitly report rollback failure and disk/registry desync: {}",
        err.message
    );
    assert_eq!(service.settings_snapshot().mixed_port, 2080);
    assert!(!service.settings_snapshot().start_with_windows);
}

#[test]
fn r2_06_layer_dependency_ignores_stale_sigs_and_rejects_nonexistent_sigs_when_empty() {
    use throne_core::{DefaultRouteAction, LayerOutbound, RoutingLayer};

    // Scenario A: Group has live node A + stale sig B; deleting subscription owning A or
    // replacing nodes.txt must be REJECTED because 0 live valid candidates remain.
    let tmp = TempDir::new("r2-06-stale-sig");
    let (service, _, _) = make_service(tmp.path(), false);

    let parsed = throne_core::parse_proxy_uri_list(
        SAMPLE_VLESS_URI,
        throne_core::ParseOptions::default(),
    );
    let (_, state) = service
        .apply_fetched_subscription_nodes_with_info(
            None,
            Some("Sub A"),
            "https://sub.example.com/a",
            "sub.example.com",
            parsed,
            None,
        )
        .unwrap();
    let sub_id = state.subscriptions[0].id.clone();
    let sig_a = state.nodes[0].config_sig.clone();
    let stale_sig_b = "deadbeefdeadbeefdeadbeef".to_string();

    let (group, _) = service
        .create_group("LiveA+StaleB", vec![sig_a.clone(), stale_sig_b.clone()])
        .unwrap();

    service
        .save_routing_layers(
            DefaultRouteAction::Proxy,
            vec![RoutingLayer {
                id: "layer-grp-a".to_string(),
                name: "Active Group Layer".to_string(),
                enabled: true,
                priority: 10,
                outbound: LayerOutbound::Group {
                    group_id: group.id.clone(),
                },
                proxy_domains: vec!["corp.example.com".to_string()],
                ..RoutingLayer::default()
            }],
        )
        .unwrap();

    // Deleting subscription owning live node A leaves only stale sig B -> MUST fail!
    let err_sub = service.delete_subscription(&sub_id, true).unwrap_err();
    assert_eq!(err_sub.code, "LAYER_DEPENDENCY");
    assert!(err_sub.message.contains("Active Group Layer"));

    // Replacing nodes.txt with unrelated node C leaves 0 live candidates in group -> MUST fail!
    let err_replace = service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap_err();
    assert_eq!(err_replace.code, "LAYER_DEPENDENCY");
    assert!(err_replace.message.contains("Active Group Layer"));

    // Updating group nodes to only stale sig B -> MUST fail!
    let err_set_stale = service
        .set_group_nodes(&group.id, vec![stale_sig_b.clone()])
        .unwrap_err();
    assert_eq!(err_set_stale.code, "LAYER_DEPENDENCY");

    // Scenario B: Service with 0 candidates loaded -> set_group_nodes with non-empty nonexistent
    // signature on a group referenced by an enabled layer MUST still be rejected.
    let tmp_empty = TempDir::new("r2-06-empty-candidates");
    let (empty_svc, _, _) = make_service(tmp_empty.path(), false);
    let (empty_grp, _) = empty_svc
        .create_group("EmptyCandGroup", vec![stale_sig_b.clone()])
        .unwrap();
    empty_svc
        .save_routing_layers(
            DefaultRouteAction::Proxy,
            vec![RoutingLayer {
                id: "layer-empty-cand".to_string(),
                name: "Empty Cand Layer".to_string(),
                enabled: true,
                priority: 10,
                outbound: LayerOutbound::Group {
                    group_id: empty_grp.id.clone(),
                },
                proxy_domains: vec!["empty.example.com".to_string()],
                ..RoutingLayer::default()
            }],
        )
        .unwrap();
    let err_empty_cand = empty_svc
        .set_group_nodes(&empty_grp.id, vec!["0123456789abcdef01234567".to_string()])
        .unwrap_err();
    assert_eq!(err_empty_cand.code, "LAYER_DEPENDENCY");
}

#[test]
fn r2_11_scoped_benchmark_preserves_untouched_node_fresh_quick_ping_end_to_end() {
    use std::collections::HashMap;
    use throne_cli::app_service::BenchmarkScope;
    use throne_core::{
        run_benchmark_with_runner, BenchRunner, BenchRunnerOutput, BenchmarkMode,
        BenchmarkOptions, BypassCheck, NodeCandidate, PhysicalInterface, QuickPingOptions,
        QuickPingResult, QuickPingRunner, RawNodeMeasurement, RoutingConfig, UdpStats,
    };

    let tmp = TempDir::new("r2-11-scoped-bench-qping");
    write_dummy_sing_box(tmp.path());
    let (service, _, _) = make_service(tmp.path(), false);
    let uri_a = "trojan://example-pass-alpha@[2001:db8::101]:443?sni=a.example.com#Node-A";
    let uri_b = "trojan://example-pass-beta@[2001:db8::102]:443?sni=b.example.com#Node-B";
    service
        .import_nodes_text(&format!("{uri_a}\n{uri_b}"), true)
        .unwrap();
    let initial = service.full_state().nodes;
    assert_eq!(initial.len(), 2);
    let sig_a = initial[0].config_sig.clone();
    let sig_b = initial[1].config_sig.clone();
    let nodes_path = tmp.path().join("nodes.txt");

    struct FixedBenchRunner {
        ms_by_sig: HashMap<String, f64>,
    }
    impl BenchRunner for FixedBenchRunner {
        fn execute(
            &self,
            candidates: &[NodeCandidate],
            _: &RoutingConfig,
            _: &BenchmarkOptions,
            _: usize,
            _: usize,
            _: usize,
            _: usize,
            _: u64,
        ) -> throne_core::Result<BenchRunnerOutput> {
            let mut measurements = HashMap::new();
            for c in candidates {
                let ms = self.ms_by_sig.get(&c.config_sig).copied().unwrap_or(150.0);
                measurements.insert(
                    c.id,
                    RawNodeMeasurement {
                        https_ok: 3,
                        https_avg_ms: Some(ms),
                        https_max_ms: Some(ms + 5.0),
                        exit_country: "DE".to_string(),
                        colo: "FRA".to_string(),
                        udp: UdpStats {
                            ok: 4,
                            sent: 4,
                            loss_pct: 0.0,
                            avg_ms: Some(ms),
                            p95_ms: Some(ms + 2.0),
                            jitter_ms: Some(1.0),
                            error: None,
                        },
                        dl_mbps: Some(80.0),
                        dl_sec: Some(0.5),
                        error: None,
                    },
                );
            }
            Ok(BenchRunnerOutput {
                physical_interface: PhysicalInterface {
                    interface_name: "Ethernet".to_string(),
                    ipv4: "192.0.2.10".to_string(),
                },
                bypass_check: BypassCheck {
                    ok: true,
                    ms: Some(20),
                    exit_country: "DE".to_string(),
                    colo: "FRA".to_string(),
                    error: None,
                },
                measurements,
            })
        }
    }

    // 1. Full benchmark(A=100ms, B=200ms) -> writes benchmark-latest.json with per-node tested_at_utc = T1.
    let mut map1 = HashMap::new();
    map1.insert(sig_a.clone(), 100.0);
    map1.insert(sig_b.clone(), 200.0);
    let gen_full = service.begin_metrics_generation();
    let rep1 = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_path.clone()),
            out_dir: Some(tmp.path().to_path_buf()),
            mode: BenchmarkMode::Full,
            ..Default::default()
        },
        &FixedBenchRunner { ms_by_sig: map1 },
    )
    .unwrap();
    service.invalidate_quick_pings_after_benchmark(gen_full, None);
    let b_t1 = rep1
        .all_results
        .iter()
        .find(|r| r.config_sig == sig_b)
        .unwrap()
        .tested_at_utc
        .clone()
        .expect("node B must have per-node tested_at_utc");

    // 2. Quick ping(B=44ms) at T2 > T1.
    std::thread::sleep(Duration::from_millis(20));
    struct FixedPingRunner(f64);
    impl QuickPingRunner for FixedPingRunner {
        fn ping(
            &self,
            candidates: &[NodeCandidate],
            _: &QuickPingOptions,
        ) -> throne_core::Result<Vec<QuickPingResult>> {
            Ok(candidates
                .iter()
                .map(|c| QuickPingResult {
                    id: c.id,
                    config_sig: c.config_sig.clone(),
                    alive: true,
                    latency_ms: Some(self.0),
                    error: None,
                })
                .collect())
        }
    }
    service
        .ping_nodes_with_runner(
            BenchmarkScope {
                node_sigs: Some(vec![sig_b.clone()]),
                ..Default::default()
            },
            Some(&FixedPingRunner(44.0)),
        )
        .unwrap();
    assert_eq!(
        service
            .full_state()
            .nodes
            .iter()
            .find(|n| n.config_sig == sig_b)
            .unwrap()
            .https_ms,
        Some(44.0)
    );

    // 3. Scoped benchmark(A=75ms) at T3 > T2 -> writes new benchmark-latest.json with fresh
    //    report.benchmarked_at_utc = T3 while preserving B's older per-node tested_at_utc = T1!
    std::thread::sleep(Duration::from_millis(20));
    let mut map2 = HashMap::new();
    map2.insert(sig_a.clone(), 75.0);
    let gen_scoped = service.begin_metrics_generation();
    let rep2 = run_benchmark_with_runner(
        &BenchmarkOptions {
            input: Some(nodes_path),
            out_dir: Some(tmp.path().to_path_buf()),
            mode: BenchmarkMode::Full,
            allowed_config_sigs: Some(vec![sig_a.clone()]),
            ..Default::default()
        },
        &FixedBenchRunner { ms_by_sig: map2 },
    )
    .unwrap();
    service.invalidate_quick_pings_after_benchmark(gen_scoped, Some(&[sig_a.clone()]));

    // Verify merged report kept B's original T1 timestamp while A got T3.
    let merged_b = rep2
        .all_results
        .iter()
        .find(|r| r.config_sig == sig_b)
        .unwrap();
    let merged_a = rep2
        .all_results
        .iter()
        .find(|r| r.config_sig == sig_a)
        .unwrap();
    assert_eq!(merged_b.tested_at_utc.as_deref(), Some(b_t1.as_str()));
    assert_eq!(
        merged_a.tested_at_utc.as_deref(),
        Some(rep2.benchmarked_at_utc.as_str())
    );
    assert_ne!(rep2.benchmarked_at_utc, b_t1);

    // 4. Verify UI state: A shows new scoped benchmark (75.0 ms) AND B STILL keeps its fresh
    //    quick ping (44.0 ms) instead of reverting to stale 200.0 ms!
    let final_nodes = service.full_state().nodes;
    assert_eq!(
        final_nodes
            .iter()
            .find(|n| n.config_sig == sig_a)
            .unwrap()
            .https_ms,
        Some(75.0),
        "scoped benchmark must update tested node A"
    );
    assert_eq!(
        final_nodes
            .iter()
            .find(|n| n.config_sig == sig_b)
            .unwrap()
            .https_ms,
        Some(44.0),
        "scoped benchmark on A must NOT suppress fresher quick ping on untouched node B"
    );
}

#[test]
fn r2_12_reserved_vpn_op_gen_cancels_connect_before_entry_on_disconnect_and_switch_profile() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Barrier;

    struct CountingLauncher {
        spawns: Arc<AtomicUsize>,
    }
    impl ProcessLauncher for CountingLauncher {
        fn spawn(&self, _: &Path, _: &Path) -> throne_core::Result<LaunchedProcess> {
            self.spawns.fetch_add(1, Ordering::SeqCst);
            Ok(LaunchedProcess {
                process: Box::new(MockProcess {
                    terminated: Arc::new(AtomicBool::new(false)),
                }),
                stdout: Some(Box::new(Cursor::new(b"INFO[0000] started\n".to_vec()))),
                stderr: None,
            })
        }
    }

    // Scenario 1: AutoConnectOnStart reserves gen synchronously before thread spawn;
    // disconnect() fires BEFORE worker thread enters connect_with_gen().
    {
        let tmp = TempDir::new("r2-12-pre-entry-disconnect");
        write_dummy_sing_box(tmp.path());
        let spawns = Arc::new(AtomicUsize::new(0));
        let launcher = Arc::new(CountingLauncher {
            spawns: Arc::clone(&spawns),
        });
        let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: None,
        }));
        let controller = Arc::new(VpnController::with_dependencies(
            launcher,
            SystemProxyManager::with_backend(registry),
            Arc::new(|| false),
            Duration::from_millis(30),
            Duration::from_millis(200),
        ));
        let service = Arc::new(AppService::new_isolated(
            tmp.path().to_path_buf(),
            controller,
            Some("Ethernet".to_string()),
        ));
        service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();

        let auto_gen = service
            .try_reserve_auto_connect_gen()
            .expect("auto-connect generation reserved synchronously");
        // Second call must return None once reserved.
        assert!(service.try_reserve_auto_connect_gen().is_none());

        let ready_barrier = Arc::new(Barrier::new(2));
        let release_barrier = Arc::new(Barrier::new(2));
        let svc_bg = Arc::clone(&service);
        let b_ready = Arc::clone(&ready_barrier);
        let b_release = Arc::clone(&release_barrier);
        let worker = std::thread::spawn(move || {
            b_ready.wait();
            b_release.wait();
            svc_bg.connect_with_gen(None, None, None, auto_gen)
        });

        ready_barrier.wait();
        // User clicks Disconnect while connect worker has not even entered connect_with_gen yet.
        service.disconnect().unwrap();
        release_barrier.wait();

        let state = worker.join().unwrap().unwrap();
        assert_eq!(state.vpn.state, VpnState::Disconnected);
        assert_eq!(
            spawns.load(Ordering::SeqCst),
            0,
            "superseded auto-connect must abort before spawning sing-box"
        );
    }

    // Scenario 2: Connect(Gaming) reserves gen synchronously before thread spawn;
    // switch_profile(Work) fires BEFORE worker thread enters connect_with_gen().
    {
        let tmp = TempDir::new("r2-12-pre-entry-switch");
        write_dummy_sing_box(tmp.path());
        let spawns = Arc::new(AtomicUsize::new(0));
        let launcher = Arc::new(CountingLauncher {
            spawns: Arc::clone(&spawns),
        });
        let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: None,
        }));
        let controller = Arc::new(VpnController::with_dependencies(
            launcher,
            SystemProxyManager::with_backend(registry),
            Arc::new(|| false),
            Duration::from_millis(30),
            Duration::from_millis(200),
        ));
        let service = Arc::new(AppService::new_isolated(
            tmp.path().to_path_buf(),
            controller,
            Some("Ethernet".to_string()),
        ));
        service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();

        let connect_gen = service.reserve_vpn_op_gen();
        let ready_barrier = Arc::new(Barrier::new(2));
        let release_barrier = Arc::new(Barrier::new(2));
        let svc_bg = Arc::clone(&service);
        let b_ready = Arc::clone(&ready_barrier);
        let b_release = Arc::clone(&release_barrier);
        let worker = std::thread::spawn(move || {
            b_ready.wait();
            b_release.wait();
            svc_bg.connect_with_gen(
                Some(throne_cli::app_service::ProfileInput::Structured(
                    LiveProfile::Gaming,
                )),
                None,
                None,
                connect_gen,
            )
        });

        ready_barrier.wait();
        // User switches profile to Work before worker enters connect_with_gen.
        service
            .switch_profile(
                throne_cli::app_service::ProfileInput::Structured(LiveProfile::Work),
                None,
            )
            .unwrap();
        release_barrier.wait();

        let state = worker.join().unwrap().unwrap();
        assert_eq!(state.vpn.state, VpnState::Disconnected);
        assert_eq!(
            spawns.load(Ordering::SeqCst),
            0,
            "superseded connect must abort before spawning sing-box"
        );
        assert_eq!(
            service.settings_snapshot().selected_profile,
            LiveProfile::Work,
            "superseded connect must never overwrite selected_profile"
        );
    }
}

#[test]
fn sec18_win32_clipboard_decoder_rejects_odd_len_missing_nul_and_invalid_utf16() {
    use throne_cli::app_service::decode_win32_unicode_clipboard_bytes;

    // 1. Odd byte length -> rejected.
    let err_odd = decode_win32_unicode_clipboard_bytes(&[0x41, 0x00, 0x42], 1024).unwrap_err();
    assert_eq!(err_odd.code, "INVALID_ARGUMENT");
    assert!(err_odd.message.contains("odd byte length"));

    // 2. Missing NUL terminator -> rejected.
    let no_nul: Vec<u8> = "hello"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let err_nul = decode_win32_unicode_clipboard_bytes(&no_nul, 1024).unwrap_err();
    assert_eq!(err_nul.code, "INVALID_ARGUMENT");
    assert!(err_nul.message.contains("NUL terminator"));

    // 3. Invalid UTF-16 (lone high surrogate 0xD800 + NUL) -> rejected strictly (no lossy U+FFFD).
    let bad_utf16: Vec<u8> = [0xD800u16, 0x0000u16]
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect();
    let err_utf16 = decode_win32_unicode_clipboard_bytes(&bad_utf16, 1024).unwrap_err();
    assert_eq!(err_utf16.code, "INVALID_ARGUMENT");
    assert!(err_utf16.message.contains("invalid UTF-16"));

    // 4. Valid UTF-16LE with Cyrillic and NUL terminator -> decoded cleanly.
    let valid_text = "Привет, Throne SDR!";
    let valid_bytes: Vec<u8> = valid_text
        .encode_utf16()
        .chain(std::iter::once(0u16))
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(
        decode_win32_unicode_clipboard_bytes(&valid_bytes, 1024).unwrap(),
        valid_text
    );

    // 5. Exceeding max_utf8_bytes -> rejected.
    let err_big = decode_win32_unicode_clipboard_bytes(&valid_bytes, 4).unwrap_err();
    assert_eq!(err_big.code, "INVALID_ARGUMENT");
}

#[test]
fn r3_01_superseded_set_tun_never_reconnects_after_disconnect() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::{mpsc, Barrier, Mutex};

    struct HookedProcess {
        terminated: Arc<AtomicBool>,
        on_terminate: Option<Arc<dyn Fn() + Send + Sync>>,
    }
    impl ManagedProcess for HookedProcess {
        fn pid(&self) -> u32 {
            42424
        }
        fn try_wait(&mut self) -> throne_core::Result<Option<i32>> {
            if self.terminated.load(Ordering::SeqCst) {
                Ok(Some(0))
            } else {
                Ok(None)
            }
        }
        fn terminate(&mut self) -> throne_core::Result<()> {
            if let Some(cb) = self.on_terminate.take() {
                cb();
            }
            self.terminated.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    struct HookedLauncher {
        spawns: Arc<AtomicUsize>,
        next_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    }
    impl ProcessLauncher for HookedLauncher {
        fn spawn(&self, _: &Path, _: &Path) -> throne_core::Result<LaunchedProcess> {
            self.spawns.fetch_add(1, Ordering::SeqCst);
            let hook = self.next_hook.lock().unwrap().take();
            Ok(LaunchedProcess {
                process: Box::new(HookedProcess {
                    terminated: Arc::new(AtomicBool::new(false)),
                    on_terminate: hook,
                }),
                stdout: Some(Box::new(Cursor::new(b"INFO[0000] started\n".to_vec()))),
                stderr: None,
            })
        }
    }

    // Scenario 1: Pre-entry race — SetTun(false) reserves gen synchronously while VPN is
    // connected with TUN=true, Disconnect completes BEFORE SetTun enters set_tun_with_gen.
    {
        let tmp = TempDir::new("r3-01-settun-pre-entry");
        write_dummy_sing_box(tmp.path());
        let spawns = Arc::new(AtomicUsize::new(0));
        let launcher = Arc::new(HookedLauncher {
            spawns: Arc::clone(&spawns),
            next_hook: Mutex::new(None),
        });
        let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: None,
        }));
        let controller = Arc::new(VpnController::with_dependencies(
            launcher,
            SystemProxyManager::with_backend(registry.clone()),
            Arc::new(|| true), // elevated so TUN=true is allowed
            Duration::from_millis(30),
            Duration::from_millis(200),
        ));
        let service = Arc::new(AppService::new_isolated(
            tmp.path().to_path_buf(),
            controller,
            Some("Ethernet".to_string()),
        ));
        service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();
        service.set_tun(true).unwrap();
        service.connect(None, None).unwrap();
        assert_eq!(service.controller().snapshot().state, VpnState::Connected);
        assert_eq!(spawns.load(Ordering::SeqCst), 1);

        let tun_gen = service.reserve_vpn_op_gen();
        let ready = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let svc_bg = Arc::clone(&service);
        let b_ready = Arc::clone(&ready);
        let b_release = Arc::clone(&release);
        let worker = std::thread::spawn(move || {
            b_ready.wait();
            b_release.wait();
            svc_bg.set_tun_with_gen(false, tun_gen)
        });

        ready.wait();
        service.disconnect().unwrap();
        assert_eq!(service.controller().snapshot().state, VpnState::Disconnected);
        release.wait();

        let state = worker.join().unwrap().unwrap();
        assert_eq!(state.vpn.state, VpnState::Disconnected);
        assert_eq!(
            spawns.load(Ordering::SeqCst),
            1,
            "superseded SetTun must NOT spawn an additional sing-box process"
        );
        assert_eq!(
            registry.snapshot().proxy_enable,
            Some(0),
            "system proxy must remain restored after Disconnect"
        );
    }

    // Scenario 2: Mid-flight race — SetTun(false) observes was_connected=true, begins
    // disconnecting before reconnect, and user triggers Disconnect synchronously before SetTun
    // enters connect_with_gen(). Stale SetTun must NOT reconnect VPN or re-enable system proxy.
    {
        let tmp = TempDir::new("r3-01-settun-mid-flight");
        write_dummy_sing_box(tmp.path());
        let spawns = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.lock().unwrap().recv();
        });
        let launcher = Arc::new(HookedLauncher {
            spawns: Arc::clone(&spawns),
            next_hook: Mutex::new(Some(hook)),
        });
        let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: None,
        }));
        let controller = Arc::new(VpnController::with_dependencies(
            launcher,
            SystemProxyManager::with_backend(registry.clone()),
            Arc::new(|| true),
            Duration::from_millis(30),
            Duration::from_millis(200),
        ));
        let service = Arc::new(AppService::new_isolated(
            tmp.path().to_path_buf(),
            controller,
            Some("Ethernet".to_string()),
        ));
        service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();
        service.set_tun(true).unwrap();
        service.connect(None, None).unwrap();
        assert_eq!(service.controller().snapshot().state, VpnState::Connected);
        assert_eq!(spawns.load(Ordering::SeqCst), 1);

        let tun_gen = service.reserve_vpn_op_gen();
        let svc_tun = Arc::clone(&service);
        let tun_worker = std::thread::spawn(move || svc_tun.set_tun_with_gen(false, tun_gen));

        // Wait until SetTun is inside its reconnect-disconnect step (after observing was_connected).
        entered_rx.recv().unwrap();

        // User triggers Disconnect from tray: UI reserves gen synchronously, then runs disconnect.
        let disc_gen = service.reserve_vpn_op_gen();
        let svc_disc = Arc::clone(&service);
        let disc_worker = std::thread::spawn(move || svc_disc.disconnect_with_gen(disc_gen));

        // Unblock SetTun's terminate() so SetTun proceeds right into connect_with_gen(tun_gen).
        release_tx.send(()).unwrap();

        let tun_state = tun_worker.join().unwrap().unwrap();
        let disc_state = disc_worker.join().unwrap().unwrap();
        assert_eq!(tun_state.vpn.state, VpnState::Disconnected);
        assert_eq!(disc_state.vpn.state, VpnState::Disconnected);
        assert_eq!(service.controller().snapshot().state, VpnState::Disconnected);
        assert_eq!(
            spawns.load(Ordering::SeqCst),
            1,
            "mid-flight superseded SetTun must NOT launch a second sing-box process"
        );
        assert_eq!(
            registry.snapshot().proxy_enable,
            Some(0),
            "system proxy must remain cleanly restored"
        );
    }

    // Scenario 3 (R3-01-SEC-1): Disconnect arrives while an earlier connect_with_gen(G1) is
    // actively spawning inside `controller.connect()` (holding `vpn_lifecycle_lock`).
    // Disconnect(G2) reserves G2 synchronously and waits on `vpn_lifecycle_lock`; G1 MUST tear
    // down before releasing `vpn_lifecycle_lock`, so Disconnect(G2) NEVER returns before G1's
    // teardown and VPN can NEVER stay connected or leave system proxy enabled afterward.
    {
        struct SpawnHookLauncher {
            spawns: Arc<AtomicUsize>,
            on_spawn: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
        }
        impl ProcessLauncher for SpawnHookLauncher {
            fn spawn(&self, _: &Path, _: &Path) -> throne_core::Result<LaunchedProcess> {
                self.spawns.fetch_add(1, Ordering::SeqCst);
                if let Some(cb) = self.on_spawn.lock().unwrap().take() {
                    cb();
                }
                Ok(LaunchedProcess {
                    process: Box::new(MockProcess {
                        terminated: Arc::new(AtomicBool::new(false)),
                    }),
                    stdout: Some(Box::new(Cursor::new(b"INFO[0000] started\n".to_vec()))),
                    stderr: None,
                })
            }
        }

        let tmp = TempDir::new("r3-01-connect-mid-spawn-disconnect");
        write_dummy_sing_box(tmp.path());
        let spawns = Arc::new(AtomicUsize::new(0));
        let (spawn_entered_tx, spawn_entered_rx) = mpsc::channel::<()>();
        let (spawn_release_tx, spawn_release_rx) = mpsc::channel::<()>();
        let spawn_release_rx = Arc::new(Mutex::new(spawn_release_rx));
        let spawn_hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = spawn_entered_tx.send(());
            let _ = spawn_release_rx.lock().unwrap().recv();
        });
        let launcher = Arc::new(SpawnHookLauncher {
            spawns: Arc::clone(&spawns),
            on_spawn: Mutex::new(Some(spawn_hook)),
        });
        let registry = Arc::new(MemoryProxyRegistry::new(ProxyRegistrySnapshot {
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: None,
        }));
        let controller = Arc::new(VpnController::with_dependencies(
            launcher,
            SystemProxyManager::with_backend(registry.clone()),
            Arc::new(|| false),
            Duration::from_millis(30),
            Duration::from_millis(200),
        ));
        let service = Arc::new(AppService::new_isolated(
            tmp.path().to_path_buf(),
            controller,
            Some("Ethernet".to_string()),
        ));
        service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();

        let connect_gen = service.reserve_vpn_op_gen();
        let svc_conn = Arc::clone(&service);
        let conn_worker =
            std::thread::spawn(move || svc_conn.connect_with_gen(None, None, None, connect_gen));

        // Wait until connect_with_gen(G1) is inside controller.connect() -> launcher.spawn().
        spawn_entered_rx.recv().unwrap();

        // User triggers Disconnect(G2) while G1 is mid-spawn.
        let disc_gen = service.reserve_vpn_op_gen();
        let svc_disc = Arc::clone(&service);
        let disc_worker = std::thread::spawn(move || svc_disc.disconnect_with_gen(disc_gen));

        // Release G1's spawn; G1 must roll back under vpn_lifecycle_lock before G2 completes.
        spawn_release_tx.send(()).unwrap();

        let conn_state = conn_worker.join().unwrap().unwrap();
        let disc_state = disc_worker.join().unwrap().unwrap();
        assert_eq!(conn_state.vpn.state, VpnState::Disconnected);
        assert_eq!(disc_state.vpn.state, VpnState::Disconnected);
        assert_eq!(service.controller().snapshot().state, VpnState::Disconnected);
        assert_eq!(
            registry.snapshot().proxy_enable,
            Some(0),
            "system proxy must remain cleanly restored after mid-spawn supersede"
        );
    }
}

#[test]
fn r3_02_layer_dependency_matches_connect_for_external_nodes_path_and_endpoint_dedupe() {
    use throne_core::{DefaultRouteAction, LayerOutbound, RoutingLayer};

    // Scenario A: External `nodesPath` contains node A while local `out_dir/nodes.txt` does NOT
    // exist. An enabled routing layer references a group containing A. Calling
    // `import_nodes_text(B, true)` (which switches active source to local nodes.txt by clearing
    // `nodes_path`) must fail with LAYER_DEPENDENCY BEFORE writing nodes.txt or clearing nodes_path.
    {
        let tmp = TempDir::new("r3-02-external-nodes-path");
        let (service, _, _) = make_service(tmp.path(), false);

        let ext_dir = tmp.path().join("external");
        fs::create_dir_all(&ext_dir).unwrap();
        let ext_nodes = ext_dir.join("ext-nodes.txt");
        fs::write(&ext_nodes, format!("{SAMPLE_VLESS_URI}\n")).unwrap();

        service
            .save_partial_settings(
                serde_json::from_value(json!({ "nodesPath": ext_nodes.display().to_string() }))
                    .unwrap(),
            )
            .unwrap();
        assert!(!tmp.path().join("nodes.txt").exists());

        let state = service.full_state();
        assert_eq!(state.nodes.len(), 1);
        let sig_a = state.nodes[0].config_sig.clone();

        let (group, _) = service.create_group("ExtGroup", vec![sig_a]).unwrap();
        service
            .save_routing_layers(
                DefaultRouteAction::Proxy,
                vec![RoutingLayer {
                    id: "layer-ext".to_string(),
                    name: "External Group Layer".to_string(),
                    enabled: true,
                    priority: 10,
                    outbound: LayerOutbound::Group {
                        group_id: group.id.clone(),
                    },
                    proxy_domains: vec!["ext.example.com".to_string()],
                    ..RoutingLayer::default()
                }],
            )
            .unwrap();

        let err = service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap_err();
        assert_eq!(err.code, "LAYER_DEPENDENCY");
        assert!(err.message.contains("External Group Layer"));
        // Verify neither nodes.txt nor settings.nodes_path was mutated.
        assert!(!tmp.path().join("nodes.txt").exists());
        assert_eq!(
            service.settings_snapshot().nodes_path,
            Some(ext_nodes.display().to_string())
        );

        // Even replace=false clears settings.nodes_path and drops external node A -> must fail!
        let err_append = service.import_nodes_text(SAMPLE_HY2_URI, false).unwrap_err();
        assert_eq!(err_append.code, "LAYER_DEPENDENCY");
        assert!(!tmp.path().join("nodes.txt").exists());
        assert_eq!(
            service.settings_snapshot().nodes_path,
            Some(ext_nodes.display().to_string())
        );
    }

    // Scenario B: Same endpoint (protocol + host + port) with different credentials/signatures.
    // Both profiles on the same ingress `host:port` MUST be preserved (no endpoint deduplication)
    // and visible in `full_state().nodes`, while replacing with a config where `sig_a` disappears
    // must still fail with `LAYER_DEPENDENCY` before modifying `nodes.txt`.
    {
        let tmp = TempDir::new("r3-02-endpoint-dedupe");
        let (service, _, _) = make_service(tmp.path(), false);

        let proto = "vless";
        let uuid_a = format!("{}-{}-{}-{}-{}", "11111111", "1111", "4111", "8111", "111111111111");
        let uuid_b = format!("{}-{}-{}-{}-{}", "22222222", "2222", "4222", "8222", "222222222222");
        let uri_a = format!(
            "{proto}://{uuid_a}@198.51.100.42:443?encryption=none&security=tls&sni=edge.example.com#Node-A"
        );
        let uri_b = format!(
            "{proto}://{uuid_b}@198.51.100.42:443?encryption=none&security=tls&sni=edge.example.com#Node-B"
        );

        let (_, state) = service.import_nodes_text(&uri_a, true).unwrap();
        assert_eq!(state.nodes.len(), 1);
        let sig_a = state.nodes[0].config_sig.clone();

        let (group, _) = service
            .create_group("EndpointGroup", vec![sig_a.clone()])
            .unwrap();
        service
            .save_routing_layers(
                DefaultRouteAction::Proxy,
                vec![RoutingLayer {
                    id: "layer-ep".to_string(),
                    name: "Endpoint Group Layer".to_string(),
                    enabled: true,
                    priority: 10,
                    outbound: LayerOutbound::Group {
                        group_id: group.id.clone(),
                    },
                    proxy_domains: vec!["ep.example.com".to_string()],
                    ..RoutingLayer::default()
                }],
            )
            .unwrap();

        // Replacing with both B and A on the same host:port keeps both distinct config_sigs.
        let both_text = format!("{uri_b}\n{uri_a}\n");
        let (_, state_both) = service.import_nodes_text(&both_text, true).unwrap();
        assert_eq!(
            state_both.nodes.len(),
            2,
            "two distinct profiles sharing host:port must both be visible in full_state().nodes"
        );
        let sigs: Vec<&str> = state_both
            .nodes
            .iter()
            .map(|n| n.config_sig.as_str())
            .collect();
        assert!(sigs.contains(&sig_a.as_str()));
        assert_eq!(state_both.nodes[0].name, "Node-B");
        assert_eq!(state_both.nodes[1].name, "Node-A");

        let nodes_txt_before_reject = fs::read_to_string(tmp.path().join("nodes.txt")).unwrap();

        // Replacing with only B drops sig_a -> still rejected with LAYER_DEPENDENCY.
        let err = service.import_nodes_text(&uri_b, true).unwrap_err();
        assert_eq!(err.code, "LAYER_DEPENDENCY");
        assert!(err.message.contains("Endpoint Group Layer"));
        assert_eq!(
            fs::read_to_string(tmp.path().join("nodes.txt")).unwrap(),
            nodes_txt_before_reject
        );
    }
}

#[test]
fn v4_multi_relay_load_candidates_preserves_order_and_dedupes_only_config_sig() {
    let tmp = TempDir::new("v4-multi-relay-dedupe");
    let (service, _, _) = make_service(tmp.path(), false);

    let proto = "vless";
    let uuid_1 = format!("{}-{}-{}-{}-{}", "aaaa1111", "1111", "4111", "8111", "111111111111");
    let uuid_2 = format!("{}-{}-{}-{}-{}", "bbbb2222", "2222", "4222", "8222", "222222222222");
    let uuid_3 = format!("{}-{}-{}-{}-{}", "cccc3333", "3333", "4333", "8333", "333333333333");
    let raw = format!(
        "{proto}://{uuid_1}@198.51.100.55:443?encryption=none&security=tls&sni=edge.example.com#First-FI\n\
         {proto}://{uuid_2}@198.51.100.55:443?encryption=none&security=tls&sni=edge.example.com#Second-DE\n\
         {proto}://{uuid_1}@198.51.100.55:443?encryption=none&security=tls&sni=edge.example.com#First-FI-Duplicate\n\
         {proto}://{uuid_3}@198.51.100.55:443?encryption=none&security=tls&sni=edge.example.com#Third-NL\n"
    );
    fs::write(tmp.path().join("nodes.txt"), raw).unwrap();

    let state = service.full_state();
    assert_eq!(state.nodes.len(), 3);
    assert_eq!(state.nodes[0].name, "First-FI");
    assert_eq!(state.nodes[1].name, "Second-DE");
    assert_eq!(state.nodes[2].name, "Third-NL");
}

#[test]
fn v4_infer_region_from_flags_russian_english_names_and_active_node_sig() {
    use throne_cli::app_service::{infer_region_from_node_name, ProfileInput};

    // Regional indicator flag emojis
    assert_eq!(
        infer_region_from_node_name(
            "[EU LTE | ~19.8Mbps | 103ms] \u{1F1EB}\u{1F1EE} 0.1X - LTE #85 - Финляндия"
        ),
        "FI"
    );
    assert_eq!(infer_region_from_node_name("🇫🇮 Хельсинки #1"), "FI");
    assert_eq!(infer_region_from_node_name("🇩🇪 Edge 02"), "DE");
    assert_eq!(infer_region_from_node_name("🇳🇱 Node"), "NL");
    assert_eq!(infer_region_from_node_name("🇺🇸 West"), "US");
    assert_eq!(infer_region_from_node_name("🇬🇧 Core"), "GB");
    assert_eq!(infer_region_from_node_name("🇯🇵 Relay"), "JP");

    // Russian & English country names
    assert_eq!(infer_region_from_node_name("Финляндия 01"), "FI");
    assert_eq!(infer_region_from_node_name("Германия Премиум"), "DE");
    assert_eq!(infer_region_from_node_name("Нидерланды Быстрый"), "NL");
    assert_eq!(infer_region_from_node_name("Швеция 2"), "SE");
    assert_eq!(infer_region_from_node_name("США Восток"), "US");
    assert_eq!(infer_region_from_node_name("USA East"), "US");
    assert_eq!(infer_region_from_node_name("Великобритания"), "GB");
    assert_eq!(infer_region_from_node_name("Англия Лондон"), "GB");
    assert_eq!(infer_region_from_node_name("UK Fast"), "GB");
    assert_eq!(infer_region_from_node_name("Франция"), "FR");
    assert_eq!(infer_region_from_node_name("Польша"), "PL");
    assert_eq!(infer_region_from_node_name("Япония"), "JP");
    assert_eq!(infer_region_from_node_name("Сингапур"), "SG");
    assert_eq!(infer_region_from_node_name("Турция"), "TR");
    assert_eq!(infer_region_from_node_name("Эстония"), "EE");
    assert_eq!(infer_region_from_node_name("Латвия"), "LV");
    assert_eq!(infer_region_from_node_name("Литва"), "LT");
    assert_eq!(infer_region_from_node_name("Швейцария"), "CH");
    assert_eq!(infer_region_from_node_name("Австрия"), "AT");
    assert_eq!(infer_region_from_node_name("Чехия"), "CZ");
    assert_eq!(infer_region_from_node_name("Казахстан"), "KZ");
    assert_eq!(infer_region_from_node_name("Канада"), "CA");
    assert_eq!(infer_region_from_node_name("Норвегия"), "NO");
    assert_eq!(infer_region_from_node_name("Испания"), "ES");
    assert_eq!(infer_region_from_node_name("Италия"), "IT");
    assert_eq!(infer_region_from_node_name("Ирландия"), "IE");
    assert_eq!(infer_region_from_node_name("Румыния"), "RO");
    assert_eq!(infer_region_from_node_name("Болгария"), "BG");
    assert_eq!(infer_region_from_node_name("Венгрия"), "HU");
    assert_eq!(infer_region_from_node_name("Гонконг"), "HK");
    assert_eq!(infer_region_from_node_name("Hong Kong 3"), "HK");
    assert_eq!(infer_region_from_node_name("Беларусь"), "BY");
    assert_eq!(infer_region_from_node_name("ОАЭ"), "AE");
    assert_eq!(infer_region_from_node_name("Stockholm Fast"), "SE");
    assert_eq!(infer_region_from_node_name("Server [UK] 01"), "GB");
    assert_eq!(infer_region_from_node_name("Plain Unknown Server"), "");

    // Integration with AppService: UiNodeRow.region inferred when no benchmark cf_loc,
    // and activeNodeConfigSig populated on connect & cleared on disconnect.
    let tmp = TempDir::new("v4-region-and-active-sig");
    let (service, _, _) = make_service(tmp.path(), false);
    write_dummy_sing_box(tmp.path());

    let proto = "vless";
    let uuid_fi = format!("{}-{}-{}-{}-{}", "12121212", "1212", "4212", "8212", "121212121212");
    let uri_fi = format!(
        "{proto}://{uuid_fi}@198.51.100.81:443?encryption=none&security=tls&sni=fi.example.com#🇫🇮%20Финляндия%201"
    );
    let (_, imported_state) = service.import_nodes_text(&uri_fi, true).unwrap();
    assert_eq!(imported_state.nodes.len(), 1);
    assert_eq!(imported_state.nodes[0].region, "FI");
    let sig_fi = imported_state.nodes[0].config_sig.clone();

    let connected = service
        .connect(Some(ProfileInput::Name("singleNode".to_string())), Some(&sig_fi))
        .unwrap();
    assert_eq!(connected.vpn.state, VpnState::Connected);
    assert_eq!(
        connected.vpn.active_node_config_sig.as_deref(),
        Some(sig_fi.as_str())
    );

    let disconnected = service.disconnect().unwrap();
    assert_eq!(disconnected.vpn.state, VpnState::Disconnected);
    assert_eq!(disconnected.vpn.active_node_config_sig, None);
}

#[test]
fn v4_background_crop_settings_bounds_and_legacy_compat() {
    let tmp = TempDir::new("v4-bg-crop");
    // Write legacy app-settings.json without scalePct/posXPct/posYPct.
    fs::write(
        tmp.path().join("app-settings.json"),
        serde_json::to_string_pretty(&json!({
            "theme": "dark",
            "lang": "ru",
            "appearance": {
                "themePreset": "obsidian",
                "accentColor": "blue",
                "background": {
                    "kind": "gradient",
                    "presetId": "aurora",
                    "blurPx": 10,
                    "overlayOpacity": 40,
                    "surfaceOpacity": 80
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let (service, _, _) = make_service(tmp.path(), false);
    let initial = service.full_state();
    assert_eq!(initial.settings.appearance.background.scale_pct, 100);
    assert_eq!(initial.settings.appearance.background.pos_x_pct, 50);
    assert_eq!(initial.settings.appearance.background.pos_y_pct, 50);

    // Valid boundaries via setAppearance IPC
    let ok_out = service.execute_command(
        parse_ipc_envelope(
            r#"{"id":"bg1","cmd":"setAppearance","payload":{"appearance":{"background":{"scalePct":250,"posXPct":0,"posYPct":100}}}}"#,
        )
        .unwrap(),
    );
    assert!(ok_out.reply.ok, "setAppearance valid bounds failed: {:?}", ok_out.reply.error);
    let bg_json = &ok_out.reply.payload.as_ref().unwrap()["settings"]["appearance"]["background"];
    assert_eq!(bg_json["scalePct"], 250);
    assert_eq!(bg_json["posXPct"], 0);
    assert_eq!(bg_json["posYPct"], 100);

    // Invalid bounds rejected
    for bad in [
        r#"{"id":"b1","cmd":"setAppearance","payload":{"background":{"scalePct":99}}}"#,
        r#"{"id":"b2","cmd":"setAppearance","payload":{"background":{"scalePct":251}}}"#,
        r#"{"id":"b3","cmd":"setAppearance","payload":{"background":{"posXPct":101}}}"#,
        r#"{"id":"b4","cmd":"setAppearance","payload":{"background":{"posYPct":101}}}"#,
    ] {
        let out = service.execute_command(parse_ipc_envelope(bad).unwrap());
        assert!(!out.reply.ok, "expected failure for {bad}");
        assert_eq!(out.reply.code.as_deref(), Some("INVALID_ARGUMENT"));
    }

    // Previously persisted valid values remain untouched after rejected updates.
    let reloaded = throne_core::load_app_settings(tmp.path()).unwrap();
    assert_eq!(reloaded.appearance.background.scale_pct, 250);
    assert_eq!(reloaded.appearance.background.pos_x_pct, 0);
    assert_eq!(reloaded.appearance.background.pos_y_pct, 100);

    // Clearing custom background resets framing to defaults.
    let cleared = service.clear_background_image().unwrap();
    assert_eq!(cleared.settings.appearance.background.scale_pct, 100);
    assert_eq!(cleared.settings.appearance.background.pos_x_pct, 50);
    assert_eq!(cleared.settings.appearance.background.pos_y_pct, 50);
}

#[test]
fn v4_delete_node_ipc_success_and_layer_dependency() {
    use throne_cli::app_service::ProfileInput;
    use throne_core::{DefaultRouteAction, LayerOutbound, LiveProfile, RoutingLayer};

    let tmp = TempDir::new("v4-delete-node");
    let (service, _, _) = make_service(tmp.path(), false);

    let (_, st) = service
        .import_nodes_text(&format!("{SAMPLE_VLESS_URI}\n{SAMPLE_HY2_URI}\n"), true)
        .unwrap();
    assert_eq!(st.nodes.len(), 2);
    let sig_a = st.nodes[0].config_sig.clone();
    let sig_b = st.nodes[1].config_sig.clone();

    // Put sig_a in a group, select sig_a as active SingleNode profile, and reference sig_a from an enabled SingleNode layer.
    let (grp_only_a, _) = service.create_group("SoloA", vec![sig_a.clone()]).unwrap();
    let (grp_both, _) = service
        .create_group("BothAB", vec![sig_a.clone(), sig_b.clone()])
        .unwrap();
    service
        .switch_profile(ProfileInput::Name("singleNode".to_string()), Some(&sig_a))
        .unwrap();
    assert_eq!(
        service.settings_snapshot().selected_profile,
        LiveProfile::SingleNode {
            config_sig: sig_a.clone()
        }
    );

    service
        .save_routing_layers(
            DefaultRouteAction::Proxy,
            vec![RoutingLayer {
                id: "layer-single".to_string(),
                name: "Pinned Single Layer".to_string(),
                enabled: true,
                priority: 10,
                outbound: LayerOutbound::SingleNode {
                    config_sig: sig_a.clone(),
                },
                proxy_domains: vec!["pinned.example.com".to_string()],
                ..RoutingLayer::default()
            }],
        )
        .unwrap();

    // 1. Blocked by enabled SingleNode layer -> LAYER_DEPENDENCY, nothing mutated.
    let del_env = parse_ipc_envelope(&format!(
        r#"{{"id":"dn1","cmd":"deleteNode","payload":{{"configSig":"{sig_a}"}}}}"#
    ))
    .unwrap();
    let err_single = service.execute_command(del_env);
    assert!(!err_single.reply.ok);
    assert_eq!(err_single.reply.code.as_deref(), Some("LAYER_DEPENDENCY"));
    assert!(err_single
        .reply
        .error
        .as_deref()
        .unwrap()
        .contains("Pinned Single Layer"));
    assert_eq!(service.full_state().nodes.len(), 2);

    // 2. Switch layer to Group SoloA -> still blocked with LAYER_DEPENDENCY because SoloA would have 0 live nodes.
    service
        .save_routing_layers(
            DefaultRouteAction::Proxy,
            vec![RoutingLayer {
                id: "layer-solo-grp".to_string(),
                name: "Solo Group Layer".to_string(),
                enabled: true,
                priority: 10,
                outbound: LayerOutbound::Group {
                    group_id: grp_only_a.id.clone(),
                },
                proxy_domains: vec!["solo.example.com".to_string()],
                ..RoutingLayer::default()
            }],
        )
        .unwrap();
    let err_grp = service.delete_node(&sig_a).unwrap_err();
    assert_eq!(err_grp.code, "LAYER_DEPENDENCY");
    assert!(err_grp.message.contains("Solo Group Layer"));

    // 3. Switch layer to Group BothAB (sig_b survives!) -> deletion succeeds!
    service
        .save_routing_layers(
            DefaultRouteAction::Proxy,
            vec![RoutingLayer {
                id: "layer-both-grp".to_string(),
                name: "Both Group Layer".to_string(),
                enabled: true,
                priority: 10,
                outbound: LayerOutbound::Group {
                    group_id: grp_both.id.clone(),
                },
                proxy_domains: vec!["both.example.com".to_string()],
                ..RoutingLayer::default()
            }],
        )
        .unwrap();

    let ok_out = service.execute_command(
        parse_ipc_envelope(&format!(
            r#"{{"id":"dn2","cmd":"deleteNode","payload":{{"configSig":"{sig_a}"}}}}"#
        ))
        .unwrap(),
    );
    assert!(ok_out.reply.ok, "deleteNode failed: {:?}", ok_out.reply.error);
    assert!(ok_out.effects.broadcast_state);
    assert!(ok_out.effects.refresh_tray);

    let after = service.full_state();
    assert_eq!(after.nodes.len(), 1);
    assert_eq!(after.nodes[0].config_sig, sig_b);
    assert_eq!(after.settings.selected_profile, LiveProfile::AutoSelector);
    for g in &after.groups {
        assert!(!g.node_sigs.contains(&sig_a));
    }
    let sources = throne_core::load_node_sources(tmp.path()).unwrap();
    assert!(!sources.contains_key(&sig_a));
    assert!(sources.contains_key(&sig_b));

    // Deleting unknown sig -> NOT_FOUND
    let nf = service.delete_node(&sig_a).unwrap_err();
    assert_eq!(nf.code, "NOT_FOUND");
}

#[test]
fn v4_save_routing_layers_global_bypass_lan_and_direct_dns() {
    use throne_core::{build_live_sing_box_config, LiveConfigOptions, LiveProfile, RoutingOverrides};

    let tmp = TempDir::new("v4-global-routing");
    let (service, _, _) = make_service(tmp.path(), false);
    service.import_nodes_text(SAMPLE_VLESS_URI, true).unwrap();

    // 1. Update global bypassLan=false and directDns="8.8.8.8" via saveRoutingLayers IPC.
    let out = service.execute_command(
        parse_ipc_envelope(
            r#"{"id":"gr1","cmd":"saveRoutingLayers","payload":{"defaultAction":"proxy","bypassLan":false,"directDns":"8.8.8.8","layers":[{"id":"gaming-valve-sdr","name":"Gaming · Valve SDR","enabled":true,"priority":10,"outbound":{"kind":"default"},"valveSdrEnabled":false,"bypassLan":true,"directProcessNames":["deadlock.exe"]}]}}"#,
        )
        .unwrap(),
    );
    assert!(out.reply.ok, "saveRoutingLayers failed: {:?}", out.reply.error);

    let state = service.full_state();
    assert!(!state.routing.bypass_lan);
    assert!(!state.routing.bypass_lan_and_valve_in_global);
    assert_eq!(state.routing.direct_dns, "8.8.8.8");
    assert_eq!(state.routing.direct_dns_server, "8.8.8.8");
    assert_eq!(state.routing.direct_dns_sing_box["server"], "8.8.8.8");

    // Reloaded from disk matches and live sing-box config reflects both globals.
    let reloaded = throne_core::load_routing_config(
        Some(&tmp.path().join("routing.config.json")),
        &RoutingOverrides::default(),
    )
    .unwrap()
    .config;
    assert!(!reloaded.bypass_lan);
    assert_eq!(reloaded.direct_dns_server, "8.8.8.8");

    let cands = throne_core::parse_proxy_uri_list(
        SAMPLE_VLESS_URI,
        throne_core::ParseOptions {
            dedupe_by_endpoint: false,
            ..Default::default()
        },
    )
    .candidates;
    let live_off = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            routing: reloaded.clone(),
            ..Default::default()
        },
        &cands,
        None,
    )
    .unwrap();
    assert_eq!(live_off.config["dns"]["servers"][0]["server"], "8.8.8.8");
    let rules_off = live_off.config["route"]["rules"].as_array().unwrap();
    assert!(
        !rules_off.iter().any(|r| r["ip_is_private"] == json!(true)),
        "global bypassLan=false must suppress ip_is_private direct rule"
    );

    // 2. Invalid directDns (bare domain or loopback IP) rejected without mutating routing.config.json.
    let before_invalid = fs::read_to_string(tmp.path().join("routing.config.json")).unwrap();
    let bad_domain = service.execute_command(
        parse_ipc_envelope(
            r#"{"id":"gr2","cmd":"saveRoutingLayers","payload":{"defaultAction":"proxy","bypassLan":true,"directDns":"dns.google","layers":[]}}"#,
        )
        .unwrap(),
    );
    assert!(!bad_domain.reply.ok);
    assert_eq!(bad_domain.reply.code.as_deref(), Some("INVALID_ARGUMENT"));

    let bad_loopback = service.execute_command(
        parse_ipc_envelope(
            r#"{"id":"gr3","cmd":"saveRoutingLayers","payload":{"defaultAction":"proxy","bypassLan":true,"directDns":"127.0.0.1","layers":[]}}"#,
        )
        .unwrap(),
    );
    assert!(!bad_loopback.reply.ok);
    assert_eq!(bad_loopback.reply.code.as_deref(), Some("SSRF_BLOCKED"));
    assert_eq!(
        fs::read_to_string(tmp.path().join("routing.config.json")).unwrap(),
        before_invalid
    );

    // 3. Re-enabling global bypassLan=true (even with layer bypassLan=false) and clearing directDns="" resets to 1.1.1.1.
    let out_on = service.execute_command(
        parse_ipc_envelope(
            r#"{"id":"gr4","cmd":"saveRoutingLayers","payload":{"defaultAction":"proxy","bypassLan":true,"directDns":"","layers":[{"id":"custom","name":"Custom","enabled":true,"priority":10,"outbound":{"kind":"default"},"valveSdrEnabled":false,"bypassLan":false}]}}"#,
        )
        .unwrap(),
    );
    assert!(out_on.reply.ok, "saveRoutingLayers re-enable failed: {:?}", out_on.reply.error);
    let state_on = service.full_state();
    assert!(state_on.routing.bypass_lan);
    assert_eq!(state_on.routing.direct_dns_server, "1.1.1.1");

    let live_on = build_live_sing_box_config(
        &LiveConfigOptions {
            profile: LiveProfile::Gaming,
            routing: state_on.routing,
            ..Default::default()
        },
        &cands,
        None,
    )
    .unwrap();
    assert_eq!(live_on.config["dns"]["servers"][0]["server"], "1.1.1.1");
    let rules_on = live_on.config["route"]["rules"].as_array().unwrap();
    assert!(
        rules_on
            .iter()
            .any(|r| r["ip_is_private"] == json!(true) && r["outbound"] == "direct"),
        "global bypassLan=true must emit ip_is_private direct rule even when individual layers have bypassLan=false"
    );
}

#[test]
fn v4_delete_node_guards_active_vpn_external_nodes_path_and_rolls_back_on_write_error() {
    use throne_cli::app_service::PartialAppSettings;

    // 1. DeleteNode runs in background so UI thread never blocks on vpn_lifecycle_lock.
    let env = parse_ipc_envelope(r#"{"id":"dn-bg","cmd":"deleteNode","payload":{"configSig":"abc"}}"#).unwrap();
    assert!(env.command.runs_in_background());

    // 2. Active connected node cannot be deleted (NODE_ACTIVE) until disconnected.
    let tmp = TempDir::new("v4-delete-node-sec");
    let (service, _, _) = make_service(tmp.path(), false);
    write_dummy_sing_box(tmp.path());
    let (_, st) = service
        .import_nodes_text(&format!("{SAMPLE_VLESS_URI}\n{SAMPLE_HY2_URI}\n"), true)
        .unwrap();
    let sig_a = st.nodes[0].config_sig.clone();
    let sig_b = st.nodes[1].config_sig.clone();

    service.connect(None, Some(&sig_a)).unwrap();

    let before_nodes = fs::read_to_string(tmp.path().join("nodes.txt")).unwrap();
    let active_err = service.delete_node(&sig_a).unwrap_err();
    assert_eq!(active_err.code, "NODE_ACTIVE");
    assert_eq!(
        fs::read_to_string(tmp.path().join("nodes.txt")).unwrap(),
        before_nodes
    );

    // Deleting an unrelated inactive node succeeds while sig_a stays connected.
    let after_b = service.delete_node(&sig_b).unwrap();
    assert_eq!(after_b.nodes.len(), 1);
    assert_eq!(after_b.nodes[0].config_sig, sig_a);

    // After disconnect, connect with automatic Gaming profile -> ANY pool node is protected.
    service.disconnect().unwrap();
    service
        .connect(Some(throne_cli::app_service::ProfileInput::Name("gaming".to_string())), None)
        .unwrap();
    let auto_err = service.delete_node(&sig_a).unwrap_err();
    assert_eq!(auto_err.code, "NODE_ACTIVE");

    // After disconnect, deleting sig_a is allowed.
    service.disconnect().unwrap();
    let after_a = service.delete_node(&sig_a).unwrap();
    assert!(after_a.nodes.is_empty());

    // 3. External nodesPath (even if missing/inaccessible on disk) blocks delete_node with EXTERNAL_NODES_SOURCE.
    let tmp_ext = TempDir::new("v4-delete-node-ext");
    let (svc_ext, _, _) = make_service(tmp_ext.path(), false);
    let (_, st_ext) = svc_ext
        .import_nodes_text(&format!("{SAMPLE_VLESS_URI}\n"), true)
        .unwrap();
    let ext_sig = st_ext.nodes[0].config_sig.clone();
    let missing_external = tmp_ext.path().join("does-not-exist-external-nodes.txt");
    svc_ext
        .save_partial_settings(PartialAppSettings {
            nodes_path: Some(Some(missing_external.to_string_lossy().to_string())),
            ..Default::default()
        })
        .unwrap();
    let before_ext_local = fs::read_to_string(tmp_ext.path().join("nodes.txt")).unwrap();
    let ext_err = svc_ext.delete_node(&ext_sig).unwrap_err();
    assert_eq!(ext_err.code, "EXTERNAL_NODES_SOURCE");
    assert_eq!(
        fs::read_to_string(tmp_ext.path().join("nodes.txt")).unwrap(),
        before_ext_local,
        "local nodes.txt must remain untouched when external nodesPath rejects delete_node"
    );

    // 4. Transactional rollback & snapshot guard:
    // 4a. Unreadable node-sources.json (directory) fails at pre-mutation snapshot without touching nodes.txt.
    let tmp_rb = TempDir::new("v4-delete-node-rb");
    let (svc_rb, _, _) = make_service(tmp_rb.path(), false);
    let (_, st_rb) = svc_rb
        .import_nodes_text(&format!("{SAMPLE_VLESS_URI}\n{SAMPLE_HY2_URI}\n"), true)
        .unwrap();
    let rb_sig = st_rb.nodes[0].config_sig.clone();
    let orig_nodes_txt = fs::read_to_string(tmp_rb.path().join("nodes.txt")).unwrap();
    let sources_path = tmp_rb.path().join("node-sources.json");
    let _ = fs::remove_file(&sources_path);
    fs::create_dir(&sources_path).unwrap();

    let snap_err = svc_rb.delete_node(&rb_sig).unwrap_err();
    assert_eq!(snap_err.code, "IO_ERROR");
    assert_eq!(
        fs::read_to_string(tmp_rb.path().join("nodes.txt")).unwrap(),
        orig_nodes_txt,
        "nodes.txt must remain untouched when pre-delete node-sources.json snapshot fails"
    );

    // 4b. Failure during app-settings.json persistence rolls back BOTH nodes.txt and node-sources.json.
    fs::remove_dir(&sources_path).unwrap();
    let orig_sources_json = r#"{"version":1,"nodes":{}}"#;
    fs::write(&sources_path, orig_sources_json).unwrap();
    let settings_path = tmp_rb.path().join("app-settings.json");
    let _ = fs::remove_file(&settings_path);
    fs::create_dir(&settings_path).unwrap();

    let rb_err = svc_rb.delete_node(&rb_sig);
    assert!(rb_err.is_err(), "expected failure when app-settings.json is a directory");
    assert_eq!(
        fs::read_to_string(tmp_rb.path().join("nodes.txt")).unwrap(),
        orig_nodes_txt,
        "nodes.txt must be rolled back byte-for-byte when app-settings.json persistence fails"
    );
    assert_eq!(
        fs::read_to_string(&sources_path).unwrap(),
        orig_sources_json,
        "node-sources.json must be rolled back byte-for-byte when app-settings.json persistence fails"
    );

    // 5. Legacy saveRouting omitting bypassLan preserves prior bypassLan=false across reload.
    let tmp_lr = TempDir::new("v4-legacy-save-routing-bypass-lan");
    let (svc_lr, _, _) = make_service(tmp_lr.path(), false);
    let off_out = svc_lr.execute_command(
        parse_ipc_envelope(
            r#"{"id":"lr1","cmd":"saveRoutingLayers","payload":{"defaultAction":"proxy","bypassLan":false,"layers":[{"id":"custom","name":"Custom","enabled":true,"priority":10,"outbound":{"kind":"default"},"valveSdrEnabled":false,"bypassLan":false}]}}"#,
        )
        .unwrap(),
    );
    assert!(off_out.reply.ok);
    assert!(!svc_lr.full_state().routing.bypass_lan);

    let legacy_dns = svc_lr.execute_command(
        parse_ipc_envelope(
            r#"{"id":"lr2","cmd":"saveRouting","payload":{"config":{"directDns":"8.8.8.8"}}}"#,
        )
        .unwrap(),
    );
    assert!(legacy_dns.reply.ok, "legacy saveRouting failed: {:?}", legacy_dns.reply.error);
    let reloaded = svc_lr.full_state().routing;
    assert!(
        !reloaded.bypass_lan,
        "legacy saveRouting without bypassLan must preserve bypassLan=false"
    );
    assert_eq!(reloaded.direct_dns_server, "8.8.8.8");
}

#[test]
fn v4_candidates_cache_invalidates_on_same_len_same_mtime_edit_and_nodes_path_switch() {
    let tmp = TempDir::new("v4-cache-content-fingerprint");
    let (service, _, _) = make_service(tmp.path(), false);

    let proto = "vless";
    let mut lines = Vec::with_capacity(450);
    for i in 0..450u32 {
        let uuid = format!(
            "{:08x}-1111-4111-8111-{:012x}",
            0x2000_0000 + i,
            0x1000_0000_0000 + i as u64
        );
        lines.push(format!(
            "{proto}://{uuid}@198.51.100.{}:443?encryption=none&security=tls&sni=relay.example.com#🇫🇮%20LTE%20#{i}%20Финляндия",
            (i % 24) + 1
        ));
    }
    let bulk = format!("{}\n", lines.join("\n"));
    let (_, imported) = service.import_nodes_text(&bulk, true).unwrap();
    assert_eq!(imported.nodes.len(), 450);
    assert_eq!(imported.nodes[0].region, "FI");

    // Repeated full_state() reads hit the SHA-256 content cache cleanly.
    for _ in 0..3 {
        let snap = service.full_state();
        assert_eq!(snap.nodes.len(), 450);
    }

    // Deleting a node reflects 449 nodes immediately.
    let target_sig = imported.nodes[0].config_sig.clone();
    let after_del = service.delete_node(&target_sig).unwrap();
    assert_eq!(after_del.nodes.len(), 449);
    assert!(!after_del.nodes.iter().any(|n| n.config_sig == target_sig));

    // External same-length edit with restored mtime MUST still invalidate the content-hashed cache.
    let nodes_path = tmp.path().join("nodes.txt");
    let orig_mtime = fs::metadata(&nodes_path).unwrap().modified().unwrap();
    let orig_text = fs::read_to_string(&nodes_path).unwrap();
    assert!(orig_text.contains("20000001-1111-4111-8111-"));
    let replaced_text = orig_text.replacen(
        "20000001-1111-4111-8111-",
        "99999991-1111-4111-8111-",
        1,
    );
    assert_eq!(orig_text.len(), replaced_text.len());
    fs::write(&nodes_path, &replaced_text).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&nodes_path)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();
    assert_eq!(fs::metadata(&nodes_path).unwrap().len(), orig_text.len() as u64);
    assert_eq!(fs::metadata(&nodes_path).unwrap().modified().unwrap(), orig_mtime);

    let old_sig = after_del.nodes[0].config_sig.clone();
    let after_external = service.full_state();
    assert_eq!(after_external.nodes.len(), 449);
    assert!(
        !after_external.nodes.iter().any(|n| n.config_sig == old_sig),
        "external same-len same-mtime replacement must invalidate candidate cache"
    );

    // Switching nodesPath via saveSettings must reflect the new file immediately.
    let alt_path = tmp.path().join("alt-nodes.txt");
    let alt_uuid = format!("{:08x}-2222-4222-8222-{:012x}", 0xaaaa_aaaa_u32, 0x2222_2222_2222_u64);
    let alt_uri = format!(
        "{proto}://{alt_uuid}@198.51.100.77:443?encryption=none&security=tls&sni=alt.example.com#🇩🇪%20Frankfurt%20Alt\n"
    );
    fs::write(&alt_path, &alt_uri).unwrap();
    let sw = service.execute_command(
        parse_ipc_envelope(&serde_json::json!({
            "id": "sw-nodes-path",
            "cmd": "saveSettings",
            "payload": { "nodesPath": alt_path.to_string_lossy() }
        }).to_string())
        .unwrap(),
    );
    assert!(sw.reply.ok, "saveSettings nodesPath failed: {:?}", sw.reply.error);
    let after_switch = service.full_state();
    assert_eq!(after_switch.nodes.len(), 1);
    assert_eq!(after_switch.nodes[0].region, "DE");
}

#[test]
fn process_picker_aggregation_validation_and_ipc_contract() {
    use throne_cli::app_service::{
        aggregate_running_processes, extract_valid_process_exe_name,
        interpret_open_file_dialog_result_with_label, IpcCommand, RunningProcessEntry,
    };

    // 1. Basename extraction & strict .exe validation (strips full paths, rejects commas/specials)
    assert_eq!(
        extract_valid_process_exe_name(r"C:\Program Files\Steam\steamapps\deadlock.exe", false)
            .unwrap(),
        "deadlock.exe"
    );
    assert_eq!(
        extract_valid_process_exe_name(
            r"C:\Apps\YandexMusic\Яндекс Музыка.exe",
            true
        )
        .unwrap(),
        "Яндекс Музыка.exe"
    );
    assert_eq!(
        extract_valid_process_exe_name("/opt/games/CS2.EXE", false).unwrap(),
        "CS2.EXE"
    );
    assert!(extract_valid_process_exe_name("System", false).is_err());
    assert!(extract_valid_process_exe_name(".exe", false).is_err());
    assert!(extract_valid_process_exe_name("readme.txt", false).is_err());
    assert!(extract_valid_process_exe_name("bad\nname.exe", false).is_err());
    assert!(extract_valid_process_exe_name("bad*name.exe", false).is_err());
    assert!(extract_valid_process_exe_name("example.org,game.exe", false).is_err());

    // 2. Dialog error prefix supports EN and RU without mixed-language output or background wording
    let dlg_err = interpret_open_file_dialog_result_with_label(
        0,
        0x3003,
        &[0u16; 16],
        "Executable file dialog failed",
    )
    .unwrap_err();
    assert_eq!(dlg_err.code, "IO_ERROR");
    assert!(dlg_err.message.contains("Executable file dialog failed"));
    assert!(!dlg_err.message.contains("Background image"));

    let dlg_err_ru = interpret_open_file_dialog_result_with_label(
        0,
        0x3003,
        &[0u16; 16],
        "Не удалось открыть диалог выбора приложения",
    )
    .unwrap_err();
    assert_eq!(dlg_err_ru.code, "IO_ERROR");
    assert!(dlg_err_ru
        .message
        .starts_with("Не удалось открыть диалог выбора приложения ("));
    assert!(!dlg_err_ru.message.contains("failed"));

    // 3. Deduplication, filtering (including commas), and visible-window-first deterministic ordering
    let aggregated = aggregate_running_processes(&[
        ("System".to_string(), false),
        ("example.org,game.exe".to_string(), true),
        ("svchost.exe".to_string(), false),
        ("svchost.exe".to_string(), false),
        ("steamwebhelper.exe".to_string(), false),
        ("Discord.exe".to_string(), false),
        ("discord.exe".to_string(), true),
        ("Яндекс Музыка.exe".to_string(), true),
        ("cs2.exe".to_string(), true),
    ]);
    assert_eq!(
        aggregated,
        vec![
            RunningProcessEntry {
                name: "cs2.exe".to_string(),
                has_window: true,
                instance_count: 1,
                has_icon: false,
            },
            RunningProcessEntry {
                name: "Discord.exe".to_string(),
                has_window: true,
                instance_count: 2,
                has_icon: false,
            },
            RunningProcessEntry {
                name: "Яндекс Музыка.exe".to_string(),
                has_window: true,
                instance_count: 1,
                has_icon: false,
            },
            RunningProcessEntry {
                name: "steamwebhelper.exe".to_string(),
                has_window: false,
                instance_count: 1,
                has_icon: false,
            },
            RunningProcessEntry {
                name: "svchost.exe".to_string(),
                has_window: false,
                instance_count: 2,
                has_icon: false,
            },
        ]
    );

    // 3b. Pure-Rust RGBA PNG encoder (single-block & multi-block zlib), black legacy silhouette,
    //     and eviction-safe process icon cache
    let rgba = vec![0x55u8; 32 * 32 * 4];
    let png = throne_cli::app_service::encode_rgba_png(32, 32, &rgba).expect("valid 32x32 PNG");
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(&png[12..16], b"IHDR");
    assert_eq!(u32::from_be_bytes([png[16], png[17], png[18], png[19]]), 32);
    assert_eq!(u32::from_be_bytes([png[20], png[21], png[22], png[23]]), 32);
    assert!(png.ends_with(b"IEND\xae\x42\x60\x82"));
    assert!(throne_cli::app_service::encode_rgba_png(0, 32, &[]).is_none());

    // Multi-block zlib (>65535 raw bytes: 128x128x4 + 128 = 65664) — decode IDAT & verify exact pixels + Adler-32
    let mut big_rgba = vec![0u8; 128 * 128 * 4];
    for (i, b) in big_rgba.iter_mut().enumerate() {
        *b = ((i * 31 + 17) & 0xFF) as u8;
    }
    let big_png = throne_cli::app_service::encode_rgba_png(128, 128, &big_rgba)
        .expect("valid 128x128 multi-block PNG");
    assert!(big_png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(big_png.ends_with(b"IEND\xae\x42\x60\x82"));
    // Parse IDAT chunk (starts after 8-byte sig + 25-byte IHDR chunk = offset 33)
    let idat_len = u32::from_be_bytes(big_png[33..37].try_into().unwrap()) as usize;
    assert_eq!(&big_png[37..41], b"IDAT");
    let zlib = &big_png[41..41 + idat_len];
    assert_eq!(&zlib[0..2], &[0x78, 0x01]);
    let mut pos = 2usize;
    let mut decoded_raw = Vec::new();
    let mut block_count = 0usize;
    loop {
        let bfinal = zlib[pos];
        assert!(bfinal == 0x00 || bfinal == 0x01);
        let blen = u16::from_le_bytes([zlib[pos + 1], zlib[pos + 2]]) as usize;
        let bnlen = u16::from_le_bytes([zlib[pos + 3], zlib[pos + 4]]) as usize;
        assert_eq!(blen ^ bnlen, 0xFFFF);
        pos += 5;
        decoded_raw.extend_from_slice(&zlib[pos..pos + blen]);
        pos += blen;
        block_count += 1;
        if bfinal == 0x01 {
            break;
        }
    }
    assert_eq!(block_count, 2, "128x128 RGBA must span two stored DEFLATE blocks");
    let stored_adler = u32::from_be_bytes(zlib[pos..pos + 4].try_into().unwrap());
    assert_eq!(pos + 4, zlib.len());
    let (mut s1, mut s2) = (1u32, 0u32);
    for &b in &decoded_raw {
        s1 = (s1 + b as u32) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    assert_eq!((s2 << 16) | s1, stored_adler);
    // Verify scanlines match original pixels byte-for-byte
    assert_eq!(decoded_raw.len(), 128 * (1 + 128 * 4));
    for y in 0..128usize {
        let row = &decoded_raw[y * (1 + 128 * 4)..(y + 1) * (1 + 128 * 4)];
        assert_eq!(row[0], 0);
        assert_eq!(&row[1..], &big_rgba[y * 128 * 4..(y + 1) * 128 * 4]);
    }

    // Legacy pure-black silhouette (all-zero BGRA + opaque black pixel in DI_MASK)
    let black_bgra = vec![0u8; 2 * 4];
    let mask_dib = vec![0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x00]; // px0 opaque, px1 transparent
    let converted = throne_cli::app_service::convert_icon_dib_to_rgba(&black_bgra, Some(&mask_dib))
        .expect("black silhouette must survive mask conversion");
    assert_eq!(converted, vec![0, 0, 0, 255, 0, 0, 0, 0]);
    // Fully transparent mask -> None
    let empty_mask = vec![0xFFu8; 2 * 4];
    assert!(throne_cli::app_service::convert_icon_dib_to_rgba(&black_bgra, Some(&empty_mask)).is_none());

    // 4. Both IPC commands parse cleanly and run in background (off UI thread)
    let env_list = parse_ipc_envelope(r#"{"id":"p1","cmd":"listRunningProcesses"}"#).unwrap();
    assert!(matches!(env_list.command, IpcCommand::ListRunningProcesses));
    assert!(env_list.command.runs_in_background());

    let env_pick = parse_ipc_envelope(r#"{"id":"p2","cmd":"pickProcessExecutable"}"#).unwrap();
    assert!(matches!(env_pick.command, IpcCommand::PickProcessExecutable));
    assert!(env_pick.command.runs_in_background());

    // 5. Hermetic AppService execution with overrides (never touches live host OS dialogs)
    let tmp = TempDir::new("process-picker-ipc");
    let (service, _, _) = make_service(tmp.path(), false);
    // Default isolated behavior: empty list & cancelled dialog
    let empty_res = service.execute_command(env_list);
    assert!(empty_res.reply.ok);
    assert_eq!(empty_res.reply.payload.unwrap()["processes"], serde_json::json!([]));
    assert!(!empty_res.effects.broadcast_state);

    let cancel_res = service.execute_command(env_pick);
    assert!(cancel_res.reply.ok);
    let cancel_payload = cancel_res.reply.payload.unwrap();
    assert_eq!(cancel_payload["cancelled"], serde_json::json!(true));
    assert!(cancel_payload["name"].is_null());

    // Populated overrides — verify serialized IPC contains NO windowTitle field
    service.set_running_processes_override(Some(aggregated.clone()));
    let list_res = service.execute_command(
        parse_ipc_envelope(r#"{"id":"p3","cmd":"listRunningProcesses"}"#).unwrap(),
    );
    assert!(list_res.reply.ok);
    let list_payload = list_res.reply.payload.unwrap();
    let serialized = serde_json::to_string(&list_payload).unwrap();
    assert!(!serialized.contains("windowTitle"));
    assert_eq!(list_payload["processes"].as_array().unwrap().len(), 5);
    assert_eq!(list_payload["processes"][0]["name"], "cs2.exe");
    assert_eq!(list_payload["processes"][0]["hasWindow"], true);
    assert_eq!(list_payload["processes"][0]["instanceCount"], 1);

    // Picked full path returns ONLY the sanitized basename (no local directory leak!) + hasIcon
    // Also verify pinned snapshot keys are preserved across 512-entry cache saturation via setter
    let pinned: std::collections::HashSet<String> =
        ["cs2.exe", "discord.exe"].into_iter().map(String::from).collect();
    service.set_pinned_process_icon_keys(pinned);
    service.set_process_icon_cache_entry("cs2.exe", Some(png.clone()));
    service.set_process_icon_cache_entry("discord.exe", Some(png.clone()));
    for i in 0..520u32 {
        service.set_process_icon_cache_entry(&format!("filler_{i}.exe"), Some(png.clone()));
    }
    service.set_process_icon_cache_entry("deadlock.exe", Some(png.clone()));
    assert_eq!(service.get_process_icon_png("cs2.exe"), Some(png.clone()));
    assert_eq!(service.get_process_icon_png("discord.exe"), Some(png.clone()));
    assert_eq!(service.get_process_icon_png("DEADLOCK.EXE"), Some(png.clone()));
    // Failed icon extraction in pickProcessExecutable must NEVER clobber an already-cached PNG
    assert!(service.cache_picked_process_icon("deadlock.exe", None));
    assert_eq!(service.get_process_icon_png("deadlock.exe"), Some(png.clone()));

    // Deterministic interleaving test: Refresh A captures cached icon X in Phase 1,
    // Refresh B rotates pinned_keys and saturates cache (evicting X),
    // Refresh A calls publish_snapshot -> X is atomically restored and matches has_icon == true!
    let mut shared_cache = throne_cli::app_service::ProcessIconCache::default();
    shared_cache.insert_preserving("app_x.exe".to_string(), Some(png.clone()), None, false);
    // Refresh A Phase 1 captures app_x.exe locally
    let a_hit = shared_cache.entries.get("app_x.exe").cloned().flatten();
    assert!(a_hit.is_some());
    // Refresh B pins 511 other keys and inserts a 512th key -> app_x.exe is the sole unpinned key
    // and is deterministically evicted!
    let mut b_pinned = std::collections::HashSet::new();
    for i in 0..511u32 {
        let k = format!("b_fill_{i}.exe");
        b_pinned.insert(k.clone());
        shared_cache.insert_preserving(k, Some(png.clone()), None, false);
    }
    shared_cache.set_pinned_keys(b_pinned);
    shared_cache.insert_preserving("b_trigger.exe".to_string(), Some(png.clone()), None, false);
    assert!(!shared_cache.entries.contains_key("app_x.exe"));
    // Refresh A Phase 2 atomically publishes its whole snapshot (cached hit + newly extracted)
    let mut a_items = vec![
        RunningProcessEntry {
            name: "app_x.exe".to_string(),
            has_window: true,
            instance_count: 1,
            has_icon: false,
        },
        RunningProcessEntry {
            name: "app_y.exe".to_string(),
            has_window: false,
            instance_count: 1,
            has_icon: false,
        },
    ];
    shared_cache.publish_snapshot(
        &mut a_items,
        vec![
            (0, "app_x.exe".to_string(), a_hit),
            (1, "app_y.exe".to_string(), Some(png.clone())),
        ],
    );
    assert!(a_items[0].has_icon && a_items[1].has_icon);
    assert_eq!(shared_cache.entries.get("app_x.exe").and_then(|o| o.as_ref()), Some(&png));
    assert_eq!(shared_cache.entries.get("app_y.exe").and_then(|o| o.as_ref()), Some(&png));
    service.set_picked_executable_override(Some(Some(
        r"D:\Games\SecretUser\Deadlock\deadlock.exe".to_string(),
    )));
    let pick_ok = service.execute_command(
        parse_ipc_envelope(r#"{"id":"p4","cmd":"pickProcessExecutable"}"#).unwrap(),
    );
    assert!(pick_ok.reply.ok);
    let pick_payload = pick_ok.reply.payload.unwrap();
    assert_eq!(pick_payload["cancelled"], false);
    assert_eq!(pick_payload["name"], "deadlock.exe");
    assert_eq!(pick_payload["hasIcon"], true);

    // Picking a non-.exe or comma-bearing filename fails with INVALID_ARGUMENT
    for bad in [r"C:\Temp\notes.txt", r"C:\Temp\example.org,game.exe"] {
        service.set_picked_executable_override(Some(Some(bad.to_string())));
        let pick_bad = service.execute_command(
            parse_ipc_envelope(r#"{"id":"p5","cmd":"pickProcessExecutable"}"#).unwrap(),
        );
        assert!(!pick_bad.reply.ok);
        assert_eq!(pick_bad.reply.code.as_deref(), Some("INVALID_ARGUMENT"));
    }
}

#[test]
fn set_tun_enabled_auto_disables_system_proxy_to_avoid_dual_routing_conflict() {
    let tmp = TempDir::new("set-tun-auto-disables-proxy");
    write_dummy_sing_box(tmp.path());
    let (service, _launcher, registry) = make_service(tmp.path(), true);
    service.import_nodes_text(SAMPLE_HY2_URI, true).unwrap();

    // Default starts with system_proxy_enabled = true and tun_enabled = false.
    let before = service.full_state();
    assert!(!before.settings.tun_enabled);
    assert!(before.settings.system_proxy_enabled);

    service.connect(None, None).unwrap();
    assert_eq!(registry.snapshot().proxy_enable, Some(1));

    // Enabling TUN automatically turns off system proxy (matching default Throne behavior)
    // and cleans up the Windows system proxy setting.
    let tun_on = service.set_tun(true).unwrap();
    assert!(tun_on.settings.tun_enabled);
    assert!(tun_on.vpn.tun_enabled);
    assert!(!tun_on.settings.system_proxy_enabled);
    assert!(!tun_on.vpn.system_proxy_enabled);
    assert_eq!(registry.snapshot().proxy_enable, Some(0));

    // Explicit opt-in via set_system_proxy(true) remains allowed if user insists.
    let both_on = service.set_system_proxy(true).unwrap();
    assert!(both_on.settings.tun_enabled);
    assert!(both_on.settings.system_proxy_enabled);
    assert!(both_on.vpn.system_proxy_enabled);
    assert_eq!(registry.snapshot().proxy_enable, Some(1));

    service.disconnect().unwrap();
    assert_eq!(registry.snapshot().proxy_enable, Some(0));
}
