use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::clash_api::{ClashApiClient, LiveConnection, TrafficStats};
use crate::elevation::is_elevated;
use crate::error::{CoreError, Result};
use crate::paths::{
    hide_window, reject_reparse_points_in_existing_ancestors,
    reject_reparse_points_in_path_components, reject_symlink_or_reparse_point,
    validate_sing_box_executable_path, validate_sing_box_path_syntax, verify_open_file_handle,
    with_windows_spawn_lock,
};
use crate::runtime_config::{
    allocate_ephemeral_loopback_port, rebind_clash_api_port, write_live_runtime_config,
    GeneratedLiveConfig, LiveProfile,
};
use crate::status_html::{redact_public_text, redact_secrets_preserving_local_diagnostics};
use crate::system_proxy::SystemProxyManager;

pub const LOG_RING_CAPACITY: usize = 2000;
pub const TRAFFIC_HISTORY_CAPACITY: usize = 60;
pub const VPN_LOG_FILE: &str = "vpn.log";
pub const MAX_VPN_LOG_BYTES: u64 = 512 * 1024;
pub const TUN_CONFLICT_HINT: &str =
    " (TUN interface is already in use by another VPN client such as Throne; disconnect it or disable TUN.)";
const DEFAULT_STARTUP_GRACE: Duration = Duration::from_millis(450);
const DEFAULT_STATS_POLL_INTERVAL: Duration = Duration::from_secs(1);
const MAX_LOG_MESSAGE_CHARS: usize = 2048;
const MAX_CLASH_PORT_ATTEMPTS: usize = 3;

/// High-level lifecycle state of the embedded `sing-box` VPN engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "message", rename_all = "camelCase")]
pub enum VpnState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Stopping,
    Error(String),
}

/// Severity level parsed from `sing-box` output or controller lifecycle messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

/// Single entry inside the bounded in-memory log ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub seq: u64,
    pub timestamp: String,
    pub level: LogLevel,
    pub message: String,
}

/// Point-in-time snapshot of the live VPN engine for UI rendering and tray status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnRuntimeSnapshot {
    pub state: VpnState,
    pub active_profile: LiveProfile,
    pub tun_enabled: bool,
    pub system_proxy_enabled: bool,
    pub is_elevated: bool,
    pub mixed_port: u16,
    pub connected_since_utc: Option<String>,
    pub traffic: TrafficStats,
    pub traffic_history: Vec<(u64, u64)>,
    pub active_connections_count: usize,
    pub active_node_label: Option<String>,
    #[serde(default)]
    pub active_node_config_sig: Option<String>,
    pub last_error: Option<String>,
}

/// Request payload to start a live VPN session with a prepared `GeneratedLiveConfig`.
#[derive(Debug, Clone)]
pub struct VpnConnectRequest {
    pub sing_box_exe: PathBuf,
    pub out_dir: PathBuf,
    pub live_config: GeneratedLiveConfig,
    pub tun_enabled: bool,
    pub system_proxy_enabled: bool,
    pub proxy_backup_path: Option<PathBuf>,
}

/// Running child process abstraction enabling deterministic offline lifecycle tests.
pub trait ManagedProcess: Send {
    fn pid(&self) -> u32;
    fn try_wait(&mut self) -> Result<Option<i32>>;
    fn terminate(&mut self) -> Result<()>;
}

/// Output pipes and handle returned by [`ProcessLauncher::spawn`].
pub struct LaunchedProcess {
    pub process: Box<dyn ManagedProcess>,
    pub stdout: Option<Box<dyn Read + Send>>,
    pub stderr: Option<Box<dyn Read + Send>>,
}

/// Injectable process launcher trait (real `sing-box.exe` + Job Object vs mock in tests).
pub trait ProcessLauncher: Send + Sync {
    fn spawn(&self, exe_path: &Path, config_path: &Path) -> Result<LaunchedProcess>;
}

#[cfg(windows)]
pub mod job_object {
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::process::Child;
    use std::ptr::null;

    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    use crate::error::{CoreError, Result};

    /// RAII wrapper around a Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    ///
    /// Explicitly calls `TerminateJobObject` on `terminate()` and `Drop` so every process in the
    /// job tree (including surviving grandchildren after the immediate child exits) is terminated
    /// immediately — and kernel `KILL_ON_JOB_CLOSE` additionally protects against abnormal exit.
    pub struct WindowsJobObject {
        handle: OwnedHandle,
    }

    // Win32 job object handles are safe to move across threads.
    unsafe impl Send for WindowsJobObject {}

    impl WindowsJobObject {
        pub fn new_kill_on_close() -> Result<Self> {
            let raw = unsafe { CreateJobObjectW(null(), null()) };
            if raw.is_null() {
                return Err(CoreError::Process(format!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let handle = unsafe { OwnedHandle::from_raw_handle(raw) };

            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            let ok = unsafe {
                SetInformationJobObject(
                    handle.as_raw_handle(),
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(CoreError::Process(format!(
                    "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            Ok(Self { handle })
        }

        pub fn assign_process_handle(&self, process_handle: RawHandle) -> Result<()> {
            let ok = unsafe {
                AssignProcessToJobObject(self.handle.as_raw_handle(), process_handle)
            };
            if ok == 0 {
                return Err(CoreError::Process(format!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Ok(())
        }

        pub fn assign_child(&self, child: &Child) -> Result<()> {
            self.assign_process_handle(child.as_raw_handle())
        }

        /// Unconditionally terminate every process currently assigned to this Job Object
        /// (including surviving grandchildren whose parent already exited).
        pub fn terminate(&self, exit_code: u32) {
            unsafe {
                let _ = TerminateJobObject(self.handle.as_raw_handle(), exit_code);
            }
        }
    }

    impl Drop for WindowsJobObject {
        fn drop(&mut self) {
            self.terminate(1);
        }
    }
}

struct RealManagedProcess {
    child: Child,
    #[cfg(windows)]
    job: Option<job_object::WindowsJobObject>,
}

impl ManagedProcess for RealManagedProcess {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> Result<Option<i32>> {
        match self.child.try_wait()? {
            Some(status) => Ok(Some(status.code().unwrap_or(-1))),
            None => Ok(None),
        }
    }

    fn terminate(&mut self) -> Result<()> {
        #[cfg(windows)]
        {
            // Dropping the Job Object closes its handle and forces kernel-level termination.
            self.job.take();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        Ok(())
    }
}

impl Drop for RealManagedProcess {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}

/// RAII guard that terminates and reaps a newly spawned `Child` process if setup fails
/// before ownership is handed over to `RealManagedProcess`.
struct KillChildOnDrop(Option<Child>);

impl KillChildOnDrop {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_ref(&self) -> &Child {
        self.0.as_ref().expect("child still armed")
    }

    fn disarm(mut self) -> Child {
        self.0.take().expect("child still armed")
    }
}

impl Drop for KillChildOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Run a Job Object / post-spawn setup closure while guaranteeing the child process is
/// killed and reaped on any error (or panic) before ownership transfers out.
#[cfg(windows)]
fn attach_job_object_or_kill<F, J>(child: Child, setup_job: F) -> Result<(Child, J)>
where
    F: FnOnce(&Child) -> Result<J>,
{
    let guard = KillChildOnDrop::new(child);
    let job = setup_job(guard.as_ref())?;
    Ok((guard.disarm(), job))
}

/// Real `sing-box.exe` launcher with `CREATE_NO_WINDOW` and Windows Job Object isolation.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSingBoxLauncher;

impl ProcessLauncher for RealSingBoxLauncher {
    fn spawn(&self, exe_path: &Path, config_path: &Path) -> Result<LaunchedProcess> {
        let validated_exe = validate_sing_box_executable_path(exe_path)?;

        let mut cmd = Command::new(&validated_exe);
        hide_window(&mut cmd);
        cmd.args(["run", "-c"])
            .arg(config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = with_windows_spawn_lock(|| cmd.spawn()).map_err(|e| {
            CoreError::Process(format!("Failed to spawn sing-box executable: {e}"))
        })?;

        #[cfg(windows)]
        let (mut child, job) = {
            let (child, job) = attach_job_object_or_kill(child, |c| {
                let job = job_object::WindowsJobObject::new_kill_on_close()?;
                job.assign_child(c)?;
                Ok(job)
            })?;
            (child, Some(job))
        };

        #[cfg(not(windows))]
        let mut child = {
            let guard = KillChildOnDrop::new(child);
            guard.disarm()
        };

        let stdout = child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>);
        let stderr = child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>);

        Ok(LaunchedProcess {
            process: Box::new(RealManagedProcess {
                child,
                #[cfg(windows)]
                job,
            }),
            stdout,
            stderr,
        })
    }
}

struct LogRingBuffer {
    next_seq: u64,
    entries: VecDeque<LogEntry>,
    capacity: usize,
    file_path: Option<PathBuf>,
}

fn log_level_label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Trace => "TRACE",
        LogLevel::Debug => "DEBUG",
        LogLevel::Info => "INFO",
        LogLevel::Warn => "WARN",
        LogLevel::Error => "ERROR",
    }
}

fn append_redacted_vpn_log_line(path: &Path, entry: &LogEntry) {
    if reject_reparse_points_in_existing_ancestors(path).is_err() {
        return;
    }
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    if reject_reparse_points_in_path_components(parent).is_err() {
        return;
    }
    let Ok(canon_parent) = fs::canonicalize(parent) else {
        return;
    };
    if path.exists() && reject_symlink_or_reparse_point(path).is_err() {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_file() && meta.len() >= MAX_VPN_LOG_BYTES {
            let rotated = path.with_extension("log.old");
            if reject_reparse_points_in_existing_ancestors(&rotated).is_ok()
                && (!rotated.exists() || reject_symlink_or_reparse_point(&rotated).is_ok())
            {
                let _ = fs::remove_file(&rotated);
                let _ = fs::rename(path, &rotated);
            }
        }
    }

    #[cfg(windows)]
    let open_res = {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    };
    #[cfg(not(windows))]
    let open_res = OpenOptions::new().create(true).append(true).open(path);

    let Ok(mut file) = open_res else {
        return;
    };
    // Post-open handle verification prevents TOCTOU replacement with a symlink/junction/UNC path.
    let Ok((verified_path, _)) = verify_open_file_handle(&file, Some(&canon_parent)) else {
        return;
    };
    #[cfg(windows)]
    if reject_reparse_points_in_path_components(&verified_path).is_err() {
        return;
    }
    #[cfg(not(windows))]
    let _ = verified_path;

    let _ = writeln!(
        file,
        "[{}] [{}] {}",
        entry.timestamp,
        log_level_label(entry.level),
        entry.message
    );
}

fn push_and_persist_log(
    logs: &Mutex<LogRingBuffer>,
    log_file_mu: &Mutex<()>,
    level: LogLevel,
    message: String,
) -> LogEntry {
    let (entry, file_path) = {
        let mut guard = logs.lock().unwrap();
        let entry = guard.push(level, message);
        let path = guard.file_path.clone();
        (entry, path)
    };
    // Perform disk I/O strictly outside `logs` mutex so UI reads & ring pushes never stall.
    if let Some(path) = file_path {
        let _io_guard = log_file_mu.lock().unwrap();
        append_redacted_vpn_log_line(&path, &entry);
    }
    entry
}

impl LogRingBuffer {
    fn new(capacity: usize) -> Self {
        Self {
            next_seq: 1,
            entries: VecDeque::with_capacity(capacity.min(256)),
            capacity,
            file_path: None,
        }
    }

    fn set_file_path(&mut self, path: PathBuf) {
        self.file_path = Some(path);
    }

    fn push(&mut self, level: LogLevel, message: String) -> LogEntry {
        let redacted = redact_public_text(&message);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let entry = LogEntry {
            seq,
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            level,
            message: redacted,
        };
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(entry.clone());
        entry
    }

    fn logs_since(&self, after_seq: u64, limit: usize) -> Vec<LogEntry> {
        let iter = self.entries.iter().filter(|e| e.seq > after_seq).cloned();
        if limit == 0 {
            iter.collect()
        } else {
            iter.take(limit).collect()
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Strip ANSI escape sequences (CSI color codes emitted by `sing-box`) from a log line.
pub fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// Parse a `sing-box` output line into `(LogLevel, cleaned_message)`.
pub fn parse_log_line(raw: &str, default_level: LogLevel) -> (LogLevel, String) {
    let cleaned = strip_ansi_codes(raw).trim().to_string();
    let truncated = if cleaned.chars().count() > MAX_LOG_MESSAGE_CHARS {
        let mut s: String = cleaned.chars().take(MAX_LOG_MESSAGE_CHARS).collect();
        s.push_str("...[truncated]");
        s
    } else {
        cleaned
    };

    let upper = truncated.to_ascii_uppercase();
    let level = if upper.contains("FATAL[")
        || upper.contains(" FATAL ")
        || upper.starts_with("FATAL")
        || upper.contains("ERROR[")
        || upper.contains(" ERROR ")
        || upper.starts_with("ERROR")
        || upper.contains("PANIC")
    {
        LogLevel::Error
    } else if upper.contains("WARN[")
        || upper.contains(" WARN ")
        || upper.starts_with("WARN")
        || upper.contains("WARNING")
    {
        LogLevel::Warn
    } else if upper.contains("INFO[") || upper.contains(" INFO ") || upper.starts_with("INFO") {
        LogLevel::Info
    } else if upper.contains("DEBUG[") || upper.contains(" DEBUG ") || upper.starts_with("DEBUG") {
        LogLevel::Debug
    } else if upper.contains("TRACE[") || upper.contains(" TRACE ") || upper.starts_with("TRACE") {
        LogLevel::Trace
    } else {
        default_level
    };

    (level, truncated)
}

struct SharedState {
    snapshot: VpnRuntimeSnapshot,
    connections: Vec<LiveConnection>,
    clash_client: Option<ClashApiClient>,
}

struct ActiveSession {
    process: Arc<Mutex<Box<dyn ManagedProcess>>>,
    stop_flag: Arc<AtomicBool>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    exited_unexpectedly: Arc<AtomicBool>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
    poller_thread: Option<JoinHandle<()>>,
    system_proxy_enabled: bool,
    proxy_backup_path: PathBuf,
}

type ElevationChecker = Arc<dyn Fn() -> bool + Send + Sync>;
type PortAllocator = Arc<dyn Fn() -> Result<u16> + Send + Sync>;

/// Thread-safe manager for the live `sing-box.exe` child process, Windows Job Object,
/// system proxy integration, Clash API telemetry poller, and bounded log ring buffer.
pub struct VpnController {
    lifecycle_mu: Mutex<()>,
    state: Arc<Mutex<SharedState>>,
    logs: Arc<Mutex<LogRingBuffer>>,
    log_file_mu: Arc<Mutex<()>>,
    session: Mutex<Option<ActiveSession>>,
    shutting_down: AtomicBool,
    launcher: Arc<dyn ProcessLauncher>,
    proxy_manager: SystemProxyManager,
    elevation_checker: ElevationChecker,
    port_allocator: PortAllocator,
    startup_grace: Duration,
    stats_poll_interval: Duration,
}

impl Default for VpnController {
    fn default() -> Self {
        Self::new()
    }
}

impl VpnController {
    /// Create a production `VpnController` backed by real `sing-box.exe`, Windows Job Object,
    /// Windows WinINET system proxy, and real `is_elevated()` check.
    pub fn new() -> Self {
        Self::with_dependencies(
            Arc::new(RealSingBoxLauncher),
            SystemProxyManager::new_system(),
            Arc::new(is_elevated),
            DEFAULT_STARTUP_GRACE,
            DEFAULT_STATS_POLL_INTERVAL,
        )
    }

    /// Create a `VpnController` with injected process launcher, proxy manager, elevation check,
    /// and timing parameters for hermetic offline testing.
    pub fn with_dependencies(
        launcher: Arc<dyn ProcessLauncher>,
        proxy_manager: SystemProxyManager,
        elevation_checker: ElevationChecker,
        startup_grace: Duration,
        stats_poll_interval: Duration,
    ) -> Self {
        let elevated = (elevation_checker)();
        let initial = VpnRuntimeSnapshot {
            state: VpnState::Disconnected,
            active_profile: LiveProfile::default(),
            tun_enabled: false,
            system_proxy_enabled: false,
            is_elevated: elevated,
            mixed_port: crate::runtime_config::DEFAULT_MIXED_PORT,
            connected_since_utc: None,
            traffic: TrafficStats::default(),
            traffic_history: Vec::new(),
            active_connections_count: 0,
            active_node_label: None,
            active_node_config_sig: None,
            last_error: None,
        };
        Self {
            lifecycle_mu: Mutex::new(()),
            state: Arc::new(Mutex::new(SharedState {
                snapshot: initial,
                connections: Vec::new(),
                clash_client: None,
            })),
            logs: Arc::new(Mutex::new(LogRingBuffer::new(LOG_RING_CAPACITY))),
            log_file_mu: Arc::new(Mutex::new(())),
            session: Mutex::new(None),
            shutting_down: AtomicBool::new(false),
            launcher,
            proxy_manager,
            elevation_checker,
            port_allocator: Arc::new(allocate_ephemeral_loopback_port),
            startup_grace,
            stats_poll_interval,
        }
    }

    /// Override the ephemeral Clash API port allocator (primarily for deterministic offline tests).
    pub fn with_port_allocator(mut self, allocator: PortAllocator) -> Self {
        self.port_allocator = allocator;
        self
    }

    /// Mark the controller as shutting down so no in-flight or late connect worker can
    /// spawn `sing-box` or enable the Windows system proxy after shutdown starts.
    pub fn signal_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    /// Return a cloned point-in-time snapshot of the VPN engine state and telemetry.
    pub fn snapshot(&self) -> VpnRuntimeSnapshot {
        let elevated = (self.elevation_checker)();
        let mut guard = self.state.lock().unwrap();
        guard.snapshot.is_elevated = elevated;
        guard.snapshot.clone()
    }

    /// Return the most recently polled list of active connections from Clash API.
    pub fn live_connections(&self) -> Vec<LiveConnection> {
        self.state.lock().unwrap().connections.clone()
    }

    /// Query `GET /connections` directly against the active session's Clash API.
    pub fn fetch_live_connections(&self) -> Result<Vec<LiveConnection>> {
        let client = self
            .state
            .lock()
            .unwrap()
            .clash_client
            .clone()
            .ok_or_else(|| CoreError::VpnState("VPN is not connected".to_string()))?;
        let (up_total, down_total, raw_conns) = client.fetch_connections()?;
        let conns: Vec<LiveConnection> = raw_conns.into_iter().map(sanitize_live_connection).collect();
        let mut guard = self.state.lock().unwrap();
        guard.snapshot.traffic.up_total_bytes = up_total;
        guard.snapshot.traffic.down_total_bytes = down_total;
        guard.snapshot.active_connections_count = conns.len();
        guard.connections = conns.clone();
        Ok(conns)
    }

    /// Switch the active outbound of a selector group (`PUT /proxies/<group>`) while connected.
    pub fn switch_outbound(&self, group: &str, outbound_tag: &str) -> Result<()> {
        let client = self
            .state
            .lock()
            .unwrap()
            .clash_client
            .clone()
            .ok_or_else(|| CoreError::VpnState("VPN is not connected".to_string()))?;
        client.select_proxy(group, outbound_tag)?;
        let safe_label = redact_public_text(outbound_tag);
        {
            let mut guard = self.state.lock().unwrap();
            guard.snapshot.active_node_label = Some(safe_label);
        }
        self.push_log(
            LogLevel::Info,
            format!("Switched proxy group \"{group}\" -> \"{outbound_tag}\""),
        );
        Ok(())
    }

    /// Fetch log entries strictly newer than `after_seq` (up to `limit`, or all if `limit == 0`).
    pub fn logs_since(&self, after_seq: u64, limit: usize) -> Vec<LogEntry> {
        self.logs.lock().unwrap().logs_since(after_seq, limit)
    }

    /// Clear all buffered log entries while preserving the monotonic sequence counter.
    pub fn clear_logs(&self) {
        self.logs.lock().unwrap().clear();
    }

    /// Append a synthetic controller/application log line to the ring buffer.
    pub fn push_log(&self, level: LogLevel, message: impl Into<String>) {
        push_and_persist_log(&self.logs, &self.log_file_mu, level, message.into());
    }

    /// Startup helper: recover a stale Windows system proxy backup if left behind by a crash.
    pub fn recover_stale_proxy(&self, backup_path: &Path) -> Result<bool> {
        match self.proxy_manager.recover_stale_proxy_if_needed(backup_path) {
            Ok(recovered) => {
                if recovered {
                    self.push_log(
                        LogLevel::Warn,
                        "Recovered stale system proxy settings from previous unclean exit.",
                    );
                }
                Ok(recovered)
            }
            Err(err) => {
                let msg = redact_public_text(&format!(
                    "Failed to recover stale system proxy settings (backup kept for retry): {err}"
                ));
                {
                    let mut guard = self.state.lock().unwrap();
                    guard.snapshot.last_error = Some(msg.clone());
                }
                self.push_log(LogLevel::Error, msg);
                Err(err)
            }
        }
    }

    /// Reclaim a dead/exited session so subsequent `connect()` calls succeed cleanly.
    fn reclaim_dead_session_if_any(&self) -> Result<()> {
        let mut guard = self.session.lock().unwrap();
        let Some(ref active) = *guard else {
            return Ok(());
        };
        let is_dead = active.exited_unexpectedly.load(Ordering::Acquire)
            || active
                .process
                .lock()
                .unwrap()
                .try_wait()
                .ok()
                .flatten()
                .is_some();
        if !is_dead {
            return Err(CoreError::VpnState(
                "VPN session is already active; disconnect first.".to_string(),
            ));
        }
        let mut dead = guard.take().expect("dead session present");
        drop(guard);

        dead.stop_flag.store(true, Ordering::SeqCst);
        {
            let (lock, cvar) = &*dead.stop_signal;
            let mut stopped = lock.lock().unwrap();
            *stopped = true;
            cvar.notify_all();
        }
        let _ = dead.process.lock().unwrap().terminate();
        if let Some(h) = dead.poller_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = dead.stdout_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = dead.stderr_thread.take() {
            let _ = h.join();
        }
        if dead.proxy_backup_path.exists() {
            if let Err(e) = self.proxy_manager.disable(&dead.proxy_backup_path) {
                let msg = redact_public_text(&format!(
                    "Failed restoring system proxy while reclaiming crashed session: {e}"
                ));
                dead.exited_unexpectedly.store(true, Ordering::Release);
                *self.session.lock().unwrap() = Some(dead);
                {
                    let mut st = self.state.lock().unwrap();
                    st.snapshot.state = VpnState::Error(msg.clone());
                    st.snapshot.last_error = Some(msg.clone());
                }
                self.push_log(LogLevel::Error, msg);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Start `sing-box` with the provided live config, verify it survives startup, and
    /// enable the Windows system proxy (when requested) only after startup succeeds.
    pub fn connect(&self, mut req: VpnConnectRequest) -> Result<VpnRuntimeSnapshot> {
        let _lifecycle = self.lifecycle_mu.lock().unwrap();

        if self.is_shutting_down() {
            return Err(CoreError::VpnState("Application is shutting down.".to_string()));
        }

        self.reclaim_dead_session_if_any()?;

        validate_sing_box_path_syntax(&req.sing_box_exe)?;

        let elevated = (self.elevation_checker)();
        if req.tun_enabled && !elevated {
            let msg = "TUN mode requires Administrator privileges. Relaunch elevated or disable TUN mode.".to_string();
            {
                let mut guard = self.state.lock().unwrap();
                guard.snapshot.is_elevated = false;
                guard.snapshot.last_error = Some(redact_public_text(&msg));
            }
            self.push_log(LogLevel::Error, msg.clone());
            return Err(CoreError::ElevationRequired(msg));
        }

        let backup_path = req
            .proxy_backup_path
            .clone()
            .unwrap_or_else(|| req.out_dir.join("proxy-backup.json"));

        // Persist redacted runtime and sing-box logs to `out_dir/vpn.log` for post-mortem debugging.
        self.logs
            .lock()
            .unwrap()
            .set_file_path(req.out_dir.join(VPN_LOG_FILE));

        let safe_label = redact_public_text(&req.live_config.active_node_label);

        // Transition to Connecting
        {
            let mut guard = self.state.lock().unwrap();
            guard.snapshot.state = VpnState::Connecting;
            guard.snapshot.active_profile = req.live_config.profile.clone();
            guard.snapshot.tun_enabled = req.tun_enabled;
            guard.snapshot.system_proxy_enabled = false;
            guard.snapshot.is_elevated = elevated;
            guard.snapshot.mixed_port = req.live_config.mixed_port;
            guard.snapshot.connected_since_utc = None;
            guard.snapshot.traffic = TrafficStats::default();
            guard.snapshot.traffic_history.clear();
            guard.snapshot.active_connections_count = 0;
            guard.snapshot.active_node_label = Some(safe_label);
            guard.snapshot.active_node_config_sig = req.live_config.active_node_config_sig.clone();
            guard.snapshot.last_error = None;
            guard.connections.clear();
            guard.clash_client = None;
        }

        let mut launched_alive: Option<(
            Arc<Mutex<Box<dyn ManagedProcess>>>,
            Option<JoinHandle<()>>,
            Option<JoinHandle<()>>,
        )> = None;

        for attempt in 1..=MAX_CLASH_PORT_ATTEMPTS {
            if self.is_shutting_down() {
                self.reset_state_for_shutdown();
                return Err(CoreError::VpnState("Application is shutting down.".to_string()));
            }

            let config_path = match write_live_runtime_config(&req.out_dir, &req.live_config.config)
            {
                Ok(p) => p,
                Err(e) => {
                    self.record_connect_failure(&e.to_string());
                    return Err(e);
                }
            };

            self.push_log(
                LogLevel::Info,
                format!(
                    "Starting sing-box (profile={}, tun={}, mixed_port={}, clash_port={})",
                    req.live_config.profile.kind_str(),
                    req.tun_enabled,
                    req.live_config.mixed_port,
                    req.live_config.clash_api_port
                ),
            );

            let launched = match self.launcher.spawn(&req.sing_box_exe, &config_path) {
                Ok(l) => l,
                Err(e) => {
                    self.record_connect_failure(&e.to_string());
                    return Err(e);
                }
            };

            let startup_stderr: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let raw_startup_stderr: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let stdout_thread = launched.stdout.map(|pipe| {
                spawn_pipe_reader(
                    pipe,
                    Arc::clone(&self.logs),
                    Arc::clone(&self.log_file_mu),
                    LogLevel::Info,
                    None,
                    None,
                )
            });
            let stderr_thread = launched.stderr.map(|pipe| {
                spawn_pipe_reader(
                    pipe,
                    Arc::clone(&self.logs),
                    Arc::clone(&self.log_file_mu),
                    LogLevel::Warn,
                    Some(Arc::clone(&startup_stderr)),
                    Some(Arc::clone(&raw_startup_stderr)),
                )
            });

            let process_arc = Arc::new(Mutex::new(launched.process));

            // Verify process survives startup window before enabling system proxy.
            let deadline = Instant::now() + self.startup_grace;
            let mut startup_exit: Option<i32> = None;
            loop {
                if self.is_shutting_down() {
                    let _ = process_arc.lock().unwrap().terminate();
                    if let Some(h) = stdout_thread {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_thread {
                        let _ = h.join();
                    }
                    self.reset_state_for_shutdown();
                    return Err(CoreError::VpnState("Application is shutting down.".to_string()));
                }

                let exited = {
                    let mut proc_guard = process_arc.lock().unwrap();
                    proc_guard.try_wait()
                };
                match exited {
                    Ok(Some(code)) => {
                        startup_exit = Some(code);
                        break;
                    }
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => {
                        let _ = process_arc.lock().unwrap().terminate();
                        if let Some(h) = stdout_thread {
                            let _ = h.join();
                        }
                        if let Some(h) = stderr_thread {
                            let _ = h.join();
                        }
                        let msg = redact_public_text(&format!(
                            "Failed checking sing-box startup status: {e}"
                        ));
                        self.record_connect_failure(&msg);
                        return Err(CoreError::Process(msg));
                    }
                }
            }

            if let Some(code) = startup_exit {
                if let Some(h) = stdout_thread {
                    let _ = h.join();
                }
                if let Some(h) = stderr_thread {
                    let _ = h.join();
                }

                let raw_lines = raw_startup_stderr.lock().unwrap().clone();
                if attempt < MAX_CLASH_PORT_ATTEMPTS
                    && is_clash_api_port_conflict(&raw_lines, req.live_config.clash_api_port)
                {
                    let prev_port = req.live_config.clash_api_port;
                    let rebind_res: Result<()> = (|| {
                        let mut next_port = (self.port_allocator)()?;
                        for _ in 0..8 {
                            if next_port != prev_port && next_port != req.live_config.mixed_port {
                                break;
                            }
                            next_port = (self.port_allocator)()?;
                        }
                        rebind_clash_api_port(&mut req.live_config, next_port)
                    })();
                    if let Err(e) = rebind_res {
                        let msg = redact_public_text(&format!(
                            "Failed to rebind Clash API port after conflict: {e}"
                        ));
                        self.record_connect_failure(&msg);
                        return Err(e);
                    }
                    self.push_log(
                        LogLevel::Warn,
                        format!(
                            "Clash API port bind conflict; retrying startup with a fresh ephemeral port (attempt {}/{})",
                            attempt + 1,
                            MAX_CLASH_PORT_ATTEMPTS
                        ),
                    );
                    continue;
                }

                let last_err = startup_stderr
                    .lock()
                    .unwrap()
                    .iter()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .cloned();
                let mut msg = match last_err {
                    Some(detail) => redact_public_text(&format!(
                        "sing-box exited during startup (code {code}): {detail}"
                    )),
                    None => format!("sing-box exited during startup (code {code})"),
                };
                if is_tun_interface_conflict(&raw_lines) {
                    msg.push_str(TUN_CONFLICT_HINT);
                }
                self.record_connect_failure(&msg);
                return Err(CoreError::Process(msg));
            }

            launched_alive = Some((process_arc, stdout_thread, stderr_thread));
            break;
        }

        let (process_arc, stdout_thread, stderr_thread) = launched_alive.ok_or_else(|| {
            let msg = "sing-box failed to start after exhausting retries.".to_string();
            self.record_connect_failure(&msg);
            CoreError::Process(msg)
        })?;

        if self.is_shutting_down() {
            let _ = process_arc.lock().unwrap().terminate();
            if let Some(h) = stdout_thread {
                let _ = h.join();
            }
            if let Some(h) = stderr_thread {
                let _ = h.join();
            }
            self.reset_state_for_shutdown();
            return Err(CoreError::VpnState("Application is shutting down.".to_string()));
        }

        // Enable Windows system proxy ONLY after sing-box survived startup and shutdown is not active.
        if req.system_proxy_enabled {
            if let Err(e) = self
                .proxy_manager
                .enable(req.live_config.mixed_port, &backup_path)
            {
                let _ = process_arc.lock().unwrap().terminate();
                if let Some(h) = stdout_thread {
                    let _ = h.join();
                }
                if let Some(h) = stderr_thread {
                    let _ = h.join();
                }
                let msg = redact_public_text(&format!("Failed to enable system proxy: {e}"));
                self.record_connect_failure(&msg);
                return Err(e);
            }
        }

        let clash_client = ClashApiClient::new(
            req.live_config.clash_api_port,
            req.live_config.clash_api_secret.clone(),
        );

        let connected_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let snap = {
            let mut guard = self.state.lock().unwrap();
            guard.snapshot.state = VpnState::Connected;
            guard.snapshot.system_proxy_enabled = req.system_proxy_enabled;
            guard.snapshot.connected_since_utc = Some(connected_at);
            guard.snapshot.last_error = None;
            guard.clash_client = Some(clash_client.clone());
            guard.snapshot.clone()
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let exited_unexpectedly = Arc::new(AtomicBool::new(false));

        let poller_thread = spawn_stats_poller(
            Arc::clone(&process_arc),
            Arc::clone(&self.state),
            Arc::clone(&self.logs),
            Arc::clone(&self.log_file_mu),
            clash_client,
            self.proxy_manager.clone(),
            req.system_proxy_enabled,
            backup_path.clone(),
            Arc::clone(&stop_flag),
            Arc::clone(&stop_signal),
            Arc::clone(&exited_unexpectedly),
            self.stats_poll_interval,
        );

        *self.session.lock().unwrap() = Some(ActiveSession {
            process: process_arc,
            stop_flag,
            stop_signal,
            exited_unexpectedly,
            stdout_thread,
            stderr_thread,
            poller_thread: Some(poller_thread),
            system_proxy_enabled: req.system_proxy_enabled,
            proxy_backup_path: backup_path,
        });

        self.push_log(LogLevel::Info, "VPN connected.");
        Ok(snap)
    }

    /// Gracefully stop the active `sing-box` process, close its Job Object, restore the
    /// Windows system proxy, and join all background reader/poller threads without deadlocks.
    pub fn disconnect(&self) -> Result<VpnRuntimeSnapshot> {
        let _lifecycle = self.lifecycle_mu.lock().unwrap();
        let active = self.session.lock().unwrap().take();

        let Some(mut active) = active else {
            let mut guard = self.state.lock().unwrap();
            if matches!(guard.snapshot.state, VpnState::Connected | VpnState::Connecting) {
                guard.snapshot.state = VpnState::Disconnected;
            }
            guard.snapshot.system_proxy_enabled = false;
            guard.snapshot.connected_since_utc = None;
            guard.snapshot.traffic.up_bps = 0;
            guard.snapshot.traffic.down_bps = 0;
            guard.snapshot.active_connections_count = 0;
            guard.snapshot.active_node_config_sig = None;
            guard.connections.clear();
            guard.clash_client = None;
            return Ok(guard.snapshot.clone());
        };

        {
            let mut guard = self.state.lock().unwrap();
            guard.snapshot.state = VpnState::Stopping;
            guard.clash_client = None;
        }
        self.push_log(LogLevel::Info, "Stopping VPN session...");

        // 1. Signal background poller to wake immediately.
        active.stop_flag.store(true, Ordering::SeqCst);
        {
            let (lock, cvar) = &*active.stop_signal;
            let mut stopped = lock.lock().unwrap();
            *stopped = true;
            cvar.notify_all();
        }

        // 2. Terminate sing-box process + close Job Object (also closes stdout/stderr pipes
        //    and Clash API socket so any blocked reader/poller unblocks immediately).
        if let Err(e) = active.process.lock().unwrap().terminate() {
            self.push_log(
                LogLevel::Warn,
                format!("Process termination reported error: {e}"),
            );
        }

        // 3. Join all background threads cleanly (no state mutex held here).
        if let Some(h) = active.poller_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = active.stdout_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = active.stderr_thread.take() {
            let _ = h.join();
        }

        // 4. Restore system proxy if enabled or if a backup exists.
        let mut proxy_err: Option<CoreError> = None;
        if active.system_proxy_enabled || active.proxy_backup_path.exists() {
            if let Err(e) = self.proxy_manager.disable(&active.proxy_backup_path) {
                self.push_log(
                    LogLevel::Error,
                    format!("Failed restoring system proxy: {e}"),
                );
                proxy_err = Some(e);
            }
        }

        let snap = {
            let mut guard = self.state.lock().unwrap();
            if let Some(ref err) = proxy_err {
                let msg = redact_public_text(&format!("Failed restoring system proxy: {err}"));
                guard.snapshot.state = VpnState::Error(msg.clone());
                guard.snapshot.last_error = Some(msg);
            } else {
                guard.snapshot.state = VpnState::Disconnected;
            }
            guard.snapshot.system_proxy_enabled = false;
            guard.snapshot.connected_since_utc = None;
            guard.snapshot.traffic.up_bps = 0;
            guard.snapshot.traffic.down_bps = 0;
            guard.snapshot.active_connections_count = 0;
            guard.snapshot.active_node_config_sig = None;
            guard.connections.clear();
            guard.clash_client = None;
            guard.snapshot.clone()
        };

        if let Some(err) = proxy_err {
            active.exited_unexpectedly.store(true, Ordering::Release);
            *self.session.lock().unwrap() = Some(active);
            return Err(err);
        }

        self.push_log(LogLevel::Info, "VPN disconnected.");
        Ok(snap)
    }

    /// Enable or disable the Windows system proxy on an active VPN session without
    /// restarting `sing-box`. When disconnected, returns the current snapshot unchanged.
    pub fn set_system_proxy(&self, enabled: bool) -> Result<VpnRuntimeSnapshot> {
        let _lifecycle = self.lifecycle_mu.lock().unwrap();
        if enabled && self.is_shutting_down() {
            return Err(CoreError::VpnState("Application is shutting down.".to_string()));
        }
        let mut session_guard = self.session.lock().unwrap();

        let Some(ref mut active) = *session_guard else {
            let mut guard = self.state.lock().unwrap();
            guard.snapshot.system_proxy_enabled = false;
            return Ok(guard.snapshot.clone());
        };

        let mixed_port = self.state.lock().unwrap().snapshot.mixed_port;
        if enabled {
            self.proxy_manager
                .enable(mixed_port, &active.proxy_backup_path)?;
            active.system_proxy_enabled = true;
            let snap = {
                let mut guard = self.state.lock().unwrap();
                guard.snapshot.system_proxy_enabled = true;
                guard.snapshot.clone()
            };
            self.push_log(
                LogLevel::Info,
                format!("System proxy enabled (port {mixed_port})."),
            );
            Ok(snap)
        } else {
            self.proxy_manager.disable(&active.proxy_backup_path)?;
            active.system_proxy_enabled = false;
            let snap = {
                let mut guard = self.state.lock().unwrap();
                guard.snapshot.system_proxy_enabled = false;
                guard.snapshot.clone()
            };
            self.push_log(LogLevel::Info, "System proxy disabled.");
            Ok(snap)
        }
    }

    fn reset_state_for_shutdown(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.snapshot.state = VpnState::Disconnected;
        guard.snapshot.system_proxy_enabled = false;
        guard.snapshot.connected_since_utc = None;
        guard.snapshot.active_node_config_sig = None;
        guard.clash_client = None;
    }

    fn record_connect_failure(&self, message: &str) {
        let redacted = redact_public_text(message);
        let mut guard = self.state.lock().unwrap();
        guard.snapshot.state = VpnState::Error(redacted.clone());
        guard.snapshot.system_proxy_enabled = false;
        guard.snapshot.connected_since_utc = None;
        guard.snapshot.active_node_config_sig = None;
        guard.snapshot.last_error = Some(redacted.clone());
        guard.clash_client = None;
        drop(guard);
        self.push_log(LogLevel::Error, redacted);
    }
}

impl Drop for VpnController {
    fn drop(&mut self) {
        let _ = self.disconnect();
    }
}

fn sanitize_live_connection(mut conn: LiveConnection) -> LiveConnection {
    conn.host = redact_secrets_preserving_local_diagnostics(&conn.host);
    conn.rule = redact_secrets_preserving_local_diagnostics(&conn.rule);
    conn.chain = redact_secrets_preserving_local_diagnostics(&conn.chain);
    conn
}

/// Detect when `sing-box` fails during TUN startup because the TUN interface name
/// is already occupied by another VPN client (such as legacy Throne).
pub fn is_tun_interface_conflict(stderr_lines: &[String]) -> bool {
    let joined = stderr_lines.join("\n").to_ascii_lowercase();
    joined.contains("configure tun interface")
        && (joined.contains("already exists")
            || joined.contains("cannot create a file when that file already exists"))
}

fn is_clash_api_port_conflict(stderr_lines: &[String], clash_port: u16) -> bool {
    if clash_port == 0 {
        return false;
    }
    let joined = stderr_lines.join("\n").to_ascii_lowercase();
    let has_bind_error = joined.contains("address already in use")
        || joined.contains("only one usage of each socket address")
        || joined.contains("eaddrinuse")
        || joined.contains("bind:")
        || joined.contains("failed to listen");
    if !has_bind_error {
        return false;
    }
    let port_marker = format!(":{clash_port}");
    joined.contains(&port_marker)
        || joined.contains("clash_api")
        || joined.contains("clash api")
        || joined.contains("external_controller")
}

fn spawn_pipe_reader(
    pipe: Box<dyn Read + Send>,
    logs: Arc<Mutex<LogRingBuffer>>,
    log_file_mu: Arc<Mutex<()>>,
    default_level: LogLevel,
    capture_tail: Option<Arc<Mutex<Vec<String>>>>,
    raw_tail: Option<Arc<Mutex<Vec<String>>>>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut reader = BufReader::new(pipe);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let (level, cleaned) = parse_log_line(&line, default_level);
                    if cleaned.is_empty() {
                        continue;
                    }
                    if let Some(ref raw_buf) = raw_tail {
                        let mut guard = raw_buf.lock().unwrap();
                        if guard.len() >= 16 {
                            guard.remove(0);
                        }
                        guard.push(cleaned.clone());
                    }
                    let redacted = redact_public_text(&cleaned);
                    if let Some(ref tail) = capture_tail {
                        let mut guard = tail.lock().unwrap();
                        if guard.len() >= 16 {
                            guard.remove(0);
                        }
                        guard.push(redacted.clone());
                    }
                    push_and_persist_log(&logs, &log_file_mu, level, redacted);
                }
                Err(_) => break,
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_stats_poller(
    process: Arc<Mutex<Box<dyn ManagedProcess>>>,
    state: Arc<Mutex<SharedState>>,
    logs: Arc<Mutex<LogRingBuffer>>,
    log_file_mu: Arc<Mutex<()>>,
    clash_client: ClashApiClient,
    proxy_manager: SystemProxyManager,
    system_proxy_enabled: bool,
    proxy_backup_path: PathBuf,
    stop_flag: Arc<AtomicBool>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    exited_unexpectedly: Arc<AtomicBool>,
    poll_interval: Duration,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let wait_step = poll_interval.max(Duration::from_millis(25));
        while !stop_flag.load(Ordering::SeqCst) {
            // Check if the child process exited unexpectedly.
            let exit_status = {
                let mut proc_guard = process.lock().unwrap();
                proc_guard.try_wait()
            };
            if let Ok(Some(code)) = exit_status {
                if !stop_flag.load(Ordering::SeqCst) {
                    let mut rollback_err_msg: Option<String> = None;
                    if system_proxy_enabled || proxy_backup_path.exists() {
                        if let Err(proxy_err) = proxy_manager.disable(&proxy_backup_path) {
                            let err_text = redact_public_text(&format!(
                                "Failed restoring system proxy after unexpected sing-box exit: {proxy_err}"
                            ));
                            push_and_persist_log(&logs, &log_file_mu, LogLevel::Error, err_text.clone());
                            rollback_err_msg = Some(err_text);
                        }
                    }
                    let base_msg = format!("sing-box exited unexpectedly (code {code})");
                    let msg = match rollback_err_msg {
                        Some(ref r_err) => redact_public_text(&format!("{base_msg}; {r_err}")),
                        None => base_msg,
                    };
                    {
                        let mut guard = state.lock().unwrap();
                        guard.snapshot.state = VpnState::Error(msg.clone());
                        guard.snapshot.system_proxy_enabled = false;
                        guard.snapshot.connected_since_utc = None;
                        guard.snapshot.traffic.up_bps = 0;
                        guard.snapshot.traffic.down_bps = 0;
                        guard.snapshot.active_connections_count = 0;
                        guard.snapshot.active_node_config_sig = None;
                        guard.snapshot.last_error = Some(msg.clone());
                        guard.connections.clear();
                        guard.clash_client = None;
                    }
                    push_and_persist_log(&logs, &log_file_mu, LogLevel::Error, msg);
                    exited_unexpectedly.store(true, Ordering::Release);
                }
                break;
            }

            // Poll Clash API traffic & connections (transient errors are ignored while running).
            // Re-check stop/exit before the second blocking socket attempt so crashes are detected promptly.
            let traffic_sample = clash_client.fetch_traffic_sample().ok();
            if stop_flag.load(Ordering::SeqCst)
                || process
                    .lock()
                    .unwrap()
                    .try_wait()
                    .ok()
                    .flatten()
                    .is_some()
            {
                continue;
            }
            let connections_sample = clash_client.fetch_connections().ok();

            if !stop_flag.load(Ordering::SeqCst)
                && (traffic_sample.is_some() || connections_sample.is_some())
            {
                let mut guard = state.lock().unwrap();
                if let Some((up_bps, down_bps)) = traffic_sample {
                    guard.snapshot.traffic.up_bps = up_bps;
                    guard.snapshot.traffic.down_bps = down_bps;
                    if guard.snapshot.traffic_history.len() >= TRAFFIC_HISTORY_CAPACITY {
                        guard.snapshot.traffic_history.remove(0);
                    }
                    guard.snapshot.traffic_history.push((up_bps, down_bps));
                }
                if let Some((up_total, down_total, raw_conns)) = connections_sample {
                    let conns: Vec<LiveConnection> =
                        raw_conns.into_iter().map(sanitize_live_connection).collect();
                    guard.snapshot.traffic.up_total_bytes = up_total;
                    guard.snapshot.traffic.down_total_bytes = down_total;
                    guard.snapshot.active_connections_count = conns.len();
                    guard.connections = conns;
                }
            }

            // Interruptible wait using condvar so disconnect() joins immediately.
            let (lock, cvar) = &*stop_signal;
            let guard = lock.lock().unwrap();
            if *guard {
                break;
            }
            let _ = cvar.wait_timeout(guard, wait_step);
        }
    })
}

#[cfg(all(test, windows))]
mod unit_tests {
    use super::*;
    use crate::state::is_pid_alive;

    #[test]
    fn job_object_setup_failure_kills_and_reaps_spawned_child() {
        let mut cmd = Command::new("cmd.exe");
        hide_window(&mut cmd);
        let child = cmd
            .args(["/C", "ping", "-n", "30", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn benign sleeping cmd.exe");
        let pid = child.id();
        assert!(is_pid_alive(pid), "child must be alive before setup fails");

        let res: Result<(Child, ())> = attach_job_object_or_kill(child, |_c| {
            Err(CoreError::Process("simulated Job Object setup failure".to_string()))
        });
        assert!(res.is_err());

        // Child must be terminated and reaped by KillChildOnDrop.
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && is_pid_alive(pid) {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            !is_pid_alive(pid),
            "spawned child PID {pid} was orphaned after Job Object setup failure"
        );
    }
}
