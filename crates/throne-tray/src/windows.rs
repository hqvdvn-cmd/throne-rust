//! All HWND, menu and icon operations stay on the message-loop thread.
//! Workers only send owned values. No pointer is ever passed through a message.
use std::cell::Cell;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};
use std::sync::{
    mpsc::{self, Receiver, RecvTimeoutError, Sender},
    OnceLock,
};
use std::thread;
use std::time::{Duration, Instant};

use crate::model::{Action, Item, Permit, TrayController, TrayViewModel};
use throne_core::{
    collect_status, ensure_dir, format_doctor_report, resolve_out_dir, run_doctor,
    run_hourly_check, write_status_dashboard, DoctorOptions, HourlyCheckOptions, StatusSnapshot,
};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, WPARAM},
    System::{LibraryLoader::GetModuleHandleW, Threading::CreateMutexW},
    UI::{Shell::*, WindowsAndMessaging::*},
};

const TRAY: u32 = WM_APP + 1;
static TASKBAR: OnceLock<u32> = OnceLock::new();
static EVENTS: OnceLock<Sender<Event>> = OnceLock::new();

fn single_instance(name: &str) -> io::Result<Option<OwnedHandle>> {
    let name = wide(name);
    unsafe {
        let handle = CreateMutexW(null(), 0, name.as_ptr());
        let error = GetLastError();
        if handle.is_null() {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        // Ownership of the handle (not the mutex) keeps the named object alive.
        let guard = OwnedHandle::from_raw_handle(handle);
        Ok((error != ERROR_ALREADY_EXISTS).then_some(guard))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MenuState {
    Idle,
    Pending,
    Modal,
}

// TrackPopupMenu and MessageBoxW dispatch messages recursively on the UI thread.
thread_local! {
    static MENU: Cell<MenuState> = const { Cell::new(MenuState::Idle) };
}

fn queue_menu() -> bool {
    if MENU.get() != MenuState::Idle {
        return false;
    }
    MENU.set(MenuState::Pending);
    true
}

struct Modal;

impl Modal {
    fn enter() -> Self {
        // A dialog supersedes any queued menu request.
        MENU.set(MenuState::Modal);
        Self
    }
}

impl Drop for Modal {
    fn drop(&mut self) {
        MENU.set(MenuState::Idle);
    }
}

enum Event {
    Menu,
    Restore,
    Tick,
    Quit,
    Done(Permit, Box<Completion>),
}

struct Completion {
    snapshot: Option<StatusSnapshot>,
    notice: Option<String>,
    dialog: Option<String>,
}

#[derive(Clone, Copy)]
struct Mailbox(usize);

impl Mailbox {
    fn send(self, event: Event) {
        if EVENTS.get().is_some_and(|tx| tx.send(event).is_ok()) {
            // The handle remains valid until the scheduler and workers have finished.
            unsafe {
                PostMessageW(self.0 as HWND, WM_NULL, 0, 0);
            }
        }
    }
}

unsafe extern "system" fn window_proc(hwnd: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    let events = Mailbox(hwnd as usize);
    match message {
        TRAY if matches!(l as u32, WM_LBUTTONUP | WM_RBUTTONUP | WM_CONTEXTMENU) => {
            if queue_menu() {
                events.send(Event::Menu);
            }
        }
        WM_CLOSE => events.send(Event::Quit),
        m if m != 0 && Some(&m) == TASKBAR.get() => events.send(Event::Restore),
        _ => return DefWindowProcW(hwnd, message, w, l),
    }
    0
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn tooltip(text: &str) -> [u16; 128] {
    let mut buf = [0; 128];
    let mut len = 0;
    for ch in text.chars() {
        if ch == '\0' || len + ch.len_utf16() >= buf.len() {
            break;
        }
        len += ch.encode_utf16(&mut buf[len..]).len();
    }
    buf
}

fn icon_bits(health: crate::model::Health) -> ([u8; 128], [u8; 4096]) {
    let mut bgra = [0u8; 4096];
    let mut mask = [0u8; 128];
    for (n, p) in health.rgba().chunks_exact(4).enumerate() {
        for k in 0..3 {
            bgra[n * 4 + k] = (p[2 - k] as u16 * p[3] as u16 / 255) as u8;
        }
        bgra[n * 4 + 3] = p[3];
        if p[3] == 0 {
            mask[n / 8] |= 0x80 >> (n % 8);
        }
    }
    (mask, bgra)
}

fn create_icon(health: crate::model::Health) -> HICON {
    // Both CreateIcon bitmaps use top-down rows. The color data is premultiplied BGRA.
    let (mask, bgra) = icon_bits(health);
    unsafe {
        CreateIcon(
            GetModuleHandleW(null()),
            32,
            32,
            1,
            32,
            mask.as_ptr(),
            bgra.as_ptr(),
        )
    }
}

struct Window(HWND);

impl Window {
    fn new() -> io::Result<Self> {
        let name = wide("ThroneSdrTray");
        // A hidden top-level window receives TaskbarCreated after Explorer restarts.
        unsafe {
            let taskbar = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
            if taskbar == 0 {
                return Err(io::Error::last_os_error());
            }
            let _ = TASKBAR.set(taskbar);
            let class = WNDCLASSW {
                lpfnWndProc: Some(window_proc),
                hInstance: GetModuleHandleW(null()),
                lpszClassName: name.as_ptr(),
                ..std::mem::zeroed()
            };
            if RegisterClassW(&class) == 0 {
                return Err(io::Error::last_os_error());
            }
            let hwnd = CreateWindowExW(
                0,
                name.as_ptr(),
                name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                class.hInstance,
                null(),
            );
            if hwnd.is_null() {
                return Err(io::Error::last_os_error());
            }
            let window = Self(hwnd);
            // Permit only Explorer's restore broadcast across integrity levels.
            if ChangeWindowMessageFilterEx(hwnd, taskbar, MSGFLT_ALLOW, null_mut()) == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(window)
        }
    }

    fn data(&self) -> NOTIFYICONDATAW {
        // Zero initializes all optional fields, including the unused balloon data.
        NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.0,
            uID: 1,
            ..unsafe { std::mem::zeroed() }
        }
    }

    fn icon(&self, view: &TrayViewModel, add: bool) -> io::Result<()> {
        let mut data = self.data();
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = TRAY;
        data.szTip = tooltip(&view.summary);
        // Shell_NotifyIcon copies the icon. Release our GDI resource on both paths.
        unsafe {
            data.hIcon = create_icon(view.health);
            if data.hIcon.is_null() {
                return Err(io::Error::last_os_error());
            }
            let result = Shell_NotifyIconW(if add { NIM_ADD } else { NIM_MODIFY }, &data);
            DestroyIcon(data.hIcon);
            if result == 0 {
                return Err(io::Error::other("Could not update notification icon"));
            }
        }
        Ok(())
    }

    fn menu(&self, view: &TrayViewModel) -> Option<Action> {
        // TPM_RETURNCMD lets us accept only commands from the menu we just built.
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return None;
            }
            for (index, item) in view.items.iter().enumerate() {
                let (flags, text) = match item {
                    Item::Label(text) => (MF_GRAYED, text.as_str()),
                    Item::Separator => (MF_SEPARATOR, ""),
                    Item::Command(_, text, enabled, checked) => {
                        let flags = if *enabled { MF_ENABLED } else { MF_GRAYED };
                        (
                            flags | if *checked { MF_CHECKED } else { MF_UNCHECKED },
                            *text,
                        )
                    }
                };
                let label = wide(&text.replace('&', "&&"));
                AppendMenuW(menu, flags, index + 1, label.as_ptr());
            }
            let mut cursor = POINT { x: 0, y: 0 };
            GetCursorPos(&mut cursor);
            SetForegroundWindow(self.0);
            let id = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                cursor.x,
                cursor.y,
                0,
                self.0,
                null(),
            );
            DestroyMenu(menu);
            PostMessageW(self.0, WM_NULL, 0, 0);
            match view.items.get((id as usize).checked_sub(1)?) {
                Some(Item::Command(action, _, true, _)) => Some(*action),
                _ => None,
            }
        }
    }

    fn dialog(&self, text: &str) {
        let _modal = Modal::enter();
        unsafe {
            SetForegroundWindow(self.0);
            MessageBoxW(
                self.0,
                wide(text).as_ptr(),
                wide("Throne SDR").as_ptr(),
                MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND,
            );
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &self.data());
            DestroyWindow(self.0);
        }
    }
}

// Neither URLs nor arbitrary filenames are accepted. ShellExecute receives one
// local filesystem path, never a command string, executable or parameter list.
fn local_path(dir: &Path, dashboard: bool) -> io::Result<PathBuf> {
    let invalid = || io::Error::other("Expected a local output directory or its status.html");
    if !matches!(dir.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
    {
        return Err(invalid());
    }
    let base = dir.canonicalize()?;
    if !base.is_dir() {
        return Err(invalid());
    }
    let target = if dashboard {
        base.join("status.html")
    } else {
        base.clone()
    };
    if dashboard && (!target.is_file() || target.canonicalize()? != target) {
        return Err(invalid());
    }
    let mut parts = target.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(invalid());
    };
    let (Prefix::VerbatimDisk(letter) | Prefix::Disk(letter)) = prefix.kind() else {
        return Err(invalid());
    };
    let mut normal = PathBuf::from(format!("{}:\\", letter as char));
    for part in parts {
        match part {
            Component::RootDir => {}
            Component::Normal(name) if !name.to_string_lossy().ends_with([' ', '.']) => {
                normal.push(name)
            }
            _ => return Err(invalid()),
        }
    }
    if normal.canonicalize()? != target {
        return Err(invalid());
    }
    Ok(normal)
}

fn open(dir: &Path, dashboard: bool) -> io::Result<()> {
    let file = local_path(dir, dashboard)?;
    let path: Vec<_> = file.as_os_str().encode_wide().chain([0]).collect();
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            wide("open").as_ptr(),
            path.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize <= 32 {
        return Err(io::Error::other("No application could open the report"));
    }
    Ok(())
}

const REFRESH: Duration = Duration::from_secs(30);

fn scheduler(rx: Receiver<Option<Instant>>, events: Mailbox) {
    let mut deadline: Option<Instant> = None;
    loop {
        let timeout = deadline
            .map(|at| at.saturating_duration_since(Instant::now()))
            .unwrap_or(REFRESH)
            .min(REFRESH);
        match rx.recv_timeout(timeout) {
            Ok(next) => deadline = next,
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                events.send(Event::Tick);
                // Only one outstanding tick, even during a long modal dialog.
                let Ok(next) = rx.recv() else { break };
                deadline = next;
            }
        }
    }
}

struct Threads {
    schedule: Option<Sender<Option<Instant>>>,
    timer: Option<thread::JoinHandle<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Threads {
    fn new(mailbox: Mailbox) -> io::Result<Self> {
        let (schedule, times) = mpsc::channel();
        let timer = thread::Builder::new()
            .name("throne-timer".into())
            .spawn(move || scheduler(times, mailbox))?;
        Ok(Self {
            schedule: Some(schedule),
            timer: Some(timer),
            worker: None,
        })
    }

    fn reschedule(&self, next: Option<Instant>) {
        if let Some(tx) = &self.schedule {
            let _ = tx.send(next);
        }
    }

    fn finish_worker(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for Threads {
    fn drop(&mut self) {
        self.schedule.take();
        if let Some(timer) = self.timer.take() {
            let _ = timer.join();
        }
        self.finish_worker();
    }
}

fn local_doctor_text(report: &throne_core::DoctorReport) -> String {
    format_doctor_report(report).replace('\n', "\r\n")
}

fn job(action: Action, dir: &Path) -> Completion {
    let mut notice = None;
    let mut dialog = None;
    match action {
        Action::Check => {
            match run_hourly_check(&HourlyCheckOptions {
                out_dir: Some(dir.into()),
                ..Default::default()
            }) {
                Ok(r) if r.skipped => notice = Some("Another hourly check is running".into()),
                Ok(r) if !r.warnings.is_empty() => {
                    notice = Some(format!("Last check · {} warning(s)", r.warnings.len()))
                }
                Ok(_) => {}
                Err(_) => notice = Some("Check failed · run Doctor or inspect the last run".into()),
            }
        }
        Action::Doctor => {
            let report = run_doctor(&DoctorOptions {
                out_dir: Some(dir.into()),
                ..Default::default()
            });
            notice = Some(format!(
                "Doctor · {} errors · {} warnings",
                report.errors, report.warnings
            ));
            dialog = Some(local_doctor_text(&report));
        }
        _ => unreachable!(),
    }
    Completion {
        snapshot: Some(collect_status(Some(dir))),
        notice,
        dialog,
    }
}

fn start_job(
    action: Action,
    dir: PathBuf,
    controller: &TrayController,
    events: Mailbox,
) -> io::Result<thread::JoinHandle<()>> {
    let Some(permit) = controller.begin() else {
        return Err(io::Error::other("Worker already running"));
    };
    thread::Builder::new()
        .name("throne-check".into())
        .spawn(move || {
            let done =
                std::panic::catch_unwind(|| job(action, &dir)).unwrap_or_else(|_| Completion {
                    snapshot: None,
                    notice: Some("Worker stopped unexpectedly".into()),
                    dialog: None,
                });
            events.send(Event::Done(permit, Box::new(done)));
        })
}

fn refresh_dashboard(
    snapshot: &mut StatusSnapshot,
    dir: &Path,
    next: Option<Instant>,
) -> io::Result<()> {
    *snapshot = collect_status(Some(dir));
    snapshot.scheduler.next_run_time = next.map(|t| {
        let remaining = t.saturating_duration_since(Instant::now());
        (chrono::Utc::now() + remaining)
            .format("%Y-%m-%d %H:%M UTC")
            .to_string()
    });
    write_status_dashboard(snapshot, Some(dir), None).map_err(io::Error::other)?;
    Ok(())
}

pub fn run() -> io::Result<()> {
    let Some(_instance) = single_instance(r"Local\ThroneSdrTraySingleInstance")? else {
        return Ok(());
    };
    let dir = resolve_out_dir(None);
    let mut snapshot = collect_status(Some(&dir));
    let (tx, rx) = mpsc::channel();
    EVENTS
        .set(tx)
        .map_err(|_| io::Error::other("Tray already initialized"))?;
    let window = Window::new()?;
    let mailbox = Mailbox(window.0 as usize);
    let mut controller = TrayController::default();
    let mut notice = None;
    let mut view = TrayViewModel::build(&snapshot, &controller, None);
    window.icon(&view, true)?;
    // Declare after Window so every exit joins both threads before DestroyWindow.
    let mut threads = Threads::new(mailbox)?;
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    'messages: loop {
        let result = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if result == 0 {
            break;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        while let Ok(event) = rx.try_recv() {
            let action = match event {
                Event::Menu if MENU.get() == MenuState::Pending => {
                    let _modal = Modal::enter();
                    if controller.quitting {
                        continue;
                    }
                    snapshot = collect_status(Some(&dir));
                    view = TrayViewModel::build(&snapshot, &controller, notice.as_deref());
                    window.menu(&view)
                }
                Event::Menu => continue,
                Event::Quit => Some(Action::Quit),
                Event::Restore => {
                    let _ = window.icon(&view, true);
                    continue;
                }
                Event::Tick if !controller.quitting => {
                    if !controller.busy() {
                        snapshot = collect_status(Some(&dir));
                    }
                    let run = controller.due(Instant::now());
                    threads.reschedule(controller.next);
                    run.then_some(Action::Check)
                }
                Event::Tick => None,
                Event::Done(permit, done) => {
                    threads.finish_worker();
                    drop(permit);
                    if controller.quitting {
                        break 'messages;
                    }
                    if let Some(new) = done.snapshot {
                        snapshot = new;
                    }
                    notice = done.notice;
                    if let Some(report) = done.dialog {
                        window.dialog(&report);
                    }
                    None
                }
            };
            match action {
                Some(Action::Quit) => {
                    if !controller.busy() {
                        break 'messages;
                    }
                    controller.quitting = true;
                    threads.schedule.take();
                }
                Some(Action::Toggle) => {
                    controller.toggle(Instant::now());
                    threads.reschedule(controller.next);
                }
                Some(task @ (Action::Check | Action::Doctor)) => {
                    match start_job(task, dir.clone(), &controller, mailbox) {
                        Ok(worker) => threads.worker = Some(worker),
                        Err(_) => notice = Some("Could not start worker".into()),
                    }
                }
                Some(Action::Dashboard) => {
                    if refresh_dashboard(&mut snapshot, &dir, controller.next)
                        .and_then(|_| open(&dir, true))
                        .is_err()
                    {
                        window.dialog(
                            "Could not create or open status.html in the local output folder.",
                        );
                    }
                }
                Some(Action::Folder) => {
                    if ensure_dir(&dir).is_err() || open(&dir, false).is_err() {
                        window.dialog("Could not open the local output folder.");
                    }
                }
                None => {}
            }
            view = TrayViewModel::build(&snapshot, &controller, notice.as_deref());
            if window.icon(&view, false).is_err() {
                let _ = window.icon(&view, true);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_icon_pixels_are_top_down_bgra() {
        use crate::model::Health;
        use windows_sys::Win32::Graphics::Gdi::{
            DeleteObject, GetDC, GetDIBits, ReleaseDC, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS,
        };
        let (mask, bgra) = icon_bits(Health::Healthy);
        let bar = (20 * 32 + 10) * 4;
        let green = (11 * 32 + 10) * 4;
        assert_eq!(&bgra[bar..bar + 4], &[255; 4]);
        assert_eq!(&bgra[green..green + 4], &[102, 173, 25, 255]);
        assert_ne!(mask[0] & 0x80, 0);
        // Read back the actual Win32 bitmap, requesting top-down rows.
        let mut pixels = [0u8; 4096];
        unsafe {
            let icon = create_icon(Health::Healthy);
            let mut info: ICONINFO = std::mem::zeroed();
            let ok = GetIconInfo(icon, &mut info);
            DestroyIcon(icon);
            assert_ne!(ok, 0);
            let mut bitmap: BITMAPINFO = std::mem::zeroed();
            bitmap.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bitmap.bmiHeader.biWidth = 32;
            bitmap.bmiHeader.biHeight = -32;
            bitmap.bmiHeader.biPlanes = 1;
            bitmap.bmiHeader.biBitCount = 32;
            let dc = GetDC(null_mut());
            let lines = GetDIBits(
                dc,
                info.hbmColor,
                0,
                32,
                pixels.as_mut_ptr().cast(),
                &mut bitmap,
                DIB_RGB_COLORS,
            );
            ReleaseDC(null_mut(), dc);
            DeleteObject(info.hbmColor);
            DeleteObject(info.hbmMask);
            assert_eq!(lines, 32);
        }
        assert_eq!(&pixels[bar..bar + 3], &[255; 3]);
        assert_eq!(&pixels[green..green + 3], &[102, 173, 25]);
    }

    #[test]
    fn instance_guard_rejects_duplicate_then_releases() {
        let name = format!(r"Local\ThroneTrayTest-{}", std::process::id());
        let first = single_instance(&name).unwrap().unwrap();
        assert!(single_instance(&name).unwrap().is_none());
        drop(first);
        assert!(single_instance(&name).unwrap().is_some());
    }

    #[test]
    fn tooltip_never_splits_a_surrogate_pair() {
        for (prefix, suffix) in [(125, "🛡"), (126, ""), (127, "")] {
            let text = "a".repeat(prefix);
            let tip = tooltip(&format!("{text}🛡x"));
            let len = tip.iter().position(|&n| n == 0).unwrap();
            assert_eq!(
                String::from_utf16(&tip[..len]).unwrap(),
                format!("{text}{suffix}")
            );
            assert_eq!(tip[127], 0);
        }
    }

    #[test]
    fn modal_gate_coalesces_pending_and_nested_clicks() {
        assert!(queue_menu());
        assert!(!queue_menu());
        {
            let _popup = Modal::enter();
            assert!(!queue_menu());
        }
        assert!(queue_menu());
        {
            let _dialog = Modal::enter();
            assert!(!queue_menu());
        }
        assert!(MENU.get() == MenuState::Idle);
    }

    #[test]
    fn early_return_joins_timer_and_worker_before_window_drop() {
        struct TestWindow(Receiver<&'static str>);
        impl Drop for TestWindow {
            fn drop(&mut self) {
                let mut finished: Vec<_> = self.0.try_iter().collect();
                finished.sort();
                assert_eq!(finished, ["timer", "worker"]);
            }
        }
        fn fail() -> io::Result<()> {
            let (done, finished) = mpsc::channel();
            let _window = TestWindow(finished);
            let (schedule, times) = mpsc::channel();
            let timer_done = done.clone();
            let _threads = Threads {
                schedule: Some(schedule),
                timer: Some(thread::spawn(move || {
                    scheduler(times, Mailbox(0));
                    timer_done.send("timer").unwrap();
                })),
                worker: Some(thread::spawn(move || {
                    thread::sleep(Duration::from_millis(20));
                    done.send("worker").unwrap();
                })),
            };
            Err(io::Error::other("simulated GetMessageW failure"))
        }
        assert!(fail().is_err());
    }

    #[test]
    fn hidden_window_allows_taskbar_created() {
        let window = Window::new().unwrap();
        let message = *TASKBAR.get().unwrap();
        assert_ne!(message, 0);
        let mut status = CHANGEFILTERSTRUCT {
            cbSize: std::mem::size_of::<CHANGEFILTERSTRUCT>() as u32,
            ExtStatus: 0,
        };
        let ok =
            unsafe { ChangeWindowMessageFilterEx(window.0, message, MSGFLT_ALLOW, &mut status) };
        assert_ne!(ok, 0);
        assert!(matches!(
            status.ExtStatus,
            MSGFLTINFO_ALREADYALLOWED_FORWND | MSGFLTINFO_ALLOWED_HIGHER
        ));
    }

    #[test]
    fn doctor_addresses_stay_local() {
        let detail = "Ethernet (192.0.2.3)";
        let report = throne_core::DoctorReport {
            ok: true,
            checked_at_utc: String::new(),
            errors: 0,
            warnings: 0,
            fixes: vec![],
            checks: vec![throne_core::DoctorCheck {
                id: "adapter".into(),
                label: "Adapter".into(),
                status: throne_core::CheckStatus::Ok,
                detail: detail.into(),
                fix: None,
            }],
        };
        let local = local_doctor_text(&report);
        assert!(local.contains(detail));
        assert!(!throne_core::redact_public_text(&local).contains(detail));
    }

    #[test]
    fn dashboard_refresh_picks_up_external_state_and_clears_stale_gui() {
        use throne_core::{HourlyRunStatus, HourlyState, HOURLY_STATE_FILE};
        let dir = std::env::temp_dir().join(format!("tray-refresh-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let mut snapshot = collect_status(Some(&dir));
        snapshot.throne_process.gui_stale = true;
        let state = HourlyState {
            schema_version: 1,
            updated_at_utc: "2000-01-01T00:00:00Z".into(),
            last_attempt_at_utc: "2000-01-01T00:00:00Z".into(),
            last_status: HourlyRunStatus::Degraded,
            run_count: 7,
            last_summary: None,
            history: vec![],
            nodes: Default::default(),
        };
        throne_core::write_hourly_state_atomic(&dir.join(HOURLY_STATE_FILE), &state).unwrap();
        refresh_dashboard(&mut snapshot, &dir, Some(Instant::now() + REFRESH)).unwrap();
        assert_eq!(snapshot.run_count, 7);
        assert!(!snapshot.throne_process.gui_stale);
        assert!(snapshot.scheduler.next_run_time.is_some());
        assert!(std::fs::read_to_string(dir.join("status.html"))
            .unwrap()
            .contains("Degraded"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn native_icons_can_be_created_and_released_without_a_window() {
        use crate::model::Health::*;
        for health in [Healthy, Degraded, NoNetwork, Empty, Checking] {
            let icon = create_icon(health);
            assert!(!icon.is_null());
            assert_ne!(unsafe { DestroyIcon(icon) }, 0);
        }
    }

    #[test]
    fn opener_rejects_non_local_or_missing_files_and_passes_metacharacters_as_data() {
        assert!(local_path(Path::new("relative"), false).is_err());
        assert!(local_path(Path::new(r"\\server\share"), false).is_err());
        let dir = std::env::temp_dir().join(format!("tray & test {}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(local_path(&dir, true).is_err());
        let path = dir.join("status.html");
        std::fs::write(&path, "test").unwrap();
        assert_eq!(
            local_path(&dir, true).unwrap().canonicalize().unwrap(),
            path.canonicalize().unwrap()
        );
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
