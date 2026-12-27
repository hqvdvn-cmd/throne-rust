//! Unified Windows desktop shell (WebView2 + hardened Win32 tray + background timers).
//!
//! All Win32 HWND, popup menu, and notification icon operations stay strictly on the
//! dedicated tray message-loop thread. Long-running IPC commands run off the WebView2
//! UI event loop through `AppService` so the interface never stalls.

use std::borrow::Cow;
use std::cell::Cell;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::json;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::windows::WindowExtWindows;
use tao::window::{Icon as WindowIcon, WindowBuilder};
use throne_cli::app_service::{
    extract_bounded_ipc_id, load_active_background_image, parse_ipc_envelope, AppService,
    AppStatePayload, CommandEffects, IpcCommand, IpcEnvelope, IpcReply, ProfileInput, ServiceError,
    MAX_IPC_ENVELOPE_BYTES,
};
use throne_core::{
    redact_public_text, resolve_out_dir, HourlyRunStatus, LiveProfile, LogLevel, VpnController,
    VpnState,
};
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, ChangeWindowMessageFilterEx, CreateIcon, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowW,
    GetCursorPos, GetMessageW, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SendMessageW, SetForegroundWindow, TrackPopupMenu, TranslateMessage,
    HICON, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, MF_CHECKED, MF_ENABLED,
    MF_GRAYED, MF_SEPARATOR, MF_UNCHECKED, MSG, MSGFLT_ALLOW, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_ENDSESSION, WM_LBUTTONUP, WM_NULL,
    WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SETICON, WNDCLASSW,
};
use wry::http::{
    header::{HeaderName, CONTENT_TYPE},
    Request, Response,
};
use wry::{NewWindowResponse, WebContext, WebView, WebViewBuilder};

const MUTEX_NAME: &str = "Local\\ThroneSdrAppSingleInstance";
const TRAY_CLASS: &str = "ThroneSdrUnifiedTrayWindow";
const TRAY_MESSAGE: u32 = WM_APP + 41;
const SHOW_MESSAGE: u32 = WM_APP + 42;
const TRAY_UPDATE_MESSAGE: u32 = WM_APP + 43;

const CSP_HEADER_VALUE: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'";

static TRAY_PROXY: OnceLock<EventLoopProxy<UiEvent>> = OnceLock::new();
static TASKBAR_MSG: OnceLock<u32> = OnceLock::new();
static TRAY_STATE: OnceLock<Arc<Mutex<TraySnapshot>>> = OnceLock::new();
static SHUTTING_DOWN: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static TRAY_RU: AtomicBool = AtomicBool::new(false);

thread_local! {
    static MENU_OPEN: Cell<bool> = const { Cell::new(false) };
}

const INDEX_HTML: &str = include_str!("../ui-dist/index.html");
const APP_CSS: &str = include_str!("../ui-dist/assets/app.css");
const APP_JS: &str = include_str!("../ui-dist/assets/app.js");

/// Pre-rendered owner-selected Icon #05 ("Faceted Crest") binary assets matching `assets/throne-sdr.ico`.
const WINDOW_ICON_64_RGBA: &[u8; 64 * 64 * 4] = include_bytes!("../assets/window-icon-64.rgba");
const TRAY_ICON_CONNECTED_32_RGBA: &[u8; 32 * 32 * 4] =
    include_bytes!("../assets/tray-connected-32.rgba");
const TRAY_ICON_CONNECTING_32_RGBA: &[u8; 32 * 32 * 4] =
    include_bytes!("../assets/tray-connecting-32.rgba");
const TRAY_ICON_DEGRADED_32_RGBA: &[u8; 32 * 32 * 4] =
    include_bytes!("../assets/tray-degraded-32.rgba");
const TRAY_ICON_ERROR_32_RGBA: &[u8; 32 * 32 * 4] =
    include_bytes!("../assets/tray-error-32.rgba");
const TRAY_ICON_DISCONNECTED_32_RGBA: &[u8; 32 * 32 * 4] =
    include_bytes!("../assets/tray-disconnected-32.rgba");

fn build_window_icon() -> Option<WindowIcon> {
    WindowIcon::from_rgba(WINDOW_ICON_64_RGBA.to_vec(), 64, 64).ok()
}

unsafe fn apply_window_resource_icons(hwnd: HWND) {
    let hinst = GetModuleHandleW(null());
    let res_id = 1usize as *const u16;
    let big = LoadImageW(hinst, res_id, IMAGE_ICON, 48, 48, LR_SHARED | LR_DEFAULTSIZE);
    if !big.is_null() {
        let _ = SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, big as LPARAM);
    }
    let small = LoadImageW(hinst, res_id, IMAGE_ICON, 16, 16, LR_SHARED);
    if !small.is_null() {
        let _ = SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, small as LPARAM);
    }
}

/// 5-color notification icon states matching VPN lifecycle + monitoring health.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TrayIconState {
    Connected,
    Connecting,
    Degraded,
    Error,
    Disconnected,
}

impl TrayIconState {
    fn rgba(self) -> [u8; 32 * 32 * 4] {
        match self {
            Self::Connected => *TRAY_ICON_CONNECTED_32_RGBA,
            Self::Connecting => *TRAY_ICON_CONNECTING_32_RGBA,
            Self::Degraded => *TRAY_ICON_DEGRADED_32_RGBA,
            Self::Error => *TRAY_ICON_ERROR_32_RGBA,
            Self::Disconnected => *TRAY_ICON_DISCONNECTED_32_RGBA,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TraySnapshot {
    icon: TrayIconState,
    vpn_state: VpnState,
    active_profile: LiveProfile,
    tun_enabled: bool,
    system_proxy_enabled: bool,
    auto_check_enabled: bool,
    auto_check_interval_min: u32,
    check_busy: bool,
    any_busy: bool,
    ru: bool,
}

impl Default for TraySnapshot {
    fn default() -> Self {
        Self {
            icon: TrayIconState::Disconnected,
            vpn_state: VpnState::Disconnected,
            active_profile: LiveProfile::Gaming,
            tun_enabled: false,
            system_proxy_enabled: true,
            auto_check_enabled: false,
            auto_check_interval_min: 60,
            check_busy: false,
            any_busy: false,
            ru: false,
        }
    }
}

impl TraySnapshot {
    fn from_service(service: &AppService, health_status: HourlyRunStatus) -> Self {
        let vpn = service.controller().snapshot();
        let settings = service.settings_snapshot();
        let busy = service.busy_snapshot();
        let any_busy = busy.benchmark
            || busy.hourly
            || busy.ping
            || busy.sdr
            || busy.doctor
            || busy.subscription
            || busy.connecting;
        let check_busy = busy.benchmark || busy.hourly || busy.ping;
        let ru = settings.lang.eq_ignore_ascii_case("ru");
        TRAY_RU.store(ru, Ordering::Relaxed);

        let icon = if matches!(vpn.state, VpnState::Connecting | VpnState::Stopping) || any_busy {
            TrayIconState::Connecting
        } else if matches!(vpn.state, VpnState::Error(_)) {
            TrayIconState::Error
        } else if matches!(vpn.state, VpnState::Connected) {
            TrayIconState::Connected
        } else {
            match health_status {
                HourlyRunStatus::NoNetwork => TrayIconState::Error,
                HourlyRunStatus::Degraded => TrayIconState::Degraded,
                HourlyRunStatus::Ok | HourlyRunStatus::Empty => TrayIconState::Disconnected,
            }
        };

        let active_profile = if matches!(vpn.state, VpnState::Connected | VpnState::Connecting) {
            vpn.active_profile
        } else {
            settings.selected_profile
        };

        Self {
            icon,
            vpn_state: vpn.state,
            active_profile,
            tun_enabled: settings.tun_enabled,
            system_proxy_enabled: settings.system_proxy_enabled,
            auto_check_enabled: settings.auto_check_enabled,
            auto_check_interval_min: settings.auto_check_interval_min,
            check_busy,
            any_busy,
            ru,
        }
    }

    fn profile_label(&self) -> &'static str {
        match (&self.active_profile, self.ru) {
            (LiveProfile::Gaming, true) => "Игры + Discord",
            (LiveProfile::Gaming, false) => "Gaming + Discord",
            (LiveProfile::Work, true) => "Рабочий стабильный",
            (LiveProfile::Work, false) => "Work Stable",
            (LiveProfile::AutoSelector, true) => "Авто-селектор",
            (LiveProfile::AutoSelector, false) => "Auto Selector",
            (LiveProfile::SingleNode { .. }, true) => "Выбранный узел",
            (LiveProfile::SingleNode { .. }, false) => "Single Node",
            (LiveProfile::Group { .. }, true) => "Группа узлов",
            (LiveProfile::Group { .. }, false) => "Custom Group",
        }
    }

    fn status_header(&self) -> String {
        match (&self.vpn_state, self.ru) {
            (VpnState::Connected, true) => format!("Подключено · {}", self.profile_label()),
            (VpnState::Connected, false) => format!("Connected · {}", self.profile_label()),
            (VpnState::Connecting, true) => "Подключение…".to_string(),
            (VpnState::Connecting, false) => "Connecting…".to_string(),
            (VpnState::Stopping, true) => "Отключение…".to_string(),
            (VpnState::Stopping, false) => "Disconnecting…".to_string(),
            (VpnState::Error(_), true) => "Ошибка VPN".to_string(),
            (VpnState::Error(_), false) => "VPN Error".to_string(),
            (VpnState::Disconnected, true) if self.any_busy => "Проверка…".to_string(),
            (VpnState::Disconnected, false) if self.any_busy => "Checking…".to_string(),
            (VpnState::Disconnected, true) => "Отключено".to_string(),
            (VpnState::Disconnected, false) => "Disconnected".to_string(),
        }
    }

    fn tooltip_text(&self) -> String {
        format!("Throne SDR · {}", self.status_header())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TrayAction {
    Connect,
    Disconnect,
    ProfileGaming,
    ProfileWork,
    ProfileAuto,
    ToggleTun,
    ToggleSystemProxy,
    CheckNow,
    ToggleAutoCheck,
    ShowWindow,
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TrayMenuItem {
    Header(String),
    Separator,
    Command {
        action: TrayAction,
        label: String,
        enabled: bool,
        checked: bool,
    },
}

fn build_tray_menu_items(snap: &TraySnapshot) -> Vec<TrayMenuItem> {
    let ru = snap.ru;
    let is_active = matches!(snap.vpn_state, VpnState::Connected | VpnState::Connecting);
    let stopping = matches!(snap.vpn_state, VpnState::Stopping);

    let (toggle_action, toggle_label) = if is_active {
        (
            TrayAction::Disconnect,
            if ru { "Отключить" } else { "Disconnect" },
        )
    } else {
        (
            TrayAction::Connect,
            if ru { "Подключить" } else { "Connect" },
        )
    };

    let auto_check_label = if ru {
        format!("Автопроверка каждые {}м", snap.auto_check_interval_min)
    } else {
        format!("Auto-check every {}m", snap.auto_check_interval_min)
    };

    vec![
        TrayMenuItem::Header(snap.status_header()),
        TrayMenuItem::Command {
            action: toggle_action,
            label: toggle_label.to_string(),
            enabled: !stopping,
            checked: false,
        },
        TrayMenuItem::Separator,
        TrayMenuItem::Command {
            action: TrayAction::ProfileGaming,
            label: if ru {
                "Игры + Discord".to_string()
            } else {
                "Gaming + Discord".to_string()
            },
            enabled: true,
            checked: matches!(snap.active_profile, LiveProfile::Gaming),
        },
        TrayMenuItem::Command {
            action: TrayAction::ProfileWork,
            label: if ru {
                "Рабочий стабильный".to_string()
            } else {
                "Work Stable".to_string()
            },
            enabled: true,
            checked: matches!(snap.active_profile, LiveProfile::Work),
        },
        TrayMenuItem::Command {
            action: TrayAction::ProfileAuto,
            label: if ru {
                "Авто-селектор".to_string()
            } else {
                "Auto Selector".to_string()
            },
            enabled: true,
            checked: matches!(snap.active_profile, LiveProfile::AutoSelector),
        },
        TrayMenuItem::Command {
            action: TrayAction::ToggleTun,
            label: if ru {
                "TUN режим".to_string()
            } else {
                "TUN Mode".to_string()
            },
            enabled: true,
            checked: snap.tun_enabled,
        },
        TrayMenuItem::Command {
            action: TrayAction::ToggleSystemProxy,
            label: if ru {
                "Системный прокси".to_string()
            } else {
                "System Proxy".to_string()
            },
            enabled: true,
            checked: snap.system_proxy_enabled,
        },
        TrayMenuItem::Separator,
        TrayMenuItem::Command {
            action: TrayAction::CheckNow,
            label: if ru {
                "Проверить сейчас".to_string()
            } else {
                "Check Now".to_string()
            },
            enabled: !snap.check_busy,
            checked: false,
        },
        TrayMenuItem::Command {
            action: TrayAction::ToggleAutoCheck,
            label: auto_check_label,
            enabled: true,
            checked: snap.auto_check_enabled,
        },
        TrayMenuItem::Separator,
        TrayMenuItem::Command {
            action: TrayAction::ShowWindow,
            label: if ru {
                "Показать окно".to_string()
            } else {
                "Show Window".to_string()
            },
            enabled: true,
            checked: false,
        },
        TrayMenuItem::Command {
            action: TrayAction::Quit,
            label: if ru {
                "Выйти".to_string()
            } else {
                "Quit".to_string()
            },
            enabled: true,
            checked: false,
        },
    ]
}

#[derive(Debug)]
enum UiEvent {
    IpcRaw(String),
    IpcOversized { id: Option<String> },
    TrayAction(TrayAction),
    AutoConnectOnStart,
    AutoCheckDue,
    PushTick,
    TaskComplete {
        from_tray: bool,
        reply: IpcReply,
        effects: CommandEffects,
    },
    Show,
    TrayQuit,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn tooltip(text: &str) -> [u16; 128] {
    let mut buf = [0u16; 128];
    let mut len = 0usize;
    for ch in text.chars() {
        if ch == '\0' || len + ch.len_utf16() >= buf.len() {
            break;
        }
        len += ch.encode_utf16(&mut buf[len..]).len();
    }
    buf
}

fn icon_bits(state: TrayIconState) -> ([u8; 128], [u8; 4096]) {
    let mut bgra = [0u8; 4096];
    let mut mask = [0u8; 128];
    for (n, p) in state.rgba().chunks_exact(4).enumerate() {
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

fn create_tray_icon(state: TrayIconState) -> HICON {
    // Both CreateIcon bitmaps use top-down rows. Color data is premultiplied BGRA.
    let (mask, bgra) = icon_bits(state);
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

unsafe fn apply_tray_icon(hwnd: HWND, snap: &TraySnapshot, add: bool) -> bool {
    let mut data: NOTIFYICONDATAW = std::mem::zeroed();
    data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = 1;
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    data.uCallbackMessage = TRAY_MESSAGE;
    data.szTip = tooltip(&snap.tooltip_text());
    data.hIcon = create_tray_icon(snap.icon);
    if data.hIcon.is_null() {
        return false;
    }
    // Shell_NotifyIconW copies the icon; destroy our GDI handle on both success and failure.
    let ok = Shell_NotifyIconW(if add { NIM_ADD } else { NIM_MODIFY }, &data) != 0;
    DestroyIcon(data.hIcon);
    ok
}

#[cfg(test)]
fn ui_asset(path: &str, out_dir: &Path) -> Response<Cow<'static, [u8]>> {
    ui_asset_with_service(path, out_dir, None)
}

fn ui_asset_with_service(
    path: &str,
    out_dir: &Path,
    service: Option<&AppService>,
) -> Response<Cow<'static, [u8]>> {
    let nosniff = HeaderName::from_static("x-content-type-options");
    let cache_control = HeaderName::from_static("cache-control");
    let (clean_path, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    match clean_path {
        "/" | "/index.html" => Response::builder()
            .header(CONTENT_TYPE, "text/html; charset=utf-8")
            .header(
                HeaderName::from_static("content-security-policy"),
                CSP_HEADER_VALUE,
            )
            .header(nosniff, "nosniff")
            .body(Cow::Borrowed(INDEX_HTML.as_bytes()))
            .expect("static html response"),
        "/assets/app.css" => Response::builder()
            .header(CONTENT_TYPE, "text/css; charset=utf-8")
            .header(nosniff, "nosniff")
            .body(Cow::Borrowed(APP_CSS.as_bytes()))
            .expect("static css response"),
        "/assets/app.js" => Response::builder()
            .header(CONTENT_TYPE, "text/javascript; charset=utf-8")
            .header(nosniff, "nosniff")
            .body(Cow::Borrowed(APP_JS.as_bytes()))
            .expect("static js response"),
        "/bg/active" => match load_active_background_image(out_dir) {
            Some((bytes, mime)) => Response::builder()
                .header(CONTENT_TYPE, mime)
                .header(nosniff, "nosniff")
                .header(cache_control, "no-store")
                .body(Cow::Owned(bytes))
                .expect("active background response"),
            None => Response::builder()
                .status(404)
                .header(nosniff, "nosniff")
                .header(cache_control, "no-store")
                .body(Cow::Borrowed(b"not found" as &'static [u8]))
                .expect("404 background response"),
        },
        "/proc-icon" => {
            let icon_bytes = service.and_then(|svc| {
                let raw_name = query.and_then(|q| {
                    url::form_urlencoded::parse(q.as_bytes())
                        .find(|(k, _)| k == "name")
                        .map(|(_, v)| v.into_owned())
                })?;
                if raw_name.contains(['\\', '/']) {
                    return None;
                }
                let png = svc.get_process_icon_png(&raw_name)?;
                if png.starts_with(b"\x89PNG\r\n\x1a\n") {
                    Some(png)
                } else {
                    None
                }
            });
            match icon_bytes {
                Some(bytes) => Response::builder()
                    .header(CONTENT_TYPE, "image/png")
                    .header(nosniff, "nosniff")
                    .header(cache_control, "private, max-age=300")
                    .body(Cow::Owned(bytes))
                    .expect("process icon response"),
                None => Response::builder()
                    .status(404)
                    .header(nosniff, "nosniff")
                    .header(cache_control, "no-store")
                    .body(Cow::Borrowed(b"not found" as &'static [u8]))
                    .expect("404 process icon response"),
            }
        }
        _ => Response::builder()
            .status(404)
            .header(nosniff, "nosniff")
            .body(Cow::Borrowed(b"not found" as &'static [u8]))
            .expect("404 response"),
    }
}

fn single_instance() -> Option<OwnedHandle> {
    let name = wide(MUTEX_NAME);
    unsafe {
        let handle = CreateMutexW(null(), 0, name.as_ptr());
        if handle.is_null() {
            return None;
        }
        let error = GetLastError();
        let guard = OwnedHandle::from_raw_handle(handle);
        if error == ERROR_ALREADY_EXISTS {
            let class = wide(TRAY_CLASS);
            let hwnd = FindWindowW(class.as_ptr(), null());
            if !hwnd.is_null() {
                let _ = PostMessageW(hwnd, SHOW_MESSAGE, 0, 0);
            }
            drop(guard);
            None
        } else {
            Some(guard)
        }
    }
}

fn current_tray_snapshot() -> TraySnapshot {
    TRAY_STATE
        .get()
        .and_then(|m| m.lock().ok().map(|g| g.clone()))
        .unwrap_or_default()
}

unsafe fn show_tray_menu(hwnd: HWND) -> Option<TrayAction> {
    if MENU_OPEN.with(|m| m.replace(true)) {
        return None;
    }

    let snap = current_tray_snapshot();
    let items = build_tray_menu_items(&snap);
    let menu = CreatePopupMenu();
    if menu.is_null() {
        MENU_OPEN.with(|m| m.set(false));
        return None;
    }

    for (index, item) in items.iter().enumerate() {
        let (flags, text) = match item {
            TrayMenuItem::Header(text) => (MF_GRAYED, text.as_str()),
            TrayMenuItem::Separator => (MF_SEPARATOR, ""),
            TrayMenuItem::Command {
                label,
                enabled,
                checked,
                ..
            } => {
                let state = if *enabled { MF_ENABLED } else { MF_GRAYED };
                let mark = if *checked { MF_CHECKED } else { MF_UNCHECKED };
                (state | mark, label.as_str())
            }
        };
        let label = wide(&text.replace('&', "&&"));
        let _ = AppendMenuW(menu, flags, index + 1, label.as_ptr());
    }

    let mut point = POINT { x: 0, y: 0 };
    let _ = GetCursorPos(&mut point);
    SetForegroundWindow(hwnd);
    let selected = TrackPopupMenu(
        menu,
        TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
        point.x,
        point.y,
        0,
        hwnd,
        null(),
    );
    DestroyMenu(menu);
    PostMessageW(hwnd, WM_NULL, 0, 0);
    MENU_OPEN.with(|m| m.set(false));

    let idx = (selected as usize).checked_sub(1)?;
    match items.get(idx) {
        Some(TrayMenuItem::Command {
            action,
            enabled: true,
            ..
        }) => Some(*action),
        _ => None,
    }
}

unsafe extern "system" fn tray_proc(hwnd: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if message == TRAY_MESSAGE {
        match l as u32 {
            WM_LBUTTONUP => {
                if let Some(proxy) = TRAY_PROXY.get() {
                    let _ = proxy.send_event(UiEvent::Show);
                }
            }
            WM_RBUTTONUP | WM_CONTEXTMENU => {
                if let Some(action) = show_tray_menu(hwnd) {
                    if let Some(proxy) = TRAY_PROXY.get() {
                        match action {
                            TrayAction::ShowWindow => {
                                let _ = proxy.send_event(UiEvent::Show);
                            }
                            TrayAction::Quit => {
                                let _ = proxy.send_event(UiEvent::TrayQuit);
                            }
                            other => {
                                let _ = proxy.send_event(UiEvent::TrayAction(other));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        return 0;
    }

    if message == TRAY_UPDATE_MESSAGE {
        let snap = current_tray_snapshot();
        if !apply_tray_icon(hwnd, &snap, false) {
            let _ = apply_tray_icon(hwnd, &snap, true);
        }
        return 0;
    }

    if message != 0 && Some(&message) == TASKBAR_MSG.get() {
        let snap = current_tray_snapshot();
        let _ = apply_tray_icon(hwnd, &snap, true);
        return 0;
    }

    if message == SHOW_MESSAGE {
        if let Some(proxy) = TRAY_PROXY.get() {
            let _ = proxy.send_event(UiEvent::Show);
        }
        return 0;
    }

    if message == WM_CLOSE {
        PostQuitMessage(0);
        return 0;
    }

    if message == WM_QUERYENDSESSION || message == WM_ENDSESSION {
        if let Some(flag) = SHUTTING_DOWN.get() {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(proxy) = TRAY_PROXY.get() {
            let _ = proxy.send_event(UiEvent::TrayQuit);
        }
        return if message == WM_QUERYENDSESSION { 1 } else { 0 };
    }

    DefWindowProcW(hwnd, message, w, l)
}

struct TrayThread {
    hwnd: isize,
    state: Arc<Mutex<TraySnapshot>>,
    join: Option<JoinHandle<()>>,
}

impl TrayThread {
    fn start(initial: TraySnapshot) -> std::io::Result<Self> {
        let state = TRAY_STATE
            .get_or_init(|| Arc::new(Mutex::new(initial.clone())))
            .clone();
        *state.lock().unwrap() = initial;

        let (ready_tx, ready_rx) = mpsc::channel::<std::io::Result<isize>>();
        let join = thread::Builder::new()
            .name("throne-tray".into())
            .spawn(move || unsafe {
                let taskbar = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
                if taskbar != 0 {
                    let _ = TASKBAR_MSG.set(taskbar);
                }

                let class = wide(TRAY_CLASS);
                let hinstance = GetModuleHandleW(null());
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(tray_proc),
                    hInstance: hinstance,
                    lpszClassName: class.as_ptr(),
                    ..std::mem::zeroed()
                };
                let _ = RegisterClassW(&wc);

                let hwnd = CreateWindowExW(
                    0,
                    class.as_ptr(),
                    class.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    null_mut(),
                    null_mut(),
                    hinstance,
                    null(),
                );
                if hwnd.is_null() {
                    let _ = ready_tx.send(Err(std::io::Error::last_os_error()));
                    return;
                }

                if taskbar != 0 {
                    // Allow Explorer's TaskbarCreated broadcast even when running elevated (TUN mode).
                    let _ = ChangeWindowMessageFilterEx(hwnd, taskbar, MSGFLT_ALLOW, null_mut());
                }

                let snap = current_tray_snapshot();
                let _ = apply_tray_icon(hwnd, &snap, true);
                let _ = ready_tx.send(Ok(hwnd as isize));

                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let mut del: NOTIFYICONDATAW = std::mem::zeroed();
                del.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                del.hWnd = hwnd;
                del.uID = 1;
                let _ = Shell_NotifyIconW(NIM_DELETE, &del);
                DestroyWindow(hwnd);
            })?;

        let hwnd = ready_rx
            .recv()
            .map_err(|_| std::io::Error::other("Tray thread exited before initialization"))??;
        Ok(Self {
            hwnd,
            state,
            join: Some(join),
        })
    }

    fn update(&self, snap: TraySnapshot) {
        let changed = {
            let mut guard = self.state.lock().unwrap();
            if *guard == snap {
                false
            } else {
                *guard = snap;
                true
            }
        };
        if changed && self.hwnd != 0 {
            unsafe {
                let _ = PostMessageW(self.hwnd as HWND, TRAY_UPDATE_MESSAGE, 0, 0);
            }
        }
    }

    fn stop(&mut self) {
        if self.hwnd != 0 {
            unsafe {
                let _ = PostMessageW(self.hwnd as HWND, WM_CLOSE, 0, 0);
            }
            self.hwnd = 0;
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for TrayThread {
    fn drop(&mut self) {
        self.stop();
    }
}

struct BackgroundTimers {
    shutdown: Arc<(Mutex<bool>, Condvar)>,
    auto_check: Option<JoinHandle<()>>,
    ticker: Option<JoinHandle<()>>,
}

impl BackgroundTimers {
    fn start(
        service: Arc<AppService>,
        proxy: EventLoopProxy<UiEvent>,
        window_visible: Arc<AtomicBool>,
    ) -> std::io::Result<Self> {
        let shutdown = Arc::new((Mutex::new(false), Condvar::new()));

        let ac_shutdown = Arc::clone(&shutdown);
        let ac_service = Arc::clone(&service);
        let ac_proxy = proxy.clone();
        let auto_check = thread::Builder::new()
            .name("throne-autocheck".into())
            .spawn(move || {
                let mut next_due: Option<Instant> = None;
                let mut last_enabled = false;
                loop {
                    let enabled = ac_service.auto_check_enabled();
                    let interval = ac_service.auto_check_interval();
                    let now = Instant::now();

                    if enabled && !last_enabled {
                        next_due = Some(now + interval);
                    } else if !enabled {
                        next_due = None;
                    }
                    last_enabled = enabled;

                    if let Some(due) = next_due {
                        if now >= due {
                            // Coalesce missed ticks after sleep; never queue duplicate checks.
                            next_due = Some(now + interval);
                            if !ac_service.is_check_busy() {
                                let _ = ac_proxy.send_event(UiEvent::AutoCheckDue);
                            }
                        }
                    }

                    let wait = next_due
                        .map(|t| t.saturating_duration_since(Instant::now()))
                        .unwrap_or(Duration::from_secs(15))
                        .min(Duration::from_secs(15));

                    let (lock, cvar) = &*ac_shutdown;
                    let guard = lock.lock().unwrap();
                    if *guard {
                        break;
                    }
                    let (guard, _) = cvar.wait_timeout(guard, wait).unwrap();
                    if *guard {
                        break;
                    }
                }
            })?;

        let tick_shutdown = Arc::clone(&shutdown);
        let tick_service = Arc::clone(&service);
        let ticker = thread::Builder::new()
            .name("throne-ui-tick".into())
            .spawn(move || {
                let mut last_state = tick_service.controller().snapshot().state;
                let mut last_busy = tick_service.any_busy();
                loop {
                    let (lock, cvar) = &*tick_shutdown;
                    let guard = lock.lock().unwrap();
                    if *guard {
                        break;
                    }
                    let (guard, _) = cvar.wait_timeout(guard, Duration::from_secs(1)).unwrap();
                    if *guard {
                        break;
                    }
                    drop(guard);

                    let current_state = tick_service.controller().snapshot().state;
                    let current_busy = tick_service.any_busy();
                    let state_changed = current_state != last_state || current_busy != last_busy;
                    last_state = current_state;
                    last_busy = current_busy;

                    // Send tick when UI window is visible, or when background VPN/busy state changed
                    // so the tray icon reflects unexpected crashes without waking WebView2.
                    if window_visible.load(Ordering::Acquire) || state_changed {
                        let _ = proxy.send_event(UiEvent::PushTick);
                    }
                }
            })?;

        Ok(Self {
            shutdown,
            auto_check: Some(auto_check),
            ticker: Some(ticker),
        })
    }

    fn stop(&mut self) {
        {
            let (lock, cvar) = &*self.shutdown;
            let mut stopped = lock.lock().unwrap();
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(h) = self.auto_check.take() {
            let _ = h.join();
        }
        if let Some(h) = self.ticker.take() {
            let _ = h.join();
        }
    }
}

impl Drop for BackgroundTimers {
    fn drop(&mut self) {
        self.stop();
    }
}

fn encode_js_string_literal(raw: &str) -> Option<String> {
    let quoted = serde_json::to_string(raw).ok()?;
    Some(
        quoted
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029"),
    )
}

fn build_reply_script(reply: &IpcReply) -> Option<String> {
    let text = serde_json::to_string(reply).ok()?;
    let quoted = encode_js_string_literal(&text)?;
    Some(format!(
        "window.__throneReceive && window.__throneReceive({quoted});"
    ))
}

fn build_event_script(event: &serde_json::Value) -> Option<String> {
    let text = serde_json::to_string(event).ok()?;
    let quoted = encode_js_string_literal(&text)?;
    Some(format!(
        "if (window.__throneEvent) {{ window.__throneEvent(JSON.parse({quoted})); }}"
    ))
}

fn oversized_ipc_responses_for_id(id: Option<String>) -> (IpcReply, Option<serde_json::Value>) {
    let err = ServiceError::new(
        "PAYLOAD_TOO_LARGE",
        format!(
            "IPC JSON envelope exceeds maximum size of {MAX_IPC_ENVELOPE_BYTES} bytes."
        ),
    );
    let notice = id.is_none().then(|| {
        json!({
            "type": "notice",
            "level": "error",
            "code": err.code.clone(),
            "message": err.message.clone(),
        })
    });
    let reply = IpcReply::err(id.unwrap_or_default(), err);
    (reply, notice)
}

fn send_reply(webview: &WebView, reply: &IpcReply) {
    if let Some(script) = build_reply_script(reply) {
        let _ = webview.evaluate_script(&script);
    }
}

fn push_ui_event(webview: &WebView, event: &serde_json::Value) {
    if let Some(script) = build_event_script(event) {
        let _ = webview.evaluate_script(&script);
    }
}

fn reply_contains_state(reply: &IpcReply) -> bool {
    extract_reply_state_value(reply).is_some()
}

fn extract_reply_state_value(reply: &IpcReply) -> Option<&serde_json::Value> {
    let serde_json::Value::Object(obj) = reply.payload.as_ref()? else {
        return None;
    };
    if let Some(inner) = obj.get("state") {
        return Some(inner);
    }
    if obj.contains_key("vpn") && obj.contains_key("settings") {
        return reply.payload.as_ref();
    }
    None
}

/// Replace any stale embedded `AppStatePayload` inside a completed background worker reply
/// with a fresh snapshot taken on the main UI thread so synchronous mutations are never
/// clobbered by older background snapshots.
fn refresh_reply_state(reply: &mut IpcReply, fresh: &AppStatePayload) {
    if !reply.ok {
        return;
    }
    let Ok(fresh_val) = serde_json::to_value(fresh) else {
        return;
    };
    let Some(serde_json::Value::Object(obj)) = reply.payload.as_mut() else {
        return;
    };
    if obj.contains_key("state") {
        obj.insert("state".to_string(), fresh_val);
    } else if obj.contains_key("vpn") && obj.contains_key("settings") {
        reply.payload = Some(fresh_val);
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_envelope(
    envelope: IpcEnvelope,
    from_tray: bool,
    service: &Arc<AppService>,
    proxy: &EventLoopProxy<UiEvent>,
    webview: &WebView,
    tray: &TrayThread,
    window_visible: &AtomicBool,
    workers: &mut Vec<JoinHandle<()>>,
    last_health: &mut HourlyRunStatus,
    last_log_seq: &mut u64,
) -> bool {
    dispatch_envelope_with_vpn_gen(
        envelope,
        from_tray,
        None,
        service,
        proxy,
        webview,
        tray,
        window_visible,
        workers,
        last_health,
        last_log_seq,
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_envelope_with_vpn_gen(
    envelope: IpcEnvelope,
    from_tray: bool,
    pre_reserved_vpn_gen: Option<u64>,
    service: &Arc<AppService>,
    proxy: &EventLoopProxy<UiEvent>,
    webview: &WebView,
    tray: &TrayThread,
    window_visible: &AtomicBool,
    workers: &mut Vec<JoinHandle<()>>,
    last_health: &mut HourlyRunStatus,
    last_log_seq: &mut u64,
) -> bool {
    if service.is_shutting_down() {
        if !from_tray {
            send_reply(
                webview,
                &IpcReply::err(
                    envelope.id,
                    ServiceError::new("SHUTTING_DOWN", "Application is shutting down."),
                ),
            );
        }
        return false;
    }

    workers.retain(|h| !h.is_finished());

    // SEC-16 / R3-01: Reserve VPN operation generation synchronously on the main UI thread at
    // command acceptance time BEFORE spawning the background worker so any subsequent disconnect,
    // switchProfile, or setTun deterministically supersedes an earlier queued/in-flight connect,
    // auto-connect, or setTun reconnect.
    let reserved_vpn_gen = pre_reserved_vpn_gen.or_else(|| {
        matches!(
            envelope.command,
            IpcCommand::Connect { .. }
                | IpcCommand::Disconnect
                | IpcCommand::SwitchProfile { .. }
                | IpcCommand::SetTun { .. }
        )
        .then(|| service.reserve_vpn_op_gen())
    });

    if envelope.command.runs_in_background() {
        let svc = Arc::clone(service);
        let p = proxy.clone();
        // Refresh tray immediately so busy/connecting icon appears without waiting for the task.
        tray.update(TraySnapshot::from_service(service, *last_health));
        let handle = thread::spawn(move || {
            let outcome = svc.execute_command_with_vpn_gen(envelope, reserved_vpn_gen);
            let _ = p.send_event(UiEvent::TaskComplete {
                from_tray,
                reply: outcome.reply,
                effects: outcome.effects,
            });
        });
        workers.push(handle);
        return false;
    }

    let outcome = service.execute_command_with_vpn_gen(envelope, reserved_vpn_gen);
    apply_outcome(
        from_tray,
        false,
        outcome.reply,
        outcome.effects,
        service,
        webview,
        tray,
        window_visible,
        last_health,
        last_log_seq,
    )
}

fn should_push_ui_state(
    broadcast_state: bool,
    window_visible: bool,
    from_tray: bool,
    from_background: bool,
    has_reply_state: bool,
) -> bool {
    broadcast_state && window_visible && (from_tray || from_background || !has_reply_state)
}

#[allow(clippy::too_many_arguments)]
fn apply_outcome(
    from_tray: bool,
    from_background: bool,
    mut reply: IpcReply,
    effects: CommandEffects,
    service: &AppService,
    webview: &WebView,
    tray: &TrayThread,
    window_visible: &AtomicBool,
    last_health: &mut HourlyRunStatus,
    last_log_seq: &mut u64,
) -> bool {
    let has_reply_state = reply_contains_state(&reply);
    // Only recompute `full_state()` on the main thread when:
    // - the reply came from a background worker (preventing stale snapshots from overwriting newer
    //   synchronous main-thread mutations), OR
    // - tray/UI needs a state refresh and the synchronous reply did not already include fresh state.
    // Synchronous UI commands that already built `AppStatePayload` on the main thread reuse it
    // directly without a second full parse/serialization round-trip.
    let need_fresh_state = if from_background {
        effects.refresh_tray || effects.broadcast_state || has_reply_state
    } else {
        (effects.refresh_tray || effects.broadcast_state) && !has_reply_state
    };
    let fresh_full = need_fresh_state.then(|| service.full_state());

    if let Some(ref full) = fresh_full {
        refresh_reply_state(&mut reply, full);
    }

    if !from_tray {
        send_reply(webview, &reply);
    }

    if effects.refresh_tray || effects.broadcast_state {
        if let Some(ref full) = fresh_full {
            *last_health = full.status.status;
            if let Some(last) = full.logs.last() {
                *last_log_seq = (*last_log_seq).max(last.seq);
            }
        } else if let Some(state_val) = extract_reply_state_value(&reply) {
            if let Some(status_str) = state_val
                .get("status")
                .and_then(|s| s.get("status"))
                .and_then(serde_json::Value::as_str)
            {
                if let Ok(parsed) = serde_json::from_value::<HourlyRunStatus>(json!(status_str)) {
                    *last_health = parsed;
                }
            }
            if let Some(seq) = state_val
                .get("logs")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.last())
                .and_then(|l| l.get("seq"))
                .and_then(serde_json::Value::as_u64)
            {
                *last_log_seq = (*last_log_seq).max(seq);
            }
        }
        tray.update(TraySnapshot::from_service(service, *last_health));

        // Skip pushing a duplicate full-state event back to the WebView only for synchronous
        // WebView-originated commands that just received the fresh state inside `send_reply`.
        // Background commands still broadcast so long runs (>300s frontend timeout) update the UI.
        let need_ui_push = should_push_ui_state(
            effects.broadcast_state,
            window_visible.load(Ordering::Acquire),
            from_tray,
            from_background,
            has_reply_state,
        );
        if need_ui_push {
            if let Some(full) = fresh_full {
                push_ui_event(
                    webview,
                    &json!({
                        "type": "state",
                        "state": full,
                    }),
                );
            } else if let Some(state_val) = extract_reply_state_value(&reply) {
                push_ui_event(
                    webview,
                    &json!({
                        "type": "state",
                        "state": state_val,
                    }),
                );
            }
        }
    }

    if from_tray && !reply.ok && window_visible.load(Ordering::Acquire) {
        push_ui_event(
            webview,
            &json!({
                "type": "notice",
                "level": "error",
                "code": reply.code,
                "message": reply.error,
            }),
        );
    }

    effects.quit_app
}

fn tray_action_to_envelope(action: TrayAction, service: &AppService) -> Option<IpcEnvelope> {
    let settings = service.settings_snapshot();
    let command = match action {
        TrayAction::Connect => IpcCommand::Connect {
            profile: None,
            config_sig: None,
            group_id: None,
        },
        TrayAction::Disconnect => IpcCommand::Disconnect,
        TrayAction::ProfileGaming => IpcCommand::SwitchProfile {
            profile: ProfileInput::Structured(LiveProfile::Gaming),
            config_sig: None,
            group_id: None,
        },
        TrayAction::ProfileWork => IpcCommand::SwitchProfile {
            profile: ProfileInput::Structured(LiveProfile::Work),
            config_sig: None,
            group_id: None,
        },
        TrayAction::ProfileAuto => IpcCommand::SwitchProfile {
            profile: ProfileInput::Structured(LiveProfile::AutoSelector),
            config_sig: None,
            group_id: None,
        },
        TrayAction::ToggleTun => IpcCommand::SetTun {
            enabled: !settings.tun_enabled,
        },
        TrayAction::ToggleSystemProxy => IpcCommand::SetSystemProxy {
            enabled: !settings.system_proxy_enabled,
        },
        TrayAction::CheckNow => IpcCommand::RunHourly,
        TrayAction::ToggleAutoCheck => IpcCommand::SetAutoCheck {
            enabled: !settings.auto_check_enabled,
        },
        TrayAction::ShowWindow | TrayAction::Quit => return None,
    };

    Some(IpcEnvelope {
        id: "tray".to_string(),
        command,
    })
}

pub fn run(minimized: bool) -> std::io::Result<()> {
    let Some(instance_guard) = single_instance() else {
        return Ok(());
    };

    let out_dir = resolve_out_dir(None);
    let controller = Arc::new(VpnController::new());
    let service = Arc::new(AppService::new(out_dir, controller));
    let shutting_down = service.shutdown_flag();
    let _ = SHUTTING_DOWN.set(Arc::clone(&shutting_down));

    let mut pending_startup_notice: Option<String> = match service.recover_stale_proxy() {
        Ok(_) => None,
        Err(err) => Some(redact_public_text(&format!(
            "Failed to recover stale system proxy settings (backup kept for retry): {err}"
        ))),
    };
    service
        .controller()
        .push_log(LogLevel::Info, "Throne SDR desktop engine initialized.");

    let initial_full = service.full_state();
    let initial_settings = service.settings_snapshot();
    let start_hidden = minimized || initial_settings.start_minimized;
    let mut last_health = initial_full.status.status;
    let mut last_log_seq = initial_full.logs.last().map(|l| l.seq).unwrap_or(0);

    let event_loop = EventLoopBuilder::<UiEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let _ = TRAY_PROXY.set(proxy.clone());

    let mut window_builder = WindowBuilder::new()
        .with_title("Throne SDR")
        .with_inner_size(tao::dpi::LogicalSize::new(1120.0, 740.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(880.0, 600.0))
        .with_visible(!start_hidden);
    if let Some(icon) = build_window_icon() {
        window_builder = window_builder.with_window_icon(Some(icon));
    }
    let window = window_builder
        .build(&event_loop)
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    unsafe {
        apply_window_resource_icons(window.hwnd() as HWND);
    }

    let data_dir = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("throne-sdr-toolkit")
        .join("webview2");
    std::fs::create_dir_all(&data_dir)?;
    let mut context = WebContext::new(Some(data_dir));

    let ipc_proxy = proxy.clone();
    let protocol_out_dir = service.out_dir().to_path_buf();
    let protocol_service = Arc::clone(&service);
    let builder = WebViewBuilder::new_with_web_context(&mut context)
        .with_custom_protocol("throne".into(), move |_id, request: Request<Vec<u8>>| {
            let path_and_query = request
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or_else(|| request.uri().path());
            ui_asset_with_service(path_and_query, &protocol_out_dir, Some(&protocol_service))
        })
        .with_url("throne://localhost/index.html")
        .with_devtools(cfg!(debug_assertions))
        .with_navigation_handler(|url| {
            url.starts_with("throne://")
                || url.starts_with("http://throne.localhost/")
                || url.starts_with("https://throne.localhost/")
        })
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_ipc_handler(move |request| {
            let body = request.body();
            if body.len() > MAX_IPC_ENVELOPE_BYTES {
                let id = extract_bounded_ipc_id(body);
                let _ = ipc_proxy.send_event(UiEvent::IpcOversized { id });
            } else {
                let _ = ipc_proxy.send_event(UiEvent::IpcRaw(body.to_string()));
            }
        });

    let webview = builder
        .build(&window)
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    let window_visible = Arc::new(AtomicBool::new(!start_hidden));
    let mut tray = TrayThread::start(TraySnapshot::from_service(&service, last_health))?;
    let mut timers =
        BackgroundTimers::start(Arc::clone(&service), proxy.clone(), Arc::clone(&window_visible))?;

    if initial_settings.auto_connect_on_start && service.has_nodes() {
        let _ = proxy.send_event(UiEvent::AutoConnectOnStart);
    }

    let mut instance_guard = Some(instance_guard);
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let mut quitting = false;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(UiEvent::Show) => {
                if quitting || shutting_down.load(Ordering::Acquire) {
                    return;
                }
                window.set_visible(true);
                window.set_focus();
                window_visible.store(true, Ordering::Release);
                let full = service.full_state();
                last_health = full.status.status;
                if let Some(last) = full.logs.last() {
                    last_log_seq = last_log_seq.max(last.seq);
                }
                tray.update(TraySnapshot::from_service(&service, last_health));
                push_ui_event(&webview, &json!({ "type": "state", "state": full }));
                if let Some(msg) = pending_startup_notice.take() {
                    push_ui_event(
                        &webview,
                        &json!({
                            "type": "notice",
                            "level": "error",
                            "code": "STALE_PROXY_RECOVERY_FAILED",
                            "message": msg,
                        }),
                    );
                }
            }
            Event::UserEvent(UiEvent::TrayQuit) => {
                if quitting {
                    return;
                }
                quitting = true;
                service.begin_shutdown();
                window_visible.store(false, Ordering::Release);
                timers.stop();
                let _ = service.disconnect();
                for handle in workers.drain(..) {
                    let _ = handle.join();
                }
                let _ = service.disconnect();
                tray.stop();
                instance_guard.take();
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UiEvent::IpcOversized { id }) => {
                let (reply, notice) = oversized_ipc_responses_for_id(id);
                send_reply(&webview, &reply);
                if let Some(ev) = notice {
                    push_ui_event(&webview, &ev);
                }
            }
            Event::UserEvent(UiEvent::IpcRaw(raw)) => {
                if quitting || shutting_down.load(Ordering::Acquire) {
                    send_reply(
                        &webview,
                        &IpcReply::err(
                            "",
                            ServiceError::new("SHUTTING_DOWN", "Application is shutting down."),
                        ),
                    );
                    return;
                }
                match parse_ipc_envelope(&raw) {
                    Ok(envelope) => {
                        let is_hydration = matches!(envelope.command, IpcCommand::GetFullState);
                        let should_quit = dispatch_envelope(
                            envelope,
                            false,
                            &service,
                            &proxy,
                            &webview,
                            &tray,
                            &window_visible,
                            &mut workers,
                            &mut last_health,
                            &mut last_log_seq,
                        );
                        if is_hydration && window_visible.load(Ordering::Acquire) {
                            if let Some(msg) = pending_startup_notice.take() {
                                push_ui_event(
                                    &webview,
                                    &json!({
                                        "type": "notice",
                                        "level": "error",
                                        "code": "STALE_PROXY_RECOVERY_FAILED",
                                        "message": msg,
                                    }),
                                );
                            }
                        }
                        if should_quit {
                            let _ = proxy.send_event(UiEvent::TrayQuit);
                        }
                    }
                    Err((id, err)) => {
                        send_reply(&webview, &IpcReply::err(id, err));
                    }
                }
            }
            Event::UserEvent(UiEvent::TrayAction(action)) => {
                if quitting || shutting_down.load(Ordering::Acquire) {
                    return;
                }
                if let Some(envelope) = tray_action_to_envelope(action, &service) {
                    let should_quit = dispatch_envelope(
                        envelope,
                        true,
                        &service,
                        &proxy,
                        &webview,
                        &tray,
                        &window_visible,
                        &mut workers,
                        &mut last_health,
                        &mut last_log_seq,
                    );
                    if should_quit {
                        let _ = proxy.send_event(UiEvent::TrayQuit);
                    }
                }
            }
            Event::UserEvent(UiEvent::AutoConnectOnStart) => {
                if quitting {
                    return;
                }
                let Some(auto_gen) = service.try_reserve_auto_connect_gen() else {
                    return;
                };
                let envelope = IpcEnvelope {
                    id: "auto-connect".to_string(),
                    command: IpcCommand::Connect {
                        profile: None,
                        config_sig: None,
                        group_id: None,
                    },
                };
                let _ = dispatch_envelope_with_vpn_gen(
                    envelope,
                    true,
                    Some(auto_gen),
                    &service,
                    &proxy,
                    &webview,
                    &tray,
                    &window_visible,
                    &mut workers,
                    &mut last_health,
                    &mut last_log_seq,
                );
            }
            Event::UserEvent(UiEvent::AutoCheckDue) => {
                if quitting || shutting_down.load(Ordering::Acquire) {
                    return;
                }
                let envelope = IpcEnvelope {
                    id: "auto-check".to_string(),
                    command: IpcCommand::RunHourly,
                };
                let _ = dispatch_envelope(
                    envelope,
                    true,
                    &service,
                    &proxy,
                    &webview,
                    &tray,
                    &window_visible,
                    &mut workers,
                    &mut last_health,
                    &mut last_log_seq,
                );
            }
            Event::UserEvent(UiEvent::PushTick) => {
                if quitting || shutting_down.load(Ordering::Acquire) {
                    return;
                }
                workers.retain(|h| !h.is_finished());
                tray.update(TraySnapshot::from_service(&service, last_health));
                if window_visible.load(Ordering::Acquire) {
                    let vpn = service.controller().snapshot();
                    let logs = service.controller().logs_since(last_log_seq, 200);
                    if let Some(last) = logs.last() {
                        last_log_seq = last.seq;
                    }
                    push_ui_event(
                        &webview,
                        &json!({
                            "type": "tick",
                            "vpn": vpn,
                            "logs": logs,
                            "busy": service.busy_snapshot(),
                            "connectionsCount": vpn.active_connections_count,
                            "lastLogSeq": last_log_seq,
                        }),
                    );
                }
            }
            Event::UserEvent(UiEvent::TaskComplete {
                from_tray,
                reply,
                effects,
            }) => {
                workers.retain(|h| !h.is_finished());
                if quitting || shutting_down.load(Ordering::Acquire) {
                    return;
                }
                let should_quit = apply_outcome(
                    from_tray,
                    true,
                    reply,
                    effects,
                    &service,
                    &webview,
                    &tray,
                    &window_visible,
                    &mut last_health,
                    &mut last_log_seq,
                );
                if should_quit {
                    let _ = proxy.send_event(UiEvent::TrayQuit);
                }
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if service.settings_snapshot().minimize_to_tray_on_close {
                    window.set_visible(false);
                    window_visible.store(false, Ordering::Release);
                } else {
                    let _ = proxy.send_event(UiEvent::TrayQuit);
                }
            }
            _ => {}
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Graphics::Gdi::{
        DeleteObject, GetDC, GetDIBits, ReleaseDC, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetIconInfo, ICONINFO};

    #[test]
    fn tray_icon_pixels_are_5_color_top_down_bgra() {
        // Lower-right status badge center in the 32x32 Icon #05 tray assets.
        let dot = (26 * 32 + 26) * 4;

        for (state, rgb) in [
            (TrayIconState::Connected, [34u8, 197, 94]),
            (TrayIconState::Connecting, [59, 130, 246]),
            (TrayIconState::Degraded, [245, 158, 11]),
            (TrayIconState::Error, [239, 68, 68]),
            (TrayIconState::Disconnected, [100, 116, 139]),
        ] {
            let (mask, bgra) = icon_bits(state);
            assert_eq!(&bgra[dot..dot + 4], &[rgb[2], rgb[1], rgb[0], 255]);
            assert_eq!(bgra[3], 0, "top-left corner must stay transparent");
            assert_ne!(mask[0] & 0x80, 0);

            let mut pixels = [0u8; 4096];
            unsafe {
                let icon = create_tray_icon(state);
                assert!(!icon.is_null());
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
            assert_eq!(&pixels[dot..dot + 3], &[rgb[2], rgb[1], rgb[0]]);
        }
    }

    #[test]
    fn tooltip_never_splits_surrogate_pair() {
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
    fn ui_asset_sets_strict_csp_and_nosniff_headers() {
        let empty_dir = std::env::temp_dir().join(format!(
            "throne-desktop-ui-asset-empty-{}",
            std::process::id()
        ));
        let html = ui_asset("/index.html", &empty_dir);
        let csp = html
            .headers()
            .get("content-security-policy")
            .expect("CSP header present")
            .to_str()
            .unwrap();
        assert_eq!(csp, CSP_HEADER_VALUE);
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("style-src 'self'"));
        assert!(csp.contains("img-src 'self' data:"));
        assert!(csp.contains("font-src 'self'"));
        assert!(csp.contains("connect-src 'none'"));
        assert!(csp.contains("object-src 'none'"));
        assert!(csp.contains("base-uri 'none'"));
        assert!(csp.contains("form-action 'none'"));
        assert!(!csp.contains("unsafe-inline"));
        assert!(!csp.contains("unsafe-eval"));
        assert_eq!(
            html.headers()
                .get("x-content-type-options")
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );

        let html_body = std::str::from_utf8(html.body().as_ref()).unwrap();
        assert!(html_body.contains("./assets/app.js"));
        assert!(html_body.contains("./assets/app.css"));

        let js = ui_asset("/assets/app.js", &empty_dir);
        assert_eq!(js.status(), 200);
        assert_eq!(
            js.headers()
                .get("x-content-type-options")
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );

        let css = ui_asset("/assets/app.css", &empty_dir);
        assert_eq!(css.status(), 200);
        assert_eq!(
            css.headers()
                .get("x-content-type-options")
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );

        assert_eq!(ui_asset("/styles.css", &empty_dir).status(), 404);
    }

    #[test]
    fn js_script_escaping_escapes_unicode_line_and_paragraph_separators() {
        let raw_with_separators = "line1\u{2028}line2\u{2029}end";
        let reply = IpcReply::ok("r1", json!({ "msg": raw_with_separators }));
        let reply_script = build_reply_script(&reply).expect("reply script");
        assert!(!reply_script.contains('\u{2028}'));
        assert!(!reply_script.contains('\u{2029}'));
        assert!(reply_script.contains("\\u2028"));
        assert!(reply_script.contains("\\u2029"));

        let event = json!({ "type": "notice", "message": raw_with_separators });
        let event_script = build_event_script(&event).expect("event script");
        assert!(!event_script.contains('\u{2028}'));
        assert!(!event_script.contains('\u{2029}'));
        assert!(event_script.contains("\\u2028"));
        assert!(event_script.contains("\\u2029"));
    }

    #[test]
    fn refresh_reply_state_replaces_stale_worker_snapshots_with_fresh_main_thread_state() {
        let tmp = std::env::temp_dir().join(format!(
            "throne-desktop-refresh-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let controller = Arc::new(VpnController::with_dependencies(
            Arc::new(throne_core::RealSingBoxLauncher),
            throne_core::SystemProxyManager::with_backend(Arc::new(
                throne_core::MemoryProxyRegistry::default(),
            )),
            Arc::new(|| false),
            Duration::from_millis(20),
            Duration::from_millis(100),
        ));
        let service = AppService::new_isolated(tmp.clone(), controller, None);

        let stale_state = service.full_state();
        assert_eq!(stale_state.settings.lang, "en");

        // Synchronous mutation happens on the main thread while a background worker holds `stale_state`.
        service.set_language("ru").unwrap();
        let fresh_state = service.full_state();
        assert_eq!(fresh_state.settings.lang, "ru");

        // Case 1: Direct AppStatePayload reply (e.g., connect / switchProfile)
        let mut direct_reply =
            IpcReply::ok("w1", serde_json::to_value(&stale_state).unwrap());
        refresh_reply_state(&mut direct_reply, &fresh_state);
        assert_eq!(direct_reply.payload.unwrap()["settings"]["lang"], "ru");

        // Case 2: Envelope with { summary, state } (e.g., runHourly / importNodesText)
        let mut wrapped_reply = IpcReply::ok(
            "w2",
            json!({
                "summary": { "importedCount": 3 },
                "state": stale_state,
            }),
        );
        refresh_reply_state(&mut wrapped_reply, &fresh_state);
        let payload = wrapped_reply.payload.unwrap();
        assert_eq!(payload["summary"]["importedCount"], 3);
        assert_eq!(payload["state"]["settings"]["lang"], "ru");

        // Case 3: Non-state reply (e.g., clearLogs) is untouched
        let mut non_state_reply = IpcReply::ok("w3", json!({ "cleared": true }));
        refresh_reply_state(&mut non_state_reply, &fresh_state);
        assert_eq!(non_state_reply.payload.unwrap(), json!({ "cleared": true }));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tray_menu_reflects_en_ru_and_checked_state() {
        let snap_en = TraySnapshot {
            icon: TrayIconState::Connected,
            vpn_state: VpnState::Connected,
            active_profile: LiveProfile::Work,
            tun_enabled: true,
            system_proxy_enabled: false,
            auto_check_enabled: true,
            auto_check_interval_min: 60,
            check_busy: false,
            any_busy: false,
            ru: false,
        };
        let items_en = build_tray_menu_items(&snap_en);
        assert!(matches!(
            &items_en[0],
            TrayMenuItem::Header(h) if h == "Connected · Work Stable"
        ));
        assert!(items_en.iter().any(|i| matches!(
            i,
            TrayMenuItem::Command { action: TrayAction::Disconnect, label, enabled: true, .. } if label == "Disconnect"
        )));
        assert!(items_en.iter().any(|i| matches!(
            i,
            TrayMenuItem::Command { action: TrayAction::ProfileWork, checked: true, .. }
        )));
        assert!(items_en.iter().any(|i| matches!(
            i,
            TrayMenuItem::Command { action: TrayAction::ToggleTun, checked: true, .. }
        )));
        assert!(items_en.iter().any(|i| matches!(
            i,
            TrayMenuItem::Command { action: TrayAction::ToggleAutoCheck, checked: true, label, .. } if label == "Auto-check every 60m"
        )));

        let snap_ru = TraySnapshot {
            ru: true,
            vpn_state: VpnState::Disconnected,
            active_profile: LiveProfile::Gaming,
            check_busy: true,
            ..snap_en
        };
        let items_ru = build_tray_menu_items(&snap_ru);
        assert!(matches!(
            &items_ru[0],
            TrayMenuItem::Header(h) if h == "Отключено"
        ));
        assert!(items_ru.iter().any(|i| matches!(
            i,
            TrayMenuItem::Command { action: TrayAction::Connect, label, .. } if label == "Подключить"
        )));
        assert!(items_ru.iter().any(|i| matches!(
            i,
            TrayMenuItem::Command { action: TrayAction::CheckNow, enabled: false, label, .. } if label == "Проверить сейчас"
        )));
    }

    #[test]
    fn oversized_ipc_envelope_extracts_bounded_id_or_emits_notice() {
        // R2-C7: Oversized envelope with `"id"` in first 512 bytes carries matching id in IpcReply::Err.
        let huge_with_id = format!(
            r#"{{"id":"req-oversized-42","cmd":"importNodesText","payload":{{"text":"{}"}}}}"#,
            "A".repeat(MAX_IPC_ENVELOPE_BYTES + 128)
        );
        let extracted = extract_bounded_ipc_id(&huge_with_id);
        assert_eq!(extracted.as_deref(), Some("req-oversized-42"));
        let (reply, notice) = oversized_ipc_responses_for_id(extracted);
        assert!(!reply.ok);
        assert_eq!(reply.id, "req-oversized-42");
        assert_eq!(reply.code.as_deref(), Some("PAYLOAD_TOO_LARGE"));
        assert!(notice.is_none());

        // When `"id"` is missing or appears past the 512-byte scan cap, emit a `notice` event
        // alongside the empty-id error reply so the UI never hangs silently.
        let huge_late_id = format!(
            r#"{{"pad":"{}","id":"too-late-id","cmd":"importNodesText","payload":{{}}}}"#,
            "ю".repeat(400) // multibyte UTF-8 crossing byte 512 boundary safely
        );
        let missing = extract_bounded_ipc_id(&huge_late_id);
        assert!(missing.is_none());
        let (reply_missing, notice_missing) = oversized_ipc_responses_for_id(missing);
        assert!(!reply_missing.ok);
        assert_eq!(reply_missing.id, "");
        assert_eq!(reply_missing.code.as_deref(), Some("PAYLOAD_TOO_LARGE"));
        let notice_ev = notice_missing.expect("notice push event required when id is unknown");
        assert_eq!(notice_ev["type"], "notice");
        assert_eq!(notice_ev["code"], "PAYLOAD_TOO_LARGE");

        // R2-C7: Nested `"id":"sub-1"` inside payload must NOT be extracted as root id.
        let nested_sub_id = format!(
            r#"{{"cmd":"saveSettings","payload":{{"subscriptionUrls":[{{"id":"sub-1"}}],"blob":"{}"}}}}"#,
            "B".repeat(MAX_IPC_ENVELOPE_BYTES + 64)
        );
        let nested_extracted = extract_bounded_ipc_id(&nested_sub_id);
        assert!(nested_extracted.is_none());
        let (_, nested_notice) = oversized_ipc_responses_for_id(nested_extracted);
        assert_eq!(nested_notice.unwrap()["code"], "PAYLOAD_TOO_LARGE");
    }

    #[test]
    fn ui_asset_serves_validated_active_background_and_strips_cache_bust_query() {
        let tmp = std::env::temp_dir().join(format!(
            "throne-desktop-bg-asset-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let bg_dir = tmp.join("backgrounds");
        std::fs::create_dir_all(&bg_dir).unwrap();

        // 1. Missing active background -> 404 with nosniff + no-store.
        let missing = ui_asset("/bg/active?v=1", &tmp);
        assert_eq!(missing.status(), 404);
        assert_eq!(
            missing.headers().get("x-content-type-options").unwrap().to_str().unwrap(),
            "nosniff"
        );
        assert_eq!(
            missing.headers().get("cache-control").unwrap().to_str().unwrap(),
            "no-store"
        );

        // 2. Valid PNG served with exact Content-Type + nosniff + no-store (query stripped).
        let png_bytes = b"\x89PNG\r\n\x1a\nPNGDATA".to_vec();
        std::fs::write(bg_dir.join("active.png"), &png_bytes).unwrap();
        let resp_png = ui_asset("/bg/active?v=42", &tmp);
        assert_eq!(resp_png.status(), 200);
        assert_eq!(
            resp_png.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap(),
            "image/png"
        );
        assert_eq!(
            resp_png.headers().get("x-content-type-options").unwrap().to_str().unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp_png.headers().get("cache-control").unwrap().to_str().unwrap(),
            "no-store"
        );
        assert_eq!(resp_png.body().as_ref(), png_bytes.as_slice());

        // 3. Valid JPEG served with image/jpeg.
        std::fs::remove_file(bg_dir.join("active.png")).unwrap();
        let jpg_bytes = b"\xFF\xD8\xFF\xE0JPGDATA".to_vec();
        std::fs::write(bg_dir.join("active.jpg"), &jpg_bytes).unwrap();
        let resp_jpg = ui_asset("/bg/active?v=43", &tmp);
        assert_eq!(resp_jpg.status(), 200);
        assert_eq!(
            resp_jpg.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap(),
            "image/jpeg"
        );
        assert_eq!(resp_jpg.body().as_ref(), jpg_bytes.as_slice());

        // 4. Tampered non-image bytes placed at active.jpg -> rejected with 404.
        std::fs::write(bg_dir.join("active.jpg"), b"<script>alert(1)</script>").unwrap();
        let resp_bad = ui_asset("/bg/active", &tmp);
        assert_eq!(resp_bad.status(), 404);

        // 5. Path traversal outside /bg/active -> 404.
        let resp_trav = ui_asset("/bg/../app-settings.json", &tmp);
        assert_eq!(resp_trav.status(), 404);

        // 6. NTFS junction replacing backgrounds dir -> rejected with 404.
        let ext_dir = std::env::temp_dir().join(format!(
            "throne-desktop-bg-ext-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&ext_dir);
        std::fs::create_dir_all(&ext_dir).unwrap();
        std::fs::write(ext_dir.join("active.png"), &png_bytes).unwrap();
        std::fs::remove_dir_all(&bg_dir).unwrap();
        let status = std::process::Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &bg_dir.display().to_string(),
                &ext_dir.display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let resp_junc = ui_asset("/bg/active?v=99", &tmp);
        assert_eq!(resp_junc.status(), 404);
        let _ = std::fs::remove_dir(&bg_dir);
        let _ = std::fs::remove_dir_all(&ext_dir);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn app_window_icon_rgba_embeds_faceted_crest_and_builds_tao_icon() {
        assert_eq!(WINDOW_ICON_64_RGBA.len(), 64 * 64 * 4);
        // Corner pixel outside crest must be fully transparent.
        assert_eq!(WINDOW_ICON_64_RGBA[3], 0);
        // Center pixel inside crest must be opaque violet.
        let center = (32 * 64 + 32) * 4;
        assert_eq!(WINDOW_ICON_64_RGBA[center + 3], 255);
        // Window icon builds cleanly for tao WindowBuilder.
        assert!(build_window_icon().is_some());
    }

    #[test]
    fn ico_asset_contains_valid_multi_size_png_entries() {
        let ico_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("assets")
            .join("throne-sdr.ico");
        let bytes = std::fs::read(&ico_path).expect("assets/throne-sdr.ico must exist");
        assert!(bytes.len() > 6 + 4 * 16);
        // ICONDIR: reserved=0, type=1 (ICO), count=4
        assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), 0);
        assert_eq!(u16::from_le_bytes([bytes[2], bytes[3]]), 1);
        let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
        assert_eq!(count, 4);

        let mut sizes = Vec::new();
        for idx in 0..count {
            let off = 6 + idx * 16;
            let w = if bytes[off] == 0 { 256 } else { bytes[off] as u32 };
            let h = if bytes[off + 1] == 0 { 256 } else { bytes[off + 1] as u32 };
            assert_eq!(w, h);
            let data_size = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap()) as usize;
            let data_off = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap()) as usize;
            assert!(data_off + data_size <= bytes.len());
            assert_eq!(&bytes[data_off..data_off + 8], b"\x89PNG\r\n\x1a\n");
            sizes.push(w);
        }
        assert_eq!(sizes, vec![16, 32, 48, 256]);
    }

    #[test]
    fn should_push_ui_state_skips_only_redundant_sync_webview_replies() {
        // Synchronous WebView reply that already embeds fresh state skips duplicate state push.
        assert!(!should_push_ui_state(true, true, false, false, true));
        // Background completions MUST still broadcast even when reply embeds state (guards >300s UI timeout).
        assert!(should_push_ui_state(true, true, false, true, true));
        // Tray-originated commands MUST broadcast to visible window.
        assert!(should_push_ui_state(true, true, true, false, true));
        // Replies without embedded state MUST broadcast.
        assert!(should_push_ui_state(true, true, false, false, false));
        // Hidden window or non-broadcast commands never push.
        assert!(!should_push_ui_state(true, false, false, true, true));
        assert!(!should_push_ui_state(false, true, true, true, false));
    }

    #[test]
    fn ui_asset_serves_cached_process_icon_png_and_rejects_invalid_names() {
        use throne_cli::app_service::encode_rgba_png;
        use throne_core::vpn_controller::VpnController;

        let tmp = std::env::temp_dir().join(format!(
            "throne-desktop-proc-icon-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let controller = Arc::new(VpnController::new());
        let service = AppService::new_isolated(tmp.clone(), controller, None);

        let png = encode_rgba_png(32, 32, &vec![0x77u8; 32 * 32 * 4]).unwrap();
        service.set_process_icon_cache_entry("Discord.exe", Some(png.clone()));
        service.set_process_icon_cache_entry("bad.exe", Some(b"<svg>xss</svg>".to_vec()));

        // Valid cached PNG served case-insensitively with image/png + nosniff
        let ok = ui_asset_with_service("/proc-icon?name=discord.exe", &tmp, Some(&service));
        assert_eq!(ok.status(), 200);
        assert_eq!(
            ok.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap(),
            "image/png"
        );
        assert_eq!(
            ok.headers()
                .get("x-content-type-options")
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
        assert_eq!(ok.body().as_ref(), png.as_slice());

        // Non-PNG bytes rejected even if cached
        assert_eq!(
            ui_asset_with_service("/proc-icon?name=bad.exe", &tmp, Some(&service)).status(),
            404
        );
        // Uncached, missing query, or path-traversal attempts return 404
        assert_eq!(
            ui_asset_with_service("/proc-icon?name=missing.exe", &tmp, Some(&service)).status(),
            404
        );
        assert_eq!(
            ui_asset_with_service("/proc-icon?name=..%5Cdiscord.exe", &tmp, Some(&service))
                .status(),
            404
        );
        assert_eq!(
            ui_asset_with_service("/proc-icon", &tmp, Some(&service)).status(),
            404
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
