use std::path::{Component, Path};
#[cfg(windows)]
use std::path::Prefix;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::{CoreError, Result};
use crate::paths::{reject_reparse_points_in_existing_ancestors, validate_local_path_syntax};

pub const AUTOSTART_REG_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
pub const AUTOSTART_VALUE_NAME: &str = "ThroneSdr";
pub const MAX_AUTOSTART_COMMAND_UTF16_LEN: usize = 260;

/// Win32 `GetDriveTypeW` return constants (mirroring `Win32_Storage_FileSystem` / `winbase.h`).
pub const WIN32_DRIVE_UNKNOWN: u32 = 0;
pub const WIN32_DRIVE_NO_ROOT_DIR: u32 = 1;
pub const WIN32_DRIVE_REMOVABLE: u32 = 2;
pub const WIN32_DRIVE_FIXED: u32 = 3;
pub const WIN32_DRIVE_REMOTE: u32 = 4;

/// Injectable backend for Windows HKCU Run autostart entries so tests never mutate host registry.
pub trait AutostartBackend: Send + Sync {
    fn read_entry(&self) -> Result<Option<String>>;
    fn write_entry(&self, command: &str) -> Result<()>;
    fn delete_entry(&self) -> Result<()>;
}

/// Real Windows HKCU\Software\Microsoft\Windows\CurrentVersion\Run registry backend.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsAutostartRegistry;

#[cfg(windows)]
mod win_impl {
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };

    use super::{AUTOSTART_REG_SUBKEY, AUTOSTART_VALUE_NAME};
    use crate::error::{CoreError, Result};

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_run_key(access: u32) -> Result<RegKeyGuard> {
        let subkey = to_wide_nul(AUTOSTART_REG_SUBKEY);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut hkey) };
        if rc != ERROR_SUCCESS {
            return Err(CoreError::SystemProxy(format!(
                "RegOpenKeyExW failed for HKCU\\{AUTOSTART_REG_SUBKEY} (Win32 error {rc})"
            )));
        }
        Ok(RegKeyGuard(hkey))
    }

    pub fn read_entry() -> Result<Option<String>> {
        let guard = open_run_key(KEY_QUERY_VALUE)?;
        let wide_name = to_wide_nul(AUTOSTART_VALUE_NAME);
        let mut reg_type: REG_VALUE_TYPE = 0;
        let mut byte_len: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                guard.0,
                wide_name.as_ptr(),
                null_mut(),
                &mut reg_type,
                null_mut(),
                &mut byte_len,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(CoreError::SystemProxy(format!(
                "RegQueryValueExW failed for {AUTOSTART_VALUE_NAME} (Win32 error {rc})"
            )));
        }
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            return Err(CoreError::SystemProxy(format!(
                "Unexpected registry string type ({reg_type}) for {AUTOSTART_VALUE_NAME}"
            )));
        }
        if byte_len == 0 {
            return Ok(Some(String::new()));
        }

        let u16_len = (byte_len as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len];
        let mut actual_bytes = (buf.len() * 2) as u32;
        let rc2 = unsafe {
            RegQueryValueExW(
                guard.0,
                wide_name.as_ptr(),
                null_mut(),
                &mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut actual_bytes,
            )
        };
        if rc2 != ERROR_SUCCESS {
            return Err(CoreError::SystemProxy(format!(
                "RegQueryValueExW read failed for {AUTOSTART_VALUE_NAME} (Win32 error {rc2})"
            )));
        }
        let valid_u16 = (actual_bytes as usize) / 2;
        let slice = &buf[..valid_u16.min(buf.len())];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        Ok(Some(String::from_utf16_lossy(&slice[..end])))
    }

    pub fn write_entry(command: &str) -> Result<()> {
        let guard = open_run_key(KEY_SET_VALUE)?;
        let wide_name = to_wide_nul(AUTOSTART_VALUE_NAME);
        let wide_val = to_wide_nul(command);
        let byte_len = (wide_val.len() * std::mem::size_of::<u16>()) as u32;
        let rc = unsafe {
            RegSetValueExW(
                guard.0,
                wide_name.as_ptr(),
                0,
                REG_SZ,
                wide_val.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(CoreError::SystemProxy(format!(
                "RegSetValueExW failed for {AUTOSTART_VALUE_NAME} (Win32 error {rc})"
            )));
        }
        Ok(())
    }

    pub fn delete_entry() -> Result<()> {
        let guard = open_run_key(KEY_SET_VALUE)?;
        let wide_name = to_wide_nul(AUTOSTART_VALUE_NAME);
        let rc = unsafe { RegDeleteValueW(guard.0, wide_name.as_ptr()) };
        if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
            return Err(CoreError::SystemProxy(format!(
                "RegDeleteValueW failed for {AUTOSTART_VALUE_NAME} (Win32 error {rc})"
            )));
        }
        Ok(())
    }
}

impl AutostartBackend for WindowsAutostartRegistry {
    fn read_entry(&self) -> Result<Option<String>> {
        #[cfg(windows)]
        {
            win_impl::read_entry()
        }
        #[cfg(not(windows))]
        {
            Ok(None)
        }
    }

    fn write_entry(&self, command: &str) -> Result<()> {
        #[cfg(windows)]
        {
            win_impl::write_entry(command)
        }
        #[cfg(not(windows))]
        {
            let _ = command;
            Ok(())
        }
    }

    fn delete_entry(&self) -> Result<()> {
        #[cfg(windows)]
        {
            win_impl::delete_entry()
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    }
}

/// In-memory mock autostart registry backend for hermetic tests.
#[derive(Debug, Default, Clone)]
pub struct MemoryAutostartRegistry {
    value: Arc<Mutex<Option<String>>>,
    fail_writes: Arc<AtomicBool>,
}

impl MemoryAutostartRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current(&self) -> Option<String> {
        self.value.lock().unwrap().clone()
    }

    pub fn set_fail_writes(&self, fail: bool) {
        self.fail_writes.store(fail, Ordering::SeqCst);
    }
}

impl AutostartBackend for MemoryAutostartRegistry {
    fn read_entry(&self) -> Result<Option<String>> {
        Ok(self.value.lock().unwrap().clone())
    }

    fn write_entry(&self, command: &str) -> Result<()> {
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err(CoreError::SystemProxy(
                "Simulated autostart registry write failure.".to_string(),
            ));
        }
        *self.value.lock().unwrap() = Some(command.to_string());
        Ok(())
    }

    fn delete_entry(&self) -> Result<()> {
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err(CoreError::SystemProxy(
                "Simulated autostart registry delete failure.".to_string(),
            ));
        }
        *self.value.lock().unwrap() = None;
        Ok(())
    }
}

fn is_local_absolute_path(path: &Path) -> bool {
    #[cfg(windows)]
    {
        if !path.is_absolute() {
            return false;
        }
        let mut comps = path.components();
        let Some(Component::Prefix(prefix)) = comps.next() else {
            return false;
        };
        if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
            return false;
        }
        matches!(comps.next(), Some(Component::RootDir))
    }
    #[cfg(not(windows))]
    {
        path.is_absolute()
    }
}

/// Extract a Windows drive root string like `"C:\\"` from a disk path (`C:\...` or `\\?\C:\...`).
fn extract_windows_drive_root(path: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        let mut comps = path.components();
        let Some(Component::Prefix(prefix)) = comps.next() else {
            return None;
        };
        let drive = match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter as char,
            _ => return None,
        };
        Some(format!("{}:\\", drive.to_ascii_uppercase()))
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

#[cfg(windows)]
fn query_windows_drive_type(root: &str) -> u32 {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

    let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { GetDriveTypeW(wide.as_ptr()) }
}

/// Format a safe Windows Run registry command line using an injectable Win32 `GetDriveTypeW`
/// probe so unit tests can deterministically verify rejection of mapped network drives
/// (`DRIVE_REMOTE = 4`), `DRIVE_UNKNOWN (0)`, and `DRIVE_NO_ROOT_DIR (1)`.
pub fn format_autostart_command_with_drive_type<F>(
    exe_path: &Path,
    start_minimized: bool,
    mut drive_type_fn: F,
) -> Result<String>
where
    F: FnMut(&str) -> u32,
{
    let raw = exe_path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidArgument(
            "Autostart executable path cannot be empty.".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c == '"') {
        return Err(CoreError::InvalidArgument(
            "Autostart executable path contains forbidden control or quote characters.".to_string(),
        ));
    }
    let clean_path = Path::new(trimmed);
    validate_local_path_syntax(clean_path)?;
    if !is_local_absolute_path(clean_path) {
        return Err(CoreError::InvalidArgument(
            "Autostart executable path must be a local absolute path.".to_string(),
        ));
    }
    if let Some(drive_root) = extract_windows_drive_root(clean_path) {
        let dt = drive_type_fn(&drive_root);
        if matches!(
            dt,
            WIN32_DRIVE_REMOTE | WIN32_DRIVE_UNKNOWN | WIN32_DRIVE_NO_ROOT_DIR
        ) {
            return Err(CoreError::InvalidArgument(format!(
                "Autostart executable path resides on a disallowed remote, unknown, or unmounted drive \"{drive_root}\" (Win32 drive type {dt})."
            )));
        }
    }
    reject_reparse_points_in_existing_ancestors(clean_path)?;

    let cmd = if start_minimized {
        format!("\"{trimmed}\" --minimized")
    } else {
        format!("\"{trimmed}\"")
    };
    let utf16_len = cmd.encode_utf16().count();
    if utf16_len > MAX_AUTOSTART_COMMAND_UTF16_LEN {
        return Err(CoreError::InvalidArgument(format!(
            "Autostart command exceeds maximum length of {MAX_AUTOSTART_COMMAND_UTF16_LEN} UTF-16 code units (got {utf16_len})."
        )));
    }
    Ok(cmd)
}

/// Format a safe Windows Run registry command line: `"<exe_path>"` or `"<exe_path>" --minimized`.
///
/// Enforces:
/// - Local absolute path (no relative paths, no UNC/network paths, no `..` traversal)
/// - On Windows, verifies via `GetDriveTypeW` that the drive letter is not `DRIVE_REMOTE` (4),
///   `DRIVE_UNKNOWN` (0), or `DRIVE_NO_ROOT_DIR` (1)
/// - No symlinks or Windows reparse points on the path or its existing ancestors
/// - No control characters or embedded double quotes
/// - Final UTF-16 command length `<= MAX_AUTOSTART_COMMAND_UTF16_LEN` (260 code units)
pub fn format_autostart_command(exe_path: &Path, start_minimized: bool) -> Result<String> {
    #[cfg(windows)]
    {
        format_autostart_command_with_drive_type(exe_path, start_minimized, query_windows_drive_type)
    }
    #[cfg(not(windows))]
    {
        format_autostart_command_with_drive_type(exe_path, start_minimized, |_| WIN32_DRIVE_FIXED)
    }
}

/// Synchronize HKCU Run `"ThroneSdr"` entry with `enabled` and `start_minimized`.
pub fn sync_windows_autostart(
    enabled: bool,
    start_minimized: bool,
    exe_path: &Path,
    backend: &dyn AutostartBackend,
) -> Result<()> {
    if enabled {
        let cmd = format_autostart_command(exe_path, start_minimized)?;
        backend.write_entry(&cmd)
    } else {
        backend.delete_entry()
    }
}
