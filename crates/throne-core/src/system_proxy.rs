use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::paths::{atomic_write, ensure_dir};

/// Default Windows WinINET bypass list excluding loopback, RFC 1918 private LANs,
/// RFC 6598 / Tailscale CGNAT (`100.64.0.0/10` + `*.ts.net`), and `<local>`.
pub const DEFAULT_PROXY_OVERRIDE: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;100.64.*;100.65.*;100.66.*;100.67.*;100.68.*;100.69.*;100.70.*;100.71.*;100.72.*;100.73.*;100.74.*;100.75.*;100.76.*;100.77.*;100.78.*;100.79.*;100.80.*;100.81.*;100.82.*;100.83.*;100.84.*;100.85.*;100.86.*;100.87.*;100.88.*;100.89.*;100.90.*;100.91.*;100.92.*;100.93.*;100.94.*;100.95.*;100.96.*;100.97.*;100.98.*;100.99.*;100.100.*;100.101.*;100.102.*;100.103.*;100.104.*;100.105.*;100.106.*;100.107.*;100.108.*;100.109.*;100.110.*;100.111.*;100.112.*;100.113.*;100.114.*;100.115.*;100.116.*;100.117.*;100.118.*;100.119.*;100.120.*;100.121.*;100.122.*;100.123.*;100.124.*;100.125.*;100.126.*;100.127.*;*.ts.net;<local>";

/// Snapshot of Windows WinINET `Internet Settings` proxy registry values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyRegistrySnapshot {
    pub proxy_enable: Option<u32>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

/// On-disk backup persisted before modifying system proxy settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyBackupFile {
    pub saved_at_utc: String,
    pub applied_port: u16,
    pub original: ProxyRegistrySnapshot,
}

/// Injectable registry + WinINET notification backend so tests never touch the host registry.
pub trait ProxyRegistryBackend: Send + Sync {
    fn read_state(&self) -> Result<ProxyRegistrySnapshot>;
    fn write_state(&self, state: &ProxyRegistrySnapshot) -> Result<()>;
    fn notify_settings_changed(&self) -> Result<()>;
}

/// Real Windows WinINET registry backend targeting
/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsProxyRegistry;

#[cfg(windows)]
mod win_impl {
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
        REG_VALUE_TYPE,
    };

    use super::ProxyRegistrySnapshot;
    use crate::error::{CoreError, Result};

    const INTERNET_SETTINGS_SUBKEY: &str =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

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

    fn open_internet_settings(access: u32) -> Result<RegKeyGuard> {
        let subkey = to_wide_nul(INTERNET_SETTINGS_SUBKEY);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut hkey) };
        if rc != ERROR_SUCCESS {
            return Err(CoreError::SystemProxy(format!(
                "RegOpenKeyExW failed for HKCU\\{INTERNET_SETTINGS_SUBKEY} (Win32 error {rc})"
            )));
        }
        Ok(RegKeyGuard(hkey))
    }

    fn query_dword(hkey: HKEY, name: &str) -> Result<Option<u32>> {
        let wide_name = to_wide_nul(name);
        let mut reg_type: REG_VALUE_TYPE = 0;
        let mut value: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                null_mut(),
                &mut reg_type,
                (&mut value as *mut u32).cast::<u8>(),
                &mut size,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(CoreError::SystemProxy(format!(
                "RegQueryValueExW failed for {name} (Win32 error {rc})"
            )));
        }
        if reg_type != REG_DWORD || size != std::mem::size_of::<u32>() as u32 {
            return Err(CoreError::SystemProxy(format!(
                "Unexpected registry type ({reg_type}) or size ({size}) for {name}"
            )));
        }
        Ok(Some(value))
    }

    fn query_sz(hkey: HKEY, name: &str) -> Result<Option<String>> {
        let wide_name = to_wide_nul(name);
        let mut reg_type: REG_VALUE_TYPE = 0;
        let mut byte_len: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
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
                "RegQueryValueExW size query failed for {name} (Win32 error {rc})"
            )));
        }
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            return Err(CoreError::SystemProxy(format!(
                "Unexpected registry string type ({reg_type}) for {name}"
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
                hkey,
                wide_name.as_ptr(),
                null_mut(),
                &mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut actual_bytes,
            )
        };
        if rc2 != ERROR_SUCCESS {
            return Err(CoreError::SystemProxy(format!(
                "RegQueryValueExW value read failed for {name} (Win32 error {rc2})"
            )));
        }
        let valid_u16 = (actual_bytes as usize) / 2;
        let slice = &buf[..valid_u16.min(buf.len())];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        Ok(Some(String::from_utf16_lossy(&slice[..end])))
    }

    fn set_or_delete_dword(hkey: HKEY, name: &str, value: Option<u32>) -> Result<()> {
        let wide_name = to_wide_nul(name);
        match value {
            Some(v) => {
                let bytes = v.to_le_bytes();
                let rc = unsafe {
                    RegSetValueExW(
                        hkey,
                        wide_name.as_ptr(),
                        0,
                        REG_DWORD,
                        bytes.as_ptr(),
                        bytes.len() as u32,
                    )
                };
                if rc != ERROR_SUCCESS {
                    return Err(CoreError::SystemProxy(format!(
                        "RegSetValueExW failed for {name} (Win32 error {rc})"
                    )));
                }
            }
            None => {
                let rc = unsafe { RegDeleteValueW(hkey, wide_name.as_ptr()) };
                if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
                    return Err(CoreError::SystemProxy(format!(
                        "RegDeleteValueW failed for {name} (Win32 error {rc})"
                    )));
                }
            }
        }
        Ok(())
    }

    fn set_or_delete_sz(hkey: HKEY, name: &str, value: Option<&str>) -> Result<()> {
        let wide_name = to_wide_nul(name);
        match value {
            Some(s) => {
                let wide_val = to_wide_nul(s);
                let byte_len = (wide_val.len() * std::mem::size_of::<u16>()) as u32;
                let rc = unsafe {
                    RegSetValueExW(
                        hkey,
                        wide_name.as_ptr(),
                        0,
                        REG_SZ,
                        wide_val.as_ptr().cast::<u8>(),
                        byte_len,
                    )
                };
                if rc != ERROR_SUCCESS {
                    return Err(CoreError::SystemProxy(format!(
                        "RegSetValueExW failed for {name} (Win32 error {rc})"
                    )));
                }
            }
            None => {
                let rc = unsafe { RegDeleteValueW(hkey, wide_name.as_ptr()) };
                if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
                    return Err(CoreError::SystemProxy(format!(
                        "RegDeleteValueW failed for {name} (Win32 error {rc})"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn read_state() -> Result<ProxyRegistrySnapshot> {
        let guard = open_internet_settings(KEY_QUERY_VALUE)?;
        Ok(ProxyRegistrySnapshot {
            proxy_enable: query_dword(guard.0, "ProxyEnable")?,
            proxy_server: query_sz(guard.0, "ProxyServer")?,
            proxy_override: query_sz(guard.0, "ProxyOverride")?,
        })
    }

    pub fn write_state(state: &ProxyRegistrySnapshot) -> Result<()> {
        let guard = open_internet_settings(KEY_SET_VALUE)?;
        set_or_delete_dword(guard.0, "ProxyEnable", state.proxy_enable)?;
        set_or_delete_sz(guard.0, "ProxyServer", state.proxy_server.as_deref())?;
        set_or_delete_sz(guard.0, "ProxyOverride", state.proxy_override.as_deref())?;
        Ok(())
    }

    pub fn notify_settings_changed() -> Result<()> {
        let ok1 = unsafe {
            InternetSetOptionW(
                null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                null_mut(),
                0,
            )
        };
        let ok2 = unsafe {
            InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0)
        };
        if ok1 == 0 || ok2 == 0 {
            return Err(CoreError::SystemProxy(
                "InternetSetOptionW failed to broadcast proxy settings change".to_string(),
            ));
        }
        Ok(())
    }
}

impl ProxyRegistryBackend for WindowsProxyRegistry {
    fn read_state(&self) -> Result<ProxyRegistrySnapshot> {
        #[cfg(windows)]
        {
            win_impl::read_state()
        }
        #[cfg(not(windows))]
        {
            Err(CoreError::SystemProxy(
                "Windows WinINET proxy registry is only available on Windows".to_string(),
            ))
        }
    }

    fn write_state(&self, state: &ProxyRegistrySnapshot) -> Result<()> {
        #[cfg(windows)]
        {
            win_impl::write_state(state)
        }
        #[cfg(not(windows))]
        {
            let _ = state;
            Err(CoreError::SystemProxy(
                "Windows WinINET proxy registry is only available on Windows".to_string(),
            ))
        }
    }

    fn notify_settings_changed(&self) -> Result<()> {
        #[cfg(windows)]
        {
            win_impl::notify_settings_changed()
        }
        #[cfg(not(windows))]
        {
            Err(CoreError::SystemProxy(
                "Windows WinINET proxy registry is only available on Windows".to_string(),
            ))
        }
    }
}

#[derive(Debug, Default)]
struct MemoryProxyInner {
    state: ProxyRegistrySnapshot,
    notify_count: usize,
    write_count: usize,
    fail_write: Option<String>,
    fail_write_once: Option<String>,
    fail_notify: Option<String>,
    fail_notify_once: Option<String>,
}

/// In-memory `ProxyRegistryBackend` for safe, hermetic offline testing.
#[derive(Debug, Default)]
pub struct MemoryProxyRegistry {
    inner: Mutex<MemoryProxyInner>,
}

impl MemoryProxyRegistry {
    pub fn new(initial: ProxyRegistrySnapshot) -> Self {
        Self {
            inner: Mutex::new(MemoryProxyInner {
                state: initial,
                notify_count: 0,
                write_count: 0,
                fail_write: None,
                fail_write_once: None,
                fail_notify: None,
                fail_notify_once: None,
            }),
        }
    }

    pub fn snapshot(&self) -> ProxyRegistrySnapshot {
        self.inner.lock().unwrap().state.clone()
    }

    pub fn notify_count(&self) -> usize {
        self.inner.lock().unwrap().notify_count
    }

    pub fn write_count(&self) -> usize {
        self.inner.lock().unwrap().write_count
    }

    pub fn set_fail_write(&self, error_msg: Option<String>) {
        self.inner.lock().unwrap().fail_write = error_msg;
    }

    pub fn set_fail_write_once(&self, error_msg: Option<String>) {
        self.inner.lock().unwrap().fail_write_once = error_msg;
    }

    pub fn set_fail_notify(&self, error_msg: Option<String>) {
        self.inner.lock().unwrap().fail_notify = error_msg;
    }

    pub fn set_fail_notify_once(&self, error_msg: Option<String>) {
        self.inner.lock().unwrap().fail_notify_once = error_msg;
    }
}

impl ProxyRegistryBackend for MemoryProxyRegistry {
    fn read_state(&self) -> Result<ProxyRegistrySnapshot> {
        Ok(self.inner.lock().unwrap().state.clone())
    }

    fn write_state(&self, state: &ProxyRegistrySnapshot) -> Result<()> {
        let mut guard = self.inner.lock().unwrap();
        guard.write_count += 1;
        if let Some(msg) = guard.fail_write_once.take() {
            return Err(CoreError::SystemProxy(msg));
        }
        if let Some(ref msg) = guard.fail_write {
            return Err(CoreError::SystemProxy(msg.clone()));
        }
        guard.state = state.clone();
        Ok(())
    }

    fn notify_settings_changed(&self) -> Result<()> {
        let mut guard = self.inner.lock().unwrap();
        guard.notify_count += 1;
        if let Some(msg) = guard.fail_notify_once.take() {
            return Err(CoreError::SystemProxy(msg));
        }
        if let Some(ref msg) = guard.fail_notify {
            return Err(CoreError::SystemProxy(msg.clone()));
        }
        Ok(())
    }
}

/// Safe Windows system proxy manager with atomic backup and crash recovery.
#[derive(Clone)]
pub struct SystemProxyManager {
    backend: Arc<dyn ProxyRegistryBackend>,
}

impl Default for SystemProxyManager {
    fn default() -> Self {
        Self::new_system()
    }
}

impl SystemProxyManager {
    /// Create a manager backed by the real Windows WinINET registry.
    pub fn new_system() -> Self {
        Self {
            backend: Arc::new(WindowsProxyRegistry),
        }
    }

    /// Create a manager backed by a custom or in-memory `ProxyRegistryBackend`.
    pub fn with_backend(backend: Arc<dyn ProxyRegistryBackend>) -> Self {
        Self { backend }
    }

    /// Read the current proxy state from the backend.
    pub fn current_state(&self) -> Result<ProxyRegistrySnapshot> {
        self.backend.read_state()
    }

    fn read_backup_file(backup_path: &Path) -> Result<ProxyBackupFile> {
        let raw = fs::read_to_string(backup_path).map_err(|e| {
            CoreError::SystemProxy(format!(
                "Failed to read proxy backup file {}: {e}",
                backup_path.display()
            ))
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            CoreError::SystemProxy(format!(
                "Failed to parse proxy backup file {}: {e}",
                backup_path.display()
            ))
        })
    }

    /// Enable the Windows WinINET system proxy pointing to `127.0.0.1:<port>`.
    ///
    /// Atomically saves the user's original settings to `backup_path` ONLY when
    /// `backup_path` does not yet exist, so repeated `enable()` calls never clobber
    /// the original pre-VPN configuration. If an existing `backup_path` is corrupted
    /// or unreadable, returns an error BEFORE reading/mutating WinINET and preserves
    /// the backup file intact.
    ///
    /// Transactional: always reads and preserves `previous_state` before mutating WinINET.
    /// If `write_state` or `notify_settings_changed` fails, attempts to roll back to
    /// `previous_state` and re-notify WinINET. Never deletes `backup_path` if rollback fails
    /// or if a backup file already existed beforehand.
    pub fn enable(&self, port: u16, backup_path: &Path) -> Result<()> {
        if port == 0 {
            return Err(CoreError::InvalidArgument(
                "System proxy port must be non-zero (1..=65535).".to_string(),
            ));
        }

        if backup_path.exists() {
            // Validate existing backup before any WinINET read/write so a corrupted backup
            // never silently overwrites or strands the user's proxy settings.
            let _ = Self::read_backup_file(backup_path)?;
        }

        let previous_state = self.backend.read_state()?;
        let created_backup = if !backup_path.exists() {
            if let Some(parent) = backup_path.parent() {
                if !parent.as_os_str().is_empty() {
                    ensure_dir(parent)?;
                }
            }
            let backup = ProxyBackupFile {
                saved_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                applied_port: port,
                original: previous_state.clone(),
            };
            let payload = format!("{}\n", serde_json::to_string_pretty(&backup)?);
            atomic_write(backup_path, payload.as_bytes())?;
            true
        } else {
            false
        };

        let target = ProxyRegistrySnapshot {
            proxy_enable: Some(1),
            proxy_server: Some(format!("127.0.0.1:{port}")),
            proxy_override: Some(DEFAULT_PROXY_OVERRIDE.to_string()),
        };

        let rollback = || {
            let write_ok = self.backend.write_state(&previous_state).is_ok();
            let notify_ok = self.backend.notify_settings_changed().is_ok();
            if created_backup && write_ok && notify_ok {
                let _ = fs::remove_file(backup_path);
            }
        };

        if let Err(err) = self.backend.write_state(&target) {
            rollback();
            return Err(err);
        }

        if let Err(err) = self.backend.notify_settings_changed() {
            rollback();
            return Err(err);
        }

        Ok(())
    }

    /// Restore the exact original proxy settings saved in `backup_path` (removing any
    /// registry keys that did not exist before) and delete `backup_path`.
    ///
    /// No-op if `backup_path` does not exist.
    pub fn disable(&self, backup_path: &Path) -> Result<()> {
        if !backup_path.exists() {
            return Ok(());
        }

        let backup = Self::read_backup_file(backup_path)?;

        self.backend.write_state(&backup.original)?;
        self.backend.notify_settings_changed()?;
        fs::remove_file(backup_path)?;
        Ok(())
    }

    /// Startup crash recovery: if a stale `proxy-backup.json` remained from an unclean exit,
    /// restore the user's original WinINET settings and remove the backup file.
    ///
    /// Returns `Ok(true)` if stale settings were recovered, `Ok(false)` if no backup existed.
    pub fn recover_stale_proxy_if_needed(&self, backup_path: &Path) -> Result<bool> {
        if !backup_path.exists() {
            return Ok(false);
        }
        self.disable(backup_path)?;
        Ok(true)
    }
}
