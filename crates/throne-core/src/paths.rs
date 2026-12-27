use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::Read;
use std::net::IpAddr;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
#[cfg(windows)]
use std::path::Prefix;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
#[cfg(not(windows))]
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// Detected physical IPv4 network interface used for isolated benchmarking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalInterface {
    pub interface_name: String,
    pub ipv4: String,
}

/// Simple representation of an OS network adapter for testable interface selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAdapter {
    pub name: String,
    pub ipv4: String,
    pub is_loopback: bool,
}

/// Resolved proxy node source (either a URI list file or a legacy NekoBox config directory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeSource {
    UriFile {
        file_path: PathBuf,
    },
    NekoBox {
        config_dir: PathBuf,
        group_name: Option<String>,
    },
}

pub fn ensure_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    Ok(())
}

/// A private staging directory created exclusively for this operation.
/// Only a directory that we successfully created can be cleaned up on drop.
pub(crate) struct ScratchDir(pub(crate) PathBuf);

impl ScratchDir {
    pub(crate) fn new(parent: &Path) -> Result<Self> {
        let mut nonce = [0; 12];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let path = parent.join(format!(".throne-{}", hex::encode(nonce)));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Publish a complete file in one rename without following a pre-existing
/// symlink at the destination or deleting the previous good file on failure.
pub fn atomic_write(path: &Path, content: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut nonce = [0; 12];
    getrandom::getrandom(&mut nonce)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let temp = path.with_file_name(format!(".throne-{}.tmp", hex::encode(nonce)));
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
    let result = file.write_all(content);
    drop(file);
    if let Err(e) = result.and_then(|_| fs::rename(&temp, path)) {
        let _ = fs::remove_file(temp);
        return Err(e.into());
    }
    Ok(())
}

fn normalize_dir_for_prefix_check(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\");
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn is_protected_system_dir(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let norm = normalize_dir_for_prefix_check(dir);
        let mut protected_roots: Vec<String> = vec![
            r"c:\program files".to_string(),
            r"c:\program files (x86)".to_string(),
            r"c:\windows".to_string(),
        ];
        for key in ["ProgramFiles", "ProgramFiles(x86)", "SystemRoot", "WINDIR"] {
            if let Ok(val) = env::var(key) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    protected_roots.push(normalize_dir_for_prefix_check(Path::new(trimmed)));
                }
            }
        }
        for root in protected_roots {
            if norm == root || norm.starts_with(&format!("{root}\\")) {
                return true;
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        false
    }
}

fn is_dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let mut nonce = [0u8; 8];
    if getrandom::getrandom(&mut nonce).is_err() {
        return false;
    }
    let probe = dir.join(format!(
        ".throne-write-probe-{}-{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Resolve a stable base data directory anchored to `exe_path`'s directory (or
/// `%LOCALAPPDATA%\ThroneSdr` when the executable resides in a read-only / Program Files /
/// Windows system directory) instead of an arbitrary process CWD (e.g. `C:\Windows\System32`
/// under HKCU Run autostart).
pub fn resolve_stable_base_dir_for_exe(
    exe_path: Option<&Path>,
    local_app_data: Option<&Path>,
    cwd_fallback: Option<&Path>,
) -> PathBuf {
    if let Some(exe) = exe_path {
        if let Some(exe_dir) = exe.parent().filter(|p| !p.as_os_str().is_empty()) {
            if !is_protected_system_dir(exe_dir) && is_dir_writable(exe_dir) {
                return exe_dir.to_path_buf();
            }
            if let Some(lad) = local_app_data.filter(|p| !p.as_os_str().is_empty()) {
                return lad.join("ThroneSdr");
            }
        }
    }
    if let Some(lad) = local_app_data.filter(|p| !p.as_os_str().is_empty()) {
        return lad.join("ThroneSdr");
    }
    cwd_fallback
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_base_dir() -> PathBuf {
    let exe = env::current_exe().ok();
    let local_app_data = env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let cwd = env::current_dir().ok();
    resolve_stable_base_dir_for_exe(
        exe.as_deref(),
        local_app_data.as_deref(),
        cwd.as_deref(),
    )
}

pub fn resolve_out_dir(explicit_out: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit_out {
        return absolutize(p);
    }
    if let Ok(env_out) = env::var("THRONE_SDR_OUT") {
        let trimmed = env_out.trim();
        if !trimmed.is_empty() {
            return absolutize(Path::new(trimmed));
        }
    }
    default_base_dir().join("generated")
}

pub fn resolve_config_path(explicit_config: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit_config {
        return Some(absolutize(p));
    }
    if let Ok(env_cfg) = env::var("THRONE_SDR_CONFIG") {
        let trimmed = env_cfg.trim();
        if !trimmed.is_empty() {
            return Some(absolutize(Path::new(trimmed)));
        }
    }
    let local_default = default_base_dir().join("routing.config.json");
    if local_default.exists() {
        Some(local_default)
    } else {
        None
    }
}

pub fn resolve_node_source(
    input: Option<&Path>,
    nekobox_dir: Option<&Path>,
    group: Option<&str>,
) -> Option<NodeSource> {
    if let Some(p) = input {
        return Some(NodeSource::UriFile {
            file_path: absolutize(p),
        });
    }
    if let Ok(env_in) = env::var("THRONE_SDR_INPUT") {
        let trimmed = env_in.trim();
        if !trimmed.is_empty() {
            return Some(NodeSource::UriFile {
                file_path: absolutize(Path::new(trimmed)),
            });
        }
    }

    if let Some(d) = nekobox_dir {
        return Some(NodeSource::NekoBox {
            config_dir: absolutize(d),
            group_name: group.map(|s| s.to_string()),
        });
    }
    if let Ok(env_neko) = env::var("THRONE_SDR_NEKOBOX_DIR") {
        let trimmed = env_neko.trim();
        if !trimmed.is_empty() {
            return Some(NodeSource::NekoBox {
                config_dir: absolutize(Path::new(trimmed)),
                group_name: group.map(|s| s.to_string()),
            });
        }
    }

    let default_nodes = default_base_dir().join("nodes.txt");
    if default_nodes.exists() {
        return Some(NodeSource::UriFile {
            file_path: default_nodes,
        });
    }
    None
}

fn walk_for_file(dir: &Path, target_lower: &HashSet<&str>, max_depth: usize, depth: usize) -> Option<PathBuf> {
    if depth > max_depth || !dir.exists() {
        return None;
    }
    let entries = fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if target_lower.contains(name.to_lowercase().as_str()) {
                    return Some(path);
                }
            }
        } else if ft.is_dir() {
            subdirs.push(path);
        }
    }
    for sub in subdirs {
        if let Some(found) = walk_for_file(&sub, target_lower, max_depth, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn is_allowed_sing_box_basename(name: &str) -> bool {
    #[cfg(windows)]
    {
        name.eq_ignore_ascii_case("sing-box.exe")
    }
    #[cfg(not(windows))]
    {
        name == "sing-box"
    }
}

pub fn is_unc_or_network_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let bytes = raw.as_bytes();
    if bytes.starts_with(b"//") {
        return true;
    }
    if bytes
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(br"\\?\unc\"))
    {
        return true;
    }
    #[cfg(windows)]
    {
        if bytes.starts_with(br"\\") && !bytes.starts_with(br"\\?\") {
            return true;
        }
        for comp in path.components() {
            if let Component::Prefix(prefix) = comp {
                if matches!(
                    prefix.kind(),
                    Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) | Prefix::DeviceNS(_)
                ) {
                    return true;
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        if bytes.starts_with(br"\\") {
            return true;
        }
    }
    false
}

/// Validate that `path` is syntactically a non-empty local path without UNC/network
/// prefixes (`\\server\share`, `//server/share`, `\\?\UNC\...`) or parent-directory
/// traversal components (`..`). Performs NO filesystem metadata stat.
pub fn validate_local_path_syntax(path: &Path) -> Result<()> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(CoreError::InvalidArgument(
            "Configured local path cannot be empty.".to_string(),
        ));
    }
    if is_unc_or_network_path(path) {
        return Err(CoreError::InvalidArgument(
            "UNC/network paths are not allowed.".to_string(),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CoreError::InvalidArgument(
            "Parent-directory traversal ('..') is not allowed in local paths.".to_string(),
        ));
    }
    Ok(())
}

/// Returns `true` if `meta` (obtained via `fs::symlink_metadata`) represents a symlink or
/// Windows reparse point (junction, mount point, symlink).
pub fn is_symlink_or_reparse_point_metadata(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Inspect `path` using `fs::symlink_metadata` and reject symlinks and Windows reparse points.
pub fn reject_symlink_or_reparse_point(path: &Path) -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse_point_metadata(&meta) {
        return Err(CoreError::InvalidArgument(
            "Symlinks and filesystem reparse points are not allowed.".to_string(),
        ));
    }
    Ok(meta)
}

fn check_reparse_points_in_components(path: &Path, stop_at_not_found: bool) -> Result<()> {
    let abs = absolutize(path);
    let mut current = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => {
                current.push(p.as_os_str());
            }
            Component::RootDir => {
                current.push(Component::RootDir.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(CoreError::InvalidArgument(
                    "Parent-directory traversal ('..') is not allowed in local paths.".to_string(),
                ));
            }
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if is_symlink_or_reparse_point_metadata(&meta) {
                            return Err(CoreError::InvalidArgument(
                                "Symlinks and filesystem reparse points are not allowed in path components."
                                    .to_string(),
                            ));
                        }
                    }
                    Err(e) if stop_at_not_found && e.kind() == std::io::ErrorKind::NotFound => {
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    Ok(())
}

/// Walk every component of `path` (all ancestor directories down to the target) and reject any
/// symlink or Windows reparse point / junction.
pub fn reject_reparse_points_in_path_components(path: &Path) -> Result<()> {
    check_reparse_points_in_components(path, false)
}

/// Walk every existing ancestor component of `path` (stopping at the first missing component)
/// and reject any symlink or Windows reparse point / junction.
pub fn reject_reparse_points_in_existing_ancestors(path: &Path) -> Result<()> {
    check_reparse_points_in_components(path, true)
}

fn normalize_local_path_for_compare(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        let unified = stripped.replace('/', "\\");
        let trimmed = if unified.len() > 3 {
            unified.trim_end_matches('\\')
        } else {
            unified.as_str()
        };
        trimmed.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        let trimmed = if raw.len() > 1 {
            raw.trim_end_matches('/')
        } else {
            raw.as_ref()
        };
        trimmed.to_string()
    }
}

/// Verify file attributes and final resolved path obtained from an already-open file handle.
///
/// Rejects:
/// - `FILE_ATTRIBUTE_REPARSE_POINT` (0x0400)
/// - `FILE_ATTRIBUTE_DIRECTORY` (0x0010)
/// - empty or UNC/network paths (including `\\?\UNC\...`)
/// - paths whose direct parent does not strictly match `required_parent_dir` (when provided)
pub fn verify_open_handle_metadata(
    file_attributes: u32,
    final_path: &Path,
    required_parent_dir: Option<&Path>,
) -> Result<PathBuf> {
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    if (file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(CoreError::InvalidArgument(
            "Opened file handle is a symlink or filesystem reparse point.".to_string(),
        ));
    }
    if (file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(CoreError::InvalidArgument(
            "Opened handle is a directory, not a regular file.".to_string(),
        ));
    }
    if final_path.as_os_str().is_empty() || is_unc_or_network_path(final_path) {
        return Err(CoreError::InvalidArgument(
            "Opened file resolved to a disallowed UNC/network path.".to_string(),
        ));
    }
    if let Some(req_parent) = required_parent_dir {
        if is_unc_or_network_path(req_parent) {
            return Err(CoreError::InvalidArgument(
                "Required parent directory resolved to a disallowed UNC/network path.".to_string(),
            ));
        }
        let Some(actual_parent) = final_path.parent() else {
            return Err(CoreError::InvalidArgument(
                "Opened file path escaped its required parent directory.".to_string(),
            ));
        };
        if normalize_local_path_for_compare(actual_parent)
            != normalize_local_path_for_compare(req_parent)
        {
            return Err(CoreError::InvalidArgument(
                "Opened file path escaped its required parent directory.".to_string(),
            ));
        }
    }
    Ok(final_path.to_path_buf())
}

/// Inspect an already-open `fs::File` handle directly via OS handle queries
/// (`GetFileInformationByHandle` + `GetFinalPathNameByHandleW` on Windows) to verify it is a
/// regular local non-reparse file, non-UNC, and (if specified) strictly inside `required_parent_dir`.
pub fn verify_open_file_handle(
    file: &fs::File,
    required_parent_dir: Option<&Path>,
) -> Result<(PathBuf, u64)> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::mem::zeroed;
        use std::os::windows::ffi::OsStringExt;
        use std::os::windows::io::AsRawHandle;

        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
            FILE_NAME_NORMALIZED, VOLUME_NAME_DOS,
        };

        let raw_handle = file.as_raw_handle();
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        let ok = unsafe { GetFileInformationByHandle(raw_handle, &mut info) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let file_size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);

        let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
        let mut buf = vec![0u16; 512];
        let mut len = unsafe {
            GetFinalPathNameByHandleW(raw_handle, buf.as_mut_ptr(), buf.len() as u32, flags)
        };
        if len == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if len as usize >= buf.len() {
            buf.resize((len as usize) + 1, 0);
            len = unsafe {
                GetFinalPathNameByHandleW(raw_handle, buf.as_mut_ptr(), buf.len() as u32, flags)
            };
            if len == 0 || len as usize >= buf.len() {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        let final_path = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
        let verified =
            verify_open_handle_metadata(info.dwFileAttributes, &final_path, required_parent_dir)?;
        Ok((verified, file_size))
    }
    #[cfg(not(windows))]
    {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(CoreError::InvalidArgument(
                "Opened handle is not a regular file.".to_string(),
            ));
        }
        let _ = required_parent_dir;
        Ok((PathBuf::new(), meta.len()))
    }
}

/// Open a local regular file ONCE without following reparse points on the leaf component
/// (`FILE_FLAG_OPEN_REPARSE_POINT` on Windows), reject ancestor symlinks/junctions, and verify
/// the open handle's attributes and final path before returning `(File, verified_path, file_size)`.
///
/// Callers MUST read directly from the returned `File` handle to prevent check-then-open TOCTOU.
pub fn open_local_regular_file_verified(
    path: &Path,
    required_parent_dir: Option<&Path>,
) -> Result<(fs::File, PathBuf, u64)> {
    validate_local_path_syntax(path)?;
    reject_reparse_points_in_path_components(path)?;

    let canon_required_parent = if let Some(req) = required_parent_dir {
        validate_local_path_syntax(req)?;
        reject_reparse_points_in_path_components(req)?;
        let canon = fs::canonicalize(req)?;
        if is_unc_or_network_path(&canon) {
            return Err(CoreError::InvalidArgument(
                "Required parent directory resolved to a disallowed UNC/network path.".to_string(),
            ));
        }
        Some(canon)
    } else {
        None
    };

    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?
    };
    #[cfg(not(windows))]
    let file = fs::OpenOptions::new().read(true).open(path)?;

    let (verified_path, file_size) =
        verify_open_file_handle(&file, canon_required_parent.as_deref())?;
    #[cfg(windows)]
    reject_reparse_points_in_path_components(&verified_path)?;
    #[cfg(not(windows))]
    let verified_path = {
        let _ = verified_path;
        let canon = fs::canonicalize(path)?;
        if let Some(ref req) = canon_required_parent {
            verify_open_handle_metadata(0, &canon, Some(req.as_path()))?;
        }
        canon
    };
    Ok((file, verified_path, file_size))
}

/// Validate that `path` is a local regular file:
/// - Syntactically non-empty, non-UNC, and free of `..` traversal components (before any stat).
/// - No ancestor directory or leaf is a symlink or Windows reparse point (`symlink_metadata`).
/// - Canonicalized target is also a regular local file and not a UNC/network path.
pub fn validate_local_regular_file_no_symlink(path: &Path) -> Result<(PathBuf, fs::Metadata)> {
    validate_local_path_syntax(path)?;
    reject_reparse_points_in_path_components(path)?;
    let meta = reject_symlink_or_reparse_point(path)?;
    if !meta.is_file() {
        return Err(CoreError::InvalidArgument(
            "Selected path must be a regular local file.".to_string(),
        ));
    }
    let canonical = fs::canonicalize(path)?;
    if is_unc_or_network_path(&canonical) {
        return Err(CoreError::InvalidArgument(
            "Resolved file path points to a disallowed UNC/network location.".to_string(),
        ));
    }
    reject_reparse_points_in_path_components(&canonical)?;
    let canon_meta = reject_symlink_or_reparse_point(&canonical)?;
    if !canon_meta.is_file() {
        return Err(CoreError::InvalidArgument(
            "Resolved path must be a regular local file.".to_string(),
        ));
    }
    Ok((canonical, meta))
}

/// Validate the syntax and identity of a configured `sing-box` executable path without
/// requiring the file to exist yet (suitable for settings validation and pre-checks).
///
/// Enforces:
/// - Non-empty local path (rejects UNC/network paths like `\\server\share\...`).
/// - No unresolved `..` parent-directory traversal components.
/// - Strict basename allowlist: `sing-box.exe` on Windows (case-insensitive) or `sing-box` on Unix.
pub fn validate_sing_box_path_syntax(path: &Path) -> Result<()> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(CoreError::InvalidArgument(
            "sing-box executable path cannot be empty.".to_string(),
        ));
    }
    if is_unc_or_network_path(path) {
        return Err(CoreError::InvalidArgument(
            "UNC/network paths are not allowed for the sing-box executable.".to_string(),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CoreError::InvalidArgument(
            "Parent-directory traversal ('..') is not allowed in the sing-box executable path."
                .to_string(),
        ));
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        CoreError::InvalidArgument("sing-box executable path must include a file name.".to_string())
    })?;
    if !is_allowed_sing_box_basename(file_name) {
        let expected = if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        };
        return Err(CoreError::InvalidArgument(format!(
            "Invalid sing-box executable name \"{file_name}\". Expected \"{expected}\"."
        )));
    }
    Ok(())
}

/// Validate that `path` points to an existing local `sing-box` executable matching the strict
/// basename allowlist, rejecting arbitrary executables, scripts, UNC paths, traversal components,
/// and symlinks pointing to disallowed binaries.
pub fn validate_sing_box_executable_path(path: &Path) -> Result<PathBuf> {
    validate_sing_box_path_syntax(path)?;
    let resolved = absolutize(path);
    if !resolved.is_file() {
        return Err(CoreError::Process(
            "sing-box executable not found at configured path.".to_string(),
        ));
    }
    let canonical = fs::canonicalize(&resolved).map_err(|e| {
        CoreError::Process(format!("Failed to canonicalize sing-box executable path: {e}"))
    })?;
    if is_unc_or_network_path(&canonical) {
        return Err(CoreError::InvalidArgument(
            "sing-box executable resolved to a disallowed UNC/network path.".to_string(),
        ));
    }
    let canon_name = canonical
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !is_allowed_sing_box_basename(canon_name) {
        return Err(CoreError::InvalidArgument(format!(
            "sing-box executable resolved to a disallowed target \"{canon_name}\"."
        )));
    }
    Ok(resolved)
}

/// Strictly resolve the `sing-box` executable path.
///
/// Distinguishes between:
/// - **Unconfigured** (`explicit_path == None` and `THRONE_SDR_SINGBOX` unset/empty): searches
///   `default_base_dir()/runtime` and `PATH`, returning `Ok(Some(path))` or `Ok(None)`.
/// - **Explicitly configured** (`explicit_path == Some(...)` or `THRONE_SDR_SINGBOX` set):
///   validates and resolves ONLY the configured path and returns `Err(...)` if it is invalid,
///   missing, or deleted — NEVER silently falling back to `runtime/` or `PATH`.
pub fn resolve_sing_box_exe(explicit_path: Option<&Path>) -> Result<Option<PathBuf>> {
    let targets: HashSet<&str> = if cfg!(windows) {
        ["sing-box.exe"].into_iter().collect()
    } else {
        ["sing-box"].into_iter().collect()
    };

    let candidate = explicit_path.map(|p| p.to_path_buf()).or_else(|| {
        env::var("THRONE_SDR_SINGBOX")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    });

    if let Some(cand) = candidate {
        validate_local_path_syntax(&cand)?;
        let resolved = absolutize(&cand);
        if resolved.is_file() {
            return validate_sing_box_executable_path(&resolved).map(Some);
        }
        if resolved.is_dir() {
            let found = walk_for_file(&resolved, &targets, 3, 0).ok_or_else(|| {
                CoreError::Process(format!(
                    "Configured sing-box directory \"{}\" does not contain a valid sing-box executable.",
                    resolved.display()
                ))
            })?;
            return validate_sing_box_executable_path(&found).map(Some);
        }
        // Validate syntax first so bad basenames/UNC produce clear InvalidArgument errors,
        // otherwise report that the explicitly configured file is missing/deleted.
        validate_sing_box_path_syntax(&cand)?;
        return Err(CoreError::Process(format!(
            "Configured sing-box executable not found at \"{}\".",
            resolved.display()
        )));
    }

    let runtime_dir = default_base_dir().join("runtime");
    if let Some(found) = walk_for_file(&runtime_dir, &targets, 4, 0) {
        if let Ok(valid) = validate_sing_box_executable_path(&found) {
            return Ok(Some(valid));
        }
    }

    let names: &[&str] = if cfg!(windows) {
        &["sing-box.exe"]
    } else {
        &["sing-box"]
    };

    if let Ok(path_env) = env::var("PATH") {
        for dir in env::split_paths(&path_env) {
            if is_unc_or_network_path(&dir) {
                continue;
            }
            for name in names {
                let full = dir.join(name);
                if full.is_file() {
                    if let Ok(valid) = validate_sing_box_executable_path(&full) {
                        return Ok(Some(valid));
                    }
                }
            }
        }
    }

    Ok(None)
}

pub fn find_sing_box_exe(explicit_path: Option<&Path>) -> Option<PathBuf> {
    resolve_sing_box_exe(explicit_path).ok().flatten()
}

pub fn find_throne_dir(explicit_dir: Option<&Path>) -> Option<PathBuf> {
    let check_dir = |dir: &Path| -> Option<PathBuf> {
        let resolved = absolutize(dir);
        if resolved.join("Throne.exe").is_file() {
            return Some(resolved);
        }
        let nested = resolved.join("Throne");
        if nested.join("Throne.exe").is_file() {
            return Some(nested);
        }
        None
    };

    let candidate = explicit_dir.map(|p| p.to_path_buf()).or_else(|| {
        env::var("THRONE_SDR_THRONE_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    });

    if let Some(cand) = candidate {
        return check_dir(&cand);
    }

    let runtime_dir = default_base_dir().join("runtime");
    for rel in [runtime_dir.join("Throne").join("Throne"), runtime_dir.join("Throne")] {
        if let Some(hit) = check_dir(&rel) {
            return Some(hit);
        }
    }

    let targets: HashSet<&str> = ["throne.exe"].into_iter().collect();
    walk_for_file(&runtime_dir, &targets, 4, 0)
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

fn virtual_interface_regex() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(
            r"(?i)tun|tap|tailscale|radmin|vethernet|hyper-v|loopback|wintun|wireguard|zerotier|hamachi|nord|mullvad|proton|virtualbox|vbox|vmware|vmnet|docker|wsl|clash|sing-box|throne|nekobox|mihomo",
        )
        .expect("valid virtual interface regex")
    });
    &RE
}

fn preferred_interface_regex() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(?i)^(?:ethernet|wi-fi|wlan|en\d)").expect("valid preferred interface regex")
    });
    &RE
}

#[cfg(windows)]
fn powershell_utf8(script: &str) -> Option<String> {
    let mut cmd = Command::new("powershell.exe");
    hide_window(&mut cmd);
    cmd.args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); {script}"
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = with_windows_spawn_lock(|| cmd.spawn()).ok()?;
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (!text.is_empty()).then_some(text)
}

#[cfg(windows)]
fn query_default_route_interface_windows() -> Option<String> {
    powershell_utf8(
        "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1 -ExpandProperty InterfaceAlias",
    )
}

#[cfg(all(test, windows))]
#[test]
fn powershell_emits_utf8_for_cyrillic_interface_names() {
    assert_eq!(
        powershell_utf8("'Беспроводная сеть'").as_deref(),
        Some("Беспроводная сеть")
    );
}

#[cfg(not(windows))]
fn query_default_route_interface_windows() -> Option<String> {
    None
}

pub fn list_system_ipv4_adapters() -> Vec<NetworkAdapter> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        if let IpAddr::V4(v4) = iface.addr.ip() {
            let is_loopback = iface.is_loopback() || v4.is_loopback();
            out.push(NetworkAdapter {
                name: iface.name,
                ipv4: v4.to_string(),
                is_loopback,
            });
        }
    }
    out
}

/// Pure, testable physical IPv4 interface selector matching Node v1 heuristics.
pub fn detect_physical_interface_from_list(
    adapters: &[NetworkAdapter],
    explicit_name: Option<&str>,
    default_route_interface: Option<&str>,
) -> Result<Option<PhysicalInterface>> {
    let explicit = explicit_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(target) = explicit {
        let mut available = Vec::new();
        for a in adapters {
            if a.is_loopback {
                continue;
            }
            available.push(format!("{} ({})", a.name, a.ipv4));
            if a.name.eq_ignore_ascii_case(&target) {
                return Ok(Some(PhysicalInterface {
                    interface_name: a.name.clone(),
                    ipv4: a.ipv4.clone(),
                }));
            }
        }
        let hint = if available.is_empty() {
            String::new()
        } else {
            format!(" Available IPv4 interfaces: {}.", available.join(", "))
        };
        return Err(CoreError::InvalidArgument(format!(
            "Network interface \"{target}\" not found or has no IPv4 address.{hint}"
        )));
    }

    let virtual_re = virtual_interface_regex();
    let mut candidates = Vec::new();
    for a in adapters {
        if a.is_loopback || virtual_re.is_match(&a.name) {
            continue;
        }
        if a.ipv4.starts_with("169.254.") || a.ipv4.starts_with("172.19.") {
            continue;
        }
        candidates.push(PhysicalInterface {
            interface_name: a.name.clone(),
            ipv4: a.ipv4.clone(),
        });
    }

    if candidates.is_empty() {
        return Ok(None);
    }

    if let Some(route_alias) = default_route_interface {
        if let Some(found) = candidates
            .iter()
            .find(|c| c.interface_name.eq_ignore_ascii_case(route_alias))
        {
            return Ok(Some(found.clone()));
        }
    }

    let non_host_only: Vec<PhysicalInterface> = candidates
        .iter()
        .filter(|c| !c.ipv4.starts_with("192.168.56."))
        .cloned()
        .collect();
    let pool = if non_host_only.is_empty() {
        candidates
    } else {
        non_host_only
    };

    let pref_re = preferred_interface_regex();
    if let Some(preferred) = pool
        .iter()
        .find(|c| pref_re.is_match(&c.interface_name) || c.ipv4.starts_with("192.168."))
    {
        return Ok(Some(preferred.clone()));
    }

    Ok(pool.into_iter().next())
}

pub fn detect_physical_interface(interface_name: Option<&str>) -> Result<Option<PhysicalInterface>> {
    let env_iface = env::var("THRONE_SDR_INTERFACE").ok();
    let explicit = interface_name
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| env_iface.as_deref().map(str::trim).filter(|s| !s.is_empty()));

    let adapters = list_system_ipv4_adapters();
    let default_route = if explicit.is_none() && adapters.len() > 1 {
        query_default_route_interface_windows()
    } else {
        None
    };

    detect_physical_interface_from_list(&adapters, explicit, default_route.as_deref())
}

pub fn absolutize(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| default_base_dir())
            .join(p)
    }
}

pub fn path_to_forward_slashes(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

#[cfg(windows)]
pub fn hide_window(cmd: &mut Command) -> &mut Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    cmd.creation_flags(CREATE_NO_WINDOW)
}

#[cfg(not(windows))]
pub fn hide_window(cmd: &mut Command) -> &mut Command {
    cmd
}

pub const DEFAULT_SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(30);
const SUBPROCESS_POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_SUBPROCESS_CAPTURE_BYTES: usize = 1024 * 1024;
const READER_CLEANUP_TIMEOUT: Duration = Duration::from_millis(500);
const READER_FINISH_TIMEOUT: Duration = Duration::from_secs(2);

fn drain_pipe_bounded(mut pipe: impl Read) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if captured.len() < MAX_SUBPROCESS_CAPTURE_BYTES {
                    let take = (MAX_SUBPROCESS_CAPTURE_BYTES - captured.len()).min(n);
                    captured.extend_from_slice(&buf[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    captured
}

/// RAII guard that kills and reaps a spawned child (and unconditionally terminates its entire
/// Windows Job Object process tree via `TerminateJobObject`, including any surviving grandchildren
/// whose parent already exited) whenever setup fails, cancellation/timeout occurs, the child exits,
/// or the guard is dropped early.
#[cfg(windows)]
mod win_suspended_spawn {
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::marker::PhantomData;
    use std::mem::{size_of, size_of_val, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::ExitStatusExt;
    use std::path::Path;
    use std::process::{Command, ExitStatus};
    use std::ptr::{null, null_mut};
    use std::sync::Mutex;

    use windows_sys::Win32::Foundation::{
        SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
        InitializeProcThreadAttributeList, ResumeThread, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
        CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES,
        STARTUPINFOEXW,
    };

    use crate::elevation::quote_windows_arg;
    use crate::error::{CoreError, Result};
    use crate::vpn_controller::job_object::WindowsJobObject;

    /// Serialize inheritable pipe marking + `CreateProcessW` + parent write-end close so
    /// unrelated threads spawning processes without an explicit handle list cannot race with
    /// our brief inheritability window.
    pub(super) static WIN_SPAWN_LOCK: Mutex<()> = Mutex::new(());

    /// RAII guard for a Windows `PROC_THREAD_ATTRIBUTE_LIST` configured with
    /// `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`. Guarantees `DeleteProcThreadAttributeList` runs
    /// on every exit path and statically ties the attribute list lifetime to the handle slice.
    struct ProcThreadAttributeListGuard<'a> {
        _backing: Vec<usize>,
        ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
        _handles: PhantomData<&'a [HANDLE]>,
    }

    impl<'a> ProcThreadAttributeListGuard<'a> {
        fn with_handle_list(handles: &'a [HANDLE]) -> Result<Self> {
            let mut size: usize = 0;
            unsafe {
                let _ = InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
            }
            if size == 0 {
                return Err(CoreError::Process(format!(
                    "InitializeProcThreadAttributeList(size) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let word_count = size.div_ceil(size_of::<usize>());
            let mut backing = vec![0usize; word_count];
            let ptr: LPPROC_THREAD_ATTRIBUTE_LIST = backing.as_mut_ptr().cast();
            let init_ok = unsafe { InitializeProcThreadAttributeList(ptr, 1, 0, &mut size) };
            if init_ok == 0 {
                return Err(CoreError::Process(format!(
                    "InitializeProcThreadAttributeList failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            // Construct guard immediately so DeleteProcThreadAttributeList runs even if
            // UpdateProcThreadAttribute fails.
            let guard = Self {
                _backing: backing,
                ptr,
                _handles: PhantomData,
            };

            let update_ok = unsafe {
                UpdateProcThreadAttribute(
                    guard.ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles.as_ptr().cast(),
                    size_of_val(handles),
                    null_mut(),
                    null_mut(),
                )
            };
            if update_ok == 0 {
                return Err(CoreError::Process(format!(
                    "UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            Ok(guard)
        }

        fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.ptr
        }
    }

    impl Drop for ProcThreadAttributeListGuard<'_> {
        fn drop(&mut self) {
            unsafe {
                DeleteProcThreadAttributeList(self.ptr);
            }
        }
    }

    fn encode_wide_nul(s: &OsStr) -> Result<Vec<u16>> {
        let mut wide: Vec<u16> = s.encode_wide().collect();
        if wide.contains(&0) {
            return Err(CoreError::InvalidArgument(
                "Process parameter cannot contain NUL characters.".to_string(),
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    fn build_command_line(cmd: &Command) -> Result<Vec<u16>> {
        let mut parts: Vec<String> = Vec::new();
        let prog_str = cmd.get_program().to_str().ok_or_else(|| {
            CoreError::InvalidArgument("Command program path must be valid UTF-8.".to_string())
        })?;
        parts.push(quote_windows_arg(prog_str)?);
        for arg in cmd.get_args() {
            let arg_str = arg.to_str().ok_or_else(|| {
                CoreError::InvalidArgument("Command argument must be valid UTF-8.".to_string())
            })?;
            parts.push(quote_windows_arg(arg_str)?);
        }
        let joined = parts.join(" ");
        let mut wide: Vec<u16> = joined.encode_utf16().collect();
        wide.push(0);
        Ok(wide)
    }

    fn build_env_block(cmd: &Command) -> Result<Option<Vec<u16>>> {
        let mut overrides = cmd.get_envs().peekable();
        if overrides.peek().is_none() {
            return Ok(None);
        }
        // Windows requires Unicode environment blocks sorted case-insensitively by key.
        let mut merged: BTreeMap<String, (OsString, OsString)> = BTreeMap::new();
        for (k, v) in std::env::vars_os() {
            merged.insert(k.to_string_lossy().to_uppercase(), (k, v));
        }
        for (k, v_opt) in overrides {
            let upper = k.to_string_lossy().to_uppercase();
            match v_opt {
                Some(v) => {
                    merged.insert(upper, (k.to_os_string(), v.to_os_string()));
                }
                None => {
                    merged.remove(&upper);
                }
            }
        }
        let mut block: Vec<u16> = Vec::new();
        for (_, (k, v)) in merged {
            let k_wide: Vec<u16> = k.encode_wide().collect();
            let v_wide: Vec<u16> = v.encode_wide().collect();
            if k_wide.contains(&0) || v_wide.contains(&0) {
                return Err(CoreError::InvalidArgument(
                    "Environment variable cannot contain NUL characters.".to_string(),
                ));
            }
            block.extend_from_slice(&k_wide);
            block.push(b'=' as u16);
            block.extend_from_slice(&v_wide);
            block.push(0);
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        Ok(Some(block))
    }

    fn set_handle_inheritable(handle: HANDLE) -> Result<()> {
        let set_ok = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        if set_ok == 0 {
            return Err(CoreError::Process(format!(
                "SetHandleInformation(HANDLE_FLAG_INHERIT) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    fn create_pipe_non_inheritable() -> Result<(fs::File, OwnedHandle)> {
        let mut read_raw: HANDLE = null_mut();
        let mut write_raw: HANDLE = null_mut();
        // Create both ends non-inheritable; only the write end is marked inheritable inside
        // WIN_SPAWN_LOCK immediately before passing it in PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
        let ok = unsafe { CreatePipe(&mut read_raw, &mut write_raw, null(), 0) };
        if ok == 0 {
            return Err(CoreError::Process(format!(
                "CreatePipe failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let read_file = unsafe { fs::File::from_raw_handle(read_raw) };
        let write_handle = unsafe { OwnedHandle::from_raw_handle(write_raw) };
        Ok((read_file, write_handle))
    }

    fn open_nul_stdin_non_inheritable() -> Result<OwnedHandle> {
        let nul_path: Vec<u16> = "NUL\0".encode_utf16().collect();
        let raw = unsafe {
            CreateFileW(
                nul_path.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(CoreError::Process(format!(
                "CreateFileW(NUL) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    pub(super) struct CancellableChildGuard {
        pid: u32,
        process: Option<OwnedHandle>,
        main_thread: Option<OwnedHandle>,
        job: Option<WindowsJobObject>,
    }

    impl CancellableChildGuard {
        /// Spawn `cmd` suspended (`EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW`)
        /// with an explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` restricting inheritance strictly to
        /// `[stdin_nul, stdout_write, stderr_write]`, close parent write ends immediately after spawn,
        /// and assign the process handle to a `WindowsJobObject` BEFORE returning so the child cannot
        /// execute a single instruction outside the Job Object.
        pub(super) fn spawn_suspended_in_job(
            cmd: &Command,
            label: &str,
        ) -> Result<(Self, fs::File, fs::File)> {
            let mut cmd_line = build_command_line(cmd)?;
            let prog_path = Path::new(cmd.get_program());
            let explicit_app_name = if prog_path.components().count() > 1 && prog_path.is_file() {
                Some(encode_wide_nul(cmd.get_program())?)
            } else {
                None
            };
            let cwd_wide = match cmd.get_current_dir() {
                Some(dir) => Some(encode_wide_nul(dir.as_os_str())?),
                None => None,
            };
            let env_block = build_env_block(cmd)?;

            let mut creation_flags =
                EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW;
            if env_block.is_some() {
                creation_flags |= CREATE_UNICODE_ENVIRONMENT;
            }

            let nul_stdin = open_nul_stdin_non_inheritable()?;
            let (stdout_read, stdout_write) = create_pipe_non_inheritable()?;
            let (stderr_read, stderr_write) = create_pipe_non_inheritable()?;

            let (pid, process_handle, thread_handle) = {
                let _spawn_guard = WIN_SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                // Move handle ownership inside the lock scope AFTER `_spawn_guard` so Rust's
                // LIFO drop order guarantees all inheritable handles are closed BEFORE the
                // spawn mutex is released on any early `?` error path.
                let nul_stdin = nul_stdin;
                let stdout_write = stdout_write;
                let stderr_write = stderr_write;

                // Windows requires every handle in PROC_THREAD_ATTRIBUTE_HANDLE_LIST to have
                // HANDLE_FLAG_INHERIT set, while guaranteeing ONLY listed handles are inherited.
                let inherited_handles: [HANDLE; 3] = [
                    nul_stdin.as_raw_handle(),
                    stdout_write.as_raw_handle(),
                    stderr_write.as_raw_handle(),
                ];
                for &h in &inherited_handles {
                    set_handle_inheritable(h)?;
                }

                let attr_list = ProcThreadAttributeListGuard::with_handle_list(&inherited_handles)?;

                let mut si_ex: STARTUPINFOEXW = unsafe { zeroed() };
                si_ex.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
                si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                si_ex.StartupInfo.hStdInput = inherited_handles[0];
                si_ex.StartupInfo.hStdOutput = inherited_handles[1];
                si_ex.StartupInfo.hStdError = inherited_handles[2];
                si_ex.lpAttributeList = attr_list.as_ptr();

                let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
                let ok = unsafe {
                    CreateProcessW(
                        explicit_app_name
                            .as_ref()
                            .map_or(null(), |v| v.as_ptr()),
                        cmd_line.as_mut_ptr(),
                        null(),
                        null(),
                        1, // bInheritHandles = TRUE; restricted strictly to PROC_THREAD_ATTRIBUTE_HANDLE_LIST
                        creation_flags,
                        env_block
                            .as_ref()
                            .map_or(null(), |v| v.as_ptr().cast()),
                        cwd_wide.as_ref().map_or(null(), |v| v.as_ptr()),
                        &si_ex.StartupInfo,
                        &mut pi,
                    )
                };

                // Release attribute list and close parent-side write ends + NUL stdin IMMEDIATELY.
                drop(attr_list);
                drop(stdout_write);
                drop(stderr_write);
                drop(nul_stdin);

                if ok == 0 {
                    return Err(CoreError::Process(format!(
                        "Failed to spawn {label}: {}",
                        std::io::Error::last_os_error()
                    )));
                }

                let proc_h = unsafe { OwnedHandle::from_raw_handle(pi.hProcess) };
                let thread_h = unsafe { OwnedHandle::from_raw_handle(pi.hThread) };
                (pi.dwProcessId, proc_h, thread_h)
            };

            // Wrap immediately in guard so any failure below terminates and reaps the suspended process.
            let mut guard = Self {
                pid,
                process: Some(process_handle),
                main_thread: Some(thread_handle),
                job: None,
            };

            let job = WindowsJobObject::new_kill_on_close()?;
            let raw_proc = guard.process.as_ref().expect("process active").as_raw_handle();
            job.assign_process_handle(raw_proc)?;
            guard.job = Some(job);

            Ok((guard, stdout_read, stderr_read))
        }

        pub(super) fn pid(&self) -> u32 {
            self.pid
        }

        /// Resume the suspended child process AFTER Job Object assignment and pipe reader setup.
        pub(super) fn resume(&mut self, label: &str) -> Result<()> {
            let Some(thread_handle) = self.main_thread.take() else {
                return Ok(());
            };
            let prev_suspend_count = unsafe { ResumeThread(thread_handle.as_raw_handle()) };
            if prev_suspend_count == u32::MAX {
                let err = std::io::Error::last_os_error();
                self.kill_and_reap();
                return Err(CoreError::Process(format!(
                    "Failed to resume {label}: {err}"
                )));
            }
            Ok(())
        }

        pub(super) fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            let Some(ref proc_handle) = self.process else {
                return Ok(None);
            };
            let wait = unsafe { WaitForSingleObject(proc_handle.as_raw_handle(), 0) };
            if wait == WAIT_TIMEOUT {
                return Ok(None);
            }
            if wait != WAIT_OBJECT_0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut exit_code: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(proc_handle.as_raw_handle(), &mut exit_code) };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Some(ExitStatus::from_raw(exit_code)))
        }

        pub(super) fn kill_and_reap(&mut self) {
            // Unconditionally terminate the entire Job Object (including surviving grandchildren).
            if let Some(job) = self.job.take() {
                job.terminate(1);
                drop(job);
            }
            if let Some(proc_handle) = self.process.take() {
                unsafe {
                    let _ = TerminateProcess(proc_handle.as_raw_handle(), 1);
                    let _ = WaitForSingleObject(proc_handle.as_raw_handle(), 2000);
                }
            }
            self.main_thread.take();
        }

        pub(super) fn finish_exited(&mut self) {
            // Immediate child already exited; STILL unconditionally call TerminateJobObject
            // so any surviving grandchildren holding inherited stdout/stderr pipes are terminated.
            self.main_thread.take();
            self.process.take();
            if let Some(job) = self.job.take() {
                job.terminate(1);
                drop(job);
            }
        }
    }

    impl Drop for CancellableChildGuard {
        fn drop(&mut self) {
            self.kill_and_reap();
        }
    }
}

#[cfg(not(windows))]
struct CancellableChildGuard {
    child: Option<Child>,
}

#[cfg(not(windows))]
impl CancellableChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child still active")
    }

    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.child_mut().try_wait()
    }

    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn finish_exited(&mut self) {
        self.child = None;
    }
}

#[cfg(not(windows))]
impl Drop for CancellableChildGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

struct PipeReaderHandle {
    handle: thread::JoinHandle<()>,
    rx: mpsc::Receiver<Vec<u8>>,
}

impl PipeReaderHandle {
    fn collect_bounded(self, timeout: Duration) -> Vec<u8> {
        match self.rx.recv_timeout(timeout) {
            Ok(data) => {
                let _ = self.handle.join();
                data
            }
            Err(_) => {
                // Bounded cleanup: detach reader thread rather than hanging indefinitely
                // if an external handle kept the pipe write end open after kill.
                drop(self.handle);
                Vec::new()
            }
        }
    }

    fn finish_cleanup_bounded(self) {
        let _ = self.collect_bounded(READER_CLEANUP_TIMEOUT);
    }
}

fn spawn_pipe_reader<R, F>(
    pipe: R,
    thread_name: &str,
    spawner: &mut F,
) -> std::io::Result<PipeReaderHandle>
where
    R: Read + Send + 'static,
    F: FnMut(&str, Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<thread::JoinHandle<()>>,
{
    let (tx, rx) = mpsc::channel();
    let handle = spawner(
        thread_name,
        Box::new(move || {
            let data = drain_pipe_bounded(pipe);
            let _ = tx.send(data);
        }),
    )?;
    Ok(PipeReaderHandle { handle, rx })
}

/// Cross-platform handle to a child process bound to a Windows Job Object with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (via `CREATE_SUSPENDED` + `AssignProcessToJobObject`
/// before `ResumeThread`) so neither the child nor any grandchild can outlive the guard or parent.
pub struct JobBoundChild {
    #[cfg(windows)]
    inner: win_suspended_spawn::CancellableChildGuard,
    #[cfg(not(windows))]
    inner: CancellableChildGuard,
}

impl JobBoundChild {
    /// Spawn `cmd` suspended inside a fresh `KILL_ON_JOB_CLOSE` Job Object (Windows) or as a
    /// piped child (non-Windows), returning `(guard, stdout_reader, stderr_reader)`.
    /// Call [`JobBoundChild::resume`] after starting pipe drainers.
    pub fn spawn_suspended_in_job(
        cmd: &mut Command,
        label: &str,
    ) -> Result<(Self, Option<Box<dyn Read + Send>>, Option<Box<dyn Read + Send>>)> {
        #[cfg(windows)]
        {
            let (inner, stdout_read, stderr_read) =
                win_suspended_spawn::CancellableChildGuard::spawn_suspended_in_job(cmd, label)?;
            Ok((
                Self { inner },
                Some(Box::new(stdout_read)),
                Some(Box::new(stderr_read)),
            ))
        }
        #[cfg(not(windows))]
        {
            hide_window(cmd);
            let child = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| CoreError::Process(format!("Failed to spawn {label}: {e}")))?;
            let mut inner = CancellableChildGuard::new(child);
            let stdout_pipe = inner
                .child_mut()
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>);
            let stderr_pipe = inner
                .child_mut()
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>);
            Ok((Self { inner }, stdout_pipe, stderr_pipe))
        }
    }

    pub fn resume(&mut self, label: &str) -> Result<()> {
        #[cfg(windows)]
        {
            self.inner.resume(label)
        }
        #[cfg(not(windows))]
        {
            let _ = label;
            Ok(())
        }
    }

    pub fn pid(&self) -> Option<u32> {
        #[cfg(windows)]
        {
            Some(self.inner.pid())
        }
        #[cfg(not(windows))]
        {
            self.inner.child.as_ref().map(|c| c.id())
        }
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.inner.try_wait()
    }

    pub fn kill_and_reap(&mut self) {
        self.inner.kill_and_reap();
    }
}

/// Serialize Windows process creation against `run_command_cancellable`'s brief window where
/// `[nul_stdin, stdout_write, stderr_write]` are marked inheritable before `CreateProcessW`
/// and closed immediately after. All `Command::spawn()` calls across the workspace must wrap
/// `.spawn()` with this helper so no concurrent child can inherit temporary pipe write ends.
///
/// On non-Windows platforms this simply invokes `f()`.
pub fn with_windows_spawn_lock<T>(f: impl FnOnce() -> T) -> T {
    #[cfg(windows)]
    {
        let _guard = win_suspended_spawn::WIN_SPAWN_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        f()
    }
    #[cfg(not(windows))]
    {
        f()
    }
}

fn run_command_cancellable_with_spawner<F>(
    cmd: &mut Command,
    cancel: Option<&AtomicBool>,
    timeout: Duration,
    label: &str,
    mut spawner: F,
) -> Result<Output>
where
    F: FnMut(&str, Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<thread::JoinHandle<()>>,
{
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(CoreError::Process(format!("{label} cancelled.")));
    }

    #[cfg(windows)]
    let (mut guard, stdout_pipe, stderr_pipe) = {
        let (guard, stdout_read, stderr_read) =
            win_suspended_spawn::CancellableChildGuard::spawn_suspended_in_job(cmd, label)?;
        (guard, Some(stdout_read), Some(stderr_read))
    };

    #[cfg(not(windows))]
    let (mut guard, stdout_pipe, stderr_pipe) = {
        hide_window(cmd);
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CoreError::Process(format!("Failed to spawn {label}: {e}")))?;
        let mut guard = CancellableChildGuard::new(child);
        let stdout_pipe = guard.child_mut().stdout.take();
        let stderr_pipe = guard.child_mut().stderr.take();
        (guard, stdout_pipe, stderr_pipe)
    };

    let mut stdout_reader = match stdout_pipe {
        Some(pipe) => Some(
            spawn_pipe_reader(pipe, "throne-cmd-stdout", &mut spawner).map_err(|e| {
                CoreError::Process(format!("Failed to spawn {label} stdout reader thread: {e}"))
            })?,
        ),
        None => None,
    };
    let stderr_reader = match stderr_pipe {
        Some(pipe) => Some(
            spawn_pipe_reader(pipe, "throne-cmd-stderr", &mut spawner).map_err(|e| {
                // Guard drop will kill+reap child; bound cleanup of stdout reader too.
                guard.kill_and_reap();
                if let Some(h) = stdout_reader.take() {
                    h.finish_cleanup_bounded();
                }
                CoreError::Process(format!("Failed to spawn {label} stderr reader thread: {e}"))
            })?,
        ),
        None => None,
    };

    #[cfg(windows)]
    if let Err(err) = guard.resume(label) {
        if let Some(h) = stdout_reader {
            h.finish_cleanup_bounded();
        }
        if let Some(h) = stderr_reader {
            h.finish_cleanup_bounded();
        }
        return Err(err);
    }

    let started = Instant::now();
    let status = loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            guard.kill_and_reap();
            if let Some(h) = stdout_reader {
                h.finish_cleanup_bounded();
            }
            if let Some(h) = stderr_reader {
                h.finish_cleanup_bounded();
            }
            return Err(CoreError::Process(format!("{label} cancelled.")));
        }

        match guard.try_wait() {
            Ok(Some(status)) => {
                guard.finish_exited();
                break status;
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    guard.kill_and_reap();
                    if let Some(h) = stdout_reader {
                        h.finish_cleanup_bounded();
                    }
                    if let Some(h) = stderr_reader {
                        h.finish_cleanup_bounded();
                    }
                    return Err(CoreError::Process(format!(
                        "{label} timed out after {:.1}s.",
                        timeout.as_secs_f64()
                    )));
                }
                thread::sleep(SUBPROCESS_POLL_INTERVAL);
            }
            Err(e) => {
                guard.kill_and_reap();
                if let Some(h) = stdout_reader {
                    h.finish_cleanup_bounded();
                }
                if let Some(h) = stderr_reader {
                    h.finish_cleanup_bounded();
                }
                return Err(CoreError::Process(format!(
                    "Failed waiting for {label}: {e}"
                )));
            }
        }
    };

    let stdout = stdout_reader
        .map(|h| h.collect_bounded(READER_FINISH_TIMEOUT))
        .unwrap_or_default();
    let stderr = stderr_reader
        .map(|h| h.collect_bounded(READER_FINISH_TIMEOUT))
        .unwrap_or_default();

    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Spawn a subprocess and wait for it with cooperative cancellation (polled every 25ms)
/// and a hard wall-clock timeout, draining stdout/stderr on dedicated reader threads
/// to avoid pipe deadlocks. On cancellation or timeout, the child and its Windows Job Object
/// process tree (including grandchildren) are killed and reaped with bounded reader cleanup.
pub fn run_command_cancellable(
    cmd: &mut Command,
    cancel: Option<&AtomicBool>,
    timeout: Duration,
    label: &str,
) -> Result<Output> {
    run_command_cancellable_with_spawner(cmd, cancel, timeout, label, |name, f| {
        thread::Builder::new().name(name.to_string()).spawn(f)
    })
}

#[cfg(test)]
mod cancellable_tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn thread_spawn_failure_kills_and_reaps_child_cleanly() {
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 30",
        ]);

        let spawned_pid = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let pid_clone = std::sync::Arc::clone(&spawned_pid);

        // Verify failure on 2nd thread spawn (stderr) after stdout thread already spawned
        // kills and reaps the child without hanging or leaking orphans.
        let mut calls = 0usize;
        let started = Instant::now();
        let err = run_command_cancellable_with_spawner(
            &mut cmd,
            None,
            Duration::from_secs(10),
            "injected-spawn-fail",
            move |name, f| {
                calls += 1;
                if calls == 2 {
                    Err(std::io::Error::other("simulated thread spawn failure"))
                } else {
                    let _ = &pid_clone;
                    thread::Builder::new().name(name.to_string()).spawn(f)
                }
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("simulated thread spawn failure"),
            "unexpected error: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "cleanup took too long: {:?}",
            started.elapsed()
        );

        // Also test failing on the 1st thread spawn while recording child PID via marker file.
        let marker = std::env::temp_dir().join(format!(
            "throne-paths-spawn-fail-pid-{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&marker);
        let mut cmd2 = Command::new("powershell.exe");
        cmd2.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "Set-Content -Path '{}' -Value $PID; Start-Sleep -Seconds 30",
                marker.display()
            ),
        ]);
        let err2 = run_command_cancellable_with_spawner(
            &mut cmd2,
            None,
            Duration::from_secs(10),
            "injected-spawn-fail-1",
            |_name, _f| Err(std::io::Error::other("first thread failed")),
        )
        .unwrap_err();
        assert!(err2.to_string().contains("first thread failed"));
        if let Ok(raw_pid) = fs::read_to_string(&marker) {
            if let Ok(pid) = raw_pid.trim().parse::<u32>() {
                assert!(
                    !crate::state::is_pid_alive(pid),
                    "child PID {pid} must be terminated after thread spawn failure"
                );
            }
        }
        let _ = fs::remove_file(&marker);
    }

    #[cfg(windows)]
    #[test]
    fn grandchild_inheriting_pipes_is_killed_promptly_on_timeout_and_cancel() {
        let marker = std::env::temp_dir().join(format!(
            "throne-paths-grandchild-pid-{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&marker);

        // Child spawns a grandchild inheriting stdout/stderr via .NET ProcessStartInfo
        // (UseShellExecute = false) that sleeps 30s, writes grandchild PID, then child sleeps 30s.
        let script = format!(
            "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30' -NoNewWindow -PassThru; \
             Set-Content -Path '{}' -Value $p.Id; \
             Start-Sleep -Seconds 30",
            marker.display()
        );
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);

        let started = Instant::now();
        let err = run_command_cancellable(
            &mut cmd,
            None,
            Duration::from_millis(900),
            "grandchild-timeout-test",
        )
        .unwrap_err();
        let elapsed = started.elapsed();

        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "run_command_cancellable hung on grandchild inherited pipes ({elapsed:?})"
        );

        // Give OS a brief moment to finalize process table if grandchild had started before timeout.
        if let Ok(raw_pid) = fs::read_to_string(&marker) {
            if let Ok(grandchild_pid) = raw_pid.trim().parse::<u32>() {
                thread::sleep(Duration::from_millis(100));
                assert!(
                    !crate::state::is_pid_alive(grandchild_pid),
                    "grandchild PID {grandchild_pid} must be terminated by WindowsJobObject"
                );
            }
        }
        let _ = fs::remove_file(&marker);

        // Also verify cooperative cancellation terminates grandchild promptly without pipe hang.
        let marker_cancel = std::env::temp_dir().join(format!(
            "throne-paths-grandchild-cancel-pid-{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&marker_cancel);
        let cancel_script = format!(
            "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30' -NoNewWindow -PassThru; \
             Set-Content -Path '{}' -Value $p.Id; \
             Start-Sleep -Seconds 30",
            marker_cancel.display()
        );
        let cancel_flag = std::sync::Arc::new(AtomicBool::new(false));
        let cancel_trigger = std::sync::Arc::clone(&cancel_flag);
        let trigger_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(700));
            cancel_trigger.store(true, Ordering::Release);
        });
        let mut cancel_cmd = Command::new("powershell.exe");
        cancel_cmd.args(["-NoProfile", "-NonInteractive", "-Command", &cancel_script]);
        let started_cancel = Instant::now();
        let cancel_err = run_command_cancellable(
            &mut cancel_cmd,
            Some(cancel_flag.as_ref()),
            Duration::from_secs(15),
            "grandchild-cancel-test",
        )
        .unwrap_err();
        let _ = trigger_thread.join();
        assert!(
            cancel_err.to_string().contains("cancelled"),
            "expected cancellation error, got: {cancel_err}"
        );
        assert!(
            started_cancel.elapsed() < Duration::from_secs(4),
            "cancellation hung on grandchild inherited pipes ({:?})",
            started_cancel.elapsed()
        );
        if let Ok(raw_pid) = fs::read_to_string(&marker_cancel) {
            if let Ok(grandchild_pid) = raw_pid.trim().parse::<u32>() {
                thread::sleep(Duration::from_millis(100));
                assert!(
                    !crate::state::is_pid_alive(grandchild_pid),
                    "grandchild PID {grandchild_pid} must be terminated on cancel"
                );
            }
        }
        let _ = fs::remove_file(&marker_cancel);
    }

    #[cfg(windows)]
    #[test]
    fn suspended_spawn_assigns_job_before_execution_and_kills_surviving_grandchild_after_child_exit() {
        // Part A: Process spawned suspended into Job Object MUST NOT execute before resume(),
        // and dropping the guard before resume() kills it cleanly without creating any side effect.
        let suspended_marker = std::env::temp_dir().join(format!(
            "throne-paths-suspended-marker-{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&suspended_marker);
        let mut suspended_cmd = Command::new("powershell.exe");
        suspended_cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("Set-Content -Path '{}' -Value 'ran'", suspended_marker.display()),
        ]);
        {
            let (guard, _stdout, _stderr) =
                win_suspended_spawn::CancellableChildGuard::spawn_suspended_in_job(
                    &suspended_cmd,
                    "suspended-check",
                )
                .unwrap();
            thread::sleep(Duration::from_millis(200));
            assert!(
                !suspended_marker.exists(),
                "suspended child must not execute any instructions prior to ResumeThread"
            );
            drop(guard);
        }
        assert!(
            !suspended_marker.exists(),
            "dropping suspended guard must terminate process before execution"
        );

        // Part B: Immediate child spawns a long-lived grandchild inheriting stdout/stderr and
        // immediately exits with status 0. Because Job Object assignment happened before
        // ResumeThread and TerminateJobObject runs unconditionally on finish_exited(), the
        // surviving grandchild MUST be terminated promptly and pipe reading MUST NOT hang.
        let gc_marker = std::env::temp_dir().join(format!(
            "throne-paths-surviving-gc-pid-{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&gc_marker);
        let script = format!(
            "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30' -NoNewWindow -PassThru; \
             Set-Content -Path '{}' -Value $p.Id; \
             Write-Output 'CHILD_DONE'; \
             exit 0",
            gc_marker.display()
        );
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);

        let started = Instant::now();
        let output = run_command_cancellable(
            &mut cmd,
            None,
            Duration::from_secs(10),
            "surviving-grandchild-after-exit",
        )
        .unwrap();
        let elapsed = started.elapsed();

        assert!(output.status.success(), "child should exit 0");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("CHILD_DONE"),
            "stdout from child before exit must be captured: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(
            elapsed < Duration::from_secs(6),
            "cleanup hung waiting on surviving grandchild inherited pipes ({elapsed:?})"
        );

        let raw_pid = fs::read_to_string(&gc_marker)
            .expect("child should have written grandchild PID before exiting");
        let grandchild_pid: u32 = raw_pid.trim().parse().expect("valid grandchild PID");
        thread::sleep(Duration::from_millis(150));
        assert!(
            !crate::state::is_pid_alive(grandchild_pid),
            "surviving grandchild PID {grandchild_pid} must be terminated unconditionally by TerminateJobObject after immediate child exit"
        );
        let _ = fs::remove_file(&gc_marker);
    }

    #[test]
    fn is_unc_or_network_path_handles_cyrillic_and_unicode_paths_without_panic() {
        // Byte index 8 lands directly inside multi-byte UTF-8 Cyrillic characters:
        // "E:\\Фото\\фон.png" -> byte 8 is inside 'т' (bytes 7..9)
        // "\\\\?\\E:\\Фото\\фон.png" -> byte 8 is inside 'Ф' (bytes 7..9)
        // "Фото/фон.png" -> byte 8 is inside '/' or multi-byte char depending on prefix
        for local_path in [
            Path::new(r"E:\Фото\фон.png"),
            Path::new(r"\\?\E:\Фото\фон.png"),
            Path::new(r"C:\Обои\фон.png"),
            Path::new("Фото/фон.png"),
            Path::new("Фо/фон.png"),
            Path::new(r"E:\a\Фото\фон.png"),
        ] {
            assert!(
                !is_unc_or_network_path(local_path),
                "local Unicode path must not be classified as UNC/network: {}",
                local_path.display()
            );
            assert!(
                validate_local_path_syntax(local_path).is_ok(),
                "local Unicode path syntax must be accepted: {}",
                local_path.display()
            );
        }

        for network_path in [
            Path::new(r"\\?\UNC\server\share\Фото\фон.png"),
            Path::new(r"\\?\unc\server\share\фон.png"),
            Path::new(r"\\?\Unc\server\share\a.png"),
            Path::new(r"\\server\share\Фото\фон.png"),
            Path::new(r"\\.\PhysicalDrive0"),
            Path::new("//server/share/Фото/фон.png"),
        ] {
            assert!(
                is_unc_or_network_path(network_path),
                "UNC/network/device path must be rejected: {}",
                network_path.display()
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_cancellable_and_std_command_spawns_do_not_leak_handles_or_hang_pipes() {
        use std::process::Stdio;
        use std::sync::{Arc, Barrier};

        // Spawn a long-lived sibling child via std::process::Command::spawn() while parallel
        // threads run `run_command_cancellable` and `std::process::Command::spawn()`.
        // If `run_command_cancellable`'s stdout/stderr write pipes leaked to the long-lived
        // sibling (or vice versa), pipe draining would hang until the 15s sleeper exited.
        let mut sleeper_cmd = Command::new("powershell.exe");
        hide_window(&mut sleeper_cmd);
        sleeper_cmd
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 15",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut long_lived_sibling = with_windows_spawn_lock(|| sleeper_cmd.spawn())
            .expect("spawn long-lived sibling");

        let cancellable_workers = 6usize;
        let std_workers = 4usize;
        let barrier = Arc::new(Barrier::new(cancellable_workers + std_workers));
        let started = Instant::now();

        let mut handles = Vec::with_capacity(cancellable_workers + std_workers);

        for i in 0..cancellable_workers {
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                for iter in 0..3 {
                    let marker = format!("CANC-{i}-{iter}");
                    let mut cmd = Command::new("cmd.exe");
                    cmd.args(["/C", &format!("echo {marker}")]);
                    let out = run_command_cancellable(
                        &mut cmd,
                        None,
                        Duration::from_secs(6),
                        "concurrent-cancellable",
                    )
                    .expect("run_command_cancellable must succeed without handle leak or hang");
                    assert!(out.status.success(), "cmd.exe should exit 0");
                    let text = String::from_utf8_lossy(&out.stdout);
                    assert!(
                        text.contains(&marker),
                        "expected stdout to contain {marker}, got: {text:?}"
                    );
                }
            }));
        }

        for i in 0..std_workers {
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                for iter in 0..3 {
                    let marker = format!("STD-{i}-{iter}");
                    let mut cmd = Command::new("cmd.exe");
                    hide_window(&mut cmd);
                    cmd.args(["/C", &format!("echo {marker}")])
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    let child = with_windows_spawn_lock(|| cmd.spawn())
                        .expect("std Command::spawn must succeed concurrently");
                    let out = child.wait_with_output().expect("std wait_with_output");
                    assert!(out.status.success(), "std cmd.exe should exit 0");
                    let text = String::from_utf8_lossy(&out.stdout);
                    assert!(
                        text.contains(&marker),
                        "expected std stdout to contain {marker}, got: {text:?}"
                    );
                }
            }));
        }

        for h in handles {
            h.join().expect("worker thread must not panic");
        }

        let elapsed = started.elapsed();
        let _ = long_lived_sibling.kill();
        let _ = long_lived_sibling.wait();

        assert!(
            elapsed < Duration::from_secs(10),
            "concurrent spawns took too long ({elapsed:?}), indicating pipe-handle leakage/hang"
        );
    }

    #[cfg(windows)]
    #[test]
    fn with_windows_spawn_lock_serializes_concurrent_spawns_without_deadlock() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering as AtomicOrdering},
            Arc, Barrier,
        };

        let active_inside = Arc::new(AtomicUsize::new(0));
        let max_overlap = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(4));

        let mut handles = Vec::new();
        for i in 0..4 {
            let active = Arc::clone(&active_inside);
            let max_seen = Arc::clone(&max_overlap);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                for iter in 0..3 {
                    let marker = format!("LOCKED-{i}-{iter}");
                    let child = with_windows_spawn_lock(|| {
                        let cur = active.fetch_add(1, AtomicOrdering::SeqCst) + 1;
                        max_seen.fetch_max(cur, AtomicOrdering::SeqCst);
                        let mut cmd = Command::new("cmd.exe");
                        hide_window(&mut cmd);
                        cmd.args(["/C", &format!("echo {marker}")])
                            .stdin(Stdio::null())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped());
                        let res = cmd.spawn();
                        active.fetch_sub(1, AtomicOrdering::SeqCst);
                        res
                    })
                    .expect("locked spawn should succeed");
                    let out = child.wait_with_output().expect("wait_with_output");
                    assert!(out.status.success());
                    assert!(String::from_utf8_lossy(&out.stdout).contains(&marker));
                }
            }));
        }

        for h in handles {
            h.join().expect("thread should finish without deadlock");
        }
        assert_eq!(
            max_overlap.load(AtomicOrdering::SeqCst),
            1,
            "with_windows_spawn_lock must strictly serialize concurrent spawns"
        );
    }
}
