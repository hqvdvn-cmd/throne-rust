use crate::error::{CoreError, Result};

/// Escape a single argument according to Windows `CommandLineToArgvW` / MSVC CRT rules.
pub fn quote_windows_arg(arg: &str) -> Result<String> {
    if arg.contains('\0') {
        return Err(CoreError::InvalidArgument(
            "Command-line argument cannot contain NUL characters.".to_string(),
        ));
    }
    if arg.is_empty() {
        return Ok("\"\"".to_string());
    }

    let needs_quotes = arg
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '"' | '\n' | '\r'));
    if !needs_quotes {
        return Ok(arg.to_string());
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;

    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            other => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(other);
            }
        }
    }

    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    Ok(out)
}

/// Format a slice of arguments into a `CommandLineToArgvW`-compatible Windows parameter string.
pub fn format_windows_command_line_args(args: &[String]) -> Result<String> {
    let mut quoted = Vec::with_capacity(args.len());
    for arg in args {
        quoted.push(quote_windows_arg(arg)?);
    }
    Ok(quoted.join(" "))
}

/// Check whether the current process holds an elevated Administrator token on Windows.
///
/// Uses `OpenProcessToken` + `GetTokenInformation(TokenElevation)` directly without spawning
/// external utilities such as `net session`. On non-Windows platforms, returns `false`.
#[cfg(windows)]
pub fn is_elevated() -> bool {
    use std::mem::size_of;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut raw_token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) == 0
            || raw_token.is_null()
        {
            return false;
        }
        let token = OwnedHandle::from_raw_handle(raw_token);
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut return_len: u32 = 0;
        let ok = GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_len,
        );
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

/// Relaunch the current executable via Windows UAC (`ShellExecuteW` with verb `"runas"`).
///
/// On non-Windows platforms, returns `CoreError::ElevationRequired`.
#[cfg(windows)]
pub fn relaunch_elevated(extra_args: &[String]) -> Result<()> {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe()?;
    let exe_str = exe.to_str().ok_or_else(|| {
        CoreError::Process("Current executable path is not valid UTF-8".to_string())
    })?;
    let params_str = format_windows_command_line_args(extra_args)?;

    let to_wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let verb = to_wide("runas");
    let file = to_wide(exe_str);
    let params = to_wide(&params_str);
    let params_ptr = if params_str.is_empty() {
        null()
    } else {
        params.as_ptr()
    };

    let rc = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params_ptr,
            null(),
            SW_SHOWNORMAL,
        )
    } as isize;

    if rc <= 32 {
        return Err(CoreError::Process(format!(
            "UAC elevation via ShellExecuteW(\"runas\") failed or was cancelled (code {rc})"
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn relaunch_elevated(extra_args: &[String]) -> Result<()> {
    let _ = format_windows_command_line_args(extra_args)?;
    Err(CoreError::ElevationRequired(
        "UAC elevation relaunch is only supported on Windows.".to_string(),
    ))
}
