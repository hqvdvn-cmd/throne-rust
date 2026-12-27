#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(any(windows, test))]
pub mod model;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub fn run() -> std::io::Result<()> {
    windows::run()
}

#[cfg(not(windows))]
pub fn run() -> std::io::Result<()> {
    Err(std::io::Error::other("The notification area requires Windows."))
}
