<p align="right"><b>EN</b> · <a href="./README.ru.md">RU</a></p>

# throne-rust

Standalone Windows VPN client, native system tray, and CLI written in Rust for `sing-box` 1.14+ and Valve SDR L3 bypass.

`throne-sdr.exe` (~8 MB) embeds its React + Tailwind + Radix desktop interface and Win32 tray host in one binary with no Node.js, VBS, or external runtime dependencies beyond Windows WebView2 and a local `sing-box.exe`.

## What it does

- **Six proxy protocols:** `VLESS`, `Hysteria2`, `Trojan`, `Shadowsocks`, `VMess`, and `TUIC` with shared validation (`validate_raw_profile`), URI/Base64 import, clipboard auto-detect (`importFromClipboard`), and `Throne` SQLite DB import.
- **Subscriptions and custom groups:** HTTPS subscription fetch with DNS-pinned SSRF protection, `subscription-userinfo` traffic/expiry parsing, full server list, and user-defined groups spanning multiple subscriptions.
- **Composite multi-layer routing (`sing-box 1.14+`):** toggleable routing layers (`Default`, `Direct`, `Block`, `SingleNode`, or `Group` targets) for domains, domain suffixes, CIDRs, `.exe` process names, and Valve SDR L3 bypass, plus `allowLan` guarded by a `logical AND` reject rule.
- **Lite and Advanced UI modes:** opens in a 3-screen `Lite` mode (VPN, Servers, Settings with layer switches) and switches to a 5-screen `Advanced` mode (+ Routing editor and live Logs/Connections). Six themes, six accents, custom local background image (magic-byte validated, `<= 15 MiB`), EN/RU.
- **Live VPN engine and hardened Win32 tray:** runs `sing-box.exe` inside a `KILL_ON_JOB_CLOSE` Windows Job Object, recovers stale WinINET proxy backups on startup, exposes quick URL ping (`pingNodes`) and isolated benchmarks (`bench` / `hourly`), and updates a 5-state tray icon from the same process.
- **Strict WebView2 CSP:** serves embedded assets from `throne://localhost/` with `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`, no inline scripts or styles, DevTools disabled in release builds.

## Build on Windows

Requires stable Rust (MSVC toolchain + Visual Studio C++ Build Tools) and Node.js 22+ only if rebuilding the frontend bundle (`crates/throne-cli/ui-dist/` is already committed).

```powershell
# Optional: rebuild frontend bundle
Set-Location crates\throne-cli\ui-app
npm ci
npm run build
Set-Location ..\..\..

# Test and build single Windows executable
$env:RUSTFLAGS = "-D warnings"
cargo test --workspace
cargo build --release --bin throne-sdr
```

The release binary is written to `target\release\throne-sdr.exe` (or `$env:CARGO_TARGET_DIR\release\throne-sdr.exe`).

## First run

1. Place `throne-sdr.exe` in a writable local folder.
2. Place `sing-box.exe` (1.14+) in `runtime\sing-box.exe` next to `throne-sdr.exe` or on `PATH`.
3. Start `.\throne-sdr.exe` to open the desktop window, or run CLI checks first:

```powershell
Copy-Item examples/nodes.example.txt generated/nodes.txt
Copy-Item examples/routing.example.json routing.config.json
.\throne-sdr.exe doctor
```

CLI subcommands include `doctor`, `status`, `bench`, `generate`, `hourly`, `update-sdr`, `throne`, `all`, and `check-leaks`. Run `.\throne-sdr.exe --help` for flags and environment variables (`THRONE_SDR_INPUT`, `THRONE_SDR_CONFIG`, `THRONE_SDR_OUT`, `THRONE_SDR_SINGBOX`, `THRONE_SDR_INTERFACE`).

## Security and data boundaries

- Keep `nodes.txt`, `app-settings.json`, generated configs, and logs private (ignored in `.gitignore`). UI snapshots and logs redact proxy URIs, UUIDs, tokens, and common local paths.
- Run `.\throne-sdr.exe check-leaks --root . --json` before committing or sharing a source tree.
- Earlier Node.js v1 CLI history is preserved under tag `v1-node`.

## License

[MIT](LICENSE)
