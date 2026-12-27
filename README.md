<p align="right"><b>EN</b> · <a href="./README.ru.md">RU</a></p>

# throne-rust

Windows VPN desktop client, native Win32 system tray, and CLI written in Rust for `sing-box` 1.14+.

`throne-sdr.exe` packs its React + Tailwind + Radix UI and Win32 tray host into one ~8 MB executable with no Node.js or VBS runtime. It keeps Valve SDR game traffic (`CS2`, `Dota 2`, `Deadlock`), LAN subnets, and Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`) direct while routing Discord and everything else through your proxy servers.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/screenshots/overview-en-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="./docs/screenshots/overview-en-light.png">
    <img src="./docs/screenshots/overview-en-dark.png" width="100%" alt="throne-rust desktop UI: VPN status, live traffic graph, routing layers, and quick server picker">
  </picture>
</p>

---

## Install (For Humans)

### 1. Prerequisites

- **Windows 10 / 11** (x64) with built-in Microsoft Edge WebView2.
- **[`sing-box.exe` 1.14+](https://github.com/SagerNet/sing-box/releases)** (`sing-box-*-windows-amd64.zip`).
- **Rust stable (MSVC)** + Visual Studio C++ Build Tools (needed to compile `throne-sdr.exe` from source). Node.js is **not** needed unless you edit the frontend, because `crates/throne-cli/ui-dist/` is already built and committed.

### 2. Build `throne-sdr.exe`

```powershell
git clone https://github.com/hqvdvn-cmd/throne-rust.git
cd throne-rust

$env:RUSTFLAGS = "-D warnings"
cargo build --release --bin throne-sdr
```

Copy `target\release\throne-sdr.exe` into any writable local folder (for example `C:\Tools\throne-rust\`), and put `sing-box.exe` next to it at `runtime\sing-box.exe`:

```text
C:\Tools\throne-rust\
├── throne-sdr.exe
└── runtime\
    └── sing-box.exe
```

### 3. First Launch

1. Double-click `throne-sdr.exe`.
2. Open **Servers** and click **Paste from clipboard** (or **+ Add**) to import a subscription URL, proxy URI list (`VLESS`, `Hysteria2`, `Trojan`, `Shadowsocks`, `VMess`, `TUIC`), or an existing Throne SQLite DB.
3. Click **Ping** to measure latency, pick a server or create a custom group under **My groups**, and switch back to **VPN**.
4. Toggle **System proxy** and/or **TUN** (click **Run as admin** if TUN needs UAC elevation), then press the power button.

---

## Agent Install Guide (For Coding Agents)

Give this repository URL to an AI coding agent (Claude Code, Codex, Antigravity, Cursor) and point it to this section to install, verify, and configure `throne-rust` autonomously on Windows.

```yaml
target_os: windows-x64
binary_name: throne-sdr.exe
sing_box_min_version: "1.14.0"
frontend_prebuilt: true # crates/throne-cli/ui-dist/ is committed; Node 22+ is only needed when editing ui-app/
```

### Deterministic Agent Procedure

1. **Check toolchain:**
   ```powershell
   rustc --version
   cargo --version
   ```
   If Rust MSVC is missing, ask the user before installing `rustup` + Visual Studio C++ Build Tools.
2. **Clone and verify tests + leak guard:**
   ```powershell
   git clone https://github.com/hqvdvn-cmd/throne-rust.git
   Set-Location throne-rust
   $env:RUSTFLAGS = "-D warnings"
   cargo test --workspace
   cargo build --release --bin throne-sdr
   ```
3. **Prepare runtime directory (never inside the git working tree if the user plans to push):**
   ```powershell
   $appDir = "C:\Tools\throne-rust"
   New-Item -ItemType Directory -Force "$appDir\runtime", "$appDir\generated" | Out-Null
   Copy-Item "target\release\throne-sdr.exe" "$appDir\throne-sdr.exe" -Force
   ```
   Locate an existing `sing-box.exe` (1.14+) on the host or download the official Windows amd64 release from `https://github.com/SagerNet/sing-box/releases` into `$appDir\runtime\sing-box.exe`.
4. **Verify health via JSON CLI:**
   ```powershell
   & "$appDir\throne-sdr.exe" doctor --json
   ```
   Confirm `sing-box` is `OK` and check whether `generated\valve-sdr.srs` exists. To refresh Valve SDR CIDRs on a machine with internet access, run:
   ```powershell
   & "$appDir\throne-sdr.exe" update-sdr
   ```
5. **Optional frontend rebuild (only if editing `crates/throne-cli/ui-app/`):**
   ```powershell
   Set-Location crates\throne-cli\ui-app
   npm ci
   npm run build
   Set-Location ..\..\..
   cargo build --release --bin throne-sdr
   ```
6. **Hard safety boundaries for agents:**
   - Never commit `nodes.txt`, `app-settings.json`, `runtime-config.json`, `node-sources.json`, or log files.
   - Never echo proxy URIs, UUIDs, Reality keys, or subscription URLs into chat or git history.
   - Before any commit or PR, run `.\target\release\throne-sdr.exe check-leaks --root . --json` and confirm `"findings": []`.
   - Do not kill an active VPN process or modify Windows WinINET registry keys directly; let `throne-sdr.exe` manage its own backup/restore lifecycle.

---

## Interface

### Servers, Subscriptions, Groups, and Right-Click Menu

Expand **Subscriptions** or **My groups** directly in the left rail (available in both `Lite` and `Advanced` modes), filter or ping any scope, and right-click any row to connect, disconnect, ping a single server, manage group membership, or remove it.

<p align="center">
  <img src="./docs/screenshots/servers-en-dark.png" width="100%" alt="Servers screen with expandable Subscriptions and My groups rail and custom right-click menu">
</p>

### Routing Layers and Process Picker

Each routing layer targets a single action (`Via VPN`, `Direct`, or `Block`). Instead of typing executable names manually, open **Pick process** inside any layer to multi-select running Windows apps (grouped into open apps and background processes with their native `.exe` icons) or pick a non-running `.exe` through the Windows file dialog.

<p align="center">
  <img src="./docs/screenshots/process-picker-en-light.png" width="100%" alt="Process picker modal with search, Refresh, Choose .exe, native app icons, and multi-select checkboxes">
</p>

### Themes and Custom Background Framing

Switch between 6 themes (`Obsidian`, `Midnight`, `Nord`, `Mocha`, `Daylight`, `Paper`) and 6 accent colors, or load a local PNG/JPEG/WEBP background (`<= 15 MiB`, validated by magic bytes) with interactive 16:10 drag-to-pan framing, zoom (`100–250%`), blur, dimming, and panel opacity.

<p align="center">
  <img src="./docs/screenshots/appearance-en-dark.png" width="100%" alt="Appearance screen with 6 themes, 6 accents, 16:10 background framing preview, and effect sliders">
</p>

---

## Architecture and Safety Boundaries

- **Protocols:** `VLESS`, `Hysteria2`, `Trojan`, `Shadowsocks`, `VMess`, and `TUIC` parsed with shared raw profile validation (`validate_raw_profile`), deduplicated by `config_sig` (so multi-relay subscriptions sharing entry IPs keep all servers).
- **Multi-layer routing (`sing-box 1.14+`):** each layer targets one action (`Via VPN`, `Direct`, or `Block`) for domains, suffixes, CIDRs, and `.exe` processes, with a native Windows Process Picker (`CreateToolhelp32Snapshot` + `ExtractIconExW` cached in memory and served at `/proc-icon`; window titles, full disk paths, and command-line arguments are never passed to WebView2). `Block` rules always run before route rules; within the same tier, higher layers win and the editor flags duplicates inline. Global LAN bypass and Direct DNS live in **Global routing**.
- **LAN, Valve SDR, and Tailscale coexistence:** TUN uses interface `throne-sdr-tun` (avoiding collision with legacy Throne's `throne-tun`). When LAN bypass is active, RFC 1918 subnets plus Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`) are excluded from WinINET system proxy, excluded from TUN routes, and routed via an unpinned `direct-local` outbound so local Tailscale apps stay reachable while VPN is connected.
- **Process and proxy lifecycle:** `sing-box.exe` runs inside a Windows `KILL_ON_JOB_CLOSE` Job Object so no orphan tunnel survives a crash. WinINET proxy settings are backed up before activation and recovered automatically on startup if the prior session terminated unexpectedly.
- **WebView2 hardening:** embedded assets are served over `throne://localhost/` with `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`, zero inline styles/scripts, and DevTools disabled in release builds.

---

## CLI Subcommands

| Command | Purpose |
|---|---|
| `throne-sdr.exe` | Launch desktop window + Win32 tray host |
| `throne-sdr.exe doctor [--json]` | Check runtime files, `sing-box`, routing config, nodes, NIC, and Valve SDR |
| `throne-sdr.exe status` | Print current benchmark/hourly health summary |
| `throne-sdr.exe bench` | Run isolated multi-node HTTPS/download/UDP benchmark |
| `throne-sdr.exe hourly` | Run scheduled health check and update history |
| `throne-sdr.exe update-sdr` | Refresh Valve SDR CIDRs and compile `valve-sdr.srs` |
| `throne-sdr.exe generate` | Export standalone Gaming and Work `sing-box` configs |
| `throne-sdr.exe throne` | Populate a legacy `Throne` SQLite database |
| `throne-sdr.exe check-leaks [--root .] [--json]` | Scan a repository for leaked proxy URIs, tokens, or local user paths |

Environment overrides: `THRONE_SDR_INPUT`, `THRONE_SDR_CONFIG`, `THRONE_SDR_OUT`, `THRONE_SDR_SINGBOX`, `THRONE_SDR_INTERFACE`. Run `.\throne-sdr.exe --help` for full flags.

Previous Node.js v1 CLI history is preserved under tag [`v1-node`](https://github.com/hqvdvn-cmd/throne-rust/tree/v1-node).

## License

[MIT](LICENSE)
