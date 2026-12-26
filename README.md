# throne-sdr-toolkit

[English](README.md) | [Русский](README.ru.md)

Windows CLI on Node.js 22.13+ ESM and built-in `node:sqlite`, with zero npm dependencies. It fetches live Valve Steam Datagram Relay (SDR) subnets, benchmarks VLESS and Hysteria2 nodes through a `sing-box` process bound to the physical network interface, generates `sing-box 1.14+` TUN split-tunneling configs, updates `Throne 1.4.5+` (`throne.db`) without breaking an active session, and can run unattended on an hourly Windows Task Scheduler job.

> **Disclaimer:** Independent community tool with no affiliation to Valve Corporation, SagerNet (`sing-box`), or the Throne project.

## Requirements

- **OS:** Windows 10/11 (PowerShell / cmd)
- **Node.js:** `>= 22.13.0` (built-in `node:sqlite`, `node:util` `parseArgs`, `node:test`; zero external packages)
- **sing-box:** `>= 1.14.0` (required for `valve` `.srs` compilation, `bench`, `build` validation, `throne` verification, and `hourly`)
- **Throne:** `>= 1.4.5` (optional; required only for `throne` and for DB updates during `hourly`)

## Quick Start

### 1. Place official binaries

Download official release archives and extract them under `./runtime/` (gitignored), or keep `sing-box.exe` on `PATH`:

- **sing-box:** Windows amd64 archive from [SagerNet/sing-box Releases](https://github.com/SagerNet/sing-box/releases) -> `runtime/sing-box/sing-box.exe` (or pass `--sing-box` / `THRONE_SDR_SINGBOX`).
- **Throne:** Windows archive from [throneproj/Throne Releases](https://github.com/throneproj/Throne/releases) -> `runtime/Throne/` so `Throne.exe` sits in `runtime/Throne/` or `runtime/Throne/Throne/` (or pass `--throne-dir` / `THRONE_SDR_THRONE_DIR`).

### 2. Prepare your node list

Copy `examples/nodes.example.txt` to `nodes.txt` (gitignored) and add your `vless://` (TCP + Reality/TLS) or `hysteria2://` / `hy2://` URIs. Plain text (one URI per line, `#` comments ignored) and base64-encoded subscriptions are auto-detected.

```powershell
Copy-Item examples/nodes.example.txt nodes.txt
```

To read from a legacy NekoBox 4.x installation instead of `nodes.txt`:

```powershell
node src/cli.mjs bench --nekobox-dir path/to/nekoray/config --group my-group
```

### 3. Configure routing (optional)

By default, LAN/RFC1918, Valve SDR subnets, and Steam/Valve game processes (`deadlock.exe`, `cs2.exe`, `dota2.exe`, `steam.exe`, `steamwebhelper.exe`) route directly; Discord (`discord.exe` and Discord domains) routes through the lowest-jitter pool; direct DNS is `1.1.1.1` and remote DNS is DoH `1.1.1.1` over proxy.

To add custom processes, direct domains, overlay CIDRs (such as Tailscale `100.64.0.0/10`), or node regex filters, copy the example to `routing.config.json` (gitignored):

```powershell
Copy-Item examples/routing.example.json routing.config.json
```

For optional regional RU split-tunneling (`geosite-category-ru`, `geoip-ru`, `.ru/.su/.xn--p1ai`, direct DNS `77.88.8.8`):

```powershell
Copy-Item examples/routing.ru.example.json routing.config.json
```

> **Note on `ruleSets`:** Custom local or third-party `ruleSets` apply to generated `singbox-*.json` configs. Throne's native `route_profiles` expect built-in rule-set tags (`geosite-*` / `geoip-*`) or remote URLs.

### 4. Verify environment and run the pipeline

Check prerequisites locally without spawning `sing-box` or touching the network:

```powershell
npm run doctor
```

`doctor` validates Node.js (`>= 22.13.0` + `node:sqlite`), `sing-box.exe`, `nodes.txt` (rejecting untouched `REPLACE_ME` / RFC 5737 placeholders), `routing.config.json`, physical IPv4 adapter detection, `Throne.exe` / `throne.db`, Valve SDR freshness, hourly state, and Task Scheduler status, printing a single fix command for each failure.

Full run (Valve SDR -> benchmark -> configs -> Throne DB; add `-- --no-db` to stop after `build`):

```powershell
npm run all
npm run all -- --no-db
```

Single stages:

```powershell
npm run valve
npm run bench -- --input nodes.txt
npm run build -- --input nodes.txt
npm run throne -- --input nodes.txt
```

Fast hourly sweep (checks all nodes including previously offline ones, records revived/fallen diffs, refreshes `generated/status.html`, updates configs and `throne.db` without disconnecting an active session):

```powershell
npm run hourly
```

Inspect status in the terminal or generate a static, script-free HTML snapshot (`generated/status.html`):

```powershell
npm run status
npm run status:html
```

Install, check, or remove the silent hourly Windows Task Scheduler job:

```powershell
npm run schedule:install -- --input nodes.txt
npm run schedule:status
npm run schedule:uninstall
```

Generated configs, share links (`throne-top-nodes.txt`, `throne-all-nodes.txt`), hourly state (`hourly-check-state.json`), last-run transcript (`hourly-last-run.txt`), bounded log (`hourly-check.log`), static HTML report (`status.html`), and `throne-setup-guide.md` are written to `generated/` (gitignored).

## Pipeline Architecture

1. **Valve SDR L3 TUN bypass (`valve`)**
   Queries Steam Web API `ISteamApps/GetSDRConfig/v1` for Deadlock (`1422450`), CS2 (`730`), and Dota 2 (`570`), aggregates relay IPv4 addresses into `/24` blocks, merges them with official Valve AS32590 core prefixes, collapses contiguous ranges into minimal CIDRs, and compiles `generated/valve-sdr.srs` via `sing-box rule-set compile`. During `build` and `throne`, these CIDRs are added to TUN `route_exclude_address` so game traffic bypasses the virtual TUN adapter at Layer 3.
2. **Active-TUN-safe isolated benchmark (`bench`)**
   Detects the physical IPv4 Ethernet or Wi-Fi adapter (skipping VirtualBox `192.168.56.x`, VMware, Docker, WSL, and TUN/VPN adapters, preferring the Windows default-route interface; override with `--interface`) and spawns a temporary `sing-box` instance with `bind_interface` and `inet4_bind_address` pinned to that adapter. All candidates share one ephemeral local SOCKS5 port (`127.0.0.1:<port>`) routed by per-node `auth_user` credentials, plus a dedicated `u-direct` user that probes `one.one.one.one/cdn-cgi/trace` first to confirm physical-NIC bypass while another VPN or TUN client is active.
3. **Two-stage HTTPS, UDP STUN, and honest quality grading (`bench`)**
   Stage 1 runs concurrent HTTPS TTFB probes (`one.one.one.one/cdn-cgi/trace`, capturing exit country `loc` and `colo`). Stage 2 runs concurrent 1200-byte STUN Binding probes over SOCKS5 UDP (`stun.l.google.com:19302`) for UDP loss, p95 RTT, and jitter, followed by sequential downloads (`speed.cloudflare.com/__down`) so nodes do not compete for bandwidth. Jitter is computed only when at least two UDP responses arrive (`jitterMs: null` otherwise), so a 1-of-10 response cannot appear as `0ms` or Grade `A`. Nodes are tagged consistently across Throne and share links as `[A <DL>M | JIT <ms>]`, `[B ...]`, `[C <DL>M | LOSS <pct>%]`, or `[noUDP <DL>M | HTTPS <ms>]`. If no node passes the UDP Discord filter (`ok >= 2`, `loss <= 10%`), `discordFallback: true` is recorded in the report and surfaced as a warning.
4. **Config generation and live-safe Throne 1.4.5 SQLite updates (`build`, `throne`)**
   Both `build` and `throne` match benchmark winners to the current node source by `configSig` rather than line index. Reordering rows in `nodes.txt` keeps the true winner; modifying or removing a benchmarked winner aborts before writing configs or `throne.db` and asks for a fresh `bench`. `build` marks `sing-box check` explicitly as `PASS` or `SKIPPED`. `throne` writes inside a `BEGIN IMMEDIATE` transaction (`busy_timeout = 10000`), refuses managed-group collisions with the primary group or foreign route profiles, preserves any user-owned profiles already inside the managed group, strips stacked toolkit prefixes while keeping user tags like `[DE]`, and leaves live session settings untouched while `Throne.exe` is running. Verification snapshots `throne.db` via `VACUUM INTO` and reports `DB COMMITTED` separately from post-commit verification failures.

   > **GUI caching limit:** Throne's Qt UI loads groups and profiles into memory at startup. Changes written to `throne.db` while Throne is running do not drop the active tunnel, and newly added or revived nodes appear in the GUI the next time you reopen Throne. `npm run status` compares `Throne.exe` start time against `hourly-check-state.json` and warns when the open GUI is stale.

5. **Hourly monitoring, outage safety, static HTML report, and Task Scheduler (`hourly`, `status`, `schedule:*`)**
   `hourly` acquires a PID lock (`generated/hourly-check.lock`), refreshes Valve SDR CIDRs when older than 24 hours, tests all candidates, and separates a full network outage (`0` alive + direct bypass failed -> `NO-NETWORK`) from proxy degradation (`0` alive + direct bypass OK -> `DEGRADED`). During `NO-NETWORK`, working configs, `throne.db`, and alive-node history are left intact. Benchmark state (`<= 48` runs) is persisted atomically before DB updates, every run writes `generated/hourly-last-run.txt` and refreshes `generated/status.html`, and early argument/preflight errors in `hourly` are also appended to `generated/hourly-check.log` (capped at 200 entries / 256 KiB). `status --html [path]` builds a zero-dependency static HTML dashboard with strict CSP (`default-src 'none'; style-src 'unsafe-inline';`), dark/light CSS themes, HTML-escaped node names, and zero IP addresses, UUIDs, proxy URIs, or local paths. `schedule:install` registers a silent Task Scheduler job via `scripts/run-hourly-silent.vbs` that forwards the real `node` exit code (`WScript.Quit rc`) and refuses to overwrite unrelated tasks with the same name. `schedule:status` parses both English and Russian `schtasks` output into a compact summary alongside the latest hourly state (use `--raw` for raw `schtasks` text or `--json` for machine output).

## CLI Reference

### Commands

| Command | Script | Description |
|---|---|---|
| `doctor` | `npm run doctor` | Offline preflight check for Node.js, `sing-box`, `nodes.txt`, Throne, Valve SDR, and scheduler |
| `status` | `npm run status` | Show monitoring summary, 48-run trend, top nodes, scheduler state, and Throne GUI staleness |
| `status --html` | `npm run status:html` | Generate static zero-dep `generated/status.html` report (strict CSP, zero scripts, zero IPs/UUIDs) |
| `valve` | `npm run valve` | Fetch live Valve SDR relays and compile `valve-sdr.srs` |
| `bench` | `npm run bench` | Benchmark candidate nodes via isolated `sing-box` |
| `build` | `npm run build` | Build and validate `singbox-gaming.json`, `singbox-work.json`, share links, and local guide |
| `throne` | `npm run throne` | Install generated profiles, `AutoSelector`, and route rules into `throne.db` |
| `hourly` | `npm run hourly` | Run fast full-source check, revived/fallen diff, bounded log, HTML refresh, and live-safe `throne.db` update |
| `schedule:install` | `npm run schedule:install` | Register silent hourly Windows Task Scheduler job |
| `schedule:status` | `npm run schedule:status` | Show compact Task Scheduler + latest hourly check summary (`--raw` for raw `schtasks` output) |
| `schedule:uninstall` | `npm run schedule:uninstall` | Remove the Windows Task Scheduler job |
| `all` | `npm run all` | Run `valve` -> `bench` -> `build` -> `throne` (use `--no-db` to skip Throne DB) |
| `check-leaks` | `npm run check-leaks` | Scan repository files for real proxy URIs, UUIDs, local paths, emails, and public IPv4s |

### Flags

| Flag | Short | Description |
|---|---|---|
| `--input <path>` | `-i` | Proxy URI file (plain text or base64 subscription) |
| `--nekobox-dir <dir>` | | Legacy NekoBox 4.x `config/` directory |
| `--group <name>` | `-g` | NekoBox group filter (omitting reads all groups) |
| `--config <path>` | `-c` | Routing JSON config (default: `./routing.config.json` if present) |
| `--sing-box <path>` | | Path to `sing-box.exe` (default: `./runtime/` or `PATH`) |
| `--throne-dir <dir>` | | Path to Throne directory containing `Throne.exe` |
| `--out <dir>` | `-o` | Output directory (default: `./generated`) |
| `--interface <name>` | | Explicit physical IPv4 network adapter name for isolated benchmark |
| `--direct-dns <ip>` | | Override direct DNS server (default: `1.1.1.1`) |
| `--include <regex>` | | Keep only nodes whose name matches regex (repeatable) |
| `--exclude <regex>` | | Drop nodes whose name matches regex (repeatable) |
| `--top <n>` | | Maximum top nodes per pool (Discord, General, VLESS; 1–50, default: `5`) |
| `--all-nodes` | | Install all alive nodes into the managed Throne group during `throne`, `all`, or `hourly` |
| `--concurrency <n>` | | Override Stage 1 HTTPS probe concurrency (1–64) |
| `--hourly` | | Use fast hourly probe settings during `bench` (2x HTTPS, 10x UDP, 2 MB DL) |
| `--full` | | Use full benchmark settings during `hourly` (4x HTTPS, 16x UDP, 5 MB DL) |
| `--no-valve` | | Skip daily Valve SDR refresh during `hourly` or `all` |
| `--no-db` | | Skip `throne.db` update during `hourly` or `all` |
| `--no-verify` | | Skip `Throne.exe -dump-configs` verification during `throne`, `all`, or `hourly` |
| `--task-name <name>` | | Override Windows Task Scheduler task name (default: `ThroneSdrToolkitHourlyCheck`) |
| `--interval <iso>` | | Repeat interval for `schedule:install` as ISO-8601 duration (default: `PT1H`, e.g. `PT30M`) |
| `--html [path]` | | Write static HTML status report (`status` command; default: `generated/status.html`) |
| `--raw` | | Print raw `schtasks` output (`schedule:status`) |
| `--json` | | Print a single JSON document to stdout (progress routed to stderr) |
| `--verbose` | | Print per-node probe and download lines |
| `--quiet` | | Suppress progress output |
| `--no-color` | | Disable ANSI colors (also honors `NO_COLOR`) |
| `--help` | `-h` | Print CLI help |

### Environment Variables

| Variable | Equivalent Flag |
|---|---|
| `THRONE_SDR_INPUT` | `--input` |
| `THRONE_SDR_NEKOBOX_DIR` | `--nekobox-dir` |
| `THRONE_SDR_CONFIG` | `--config` |
| `THRONE_SDR_SINGBOX` | `--sing-box` |
| `THRONE_SDR_THRONE_DIR` | `--throne-dir` |
| `THRONE_SDR_OUT` | `--out` |
| `THRONE_SDR_INTERFACE` | `--interface` |
| `THRONE_SDR_EXTRA_DENYLIST` | Comma-separated extra stop-words for `check-leaks` |

## Security & Leak Prevention

- Local node lists (`nodes.txt`), routing overrides (`routing.config.json`), binaries (`runtime/`), generated configs and logs (`generated/`), SQLite databases (`*.db*`), and `.env` files are excluded in `.gitignore`.
- Run `npm run check-leaks` before committing or publishing changes. The scanner inspects all non-ignored repository files for proxy credentials, real UUIDs, machine-specific user paths, personal emails, and public IPv4 addresses outside RFC 5737, RFC 1918, RFC 6598, the public DNS allowlist, and Valve AS32590 prefixes in `src/valve-sdr.mjs`.
- Run the unit and integration test suite (temp directories only; does not touch live `throne.db` or Windows Task Scheduler) with `npm test`.

## License

[MIT](LICENSE)
