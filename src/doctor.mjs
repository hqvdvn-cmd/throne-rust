import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { HOURLY_STATE_FILE, VALVE_REFRESH_MS } from "./hourly-check.mjs";
import { loadCandidatesFromSource } from "./node-parser.mjs";
import {
  detectPhysicalInterface,
  findSingBoxExe,
  findThroneDir,
  resolveNodeSource,
  resolveOutDir,
} from "./paths.mjs";
import { loadRoutingConfig } from "./routing-config.mjs";
import { DEFAULT_TASK_NAME, getScheduledTaskStatus } from "./scheduler.mjs";
import { formatAge, paint } from "./ui.mjs";

const MIN_NODE_MAJOR = 22;
const MIN_NODE_MINOR = 13;

function parseNodeVersion(ver = process.versions.node) {
  const parts = String(ver || "0.0.0").replace(/^v/i, "").split(".").map(Number);
  return {
    raw: String(ver || "0.0.0"),
    major: parts[0] || 0,
    minor: parts[1] || 0,
    patch: parts[2] || 0,
  };
}

function isNodeVersionSupported(ver) {
  const v = parseNodeVersion(ver);
  if (v.major > MIN_NODE_MAJOR) return true;
  if (v.major < MIN_NODE_MAJOR) return false;
  return v.minor >= MIN_NODE_MINOR;
}

function detectThroneRunningLightweight() {
  if (process.platform !== "win32") return false;
  try {
    const out = execFileSync("tasklist", ["/FI", "IMAGENAME eq Throne.exe", "/NH"], {
      encoding: "utf8",
      windowsHide: true,
      stdio: ["ignore", "pipe", "ignore"],
    });
    return /throne\.exe/i.test(out);
  } catch {
    return false;
  }
}

export async function runDoctor({
  input,
  nekoBoxDir,
  groupName,
  configPath,
  outDir,
  singBoxExe,
  throneDir,
  interfaceName,
  directDns,
  includeRegex,
  excludeRegex,
  taskName = DEFAULT_TASK_NAME,
  _deps = {},
} = {}) {
  const nowMs = _deps.nowMs ?? Date.now();
  const nodeVer = _deps.nodeVersion ?? process.versions.node;
  const resolvedOut = resolveOutDir(outDir);
  const checks = [];

  // 1. Node.js version & node:sqlite availability
  let sqliteAvailable = _deps.sqliteAvailable;
  if (sqliteAvailable === undefined) {
    try {
      await import("node:sqlite");
      sqliteAvailable = true;
    } catch {
      sqliteAvailable = false;
    }
  }
  const nodeOk = isNodeVersionSupported(nodeVer);
  if (nodeOk && sqliteAvailable) {
    checks.push({
      id: "node",
      label: "Node.js",
      status: "OK",
      detail: `v${parseNodeVersion(nodeVer).raw} (node:sqlite available)`,
      fix: null,
    });
  } else {
    checks.push({
      id: "node",
      label: "Node.js",
      status: "FAIL",
      detail: `v${parseNodeVersion(nodeVer).raw}, node:sqlite=${sqliteAvailable ? "ok" : "missing"} (requires >= ${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.0)`,
      fix: "Install Node.js >= 22.13.0 from https://nodejs.org/",
    });
  }

  // 2. sing-box executable (no execution!)
  const findSbFn = _deps.findSingBoxExe || findSingBoxExe;
  const sbPath = findSbFn(singBoxExe);
  if (sbPath) {
    checks.push({
      id: "sing-box",
      label: "sing-box",
      status: "OK",
      detail: `Found (${path.basename(sbPath)})`,
      fix: null,
    });
  } else {
    checks.push({
      id: "sing-box",
      label: "sing-box",
      status: "FAIL",
      detail: "sing-box executable not found",
      fix: "Extract sing-box.exe to runtime/sing-box/sing-box.exe or pass --sing-box <path>",
    });
  }

  // 3. Routing config
  const loadRoutingFn = _deps.loadRoutingConfig || loadRoutingConfig;
  let routingConfig = null;
  try {
    const loadedCfg = loadRoutingFn(configPath, { directDns, includeRegex, excludeRegex });
    routingConfig = loadedCfg.config;
    checks.push({
      id: "routing",
      label: "Routing",
      status: "OK",
      detail: loadedCfg.configPath
        ? `Custom config (${path.basename(loadedCfg.configPath)}, direct DNS ${routingConfig.directDnsServer})`
        : `Built-in defaults (direct DNS ${routingConfig.directDnsServer})`,
      fix: null,
    });
  } catch (err) {
    checks.push({
      id: "routing",
      label: "Routing",
      status: "FAIL",
      detail: err.message || String(err),
      fix: "Fix routing.config.json or copy examples/routing.example.json",
    });
  }

  // 4. Nodes source & placeholder detection
  const resolveSourceFn = _deps.resolveNodeSource || resolveNodeSource;
  const loadCandidatesFn = _deps.loadCandidatesFromSource || loadCandidatesFromSource;
  const source = resolveSourceFn({ input, nekoBoxDir, group: groupName });
  if (!source) {
    checks.push({
      id: "nodes",
      label: "Nodes",
      status: "FAIL",
      detail: "No node source configured (nodes.txt is missing)",
      fix: "Copy-Item examples/nodes.example.txt nodes.txt and replace placeholder entries with your own proxy URIs",
    });
  } else {
    try {
      const loaded = loadCandidatesFn({
        input,
        nekoBoxDir,
        groupName,
        nodeFilter: routingConfig?.nodeFilter,
        dedupeByEndpoint: true,
      });
      const sb = loaded.skippedBreakdown || {};
      const funnel = `read=${loaded.totalRead}, eligible=${loaded.candidates.length}, skipped=${loaded.skippedUnsupported} (ws/grpc=${sb.unsupportedTransport ?? 0}, unsupported=${sb.unsupportedProtocol ?? 0}, invalid=${sb.invalidUri ?? 0}, dup=${sb.duplicateEndpoint ?? 0}${loaded.excludedByFilter ? `, filtered=${loaded.excludedByFilter}` : ""})`;

      if (loaded.candidates.length === 0) {
        checks.push({
          id: "nodes",
          label: "Nodes",
          status: "FAIL",
          detail: `${loaded.sourceLabel}: 0 eligible candidates (${funnel})`,
          fix: "Add valid vless:// (TCP) or hysteria2:// / hy2:// URIs to nodes.txt or adjust --include/--exclude filters",
        });
      } else if (loaded.allPlaceholders) {
        checks.push({
          id: "nodes",
          label: "Nodes",
          status: "FAIL",
          detail: `${loaded.sourceLabel}: contains only example placeholder entries (${loaded.placeholderCount}/${loaded.candidates.length})`,
          fix: "Edit nodes.txt and replace REPLACE_ME / RFC 5737 example URIs with your own proxy nodes",
        });
      } else if (loaded.placeholderCount > 0) {
        checks.push({
          id: "nodes",
          label: "Nodes",
          status: "WARN",
          detail: `${loaded.sourceLabel}: ${funnel}; ${loaded.placeholderCount} placeholder entry(s) still present`,
          fix: "Remove example placeholder lines from nodes.txt",
        });
      } else {
        checks.push({
          id: "nodes",
          label: "Nodes",
          status: "OK",
          detail: `${loaded.sourceLabel}: ${funnel}`,
          fix: null,
        });
      }
    } catch (err) {
      checks.push({
        id: "nodes",
        label: "Nodes",
        status: "FAIL",
        detail: err.message || String(err),
        fix: "Verify --input / nodes.txt path and file permissions",
      });
    }
  }

  // 5. Physical interface
  const detectIfaceFn = _deps.detectPhysicalInterface || detectPhysicalInterface;
  try {
    const phys = detectIfaceFn({ interfaceName });
    if (phys) {
      checks.push({
        id: "interface",
        label: "Network",
        status: "OK",
        detail: `${phys.interfaceName} (${phys.ipv4})`,
        fix: null,
      });
    } else {
      checks.push({
        id: "interface",
        label: "Network",
        status: "FAIL",
        detail: "Could not detect physical IPv4 Ethernet/Wi-Fi adapter",
        fix: "Pass --interface <adapter-name> or set THRONE_SDR_INTERFACE",
      });
    }
  } catch (err) {
    checks.push({
      id: "interface",
      label: "Network",
      status: "FAIL",
      detail: err.message || String(err),
      fix: "Pass a valid adapter name with --interface <adapter-name>",
    });
  }

  // 6. Throne / throne.db
  const findThroneFn = _deps.findThroneDir || findThroneDir;
  const isRunningFn = _deps.isThroneRunning || detectThroneRunningLightweight;
  const resolvedThroneDir = findThroneFn(throneDir);
  if (resolvedThroneDir) {
    const dbPath = path.join(resolvedThroneDir, "config", "throne.db");
    const hasDb = fs.existsSync(dbPath);
    const running = isRunningFn();
    checks.push({
      id: "throne",
      label: "Throne",
      status: "OK",
      detail: `Found (throne.db=${hasDb ? "present" : "will initialize"}, running=${running ? "yes" : "no"})`,
      fix: null,
    });
  } else {
    checks.push({
      id: "throne",
      label: "Throne",
      status: "WARN",
      detail: "Throne.exe not found (optional for bench/build; required for throne)",
      fix: "Extract Throne 1.4.5+ to runtime/Throne/ or pass --throne-dir <dir> (or use --no-db)",
    });
  }

  // 7. Valve SDR freshness
  const valveMetaPath = path.join(resolvedOut, "valve-sdr-meta.json");
  const valveTxtPath = path.join(resolvedOut, "valve-sdr-cidrs.txt");
  if (fs.existsSync(valveMetaPath) && fs.existsSync(valveTxtPath)) {
    try {
      const meta = JSON.parse(fs.readFileSync(valveMetaPath, "utf8"));
      const ageMs = nowMs - Date.parse(meta.updatedAtUtc || 0);
      const stale = !Number.isFinite(ageMs) || ageMs > VALVE_REFRESH_MS;
      checks.push({
        id: "valve-sdr",
        label: "Valve SDR",
        status: stale ? "WARN" : "OK",
        detail: `${meta.totalCidrs ?? "?"} CIDRs, updated ${formatAge(meta.updatedAtUtc, nowMs)}${stale ? " (stale >24h)" : ""}`,
        fix: stale ? "Run: npm run valve" : null,
      });
    } catch {
      checks.push({
        id: "valve-sdr",
        label: "Valve SDR",
        status: "WARN",
        detail: "valve-sdr-meta.json is unreadable",
        fix: "Run: npm run valve",
      });
    }
  } else {
    checks.push({
      id: "valve-sdr",
      label: "Valve SDR",
      status: "WARN",
      detail: "Not fetched yet",
      fix: "Run: npm run valve",
    });
  }

  // 8. Hourly state freshness
  const statePath = path.join(resolvedOut, HOURLY_STATE_FILE);
  if (fs.existsSync(statePath)) {
    try {
      const state = JSON.parse(fs.readFileSync(statePath, "utf8"));
      const last = state.lastSummary || {};
      const lastTs = state.lastAttemptAtUtc || state.updatedAtUtc;
      const ageMs = nowMs - Date.parse(lastTs || 0);
      const stale = !Number.isFinite(ageMs) || ageMs > 2 * 60 * 60 * 1000;
      const statusLabel = state.lastStatus || last.status || "ok";
      checks.push({
        id: "hourly-state",
        label: "Hourly state",
        status: statusLabel === "no-network" || statusLabel === "degraded" || stale ? "WARN" : "OK",
        detail: `${last.aliveCount ?? "?"}/${last.testedCount ?? "?"} alive, status=${statusLabel}, last run ${formatAge(lastTs, nowMs)}`,
        fix: stale || statusLabel !== "ok" ? "Run: npm run hourly" : null,
      });
    } catch {
      checks.push({
        id: "hourly-state",
        label: "Hourly state",
        status: "WARN",
        detail: "hourly-check-state.json is unreadable",
        fix: "Run: npm run hourly",
      });
    }
  } else {
    checks.push({
      id: "hourly-state",
      label: "Hourly state",
      status: "INFO",
      detail: "No hourly state yet",
      fix: "Run: npm run hourly",
    });
  }

  // 9. Scheduler status (read-only query)
  const getTaskStatusFn = _deps.getScheduledTaskStatus || getScheduledTaskStatus;
  const taskStatus = getTaskStatusFn({ taskName });
  if (taskStatus.state === "INSTALLED") {
    const code = taskStatus.normalized?.lastResultCode;
    const failed = code !== null && code !== 0 && code !== 267009 && code !== 267011;
    checks.push({
      id: "scheduler",
      label: "Scheduler",
      status: failed ? "WARN" : "OK",
      detail: `${taskName}: ${taskStatus.normalized?.status || "Installed"}, lastResult=${taskStatus.normalized?.lastResult ?? "—"}, next=${taskStatus.normalized?.nextRunTime || "—"}`,
      fix: failed ? "Check generated/hourly-check.log and run: npm run hourly" : null,
    });
  } else if (taskStatus.state === "MISSING") {
    checks.push({
      id: "scheduler",
      label: "Scheduler",
      status: "INFO",
      detail: `Task "${taskName}" not installed (optional)`,
      fix: "Optional: npm run schedule:install -- --input nodes.txt",
    });
  } else {
    checks.push({
      id: "scheduler",
      label: "Scheduler",
      status: "WARN",
      detail: `Could not query "${taskName}": ${taskStatus.error || "unknown error"}`,
      fix: "Check Task Scheduler permissions or run: npm run schedule:status",
    });
  }

  const errors = checks.filter((c) => c.status === "FAIL").length;
  const warnings = checks.filter((c) => c.status === "WARN").length;
  const fixes = checks
    .filter((c) => (c.status === "FAIL" || c.status === "WARN") && c.fix)
    .map((c) => ({ id: c.id, status: c.status, fix: c.fix }));

  return {
    ok: errors === 0,
    checkedAtUtc: new Date(nowMs).toISOString(),
    errors,
    warnings,
    checks,
    fixes,
  };
}

export function formatDoctorReport(result, { color = false } = {}) {
  const lines = [paint("bold", "throne-sdr-toolkit | Environment check", color), ""];

  for (const c of result.checks) {
    const badgeRaw = c.status.padEnd(4, " ");
    const badge =
      c.status === "OK"
        ? paint("green", badgeRaw, color)
        : c.status === "FAIL"
          ? paint("red", badgeRaw, color)
          : c.status === "WARN"
            ? paint("yellow", badgeRaw, color)
            : paint("cyan", badgeRaw, color);
    lines.push(`  ${badge}  ${c.label.padEnd(13, " ")}  ${c.detail}`);
  }

  lines.push("");
  lines.push(`${result.errors} error(s), ${result.warnings} warning(s)`);

  if (result.fixes.length > 0) {
    lines.push("");
    lines.push(paint("bold", "Next steps:", color));
    result.fixes.forEach((f, idx) => {
      lines.push(`  ${idx + 1}. [${f.id}] ${f.fix}`);
    });
  }

  return lines.join("\n");
}

export async function runPreflightForAll(opts = {}, _deps = {}) {
  const doc = await runDoctor({ ...opts, _deps });
  const requiredIds = new Set(["node", "sing-box", "routing", "nodes", "interface"]);
  if (!opts.noDb) requiredIds.add("throne");

  const blockers = [];
  for (const c of doc.checks) {
    if (!requiredIds.has(c.id)) continue;
    if (c.status === "FAIL" || (c.id === "throne" && !opts.noDb && c.status !== "OK")) {
      blockers.push(`${c.label}: ${c.detail}${c.fix ? ` -> ${c.fix}` : ""}`);
    }
  }
  return { ok: blockers.length === 0, blockers, doctor: doc };
}
