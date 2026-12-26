import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { HOURLY_LOG_FILE, HOURLY_STATE_FILE, VALVE_REFRESH_MS } from "./hourly-check.mjs";
import { classifyUdpQuality, stripMetricPrefix } from "./node-parser.mjs";
import { resolveOutDir } from "./paths.mjs";
import { DEFAULT_TASK_NAME, getScheduledTaskStatus } from "./scheduler.mjs";
import {
  formatAge,
  formatDuration,
  formatTimeHm,
  paint,
  renderSparkline,
  renderTable,
  sanitizeTerminalText,
} from "./ui.mjs";

function readJsonSafe(filePath) {
  if (!fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function readLogTail(logPath, count = 5) {
  if (!fs.existsSync(logPath)) return [];
  try {
    const raw = fs.readFileSync(logPath, "utf8").trim();
    if (!raw) return [];
    const entries = raw.split("\n---\n").filter(Boolean);
    return entries.slice(-count).map((e) => e.trim());
  } catch {
    return [];
  }
}

export function queryThroneProcessInfo() {
  if (process.platform !== "win32") return { running: false, startedAtUtc: null };
  try {
    const out = execFileSync(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$p = Get-Process -Name 'Throne' -ErrorAction SilentlyContinue | Sort-Object StartTime | Select-Object -First 1; if ($p) { $p.StartTime.ToUniversalTime().ToString('o') }",
      ],
      { encoding: "utf8", windowsHide: true, timeout: 3000, stdio: ["ignore", "pipe", "ignore"] },
    ).trim();
    if (out && !Number.isNaN(Date.parse(out))) {
      return { running: true, startedAtUtc: out };
    }
  } catch {}
  try {
    const tl = execFileSync("tasklist", ["/FI", "IMAGENAME eq Throne.exe", "/NH"], {
      encoding: "utf8",
      windowsHide: true,
      stdio: ["ignore", "pipe", "ignore"],
    });
    if (/throne\.exe/i.test(tl)) return { running: true, startedAtUtc: null };
  } catch {}
  return { running: false, startedAtUtc: null };
}

export function collectStatus({
  outDir,
  taskName = DEFAULT_TASK_NAME,
  _deps = {},
} = {}) {
  const nowMs = _deps.nowMs ?? Date.now();
  const resolvedOut = resolveOutDir(outDir);
  const statePath = path.join(resolvedOut, HOURLY_STATE_FILE);
  const benchPath = path.join(resolvedOut, "benchmark-latest.json");
  const valveMetaPath = path.join(resolvedOut, "valve-sdr-meta.json");
  const logPath = path.join(resolvedOut, HOURLY_LOG_FILE);

  const state = readJsonSafe(statePath);
  const bench = readJsonSafe(benchPath);
  const valveMeta = readJsonSafe(valveMetaPath);
  const logTail = readLogTail(logPath, 5);

  const getTaskStatusFn = _deps.getScheduledTaskStatus || getScheduledTaskStatus;
  const scheduler = getTaskStatusFn({ taskName });

  const getThroneInfoFn = _deps.getThroneProcessInfo || queryThroneProcessInfo;
  const throneProcess = getThroneInfoFn();

  const lastUpdateUtc = state?.updatedAtUtc || bench?.benchmarkedAtUtc || null;
  const lastAttemptUtc = state?.lastAttemptAtUtc || lastUpdateUtc;
  let guiStale = false;
  let guiStaleWarning = null;
  if (throneProcess.running && throneProcess.startedAtUtc && lastUpdateUtc) {
    const startedMs = Date.parse(throneProcess.startedAtUtc);
    const updatedMs = Date.parse(lastUpdateUtc);
    if (!Number.isNaN(startedMs) && !Number.isNaN(updatedMs) && startedMs < updatedMs) {
      guiStale = true;
      guiStaleWarning = `Throne GUI started at ${formatTimeHm(throneProcess.startedAtUtc)} before the last update (${formatTimeHm(lastUpdateUtc)}). Restart Throne to see new/revived nodes.`;
    }
  } else if (throneProcess.running && lastUpdateUtc) {
    guiStaleWarning = "Throne is running; newly added or revived nodes appear in the GUI after reopening Throne.";
  }

  const history = Array.isArray(state?.history) ? state.history : [];
  const lastSummary = state?.lastSummary || null;
  const overallStatus = state?.lastStatus || lastSummary?.status || (bench ? "ok" : "empty");

  const valveAgeMs = valveMeta?.updatedAtUtc ? nowMs - Date.parse(valveMeta.updatedAtUtc) : null;
  const valveStale = valveAgeMs === null || !Number.isFinite(valveAgeMs) || valveAgeMs > VALVE_REFRESH_MS;

  const warnings = [];
  if (guiStaleWarning) warnings.push(guiStaleWarning);
  if (overallStatus === "no-network") {
    warnings.push("Last check reported NO-NETWORK (direct bypass failed); previous configs and alive-node history were kept.");
  } else if (overallStatus === "degraded") {
    warnings.push("Last check reported DEGRADED (0 alive nodes); previous working configs were kept.");
  }
  if (bench?.discordFallback) {
    warnings.push(bench.discordFallbackReason || "Discord UDP pool unavailable; fell back to general pool.");
  }
  if (scheduler.state === "INSTALLED") {
    const code = scheduler.normalized?.lastResultCode;
    if (code !== null && code !== 0 && code !== 267009 && code !== 267011) {
      warnings.push(`Scheduled task "${taskName}" last run failed (exit ${code}). Inspect generated/hourly-check.log.`);
    }
  }
  if (lastAttemptUtc) {
    const ageMs = nowMs - Date.parse(lastAttemptUtc);
    if (Number.isFinite(ageMs) && ageMs > 2 * 60 * 60 * 1000) {
      warnings.push(`Monitoring data is stale (${formatAge(lastAttemptUtc, nowMs)}).`);
    }
  }

  // Build sanitized node list for display (no IPs/UUIDs/configSig)
  const nodesMap = state?.nodes || {};
  const nodesList = Object.values(nodesMap).map((n) => ({
    id: n.id,
    name: stripMetricPrefix(n.name || ""),
    type: n.type,
    alive: Boolean(n.alive),
    dlMbps: n.dlMbps ?? null,
    httpsAvgMs: n.httpsAvgMs ?? null,
    udpLossPct: n.udpLossPct ?? null,
    udpJitterMs: n.udpJitterMs ?? null,
    udpGrade: n.udpGrade || classifyUdpQuality({
      udp: {
        ok: n.udpOk,
        sent: n.udpSent,
        lossPct: n.udpLossPct,
        jitterMs: n.udpJitterMs,
      },
    }).grade,
    exitCountry: n.exitCountry || "",
    lastAliveAt: n.lastAliveAt || null,
  }));

  const topNodes = (bench?.topGeneralAllNodes || [])
    .slice(0, 8)
    .map((n) => {
      const q = classifyUdpQuality(n);
      return {
        id: n.id,
        name: stripMetricPrefix(n.name || ""),
        type: n.type,
        dlMbps: n.dlMbps ?? null,
        httpsAvgMs: n.httpsAvgMs ?? null,
        udpLossPct: n.udp?.lossPct ?? null,
        udpJitterMs: q.jitterMs,
        udpGrade: n.udpGrade || q.grade,
        exitCountry: n.exitCountry || "",
      };
    });

  return {
    generatedAtUtc: new Date(nowMs).toISOString(),
    status: overallStatus,
    hasState: Boolean(state),
    hasBenchmark: Boolean(bench),
    lastUpdateUtc,
    lastAttemptUtc,
    runCount: state?.runCount ?? 0,
    lastSummary,
    history,
    nodes: nodesList,
    topNodes,
    discordFallback: Boolean(bench?.discordFallback),
    discordFallbackReason: bench?.discordFallbackReason || null,
    valve: valveMeta
      ? {
          updatedAtUtc: valveMeta.updatedAtUtc,
          totalCidrs: valveMeta.totalCidrs,
          uniqueRelayIps: valveMeta.uniqueRelayIps,
          compiledSrs: Boolean(valveMeta.compiledSrs),
          stale: valveStale,
        }
      : null,
    throneProcess: {
      running: Boolean(throneProcess.running),
      startedAtUtc: throneProcess.startedAtUtc || null,
      guiStale,
    },
    scheduler: {
      taskName,
      state: scheduler.state,
      exists: scheduler.exists,
      normalized: scheduler.normalized,
      error: scheduler.error || null,
    },
    logTail,
    warnings,
    _rawState: state,
    _rawBench: bench,
  };
}

export function formatScheduleStatusReport(status, { color = false } = {}) {
  const s = status.scheduler;
  const norm = s.normalized || {};
  const lines = [paint("bold", `SCHEDULED TASK  ${s.taskName}`, color), ""];

  if (s.state === "MISSING") {
    lines.push(`  Scheduler     ${paint("yellow", "MISSING", color)} (task not installed)`);
    lines.push(`  Install       npm run schedule:install -- --input nodes.txt`);
  } else if (s.state === "QUERY_FAILED") {
    lines.push(`  Scheduler     ${paint("red", "QUERY_FAILED", color)} (${sanitizeTerminalText(s.error || "unknown")})`);
  } else {
    const code = norm.lastResultCode;
    const resultStr =
      code === 0
        ? paint("green", "OK (exit 0)", color)
        : code === 267009
          ? paint("cyan", "Running (0x41301)", color)
          : code === 267011
            ? paint("yellow", "Never run (0x41303)", color)
            : code !== null
              ? paint("red", `Failed (exit ${code})`, color)
              : norm.lastResult || "—";

    lines.push(`  Scheduler     ${norm.status || "Installed"}`);
    lines.push(`  Interval      ${norm.repeatEvery || "—"}`);
    lines.push(`  Last run      ${norm.lastRunTime || "—"}`);
    lines.push(`  Last result   ${resultStr}`);
    lines.push(`  Next run      ${norm.nextRunTime || "—"}`);
  }

  lines.push("");
  if (status.lastSummary) {
    const ls = status.lastSummary;
    const diffStr =
      ls.revivedCount || ls.fallenCount
        ? `  +${ls.revivedCount} revived  -${ls.fallenCount} fallen`
        : "";
    lines.push(
      `  Last check    ${ls.aliveCount}/${ls.testedCount} alive (${formatAge(status.lastAttemptUtc)}, status=${status.status})${diffStr}`,
    );
  } else {
    lines.push("  Last check    No hourly-check-state.json yet");
  }

  if (status.warnings.length > 0) {
    lines.push("");
    for (const w of status.warnings) {
      lines.push(`  ${paint("yellow", "WARN", color)}  ${w}`);
    }
  }

  return lines.join("\n");
}

export function formatStatusReport(status, { color = false, maxWidth = 100 } = {}) {
  const ls = status.lastSummary;
  const aliveText = ls ? `${ls.aliveCount}/${ls.testedCount} alive` : status.hasBenchmark ? "Benchmark available" : "No check recorded";
  const healthStyle = status.status === "ok" ? "green" : status.status === "degraded" ? "yellow" : status.status === "no-network" ? "red" : "dim";
  const lines = [
    paint("bold", `THRONE STATUS  ${paint(healthStyle, status.status.toUpperCase(), color)}`, color),
    `  ${aliveText}  |  ${ls ? `${ls.deadCount} offline` : "run npm run hourly"}  |  ${ls ? `last ${formatAge(status.lastAttemptUtc)}` : ""}`,
  ];

  if (ls) {
    lines.push(`  Change        +${ls.revivedCount ?? 0} revived  -${ls.fallenCount ?? 0} fallen  |  ${ls.mode || "hourly"} · ${formatDuration(ls.durationSec)}`);
  }
  if (status.history.length > 0) {
    lines.push(`  Trend (${status.history.length})    ${renderSparkline(status.history.map((h) => h.aliveCount ?? 0))}`);
  }

  const s = status.scheduler;
  lines.push(
    `  Next run      ${s.state === "INSTALLED" ? s.normalized?.nextRunTime || "—" : s.state}`,
    `  Throne GUI    ${status.throneProcess.running ? `Running${status.throneProcess.guiStale ? " (stale — restart to refresh)" : ""}` : "Not running"}`,
  );
  if (status.valve) {
    lines.push(`  Valve SDR     ${status.valve.totalCidrs} CIDRs  (${formatAge(status.valve.updatedAtUtc)}${status.valve.stale ? ", stale" : ""})`);
  }

  if (status.topNodes.length > 0) {
    lines.push("");
    lines.push(paint("bold", "Top nodes", color));
    const table = renderTable(
      [
        { key: "id", label: "ID", align: "right", priority: 1 },
        { key: "name", label: "Node", align: "left", maxWidth: 28, minWidth: 12, shrinkable: true, priority: 1 },
        { key: "type", label: "Type", align: "left", priority: 2 },
        { key: "grade", label: "UDP", align: "left", priority: 1 },
        { key: "dl", label: "Mbps", align: "right", priority: 1 },
        { key: "https", label: "HTTPS", align: "right", priority: 2 },
        { key: "loss", label: "Loss%", align: "right", priority: 2 },
        { key: "jit", label: "Jit", align: "right", priority: 3 },
        { key: "exit", label: "Loc", align: "left", priority: 3 },
      ],
      status.topNodes.map((n) => ({
        id: `#${n.id}`,
        name: n.name,
        type: n.type === "hysteria2" ? "HY2" : "VLESS",
        grade: n.udpGrade || "—",
        dl: n.dlMbps != null ? String(n.dlMbps) : "—",
        https: n.httpsAvgMs != null ? `${Math.round(n.httpsAvgMs)}ms` : "—",
        loss: n.udpLossPct != null ? `${n.udpLossPct}%` : "—",
        jit: n.udpJitterMs != null ? `${n.udpJitterMs}ms` : "—",
        exit: n.exitCountry || "—",
      })),
      { maxWidth, color },
    );
    lines.push(table);
  }

  if (status.warnings.length > 0) {
    lines.push("");
    for (const w of status.warnings) {
      lines.push(`  ${paint("yellow", "WARN", color)}  ${w}`);
    }
  }

  if (status.logTail.length > 0) {
    lines.push("");
    lines.push(paint("bold", "Recent log", color));
    for (const entry of status.logTail.slice(-3)) {
      lines.push(`  ${sanitizeTerminalText(entry).slice(0, Math.max(60, maxWidth - 4))}`);
    }
  }

  return lines.join("\n");
}
