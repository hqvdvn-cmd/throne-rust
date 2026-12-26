import fs from "node:fs";
import path from "node:path";
import { runBenchmark } from "./benchmark.mjs";
import { generateAllConfigs } from "./generate-configs.mjs";
import { classifyUdpQuality, stripMetricPrefix } from "./node-parser.mjs";
import { ensureDir, findThroneDir, resolveOutDir } from "./paths.mjs";
import { writeStatusHtmlReport } from "./status-html.mjs";
import { updateValveSdrRules } from "./valve-sdr.mjs";

export const HOURLY_STATE_FILE = "hourly-check-state.json";
export const HOURLY_LOG_FILE = "hourly-check.log";
export const HOURLY_LAST_RUN_FILE = "hourly-last-run.txt";
export const HOURLY_LOCK_FILE = "hourly-check.lock";
export const DEFAULT_MAX_LOG_ENTRIES = 200;
export const DEFAULT_MAX_LOG_BYTES = 256 * 1024;
export const VALVE_REFRESH_MS = 24 * 60 * 60 * 1000;

function sanitizeLogToken(str = "") {
  return String(str)
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

export function acquireLock(lockPath) {
  ensureDir(path.dirname(lockPath));
  if (fs.existsSync(lockPath)) {
    try {
      const data = JSON.parse(fs.readFileSync(lockPath, "utf8"));
      if (data?.pid && isPidAlive(Number(data.pid))) {
        return { acquired: false, ownerPid: Number(data.pid), startedAt: data.startedAt || null };
      }
    } catch {}
    try { fs.unlinkSync(lockPath); } catch {}
  }
  const payload = { pid: process.pid, startedAt: new Date().toISOString() };
  fs.writeFileSync(lockPath, JSON.stringify(payload), { encoding: "utf8" });
  return { acquired: true, ownerPid: process.pid };
}

export function releaseLock(lockPath) {
  try {
    if (fs.existsSync(lockPath)) {
      const data = JSON.parse(fs.readFileSync(lockPath, "utf8"));
      if (data?.pid === process.pid) {
        fs.unlinkSync(lockPath);
      }
    }
  } catch {}
}

export function diffHourlyState(prevState, report, { status = "ok" } = {}) {
  const prevNodes = prevState?.nodes || {};
  const hasPrevious = Object.keys(prevNodes).length > 0;
  const nowIso = report.benchmarkedAtUtc || new Date().toISOString();

  const testedCount = report.testedCount ?? report.candidatesTested ?? (report.allResults || []).length;
  const aliveCount = report.aliveCount ?? (report.allResults || []).filter((r) => r.alive).length;
  const deadCount = report.deadCount ?? Math.max(0, testedCount - aliveCount);

  // On NO-NETWORK, preserve existing node statuses and lastAliveAt so recovery does not produce bogus diffs
  if (status === "no-network") {
    const historyEntry = {
      checkedAtUtc: nowIso,
      status: "no-network",
      mode: report.mode || "hourly",
      durationSec: report.durationSec ?? null,
      testedCount,
      aliveCount: 0,
      deadCount: testedCount,
      revivedCount: 0,
      fallenCount: 0,
      revivedSample: [],
      fallenSample: [],
    };
    const prevHistory = Array.isArray(prevState?.history) ? prevState.history : [];
    const nextState = {
      schemaVersion: 1,
      updatedAtUtc: prevState?.updatedAtUtc || nowIso,
      lastAttemptAtUtc: nowIso,
      lastStatus: "no-network",
      runCount: (prevState?.runCount || 0) + 1,
      lastSummary: historyEntry,
      history: [...prevHistory, historyEntry].slice(-48),
      nodes: { ...prevNodes },
    };
    return { revived: [], fallen: [], nextState, hasPrevious };
  }

  const revived = [];
  const fallen = [];
  const nextNodes = {};

  for (const r of report.allResults || []) {
    const key = r.configSig || String(r.id);
    const prev = prevNodes[key] ?? prevNodes[String(r.id)];
    const alive = Boolean(r.alive);
    const cleanName = stripMetricPrefix(r.name || "");
    const udpQuality = classifyUdpQuality(r);

    if (hasPrevious && prev) {
      if (!prev.alive && alive) {
        revived.push({
          id: r.id,
          key,
          name: cleanName || r.name,
          type: r.type,
          httpsAvgMs: r.httpsAvgMs ?? null,
          dlMbps: r.dlMbps ?? null,
          exitCountry: r.exitCountry || "",
        });
      } else if (prev.alive && !alive) {
        fallen.push({
          id: r.id,
          key,
          name: cleanName || r.name,
          type: r.type,
        });
      }
    }

    nextNodes[key] = {
      id: r.id,
      name: cleanName || r.name,
      type: r.type,
      alive,
      httpsAvgMs: r.httpsAvgMs ?? null,
      dlMbps: r.dlMbps ?? null,
      udpOk: r.udp?.ok ?? null,
      udpSent: r.udp?.sent ?? null,
      udpLossPct: r.udp?.lossPct ?? null,
      udpJitterMs: udpQuality.jitterMs,
      udpGrade: udpQuality.grade,
      exitCountry: r.exitCountry || "",
      lastCheckedAt: nowIso,
      lastAliveAt: alive ? nowIso : prev?.lastAliveAt || null,
    };
  }

  const historyEntry = {
    checkedAtUtc: nowIso,
    status,
    mode: report.mode || "hourly",
    durationSec: report.durationSec ?? null,
    testedCount,
    aliveCount,
    deadCount,
    revivedCount: revived.length,
    fallenCount: fallen.length,
    revivedSample: revived.slice(0, 15).map((n) => `#${n.id} [${n.type}] ${sanitizeLogToken(n.name)}`),
    fallenSample: fallen.slice(0, 15).map((n) => `#${n.id} [${n.type}] ${sanitizeLogToken(n.name)}`),
  };

  const prevHistory = Array.isArray(prevState?.history) ? prevState.history : [];
  const nextState = {
    schemaVersion: 1,
    updatedAtUtc: nowIso,
    lastAttemptAtUtc: nowIso,
    lastStatus: status,
    runCount: (prevState?.runCount || 0) + 1,
    lastSummary: historyEntry,
    history: [...prevHistory, historyEntry].slice(-48),
    nodes: nextNodes,
  };

  return { revived, fallen, nextState, hasPrevious };
}

export function formatHourlyLogLine({
  checkedAtUtc,
  durationSec,
  report,
  status = "ok",
  revived = [],
  fallen = [],
  throneResult = null,
  dbSkipReason = "",
  warnings = [],
  error = null,
}) {
  const ts = checkedAtUtc || new Date().toISOString();
  if (error) {
    return `[${ts}] ERROR: ${sanitizeLogToken(error).slice(0, 300)}`;
  }

  const testedCount = report.testedCount ?? report.candidatesTested ?? 0;
  const aliveCount = report.aliveCount ?? 0;
  const deadCount = report.deadCount ?? Math.max(0, testedCount - aliveCount);

  if (status === "no-network") {
    const reason = report.bypassCheck?.error ? `(${sanitizeLogToken(report.bypassCheck.error)})` : "";
    return `[${ts}] NO-NETWORK dur=${durationSec ?? report.durationSec ?? 0}s tested=${testedCount} alive=0 bypass=FAIL${reason} | configs=KEPT | db=SKIP(no-network)`;
  }

  const tag = status === "degraded" ? "DEGRADED" : "OK";
  const bypassStr = report.bypassCheck?.ok
    ? `bypass=OK(${report.bypassCheck.exitCountry || "?"})`
    : "bypass=WARN";
  const dbStr = throneResult
    ? `db=OK(running=${throneResult.throneRunning ? "yes" : "no"},nodes=${throneResult.topNodeCount},keepId=${throneResult.activeProfileIdPreserved})`
    : dbSkipReason
      ? `db=SKIP(${dbSkipReason})`
      : "db=SKIP";

  const lines = [
    `[${ts}] ${tag} dur=${durationSec ?? report.durationSec ?? 0}s tested=${testedCount} alive=${aliveCount} dead=${deadCount} | +revived=${revived.length} -fallen=${fallen.length} | ${bypassStr} | ${dbStr}`,
  ];
  if (revived.length > 0) {
    const sample = revived
      .slice(0, 10)
      .map((n) => `#${n.id}(${n.type}:${sanitizeLogToken(n.name)})`)
      .join("; ");
    const suffix = revived.length > 10 ? ` (+${revived.length - 10} more)` : "";
    lines.push(`  +REVIVED: ${sample}${suffix}`);
  }
  if (fallen.length > 0) {
    const sample = fallen
      .slice(0, 10)
      .map((n) => `#${n.id}(${n.type}:${sanitizeLogToken(n.name)})`)
      .join("; ");
    const suffix = fallen.length > 10 ? ` (+${fallen.length - 10} more)` : "";
    lines.push(`  -FALLEN: ${sample}${suffix}`);
  }
  if (warnings.length > 0) {
    lines.push(`  WARN: ${warnings.map(sanitizeLogToken).join(" | ")}`);
  }
  return lines.join("\n");
}

export function appendBoundedLog(
  logPath,
  entryText,
  { maxEntries = DEFAULT_MAX_LOG_ENTRIES, maxBytes = DEFAULT_MAX_LOG_BYTES } = {},
) {
  ensureDir(path.dirname(logPath));
  const sep = "\n---\n";
  let existingEntries = [];
  if (fs.existsSync(logPath)) {
    const raw = fs.readFileSync(logPath, "utf8").trim();
    if (raw) {
      existingEntries = raw.split(sep).filter(Boolean);
    }
  }
  existingEntries.push(entryText.trim());
  while (existingEntries.length > maxEntries) {
    existingEntries.shift();
  }
  let joined = existingEntries.join(sep) + "\n";
  while (Buffer.byteLength(joined, "utf8") > maxBytes && existingEntries.length > 1) {
    existingEntries.shift();
    joined = existingEntries.join(sep) + "\n";
  }
  fs.writeFileSync(logPath, joined, "utf8");
  return { entries: existingEntries.length, bytes: Buffer.byteLength(joined, "utf8") };
}

export function shouldRefreshValveSdr(outDir, maxAgeMs = VALVE_REFRESH_MS) {
  const metaPath = path.join(outDir, "valve-sdr-meta.json");
  const txtPath = path.join(outDir, "valve-sdr-cidrs.txt");
  if (!fs.existsSync(metaPath) || !fs.existsSync(txtPath)) return true;
  try {
    const meta = JSON.parse(fs.readFileSync(metaPath, "utf8"));
    const ageMs = Date.now() - Date.parse(meta.updatedAtUtc || 0);
    return !Number.isFinite(ageMs) || ageMs > maxAgeMs;
  } catch {
    return true;
  }
}

function writeStateAtomic(statePath, stateObj) {
  const tmpStatePath = `${statePath}.tmp`;
  fs.writeFileSync(tmpStatePath, JSON.stringify(stateObj, null, 2) + "\n", "utf8");
  fs.renameSync(tmpStatePath, statePath);
}

function tryRefreshStatusHtml(outDir, stateObj, reportObj, valveMetaObj) {
  try {
    let valveMeta = valveMetaObj || null;
    if (!valveMeta) {
      const vmPath = path.join(outDir, "valve-sdr-meta.json");
      if (fs.existsSync(vmPath)) {
        valveMeta = JSON.parse(fs.readFileSync(vmPath, "utf8"));
      }
    }
    return writeStatusHtmlReport({
      outDir,
      state: stateObj,
      bench: reportObj,
      valveMeta,
    }).htmlPath;
  } catch {
    return null;
  }
}

function writeLastRunSummary(lastRunPath, text) {
  try {
    ensureDir(path.dirname(lastRunPath));
    const tmpPath = `${lastRunPath}.tmp`;
    fs.writeFileSync(tmpPath, String(text || "").trimEnd() + "\n", "utf8");
    fs.renameSync(tmpPath, lastRunPath);
  } catch {}
}

export async function runHourlyCheck({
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
  topLimit = 5,
  allNodes = true,
  concurrency,
  mode = "hourly",
  refreshValve = true,
  updateDb = true,
  verifyDump = true,
  onProgress = () => {},
  onStageProgress = null,
  _deps = {},
} = {}) {
  const benchFn = _deps.runBenchmark || runBenchmark;
  const buildFn = _deps.generateAllConfigs || generateAllConfigs;
  const valveFn = _deps.updateValveSdrRules || updateValveSdrRules;
  const findThroneFn = _deps.findThroneDir || findThroneDir;
  const installThroneFn = _deps.installThroneProfiles || null;

  const resolvedOut = resolveOutDir(outDir);
  ensureDir(resolvedOut);
  const lockPath = path.join(resolvedOut, HOURLY_LOCK_FILE);
  const statePath = path.join(resolvedOut, HOURLY_STATE_FILE);
  const logPath = path.join(resolvedOut, HOURLY_LOG_FILE);
  const lastRunPath = path.join(resolvedOut, HOURLY_LAST_RUN_FILE);

  const lock = acquireLock(lockPath);
  if (!lock.acquired) {
    const msg = `Skipped: another hourly check is already running (PID ${lock.ownerPid}).`;
    appendBoundedLog(logPath, `[${new Date().toISOString()}] ${msg}`);
    writeLastRunSummary(lastRunPath, msg);
    return { skipped: true, reason: msg, ownerPid: lock.ownerPid };
  }

  const startedMs = Date.now();
  const warnings = [];
  const transcript = [];
  const emitProgress = (msg) => {
    transcript.push(msg);
    onProgress(msg);
  };

  try {
    let valveMeta = null;
    if (refreshValve && shouldRefreshValveSdr(resolvedOut)) {
      emitProgress("Refreshing Valve SDR CIDRs (>24h old or missing)...");
      try {
        const res = await valveFn({ outDir: resolvedOut, singBoxExe });
        valveMeta = res.meta;
      } catch (err) {
        const warnMsg = `Valve SDR refresh failed (continuing with cached CIDRs): ${err.message}`;
        warnings.push(warnMsg);
        emitProgress(warnMsg);
      }
    }

    emitProgress(`Running full-source isolated check (mode=${mode})...`);
    const report = await benchFn({
      input,
      nekoBoxDir,
      groupName,
      configPath,
      outDir: resolvedOut,
      singBoxExe,
      interfaceName,
      directDns,
      includeRegex,
      excludeRegex,
      topLimit,
      concurrency,
      mode,
      onProgress: emitProgress,
      ...(onStageProgress ? { onStageProgress } : {}),
    });

    if (report.discordFallback) {
      warnings.push(report.discordFallbackReason || "Discord UDP pool unavailable; fell back to general pool.");
    }

    let prevState = null;
    if (fs.existsSync(statePath)) {
      try {
        prevState = JSON.parse(fs.readFileSync(statePath, "utf8"));
      } catch {}
    }

    // Separate total network outage (0 alive + direct bypass failed) from 0-alive proxy degradation
    const isNoNetwork = (report.aliveCount ?? 0) === 0 && !report.bypassCheck?.ok;
    const isDegraded = (report.aliveCount ?? 0) === 0 && Boolean(report.bypassCheck?.ok);
    const runStatus = isNoNetwork ? "no-network" : isDegraded ? "degraded" : "ok";

    const { revived, fallen, nextState, hasPrevious } = diffHourlyState(prevState, report, {
      status: runStatus,
    });

    if (isNoNetwork) {
      warnings.push("NO-NETWORK detected (0 alive nodes and direct bypass failed). Retained working configs, Throne DB, and alive-node history.");
      writeStateAtomic(statePath, nextState);
      const htmlPath = tryRefreshStatusHtml(resolvedOut, nextState, report, valveMeta);
      const totalDurationSec = +((Date.now() - startedMs) / 1000).toFixed(1);
      const logLine = formatHourlyLogLine({
        checkedAtUtc: report.benchmarkedAtUtc,
        durationSec: totalDurationSec,
        report,
        status: "no-network",
      });
      const logMeta = appendBoundedLog(logPath, logLine);
      writeLastRunSummary(lastRunPath, [...transcript, "", logLine].join("\n"));

      return {
        skipped: false,
        status: "no-network",
        noNetwork: true,
        configsRetained: true,
        checkedAtUtc: report.benchmarkedAtUtc,
        durationSec: totalDurationSec,
        hasPreviousState: hasPrevious,
        valveRefreshed: Boolean(valveMeta),
        testedCount: report.testedCount ?? report.candidatesTested ?? 0,
        aliveCount: 0,
        deadCount: report.testedCount ?? report.candidatesTested ?? 0,
        bypassCheck: report.bypassCheck,
        revivedCount: 0,
        fallenCount: 0,
        revived: [],
        fallen: [],
        warnings,
        buildResult: null,
        throneResult: null,
        dbSkipReason: "no-network",
        statePath,
        logPath,
        lastRunPath,
        htmlPath,
        logMeta,
      };
    }

    if (isDegraded) {
      warnings.push("DEGRADED: 0 proxy nodes alive while direct network is reachable. Saved monitoring state and retained previous working configs.");
      writeStateAtomic(statePath, nextState);
      const htmlPath = tryRefreshStatusHtml(resolvedOut, nextState, report, valveMeta);
      const totalDurationSec = +((Date.now() - startedMs) / 1000).toFixed(1);
      const logLine = formatHourlyLogLine({
        checkedAtUtc: report.benchmarkedAtUtc,
        durationSec: totalDurationSec,
        report,
        status: "degraded",
        revived,
        fallen,
        dbSkipReason: "0-alive",
        warnings,
      });
      const logMeta = appendBoundedLog(logPath, logLine);
      writeLastRunSummary(lastRunPath, [...transcript, "", logLine].join("\n"));

      return {
        skipped: false,
        status: "degraded",
        noNetwork: false,
        configsRetained: true,
        checkedAtUtc: report.benchmarkedAtUtc,
        durationSec: totalDurationSec,
        hasPreviousState: hasPrevious,
        valveRefreshed: Boolean(valveMeta),
        testedCount: report.testedCount ?? report.candidatesTested ?? 0,
        aliveCount: 0,
        deadCount: report.testedCount ?? report.candidatesTested ?? 0,
        bypassCheck: report.bypassCheck,
        revivedCount: revived.length,
        fallenCount: fallen.length,
        revived,
        fallen,
        warnings,
        buildResult: null,
        throneResult: null,
        dbSkipReason: "0-alive",
        statePath,
        logPath,
        lastRunPath,
        htmlPath,
        logMeta,
      };
    }

    // Persist benchmark state before build/DB steps so monitoring diffs are never lost if DB verification fails
    writeStateAtomic(statePath, nextState);

    emitProgress("Regenerating sing-box configs & share links...");
    const buildResult = buildFn({
      input,
      nekoBoxDir,
      groupName,
      configPath,
      outDir: resolvedOut,
      singBoxExe,
      throneDir,
      directDns,
      includeRegex,
      excludeRegex,
      topLimit,
    });
    if (Array.isArray(buildResult?.warnings)) {
      warnings.push(...buildResult.warnings);
    }

    let throneResult = null;
    let dbSkipReason = "";
    if (!updateDb) {
      dbSkipReason = "disabled";
    } else {
      const explicitThrone = Boolean(throneDir || process.env.THRONE_SDR_THRONE_DIR);
      const detectedThrone = findThroneFn(throneDir);
      if (!detectedThrone && !explicitThrone) {
        dbSkipReason = "no-throne";
        emitProgress("Throne not found under ./runtime/Throne; skipping throne.db update.");
      } else {
        emitProgress("Safely updating Throne 1.4.5 SQLite database (preserving active session)...");
        const installFn = installThroneFn || (await import("./throne-db.mjs")).installThroneProfiles;
        throneResult = installFn({
          input,
          nekoBoxDir,
          groupName,
          configPath,
          outDir: resolvedOut,
          singBoxExe,
          throneDir,
          directDns,
          includeRegex,
          excludeRegex,
          topLimit,
          allNodes,
          verifyDump,
          preserveActiveSession: true,
        });
      }
    }

    const htmlPath = tryRefreshStatusHtml(resolvedOut, nextState, report, valveMeta);
    const totalDurationSec = +((Date.now() - startedMs) / 1000).toFixed(1);
    const logLine = formatHourlyLogLine({
      checkedAtUtc: report.benchmarkedAtUtc,
      durationSec: totalDurationSec,
      report,
      status: "ok",
      revived,
      fallen,
      throneResult,
      dbSkipReason,
      warnings,
    });
    const logMeta = appendBoundedLog(logPath, logLine);
    writeLastRunSummary(lastRunPath, [...transcript, "", logLine].join("\n"));

    return {
      skipped: false,
      status: "ok",
      noNetwork: false,
      configsRetained: false,
      checkedAtUtc: report.benchmarkedAtUtc,
      durationSec: totalDurationSec,
      hasPreviousState: hasPrevious,
      valveRefreshed: Boolean(valveMeta),
      testedCount: report.testedCount ?? report.candidatesTested ?? 0,
      aliveCount: report.aliveCount,
      deadCount: report.deadCount,
      bypassCheck: report.bypassCheck,
      revivedCount: revived.length,
      fallenCount: fallen.length,
      revived,
      fallen,
      warnings,
      buildResult,
      throneResult,
      dbSkipReason,
      statePath,
      logPath,
      lastRunPath,
      htmlPath,
      logMeta,
    };
  } catch (err) {
    const logLine = formatHourlyLogLine({
      checkedAtUtc: new Date().toISOString(),
      error: err?.message || String(err),
    });
    appendBoundedLog(logPath, logLine);
    writeLastRunSummary(lastRunPath, [...transcript, "", logLine].join("\n"));
    if (err && typeof err === "object") {
      err._hourlyLogged = true;
    }
    throw err;
  } finally {
    releaseLock(lockPath);
  }
}
