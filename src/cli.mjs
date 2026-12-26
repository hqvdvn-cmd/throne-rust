import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { runBenchmark } from "./benchmark.mjs";
import { checkFilesForLeaks } from "./check-leaks.mjs";
import { formatDoctorReport, runDoctor, runPreflightForAll } from "./doctor.mjs";
import { generateAllConfigs } from "./generate-configs.mjs";
import {
  appendBoundedLog,
  formatHourlyLogLine,
  HOURLY_LOG_FILE,
  runHourlyCheck,
} from "./hourly-check.mjs";
import { classifyUdpQuality, stripMetricPrefix } from "./node-parser.mjs";
import { REPO_ROOT, resolveOutDir } from "./paths.mjs";
import {
  buildSchedulerForwardArgs,
  DEFAULT_TASK_NAME,
  getScheduledTaskStatus,
  installScheduledTask,
  uninstallScheduledTask,
} from "./scheduler.mjs";
import {
  collectStatus,
  formatScheduleStatusReport,
  formatStatusReport,
} from "./status.mjs";
import { writeStatusHtmlReport } from "./status-html.mjs";
import {
  createProgressReporter,
  isColorEnabled,
  paint,
  renderTable,
  sanitizeTerminalText,
} from "./ui.mjs";
import { updateValveSdrRules } from "./valve-sdr.mjs";

const HELP_TEXT = `throne-sdr-toolkit — Valve SDR L3 TUN bypass, proxy benchmarker & Throne 1.4.5 builder

Usage:
  node src/cli.mjs <command> [options]

Commands:
  doctor              Check environment, sing-box, nodes.txt, Throne, Valve SDR, and scheduler (offline)
  status              Show monitoring summary, 48-run trend, top nodes, scheduler, and GUI freshness
  valve               Fetch live Valve SDR relays (Deadlock, CS2, Dota 2) and compile valve-sdr.srs
  bench               Run isolated end-to-end benchmark (HTTPS + 1200B UDP STUN + 5MB DL)
  build               Generate & validate sing-box 1.14+ configs and Throne share links
  throne              Install profiles, AutoSelector & Valve L3 route into Throne 1.4.5 throne.db
  hourly              Run fast full-source check, revived/fallen diff, bounded log & live-safe DB update
  schedule:install    Install silent hourly Windows Task Scheduler job (sleep/battery-resilient)
  schedule:status     Show compact Windows Task Scheduler + last hourly check status
  schedule:uninstall  Remove the Windows Task Scheduler job
  all                 Run valve -> bench -> build -> throne (use --no-db to skip Throne DB)
  check-leaks         Scan repository files for accidental credentials, UUIDs, local paths, or IPs

Options:
  -i, --input <path>        Proxy URI file (plain text or base64 subscription)
      --nekobox-dir <dir>   Legacy NekoBox 4.x config/ directory (fallback source)
  -g, --group <name>        NekoBox group name (omit to read all groups)
  -c, --config <path>       Routing config JSON (default: ./routing.config.json if present)
      --sing-box <path>     Path to sing-box executable (default: ./runtime/ or PATH)
      --throne-dir <dir>    Path to Throne 1.4.5 directory containing Throne.exe
  -o, --out <dir>           Output directory for generated files (default: ./generated)
      --interface <name>    Explicit physical IPv4 network adapter name for isolated benchmark
      --direct-dns <ip>     Override direct DNS server (default: 1.1.1.1)
      --include <regex>     Keep only nodes matching regex (repeatable)
      --exclude <regex>     Drop nodes matching regex (repeatable)
      --top <n>             Max top nodes per pool (Discord/General/VLESS, 1-50, default: 5)
      --all-nodes           Install all alive nodes into the managed Throne group (throne/all)
      --concurrency <n>     Stage 1 HTTPS probe concurrency (1-64)
      --hourly              Use faster hourly probe profile during bench (2x HTTPS, 10x UDP, 2MB DL)
      --full                Use full benchmark profile during hourly (4x HTTPS, 16x UDP, 5MB DL)
      --no-valve            Skip daily Valve SDR refresh during hourly or all
      --no-db               Skip throne.db update during hourly or all
      --no-verify           Skip Throne.exe -dump-configs verification during throne/all/hourly
      --task-name <name>    Windows Task Scheduler task name (default: ${DEFAULT_TASK_NAME})
      --interval <iso>      Task Scheduler repeat interval (ISO-8601, default: PT1H)
      --html [path]         Write static zero-dep HTML status report (status command, default: generated/status.html)
      --raw                 Print raw schtasks output (schedule:status)
      --json                Output a single JSON document to stdout
      --verbose             Print per-node probe/speed lines even in compact mode
      --quiet               Suppress non-essential progress output
      --no-color            Disable ANSI colors
  -h, --help                Show this help message

Environment variables:
  THRONE_SDR_INPUT          Default --input path
  THRONE_SDR_NEKOBOX_DIR    Default --nekobox-dir path
  THRONE_SDR_CONFIG         Default --config path
  THRONE_SDR_SINGBOX        Default --sing-box path
  THRONE_SDR_THRONE_DIR     Default --throne-dir path
  THRONE_SDR_OUT            Default --out directory
  THRONE_SDR_INTERFACE      Default --interface adapter name
  THRONE_SDR_EXTRA_DENYLIST Comma-separated extra stop-words for check-leaks

Examples:
  node src/cli.mjs doctor
  node src/cli.mjs status
  node src/cli.mjs status --html
  node src/cli.mjs bench --input nodes.txt --include "EU|DE|FI" --exclude "relay"
  node src/cli.mjs build --input nodes.txt --config routing.config.json
  node src/cli.mjs hourly --input nodes.txt
  node src/cli.mjs schedule:install --input nodes.txt --interval PT1H
  node src/cli.mjs all --input nodes.txt --no-db
  node src/cli.mjs check-leaks
`;

function extractRawHints(argv = []) {
  let rawCmd = "help";
  let rawOutDir;
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok === "--out" || tok === "-o") {
      rawOutDir = argv[i + 1];
      i += 1;
      continue;
    }
    if (tok.startsWith("--out=")) {
      rawOutDir = tok.slice("--out=".length);
      continue;
    }
    if (!tok.startsWith("-") && rawCmd === "help") {
      rawCmd = tok;
    }
  }
  return { rawCmd, rawOutDir };
}

function normalizeArgvForOptionalHtml(argv = []) {
  const out = [];
  let explicitHtmlPath = null;
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith("--html=")) {
      out.push("--html");
      explicitHtmlPath = tok.slice("--html=".length);
      continue;
    }
    out.push(tok);
  }
  return { normalizedArgv: out, explicitHtmlPath };
}

export function parseCliArgs(argv) {
  const { normalizedArgv, explicitHtmlPath } = normalizeArgvForOptionalHtml(argv);
  const { values, positionals } = parseArgs({
    args: normalizedArgv,
    allowPositionals: true,
    strict: true,
    options: {
      input: { type: "string", short: "i" },
      "nekobox-dir": { type: "string" },
      group: { type: "string", short: "g" },
      config: { type: "string", short: "c" },
      "sing-box": { type: "string" },
      "throne-dir": { type: "string" },
      out: { type: "string", short: "o" },
      interface: { type: "string" },
      "direct-dns": { type: "string" },
      include: { type: "string", multiple: true },
      exclude: { type: "string", multiple: true },
      top: { type: "string" },
      "all-nodes": { type: "boolean" },
      concurrency: { type: "string" },
      hourly: { type: "boolean" },
      full: { type: "boolean" },
      "no-valve": { type: "boolean" },
      "no-db": { type: "boolean" },
      "no-verify": { type: "boolean" },
      "task-name": { type: "string" },
      interval: { type: "string" },
      html: { type: "boolean" },
      raw: { type: "boolean" },
      json: { type: "boolean" },
      verbose: { type: "boolean" },
      quiet: { type: "boolean" },
      "no-color": { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });

  let topLimit;
  if (values.top !== undefined) {
    const parsed = Number(values.top);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 50) {
      throw new Error(`Invalid --top value "${values.top}": expected an integer between 1 and 50.`);
    }
    topLimit = parsed;
  }

  let concurrency;
  if (values.concurrency !== undefined) {
    const parsed = Number(values.concurrency);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 64) {
      throw new Error(
        `Invalid --concurrency value "${values.concurrency}": expected an integer between 1 and 64.`,
      );
    }
    concurrency = parsed;
  }

  const cmd = positionals[0] || "help";
  const htmlPath =
    explicitHtmlPath || (values.html && cmd === "status" && positionals[1] ? positionals[1] : null);

  return {
    cmd,
    positionals,
    opts: {
      input: values.input,
      nekoBoxDir: values["nekobox-dir"],
      groupName: values.group,
      configPath: values.config,
      singBoxExe: values["sing-box"],
      throneDir: values["throne-dir"],
      outDir: values.out,
      interfaceName: values.interface,
      directDns: values["direct-dns"],
      includeRegex: values.include || [],
      excludeRegex: values.exclude || [],
      ...(topLimit !== undefined ? { topLimit } : {}),
      ...(concurrency !== undefined ? { concurrency } : {}),
      allNodes: Boolean(values["all-nodes"]),
      hourly: Boolean(values.hourly),
      full: Boolean(values.full),
      noValve: Boolean(values["no-valve"]),
      noDb: Boolean(values["no-db"]),
      noVerify: Boolean(values["no-verify"]),
      taskName: values["task-name"],
      intervalIso: values.interval,
      html: Boolean(values.html),
      htmlPath,
      raw: Boolean(values.raw),
      json: Boolean(values.json),
      verbose: Boolean(values.verbose),
      quiet: Boolean(values.quiet),
      noColor: Boolean(values["no-color"]),
    },
    help: Boolean(values.help),
  };
}

export function validateCommandFlags(cmd, opts) {
  if (opts.hourly && opts.full) {
    throw new Error("Incompatible flags: --hourly and --full cannot be used together.");
  }
  if (opts.noDb && cmd === "throne") {
    throw new Error('Incompatible flag: --no-db cannot be used with the "throne" command.');
  }
  if (opts.noDb && !["hourly", "all", "schedule:install"].includes(cmd)) {
    throw new Error(`Incompatible flag: --no-db is only valid for hourly, all, or schedule:install (got "${cmd}").`);
  }
  if (opts.html && cmd !== "status") {
    throw new Error(`Incompatible flag: --html is only valid for the "status" command (got "${cmd}").`);
  }
  if (opts.raw && cmd !== "schedule:status") {
    throw new Error(`Incompatible flag: --raw is only valid for "schedule:status" (got "${cmd}").`);
  }
  if (opts.intervalIso && cmd !== "schedule:install") {
    throw new Error(`Incompatible flag: --interval is only valid for "schedule:install" (got "${cmd}").`);
  }
  if (opts.allNodes && !["throne", "all", "hourly"].includes(cmd)) {
    throw new Error(`Incompatible flag: --all-nodes is only valid for throne, all, or hourly (got "${cmd}").`);
  }
}

function renderBenchTable(title, nodes, { color, maxWidth }) {
  const lines = [paint("bold", title, color)];
  if (!nodes || nodes.length === 0) {
    lines.push("  (none)");
    return lines.join("\n");
  }
  const rows = nodes.map((n) => {
    const q = classifyUdpQuality(n);
    return {
      id: `#${n.id}`,
      name: stripMetricPrefix(n.name || ""),
      type: n.type === "hysteria2" ? "HY2" : "VLESS",
      grade: n.udpGrade || q.grade,
      dl: n.dlMbps != null ? String(n.dlMbps) : "—",
      https: n.httpsAvgMs != null ? `${Math.round(n.httpsAvgMs)}ms` : "—",
      loss: n.udp?.lossPct != null ? `${n.udp.lossPct}%` : "—",
      jit: q.jitterMs != null ? `${q.jitterMs}ms` : "—",
      score: title.includes("DISCORD")
        ? n.discordScore != null ? String(n.discordScore) : "—"
        : n.generalScore != null ? String(n.generalScore) : "—",
    };
  });
  lines.push(
    renderTable(
      [
        { key: "id", label: "ID", align: "right", priority: 1 },
        { key: "name", label: "Node", align: "left", maxWidth: 28, minWidth: 12, shrinkable: true, priority: 1 },
        { key: "type", label: "Type", align: "left", priority: 2 },
        { key: "grade", label: "UDP", align: "left", priority: 1 },
        { key: "dl", label: "Mbps", align: "right", priority: 1 },
        { key: "https", label: "HTTPS", align: "right", priority: 2 },
        { key: "loss", label: "Loss%", align: "right", priority: 2 },
        { key: "jit", label: "Jit", align: "right", priority: 2 },
        { key: "score", label: "Score", align: "right", priority: 3 },
      ],
      rows,
      { maxWidth, color },
    ),
  );
  return lines.join("\n");
}

function writeOut(line = "") {
  process.stdout.write(`${line}\n`);
}

function writeErr(line = "") {
  process.stderr.write(`${line}\n`);
}

export async function runCli(argv = process.argv.slice(2), _deps = {}) {
  const { cmd, opts, help } = parseCliArgs(argv);
  if (help || cmd === "help") {
    writeOut(HELP_TEXT);
    return { exitCode: 0 };
  }

  validateCommandFlags(cmd, opts);

  const color = !opts.json && isColorEnabled({ noColor: opts.noColor, stream: process.stdout });
  const maxWidth = process.stdout?.columns || 100;
  const infoLog = opts.json ? (msg) => { if (!opts.quiet) writeErr(msg); } : (msg) => { if (!opts.quiet) writeOut(msg); };
  const progress = createProgressReporter({
    isTTY: !opts.json && Boolean(process.stderr?.isTTY),
    verbose: opts.verbose,
    quiet: opts.quiet,
    stream: process.stderr,
  });

  if (cmd === "doctor") {
    const doctorFn = _deps.runDoctor || runDoctor;
    const res = await doctorFn(opts);
    if (opts.json) {
      writeOut(JSON.stringify(res, null, 2));
    } else {
      writeOut(formatDoctorReport(res, { color }));
    }
    return { exitCode: res.ok ? 0 : 1, result: res };
  }

  if (cmd === "status") {
    const collectFn = _deps.collectStatus || collectStatus;
    const status = collectFn({
      outDir: opts.outDir,
      ...(opts.taskName ? { taskName: opts.taskName } : {}),
    });

    if (opts.html) {
      const htmlRes = writeStatusHtmlReport({
        outDir: opts.outDir,
        htmlPath: opts.htmlPath,
        state: status._rawState,
        bench: status._rawBench,
        valveMeta: status.valve,
        scheduler: status.scheduler,
        throneProcess: status.throneProcess,
      });
      const cleanPayload = {
        htmlPath: htmlRes.htmlPath,
        bytes: htmlRes.bytes,
        status: status.status,
        generatedAtUtc: status.generatedAtUtc,
      };
      if (opts.json) {
        writeOut(JSON.stringify(cleanPayload, null, 2));
      } else {
        writeOut(`HTML status report written: ${htmlRes.htmlPath} (${htmlRes.bytes} B)`);
      }
      return { exitCode: 0, result: cleanPayload };
    }

    const { _rawState, _rawBench, ...publicStatus } = status;
    if (opts.json) {
      writeOut(JSON.stringify(publicStatus, null, 2));
    } else {
      writeOut(formatStatusReport(status, { color, maxWidth }));
    }
    return { exitCode: 0, result: publicStatus };
  }

  if (cmd === "valve") {
    infoLog("==> Updating Valve SDR CIDRs (Deadlock, CS2, Dota 2)...");
    const valveFn = _deps.updateValveSdrRules || updateValveSdrRules;
    const { meta } = await valveFn({
      outDir: opts.outDir,
      singBoxExe: opts.singBoxExe,
    });
    if (opts.json) {
      writeOut(JSON.stringify(meta, null, 2));
    } else {
      writeOut(
        `Valve SDR: ${meta.uniqueRelayIps} relays -> ${meta.totalCidrs} CIDRs (srs=${meta.compiledSrs ? "compiled" : "skipped — sing-box not found"})`,
      );
    }
    return { exitCode: 0, result: meta };
  }

  if (cmd === "bench") {
    const mode = opts.hourly ? "hourly" : "full";
    infoLog(`==> Running isolated end-to-end node benchmark (mode=${mode})...`);
    const benchFn = _deps.runBenchmark || runBenchmark;
    const report = await benchFn({
      ...opts,
      mode,
      onProgress: (msg) => progress.log(msg),
      onStageProgress: (ev) => progress.stage(ev),
    });
    progress.finish();
    if (opts.json) {
      writeOut(JSON.stringify(report, null, 2));
    } else {
      if (report.discordFallback) {
        writeOut("");
        writeOut(paint("yellow", `WARN: ${report.discordFallbackReason || "Discord UDP pool unavailable; general pool used as fallback."}`, color));
      }
      writeOut("");
      writeOut(
        renderBenchTable(
          report.discordFallback ? "TOP DISCORD (FALLBACK: GENERAL POOL)" : "TOP DISCORD (LOWEST UDP JITTER)",
          report.topDiscordNodes,
          { color, maxWidth },
        ),
      );
      writeOut("");
      writeOut(renderBenchTable("TOP GENERAL (ALL)", report.topGeneralAllNodes, { color, maxWidth }));
      writeOut("");
      writeOut(
        `Completed in ${report.durationSec}s | tested=${report.testedCount} alive=${report.aliveCount} dead=${report.deadCount}`,
      );
    }
    return { exitCode: 0, result: report };
  }

  if (cmd === "build") {
    infoLog("==> Generating & validating sing-box 1.14+ configs and Throne bundle...");
    const buildFn = _deps.generateAllConfigs || generateAllConfigs;
    const res = buildFn(opts);
    if (opts.json) {
      writeOut(JSON.stringify(res, null, 2));
    } else {
      writeOut(
        `Built configs: gaming=${res.checks.gaming || "—"}, work=${res.checks.work || "—"} | top=${res.nodeCount}, alive=${res.aliveTotal}, vless=${res.vlessCount}, valveCidrs=${res.valveCidrCount}`,
      );
      for (const w of res.warnings || []) {
        writeOut(paint("yellow", `WARN: ${w}`, color));
      }
    }
    return { exitCode: 0, result: res };
  }

  if (cmd === "throne") {
    infoLog("==> Installing profiles, native AutoSelector & Valve L3 route into Throne 1.4.5 DB...");
    const installFn = _deps.installThroneProfiles || (await import("./throne-db.mjs")).installThroneProfiles;
    const res = installFn({
      ...opts,
      verifyDump: !opts.noVerify,
    });
    if (opts.json) {
      writeOut(JSON.stringify(res, null, 2));
    } else {
      writeOut(
        `Throne DB: ${res.dbStatus || "DB COMMITTED"} | integrity=${res.integrityCheck} | verify=${res.verification?.status || "—"} | nodes=${res.topNodeCount} (updated=${res.updatedInPlaceCount}, added=${res.insertedCount}, removed=${res.removedDeadCount})`,
      );
      if (res.throneRunning) {
        writeOut(
          paint(
            "yellow",
            "Note: Throne is running. Active tunnel was preserved; newly added or revived nodes appear in the GUI after you reopen Throne.",
            color,
          ),
        );
      }
    }
    return { exitCode: 0, result: res };
  }

  if (cmd === "hourly") {
    const mode = opts.full ? "full" : "hourly";
    infoLog(`==> Running hourly node check & live-safe update (mode=${mode})...`);
    const hourlyFn = _deps.runHourlyCheck || runHourlyCheck;
    const res = await hourlyFn({
      ...opts,
      mode,
      allNodes: true,
      refreshValve: !opts.noValve,
      updateDb: !opts.noDb,
      verifyDump: !opts.noVerify,
      onProgress: (msg) => progress.log(msg),
      onStageProgress: (ev) => progress.stage(ev),
    });
    progress.finish();
    if (opts.json) {
      writeOut(JSON.stringify(res, null, 2));
      return { exitCode: 0, result: res };
    }
    if (res.skipped) {
      writeOut(res.reason);
      return { exitCode: 0, result: res };
    }
    const statusBanner =
      res.status === "no-network"
        ? paint("red", "NO-NETWORK", color)
        : res.status === "degraded"
          ? paint("yellow", "DEGRADED", color)
          : paint("green", "OK", color);
    writeOut(
      `\n[${statusBanner}] Done in ${res.durationSec}s | tested=${res.testedCount} alive=${res.aliveCount} dead=${res.deadCount} | +revived=${res.revivedCount} -fallen=${res.fallenCount}${!res.hasPreviousState ? " (baseline created)" : ""}`,
    );
    if (res.revived?.length > 0) {
      const sample = res.revived.slice(0, 10).map((n) => `#${n.id} ${sanitizeTerminalText(n.name)}`).join(", ");
      writeOut(`  +Revived: ${sample}${res.revived.length > 10 ? ` (+${res.revived.length - 10} more)` : ""}`);
    }
    if (res.fallen?.length > 0) {
      const sample = res.fallen.slice(0, 10).map((n) => `#${n.id} ${sanitizeTerminalText(n.name)}`).join(", ");
      writeOut(`  -Fallen:  ${sample}${res.fallen.length > 10 ? ` (+${res.fallen.length - 10} more)` : ""}`);
    }
    if (res.throneResult) {
      const activeDesc = res.throneResult.activeProfileNamePreserved
        ? `#${res.throneResult.activeProfileIdPreserved} (${sanitizeTerminalText(res.throneResult.activeProfileNamePreserved)})`
        : `#${res.throneResult.activeProfileIdPreserved}`;
      writeOut(
        `Throne DB: integrity=${res.throneResult.integrityCheck}, throneRunning=${res.throneResult.throneRunning}, nodes=${res.throneResult.topNodeCount}, activeProfilePreserved=${activeDesc}`,
      );
      if (res.throneResult.throneRunning) {
        writeOut(
          paint("yellow", "Note: Throne is running — reopen Throne to see newly added or revived nodes in the GUI.", color),
        );
      }
    } else if (res.dbSkipReason) {
      writeOut(`Throne DB: skipped (${res.dbSkipReason})`);
    }
    for (const w of res.warnings || []) {
      writeOut(paint("yellow", `WARN: ${w}`, color));
    }
    writeOut(`Log: ${res.logPath} (${res.logMeta.entries} entries, ${res.logMeta.bytes} B)`);
    return { exitCode: 0, result: res };
  }

  if (cmd === "schedule:install") {
    const extraArgs = buildSchedulerForwardArgs(opts, { includeEnv: true });
    const installTaskFn = _deps.installScheduledTask || installScheduledTask;
    const res = installTaskFn({
      ...(opts.taskName ? { taskName: opts.taskName } : {}),
      ...(opts.intervalIso ? { intervalIso: opts.intervalIso } : {}),
      extraArgs,
    });
    if (opts.json) {
      writeOut(JSON.stringify(res, null, 2));
    } else {
      writeOut(`Scheduled task installed: ${res.taskName}`);
      writeOut(`  Interval:   ${res.interval}`);
      writeOut(`  First run:  ${res.firstRunLocal || "—"}`);
      writeOut(`  Test now:   ${res.testRunHint || `schtasks /Run /TN ${res.taskName}`}`);
    }
    return { exitCode: 0, result: res };
  }

  if (cmd === "schedule:status") {
    const getTaskFn = _deps.getScheduledTaskStatus || getScheduledTaskStatus;
    const taskRes = getTaskFn({
      ...(opts.taskName ? { taskName: opts.taskName } : {}),
    });

    if (opts.raw) {
      if (!taskRes.exists) {
        writeOut(JSON.stringify(taskRes, null, 2));
        return { exitCode: 1, result: taskRes };
      }
      writeOut(taskRes.raw);
      return { exitCode: 0, result: taskRes };
    }

    const collectFn = _deps.collectStatus || collectStatus;
    const status = collectFn({
      outDir: opts.outDir,
      ...(opts.taskName ? { taskName: opts.taskName } : {}),
      _deps: { getScheduledTaskStatus: () => taskRes },
    });
    const { _rawState, _rawBench, ...publicStatus } = status;

    if (opts.json) {
      writeOut(JSON.stringify(publicStatus, null, 2));
    } else {
      writeOut(formatScheduleStatusReport(status, { color }));
    }
    return { exitCode: taskRes.exists ? 0 : 1, result: publicStatus };
  }

  if (cmd === "schedule:uninstall") {
    const uninstallFn = _deps.uninstallScheduledTask || uninstallScheduledTask;
    const res = uninstallFn({
      ...(opts.taskName ? { taskName: opts.taskName } : {}),
    });
    if (opts.json) {
      writeOut(JSON.stringify(res, null, 2));
    } else {
      writeOut(
        res.removed
          ? `Removed scheduled task: ${res.taskName}`
          : `Scheduled task "${res.taskName}" was not installed.`,
      );
    }
    return { exitCode: 0, result: res };
  }

  if (cmd === "all") {
    if (!_deps.skipPreflight) {
      const preflightFn = _deps.runPreflightForAll || runPreflightForAll;
      const pre = await preflightFn(opts);
      if (!pre.ok) {
        throw new Error(`Preflight failed before running "all":\n  - ${pre.blockers.join("\n  - ")}`);
      }
    }

    let valveMeta = null;
    if (opts.noValve) {
      infoLog("==> [1/4] Valve SDR SKIPPED (--no-valve)");
    } else {
      infoLog("==> [1/4] Updating Valve SDR CIDRs...");
      const valveFn = _deps.updateValveSdrRules || updateValveSdrRules;
      const vRes = await valveFn({
        outDir: opts.outDir,
        singBoxExe: opts.singBoxExe,
      });
      valveMeta = vRes.meta;
      infoLog(`Valve SDR: ${valveMeta.uniqueRelayIps} relays -> ${valveMeta.totalCidrs} CIDRs (srs=${valveMeta.compiledSrs})`);
    }

    infoLog("\n==> [2/4] Running isolated end-to-end benchmark...");
    const benchFn = _deps.runBenchmark || runBenchmark;
    const report = await benchFn({
      ...opts,
      onProgress: (msg) => progress.log(msg),
      onStageProgress: (ev) => progress.stage(ev),
    });
    progress.finish();
    infoLog(`Tested ${report.candidatesTested} nodes; ${report.aliveCount} alive, ${report.deadCount} dead.`);

    infoLog("\n==> [3/4] Generating & validating configs...");
    const buildFn = _deps.generateAllConfigs || generateAllConfigs;
    const buildRes = buildFn(opts);

    let throneRes = null;
    let dbSkipped = false;
    if (opts.noDb) {
      dbSkipped = true;
      infoLog("\n==> [4/4] DB SKIPPED (--no-db)");
    } else {
      infoLog("\n==> [4/4] Installing profiles into Throne 1.4.5 DB...");
      const installFn = _deps.installThroneProfiles || (await import("./throne-db.mjs")).installThroneProfiles;
      throneRes = installFn({
        ...opts,
        verifyDump: !opts.noVerify,
      });
    }

    const payload = {
      valve: valveMeta,
      bench: {
        benchmarkedAtUtc: report.benchmarkedAtUtc,
        testedCount: report.testedCount ?? report.candidatesTested,
        aliveCount: report.aliveCount,
        deadCount: report.deadCount,
        discordFallback: Boolean(report.discordFallback),
      },
      build: buildRes,
      throne: throneRes,
      dbSkipped,
      ...(dbSkipped ? { dbSkipReason: "--no-db" } : {}),
    };

    if (opts.json) {
      writeOut(JSON.stringify(payload, null, 2));
    } else {
      writeOut(
        `\nDone: ${payload.bench.aliveCount}/${payload.bench.testedCount} alive | gaming=${buildRes.checks.gaming || "—"}, work=${buildRes.checks.work || "—"} | ${dbSkipped ? "DB SKIPPED (--no-db)" : `Throne DB=${throneRes?.integrityCheck || "ok"} (nodes=${throneRes?.topNodeCount ?? 0})`}`,
      );
    }
    return { exitCode: 0, result: payload };
  }

  if (cmd === "check-leaks") {
    const checkFn = _deps.checkFilesForLeaks || checkFilesForLeaks;
    const res = checkFn({ rootDir: REPO_ROOT });
    writeOut(JSON.stringify(res, null, 2));
    return { exitCode: res.findings.length > 0 ? 1 : 0, result: res };
  }

  writeErr(`Unknown command: ${cmd}\n`);
  writeOut(HELP_TEXT);
  return { exitCode: 1 };
}

function logEarlyHourlyError(argv, err) {
  try {
    const { rawCmd, rawOutDir } = extractRawHints(argv);
    if (rawCmd !== "hourly" || err?._hourlyLogged) return;
    const outDir = resolveOutDir(rawOutDir);
    const logPath = path.join(outDir, HOURLY_LOG_FILE);
    const line = formatHourlyLogLine({
      checkedAtUtc: new Date().toISOString(),
      error: err?.message || String(err),
    });
    appendBoundedLog(logPath, line);
  } catch {}
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const argv = process.argv.slice(2);
  runCli(argv)
    .then((res) => {
      if (res && res.exitCode && res.exitCode !== 0) {
        process.exit(res.exitCode);
      }
    })
    .catch((err) => {
      logEarlyHourlyError(argv, err);
      console.error("ERROR:", err?.message || err);
      process.exit(1);
    });
}
