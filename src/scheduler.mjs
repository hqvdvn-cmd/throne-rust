import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { REPO_ROOT } from "./paths.mjs";

export const DEFAULT_TASK_NAME = "ThroneSdrToolkitHourlyCheck";
export const SILENT_VBS_REL_PATH = path.join("scripts", "run-hourly-silent.vbs");

const ISO_INTERVAL_RE = /^PT(?=\d)(?:\d+H)?(?:\d+M)?(?:\d+S)?$/i;

function escapeXml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function validateTaskName(taskName) {
  if (typeof taskName !== "string" || !taskName.trim()) {
    throw new Error("Task name must be a non-empty string.");
  }
  if (/[\r\n"<>|]/.test(taskName)) {
    throw new Error(`Invalid task name "${taskName}": contains disallowed characters.`);
  }
  return taskName.trim();
}

function validateIntervalIso(intervalIso) {
  if (typeof intervalIso !== "string" || !ISO_INTERVAL_RE.test(intervalIso.trim())) {
    throw new Error(
      `Invalid interval "${intervalIso}": expected ISO-8601 duration such as "PT1H" or "PT30M".`,
    );
  }
  return intervalIso.trim().toUpperCase();
}

export function quoteWindowsArg(val) {
  const s = String(val);
  if (/[\r\n]/.test(s)) {
    throw new Error("Scheduled task arguments must not contain newline characters.");
  }
  const escaped = s
    .replace(/(\\*)"/g, '$1$1\\"')
    .replace(/(\\+)$/, "$1$1");
  return `"${escaped}"`;
}

export function getCurrentWindowsUser() {
  if (process.platform === "win32") {
    try {
      const out = execFileSync("whoami", [], {
        encoding: "utf8",
        windowsHide: true,
        stdio: ["ignore", "pipe", "ignore"],
      }).trim();
      if (out) return out;
    } catch {}
  }
  const domain = process.env.USERDOMAIN;
  const user = process.env.USERNAME || os.userInfo().username;
  return domain ? `${domain}\\${user}` : user;
}

function formatLocalIsoStartBoundary(date = new Date(Date.now() + 5 * 60 * 1000)) {
  const pad = (n) => String(n).padStart(2, "0");
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}:00`
  );
}

export function buildSchedulerForwardArgs(opts = {}, { includeEnv = false } = {}) {
  const args = [];
  const input = opts.input || (includeEnv ? process.env.THRONE_SDR_INPUT : undefined);
  const nekoBoxDir = opts.nekoBoxDir || (includeEnv ? process.env.THRONE_SDR_NEKOBOX_DIR : undefined);
  const configPath = opts.configPath || (includeEnv ? process.env.THRONE_SDR_CONFIG : undefined);
  const singBoxExe = opts.singBoxExe || (includeEnv ? process.env.THRONE_SDR_SINGBOX : undefined);
  const throneDir = opts.throneDir || (includeEnv ? process.env.THRONE_SDR_THRONE_DIR : undefined);
  const outDir = opts.outDir || (includeEnv ? process.env.THRONE_SDR_OUT : undefined);
  const interfaceName = opts.interfaceName || (includeEnv ? process.env.THRONE_SDR_INTERFACE : undefined);

  if (input) args.push("--input", path.resolve(input));
  if (nekoBoxDir) args.push("--nekobox-dir", path.resolve(nekoBoxDir));
  if (opts.groupName) args.push("--group", opts.groupName);
  if (configPath) args.push("--config", path.resolve(configPath));
  if (singBoxExe) args.push("--sing-box", path.resolve(singBoxExe));
  if (throneDir) args.push("--throne-dir", path.resolve(throneDir));
  if (outDir) args.push("--out", path.resolve(outDir));
  if (interfaceName) args.push("--interface", interfaceName);
  if (opts.directDns) args.push("--direct-dns", opts.directDns);
  for (const pat of opts.includeRegex || []) args.push("--include", pat);
  for (const pat of opts.excludeRegex || []) args.push("--exclude", pat);
  if (opts.topLimit !== undefined) args.push("--top", String(opts.topLimit));
  if (opts.concurrency !== undefined) args.push("--concurrency", String(opts.concurrency));
  if (opts.full) args.push("--full");
  if (opts.noValve) args.push("--no-valve");
  if (opts.noDb) args.push("--no-db");
  if (opts.noVerify) args.push("--no-verify");
  return args;
}

export function buildTaskSchedulerXml({
  userId = getCurrentWindowsUser(),
  nodeExe = process.execPath,
  repoRoot = REPO_ROOT,
  vbsPath = path.join(repoRoot, SILENT_VBS_REL_PATH),
  intervalIso = "PT1H",
  startBoundary = formatLocalIsoStartBoundary(),
  extraArgs = [],
  description = "Hourly proxy node check and live-safe Throne 1.4.5 DB update (throne-sdr-toolkit)",
} = {}) {
  const validInterval = validateIntervalIso(intervalIso);
  const wscriptPath = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "wscript.exe");
  const argParts = ["//B", "//Nologo", quoteWindowsArg(vbsPath), quoteWindowsArg(nodeExe)];
  for (const extra of extraArgs || []) {
    argParts.push(quoteWindowsArg(extra));
  }
  const args = argParts.join(" ");

  return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>${escapeXml(userId)}</Author>
    <Description>${escapeXml(description)}</Description>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <Repetition>
        <Interval>${escapeXml(validInterval)}</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>${escapeXml(startBoundary)}</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>${escapeXml(userId)}</UserId>
      <Delay>PT2M</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>${escapeXml(userId)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT15M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>${escapeXml(wscriptPath)}</Command>
      <Arguments>${escapeXml(args)}</Arguments>
      <WorkingDirectory>${escapeXml(repoRoot)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
`;
}

export function parseSchtasksListOutput(raw = "") {
  const fields = {};
  for (const line of String(raw || "").split(/\r?\n/)) {
    let k = "";
    let v = "";
    const compound = line.match(/^((?:Repeat|Повтор)\s*:\s*[^:]+):\s*(.*)$/i);
    if (compound) {
      k = compound[1].trim();
      v = compound[2].trim();
    } else {
      const padded = line.match(/^(.+?):\s{2,}(.*)$/);
      if (padded) {
        k = padded[1].trim();
        v = padded[2].trim();
      } else {
        const idx = line.indexOf(":");
        if (idx === -1) continue;
        k = line.slice(0, idx).trim();
        v = line.slice(idx + 1).trim();
      }
    }
    if (k && !(k in fields)) fields[k] = v;
  }

  const pick = (...keys) => {
    for (const k of keys) {
      if (fields[k] !== undefined && fields[k] !== "") return fields[k];
      const lower = k.toLowerCase();
      for (const [fk, fv] of Object.entries(fields)) {
        if (fk.toLowerCase() === lower && fv !== "") return fv;
      }
    }
    return null;
  };

  const lastResultRaw = pick("Last Result", "Последний результат");
  let lastResultCode = null;
  if (lastResultRaw !== null) {
    const parsed = Number(String(lastResultRaw).trim());
    if (Number.isFinite(parsed)) lastResultCode = parsed;
  }

  const normalized = {
    taskName: pick("TaskName", "Имя задачи"),
    status: pick("Status", "Состояние"),
    nextRunTime: pick("Next Run Time", "Время следующего запуска"),
    lastRunTime: pick("Last Run Time", "Время последнего запуска"),
    lastResult: lastResultRaw,
    lastResultCode,
    repeatEvery: pick("Repeat: Every", "Повтор: каждые"),
    taskToRun: pick("Task To Run", "Задача для выполнения"),
    author: pick("Author", "Автор"),
  };

  return { fields, normalized };
}

export function isToolkitOwnedTask(parsedStatus) {
  if (!parsedStatus?.exists) return true;
  const taskToRun = String(parsedStatus.normalized?.taskToRun || parsedStatus.raw || "");
  return /run-hourly-silent\.vbs|throne-sdr-toolkit/i.test(taskToRun);
}

export function installScheduledTask({
  taskName = DEFAULT_TASK_NAME,
  nodeExe = process.execPath,
  repoRoot = REPO_ROOT,
  intervalIso = "PT1H",
  extraArgs = [],
  force = false,
  _exec = execFileSync,
} = {}) {
  const validName = validateTaskName(taskName);
  const validInterval = validateIntervalIso(intervalIso);
  const vbsPath = path.join(repoRoot, SILENT_VBS_REL_PATH);
  if (!fs.existsSync(vbsPath)) {
    throw new Error(`Silent launcher not found at ${vbsPath}`);
  }

  if (!force) {
    const existing = getScheduledTaskStatus({ taskName: validName, _exec });
    if (existing.exists && !isToolkitOwnedTask(existing)) {
      throw new Error(
        `Scheduled task "${validName}" already exists and is not owned by throne-sdr-toolkit. Choose a different --task-name to avoid overwriting it.`,
      );
    }
  }

  const userId = getCurrentWindowsUser();
  const startBoundary = formatLocalIsoStartBoundary();
  const xml = buildTaskSchedulerXml({
    userId,
    nodeExe,
    repoRoot,
    vbsPath,
    intervalIso: validInterval,
    startBoundary,
    extraArgs,
  });
  const tmpXml = path.join(os.tmpdir(), `throne-sdr-task-${process.pid}-${Date.now()}.xml`);
  // Windows schtasks /XML expects UTF-16LE with BOM when encoding="UTF-16"
  fs.writeFileSync(tmpXml, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(xml, "utf16le")]));
  try {
    _exec("schtasks", ["/Create", "/TN", validName, "/XML", tmpXml, "/F"], {
      stdio: "pipe",
      windowsHide: true,
    });
  } finally {
    try { fs.unlinkSync(tmpXml); } catch {}
  }

  return {
    installed: true,
    taskName: validName,
    userId,
    firstRunLocal: startBoundary,
    interval: `${validInterval} (+ logon delay PT2M, StartWhenAvailable=true)`,
    extraArgs,
    command: `wscript.exe //B //Nologo ${quoteWindowsArg(vbsPath)} ${quoteWindowsArg(nodeExe)}${extraArgs.length ? " " + extraArgs.map(quoteWindowsArg).join(" ") : ""}`,
    workingDirectory: repoRoot,
    testRunHint: `schtasks /Run /TN ${validName}`,
  };
}

export function getScheduledTaskStatus({ taskName = DEFAULT_TASK_NAME, _exec = execFileSync } = {}) {
  const validName = validateTaskName(taskName);
  try {
    const raw = _exec("schtasks", ["/Query", "/TN", validName, "/V", "/FO", "LIST"], {
      encoding: "utf8",
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const rawStr = String(raw || "").trim();
    const { fields, normalized } = parseSchtasksListOutput(rawStr);
    return {
      exists: true,
      state: "INSTALLED",
      taskName: validName,
      raw: rawStr,
      fields,
      normalized,
    };
  } catch (err) {
    const errText = (err?.stderr || err?.message || "Task not found").toString().trim();
    const isMissing = /cannot find|does not exist|не удается найти|не существует/i.test(errText);
    return {
      exists: false,
      state: isMissing ? "MISSING" : "QUERY_FAILED",
      taskName: validName,
      error: errText,
      fields: {},
      normalized: null,
    };
  }
}

export function uninstallScheduledTask({ taskName = DEFAULT_TASK_NAME, _exec = execFileSync } = {}) {
  const validName = validateTaskName(taskName);
  const status = getScheduledTaskStatus({ taskName: validName, _exec });
  if (!status.exists) {
    return { removed: false, existed: false, state: status.state, taskName: validName };
  }
  _exec("schtasks", ["/Delete", "/TN", validName, "/F"], {
    stdio: "pipe",
    windowsHide: true,
  });
  return { removed: true, existed: true, state: "REMOVED", taskName: validName };
}
