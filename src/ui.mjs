import { styleText } from "node:util";

const ANSI_ESCAPE_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;
const CONTROL_CHAR_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;
const SPARK_UNICODE = ["▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];
const SPARK_ASCII = [".", ":", "-", "=", "+", "*", "#", "@"];

export function sanitizeTerminalText(val = "") {
  return String(val ?? "")
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/[\r\n]+/g, " ")
    .replace(CONTROL_CHAR_RE, "")
    .trim();
}

export function isColorEnabled({ noColor = false, stream = process.stdout } = {}) {
  if (noColor) return false;
  if (process.env.NO_COLOR !== undefined && process.env.NO_COLOR !== "") return false;
  if (process.env.FORCE_COLOR === "0") return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== "0") return true;
  return Boolean(stream && stream.isTTY);
}

export function paint(style, text, enabled = false) {
  const str = String(text ?? "");
  if (!enabled) return str;
  try {
    return styleText(style, str);
  } catch {
    return str;
  }
}

export function truncateText(str, maxLen) {
  const s = sanitizeTerminalText(str);
  if (!maxLen || s.length <= maxLen) return s;
  if (maxLen <= 1) return s.slice(0, maxLen);
  return `${s.slice(0, maxLen - 1)}…`;
}

export function formatDuration(seconds) {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) return "—";
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 1 : 0)}s`;
  const total = Math.round(seconds);
  const mins = Math.floor(total / 60);
  const secs = total % 60;
  if (mins < 60) return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

export function formatAge(isoString, nowMs = Date.now()) {
  if (!isoString) return "—";
  const parsed = Date.parse(isoString);
  if (Number.isNaN(parsed)) return "—";
  const diffSec = Math.max(0, Math.round((nowMs - parsed) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 48) return `${hrs}h ${mins % 60}m ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ${hrs % 24}h ago`;
}

export function formatTimeHm(isoString) {
  if (!isoString) return "—";
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return "—";
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

export function renderSparkline(values = [], { ascii = false } = {}) {
  const nums = (values || []).map((v) => Number(v)).filter((v) => Number.isFinite(v));
  if (nums.length === 0) return "—";
  const chars = ascii ? SPARK_ASCII : SPARK_UNICODE;
  const min = Math.min(...nums);
  const max = Math.max(...nums);
  if (max === min) {
    const midIdx = max === 0 ? 0 : Math.floor(chars.length / 2);
    return chars[midIdx].repeat(nums.length);
  }
  return nums
    .map((v) => {
      const ratio = (v - min) / (max - min);
      const idx = Math.min(chars.length - 1, Math.max(0, Math.round(ratio * (chars.length - 1))));
      return chars[idx];
    })
    .join("");
}

export function renderTable(columns, rows, { maxWidth = 100, indent = "  ", color = false } = {}) {
  const targetWidth = Math.max(40, Number(maxWidth) || 100);
  let activeCols = [...columns];

  const computeWidths = (cols) => {
    const widths = cols.map((col) => {
      let w = String(col.label || "").length;
      for (const row of rows) {
        const raw = row[col.key];
        const cell = raw === null || raw === undefined || raw === "" ? "—" : sanitizeTerminalText(raw);
        if (cell.length > w) w = cell.length;
      }
      if (col.maxWidth && w > col.maxWidth) w = col.maxWidth;
      if (col.minWidth && w < col.minWidth) w = col.minWidth;
      return w;
    });
    const total = indent.length + widths.reduce((a, b) => a + b, 0) + Math.max(0, cols.length - 1) * 2;
    return { widths, total };
  };

  let layout = computeWidths(activeCols);
  for (const dropPrio of [3, 2]) {
    while (layout.total > targetWidth && activeCols.some((c) => (c.priority ?? 1) >= dropPrio)) {
      const idx = activeCols.findLastIndex((c) => (c.priority ?? 1) >= dropPrio);
      if (idx === -1) break;
      activeCols.splice(idx, 1);
      layout = computeWidths(activeCols);
    }
  }

  // If still wider than targetWidth, shrink the widest left-aligned text column
  if (layout.total > targetWidth) {
    const overflow = layout.total - targetWidth;
    const shrinkIdx = activeCols.findIndex((c) => c.shrinkable);
    if (shrinkIdx !== -1) {
      const minW = activeCols[shrinkIdx].minWidth || 10;
      layout.widths[shrinkIdx] = Math.max(minW, layout.widths[shrinkIdx] - overflow);
    }
  }

  const formatCell = (val, width, align) => {
    const text = val === null || val === undefined || val === "" ? "—" : truncateText(val, width);
    return align === "right" ? text.padStart(width, " ") : text.padEnd(width, " ");
  };

  const headerLine =
    indent +
    activeCols.map((c, i) => formatCell(c.label, layout.widths[i], c.align)).join("  ");
  const ruleLine =
    indent +
    activeCols.map((c, i) => "-".repeat(layout.widths[i])).join("  ");

  const lines = [paint("bold", headerLine, color), paint("dim", ruleLine, color)];
  for (const row of rows) {
    const line =
      indent +
      activeCols.map((c, i) => formatCell(row[c.key], layout.widths[i], c.align)).join("  ");
    lines.push(line);
  }
  return lines.join("\n");
}

export function createProgressReporter({
  isTTY = Boolean(process.stderr?.isTTY),
  verbose = false,
  quiet = false,
  stream = process.stderr,
} = {}) {
  let activeLine = false;
  const lastNonTtyStage = new Set();

  const clearLine = () => {
    if (activeLine && isTTY) {
      stream.write("\r\x1b[2K");
      activeLine = false;
    }
  };

  return {
    log(msg) {
      if (quiet) return;
      clearLine();
      stream.write(`${sanitizeTerminalText(msg)}\n`);
    },
    stage(event) {
      if (quiet) return;
      if (verbose) {
        clearLine();
        stream.write(`${sanitizeTerminalText(event.line)}\n`);
        return;
      }

      if (isTTY) {
        let statusText = "";
        if (event.stage === "probe") {
          statusText = `  HTTPS probe   ${event.done}/${event.total}  (${event.reachable ?? 0} reachable)`;
        } else if (event.stage === "udp") {
          statusText = `  UDP STUN      ${event.done}/${event.total}  (${event.eligible ?? 0} Discord-eligible)`;
        } else if (event.stage === "speed") {
          const etaPart = event.etaSec > 0 ? `  ~${formatDuration(event.etaSec)} left` : "";
          statusText = `  Download      ${event.done}/${event.total}${etaPart}`;
        } else {
          statusText = sanitizeTerminalText(event.line);
        }
        stream.write(`\r\x1b[2K${statusText}`);
        activeLine = true;
        if (event.done >= event.total) {
          stream.write("\n");
          activeLine = false;
        }
        return;
      }

      // Non-TTY: emit at most one completion summary line per stage (<= 15 lines total even on 200 nodes)
      if (event.done >= event.total && !lastNonTtyStage.has(event.stage)) {
        lastNonTtyStage.add(event.stage);
        if (event.stage === "probe") {
          stream.write(`[probe] ${event.done}/${event.total} done (${event.reachable ?? 0} reachable)\n`);
        } else if (event.stage === "udp") {
          stream.write(`[udp] ${event.done}/${event.total} done (${event.eligible ?? 0} Discord-eligible)\n`);
        } else if (event.stage === "speed") {
          stream.write(`[speed] ${event.done}/${event.total} done\n`);
        }
      }
    },
    finish() {
      clearLine();
    },
  };
}
