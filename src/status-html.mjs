import fs from "node:fs";
import path from "node:path";
import { classifyUdpQuality, stripMetricPrefix } from "./node-parser.mjs";
import { ensureDir, resolveOutDir } from "./paths.mjs";
import { formatDuration } from "./ui.mjs";

export function escapeHtml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeNumber(val) {
  const n = Number(val);
  return Number.isFinite(n) ? n : null;
}

function fmtNum(val, suffix = "") {
  const n = safeNumber(val);
  return n === null ? "&mdash;" : `${escapeHtml(String(val))}${suffix}`;
}

function fmtUtcShort(iso) {
  if (!iso) return "&mdash;";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "&mdash;";
  return escapeHtml(`${d.toISOString().replace("T", " ").slice(0, 16)} UTC`);
}

function fmtShortDate(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString().slice(5, 16).replace("T", " ");
}

function redactPublicText(raw) {
  return String(raw ?? "")
    .replace(/(?:vless|hysteria2|hy2|vmess|trojan|ss|ssr):\/\/[^\s]+/gi, "[node hidden]")
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "[address hidden]")
    .replace(/\b[0-9a-f]{8}-[0-9a-f-]{27,}\b/gi, "[id hidden]");
}

function publicNodeName(rawName) {
  let name = stripMetricPrefix(redactPublicText(rawName || "unnamed"));
  // Node labels are user-controlled. Keep the report useful while preventing an accidental
  // address, credential, or share-link copy from crossing the public HTML boundary.
  return name || "unnamed";
}

function renderGradeBadge(grade) {
  const g = String(grade || "noUDP");
  const cls = g === "A" ? "grade-a" : g === "B" ? "grade-b" : g === "C" ? "grade-c" : "grade-noudp";
  return `<span class="grade ${cls}">${escapeHtml(g)}</span>`;
}

function renderStateBadge(node) {
  if (node.offlinePreserved || !node.alive) return `<span class="state state-offline">OFFLINE</span>`;
  return `<span class="state state-alive">ALIVE</span>`;
}

function renderStatusLabel(status) {
  const normalized = String(status || "empty").toLowerCase();
  return normalized === "ok"
    ? "Healthy"
    : normalized === "degraded"
      ? "Degraded"
      : normalized === "no-network"
        ? "No-Network"
        : "No data";
}

function buildTrendSvg(history = []) {
  const points = (history || []).slice(-48);
  if (points.length === 0) {
    return `<div class="empty-box">No run history yet. Run <code>npm run hourly</code> to populate the trend.</div>`;
  }

  const width = 760;
  const height = 210;
  const pad = { top: 20, right: 20, bottom: 42, left: 44 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;
  const maxTested = Math.max(1, ...points.map((p) => Math.max(safeNumber(p.testedCount) || 0, safeNumber(p.aliveCount) || 0)));
  const yMax = Math.max(1, Math.ceil(maxTested / 5) * 5);
  const xAt = (i) => (points.length === 1 ? pad.left + plotW / 2 : pad.left + (i / (points.length - 1)) * plotW);
  const yAt = (value) => pad.top + plotH - (Math.max(0, safeNumber(value) || 0) / yMax) * plotH;
  const aliveCoords = points.map((p, i) => [xAt(i), yAt(p.aliveCount)]);
  const testedCoords = points.map((p, i) => [xAt(i), yAt(p.testedCount)]);
  const pathFor = (coords) => coords.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const alivePath = pathFor(aliveCoords);
  const testedPath = pathFor(testedCoords);
  const areaPath = aliveCoords.length > 1
    ? `${alivePath} L${aliveCoords.at(-1)[0].toFixed(1)},${(pad.top + plotH).toFixed(1)} L${aliveCoords[0][0].toFixed(1)},${(pad.top + plotH).toFixed(1)} Z`
    : "";
  const ticks = [0, Math.round(yMax / 2), yMax];
  const grid = ticks.map((tick) => {
    const y = yAt(tick).toFixed(1);
    return `<line x1="${pad.left}" y1="${y}" x2="${width - pad.right}" y2="${y}" class="grid-line" /><text x="${pad.left - 10}" y="${Number(y) + 4}" text-anchor="end" class="axis-label">${tick}</text>`;
  }).join("");
  const dots = points.map((point, i) => {
    const [x, y] = aliveCoords[i];
    const status = String(point.status || "ok");
    const cls = status === "no-network" ? "dot-danger" : status === "degraded" ? "dot-warn" : "dot-alive";
    const label = `${point.checkedAtUtc ? String(point.checkedAtUtc).slice(0, 16) : ""} - ${point.aliveCount ?? 0}/${point.testedCount ?? 0} alive (${status})`;
    return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${points.length > 24 ? 2.8 : 4}" class="${cls}"><title>${escapeHtml(label)}</title></circle>`;
  }).join("");
  const first = escapeHtml(fmtShortDate(points[0]?.checkedAtUtc));
  const last = escapeHtml(fmtShortDate(points.at(-1)?.checkedAtUtc));

  return `<svg viewBox="0 0 ${width} ${height}" class="trend-svg" role="img" aria-label="Alive nodes over the last ${points.length} checks">
    ${grid}
    ${testedCoords.length > 1 ? `<path d="${testedPath}" class="tested-line" />` : ""}
    ${areaPath ? `<path d="${areaPath}" class="alive-area" />` : ""}
    ${aliveCoords.length > 1 ? `<path d="${alivePath}" class="alive-line" />` : ""}
    ${dots}
    <text x="${pad.left}" y="${height - 12}" text-anchor="start" class="axis-label">${first}</text>
    <text x="${width - pad.right}" y="${height - 12}" text-anchor="end" class="axis-label">${last}</text>
  </svg>`;
}

function normalizeNodeRow(raw = {}) {
  const udp = raw.udp || {
    ok: raw.udpOk,
    sent: raw.udpSent,
    lossPct: raw.udpLossPct,
    jitterMs: raw.udpJitterMs,
  };
  const quality = classifyUdpQuality({ udp });
  return {
    id: Number.isFinite(Number(raw.id)) ? Number(raw.id) : null,
    name: publicNodeName(raw.name),
    type: raw.type === "hysteria2" ? "HY2" : raw.type === "vless" ? "VLESS" : String(raw.type || "—"),
    alive: Boolean(raw.alive),
    offlinePreserved: /^\[OFFLINE\]/i.test(String(raw.name || "")),
    dlMbps: safeNumber(raw.dlMbps),
    httpsAvgMs: safeNumber(raw.httpsAvgMs),
    udpLossPct: safeNumber(udp.lossPct),
    udpJitterMs: quality.jitterMs,
    udpGrade: raw.udpGrade || quality.grade,
    exitCountry: String(raw.exitCountry || "").replace(/[^A-Za-z]/g, "").slice(0, 4).toUpperCase(),
    generalScore: safeNumber(raw.generalScore),
  };
}

function statusClass(status) {
  const normalized = String(status || "empty").toLowerCase();
  return normalized === "ok" ? "healthy" : normalized === "degraded" ? "degraded" : normalized === "no-network" ? "no-network" : "empty";
}

export function renderStatusHtml({
  state = null,
  bench = null,
  valveMeta = null,
  scheduler = null,
  throneProcess = null,
  generatedAtUtc = new Date().toISOString(),
} = {}) {
  const history = Array.isArray(state?.history) ? state.history : [];
  const lastSummary = state?.lastSummary || null;
  const overallStatus = state?.lastStatus || lastSummary?.status || (bench ? "ok" : "empty");
  const benchNodes = Array.isArray(bench?.allResults) ? bench.allResults.map(normalizeNodeRow) : [];
  const stateNodes = state?.nodes ? Object.values(state.nodes).map(normalizeNodeRow) : [];
  const displayNodes = (benchNodes.length > 0 ? benchNodes : stateNodes).sort((a, b) => {
    if (a.alive !== b.alive) return a.alive ? -1 : 1;
    return (b.generalScore ?? b.dlMbps ?? -1) - (a.generalScore ?? a.dlMbps ?? -1);
  });
  const aliveCount = safeNumber(lastSummary?.aliveCount ?? bench?.aliveCount) ?? displayNodes.filter((n) => n.alive).length;
  const testedCount = safeNumber(lastSummary?.testedCount ?? bench?.testedCount) ?? displayNodes.length;
  const deadCount = Math.max(0, testedCount - aliveCount);
  const alivePct = testedCount > 0 ? Math.max(0, Math.min(100, Math.round((aliveCount / testedCount) * 100))) : 0;
  const durationSec = lastSummary?.durationSec ?? bench?.durationSec ?? null;
  const mode = lastSummary?.mode || bench?.mode || "hourly";
  const lastCheckedUtc = state?.lastAttemptAtUtc || state?.updatedAtUtc || bench?.benchmarkedAtUtc || null;
  const revivedCount = safeNumber(lastSummary?.revivedCount) ?? 0;
  const fallenCount = safeNumber(lastSummary?.fallenCount) ?? 0;
  const bestNode = displayNodes.find((n) => n.alive) || null;
  const nextRun = scheduler?.normalized?.nextRunTime || "Not scheduled";
  const activeProfile = throneProcess?.activeProfileName || throneProcess?.activeProfileNamePreserved || (throneProcess?.running ? "Throne is running" : "Managed profile ready");
  const statusLabel = renderStatusLabel(overallStatus);
  const healthDetail = overallStatus === "no-network"
    ? "Direct bypass failed. Existing configs and alive-node history were preserved."
    : overallStatus === "degraded"
      ? "Direct internet is reachable, but no proxy node passed the last check. Existing configs were preserved."
      : overallStatus === "ok"
        ? `${aliveCount} of ${testedCount} nodes are ready for traffic.`
        : "Run an hourly check to create the first report.";

  const warnings = [];
  if (bench?.discordFallback) warnings.push(redactPublicText(bench.discordFallbackReason || "Discord UDP pool unavailable. General pool used as fallback."));
  if (throneProcess?.guiStale) warnings.push("Throne GUI is stale. Restart Throne to see newly added or revived nodes.");
  if (scheduler?.state === "INSTALLED") {
    const code = scheduler.normalized?.lastResultCode;
    if (code !== null && code !== undefined && code !== 0 && code !== 267009 && code !== 267011) warnings.push(`Scheduled task last run exited with code ${code}.`);
  }

  const nodeRowsHtml = displayNodes.length > 0
    ? displayNodes.map((node, index) => `<tr class="${node.alive ? "" : "row-offline"}">
        <td class="rank">${index + 1}</td>
        <td><div class="node-name">${escapeHtml(node.name)}</div><div class="node-type">${escapeHtml(node.type)}${node.exitCountry ? ` · ${escapeHtml(node.exitCountry)}` : ""}</div></td>
        <td>${renderGradeBadge(node.udpGrade)}</td>
        <td class="numeric">${fmtNum(node.dlMbps, " Mbps")}</td>
        <td class="numeric">${node.httpsAvgMs === null ? "&mdash;" : `${escapeHtml(String(Math.round(node.httpsAvgMs)))} ms`}</td>
        <td class="numeric">${node.udpLossPct === null ? "&mdash;" : `${escapeHtml(String(node.udpLossPct))}%`}</td>
        <td>${renderStateBadge(node)}</td>
      </tr>`).join("")
    : `<tr><td colspan="7" class="empty-row">No benchmarked nodes recorded yet.</td></tr>`;

  const diffItems = [
    ...(Array.isArray(lastSummary?.revivedSample) ? lastSummary.revivedSample.slice(0, 4).map((value) => `<li class="diff-up"><span>+</span>${escapeHtml(redactPublicText(value))}</li>`) : []),
    ...(Array.isArray(lastSummary?.fallenSample) ? lastSummary.fallenSample.slice(0, 4).map((value) => `<li class="diff-down"><span>−</span>${escapeHtml(redactPublicText(value))}</li>`) : []),
  ];
  const transitions = diffItems.length > 0
    ? `<ul class="diff-list">${diffItems.join("")}</ul>`
    : `<div class="empty-box">No node transitions in the last run.</div>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>throne-sdr-toolkit — Status Report</title>
<style>
  :root { --bg:#0e131a; --surface:#151c25; --surface-raised:#1b2430; --line:#2b3847; --text:#edf3f8; --muted:#91a0b0; --accent:#7dc4ff; --accent-soft:rgba(125,196,255,.13); --ok:#5bd18b; --ok-soft:rgba(91,209,139,.14); --warn:#efb75b; --warn-soft:rgba(239,183,91,.14); --danger:#ff7f86; --danger-soft:rgba(255,127,134,.14); --purple:#c3a1ff; --purple-soft:rgba(195,161,255,.14); }
  @media (prefers-color-scheme: light) { :root { --bg:#f4f7fa; --surface:#fff; --surface-raised:#f8fafc; --line:#d7e0e8; --text:#18222d; --muted:#5e6f80; --accent:#1769aa; --accent-soft:rgba(23,105,170,.10); --ok:#16794c; --ok-soft:rgba(22,121,76,.11); --warn:#9a6400; --warn-soft:rgba(154,100,0,.11); --danger:#b4232d; --danger-soft:rgba(180,35,45,.10); --purple:#7046b7; --purple-soft:rgba(112,70,183,.10); } }
  * { box-sizing:border-box; }
  body { margin:0; padding:30px 18px 48px; background:var(--bg); color:var(--text); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif; }
  .page { max-width:1100px; margin:0 auto; }
  .masthead { display:flex; align-items:flex-end; justify-content:space-between; gap:18px; padding-bottom:18px; border-bottom:1px solid var(--line); }
  h1 { margin:0; font-size:21px; letter-spacing:-.02em; font-weight:700; } .eyebrow { margin:0 0 5px; color:var(--accent); font-size:11px; font-weight:700; letter-spacing:.12em; text-transform:uppercase; } .meta { margin-top:5px; color:var(--muted); font-size:12px; } .report-meta { color:var(--muted); font-size:12px; text-align:right; white-space:nowrap; }
  .health { display:flex; align-items:flex-start; gap:14px; margin:22px 0 16px; padding:18px 20px; border:1px solid var(--line); border-left:4px solid var(--accent); border-radius:12px; background:var(--surface); } .health.healthy { border-left-color:var(--ok); } .health.degraded { border-left-color:var(--warn); } .health.no-network { border-left-color:var(--danger); } .health.empty { border-left-color:var(--muted); } .health-dot { width:11px; height:11px; margin-top:6px; border-radius:50%; background:var(--accent); box-shadow:0 0 0 5px var(--accent-soft); flex:0 0 auto; } .healthy .health-dot { background:var(--ok); box-shadow:0 0 0 5px var(--ok-soft); } .degraded .health-dot { background:var(--warn); box-shadow:0 0 0 5px var(--warn-soft); } .no-network .health-dot { background:var(--danger); box-shadow:0 0 0 5px var(--danger-soft); } .health h2 { margin:0; font-size:18px; letter-spacing:-.015em; } .health p { margin:3px 0 0; color:var(--muted); } .health-side { margin-left:auto; color:var(--muted); font-size:12px; text-align:right; white-space:nowrap; }
  .kpis { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin-bottom:16px; } .card { min-width:0; padding:17px 18px; border:1px solid var(--line); border-radius:12px; background:var(--surface); } .kpi-label { color:var(--muted); font-size:11px; font-weight:700; letter-spacing:.1em; text-transform:uppercase; } .kpi-value { margin:5px 0 2px; font-size:25px; font-weight:700; letter-spacing:-.03em; font-variant-numeric:tabular-nums; } .kpi-sub { color:var(--muted); font-size:12px; overflow-wrap:anywhere; } .meter { height:5px; margin-top:10px; overflow:hidden; border-radius:99px; background:var(--surface-raised); } .meter > span { display:block; height:100%; border-radius:inherit; background:var(--ok); }
  .content-grid { display:grid; grid-template-columns:minmax(0,1.7fr) minmax(250px,.8fr); gap:12px; margin-bottom:16px; } .card-title { display:flex; align-items:baseline; justify-content:space-between; gap:10px; margin-bottom:12px; } .card-title h2 { margin:0; font-size:15px; } .card-title span { color:var(--muted); font-size:12px; }
  .trend-svg { display:block; width:100%; height:auto; } .grid-line { stroke:var(--line); stroke-width:1; stroke-dasharray:3 4; } .axis-label { fill:var(--muted); font:11px ui-monospace,SFMono-Regular,Consolas,monospace; } .tested-line { fill:none; stroke:var(--muted); stroke-width:1.5; stroke-dasharray:5 4; opacity:.7; } .alive-line { fill:none; stroke:var(--accent); stroke-width:2.5; stroke-linecap:round; stroke-linejoin:round; } .alive-area { fill:var(--accent-soft); } .dot-alive { fill:var(--accent); } .dot-warn { fill:var(--warn); } .dot-danger { fill:var(--danger); } .legend { display:flex; gap:14px; color:var(--muted); font-size:11px; } .legend i { display:inline-block; width:16px; margin-right:4px; border-top:2px solid currentColor; vertical-align:middle; } .legend .dashed i { border-top-style:dashed; }
  .diff-list { list-style:none; display:grid; gap:8px; padding:0; margin:0; } .diff-list li { display:flex; gap:8px; padding:8px 9px; overflow-wrap:anywhere; border-radius:7px; background:var(--surface-raised); font-size:12px; } .diff-list li span { font-weight:800; } .diff-up { color:var(--ok); border-left:3px solid var(--ok); } .diff-down { color:var(--danger); border-left:3px solid var(--danger); }
  .node-card { padding:0; overflow:hidden; } .node-card .card-title { margin:0; padding:17px 18px 12px; } .table-wrap { overflow-x:auto; } table { width:100%; border-collapse:collapse; font-size:13px; } th { padding:9px 13px; border-top:1px solid var(--line); border-bottom:1px solid var(--line); color:var(--muted); font-size:10px; font-weight:700; letter-spacing:.09em; text-align:left; text-transform:uppercase; white-space:nowrap; } td { padding:11px 13px; border-bottom:1px solid var(--line); vertical-align:middle; } tbody tr:last-child td { border-bottom:0; } tbody tr:hover { background:var(--surface-raised); } .row-offline { opacity:.62; } .rank,.numeric { color:var(--muted); font-variant-numeric:tabular-nums; text-align:right; white-space:nowrap; } .rank { width:48px; } .node-name { max-width:300px; overflow-wrap:anywhere; font-weight:650; } .node-type { margin-top:2px; color:var(--muted); font-size:11px; } .grade,.state { display:inline-block; min-width:42px; padding:2px 7px; border-radius:5px; font-size:10px; font-weight:800; letter-spacing:.04em; text-align:center; } .grade-a,.state-alive { color:var(--ok); background:var(--ok-soft); } .grade-b { color:var(--accent); background:var(--accent-soft); } .grade-c { color:var(--warn); background:var(--warn-soft); } .grade-noudp { color:var(--purple); background:var(--purple-soft); } .state-offline { color:var(--danger); background:var(--danger-soft); }
  .warning-stack { display:grid; gap:8px; margin-bottom:16px; } .warning { padding:10px 13px; border:1px solid var(--warn); border-radius:8px; background:var(--warn-soft); color:var(--text); font-size:12px; } .warning strong { margin-right:8px; color:var(--warn); font-size:10px; letter-spacing:.1em; } .empty-box,.empty-row { color:var(--muted); text-align:center; } .empty-box { padding:23px 12px; border-radius:8px; background:var(--surface-raised); font-size:12px; } .empty-row { padding:24px; } footer { display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-top:18px; padding-top:14px; border-top:1px solid var(--line); color:var(--muted); font-size:11px; }
  @media (max-width:850px) { .kpis { grid-template-columns:repeat(2,minmax(0,1fr)); } .content-grid { grid-template-columns:1fr; } .report-meta { text-align:left; } .masthead { align-items:flex-start; flex-direction:column; } }
  @media (max-width:560px) { body { padding:20px 11px 32px; } .kpis { grid-template-columns:1fr 1fr; gap:8px; } .card { padding:14px; } .kpi-value { font-size:21px; } .health { padding:15px; } .health-side { display:none; } th,td { padding-left:9px; padding-right:9px; } }
</style>
</head>
<body>
<main class="page">
  <header class="masthead"><div><p class="eyebrow">Operations snapshot</p><h1>throne-sdr-toolkit</h1><p class="meta">Static node health report · ${escapeHtml(mode)} mode · ${escapeHtml(String(state?.runCount ?? history.length))} recorded checks</p></div><div class="report-meta">Generated ${fmtUtcShort(generatedAtUtc)}<br>Last check ${fmtUtcShort(lastCheckedUtc)}</div></header>
  <section class="health ${statusClass(overallStatus)}" aria-label="Overall health"><span class="health-dot" aria-hidden="true"></span><div><h2>${escapeHtml(statusLabel)}</h2><p>${escapeHtml(healthDetail)}</p>${throneProcess?.guiStale ? `<p class="meta">Throne GUI is stale. Restart it to load new or revived nodes.</p>` : ""}</div><div class="health-side">${escapeHtml(String(alivePct))}% available<br>${escapeHtml(formatDuration(durationSec))} last run</div></section>
  <section class="kpis" aria-label="Key metrics">
    <article class="card"><div class="kpi-label">Alive nodes</div><div class="kpi-value">${escapeHtml(String(aliveCount))} / ${escapeHtml(String(testedCount))}</div><div class="kpi-sub">${escapeHtml(String(deadCount))} offline · ${escapeHtml(String(alivePct))}% available</div><div class="meter"><span style="width:${alivePct}%"></span></div></article>
    <article class="card"><div class="kpi-label">Best route</div><div class="kpi-value">${bestNode ? fmtNum(bestNode.dlMbps, " Mbps") : "&mdash;"}</div><div class="kpi-sub">${bestNode ? `${escapeHtml(bestNode.name)} · ${bestNode.httpsAvgMs === null ? "no HTTPS latency" : `${escapeHtml(String(Math.round(bestNode.httpsAvgMs)))} ms HTTPS`}` : "No alive node"}</div></article>
    <article class="card"><div class="kpi-label">Last check</div><div class="kpi-value">${fmtUtcShort(lastCheckedUtc)}</div><div class="kpi-sub">Next scheduled run · ${escapeHtml(nextRun)}</div></article>
    <article class="card"><div class="kpi-label">Active profile</div><div class="kpi-value">${throneProcess?.running ? "Running" : "Ready"}</div><div class="kpi-sub">${escapeHtml(redactPublicText(activeProfile))}${valveMeta ? ` · ${escapeHtml(String(valveMeta.totalCidrs ?? 0))} Valve CIDRs` : ""}</div></article>
  </section>
  ${warnings.length > 0 ? `<div class="warning-stack">${warnings.map((warning) => `<div class="warning"><strong>NOTICE</strong>${escapeHtml(warning)}</div>`).join("")}</div>` : ""}
  <section class="content-grid"><article class="card"><div class="card-title"><h2>Availability trend</h2><div class="legend"><span><i></i>alive</span><span class="dashed"><i></i>tested</span></div></div>${buildTrendSvg(history)}</article><article class="card"><div class="card-title"><h2>Last run changes</h2><span>+${escapeHtml(String(revivedCount))} / −${escapeHtml(String(fallenCount))}</span></div>${transitions}</article></section>
  <section class="card node-card"><div class="card-title"><h2>Ranked nodes</h2><span>${escapeHtml(String(displayNodes.length))} monitored · public labels only</span></div><div class="table-wrap"><table><thead><tr><th class="rank">#</th><th>Node</th><th>UDP</th><th class="numeric">Speed</th><th class="numeric">HTTPS</th><th class="numeric">Loss</th><th>State</th></tr></thead><tbody>${nodeRowsHtml}</tbody></table></div></section>
  <footer><span>Zero-dependency static report · no scripts · no network requests</span><span>IP addresses, UUIDs, proxy URIs, and local paths are excluded</span></footer>
</main>
</body>
</html>
`;
}

export function writeStatusHtmlReport({
  outDir,
  htmlPath = null,
  state = null,
  bench = null,
  valveMeta = null,
  scheduler = null,
  throneProcess = null,
} = {}) {
  const resolvedOut = resolveOutDir(outDir);
  const targetPath = htmlPath ? path.resolve(htmlPath) : path.join(resolvedOut, "status.html");
  ensureDir(path.dirname(targetPath));
  const html = renderStatusHtml({ state, bench, valveMeta, scheduler, throneProcess, generatedAtUtc: new Date().toISOString() });
  fs.writeFileSync(targetPath, html, "utf8");
  return { htmlPath: targetPath, bytes: Buffer.byteLength(html, "utf8") };
}
