import { spawn } from "node:child_process";
import crypto from "node:crypto";
import dgram from "node:dgram";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import {
  classifyUdpQuality,
  loadCandidatesFromSource,
  sanitizeCandidate,
  toSingBoxOutbound,
} from "./node-parser.mjs";
import { detectPhysicalInterface, ensureDir, findSingBoxExe, resolveOutDir } from "./paths.mjs";
import { loadRoutingConfig } from "./routing-config.mjs";

export { classifyUdpQuality };

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function allocateFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function readExact(socket, n, timeoutMs) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    const tryRead = () => {
      while (total < n) {
        const chunk = socket.read(n - total) ?? socket.read();
        if (!chunk) break;
        chunks.push(chunk);
        total += chunk.length;
      }
      if (total >= n) {
        const full = Buffer.concat(chunks);
        const head = full.subarray(0, n);
        const rest = full.subarray(n);
        cleanup();
        if (rest.length > 0) socket.unshift(rest);
        resolve(head);
      }
    };
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error("socks5 read timeout"));
    }, timeoutMs);
    const onErr = (e) => { cleanup(); reject(e); };
    const onEnd = () => { cleanup(); reject(new Error("socks5 eof")); };
    const cleanup = () => {
      clearTimeout(timer);
      socket.off("readable", tryRead);
      socket.off("error", onErr);
      socket.off("close", onEnd);
    };
    socket.on("readable", tryRead);
    socket.on("error", onErr);
    socket.on("close", onEnd);
    tryRead();
  });
}

async function socks5Handshake(port, cmd, targetHost, targetPort, timeoutMs = 4000, auth = null) {
  const socket = await new Promise((resolve, reject) => {
    const s = net.createConnection({ host: "127.0.0.1", port }, () => resolve(s));
    const t = setTimeout(() => { s.destroy(); reject(new Error("connect timeout")); }, timeoutMs);
    s.once("connect", () => clearTimeout(t));
    s.once("error", (e) => { clearTimeout(t); reject(e); });
  });

  try {
    if (auth?.username) {
      socket.write(Buffer.from([0x05, 0x01, 0x02]));
      const greet = await readExact(socket, 2, timeoutMs);
      if (greet[0] !== 0x05 || greet[1] !== 0x02) {
        throw new Error(`socks5 userpass rejected: ${greet.toString("hex")}`);
      }
      const uBuf = Buffer.from(auth.username, "utf8");
      const pBuf = Buffer.from(auth.password || "", "utf8");
      socket.write(Buffer.concat([Buffer.from([0x01, uBuf.length]), uBuf, Buffer.from([pBuf.length]), pBuf]));
      const authRep = await readExact(socket, 2, timeoutMs);
      if (authRep[1] !== 0x00) {
        throw new Error(`socks5 auth failed: ${authRep.toString("hex")}`);
      }
    } else {
      socket.write(Buffer.from([0x05, 0x01, 0x00]));
      const greet = await readExact(socket, 2, timeoutMs);
      if (greet[0] !== 0x05 || greet[1] !== 0x00) {
        throw new Error(`socks5 auth rejected: ${greet.toString("hex")}`);
      }
    }

    let addrBuf;
    if (net.isIPv4(targetHost)) {
      addrBuf = Buffer.from([0x01, ...targetHost.split(".").map(Number)]);
    } else {
      const hostBytes = Buffer.from(targetHost, "utf8");
      addrBuf = Buffer.concat([Buffer.from([0x03, hostBytes.length]), hostBytes]);
    }
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    socket.write(Buffer.concat([Buffer.from([0x05, cmd, 0x00]), addrBuf, portBuf]));

    const hdr = await readExact(socket, 4, timeoutMs);
    if (hdr[0] !== 0x05 || hdr[1] !== 0x00) {
      throw new Error(`socks5 reply error code ${hdr[1]}`);
    }
    let bindHost;
    if (hdr[3] === 0x01) {
      const ip = await readExact(socket, 4, timeoutMs);
      bindHost = [...ip].join(".");
    } else if (hdr[3] === 0x03) {
      const len = (await readExact(socket, 1, timeoutMs))[0];
      bindHost = (await readExact(socket, len, timeoutMs)).toString("utf8");
    } else if (hdr[3] === 0x04) {
      await readExact(socket, 16, timeoutMs);
      bindHost = "::1";
    }
    const bindPort = (await readExact(socket, 2, timeoutMs)).readUInt16BE(0);
    return { socket, bindHost: bindHost === "0.0.0.0" ? "127.0.0.1" : bindHost, bindPort };
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

async function httpsGetOverSocks(
  socksPort,
  host,
  reqPath,
  { timeoutMs = 4500, readBodyBytes = false, captureText = false, auth = null } = {},
) {
  const t0 = performance.now();
  const { socket } = await socks5Handshake(socksPort, 0x01, host, 443, timeoutMs, auth);
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      tlsSock.destroy();
      socket.destroy();
      if (err) reject(err);
      else resolve(val);
    };
    const timer = setTimeout(() => done(new Error("https timeout")), timeoutMs);
    const tlsSock = tls.connect(
      {
        socket,
        ...(net.isIP(host) ? {} : { servername: host }),
        rejectUnauthorized: true,
      },
      () => {
        tlsSock.write(
          `GET ${reqPath} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: throne-sdr-toolkit/0.2\r\nConnection: close\r\n\r\n`,
        );
      },
    );
    let ttfbMs = null;
    let totalBytes = 0;
    let headersDone = false;
    let headBuf = Buffer.alloc(0);
    const bodyChunks = captureText ? [] : null;

    tlsSock.on("data", (chunk) => {
      if (ttfbMs === null) ttfbMs = performance.now() - t0;
      if (!headersDone) {
        headBuf = Buffer.concat([headBuf, chunk]);
        const idx = headBuf.indexOf("\r\n\r\n");
        if (idx !== -1) {
          headersDone = true;
          const tail = headBuf.subarray(idx + 4);
          totalBytes += tail.length;
          if (bodyChunks && tail.length > 0) bodyChunks.push(tail);
        }
      } else {
        totalBytes += chunk.length;
        if (bodyChunks) bodyChunks.push(chunk);
      }
      if (!readBodyBytes && !captureText && headersDone) {
        done(null, { ttfbMs, totalMs: performance.now() - t0, bytes: totalBytes, bodyText: "" });
      }
    });
    tlsSock.on("end", () => {
      if (!headersDone) return done(new Error("incomplete http response"));
      const bodyText = bodyChunks ? Buffer.concat(bodyChunks).toString("utf8") : "";
      done(null, {
        ttfbMs: ttfbMs ?? performance.now() - t0,
        totalMs: performance.now() - t0,
        bytes: totalBytes,
        bodyText,
      });
    });
    tlsSock.on("error", (e) => done(e));
    socket.on("error", (e) => done(e));
  });
}

export function parseCloudflareTrace(bodyText = "") {
  const loc = (String(bodyText).match(/^loc=([A-Z]{2})$/m) || [])[1] || "";
  const colo = (String(bodyText).match(/^colo=([A-Z]{3})$/m) || [])[1] || "";
  return { exitCountry: loc, colo };
}

function buildStunBindingPacket(txId, targetSize = 1200) {
  const padPayloadLen = Math.max(0, targetSize - 24);
  const alignedLen = padPayloadLen - (padPayloadLen % 4);
  const buf = Buffer.alloc(20 + (alignedLen > 0 ? 4 + alignedLen : 0));
  buf.writeUInt16BE(0x0001, 0);
  buf.writeUInt16BE(alignedLen > 0 ? 4 + alignedLen : 0, 2);
  buf.writeUInt32BE(0x2112a442, 4);
  txId.copy(buf, 8, 0, 12);
  if (alignedLen > 0) {
    buf.writeUInt16BE(0x8022, 20);
    buf.writeUInt16BE(alignedLen, 22);
    buf.fill(0x61, 24, 24 + alignedLen);
  }
  return buf;
}

function wrapSocks5Udp(targetHost, targetPort, payload) {
  const portBuf = Buffer.alloc(2);
  portBuf.writeUInt16BE(targetPort, 0);
  if (net.isIPv4(targetHost)) {
    const octets = targetHost.split(".").map(Number);
    return Buffer.concat([Buffer.from([0x00, 0x00, 0x00, 0x01, ...octets]), portBuf, payload]);
  }
  const hostBytes = Buffer.from(targetHost, "utf8");
  return Buffer.concat([Buffer.from([0x00, 0x00, 0x00, 0x03, hostBytes.length]), hostBytes, portBuf, payload]);
}

function unwrapSocks5UdpHeaderLength(msg) {
  if (msg.length < 10) return -1;
  const atyp = msg[3];
  if (atyp === 0x01) return 10;
  if (atyp === 0x03) {
    const len = msg[4];
    return msg.length >= 7 + len ? 7 + len : -1;
  }
  if (atyp === 0x04) return msg.length >= 22 ? 22 : -1;
  return -1;
}

async function udpStunTestOverSocks(
  socksPort,
  { stunHost = "stun.l.google.com", stunPort = 19302, count = 16, intervalMs = 55, packetSize = 1200, auth = null } = {},
) {
  let ctrl;
  try {
    ctrl = await socks5Handshake(socksPort, 0x03, "0.0.0.0", 0, 3500, auth);
  } catch (err) {
    return { ok: 0, sent: count, lossPct: 100, avgMs: null, p95Ms: null, jitterMs: null, error: err.message };
  }

  const udp = dgram.createSocket("udp4");
  const pending = new Map();
  const rtts = [];

  try {
    await new Promise((res, rej) => {
      udp.once("error", rej);
      udp.bind(0, "127.0.0.1", res);
    });

    udp.on("message", (msg) => {
      const hdrLen = unwrapSocks5UdpHeaderLength(msg);
      if (hdrLen < 0 || msg.length < hdrLen + 20) return;
      const stun = msg.subarray(hdrLen);
      if (stun.readUInt16BE(0) !== 0x0101) return;
      const key = stun.subarray(8, 20).toString("hex");
      const sentAt = pending.get(key);
      if (sentAt !== undefined) {
        pending.delete(key);
        rtts.push(performance.now() - sentAt);
      }
    });

    for (let i = 0; i < count; i++) {
      const txId = crypto.randomBytes(12);
      const pkt = buildStunBindingPacket(txId, packetSize);
      const datagram = wrapSocks5Udp(stunHost, stunPort, pkt);
      pending.set(txId.toString("hex"), performance.now());
      udp.send(datagram, ctrl.bindPort, ctrl.bindHost);
      await sleep(intervalMs);
    }

    await sleep(600);
  } finally {
    try { udp.close(); } catch {}
    try { ctrl.socket.destroy(); } catch {}
  }

  return computeUdpStats(rtts, count);
}

export function computeUdpStats(rtts, count) {
  const sent = Number(count) || 0;
  const ok = Array.isArray(rtts) ? rtts.length : 0;
  if (sent <= 0 || ok === 0) {
    return { ok: 0, sent, lossPct: 100, avgMs: null, p95Ms: null, jitterMs: null };
  }

  const lossPct = +(((sent - ok) / sent) * 100).toFixed(1);
  const sorted = [...rtts].sort((a, b) => a - b);
  const avgMs = +(rtts.reduce((a, b) => a + b, 0) / ok).toFixed(1);
  const p95Ms = +sorted[Math.min(ok - 1, Math.floor(ok * 0.95))].toFixed(1);
  let diffSum = 0;
  for (let i = 1; i < rtts.length; i++) diffSum += Math.abs(rtts[i] - rtts[i - 1]);
  // Require at least 2 responses to compute inter-packet jitter; 1 response must never look like 0ms jitter
  const jitterMs = rtts.length >= 2 ? +(diffSum / (rtts.length - 1)).toFixed(2) : null;

  return { ok, sent, lossPct, avgMs, p95Ms, jitterMs };
}

export function summarizeProbeFailures(results) {
  const counts = new Map();
  for (const r of results || []) {
    if (!r?.error) continue;
    const msg = String(r.error).toLowerCase();
    let bucket = "other";
    if (/timeout/.test(msg)) bucket = "timeout";
    else if (/socks5 reply error code (\d+)/.test(msg)) {
      const m = msg.match(/socks5 reply error code (\d+)/);
      bucket = `socks reply ${m[1]}`;
    } else if (/tls|cert|handshake|ssl/.test(msg)) bucket = "tls";
    else if (/eof|reset|closed|incomplete/.test(msg)) bucket = "eof/reset";
    counts.set(bucket, (counts.get(bucket) || 0) + 1);
  }
  return Object.fromEntries([...counts.entries()].sort((a, b) => b[1] - a[1]));
}

async function waitPortOpen(port, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await new Promise((res, rej) => {
        const s = net.createConnection({ host: "127.0.0.1", port }, () => { s.destroy(); res(); });
        s.once("error", rej);
      });
      return true;
    } catch {
      await sleep(100);
    }
  }
  return false;
}

export function scoreNode(result) {
  if (!result.httpsOk || result.httpsOk < 2) return -1;
  const dl = result.dlMbps ?? 0;
  const ttfb = result.httpsAvgMs ?? 9999;
  const hasUdp = Boolean(result.udp && (result.udp.sent === undefined || result.udp.sent > 0));
  const udpInsufficient =
    hasUdp &&
    typeof result.udp.sent === "number" &&
    result.udp.sent > 0 &&
    typeof result.udp.ok === "number" &&
    result.udp.ok <= 1;
  const udpLoss = hasUdp ? (result.udp.lossPct ?? 100) : 25;
  const udpJitter = hasUdp ? (udpInsufficient ? 500 : (result.udp.jitterMs ?? 500)) : 80;
  const udpP95 = hasUdp ? (udpInsufficient ? 500 : (result.udp.p95Ms ?? 500)) : ttfb;

  const generalScore =
    Math.min(dl, 120) * 1.4 -
    ttfb * 0.25 -
    udpLoss * 4.0 -
    Math.min(udpJitter, 200) * 0.8;

  const discordScore =
    (udpLoss === 0 && !udpInsufficient ? 100 : -udpLoss * 6) -
    Math.min(udpJitter, 200) * 3.0 -
    Math.min(udpP95, 400) * 0.6 +
    Math.min(dl, 100) * 0.6;

  return {
    generalScore: +generalScore.toFixed(1),
    discordScore: +discordScore.toFixed(1),
  };
}

export function buildBenchmarkDnsServer(routingConfig, phys) {
  return {
    ...routingConfig.directDnsSingBox,
    bind_interface: phys.interfaceName,
    inet4_bind_address: phys.ipv4,
  };
}

export async function runBenchmark({
  input,
  nekoBoxDir,
  groupName,
  configPath,
  outDir,
  singBoxExe,
  interfaceName,
  directDns,
  includeRegex,
  excludeRegex,
  topLimit = 5,
  mode = "full",
  dlBytes,
  concurrency,
  probeTimeoutMs,
  onProgress = () => {},
  onStageProgress = null,
} = {}) {
  const isHourly = mode === "hourly";
  const effectiveDlBytes = dlBytes ?? (isHourly ? 2_000_000 : 5_000_000);
  const effectiveConcurrency = concurrency ?? (isHourly ? 24 : 16);
  const effectiveProbeTimeout = probeTimeoutMs ?? (isHourly ? 3000 : 4000);
  const targetProbes = isHourly ? 2 : 4;
  const udpCount = isHourly ? 10 : 16;
  const minAliveMbps = isHourly ? 1 : 5;

  const resolvedOut = resolveOutDir(outDir);
  ensureDir(resolvedOut);

  const { config: routingConfig } = loadRoutingConfig(configPath, {
    directDns,
    includeRegex,
    excludeRegex,
  });

  const sbExe = findSingBoxExe(singBoxExe);
  if (!sbExe) {
    throw new Error(
      "sing-box executable not found. Place sing-box.exe in ./runtime/sing-box, add it to PATH, or pass --sing-box / THRONE_SDR_SINGBOX.",
    );
  }

  const phys = detectPhysicalInterface({ interfaceName });
  if (!phys) {
    throw new Error(
      "Could not detect physical IPv4 Ethernet/Wi-Fi interface. Pass --interface <name> (or set THRONE_SDR_INTERFACE) to select one explicitly.",
    );
  }

  const loaded = loadCandidatesFromSource({
    input,
    nekoBoxDir,
    groupName,
    nodeFilter: routingConfig.nodeFilter,
    dedupeByEndpoint: true,
  });
  const candidates = loaded.candidates;
  if (candidates.length === 0) {
    const sb = loaded.skippedBreakdown || {};
    throw new Error(
      `No supported VLESS (TCP) or Hysteria2 candidates matched after filtering (read=${loaded.totalRead}, skipped=${loaded.skippedUnsupported}: unsupportedProtocol=${sb.unsupportedProtocol ?? 0}, ws/grpc=${sb.unsupportedTransport ?? 0}, invalid=${sb.invalidUri ?? 0}, duplicates=${sb.duplicateEndpoint ?? 0}, filteredOut=${loaded.excludedByFilter ?? 0}).`,
    );
  }
  if (loaded.allPlaceholders) {
    throw new Error(
      `Node source "${loaded.sourceLabel}" contains only example/placeholder entries (REPLACE_ME / RFC 5737 TEST-NET). Replace them with your own proxy URIs first.`,
    );
  }

  const socksPort = await allocateFreePort();
  const authPass = crypto.randomBytes(8).toString("hex");
  const directUser = "u-direct";

  const users = [{ username: directUser, password: authPass }];
  const outbounds = [
    {
      type: "direct",
      tag: "direct",
      bind_interface: phys.interfaceName,
      inet4_bind_address: phys.ipv4,
    },
  ];
  const rules = [{ auth_user: [directUser], outbound: "direct" }];
  const activeCandidates = [];

  for (const c of candidates) {
    const outTag = `out-${c.id}`;
    const ob = toSingBoxOutbound(c.raw, outTag);
    if (!ob) continue;
    ob.bind_interface = phys.interfaceName;
    ob.inet4_bind_address = phys.ipv4;

    const user = `n-${c.id}`;
    users.push({ username: user, password: authPass });
    outbounds.push(ob);
    rules.push({ auth_user: [user], outbound: outTag });
    c._auth = { username: user, password: authPass };
    activeCandidates.push(c);
  }

  if (activeCandidates.length === 0) {
    throw new Error("Could not build any valid sing-box outbounds from candidates.");
  }

  const sbConfig = {
    log: { level: "error" },
    dns: {
      servers: [buildBenchmarkDnsServer(routingConfig, phys)],
    },
    inbounds: [
      {
        type: "socks",
        tag: "socks-in",
        listen: "127.0.0.1",
        listen_port: socksPort,
        users,
      },
    ],
    outbounds,
    route: {
      rules,
      final: "direct",
      default_domain_resolver: "dns-direct",
    },
  };

  const tmpCfgPath = path.join(os.tmpdir(), `throne-sdr-bench-${process.pid}-${Date.now()}.json`);
  fs.writeFileSync(tmpCfgPath, JSON.stringify(sbConfig), "utf8");

  const child = spawn(sbExe, ["run", "-c", tmpCfgPath], {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });

  let stderrBuf = "";
  child.stderr.on("data", (d) => {
    stderrBuf += d.toString("utf8").slice(-2000);
  });

  const startedAt = Date.now();
  const stage1 = new Map();
  const stage2Udp = new Map();
  const stage2Dl = new Map();
  let bypassCheck = { ok: false, ms: null, exitCountry: "", colo: "" };

  try {
    const ready = await waitPortOpen(socksPort, 10000);
    if (!ready) {
      throw new Error(`Isolated sing-box failed to start: ${stderrBuf}`);
    }

    try {
      const dir = await httpsGetOverSocks(socksPort, "one.one.one.one", "/cdn-cgi/trace", {
        timeoutMs: 4500,
        captureText: true,
        auth: { username: directUser, password: authPass },
      });
      const parsed = parseCloudflareTrace(dir.bodyText);
      bypassCheck = {
        ok: true,
        ms: Math.round(dir.ttfbMs),
        exitCountry: parsed.exitCountry,
        colo: parsed.colo,
      };
    } catch (err) {
      bypassCheck = { ok: false, ms: null, exitCountry: "", colo: "", error: err.message };
    }

    const bypassLabel = bypassCheck.ok
      ? `OK loc=${bypassCheck.exitCountry || "?"}`
      : `WARN (${bypassCheck.error || "direct trace failed"}; check --interface or active firewall)`;
    const sb = loaded.skippedBreakdown || {};
    onProgress(
      `Isolated sing-box ready on ${phys.interfaceName} (${phys.ipv4}, bypass=${bypassLabel}), DNS=${routingConfig.directDnsServer}, source: read=${loaded.totalRead} skipped=${loaded.skippedUnsupported} (ws/grpc=${sb.unsupportedTransport ?? 0}) tested=${activeCandidates.length} (mode=${mode}, workers=${effectiveConcurrency})`,
    );

    // Stage 1: concurrent HTTPS liveness, TTFB, and Cloudflare trace exit country
    const queue = [...activeCandidates];
    let probeDone = 0;
    let probeReachable = 0;
    async function probeWorker() {
      while (queue.length > 0) {
        const c = queue.shift();
        const ttfbs = [];
        let exitCountry = "";
        let colo = "";
        let lastErr = "";

        for (let attempt = 0; attempt < targetProbes; attempt++) {
          try {
            const r = await httpsGetOverSocks(socksPort, "one.one.one.one", "/cdn-cgi/trace", {
              timeoutMs: effectiveProbeTimeout,
              captureText: attempt === 0,
              auth: c._auth,
            });
            ttfbs.push(r.ttfbMs);
            if (attempt === 0 && r.bodyText) {
              const parsed = parseCloudflareTrace(r.bodyText);
              exitCountry = parsed.exitCountry;
              colo = parsed.colo;
            }
          } catch (err) {
            lastErr = err.message || "err";
            if (attempt === 0 && /timeout/i.test(lastErr)) break;
            if (attempt === 0 && ttfbs.length === 0) {
              try {
                const r2 = await httpsGetOverSocks(socksPort, "one.one.one.one", "/cdn-cgi/trace", {
                  timeoutMs: Math.min(2200, effectiveProbeTimeout),
                  captureText: true,
                  auth: c._auth,
                });
                ttfbs.push(r2.ttfbMs);
                const parsed = parseCloudflareTrace(r2.bodyText);
                exitCountry = parsed.exitCountry;
                colo = parsed.colo;
                continue;
              } catch {
                break;
              }
            }
          }
          if (attempt + 1 < targetProbes) await sleep(isHourly ? 40 : 80);
        }

        const httpsAvgMs = ttfbs.length
          ? +(ttfbs.reduce((a, b) => a + b, 0) / ttfbs.length).toFixed(1)
          : null;
        const httpsMaxMs = ttfbs.length ? +Math.max(...ttfbs).toFixed(1) : null;
        stage1.set(c.id, {
          httpsOk: ttfbs.length,
          httpsAttempts: targetProbes,
          httpsAvgMs,
          httpsMaxMs,
          exitCountry,
          colo,
          error: ttfbs.length === 0 ? lastErr : "",
        });
        probeDone += 1;
        if (ttfbs.length >= 2) probeReachable += 1;
        if (onStageProgress) {
          onStageProgress({
            stage: "probe",
            done: probeDone,
            total: activeCandidates.length,
            reachable: probeReachable,
            line: `[probe ${probeDone}/${activeCandidates.length}] #${c.id} (${c.type}) ${c.name} -> HTTPS ${ttfbs.length}/${targetProbes} avg=${httpsAvgMs != null ? `${httpsAvgMs}ms` : "FAIL"}${exitCountry ? ` loc=${exitCountry}` : ""}`,
          });
        } else {
          onProgress(
            `[probe ${probeDone}/${activeCandidates.length}] #${c.id} (${c.type}) ${c.name} -> HTTPS ${ttfbs.length}/${targetProbes} avg=${httpsAvgMs != null ? `${httpsAvgMs}ms` : "FAIL"}${exitCountry ? ` loc=${exitCountry}` : ""}`,
          );
        }
      }
    }

    await Promise.all(Array.from({ length: Math.min(effectiveConcurrency, activeCandidates.length) }, () => probeWorker()));

    const reachable = activeCandidates
      .filter((c) => (stage1.get(c.id)?.httpsOk ?? 0) >= 2)
      .sort((a, b) => (stage1.get(a.id)?.httpsAvgMs ?? 9999) - (stage1.get(b.id)?.httpsAvgMs ?? 9999));

    const failureSummary = summarizeProbeFailures([...stage1.values()]);
    const failSummaryStr = Object.entries(failureSummary)
      .map(([k, v]) => `${k}: ${v}`)
      .join(" · ");
    onProgress(
      `Stage 1 complete: ${reachable.length}/${activeCandidates.length} reachable via HTTPS${failSummaryStr ? ` (failed: ${failSummaryStr})` : ""}. Running UDP STUN (${udpCount}x 1200B) and sequential ${(effectiveDlBytes / 1e6).toFixed(0)}MB download...`,
    );

    // Stage 2a: concurrent UDP STUN probes on reachable nodes
    const udpQueue = [...reachable];
    let udpDone = 0;
    let udpEligible = 0;
    async function udpWorker() {
      while (udpQueue.length > 0) {
        const c = udpQueue.shift();
        const udp = await udpStunTestOverSocks(socksPort, {
          count: udpCount,
          intervalMs: 55,
          packetSize: 1200,
          auth: c._auth,
        });
        stage2Udp.set(c.id, udp);
        udpDone += 1;
        if (udp.ok >= 2 && udp.lossPct <= 10) udpEligible += 1;
        if (onStageProgress) {
          onStageProgress({
            stage: "udp",
            done: udpDone,
            total: reachable.length,
            eligible: udpEligible,
            line: `[udp ${udpDone}/${reachable.length}] #${c.id} ${c.name} -> ok=${udp.ok}/${udp.sent} loss=${udp.lossPct}% jit=${udp.jitterMs ?? "—"}ms`,
          });
        }
      }
    }
    if (reachable.length > 0) {
      await Promise.all(Array.from({ length: Math.min(8, reachable.length) }, () => udpWorker()));
    }

    // Stage 2b: sequential DL speed test on reachable nodes to avoid bandwidth contention
    const dlStartedAt = Date.now();
    let dlDone = 0;
    for (const c of reachable) {
      let dlMbps = 0;
      let dlSec = null;
      try {
        const dl = await httpsGetOverSocks(
          socksPort,
          "speed.cloudflare.com",
          `/__down?bytes=${effectiveDlBytes}`,
          {
            timeoutMs: 9000,
            readBodyBytes: true,
            auth: c._auth,
          },
        );
        dlSec = +(dl.totalMs / 1000).toFixed(2);
        dlMbps = +(((dl.bytes * 8) / (dl.totalMs / 1000)) / 1e6).toFixed(1);
      } catch {
        dlMbps = 0;
      }
      stage2Dl.set(c.id, { dlMbps, dlSec });
      dlDone += 1;
      const udp = stage2Udp.get(c.id);
      const elapsedDlSec = (Date.now() - dlStartedAt) / 1000;
      const etaSec = dlDone > 0 && dlDone < reachable.length
        ? Math.round((elapsedDlSec / dlDone) * (reachable.length - dlDone))
        : 0;
      const speedLine = `[speed ${dlDone}/${reachable.length}] #${c.id} (${c.type}) ${c.name} -> ${dlMbps} Mbps (${dlSec != null ? `${dlSec}s` : "err"}) | UDP1200 loss=${udp?.lossPct ?? 100}% jit=${udp?.jitterMs != null ? `${udp.jitterMs}ms` : "—"}`;
      if (onStageProgress) {
        onStageProgress({
          stage: "speed",
          done: dlDone,
          total: reachable.length,
          etaSec,
          line: speedLine,
        });
      } else {
        onProgress(speedLine);
      }
    }

    const results = [];
    for (const c of activeCandidates) {
      const s1 = stage1.get(c.id);
      const udp = stage2Udp.get(c.id) || { ok: 0, sent: 0, lossPct: 100, avgMs: null, p95Ms: null, jitterMs: null };
      const dl = stage2Dl.get(c.id);
      const dlMbps = dl ? dl.dlMbps : null;
      const dlSec = dl ? dl.dlSec : null;
      const alive = (s1?.httpsOk ?? 0) >= 2 && (dlMbps ?? 0) >= minAliveMbps;
      const udpQuality = classifyUdpQuality({ udp });

      const entry = {
        ...sanitizeCandidate(c),
        alive,
        httpsOk: s1.httpsOk,
        httpsAvgMs: s1.httpsAvgMs,
        httpsMaxMs: s1.httpsMaxMs,
        exitCountry: s1.exitCountry || "",
        colo: s1.colo || "",
        udp,
        udpGrade: udpQuality.grade,
        dlMbps,
        dlSec,
        ...(s1.error ? { error: s1.error } : {}),
      };
      const scores = alive ? scoreNode(entry) : -1;
      entry.generalScore = typeof scores === "object" ? scores.generalScore : -1;
      entry.discordScore = typeof scores === "object" ? scores.discordScore : -1;
      results.push(entry);
    }

    const durationSec = +((Date.now() - startedAt) / 1000).toFixed(1);
    const aliveNodes = [...results]
      .filter((r) => r.alive)
      .sort((a, b) => b.generalScore - a.generalScore);

    const fastPool = aliveNodes.filter((r) => (r.dlMbps ?? 0) > 5);
    const primaryPool = fastPool.length > 0 ? fastPool : aliveNodes;

    const rankedGeneral = [...primaryPool].sort((a, b) => b.generalScore - a.generalScore);
    const rankedDiscord = [...primaryPool]
      .filter((r) => (r.udp?.sent ?? 0) > 0 && (r.udp?.ok ?? 0) >= 2 && (r.udp?.lossPct ?? 100) <= 10)
      .sort((a, b) => b.discordScore - a.discordScore);

    const discordFallback = rankedDiscord.length === 0 && rankedGeneral.length > 0;
    const discordFallbackReason = discordFallback
      ? "No alive node passed the UDP STUN filter (ok >= 2, loss <= 10%); fell back to general pool."
      : null;

    const report = {
      benchmarkedAtUtc: new Date().toISOString(),
      mode,
      durationSec,
      physicalInterface: phys,
      bypassCheck,
      directDns: routingConfig.directDnsServer,
      source: {
        kind: loaded.sourceKind,
        label: loaded.sourceLabel,
      },
      totalRead: loaded.totalRead,
      skippedUnsupported: loaded.skippedUnsupported,
      skippedBreakdown: loaded.skippedBreakdown,
      candidatesTested: activeCandidates.length,
      testedCount: activeCandidates.length,
      aliveCount: aliveNodes.length,
      deadCount: activeCandidates.length - aliveNodes.length,
      failureSummary,
      discordFallback,
      ...(discordFallbackReason ? { discordFallbackReason } : {}),
      topDiscordNodes: (rankedDiscord.length > 0 ? rankedDiscord : rankedGeneral).slice(0, topLimit),
      topGeneralVlessNodes: rankedGeneral.filter((r) => r.type === "vless").slice(0, topLimit),
      topGeneralAllNodes: rankedGeneral.slice(0, topLimit),
      aliveNodes,
      allResults: [...results].sort((a, b) => b.generalScore - a.generalScore),
    };

    const outPath = path.join(resolvedOut, "benchmark-latest.json");
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n", "utf8");
    return report;
  } finally {
    try { child.kill(); } catch {}
    await sleep(200);
    try { fs.unlinkSync(tmpCfgPath); } catch {}
  }
}
