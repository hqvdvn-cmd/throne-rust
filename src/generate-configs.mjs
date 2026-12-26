import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { collapseCidrs } from "./cidr.mjs";
import {
  formatNodeTag,
  loadCandidatesFromSource,
  stripMetricPrefix,
  toShareLink,
  toSingBoxOutbound,
} from "./node-parser.mjs";
import { ensureDir, findSingBoxExe, findThroneDir, resolveOutDir } from "./paths.mjs";
import { DEFAULT_PRIVATE_CIDRS, loadRoutingConfig, mergeRoutingConfig } from "./routing-config.mjs";

export { formatNodeTag };

export function buildCandidateLookup(candidatesOrMap) {
  const byId = new Map();
  const bySig = new Map();
  const list = candidatesOrMap instanceof Map ? [...candidatesOrMap.values()] : candidatesOrMap || [];
  for (const c of list) {
    if (!c) continue;
    if (c.id !== undefined) byId.set(c.id, c);
    if (c.configSig && !bySig.has(c.configSig)) bySig.set(c.configSig, c);
  }
  return { byId, bySig };
}

export function resolveCandidateForEntry(entry, lookup) {
  if (!entry || typeof entry !== "object") {
    return { candidate: null, reason: "invalid-entry" };
  }
  if (entry.configSig) {
    const matched = lookup.bySig.get(entry.configSig) || null;
    if (matched) return { candidate: matched, matchedBy: "configSig" };
    return { candidate: null, reason: "configSig-mismatch" };
  }
  const legacy = lookup.byId.get(entry.id) || null;
  if (!legacy) return { candidate: null, reason: "id-not-found" };
  if (entry.type && legacy.type && entry.type !== legacy.type) {
    return { candidate: null, reason: "type-mismatch" };
  }
  return { candidate: legacy, matchedBy: "id-legacy" };
}

export function findBenchStat(bench, entry) {
  const all = bench?.allResults || [];
  if (entry?.configSig) {
    const bySig = all.find((r) => r.configSig && r.configSig === entry.configSig);
    if (bySig) return bySig;
  }
  if (entry?.id !== undefined) {
    const byId = all.find((r) => r.id === entry.id);
    if (byId) return byId;
  }
  return entry;
}

export function assertNoConfigSigMismatches(entries, lookup, contextLabel = "build") {
  const mismatches = [];
  for (const entry of entries || []) {
    if (!entry?.configSig) continue;
    if (!lookup.bySig.has(entry.configSig)) {
      mismatches.push(entry);
    }
  }
  if (mismatches.length > 0) {
    const sample = mismatches
      .slice(0, 5)
      .map((m) => `#${m.id ?? "?"} ${stripMetricPrefix(m.name || "unnamed")}`)
      .join(", ");
    throw new Error(
      `Benchmark report does not match the current node source (${contextLabel}): ${mismatches.length} benchmarked node(s) (${sample}) no longer match by configSig. Re-run "npm run bench" first.`,
    );
  }
}

export function isAliveNodeResult(r) {
  if (!r || typeof r !== "object") return false;
  if (typeof r.alive === "boolean") {
    return r.alive;
  }
  if (typeof r.httpsOk === "number") {
    return r.httpsOk >= 2 && (r.dlMbps ?? 0) > 5;
  }
  return (r.generalScore ?? -1) > 0;
}

export function selectTopVlessNodes(bench, limit = 5) {
  if (Array.isArray(bench.topGeneralVlessNodes) && bench.topGeneralVlessNodes.length > 0) {
    return bench.topGeneralVlessNodes.slice(0, limit);
  }
  return (bench.allResults || [])
    .filter((r) => r.type === "vless" && isAliveNodeResult(r))
    .sort((a, b) => (b.generalScore ?? -Infinity) - (a.generalScore ?? -Infinity))
    .slice(0, limit);
}

export function buildSingBoxConfig({
  preset = "gaming",
  topDiscordNodes,
  topGeneralNodes,
  topVlessNodes = [],
  candidateById,
  candidateBySig = null,
  valveCidrs = [],
  valveSrsPath = null,
  routingConfig = mergeRoutingConfig({}),
  outDir = "generated",
}) {
  const lookup = buildCandidateLookup(candidateById);
  if (candidateBySig instanceof Map) {
    for (const [sig, cand] of candidateBySig.entries()) {
      lookup.bySig.set(sig, cand);
    }
  }

  const allSelected = [...topDiscordNodes, ...topGeneralNodes, ...topVlessNodes];
  assertNoConfigSigMismatches(allSelected, lookup, `buildSingBoxConfig:${preset}`);

  const entryKey = (n) => (n?.configSig ? `sig:${n.configSig}` : `id:${n?.id}`);
  const nodeOutbounds = [];
  const tagByKey = new Map();
  const seenCandidateKeys = new Set();

  for (const n of allSelected) {
    const key = entryKey(n);
    if (seenCandidateKeys.has(key)) continue;
    seenCandidateKeys.add(key);

    const { candidate: c } = resolveCandidateForEntry(n, lookup);
    if (!c) continue;
    const shortTag = `${c.type === "hysteria2" ? "hy2" : "vless"}-${c.id}`;
    const ob = toSingBoxOutbound(c.raw, shortTag);
    if (!ob) continue;
    nodeOutbounds.push(ob);
    tagByKey.set(key, shortTag);
  }

  const discordTags = topDiscordNodes.map((n) => tagByKey.get(entryKey(n))).filter(Boolean);
  const generalTags = topGeneralNodes.map((n) => tagByKey.get(entryKey(n))).filter(Boolean);
  const vlessTags = topVlessNodes.map((n) => tagByKey.get(entryKey(n))).filter(Boolean);
  const allNodeTags = [...tagByKey.values()];

  if (allNodeTags.length === 0) {
    throw new Error("0 alive/valid outbounds available to build sing-box config. Check nodes.txt, network connectivity, or re-run \"npm run bench\".");
  }

  const proxyAutoTags =
    preset === "work" && vlessTags.length > 0
      ? vlessTags
      : generalTags.length > 0
        ? generalTags
        : allNodeTags;

  const routeExcludeAddress = collapseCidrs([
    ...DEFAULT_PRIVATE_CIDRS,
    ...routingConfig.excludeCidrs,
    ...valveCidrs,
  ]);

  const ruleSets = [];
  const hasValveSrs = Boolean(valveSrsPath && fs.existsSync(valveSrsPath));
  if (hasValveSrs) {
    ruleSets.push({
      tag: "valve-sdr",
      type: "local",
      format: "binary",
      path: valveSrsPath.replace(/\\/g, "/"),
    });
  }

  const directRuleSetTags = [];
  const dnsDirectRuleSetTags = [];
  const customOutboundRuleSets = new Map();

  for (const rs of routingConfig.ruleSets) {
    const entry = {
      tag: rs.tag,
      type: rs.type,
      format: rs.format,
      ...(rs.url ? { url: rs.url } : {}),
      ...(rs.path ? { path: rs.path.replace(/\\/g, "/") } : {}),
      ...(rs.download_detour ? { download_detour: rs.download_detour } : {}),
      ...(rs.update_interval ? { update_interval: rs.update_interval } : {}),
    };
    ruleSets.push(entry);

    if (rs.outbound === "direct") {
      directRuleSetTags.push(rs.tag);
    } else if (rs.outbound) {
      if (!customOutboundRuleSets.has(rs.outbound)) {
        customOutboundRuleSets.set(rs.outbound, []);
      }
      customOutboundRuleSets.get(rs.outbound).push(rs.tag);
    }
    if (rs.dnsDirect) {
      dnsDirectRuleSetTags.push(rs.tag);
    }
  }

  const routeRules = [
    { action: "sniff" },
    { protocol: "dns", action: "hijack-dns" },
    { ip_is_private: true, outbound: "direct" },
  ];

  if (routingConfig.excludeCidrs.length > 0) {
    routeRules.push({
      ip_cidr: routingConfig.excludeCidrs,
      outbound: "direct",
    });
  }

  if (hasValveSrs) {
    routeRules.push({ rule_set: ["valve-sdr"], outbound: "direct" });
  } else if (valveCidrs.length > 0) {
    routeRules.push({ ip_cidr: valveCidrs, outbound: "direct" });
  }

  if (routingConfig.directProcessNames.length > 0) {
    routeRules.push({
      process_name: routingConfig.directProcessNames,
      outbound: "direct",
    });
  }

  if (routingConfig.directProcessPathRegex.length > 0) {
    routeRules.push({
      process_path_regex: routingConfig.directProcessPathRegex,
      outbound: "direct",
    });
  }

  if (routingConfig.directDomains.length > 0) {
    routeRules.push({
      domain: routingConfig.directDomains,
      outbound: "direct",
    });
  }

  if (routingConfig.directDomainSuffixes.length > 0) {
    routeRules.push({
      domain_suffix: routingConfig.directDomainSuffixes,
      outbound: "direct",
    });
  }

  if (directRuleSetTags.length > 0) {
    routeRules.push({
      rule_set: directRuleSetTags,
      outbound: "direct",
    });
  }

  for (const [outboundTag, tags] of customOutboundRuleSets.entries()) {
    routeRules.push({
      rule_set: tags,
      outbound: outboundTag,
    });
  }

  if (routingConfig.discordProcessNames.length > 0) {
    routeRules.push({
      process_name: routingConfig.discordProcessNames,
      outbound: "discord-auto",
    });
  }

  if (routingConfig.discordDomainSuffixes.length > 0) {
    routeRules.push({
      domain_suffix: routingConfig.discordDomainSuffixes,
      outbound: "discord-auto",
    });
  }

  if (routingConfig.discordIpCidrs.length > 0) {
    routeRules.push({
      ip_cidr: routingConfig.discordIpCidrs,
      outbound: "discord-auto",
    });
  }

  const dnsRules = [];
  if (routingConfig.directDomains.length > 0) {
    dnsRules.push({
      domain: routingConfig.directDomains,
      action: "route",
      server: "dns-direct",
    });
  }
  if (routingConfig.directDomainSuffixes.length > 0) {
    dnsRules.push({
      domain_suffix: routingConfig.directDomainSuffixes,
      action: "route",
      server: "dns-direct",
    });
  }
  if (dnsDirectRuleSetTags.length > 0) {
    dnsRules.push({
      rule_set: dnsDirectRuleSetTags,
      action: "route",
      server: "dns-direct",
    });
  }

  const routeSection = {
    rules: routeRules,
    ...(ruleSets.length > 0 ? { rule_set: ruleSets } : {}),
    final: "proxy",
    auto_detect_interface: true,
    default_domain_resolver: "dns-direct",
  };

  return {
    log: {
      level: "warn",
      timestamp: true,
    },
    dns: {
      servers: [
        routingConfig.directDnsSingBox,
        routingConfig.remoteDnsSingBox,
      ],
      ...(dnsRules.length > 0 ? { rules: dnsRules } : {}),
      final: "dns-remote",
      strategy: "prefer_ipv4",
      independent_cache: true,
      optimistic: true,
    },
    inbounds: [
      {
        type: "tun",
        tag: "tun-in",
        interface_name: "throne-sdr-tun",
        address: ["172.19.0.1/30"],
        mtu: 1420,
        auto_route: true,
        strict_route: false,
        route_exclude_address: routeExcludeAddress,
      },
      {
        type: "mixed",
        tag: "mixed-in",
        listen: "127.0.0.1",
        listen_port: 2080,
      },
    ],
    outbounds: [
      {
        type: "selector",
        tag: "proxy",
        outbounds: ["proxy-auto", "discord-auto", ...allNodeTags],
        default: "proxy-auto",
        interrupt_exist_connections: true,
      },
      {
        type: "urltest",
        tag: "proxy-auto",
        outbounds: proxyAutoTags,
        url: "https://www.gstatic.com/generate_204",
        interval: "3m",
        tolerance: 30,
        interrupt_exist_connections: true,
      },
      {
        type: "urltest",
        tag: "discord-auto",
        outbounds: discordTags.length > 0 ? discordTags : allNodeTags,
        url: "https://www.gstatic.com/generate_204",
        interval: "3m",
        tolerance: 25,
        interrupt_exist_connections: true,
      },
      ...nodeOutbounds,
      {
        type: "direct",
        tag: "direct",
      },
    ],
    route: routeSection,
    experimental: {
      cache_file: {
        enabled: true,
        path: path.join(outDir, `cache-${preset}.db`).replace(/\\/g, "/"),
      },
      clash_api: {
        external_controller: "127.0.0.1:9090",
      },
    },
  };
}

export function generateAllConfigs({
  input,
  nekoBoxDir,
  groupName,
  configPath,
  outDir,
  singBoxExe,
  throneDir,
  directDns,
  includeRegex,
  excludeRegex,
  topLimit = 5,
} = {}) {
  const resolvedOut = resolveOutDir(outDir);
  ensureDir(resolvedOut);

  const { config: routingConfig } = loadRoutingConfig(configPath, {
    directDns,
    includeRegex,
    excludeRegex,
  });

  const benchPath = path.join(resolvedOut, "benchmark-latest.json");
  if (!fs.existsSync(benchPath)) {
    throw new Error(`benchmark-latest.json not found in ${resolvedOut}. Run "npm run bench" first.`);
  }
  const bench = JSON.parse(fs.readFileSync(benchPath, "utf8"));

  const valveTxtPath = path.join(resolvedOut, "valve-sdr-cidrs.txt");
  const valveSrsPath = path.join(resolvedOut, "valve-sdr.srs");
  const valveCidrs = fs.existsSync(valveTxtPath)
    ? fs.readFileSync(valveTxtPath, "utf8").split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
    : [];

  const { candidates } = loadCandidatesFromSource({
    input,
    nekoBoxDir,
    groupName,
    nodeFilter: routingConfig.nodeFilter,
    dedupeByEndpoint: true,
  });
  const lookup = buildCandidateLookup(candidates);
  const candidateById = lookup.byId;

  const topDiscord = (bench.topDiscordNodes || []).slice(0, topLimit);
  const topGeneral = (bench.topGeneralAllNodes || []).slice(0, topLimit);
  const topVless = selectTopVlessNodes(bench, topLimit);

  assertNoConfigSigMismatches([...topDiscord, ...topGeneral, ...topVless], lookup, "build");

  const gamingCfg = buildSingBoxConfig({
    preset: "gaming",
    topDiscordNodes: topDiscord,
    topGeneralNodes: topGeneral,
    topVlessNodes: topVless,
    candidateById,
    candidateBySig: lookup.bySig,
    valveCidrs,
    valveSrsPath,
    routingConfig,
    outDir: resolvedOut,
  });

  const workCfg = buildSingBoxConfig({
    preset: "work",
    topDiscordNodes: topDiscord,
    topGeneralNodes: topGeneral,
    topVlessNodes: topVless,
    candidateById,
    candidateBySig: lookup.bySig,
    valveCidrs,
    valveSrsPath,
    routingConfig,
    outDir: resolvedOut,
  });

  const gamingPath = path.join(resolvedOut, "singbox-gaming.json");
  const workPath = path.join(resolvedOut, "singbox-work.json");
  fs.writeFileSync(gamingPath, JSON.stringify(gamingCfg, null, 2) + "\n", "utf8");
  fs.writeFileSync(workPath, JSON.stringify(workCfg, null, 2) + "\n", "utf8");

  const orderedEntries = [];
  const seenKeys = new Set();
  for (const n of [...topDiscord, ...topGeneral, ...topVless]) {
    const k = n.configSig ? `sig:${n.configSig}` : `id:${n.id}`;
    if (!seenKeys.has(k)) {
      seenKeys.add(k);
      orderedEntries.push(n);
    }
  }
  const shareLines = [];
  const summaryRows = [];
  for (const entry of orderedEntries) {
    const { candidate: c } = resolveCandidateForEntry(entry, lookup);
    const stat = findBenchStat(bench, entry);
    if (!c || !stat) continue;
    const tag = formatNodeTag(stat, c.name);
    const link = toShareLink(c.raw, tag);
    if (link) shareLines.push(link);
    const safeName = stripMetricPrefix(c.name).replace(/[\r\n|]/g, "·");
    const udpLossStr = stat.udp?.lossPct != null ? `${stat.udp.lossPct}%` : "—";
    const udpP95Str = stat.udp?.p95Ms != null ? `${stat.udp.p95Ms} ms` : "—";
    const udpJitStr = stat.udp?.jitterMs != null ? `${stat.udp.jitterMs} ms` : "—";
    summaryRows.push(
      `| #${c.id} | ${c.type} | ${safeName} | ${stat.dlMbps ?? "—"} Mbps | ${stat.httpsAvgMs ?? "—"} ms | ${udpLossStr} / ${udpP95Str} / ${udpJitStr} |`,
    );
  }
  const sharePath = path.join(resolvedOut, "throne-top-nodes.txt");
  fs.writeFileSync(sharePath, shareLines.join("\n") + (shareLines.length ? "\n" : ""), "utf8");

  const allAlive = (
    Array.isArray(bench.aliveNodes) && bench.aliveNodes.length > 0
      ? bench.aliveNodes
      : (bench.allResults || []).filter(isAliveNodeResult)
  )
    .slice()
    .sort((a, b) => (b.generalScore ?? -Infinity) - (a.generalScore ?? -Infinity));

  const allShareLines = [];
  let staleSkippedCount = 0;
  for (const stat of allAlive) {
    const { candidate: c } = resolveCandidateForEntry(stat, lookup);
    if (!c) {
      if (stat.configSig) staleSkippedCount += 1;
      continue;
    }
    const link = toShareLink(c.raw, formatNodeTag(stat, c.name));
    if (link) allShareLines.push(link);
  }
  const allSharePath = path.join(resolvedOut, "throne-all-nodes.txt");
  fs.writeFileSync(allSharePath, allShareLines.join("\n") + (allShareLines.length ? "\n" : ""), "utf8");

  const sbExe = findSingBoxExe(singBoxExe);
  const checks = {};
  const warnings = [];
  if (sbExe) {
    for (const [label, cfgPath] of [["gaming", gamingPath], ["work", workPath]]) {
      execFileSync(sbExe, ["check", "-c", cfgPath], { stdio: "pipe", windowsHide: true });
      checks[label] = "PASS";
    }
  } else {
    checks.gaming = "SKIPPED (sing-box not found)";
    checks.work = "SKIPPED (sing-box not found)";
    warnings.push("sing-box binary not found; config validation was SKIPPED.");
  }
  if (staleSkippedCount > 0) {
    warnings.push(`${staleSkippedCount} non-top alive node(s) from benchmark-latest.json no longer exist in current node source.`);
  }
  if (bench.discordFallback) {
    warnings.push(bench.discordFallbackReason || "Discord UDP pool unavailable; fell back to general pool.");
  }

  const detectedThroneDir = findThroneDir(throneDir);
  const relOut = path.relative(process.cwd(), resolvedOut).replace(/\\/g, "/") || "generated";
  const relThrone = detectedThroneDir
    ? path.relative(process.cwd(), detectedThroneDir).replace(/\\/g, "/")
    : "runtime/Throne";

  const guide = `# Throne 1.4.5 + throne-sdr-toolkit Setup Guide

Generated: ${new Date().toISOString()}
${bench.discordFallback ? `\n> **Warning:** ${bench.discordFallbackReason || "No node passed the UDP STUN filter; discord-auto fell back to the general pool."}\n` : ""}
## Benchmarked Top Nodes

| ID | Type | Name | DL Speed | HTTPS avg | UDP 1200B (loss / p95 / jitter) |
|---|---|---|---|---|---|
${summaryRows.join("\n")}

## Quick Start in Throne 1.4.5

Throne directory: \`${relThrone}\`

### Option 1: Full sing-box config (single profile)
1. Launch \`Throne.exe\`.
2. Open **New Profile** -> **Custom (Full sing-box config)** and paste one of:
   - Gaming + Discord: \`${relOut}/singbox-gaming.json\` (\`proxy-auto\` = top overall nodes, \`discord-auto\` = lowest UDP jitter nodes, plus VLESS XUDP fallback in selector)
   - Work / TCP stability: \`${relOut}/singbox-work.json\` (\`proxy-auto\` = top VLESS XUDP nodes, \`discord-auto\` = lowest UDP jitter nodes)
3. Enable **TUN Mode** and start the profile.
   - Valve SDR (${valveCidrs.length} CIDRs) and configured \`excludeCidrs\` bypass TUN at L3 via \`route_exclude_address\`.
   - Discord traffic routes through \`discord-auto\`.
   - DNS runs with \`optimistic: true\`, direct DNS \`${routingConfig.directDnsServer}\`, remote DNS \`${routingConfig.remoteDnsThroneUrl}\`.

### Option 2: Native Throne GUI profiles + Auto Selector
1. Copy lines from \`${relOut}/throne-top-nodes.txt\` and press \`Ctrl+V\` in Throne, or run \`npm run throne\` to populate \`throne.db\` directly.
2. In **VPN / TUN Settings**: \`MTU = 1420\`, \`Enable Tun Routing = ON\`, \`Strict Route = OFF\`, \`Log Level = warn\`.
3. In **DNS Settings**: enable \`Optimistic DNS\`, \`Timeout = 3s\`, Direct DNS \`${routingConfig.directDnsThroneUrl}\`, Remote DNS \`${routingConfig.remoteDnsThroneUrl}\`.

## Refresh Pipeline
\`\`\`powershell
npm run all               # full Valve SDR + benchmark + configs + Throne DB
npm run hourly            # fast hourly check, revived/fallen diff, live-safe Throne DB update
npm run schedule:install  # install silent hourly Windows Task Scheduler job
\`\`\`
`;
  const guidePath = path.join(resolvedOut, "throne-setup-guide.md");
  fs.writeFileSync(guidePath, guide, "utf8");

  return {
    gamingPath,
    workPath,
    sharePath,
    allSharePath,
    guidePath,
    nodeCount: orderedEntries.length,
    aliveTotal: allAlive.length,
    vlessCount: topVless.length,
    valveCidrCount: valveCidrs.length,
    checks,
    warnings,
    discordFallback: Boolean(bench.discordFallback),
  };
}
