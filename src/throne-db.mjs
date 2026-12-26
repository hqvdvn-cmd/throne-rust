import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  assertNoConfigSigMismatches,
  buildCandidateLookup,
  findBenchStat,
  formatNodeTag,
  isAliveNodeResult,
  resolveCandidateForEntry,
  selectTopVlessNodes,
} from "./generate-configs.mjs";
import { loadCandidatesFromSource, stripMetricPrefix, toSingBoxOutbound } from "./node-parser.mjs";
import { ensureDir, findSingBoxExe, findThroneDir, resolveOutDir } from "./paths.mjs";
import {
  DEFAULT_PRIVATE_CIDRS,
  DEFAULT_THRONE_EXTRA_PRIVATE_RANGES,
  loadRoutingConfig,
} from "./routing-config.mjs";

const MANAGED_DEFAULT_PROFILES = [
  {
    role: "gaming",
    name: "Gaming + Discord (Auto + Valve L3)",
    file: "singbox-gaming.json",
  },
  {
    role: "work",
    name: "Work Stable (Auto VLESS XUDP + Valve L3)",
    file: "singbox-work.json",
  },
];

const AUTO_SELECTOR_NAME = "Auto Selector — Top Benchmarked (Native GUI)";

export function isThroneRunning() {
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

const TOOLKIT_MANAGED_IDS_KEY = "sdr_toolkit_managed_profile_ids";
const TOOLKIT_MANAGED_ROUTE_KEY = "sdr_toolkit_managed_route_id";

const LEGACY_TOOLKIT_NAME_RE =
  /^(?:\[OFFLINE\]|\[(?:(?:[ABC]|noUDP)\s+)?(?:\d+(?:\.\d+)?(?:M|Mbps)|HTTPS)(?:\s*\|\s*[^\]]+|\s+[^\]]+)?\])\s/i;

const TOOLKIT_ROUTE_RULE_NAMES = new Set([
  "LAN & Private IPs Direct",
  "Valve SDR (Deadlock/CS2/Dota2) L3 TUN Bypass",
  "Direct Processes (Valve/Steam & Custom)",
  "Direct Domains & Rule Sets",
]);

function isToolkitManagedRow(row, knownManagedIds) {
  if (!row) return false;
  if (knownManagedIds.has(row.id)) return true;
  if (row.type !== "custom") return false;
  try {
    const ob = JSON.parse(row.outbound_json || "{}");
    if (ob?.type === "custom" && ob?.subtype === "outbound" && LEGACY_TOOLKIT_NAME_RE.test(row.name || "")) {
      return true;
    }
  } catch {}
  return false;
}

function readJsonIdSet(db, key) {
  const row = db.prepare("SELECT value FROM settings WHERE key = ?").get(key);
  if (!row?.value) return new Set();
  try {
    const parsed = JSON.parse(row.value);
    if (Array.isArray(parsed)) return new Set(parsed.map(Number).filter(Number.isInteger));
  } catch {}
  return new Set();
}

function hashConfigString(configStr) {
  if (!configStr) return "";
  try {
    const parsed = JSON.parse(configStr);
    return crypto.createHash("sha256").update(JSON.stringify(parsed)).digest("hex").slice(0, 24);
  } catch {
    return crypto.createHash("sha256").update(String(configStr)).digest("hex").slice(0, 24);
  }
}

function extractOutboundConfigHash(outboundJsonStr) {
  if (!outboundJsonStr) return "";
  try {
    const parsed = JSON.parse(outboundJsonStr);
    if (typeof parsed?.config === "string") {
      return hashConfigString(parsed.config);
    }
  } catch {}
  return "";
}

function beginImmediateWithRetry(db, maxRetries = 4) {
  for (let attempt = 0; attempt < maxRetries; attempt++) {
    try {
      db.exec("BEGIN IMMEDIATE;");
      return;
    } catch (err) {
      if (!/SQLITE_BUSY|database is locked/i.test(String(err?.message || err)) || attempt + 1 === maxRetries) {
        throw err;
      }
      const sab = new SharedArrayBuffer(4);
      Atomics.wait(new Int32Array(sab), 0, 0, 150 * (attempt + 1));
    }
  }
}

export function createConsistentDbSnapshot(srcDbPath, destDbPath) {
  fs.rmSync(destDbPath, { force: true });
  fs.rmSync(`${destDbPath}-wal`, { force: true });
  fs.rmSync(`${destDbPath}-shm`, { force: true });
  ensureDir(path.dirname(destDbPath));
  const db = new DatabaseSync(srcDbPath, { readOnly: true });
  try {
    db.exec("PRAGMA busy_timeout = 10000;");
    const escaped = destDbPath.replace(/'/g, "''");
    db.exec(`VACUUM INTO '${escaped}';`);
  } finally {
    db.close();
  }
}

function initFreshDbAt(throneExe, throneDir, targetDataDir, outDir) {
  const cfgDir = path.join(targetDataDir, "config");
  ensureDir(cfgDir);
  const dumpDir = path.join(outDir, "throne-dump-init");
  ensureDir(dumpDir);
  execFileSync(throneExe, ["-dump-configs", dumpDir, "-appdata", targetDataDir], {
    cwd: throneDir,
    stdio: "pipe",
    windowsHide: true,
  });
  return path.join(cfgDir, "throne.db");
}

function upsertSetting(db, key, value, { onlyIfMissing = false } = {}) {
  if (onlyIfMissing) {
    db.prepare("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)").run(key, String(value));
    return;
  }
  db.prepare(`
    INSERT INTO settings (key, value) VALUES (?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value
  `).run(key, String(value));
}

function upsertProfile(db, row) {
  db.prepare(`
    INSERT INTO profiles (
      id, type, name, gid, latency, latency_at, dl_speed, ul_speed,
      test_country, ip_out, outbound_json, traffic_dl, traffic_up,
      endpoint_json, service_checks, updated_at
    ) VALUES (
      ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, 0, 0,
      '{}', '', strftime('%s', 'now')
    )
    ON CONFLICT(id) DO UPDATE SET
      type = excluded.type,
      name = excluded.name,
      gid = excluded.gid,
      latency = excluded.latency,
      latency_at = excluded.latency_at,
      dl_speed = excluded.dl_speed,
      ul_speed = excluded.ul_speed,
      test_country = excluded.test_country,
      ip_out = excluded.ip_out,
      outbound_json = excluded.outbound_json,
      updated_at = strftime('%s', 'now')
  `).run(
    row.id,
    row.type,
    row.name,
    row.gid,
    row.latency ?? 0,
    row.latencyAt ?? 0,
    row.dlSpeed ?? "",
    row.ulSpeed ?? "",
    row.testCountry ?? "",
    row.ipOut ?? "",
    row.outboundJson,
  );
}

export function populateThroneDatabase(
  dbPath,
  {
    bench,
    valveCidrs = [],
    candidateById,
    candidateBySig = null,
    orderedNodeIds = null,
    orderedNodes = null,
    routingConfig,
    outDir,
    preserveActiveSession = false,
    gamingConfigRaw = null,
    workConfigRaw = null,
    autoSelectorPoolLimit = 9,
  },
) {
  const lookup = buildCandidateLookup(candidateById);
  if (candidateBySig instanceof Map) {
    for (const [sig, cand] of candidateBySig.entries()) {
      lookup.bySig.set(sig, cand);
    }
  }

  let effectiveEntries;
  if (Array.isArray(orderedNodes)) {
    effectiveEntries = orderedNodes;
  } else if (Array.isArray(orderedNodeIds)) {
    effectiveEntries = orderedNodeIds.map((id) => {
      const stat = (bench.allResults || []).find((r) => r.id === id);
      return stat || { id };
    });
  } else {
    effectiveEntries = (
      Array.isArray(bench.aliveNodes) && bench.aliveNodes.length > 0
        ? bench.aliveNodes
        : (bench.allResults || []).filter(isAliveNodeResult)
    )
      .slice()
      .sort((a, b) => (b.generalScore ?? -Infinity) - (a.generalScore ?? -Infinity));
  }

  assertNoConfigSigMismatches(effectiveEntries, lookup, "throne");

  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA busy_timeout = 10000;");
  db.exec("PRAGMA foreign_keys = ON;");

  const journalRow = db.prepare("PRAGMA journal_mode").get();
  const journalMode = journalRow?.journal_mode || "";

  const managedGroupName = routingConfig.throneGroupName;
  const managedRouteName = routingConfig.throneRouteName;
  const nowSec = Math.floor(Date.now() / 1000);

  try {
    beginImmediateWithRetry(db);

    const rememberRow = db.prepare("SELECT value FROM settings WHERE key = 'remember_id'").get();
    const activeProfileId = rememberRow ? Number(rememberRow.value) : -1;
    const knownManagedIds = readJsonIdSet(db, TOOLKIT_MANAGED_IDS_KEY);

    // 1. Ensure Default group exists (id = 1 in fresh Throne DB)
    let defaultGroup = db.prepare("SELECT id, name, profiles_json FROM groups ORDER BY id ASC LIMIT 1").get();
    if (!defaultGroup) {
      db.prepare("INSERT INTO groups (id, name, profiles_json, route_id) VALUES (1, 'Default', '[]', -1)").run();
      db.prepare("INSERT OR REPLACE INTO groups_order (group_id, display_order) VALUES (1, 1)").run();
      defaultGroup = { id: 1, name: "Default", profiles_json: "[]" };
    }
    const defaultGid = defaultGroup.id;
    const defaultGroupName = defaultGroup.name || "Default";

    // Prevent managed group collision with the primary user group
    if (managedGroupName.trim().toLowerCase() === defaultGroupName.trim().toLowerCase()) {
      throw new Error(
        `Managed group name "${managedGroupName}" collides with primary Throne group "${defaultGroupName}" (#${defaultGid}). Configure a distinct "throneGroupName" in routing.config.json.`,
      );
    }

    // 2. Ensure managed group exists
    let topGroup = db.prepare("SELECT id, name, profiles_json FROM groups WHERE name = ?").get(managedGroupName);
    let topGid;
    if (topGroup) {
      if (topGroup.id === defaultGid) {
        throw new Error(
          `Managed group "${managedGroupName}" resolved to primary group #${defaultGid}. Configure a distinct "throneGroupName" in routing.config.json.`,
        );
      }
      topGid = topGroup.id;
    } else {
      const maxGid = db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM groups").get().m;
      topGid = maxGid + 1;
      db.prepare("INSERT INTO groups (id, name, profiles_json, route_id) VALUES (?, ?, '[]', -1)").run(
        topGid,
        managedGroupName,
      );
      const maxOrder = db.prepare("SELECT COALESCE(MAX(display_order), 0) AS m FROM groups_order").get().m;
      db.prepare("INSERT OR REPLACE INTO groups_order (group_id, display_order) VALUES (?, ?)").run(
        topGid,
        maxOrder + 1,
      );
    }

    // Index existing toolkit-owned profiles in managed group for in-place ID reuse
    // Non-toolkit (user-owned) profiles in the same group are preserved untouched!
    const existingByHash = new Map();
    const existingByBaseName = new Map();
    const existingManagedRows = new Map();
    const preservedUserProfileIds = [];
    const currentGroupRows = db
      .prepare("SELECT id, type, name, gid, outbound_json FROM profiles WHERE gid = ?")
      .all(topGid);
    for (const r of currentGroupRows) {
      if (!isToolkitManagedRow(r, knownManagedIds)) {
        preservedUserProfileIds.push(r.id);
        continue;
      }
      existingManagedRows.set(r.id, r);
      const h = extractOutboundConfigHash(r.outbound_json);
      if (h && !existingByHash.has(h)) existingByHash.set(h, r.id);
      const bn = stripMetricPrefix(r.name);
      if (bn && !existingByBaseName.has(bn)) existingByBaseName.set(bn, r.id);
    }

    let nextProfileId = Math.max(
      db.prepare("SELECT COALESCE(profile_last_id, 0) AS m FROM entity_ids").get()?.m ?? 0,
      db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM profiles").get()?.m ?? 0,
    );
    const allocProfileId = () => {
      nextProfileId += 1;
      return nextProfileId;
    };

    // 3. Upsert verified nodes into managed group IN PLACE
    const reusedIds = new Set();
    const topProfileIds = [];
    const nextManagedIds = new Set();
    let updatedInPlaceCount = 0;
    let insertedCount = 0;
    let removedDeadCount = 0;
    let activeProfilePreservedOffline = false;
    let activeProfileName = "";

    for (const entry of effectiveEntries) {
      const { candidate: c } = resolveCandidateForEntry(entry, lookup);
      const stat = findBenchStat(bench, entry);
      if (!c || !stat) continue;

      const ob = toSingBoxOutbound(c.raw, "proxy");
      if (!ob) continue;
      delete ob.tag;

      const configStr = JSON.stringify(ob);
      const cfgHash = hashConfigString(configStr);
      const baseName = stripMetricPrefix(c.name);
      const cleanName = formatNodeTag(stat, baseName);

      let pid = existingByHash.get(cfgHash);
      if (pid === undefined || reusedIds.has(pid)) {
        const byName = existingByBaseName.get(baseName);
        if (byName !== undefined && !reusedIds.has(byName)) {
          pid = byName;
        } else {
          pid = undefined;
        }
      }

      if (pid !== undefined) {
        reusedIds.add(pid);
        updatedInPlaceCount += 1;
      } else {
        pid = allocProfileId();
        reusedIds.add(pid);
        insertedCount += 1;
      }

      const outboundJson = JSON.stringify({
        name: cleanName,
        type: "custom",
        subtype: "outbound",
        config: configStr,
      });

      upsertProfile(db, {
        id: pid,
        type: "custom",
        name: cleanName,
        gid: topGid,
        latency: Math.round(stat.httpsAvgMs || 0),
        latencyAt: nowSec,
        dlSpeed: stat.dlMbps != null ? `${stat.dlMbps} Mbps` : "",
        ulSpeed: "",
        testCountry: stat.exitCountry || "",
        outboundJson,
      });
      topProfileIds.push(pid);
      nextManagedIds.add(pid);
    }

    // Remove dead/unlisted toolkit-owned profiles from managed group EXCEPT active remember_id
    for (const [oldId, oldRow] of existingManagedRows.entries()) {
      if (reusedIds.has(oldId)) continue;
      if (oldId === activeProfileId) {
        activeProfilePreservedOffline = true;
        const offlineName = oldRow.name.startsWith("[OFFLINE] ")
          ? oldRow.name
          : `[OFFLINE] ${stripMetricPrefix(oldRow.name)}`;
        db.prepare(
          "UPDATE profiles SET name = ?, latency = -1, updated_at = strftime('%s', 'now') WHERE id = ?",
        ).run(offlineName, oldId);
        topProfileIds.push(oldId);
        nextManagedIds.add(oldId);
        continue;
      }
      db.prepare("DELETE FROM profiles WHERE id = ?").run(oldId);
      removedDeadCount += 1;
    }

    const finalManagedGroupOrder = [...topProfileIds, ...preservedUserProfileIds];
    db.prepare("UPDATE groups SET profiles_json = ?, updated_at = strftime('%s', 'now') WHERE id = ?").run(
      JSON.stringify(finalManagedGroupOrder),
      topGid,
    );
    upsertSetting(db, TOOLKIT_MANAGED_IDS_KEY, JSON.stringify([...nextManagedIds]));

    // 4. Upsert Gaming + Work CustomFullConfig + Native AutoSelector into Default group IN PLACE
    const existingDefaultRows = db
      .prepare("SELECT id, type, name FROM profiles WHERE gid = ?")
      .all(defaultGid);

    const findExistingDefaultId = (name, typeFilter = null) => {
      const match = existingDefaultRows.find(
        (r) => r.name === name && (!typeFilter || r.type === typeFilter),
      );
      return match ? match.id : null;
    };

    const managedDefaultIds = [];
    let gamingProfileId = -1;
    let workProfileId = -1;

    for (const item of MANAGED_DEFAULT_PROFILES) {
      const cfgRaw =
        item.role === "gaming" && gamingConfigRaw != null
          ? gamingConfigRaw
          : item.role === "work" && workConfigRaw != null
            ? workConfigRaw
            : fs.readFileSync(path.join(outDir, item.file), "utf8");
      const cfgMinified = JSON.stringify(JSON.parse(cfgRaw));

      const existingId = findExistingDefaultId(item.name, "custom");
      const pid = existingId ?? allocProfileId();
      if (item.role === "gaming") gamingProfileId = pid;
      if (item.role === "work") workProfileId = pid;

      const outboundJson = JSON.stringify({
        name: item.name,
        type: "custom",
        subtype: "fullconfig",
        config: cfgMinified,
      });

      upsertProfile(db, {
        id: pid,
        type: "custom",
        name: item.name,
        gid: defaultGid,
        outboundJson,
      });
      managedDefaultIds.push(pid);
    }

    const aliveProfileIds = activeProfilePreservedOffline
      ? topProfileIds.filter((id) => id !== activeProfileId)
      : topProfileIds;
    const autoPoolIds = aliveProfileIds.slice(0, autoSelectorPoolLimit);

    const existingAutoId = findExistingDefaultId(AUTO_SELECTOR_NAME, "autoselector");
    const autoSelectorId = existingAutoId ?? allocProfileId();
    const autoSelectorJson = JSON.stringify({
      name: AUTO_SELECTOR_NAME,
      type: "autoselector",
      gids: [topGid],
      gid: topGid,
      name_filter: "",
      country_filter: "",
      build_limit: Math.max(1, Math.min(autoPoolIds.length || 1, autoSelectorPoolLimit)),
      test_url: "https://www.gstatic.com/generate_204",
      connectivity_url: "",
      interval_sec: 180,
      tolerance_ms: 30,
      max_rtt_ms: 0,
      expected: 1,
      interrupt_on_switch: true,
      balance: false,
      balance_mode: "rotate",
      strategy: "latency",
      tiers: [],
      passive: false,
      pool: autoPoolIds,
      pool_ranked_at: nowSec,
      pinned_id: -1,
      last_built: autoPoolIds,
      last_built_at: nowSec,
      history: [],
    });

    upsertProfile(db, {
      id: autoSelectorId,
      type: "autoselector",
      name: AUTO_SELECTOR_NAME,
      gid: defaultGid,
      outboundJson: autoSelectorJson,
    });
    managedDefaultIds.push(autoSelectorId);

    const managedDefaultSet = new Set(managedDefaultIds);
    const existingDefaultOrder = JSON.parse(defaultGroup.profiles_json || "[]").filter(
      (id) => !managedDefaultSet.has(id),
    );
    const validUserDefaultIds = existingDefaultOrder.filter((id) =>
      Boolean(db.prepare("SELECT 1 FROM profiles WHERE id = ?").get(id)),
    );
    const mergedDefaultOrder = [...managedDefaultIds, ...validUserDefaultIds];
    db.prepare("UPDATE groups SET profiles_json = ?, updated_at = strftime('%s', 'now') WHERE id = ?").run(
      JSON.stringify(mergedDefaultOrder),
      defaultGid,
    );

    // 5. Create/update native RouteProfile (guard against overwriting foreign user routes)
    const knownRouteRow = db.prepare("SELECT value FROM settings WHERE key = ?").get(TOOLKIT_MANAGED_ROUTE_KEY);
    const knownRouteId = knownRouteRow ? Number(knownRouteRow.value) : null;
    let routeRow = db.prepare("SELECT id FROM route_profiles WHERE name = ?").get(managedRouteName);
    let routeId;
    if (routeRow) {
      routeId = routeRow.id;
      const existingRuleNames = db
        .prepare("SELECT name FROM route_rules WHERE route_profile_id = ?")
        .all(routeId)
        .map((r) => r.name);
      const isToolkitOwnedRoute =
        knownRouteId === routeId ||
        (existingRuleNames.length > 0 && existingRuleNames.every((n) => TOOLKIT_ROUTE_RULE_NAMES.has(n)));
      if (!isToolkitOwnedRoute) {
        throw new Error(
          `Route profile "${managedRouteName}" (#${routeId}) contains user-defined rules not owned by throne-sdr-toolkit. Choose a distinct "throneRouteName" in routing.config.json to avoid overwriting it.`,
        );
      }
      db.prepare("DELETE FROM route_rules WHERE route_profile_id = ?").run(routeId);
    } else {
      const maxRid = db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM route_profiles").get().m;
      routeId = maxRid + 1;
      db.prepare(`
        INSERT INTO route_profiles (
          id, name, default_outbound_id, is_raw, raw_route, prevent_modifications,
          is_remote, remote_url, auto_update, remote_last_update,
          endpoint_profile_ids, inner_hop_endpoint_ids, dns_json, custom_dns,
          source_gid, remote_rules, display_order
        ) VALUES (?, ?, -1, 0, '', 0, 0, '', 0, 0, '[]', '[]', '', 0, -1, '[]', ?)
      `).run(routeId, managedRouteName, routeId);
    }
    upsertSetting(db, TOOLKIT_MANAGED_ROUTE_KEY, String(routeId));

    const insertRule = db.prepare(`
      INSERT INTO route_rules (
        route_profile_id, rule_order, name, type,
        ip_cidr_json, ip_is_private, process_name_json, process_path_regex_json,
        domain_json, domain_suffix_json, rule_set_json, outbound_id, action, disabled
      ) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, -2, 'route', 0)
    `);

    let ruleOrder = 0;
    insertRule.run(
      routeId,
      ruleOrder++,
      "LAN & Private IPs Direct",
      JSON.stringify(routingConfig.excludeCidrs),
      1,
      "[]",
      "[]",
      "[]",
      "[]",
      "[]",
    );

    if (valveCidrs.length > 0) {
      insertRule.run(
        routeId,
        ruleOrder++,
        "Valve SDR (Deadlock/CS2/Dota2) L3 TUN Bypass",
        JSON.stringify(valveCidrs),
        0,
        "[]",
        "[]",
        "[]",
        "[]",
        "[]",
      );
    }

    if (routingConfig.directProcessNames.length > 0 || routingConfig.directProcessPathRegex.length > 0) {
      insertRule.run(
        routeId,
        ruleOrder++,
        "Direct Processes (Valve/Steam & Custom)",
        "[]",
        0,
        JSON.stringify(routingConfig.directProcessNames),
        JSON.stringify(routingConfig.directProcessPathRegex),
        "[]",
        "[]",
        "[]",
      );
    }

    const directDomains = routingConfig.directDomains;
    const directDomainSuffixes = routingConfig.directDomainSuffixes;
    const directRuleSetTags = routingConfig.ruleSets
      .filter((rs) => rs.outbound === "direct")
      .map((rs) => rs.tag);

    if (directDomains.length > 0 || directDomainSuffixes.length > 0 || directRuleSetTags.length > 0) {
      insertRule.run(
        routeId,
        ruleOrder++,
        "Direct Domains & Rule Sets",
        "[]",
        0,
        "[]",
        "[]",
        JSON.stringify(directDomains),
        JSON.stringify(directDomainSuffixes),
        JSON.stringify(directRuleSetTags),
      );
    }

    // 6. Update entity_ids monotonically
    const maxGroupId = db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM groups").get().m;
    const maxRouteId = db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM route_profiles").get().m;
    db.prepare(`
      UPDATE entity_ids
      SET profile_last_id = MAX(profile_last_id, ?),
          group_last_id = MAX(group_last_id, ?),
          route_profile_last_id = MAX(route_profile_last_id, ?)
    `).run(nextProfileId, maxGroupId, maxRouteId);

    // 7. Apply global settings safely without clobbering active live session state
    const activeStillExists =
      activeProfileId > 0 &&
      Boolean(db.prepare("SELECT 1 FROM profiles WHERE id = ?").get(activeProfileId));

    const vpnPrivateRanges = [
      ...new Set([
        ...DEFAULT_PRIVATE_CIDRS,
        ...routingConfig.excludeCidrs,
        ...DEFAULT_THRONE_EXTRA_PRIVATE_RANGES,
      ]),
    ];

    const optimalDefaults = {
      vpn_mtu: "1420",
      enable_tun_routing: "true",
      vpn_strict_route: "false",
      disable_private_range_bypass: "false",
      vpn_private_ranges: JSON.stringify(vpnPrivateRanges),
      dns_optimistic: "true",
      dns_query_timeout: "3s",
      direct_dns: routingConfig.directDnsThroneUrl,
      direct_dns_disable_ipv6: "true",
      remote_dns: routingConfig.remoteDnsThroneUrl,
      remote_dns_disable_ipv6: "true",
      log_level: "warn",
    };

    for (const [k, v] of Object.entries(optimalDefaults)) {
      upsertSetting(db, k, v, { onlyIfMissing: preserveActiveSession });
    }

    if (!preserveActiveSession) {
      upsertSetting(db, "current_route_id", String(routeId));
      upsertSetting(db, "current_group", String(defaultGid));
      upsertSetting(db, "remember_enable", "false");
      upsertSetting(db, "remember_id", String(gamingProfileId));
    } else {
      upsertSetting(db, "current_route_id", String(routeId), { onlyIfMissing: true });
      if (!activeStillExists && activeProfileId <= 0) {
        upsertSetting(db, "remember_id", String(gamingProfileId), { onlyIfMissing: true });
      }
    }

    db.exec("COMMIT;");
    const integrity = db.prepare("PRAGMA integrity_check").get()?.integrity_check;
    if (integrity !== "ok") {
      throw new Error(`SQLite integrity_check failed: ${integrity}`);
    }

    const finalRememberId = Number(
      db.prepare("SELECT value FROM settings WHERE key = 'remember_id'").get()?.value ?? -1,
    );
    const activeRow =
      finalRememberId > 0
        ? db.prepare("SELECT name FROM profiles WHERE id = ?").get(finalRememberId)
        : null;
    activeProfileName = activeRow?.name || "";

    return {
      dbPath,
      journalMode,
      dbStatus: "DB COMMITTED",
      preserveActiveSession,
      activeProfileIdPreserved: finalRememberId,
      activeProfileNamePreserved: activeProfileName,
      activeProfilePreservedOffline,
      defaultGroupId: defaultGid,
      defaultGroupName,
      topGroupId: topGid,
      topGroupName: managedGroupName,
      preservedUserProfileCount: preservedUserProfileIds.length,
      routeProfileId: routeId,
      gamingProfileId,
      workProfileId,
      autoSelectorProfileId: autoSelectorId,
      topNodeCount: topProfileIds.length,
      updatedInPlaceCount,
      insertedCount,
      removedDeadCount,
      valveCidrCount: valveCidrs.length,
      integrityCheck: integrity,
    };
  } catch (err) {
    try {
      db.exec("ROLLBACK;");
    } catch {}
    throw err;
  } finally {
    db.close();
  }
}

export function installThroneProfiles({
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
  allNodes = false,
  verifyDump = true,
  targetDataDir = null,
  preserveActiveSession = null,
} = {}) {
  const resolvedOut = resolveOutDir(outDir);
  const { config: routingConfig } = loadRoutingConfig(configPath, {
    directDns,
    includeRegex,
    excludeRegex,
  });

  const resolvedThroneDir = findThroneDir(throneDir);
  if (!resolvedThroneDir) {
    throw new Error(
      "Throne directory not found. Extract Throne 1.4.5+ into ./runtime/Throne or pass --throne-dir / THRONE_SDR_THRONE_DIR.",
    );
  }
  const throneExe = path.join(resolvedThroneDir, "Throne.exe");
  if (!fs.existsSync(throneExe)) {
    throw new Error(`Throne.exe not found at ${throneExe}`);
  }

  const benchPath = path.join(resolvedOut, "benchmark-latest.json");
  const gamingPath = path.join(resolvedOut, "singbox-gaming.json");
  const workPath = path.join(resolvedOut, "singbox-work.json");
  const valveTxtPath = path.join(resolvedOut, "valve-sdr-cidrs.txt");

  if (!fs.existsSync(benchPath)) {
    throw new Error(`Missing benchmark report: ${benchPath}. Run "npm run bench" (then "npm run build") first.`);
  }
  for (const required of [gamingPath, workPath]) {
    if (!fs.existsSync(required)) {
      throw new Error(`Missing generated config: ${required}. Run "npm run build" first.`);
    }
  }

  const bench = JSON.parse(fs.readFileSync(benchPath, "utf8"));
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

  let orderedNodes;
  if (allNodes) {
    orderedNodes = (
      Array.isArray(bench.aliveNodes) && bench.aliveNodes.length > 0
        ? bench.aliveNodes
        : (bench.allResults || []).filter(isAliveNodeResult)
    )
      .slice()
      .sort((a, b) => (b.generalScore ?? -Infinity) - (a.generalScore ?? -Infinity));
  } else {
    const topDiscord = (bench.topDiscordNodes || []).slice(0, topLimit);
    const topGeneral = (bench.topGeneralAllNodes || []).slice(0, topLimit);
    const topVless = selectTopVlessNodes(bench, topLimit);

    orderedNodes = [];
    const seen = new Set();
    for (const n of [...topDiscord, ...topGeneral, ...topVless]) {
      const key = n.configSig ? `sig:${n.configSig}` : `id:${n.id}`;
      if (!seen.has(key)) {
        seen.add(key);
        orderedNodes.push(n);
      }
    }
  }

  const effectiveDataDir = targetDataDir || resolvedThroneDir;
  const dbPath = path.join(effectiveDataDir, "config", "throne.db");
  if (!fs.existsSync(dbPath)) {
    initFreshDbAt(throneExe, resolvedThroneDir, effectiveDataDir, resolvedOut);
  }

  const throneRunning = isThroneRunning();
  const effectivePreserve = preserveActiveSession ?? throneRunning;

  const summary = populateThroneDatabase(dbPath, {
    bench,
    valveCidrs,
    candidateById: lookup.byId,
    candidateBySig: lookup.bySig,
    orderedNodes,
    routingConfig,
    outDir: resolvedOut,
    preserveActiveSession: effectivePreserve,
  });
  summary.throneRunning = throneRunning;

  if (verifyDump) {
    try {
      // Atomic WAL-safe online snapshot via SQLite VACUUM INTO (avoids contending with a live GUI lock)
      const verifyDataDir = path.join(resolvedOut, "throne-verify-copy");
      const verifyCfgDir = path.join(verifyDataDir, "config");
      fs.rmSync(verifyDataDir, { recursive: true, force: true });
      ensureDir(verifyCfgDir);
      createConsistentDbSnapshot(dbPath, path.join(verifyCfgDir, "throne.db"));

      const dumpDir = path.join(resolvedOut, "throne-dump-verify");
      fs.rmSync(dumpDir, { recursive: true, force: true });
      ensureDir(dumpDir);

      execFileSync(throneExe, ["-dump-configs", dumpDir, "-appdata", verifyDataDir], {
        cwd: resolvedThroneDir,
        stdio: "pipe",
        windowsHide: true,
      });

      const manifestPath = path.join(dumpDir, "manifest.json");
      const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      const errors = [];

      for (const p of manifest.profiles || []) {
        if (p.config?.error) errors.push(`profile #${p.id} (${p.name}) config: ${p.config.error}`);
        if (p.tun?.error) errors.push(`profile #${p.id} (${p.name}) tun: ${p.tun.error}`);
      }
      for (const r of manifest.routes || []) {
        if (r.error) errors.push(`route #${r.id} (${r.name}): ${r.error}`);
      }

      const autoTunPath = path.join(dumpDir, `profile-${summary.autoSelectorProfileId}.tun.json`);
      let nativeTunValveExcludeCount = 0;
      if (fs.existsSync(autoTunPath)) {
        const rawAuto = JSON.parse(fs.readFileSync(autoTunPath, "utf8"));
        const autoTun = rawAuto.singbox || rawAuto;
        const tunIn = (autoTun.inbounds || []).find((i) => i.type === "tun");
        const excl = tunIn?.route_exclude_address || [];
        nativeTunValveExcludeCount = valveCidrs.filter((c) => excl.includes(c)).length;
      }

      const sbExe = findSingBoxExe(singBoxExe);
      const singBoxChecked = [];
      if (sbExe) {
        for (const pid of [summary.gamingProfileId, summary.workProfileId]) {
          const dumped = path.join(dumpDir, `profile-${pid}.tun.json`);
          if (fs.existsSync(dumped)) {
            const raw = JSON.parse(fs.readFileSync(dumped, "utf8"));
            const inner = raw.singbox || raw;
            const tmpCheck = path.join(dumpDir, `check-${pid}.json`);
            fs.writeFileSync(tmpCheck, JSON.stringify(inner, null, 2), "utf8");
            execFileSync(sbExe, ["check", "-c", tmpCheck], { stdio: "pipe", windowsHide: true });
            singBoxChecked.push(pid);
          }
        }
      }

      summary.verification = {
        status: errors.length === 0 ? "PASS" : "FAILED",
        dumpedProfiles: (manifest.profiles || []).length,
        dumpedRoutes: (manifest.routes || []).length,
        errors,
        nativeTunValveExcludeCount,
        singBoxCheckedProfileIds: singBoxChecked,
      };

      if (errors.length > 0) {
        const verifyErr = new Error(
          `DB COMMITTED & INTEGRITY PASS, but Throne -dump-configs VERIFY FAILED:\n${errors.join("\n")}`,
        );
        verifyErr.dbCommitted = true;
        verifyErr.summary = summary;
        throw verifyErr;
      }
    } catch (err) {
      if (err?.dbCommitted) throw err;
      const wrapped = new Error(
        `DB COMMITTED & INTEGRITY PASS, but post-commit verification FAILED: ${err?.message || err}`,
      );
      wrapped.dbCommitted = true;
      wrapped.summary = summary;
      throw wrapped;
    }
  } else {
    summary.verification = { status: "SKIPPED (--no-verify)" };
  }

  return summary;
}
