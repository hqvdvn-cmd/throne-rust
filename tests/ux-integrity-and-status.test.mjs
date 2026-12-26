import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { computeUdpStats, scoreNode } from "../src/benchmark.mjs";
import { scanContentForLeaks } from "../src/check-leaks.mjs";
import { parseCliArgs, runCli, validateCommandFlags } from "../src/cli.mjs";
import { formatDoctorReport, runDoctor } from "../src/doctor.mjs";
import { buildSingBoxConfig, generateAllConfigs } from "../src/generate-configs.mjs";
import { HOURLY_LAST_RUN_FILE, HOURLY_LOG_FILE, HOURLY_STATE_FILE, runHourlyCheck } from "../src/hourly-check.mjs";
import {
  classifyUdpQuality,
  formatNodeTag,
  parseProxyUriList,
  stripMetricPrefix,
} from "../src/node-parser.mjs";
import { detectPhysicalInterface, REPO_ROOT } from "../src/paths.mjs";
import { mergeRoutingConfig } from "../src/routing-config.mjs";
import {
  buildSchedulerForwardArgs,
  getScheduledTaskStatus,
  installScheduledTask,
  parseSchtasksListOutput,
} from "../src/scheduler.mjs";
import { collectStatus, formatScheduleStatusReport, formatStatusReport } from "../src/status.mjs";
import { renderStatusHtml } from "../src/status-html.mjs";
import { populateThroneDatabase } from "../src/throne-db.mjs";
import { createProgressReporter, renderTable } from "../src/ui.mjs";

function createTestThroneDb(dbPath) {
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT, profiles_json TEXT, route_id INTEGER, updated_at INTEGER);
    CREATE TABLE groups_order (group_id INTEGER PRIMARY KEY, display_order INTEGER);
    CREATE TABLE profiles (
      id INTEGER PRIMARY KEY, type TEXT, name TEXT, gid INTEGER,
      latency INTEGER, latency_at INTEGER, dl_speed TEXT, ul_speed TEXT,
      test_country TEXT, ip_out TEXT, outbound_json TEXT,
      traffic_dl INTEGER, traffic_up INTEGER, endpoint_json TEXT,
      service_checks TEXT, updated_at INTEGER
    );
    CREATE TABLE route_profiles (
      id INTEGER PRIMARY KEY, name TEXT, default_outbound_id INTEGER, is_raw INTEGER,
      raw_route TEXT, prevent_modifications INTEGER, is_remote INTEGER, remote_url TEXT,
      auto_update INTEGER, remote_last_update INTEGER, endpoint_profile_ids TEXT,
      inner_hop_endpoint_ids TEXT, dns_json TEXT, custom_dns INTEGER,
      source_gid INTEGER, remote_rules TEXT, display_order INTEGER
    );
    CREATE TABLE route_rules (
      route_profile_id INTEGER, rule_order INTEGER, name TEXT, type INTEGER,
      ip_cidr_json TEXT, ip_is_private INTEGER, process_name_json TEXT,
      process_path_regex_json TEXT, domain_json TEXT, domain_suffix_json TEXT,
      rule_set_json TEXT, outbound_id INTEGER, action TEXT, disabled INTEGER
    );
    CREATE TABLE entity_ids (profile_last_id INTEGER, group_last_id INTEGER, route_profile_last_id INTEGER);
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
    INSERT INTO entity_ids VALUES (0, 0, 0);
  `);
  db.close();
}

const URI_VLESS_A =
  "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=vless-a.example.com&fp=chrome&pbk=REPLACE_ME_A&sid=aaaa&type=tcp&packetEncoding=xudp#EU-DE-Vless";
const URI_HY2_B =
  "hysteria2://REPLACE_ME_B@198.51.100.20:30443/?sni=hy2-b.example.com#EU-FI-Hy2";
const URI_VLESS_MODIFIED =
  "vless://00000000-0000-0000-0000-000000000000@203.0.113.99:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=vless-new.example.com&fp=chrome&pbk=REPLACE_ME_NEW&sid=bbbb&type=tcp&packetEncoding=xudp#EU-DE-Vless";

test("configSig matching preserves winner across row reordering and throws on node substitution", () => {
  const original = parseProxyUriList([URI_VLESS_A, URI_HY2_B].join("\n")).candidates;
  const vlessOrig = original[0];
  const hy2Orig = original[1];
  assert.equal(vlessOrig.id, 1);
  assert.equal(vlessOrig.type, "vless");

  // Reorder rows: Hy2 is now id=1, VLESS is now id=2, but configSig stays identical
  const reordered = parseProxyUriList([URI_HY2_B, URI_VLESS_A].join("\n")).candidates;
  const reorderedById = new Map(reordered.map((c) => [c.id, c]));
  assert.equal(reorderedById.get(1).type, "hysteria2");

  const winnerEntry = {
    id: vlessOrig.id,
    type: vlessOrig.type,
    name: vlessOrig.name,
    configSig: vlessOrig.configSig,
    httpsOk: 4,
    httpsAvgMs: 42,
    dlMbps: 95,
    udp: { ok: 16, sent: 16, lossPct: 0, jitterMs: 1.4 },
    generalScore: 150,
    discordScore: 180,
  };

  const cfg = buildSingBoxConfig({
    preset: "gaming",
    topDiscordNodes: [winnerEntry],
    topGeneralNodes: [winnerEntry],
    topVlessNodes: [winnerEntry],
    candidateById: reorderedById,
  });

  const proxyAuto = cfg.outbounds.find((o) => o.tag === "proxy-auto");
  assert.deepEqual(proxyAuto.outbounds, ["vless-2"]);
  const resolvedOb = cfg.outbounds.find((o) => o.tag === "vless-2");
  assert.equal(resolvedOb.type, "vless");
  assert.equal(resolvedOb.server, "203.0.113.10");

  // Now replace the VLESS node with a different endpoint at the same position -> configSig mismatch must throw!
  const replaced = parseProxyUriList([URI_VLESS_MODIFIED, URI_HY2_B].join("\n")).candidates;
  const replacedById = new Map(replaced.map((c) => [c.id, c]));
  assert.throws(
    () =>
      buildSingBoxConfig({
        preset: "gaming",
        topDiscordNodes: [winnerEntry],
        topGeneralNodes: [winnerEntry],
        topVlessNodes: [winnerEntry],
        candidateById: replacedById,
      }),
    /configSig/i,
  );

  // Also verify generateAllConfigs and populateThroneDatabase reject diverged configSig
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-sig-"));
  try {
    const outDir = path.join(tmpDir, "out");
    fs.mkdirSync(outDir, { recursive: true });
    const nodesPath = path.join(tmpDir, "nodes.txt");
    fs.writeFileSync(nodesPath, [URI_VLESS_MODIFIED, URI_HY2_B].join("\n"), "utf8");
    const bench = {
      benchmarkedAtUtc: "2026-06-01T10:00:00.000Z",
      topDiscordNodes: [winnerEntry],
      topGeneralAllNodes: [winnerEntry],
      topGeneralVlessNodes: [winnerEntry],
      aliveNodes: [winnerEntry],
      allResults: [winnerEntry],
    };
    fs.writeFileSync(path.join(outDir, "benchmark-latest.json"), JSON.stringify(bench), "utf8");

    assert.throws(
      () => generateAllConfigs({ input: nodesPath, outDir, singBoxExe: path.join(tmpDir, "missing.exe") }),
      /configSig/i,
    );

    const dbPath = path.join(tmpDir, "throne.db");
    createTestThroneDb(dbPath);
    assert.throws(
      () =>
        populateThroneDatabase(dbPath, {
          bench,
          candidateById: replacedById,
          routingConfig: mergeRoutingConfig({}),
          outDir,
          gamingConfigRaw: "{}",
          workConfigRaw: "{}",
        }),
      /configSig/i,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("all --no-db skips Throne DB installation completely and flag validator rejects incompatible combinations", async () => {
  let throneCalls = 0;
  const outChunks = [];
  const origWrite = process.stdout.write;
  process.stdout.write = (chunk) => {
    outChunks.push(String(chunk));
    return true;
  };
  try {
    const res = await runCli(["all", "--no-db", "--json"], {
      skipPreflight: true,
      updateValveSdrRules: async () => ({
        meta: { uniqueRelayIps: 10, totalCidrs: 3, compiledSrs: true },
      }),
      runBenchmark: async () => ({
        benchmarkedAtUtc: "2026-06-01T10:00:00.000Z",
        candidatesTested: 2,
        testedCount: 2,
        aliveCount: 2,
        deadCount: 0,
      }),
      generateAllConfigs: () => ({
        checks: { gaming: "PASS", work: "PASS" },
        nodeCount: 2,
        aliveTotal: 2,
        vlessCount: 1,
        valveCidrCount: 3,
      }),
      installThroneProfiles: () => {
        throneCalls += 1;
        return {};
      },
    });
    assert.equal(res.exitCode, 0);
    assert.equal(throneCalls, 0);
    const parsed = JSON.parse(outChunks.join(""));
    assert.equal(parsed.dbSkipped, true);
    assert.equal(parsed.dbSkipReason, "--no-db");
    assert.equal(parsed.throne, null);
  } finally {
    process.stdout.write = origWrite;
  }

  // Flag validation matrix
  assert.throws(() => validateCommandFlags("bench", parseCliArgs(["bench", "--hourly", "--full"]).opts), /Incompatible/i);
  assert.throws(() => validateCommandFlags("throne", parseCliArgs(["throne", "--no-db"]).opts), /Incompatible/i);
  assert.throws(() => validateCommandFlags("build", parseCliArgs(["build", "--html"]).opts), /Incompatible/i);
  assert.throws(() => validateCommandFlags("bench", parseCliArgs(["bench", "--interval", "PT1H"]).opts), /Incompatible/i);
  assert.throws(() => validateCommandFlags("status", parseCliArgs(["status", "--raw"]).opts), /Incompatible/i);
});

test("populateThroneDatabase protects Default group collision, user profiles, foreign routes, and avoids double prefixes", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-protect-"));
  try {
    const dbPath = path.join(tmpDir, "throne.db");
    createTestThroneDb(dbPath);

    // Seed Default group + managed group with a user-owned VLESS profile + a foreign user route
    const db = new DatabaseSync(dbPath);
    db.prepare("INSERT INTO groups (id, name, profiles_json, route_id) VALUES (1, 'Default', '[]', -1)").run();
    db.prepare("INSERT INTO groups (id, name, profiles_json, route_id) VALUES (2, 'SDR Toolkit', '[500]', -1)").run();
    db.prepare("INSERT INTO groups_order VALUES (1, 1), (2, 2)").run();
    db.prepare(`
      INSERT INTO profiles (
        id, type, name, gid, latency, latency_at, dl_speed, ul_speed,
        test_country, ip_out, outbound_json, traffic_dl, traffic_up,
        endpoint_json, service_checks, updated_at
      ) VALUES (500, 'vless', 'My Personal Server', 2, 0, 0, '', '', '', '', '{"type":"vless"}', 12345, 6789, '{}', '', 0)
    `).run();
    db.prepare(`
      INSERT INTO route_profiles (
        id, name, default_outbound_id, is_raw, raw_route, prevent_modifications,
        is_remote, remote_url, auto_update, remote_last_update,
        endpoint_profile_ids, inner_hop_endpoint_ids, dns_json, custom_dns,
        source_gid, remote_rules, display_order
      ) VALUES (9, 'Foreign Route', -1, 0, '', 0, 0, '', 0, 0, '[]', '[]', '', 0, -1, '[]', 9)
    `).run();
    db.prepare(`
      INSERT INTO route_rules VALUES (9, 0, 'My Custom User Rule', 0, '[]', 0, '[]', '[]', '[]', '[]', '[]', -2, 'route', 0)
    `).run();
    db.prepare(`
      INSERT INTO route_profiles (
        id, name, default_outbound_id, is_raw, raw_route, prevent_modifications,
        is_remote, remote_url, auto_update, remote_last_update,
        endpoint_profile_ids, inner_hop_endpoint_ids, dns_json, custom_dns,
        source_gid, remote_rules, display_order
      ) VALUES (10, 'Empty Collision', -1, 0, '', 0, 0, '', 0, 0, '[]', '[]', '', 0, -1, '[]', 10)
    `).run();
    db.prepare("UPDATE entity_ids SET profile_last_id = 500, group_last_id = 2, route_profile_last_id = 9").run();
    db.close();

    const parsed = parseProxyUriList(
      "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=de.example.com&fp=chrome&pbk=REPLACE_ME_1&type=tcp&packetEncoding=xudp#%5B95Mbps%7CUDP%201.5ms%5D%20%5BDE%5D%20Frankfurt",
    );
    const cand = parsed.candidates[0];
    const candidateById = new Map([[cand.id, cand]]);
    const bench = {
      aliveNodes: [
        {
          id: cand.id,
          configSig: cand.configSig,
          name: cand.name,
          type: "vless",
          alive: true,
          httpsAvgMs: 42,
          dlMbps: 95,
          exitCountry: "DE",
          udp: { ok: 16, sent: 16, lossPct: 0, jitterMs: 1.5 },
          generalScore: 150,
        },
      ],
      allResults: [
        {
          id: cand.id,
          configSig: cand.configSig,
          name: cand.name,
          type: "vless",
          alive: true,
          httpsAvgMs: 42,
          dlMbps: 95,
          exitCountry: "DE",
          udp: { ok: 16, sent: 16, lossPct: 0, jitterMs: 1.5 },
          generalScore: 150,
        },
      ],
    };

    // 1. Default group name collision must throw
    assert.throws(
      () =>
        populateThroneDatabase(dbPath, {
          bench,
          candidateById,
          routingConfig: mergeRoutingConfig({ throneGroupName: "Default" }),
          outDir: tmpDir,
          gamingConfigRaw: "{}",
          workConfigRaw: "{}",
        }),
      /collides with primary Throne group/i,
    );

    // 2. Foreign route collision must throw
    assert.throws(
      () =>
        populateThroneDatabase(dbPath, {
          bench,
          candidateById,
          routingConfig: mergeRoutingConfig({ throneRouteName: "Foreign Route" }),
          outDir: tmpDir,
          gamingConfigRaw: "{}",
          workConfigRaw: "{}",
        }),
      /user-defined rules/i,
    );

    // An unknown empty route is still a collision and must not be silently taken over.
    assert.throws(
      () =>
        populateThroneDatabase(dbPath, {
          bench,
          candidateById,
          routingConfig: mergeRoutingConfig({ throneRouteName: "Empty Collision" }),
          outDir: tmpDir,
          gamingConfigRaw: "{}",
          workConfigRaw: "{}",
        }),
      /user-defined rules|not owned/i,
    );

    // 4. Normal update preserves user profile #500, avoids double prefixes, preserves [DE] tag, clears ul_speed
    const r1 = populateThroneDatabase(dbPath, {
      bench,
      candidateById,
      routingConfig: mergeRoutingConfig({}),
      outDir: tmpDir,
      gamingConfigRaw: "{}",
      workConfigRaw: "{}",
    });
    assert.equal(r1.preservedUserProfileCount, 1);

    // Run a second time to verify full idempotency (no double prefixes, same profile ID)
    const r2 = populateThroneDatabase(dbPath, {
      bench,
      candidateById,
      routingConfig: mergeRoutingConfig({}),
      outDir: tmpDir,
      gamingConfigRaw: "{}",
      workConfigRaw: "{}",
    });
    assert.equal(r2.updatedInPlaceCount, 1);
    assert.equal(r2.insertedCount, 0);

    const checkDb = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const userRow = checkDb.prepare("SELECT id, name, traffic_dl FROM profiles WHERE id = 500").get();
      assert.equal(userRow.name, "My Personal Server");
      assert.equal(userRow.traffic_dl, 12345);

      const managedRow = checkDb
        .prepare("SELECT name, ul_speed FROM profiles WHERE gid = 2 AND id != 500")
        .get();
      assert.equal(managedRow.name, "[A 95M | JIT 1.5ms] [DE] Frankfurt");
      assert.equal(managedRow.ul_speed, "");
    } finally {
      checkDb.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("honest UDP stats, grading, formatting, and stripMetricPrefix never produce false UDP 0ms or Grade A", () => {
  // 1 of 10 UDP packets received -> 90% loss, jitter MUST be null (never 0)
  const oneOfTen = computeUdpStats([45.2], 10);
  assert.equal(oneOfTen.ok, 1);
  assert.equal(oneOfTen.sent, 10);
  assert.equal(oneOfTen.lossPct, 90);
  assert.equal(oneOfTen.jitterMs, null);

  const qOneOfTen = classifyUdpQuality({ udp: oneOfTen });
  assert.equal(qOneOfTen.grade, "C");
  assert.equal(qOneOfTen.reliable, false);
  const tagOneOfTen = formatNodeTag({ dlMbps: 95, httpsAvgMs: 42, udp: oneOfTen }, "EU-DE-1");
  assert.ok(!tagOneOfTen.includes("0ms"), `Must not show 0ms: ${tagOneOfTen}`);
  assert.ok(!tagOneOfTen.startsWith("[A "), `Must not be Grade A: ${tagOneOfTen}`);
  assert.ok(tagOneOfTen.includes("LOSS 90%"));

  // High loss (50%) even with low jitter must NOT be Grade A or B
  const highLoss = classifyUdpQuality({ udp: { ok: 5, sent: 10, lossPct: 50, jitterMs: 1.1 } });
  assert.equal(highLoss.grade, "C");
  assert.equal(highLoss.reliable, false);

  // Total UDP loss -> noUDP + explicit HTTPS label
  const noUdp = computeUdpStats([], 10);
  const qNoUdp = classifyUdpQuality({ udp: noUdp });
  assert.equal(qNoUdp.grade, "noUDP");
  const tagNoUdp = formatNodeTag({ dlMbps: 88, httpsAvgMs: 49, udp: noUdp }, "[DE] Berlin");
  assert.equal(tagNoUdp, "[noUDP 88M | HTTPS 49ms] [DE] Berlin");

  // Score penalizes 1/10 UDP heavily
  const goodScore = scoreNode({ httpsOk: 2, httpsAvgMs: 42, dlMbps: 95, udp: { ok: 10, sent: 10, lossPct: 0, p95Ms: 46, jitterMs: 1.2 } });
  const fakeZeroScore = scoreNode({ httpsOk: 2, httpsAvgMs: 42, dlMbps: 95, udp: { ok: 1, sent: 10, lossPct: 90, p95Ms: 45, jitterMs: 0 } });
  assert.ok(goodScore.discordScore > fakeZeroScore.discordScore + 500);

  // stripMetricPrefix preserves user tags while removing stacked toolkit prefixes
  assert.equal(stripMetricPrefix("[OFFLINE] [DE] Frankfurt"), "[DE] Frankfurt");
  assert.equal(stripMetricPrefix("[A 95M | JIT 1.5ms] [noUDP 80M | HTTPS 48ms] [DE] Frankfurt"), "[DE] Frankfurt");
  assert.equal(stripMetricPrefix("[95M | UDP 1.5ms] [OFFLINE] EU-DE-1"), "EU-DE-1");
});

test("run-hourly-silent.vbs propagates exact child exit codes via cscript and logs launch failure", { skip: process.platform !== "win32" }, () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-vbs-"));
  try {
    const vbsPath = path.join(REPO_ROOT, "scripts", "run-hourly-silent.vbs");
    for (const expectedCode of [0, 1, 3, 7]) {
      const cmdPath = path.join(tmpDir, `exit-${expectedCode}.cmd`);
      fs.writeFileSync(cmdPath, `@exit /b ${expectedCode}\r\n`, "utf8");
      const res = spawnSync("cscript.exe", ["//Nologo", vbsPath, cmdPath], {
        encoding: "utf8",
        windowsHide: true,
      });
      assert.equal(res.status, expectedCode, `Expected VBS exit code ${expectedCode}, got ${res.status}`);
    }

    // Missing executable logs to hourly-check.log and exits non-zero (127)
    const missingOut = path.join(tmpDir, "missing-out");
    const missingExe = path.join(tmpDir, "nonexistent-node.exe");
    const failRes = spawnSync("cscript.exe", ["//Nologo", vbsPath, missingExe, "--out", missingOut], {
      encoding: "utf8",
      windowsHide: true,
    });
    assert.equal(failRes.status, 127);
    const logContent = fs.readFileSync(path.join(missingOut, "hourly-check.log"), "utf8");
    assert.ok(logContent.includes("ERROR: VBS failed to launch"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("cli hourly logs early parseArgs errors to hourly-check.log", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-early-err-"));
  try {
    const res = spawnSync(
      process.execPath,
      ["--disable-warning=ExperimentalWarning", path.join(REPO_ROOT, "src", "cli.mjs"), "hourly", "--out", tmpDir, "--bogus-flag-xyz"],
      { encoding: "utf8", windowsHide: true },
    );
    assert.equal(res.status, 1);
    const logPath = path.join(tmpDir, HOURLY_LOG_FILE);
    assert.ok(fs.existsSync(logPath), "Early hourly parse error must create hourly-check.log");
    const logText = fs.readFileSync(logPath, "utf8");
    assert.ok(logText.includes("ERROR:"));
    assert.ok(logText.includes("bogus-flag-xyz"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("runHourlyCheck handles NO-NETWORK and DEGRADED without overwriting working configs or wiping alive history", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-nonet-"));
  try {
    const outDir = path.join(tmpDir, "out");
    fs.mkdirSync(outDir, { recursive: true });
    const gamingPath = path.join(outDir, "singbox-gaming.json");
    fs.writeFileSync(gamingPath, '{"sentinel":"working-config"}', "utf8");

    const baseNodes = [
      { id: 1, configSig: "sig-1", name: "EU-DE-1", type: "vless", alive: true, httpsAvgMs: 40, dlMbps: 90, udp: { ok: 10, sent: 10, lossPct: 0, jitterMs: 1.5 } },
      { id: 2, configSig: "sig-2", name: "EU-NL-2", type: "vless", alive: true, httpsAvgMs: 48, dlMbps: 80, udp: { ok: 10, sent: 10, lossPct: 0, jitterMs: 2.1 } },
    ];

    // Run 1: healthy baseline
    let buildCalls = 0;
    let dbCalls = 0;
    const run1 = await runHourlyCheck({
      outDir,
      refreshValve: false,
      updateDb: false,
      _deps: {
        runBenchmark: async () => ({
          benchmarkedAtUtc: "2026-06-01T10:00:00.000Z",
          mode: "hourly",
          durationSec: 12,
          bypassCheck: { ok: true, exitCountry: "DE" },
          testedCount: 2,
          aliveCount: 2,
          deadCount: 0,
          aliveNodes: baseNodes,
          allResults: baseNodes,
        }),
        generateAllConfigs: () => {
          buildCalls += 1;
          return { checks: { gaming: "PASS", work: "PASS" }, warnings: [] };
        },
        installThroneProfiles: () => {
          dbCalls += 1;
          return {};
        },
      },
    });
    assert.equal(run1.status, "ok");
    assert.equal(buildCalls, 1);

    // Run 2: NO-NETWORK (0 alive + bypass failed) -> must NOT touch configs, DB, or wipe alive node history!
    const run2 = await runHourlyCheck({
      outDir,
      refreshValve: false,
      updateDb: true,
      _deps: {
        runBenchmark: async () => ({
          benchmarkedAtUtc: "2026-06-01T11:00:00.000Z",
          mode: "hourly",
          durationSec: 8,
          bypassCheck: { ok: false, error: "connect timeout" },
          testedCount: 2,
          aliveCount: 0,
          deadCount: 2,
          aliveNodes: [],
          allResults: baseNodes.map((n) => ({ ...n, alive: false, dlMbps: 0 })),
        }),
        generateAllConfigs: () => {
          buildCalls += 1;
          throw new Error("Should not regenerate configs during NO-NETWORK");
        },
        installThroneProfiles: () => {
          dbCalls += 1;
          throw new Error("Should not touch DB during NO-NETWORK");
        },
      },
    });
    assert.equal(run2.status, "no-network");
    assert.equal(run2.noNetwork, true);
    assert.equal(run2.configsRetained, true);
    assert.equal(buildCalls, 1);
    assert.equal(dbCalls, 0);
    assert.equal(fs.readFileSync(gamingPath, "utf8"), '{"sentinel":"working-config"}');

    const stateAfterNoNet = JSON.parse(fs.readFileSync(path.join(outDir, HOURLY_STATE_FILE), "utf8"));
    assert.equal(stateAfterNoNet.lastStatus, "no-network");
    assert.equal(stateAfterNoNet.nodes["sig-1"].alive, true, "Alive node history must be preserved on NO-NETWORK");
    assert.equal(stateAfterNoNet.nodes["sig-1"].lastAliveAt, "2026-06-01T10:00:00.000Z");

    const logText = fs.readFileSync(path.join(outDir, HOURLY_LOG_FILE), "utf8");
    assert.ok(logText.includes("NO-NETWORK"));
    assert.ok(fs.existsSync(path.join(outDir, HOURLY_LAST_RUN_FILE)));

    // Run 3: DEGRADED (0 alive, but direct bypass OK) -> saves fallen state, keeps working configs
    const run3 = await runHourlyCheck({
      outDir,
      refreshValve: false,
      updateDb: true,
      _deps: {
        runBenchmark: async () => ({
          benchmarkedAtUtc: "2026-06-01T12:00:00.000Z",
          mode: "hourly",
          durationSec: 9,
          bypassCheck: { ok: true, exitCountry: "DE" },
          testedCount: 2,
          aliveCount: 0,
          deadCount: 2,
          aliveNodes: [],
          allResults: baseNodes.map((n) => ({ ...n, alive: false, dlMbps: 0 })),
        }),
        generateAllConfigs: () => {
          throw new Error("Should not overwrite working configs when 0 alive");
        },
        installThroneProfiles: () => {
          throw new Error("Should not touch DB when 0 alive");
        },
      },
    });
    assert.equal(run3.status, "degraded");
    assert.equal(run3.fallenCount, 2);
    assert.equal(run3.configsRetained, true);
    assert.equal(fs.readFileSync(gamingPath, "utf8"), '{"sentinel":"working-config"}');
    const stateAfterDeg = JSON.parse(fs.readFileSync(path.join(outDir, HOURLY_STATE_FILE), "utf8"));
    assert.equal(stateAfterDeg.history.length, 3);
    assert.equal(stateAfterDeg.nodes["sig-1"].alive, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("detectPhysicalInterface skips VirtualBox 192.168.56.x and honors defaultRouteInterface and --interface", () => {
  const mockIfaces = {
    "VirtualBox Host-Only Network": [{ family: "IPv4", internal: false, address: "192.168.56.1" }],
    "Host-Only Renamed": [{ family: "IPv4", internal: false, address: "192.168.56.2" }],
    "Wi-Fi": [{ family: "IPv4", internal: false, address: "10.0.0.42" }],
    "Ethernet 2": [{ family: "IPv4", internal: false, address: "192.168.1.50" }],
  };

  const byRoute = detectPhysicalInterface({
    networkInterfaces: mockIfaces,
    defaultRouteInterface: "Wi-Fi",
  });
  assert.deepEqual(byRoute, { interfaceName: "Wi-Fi", ipv4: "10.0.0.42" });

  const noRoute = detectPhysicalInterface({
    networkInterfaces: {
      "Host-Only Renamed": [{ family: "IPv4", internal: false, address: "192.168.56.2" }],
      "Wi-Fi": [{ family: "IPv4", internal: false, address: "10.0.0.42" }],
    },
    defaultRouteInterface: null,
  });
  assert.deepEqual(noRoute, { interfaceName: "Wi-Fi", ipv4: "10.0.0.42" });

  const explicit = detectPhysicalInterface({
    interfaceName: "ethernet 2",
    networkInterfaces: mockIfaces,
  });
  assert.deepEqual(explicit, { interfaceName: "Ethernet 2", ipv4: "192.168.1.50" });

  assert.throws(
    () => detectPhysicalInterface({ interfaceName: "MissingNIC", networkInterfaces: mockIfaces }),
    /not found/i,
  );
});

test("doctor detects missing binaries, placeholder nodes.txt, and emits valid JSON", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-doc-"));
  try {
    const outDir = path.join(tmpDir, "out");
    const exampleNodes = path.join(REPO_ROOT, "examples", "nodes.example.txt");

    const doc = await runDoctor({
      input: exampleNodes,
      outDir,
      _deps: {
        nodeVersion: "24.12.0",
        sqliteAvailable: true,
        findSingBoxExe: () => null,
        findThroneDir: () => null,
        detectPhysicalInterface: () => ({ interfaceName: "Ethernet", ipv4: "192.168.1.10" }),
        getScheduledTaskStatus: () => ({ exists: false, state: "MISSING", taskName: "TestTask", normalized: null }),
      },
    });

    assert.equal(doc.ok, false);
    assert.ok(doc.errors >= 2);
    const sbCheck = doc.checks.find((c) => c.id === "sing-box");
    assert.equal(sbCheck.status, "FAIL");
    assert.ok(sbCheck.fix.includes("sing-box"));

    const nodesCheck = doc.checks.find((c) => c.id === "nodes");
    assert.equal(nodesCheck.status, "FAIL");
    assert.ok(nodesCheck.detail.includes("placeholder"));
    assert.ok(nodesCheck.fix.includes("REPLACE_ME"));

    const formatted = formatDoctorReport(doc);
    assert.ok(formatted.includes("Next steps:"));

    // Subprocess JSON test with --disable-warning=ExperimentalWarning
    const cliRes = spawnSync(
      process.execPath,
      ["--disable-warning=ExperimentalWarning", path.join(REPO_ROOT, "src", "cli.mjs"), "doctor", "--json", "--out", outDir, "--input", exampleNodes],
      { encoding: "utf8", windowsHide: true },
    );
    const parsed = JSON.parse(cliRes.stdout);
    assert.equal(typeof parsed.ok, "boolean");
    assert.ok(Array.isArray(parsed.checks));
    assert.ok(!cliRes.stderr.includes("ExperimentalWarning"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("schedule:status parses EN/RU schtasks output, guards foreign tasks, and status detects stale GUI", () => {
  const enRaw = [
    "TaskName:                             \\ThroneSdrToolkitHourlyCheck",
    "Next Run Time:                        12/26/2026 9:00:00 AM",
    "Status:                               Ready",
    "Last Run Time:                        12/26/2026 8:00:00 AM",
    "Last Result:                          0",
    "Repeat: Every:                        1 Hour(s), 0 Minute(s)",
    "Task To Run:                          wscript.exe //B //Nologo scripts\\run-hourly-silent.vbs",
  ].join("\r\n");
  const enParsed = parseSchtasksListOutput(enRaw);
  assert.equal(enParsed.normalized.status, "Ready");
  assert.equal(enParsed.normalized.lastResultCode, 0);
  assert.equal(enParsed.normalized.repeatEvery, "1 Hour(s), 0 Minute(s)");

  const ruRaw = [
    "Имя задачи:                           \\ThroneSdrToolkitHourlyCheck",
    "Время следующего запуска:             26.12.2026 09:00:00",
    "Состояние:                            Готово",
    "Время последнего запуска:             26.12.2026 08:00:00",
    "Последний результат:                  1",
    "Повтор: каждые:                       1 ч., 0 мин.",
  ].join("\r\n");
  const ruParsed = parseSchtasksListOutput(ruRaw);
  assert.equal(ruParsed.normalized.status, "Готово");
  assert.equal(ruParsed.normalized.lastResultCode, 1);

  // Distinguish MISSING vs QUERY_FAILED
  const missing = getScheduledTaskStatus({
    taskName: "TestTask",
    _exec: () => {
      const e = new Error("ERROR: The system cannot find the file specified.");
      e.stderr = "ERROR: The system cannot find the file specified.";
      throw e;
    },
  });
  assert.equal(missing.state, "MISSING");

  const accessDenied = getScheduledTaskStatus({
    taskName: "TestTask",
    _exec: () => {
      const e = new Error("ERROR: Access is denied.");
      e.stderr = "ERROR: Access is denied.";
      throw e;
    },
  });
  assert.equal(accessDenied.state, "QUERY_FAILED");

  // Guard against overwriting foreign scheduled task
  assert.throws(
    () =>
      installScheduledTask({
        taskName: "ForeignTask",
        _exec: (_cmd, args) => {
          if (args[0] === "/Query") {
            return "TaskName: \\ForeignTask\r\nTask To Run: C:\\Program Files\\OtherApp\\sync.exe\r\n";
          }
          throw new Error("Should never invoke /Create on foreign task");
        },
      }),
    /not owned by throne-sdr-toolkit/i,
  );

  // buildSchedulerForwardArgs forwards THRONE_SDR_* env when includeEnv=true
  const prevIn = process.env.THRONE_SDR_INPUT;
  process.env.THRONE_SDR_INPUT = "nodes.txt";
  try {
    const args = buildSchedulerForwardArgs({}, { includeEnv: true });
    assert.ok(args.includes("--input"));
  } finally {
    if (prevIn === undefined) delete process.env.THRONE_SDR_INPUT;
    else process.env.THRONE_SDR_INPUT = prevIn;
  }

  // collectStatus detects stale Throne GUI & renders clean text + valid JSON
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-status-"));
  try {
    fs.writeFileSync(
      path.join(tmpDir, HOURLY_STATE_FILE),
      JSON.stringify({
        schemaVersion: 1,
        updatedAtUtc: "2026-06-01T12:00:00.000Z",
        lastAttemptAtUtc: "2026-06-01T12:00:00.000Z",
        lastStatus: "ok",
        runCount: 2,
        lastSummary: {
          checkedAtUtc: "2026-06-01T12:00:00.000Z",
          status: "ok",
          mode: "hourly",
          durationSec: 18.2,
          testedCount: 5,
          aliveCount: 4,
          deadCount: 1,
          revivedCount: 1,
          fallenCount: 0,
          revivedSample: ["#2 [vless] EU-NL-2"],
          fallenSample: [],
        },
        history: [
          { checkedAtUtc: "2026-06-01T11:00:00.000Z", status: "ok", testedCount: 5, aliveCount: 3, deadCount: 2, revivedCount: 0, fallenCount: 0, durationSec: 19 },
          { checkedAtUtc: "2026-06-01T12:00:00.000Z", status: "ok", testedCount: 5, aliveCount: 4, deadCount: 1, revivedCount: 1, fallenCount: 0, durationSec: 18.2 },
        ],
        nodes: {},
      }),
      "utf8",
    );

    const st = collectStatus({
      outDir: tmpDir,
      _deps: {
        nowMs: Date.parse("2026-06-01T12:10:00.000Z"),
        getThroneProcessInfo: () => ({ running: true, startedAtUtc: "2026-06-01T10:00:00.000Z" }),
        getScheduledTaskStatus: () => ({ exists: true, state: "INSTALLED", taskName: "TestTask", normalized: enParsed.normalized }),
      },
    });
    assert.equal(st.throneProcess.guiStale, true);
    assert.ok(st.warnings.some((w) => /Restart Throne/i.test(w)));

    const statusText = formatStatusReport(st, { maxWidth: 80 });
    assert.ok(statusText.includes("4/5 alive"));
    assert.ok(statusText.includes("stale"));

    const schedText = formatScheduleStatusReport(st);
    assert.ok(schedText.includes("OK (exit 0)"));
    assert.ok(schedText.includes("4/5 alive"));

    // CLI status --json must produce a single valid JSON object
    const jsonOut = execFileSync(
      process.execPath,
      ["--disable-warning=ExperimentalWarning", path.join(REPO_ROOT, "src", "cli.mjs"), "status", "--json", "--out", tmpDir],
      { encoding: "utf8", windowsHide: true },
    );
    const parsedJson = JSON.parse(jsonOut);
    assert.equal(parsedJson.status, "ok");
    assert.equal(parsedJson.runCount, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("status.html escapes XSS payloads, enforces strict CSP without <script>, and leaks zero IPs/UUIDs/paths", () => {
  const xssName = '<script>alert("xss")</script>"><img src=x onerror=alert(1)>';
  const secretIp = ["198", "18", "77", "88"].join(".");
  const secretUuid = ["a1b2c3d4", "e5f6", "47a8", "9b0c", "1234567890ab"].join("-");
  const secretPath = ["C:", "Users", "alice", "secret", "nodes.txt"].join("\\");

  const html = renderStatusHtml({
    state: {
      schemaVersion: 1,
      updatedAtUtc: "2026-06-01T12:00:00.000Z",
      lastAttemptAtUtc: "2026-06-01T12:00:00.000Z",
      lastStatus: "ok",
      runCount: 3,
      lastSummary: {
        checkedAtUtc: "2026-06-01T12:00:00.000Z",
        status: "ok",
        mode: "hourly",
        durationSec: 21.5,
        testedCount: 3,
        aliveCount: 2,
        deadCount: 1,
        revivedCount: 1,
        fallenCount: 0,
        revivedSample: [`#1 [vless] ${xssName}`],
        fallenSample: [],
      },
      history: [
        { checkedAtUtc: "2026-06-01T10:00:00.000Z", status: "ok", testedCount: 3, aliveCount: 1, deadCount: 2, revivedCount: 0, fallenCount: 0, durationSec: 20 },
        { checkedAtUtc: "2026-06-01T11:00:00.000Z", status: "no-network", testedCount: 3, aliveCount: 0, deadCount: 3, revivedCount: 0, fallenCount: 0, durationSec: 5 },
        { checkedAtUtc: "2026-06-01T12:00:00.000Z", status: "ok", testedCount: 3, aliveCount: 2, deadCount: 1, revivedCount: 1, fallenCount: 0, durationSec: 21.5 },
      ],
      nodes: {},
    },
    bench: {
      benchmarkedAtUtc: "2026-06-01T12:00:00.000Z",
      physicalInterface: { interfaceName: "Ethernet", ipv4: "192.168.1.25" },
      source: { kind: "uri", label: secretPath },
      testedCount: 3,
      aliveCount: 2,
      deadCount: 1,
      topDiscordNodes: [
        {
          id: 1,
          type: "vless",
          name: xssName,
          addr: secretIp,
          port: 443,
          configSig: "deadbeef1234567890abcdef",
          uuid: secretUuid,
          alive: true,
          dlMbps: 95,
          httpsAvgMs: 42,
          exitCountry: "DE",
          udp: { ok: 16, sent: 16, lossPct: 0, jitterMs: 1.3 },
        },
      ],
      topGeneralAllNodes: [],
      topGeneralVlessNodes: [],
      allResults: [
        {
          id: 1,
          type: "vless",
          name: xssName,
          addr: secretIp,
          port: 443,
          configSig: "deadbeef1234567890abcdef",
          uuid: secretUuid,
          alive: true,
          dlMbps: 95,
          httpsAvgMs: 42,
          exitCountry: "DE",
          udp: { ok: 16, sent: 16, lossPct: 0, jitterMs: 1.3 },
        },
        {
          id: 2,
          type: "hysteria2",
          name: "EU-FI-NoUDP",
          addr: secretIp,
          port: 30443,
          alive: true,
          dlMbps: 72,
          httpsAvgMs: 55,
          exitCountry: "FI",
          udp: { ok: 0, sent: 10, lossPct: 100, jitterMs: null },
        },
      ],
    },
    valveMeta: { totalCidrs: 42, uniqueRelayIps: 380, compiledSrs: true },
  });

  // Strict CSP, zero <script> tags, XSS fully escaped
  assert.ok(html.includes(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">`));
  assert.ok(!/<script\b/i.test(html), "status.html must contain zero <script> tags");
  assert.ok(!/<img\b/i.test(html), "Injected <img> must be escaped");
  assert.ok(html.includes("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
  assert.ok(html.includes("prefers-color-scheme: light"));
  assert.ok(html.includes("noUDP"));

  // Privacy: zero secret IPs, UUIDs, configSig, or local paths
  assert.ok(!html.includes(secretIp));
  assert.ok(!html.includes(secretUuid));
  assert.ok(!html.includes("deadbeef1234567890abcdef"));
  assert.ok(!html.includes(secretPath));
  assert.ok(!html.includes("192.168.1.25"));
  assert.deepEqual(scanContentForLeaks("generated/status.html", html), []);

  // Also test CLI status --html <customPath>
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-html-cli-"));
  try {
    const outHtml = path.join(tmpDir, "report.html");
    execFileSync(
      process.execPath,
      ["--disable-warning=ExperimentalWarning", path.join(REPO_ROOT, "src", "cli.mjs"), "status", "--html", outHtml, "--out", tmpDir],
      { encoding: "utf8", windowsHide: true },
    );
    assert.ok(fs.existsSync(outHtml));
    const diskHtml = fs.readFileSync(outHtml, "utf8");
    assert.ok(diskHtml.includes("default-src 'none'"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("status.html keeps the first viewport scannable and labels sensitive node text safely", () => {
  const hiddenLink = ["vless", "://hidden", "@example.invalid"].join("");
  const html = renderStatusHtml({
    state: {
      runCount: 12,
      lastStatus: "ok",
      lastAttemptAtUtc: "2026-06-01T12:00:00.000Z",
      history: Array.from({ length: 12 }, (_, i) => ({
        checkedAtUtc: `2026-06-01T${String(i + 1).padStart(2, "0")}:00:00.000Z`,
        status: "ok",
        testedCount: 3,
        aliveCount: 2,
      })),
      lastSummary: { status: "ok", testedCount: 3, aliveCount: 2, deadCount: 1, durationSec: 12, revivedCount: 1, fallenCount: 1 },
    },
    bench: {
      allResults: [
        { id: 1, name: `DE 203.0.113.8 ${hiddenLink}`, type: "vless", alive: true, dlMbps: 80, httpsAvgMs: 42, udp: { ok: 10, sent: 10, lossPct: 0, jitterMs: 2 } },
        { id: 2, name: "[OFFLINE] AP-TEST-02", type: "vless", alive: false, udp: { ok: 0, sent: 10, lossPct: 100, jitterMs: null } },
        { id: 3, name: "FI-TEST-03", type: "hysteria2", alive: true, udp: { ok: 0, sent: 10, lossPct: 100, jitterMs: null }, udpGrade: "noUDP" },
      ],
      aliveCount: 2,
      testedCount: 3,
    },
    scheduler: { state: "INSTALLED", normalized: { nextRunTime: "tomorrow" } },
    throneProcess: { running: true, guiStale: true, activeProfileName: "Gaming profile" },
  });

  assert.ok(html.includes('class="health healthy"'));
  assert.ok(html.includes("Alive nodes"));
  assert.ok(html.includes("Best route"));
  assert.ok(html.includes("Last check"));
  assert.ok(html.includes("Active profile"));
  assert.ok(html.includes("Availability trend"));
  assert.ok(html.includes("Ranked nodes"));
  assert.ok(html.includes("OFFLINE"));
  assert.ok(html.includes("noUDP"));
  assert.ok(html.includes("[address hidden]"));
  assert.ok(html.includes("[node hidden]"));
  assert.ok(!html.includes("203.0.113.8"));
  assert.ok(!html.includes(hiddenLink));
});

test("ui renderTable adapts to narrow widths and non-TTY progress reporter stays bounded on 200 nodes", () => {
  const narrow = renderTable(
    [
      { key: "id", label: "ID", align: "right", priority: 1 },
      { key: "name", label: "Node", align: "left", maxWidth: 24, minWidth: 10, shrinkable: true, priority: 1 },
      { key: "dl", label: "Mbps", align: "right", priority: 1 },
      { key: "https", label: "HTTPS", align: "right", priority: 2 },
      { key: "extra", label: "ExtraMetric", align: "right", priority: 3 },
    ],
    [{ id: "#1", name: "Very-Long-Node-Name-Кириллица-01", dl: "95.2", https: null, extra: "123" }],
    { maxWidth: 50 },
  );
  assert.ok(narrow.includes("—"), "Missing metrics must render as em-dash");
  assert.ok(!narrow.includes("ExtraMetric"), "Low-priority columns should drop on narrow width");

  const lines = [];
  const fakeStream = { isTTY: false, write: (s) => lines.push(s) };
  const prog = createProgressReporter({ isTTY: false, verbose: false, stream: fakeStream });
  for (let i = 1; i <= 200; i++) {
    prog.stage({ stage: "probe", done: i, total: 200, reachable: 120, line: `[probe ${i}/200] node-${i}` });
  }
  for (let i = 1; i <= 120; i++) {
    prog.stage({ stage: "udp", done: i, total: 120, eligible: 80, line: `[udp ${i}/120] node-${i}` });
  }
  for (let i = 1; i <= 120; i++) {
    prog.stage({ stage: "speed", done: i, total: 120, etaSec: 10, line: `[speed ${i}/120] node-${i}` });
  }
  prog.finish();
  assert.ok(lines.length <= 15, `Non-TTY output must stay compact (got ${lines.length} lines)`);
});
