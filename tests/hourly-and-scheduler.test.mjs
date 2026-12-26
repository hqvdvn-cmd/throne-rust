import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { parseCloudflareTrace, scoreNode } from "../src/benchmark.mjs";
import {
  acquireLock,
  appendBoundedLog,
  diffHourlyState,
  formatHourlyLogLine,
  releaseLock,
  shouldRefreshValveSdr,
} from "../src/hourly-check.mjs";
import { buildCandidateSignature, stripMetricPrefix } from "../src/node-parser.mjs";
import { REPO_ROOT } from "../src/paths.mjs";
import { mergeRoutingConfig } from "../src/routing-config.mjs";
import {
  buildSchedulerForwardArgs,
  buildTaskSchedulerXml,
  DEFAULT_TASK_NAME,
  quoteWindowsArg,
} from "../src/scheduler.mjs";
import {
  createConsistentDbSnapshot,
  populateThroneDatabase,
} from "../src/throne-db.mjs";

function createWalSchemaThroneDb(dbPath) {
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE groups (
      id INTEGER PRIMARY KEY,
      name TEXT NOT NULL DEFAULT '',
      profiles_json TEXT NOT NULL DEFAULT '[]',
      route_id INTEGER NOT NULL DEFAULT -1,
      updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
    );
    CREATE TABLE groups_order (
      group_id INTEGER NOT NULL PRIMARY KEY,
      display_order INTEGER NOT NULL
    );
    CREATE TABLE profiles (
      id INTEGER PRIMARY KEY,
      type TEXT NOT NULL,
      name TEXT,
      gid INTEGER NOT NULL DEFAULT 0,
      latency INTEGER NOT NULL DEFAULT 0,
      latency_at INTEGER NOT NULL DEFAULT 0,
      dl_speed TEXT,
      ul_speed TEXT,
      test_country TEXT,
      ip_out TEXT,
      outbound_json TEXT NOT NULL,
      traffic_dl INTEGER NOT NULL DEFAULT 0,
      traffic_up INTEGER NOT NULL DEFAULT 0,
      endpoint_json TEXT NOT NULL DEFAULT '{}',
      service_checks TEXT NOT NULL DEFAULT '',
      updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
      FOREIGN KEY(gid) REFERENCES groups(id) ON DELETE CASCADE
    );
    CREATE TABLE route_profiles (
      id INTEGER PRIMARY KEY,
      name TEXT NOT NULL DEFAULT '',
      default_outbound_id INTEGER NOT NULL DEFAULT -1,
      is_raw INTEGER NOT NULL DEFAULT 0,
      raw_route TEXT NOT NULL DEFAULT '',
      prevent_modifications INTEGER NOT NULL DEFAULT 0,
      is_remote INTEGER NOT NULL DEFAULT 0,
      remote_url TEXT NOT NULL DEFAULT '',
      auto_update INTEGER NOT NULL DEFAULT 0,
      remote_last_update INTEGER NOT NULL DEFAULT 0,
      endpoint_profile_ids TEXT NOT NULL DEFAULT '[]',
      inner_hop_endpoint_ids TEXT NOT NULL DEFAULT '[]',
      dns_json TEXT NOT NULL DEFAULT '',
      custom_dns INTEGER NOT NULL DEFAULT 0,
      source_gid INTEGER NOT NULL DEFAULT -1,
      remote_rules TEXT,
      display_order INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE route_rules (
      route_profile_id INTEGER NOT NULL,
      rule_order INTEGER NOT NULL,
      name TEXT NOT NULL DEFAULT '',
      type INTEGER NOT NULL DEFAULT 0,
      ip_cidr_json TEXT,
      ip_is_private INTEGER NOT NULL DEFAULT 0,
      process_name_json TEXT,
      process_path_regex_json TEXT,
      domain_json TEXT,
      domain_suffix_json TEXT,
      rule_set_json TEXT,
      outbound_id INTEGER NOT NULL DEFAULT -2,
      action TEXT NOT NULL DEFAULT 'route',
      disabled INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (route_profile_id, rule_order),
      FOREIGN KEY(route_profile_id) REFERENCES route_profiles(id) ON DELETE CASCADE
    );
    CREATE TABLE entity_ids (
      profile_last_id INTEGER NOT NULL DEFAULT 0,
      group_last_id INTEGER NOT NULL DEFAULT 0,
      route_profile_last_id INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    INSERT INTO entity_ids VALUES (0, 0, 0);
  `);
  db.close();
}

function makeFakeCandidate(id, name, addrOctet) {
  const raw = {
    id,
    type: "vless",
    bean: {
      type: "vless",
      name,
      addr: `198.51.100.${addrOctet}`,
      port: 443,
      pass: "00000000-0000-0000-0000-000000000000",
      flow: "xtls-rprx-vision",
      packetEncoding: "xudp",
      stream: {
        net: "tcp",
        sec: "reality",
        sni: `node${addrOctet}.example.com`,
        utls: "chrome",
        pbk: `REPLACE_ME_KEY_${addrOctet}`,
        sid: "abcd",
        insecure: false,
      },
    },
  };
  return {
    id,
    type: "vless",
    name,
    addr: raw.bean.addr,
    port: 443,
    net: "tcp",
    flow: "xtls-rprx-vision",
    hasObfs: false,
    mport: "",
    configSig: buildCandidateSignature(raw),
    raw,
  };
}

test("diffHourlyState detects revived and fallen nodes across runs and stays stable across ID shifts via configSig", () => {
  const run1 = {
    benchmarkedAtUtc: "2026-06-01T10:00:00.000Z",
    mode: "hourly",
    durationSec: 18.4,
    testedCount: 3,
    aliveCount: 2,
    deadCount: 1,
    allResults: [
      { id: 1, configSig: "sig-eu-1", name: "EU-DE-1", type: "vless", alive: true, httpsAvgMs: 48, dlMbps: 85, udp: { lossPct: 0, jitterMs: 1.4 } },
      { id: 2, configSig: "sig-us-1", name: "US-VA-1", type: "hysteria2", alive: false, httpsAvgMs: null, dlMbps: 0, udp: { lossPct: 100, jitterMs: null } },
      { id: 3, configSig: "sig-jp-1", name: "AP-JP-1", type: "vless", alive: true, httpsAvgMs: 175, dlMbps: 42, udp: { lossPct: 0, jitterMs: 4.1 } },
    ],
  };

  const first = diffHourlyState(null, run1);
  assert.equal(first.hasPrevious, false);
  assert.equal(first.revived.length, 0);
  assert.equal(first.fallen.length, 0);
  assert.equal(first.nextState.runCount, 1);

  // Shift numeric IDs on run 2 while keeping configSig identical
  const run2 = {
    benchmarkedAtUtc: "2026-06-01T11:00:00.000Z",
    mode: "hourly",
    durationSec: 17.2,
    testedCount: 3,
    aliveCount: 2,
    deadCount: 1,
    allResults: [
      { id: 10, configSig: "sig-eu-1", name: "EU-DE-1", type: "vless", alive: true, httpsAvgMs: 45, dlMbps: 88, exitCountry: "DE", udp: { lossPct: 0, jitterMs: 1.2 } },
      { id: 20, configSig: "sig-us-1", name: "US-VA-1", type: "hysteria2", alive: true, httpsAvgMs: 130, dlMbps: 70, exitCountry: "US", udp: { lossPct: 0, jitterMs: 2.3 } },
      { id: 30, configSig: "sig-jp-1", name: "AP-JP-1", type: "vless", alive: false, httpsAvgMs: null, dlMbps: 0, udp: { lossPct: 100, jitterMs: null } },
    ],
  };

  const second = diffHourlyState(first.nextState, run2);
  assert.equal(second.hasPrevious, true);
  assert.deepEqual(second.revived.map((n) => n.key), ["sig-us-1"]);
  assert.deepEqual(second.fallen.map((n) => n.key), ["sig-jp-1"]);
  assert.equal(second.nextState.runCount, 2);
  assert.equal(second.nextState.history.length, 2);
  assert.equal(second.nextState.nodes["sig-jp-1"].lastAliveAt, "2026-06-01T10:00:00.000Z");
  assert.equal(second.nextState.nodes["sig-us-1"].lastAliveAt, "2026-06-01T11:00:00.000Z");
});

test("appendBoundedLog enforces entry count and byte size bounds", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-log-"));
  try {
    const logPath = path.join(tmpDir, "hourly-check.log");
    for (let i = 1; i <= 15; i += 1) {
      appendBoundedLog(logPath, `[2026-06-01T10:00:00Z] run=${i} payload=${"x".repeat(40)}`, {
        maxEntries: 5,
        maxBytes: 240,
      });
    }
    const raw = fs.readFileSync(logPath, "utf8");
    const entries = raw.trim().split("\n---\n").filter(Boolean);
    assert.ok(entries.length <= 5);
    assert.ok(Buffer.byteLength(raw, "utf8") <= 240);
    assert.ok(entries[entries.length - 1].includes("run=15"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("acquireLock blocks live PID, clears stale dead PID, and releaseLock cleans up", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-lock-"));
  try {
    const lockPath = path.join(tmpDir, "hourly-check.lock");
    const first = acquireLock(lockPath);
    assert.equal(first.acquired, true);
    assert.equal(first.ownerPid, process.pid);

    const blocked = acquireLock(lockPath);
    assert.equal(blocked.acquired, false);
    assert.equal(blocked.ownerPid, process.pid);

    releaseLock(lockPath);
    assert.equal(fs.existsSync(lockPath), false);

    // Write a stale lock referencing an invalid/dead PID
    fs.writeFileSync(lockPath, JSON.stringify({ pid: 99999999, startedAt: "2026-01-01T00:00:00Z" }), "utf8");
    const recovered = acquireLock(lockPath);
    assert.equal(recovered.acquired, true);
    releaseLock(lockPath);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("formatHourlyLogLine and shouldRefreshValveSdr format status and evaluate freshness", () => {
  const okLine = formatHourlyLogLine({
    checkedAtUtc: "2026-06-01T12:00:00.000Z",
    durationSec: 14.3,
    report: {
      testedCount: 10,
      aliveCount: 8,
      deadCount: 2,
      bypassCheck: { ok: true, exitCountry: "NL" },
    },
    revived: [{ id: 4, type: "vless", name: "EU-NL-4" }],
    fallen: [{ id: 9, type: "hysteria2", name: "US-NY-9" }],
    throneResult: { throneRunning: true, topNodeCount: 8, activeProfileIdPreserved: 12 },
  });
  assert.ok(okLine.includes("tested=10 alive=8 dead=2"));
  assert.ok(okLine.includes("bypass=OK(NL)"));
  assert.ok(okLine.includes("db=OK(running=yes,nodes=8,keepId=12)"));
  assert.ok(okLine.includes("+REVIVED: #4(vless:EU-NL-4)"));
  assert.ok(okLine.includes("-FALLEN: #9(hysteria2:US-NY-9)"));

  const skipLine = formatHourlyLogLine({
    checkedAtUtc: "2026-06-01T12:00:00.000Z",
    durationSec: 5.0,
    report: { testedCount: 2, aliveCount: 2, deadCount: 0, bypassCheck: { ok: false } },
    dbSkipReason: "no-throne",
  });
  assert.ok(skipLine.includes("bypass=WARN"));
  assert.ok(skipLine.includes("db=SKIP(no-throne)"));

  const errLine = formatHourlyLogLine({
    checkedAtUtc: "2026-06-01T12:00:00.000Z",
    error: "line1\nline2",
  });
  assert.ok(errLine.includes("ERROR: line1 line2"));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-valve-age-"));
  try {
    assert.equal(shouldRefreshValveSdr(tmpDir), true);
    fs.writeFileSync(path.join(tmpDir, "valve-sdr-cidrs.txt"), "192.0.2.0/24\n", "utf8");
    fs.writeFileSync(
      path.join(tmpDir, "valve-sdr-meta.json"),
      JSON.stringify({ updatedAtUtc: new Date().toISOString() }),
      "utf8",
    );
    assert.equal(shouldRefreshValveSdr(tmpDir), false);

    fs.writeFileSync(
      path.join(tmpDir, "valve-sdr-meta.json"),
      JSON.stringify({ updatedAtUtc: "2020-01-01T00:00:00.000Z" }),
      "utf8",
    );
    assert.equal(shouldRefreshValveSdr(tmpDir), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("populateThroneDatabase reuses profile IDs in place, preserves live session and marks offline active profile", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "throne-sdr-live-db-"));
  try {
    const dbPath = path.join(tmpDir, "throne.db");
    createWalSchemaThroneDb(dbPath);

    const c1 = makeFakeCandidate(1, "EU-DE-1", 11);
    const c2 = makeFakeCandidate(2, "EU-NL-2", 12);
    const c3 = makeFakeCandidate(3, "US-VA-3", 13);
    const candidateById = new Map([c1, c2, c3].map((c) => [c.id, c]));
    const routingConfig = mergeRoutingConfig({});

    const bench1 = {
      aliveNodes: [
        { id: 1, name: c1.name, type: "vless", alive: true, httpsAvgMs: 42, dlMbps: 92, exitCountry: "DE", udp: { sent: 16, lossPct: 0, jitterMs: 1.5 }, generalScore: 140 },
        { id: 2, name: c2.name, type: "vless", alive: true, httpsAvgMs: 50, dlMbps: 80, exitCountry: "NL", udp: { sent: 16, lossPct: 0, jitterMs: 2.1 }, generalScore: 120 },
        { id: 3, name: c3.name, type: "vless", alive: true, httpsAvgMs: 135, dlMbps: 65, exitCountry: "US", udp: { sent: 16, lossPct: 0, jitterMs: 3.0 }, generalScore: 95 },
      ],
      allResults: [
        { id: 1, name: c1.name, type: "vless", alive: true, httpsAvgMs: 42, dlMbps: 92, exitCountry: "DE", udp: { sent: 16, lossPct: 0, jitterMs: 1.5 }, generalScore: 140 },
        { id: 2, name: c2.name, type: "vless", alive: true, httpsAvgMs: 50, dlMbps: 80, exitCountry: "NL", udp: { sent: 16, lossPct: 0, jitterMs: 2.1 }, generalScore: 120 },
        { id: 3, name: c3.name, type: "vless", alive: true, httpsAvgMs: 135, dlMbps: 65, exitCountry: "US", udp: { sent: 16, lossPct: 0, jitterMs: 3.0 }, generalScore: 95 },
      ],
    };

    const res1 = populateThroneDatabase(dbPath, {
      bench: bench1,
      valveCidrs: ["192.0.2.0/24"],
      candidateById,
      routingConfig,
      outDir: tmpDir,
      preserveActiveSession: false,
      gamingConfigRaw: JSON.stringify({ outbounds: [{ type: "direct", tag: "direct" }] }),
      workConfigRaw: JSON.stringify({ outbounds: [{ type: "direct", tag: "direct" }] }),
    });

    assert.equal(res1.topNodeCount, 3);
    assert.equal(res1.insertedCount, 3);
    assert.equal(res1.integrityCheck, "ok");

    // Simulate an active Throne session on node #3 (US-VA-3) with accumulated traffic counters & TUN enabled
    const rw = new DatabaseSync(dbPath);
    const managedRows = rw
      .prepare("SELECT id, name FROM profiles WHERE gid = ? ORDER BY id")
      .all(res1.topGroupId);
    const usProfile = managedRows.find((r) => r.name.includes("US-VA-3"));
    assert.ok(usProfile);
    rw.prepare("UPDATE profiles SET traffic_dl = 987654, traffic_up = 456789 WHERE id = ?").run(usProfile.id);
    rw.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('remember_id', ?)").run(String(usProfile.id));
    rw.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('current_group', ?)").run(String(res1.topGroupId));
    rw.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('tun_mode_enabled', 'true')").run();
    rw.close();

    // Run 2: US-VA-3 goes offline while active; EU-NL-2 goes offline while inactive; EU-DE-1 stays alive
    const bench2 = {
      aliveNodes: [
        { id: 1, name: c1.name, type: "vless", alive: true, httpsAvgMs: 39, dlMbps: 96, exitCountry: "DE", udp: { sent: 10, lossPct: 0, jitterMs: 1.2 }, generalScore: 150 },
      ],
      allResults: [
        { id: 1, name: c1.name, type: "vless", alive: true, httpsAvgMs: 39, dlMbps: 96, exitCountry: "DE", udp: { sent: 10, lossPct: 0, jitterMs: 1.2 }, generalScore: 150 },
        { id: 2, name: c2.name, type: "vless", alive: false, httpsAvgMs: null, dlMbps: 0, udp: { sent: 0, lossPct: 100, jitterMs: null }, generalScore: -1 },
        { id: 3, name: c3.name, type: "vless", alive: false, httpsAvgMs: null, dlMbps: 0, udp: { sent: 0, lossPct: 100, jitterMs: null }, generalScore: -1 },
      ],
    };

    const res2 = populateThroneDatabase(dbPath, {
      bench: bench2,
      valveCidrs: ["192.0.2.0/24"],
      candidateById,
      routingConfig,
      outDir: tmpDir,
      preserveActiveSession: true,
      gamingConfigRaw: JSON.stringify({ outbounds: [{ type: "direct", tag: "direct" }] }),
      workConfigRaw: JSON.stringify({ outbounds: [{ type: "direct", tag: "direct" }] }),
    });

    assert.equal(res2.updatedInPlaceCount, 1);
    assert.equal(res2.removedDeadCount, 1);
    assert.equal(res2.activeProfilePreservedOffline, true);
    assert.equal(res2.activeProfileIdPreserved, usProfile.id);
    assert.equal(res2.gamingProfileId, res1.gamingProfileId, "Gaming profile must reuse ID in place");
    assert.equal(res2.workProfileId, res1.workProfileId, "Work profile must reuse ID in place");
    assert.equal(res2.autoSelectorProfileId, res1.autoSelectorProfileId, "AutoSelector must reuse ID in place");

    // Verify consistent WAL-safe snapshot via VACUUM INTO
    const snapPath = path.join(tmpDir, "snapshot.db");
    createConsistentDbSnapshot(dbPath, snapPath);

    const snapDb = new DatabaseSync(snapPath, { readOnly: true });
    try {
      assert.equal(snapDb.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
      const kept = snapDb.prepare("SELECT id, name, latency, traffic_dl, traffic_up FROM profiles WHERE id = ?").get(usProfile.id);
      assert.ok(kept, "Active profile must never be deleted");
      assert.ok(kept.name.startsWith("[OFFLINE] "));
      assert.equal(kept.latency, -1);
      assert.equal(kept.traffic_dl, 987654);
      assert.equal(kept.traffic_up, 456789);

      const settings = Object.fromEntries(
        snapDb.prepare("SELECT key, value FROM settings").all().map((r) => [r.key, r.value]),
      );
      assert.equal(settings.remember_id, String(usProfile.id));
      assert.equal(settings.current_group, String(res1.topGroupId));
      assert.equal(settings.tun_mode_enabled, "true");
    } finally {
      snapDb.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("buildTaskSchedulerXml builds valid silent hourly task XML with forwarded args and validates inputs", () => {
  const xml = buildTaskSchedulerXml({
    userId: "TESTPC\\tester",
    nodeExe: "D:\\tools\\node\\node.exe",
    repoRoot: "D:\\tools\\throne-sdr-toolkit",
    startBoundary: "2026-06-01T14:00:00",
    intervalIso: "PT30M",
    extraArgs: ["--input", "D:\\tools\\nodes.txt", "--no-verify"],
  });

  assert.ok(xml.includes("<Interval>PT30M</Interval>"));
  assert.ok(xml.includes("<LogonTrigger>"));
  assert.ok(xml.includes("<StartWhenAvailable>true</StartWhenAvailable>"));
  assert.ok(xml.includes("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
  assert.ok(xml.includes("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
  assert.ok(xml.includes("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
  assert.ok(xml.includes("wscript.exe"));
  assert.ok(xml.includes("run-hourly-silent.vbs"));
  assert.ok(xml.includes("--input"));
  assert.ok(xml.includes("--no-verify"));
  assert.ok(xml.includes("<LogonType>InteractiveToken</LogonType>"));
  assert.ok(xml.includes("<RunLevel>LeastPrivilege</RunLevel>"));

  assert.throws(() => buildTaskSchedulerXml({ intervalIso: "1h" }), /Invalid interval/i);

  const forward = buildSchedulerForwardArgs({
    directDns: "1.1.1.1",
    includeRegex: ["^EU-"],
    excludeRegex: ["relay"],
    topLimit: 8,
    concurrency: 16,
    full: true,
    noValve: true,
    noDb: true,
    noVerify: true,
  });
  assert.deepEqual(forward, [
    "--direct-dns",
    "1.1.1.1",
    "--include",
    "^EU-",
    "--exclude",
    "relay",
    "--top",
    "8",
    "--concurrency",
    "16",
    "--full",
    "--no-valve",
    "--no-db",
    "--no-verify",
  ]);
});

test("parseCloudflareTrace, stripMetricPrefix, scoreNode without UDP, and CLI help output work cleanly", () => {
  const trace = parseCloudflareTrace("fl=123f45\nh=one.one.one.one\ncolo=FRA\nloc=DE\n");
  assert.deepEqual(trace, { exitCountry: "DE", colo: "FRA" });

  assert.equal(stripMetricPrefix("[95M | UDP 1.5ms] [OFFLINE] EU-DE-1"), "EU-DE-1");

  const noUdpScore = scoreNode({ httpsOk: 2, httpsAvgMs: 60, dlMbps: 50, udp: { sent: 0, lossPct: 100, jitterMs: null, p95Ms: null } });
  assert.equal(typeof noUdpScore.generalScore, "number");
  assert.equal(typeof noUdpScore.discordScore, "number");

  const helpOut = execFileSync(process.execPath, [path.join(REPO_ROOT, "src", "cli.mjs"), "--help"], {
    encoding: "utf8",
  });
  assert.ok(helpOut.includes("hourly"));
  assert.ok(helpOut.includes("schedule:install"));
  assert.ok(helpOut.includes("schedule:status"));
  assert.ok(helpOut.includes("schedule:uninstall"));
  assert.ok(helpOut.includes(DEFAULT_TASK_NAME));
});

test("quoteWindowsArg and run-hourly-silent.vbs QuoteArg handle trailing backslashes, embedded quotes, and empty strings", () => {
  assert.equal(quoteWindowsArg("C:\\"), '"C:\\\\"');
  assert.equal(quoteWindowsArg("C:\\dir\\\\"), '"C:\\dir\\\\\\\\"');
  assert.equal(quoteWindowsArg('a"b'), '"a\\"b"');
  assert.equal(quoteWindowsArg('a\\"b'), '"a\\\\\\"b"');
  assert.equal(quoteWindowsArg(""), '""');
  assert.equal(quoteWindowsArg("C:\\Program Files\\node.exe"), '"C:\\Program Files\\node.exe"');
  assert.throws(() => quoteWindowsArg("line1\nline2"), /newline/i);

  const xml = buildTaskSchedulerXml({
    userId: "TESTPC\\tester",
    nodeExe: "C:\\Program Files\\node\\node.exe",
    repoRoot: "C:\\",
    vbsPath: "C:\\scripts\\run-hourly-silent.vbs",
    startBoundary: "2026-06-01T14:00:00",
    extraArgs: ["--out", "C:\\", "--include", 'foo"bar', ""],
  });
  assert.ok(xml.includes("&quot;C:\\\\&quot;"));
  assert.ok(xml.includes("&quot;foo\\&quot;bar&quot;"));
  assert.ok(xml.includes("&quot;&quot;"));

  const vbsSource = fs.readFileSync(path.join(REPO_ROOT, "scripts", "run-hourly-silent.vbs"), "utf8");
  assert.ok(vbsSource.includes('String(bsCount * 2, "\\")'), "VBS QuoteArg must double backslashes before quotes and closing quote");
  assert.ok(!vbsSource.includes('Replace(val, """", """""")'), "VBS QuoteArg must not rely on naive double-quote doubling");
});
