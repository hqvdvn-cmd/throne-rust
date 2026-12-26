import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "..");
export const GENERATED_DIR = path.join(REPO_ROOT, "generated");
export const RUNTIME_DIR = path.join(REPO_ROOT, "runtime");

function walkForFile(dir, targetLowerNames, maxDepth = 4, depth = 0) {
  if (depth > maxDepth || !fs.existsSync(dir)) return null;
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return null;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isFile() && targetLowerNames.has(entry.name.toLowerCase())) {
      return full;
    }
  }
  for (const entry of entries) {
    if (entry.isDirectory()) {
      const found = walkForFile(path.join(dir, entry.name), targetLowerNames, maxDepth, depth + 1);
      if (found) return found;
    }
  }
  return null;
}

export function resolveOutDir(explicitOut) {
  const raw = explicitOut || process.env.THRONE_SDR_OUT || GENERATED_DIR;
  return path.resolve(raw);
}

export function resolveConfigPath(explicitConfig) {
  if (explicitConfig) return path.resolve(explicitConfig);
  if (process.env.THRONE_SDR_CONFIG) return path.resolve(process.env.THRONE_SDR_CONFIG);
  const localDefault = path.join(REPO_ROOT, "routing.config.json");
  return fs.existsSync(localDefault) ? localDefault : null;
}

export function resolveNodeSource({ input, nekoBoxDir, group } = {}) {
  const explicitInput = input || process.env.THRONE_SDR_INPUT;
  if (explicitInput) {
    return {
      kind: "uri",
      filePath: path.resolve(explicitInput),
    };
  }

  const explicitNeko = nekoBoxDir || process.env.THRONE_SDR_NEKOBOX_DIR;
  if (explicitNeko) {
    return {
      kind: "nekobox",
      configDir: path.resolve(explicitNeko),
      groupName: group || null,
    };
  }

  const defaultNodesFile = path.join(REPO_ROOT, "nodes.txt");
  if (fs.existsSync(defaultNodesFile)) {
    return {
      kind: "uri",
      filePath: defaultNodesFile,
    };
  }

  return null;
}

export function findSingBoxExe(explicitPath) {
  const candidate = explicitPath || process.env.THRONE_SDR_SINGBOX;
  if (candidate) {
    const resolved = path.resolve(candidate);
    if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
      return resolved;
    }
    if (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) {
      const nested = walkForFile(resolved, new Set(["sing-box.exe", "sing-box"]), 3);
      if (nested) return nested;
    }
    return null;
  }

  const inRuntime = walkForFile(RUNTIME_DIR, new Set(["sing-box.exe", "sing-box"]), 4);
  if (inRuntime) return inRuntime;

  const envPath = process.env.PATH || "";
  const names = process.platform === "win32" ? ["sing-box.exe", "sing-box"] : ["sing-box", "sing-box.exe"];
  for (const dir of envPath.split(path.delimiter)) {
    if (!dir) continue;
    for (const name of names) {
      const full = path.join(dir, name);
      if (fs.existsSync(full)) {
        try {
          if (fs.statSync(full).isFile()) return full;
        } catch {}
      }
    }
  }
  return null;
}

export function findThroneDir(explicitDir) {
  const checkDir = (dir) => {
    const resolved = path.resolve(dir);
    if (fs.existsSync(path.join(resolved, "Throne.exe"))) return resolved;
    const nested = path.join(resolved, "Throne");
    if (fs.existsSync(path.join(nested, "Throne.exe"))) return nested;
    return null;
  };

  const candidate = explicitDir || process.env.THRONE_SDR_THRONE_DIR;
  if (candidate) return checkDir(candidate);

  const defaultCandidates = [
    path.join(RUNTIME_DIR, "Throne", "Throne"),
    path.join(RUNTIME_DIR, "Throne"),
  ];
  for (const c of defaultCandidates) {
    const hit = checkDir(c);
    if (hit) return hit;
  }

  const foundExe = walkForFile(RUNTIME_DIR, new Set(["throne.exe"]), 4);
  return foundExe ? path.dirname(foundExe) : null;
}

const VIRTUAL_INTERFACE_RE =
  /tun|tap|tailscale|radmin|vethernet|hyper-v|loopback|wintun|wireguard|zerotier|hamachi|nord|mullvad|proton|virtualbox|vbox|vmware|vmnet|docker|wsl|clash|sing-box|throne|nekobox|mihomo/i;

function queryDefaultRouteInterfaceWindows() {
  if (process.platform !== "win32") return null;
  try {
    const out = execFileSync(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1 -ExpandProperty InterfaceAlias",
      ],
      { encoding: "utf8", windowsHide: true, timeout: 3000, stdio: ["ignore", "pipe", "ignore"] },
    ).trim();
    return out || null;
  } catch {
    return null;
  }
}

export function detectPhysicalInterface({
  interfaceName,
  networkInterfaces,
  defaultRouteInterface,
} = {}) {
  const ifaces = networkInterfaces ?? os.networkInterfaces();
  const explicitName = (interfaceName || process.env.THRONE_SDR_INTERFACE || "").trim();

  if (explicitName) {
    const available = [];
    for (const [name, addrs] of Object.entries(ifaces)) {
      if (!addrs) continue;
      for (const a of addrs) {
        if (a.family !== "IPv4" || a.internal) continue;
        available.push(`${name} (${a.address})`);
        if (name.toLowerCase() === explicitName.toLowerCase()) {
          return { interfaceName: name, ipv4: a.address };
        }
      }
    }
    const hint = available.length > 0 ? ` Available IPv4 interfaces: ${available.join(", ")}.` : "";
    throw new Error(`Network interface "${explicitName}" not found or has no IPv4 address.${hint}`);
  }

  const candidates = [];
  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!addrs || VIRTUAL_INTERFACE_RE.test(name)) continue;
    for (const a of addrs) {
      if (a.family !== "IPv4" || a.internal) continue;
      if (a.address.startsWith("169.254.") || a.address.startsWith("172.19.")) continue;
      candidates.push({ interfaceName: name, ipv4: a.address });
    }
  }

  if (candidates.length === 0) return null;

  const routeAlias =
    defaultRouteInterface !== undefined
      ? defaultRouteInterface
      : candidates.length > 1
        ? queryDefaultRouteInterfaceWindows()
        : null;

  if (routeAlias) {
    const byRoute = candidates.find(
      (c) => c.interfaceName.toLowerCase() === String(routeAlias).toLowerCase(),
    );
    if (byRoute) return byRoute;
  }

  const nonHostOnly = candidates.filter((c) => !c.ipv4.startsWith("192.168.56."));
  const pool = nonHostOnly.length > 0 ? nonHostOnly : candidates;

  const preferred = pool.find(
    (c) => /^(?:ethernet|wi-fi|wlan|en\d)/i.test(c.interfaceName) || c.ipv4.startsWith("192.168."),
  );
  return preferred || pool[0];
}

export function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}
