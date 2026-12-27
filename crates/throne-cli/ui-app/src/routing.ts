import type { Action, Routing, RoutingLayer, RuleKey, RuleType } from "./types";
import { rebase } from "./useDraft";

export const builtIn = new Set([
  "gaming-valve-sdr",
  "split-apps",
  "block-list",
]);
export const types: RuleType[] = [
  "Domains",
  "DomainSuffixes",
  "Cidrs",
  "ProcessNames",
];
export const byPriority = (a: RoutingLayer, b: RoutingLayer) =>
  a.priority - b.priority;
export function newLayer(name: string, priority: number): RoutingLayer {
  return {
    id: "custom-" + crypto.getRandomValues(new Uint32Array(4)).join("-"),
    name,
    enabled: true,
    priority,
    outbound: { kind: "default" },
    valveSdrEnabled: false,
    bypassLan: false,
    directDns: null,
    proxyDomains: [],
    proxyDomainSuffixes: [],
    proxyCidrs: [],
    proxyProcessNames: [],
    directDomains: [],
    directDomainSuffixes: [],
    directCidrs: [],
    directProcessNames: [],
    blockDomains: [],
    blockDomainSuffixes: [],
    blockCidrs: [],
    blockProcessNames: [],
  };
}

// Preserve unsaved additions and removals, but never resurrect a layer removed externally.
export function mergeRouting(
  base: Routing,
  local: Routing,
  incoming: Routing,
): Routing {
  const before = new Map(base.layers.map((l) => [l.id, l]));
  const edits = new Map(local.layers.map((l) => [l.id, l]));
  const layers = incoming.layers.flatMap((layer) => {
    const old = before.get(layer.id),
      draft = edits.get(layer.id);
    if (!old) return [layer];
    return draft ? [rebase(old, draft, layer)] : [];
  });
  for (const layer of local.layers) {
    if (!before.has(layer.id) && !layers.some((l) => l.id === layer.id))
      layers.push(layer);
  }
  return {
    defaultAction:
      base.defaultAction === incoming.defaultAction
        ? local.defaultAction
        : incoming.defaultAction,
    layers,
  };
}

function isCidr(value: string) {
  const pair = value.split("/");
  if (pair.length !== 2 || !/^\d{1,3}$/.test(pair[1])) return false;
  const [addr, prefix] = pair;
  if (addr.includes(":")) {
    if (!/^[a-f\d:.]+$/i.test(addr) || +prefix > 128) return false;
    try {
      return !!new URL("http://[" + addr + "]/").hostname;
    } catch {
      return false;
    }
  }
  const bytes = addr.split(".");
  return (
    +prefix <= 32 &&
    bytes.length === 4 &&
    bytes.every((b) => /^(0|[1-9]\d{0,2})$/.test(b) && +b <= 255)
  );
}

function classify(value: string): RuleType | null {
  if (/^[^/\\:*?"<>|]+\.exe$/i.test(value)) return "ProcessNames";
  if (value.includes("/")) return isCidr(value) ? "Cidrs" : null;
  const suffix = value.startsWith("."),
    domain = suffix ? value.slice(1) : value;
  if (
    domain.length > 253 ||
    domain.split(".").some((part) => !/^([\p{L}\p{N}_-]{1,63})$/u.test(part))
  )
    return null;
  return suffix ? "DomainSuffixes" : "Domains";
}

export function addRules(layer: RoutingLayer, action: Action, input: string) {
  const edits: Partial<Record<RuleKey, string[]>> = {};
  for (const item of input.split(/[,\r\n]+/)) {
    const value = item.trim();
    if (!value) continue;
    const type = classify(value);
    if (!type) return { invalid: value };
    const key: RuleKey = `${action}${type}`;
    const list = (edits[key] ??= [...layer[key]]);
    if (!list.includes(value)) list.push(value);
  }
  return { edits };
}
