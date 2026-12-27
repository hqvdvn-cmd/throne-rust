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
    ...rebase(base, local, incoming),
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
    const duplicate =
      type === "ProcessNames"
        ? list.some((item) => item.toLowerCase() === value.toLowerCase())
        : list.includes(value);
    if (!duplicate) list.push(value);
  }
  return { edits };
}

const actions: Action[] = ["block", "proxy", "direct"];
export function actionOf(layer: RoutingLayer): Action {
  const { kind } = layer.outbound;
  return kind === "direct" || kind === "block" ? kind : "proxy";
}

export function assignAction(
  layer: RoutingLayer,
  action: Action,
): RoutingLayer {
  const result = {
    ...layer,
    outbound:
      action === "proxy"
        ? actionOf(layer) === "proxy"
          ? layer.outbound
          : { kind: "default" as const }
        : { kind: action },
    valveSdrEnabled: action === "direct" && layer.valveSdrEnabled,
  };
  for (const type of types) {
    const values = new Set(actions.flatMap((a) => layer[`${a}${type}`]));
    for (const a of actions)
      result[`${a}${type}`] = a === action ? [...values] : [];
  }
  return result;
}

// Legacy proxy* rules used outbound as their destination. Explicit block* and
// direct* rules always kept their own destination, regardless of outbound.
export function actionsIn(layer: RoutingLayer) {
  const used = new Set<Action>();
  for (const a of actions) {
    if (types.some((type) => layer[`${a}${type}`].length))
      used.add(a === "proxy" ? actionOf(layer) : a);
  }
  if (layer.valveSdrEnabled) used.add("direct");
  if (!used.size) used.add(actionOf(layer));
  return actions.filter((a) => used.has(a));
}

export function routingDraft(raw: Routing): Routing {
  const enabled = raw.layers.filter((l) => l.enabled).sort(byPriority);
  return {
    defaultAction: raw.defaultAction,
    bypassLan:
      enabled.some((l) => l.bypassLan) ||
      (raw.bypassLan ?? raw.bypassLanAndValveInGlobal ?? false),
    directDns:
      enabled.find((l) => l.directDns)?.directDns ?? raw.directDns ?? "",
    layers: raw.layers.map(({ bypassLan, directDns, ...layer }) => {
      const used = actionsIn(layer);
      return used.length === 1 ? assignAction(layer, used[0]) : layer;
    }),
  };
}

export function splitLayer(
  layers: RoutingLayer[],
  layer: RoutingLayer,
  label: (a: Action) => string,
) {
  const used = actionsIn(layer);
  const parts = used.map((action, i) => {
    const part = { ...layer };
    if (i) {
      part.id = newLayer("", 0).id;
      part.name = layer.name.slice(0, 60) + " · " + label(action);
    }
    for (const a of actions) {
      if ((a === "proxy" ? actionOf(layer) : a) !== action)
        for (const type of types) part[`${a}${type}`] = [];
    }
    return assignAction(part, action);
  });
  return layers
    .flatMap((l) => (l.id === layer.id ? parts : [l]))
    .map((l, i) => ({ ...l, priority: (i + 1) * 10 }));
}

export function conflicts(layer: RoutingLayer, layers: RoutingLayer[]) {
  const found: {
    rule: string;
    other: string;
    otherId: string;
    type: RuleType;
    winner: string;
    winnerId: string;
  }[] = [];
  const layerIdx = layers.findIndex((l) => l.id === layer.id);
  for (const type of types) {
    const rules = new Map<string, { value: string; isBlock: boolean }>();
    for (const a of actions) {
      const effectiveAction = a === "proxy" ? actionOf(layer) : a;
      for (const value of layer[`${a}${type}`]) {
        const key = value.toLowerCase();
        const prev = rules.get(key);
        if (!prev || effectiveAction === "block") {
          rules.set(key, { value, isBlock: effectiveAction === "block" });
        }
      }
    }
    if (!rules.size) continue;
    for (const other of layers) {
      if (!other.enabled || layer.id === other.id) continue;
      const otherIdx = layers.indexOf(other);
      for (const a of actions) {
        const otherIsBlock = (a === "proxy" ? actionOf(other) : a) === "block";
        for (const value of other[`${a}${type}`]) {
          const key = value.toLowerCase(),
            entry = rules.get(key);
          if (!entry) continue;
          rules.delete(key);
          // Match Rust runtime_config.rs: Block rules always precede Proxy/Direct rules;
          // within the same tier, the higher-priority (earlier) enabled layer wins.
          const layerWins =
            layer.enabled &&
            (entry.isBlock !== otherIsBlock
              ? entry.isBlock
              : layerIdx >= 0 && layerIdx < otherIdx);
          found.push({
            rule: entry.value,
            other: other.name,
            otherId: other.id,
            type,
            winnerId: layerWins ? layer.id : other.id,
            winner: (layerWins ? layer : other).name,
          });
        }
      }
    }
  }
  return found;
}
