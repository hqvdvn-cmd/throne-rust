import type { ServerNode, State, ViewProps } from "./types";

export function latency(node?: ServerNode) {
  return [node?.quickPingMs, node?.httpsAvgMs, node?.httpsMs].find(
    (v): v is number => v != null && Number.isFinite(v) && v > 0,
  );
}

export function fastestFirst(a: ServerNode, b: ServerNode) {
  return (latency(a) ?? Infinity) - (latency(b) ?? Infinity);
}

export function activeServer({ vpn, nodes }: State) {
  if (vpn.state.status !== "connected") return;
  const profile = vpn.activeProfile;
  const sig =
    vpn.activeNodeConfigSig ??
    (profile.kind === "singleNode" ? profile.configSig : undefined);
  if (sig) return nodes.find((n) => n.configSig === sig);
  const matches = nodes.filter((n) => n.name === vpn.activeNodeLabel);
  return matches.length === 1 ? matches[0] : undefined;
}

export function testingServers({ state: { busy }, pending }: ViewProps) {
  return (
    busy.ping ||
    busy.benchmark ||
    busy.hourly ||
    pending.has("pingNodes") ||
    pending.has("runBenchmark")
  );
}

export function changingServer({ state: { busy, vpn }, pending }: ViewProps) {
  return (
    busy.connecting ||
    ["connect", "disconnect", "switchProfile"].some((cmd) =>
      pending.has(cmd),
    ) ||
    vpn.state.status === "connecting" ||
    vpn.state.status === "stopping"
  );
}

export function connectServer(
  { run, state: { vpn } }: ViewProps,
  configSig: string,
) {
  return vpn.state.status === "connected"
    ? run("switchProfile", { profile: { kind: "singleNode", configSig } })
    : run("connect", { configSig });
}
