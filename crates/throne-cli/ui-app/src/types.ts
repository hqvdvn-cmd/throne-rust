export type Lang = "ru" | "en";
export type View = "overview" | "servers" | "routing" | "logs" | "settings";
export type Theme =
  "obsidian" | "midnight" | "nord" | "mocha" | "daylight" | "paper";
export type Accent = "blue" | "cyan" | "emerald" | "violet" | "amber" | "rose";
export type Background = {
  kind: "none" | "gradient" | "image";
  presetId: string;
  blurPx: number;
  overlayOpacity: number;
  surfaceOpacity: number;
  hasCustomImage: boolean;
  imageVersion: number;
  scalePct?: number;
  posXPct?: number;
  posYPct?: number;
};
export type Appearance = {
  themePreset: Theme;
  accentColor: Accent;
  background: Background;
};
export type Profile =
  | { kind: "gaming" | "work" | "autoSelector" }
  | { kind: "group"; groupId: string }
  | { kind: "singleNode"; configSig: string };
export type CustomGroup = {
  id: string;
  name: string;
  nodeSigs: string[];
  createdAtUtc: string;
};
export type Subscription = {
  id: string;
  name: string;
  maskedUrl: string;
  nodeCount: number;
  updatedAtUtc?: string;
  uploadBytes?: number;
  downloadBytes?: number;
  totalBytes?: number;
  expireUtc?: string;
};
export type ServerNode = {
  id: number;
  configSig: string;
  name: string;
  region: string;
  protocol: "vless" | "hysteria2" | "trojan" | "shadowsocks" | "vmess" | "tuic";
  sourceKind: "manual" | "subscription" | "throneDb";
  subscriptionId?: string;
  subscriptionName?: string;
  udpGrade?: "A" | "B" | "C" | "D" | "noUDP";
  dlMbps?: number;
  httpsMs?: number | null;
  httpsAvgMs?: number | null;
  quickPingMs?: number | null;
  udpLossPct?: number;
  udpJitterMs?: number;
  alive?: boolean;
};
export type UiMode = "lite" | "advanced";
export type RunningProcess = {
  name: string;
  hasWindow: boolean;
  hasIcon?: boolean;
  instanceCount: number;
};
export type Action = "proxy" | "direct" | "block";
export type RuleType = "Domains" | "DomainSuffixes" | "ProcessNames" | "Cidrs";
export type RuleKey = `${Action}${RuleType}`;
export type Outbound =
  | { kind: "default" | "direct" | "block" }
  | Extract<Profile, { kind: "singleNode" | "group" }>;
export type RoutingLayer = Record<RuleKey, string[]> & {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  outbound: Outbound;
  valveSdrEnabled: boolean;
  bypassLan?: boolean;
  directDns?: string | null;
};
export type Routing = {
  defaultAction: "proxy" | "direct";
  layers: RoutingLayer[];
  bypassLan?: boolean;
  bypassLanAndValveInGlobal?: boolean;
  directDns?: string;
};
export type EditableSettings = {
  uiMode: UiMode;
  startWithWindows: boolean;
  startMinimized: boolean;
  minimizeToTrayOnClose: boolean;
  autoConnectOnStart: boolean;
  allowLan: boolean;
  autoCheckIntervalMin: number;
  autoCheckEnabled: boolean;
  mixedPort: number;
  singBoxPath?: string | null;
  nodesPath?: string | null;
};
export type Settings = EditableSettings & {
  appearance: Appearance;
  lang: Lang;
  selectedProfile: Profile;
  groups: CustomGroup[];
  tunEnabled: boolean;
  systemProxyEnabled: boolean;
};
export type Vpn = {
  state: {
    status: "disconnected" | "connecting" | "connected" | "stopping" | "error";
    message?: string;
  };
  activeProfile: Profile;
  tunEnabled: boolean;
  systemProxyEnabled: boolean;
  isElevated: boolean;
  mixedPort: number;
  connectedSinceUtc: string | null;
  activeConnectionsCount: number;
  activeNodeConfigSig?: string | null;
  activeNodeLabel: string | null;
  lastError: string | null;
  traffic: {
    upBps: number;
    downBps: number;
    upTotalBytes: number;
    downTotalBytes: number;
  };
  trafficHistory: [up: number, down: number][];
};
export type LogEntry = {
  seq: number;
  timestamp: string;
  level: "info" | "trace" | "debug" | "warn" | "error";
  message: string;
};
export type Connection = {
  id: string;
  host: string;
  network: string;
  dstPort: string;
  rule: string;
  chain: string;
  upload: number;
  download: number;
  start: string;
};
export type Check = {
  id: string;
  label: string;
  status: "OK" | "FAIL" | "INFO" | "WARN";
  detail: string;
  fix: string | null;
};
export type Busy = Record<
  | "ping"
  | "benchmark"
  | "hourly"
  | "sdr"
  | "doctor"
  | "subscription"
  | "connecting",
  boolean
>;
export type AppStatePayload = {
  vpn: Vpn;
  settings: Settings;
  groups?: CustomGroup[];
  subscriptions: Subscription[];
  nodes: ServerNode[];
  routing: Routing;
  physicalNic: string | null;
  status: {
    history: { aliveCount: number; testedCount: number }[];
    valve: { totalCidrs: number; stale: boolean; updatedAtUtc: string } | null;
    warnings: string[];
  };
  logs: LogEntry[];
  connections: Connection[];
  doctor: {
    checks: Check[];
    ok: boolean;
    errors: number;
    warnings: number;
    checkedAtUtc: string;
  } | null;
  busy: Busy;
  isElevated: boolean;
  outDir: string;
};
export type State = AppStatePayload & { groups: CustomGroup[] };
export type Push =
  | { type: "state"; state: AppStatePayload }
  | { type: "notice"; message: string }
  | { type: "tick"; vpn: Vpn; logs: LogEntry[]; busy: Busy };
export type Destination = {
  layerId?: string;
  groupId?: string;
  createGroup?: boolean;
};
export type ViewProps = Destination & {
  state: State;
  lang: Lang;
  navigate: (view: View, destination?: Destination) => void;
  run: import("./ipc").Run;
  pending: ReadonlySet<string>;
  frame: Frame;
  adjustFrame: (frame: Frame) => void;
};

export type Frame = Required<
  Pick<Background, "scalePct" | "posXPct" | "posYPct">
>;
