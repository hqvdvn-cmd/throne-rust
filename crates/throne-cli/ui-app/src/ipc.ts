import type {
  Appearance,
  AppStatePayload,
  Background,
  Connection,
  EditableSettings,
  Lang,
  Profile,
  Push,
  Routing,
  RunningProcess,
  State,
} from "./types";
type Toggle = { enabled: boolean };
type Id = { id: string };
type Commands = {
  getFullState: undefined;
  connect: { configSig?: string; groupId?: string };
  disconnect: undefined;
  switchProfile: { profile: Profile };
  setTun: Toggle;
  setSystemProxy: Toggle;
  relaunchElevated: undefined;
  runBenchmark: {
    groupId?: string;
    subscriptionId?: string;
    nodeSigs?: string[];
  };
  setUiMode: { mode: EditableSettings["uiMode"] };
  pingNodes: Commands["runBenchmark"];
  importFromClipboard: undefined;
  toggleRoutingLayer: Id & Toggle;
  saveRoutingLayers: Routing;
  updateValveSdr: undefined;
  createGroup: { name: string; nodeSigs: string[] };
  renameGroup: Id & { name: string };
  deleteGroup: Id;
  deleteNode: { configSig: string };
  setGroupNodes: Id & { nodeSigs: string[] };
  refreshSubscription: Id;
  deleteSubscription: Id & { removeNodes: boolean };
  fetchSubscription: { url: string; name?: string };
  importNodesText: { text: string; replace: boolean };
  importThroneDb: undefined;
  saveSettings: { settings: Partial<EditableSettings> };
  setLanguage: { lang: Lang };
  setAppearance: Partial<Omit<Appearance, "background">> & {
    background?: Partial<Omit<Background, "imageVersion" | "hasCustomImage">>;
  };
  pickBackgroundImage: undefined;
  clearBackgroundImage: undefined;
  runDoctor: undefined;
  clearLogs: undefined;
  fetchConnections: undefined;
  openOutputFolder: undefined;
};
type Args = {
  [K in keyof Commands]: Commands[K] extends undefined ? [K] : [K, Commands[K]];
}[keyof Commands];
export type Run = (
  ...args: Args
) => Promise<
  { ok: true; createdGroupId?: string } | { ok: false; error: string }
>;
type Payload =
  | AppStatePayload
  | {
      group?: { id: string };
      state?: AppStatePayload;
      connections?: Connection[];
      cleared?: boolean;
    };
type ProcessReplies = {
  listRunningProcesses: { processes: RunningProcess[] };
  pickProcessExecutable: {
    cancelled: boolean;
    name: string | null;
    hasIcon?: boolean;
  };
};
type Reply<T = Payload> = {
  id: string;
  ok: boolean;
  payload?: T;
  error?: string;
  code?: string;
};
declare global {
  interface Window {
    ipc?: { postMessage: (message: string) => void };
    __throneReceive?: (raw: string | Reply<unknown>) => void;
    __throneEvent?: (event: Push) => void;
  }
}
let serial = 0;
const waiting = new Map<string, (reply: Reply<unknown>) => void>();
export function listen(onEvent: (event: Push) => void) {
  window.__throneReceive = (raw) => {
    const reply: Reply<unknown> =
      typeof raw === "string" ? JSON.parse(raw) : raw;
    waiting.get(reply.id)?.(reply);
  };
  window.__throneEvent = onEvent;
  return () => {
    delete window.__throneReceive;
    delete window.__throneEvent;
    for (const [id, finish] of waiting) finish({ id, ok: false });
  };
}
export function request<K extends keyof ProcessReplies>(
  cmd: K,
): Promise<Reply<ProcessReplies[K]>>;
export function request(...args: Args): Promise<Reply>;
export function request(
  ...[cmd, payload = {}]: Args | [keyof ProcessReplies]
): Promise<Reply<unknown>> {
  return new Promise((resolve) => {
    const id = "ui-" + ++serial;
    const timer = window.setTimeout(
      () => finish({ id, ok: false, code: "TIMEOUT" }),
      cmd === "getFullState" ? 10000 : 300000,
    );
    function finish(reply: Reply<unknown>) {
      clearTimeout(timer);
      waiting.delete(id);
      resolve(reply);
    }
    waiting.set(id, finish);
    try {
      if (!window.ipc) return finish({ id, ok: false, code: "NO_IPC" });
      window.ipc.postMessage(JSON.stringify({ id, cmd, payload }));
    } catch {
      finish({ id, ok: false, code: "NO_IPC" });
    }
  });
}
export function snapshot(state: AppStatePayload): State {
  return {
    ...state,
    settings: { ...state.settings, uiMode: state.settings.uiMode ?? "lite" },
    groups: state.groups ?? state.settings.groups,
  };
}
export function applyReply(
  current: State | null,
  payload: Payload,
): State | null {
  if ("vpn" in payload) return snapshot(payload);
  if (payload.state) return snapshot(payload.state);
  if (!current) return null;
  if (payload.connections)
    return { ...current, connections: payload.connections };
  if (payload.cleared) return { ...current, logs: [] };
  return current;
}
export function applyTick(
  current: State | null,
  event: Extract<Push, { type: "tick" }>,
) {
  if (!current) return null;
  const lastSeq = current.logs.at(-1)?.seq ?? -1;
  const incoming = event.logs.filter((log) => log.seq > lastSeq);
  return {
    ...current,
    vpn: event.vpn,
    busy: event.busy,
    logs: incoming.length
      ? [...current.logs, ...incoming].slice(-1000)
      : current.logs,
  };
}
