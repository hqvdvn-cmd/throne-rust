import { useEffect, useState, useRef } from "react";
import {
  ScrollText,
  Shield,
  Server,
  Route,
  Settings,
  X,
  ShieldAlert,
} from "lucide-react";
import {
  applyReply,
  applyTick,
  listen,
  request,
  snapshot,
  type Run,
} from "./ipc";
import type { Destination, Frame, State, View } from "./types";
import { translate } from "./i18n";
import { OverviewView } from "./views/OverviewView";
import { ServersView } from "./views/ServersView";
import { RoutingView } from "./views/RoutingView";
import { LogsView } from "./views/LogsView";
import { ModeSwitch } from "./components/Controls";
import { SettingsView } from "./views/SettingsView";
import "./app.css";

const dialogCommands = new Set([
  "saveRoutingLayers",
  "renameGroup",
  "createGroup",
  "setGroupNodes",
  "deleteSubscription",
  "deleteGroup",
  "deleteNode",
  "fetchSubscription",
  "importNodesText",
  "importThroneDb",
]);
const screens = {
  overview: OverviewView,
  servers: ServersView,
  routing: RoutingView,
  logs: LogsView,
  settings: SettingsView,
};
const icons = {
  overview: Shield,
  servers: Server,
  routing: Route,
  logs: ScrollText,
  settings: Settings,
};
const views = Object.keys(screens) as View[];
export default function App() {
  const [state, setState] = useState<State | null>(null);
  const [page, setPage] = useState<Destination & { view: View }>({
    view: "overview",
  });
  const navigate = (view: View, destination?: Destination) =>
    setPage({ view, ...destination });
  const advanced = state?.settings.uiMode === "advanced";
  const allowed = views.filter(
    (v) => advanced || (v !== "routing" && v !== "logs"),
  );
  const view = allowed.includes(page.view) ? page.view : "overview";
  useEffect(() => {
    if (view !== page.view) navigate(view);
  }, [view, page.view]);
  const [notice, setNotice] = useState("");
  const flights = useRef(new Set<string>());
  const [pending, setPending] = useState(new Set<string>());
  const lang = state?.settings.lang ?? "ru",
    t = translate(lang);
  const main = useRef<HTMLElement>(null);
  const run: Run = async (...args) => {
    const [cmd] = args;
    if (flights.current.has(cmd)) return { ok: false, error: t("TASK_BUSY") };
    flights.current.add(cmd);
    setPending(new Set(flights.current));
    setNotice("");
    const reply = await request(...args);
    flights.current.delete(cmd);
    setPending(new Set(flights.current));
    const payload = reply.payload;
    if (reply.ok && payload) setState((prev) => applyReply(prev, payload));
    if (!reply.ok) {
      const code = reply.code;
      const known =
        code === "NO_IPC" ||
        code === "TIMEOUT" ||
        code === "TASK_BUSY" ||
        code === "NO_NODES" ||
        code === "LAYER_DEPENDENCY";
      const error =
        code === "LAYER_DEPENDENCY" && cmd === "deleteNode"
          ? t(code)
          : reply.error?.trim() || (known ? t(code) : t("failed"));
      if (!dialogCommands.has(cmd) || !document.querySelector("dialog[open]"))
        setNotice(error);
      return { ok: false, error };
    }
    return {
      ok: true,
      createdGroupId:
        payload && "group" in payload ? payload.group?.id : undefined,
    };
  };
  useEffect(() => {
    function suppressMenu(event: MouseEvent) {
      if (!(
        event.target instanceof Element &&
        event.target.closest('input,textarea,[contenteditable="true"]')
      ))
        event.preventDefault();
    }
    document.addEventListener("contextmenu", suppressMenu, true);
    const cleanup = listen((event) => {
      if (event.type === "state") setState(snapshot(event.state));
      else if (event.type === "tick")
        setState((prev) => applyTick(prev, event));
      else setNotice(event.message);
    });
    const timer = setTimeout(() => void run("getFullState"), 0);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("contextmenu", suppressMenu, true);
      cleanup();
    };
  }, []);
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);
  useEffect(() => {
    main.current?.scrollTo(0, 0);
  }, [view]);
  // Keep the latest frame alive across navigation and serialize it with other appearance writes.
  const [preview, setPreview] = useState<{ version: number; frame: Frame }>();
  const background = state?.settings.appearance.background;
  const writingAppearance = pending.has("setAppearance");
  const inFlight = useRef<typeof preview>(undefined);
  useEffect(() => {
    if (!preview) return;
    if (
      preview.version !== background?.imageVersion ||
      !background.hasCustomImage
    ) {
      setPreview(undefined);
      return;
    }
    if (writingAppearance || inFlight.current === preview) return;
    const timer = setTimeout(async () => {
      if (flights.current.has("setAppearance")) return;
      inFlight.current = preview;
      await run("setAppearance", { background: preview.frame });
      setPreview((latest) => (latest === preview ? undefined : latest));
      inFlight.current = undefined;
    }, 180);
    return () => clearTimeout(timer);
  }, [
    preview,
    background?.imageVersion,
    background?.hasCustomImage,
    writingAppearance,
  ]);
  if (!state)
    return (
      <main className="loading" role="status">
        {notice || t("loading")}
        {notice && (
          <button onClick={() => run("getFullState")}>{t("retry")}</button>
        )}
      </main>
    );
  const { vpn, settings } = state,
    { themePreset, accentColor, background: bg } = settings.appearance;
  const frame =
    preview?.version === bg.imageVersion
      ? preview.frame
      : {
          scalePct: bg.scalePct ?? 100,
          posXPct: bg.posXPct ?? 50,
          posYPct: bg.posYPct ?? 50,
        };
  const status = vpn.state.status;
  const Screen = screens[view];
  return (
    <div
      className="app-root tabular-nums"
      data-theme={themePreset}
      data-accent={accentColor}
      data-background={bg.kind}
      data-blur={bg.blurPx}
      data-overlay={bg.overlayOpacity}
      data-surface={bg.surfaceOpacity}
    >
      <a className="skip" href="#main">
        {t("skip")}
      </a>
      {bg.kind === "image" && bg.hasCustomImage && (
        <img
          className="bg-layer-img"
          data-bg-scale={frame.scalePct}
          data-bg-x={frame.posXPct}
          data-bg-y={frame.posYPct}
          src={"/bg/active?v=" + bg.imageVersion}
          alt=""
        />
      )}
      {bg.kind === "gradient" && (
        <div className="bg-layer" data-preset={bg.presetId || "aurora"} />
      )}
      {bg.kind !== "none" && <div className="bg-overlay" />}
      <aside className="sidebar">
        <div className="brand">
          <span>
            <BrandMark />
          </span>
          <div>
            <strong>Throne SDR</strong>
          </div>
        </div>
        <nav aria-label={t("navigation")}>
          {allowed.map((item) => {
            const Icon = icons[item];
            return (
              <button
                key={item}
                aria-label={t(item)}
                title={t(item)}
                className="nav-item"
                data-active={view === item}
                aria-current={view === item ? "page" : undefined}
                onClick={() => navigate(item)}
              >
                <Icon />
                <span>{t(item)}</span>
              </button>
            );
          })}
        </nav>
        <footer>
          <ModeSwitch
            label={t("mode")}
            mode={settings.uiMode}
            run={run}
            pending={pending}
          />
          <span className="version">
            <i className="dot" data-status={status} title={t(status)} />
            Throne SDR · UI v4
          </span>
        </footer>
      </aside>
      <main id="main" ref={main} className="main" tabIndex={-1}>
        <header className={view === "overview" ? "sr-only" : ""}>
          <h1>{t(view)}</h1>
        </header>
        {!!state.status.warnings.length && (
          <Warnings
            key={JSON.stringify(state.status.warnings)}
            messages={state.status.warnings}
            close={t("close")}
          />
        )}
        {notice && (
          <div role="alert" className="banner">
            <span>{notice}</span>
            <button
              aria-label={t("close")}
              className="icon-btn ml-auto"
              onClick={() => setNotice("")}
            >
              <X />
            </button>
          </div>
        )}
        <Screen
          state={state}
          frame={frame}
          adjustFrame={(next) =>
            setPreview({ version: bg.imageVersion, frame: next })
          }
          lang={lang}
          run={run}
          navigate={navigate}
          layerId={page.layerId}
          groupId={page.groupId}
          createGroup={page.createGroup}
          pending={pending}
        />
      </main>
    </div>
  );
}

function BrandMark() {
  return (
    <svg
      className="brand-crest"
      viewBox="0 0 256 256"
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        <linearGradient id="throne-crest-left" x1="0" y1="0" x2=".67" y2="1">
          <stop stopColor="#e7dfff" />
          <stop offset=".34" stopColor="#b39bff" />
          <stop offset=".7" stopColor="#825aff" />
          <stop offset="1" stopColor="#492bd1" />
        </linearGradient>
        <linearGradient id="throne-crest-right" x1="1" y1="0" x2=".24" y2=".91">
          <stop stopColor="#bfaeff" />
          <stop offset=".37" stopColor="#8860ff" />
          <stop offset=".7" stopColor="#5935dc" />
          <stop offset="1" stopColor="#311677" />
        </linearGradient>
        <linearGradient id="throne-crest-fold" x1=".9" y1="0" x2=".32" y2="1">
          <stop stopColor="#f9f8ff" />
          <stop offset=".37" stopColor="#bfbfff" />
          <stop offset=".75" stopColor="#7377fe" />
          <stop offset="1" stopColor="#5643fb" />
        </linearGradient>
        <linearGradient id="throne-crest-point" x1=".12" y1="0" x2=".68" y2="1">
          <stop stopColor="#fff" />
          <stop offset=".56" stopColor="#e6deff" />
          <stop offset="1" stopColor="#9d91ff" />
        </linearGradient>
      </defs>
      <path
        fill="#342473"
        stroke="#382180"
        strokeWidth="3"
        strokeLinejoin="round"
        d="M8 41 78 66 157 151 193 111 153 126 144 115 182 66 248 41 218 144 128 244 38 144Z"
      />
      <path
        fill="url(#throne-crest-right)"
        d="M248 41 218 144 128 244 97 209 193 111 153 126 144 115 182 66Z"
      />
      <path fill="#4721af" d="M248 41 193 111 153 126 144 115 182 66Z" />
      <path fill="#b5acff" d="M248 41 183 83 144 115 182 66Z" />
      <path
        fill="url(#throne-crest-left)"
        d="M8 41 78 66 157 151 128 184 63 111 91 169 128 244 38 144Z"
      />
      <path fill="#6431eb" d="M8 41 63 111 128 184 91 169Z" />
      <path fill="#9e70ff" d="M8 41 78 66 157 151 74 84Z" />
      <path fill="#efe9ff" d="M8 41 78 66 157 151 75 72Z" />
      <path fill="#35207d" d="M63 111 128 184 193 111 128 213Z" />
      <path
        fill="url(#throne-crest-fold)"
        d="M248 41 218 144 128 244 101 214 193 111Z"
      />
      <path fill="#302181" d="M248 41 218 144 128 244 207 133Z" />
      <path fill="#aa90ff" d="M38 144 63 111 101 214Z" opacity=".58" />
      <path
        fill="url(#throne-crest-point)"
        stroke="#5946c9"
        strokeWidth="4"
        strokeLinejoin="round"
        d="M128 13 165 51 128 96 91 51Z"
      />
      <path fill="#8766fc" d="M128 13 165 51 128 96Z" />
      <path fill="#fff" d="M128 13 128 55 91 51Z" />
    </svg>
  );
}

function Warnings({ messages, close }: { messages: string[]; close: string }) {
  const [dismissed, setDismissed] = useState(false);
  if (dismissed) return null;
  return (
    <div className="banner" role="alert">
      <ShieldAlert />
      <ul>
        {messages.map((message, i) => (
          <li key={i}>{message}</li>
        ))}
      </ul>
      <button
        className="icon-btn ml-auto"
        aria-label={close}
        onClick={() => setDismissed(true)}
      >
        <X />
      </button>
    </div>
  );
}
