import { useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  Check,
  Folder,
  Globe2,
  Layers,
  Power,
  Shield,
  ShieldCheck,
  Settings,
  Server,
  Gauge,
  BriefcaseBusiness,
  Wand2,
  Signal,
} from "lucide-react";
import { Modal, Segments, Toggle } from "../components/Controls";
import { TrafficChart } from "../components/Charts";
import { Fallback, RoutingView } from "./RoutingView";
import { translate, decimal, count } from "../i18n";
import { byPriority } from "../routing";
import type { Profile, ViewProps } from "../types";

export function OverviewView(props: ViewProps) {
  const { lang, state, navigate, run, pending } = props,
    t = translate(lang);
  const { vpn, settings, groups, busy, nodes, routing } = state;
  const status = vpn.state.status,
    connected = status === "connected";
  const changing =
    busy.connecting ||
    status === "connecting" ||
    status === "stopping" ||
    ["connect", "disconnect", "switchProfile", "setTun", "setSystemProxy"].some(
      (c) => pending.has(c),
    );
  const selected = connected ? vpn.activeProfile : settings.selectedProfile;
  const ordered = [...nodes].sort(
    (a, b) => (a.httpsMs || Infinity) - (b.httpsMs || Infinity),
  );
  const group =
    selected.kind === "group"
      ? groups.find((g) => g.id === selected.groupId)
      : undefined;
  const node =
    selected.kind === "singleNode"
      ? nodes.find((n) => n.configSig === selected.configSig)
      : undefined;
  const best =
    group &&
    ordered.find(
      (n) =>
        group.nodeSigs.includes(n.configSig) && n.httpsMs && n.alive !== false,
    );
  const active =
    node ??
    (connected ? nodes.find((n) => n.name === vpn.activeNodeLabel) : undefined);
  const name =
    group?.name ??
    node?.name ??
    (connected ? vpn.activeNodeLabel : null) ??
    t(selected.kind);
  const ping = active?.httpsMs || best?.httpsMs;
  const rate = (v: number) => decimal((v * 8) / 1e6, lang) + " " + t("mbps");
  const [tab, setTab] = useState<"servers" | "groups" | "profilesTab">(
    "servers",
  );
  const [changed, setChanged] = useState(false);
  if (changed && !connected) setChanged(false);
  const routeBusy =
    pending.has("toggleRoutingLayer") || pending.has("saveRoutingLayers");
  function choose(
    profile: Profile,
    name: string,
    detail: string,
    Icon: typeof Server,
    disabled = false,
  ) {
    const current =
      profile.kind === selected.kind &&
      (profile.kind === "group"
        ? profile.groupId === group?.id
        : profile.kind === "singleNode"
          ? profile.configSig === node?.configSig
          : true);
    return (
      <button
        key={
          profile.kind === "singleNode"
            ? profile.configSig
            : profile.kind === "group"
              ? profile.groupId
              : profile.kind
        }
        className="quick-choice"
        disabled={changing || disabled}
        aria-pressed={current}
        onClick={() => {
          if (!current) void run("switchProfile", { profile });
        }}
      >
        <Icon />
        <strong>{name}</strong>
        {current && <Check />}
        <span>{detail}</span>
      </button>
    );
  }
  const choices = ordered.filter((n) => n.alive !== false).slice(0, 5);
  if (node && !choices.includes(node)) choices.splice(0, 0, node);
  return (
    <div className="stack overview">
      <section className="panel connection">
        <div className="hero">
          <div className="power-cluster">
            <button
              className="power"
              data-status={status}
              aria-label={t(connected ? "disconnect" : "connect")}
              title={t(connected ? "disconnect" : "connect")}
              disabled={changing}
              onClick={() =>
                connected
                  ? run("disconnect")
                  : nodes.length
                    ? run("connect", {})
                    : navigate("servers")
              }
            >
              <Power />
            </button>
            <div className="connection-copy">
              <h2 role="status">{t(status)}</h2>
              <div className="endpoint">
                <strong>{name}</strong>
                {!!ping && (
                  <span title={t(active ? "ping" : "groupPing")}>
                    <Signal />
                    {!active && t("groupPing") + " "}
                    {Math.round(ping)} {t("ms")}
                  </span>
                )}
              </div>
              {connected && group && active && <small>{active.name}</small>}
              {!nodes.length && !connected && <p>{t("noServers")}</p>}
              {(vpn.state.message || vpn.lastError) && (
                <p role="alert">{vpn.state.message || vpn.lastError}</p>
              )}
            </div>
          </div>
          {connected && (
            <div className="traffic">
              <div className="legend">
                <span>
                  <ArrowDown className="down" aria-label={t("down")} />
                  {rate(vpn.traffic.downBps)}
                </span>
                <span>
                  <ArrowUp className="up" aria-label={t("up")} />
                  {rate(vpn.traffic.upBps)}
                </span>
              </div>
              {!!vpn.trafficHistory.length && <TrafficChart vpn={vpn} />}
            </div>
          )}
        </div>
        <div className="methods">
          <div>
            <Globe2 />
            <strong>{t("systemProxy")}</strong>
            <Toggle
              label={t("systemProxy")}
              checked={(connected ? vpn : settings).systemProxyEnabled}
              disabled={changing}
              onChange={(enabled) => run("setSystemProxy", { enabled })}
            />
          </div>
          <div>
            <ShieldCheck />
            <strong>TUN</strong>
            {!state.isElevated && (
              <button
                className="admin"
                disabled={pending.has("relaunchElevated")}
                title={t("needAdmin")}
                onClick={() => run("relaunchElevated")}
              >
                <Shield />
                {t("relaunch")}
              </button>
            )}
            <Toggle
              label="TUN"
              checked={(connected ? vpn : settings).tunEnabled}
              disabled={
                changing ||
                (!state.isElevated && !(connected ? vpn : settings).tunEnabled)
              }
              onChange={(enabled) => run("setTun", { enabled })}
            />
          </div>
        </div>
      </section>
      <div className="home-grid">
        <section className="panel stack home-layers">
          <h2>
            <Layers />
            {t("layers")}
          </h2>
          <div className="home-list">
            {[...routing.layers].sort(byPriority).map((layer) => {
              const label = t("editLayer") + " · " + layer.name;
              const gear = (
                <button
                  className="quiet icon-btn"
                  disabled={routeBusy}
                  title={t("editLayer")}
                  aria-label={label}
                  onClick={() => {
                    if (settings.uiMode === "advanced")
                      navigate("routing", layer.id);
                  }}
                >
                  <Settings />
                </button>
              );
              return (
                <div className="home-layer" key={layer.id}>
                  <strong>{layer.name}</strong>
                  {settings.uiMode === "advanced" ? (
                    gear
                  ) : (
                    <Modal lang={lang} trigger={gear} title={t("editLayer")}>
                      {(close) => (
                        <RoutingView
                          {...props}
                          layerId={layer.id}
                          close={() => {
                            setChanged(true);
                            close();
                          }}
                        />
                      )}
                    </Modal>
                  )}
                  <Toggle
                    label={layer.name}
                    disabled={routeBusy}
                    checked={layer.enabled}
                    onChange={async (enabled) => {
                      if (
                        (
                          await run("toggleRoutingLayer", {
                            id: layer.id,
                            enabled,
                          })
                        ).ok
                      )
                        setChanged(true);
                    }}
                  />
                </div>
              );
            })}
            {!routing.layers.length && <p>{t("emptyLayers")}</p>}
          </div>
          <Fallback
            lang={lang}
            value={routing.defaultAction}
            disabled={routeBusy}
            change={async (defaultAction) => {
              if (
                (
                  await run("saveRoutingLayers", {
                    defaultAction,
                    layers: routing.layers,
                  })
                ).ok
              )
                setChanged(true);
            }}
          />
          {connected && changed && (
            <small role="status">{t("nextStart")}</small>
          )}
        </section>
        <section className="panel stack quick">
          <h2>
            <Server />
            {t("quick")}
          </h2>
          <Segments
            label={t("quick")}
            current={tab}
            onSelect={setTab}
            items={[
              ["servers", t("servers")],
              ["groups", t("groups")],
              ["profilesTab", t("profilesTab")],
            ]}
          />
          <div className="quick-list">
            {tab === "servers" ? (
              choices.length ? (
                choices
                  .slice(0, 5)
                  .map((n) =>
                    choose(
                      { kind: "singleNode", configSig: n.configSig },
                      n.name,
                      n.httpsMs
                        ? Math.round(n.httpsMs) + " " + t("ms")
                        : t("noPing"),
                      Globe2,
                    ),
                  )
              ) : (
                <p>{t(nodes.length ? "offline" : "noServers")}</p>
              )
            ) : tab === "groups" ? (
              groups.length ? (
                groups.map((g) =>
                  choose(
                    { kind: "group", groupId: g.id },
                    g.name,
                    count(lang, g.nodeSigs.length, "node"),
                    Folder,
                    !g.nodeSigs.length,
                  ),
                )
              ) : (
                <p>{t("noGroups")}</p>
              )
            ) : (
              (
                [
                  ["gaming", Gauge],
                  ["work", BriefcaseBusiness],
                  ["autoSelector", Wand2],
                ] as const
              ).map(([kind, Icon]) => choose({ kind }, t(kind), "", Icon))
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
