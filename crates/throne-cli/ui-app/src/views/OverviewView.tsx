import { useMemo, useState } from "react";
import {
  Activity,
  Plus,
  SlidersHorizontal,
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

import { useServerMenu } from "../components/ServerContextMenu";
import {
  activeServer,
  fastestFirst,
  latency,
  testingServers,
} from "../servers";
import { Fallback, GlobalRouting, RoutingView } from "./RoutingView";
import { translate, decimal, count } from "../i18n";
import { byPriority, routingDraft } from "../routing";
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
  const ordered = useMemo(() => [...nodes].sort(fastestFirst), [nodes]);
  const { handlers, menu } = useServerMenu(props);
  const group =
    selected.kind === "group"
      ? groups.find((g) => g.id === selected.groupId)
      : undefined;
  const node =
    selected.kind === "singleNode"
      ? nodes.find((n) => n.configSig === selected.configSig)
      : undefined;
  const active = activeServer(state);
  const best = useMemo(() => {
    if (!group) return;
    const members = new Set(group.nodeSigs);
    return ordered.find((n) => members.has(n.configSig) && n.alive !== false);
  }, [group, ordered]);
  const endpoint = active ?? node ?? best;
  const name =
    group?.name ??
    active?.name ??
    node?.name ??
    (connected ? vpn.activeNodeLabel : null) ??
    t(selected.kind);
  const ping = latency(endpoint);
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
    manageEmpty?: () => void,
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
        aria-haspopup={profile.kind === "singleNode" ? "menu" : undefined}
        {...(profile.kind === "singleNode" ? handlers(profile.configSig) : {})}
        disabled={changing && !manageEmpty}
        aria-pressed={current}
        onClick={() => {
          if (manageEmpty) return manageEmpty();
          if (!current) void run("switchProfile", { profile });
        }}
      >
        <Icon />
        <strong title={name}>{name}</strong>
        {current && <Check />}
        <span>{detail}</span>
      </button>
    );
  }
  const visible = useMemo(() => {
    const choices = ordered.filter((n) => n.alive !== false).slice(0, 5);
    if (node && !choices.includes(node)) choices.unshift(node);
    return choices.slice(0, 5);
  }, [ordered, node]);
  const nodeSigs = useMemo(
    () =>
      tab === "groups"
        ? [
            ...new Set(
              group ? group.nodeSigs : groups.flatMap((g) => g.nodeSigs),
            ),
          ]
        : (tab === "profilesTab" ? nodes : visible).map((n) => n.configSig),
    [tab, group, groups, nodes, visible],
  );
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
                <strong title={name}>{name}</strong>
                {endpoint?.region && (
                  <span className="badge">{endpoint.region}</span>
                )}
                {!!ping && (
                  <span title={t(!active && best ? "groupPing" : "ping")}>
                    <Signal />
                    {!active && best && t("groupPing") + " "}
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
          <div className="layer-heading">
            <h2>
              <Layers />
              {t("layers")}
            </h2>
            <small>{t("precedence")}</small>
          </div>
          <div className="home-list">
            {[...routing.layers].sort(byPriority).map((layer, i) => {
              const label = t("editLayer") + " · " + layer.name;
              const gear = (
                <button
                  className="quiet icon-btn"
                  disabled={routeBusy}
                  title={t("editLayer")}
                  aria-label={label}
                  onClick={() => {
                    if (settings.uiMode === "advanced")
                      navigate("routing", { layerId: layer.id });
                  }}
                >
                  <Settings />
                </button>
              );
              return (
                <div className="home-layer" key={layer.id}>
                  <span className="rank">#{i + 1}</span>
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
          <Modal
            lang={lang}
            title={t("globalRouting")}
            trigger={
              <button className="global-trigger" disabled={routeBusy}>
                <SlidersHorizontal />
                {t("globalRouting")}
              </button>
            }
          >
            {(close) => (
              <GlobalRouting
                {...props}
                close={() => {
                  setChanged(true);
                  close();
                }}
              />
            )}
          </Modal>
          <Fallback
            lang={lang}
            value={routing.defaultAction}
            disabled={routeBusy}
            change={async (defaultAction) => {
              if (
                (
                  await run("saveRoutingLayers", {
                    ...routingDraft(routing),
                    defaultAction,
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
          <div className="between quick-head">
            <h2>
              <Server />
              {t("quick")}
            </h2>
            <button
              disabled={testingServers(props) || !nodeSigs.length}
              aria-busy={busy.ping || pending.has("pingNodes")}
              onClick={() => run("pingNodes", { nodeSigs })}
            >
              <Activity />
              {t("ping")}
            </button>
          </div>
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
          {tab === "groups" && (
            <button
              className="create-group"
              onClick={() => navigate("servers", { createGroup: true })}
            >
              <Plus />
              {t("newGroup")}
            </button>
          )}
          <div className="quick-list">
            {tab === "servers" ? (
              visible.length ? (
                visible.map((n) =>
                  choose(
                    { kind: "singleNode", configSig: n.configSig },
                    n.name,
                    latency(n)
                      ? Math.round(latency(n)!) + " " + t("ms")
                      : t("noPing"),
                    Globe2,
                  ),
                )
              ) : (
                <p>{t(nodes.length ? "offline" : "noServers")}</p>
              )
            ) : tab === "groups" ? (
              <>
                {!groups.length && <p>{t("noGroups")}</p>}
                {groups.map((g) => {
                  const manage = () => navigate("servers", { groupId: g.id });
                  return (
                    <div className="quick-group" key={g.id}>
                      {choose(
                        { kind: "group", groupId: g.id },
                        g.name,
                        count(lang, g.nodeSigs.length, "node"),
                        Folder,
                        g.nodeSigs.length ? undefined : manage,
                      )}
                      <button
                        className="icon-btn"
                        title={t("manageGroup")}
                        aria-label={t("manageGroup") + " · " + g.name}
                        onClick={manage}
                      >
                        <SlidersHorizontal />
                      </button>
                    </div>
                  );
                })}
              </>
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
      {menu}
    </div>
  );
}
