import { useState } from "react";
import {
  ClipboardPaste,
  Activity,
  Check,
  ChevronRight,
  Database,
  Gauge,
  Link2,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
} from "lucide-react";
import { count, decimal, translate } from "../i18n";
import { Segments } from "../components/Controls";
import {
  ImportDialog,
  Membership,
  RemoveCollection,
} from "../components/ServerDialogs";
import { GroupEditor } from "../components/GroupEditor";
import type { ViewProps, ServerNode, Subscription, Lang } from "../types";
const protocols = {
  vless: "VLESS",
  hysteria2: "Hy2",
  trojan: "Trojan",
  shadowsocks: "SS",
  vmess: "VMess",
  tuic: "TUIC",
} as const;
function SubscriptionInfo({ sub, lang }: { sub: Subscription; lang: Lang }) {
  const t = translate(lang);
  const usage =
    sub.downloadBytes !== undefined || sub.uploadBytes !== undefined;
  const total = sub.totalBytes;
  const gb = (bytes: number) =>
    (bytes / 1e9).toLocaleString(lang, { maximumFractionDigits: 2 });
  const expiry = sub.expireUtc && new Date(sub.expireUtc);
  return (
    <>
      {(usage || !!total) && (
        <small>
          {usage && gb((sub.downloadBytes ?? 0) + (sub.uploadBytes ?? 0))}
          {usage && !!total && " / "}
          {!!total && gb(total)} {t("quota")}
        </small>
      )}
      {expiry && Number.isFinite(expiry.getTime()) && (
        <small>
          {t("expires")}{" "}
          {expiry.toLocaleDateString(lang, {
            year: "numeric",
            month: "short",
            day: "numeric",
          })}
        </small>
      )}
    </>
  );
}
type Filter = "all" | ServerNode["protocol"];
export function ServersView(props: ViewProps) {
  const { lang, run, state, pending } = props,
    { nodes, subscriptions, groups, busy, vpn } = state,
    t = translate(lang);
  const advanced = state.settings.uiMode === "advanced";
  const [selected, setSelected] = useState(""),
    [query, setQuery] = useState(""),
    [protocol, setProtocol] = useState<Filter>("all");
  if (!advanced && protocol !== "all") setProtocol("all");
  const group = groups.find((g) => "g:" + g.id === selected),
    sub = subscriptions.find((s) => "s:" + s.id === selected);
  const members = group && new Set(group.nodeSigs);
  const search = query.trim().toLowerCase();
  const rows = nodes.filter(
    (n) =>
      (!sub || n.subscriptionId === sub.id) &&
      (!members || members.has(n.configSig)) &&
      (protocol === "all" || n.protocol === protocol) &&
      [n.name, n.region, n.subscriptionName, n.protocol, protocols[n.protocol]]
        .join(" ")
        .toLowerCase()
        .includes(search),
  );
  rows.sort((a, b) => (a.httpsMs || Infinity) - (b.httpsMs || Infinity));
  const scope =
    search || protocol !== "all"
      ? { nodeSigs: rows.map((n) => n.configSig) }
      : group
        ? { groupId: group.id }
        : sub
          ? { subscriptionId: sub.id }
          : {};
  const testing =
    busy.ping ||
    pending.has("pingNodes") ||
    busy.benchmark ||
    busy.hourly ||
    pending.has("runBenchmark");
  return (
    <div className="stack servers" data-advanced={advanced}>
      <div className="toolbar">
        <label className="search">
          <Search />
          <input
            type="search"
            aria-label={t("search")}
            placeholder={t("search")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
        <button
          disabled={testing || !rows.length}
          aria-busy={busy.ping || pending.has("pingNodes")}
          onClick={() => run("pingNodes", scope)}
        >
          <Activity />
          {t("ping")}
        </button>
        {advanced && (
          <button
            disabled={testing || !rows.length}
            aria-busy={busy.benchmark || pending.has("runBenchmark")}
            onClick={() => run("runBenchmark", scope)}
          >
            <Gauge />
            {t("test")}
          </button>
        )}
        <button
          disabled={busy.subscription || pending.has("importFromClipboard")}
          onClick={() => run("importFromClipboard")}
        >
          <ClipboardPaste />
          {t("clipboard")}
        </button>
        <ImportDialog
          lang={lang}
          run={run}
          advanced={advanced}
          trigger={
            <button className="primary">
              <Plus />
              {t("add")}
            </button>
          }
        />
      </div>
      <div className="server-layout">
        <section className="panel collection-rail">
          <h2>{t("collections")}</h2>
          <button
            className="collection-main"
            onClick={() => setSelected("")}
            aria-pressed={!sub && !group}
          >
            <Server />
            {t("all")}
            <span className="ml-auto">{nodes.length}</span>
          </button>
          {(
            [
              ["subscriptions", subscriptions, Database],
              ["groups", groups, Link2],
            ] as const
          ).map(([key, items, Icon]) => (
            <div key={key} className="collection-section">
              <div className="between">
                <h3>{t(key)}</h3>
                {key === "groups" && advanced ? (
                  <GroupEditor
                    lang={lang}
                    run={run}
                    trigger={
                      <button
                        className="icon-btn compact"
                        aria-label={t("newGroup")}
                      >
                        <Plus />
                      </button>
                    }
                  />
                ) : (
                  items.length
                )}
              </div>
              {items.map((item) => (
                <div className="collection" key={item.id}>
                  <button
                    className="collection-main"
                    aria-pressed={
                      selected === ("nodeSigs" in item ? "g:" : "s:") + item.id
                    }
                    onClick={() =>
                      setSelected(("nodeSigs" in item ? "g:" : "s:") + item.id)
                    }
                  >
                    <Icon />
                    <span>
                      <strong>{item.name}</strong>
                      <small>
                        {count(
                          lang,
                          "nodeSigs" in item
                            ? item.nodeSigs.length
                            : item.nodeCount,
                          "node",
                        )}
                      </small>
                      {!("nodeSigs" in item) && (
                        <SubscriptionInfo sub={item} lang={lang} />
                      )}
                    </span>
                  </button>
                  {(advanced || key === "subscriptions") && (
                    <div className="collection-actions">
                      {"nodeSigs" in item ? (
                        <GroupEditor
                          lang={lang}
                          run={run}
                          group={item}
                          trigger={
                            <button
                              className="icon-btn compact"
                              aria-label={t("rename") + " · " + item.name}
                            >
                              <Pencil />
                            </button>
                          }
                        />
                      ) : (
                        <button
                          className="icon-btn compact"
                          aria-label={t("refresh") + " · " + item.name}
                          disabled={
                            busy.subscription ||
                            pending.has("refreshSubscription")
                          }
                          onClick={() =>
                            run("refreshSubscription", { id: item.id })
                          }
                        >
                          <RefreshCw />
                        </button>
                      )}
                      <RemoveCollection
                        lang={lang}
                        run={run}
                        id={item.id}
                        name={item.name}
                        subscription={key === "subscriptions"}
                        onRemoved={() => {
                          if (
                            selected ===
                            ("nodeSigs" in item ? "g:" : "s:") + item.id
                          )
                            setSelected("");
                        }}
                      />
                    </div>
                  )}
                </div>
              ))}
            </div>
          ))}
        </section>
        <section className="server-panel">
          {advanced && (
            <Segments
              label={t("protocol")}
              current={protocol}
              onSelect={setProtocol}
              items={[
                ["all", t("all")],
                ...Object.entries(protocols).map(
                  ([id, label]) => [id as Filter, label] as const,
                ),
              ]}
            />
          )}
          <div className="panel table-panel">
            {rows.length ? (
              <div className="table-wrap">
                <table className="server-table">
                  <thead>
                    <tr>
                      <th>{t("node")}</th>
                      <th>{t("region")}</th>
                      <th>{t("protocol")}</th>
                      {advanced && (
                        <>
                          <th>UDP</th>
                          <th>{t("rate")}</th>
                        </>
                      )}
                      <th aria-sort="ascending">{t("ping")}</th>
                      {advanced && (
                        <th>
                          <span className="sr-only">{t("membership")}</span>
                        </th>
                      )}
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((n) => {
                      const connected = vpn.state.status === "connected";
                      const active =
                        connected &&
                        vpn.activeProfile.kind === "singleNode" &&
                        vpn.activeProfile.configSig === n.configSig;
                      const changing =
                        busy.connecting ||
                        ["connect", "disconnect", "switchProfile"].some((cmd) =>
                          pending.has(cmd),
                        ) ||
                        vpn.state.status === "connecting" ||
                        vpn.state.status === "stopping";
                      return (
                        <tr key={n.configSig} data-active={active}>
                          <td>
                            <button
                              className="server-name"
                              disabled={changing || active}
                              aria-label={
                                t(active ? "connected" : "connect") +
                                " · " +
                                n.name
                              }
                              onClick={() =>
                                connected
                                  ? run("switchProfile", {
                                      profile: {
                                        kind: "singleNode",
                                        configSig: n.configSig,
                                      },
                                    })
                                  : run("connect", { configSig: n.configSig })
                              }
                            >
                              {active ? <Check /> : <ChevronRight />}
                              <strong>{n.name}</strong>
                            </button>
                          </td>
                          <td>{n.region}</td>
                          <td>{protocols[n.protocol]}</td>
                          {advanced && (
                            <>
                              <td>
                                <span className="grade" data-grade={n.udpGrade}>
                                  {n.udpGrade ?? "—"}
                                </span>
                              </td>
                              <td>
                                {n.dlMbps == null
                                  ? "—"
                                  : decimal(n.dlMbps, lang) + " " + t("mbps")}
                              </td>
                            </>
                          )}
                          <td
                            data-tone={
                              n.alive === false
                                ? "rose"
                                : n.httpsMs
                                  ? "green"
                                  : ""
                            }
                          >
                            {n.alive === false
                              ? t("offline")
                              : n.httpsMs
                                ? Math.round(n.httpsMs) + " " + t("ms")
                                : "—"}
                          </td>
                          {advanced && (
                            <td>
                              <Membership node={n} {...props} />
                            </td>
                          )}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="empty">
                {t(nodes.length ? "noMatches" : "noServers")}
              </p>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
