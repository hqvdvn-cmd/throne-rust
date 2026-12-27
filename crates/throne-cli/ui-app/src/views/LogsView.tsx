import { useEffect, useState } from "react";
import { RefreshCw, Search, Trash2 } from "lucide-react";

import { translate, bytes } from "../i18n";
import type { ViewProps } from "../types";
export function LogsView({ state, lang, run, pending }: ViewProps) {
  const t = translate(lang),
    connections = state.connections;
  useEffect(() => {
    void run("fetchConnections");
  }, []);
  const [query, setQuery] = useState("");
  const logs = state.logs.filter((l) =>
    (l.message + " " + l.level + " " + t(l.level))
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  );
  const filtered = connections.filter((c) =>
    [c.host, c.dstPort, c.network, c.rule, c.chain]
      .join(" ")
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  );
  return (
    <section className="panel stack logs-card">
      <div className="toolbar">
        <label className="search">
          <Search />
          <input
            type="search"
            aria-label={t("searchAll")}
            placeholder={t("searchAll")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
        <button
          onClick={() => run("clearLogs")}
          disabled={!state.logs.length || pending.has("clearLogs")}
        >
          <Trash2 />
          {t("clear")}
        </button>
        <button
          disabled={
            pending.has("fetchConnections") || pending.has("getFullState")
          }
          onClick={async () => {
            await run("getFullState");
            await run("fetchConnections");
          }}
        >
          <RefreshCw />
          {t("refresh")}
        </button>
      </div>
      <h2>
        {t("connections")} · {filtered.length}
      </h2>
      {filtered.length ? (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                {(
                  ["host", "protocol", "route", "chain", "up", "down"] as const
                ).map((key) => (
                  <th key={key}>{t(key)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filtered.map((c) => (
                <tr key={c.id}>
                  <td>
                    {c.host}
                    {c.dstPort && ":" + c.dstPort}
                  </td>
                  <td>{c.network.toUpperCase()}</td>
                  <td>{c.rule}</td>
                  <td>{c.chain}</td>
                  <td>{bytes(c.upload, lang)}</td>
                  <td>{bytes(c.download, lang)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="empty">{t(query ? "noMatches" : "noConnections")}</p>
      )}

      <h2>{t("journal")}</h2>
      <div className="log-list" role="log">
        {logs
          .slice()
          .reverse()
          .map((l) => (
            <div className="log-row" key={l.seq}>
              <time dateTime={l.timestamp}>
                {l.timestamp.split("T").pop()?.replace(/Z$/, "")}
              </time>
              <span
                data-tone={
                  l.level === "error"
                    ? "rose"
                    : l.level === "warn"
                      ? "amber"
                      : "accent"
                }
              >
                {t(l.level)}
              </span>
              <span>{l.message}</span>
            </div>
          ))}
        {!logs.length && (
          <p className="empty">{t(query ? "noMatches" : "noLogs")}</p>
        )}
      </div>
    </section>
  );
}
