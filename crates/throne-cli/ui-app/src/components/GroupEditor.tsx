import { useMemo, useState, type ReactElement } from "react";
import { Search } from "lucide-react";
import { Modal } from "./Controls";
import type { CustomGroup, Lang, ServerNode } from "../types";
import type { Run } from "../ipc";
import { translate } from "../i18n";
import { latency, fastestFirst } from "../servers";

type Props = {
  lang: Lang;
  run: Run;
  group?: CustomGroup;
  nodes: ServerNode[];
  nodeSigs?: string[];
  trigger?: ReactElement;
  onCreated?: (id: string) => void;
  onDismiss?: () => void;
  renameOnly?: boolean;
};
export function GroupEditor(props: Props) {
  const { lang, group, trigger, renameOnly } = props;
  return (
    <Modal
      lang={lang}
      title={translate(lang)(
        group ? (renameOnly ? "renameGroup" : "manageGroup") : "newGroup",
      )}
      trigger={trigger}
      onDismiss={props.onDismiss}
    >
      {(close) => <GroupForm {...props} close={close} />}
    </Modal>
  );
}
function GroupForm({
  lang,
  run,
  group,
  nodes,
  nodeSigs,
  onCreated,
  renameOnly,
  close,
}: Props & { close: () => void }) {
  const t = translate(lang);
  const [name, setName] = useState(group?.name ?? "");
  const [selected, setSelected] = useState(
    () => new Set(group?.nodeSigs ?? nodeSigs),
  );
  const [query, setQuery] = useState("");
  const [all, setAll] = useState(false);
  const [saving, setSaving] = useState(false),
    [error, setError] = useState("");
  const ordered = useMemo(
    () => (renameOnly ? [] : [...nodes].sort(fastestFirst)),
    [nodes, renameOnly],
  );
  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q
      ? ordered.filter((n) =>
          [n.name, n.region, n.protocol, n.subscriptionName]
            .join(" ")
            .toLowerCase()
            .includes(q),
        )
      : ordered;
  }, [ordered, query]);
  async function save() {
    const trimmed = name.trim();
    if (!trimmed || saving) return;
    setSaving(true);
    setError("");
    const payload = { nodeSigs: [...selected] };
    try {
      if (!group) {
        const result = await run("createGroup", { name: trimmed, ...payload });
        if (!result.ok) return setError(result.error);
        if (result.createdGroupId) onCreated?.(result.createdGroupId);
      } else {
        const id = group.id;
        if (trimmed !== group.name) {
          const result = await run("renameGroup", { id, name: trimmed });
          if (!result.ok) return setError(result.error);
        }
        if (
          !renameOnly &&
          (selected.size !== group.nodeSigs.length ||
            group.nodeSigs.some((sig) => !selected.has(sig)))
        ) {
          const result = await run("setGroupNodes", { id, ...payload });
          if (!result.ok) return setError(result.error);
        }
      }
      close();
    } finally {
      setSaving(false);
    }
  }
  return (
    <>
      <label>
        {t("groupName")}
        <input
          autoFocus
          maxLength={80}
          value={name}
          disabled={saving}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.nativeEvent.isComposing) void save();
          }}
        />
      </label>
      {!renameOnly && (
        <fieldset className="group-picker" disabled={saving}>
          <legend className="sr-only">{t("servers")}</legend>
          <label className="search">
            <Search aria-hidden="true" />
            <input
              type="search"
              aria-label={t("search")}
              placeholder={t("findServer")}
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setAll(false);
              }}
            />
          </label>
          <div className="picker-tools">
            <strong role="status">
              {t("selectedServers")}: {selected.size}
            </strong>
            <button
              className="link"
              disabled={!matches.length}
              onClick={() =>
                setSelected(
                  new Set([...selected, ...matches.map((n) => n.configSig)]),
                )
              }
            >
              {t("selectVisible")} ({matches.length})
            </button>
            <button
              className="link"
              disabled={!selected.size}
              onClick={() => setSelected(new Set())}
            >
              {t("clearSelection")}
            </button>
          </div>
          <div className="picker-list" key={query}>
            {(all ? matches : matches.slice(0, 80)).map((n) => {
              const sig = n.configSig,
                ping = latency(n);
              return (
                <label key={sig} className="checkbox picker-row">
                  <input
                    type="checkbox"
                    checked={selected.has(sig)}
                    onChange={(e) => {
                      const next = new Set(selected);
                      if (e.target.checked) next.add(sig);
                      else next.delete(sig);
                      setSelected(next);
                    }}
                  />
                  <span>
                    <strong title={n.name}>{n.name}</strong>
                    <small>
                      {n.region} · {n.protocol.toUpperCase()}
                    </small>
                  </span>
                  <span>
                    {n.alive === false
                      ? t("offline")
                      : ping
                        ? Math.round(ping) + " " + t("ms")
                        : "—"}
                  </span>
                </label>
              );
            })}
            {!matches.length && (
              <p className="empty">
                {t(nodes.length ? "noMatches" : "noServers")}
              </p>
            )}
            {!all && matches.length > 80 && (
              <button className="link" onClick={() => setAll(true)}>
                {t("showAll")} ({matches.length})
              </button>
            )}
          </div>
        </fieldset>
      )}
      {error && <p role="alert">{error}</p>}
      <div className="actions">
        <button onClick={close}>{t("cancel")}</button>
        <button
          className="primary"
          disabled={!name.trim() || saving}
          onClick={save}
        >
          {t(group ? "save" : "create")}
        </button>
      </div>
    </>
  );
}
