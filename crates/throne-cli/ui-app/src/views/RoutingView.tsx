import { ProcessPicker } from "../components/ProcessPicker";
import { useId, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  Plus,
  RefreshCw,
  Trash2,
  X,
} from "lucide-react";
import { Modal, Segments, Toggle } from "../components/Controls";
import { translate } from "../i18n";
import {
  addRules,
  actionOf,
  actionsIn,
  assignAction,
  conflicts,
  routingDraft,
  splitLayer,
  builtIn,
  byPriority,
  mergeRouting,
  newLayer,
  types,
} from "../routing";
import { useDraft } from "../useDraft";
import type {
  Lang,
  Outbound,
  Routing,
  RoutingLayer,
  RuleKey,
  State,
  ViewProps,
} from "../types";

export function Fallback({
  lang,
  value,
  change,
  disabled,
}: {
  lang: Lang;
  value: Routing["defaultAction"];
  change: (action: Routing["defaultAction"]) => void;
  disabled?: boolean;
}) {
  const t = translate(lang);
  return (
    <div className="between fallback">
      <strong>{t("fallback")}</strong>
      <Segments
        label={t("fallback")}
        current={value}
        items={[
          ["proxy", t("proxy")],
          ["direct", t("direct")],
        ]}
        onSelect={change}
        disabled={disabled}
      />
    </div>
  );
}

function OutboundPicker({
  lang,
  state,
  value,
  change,
}: {
  lang: Lang;
  state: State;
  value: Outbound;
  change: (o: Outbound) => void;
}) {
  const t = translate(lang),
    [query, setQuery] = useState("");
  const kind = value.kind;
  if (kind === "direct" || kind === "block") return null;
  const choices =
    value.kind === "singleNode"
      ? state.nodes.map((n) => [n.configSig, n.name] as const)
      : value.kind === "group"
        ? state.groups.map((g) => [g.id, g.name] as const)
        : [];
  const id =
    value.kind === "singleNode"
      ? value.configSig
      : value.kind === "group"
        ? value.groupId
        : "";
  const name = choices.find(([key]) => key === id)?.[1];
  const filtered = choices.filter(([, name]) =>
    name.toLowerCase().includes(query.trim().toLowerCase()),
  );
  return (
    <div className="stack outbound">
      <span className="field-name">{t("outbound")}</span>
      <Segments
        label={t("outbound")}
        items={[
          ["default", t("mainServer")],
          ["singleNode", t("specificServer")],
          ["group", t("group")],
        ]}
        current={kind}
        onSelect={(k) =>
          change(
            k === "singleNode"
              ? { kind: k, configSig: "" }
              : k === "group"
                ? { kind: k, groupId: "" }
                : { kind: k },
          )
        }
      />
      {(kind === "singleNode" || kind === "group") && (
        <Modal
          lang={lang}
          title={t(kind)}
          trigger={
            <button className="between" onClick={() => setQuery("")}>
              {name || t("chooseTarget")}
              <ChevronDown />
            </button>
          }
        >
          {(close) => (
            <>
              <label>
                {t("searchTargets")}
                <input
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </label>
              <div className="stack target-list">
                {filtered.map(([key, label]) => (
                  <button
                    key={key}
                    aria-pressed={key === id}
                    onClick={() => {
                      change(
                        kind === "singleNode"
                          ? { kind, configSig: key }
                          : { kind, groupId: key },
                      );
                      close();
                    }}
                  >
                    {label}
                  </button>
                ))}
                {!filtered.length && (
                  <p>
                    {t(
                      choices.length
                        ? "noMatches"
                        : kind === "group"
                          ? "noGroups"
                          : "noServers",
                    )}
                  </p>
                )}
              </div>
            </>
          )}
        </Modal>
      )}
    </div>
  );
}

type Update = (changes: Partial<RoutingLayer>) => void;
function Rules({
  layers,
  layer,
  lang,
  update,
  input,
  setInput,
}: {
  layers: RoutingLayer[];
  layer: RoutingLayer;
  lang: Lang;
  update: Update;
  input: string;
  setInput: (s: string) => void;
}) {
  const t = translate(lang),
    action = actionOf(layer),
    [error, setError] = useState("");
  const inputId = useId();
  const processKey = `${action}ProcessNames` as const;
  const result = addRules(layer, action, input);
  function add() {
    if (result.invalid) {
      setError(t("invalidRule") + " · " + result.invalid);
      return;
    }
    if (result.edits) update(result.edits);
    setError("");
    setInput("");
  }
  const chips = types.flatMap((type) => {
    const key: RuleKey = `${action}${type}`;
    return layer[key].map((value) => (
      <button
        key={key + ":" + value}
        aria-label={t("remove") + " · " + value}
        onClick={() => update({ [key]: layer[key].filter((v) => v !== value) })}
      >
        <span>{t(type)}</span>
        {value}
        <X />
      </button>
    ));
  });
  return (
    <div className="stack rules">
      <div className="between rule-heading">
        <label htmlFor={inputId}>{t("ruleInput")}</label>
        <ProcessPicker
          lang={lang}
          names={layer[processKey]}
          change={(names) => update({ [processKey]: names })}
        />
      </div>
      <div className="rule-field">
        <textarea
          id={inputId}
          rows={1}
          placeholder="example.com, .example.org, 10.0.0.0/8, game.exe"
          value={input}
          spellCheck={false}
          aria-invalid={!!error}
          onChange={(e) => {
            setInput(e.target.value);
            setError("");
          }}
          onKeyDown={(e) => {
            if (
              e.key === "Enter" &&
              !e.shiftKey &&
              !e.nativeEvent.isComposing
            ) {
              e.preventDefault();
              add();
            }
          }}
        />
        <button onClick={add} disabled={!input.trim()}>
          <Plus />
          {t("add")}
        </button>
      </div>
      {error && <p role="alert">{error}</p>}
      {!!chips.length && <div className="chips">{chips}</div>}
      <div role="status" className="conflicts">
        {conflicts({ ...layer, ...result.edits }, layers).map(
          ({ type, rule, other, otherId, winner, winnerId }) => (
            <p key={JSON.stringify([otherId, type, rule])} data-tone="amber">
              {t(winnerId === layer.id ? "firstMatch" : "higherMatch")
                .replace("{rule}", () => rule)
                .replace("{other}", () => other)
                .replace("{winner}", () => winner)}
            </p>
          ),
        )}
      </div>
    </div>
  );
}

function Sdr({ state, lang, run, pending }: ViewProps) {
  const t = translate(lang),
    valve = state.status.valve;
  return (
    <section className="panel stack sdr">
      <div className="between">
        <h2>Valve SDR</h2>
        <button
          disabled={state.busy.sdr || pending.has("updateValveSdr")}
          onClick={() => run("updateValveSdr")}
        >
          <RefreshCw />
          {t("updateValve")}
        </button>
      </div>
      {valve ? (
        <div className="between">
          <strong>{valve.totalCidrs.toLocaleString(lang)} CIDR</strong>
          <span data-tone={valve.stale ? "amber" : "green"}>
            {t(valve.stale ? "stale" : "fresh")}
          </span>
        </div>
      ) : (
        <p>{t("empty")}</p>
      )}
    </section>
  );
}

export function GlobalRouting({
  state,
  lang,
  run,
  pending,
  close,
}: ViewProps & { close?: () => void }) {
  const t = translate(lang);
  const source = routingDraft(state.routing);
  const { draft, patch, dirty, save, saved } = useDraft({
    bypassLan: source.bypassLan ?? true,
    directDns: source.directDns ?? "",
  });
  const [error, setError] = useState("");
  const busy =
    pending.has("saveRoutingLayers") || pending.has("toggleRoutingLayer");
  return (
    <section className={close ? "stack globals" : "panel stack globals"}>
      {!close && <h2>{t("globalRouting")}</h2>}
      <div className="between">
        <strong>{t("bypass")}</strong>
        <Toggle
          label={t("bypass")}
          checked={draft.bypassLan}
          disabled={busy}
          onChange={(bypassLan) => patch({ bypassLan })}
        />
      </div>
      <label>
        {t("dns")}
        <input
          value={draft.directDns}
          placeholder={t("automatic")}
          spellCheck={false}
          disabled={busy}
          onChange={(e) => {
            patch({ directDns: e.target.value });
            setError("");
          }}
        />
      </label>
      {error && <p role="alert">{error}</p>}
      <button
        disabled={busy || !dirty}
        onClick={async () => {
          const result = await save(
            run("saveRoutingLayers", {
              ...source,
              ...draft,
              directDns: draft.directDns.trim(),
            }),
          );
          if (result.ok) close?.();
          else if (close) setError(result.error);
        }}
      >
        <Check />
        {t(saved ? "saved" : "save")}
      </button>
    </section>
  );
}

export function RoutingView(props: ViewProps & { close?: () => void }) {
  const { lang, state, pending, run, layerId, close } = props,
    t = translate(lang);
  const { draft, patch, save, saved, dirty } = useDraft(
    routingDraft(state.routing),
    mergeRouting,
  );
  const layers = [...draft.layers].sort(byPriority);
  const [selected, select] = useState(
    layerId ?? layers.find((l) => l.enabled)?.id,
  );
  const layer =
    layers.find((l) => l.id === selected) ?? (close ? undefined : layers[0]);
  const used = layer ? actionsIn(layer) : [];
  const [error, setError] = useState(""),
    [input, setInput] = useState("");
  if (layer && selected !== layer.id) {
    select(layer.id);
    setInput("");
    setError("");
  }
  const saving =
    pending.has("saveRoutingLayers") || pending.has("toggleRoutingLayer");
  const persisted = new Set(state.routing.layers.map((l) => l.id));
  const update = (id: string, changes: Partial<RoutingLayer>) => {
    patch({
      layers: draft.layers.map((l) => (l.id === id ? { ...l, ...changes } : l)),
    });
    setError("");
  };
  function move(index: number, offset: number) {
    const from = layers[index].id,
      to = layers[index + offset].id;
    // A new layer has no IPC identity until the editor saves it.
    const local = !persisted.has(from) || !persisted.has(to);
    const order = local
      ? [...layers]
      : routingDraft(state.routing).layers.sort(byPriority);
    const a = order.findIndex((l) => l.id === from);
    const b = order.findIndex((l) => l.id === to);
    [order[a], order[b]] = [order[b], order[a]];
    const reordered = order.map((l, i) => ({ ...l, priority: (i + 1) * 10 }));
    if (local) patch({ layers: reordered });
    else
      void run("saveRoutingLayers", {
        ...routingDraft(state.routing),
        layers: reordered,
      });
  }
  function focus(id: string) {
    if (input.trim()) {
      setError(t("pendingRule"));
      return;
    }
    setInput("");
    setError("");
    select(id);
  }
  async function submit() {
    if (input.trim()) {
      setError(t("pendingRule"));
      return;
    }
    for (const l of layers) {
      const o = l.outbound;
      if (!l.name.trim()) {
        select(l.id);
        setError(t("noName"));
        return;
      }
      if (
        (o.kind === "group" && !o.groupId) ||
        (o.kind === "singleNode" && !o.configSig)
      ) {
        select(l.id);
        setError(t("chooseTarget"));
        return;
      }
    }
    setError("");
    const result = await save(run("saveRoutingLayers", draft));
    if (result.ok) close?.();
    else if (close) setError(result.error);
  }
  return (
    <div
      className={close ? "layer-dialog" : "routing-grid"}
      inert={!!close && saving}
    >
      {!close && (
        <div className="stack">
          <section className="panel stack order-panel">
            <div>
              <h2>{t("layers")}</h2>
              <small>{t("precedence")}</small>
            </div>
            <div>
              {layers.map((l, i) => (
                <div
                  className="layer-option"
                  data-selected={layer?.id === l.id}
                  key={l.id}
                >
                  <span className="rank">#{i + 1}</span>
                  <Toggle
                    label={l.name || t("newLayer")}
                    checked={l.enabled}
                    disabled={saving}
                    onChange={(enabled) =>
                      persisted.has(l.id)
                        ? run("toggleRoutingLayer", { id: l.id, enabled })
                        : update(l.id, { enabled })
                    }
                  />
                  <button
                    className="quiet"
                    aria-pressed={l.id === layer?.id}
                    onClick={() => focus(l.id)}
                  >
                    {l.name || t("newLayer")}
                  </button>
                  {(
                    [
                      [-1, ArrowUp, "higher"],
                      [1, ArrowDown, "lower"],
                    ] as const
                  ).map(([offset, Icon, label]) => (
                    <button
                      key={label}
                      className="icon-btn compact"
                      disabled={saving || !layers[i + offset]}
                      title={t(label)}
                      aria-label={t(label) + " · " + l.name}
                      onClick={() => move(i, offset)}
                    >
                      <Icon />
                    </button>
                  ))}
                </div>
              ))}
            </div>
            <button
              disabled={layers.length >= 32}
              onClick={() => {
                if (input.trim()) {
                  setError(t("pendingRule"));
                  return;
                }
                const created = newLayer(
                  t("newLayer"),
                  (layers.at(-1)?.priority ?? 0) + 10,
                );
                patch({ layers: [...draft.layers, created] });
                focus(created.id);
              }}
            >
              <Plus />
              {t("createLayer")}
            </button>
            <Fallback
              lang={lang}
              value={state.routing.defaultAction}
              disabled={saving}
              change={(defaultAction) =>
                run("saveRoutingLayers", {
                  ...routingDraft(state.routing),
                  defaultAction,
                })
              }
            />
          </section>
          <GlobalRouting {...props} />
        </div>
      )}
      <div className="stack">
        <section className={close ? "stack editor" : "panel stack editor"}>
          {layer && (
            <>
              <div className="name-row">
                <label>
                  {t("name")}
                  <input
                    value={layer.name}
                    onChange={(e) => update(layer.id, { name: e.target.value })}
                  />
                </label>
                {!close && !builtIn.has(layer.id) && (
                  <Modal
                    lang={lang}
                    title={t("removeLayer")}
                    description={layer.name}
                    trigger={
                      <button
                        className="icon-btn danger"
                        title={t("removeLayer")}
                        aria-label={t("removeLayer")}
                      >
                        <Trash2 />
                      </button>
                    }
                  >
                    {(dismiss) => (
                      <div className="actions">
                        <button onClick={dismiss}>{t("cancel")}</button>
                        <button
                          className="danger"
                          onClick={() => {
                            patch({
                              layers: draft.layers.filter(
                                (l) => l.id !== layer.id,
                              ),
                            });
                            setInput("");
                            setError("");
                            dismiss();
                          }}
                        >
                          {t("removeLayer")}
                        </button>
                      </div>
                    )}
                  </Modal>
                )}
              </div>
              {used.length > 1 ? (
                <div className="stack migration">
                  <p data-tone="amber">{t("mixed")}</p>
                  {used.map((a) => (
                    <div key={a}>
                      <strong>{t(a)}</strong>
                      <p>
                        {types
                          .flatMap((type) => [
                            ...layer[`${a}${type}`],
                            ...(a !== "proxy" && a === actionOf(layer)
                              ? layer[`proxy${type}`]
                              : []),
                          ])
                          .join(", ")}
                        {a === "direct" &&
                          layer.valveSdrEnabled &&
                          " · Valve SDR"}
                      </p>
                    </div>
                  ))}
                  {layers.length + used.length - 1 > 32 ? (
                    <p>{t("layerLimit")}</p>
                  ) : (
                    <button
                      onClick={() =>
                        patch({ layers: splitLayer(layers, layer, t) })
                      }
                    >
                      {t("splitLayer")}
                    </button>
                  )}
                </div>
              ) : (
                <>
                  <div className="stack layer-action">
                    <span className="field-name">{t("layerAction")}</span>
                    <Segments
                      label={t("layerAction")}
                      current={actionOf(layer)}
                      items={[
                        ["proxy", t("proxy")],
                        ["direct", t("directAction")],
                        ["block", t("block")],
                      ]}
                      onSelect={(action) =>
                        update(layer.id, assignAction(layer, action))
                      }
                    />
                  </div>
                  {actionOf(layer) === "proxy" && (
                    <OutboundPicker
                      lang={lang}
                      state={state}
                      value={layer.outbound}
                      change={(outbound) => update(layer.id, { outbound })}
                    />
                  )}
                  {actionOf(layer) === "direct" &&
                    layer.id !== "block-list" && (
                      <div className="between valve-setting">
                        <div>
                          <strong>{t("valve")}</strong>
                          <small>{t("valveHint")}</small>
                        </div>
                        <Toggle
                          label={t("valve")}
                          checked={layer.valveSdrEnabled}
                          onChange={(valveSdrEnabled) =>
                            update(layer.id, { valveSdrEnabled })
                          }
                        />
                      </div>
                    )}
                  <Rules
                    layers={layers}
                    key={layer.id}
                    layer={layer}
                    lang={lang}
                    update={(changes) => update(layer.id, changes)}
                    input={input}
                    setInput={(v) => {
                      setInput(v);
                      setError("");
                    }}
                  />
                </>
              )}
            </>
          )}
          {error && <p role="alert">{error}</p>}
          {close && !layer ? (
            <p>{t("noMatches")}</p>
          ) : (
            <div className="between save-row">
              <small role="status">{t(dirty ? "unsaved" : "nextStart")}</small>
              <button
                className="primary"
                disabled={saving || !dirty}
                onClick={submit}
              >
                <Check />
                {t(saved ? "saved" : "save")}
              </button>
            </div>
          )}
        </section>
        {!close &&
          layer &&
          used.length === 1 &&
          actionOf(layer) === "direct" &&
          layer.id !== "block-list" && <Sdr {...props} />}
      </div>
    </div>
  );
}
