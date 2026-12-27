import { useState } from "react";
import { AppearanceView } from "./AppearanceView";
import { useDraft } from "../useDraft";
import {
  Activity,
  Languages,
  Monitor,
  AppWindow,
  Power,
  PanelBottomClose,
  Check,
  ExternalLink,
  AlertTriangle,
  Info,
} from "lucide-react";
import { Segments, Toggle } from "../components/Controls";
import { count, translate, type Key } from "../i18n";
import type { ViewProps, EditableSettings } from "../types";
const checkLabels: Record<string, Key> = {
  "sing-box": "singBox",
  interface: "nic",
  "valve-sdr": "valve",
  runtime: "runtime",
  routing: "routing",
  nodes: "nodes",
  "hourly-state": "hourlyState",
};
export function SettingsView(props: ViewProps) {
  const {
      state: { settings },
      lang,
      run,
      pending,
    } = props,
    t = translate(lang),
    advanced = settings.uiMode === "advanced";
  const [tab, setTab] = useState<"general" | "appearance" | "core">("general");
  if (!advanced && tab === "core") setTab("general");
  return (
    <div className="stack settings">
      <Segments
        label={t("settings")}
        current={tab}
        onSelect={setTab}
        items={[
          ["general", t("general")],
          ["appearance", t("appearance")],
          ...(advanced ? [["core", t("core")] as const] : []),
        ]}
      />
      {tab === "general" ? (
        <section className="panel preferences">
          <div className="between">
            <strong>
              <Languages />
              {t("language")}
            </strong>
            <Segments
              label={t("language")}
              items={[
                ["ru", "Русский"],
                ["en", "English"],
              ]}
              current={lang}
              disabled={pending.has("setLanguage")}
              onSelect={(lang) => run("setLanguage", { lang })}
            />
          </div>
          {(
            [
              ["startWithWindows", Monitor],
              ["startMinimized", AppWindow],
              ["minimizeToTrayOnClose", PanelBottomClose],
              ["autoConnectOnStart", Power],
            ] as const
          ).map(([key, Icon]) => (
            <div className="between" key={key}>
              <strong>
                <Icon />
                {t(key)}
              </strong>
              <Toggle
                label={t(key)}
                checked={settings[key]}
                disabled={pending.has("saveSettings")}
                onChange={(value) =>
                  run("saveSettings", { settings: { [key]: value } })
                }
              />
            </div>
          ))}
        </section>
      ) : tab === "appearance" ? (
        <AppearanceView {...props} />
      ) : (
        advanced && <Core {...props} />
      )}
    </div>
  );
}
function Core({ state, lang, run, pending }: ViewProps) {
  const { settings, doctor } = state,
    t = translate(lang);
  const {
    draft: { port, interval, singBox, nodes, auto, allowLan },
    patch,
    save,
    saved,
  } = useDraft({
    port: String(settings.mixedPort),
    interval: String(settings.autoCheckIntervalMin),
    singBox: settings.singBoxPath ?? "",
    nodes: settings.nodesPath ?? "",
    auto: settings.autoCheckEnabled,
    allowLan: settings.allowLan,
  });
  const checks = doctor?.checks ?? [];
  function submit() {
    const changes: Partial<EditableSettings> = {};
    if (+port !== settings.mixedPort) changes.mixedPort = +port;
    if (interval && +interval !== settings.autoCheckIntervalMin)
      changes.autoCheckIntervalMin = +interval;
    if (auto !== settings.autoCheckEnabled) changes.autoCheckEnabled = auto;
    if (allowLan !== settings.allowLan) changes.allowLan = allowLan;
    if (singBox.trim() !== (settings.singBoxPath ?? ""))
      changes.singBoxPath = singBox.trim() || null;
    if (nodes.trim() !== (settings.nodesPath ?? ""))
      changes.nodesPath = nodes.trim() || null;
    return save(run("saveSettings", { settings: changes }));
  }
  return (
    <div className="settings-grid items-stretch">
      <section className="panel stack settings-card">
        <h2>sing-box</h2>
        <div className="between">
          <strong>{t("allowLan")}</strong>
          <Toggle
            label={t("allowLan")}
            checked={allowLan}
            onChange={(allowLan) => patch({ allowLan })}
          />
        </div>
        <div className="between">
          <strong>{t("autoCheck")}</strong>
          <Toggle
            label={t("autoCheck")}
            checked={auto}
            onChange={(checked) => {
              patch({ auto: checked });
            }}
          />
        </div>
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <div className="two">
            <label>
              {t("port")}
              <input
                type="number"
                min={1024}
                max={65535}
                value={port}
                required
                onChange={(e) => patch({ port: e.target.value })}
              />
            </label>
            <label>
              {t("interval")}
              <input
                disabled={!auto}
                name="autoCheckIntervalMin"
                type="number"
                required
                min={5}
                max={1440}
                value={interval}
                onChange={(e) => patch({ interval: e.target.value })}
              />
            </label>
          </div>
          <label>
            {t("singBox")}
            <input
              spellCheck={false}
              value={singBox}
              placeholder={t("automatic")}
              onChange={(e) => patch({ singBox: e.target.value })}
            />
          </label>
          <label>
            {t("nodesPath")}
            <input
              spellCheck={false}
              value={nodes}
              placeholder={t("automatic")}
              onChange={(e) => patch({ nodes: e.target.value })}
            />
          </label>
          <div className="actions">
            <button
              className="primary"
              type="submit"
              disabled={pending.has("saveSettings")}
            >
              <Check />
              {t(saved ? "saved" : "save")}
            </button>
            <button type="button" onClick={() => run("openOutputFolder")}>
              <ExternalLink />
              {t("openFolder")}
            </button>
          </div>
        </form>
      </section>
      <section className="panel stack settings-card doctor">
        <div className="between">
          <h2>{t("doctor")}</h2>
          <button
            disabled={pending.has("runDoctor") || state.busy.doctor}
            onClick={() => run("runDoctor")}
          >
            <Activity />
            {t("runDoctor")}
          </button>
        </div>
        {doctor ? (
          <>
            <div className="between">
              <span>{count(lang, checks.length, "check")}</span>
              <span className="badge" data-tone={doctor.ok ? "green" : "rose"}>
                {t(doctor.ok ? "OK" : "FAIL")}
              </span>
            </div>
            <div className="check-list">
              {checks.map((c) => {
                const Icon =
                  c.status === "OK"
                    ? Check
                    : c.status === "INFO"
                      ? Info
                      : AlertTriangle;
                return (
                  <div key={c.id} className="check-row">
                    <span
                      aria-label={t(c.status)}
                      role="img"
                      data-tone={
                        {
                          OK: "green",
                          INFO: "accent",
                          FAIL: "rose",
                          WARN: "amber",
                        }[c.status]
                      }
                    >
                      <Icon />
                    </span>
                    <div>
                      <strong>
                        {checkLabels[c.id] ? t(checkLabels[c.id]) : c.label}
                      </strong>
                      <small>{c.detail}</small>
                      {c.fix && <p>{c.fix}</p>}
                    </div>
                  </div>
                );
              })}
            </div>
          </>
        ) : (
          <p className="empty">{t("noChecks")}</p>
        )}
      </section>
    </div>
  );
}
