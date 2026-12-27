import { useRef } from "react";
import { useDraft } from "../useDraft";
import { Check, Trash2, Upload, RotateCcw } from "lucide-react";
import { Segments } from "../components/Controls";
import { translate, themes } from "../i18n";
import type { Background, Theme, Frame, ViewProps } from "../types";
const gradients = [
  "aurora",
  "mesh-indigo",
  "carbon-grid",
  "sunset-mist",
  "ocean-deep",
] as const;
const accents = ["blue", "cyan", "emerald", "violet", "amber", "rose"] as const;
const sliders = [
  ["blurPx", "blur", 0, 32, "px"],
  ["overlayOpacity", "overlay", 0, 85, "%"],
  ["surfaceOpacity", "surface", 45, 100, "%"],
] as const;
const defaults = { scalePct: 100, posXPct: 50, posYPct: 50 };
function FrameEditor({
  frame,
  adjustFrame,
  lang,
  version,
}: Pick<ViewProps, "frame" | "adjustFrame" | "lang"> & { version: number }) {
  const t = translate(lang);
  const drag = useRef<{
    id: number;
    x: number;
    y: number;
    frame: Frame;
  } | null>(null);
  const snap = (value: number) =>
    Math.min(100, Math.max(0, Math.round(value / 5) * 5));
  return (
    <div className="frame-editor stack">
      <div
        className="frame-preview"
        onPointerDown={(e) => {
          if (!e.isPrimary || e.button !== 0) return;
          e.currentTarget.setPointerCapture(e.pointerId);
          drag.current = {
            id: e.pointerId,
            x: e.clientX,
            y: e.clientY,
            frame,
          };
        }}
        onLostPointerCapture={() => {
          drag.current = null;
        }}
        onPointerMove={(e) => {
          const start = drag.current;
          if (!start || e.pointerId !== start.id) return;
          const { width, height } = e.currentTarget.getBoundingClientRect();
          const img = e.currentTarget.querySelector("img")!;
          if (!img.naturalWidth || !img.naturalHeight) return;
          const factor =
            (Math.max(width / img.naturalWidth, height / img.naturalHeight) *
              start.frame.scalePct) /
            100;
          // Move at pointer speed over the usable crop, avoiding unstable deltas near 100%.
          const dx = Math.max(width * 0.25, img.naturalWidth * factor - width);
          const dy = Math.max(
            height * 0.25,
            img.naturalHeight * factor - height,
          );
          const posXPct = snap(
            start.frame.posXPct - (100 * (e.clientX - start.x)) / dx,
          );
          const posYPct = snap(
            start.frame.posYPct - (100 * (e.clientY - start.y)) / dy,
          );
          if (posXPct !== frame.posXPct || posYPct !== frame.posYPct)
            adjustFrame({ ...frame, posXPct, posYPct });
        }}
      >
        <img
          draggable={false}
          src={"/bg/active?v=" + version}
          alt=""
          data-bg-scale={frame.scalePct}
          data-bg-x={frame.posXPct}
          data-bg-y={frame.posYPct}
        />
      </div>
      <div className="between frame-tools">
        <small>{t("frameHint")}</small>
        <button className="quiet" onClick={() => adjustFrame({ ...defaults })}>
          <RotateCcw />
          {t("resetFrame")}
        </button>
      </div>
      {(["scalePct", "posXPct", "posYPct"] as const).map((key) => (
        <label key={key} className="frame-control">
          {t(key)}
          <input
            type="range"
            min={key === "scalePct" ? 100 : 0}
            max={key === "scalePct" ? 250 : 100}
            step={5}
            name={key}
            value={frame[key]}
            onChange={(e) =>
              adjustFrame({ ...frame, [key]: e.target.valueAsNumber })
            }
          />
          <strong>{frame[key]}%</strong>
        </label>
      ))}
    </div>
  );
}

export function AppearanceView({
  state,
  lang,
  run,
  pending,
  frame,
  adjustFrame,
}: ViewProps) {
  const t = translate(lang),
    appearance = state.settings.appearance,
    bg = appearance.background;
  const { draft, patch } = useDraft(bg);
  const change = (background: Partial<Background>) =>
    run("setAppearance", { background }).then((result) => {
      if (!result.ok) patch(bg);
    });
  const select = (kind: Background["kind"]) =>
    kind === "image" && !bg.hasCustomImage
      ? run("pickBackgroundImage")
      : change({ kind });
  const saving = pending.has("setAppearance");
  const framing = bg.kind === "image" && bg.hasCustomImage;
  const effects = sliders.map(([key, label, min, max, unit]) => (
    <label key={key} className={framing ? "frame-control" : "slider-field"}>
      <span>{t(label)}</span>
      <input
        type="range"
        min={min}
        max={max}
        disabled={saving || bg.kind === "none"}
        value={draft[key]}
        onChange={(e) => patch({ [key]: e.target.valueAsNumber })}
        onPointerUp={(e) => {
          if (e.currentTarget.valueAsNumber !== bg[key])
            void change({ [key]: e.currentTarget.valueAsNumber });
        }}
        onKeyUp={(e) => {
          if (e.currentTarget.valueAsNumber !== bg[key])
            void change({ [key]: e.currentTarget.valueAsNumber });
        }}
      />
      <strong>
        {draft[key]}
        {unit === "px" && lang === "ru" ? " пикс." : unit}
      </strong>
    </label>
  ));
  return (
    <div className="appearance-grid" data-framing={framing}>
      <section className="panel stack">
        <h2>{t("themes")}</h2>
        <div className="three themes">
          {(Object.keys(themes) as Theme[]).map((theme) => (
            <button
              key={theme}
              className="theme-card"
              aria-pressed={appearance.themePreset === theme}
              disabled={saving}
              onClick={() => run("setAppearance", { themePreset: theme })}
            >
              <span
                className="theme-preview"
                data-theme={theme}
                data-accent={appearance.accentColor}
                aria-hidden="true"
              >
                <span>
                  <i />
                  <i />
                  <i />
                </span>
                <span>
                  <b />
                  <i />
                  <i />
                  <i />
                </span>
              </span>
              <span className="between">
                {themes[theme]}
                {appearance.themePreset === theme && <Check />}
              </span>
            </button>
          ))}
        </div>
        <h2>{t("accents")}</h2>
        <div className="accents">
          {accents.map((color) => (
            <button
              key={color}
              aria-pressed={appearance.accentColor === color}
              disabled={saving}
              onClick={() => run("setAppearance", { accentColor: color })}
            >
              <span data-accent={color}>
                {appearance.accentColor === color && <Check />}
              </span>
              {t(color)}
            </button>
          ))}
        </div>
        {framing && (
          <div className="stack image-effects">
            <h2>{t("effects")}</h2>
            {effects}
          </div>
        )}
      </section>
      <section className="panel stack background-card">
        <h2>{t("background")}</h2>
        <Segments
          disabled={saving || pending.has("pickBackgroundImage")}
          label={t("background")}
          items={[
            ["none", t("none")],
            ["gradient", t("gradient")],
            ["image", t("image")],
          ]}
          current={bg.kind}
          onSelect={select}
        />
        {bg.kind === "gradient" && (
          <div className="gradients">
            {gradients.map((presetId) => (
              <button
                key={presetId}
                title={t(presetId)}
                aria-label={t(presetId)}
                data-preset={presetId}
                aria-pressed={(bg.presetId || "aurora") === presetId}
                disabled={saving}
                onClick={() => change({ presetId, kind: "gradient" })}
              >
                {(bg.presetId || "aurora") === presetId && <Check />}
              </button>
            ))}
          </div>
        )}
        {bg.kind === "image" && (
          <div className="actions">
            <button
              disabled={pending.has("pickBackgroundImage")}
              onClick={() => run("pickBackgroundImage")}
            >
              <Upload />
              {t("chooseImage")}
            </button>
            <button
              disabled={!bg.hasCustomImage}
              onClick={() => run("clearBackgroundImage")}
            >
              <Trash2 />
              {t("reset")}
            </button>
          </div>
        )}
        {framing ? (
          <FrameEditor
            frame={frame}
            adjustFrame={adjustFrame}
            lang={lang}
            version={bg.imageVersion}
          />
        ) : (
          effects
        )}
        <small>{t("instant")}</small>
      </section>
    </div>
  );
}
