import { useDraft } from "../useDraft";
import { Check, Trash2, Upload } from "lucide-react";
import { Segments } from "../components/Controls";
import { translate, themes } from "../i18n";
import type { Background, Theme, ViewProps } from "../types";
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
export function AppearanceView({ state, lang, run, pending }: ViewProps) {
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
  return (
    <div className="appearance-grid">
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
        {sliders.map(([key, label, min, max, unit]) => (
          <label key={key} className="slider-field">
            <span className="between">
              {t(label)}
              <strong>
                {draft[key]}
                {unit === "px" && lang === "ru" ? " пикс." : unit}
              </strong>
            </span>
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
          </label>
        ))}
        <small>{t("instant")}</small>
      </section>
    </div>
  );
}
