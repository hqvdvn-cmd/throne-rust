import { useState, type ReactElement } from "react";
import { Plus, Trash2 } from "lucide-react";
import { GroupEditor } from "./GroupEditor";
import { Modal, Segments, Toggle } from "./Controls";
import type { Lang, ServerNode, ViewProps } from "../types";
import type { Run } from "../ipc";
import { translate } from "../i18n";
type Props = { lang: Lang; run: Run };
export function Membership({
  node,
  onDismiss,
  state,
  run,
  lang,
  pending,
}: ViewProps & { node: ServerNode; onDismiss?: () => void }) {
  const t = translate(lang),
    [error, setError] = useState("");
  return (
    <Modal
      lang={lang}
      title={t("membership")}
      description={node.name}
      onDismiss={onDismiss}
      trigger={
        onDismiss ? undefined : (
          <button
            className="icon-btn compact"
            onClick={() => setError("")}
            aria-label={t("membership") + " · " + node.name}
          >
            <Plus />
          </button>
        )
      }
    >
      {() => (
        <>
          {state.groups.map((group) => {
            const checked = group.nodeSigs.includes(node.configSig);
            return (
              <div key={group.id} className="between">
                <strong>{group.name}</strong>
                <Toggle
                  label={group.name}
                  checked={checked}
                  disabled={pending.has("setGroupNodes")}
                  onChange={async (enabled) => {
                    const nodeSigs = enabled
                      ? [...group.nodeSigs, node.configSig]
                      : group.nodeSigs.filter((sig) => sig !== node.configSig);
                    const result = await run("setGroupNodes", {
                      id: group.id,
                      nodeSigs,
                    });
                    setError(result.ok ? "" : result.error);
                  }}
                />
              </div>
            );
          })}
          <GroupEditor
            lang={lang}
            run={run}
            nodes={state.nodes}
            nodeSigs={[node.configSig]}
            trigger={
              <button>
                <Plus />
                {t("newGroup")}
              </button>
            }
          />
          {error && <p role="alert">{error}</p>}
        </>
      )}
    </Modal>
  );
}
export function RemoveCollection({
  lang,
  run,
  id,
  name,
  subscription,
  labelled,
  onRemoved,
}: Props & {
  id: string;
  name: string;
  subscription: boolean;
  labelled?: boolean;
  onRemoved: () => void;
}) {
  const t = translate(lang);
  const [error, setError] = useState("");
  const [removeNodes, setRemoveNodes] = useState(false);
  return (
    <Modal
      lang={lang}
      title={t("confirm")}
      description={name}
      trigger={
        <button
          className={labelled ? "danger" : "icon-btn compact"}
          aria-label={labelled ? undefined : t("remove") + " · " + name}
          onClick={() => {
            setRemoveNodes(false);
            setError("");
          }}
        >
          <Trash2 />
          {labelled && t("deleteGroup")}
        </button>
      }
    >
      {(close) => (
        <>
          {subscription ? (
            <label className="checkbox">
              <input
                type="checkbox"
                checked={removeNodes}
                onChange={(e) => setRemoveNodes(e.target.checked)}
              />
              {t("deleteNodes")}
            </label>
          ) : (
            <p>{t("keepNodes")}</p>
          )}
          {error && <p role="alert">{error}</p>}
          <div className="actions">
            <button onClick={close}>{t("cancel")}</button>
            <button
              className="danger"
              onClick={async () => {
                const result = subscription
                  ? await run("deleteSubscription", { id, removeNodes })
                  : await run("deleteGroup", { id });
                if (result.ok) {
                  close();
                  onRemoved();
                } else setError(result.error);
              }}
            >
              {t("remove")}
            </button>
          </div>
        </>
      )}
    </Modal>
  );
}
export function ImportDialog({
  lang,
  run,
  trigger,
  advanced,
}: Props & { trigger: ReactElement; advanced: boolean }) {
  return (
    <Modal lang={lang} trigger={trigger} title={translate(lang)("import")}>
      {(close) => (
        <ImportForm advanced={advanced} lang={lang} run={run} close={close} />
      )}
    </Modal>
  );
}
function ImportForm({
  lang,
  run,
  close,
  advanced,
}: Props & { close: () => void; advanced: boolean }) {
  const t = translate(lang);
  const [kind, setKind] = useState<"subscription" | "links" | "db">(
    "subscription",
  );
  const [url, setUrl] = useState(""),
    [text, setText] = useState("");
  const [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  async function submit() {
    setBusy(true);
    const result =
      kind === "subscription"
        ? await run("fetchSubscription", { url: url.trim() })
        : kind === "links"
          ? await run("importNodesText", { text: text.trim(), replace: false })
          : await run("importThroneDb");
    setBusy(false);
    if (result.ok) close();
    else setError(result.error);
  }
  return (
    <>
      <Segments
        label={t("source")}
        items={[
          ["subscription", t("subscription")],
          ["links", t("links")],
          ...(advanced ? [["db", "Throne DB"] as const] : []),
        ]}
        current={kind}
        onSelect={(next) => {
          setKind(next);
          setError("");
        }}
      />
      {kind === "subscription" ? (
        <label>
          {t("url")}
          <input
            type="url"
            autoComplete="off"
            spellCheck={false}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
        </label>
      ) : kind === "links" ? (
        <label>
          {t("paste")}
          <textarea
            spellCheck={false}
            rows={6}
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
        </label>
      ) : (
        <p>{t("database")}</p>
      )}
      {error && <p role="alert">{error}</p>}
      <button
        className="primary"
        disabled={
          busy ||
          (kind === "subscription" && !url.trim()) ||
          (kind === "links" && !text.trim())
        }
        onClick={submit}
      >
        {t(busy ? "loading" : "import")}
      </button>
    </>
  );
}
