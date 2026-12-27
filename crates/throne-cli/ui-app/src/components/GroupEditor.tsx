import { useState, type ReactElement } from "react";
import { useDraft } from "../useDraft";
import { Modal } from "./Controls";
import type { CustomGroup, Lang } from "../types";
import type { Run } from "../ipc";
import { translate } from "../i18n";
export function GroupEditor({
  lang,
  run,
  group,
  nodeSigs,
  trigger,
}: {
  lang: Lang;
  run: Run;
  group?: CustomGroup;
  nodeSigs?: string[];
  trigger: ReactElement;
}) {
  const t = translate(lang);
  return (
    <Modal
      lang={lang}
      title={t(group ? "renameGroup" : "newGroup")}
      trigger={trigger}
    >
      {(close) => (
        <GroupForm
          lang={lang}
          group={group}
          nodeSigs={nodeSigs}
          run={run}
          close={close}
        />
      )}
    </Modal>
  );
}
function GroupForm({
  lang,
  run,
  group,
  nodeSigs,
  close,
}: {
  lang: Lang;
  run: Run;
  group?: CustomGroup;
  nodeSigs?: string[];
  close: () => void;
}) {
  const t = translate(lang);
  const {
    draft: { name },
    patch,
  } = useDraft({ name: group?.name ?? "" });
  const [saving, setSaving] = useState(false),
    [error, setError] = useState("");
  async function save() {
    const trimmed = name.trim();
    if (!trimmed || saving) return;
    setSaving(true);
    const result = group
      ? await run("renameGroup", { id: group.id, name: trimmed })
      : await run("createGroup", { name: trimmed, nodeSigs: nodeSigs ?? [] });
    setSaving(false);
    if (result.ok) close();
    else setError(result.error);
  }
  return (
    <>
      <label>
        {t("groupName")}
        <input
          autoFocus
          maxLength={80}
          value={name}
          onChange={(e) => patch({ name: e.target.value })}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.nativeEvent.isComposing) void save();
          }}
        />
      </label>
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
