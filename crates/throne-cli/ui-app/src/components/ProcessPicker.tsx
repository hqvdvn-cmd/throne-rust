import { useEffect, useRef, useState } from "react";
import { AppWindow, Check, Cpu, FolderOpen, RefreshCw, Search } from "lucide-react";
import { translate } from "../i18n";
import { request } from "../ipc";
import type { Lang, RunningProcess } from "../types";
import { Modal } from "./Controls";

type Props = { lang: Lang; names: string[]; change: (names: string[]) => void };

export function ProcessPicker(props: Props) {
  const title = translate(props.lang)("pickProcess");
  return (
    <Modal
      lang={props.lang}
      title={title}
      trigger={
        <button type="button">
          <AppWindow />
          {title}
        </button>
      }
    >
      {(close) => <ProcessList {...props} close={close} />}
    </Modal>
  );
}

function ProcessList({
  lang,
  names,
  change,
  close,
}: Props & { close: () => void }) {
  const t = translate(lang);
  const search = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState("");
  const [revision, setRevision] = useState(0);
  const [failedIcons, setFailedIcons] = useState(() => new Set<string>());
  const [list, setList] = useState<RunningProcess[] | "loading" | "error">(
    "loading",
  );
  const [picking, setPicking] = useState(false);
  const [fileError, setFileError] = useState<"invalidExe" | "exeError" | null>(
    null,
  );
  const selected = new Set(names.map((name) => name.toLowerCase()));
  useEffect(() => {
    let active = true;
    request("listRunningProcesses").then((reply) => {
      if (active)
        setList(reply.ok && reply.payload ? reply.payload.processes : "error");
    });
    return () => {
      active = false;
    };
  }, [revision]);
  useEffect(() => {
    const frame = requestAnimationFrame(() => search.current?.focus());
    return () => cancelAnimationFrame(frame);
  }, []);
  async function pickFile() {
    setPicking(true);
    setFileError(null);
    const reply = await request("pickProcessExecutable");
    if (!search.current) return;
    setPicking(false);
    if (!reply.ok || !reply.payload) {
      setFileError(
        reply.code === "INVALID_ARGUMENT" ? "invalidExe" : "exeError",
      );
      return;
    }
    const { cancelled, name } = reply.payload;
    if (cancelled || !name) return;
    if (!selected.has(name.toLowerCase())) change([...names, name]);
    setQuery("");
    search.current.focus();
  }
  const filter = query.trim().toLowerCase();
  const matches = Array.isArray(list)
    ? list.filter((p) => p.name.toLowerCase().includes(filter))
    : [];
  function group(hasWindow: boolean) {
    const rows = matches.filter((p) => p.hasWindow === hasWindow);
    if (!rows.length) return null;
    return (
      <section>
        <h3>{t(hasWindow ? "openApps" : "backgroundProcesses")}</h3>
        {rows.map(({ name, instanceCount, hasIcon }) => {
          const key = name.toLowerCase();
          const checked = selected.has(key);
          return (
            <button
              type="button"
              className="process-row"
              key={key}
              disabled={picking}
              aria-pressed={checked}
              onClick={() =>
                change(
                  checked
                    ? names.filter((n) => n.toLowerCase() !== key)
                    : [...names, name],
                )
              }
            >
              <span className="process-icon" aria-hidden="true">
                {hasIcon && !failedIcons.has(key) ? (
                  <img
                    src={"/proc-icon?name=" + encodeURIComponent(name)}
                    alt=""
                    width={20}
                    height={20}
                    decoding="async"
                    onError={() =>
                      setFailedIcons((failed) => new Set(failed).add(key))
                    }
                  />
                ) : hasWindow ? (
                  <AppWindow />
                ) : (
                  <Cpu />
                )}
              </span>
              <strong className="process-name" title={name}>
                {name}
              </strong>
              {instanceCount > 1 && (
                <small className="process-count">×{instanceCount}</small>
              )}
              <span className="process-check">{checked && <Check />}</span>
            </button>
          );
        })}
      </section>
    );
  }
  function refresh() {
    setList("loading");
    setFailedIcons(new Set());
    setRevision((v) => v + 1);
  }
  return (
    <div className="process-picker stack">
      <div className="process-tools">
        <label className="search">
          <Search />
          <input
            ref={search}
            type="search"
            spellCheck={false}
            aria-label={t("processSearch")}
            placeholder={t("processSearch")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
        <button
          type="button"
          onClick={refresh}
          disabled={list === "loading"}
          aria-busy={list === "loading"}
        >
          <RefreshCw />
          {t("refresh")}
        </button>
        <button type="button" onClick={pickFile} disabled={picking}>
          <FolderOpen />
          {t("pickExe")}
        </button>
      </div>
      {fileError && <p role="alert">{t(fileError)}</p>}
      <div className="process-list" key={filter}>
        {list === "loading" ? (
          <p role="status">{t("loading")}</p>
        ) : list === "error" ? (
          <div className="process-message">
            <p role="alert">{t("processesError")}</p>
            <button type="button" onClick={refresh}>
              {t("retry")}
            </button>
          </div>
        ) : !list.length ? (
          <p role="status">{t("processesEmpty")}</p>
        ) : !matches.length ? (
          <div className="process-message">
            <p role="status">{t("processesNoMatches")}</p>
            <button
              type="button"
              onClick={() => {
                setQuery("");
                search.current?.focus();
              }}
            >
              {t("clearSearch")}
            </button>
          </div>
        ) : (
          <>
            {group(true)}
            {group(false)}
          </>
        )}
      </div>
      <div className="between">
        <p role="status">
          {t("processCount")}: {selected.size}
        </p>
        <button type="button" className="primary" onClick={close}>
          {t("processDone")}
        </button>
      </div>
    </div>
  );
}
