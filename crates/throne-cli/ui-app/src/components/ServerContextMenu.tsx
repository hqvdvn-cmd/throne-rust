import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type MouseEvent,
  type KeyboardEvent,
} from "react";
import { Activity, FolderMinus, FolderPlus, Power, Trash2 } from "lucide-react";
import { translate } from "../i18n";
import {
  activeServer,
  changingServer,
  connectServer,
  testingServers,
} from "../servers";
import type { ServerNode, ViewProps } from "../types";
import { Modal } from "./Controls";
import { Membership } from "./ServerDialogs";

type Anchor = { sig: string; cx: number; cy: number; trigger: HTMLElement };

export function useServerMenu(
  props: ViewProps,
  removeMember?: (sig: string) => void,
) {
  const [anchor, setAnchor] = useState<Anchor>();
  function handlers(sig: string) {
    function show(row: HTMLElement, x?: number, y?: number) {
      const trigger = row.querySelector<HTMLElement>(".server-name") ?? row;
      const rect = trigger.getBoundingClientRect();
      setAnchor({
        sig,
        trigger,
        cx: Math.round((40 * (x ?? rect.left + 12)) / innerWidth),
        cy: Math.round((40 * (y ?? rect.bottom)) / innerHeight),
      });
    }
    return {
      "data-menu-open": anchor?.sig === sig,
      onContextMenu(e: MouseEvent<HTMLElement>) {
        if (
          (e.target as Element).closest(
            'input,textarea,[contenteditable="true"],dialog',
          )
        )
          return;
        e.preventDefault();
        show(e.currentTarget, e.clientX, e.clientY);
      },
      onKeyDown(e: KeyboardEvent<HTMLElement>) {
        if ((e.target as Element).closest("dialog")) return;
        if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
          e.preventDefault();
          show(e.currentTarget);
        }
      },
    };
  }
  const node =
    anchor && props.state.nodes.find((n) => n.configSig === anchor.sig);
  return {
    handlers,
    menu: anchor && node && (
      <ServerContextMenu
        key={anchor.sig}
        {...props}
        node={node}
        anchor={anchor}
        removeMember={removeMember}
        close={() => {
          setAnchor(undefined);
          anchor.trigger.focus({ preventScroll: true });
        }}
      />
    ),
  };
}

function ServerContextMenu(
  props: ViewProps & {
    removeMember?: (sig: string) => void;
    node: ServerNode;
    anchor: Anchor;
    close: () => void;
  },
) {
  const { node, state, run, lang, pending, anchor, close } = props;
  const t = translate(lang);
  const ref = useRef<HTMLDivElement>(null);
  const [dialog, open] = useState<"groups" | "delete">();
  const [error, setError] = useState("");
  const active = activeServer(state)?.configSig === node.configSig;
  useLayoutEffect(() => {
    ref.current
      ?.querySelector<HTMLButtonElement>("button:enabled")
      ?.focus({ preventScroll: true });
  }, [anchor]);
  useEffect(() => {
    if (dialog) return;
    function outside(e: Event) {
      if (!ref.current?.contains(e.target as Node)) close();
    }
    document.addEventListener("pointerdown", outside, true);
    document.addEventListener("scroll", outside, true);
    window.addEventListener("blur", close);
    window.addEventListener("resize", close);
    return () => {
      document.removeEventListener("pointerdown", outside, true);
      document.removeEventListener("scroll", outside, true);
      window.removeEventListener("blur", close);
      window.removeEventListener("resize", close);
    };
  }, [dialog, close]);
  if (dialog === "groups") return <Membership {...props} onDismiss={close} />;
  if (dialog === "delete")
    return (
      <Modal
        lang={lang}
        title={t("confirm")}
        description={node.name}
        onDismiss={close}
      >
        {(dismiss) => (
          <>
            {error && <p role="alert">{error}</p>}
            <div className="actions">
              <button onClick={dismiss}>{t("cancel")}</button>
              <button
                className="danger"
                disabled={pending.has("deleteNode")}
                onClick={async () => {
                  const isQuick = anchor.trigger.matches(".quick-choice");
                  const selector = isQuick
                    ? ".quick-list .quick-choice"
                    : ".server-table .server-name";
                  const index = Math.max(
                    0,
                    Array.from(document.querySelectorAll(selector)).indexOf(
                      anchor.trigger,
                    ),
                  );
                  const result = await run("deleteNode", {
                    configSig: node.configSig,
                  });
                  if (!result.ok) return setError(result.error);
                  dismiss();
                  requestAnimationFrame(() => {
                    if (anchor.trigger.isConnected) return;
                    const rows =
                      document.querySelectorAll<HTMLButtonElement>(selector);
                    const next = rows[Math.min(index, rows.length - 1)];
                    const fallback = isQuick
                      ? document.querySelector<HTMLElement>(
                          '.quick-head button, .quick .segments button[aria-pressed="true"]',
                        )
                      : document.querySelector<HTMLInputElement>(
                          ".search input",
                        );
                    (next ?? fallback)?.focus();
                  });
                }}
              >
                <Trash2 />
                {t("removeServer")}
              </button>
            </div>
          </>
        )}
      </Modal>
    );
  return (
    <div
      ref={ref}
      className="server-menu"
      role="menu"
      aria-label={node.name}
      data-cx={anchor.cx}
      data-cy={anchor.cy}
      data-flip-x={(anchor.cx / 40) * innerWidth + 232 > innerWidth}
      data-flip-y={
        (anchor.cy / 40) * innerHeight + (props.removeMember ? 236 : 184) >
        innerHeight
      }
      onKeyDown={(e) => {
        if (e.key === "Escape" || e.key === "Tab") {
          if (e.key === "Escape") e.preventDefault();
          close();
          return;
        }
        const buttons = [
          ...e.currentTarget.querySelectorAll<HTMLButtonElement>(
            "button:enabled",
          ),
        ];
        const index = buttons.indexOf(
          document.activeElement as HTMLButtonElement,
        );
        const next = {
          ArrowDown: index + 1,
          ArrowUp: index - 1,
          Home: 0,
          End: buttons.length - 1,
        }[e.key];
        if (next !== undefined) {
          e.preventDefault();
          buttons[(next + buttons.length) % buttons.length]?.focus();
        }
      }}
    >
      <button
        role="menuitem"
        tabIndex={-1}
        disabled={changingServer(props)}
        onClick={() => {
          close();
          void (active
            ? run("disconnect")
            : connectServer(props, node.configSig));
        }}
      >
        <Power />
        {t(active ? "disconnectServer" : "connectServer")}
      </button>
      <button
        role="menuitem"
        tabIndex={-1}
        disabled={testingServers(props)}
        onClick={() => {
          close();
          void run("pingNodes", { nodeSigs: [node.configSig] });
        }}
      >
        <Activity />
        {t("pingServer")}
      </button>
      <button role="menuitem" tabIndex={-1} onClick={() => open("groups")}>
        <FolderPlus />
        {t("addToGroup")}
      </button>
      {props.removeMember && (
        <button
          role="menuitem"
          tabIndex={-1}
          disabled={pending.has("setGroupNodes")}
          onClick={() => {
            close();
            props.removeMember?.(node.configSig);
          }}
        >
          <FolderMinus />
          {t("removeMember")}
        </button>
      )}
      <hr role="separator" className="menu-separator" />
      <button
        role="menuitem"
        tabIndex={-1}
        className="danger"
        disabled={pending.has("deleteNode")}
        onClick={() => open("delete")}
      >
        <Trash2 />
        {t("removeServer")}
      </button>
    </div>
  );
}
