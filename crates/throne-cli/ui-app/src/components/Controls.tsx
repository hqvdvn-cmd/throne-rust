import {
  useEffect,
  useId,
  useRef,
  useState,
  type ReactElement,
  type ReactNode,
} from "react";
import * as Dialog from "@radix-ui/react-dialog";
import * as Switch from "@radix-ui/react-switch";
import { X } from "lucide-react";
import type { Lang, UiMode, ViewProps } from "../types";
import { translate } from "../i18n";
export function Toggle({
  label,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <Switch.Root
      className="switch"
      aria-label={label}
      checked={checked}
      disabled={disabled}
      onCheckedChange={onChange}
    >
      <Switch.Thumb />
    </Switch.Root>
  );
}
type ModalProps = {
  lang: Lang;
  trigger?: ReactElement;
  onDismiss?: () => void;
  title: string;
  description?: string;
  children: (close: () => void) => ReactNode;
};
// Native modal focus and the top layer avoid runtime style injection from scroll-lock and popper.
export function Modal({
  lang,
  trigger,
  onDismiss,
  title,
  description,
  children,
}: ModalProps) {
  const id = useId(),
    ref = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(!trigger);
  function changeOpen(next: boolean) {
    setOpen(next);
    if (!next) onDismiss?.();
  }
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (open) el.showModal();
    else el.close();
  }, [open]);
  return (
    <Dialog.Root open={open} onOpenChange={changeOpen}>
      {trigger && (
        <Dialog.Trigger asChild aria-controls={open ? id : undefined}>
          {trigger}
        </Dialog.Trigger>
      )}
      <dialog
        id={id}
        ref={ref}
        aria-labelledby={id + "-title"}
        aria-describedby={description ? id + "-desc" : undefined}
        onCancel={(event) => {
          if (event.target === event.currentTarget) changeOpen(false);
        }}
        onClick={(e) => {
          if (e.target === e.currentTarget) changeOpen(false);
        }}
      >
        {open && (
          <div className="modal-body stack">
            <div className="between">
              <Dialog.Title id={id + "-title"}>{title}</Dialog.Title>
              <Dialog.Close
                className="icon-btn"
                aria-label={translate(lang)("close")}
              >
                <X />
              </Dialog.Close>
            </div>
            {description && (
              <Dialog.Description id={id + "-desc"}>
                {description}
              </Dialog.Description>
            )}
            {children(() => changeOpen(false))}
          </div>
        )}
      </dialog>
    </Dialog.Root>
  );
}
export function Segments<T extends string>({
  items,
  current,
  onSelect,
  label,
  disabled,
}: {
  disabled?: boolean;
  items: readonly (readonly [T, string])[];
  current: T;
  onSelect: (key: T) => void;
  label: string;
}) {
  return (
    <div className="segments" role="group" aria-label={label}>
      {items.map(([id, text]) => (
        <button
          key={id}
          disabled={disabled}
          aria-pressed={id === current}
          onClick={() => {
            if (id !== current) onSelect(id);
          }}
        >
          {text}
        </button>
      ))}
    </div>
  );
}

export function ModeSwitch({
  label,
  mode,
  run,
  pending,
}: Pick<ViewProps, "run" | "pending"> & { label: string; mode: UiMode }) {
  return (
    <Segments
      label={label}
      current={mode}
      disabled={pending.has("setUiMode")}
      items={[
        ["lite", "Lite"],
        ["advanced", "Advanced"],
      ]}
      onSelect={(mode) => run("setUiMode", { mode })}
    />
  );
}
