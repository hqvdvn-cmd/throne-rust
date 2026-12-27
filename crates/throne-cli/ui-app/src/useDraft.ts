import { useState } from "react";

const same = (a: unknown, b: unknown) =>
  JSON.stringify(a) === JSON.stringify(b);

// A tray change wins a conflict. Retain the local edits to other fields.
export function rebase<T extends object>(before: T, local: T, incoming: T): T {
  const next = { ...incoming };
  for (const key of Object.keys(local) as (keyof T)[]) {
    if (same(before[key], incoming[key]) && !same(before[key], local[key]))
      next[key] = local[key];
  }
  return next;
}

export function useDraft<T extends object>(source: T, merge = rebase<T>) {
  const [form, setForm] = useState({
    base: source,
    draft: source,
    accepted: false,
    submitted: undefined as T | undefined,
  });
  // An IPC acknowledgement can arrive after another keystroke. Rebase that
  // edit on the submitted draft instead of treating it as a tray conflict.
  const acknowledged = form.submitted && same(source, form.submitted);
  const next = same(source, form.base)
    ? form
    : {
        base: source,
        draft: merge(
          acknowledged ? form.submitted! : form.base,
          form.draft,
          source,
        ),
        accepted: !!acknowledged,
        submitted: undefined,
      };
  if (next !== form) setForm(next);
  function patch(changes: Partial<T>) {
    setForm((current) => ({
      ...current,
      draft: { ...current.draft, ...changes },
      accepted: false,
    }));
  }
  async function save<R extends { ok: boolean }>(request: Promise<R>) {
    setForm((current) => ({
      ...current,
      submitted: next.draft,
      accepted: false,
    }));
    const result = await request;
    setForm((current) => ({
      ...current,
      accepted: result.ok,
      submitted:
        result.ok && !same(current.base, next.draft)
          ? current.submitted
          : undefined,
    }));
    return result;
  }
  const dirty = !same(next.draft, source);
  return {
    draft: next.draft,
    patch,
    save,
    dirty,
    saved: next.accepted && !dirty,
  };
}
