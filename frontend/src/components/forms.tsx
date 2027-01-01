import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactNode } from "react";

import { Dialog, ErrorNote, Field } from "./ui";

export type Values = Record<string, unknown>;
export interface FieldSpec {
  name: string;
  label: string;
  /** "lines" is a list with one entry on each line, "json" a text that has to be JSON, "time" a moment in UTC. */
  kind?: "text" | "number" | "area" | "lines" | "check" | "select" | "json" | "time" | "password";
  hint?: string;
  required?: boolean;
  options?: (string | { value: string; label: string })[];
  min?: number;
  max?: number;
  rows?: number;
}

const shown = (spec: FieldSpec, value: unknown): string => {
  if (value === null || value === undefined) return "";
  if (spec.kind === "lines") return (value as string[]).join("\n");
  if (spec.kind === "json") return JSON.stringify(value, null, 2);
  if (spec.kind === "time") return String(value).slice(0, 16);
  return String(value);
};

function read(spec: FieldSpec, text: string): unknown {
  if (spec.kind === "number") return text === "" ? null : Number(text);
  if (spec.kind === "lines") return text.split("\n").map((l) => l.trim()).filter(Boolean);
  if (spec.kind === "time") return text ? `${text}:00Z` : null;
  if (spec.kind === "json") {
    try {
      return JSON.parse(text) as unknown;
    } catch (error) {
      throw new Error(`${spec.label} is not valid JSON: ${error instanceof Error ? error.message : ""}`, { cause: error });
    }
  }
  return text;
}

/** Changes something, and loads again what it may have changed. */
export function useChange<T, R = unknown>(work: (input: T) => Promise<R>, keys: string[], after?: (result: R) => void) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: work,
    onSuccess: (result) => {
      for (const key of keys) void client.invalidateQueries({ queryKey: [key] });
      after?.(result);
    },
  });
}

/** A form from a list of fields. */
export function SpecForm({ fields, initial, submit, keys, save, onDone, children }: {
  fields: FieldSpec[];
  initial?: Values;
  submit: string;
  keys: string[];
  save: (values: Values) => Promise<unknown>;
  onDone?: () => void;
  children?: ReactNode;
}) {
  const [texts, setTexts] = useState<Record<string, string | boolean>>(() => Object.fromEntries(fields.map((f) => [
    f.name, f.kind === "check" ? Boolean(initial?.[f.name]) : shown(f, initial?.[f.name] ?? (f.kind === "select" ? optionValue(f.options?.[0]) : undefined)),
  ])));
  const change = useChange(async (values: Record<string, string | boolean>) => {
    const body: Values = {};
    for (const f of fields) {
      const value = values[f.name];
      body[f.name] = typeof value === "boolean" ? value : read(f, value ?? "");
    }
    return save(body);
  }, keys, onDone);
  const set = (name: string, value: string | boolean) => setTexts({ ...texts, [name]: value });
  return (
    <form onSubmit={(event: FormEvent) => {
      event.preventDefault();
      change.mutate(texts);
    }}>
      {children}
      {fields.map((f) => f.kind === "check" ? (
        <div key={f.name}>
          <label className="check"><input type="checkbox" checked={Boolean(texts[f.name])} onChange={(e) => set(f.name, e.target.checked)} />{f.label}</label>
          {f.hint && <p className="hint">{f.hint}</p>}
        </div>
      ) : (
        <Field key={f.name} label={f.label} hint={f.hint}>
          {(id) => {
            const value = String(texts[f.name] ?? "");
            if (f.kind === "select") {
              return (
                <select id={id} value={value} onChange={(e) => set(f.name, e.target.value)}>
                  {f.options?.map((o) => <option key={optionValue(o)} value={optionValue(o)}>{typeof o === "string" ? o.replaceAll("_", " ") : o.label}</option>)}
                </select>
              );
            }
            if (f.kind === "area" || f.kind === "lines" || f.kind === "json") {
              return <textarea id={id} required={f.required} rows={f.rows ?? 3} spellCheck={f.kind === "area"} className={f.kind === "json" ? "code" : undefined} value={value} onChange={(e) => set(f.name, e.target.value)} />;
            }
            const type = f.kind === "number" || f.kind === "password" ? f.kind : f.kind === "time" ? "datetime-local" : "text";
            return <input id={id} type={type} required={f.required} min={f.min} max={f.max} step={f.kind === "number" ? "any" : undefined} spellCheck={false} autoComplete={f.kind === "password" ? "new-password" : undefined} value={value} onChange={(e) => set(f.name, e.target.value)} />;
          }}
        </Field>
      ))}
      <ErrorNote error={change.error} />
      <div className="actions"><button type="submit" className="primary" disabled={change.isPending}>{submit}</button></div>
    </form>
  );
}

const optionValue = (option: string | { value: string; label: string } | undefined) => (typeof option === "string" ? option : option?.value ?? "");

export function FormDialog({ title, onClose, ...form }: { title: string; onClose: () => void } & Parameters<typeof SpecForm>[0]) {
  return (
    <Dialog side title={title} onClose={onClose}>
      <SpecForm {...form} onDone={() => {
        form.onDone?.();
        onClose();
      }} />
    </Dialog>
  );
}

/** A button with its own request and error, for one step in a list. */
export function StepButton({ label, work, keys, primary }: { label: string; work: () => Promise<unknown>; keys: string[]; primary?: boolean }) {
  const change = useChange(work, keys);
  return (
    <>
      <button type="button" className={primary ? "primary" : undefined} disabled={change.isPending} onClick={() => change.mutate()}>{label}</button>
      <ErrorNote error={change.error} />
    </>
  );
}
