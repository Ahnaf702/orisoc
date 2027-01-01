import { Component, useEffect, useId, useRef, useState, type ReactNode } from "react";

import { errorText } from "../api";

/** One broken page must not take the menu with it. */
export class PageBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="note note-error" role="alert">
        <span>This page has a problem and cannot be shown.</span>
        <button type="button" className="link" onClick={() => this.setState({ failed: false })}>Try again</button>
      </div>
    );
  }
}

/** A folded sheet of paper: one side in the light, one in the shade, and an eye in the middle. */
export function Mark() {
  return (
    <svg className="mark" viewBox="0 0 24 24" aria-hidden="true">
      <path opacity="0.5" d="M12 1.2L1.2 12L12 22.8V16.4L7.6 12L12 7.6Z" />
      <path d="M12 1.2L22.8 12L12 22.8V16.4L16.4 12L12 7.6Z" />
      <path d="M12 9.8L14.2 12L12 14.2L9.8 12Z" />
    </svg>
  );
}

export function Panel(props: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${props.className ?? ""}`}>
      {(props.title || props.actions) && (
        <header className="panel-head">
          {props.title && <h2>{props.title}</h2>}
          {props.actions && <div className="actions">{props.actions}</div>}
        </header>
      )}
      {props.children}
    </section>
  );
}

export function ErrorNote({ error, retry }: { error: unknown; retry?: () => void }) {
  if (!error) return null;
  return (
    <div className="note note-error" role="alert">
      <span>{errorText(error)}</span>
      {retry && (
        <button type="button" className="link" onClick={retry}>
          Try again
        </button>
      )}
    </div>
  );
}

export function Loading({ height = 120 }: { height?: number }) {
  return (
    <div className="loading" style={{ minHeight: height }} role="status">
      Loading
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="empty">{children}</p>;
}

/** An icon and a word, so the state never depends on color alone. */
export function Status({ kind, children }: { kind: "good" | "bad" | "warn" | "idle" | "new"; children: ReactNode }) {
  const mark = { good: "✓", bad: "✕", warn: "!", idle: "–", new: "●" }[kind];
  return (
    <span className={`status status-${kind}`}>
      <span aria-hidden="true">{mark}</span>
      {children}
    </span>
  );
}

export function Field(props: { label: string; hint?: string; children: (id: string) => ReactNode }) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{props.label}</label>
      {props.children(id)}
      {props.hint && <p className="hint">{props.hint}</p>}
    </div>
  );
}

export function Tabs<T extends string>(props: {
  label: string;
  value: T;
  options: { value: T; label: string }[];
  onChange: (value: T) => void;
}) {
  return (
    <div className="tabs" role="group" aria-label={props.label}>
      {props.options.map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={option.value === props.value}
          onClick={() => props.onChange(option.value)}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function Dialog(props: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  side?: boolean;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
  }, []);
  return (
    <dialog
      ref={ref}
      className={props.wide ? "wide" : props.side ? "side" : undefined}
      aria-labelledby={id}
      onClose={props.onClose}
      onClick={(event) => {
        if (event.target === ref.current) ref.current?.close();
      }}
    >
      <div className="dialog-body">
        <header className="panel-head">
          <h2 id={id}>{props.title}</h2>
          <button type="button" className="quiet" onClick={() => ref.current?.close()}>
            Close
          </button>
        </header>
        {props.children}
      </div>
    </dialog>
  );
}

export function MultiSelect(props: {
  label: string;
  options: string[];
  value: string[];
  onChange: (value: string[]) => void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (event: Event) => {
      if (event instanceof KeyboardEvent ? event.key === "Escape" : !ref.current?.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("pointerdown", close);
    document.addEventListener("keydown", close);
    return () => {
      document.removeEventListener("pointerdown", close);
      document.removeEventListener("keydown", close);
    };
  }, [open]);

  const { value } = props;
  // A saved view can filter on a value that no longer occurs. It must stay removable.
  const options = [...new Set([...props.options, ...value])].sort();
  const summary = value.length === 0 ? "" : value.length === 1 ? value[0] : `${value.length} selected`;
  return (
    <div className="multi" ref={ref}>
      <button
        type="button"
        className={value.length ? "chip chip-on" : "chip"}
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        {props.label}
        {summary && <strong>{summary}</strong>}
      </button>
      {open && (
        <div className="popover" role="group" aria-label={props.label}>
          {options.length === 0 && <Empty>No values yet</Empty>}
          {options.map((option) => (
            <label key={option} className="check">
              <input
                type="checkbox"
                checked={value.includes(option)}
                onChange={(event) =>
                  props.onChange(
                    event.target.checked ? [...value, option] : value.filter((v) => v !== option),
                  )
                }
              />
              {option}
            </label>
          ))}
          {value.length > 0 && (
            <button type="button" className="link" onClick={() => props.onChange([])}>
              Clear
            </button>
          )}
        </div>
      )}
    </div>
  );
}
