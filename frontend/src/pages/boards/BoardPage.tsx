import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type KeyboardEvent, type PointerEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";

import { api, errorText } from "../../api";
import { useChange } from "../../components/forms";
import { ConfirmButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Status } from "../../components/ui";
import { KINDS, type BoardContent, type BoardRecord, type BoardShare, type Change, type Kind, type Widget, type WidgetData } from "../../console";
import { formatDateTime, formatMoment } from "../../format";
import { useCan, useSession } from "../../session";
import * as grid from "./layout";
import { blank, WidgetForm } from "./WidgetForm";
import { WidgetView } from "./WidgetView";

const HOURS = [[1, "1 hour"], [4, "4 hours"], [24, "24 hours"], [72, "3 days"], [168, "7 days"], [720, "30 days"], [2160, "90 days"]] as const;
const content = (d: BoardContent): BoardContent => ({ title: d.title, about: d.about, hours: d.hours, query: d.query, widgets: d.widgets });
const ROW = 74; // pixels from one row to the next, as in styles.css
const WAYS: Record<string, "left" | "right" | "up" | "down"> = { ArrowLeft: "left", ArrowRight: "right", ArrowUp: "up", ArrowDown: "down" };
const local = (iso: string) => iso.slice(0, 16);

/** The value after nobody changed it for a moment, so that half a word is not searched for. */
function useSettled<T>(value: T, wait: number): T {
  const text = JSON.stringify(value);
  const [settled, setSettled] = useState(text);
  useEffect(() => {
    const timer = setTimeout(() => setSettled(text), wait);
    return () => clearTimeout(timer);
  }, [text, wait]);
  return JSON.parse(settled) as T;
}

export interface View { hours: number; window: { start: string; end: string } | null; query: string; paused: boolean }

/** One widget, loaded with the rights of the person who looks at it, in its own rhythm. */
function Box({ widget, view, tools, onRange }: { widget: Widget; view: View; tools?: React.ReactNode; onRange: (start: string, end: string) => void }) {
  // The place on the board is no reason to ask for the data again.
  const asked = useSettled({ ...widget, x: 0, y: 0, w: 4, h: 4 }, 600), query = useSettled(view.query, 600);
  const own = widget.hours > 0;
  const data = useQuery({
    queryKey: ["board-data", asked, own ? 0 : view.hours, view.window, query], enabled: widget.type !== "text", placeholderData: keepPreviousData, retry: false,
    refetchInterval: view.paused || view.window ? false : widget.refresh * 1000,
    queryFn: () => {
      const end = view.window ? new Date(view.window.end) : new Date();
      const start = view.window ? new Date(view.window.start) : new Date(end.getTime() - view.hours * 3_600_000);
      return api.post<WidgetData>("/console-boards/data", { widget: asked, query, start: start.toISOString(), end: end.toISOString() });
    },
  });
  return (
    <section className="widget" aria-label={widget.title} style={{ gridColumn: `${widget.x + 1} / span ${widget.w}`, gridRow: `${widget.y + 1} / span ${widget.h}` }}>
      <header><h2>{widget.title}</h2>{tools ?? (own && <span className="hint">own time: {widget.hours} h</span>)}</header>
      {widget.type !== "text" && data.isPending && <Loading height={40} />}
      {data.isError && !data.data && <ErrorNote error={data.error} retry={() => void data.refetch()} />}
      {data.isError && data.data && <p className="hint" role="status">Not loaded again: {errorText(data.error)} Shown: {formatMoment(data.data.at)}</p>}
      {widget.type === "text" ? <WidgetView widget={widget} data={{} as WidgetData} /> : data.data && <WidgetView widget={widget} data={data.data} onRange={onRange} />}
    </section>
  );
}

/** The handle and the corner of a widget. Both work with a pointer and with the arrow keys. */
function Tools({ widget, onMove, onResize, onStep, onEdit, onCopy, onDelete }: {
  widget: Widget; onMove: (dx: number, dy: number, done: boolean) => void; onResize: (dw: number, dh: number, done: boolean) => void; onStep: (key: string, isResize: boolean) => void;
  onEdit: () => void; onCopy: () => void; onDelete: () => void;
}) {
  const [from, setFrom] = useState<{ x: number; y: number; column: number } | null>(null);
  const pointer = (act: (dx: number, dy: number, done: boolean) => void) => {
    const go = (e: PointerEvent, done: boolean) => from && act(Math.round((e.clientX - from.x) / from.column), Math.round((e.clientY - from.y) / ROW), done);
    return {
      onPointerDown: (e: PointerEvent<HTMLButtonElement>) => {
        if (e.button !== 0) return;
        e.currentTarget.setPointerCapture(e.pointerId);
        const board = e.currentTarget.closest(".board-grid");
        setFrom({ x: e.clientX, y: e.clientY, column: (board?.clientWidth ?? 1200) / grid.COLUMNS });
      },
      onPointerMove: (e: PointerEvent<HTMLButtonElement>) => go(e, false),
      onPointerUp: (e: PointerEvent<HTMLButtonElement>) => {
        go(e, true);
        setFrom(null);
      },
      onPointerCancel: () => {
        if (from) act(0, 0, true);
        setFrom(null);
      },
    };
  };
  const keys = (isResize: boolean) => (e: KeyboardEvent) => {
    if (!WAYS[e.key]) return;
    e.preventDefault();
    onStep(e.key, isResize || e.shiftKey);
  };
  return (
    <div className="widget-tools">
      <button type="button" className="grip" aria-label={`Move ${widget.title}`} title="Drag, or use the arrow keys. With Shift they change the size" {...pointer(onMove)} onKeyDown={keys(false)}><span aria-hidden="true">✥</span></button>
      <button type="button" className="link" aria-label={`Settings of ${widget.title}`} onClick={onEdit}>Settings</button>
      <button type="button" className="link" aria-label={`Copy ${widget.title}`} onClick={onCopy}>Copy</button>
      <button type="button" className="link" aria-label={`Remove ${widget.title}`} onClick={onDelete}>Remove</button>
      <button type="button" className="corner" aria-label={`Size of ${widget.title}`} title="Drag, or use the arrow keys" {...pointer(onResize)} onKeyDown={keys(true)}><span aria-hidden="true">◢</span></button>
    </div>
  );
}

function History({ board, onClose }: { board: BoardRecord; onClose: () => void }) {
  const found = useQuery({ queryKey: ["console-board", board.id, "history"], queryFn: () => api.get<Change<BoardContent>[]>(`/console-boards/${board.id}/history`) });
  const restore = useChange((version: number) => api.post(`/console-boards/${board.id}/restore/${version}`), ["console-board", "console-boards"], onClose);
  return (
    <Dialog side title="Earlier versions" onClose={onClose}>
      <ErrorNote error={found.error ?? restore.error} />
      {found.isPending && <Loading />}
      {found.data && <Rows head={["Version", "Change", "By", "When (UTC)", ""]} empty="No version yet." rows={found.data.map((c) => ({ key: String(c.version), cells: [
        c.version, `${c.change}, ${c.data.widgets.length} widgets`, c.actor, formatDateTime(c.ts),
        c.version !== board.version && board.rights.includes("edit") ? <ConfirmButton key="r" label="Go back to it" confirm={`Use version ${c.version}`} busy={restore.isPending} onConfirm={() => restore.mutate(c.version)} /> : "",
      ] }))} />}
      <p className="hint">Going back makes a new version. Who may see the board stays as it is now.</p>
    </Dialog>
  );
}

function Sharing({ board, onClose }: { board: BoardRecord; onClose: () => void }) {
  const [shares, setShares] = useState<BoardShare[]>(board.data.shares);
  const [landing, setLanding] = useState(board.data.landing_for.join(", "));
  const [who, setWho] = useState("");
  const save = useChange(() => api.put(`/console-boards/${board.id}/sharing`, { shares, landing_for: landing.split(",").map((r) => r.trim()).filter(Boolean), version: board.version }), ["console-board", "console-boards"], onClose);
  const toggle = (at: number, right: "edit" | "export", on: boolean) => setShares(shares.map((s, i) => (i === at ? { ...s, rights: on ? [...s.rights, right] : s.rights.filter((r) => r !== right) } : s)));
  const everyone = shares.some((s) => s.who === "everyone");
  return (
    <Dialog side title="Who may open this board" onClose={onClose}>
      <p className="hint">A board gives no right to data. Everybody sees what the own rights allow, and nothing of yours.</p>
      <form onSubmit={(e) => {
        e.preventDefault();
        if (who && !shares.some((s) => s.who === who)) setShares([...shares, { who: who.trim().toLowerCase(), rights: ["view"] }]);
        setWho("");
      }}>
        <Field label="Add" hint="An address, role:analyst for a role, or everyone.">{(id) => <input id={id} value={who} list="board-who" spellCheck={false} onChange={(e) => setWho(e.target.value)} />}</Field>
        <datalist id="board-who"><option value="everyone" /><option value="role:analyst" /><option value="role:viewer" /><option value="role:admin" /></datalist>
        <div className="actions"><button type="submit" disabled={!who.trim()}>Add</button></div>
      </form>
      <Rows head={["Who", "Look", "Change", "Take out", ""]} empty="Only you." rows={shares.map((s, i) => ({ key: s.who, cells: [
        s.who, "yes", <input key="e" type="checkbox" aria-label={`${s.who} may change it`} checked={s.rights.includes("edit")} onChange={(e) => toggle(i, "edit", e.target.checked)} />,
        <input key="x" type="checkbox" aria-label={`${s.who} may take it out`} checked={s.rights.includes("export")} onChange={(e) => toggle(i, "export", e.target.checked)} />,
        <button key="d" type="button" className="link" aria-label={`Remove ${s.who}`} onClick={() => setShares(shares.filter((_, j) => j !== i))}>Remove</button>,
      ] }))} />
      <Field label="These roles begin with it" hint="Names of roles with commas. They need the board to be approved for everybody.">{(id) => <input id={id} value={landing} spellCheck={false} onChange={(e) => setLanding(e.target.value)} />}</Field>
      {everyone && <p className="note note-warn">Somebody else with the right to publish boards has to approve it before everybody sees it.</p>}
      <ErrorNote error={save.error} />
      <div className="actions"><button type="button" className="primary" disabled={save.isPending} onClick={() => save.mutate(undefined)}>Save</button></div>
    </Dialog>
  );
}

/** The layout with its tools. `onSave` is there for boards that may be changed. */
function Editor({ board, view, onDone, onRange }: { board: BoardRecord; view: View; onDone: () => void; onRange: (start: string, end: string) => void }) {
  const client = useQueryClient();
  const [edits, setEdits] = useState(() => grid.begin<BoardContent>(board.draft ? content(board.draft.value) : content(board.data)));
  const [fromDraft, setFromDraft] = useState(board.draft?.updated_at ?? "");
  const [preview, setPreview] = useState(false);
  const [moving, setMoving] = useState<Widget[] | null>(null);
  const [open, setOpen] = useState("");
  const [adding, setAdding] = useState(false);
  const [said, setSaid] = useState("");
  const [kept, setKept] = useState("");
  const now = edits.now;
  const widgets = moving ?? now.widgets;
  const set = useCallback((change: Partial<BoardContent>, key?: string) => setEdits((e) => grid.change(e, { ...e.now, ...change }, key)), []);
  const changed = edits.past.length > 0;
  useEffect(() => {
    if (!changed) return;
    const timer = setTimeout(() => {
      api.put(`/console-boards/drafts/${board.id}`, { ...now, version: board.version }).then(() => setKept(`Draft kept at ${new Date().toISOString().slice(11, 19)} UTC`), (error: unknown) => setKept(`The draft is not kept: ${errorText(error)}`));
    }, 900);
    return () => clearTimeout(timer);
  }, [now, changed, board.id, board.version]);
  const save = useChange(() => api.put(`/console-boards/${board.id}`, { ...now, version: board.version }), ["console-board", "console-boards"], onDone);
  const discard = async () => {
    await api.delete(`/console-boards/drafts/${board.id}`);
    setEdits(grid.begin(content(board.data)));
    setFromDraft("");
    setKept("");
    void client.invalidateQueries({ queryKey: ["console-board", board.id] });
  };
  const place = (w: Widget) => `${w.title}: column ${w.x + 1}, row ${w.y + 1}, ${w.w} wide, ${w.h} high`;
  const tell = (list: Widget[], id: string) => setSaid(list.filter((w) => w.id === id).map(place).join(""));
  const work = (next: Widget[], id: string, done: boolean) => {
    if (!done) return setMoving(next);
    setMoving(null);
    if (JSON.stringify(next) !== JSON.stringify(now.widgets)) set({ widgets: next });
    tell(next, id);
  };
  const byKey = (w: Widget, key: string, isResize: boolean) => {
    const way = WAYS[key];
    if (!way) return;
    const next = isResize ? grid.resize(now.widgets, w.id, w.w + (way === "right" ? 1 : way === "left" ? -1 : 0), w.h + (way === "down" ? 1 : way === "up" ? -1 : 0)) : grid.step(now.widgets, w.id, way);
    work(next, w.id, true);
  };
  const chosen = now.widgets.find((w) => w.id === open);
  return (
    <>
      <div className="board-bar no-print" role="toolbar" aria-label="Change the board">
        <button type="button" disabled={preview} onClick={() => setAdding(true)}>Add a widget</button>
        <button type="button" disabled={!edits.past.length} onClick={() => setEdits(grid.undo)}>Undo</button>
        <button type="button" disabled={!edits.next.length} onClick={() => setEdits(grid.redo)}>Redo</button>
        <button type="button" aria-pressed={preview} onClick={() => setPreview(!preview)}>{preview ? "Go on changing" : "Preview"}</button>
        <button type="button" className="primary" disabled={save.isPending} onClick={() => save.mutate(undefined)}>Save</button>
        {(changed || fromDraft) ? <ConfirmButton label="Drop the draft" confirm="Drop all changes" onConfirm={() => void discard()} /> : <button type="button" onClick={onDone}>Stop changing</button>}
        <span className="hint" role="status">{kept || (fromDraft && `You go on with your draft of ${formatMoment(fromDraft)}`)}</span>
      </div>
      <ErrorNote error={save.error} />
      {!preview && <div className="form-row board-head-form">
        <Field label="Name of the board">{(id) => <input id={id} required maxLength={120} value={now.title} onChange={(e) => set({ title: e.target.value }, "title")} />}</Field>
        <Field label="About">{(id) => <input id={id} maxLength={1000} value={now.about} onChange={(e) => set({ about: e.target.value }, "about")} />}</Field>
        <Field label="Search of all log widgets">{(id) => <input id={id} className="query" spellCheck={false} value={now.query} onChange={(e) => set({ query: e.target.value }, "query")} />}</Field>
      </div>}
      <p className="hidden-text" aria-live="polite">{said}</p>
      {now.widgets.length === 0 && <p className="empty">This board is empty. Add a widget.</p>}
      <div className={preview ? "board-grid" : "board-grid changing"}>
        {widgets.map((w) => <Box key={w.id} widget={w} view={{ ...view, query: now.query }} onRange={onRange} tools={preview ? undefined : (
          <Tools widget={w} onEdit={() => setOpen(w.id)} onStep={(key, isResize) => byKey(w, key, isResize)}
            onMove={(dx, dy, done) => {
              const start = now.widgets.find((v) => v.id === w.id);
              if (start) work(dx || dy ? grid.moveTo(now.widgets, w.id, start.x + dx, start.y + dy) : now.widgets, w.id, done);
            }}
            onResize={(dw, dh, done) => {
              const start = now.widgets.find((v) => v.id === w.id);
              if (start) work(grid.resize(now.widgets, w.id, start.w + dw, start.h + dh), w.id, done);
            }}
            onCopy={() => set({ widgets: grid.duplicate(now.widgets, w.id) })}
            onDelete={() => {
              set({ widgets: grid.settle(now.widgets.filter((v) => v.id !== w.id)) });
              setSaid(`${w.title} is removed. Undo brings it back.`);
            }} />
        )} />)}
      </div>
      {chosen && <Dialog side title={chosen.title} onClose={() => setOpen("")}><WidgetForm widget={chosen} onChange={(change, key) => set({ widgets: grid.settle(now.widgets.map((w) => (w.id === chosen.id ? { ...w, ...change, x: Math.min(w.x, 12 - (change.w ?? w.w)) } : w))) }, key)} /></Dialog>}
      {adding && <Dialog title="Add a widget" onClose={() => setAdding(false)}>
        <div className="options">{(Object.entries(KINDS) as [Kind, string][]).map(([kind, label]) => <button key={kind} type="button" onClick={() => {
          const next = grid.add(now.widgets, blank(kind));
          set({ widgets: next });
          setAdding(false);
          setOpen(next.find((w) => !now.widgets.some((v) => v.id === w.id))?.id ?? "");
        }}>{label}</button>)}</div>
      </Dialog>}
    </>
  );
}

export default function BoardPage() {
  const { id = "" } = useParams();
  const go = useNavigate();
  const [params, setParams] = useSearchParams();
  const canWrite = useCan("views:write"), canPublish = useCan("boards:publish");
  const { user } = useSession();
  const found = useQuery({ queryKey: ["console-board", id], queryFn: () => api.get<BoardRecord>(`/console-boards/${id}`) });
  const board = found.data;
  const [view, setView] = useState<View>({ hours: 0, window: null, query: "", paused: false });
  const [typed, setTyped] = useState("");
  const [dialog, setDialog] = useState<"" | "history" | "sharing">("");
  const isEditing = params.get("change") === "1", isWall = params.get("wall") === "1";
  const client = useQueryClient();
  useEffect(() => {
    document.documentElement.classList.toggle("wall", isWall);
    return () => document.documentElement.classList.remove("wall");
  }, [isWall]);
  const approve = useChange(() => api.post(`/console-boards/${id}/approve`), ["console-board", "console-boards"]);
  const copy = useChange((from: BoardContent) => api.post<{ id: string }>("/console-boards", { ...content(from), title: `${from.title} (my copy)`.slice(0, 120) }), ["console-boards"], (made) => void go(`/boards/${made.id}?change=1`));
  const remove = useChange(() => api.delete(`/console-boards/${id}`), ["console-boards"], () => void go("/boards"));
  const giveOut = useChange(async () => {
    const file = await api.get<object>(`/console-boards/${id}/export`);
    const url = URL.createObjectURL(new Blob([JSON.stringify(file, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `board-${(board?.data.title ?? "board").toLowerCase().replaceAll(/[^a-z0-9]+/g, "-")}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }, []);
  if (found.isPending) return <Loading height={300} />;
  if (!board) return <><ErrorNote error={found.error} /><p><Link to="/boards">All boards</Link></p></>;
  const hours = view.hours || board.data.hours;
  // Both searches have to match.
  const query = view.query && board.data.query ? `( ${board.data.query} ) ( ${view.query} )` : view.query || board.data.query;
  const shown: View = { ...view, hours, query };
  const range = (start: string, end: string) => setView({ ...view, window: { start, end } });
  const change = (on: boolean) => setParams(on ? { change: "1" } : {});
  return (
    <>
      <header className="page-head">
        <div><h1>{board.data.title}</h1><p className="hint">{board.data.about} {board.data.owner !== user.email && `Made by ${board.data.owner}.`}</p></div>
        <div className="actions no-print">
          {!isEditing && board.rights.includes("edit") && canWrite && <button type="button" className="primary" onClick={() => change(true)}>Change</button>}
          {!board.rights.includes("edit") && canWrite && <button type="button" disabled={copy.isPending} onClick={() => copy.mutate(board.data)}>Save a copy</button>}
          {board.rights.includes("share") && canWrite && <button type="button" onClick={() => setDialog("sharing")}>Share</button>}
          <button type="button" onClick={() => setDialog("history")}>Versions</button>
          {board.rights.includes("export") && canWrite && <button type="button" onClick={() => giveOut.mutate(undefined)}>Take it out</button>}
          <button type="button" onClick={() => setParams(isWall ? {} : { wall: "1" })}>{isWall ? "Leave the wall view" : "Wall view"}</button>
          {board.rights.includes("own") && canWrite && !isEditing && <ConfirmButton label="Delete" confirm="Delete this board" busy={remove.isPending} onConfirm={() => remove.mutate(undefined)} />}
        </div>
      </header>
      <ErrorNote error={approve.error ?? copy.error ?? remove.error ?? giveOut.error} />
      {board.data.shares.some((s) => s.who === "everyone") && !board.data.approved_by && <div className="note note-warn">
        <span>This board waits for the approval of a second person before everybody sees it.</span>
        {canPublish && board.data.owner !== user.email && <button type="button" className="link" onClick={() => approve.mutate(undefined)}>Approve it for everybody</button>}
      </div>}
      <form className="board-time no-print" onSubmit={(e) => {
        e.preventDefault();
        setView({ ...view, query: typed.trim() });
      }}>
        <select aria-label="Time of the board" value={view.window ? "window" : String(hours)} onChange={(e) => e.target.value !== "window" && setView({ ...view, hours: Number(e.target.value), window: null })}>
          {!HOURS.some(([n]) => n === hours) && <option value={hours}>Last {hours} hours</option>}
          {HOURS.map(([n, label]) => <option key={n} value={n}>Last {label}</option>)}
          <option value="window">A fixed time</option>
        </select>
        {view.window && <><input type="datetime-local" aria-label="From (UTC)" value={local(view.window.start)} onChange={(e) => e.target.value && range(`${e.target.value}:00Z`, view.window?.end ?? "")} />
          <input type="datetime-local" aria-label="To (UTC)" value={local(view.window.end)} onChange={(e) => e.target.value && range(view.window?.start ?? "", `${e.target.value}:00Z`)} />
          <button type="button" className="link" onClick={() => setView({ ...view, window: null })}>Back to now</button></>}
        {!view.window && <button type="button" className="link" onClick={() => {
          const end = new Date();
          range(new Date(end.getTime() - hours * 3_600_000).toISOString(), end.toISOString());
        }}>Hold this time</button>}
        {!isEditing && <input type="search" className="query" aria-label="Filter for all log widgets" placeholder="Filter all log widgets, such as host:dc01" spellCheck={false} value={typed} onChange={(e) => {
          setTyped(e.target.value);
          if (!e.target.value) setView({ ...view, query: "" });
        }} />}
        {!isEditing && <button type="submit">Filter</button>}
        <button type="button" onClick={() => void client.invalidateQueries({ queryKey: ["board-data"] })}>Load again</button>
        <button type="button" aria-pressed={view.paused} onClick={() => setView({ ...view, paused: !view.paused })}>{view.paused ? "Go on loading" : "Pause"}</button>
        {view.query && <Status kind="new">Filtered by you: {view.query}</Status>}
      </form>
      {isEditing && board.rights.includes("edit") ? <Editor key={`${board.id}${board.version}`} board={board} view={{ ...shown, query: board.data.query }} onDone={() => change(false)} onRange={range} /> : (
        <>{board.data.widgets.length === 0 && <p className="empty">This board is empty.</p>}<div className="board-grid">{board.data.widgets.map((w) => <Box key={w.id} widget={w} view={shown} onRange={range} />)}</div></>
      )}
      {dialog === "history" && <History board={board} onClose={() => setDialog("")} />}
      {dialog === "sharing" && <Sharing board={board} onClose={() => setDialog("")} />}
    </>
  );
}
