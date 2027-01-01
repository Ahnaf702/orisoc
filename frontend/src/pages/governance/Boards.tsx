import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api";
import { BarList } from "../../components/charts";
import { useChange } from "../../components/forms";
import { ConfirmButton } from "../../components/soc";
import { Dialog, Empty, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import { formatMoment, formatNumber } from "../../format";
import type { Board, BoardPanel, PanelData, Stored } from "../../governance";

const NEW: BoardPanel = { title: "", query: "", show: "number", field: "", hours: 24, warn_at: 0 };

/** Counts over time. The table says the same for people who cannot see the bars. */
function Over({ data }: { data: PanelData }) {
  const counts = data.counts ?? [], buckets = data.buckets ?? [];
  const largest = Math.max(...counts, 1);
  return (
    <svg className="board-bars" viewBox={`0 0 ${Math.max(1, counts.length) * 10} 60`} preserveAspectRatio="none" role="img" aria-label={`${formatNumber(data.total)} events, at most ${formatNumber(largest)} at one time`}>
      {counts.map((n, i) => <rect key={buckets[i]} x={i * 10 + 1} width={8} y={60 - (58 * n) / largest} height={(58 * n) / largest}><title>{`${formatMoment(buckets[i] ?? "")}: ${formatNumber(n)}`}</title></rect>)}
    </svg>
  );
}

export function BoardCell({ panel }: { panel: BoardPanel }) {
  const data = useQuery({ queryKey: ["board-panel", panel], refetchInterval: 60_000, queryFn: () => api.post<PanelData>("/boards/panel", panel) });
  const d = data.data;
  const change = d?.before !== undefined ? d.total - d.before : null;
  return (
    <Panel title={panel.title}>
      <ErrorNote error={data.error} />
      {data.isPending && <Loading />}
      {d && <>
        {panel.show !== "top" && <p className="board-number"><strong>{formatNumber(d.total)}</strong>{d.warn && <Status kind="warn">Worth a look</Status>}</p>}
        {panel.show === "time" && <Over data={d} />}
        {panel.show === "top" && (d.values?.length ? <BarList heading={panel.field || "user"} valueHeading="Events" unit="count" rows={d.values.map(([name, value]) => ({ name, value }))} /> : <Empty>Nothing in this time</Empty>)}
        <p className="hint">Last {panel.hours} hours{change !== null && `, ${change === 0 ? "as many as" : `${formatNumber(Math.abs(change))} ${change > 0 ? "more" : "fewer"} than`} in the time before`}. <Link to={`/logs?q=${encodeURIComponent(panel.query)}`}>Open the events</Link></p>
      </>}
    </Panel>
  );
}

function Editor({ board, onClose }: { board: Stored<Board> | null; onClose: () => void }) {
  const [name, setName] = useState(board?.name ?? "");
  const [description, setDescription] = useState(board?.data.description ?? "");
  const [panels, setPanels] = useState<BoardPanel[]>(board?.data.panels ?? [NEW]);
  const set = (index: number, change: Partial<BoardPanel>) => setPanels(panels.map((p, i) => (i === index ? { ...p, ...change } : p)));
  const body = { name, description, panels, version: board?.version ?? 0 };
  const save = useChange(() => (board ? api.put(`/boards/${board.id}`, body) : api.post("/boards", body)), ["boards"], onClose);
  const remove = useChange(() => api.delete(`/boards/${board?.id ?? ""}`), ["boards"], onClose);
  return (
    <Dialog side title={board ? `Change ${board.name}` : "New board"} onClose={onClose}>
      <form onSubmit={(e) => {
        e.preventDefault();
        save.mutate(undefined);
      }}>
        <Field label="Name">{(id) => <input id={id} required value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <Field label="About">{(id) => <input id={id} value={description} onChange={(e) => setDescription(e.target.value)} />}</Field>
        {panels.map((p, i) => (
          <fieldset key={i}>
            <legend>Panel {i + 1}</legend>
            <Field label="Title">{(id) => <input id={id} required value={p.title} onChange={(e) => set(i, { title: e.target.value })} />}</Field>
            <Field label="Search">{(id) => <input id={id} spellCheck={false} placeholder="action:logon outcome:failure" value={p.query} onChange={(e) => set(i, { query: e.target.value })} />}</Field>
            <div className="form-row">
              <Field label="Shows">{(id) => <select id={id} value={p.show} onChange={(e) => set(i, { show: e.target.value as BoardPanel["show"] })}><option value="number">One number</option><option value="time">Over time</option><option value="top">Most frequent values</option></select>}</Field>
              {p.show === "top" && <Field label="Of the field">{(id) => <input id={id} required value={p.field} onChange={(e) => set(i, { field: e.target.value })} />}</Field>}
              <Field label="Hours">{(id) => <input id={id} type="number" min={1} max={2160} value={p.hours} onChange={(e) => set(i, { hours: Number(e.target.value) })} />}</Field>
              <Field label="Mark it from" hint="0: never">{(id) => <input id={id} type="number" min={0} value={p.warn_at} onChange={(e) => set(i, { warn_at: Number(e.target.value) })} />}</Field>
            </div>
            {panels.length > 1 && <button type="button" className="link" onClick={() => setPanels(panels.filter((_, j) => j !== i))}>Remove panel</button>}
          </fieldset>
        ))}
        <ErrorNote error={save.error ?? remove.error} />
        <div className="actions">
          <button type="button" disabled={panels.length >= 24} onClick={() => setPanels([...panels, NEW])}>Add a panel</button>
          <button type="submit" className="primary" disabled={save.isPending}>Save board</button>
          {board && <ConfirmButton label="Delete" confirm="Delete board" onConfirm={() => remove.mutate(undefined)} />}
        </div>
      </form>
    </Dialog>
  );
}

export default function Boards() {
  const boards = useQuery({ queryKey: ["boards"], queryFn: () => api.get<Stored<Board>[]>("/boards") });
  const [chosen, setChosen] = useState("");
  const [edit, setEdit] = useState<Stored<Board> | "new" | null>(null);
  const board = boards.data?.find((b) => b.id === chosen) ?? boards.data?.[0];
  return (
    <>
      <header className="page-head">
        <h1>Boards</h1>
        <div className="actions">
          {(boards.data?.length ?? 0) > 1 && <select aria-label="Board" value={board?.id} onChange={(e) => setChosen(e.target.value)}>{boards.data?.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}</select>}
          {board && <button type="button" onClick={() => setEdit(board)}>Change</button>}
          <button type="button" onClick={() => setEdit("new")}>New board</button>
        </div>
      </header>
      <ErrorNote error={boards.error} />
      {boards.isPending && <Loading />}
      {boards.data?.length === 0 && <p className="empty">No board yet. A board shows the searches that your team looks at every day. Each person sees the figures with their own rights.</p>}
      {board && <><p className="hint">{board.data.description}</p><div className="columns">{board.data.panels.map((p, i) => <BoardCell key={`${board.id}${board.version}${i}`} panel={p} />)}</div></>}
      {edit && <Editor board={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
    </>
  );
}
