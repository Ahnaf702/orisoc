import { useQuery } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { api } from "../../api";
import { useChange } from "../../components/forms";
import { Rows } from "../../components/soc";
import { Dialog, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import type { BoardContent, BoardList as Found } from "../../console";
import { counted, formatMoment } from "../../format";
import { useCan, useSession } from "../../session";

function NewBoard({ templates, onClose }: { templates: Found["templates"]; onClose: () => void }) {
  const go = useNavigate();
  const [from, setFrom] = useState("");
  const [title, setTitle] = useState("");
  const make = useChange(() => {
    const t = templates.find((v) => v.id === from);
    const board: BoardContent = { title: title || t?.title || "", about: t?.about ?? "", hours: t?.hours ?? 24, query: t?.query ?? "", widgets: t?.widgets ?? [] };
    return api.post<{ id: string }>("/console-boards", board);
  }, ["console-boards"], (made) => void go(`/boards/${made.id}?change=1`));
  return (
    <Dialog title="New board" onClose={onClose}>
      <form onSubmit={(e) => {
        e.preventDefault();
        make.mutate(undefined);
      }}>
        <Field label="Begin with" hint={templates.find((t) => t.id === from)?.about}>{(id) => <select id={id} value={from} onChange={(e) => setFrom(e.target.value)}><option value="">An empty board</option>{templates.map((t) => <option key={t.id} value={t.id}>{t.title}, {counted(t.widgets.length, "widget")}</option>)}</select>}</Field>
        <Field label="Name">{(id) => <input id={id} required={!from} minLength={2} maxLength={120} value={title} placeholder={templates.find((t) => t.id === from)?.title} onChange={(e) => setTitle(e.target.value)} />}</Field>
        <ErrorNote error={make.error} />
        <div className="actions"><button type="submit" className="primary" disabled={make.isPending}>Make the board</button></div>
      </form>
    </Dialog>
  );
}

export default function BoardList() {
  const go = useNavigate();
  const { user } = useSession();
  const canWrite = useCan("views:write"), canSearch = useCan("logs:read");
  const found = useQuery({ queryKey: ["console-boards"], queryFn: () => api.get<Found>("/console-boards") });
  const [making, setMaking] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const own = useChange((body: { favorites: string[]; landing: string | null }) => api.put("/console-boards/personal", body), ["console-boards", "landing"]);
  const takeIn = useChange(async (chosen: File) => {
    let read: unknown;
    try {
      read = JSON.parse(await chosen.text());
    } catch {
      throw new Error("This file is not JSON, so it is no board.");
    }
    return api.post<{ id: string }>("/console-boards/import", read);
  }, ["console-boards"], (made) => void go(`/boards/${made.id}`));
  const d = found.data;
  const favorites = d?.boards.filter((b) => b.is_favorite).map((b) => b.id) ?? [];
  return (
    <>
      <header className="page-head"><h1>Boards</h1>
        <div className="actions">
          {canSearch && <Link className="button" to="/search-boards">Search boards of 0.6</Link>}
          {canWrite && <><button type="button" onClick={() => file.current?.click()}>Take in a file</button>
            <input ref={file} type="file" accept="application/json,.json" className="hidden-text" tabIndex={-1} aria-label="File with a board" onChange={(e) => {
              const chosen = e.target.files?.[0];
              if (chosen) takeIn.mutate(chosen);
              e.target.value = "";
            }} />
            <button type="button" className="primary" onClick={() => setMaking(true)}>New board</button></>}
        </div>
      </header>
      <ErrorNote error={found.error ?? own.error ?? takeIn.error} />
      {found.isPending && <Loading />}
      {d && <Panel className="flush"><Rows head={["Board", "Made by", "Shared", "Changed (UTC)", "Begin with it", "Favorite"]} empty="No board yet. Begin with a template: it becomes your own, and only you see it until you share it." rows={d.boards.map((b) => ({ key: b.id, cells: [
        <><Link to={`/boards/${b.id}`}>{b.title}</Link><span className="sub">{b.about || counted(b.widgets, "widget")}</span></>, b.owner === user.email ? "you" : b.owner,
        b.waits ? <Status kind="warn">Waits for approval</Status> : b.is_approved ? <Status kind="good">Everybody</Status> : b.is_shared ? "Some people" : "Only you", formatMoment(b.updated_at),
        <input key="l" type="checkbox" aria-label={`Begin with ${b.title}`} checked={d.landing === b.id} onChange={(e) => own.mutate({ favorites, landing: e.target.checked ? b.id : null })} />,
        <button key="f" type="button" className="link" aria-pressed={b.is_favorite} onClick={() => own.mutate({ favorites: b.is_favorite ? favorites.filter((f) => f !== b.id) : [...favorites, b.id], landing: d.landing })}><span aria-hidden="true">{b.is_favorite ? "★ " : "☆ "}</span>{b.is_favorite ? "yes" : "no"}<span className="hidden-text">, favorite: {b.title}</span></button>,
      ] }))} /></Panel>}
      {making && d && <NewBoard templates={d.templates} onClose={() => setMaking(false)} />}
    </>
  );
}
