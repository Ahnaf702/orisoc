import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { useChange } from "../../components/forms";
import { Rows } from "../../components/soc";
import { Dialog, ErrorNote, Loading, Panel, Status } from "../../components/ui";
import type { LibraryItem } from "../../governance";
import { useCan } from "../../session";
import { DryRunPanel } from "./Editor";
import { Flow } from "./Flow";

/** Playbooks that come with OriSOC. Each one is taken as a draft, and a second person puts it into use. */
export function Library() {
  const canWrite = useCan("response:request");
  const found = useQuery({ queryKey: ["playbooks", "library"], queryFn: () => api.get<LibraryItem[]>("/playbooks/library") });
  const take = useChange((id: string) => api.post(`/playbooks/library/${id}`), ["playbooks"]);
  const [open, setOpen] = useState<LibraryItem | null>(null), [done, setDone] = useState<string[]>([]);
  return (
    <Panel title="Library" className="flush"><p className="hint inset">Twelve playbooks for common attacks. All actions are simulated until your administrator allows more, and each connection is set up and tested.</p>
      <ErrorNote error={found.error ?? take.error} />{found.isPending && <Loading />}
      {found.data && <Rows head={["Playbook", "Steps", "Needs for a live run", "Here", ""]} empty="None." rows={found.data.map((p) => ({ key: p.id, cells: [
        <span key="t" className="wrap-text"><button type="button" className="link" onClick={() => {
          setDone([]);
          setOpen(p);
        }}>{p.title}</button><span className="sub">{p.playbook.description}</span></span>, Object.keys(p.playbook.steps).length, <span key="c" className="wrap-text">{p.playbook.connectors?.join(", ") || "nothing"}</span>,
        p.installed ? <Status key="s" kind={p.installed.status === "active" ? "good" : "warn"}>{p.installed.status === "active" ? "in use" : "draft"}</Status> : "no", canWrite && !p.installed ? <button key="b" type="button" aria-label={`Take it as a draft: ${p.title}`} disabled={take.isPending} onClick={() => take.mutate(p.id)}>Take it as a draft</button> : ""] }))} />}
      {open && <Dialog wide title={open.title} onClose={() => setOpen(null)}>
        <p>{open.playbook.description}</p>
        <div className="flow-side"><Flow playbook={open.playbook} done={done} /><DryRunPanel key={open.id} playbook={() => open.playbook} examples={open.examples} onPath={setDone} /></div>
        <dl className="details"><div><dt>Who decides</dt><dd>{open.playbook.approval}</dd></div><div><dt>When it cannot be undone</dt><dd>{open.playbook.manual_recovery}</dd></div><div><dt>Needs these values</dt><dd>{open.playbook.evidence?.join(", ") || "none"}</dd></div></dl>
      </Dialog>}
    </Panel>
  );
}
