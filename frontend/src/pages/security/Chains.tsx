import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { api } from "../../api";
import { AlertTable, LogLink, Techniques } from "../../components/security";
import { Score } from "../../components/soc";
import { Empty, ErrorNote, Loading, Panel, Status, Tabs } from "../../components/ui";
import { counted, formatMoment } from "../../format";
import type { Chain, ChainDetail } from "../../ops";
import { fieldQuery, logLink } from "../../security";
import { useCan } from "../../session";

const FIELD: Record<string, string> = { user: "user", host: "host", address: "src_ip" };

/** The tactics in the order of time. The length of a step says nothing, so all are alike. */
export function Stages({ chain, detailed = false }: { chain: Chain; detailed?: boolean }) {
  return (
    <ol className={detailed ? "stages stages-full" : "stages"}>
      {chain.stages.map((s) => (
        <li key={s.tactic}>
          <strong>{s.title}</strong>
          {detailed && (
            <>
              <span className="when">{formatMoment(s.first_seen)}</span>
              <span>{s.rules.join(", ")}</span>
              <Techniques ids={s.techniques} />
            </>
          )}
        </li>
      ))}
    </ol>
  );
}

export default function Chains() {
  const [status, setStatus] = useState<"open" | "closed">("open");
  const chains = useQuery({ queryKey: ["chains", status], queryFn: () => api.get<Chain[]>(`/chains?status=${status}`), refetchInterval: 30_000 });
  return (
    <>
      <header className="page-head">
        <h1>Attack chains</h1>
        <Tabs label="Show" value={status} onChange={setStatus} options={[{ value: "open", label: "Open" }, { value: "closed", label: "Closed" }]} />
      </header>
      <p className="hint">Alerts that share a user, a computer or an address within a day, and that go through at least three tactics of ATT&CK.</p>
      <ErrorNote error={chains.error} retry={() => void chains.refetch()} />
      {chains.isPending && <Loading />}
      {chains.data?.length === 0 && <Panel><Empty>{status === "open" ? "No alerts form a chain now." : "No chain was closed yet."}</Empty></Panel>}
      {chains.data?.map((c) => (
        <Panel key={c.id} title={<Link to={`/chains/${c.id}`}>{c.title}</Link>} actions={<Score value={c.score} />}>
          <Stages chain={c} />
          <p className="alert-facts">
            <span>{counted(c.alert_ids.length, "alert")}</span>
            <span>{formatMoment(c.first_seen)} to {formatMoment(c.last_seen)} UTC</span>
            <span>{Object.values(c.entities).flat().slice(0, 4).join(", ")}</span>
          </p>
        </Panel>
      ))}
    </>
  );
}

export function ChainPage() {
  const { id = "" } = useParams();
  const client = useQueryClient();
  const go = useNavigate();
  const canClose = useCan("alerts:write");
  const canCase = useCan("cases:write");
  const canAsk = useCan("assistant:use");
  const detail = useQuery({ queryKey: ["chains", "detail", id], queryFn: () => api.get<ChainDetail>(`/chains/${id}`) });
  const change = useMutation({
    mutationFn: (status: "open" | "closed") => api.patch(`/chains/${id}`, { status }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["chains"] }),
  });
  const open = useMutation({ mutationFn: () => api.post<{ case: { id: string } }>(`/chains/${id}/case`), onSuccess: (r) => go(`/cases/${r.case.id}`) });
  if (detail.isPending) return <Loading height={300} />;
  if (!detail.data) return <ErrorNote error={detail.error} />;
  const { chain, alerts } = detail.data;
  const range = { start: chain.first_seen, end: new Date(Date.parse(chain.last_seen) + 1).toISOString() };
  return (
    <>
      <header className="page-head">
        <h1>{chain.title}</h1>
        <div className="actions">
          {canAsk && <button type="button" onClick={() => go(`/assistant?chain=${id}`)}>Ask the assistant</button>}
          {canCase && !detail.data.case && <button type="button" className="primary" disabled={open.isPending} onClick={() => open.mutate()}>Open a case</button>}
          {canClose && <button type="button" disabled={change.isPending} onClick={() => change.mutate(chain.status === "open" ? "closed" : "open")}>{chain.status === "open" ? "Close" : "Open again"}</button>}
        </div>
      </header>
      <ErrorNote error={change.error ?? open.error} />
      <p className="alert-facts">
        <Score value={chain.score} />
        <Status kind={chain.status === "open" ? "new" : "good"}>{chain.status === "open" ? "Open" : "Closed"}</Status>
        <span>{formatMoment(chain.first_seen)} to {formatMoment(chain.last_seen)} UTC</span>
        {detail.data.case && <Link to={`/cases/${detail.data.case.id}`}>Case #{detail.data.case.number}</Link>}
      </p>
      <div className="with-side">
        <div className="stack">
          <Panel title="Stages">
            <p className="hint">In the order of time. Every stage comes from alerts, and nobody has verified that one attacker did it all.</p>
            <Stages chain={chain} detailed />
          </Panel>
          <Panel title="Alerts" className="flush"><AlertTable alerts={alerts} compact /></Panel>
        </div>
        <Panel title="What connects them">
          <dl className="entities">
            {Object.entries(chain.entities).filter(([, values]) => values.length > 0).map(([kind, values]) => (
              <div key={kind}>
                <dt>{{ user: "Accounts", host: "Computers", address: "Addresses" }[kind] ?? kind}</dt>
                {values.map((v) => <dd key={v}><LogLink query={fieldQuery(FIELD[kind] ?? kind, v)} range={range}>{v}</LogLink></dd>)}
              </div>
            ))}
          </dl>
          <Link to={logLink("severity>=medium", range)}>All notable events of this time</Link>
        </Panel>
      </div>
    </>
  );
}
