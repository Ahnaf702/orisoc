import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { WhatIsKnown } from "./Known";

import { api } from "../../api";
import { IntelResults } from "../../components/IntelResults";
import { LogLink } from "../../components/security";
import { Dialog, Empty, ErrorNote, Field, Loading, Panel, Status } from "../../components/ui";
import { counted, formatDateTime, formatNumber } from "../../format";
import { ago, fieldQuery, type Indicator, type IntelResult, type IntelStatus } from "../../security";
import { useCan } from "../../session";

interface ImportResult {
  added: number;
  rejected: string[];
}
import { Sharing } from "../governance/Sharing";

function Lookup() {
  const [value, setValue] = useState("");
  const lookup = useMutation({
    mutationFn: (refresh: boolean) =>
      api.post<{ results: IntelResult[]; errors: string[] }>("/intel/lookup", { value, refresh }),
  });
  return (
    <Panel title="Look up">
      <form className="search" onSubmit={(event: FormEvent) => {
        event.preventDefault();
        lookup.mutate(false);
      }}>
        <input type="search" required minLength={3} maxLength={2000} aria-label="Address, domain, URL or file hash"
          placeholder="Address, domain, URL or file hash" value={value} onChange={(e) => setValue(e.target.value)} />
        <button type="submit" className="primary" disabled={lookup.isPending}>{lookup.isPending ? "Looking up" : "Look up"}</button>
      </form>
      <ErrorNote error={lookup.error} />
      {lookup.data && <IntelResults {...lookup.data} />}
      {lookup.data?.results.some((r) => r.cached) && (
        <button type="button" className="link" onClick={() => lookup.mutate(true)}>Ask the services again</button>
      )}
    </Panel>
  );
}

function Services() {
  const canEdit = useCan("intel:write");
  const client = useQueryClient();
  const status = useQuery({ queryKey: ["intel-status"], queryFn: () => api.get<IntelStatus>("/intel/status") });
  const sync = useMutation({
    mutationFn: () => api.post<{ indicators: number }>("/intel/opencti/sync"),
    onSettled: () => {
      void client.invalidateQueries({ queryKey: ["intel-status"] });
      void client.invalidateQueries({ queryKey: ["indicators"] });
    },
  });
  if (!status.data) return status.isError ? <ErrorNote error={status.error} /> : <Loading />;
  const { opencti, virustotal, auto_enrich } = status.data;
  return (
    <Panel title="Services">
      <div className="dataset">
        <div>
          <h3>OpenCTI</h3>
          <p>
            {!opencti.is_configured ? "Set OPENCTI_URL and OPENCTI_TOKEN to use it."
              : opencti.last_result?.ok === false ? `The last sync failed: ${opencti.last_result.error ?? "unknown"}`
                : `Last sync: ${ago(opencti.last_sync).toLowerCase()}`}
          </p>
        </div>
        <div className="actions">
          {opencti.is_configured
            ? <Status kind={opencti.last_result?.ok === false ? "bad" : "good"}>On</Status>
            : <Status kind="idle">Not set up</Status>}
          {opencti.is_configured && canEdit && (
            <button type="button" disabled={sync.isPending} onClick={() => sync.mutate()}>{sync.isPending ? "Syncing" : "Sync now"}</button>
          )}
        </div>
      </div>
      <div className="dataset">
        <div>
          <h3>VirusTotal</h3>
          <p>
            {virustotal.is_configured
              ? `At most ${virustotal.requests_per_minute} lookups a minute and ${virustotal.requests_per_day} a day`
              : "Set VIRUSTOTAL_API_KEY to use it. The free key is not for business use."}
          </p>
        </div>
        <Status kind={virustotal.is_configured ? "good" : "idle"}>{virustotal.is_configured ? "On" : "Not set up"}</Status>
      </div>
      <p className="hint">
        {auto_enrich ? "High and critical alerts are looked up when they are raised." : "Alerts are looked up when an analyst asks."}
      </p>
      <ErrorNote error={sync.error} />
      {sync.data && <p role="status">{formatNumber(sync.data.indicators)} indicators received.</p>}
    </Panel>
  );
}

function AddDialog({ onClose }: { onClose: () => void }) {
  const client = useQueryClient();
  const [draft, setDraft] = useState({ value: "", source: "Local list", score: 75, description: "" });
  const [file, setFile] = useState<File | null>(null);
  const add = useMutation({
    mutationFn: () => {
      if (!file) return api.post<ImportResult>("/intel/indicators", [draft]);
      const form = new FormData();
      form.set("file", file);
      form.set("source", draft.source);
      return api.post<ImportResult>("/intel/indicators/import", form);
    },
    onSuccess: () => void client.invalidateQueries({ queryKey: ["indicators"] }),
  });
  return (
    <Dialog title="Add indicators" onClose={onClose}>
      <form onSubmit={(event: FormEvent) => {
        event.preventDefault();
        add.mutate();
      }}>
        <Field label="Address, domain, URL or file hash">{(id) => <input id={id} required={!file} disabled={file !== null} maxLength={2000} value={draft.value} onChange={(e) => setDraft({ ...draft, value: e.target.value })} />}</Field>
        <Field label="Or a CSV file" hint="Columns: value, and if you have them score, description and valid_until">
          {(id) => <input id={id} type="file" accept=".csv,.txt,text/csv" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />}
        </Field>
        <div className="form-row">
          <Field label="List name">{(id) => <input id={id} required maxLength={80} value={draft.source} onChange={(e) => setDraft({ ...draft, source: e.target.value })} />}</Field>
          <Field label="Score, 0 to 100">{(id) => <input id={id} type="number" min={0} max={100} value={draft.score} onChange={(e) => setDraft({ ...draft, score: Number(e.target.value) })} />}</Field>
        </div>
        <Field label="Description">{(id) => <input id={id} maxLength={500} value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} />}</Field>
        <ErrorNote error={add.error} />
        {add.data && (
          <div role="status">
            <p>{formatNumber(add.data.added)} added. New events are checked against them within a minute.</p>
            {add.data.rejected.slice(0, 10).map((r) => <p key={r} className="hint">Not added: {r}</p>)}
            {add.data.rejected.length > 10 && <p className="hint">And {add.data.rejected.length - 10} more</p>}
          </div>
        )}
        <button type="submit" className="primary" disabled={add.isPending}>{add.isPending ? "Adding" : "Add"}</button>
      </form>
    </Dialog>
  );
}

function Indicators() {
  const canEdit = useCan("intel:write");
  const client = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [search, setSearch] = useState("");
  const [source, setSource] = useState("");
  const [page, setPage] = useState(1);
  const params = new URLSearchParams({ page: String(page), page_size: "50", search, source });
  const list = useQuery({
    queryKey: ["indicators", params.toString()],
    queryFn: () => api.get<{ indicators: Indicator[]; total: number; by_source: Record<string, number> }>(`/intel/indicators?${params.toString()}`),
    placeholderData: keepPreviousData,
  });
  const remove = useMutation({
    mutationFn: (i: Indicator) => api.delete(`/intel/indicators?${new URLSearchParams({ value: i.value, source: i.source }).toString()}`),
    onSuccess: () => void client.invalidateQueries({ queryKey: ["indicators"] }),
  });
  const lastPage = Math.max(1, Math.ceil((list.data?.total ?? 0) / 50));
  return (
    <Panel title="Indicators" className="flush" actions={
      <>
        <input type="search" aria-label="Search indicators" placeholder="Search" value={search}
          onChange={(e) => { setSearch(e.target.value); setPage(1); }} />
        <select aria-label="List" value={source} onChange={(e) => { setSource(e.target.value); setPage(1); }}>
          <option value="">All lists</option>
          {Object.entries(list.data?.by_source ?? {}).map(([name, count]) => <option key={name} value={name}>{name}, {formatNumber(count)}</option>)}
        </select>
        {canEdit && <button type="button" onClick={() => setAdding(true)}>Add</button>}
      </>
    }>
      <ErrorNote error={list.error ?? remove.error} />
      {list.data?.indicators.length === 0 && <Empty>No indicators match. Events are compared with this list when they arrive.</Empty>}
      {list.data && list.data.indicators.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Value</th><th>Type</th><th className="num">Score</th><th>List</th><th>Description</th><th>Valid until</th>{canEdit && <th />}</tr></thead>
            <tbody>
              {list.data.indicators.map((i) => (
                <tr key={`${i.source}${i.value}`}>
                  <td className="raw"><LogLink query={fieldQuery("threat_indicator", i.value)}>{i.value}</LogLink></td>
                  <td>{i.type}</td><td className="num">{i.score}</td><td>{i.source}</td>
                  <td className="wrap">{i.description}</td>
                  <td>{i.valid_until ? formatDateTime(i.valid_until) : ""}</td>
                  {canEdit && <td><button type="button" className="link" aria-label={`Remove ${i.value}`} disabled={remove.isPending} onClick={() => remove.mutate(i)}>Remove</button></td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {list.data && list.data.total > 50 && (
        <div className="pager">
          <span>{counted(list.data.total, "indicator")}. Page {page} of {formatNumber(lastPage)}</span>
          <div className="actions">
            <button type="button" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
            <button type="button" disabled={page >= lastPage} onClick={() => setPage(page + 1)}>Next</button>
          </div>
        </div>
      )}
      {adding && <AddDialog onClose={() => setAdding(false)} />}
    </Panel>
  );
}

export default function Intel() {
  return (
    <>
      <header className="page-head"><h1>Threat intelligence</h1></header>
      <WhatIsKnown />
      <div className="columns"><Lookup /><Services /></div>
      <Indicators />
      <Sharing />
    </>
  );
}
