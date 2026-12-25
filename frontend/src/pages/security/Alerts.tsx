import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";

import { api } from "../../api";
import { AlertTable, OpenAlerts } from "../../components/security";
import { Empty, ErrorNote, Loading, MultiSelect, Tabs } from "../../components/ui";
import { counted } from "../../format";
import { SEVERITIES, type AlertPage } from "../../security";
import { useSession } from "../../session";

const VIEWS = {
  open: { label: "Open", statuses: ["new", "investigating"] },
  closed: { label: "Closed", statuses: ["resolved", "false_positive"] },
  all: { label: "All", statuses: [] },
};
type View = keyof typeof VIEWS;

export default function Alerts() {
  const { user } = useSession();
  // The address holds the filters, so a list can be bookmarked and shared.
  const [params, setParams] = useSearchParams();
  const view = (params.get("view") ?? "open") in VIEWS ? ((params.get("view") ?? "open") as View) : "open";
  const severity = params.getAll("severity");
  const assignee = params.get("assignee") ?? "";
  const search = params.get("search") ?? "";
  const page = Math.max(1, Number(params.get("page")) || 1);
  const sort = params.get("sort") ?? "recent";
  const [draft, setDraft] = useState(search);

  const change = (name: string, values: string[]) => {
    const next = new URLSearchParams(params);
    next.delete(name);
    if (name !== "page") next.delete("page");
    for (const value of values) if (value) next.append(name, value);
    setParams(next);
  };
  const query = new URLSearchParams({ page: String(page), page_size: "50" });
  for (const status of VIEWS[view].statuses) query.append("status", status);
  for (const value of severity) query.append("severity", value);
  if (assignee) query.set("assignee", assignee);
  if (search) query.set("search", search);
  query.set("sort", sort);
  const alerts = useQuery({
    queryKey: ["alerts", query.toString()],
    queryFn: () => api.get<AlertPage>(`/alerts?${query.toString()}`),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  });
  const data = alerts.data;
  const lastPage = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;
  return (
    <>
      <header className="page-head">
        <h1>Alerts</h1>
        <Tabs label="Status" value={view}
          options={Object.entries(VIEWS).map(([value, v]) => ({ value: value as View, label: v.label }))}
          onChange={(value) => change("view", [value])} />
      </header>
      {data && (
        <section className="panel">
          <OpenAlerts counts={data.open_by_severity} linked />
        </section>
      )}
      <form className="search" onSubmit={(event: FormEvent) => {
        event.preventDefault();
        change("search", [draft.trim()]);
      }}>
        <input type="search" aria-label="Search alerts" placeholder="Rule, address, user or host" maxLength={200}
          value={draft} onChange={(e) => setDraft(e.target.value)} />
        <MultiSelect label="Severity" options={[...SEVERITIES]} value={severity}
          onChange={(value) => change("severity", value)} />
        <select aria-label="Assigned to" value={assignee} onChange={(e) => change("assignee", [e.target.value])}>
          <option value="">Anyone</option>
          <option value={user.email}>Me</option>
          <option value="nobody">Nobody</option>
        </select>
        <select aria-label="Order" value={sort} onChange={(e) => change("sort", [e.target.value])}>
          <option value="recent">Last event first</option>
          <option value="risk">Highest risk first</option>
          <option value="newest">Newest alert first</option>
        </select>
        <button type="submit" className="primary">Search</button>
      </form>
      <ErrorNote error={alerts.error} retry={() => void alerts.refetch()} />
      <section className="panel flush" aria-busy={alerts.isPlaceholderData}>
        {alerts.isPending && <Loading height={240} />}
        {data && data.alerts.length === 0 && (
          <Empty>{view === "open" ? "No open alerts match." : "No alerts match."}</Empty>
        )}
        {data && data.alerts.length > 0 && <AlertTable alerts={data.alerts} />}
      </section>
      {data && data.total > 0 && (
        <div className="pager">
          <span>{counted(data.total, "alert")}. Page {page} of {lastPage}</span>
          <div className="actions">
            <button type="button" disabled={page <= 1} onClick={() => change("page", [String(page - 1)])}>Previous</button>
            <button type="button" disabled={page >= lastPage} onClick={() => change("page", [String(page + 1)])}>Next</button>
          </div>
        </div>
      )}
    </>
  );
}
