import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { api, download } from "../api";
import { FilterBar, RangePicker } from "../components/FilterBar";
import { Dialog, Empty, ErrorNote, Loading, Status } from "../components/ui";
import { counted, formatDateTime, formatNumber, formatValue, presetRange } from "../format";
import type { EventPage, EventRow, Filters, Meta, Preset, TimeRange } from "../types";

const COLUMNS: { key: string; label: string; sort?: string; num?: boolean }[] = [
  { key: "timestamp", label: "Time (UTC)", sort: "timestamp" },
  { key: "event_name", label: "Event", sort: "event_name" },
  { key: "source", label: "Service", sort: "source" },
  { key: "status", label: "Status", sort: "status" },
  { key: "endpoint", label: "Endpoint" },
  { key: "duration_ms", label: "Duration", sort: "duration_ms", num: true },
  { key: "revenue", label: "Revenue", sort: "revenue", num: true },
  { key: "user_id", label: "User", sort: "user_id" },
  { key: "country", label: "Country", sort: "country" },
];

function cell(row: EventRow, key: string) {
  const value = row[key];
  if (key === "timestamp") return formatDateTime(row.timestamp);
  if (key === "status") return <Status kind={value === "error" ? "bad" : "good"}>{String(value)}</Status>;
  if (key === "duration_ms") return value === null ? "" : formatValue(Number(value), "ms");
  if (key === "revenue") return Number(value) === 0 ? "" : formatValue(Number(value), "usd");
  return String(value ?? "");
}

function EventDetail({ row, onClose }: { row: EventRow; onClose: () => void }) {
  const event = useQuery({
    queryKey: ["event", row.event_id],
    queryFn: () =>
      api.get<Record<string, unknown>>(
        `/events/${row.event_id}?timestamp=${encodeURIComponent(row.timestamp)}`,
      ),
  });
  return (
    <Dialog side title={String(row.event_name)} onClose={onClose}>
      <ErrorNote error={event.error} retry={() => void event.refetch()} />
      {event.isPending && <Loading />}
      {event.data && (
        <>
          <dl className="details">
            {Object.entries(event.data)
              .filter(([key, value]) => key !== "properties" && value !== "" && value !== null)
              .map(([key, value]) => (
                <div key={key}>
                  <dt>{key}</dt>
                  <dd>{String(value)}</dd>
                </div>
              ))}
          </dl>
          <h3>Properties</h3>
          <pre>{JSON.stringify(event.data.properties, null, 2)}</pre>
        </>
      )}
    </Dialog>
  );
}

export default function Explorer() {
  const [preset, setPreset] = useState<Preset>("last_24h");
  const [range, setRange] = useState<TimeRange>(() => presetRange("last_24h"));
  const [filters, setFilters] = useState<Filters>({});
  const [draft, setDraft] = useState({ search: "", user_id: "" });
  const [text, setText] = useState(draft);
  const [sort, setSort] = useState({ sort: "timestamp", descending: true });
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<EventRow | null>(null);

  const body = { range, filters, ...text, ...sort, page, page_size: 50 };
  const meta = useQuery({ queryKey: ["meta"], queryFn: () => api.get<Meta>("/meta") });
  const events = useQuery({
    queryKey: ["events", body],
    queryFn: () => api.post<EventPage>("/events/search", body),
    placeholderData: keepPreviousData,
  });
  const exporting = useMutation({ mutationFn: () => download("/events/export", "events.csv", body) });

  // Every change of the question goes back to the first page.
  const restart = <T,>(set: (value: T) => void) => (value: T) => {
    set(value);
    setPage(1);
  };
  const search = (event: FormEvent) => {
    event.preventDefault();
    restart(setText)(draft);
  };
  const data = events.data;
  return (
    <>
      <header className="page-head">
        <h1>Events</h1>
        <button type="button" disabled={exporting.isPending || !data?.total} onClick={() => exporting.mutate()}>
          {exporting.isPending ? "Exporting" : "Export CSV"}
        </button>
      </header>
      <RangePicker preset={preset} range={range}
        onPreset={(value) => {
          setPreset(value);
          restart(setRange)(presetRange(value));
        }}
        onRange={(value) => {
          setPreset("custom");
          restart(setRange)(value);
        }} />
      <FilterBar meta={meta.data} filters={filters} onChange={restart(setFilters)} />
      <form className="search" onSubmit={search}>
        <input type="search" placeholder="Search messages, endpoints and properties" aria-label="Search text"
          maxLength={200} value={draft.search}
          onChange={(e) => setDraft({ ...draft, search: e.target.value })} />
        <input placeholder="User ID" aria-label="User ID" maxLength={200} value={draft.user_id}
          onChange={(e) => setDraft({ ...draft, user_id: e.target.value })} />
        <button type="submit" className="primary">Search</button>
      </form>
      <ErrorNote error={events.error ?? exporting.error} retry={() => void events.refetch()} />

      <section className="panel flush" aria-busy={events.isPlaceholderData}>
        {events.isPending && <Loading height={300} />}
        {data && data.rows.length === 0 && (
          <Empty>No events match. Try a longer period or fewer filters.</Empty>
        )}
        {data && data.rows.length > 0 && (
          <div className="table-wrap">
            <table className="rows">
              <thead>
                <tr>
                  {COLUMNS.map((c) => (
                    <th key={c.key} className={c.num ? "num" : undefined}
                      aria-sort={sort.sort === c.key ? (sort.descending ? "descending" : "ascending") : undefined}>
                      {c.sort ? (
                        <button type="button" onClick={() =>
                          restart(setSort)({
                            sort: c.key,
                            descending: sort.sort === c.key ? !sort.descending : true,
                          })}>
                          {c.label}
                          <span aria-hidden="true">
                            {sort.sort === c.key ? (sort.descending ? " ↓" : " ↑") : ""}
                          </span>
                        </button>
                      ) : c.label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {data.rows.map((row) => (
                  <tr key={row.event_id} onClick={() => setOpen(row)}>
                    {COLUMNS.map((c, i) => (
                      <td key={c.key} className={c.num ? "num" : undefined}>
                        {i === 0 ? (
                          <button type="button" className="link" onClick={() => setOpen(row)}>
                            {cell(row, c.key)}
                          </button>
                        ) : cell(row, c.key)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {data && data.total > 0 && (
        <div className="pager">
          <span>{counted(data.total, "event")}. Page {data.page} of {formatNumber(data.last_page)}</span>
          <div className="actions">
            <button type="button" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
            <button type="button" disabled={page >= data.last_page} onClick={() => setPage(page + 1)}>Next</button>
          </div>
        </div>
      )}
      {open && <EventDetail row={open} onClose={() => setOpen(null)} />}
    </>
  );
}
