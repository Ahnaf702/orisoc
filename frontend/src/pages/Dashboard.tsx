import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";

import { api, download, queryString } from "../api";
import { ActivityStrip } from "../components/ActivityStrip";
import { BarList, Sparkline, TrendChart } from "../components/charts";
import { FilterBar, RangePicker } from "../components/FilterBar";
import { Dialog, Empty, ErrorNote, Field, Loading, Panel } from "../components/ui";
import { formatNumber, formatValue, presetRange } from "../format";
import { useCan } from "../session";
import type {
  Breakdown, Dimension, Filters, Kpi, Meta, Overview, SavedView, TimeRange, TimeSeries, ViewConfig,
} from "../types";

const DEFAULT: ViewConfig = {
  preset: "last_30d",
  custom_range: null,
  filters: {},
  trend_metric: "revenue",
  trend_group_by: null,
  breakdowns: [
    { metric: "revenue", dimension: "product" },
    { metric: "error_rate", dimension: "source" },
  ],
};

function MetricSelect(props: { meta: Meta; value: string; onChange: (v: string) => void }) {
  return (
    <select aria-label="Metric" value={props.value} onChange={(e) => props.onChange(e.target.value)}>
      {props.meta.metrics.map((m) => (
        <option key={m.name} value={m.name}>{m.label}</option>
      ))}
    </select>
  );
}

function KpiCell({ kpi }: { kpi: Kpi }) {
  const change = kpi.change_percent;
  const good = change === null || kpi.good_when_up === null || change === 0
    ? null
    : change > 0 === kpi.good_when_up;
  return (
    <div className="kpi">
      <p className="kpi-label">{kpi.label}</p>
      <p className="kpi-value">{formatValue(kpi.value, kpi.unit, true)}</p>
      <p className={good === null ? "delta" : good ? "delta delta-good" : "delta delta-bad"}
        title={`Previous period: ${formatValue(kpi.previous, kpi.unit)}`}>
        {change === null
          ? "No earlier data"
          : `${change > 0 ? "▲" : change < 0 ? "▼" : ""} ${Math.abs(change)}% vs previous`}
      </p>
      <Sparkline values={kpi.trend} />
    </div>
  );
}

function Trend(props: {
  meta: Meta;
  range: TimeRange;
  config: ViewConfig;
  onChange: (change: Partial<ViewConfig>) => void;
}) {
  const { config } = props;
  const canExport = useCan("exports:read");
  const url = `/dashboard/timeseries?${queryString(props.range, config.filters, {
    metric: config.trend_metric,
    group_by: config.trend_group_by,
  })}`;
  const query = useQuery({
    queryKey: [url],
    queryFn: () => api.get<TimeSeries>(url),
    placeholderData: keepPreviousData,
  });
  const exporting = useMutation({
    mutationFn: () => download(`${url}&format=csv`, `${config.trend_metric}.csv`),
  });
  return (
    <Panel
      title="Trend"
      actions={
        <>
          <MetricSelect meta={props.meta} value={config.trend_metric}
            onChange={(trend_metric) => props.onChange({ trend_metric })} />
          <select aria-label="Split by" value={config.trend_group_by ?? ""}
            onChange={(e) => props.onChange({ trend_group_by: (e.target.value || null) as Dimension | null })}>
            <option value="">All together</option>
            {props.meta.dimensions.map((d) => (
              <option key={d.name} value={d.name}>By {d.label.toLowerCase()}</option>
            ))}
          </select>
          {canExport && (
            <button type="button" disabled={exporting.isPending} onClick={() => exporting.mutate()}>
              Export CSV
            </button>
          )}
        </>
      }
    >
      <ErrorNote error={query.error ?? exporting.error} retry={() => void query.refetch()} />
      {query.isPending && <Loading height={280} />}
      {query.data &&
        (query.data.series.length === 0 ? (
          <Empty>Nothing to split this way in the selected period.</Empty>
        ) : (
          <>
            <TrendChart scope={`trend-${config.trend_group_by ?? ""}`} label={query.data.label}
              unit={query.data.unit} interval={query.data.interval} buckets={query.data.buckets}
              series={query.data.series} />
            {query.data.last_bucket_partial && query.data.interval !== "minute" && (
              <p className="hint">The last {query.data.interval.replace("_", " ")} is still in progress.</p>
            )}
          </>
        ))}
    </Panel>
  );
}

function BreakdownPanel(props: {
  meta: Meta;
  range: TimeRange;
  filters: Filters;
  value: { metric: string; dimension: Dimension };
  onChange: (value: { metric: string; dimension: Dimension }) => void;
  onFilter: (dimension: Dimension, value: string) => void;
}) {
  const { metric, dimension } = props.value;
  const canExport = useCan("exports:read");
  const url = `/dashboard/breakdown?${queryString(props.range, props.filters, { metric, dimension })}`;
  const query = useQuery({
    queryKey: [url],
    queryFn: () => api.get<Breakdown>(url),
    placeholderData: keepPreviousData,
  });
  const exporting = useMutation({
    mutationFn: () => download(`${url}&format=csv&limit=100`, `${metric}-by-${dimension}.csv`),
  });
  return (
    <Panel
      title="Breakdown"
      actions={
        <>
          <MetricSelect meta={props.meta} value={metric}
            onChange={(m) => props.onChange({ metric: m, dimension })} />
          <select aria-label="Break down by" value={dimension}
            onChange={(e) => props.onChange({ metric, dimension: e.target.value as Dimension })}>
            {props.meta.dimensions.map((d) => (
              <option key={d.name} value={d.name}>By {d.label.toLowerCase()}</option>
            ))}
          </select>
          {canExport && (
            <button type="button" disabled={exporting.isPending} onClick={() => exporting.mutate()}>
              Export CSV
            </button>
          )}
        </>
      }
    >
      <ErrorNote error={query.error ?? exporting.error} retry={() => void query.refetch()} />
      {query.isPending && <Loading height={200} />}
      {query.data &&
        (query.data.rows.length === 0 ? (
          <Empty>No values in the selected period.</Empty>
        ) : (
          <BarList heading={query.data.dimension_label} valueHeading={query.data.label}
            unit={query.data.unit}
            rows={query.data.rows.map((r) => ({
              name: r.value,
              value: r.metric_value,
              extra: `${formatNumber(r.events)} events`,
            }))}
            onSelect={(name) => {
              if (name !== "(not set)") props.onFilter(query.data.dimension, name);
            }}
          />
        ))}
    </Panel>
  );
}

function SavedViews(props: {
  config: ViewConfig;
  current: SavedView | null;
  onOpen: (view: SavedView | null) => void;
}) {
  const client = useQueryClient();
  const views = useQuery({ queryKey: ["views"], queryFn: () => api.get<SavedView[]>("/views") });
  const [saving, setSaving] = useState(false);
  const [name, setName] = useState("");
  const [shared, setShared] = useState(false);
  const { current } = props;
  const refresh = () => client.invalidateQueries({ queryKey: ["views"] });

  const save = useMutation({
    mutationFn: (replace: boolean) => {
      const body = { name, shared, config: props.config };
      return replace && current
        ? api.put<SavedView>(`/views/${current.id}`, body)
        : api.post<SavedView>("/views", body);
    },
    onSuccess: async (view) => {
      await refresh();
      props.onOpen(view);
      setSaving(false);
    },
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/views/${id}`),
    onSuccess: async () => {
      await refresh();
      props.onOpen(null);
      setSaving(false);
    },
  });
  return (
    <div className="actions">
      <select aria-label="Saved view" value={current?.id ?? ""}
        onChange={(e) => props.onOpen(views.data?.find((v) => v.id === e.target.value) ?? null)}>
        <option value="">Default view</option>
        {views.data?.map((v) => (
          <option key={v.id} value={v.id}>{v.name}{v.can_edit ? "" : ` (${v.owner_name})`}</option>
        ))}
      </select>
      <button type="button" className="primary"
        onClick={() => {
          setName(current?.name ?? "");
          setShared(current?.shared ?? false);
          save.reset();
          setSaving(true);
        }}>
        Save view
      </button>
      {saving && (
        <Dialog title="Save view" onClose={() => setSaving(false)}>
          <form onSubmit={(e) => {
            e.preventDefault();
            save.mutate(false);
          }}>
            <Field label="Name" hint="Saves the time range, filters and chart choices.">
              {(id) => (
                <input id={id} required maxLength={80} value={name}
                  onChange={(e) => setName(e.target.value)} />
              )}
            </Field>
            <label className="check">
              <input type="checkbox" checked={shared} onChange={(e) => setShared(e.target.checked)} />
              Let everyone who can sign in open this view
            </label>
            <ErrorNote error={save.error ?? remove.error} />
            <div className="actions">
              <button type="submit" className="primary" disabled={save.isPending}>Save as new</button>
              {current?.can_edit && (
                <>
                  <button type="button" disabled={save.isPending || !name.trim()}
                    onClick={() => save.mutate(true)}>
                    Update “{current.name}”
                  </button>
                  <button type="button" className="danger" disabled={remove.isPending}
                    onClick={() => remove.mutate(current.id)}>
                    Delete
                  </button>
                </>
              )}
            </div>
          </form>
        </Dialog>
      )}
    </div>
  );
}

export default function Dashboard() {
  const [config, setConfig] = useState<ViewConfig>(DEFAULT);
  const [view, setView] = useState<SavedView | null>(null);
  const [refreshed, setRefreshed] = useState(0);
  const client = useQueryClient();
  const change = (part: Partial<ViewConfig>) => setConfig((c) => ({ ...c, ...part }));

  const range = useMemo(() => {
    void refreshed; // a new "now" after each refresh
    return config.preset === "custom" && config.custom_range
      ? config.custom_range
      : presetRange(config.preset === "custom" ? "last_30d" : config.preset);
  }, [config.preset, config.custom_range, refreshed]);

  const meta = useQuery({ queryKey: ["meta"], queryFn: () => api.get<Meta>("/meta") });
  const url = `/dashboard/overview?${queryString(range, config.filters)}`;
  const overview = useQuery({
    queryKey: [url],
    queryFn: () => api.get<Overview>(url),
    placeholderData: keepPreviousData,
  });
  const selectRange = (custom_range: TimeRange) => change({ preset: "custom", custom_range });

  return (
    <>
      <header className="page-head">
        <h1>{view?.name ?? "Dashboard"}</h1>
        <div className="actions">
          <button type="button" onClick={() => {
            setRefreshed((n) => n + 1);
            void client.invalidateQueries();
          }}>
            Refresh
          </button>
          <SavedViews config={config} current={view} onOpen={(next) => {
            setView(next);
            setConfig(next ? { ...DEFAULT, ...next.config } : DEFAULT);
          }} />
        </div>
      </header>
      <ActivityStrip range={range} onSelect={selectRange} />
      <RangePicker preset={config.preset} range={range} onRange={selectRange}
        onPreset={(preset) => change({ preset, custom_range: null })} />
      <FilterBar meta={meta.data} filters={config.filters} onChange={(filters) => change({ filters })} />

      <ErrorNote error={meta.error ?? overview.error} retry={() => void overview.refetch()} />
      <section className="panel kpis" aria-label="Key figures" aria-busy={overview.isPlaceholderData}>
        {overview.data
          ? overview.data.kpis.map((kpi) => <KpiCell key={kpi.metric} kpi={kpi} />)
          : <Loading height={130} />}
      </section>
      {meta.data && (
        <>
          <Trend meta={meta.data} range={range} config={config} onChange={change} />
          <div className="columns">
            {config.breakdowns.map((value, i) => (
              <BreakdownPanel key={i} meta={meta.data} range={range} filters={config.filters}
                value={value}
                onChange={(next) =>
                  change({ breakdowns: config.breakdowns.map((b, j) => (i === j ? next : b)) })}
                onFilter={(dimension, name) =>
                  change({ filters: { ...config.filters, [dimension]: [name] } })} />
            ))}
          </div>
        </>
      )}
      {overview.data && (
        <p className="hint">
          Key figures read {formatNumber(overview.data.query.rows_read)} rows from{" "}
          {overview.data.query.source} in {overview.data.query.elapsed_ms} ms. All times are UTC.
        </p>
      )}
    </>
  );
}
