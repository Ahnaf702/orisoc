# Benchmark

```sh
cd backend
python -m benchmarks.run --events 5000000 --output results.json         # business events
python -m benchmarks.security --events 5000000 --output results.json    # logs and detection
```

Both use the connection from [DEVELOPMENT.md](DEVELOPMENT.md), create their own databases, and drop
them at the end. Every value is a hash of its row number, so each run stores the same distribution.
Timestamps are relative to the current hour. Timings include the API's service layer and the network
to ClickHouse, but not HTTP or the browser. The first run of each query is a warm-up and not counted.

## Security logs

5,000,600 events over 7 days, 20 runs per query, 25 December 2026. ClickHouse 26.8.75, the collector and
the sender shared one virtual machine with **2 CPUs and 8 GB of memory**. The raw output is in
[benchmark-security-results.json](benchmark-security-results.json).

| | |
|---|---|
| Collector, one process, 300,000 syslog lines over TCP until stored | 10,000 events per second, none lost |
| CPU time of the collector | 88 seconds per million events |
| Size on disk, original text included | 350 MB, or 70 bytes per event |
| Size of the original text | 1,277 MB |

| Query | p50 | p95 |
|---|---|---|
| Newest events, 24 hours | 33 ms | 41 ms |
| Failed logons, 7 days | 44 ms | 72 ms |
| One rare address, 7 days | 42 ms | 49 ms |
| A network, 24 hours | 56 ms | 74 ms |
| A word in the original text, 7 days | 38 ms | 44 ms |
| Any part of the original text, 24 hours | 113 ms | 145 ms |
| Most common users, 7 days | 71 ms | 82 ms |
| Security overview, 24 hours | 89 ms | 102 ms |
| Report, 7 days | 89 ms | 101 ms |
| 16 detection rules, one run each minute | 1.8 s | |
| 16 detection rules, first run over 24 hours | 18 s | |

**Reading them.** The events are copies of 11,500 demo lines with new times and addresses. They compress
better than real logs, so expect more bytes per event. Each search counts all matches and draws the chart,
not just the first page. UDP was not measured. Rates above 10,000 events per second were not reached on
this machine, and what a larger one does was not measured.

## Business events

5,000,000 events over 90 days, 20 runs per query, 24 December 2026. ClickHouse 26.8.75 and the client
shared one virtual machine with **2 CPUs and 8 GB of memory**, so treat these as a floor. The raw
output is in [benchmark-results.json](benchmark-results.json).

| Import | Events per second |
|---|---|
| Through Python: validate, convert, insert (118,010 events, one process) | 21,000 |
| Inside ClickHouse, with both materialized views | 258,000 |

| Table | Rows | Size |
|---|---|---|
| `events` | 5,000,000 | 267 MB |
| `events_hourly` | 272,097 | 35 MB |
| `revenue_daily` | 8,735 | 0.1 MB |

| Query | p50 | p95 |
|---|---|---|
| Key figures, 30 days, rollup | 360 ms | 394 ms |
| Key figures, 30 days, raw table | 464 ms | 647 ms |
| Key figures, 30 days, plan filter (raw) | 337 ms | 400 ms |
| Revenue by day, 90 days, rollup | 12 ms | 16 ms |
| p95 latency by service, 90 days, rollup | 180 ms | 210 ms |
| p95 latency by service, 90 days, raw table | 374 ms | 450 ms |
| Revenue by product, 90 days (raw) | 77 ms | 102 ms |
| Explorer, newest 50 orders of 30 days | 37 ms | 45 ms |
| Assistant, active users by country, 30 days | 155 ms | 170 ms |

**Reading them.** At this size the rollup makes key figures only about 1.3 times faster. Merging
distinct-user states costs nearly as much as counting five million rows. It helps more for plain sums
and percentiles, and its advantage grows with the number of events per hour, because the rollup's size
depends on the dimensions rather than on the volume. Below about a million events it brings little.

These figures say nothing about many simultaneous users. That was not measured.
