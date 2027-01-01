# Benchmark

```sh
cd backend
python -m benchmarks.run --events 5000000 --output results.json         # business events
python -m benchmarks.security --events 5000000 --output results.json    # logs and detection
```

Both use the connection from [CONTRIBUTING.md](../CONTRIBUTING.md), create their own databases, and drop
them at the end. Every value is a hash of its row number, so each run stores the same distribution.
Timestamps are relative to the current hour. Timings include the API's service layer and the network
to ClickHouse, but not HTTP or the browser. The first run of each query is a warm-up and not counted.

## Security logs

5,004,072 events over 7 days, 20 runs per query, 26 December 2026, version 0.4.0. ClickHouse 26.8.75, the
collector and the sender shared one virtual machine with **2 CPUs and 8 GB of memory**. The raw output is in
[benchmark-security-results.json](benchmark-security-results.json).

| | |
|---|---|
| Collector, one process, 300,000 syslog lines over TCP until stored | 8,600 events per second, none lost |
| Size on disk, original text included | 372 MB, or 74 bytes per event |
| Size of the original text | 1,272 MB |

| Query | p50 | p95 |
|---|---|---|
| Newest events, 24 hours | 29 ms | 45 ms |
| Failed logons, 7 days | 39 ms | 45 ms |
| One rare address, 7 days | 40 ms | 87 ms |
| A network, 24 hours | 50 ms | 58 ms |
| A word in the original text, 7 days | 44 ms | 70 ms |
| Any part of the original text, 24 hours | 124 ms | 196 ms |
| Most common users, 7 days | 75 ms | 101 ms |
| Security overview, 24 hours | 137 ms | 213 ms |
| Report, 7 days | 77 ms | 104 ms |
| 315 detection rules, one run each minute | 3.7 s | |
| 315 detection rules, first run over 24 hours | 20 s | |

**Compared with version 0.3.0** on the same kind of machine: the collector is slower (10,500 events per second before),
because each record is now compared with 103 more formats. A run of the rules is faster (9.5 s for 119 rules before),
because their state is stored in one step.

**Reading them.** The events are copies of the demo lines with new times and addresses. They compress
better than real logs, so expect more bytes per event. Each search counts all matches and draws the chart,
not just the first page. A run of the rules takes about 12 ms per rule on this machine, and rules whose kind
of event did not arrive are skipped. If a run takes longer than `DETECTION_INTERVAL_SECONDS`, the next one
starts later: turn off rules that you do not need, or add CPU cores.

**Not measured:** UDP, more events per second than this, larger machines, several collectors at once,
weeks at a constant rate, cold storage over a real network, and many people at the same time. The sizes in the
[deployment guide](DEPLOYMENT_GUIDE.md#size-of-the-server) are estimates.

## Reports while events arrive

Version 0.7.0, 1 January 2027, one virtual machine with 2 CPUs and 8 GB with everything on it. The program sends invented events in batches of 500 over HTTPS, and makes whole report packs at the same time.
[Raw output](benchmark-reporting-results.json).

| | Events alone | Reports alone | Planned load | Peak |
|---|---|---|---|---|
| Events asked for, a second | 1,000 | 0 | 1,000 | 5,000 |
| **Events taken, a second** | 1,000 | | 842 | 1,061 |
| Events lost or refused | 0 | | 0 | 0 |
| Answer to a batch, median and 95 of 100 | 0.30 s, 0.47 s | | 0.53 s, 0.94 s | 1.2 s, 2.2 s |
| Until the last event can be searched | 0.24 s, 0.57 s | 0.32 s, 0.61 s | 0.50 s, 0.73 s | 1.6 s, 2.1 s |
| Reports at once | 0 | 4 | 4 | 8 |
| Time for a report | | 1.3 s, 3.8 s | 2.5 s, 8.5 s | 7.0 s, 45 s |
| Reports that failed | | 0 | 0 | 0 |
| From an event to its alert, by a rule that runs each minute | 24 s | 51 s | 58 s | 56 s |

**Reading it.** Two processors hold databases, service, rules and reports, and the program that sends the events. At the planned load with four reports at once, the machine is full: it takes 842 events a second instead of 1,000, and the sender
waits. Nothing is lost, and alerts stay within a minute, because that is how often this rule runs. At the peak, one report in twenty takes 45 seconds. **Size a real server with your own rate, and put large reports outside of the busy hours.**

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
