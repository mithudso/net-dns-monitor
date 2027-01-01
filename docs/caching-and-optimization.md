# Caching and bounded work

The app has no shared server cache or administrative cache dashboard. Each
process owns its monitor state, histories, worker queues and credential cache.
`docs/ARCHITECTURE.md` describes the timers and data flow; the modules below own
the bounds and persistence policy.

| Area | Contract | Source |
|---|---|---|
| Incident probes | Reachability and DNS share a deadline; injected callables allow offline tests. | `netdnsmonitor/prober.py` |
| Interface probes and throughput | Bind to the selected interface and bound individual operations; caller aggregation has a deadline. | `netdnsmonitor/interface_probe.py`, `netdnsmonitor/throughput.py` |
| Resolution history | Above the 50,000-line compaction trigger, retain each domain's largest comparable elapsed time and newest completed timestamp. NaN is invalid; Infinity keeps the reader's existing stall semantics. Size remains proportional to historical domain cardinality. | `netdnsmonitor/resolution_log.py` |
| Stalled-domain selection | Select domains with recorded stall evidence. The log is historical evidence, not a browser-history cache. | `netdnsmonitor/stall_log.py` |
| Unified log buffers | Limit in-memory retention; a failed read remains distinct from a successful empty read. | `netdnsmonitor/system_log.py`, `netdnsmonitor/query_log.py` |
| Console | Bound execution duration and retained output; terminate child process groups on timeout or quit. | `netdnsmonitor/console.py` |
| Optional developer retrieval | Chroma stores source chunks; Ollama generates embeddings. The optional watcher is independent of the app. | `docs/MCP.md` |

Use the module constants and tests when changing a bound. Compaction must preserve
the evidence consumed by the reader: a domain that stalled historically must not
disappear merely because a later lookup was fast or an elapsed field was invalid.
NaN must not hide a later measured stall during aggregation.

The compaction trigger is not a hard line or byte limit: more than 50,000 distinct
historical domains can still leave more than 50,000 records. A strict retention
limit would need a separate owner decision about preserving ever-stalled evidence.

Run the offline suite after changing concurrency, queue admission or compaction.
Tests establish the bounded-work contract with injected dependencies. They do
not establish current throughput, real VPN behavior, or App Store sandbox access.

## Workspace search

DevSearch keeps its own SQLite catalog. Eligible file retries use the
`(due, touched)` index. Embedding work tries queue order first and falls back
to due-time filtering if deferred retries would hide eligible work. Exact
search narrows the file path range before checking chunk text. Search verifies
the current source digest before returning an excerpt. The offline fixtures in
`scripts/devsearch/test_catalog.py` exercise the plans and ordering without a
live index. See [MCP.md](MCP.md) for the two independent services.

## Connection measurements

`Activity` keeps 3,600 recent readings and at most 512 pending writes.
Successful batches can refresh the chart archive and warning outcomes every
ten minutes. `observations.Log` uses a two-second SQLite busy timeout. On the
first write and at hourly trims it discards rows older than 61 days or more
than a minute ahead of the batch and retains at most 180,000 rows. A trim
can shorten the comparison window. The preview reports missing coverage.

Only a provider report preview loads both comparison periods and the
preceding reading. Ordinary dashboard refreshes and incident searches
skip that query. Service statistics keep up to 20 eligible observations
per target in memory. A change of network, VPN flags or target list clears
that history. Regression coverage lives in `tests/test_connection_review.py`
and `tests/test_service_monitor.py`.

A background refresh reads up to 60 days to populate choices for a
month and its comparison. The chart uses 30 days and keeps separate
representatives for connections that share a 15-minute bucket.
`Timeline` buffers up to 8,192 recent events and 1,024 pending writes.
Its hourly trim retains up to 30 days or 400,000 events. The Apps chart
groups the last seven days by hour in SQLite. Unmeasured hours stay blank.
Weekly reports replace the current calendar week's snapshot and remove
snapshots older than 61 days at write time. The panel shows up to nine.
