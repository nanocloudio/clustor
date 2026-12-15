# Observability

Clustor exports metrics as a compact binary record stream, serves a
small set of HTTP diagnostic endpoints, and ships host-side tooling
that decodes the stream into JSON baselines. Everything on the node
side is integer-only and fixed-width so the `no_std` hot path never
formats text or touches floating point.

## Table of Contents

1. [Metrics and telemetry](#metrics-and-telemetry)
2. [Heartbeat lines](#heartbeat-lines)
3. [HTTP surface](#http-surface)
4. [Host-side tooling](#host-side-tooling)

---

## Metrics and telemetry

### Metric identity

Every sample is keyed by `(module_id, partition_id, metric_id)`.
`module_id` is the emitting component's source id
(`wire::SOURCE_ID_*` in `modules/common/wire.rs`), so components of a
composite module keep distinct identities in the export.
`partition_id` scopes a sample to a partition where that applies and
is 0 otherwise. `metric_id` is a per-module id: scalar metrics occupy
a small private space starting at `0x0001` (`wire::metric_ids`), and
histogram bucket ranges sit above it so the two never collide.

Samples travel as `MSG_METRIC_SAMPLE` frames on each module's metrics
port into the operations module. The 14-byte body carries
`module_id:u8`, `partition_id:u16 LE`, `metric_id:u16 LE`, `kind:u8`
(0 counter, 1 gauge, 2 histogram bucket) and `value:i64 LE`.

### Histogram buckets

Bucket bounds are fixed in `wire::hist` and stored in the producer's
native sampling unit (microseconds or milliseconds), so classification
stays integer-only. Each histogram occupies a contiguous `metric_id`
range starting at `HIST_BASE = 0x1000`: bucket `i` is emitted at
`HIST_BASE + i` with `value = cumulative count` of samples at or below
that bound. There are `bounds.len() + 1` buckets; the last is the
implicit `+Inf` overflow bucket, so saturation of the top bound still
registers.

| Metric | Buckets (inclusive upper bounds) | Unit |
|---|---|---|
| `clustor.wal.fsync_latency_ms` | `0.25, 0.5, 1, 2, 4, 6, 8, 10, 15, 20, 30, 40, 60, 80, 100` | ms |
| `clustor.raft.commit_latency_ms` | `0.5, 1, 2, 4, 6, 8, 10, 15, 20, 30, 40, 60, 80, 100` | ms |
| `clustor.flow.apply_batch_latency_ms` | `0.25, 0.5, 1, 2, 4, 6, 8, 10` | ms |
| `clustor.snapshot.transfer_seconds` | `1, 2, 4, 8, 16, 32, 64, 128, 256` | s |

| Histogram | Producer | Timed at |
|---|---|---|
| `clustor.wal.fsync_latency_ms` | `durability` (`wal.rs`) | every `FS_FSYNC` |
| `clustor.raft.commit_latency_ms` | `consensus` (`raft.rs`) | leader append to commit, via a per-index timestamp ring |
| `clustor.flow.apply_batch_latency_ms` | `consensus` (`apply.rs`) | per commit-apply pass that delivers at least one entry |
| `clustor.snapshot.transfer_seconds` | `durability` (`snapshot.rs`) | first install chunk to `done` |
| kernel scheduler step time | `operations` (`telemetry.rs`) | scraped over the monitor ABI, with `kernel_steps` set |

### Step-time histograms

Two further histogram families measure scheduler step time, each in
its own id range so the three families never collide within a module:

- **Per-module step histograms** (`STEP_PERMOD_BASE = 0x1100`). On
  its emit tick the telemetry component scrapes each kernel scheduler
  slot's 8-bucket step histogram over the monitor ABI and exports the
  non-idle slots. Bucket `i` is emitted at `STEP_PERMOD_BASE + i`
  under `module_id = SOURCE_ID_TELEMETRY` with `partition_id` set to
  the scheduler module index. The global scheduler step histogram uses
  the same buckets but sits at `HIST_BASE` with partition 0.
- **Per-component step histograms** (`COMP_STEP_BASE = 0x1200`,
  `modules/common/step_accounting.rs`). The kernel sees a composite
  module as one scheduler entity, so each composite's dispatch table
  brackets every `component::step` call with `dev_micros` reads and
  records the elapsed time into a `CompStepHist` per component. Bucket
  `i` is emitted at `COMP_STEP_BASE + i` under the component's own
  source id. The bucket edges mirror the kernel's per-module step
  buckets (`1, 3, 7, 15, 31, 63, 255` µs plus `+Inf`), so component
  and module distributions compare directly. The whole 8-bucket
  snapshot goes out in one atomic `channel_write`; a full ring drops
  the snapshot whole, and the cumulative counts re-publish complete on
  the next tick.

### Telemetry ring

Every metric also goes out on the fluxor kernel's telemetry ring, which
is where a collector reads it: `observe: true` prints it, and
`export_telemetry: udp` ships it to `fluxor-collect`, which serves
Prometheus text (`standards/observability.md` §7). A graph turns these on
under `platform.debug` and wires nothing.

Each component lists its readings in one `samples()` function, and the
metrics channel and the ring both publish that list, so the two carry the
same values. What differs is how a metric is named. On the ring it is the
position of the name in the module's manifest `[observability] metrics`
list, which is the module's `samples()` lists laid end to end
(`modules/common/ring_metrics.rs`). Names are the `wire::metric_ids`
constant in lower case: `raft_commit_index`, `wal_entries_written`. A
module with one component drops the prefix. Metrics of a hosted group
carry its partition id as the `fluxor.slot` dimension, and
`repl_follower_lag` carries the follower as `fluxor.replica` beside it.

`metrics_interval_ms` (default 5000) sets how often a module reports. A
module hosting several groups reports one of them per step, so a round
over 64 groups neither overruns the ring nor the step. While nothing
reads the ring a module pays one load per step.

The ring also carries four latency histograms and each component's step
times (`step_raft_us`, `step_wal_us`):

| Histogram | Producer | Ladder |
|---|---|---|
| `fsync_latency_us` | `durability` | `hist::FSYNC_LATENCY_US` |
| `snapshot_transfer_us` | `durability` | `hist::SNAPSHOT_RING_US` |
| `commit_latency_us` | `consensus` | `hist::COMMIT_LATENCY_RING_US` |
| `apply_batch_us` | `consensus` | `hist::APPLY_BATCH_RING_US` |

One that holds nothing is not sent: a follower that has never led reports
no commit latencies.

The ring's 16-bucket kind takes exactly 15 declared bounds.
`FSYNC_LATENCY_US` already has 15 and is shared by both wires. The
commit, apply and snapshot ladders have 14, 8 and 9, so rather than pad
them — which would declare resolution that does not exist — or widen
them — which would move the binary `/metrics` bucket ranges that
recorded baselines pin — those three carry their own ring ladders,
reaching further than their channel counterparts: commit adds a 200 ms
top bound, apply the fsync tail above its 10 ms ceiling, and snapshot a
sub-second low end and a 4096 s top (the `u32`-µs blob ceiling). The
classify sites bucket twice, once per wire, at event rates where the
second scan is noise.

`tests/ring_manifest.rs` holds each manifest's list to the code that
reports it, and `tests/ring_parity.rs` reads a live node both ways and
requires the same values.

### Aggregation and export

The telemetry component of the operations module drains the metrics
fan-in each step, keeps a latest-value table keyed by
`(module_id, partition_id, metric_id)` (oldest-write eviction when
full), and on its emit tick serialises the table into the `/metrics`
export that the http component caches and serves verbatim. The
payload is a fixed-width binary record stream:

```
[0]      magic   = 0xC7   (wire::METRICS_EXPORT_MAGIC)
[1]      version = 1
[2..4]   record_count : u16 LE
[4..]    record_count × 14-byte records, each:
         [module_id:u8][partition_id:u16 LE][metric_id:u16 LE]
         [kind:u8][value:i64 LE]
```

Each record is byte-identical to the `MSG_METRIC_SAMPLE` body, so a
scraper iterates fixed-width records with no per-module parser. The
header carries the magic and version byte only; there are no embedded
schema-version or build-sha strings.

After the latest-value table the aggregator appends four self-metrics
under `module_id = SOURCE_ID_TELEMETRY` (0x15): messages ingested,
typed samples decoded, metric slots used, and `TELE_METRICS_EVICTED`,
which counts table slots evicted because the fixed table filled. Then
come the global scheduler step histogram and the per-module step
histograms, and finally `TELE_RECORDS_DROPPED`, the count of records
this scrape dropped to stay inside the byte-budgeted channel ring, so
export truncation is observable rather than silent. The self-metrics
and the drop counter are emitted unconditionally; the budget reserves
space for them.

### Strict fallback and cache state

The admission module's proof cache broadcasts its state as
`MSG_CACHE_STATE` frames. Consensus consumes them: a stale cache
drives the commit component's strict-fallback flag, and raft exports
that state as the gauge `RAFT_STRICT_FALLBACK_FLAG`, with the counter
`RAFT_PROPOSALS_DROPPED_STRICT` recording proposals refused while the
fallback held. The cache state is not exported as a metric of its
own; the raft gauge is where it surfaces in `/metrics`.

### Cluster epoch

`RAFT_CLUSTER_EPOCH` is the epoch a replica takes part in, 0 until a
[forced reconfiguration](lifecycle.md#forced-reconfiguration). Voters of one
group that show different values are not one group. `RAFT_EPOCH_REFUSED` and
`REPL_EPOCH_REFUSED` count the records dropped for naming another epoch,
at raft and at the replicator.

---

## Heartbeat lines

Each substrate component logs one line of counters on a fixed cadence,
whatever the telemetry wiring. Together they place a node from its log
alone, which is the observation channel on a rig with no metrics
collector: the question a heartbeat answers is read off, not inferred
from silence. Counters are cumulative since boot unless a field is a
state. Every field is `tag=value`; a 64-bit index is logged as its low
32 bits.

| Line | Cadence | Fields |
|---|---|---|
| `[wal] hb` | 1 s | `mode` fsync mode (0 per entry, 1 group); `fs` a segment file is open; `seg` current segment sequence; `entries` written; `batch` a group batch is staged; `pending` entries in it; `lim` the segment limit; `cur` write cursor within the segment; `rot` rotations this boot. The last three answer whether a segment is rotating: a `cur` past `lim` with `rot` unmoving is a segment that will not close. |
| `[wal] scan` | 1 s | The below-floor cold-read scan that serves apply and the replicator from disk. `act` a scan is active; `found` it located its target; `tgt` the target index; `seg` the segment being walked; `oldest` the oldest segment on disk; `walked` the last index walked. `nf` entry requests answered not-found, `nf_open` of those where the segment would not open. `ring_min` and `rmax` the lowest and highest index the location ring covers; `rep_first` the first index replayed at boot; `floor` the compaction floor; `req` the last index asked for; `cur` the append index; `slot` the index the ring holds in `req`'s slot. A miss at or above the floor is explained by the last four. |
| `[snap] hb` | 5 s | The capture path as counts, so a snapshot that never lands is placed at the link that dropped it. `trig` triggers reaching the component; `req` capture requests written to the application; `unwr` requests its control channel refused; `pend` a capture is in flight; `bodies` bodies received; `tmo` captures timed out; `def` triggers deferred behind one in flight; `taken` snapshots taken; `last` the last durable snapshot's index; `hw` the WAL high-water the next capture would use; `unres` installs that could not be shipped because the commit index had left the WAL's location ring. |
| `[commit] hb` | 1 s | `commit` the committed index; `m` match-index updates received; `d` the quorum-durable index. `m` separates a replication stall (matches not advancing) from a durability stall (matches advancing, `d` pinned), which neither the commit index nor the log tells apart. |
| `[raft] eng` | 1 s | The consensus engine across every hosted group: `rpc` RPC frames demuxed; `dropped` RPCs dropped on a full inbox; `misrouted` frames naming a group this node does not host (dropped, never held: a lookup asks only the hosted slots, since an unhosted slot reads as partition 0); `prop` proposals demuxed; `held` proposals held back; `fwd_dropped` relayed proposals dropped. |
| `[pr] hb` | 1 s | `rx` and `tx` frames per replica slot, `/`-separated from replica 0; `ev` network events drained; `stall` inbound stalls, a destination that refused mid-chunk; `refused` outbound sends refused; `cref` client frames refused; `shed` inbound records dropped whole because their input (`raft_rpc`/`peer_rx`) accepted nothing for 2 s, so a wedged input cannot hold every other link's events behind it (each episode is also logged once as `[pr] <input> wedged; shedding its records`, and the drops count in the frames-dropped metric). |
| `[pr] id` | 1 s | The peer identity policy's refusals and closes: `claims_refused`, `conflicts`, `dropped`, `fwd_failed`, `parts_refused`, `expired` (see [security.md](security.md#peer-identity)). |

`[raft] hb late` and `[raft] hb skipped` are not heartbeats but
alarms on the same prefix: a heartbeat the leader sent late, or skipped,
with the partition and the lag. One-shot lines such as `[raft] snap
base`, `[snap] manifest` and `[wal] serve CRC FAIL` mark single events
and are what the integration harness waits on.

## HTTP surface

The operations module's http component serves six routes
(`operations/http.rs`), behind wave's `http` module on the dedicated
diagnostic listener (see [../guides/net_http.md](../guides/net_http.md)):

| Route | Behaviour |
|---|---|
| `GET /readyz` | One-byte body (0 or 1); status 200 when ready, 503 otherwise. Answered from a cached byte. |
| `GET /why` | Three-byte body (`wire::WHY_LEN`): format version (`wire::WHY_VERSION` = 2); `timing_pause_reason` (`wire::TIMING_PAUSE_*`), why deterministic time production is paused on this node, 0 when producing; `raft_hold_reason` (`wire::RAFT_HOLD_*`, the highest any raft instance reports in its `RAFT_HOLD_REASON` gauge), why raft holds the node not ready, 0 when it does not. `RAFT_HOLD_META` (1) means raft refused to boot on its metadata ([concepts.md](concepts.md)); `RAFT_HOLD_REPAIRING` (2) means recovery lost entries this node may have acknowledged and it is waiting for the leader to repair it ([lifecycle.md](lifecycle.md)). |
| `GET /status` | The build's surface digest, then one text line per partition: verdict, role, term, indexes, members, follower lag ([net_http.md](../guides/net_http.md)). Rendered when asked. |
| `GET /metrics` | The cached binary export described above. |
| `POST /propose` | Synchronous write bridge; the response is deferred until apply acknowledges the assigned WAL index. |
| `POST /admin/<op>` | Staged through rbac to the admin component and answered with the op's outcome (200 / 409 / 421 / 501 / 503, 504 past 5 s; 202 where `admin_applied` is not wired; see [errors.md](errors.md#http-status-behaviour)). Recognised ops (`modules/common/http_admin.rs`): `freeze`, `thaw`, `transfer-leader`, `durability-mode`, `snapshot`. |

Readiness is computed per partition, and the node is ready when every
partition is: raft must report `RAFT_READY = 1`
(boot replay complete, metadata loaded, not repairing, consensus
established) and
apply, where present, must report `APPLY_CAUGHT_UP = 1`. The readings are
kept one row per partition (`operations/partitions.rs`), apart from the
metric table, so nothing another partition reports can evict them; `/status`
prints each partition's verdict as `ready=`. A
minimum boot delay stops the node flipping ready before its first
full scrape, and a staleness watchdog drops `/readyz` back to 503 if
the underlying signals stop refreshing. The diagnostic caches are
refreshed on exactly the steps telemetry emits, so `/readyz`, `/why`
and `/metrics` share the export cadence.

There is no JSON payload on any of these routes and no Prometheus
text endpoint; `/metrics` is binary only.

---

## Host-side tooling

`tools/clustor-bench` is the off-DUT harness that consumes this
surface. It is std-only with no external crates, so it builds on an
offline driver host. The library decodes the binary export
(`parse_export`, on `clustor-common`'s framing constants) and provides a minimal
HTTP/1.1 client, a JSON writer, and a log-linear latency histogram
with coordinated-omission-aware percentiles. Two binaries sit on top:

- **`clustor-scrape`** scrapes `/metrics` at a window's start and
  end, computes counter deltas and final gauges, and writes a JSON
  baseline record with every reading's `source`, `name` and, for a
  histogram bucket or a per-replica gauge, `index`
  (`clustor_common::metric_names`), carrying run provenance (git SHA, config hash,
  target, label, workload parameters).
- **`clustor-loadgen`** drives the DUT over the real client path
  (`POST /propose` by default) at a fixed offered rate across worker
  threads, and self-reports whether a run was DUT-attributable or
  harness-bound.

An operator or rig therefore consumes metrics by fetching the binary
export and diffing decoded records across a window, not by scraping a
text exposition format.
