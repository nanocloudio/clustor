# Observability

Each module reports its metrics on the fluxor kernel's telemetry ring, and
`operations` answers a few HTTP questions about the node. Everything on the
node side is integer-only: the hot path formats no text and touches no
floating point.

## Table of Contents

1. [Metrics](#metrics)
2. [Heartbeat lines](#heartbeat-lines)
3. [HTTP surface](#http-surface)
4. [Host-side tooling](#host-side-tooling)

---

## Metrics

The ring is the one place metrics go (`standards/observability.md` §7). A
graph wires nothing for it and turns a reader on under `platform.debug`:

```yaml
platform:
  debug:
    to: net
    export_telemetry: udp
    export_dst_ip: 2130706433   # 127.0.0.1
    export_dst_port: 4317
```

`fluxor-collect` takes the export and serves it as Prometheus text. It
needs the graph's id table, which carries the names:

```sh
fluxor id-table graph.yaml -o idtable.json
fluxor-collect --id-table idtable.json --listen 0.0.0.0:4317 \
    --prometheus 0.0.0.0:9464
curl -s http://127.0.0.1:9464/metrics
# fluxor_raft_role{module="consensus",module_index="7"} 2
```

`observe: true` prints the ring on the node's log instead.

### How a metric is named

A metric is the position of its name in the module's manifest
`[observability] metrics` list. Each component lists its readings in one
`samples()` function, and the manifest's list is the module's `samples()`
laid end to end (`modules/common/ring_metrics.rs`).
`tests/ring_manifest.rs` holds the two to the same names, order, kinds and
dimensions. Names start with the component: `raft_commit_index`,
`wal_entries_written`.

A hosted group's metrics carry its partition id as the `fluxor.slot`
dimension, and `repl_follower_lag` carries the follower as
`fluxor.replica` beside it.

### How often

`metrics_interval_ms` (default 5000) sets how often a module reports. A
module hosting several groups reports one of them per step, so a round over
64 groups overruns neither the ring nor the step. While nothing reads the
ring a module pays one load per step.

The ring drops what it has no room for and counts it. Every value is a
running total or a level, so the next round says it again.

### Latency histograms

| Histogram | Module | Times | Ladder |
|---|---|---|---|
| `fsync_latency_us` | `durability` | every `FS_FSYNC` of the WAL | `hist::FSYNC_LATENCY_US` |
| `snapshot_transfer_us` | `durability` | an install's first chunk to its last | `hist::SNAPSHOT_TRANSFER_US` |
| `commit_latency_us` | `consensus` | leader append to commit, through a per-index timestamp ring | `hist::COMMIT_LATENCY_US` |
| `apply_batch_us` | `consensus` | each apply pass that delivers an entry | `hist::APPLY_BATCH_US` |

The ladders are in `modules/common/wire_hist.rs`: 15 inclusive upper bounds
in microseconds and an overflow bucket. A histogram that holds nothing is not
sent, so a follower that has never led reports no commit latencies.

### Step times

The kernel times a composite module as one. Each composite's dispatch table
therefore times its components itself (`modules/common/step_accounting.rs`)
and reports one histogram for each: `step_raft_us`, `step_wal_us`. Their
bounds are the kernel's own (1, 3, 7, 15, 31, 63 and 255 µs, and an
overflow), so a component compares directly with a module.

### Strict fallback and cache state

The admission module's proof cache broadcasts its state as
`MSG_CACHE_STATE` frames. Consensus consumes them: a stale cache
drives the commit component's strict-fallback flag, and raft reports
that state as the gauge `raft_strict_fallback_flag`, with the counter
`raft_proposals_dropped_strict` recording proposals refused while the
fallback held. The cache state is not a metric of its own.

### Cluster epoch

`raft_cluster_epoch` is the epoch a replica takes part in, 0 until a
[forced reconfiguration](lifecycle.md#forced-reconfiguration). Voters of one
group that show different values are not one group. `raft_epoch_refused` and
`repl_epoch_refused` count the records dropped for naming another epoch,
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
| `[raft] eng` | 1 s | The consensus engine across every hosted group: `rpc` RPC frames demuxed; `dropped` RPCs dropped on a full inbox; `misrouted` frames naming a group this node does not host (dropped, never held: a lookup asks only the hosted slots, since an unhosted slot reads as partition 0); `prop` proposals demuxed; `held` proposals held back; `fwd_dropped` relayed untagged proposals dropped; `untagged_dropped` untagged proposals dropped because their partition was stalled. `rpc`, `prop` and `held` cover the second since the last line; the rest are totals since boot. |
| `[pr] hb` | 1 s | `rx` and `tx` frames per replica slot, `/`-separated from replica 0; `ev` network events drained; `stall` inbound stalls, a destination that refused mid-chunk; `refused` outbound sends refused; `cref` client frames refused; `shed` inbound records dropped whole because their input (`raft_rpc`/`peer_rx`) accepted nothing for 2 s, so a wedged input cannot hold every other link's events behind it (each episode is also logged once as `[pr] <input> wedged; shedding its records`, and the drops count in `frames_dropped`). |
| `[pr] id` | 1 s | The peer identity policy's refusals and closes: `claims_refused`, `conflicts`, `dropped`, `fwd_failed`, `parts_refused`, `expired` (see [security.md](security.md#peer-identity)). |

`[raft] hb late` and `[raft] hb skipped` are not heartbeats but
alarms on the same prefix: a heartbeat the leader sent late, or skipped,
with the partition and the lag. One-shot lines such as `[raft] snap
base`, `[snap] manifest` and `[wal] serve CRC FAIL` mark single events
and are what the integration harness waits on.

## HTTP surface

The operations module's http component serves five routes
(`operations/http.rs`), behind wave's `http` module on the dedicated
diagnostic listener (see [../guides/net_http.md](../guides/net_http.md)):

| Route | Behaviour |
|---|---|
| `GET /readyz` | One-byte body (0 or 1); status 200 when ready, 503 otherwise. |
| `GET /why` | Three-byte body (`wire::WHY_LEN`): format version (`wire::WHY_VERSION` = 2); `timing_pause_reason` (`wire::TIMING_PAUSE_*`), why deterministic time production is paused on this node, 0 when producing; `raft_hold_reason` (`wire::RAFT_HOLD_*`, the highest any partition gives), why raft holds the node not ready, 0 when it does not. `RAFT_HOLD_META` (1) means raft refused to boot on its metadata ([concepts.md](concepts.md)); `RAFT_HOLD_REPAIRING` (2) means recovery lost entries this node may have acknowledged and it is waiting for the leader to repair it ([lifecycle.md](lifecycle.md)). |
| `GET /status` | The build's surface digest, then one text line per partition: verdict, role, term, indexes, members, follower lag ([net_http.md](../guides/net_http.md)). Rendered when asked. `?from=<id>` starts at that partition. |
| `POST /propose` | Synchronous write bridge; the response is deferred until apply acknowledges the assigned WAL index. |
| `POST /admin/<op>` | Staged through rbac to the admin component and answered with the op's outcome (200 / 400 / 404 / 409 / 421 / 501 / 503, 504 past 5 s; 202 where `admin_applied` is not wired; see [errors.md](errors.md#http-status-behaviour)). Recognised ops (`modules/common/http_admin.rs`): `freeze`, `thaw`, `transfer-leader`, `durability-mode`, `snapshot`, the membership ops and the control-plane ops. `?partition=<id>` names the partition. |

The first three are answered from what `consensus` says of each partition it
hosts: one `MSG_PARTITION_STATE` every 250 ms, from
`consensus.partition_state` into `operations.partition_state`
(`operations/partitions.rs` keeps the newest). `session_directory.timing_state`
goes into the same port, once a second, for the `/why` reason that is its
own.

The node is ready when it hosts a partition and every one is ready: raft can
carry it (boot replay complete, metadata loaded, not repairing, a leader
known), apply has reached the commit index, and it said so within the last
3 s, so a consensus that stopped cannot hold `/readyz` at 200. `/status`
prints each partition's verdict as `ready=`. The verdict is worked out when
it is asked for. The `headless` variant, which has no HTTP, says the same
two verdicts on its `readyz` and `why` outputs every `emit_interval_ms`.

---

## Host-side tooling

`tools/clustor-bench` is the off-DUT harness that consumes this
surface. It is std-only with no external crates, so it builds on an
offline driver host. Two binaries sit on its library:

- **`clustor-scrape`** reads `fluxor-collect`'s text at a window's start
  and end, computes counter deltas and final gauges, and writes a JSON
  baseline record with every series by name and labels, carrying run
  provenance (git SHA, config hash, target, label, workload parameters).
- **`clustor-loadgen`** drives the DUT over the real client path
  (`POST /propose` by default) at a fixed offered rate across worker
  threads, and self-reports whether a run was DUT-attributable or
  harness-bound.
