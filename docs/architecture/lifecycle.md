# Replica Lifecycle

The phases a replica moves through over its lifetime: boot restore,
WAL replay, durability modes, strict fallback, snapshots, admin
operations, and membership. The replication-loop algorithms are in
[replication.md](replication.md).

## Table of Contents

1. [Boot and WAL replay](#boot-and-wal-replay)
2. [Durability modes](#durability-modes)
3. [Group-fsync batching](#group-fsync-batching)
4. [Strict fallback and the read gate](#strict-fallback-and-the-read-gate)
5. [Leader and follower lifecycle](#leader-and-follower-lifecycle)
6. [Admin operations](#admin-operations)
7. [Snapshot lifecycle](#snapshot-lifecycle)
8. [Membership changes and joint consensus](#membership-changes-and-joint-consensus)
9. [Disk full](#disk-full)

---

<a id="startup-scrub-and-quarantine"></a>
## Boot and WAL replay

Boot runs in two stages: snapshot restore, then WAL replay.

**Snapshot restore** (`modules/app/durability/snapshot.rs`) reads the
two CRC-protected pointer slots naming the durable local snapshot
(`<pp>SPTR<slot>.SNA` on FAT32, `<wal_dir>/p<NNNN>_snapptr<slot>.bin`
otherwise; classified as in [concepts.md](concepts.md), and a refusal
holds boot), loads and
CRC-validates the file the highest valid
pointer names, replays the application body to the state machine (a
reset followed by chunks), and signals `MSG_SNAPSHOT_INSTALLED` to
consensus so raft knows the log has a floor. A pointer is believed only
once the snapshot it names has been opened and validated: a file whose
end magic or CRC does not check out, or that is absent altogether, is
refused and the next-highest pointer is tried, so retirement and
compaction never run against a recovery root that is not on disk.
When no candidate survives, the node falls back to its log. Each
publish writes the inactive slot, fsyncs, re-reads and validates it,
and only then adopts the new generation; the slots are separate files
so one torn sector cannot damage both. Snapshot files are written in one
sequential pass with a single trailing fsync, so a torn write never
leaves a readable trailer.

**WAL replay** (`modules/app/durability/wal.rs`) walks segment files
forward from the persisted segment-floor sidecar (or from sequence 1
when none exists), tolerating a bounded number of missing sequence
numbers so compaction gaps and fresh deployments both terminate the
scan cleanly. Within a segment it verifies each frame's CRC32C against
the shared frame contract (`modules/common/wal_frame.rs`) and stops at
the first torn or corrupt frame; everything before it is the durable
prefix. Before the first append that follows, the WAL cuts the log
there: a zero-length terminator goes over the bad frame and is fsynced,
and every later segment is removed (`[wal] cut damaged end`). Otherwise
the next replay would stop at the same frame and never reach what was
appended since. The cut waits for an append, so a lone voter that lost
entries, which takes no writes, keeps the damaged files for
`clustor_cli` to read. Startup verification is exactly this per-frame CRC walk — there
is no separate scrub pass, no index files to rebuild, and no
quarantine state. With `aead` set the frames are sealed v1 records and
replay also authenticates each one: a torn tail stops replay as above,
while a whole frame that fails authentication fails the replica closed
(see [security.md](security.md)).

When replay finishes, the WAL freezes the recovered durable
high-water, seeds the durability ledger with it (replay produces no
fsync acks, and without the seed a recovered node's quorum tracking
would sit at zero), and emits `MSG_WAL_REPLAY_COMPLETE` carrying the
recovered `(term, index)`, a flags byte and the first index the log
holds. Being on disk does not make an entry committed: the tail may be a
former leader's that no other replica took, so nothing is applied until a
leader names a commit index. A hole the snapshot accounts for (a replica
given a snapshot past its log's end writes on from there) is where the
log starts, and what is stored from before it is never read as the log
again; any other is damage. This is the **boot handoff**: raft holds
proposal intake closed and answers AppendEntries with `busy` until the
signal lands, because appending at a stale persisted index hint would
collide with the replayed index space. The signal is re-emitted on a
bounded cadence in case the first frame is lost while the consumer
port is still coming up. The graphs wire it on a dedicated edge
(`durability.replay_complete → consensus.wal_replay_complete`) — the
comment in the deployment graph records why it must never be
multiplexed onto `wal.flushed`, which also fans out durability
acknowledgements.

Raft judges the handoff against the durable mark it persisted before
the crash. Recovery **lost** entries when the WAL sets
`REPLAY_FLAG_SKIPPED` (replay stopped at a mid-log fault and walked
past non-empty segments it did not read) or when the recovered
high-water is below the persisted mark (a segment file is missing).
Either way this node may have acknowledged entries it no longer holds,
and those entries may be committed on the strength of its acks. A node
in that state enters **repairing** (`types::replay_lost`):

- it grants no vote or pre-vote, starts no election, refuses
  `TimeoutNow`, and answers read probes not-ready, because a ballot
  that compares logs from here can elect a leader missing a committed
  entry;
- it still accepts AppendEntries, so the leader repairs it;
- it leaves the posture once the current leader has verified its log,
  and the WAL has fsynced it, up to the repair target: the pre-crash
  mark, raised to the commit index of the first leader it hears (when
  segments were skipped the mark understates what was acknowledged).

It logs `[raft] repairing p=… lost=… target=…` on entry and
`[raft] repaired p=… at=…` on exit. `/readyz` is 503 meanwhile, `/why`
reports `RAFT_HOLD_REPAIRING`, and the gauges `raft_repairing` and
`raft_replay_lost_entries` (mark minus high-water) show it. A torn last
segment is the ordinary crash outcome and does not repair. Under
`durability_mode = relaxed` nothing was promised durable, so a short
log is not a loss and the rule does not apply. If a majority is
repairing at once the group is unavailable but safe: no repairing node
can lead, and no local action clears the posture.

A persisted snapshot that carries application state is the boot's
base. Durability replays its body to the state machine first, then
signals the snapshot to raft before the WAL tail replays. Raft takes
the snapshot's index as committed, since state is captured at an
applied index, and starts apply above it: the state machine already
holds everything below, and the log below was retired by compaction,
so apply must never ask for it. A manifest-only snapshot bases nothing
at boot; it places the compaction floor, clamped to commit, exactly as
it does in steady state.

Raft persists its own metadata (current term, vote, durable index and
its term) as two CRC-protected slot records in separate files:
`RAFT<pppp>.M0` / `RAFT<pppp>.M1` on bare-metal FAT32, `<meta_dir>/meta0` /
`<meta_dir>/meta1` otherwise (`meta_dir` defaults to `raft`; the
directory is created at first persist if absent). Each persist writes the slot that is NOT currently
authoritative, fsyncs it, reads it back, and only then adopts its
generation, so a torn or lost write damages a record nothing was
relying on. Boot classifies both slots (`Absent` / `Valid` / `Unknown`
/ `Damaged`) and adopts the highest valid generation, unless a slot was
written by another build or both are damaged. In those cases the node is `meta_refused` (see
[concepts.md](concepts.md)).
The two slots live in separate files deliberately: the provider's
read-modify-write unit is per-file, so one torn sector reaches one
slot. The persist gates the actions that must never outlive a crash
unrecorded: a vote is granted, and an election started, only after the
prospective `(term, vote)` record is on stable storage. Write first,
adopt in memory second, so there is no rollback path. A
same-term step-down (a lost quorum, or a candidate that hears the term's
leader) changes neither field and writes nothing. The one
deliberate exception is adopting a *higher observed term*, which takes
effect in memory even if its persist fails, because refusing to
observe a term wedges the cluster; the failure is counted. Any hard
persist failure increments the `meta_write_errors` counter and logs
once; a node whose metadata store is broken keeps following and
serving but cannot grant votes or start elections until the store
recovers. Graphs that opt out of durability entirely set
`persist_meta: none`, which consensus accepts only beside
`durability_mode: relaxed` (any other mode refuses the module); see
[replication.md](replication.md#agreement-without-durability).

---

<a id="durability-modes-and-io-writer-states"></a>
## Durability modes

Three modes, defined in `modules/common/types.rs` and selected by the
consensus module's `durability_mode` parameter (enum `strict=0`,
`group_fsync=1`, `relaxed=2`; default group_fsync):

- **strict** and **group_fsync** — the commit index is clamped to the
  quorum-durable index: an entry commits only once a quorum of
  replicas has fsynced it. The two differ on the WAL side, not the
  commit side (see the batching section below).
- **relaxed** — the clamp is dropped and the quorum match index
  commits directly. Acknowledged writes are replicated but not
  necessarily on stable storage anywhere; a simultaneous crash of a
  quorum can lose them. Volatile and benchmark graphs use this.

The WAL's write behaviour is a separate parameter, `fsync_mode`
(`modules/app/durability/wal.rs`): `0` fsyncs every entry before it is
acknowledged durable; `1` enables group-fsync batching.

<a id="3-monotone-epoch-enforcement"></a>
Mode changes ride `ADMIN_OP_DURABILITY_MODE`, which is replicated
through the partition's log. The log records the request and
nothing more: the mode a group runs under, and the WAL's `fsync_mode`, are
module parameters fixed at composition time. There is no durability-mode
epoch, no mode-conflict RPC, and no io_uring writer-state machinery.
Independently of the configured mode, strict fallback (below) forces
the commit tracker's *effective* mode to strict.

---

## Group-fsync batching

With `fsync_mode = 1`, appended entries accumulate in a pending batch
and are flushed when any of three conditions is met: the batch reaches
`group_max_pending` entries (default 64), the batch age reaches
`group_window_ms` (default 2 ms; the flush timer runs even when no new
entries arrive, so a quiescent writer drains its tail), or a
truncation terminator has been staged. Segment rotation always flushes
first so acknowledgements stay ordered relative to the close.

A segment that has reached `segment_bytes` rotates once it is
quiescent: no staged batch, no fence awaited, no fence ticket
outstanding against it. That check runs every step, not only after an
append, because an append that crosses the limit always has its own
batch still in flight, and on a provider whose flushes are asynchronous
an append-time check alone would never fire.

On filesystem providers with the async durable-write tier, flushes are
fence-pipelined: up to `fence_depth` fsync fences stay outstanding at
once, each carrying the `(term, index)` high-water it covers, and
fences are reaped strictly in order so durability acknowledgements are
emitted in raft-log order. A failed fenced write latches a fail-stop
flag: the acknowledgement is withheld and no further writes proceed,
so the commit index can never advance past a non-durable entry. Each
completed fsync delivers the covered high-water to the in-module
durability ledger and emits `MSG_FSYNC_ACK` on the `flushed` port.

---

## Strict fallback and the read gate

`strict_fallback` is a flag, not a state machine. The admission
module's proof cache classifies control-plane proof age into Fresh,
Cached, Stale, and Expired; the flag is set exactly when the cache
state is Stale or Expired (`modules/app/consensus/commit.rs`), and the
proof cache broadcasts the same transition as `MSG_FALLBACK_SIGNAL`.

Its effects while set:

- The commit tracker's effective durability mode becomes strict, so
  commit is gated on quorum fsync regardless of the configured mode.
- The read-gate component stops emitting read permits, so linearizable
  reads time out and are rejected with `CLIENT_REJECT_FALLBACK`
  (see [replication.md](replication.md#read-gate-predicate)).
- Raft takes no client writes. A response-owed (tagged) write is
  refused `CLIENT_REJECT_FALLBACK`; an untagged write, which has no
  answer channel, is dropped and counted separately from freeze-driven
  drops so operators can tell the two gates apart. `FREEZE` and
  `DURABILITY_MODE` are refused `ADMIN_STATUS_FALLBACK`. `THAW`, a
  leadership transfer and the membership ops are taken: they are how an
  operator recovers the group.

The flag clears when a fresh control-plane proof returns the cache to
Fresh or Cached. There are no named fallback sub-states, no demotion
timers, no recampaign backoff, and no vote annotations — elections
proceed normally while the flag is set.

---

## Leader and follower lifecycle

Roles follow standard Raft: follower, candidate (pre-vote first, then
a real election), leader. Election timing, vote rules, the
current-term no-op fence, and conflict repair are described in
[replication.md](replication.md#elections-and-pre-vote).

Two flags modify a node's participation:

- **Learner mode** — set when a committed configuration change removes
  the node from the voter set. A learner never starts elections, but
  keeps replicating so it can rejoin promptly if re-added. It answers
  vote requests like any replica; the candidate counts the vote only if
  the configuration it holds names the node.
- **Frozen** — set by `ADMIN_OP_FREEZE`. Client proposals are dropped;
  admin ops are still taken, so the `THAW` that lifts the freeze can
  itself commit. The freeze is part of the group's configuration,
  kept in raft's metadata and in every snapshot, so neither a restart nor
  compaction lifts it. A second `FREEZE` or `THAW` is refused (409) while
  a change to the configuration is still uncommitted.

Followers serve linearizable reads through follower ReadIndex: the
read is forwarded to the leader for a read index and released once the
follower has applied through it (see
[replication.md](replication.md#read-gate-predicate)). A follower with
no known leader, or whose leader or term changes while the read is
outstanding, refuses the read retryably; it never answers from its own
commit index alone.

---

## Admin operations

Admin commands enter through the operations module
(`modules/app/operations/admin.rs`): HTTP `POST /admin/<op>` is
admitted by the rbac component and handed to the admin component as
`[conn_id][partition][op_code][op_body]`. A command byte-identical to its
immediate predecessor, for the same partition, within a 2 s window is
collapsed as `ADMIN_STATUS_DUPLICATE`; that in-memory retransmit dedup is
the only idempotency window, and the supported op set is
double-apply-safe by construction.

A command acts on one partition, because each is its own raft group with
its own leader, members and log. A node that hosts one partition takes a
command that names none; a node that hosts several answers it
`ADMIN_STATUS_PARTITION_UNNAMED`, as does one whose partitions have not
reported yet, and does nothing. A partition the node does not host is
`ADMIN_STATUS_PARTITION_UNKNOWN`. The node knows its partitions from
`consensus.partition_state`, so a graph that leaves that edge out must
name the partition in every command.

No command covers several partitions: one could take it and the next
refuse. `clustor <verb> --partition all` sends one to each and reports each
outcome. Inside a graph, a sender that waits for no answer
(`ADMIN_CONN_NONE`) may name `ADMIN_PARTITION_ALL`, as `peer_router` does
to have a new learner added to every group.

Supported ops and their routes:

| Op | Route | Effect |
|---|---|---|
| `FREEZE` / `THAW` | `consensus`, replicated and applied at commit | Sets / clears the proposal-drop flag on every replica. A follower forwards the op to the leader. `OK` means the asked node has applied it |
| `DURABILITY_MODE` | `consensus`, replicated as above | Records the requested mode in the log and changes nothing (see [Durability modes](#durability-modes)); a byte other than strict / group_fsync / relaxed is `REJECTED` |
| `TRANSFER_LEADER` | `consensus`, on the leader | The leader holds new writes, waits until the target has its whole log, then sends it `MSG_TIMEOUT_NOW`; the target campaigns at once, without a pre-vote. The leader leads until the target's term deposes it. If that has not happened within `election_timeout_ms` it gives up and takes writes again, so `OK` means the transfer began: read `/status` to see who leads. The target must be a current voter other than the leader (replica 0 included), at most `catchup_lag_max` entries behind, else `REJECTED`. A follower forwards the op to the leader |
| `SNAPSHOT` | `consensus`, on the asked node; it sends `MSG_SNAPSHOT_TRIGGER` on the replicator's `snapshot_request` port | Durability captures this node's snapshot at its WAL high-water, as a rotation does. `OK` means the trigger is owed to durability, not that the snapshot has landed (one already in flight defers it). `UNSUPPORTED` where the graph does not wire `snapshot_request` |
| `ADD_VOTER` / `REMOVE_VOTER` | `consensus`, on the leader | A follower forwards the op to the leader, which queues a `CONFIG_CHANGE_OP_JOINT` entry so the transition itself travels through the log. A promotion must name an existing, caught-up learner, and only one transition may be in flight (see [membership](#membership-changes-and-joint-consensus)) |
| `ADD_LEARNER` / `REMOVE_LEARNER` | `consensus`, on the leader | Adds or drops a non-voting replica that receives the log but counts toward no quorum |
| Migration / placement / tenant-quota / shard-map ops | Controller envelope on `admin.out_migration` | Handed to the control-plane controller, which owns the durable migration state machine; refused when no controller is wired |

A leader holds one replicated op at a time while it waits to append it,
and refuses a second (`REJECTED`). Outcomes ride `MSG_ADMIN_APPLIED` back through the admin
component, which answers the originating connection with
`MSG_ADMIN_RESPONSE`, or, for an HTTP-origin command, the waiting
`POST /admin/<op>` exchange (see
[errors.md](errors.md#http-status-behaviour)).

---

## Snapshot lifecycle

Snapshots are per-partition and manifest-plus-body
(`modules/app/durability/snapshot.rs`).

**Triggers.** The WAL fires a trigger at every segment rotation; an
external `trigger` port accepts `MSG_SNAPSHOT_TRIGGER` from admin
tooling or coordinators; and the replicator requests an install
(`MSG_SNAPSHOT_INSTALL_REQUEST`) when a follower's `next_index` falls
below the leader's WAL retention floor. That request is held open per
follower for `SNAPSHOT_REQUEST_HOLD` steps: the follower's read-backs
pause while it stands, a successful ack releases it, and the hold
expiring re-raises it, so an unreachable follower costs one routed
manifest per hold rather than one per step. The request carries the
leader's term and commit index, and durability answers at that index: a
follower adopts whatever index it installs as committed, while a
manifest marks only the log position a rotation reached, which can run
ahead of commit and later be rewritten. The frame names the term the WAL
holds for the entry there, so the follower's log matching succeeds at the
next append. The WAL answers that term from its entry-location ring while
the index is in it and from its term-boundary table once it is not: the
table holds the first index of each of the last `TERM_BOUNDARIES` terms,
and a term changes only at an election, so a commit index any distance
behind the append edge resolves. A log that starts after a snapshot has no
entry there, and the snapshot's own term answers. Any other unknown term
ships nothing and counts as `installs_unresolved` until commit moves. A
snapshot carrying application state is at an applied index and needs no
clamp. A snapshot is sent only in answer to a request, never pushed. Every trigger passes the
retention-floor gate: a snapshot at index *n* implies compaction below
*n*, so any registered consumer floor still below *n* defers the
trigger.

**Capture.** With an application state machine wired, the engine
requests a state export (`MSG_APP_SNAPSHOT_REQUEST`) and accumulates
the body chunks strictly in order; the body's own `(term, index)` is
authoritative, since the application may have applied past the
trigger. Each request carries an id that the chunks echo, so the tail of a
capture given up on is never taken for the next. A silent application is
bounded by a capture timeout (two seconds without a chunk), so a wedged
consumer costs one rotation's snapshot, not all of them. Partitions hosted
together take turns, one capture at a time
([consumer_facade.md](consumer_facade.md#several-partitions)).

A snapshot without state, in a graph that feeds an application from
`committed_entries`, trims nothing: the log is then the only copy of that
application's state.

**Persist.** The snapshot file carries a magic header, `(term, index)`
metadata, the `dek_epoch`, the body, a body CRC32C, and an end magic —
written sequentially with one trailing fsync, so it is crash-atomic
without a rename. Filenames are index-keyed and monotone. The manifest
authorisation port (`durability.manifest_auth`) broadcasts the durable
manifest to peers.

**Install transfer.** Leaders stream `MSG_INSTALL_SNAPSHOT` chunks —
a 36-byte header `[term][last_included_index][last_included_term]
[offset][done][membership]` followed by up to 4 KiB of data, at the
committed point described under triggers — which the follower
accumulates strictly in order; a gap or oversize aborts the attempt
and waits for the leader to restart it. On `done`, the follower
durably persists the snapshot before signalling
`MSG_SNAPSHOT_INSTALLED`; a failed persist withholds the signal so
consensus never trusts a torn body. On receiving the signal, raft
fast-forwards its log state to the snapshot point, resets the apply
pipeline, and emits the WAL compaction floor
([replication.md](replication.md#compaction)). There are no bandwidth
budgets, size targets, or manifest signing.

---

## Membership changes and joint consensus

Union quorum holds on both sides of the substrate. The joint state
machine lives in `consensus`'s raft component
(`CONFIG_CHANGE_OP_JOINT`/`_NEW`, voter-set overlay, auto-`C_new` on
commit), and the voter-set update reaches its commit component in the
step raft publishes the configuration. `durability`'s ledger has no
configuration of its own: raft hands it the same voter sets, with the
site map, as `MSG_QUORUM_CONFIG` on the entry stream, ahead of any entry
written after the change, and the ledger applies the same rule — the
minimum of the two medians while the joint config is active — so an
index counts as durable only once a majority of EACH configuration has
fsynced it. Raft publishes its configuration at boot and after loading
its metadata as well, and until the ledger has one nothing is durable.
The gates are `tests/union_quorum.rs` and `tests/raft_fault_matrix.rs`.

What the implemented state machine does when a configuration entry
commits (`modules/app/consensus/raft.rs`):

- **`CONFIG_CHANGE_OP_JOINT`** enters the joint phase: the current
  voter set is kept and the new set is layered as a joint overlay.
  From that step on, elections, ReadIndex probes, and the commit
  tracker's quorum all require majorities of **both** sets (the commit
  tracker takes the minimum of the two medians). The leader
  automatically queues the matching `C_new` entry, which is emitted in
  its own clean log slot on a subsequent tick.
- **`CONFIG_CHANGE_OP_NEW`** exits the joint phase: the new set
  becomes current and the overlay clears. A node absent from the new
  set steps down if it was leader and enters learner mode — no
  elections, no vote grants — and leaves learner mode again if a later
  change re-adds it.
- **`CONFIG_CHANGE_OP_LEARNER`** sets the learner set: replicas that
  receive the log and count toward no quorum. A replica named as a voter,
  current or joint, is never also a learner.
- **`CONFIG_CHANGE_OP_FORCE`** records a [forced
  reconfiguration](#forced-reconfiguration): its set becomes the voters,
  with no joint phase and no learners, and a new cluster epoch opens. A
  second one for the same epoch changes nothing.

Under a multi-site map (`site_map`, `min_sites`) each of those
majorities must also span `min_sites` sites — both configurations, in
commit, durability, elections and ReadIndex alike
([multi_site.md](multi_site.md)).

A membership or admin entry is recognised by the bytes it begins with
([wire.md](wire.md#log-entries)), and only `consensus` writes one: a
proposal that begins so is refused `RESERVED` at every port.

Every op's body carries the COMPLETE id set rather than a delta, so
replaying an entry lands the configuration it names instead of applying
a change twice.

A configuration lives in the log, which compaction retires, so both
snapshot records carry the configuration as of their index: a replica
rebuilt from a snapshot knows the voter set without the entries that
named it. A leader that takes over mid-change learns the joint set the
same way.

Vote responses and probe confirmations from nodes outside the active
voter set(s) never move a tally — the guard against an ex-voter's
ballot electing a second leader after a downsize. A voter joins only
as a learner that has answered the leader and caught up to within
`catchup_lag_max` of its tip; one change is in flight at a time; and under a multi-site
map a change whose new voters span fewer than `min_sites` sites is
refused ([multi_site.md](multi_site.md)). There is no finalise window
or rollback entry: the joint entry commits under both configurations
and C_new follows it.

### Forced reconfiguration

When a majority of voters is lost for good, nothing the group can commit
would let it go on: a change of voters needs the voters. `clustor
force-group` does it from outside. On one stopped survivor it writes a
metadata record that names that replica the only voter, at a term above any
it knew, in the next **cluster epoch**. The replica then:

1. leads alone and commits every entry its log holds, including any the old
   group had not committed;
2. appends a `CONFIG_CHANGE_OP_FORCE` entry as its first change, so that
   whoever replays the log learns of it;
3. takes new members as usual.

Entries only the lost replicas held are gone, acknowledged or not. That is
the price, and why a majority that can still be recovered should be.

The cluster epoch keeps the two groups apart. Every raft record carries it
and a receiver drops any but its own, so another replica of the old group
that comes back, even with others enough for a majority, cannot mix with
the new one. It can still lead its own old group, which is why its store
must be wiped before it runs. With an empty log it joins the new epoch
([wire](wire.md#raft-rpcs-0x010x0e)).

`raft_cluster_epoch` shows the epoch. `raft_epoch_refused` and
`repl_epoch_refused` count dropped records, and one that climbs means a
replica from before is still running. The steps are in
[operating](../guides/operating.md#a-majority-is-gone-for-good).

---

## Disk full

Compaction needs a snapshot and a snapshot needs disk, so a WAL that
fills its disk cannot free it alone. The WAL keeps a **reserve** for
this (`modules/app/durability/wal_reserve.rs`): a preallocated file,
`<wal_dir>/p<NNNN>_reserve` (`<pp>RSRV.WAL` at the FS root), made at boot
and kept at `max(disk_reserve_bytes, 1 MiB, 2 × last snapshot body)`.

When a segment write or a fixed-segment preallocation answers
`NO_SPACE` the WAL logs `[wal] disk full` once and keeps retrying, and
the durability composite:

1. unlinks the reserve (`[wal] reserve released`) and holds the WAL:
   no segment is opened and no batch written, so the freed space goes to
   the snapshot, not back to the log;
2. triggers a snapshot each second until one lands (no rotation comes
   to fire one while appends are held); the snapshot lets consensus
   compact the WAL, and compaction requests are taken even with the
   write pipeline stuck or the segment closed;
3. makes the reserve again once a snapshot has landed, or after 10 s
   with nothing new to snapshot, retrying each second while there is
   no room for it;
4. releases the hold only once the reserve is back. The held write
   lands and the WAL logs `[wal] disk space back`.

What frees space is retiring whole segments below the snapshot, over
`consensus.log_maintenance → durability.compact_before`. A graph without
that edge never retires one: its log grows until the disk is full and then
stays full. The live segment, and the one holding the snapshot's last
entry, are never retired, so a disk that fills while the log is a single
segment waits for space to be freed from outside, and carries on when it
is.

A truncation that arrives meanwhile is parked, with the control
channel behind it, until space is back: it needs a quiet pipeline and
an open segment, and space failures leave neither.

Consensus hears the state as `MSG_WAL_NO_SPACE` on the `flushed` edge
(on each change, and each second while full). A full **leader** refuses
tagged writes `CLIENT_REJECT_NO_SPACE`, its own and forwarded ones
(HTTP `/propose` answers 507), and takes no untagged ones, which are dropped
and counted once they have waited out the stall limit
([replication.md](replication.md)). A full follower keeps forwarding; its leader's
disk takes the write. A full leader does not step down: its own durable
index gates commit, so the group stalls for writes until it recovers.

A provider without `PREALLOCATE` keeps no reserve (`[wal] reserve
unsupported`) and holds nothing; the snapshot re-trigger still runs.
Gauges: `wal_no_space`, `wal_reserve_present`, `wal_reserve_bytes`,
counter `wal_reserve_releases`, and `snap_last_bytes`.
