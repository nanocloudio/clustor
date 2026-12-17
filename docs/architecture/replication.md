# Replication and Read Safety

The replication loop as implemented — elections, log replication and
conflict repair, the quorum-fsync durability path, the read gate, flow
control, and compaction. [lifecycle.md](lifecycle.md) covers the states
a replica passes through; [concepts.md](concepts.md) defines the
vocabulary; [wire.md](wire.md) defines the byte shapes. Everything
here is grounded in the `consensus`, `durability`, and `admission` sources.

## Table of Contents

1. [Elections and pre-vote](#elections-and-pre-vote)
2. [Log replication and conflict repair](#log-replication-and-conflict-repair)
3. [Durability and the quorum-fsync path](#durability-and-the-quorum-fsync-path)
4. [Agreement without durability](#agreement-without-durability)
5. [ACK contract](#ack-contract)
6. [Read gate predicate](#read-gate-predicate)
7. [Flow control](#flow-control)
8. [Compaction](#compaction)

---

## Elections and pre-vote

The election timeout is a single configured value, `election_timeout_ms`
(default 1000 ms), not a range. Every deadline adds random jitter of up
to roughly half the timeout (`raft::election_deadline`), mixed from the
time, the node's `self_id` and the group's partition so that replicas
drawing at the same millisecond do not keep drawing alike. Heartbeats fire every `heartbeat_interval_ms`
(default 150 ms); the shipped configs set 150. Both parameters live in
`modules/app/consensus/mod.rs`.

When a follower's deadline expires it starts a **pre-vote** round: it
becomes a candidate but does not bump `current_term` or persist a vote.
Pre-vote requests carry `current_term + 1`; peers answer without
adopting the term or recording a ballot, granting whenever the
candidate's log is at least as up to date as their own. Only when the
pre-vote gathers a majority does the candidate start the real election
— incrementing the term, voting for itself, and persisting
`(current_term, voted_for)` to the raft metadata file before any
request leaves the node.

Vote-grant rules (`raft::handle_vote_request`): the request's term must
be at least the local term, the node must not have voted for someone
else this term (pre-votes are exempt), the candidate's log must be at
least as up to date. The granter need not count itself a voter: a
leader that has just removed itself, or a learner whose promotion is
still joint, may be one of the majority the candidate needs. Who counts
is the candidate's to judge. Real-vote responses count only when they
echo the candidate's exact term, and only ballots from the voter set the
candidate holds (both sets while its configuration is joint) move the
tally.

A group whose voters span sites counts every tally above — pre-vote,
vote, ReadIndex and the commit tracker's — as a majority that also spans
`min_sites` distinct sites ([multi_site.md](multi_site.md)); a flat
group (one site, or `min_sites: 1`) is the plain majority described here.

On winning, the leader appends a current-term no-op entry and arms a
**term fence** in the commit tracker: until the no-op itself has
quorum, the commit index may not advance by counting replicas —
prior-term entries commit only transitively (the Raft figure-8 rule).
It also sends an immediate heartbeat.

`ADMIN_OP_TRANSFER_LEADER` makes the leader hold new writes until the
target has its whole log, then send it `MSG_TIMEOUT_NOW`. The target starts
a real election at once: a pre-vote would be refused by every replica that
still hears the leader. The leader leads until the target's term deposes
it, and takes writes again if that has not happened within one election
timeout.

A leader no quorum has answered for one election timeout leaves office
(`[raft] quorum lost`, counter `raft_quorum_losses`). It is judged by the
rule that elected it: both sets of a joint configuration, enough sites,
learners not counted. Any answer to an AppendEntries counts, a refusal or
`busy` included, so a leader with slow followers stays. The term, the vote
and the log are kept. What it had appended may still commit under the next
leader, so nothing is said about it; an entry the WAL has not taken is refused
`NOT_LEADER`. A leader that was itself paused starts its count again.

There is no lease mechanism and no RTT-adaptive timeout: leadership changes
are driven entirely by election timeouts, higher terms, a lost quorum, and
explicit transfer.

---

## Log replication and conflict repair

Each proposal, at most `MAX_ENTRY_BODY` (2048) bytes, becomes one WAL
entry. Readers tell what an entry is by how it begins
([wire.md](wire.md#log-entries)), so two are never joined. An entry the WAL
cannot take yet is held, alone, and nothing is appended behind it. Two more
backpressure gates hold proposal intake: the log may not run more than
48 entries ahead of the commit index (`MAX_UNCOMMITTED_INFLIGHT`), and
not more than 256 entries ahead of the node's own durable index
(`MAX_WAL_UNACKED`). When either gate closes, proposals queue upstream
in their channels and the admission throttle backpressures.

**A partition that takes nothing.** Groups hosted by one instance share its
proposal channels, so one that has stopped taking proposals is in the way of
the others. It may hold the head of a channel for two election timeouts
(`STALL_TIMEOUTS`), which an ordinary election is well inside. After that
its tagged proposals are refused as they arrive, `NOT_LEADER` with no leader
known and `THROTTLED` otherwise, until it takes one again (counter
`raft_proposals_stalled`). None of them was appended or forwarded. The log
says `[raft] proposals stalled p=<partition> tagged=<0|1>` once per stall.
An instance that hosts one partition does the same, so the router in front
of it is not held either.

Untagged proposals have no answer to give, so past the same limit they are
dropped and counted (`raft_proposals_dropped_stalled`, and
`untagged_dropped=` on `[raft] eng`): those already waiting, and those that
arrive until the partition takes proposals again. The limit runs from the
first one that waits, and covers every reason a replica takes none: no
leader, a leader that cannot commit, a full disk, a log still replaying, or a
follower that does not relay (`forward_proposals` off). A partition that
takes any proposal at all within the limit is busy, not stalled, and drops
none.

The replicator ships one entry per AppendEntries RPC, each carrying
`(prev_log_index, prev_log_term)` for log matching. Followers apply
the frame in strict order:

1. **Stale term** — reject.
2. **Gap** (`prev_log_index > last_log_index`) — NACK; the response
   carries the follower's real `last_log_index` so the leader backs
   `next_index` up in one step instead of decrementing.
3. **Term conflict at `prev_log_index`** — request a truncation back to
   `prev_log_index − 1` and NACK. The request goes to the WAL as
   `MSG_WAL_TRUNCATE_AFTER`, carrying a correlation id. The WAL rewinds
   its write cursor to the end of the kept entry's frame, writes a
   zero-length terminator so replay never resurrects the discarded
   suffix, fsyncs, retires every segment file above the keep point, and
   only then publishes its own high-water and answers
   `MSG_WAL_TRUNCATE_ACK` (`modules/app/durability/wal.rs`). The WAL
   finds the kept entry's frame in its entry-location ring while that
   still covers it; a keep point below the ring is located on disk by
   the same paced segment walk that serves old entry requests, opened
   at the segment the WAL's segment-start table names, with the
   truncation parked until the walk answers. Only an entry in no
   durable segment refuses the truncation, as that log cannot hold what
   the requester keeps.

   The follower keeps its old tip until that ack arrives. While the
   truncation is outstanding it answers every AppendEntries `busy`,
   proposes nothing, and stands for no election: until the WAL has
   actually made room, a replacement suffix appended here would sit
   above a suffix the WAL can still replay at the same indices. A
   request the control channel could not take is re-sent every step, so
   backpressure delays the truncation without cancelling it, and a WAL
   answer of "not durable" leaves the previous tip in force and retries.
   Failure and retry are idempotent on both sides.
4. **Retransmit** of an index already held with a matching term —
   acknowledged without re-appending.
5. **Clean append** — contiguity is enforced (`entry_index` must be
   exactly `last_log_index + 1`), oversize bodies are rejected, and
   the entry is written to the WAL channel before the follower's log
   state advances. If the WAL channel is full the follower answers
   `busy`, and the leader retries the same entry rather than entering
   log repair.

A frame that agrees proves the log equal through its entry, or through
`prev_log_index` for a heartbeat, and no further. The follower's tip may
still end in entries an earlier leader never shared, so three things
stop at what this term's leader has compared (or at the commit index, if
that is higher): how far the follower commits, the index it
acknowledges, and the durable index it reports. Comparisons do not carry
from one term to the next. On the leader's side, taking office clears
every match index and every fsync report gathered in an earlier
leadership, and an answer from an earlier term is ignored.

Only the uncommitted tail can diverge, so followers keep a small
(index → term) ring for conflict checks; indices at or below the
commit index are trusted to match.

Followers that miss entry bodies (post-restart, or a fan-out gap)
refetch them from the WAL by index over the
`entry_request`/`entry_reply` channel pair. Each in-flight refetch
keeps a stable `request_id` until its reply arrives or a TTL expires —
the table is keyed by `(peer, index)` and capped, so retries never
invalidate a reply already in transit.

---

<a id="ledger-ordering-and-replay"></a>
## Durability and the quorum-fsync path

Ground truth for durability is the WAL frame contract
(`modules/common/wal_frame.rs`): each entry is stored as
`[entry_len: u32 LE][crc32c: u32 LE][payload]`, where the CRC32C
(Castagnoli) covers the payload only, the payload begins with a
16-byte `[term][index]` prologue, and the body after the prologue is
capped at 2048 bytes. A frame whose length field is zero, over the
cap, or running past the readable region is torn; replay stops at the
first torn or corrupt frame and everything before it is the durable
prefix. There is no sidecar durability log and no per-entry durability
record — the WAL frames plus the acknowledgement flow below are the
whole mechanism.

The flow, leader side:

1. The WAL persists the entry (per-entry fsync, or group-fsync
   batching — see [lifecycle.md](lifecycle.md#durability-modes)) and,
   once the covering fsync completes, reports its durable high-water:
   in-module to the durability ledger, and to consensus on the
   `flushed` port so the node tracks its own
   `local_wal_durable_index`.
2. Followers stamp into every AppendEntriesResponse their
   `local_wal_durable_index`, capped at what the leader has compared. The leader's replicator forwards each
   advance as a synthesised `MSG_FSYNC_ACK` to the durability module's
   `ack` port.
3. The **ledger** (`modules/app/durability/ledger.rs`) is an in-memory
   quorum tracker: a per-replica array of durable indices. When any
   slot advances it recomputes the quorum-durable index (the median
   over the voter count) and, on an advance, emits
   `MSG_DURABILITY_PROOF` — a leader-side artefact, since followers
   only ever see their own slot move.
4. The commit tracker (`modules/app/consensus/commit.rs`) consumes the
   proof as its `durable_index` and computes the commit index as
   `min(quorum match index, durable_index)` in the strict and
   group_fsync modes. In relaxed mode the durable-index clamp is
   dropped and the quorum match index commits directly; because the
   leader's own slot in the match array is otherwise fed by durability
   proofs, relaxed mode seeds it from the leader's log tip each step:
   with no barrier to wait for, "self has the entry" is exactly "self
   appended the entry". The current-term fence from the election no-op
   applies in every mode.

<a id="commit-visibility-modes"></a>
There are no named commit-visibility modes: what a read can observe is
fixed by the durability mode's commit gating above, and linearizable
reads are additionally fenced by the read gate below.

The ledger pairs each proof's index with a term bound derived from the
supporting replicas' ack terms, so a proof never names a term ahead of
its index. A proof that cannot be delivered because the channel is
momentarily full is latched and retried every step — deferred, never
dropped.

---

<a id="agreement-without-durability"></a>
## Agreement without durability

Raft gives two separable guarantees: **agreement** (a single leader,
one ordered log, entries applied identically on every replica) and
**durability** (agreed state survives restarts). Everything above this
section builds the second on top of the first; the first also stands
alone, and clustor composes it as a declared posture rather than a
degraded mode.

An agreement-only node combines three settings:

- the durability module's `volatile` variant: entry retention is
  in-memory, the ledger component is compiled out, and the `ack` /
  `quorum_durable` ports are structurally absent, so the composition
  *cannot* emit a durability proof (a graph that expects one fails
  validation rather than running against fabricated acks);
- the consensus module's `durability_mode: relaxed`: commit is the
  quorum match index, with the leader's own match seeded from its log
  tip (there is no barrier to wait for);
- the consensus module's `persist_meta: none`: no term/vote metadata
  is read or written; the FS contract goes unused.

What the composition guarantees: **committed means replicated in
memory on a quorum of live voters.** Consequences, stated plainly:

- A single node that restarts rejoins with the same identity and an
  empty log, and is rebuilt from the cluster. The in-memory log serves
  random-access refetch only for the most recent
  `VOLATILE_RETENTION_SLOTS` entry bodies (256 — see the
  [limit register](limit_register.md)); a replica further behind (a
  restarted node is the extreme case) is caught up by snapshot
  install, so agreement-only graphs must wire the consensus
  snapshot-request edge to the durability module's install input.
  That window is also what the posture costs in RAM: the retained
  bodies dominate the WAL's module state, so it is the number to move
  when trading refetch reach against footprint on a constrained node.
- A node with no stable term or vote could, in principle, vote twice
  in an election that spans its restart. Two mitigations narrow the
  window: for one election timeout after boot the node grants no real
  votes and starts no elections (skipped when it is the only voter;
  pre-vote traffic, which confers no quorum right, is unaffected), and
  it refuses grants in any term at or below the highest term it has
  heard from a leader since boot. These are mitigations, not proofs;
  the provable form, rejoining as a non-voting learner and being
  re-admitted through a membership change, is a design target, not
  wired.
- Simultaneous restart of a quorum of voters can elect an empty-log
  leader and discard all prior committed state, even when a
  surviving minority node still holds every entry. Such a survivor
  holds applied state the new cluster will never re-issue and must be
  restarted as well. Membership changes are forgotten along with the
  log, so a removed node that restarts believes its configured voter
  set again: live nodes discount its ballots, but restarted nodes
  cannot.

Three invariants hold across the layers: acknowledgements on
`flushed` mean replicated-volatile, the readiness signal carries no
durability claim, and a disk composition never falls back to memory.
A hard storage failure there holds the log (appends go unacknowledged
and the proposer backpressures) instead of acknowledging what was
never persisted.

---

## ACK contract

A client acknowledgement is emitted only after the entry's index has
passed the commit tracker — which, in the strict and group_fsync
modes, requires both a replication quorum (match indices) and a
durability quorum (fsync acknowledgements) at or past the entry. An
acknowledged write therefore survives any single-node loss and is
physically fsynced on a quorum of replicas. In relaxed mode the
durability half of the gate is waived and the acknowledgement promises
replication only.

The current-term fence preserves the standard Raft rule: a fresh
leader acknowledges nothing until an entry of its own term has
committed, so majority-replicated entries inherited from a predecessor
are never counted directly.

There is no client-supplied idempotency key. The only idempotency
window in the system is the admin path's retransmit dedup: an admin
command byte-identical to its immediate predecessor within a 2 s
window is answered `ADMIN_STATUS_DUPLICATE` without a second apply
(`modules/app/operations/admin.rs`). Ordinary client writes that are
retried produce distinct entries; deduplication is the consumer's
responsibility.

---

## Read gate predicate

Linearizable reads are served through a strict ReadIndex path plus a
control-plane freshness permit.

**ReadIndex probes.** A read submission (`MSG_CLIENT_READ_REQUEST`)
causes the apply component to issue a probe request to raft (seam E7).
The leader snapshots its commit index, then broadcasts
`MSG_READ_INDEX_PROBE` to its peers; each peer answers
`MSG_READ_INDEX_PROBE_RESP` if the probe's term is at least its own
(stepping down if higher). When a majority of the active voter set —
both sets while a joint configuration is active — confirms, raft
replies to apply with the snapshotted commit index as the read's
linearization point. This confirms leadership at submission time, so a
partitioned former leader cannot serve a stale answer. A leader starts
no round until its current-term no-op has committed: before that its
commit index can trail entries the previous leader acknowledged, so the
read waits (inside its deadline) rather than answering below them. A
probe that fails to reach majority within 1500 ms, or whose leader
steps down or changes term first, is answered unconfirmed and the read
is rejected with `CLIENT_REJECT_FALLBACK`. On a single-node cluster the
leader is its own majority and confirms immediately. Every read waits on
a probe: apply takes a read off its channel only when the probe queue has
room for it, and raft takes a probe only while it can owe its reply
(`PROBE_REPLIES_OWED_MAX`), holding replies the eight-slot reply queue
cannot take in a backlog — so a full queue is backpressure to the reader,
and no confirmation or refusal is ever dropped.

**Follower ReadIndex.** A follower that knows the leader of its term
serves linearizable reads too. Raft forwards the read to the leader as
`MSG_READ_INDEX_REQ` `[read_id][term][origin]`; the leader runs the
same confirm round and answers `MSG_READ_INDEX_RESP`
`[read_id][term][read_index][granted]` with the commit index it held
when the request arrived. The follower honours a grant only while it
is still a follower of that leader in that term, then arms the read at
`read_index`: apply releases it once this replica has applied through
it, so the read observes every write acknowledged before it was
submitted. Everything else is a retryable refusal, never a stale
answer: a leader that does not lead the asked term refuses at once; an
answer from a deposed leader, a term or leader change while the read
is outstanding, a follower with no known leader, and a round that does
not complete within 1500 ms (a partition) all reject the read with
`CLIENT_REJECT_FALLBACK`.

**Follower writes.** A response-owed write (a tagged proposal — the
gateway's client writes, the directory's commands) that lands on a
follower is forwarded to the leader of the follower's term as
`MSG_PROPOSAL_FORWARD_TAGGED` `[origin][fwd_id][term][body]`, so a client
of any member writes as it would on the leader. Only the leader of that
term appends it, at most once; it answers `MSG_PROPOSAL_ASSIGNED_REMOTE`
with the `(wal_index, term)` it appended at, and the follower re-emits
that to its proposer as the `MSG_PROPOSAL_ASSIGNED` it would have had on
the leader — the gateway then answers the client when the entry applies
on the follower, or refuses it NOT_LEADER if another term's entry took
that position. The leader records every answer per origin
(`FWD_WINDOW` per replica), so a lost answer is recovered by a status
query (the same id, empty body) to that leader, deposed or not: it
answers from its record for every term it led since it booted, and
tombstones an id it never saw so a late copy can never append. The
follower never proposes a write to a second leader. Refusals reach the
proposer as `MSG_PROPOSAL_REFUSED` on `proposal_assigned`: `NOT_LEADER`
(no leader within `NO_LEADER_HOLD_MS`, 8 s or two election timeouts, or the node asked no longer led
the term), `THROTTLED` (leader backpressure), `FALLBACK` (frozen or
strict fallback), `TOO_LARGE` — all never appended — and
`OUTCOME_UNKNOWN` when no node that led the term could answer within
`FWD_DEADLINE_MS` (4 s). At most `FWD_WINDOW` (16) writes are in flight
per follower and group; the rest wait on their channel. Untagged
(fire-and-forget) proposals are relayed only with consensus's
`forward_proposals` param on; a follower without it drops them past the stall
limit, unless it wins office first. A relay lost on the way, or that the
leader could not append, is counted on the node that lost it
(`raft_forwards_dropped`).

**Permits.** The admission module's proof cache classifies
control-plane proof age into Fresh / Cached / Stale / Expired
(`modules/app/admission/proof_cache.rs`). While the state is Fresh or
Cached, the read-gate component emits a standing `MSG_READ_PERMIT`
each step (`modules/app/admission/read_gate.rs`); Stale and Expired
stop the flow and simultaneously raise the strict-fallback signal (see
[lifecycle.md](lifecycle.md#strict-fallback-and-the-read-gate)).

A queued read becomes ready when the apply index has reached its
confirmed commit index **and** a permit has been observed within the
last 3 s. Reads still queued after 5 s are rejected with
`CLIENT_REJECT_FALLBACK`. The response body is empty — the substrate
guarantees only that the linearization point was reached; state-machine
consumers answer from their replicated state. Library consumers mirror
the same predicate via `ReadGateInputs::can_read` in
`modules/common/replica_facade.rs`: no strict fallback, cache Fresh or
Cached, and commit index equal to durable index.

---

## Flow control

Admission moves a credit pool by the lag a leader reports
(`modules/app/admission/flow.rs`, arithmetic in
`modules/common/lag_shape.rs`), and the gateway's throttle spends it. The
caps are `entry_credit_max` (4096) and `byte_credit_max_kib` (64).

**The signal.** Every 50 ms a leader with lag sends `MSG_LAG_SIGNAL` on
`lag_signal`: the worst over the groups it leads of

- *replication lag*: its log tip less a follower's acknowledged index. Only
  a voter heard from within three heartbeats and at most 16,384 entries
  behind counts. A follower that is gone, or is catching up from the WAL or
  by an install, does not slow clients;
- *durability lag*: its log tip less the higher of the durable and commit
  indexes. Not measured in `relaxed`.

Silence means no lag.

**The controller.** Each `sample_period_ms` (100) a PID step moves the pool
by the distance between the lag and `lag_target` (1024 entries). Above the
target the pool shrinks, below it the pool grows back to its cap. It never
falls below 1/64 of the cap (at least one entry, and 4 KiB for bytes), so a
slow follower slows intake and cannot stop it.

**What is published.**

- **Absolute-pool** (default): the pool is the grant, with bytes in
  proportion.
- **Rate-based** (`entry_rate_per_sec > 0`): the pool scales the configured
  rate. Sub-credit remainders carry, so the long-run rate is exact. Bytes are
  granted in full.

Only the leader measures lag, so only the gateway beside it is slowed.
Proposals a follower relays to the leader are bounded by raft's
uncommitted-inflight and WAL-unacked gates instead.

The gauges `lag`, `entry_credits` and `byte_credits` (admission) and
`follower_lag` (one per follower, on the leader) show the loop at work.

---

<a id="compaction-floor"></a>
## Compaction

Compaction is snapshot-driven and floor-bounded. On each WAL segment
rotation the WAL emits `MSG_SNAPSHOT_TRIGGER` at the rotation-time
high-water; the snapshot is always taken — it is state, and state is
always safe to capture. Once it is durably installed,
`MSG_SNAPSHOT_INSTALLED` reaches raft, which emits
`MSG_WAL_COMPACT_BEFORE` clamped to the commit index, once apply is past
it: after a boot the log is committed long before apply has read it back
from the WAL.

What a floor protects is the ENTRIES, so the floors are applied where
entries are retired: `wal::compact_before` clamps the trim point to the
lowest floor it holds. Two kinds arrive. The commit tracker publishes
`min(match index over the active voter set)` as `MSG_COMPACTION_FLOOR`
on `log_maintenance`, so retirement never outruns what the slowest
voter has replicated. A voter that is down still counts: the leader keeps
its log from that voter's last position until it returns or is removed
from the group, so retire a voter that is not coming back. A node that
stops leading releases its floor. Every frame on `log_maintenance` is
partitioned, and durability routes it to the slot that hosts the group. An application publishes its own floors on the
`retention_floor` port — a Kafka retention window is the lowest raft
index a consumer inside the window can still ask for — one per kpg
(a consumer-side partition group, whose id the substrate treats as
opaque), partitioned per raft group. `wal_compact_floored` counts
trims a floor pulled below the snapshot, and `wal_refetch_headroom` says
how close a lagging peer's refetches have come to the oldest entry held; a floor table that overflows
fails closed and retires nothing.

The WAL applies the trim conservatively
(`modules/app/durability/wal.rs`): only whole segments every one of
whose entries lies below the trim point are deleted, the boundary
segment is always kept, and the live write segment is never touched.
The segment floor is durably persisted to a sidecar file **before** the
first unlink, so replay after a crash mid-compaction still finds the
surviving log; unlinks are paced a few per step. Entries below the
snapshot but above a floor stay on disk and are served by the cold-read
segment scan. The sidecar also records the segment holding the latest
snapshot's index, and boot replay starts THERE: raft needs its log only
from the snapshot on, so the retained segments below are walked by the
scan on demand rather than by every restart. There is no separate
compaction-floor computation beyond this — the floors, the commit clamp,
and the whole-segment rule are the entire policy.
