# Consumer Facade (`replica_facade`)

The module graph at [modules.md](modules.md)
expresses clustor as a set of cooperative modules connected by
mailbox channels. Downstream consumers — Loam, Lattice, future
siblings — attach their own fluxor module to a small set of those
ports and exchange messages using the wire envelopes defined in
`modules/common/wire.rs`.

This document is the typed-Rust contract for that attachment.
The implementation-agnostic primitive enumeration ("what the
substrate guarantees, regardless of provider") lives in
[substrate_capability_surface.md](substrate_capability_surface.md);
the helpers here are one canonical realisation of that surface.

The typed Rust helper that implements the encoding and lifecycle
bookkeeping lives at `modules/common/replica_facade.rs`. Consumer
modules include it the same way they include `wire.rs` and `types.rs`:

```rust
#[path = "../common/replica_facade.rs"]
mod replica_facade;
```

The file is `#![allow(dead_code)]` and pure logic — no `unsafe`, no
`SyscallTable` use — so it compiles under both the embedded `no_std`
module build and a host-side `std` build unchanged.

## Table of Contents

1. [Semantic contract](#semantic-contract)
2. [Bounded, opaque commands](#bounded-opaque-commands)
3. [Channel envelope](#channel-envelope)
4. [Propose lifecycle](#propose-lifecycle)
5. [Per-entry committed stream](#per-entry-committed-stream)
   - [Applying the committed stream](#applying-the-committed-stream)
6. [Membership and topology invariance](#membership-and-topology-invariance)
7. [Leader change](#leader-change)
8. [Snapshot install and export](#snapshot-install-and-export)
9. [Read-gate inputs](#read-gate-inputs)
10. [Invariants and out-of-scope](#invariants-and-out-of-scope)
12. [Per-entry stream configuration](#per-entry-stream-configuration)

---

## Semantic contract

Conceptually the facade implements the following trait shape:

```rust
pub trait ReplicaGroup {
    fn propose(&self, command: Vec<u8>)
        -> impl Future<Output = Result<CommitAck, ProposeError>>;
    fn subscribe_committed(
        &self,
        handler: Box<dyn Fn(CommittedEntry) -> Result<(), ApplyError> + Send + Sync>,
    );
    fn install_snapshot(
        &self,
        chunks: impl Stream<Item = SnapshotChunk>,
        manifest: SnapshotManifest,
    ) -> impl Future<Output = Result<(), SnapshotError>>;
    fn export_snapshot(&self, at_index: u64)
        -> impl Stream<Item = Result<SnapshotChunk, SnapshotError>>;
    fn members(&self) -> Vec<ReplicaId>;
    fn leader(&self) -> Option<ReplicaId>;
    fn read_inputs(&self) -> ReadGateInputs;
}
```

The implementation expresses each method as a
channel-driven exchange. Each consumer module owns its own
`InflightTable`, `CommittedSubscriber`, `MembershipView`, and
`ReadGateInputs`. The helpers in
`modules/common/replica_facade.rs` define the encode/decode and
bookkeeping that step-mode poll loops use. Snapshot capture, export
and install are `committed_core`'s (`modules/common/committed_core.rs`).

There is no `Future`-typed return value — work completes when the
consumer's step observes the matching wire message — but the
**semantic** contract holds:

- `propose(command)` returns on commit, where "commit" means
  "the consumer observed a `MSG_COMMITTED_ENTRY` of the proposal's
  partition and term whose `index ≥ assigned_index`".
- For a single-replica group, commit is reached as soon as local
  durability acks. For an N-replica group, commit is reached when
  quorum durability acks. **Same code path** in the consumer.
- `subscribe_committed` delivers strictly in commit order on every
  replica, per partition.
- Snapshot install is atomic: chunk receipt is observable, but the
  consumer's commit cursor only jumps on the image's last chunk
  (`committed_core::Install::Reset`).
- `read_inputs` reflects the consumer's most recent view of
  the CP cache state and durability / commit indexes.

---

## Bounded, opaque commands

The maximum opaque command size is `MAX_COMMAND_BYTES = 2048` bytes,
enforced by `replica_facade::build_tagged_proposal`. It is
`wal_frame::MAX_ENTRY_BODY` by definition: the body limit raft checks
once the tagged and keyed prefixes are stripped, so the facade and raft
give the same verdict on every body (`tests/consumer_limits.rs`; modules
that mount both files also assert it at compile time). Bodies above
this cap are rejected at the consumer boundary; oversized commands
never reach `consensus`'s proposal ports. Mirror the constant from the
`clustor-common` mount rather than restating it.

The cap is intentionally small — clustor orders identity-bearing
metadata, never bulk content. Object bodies, EC shards, cache
contents, and other bulk data travel out-of-band. Loam, the
object-store consumer downstream of this facade, states the same rule
as its BODY-OUT-OF-RAFT invariant.

Empty commands and `correlation_id == 0` are rejected. Zero is
reserved by `consensus` as the "untagged" marker that suppresses
`MSG_PROPOSAL_ASSIGNED` emission.

Command bytes are opaque to clustor. Neither `consensus` nor
`durability` inspects, parses, or schema-validates a command body at
any stage — proposal intake, replication, WAL framing, commit, or
apply. Consumers own their own command schema.

---

## Channel envelope

Every message on a clustor channel carries a 3-byte envelope,
`[msg_type:u8][payload_len:u16 LE]`, ahead of its payload. A consumer
attaches to byte-stream channels, so it frames what it writes and
reassembles what it reads: one channel read returns whatever bytes have
arrived, which may be half a frame or several.

The facade owns the whole of that surface, so no consumer imports
`wire.rs`:

| Item | Purpose |
|---|---|
| `ENVELOPE_HDR`, `MAX_PAYLOAD` | Envelope geometry |
| `MSG_CLIENT_PROPOSAL` | Offer an opaque command to the group |
| `MSG_COMMITTED_ENTRY` | Per-entry committed stream |
| `frame(dst, msg_type, payload)` | Compose envelope + payload for one write |
| `next_frame(buf)` | Split one complete frame off a reassembly buffer |

`frame` composes into a single buffer so the caller issues one channel
write; that is what keeps a frame atomic against a reader splitting the
stream. `next_frame` returns `None` until a whole frame is present, so a
reader loops it, then compacts the unconsumed tail to the front:

```rust
let n = frame(&mut out, MSG_CLIENT_PROPOSAL, command)?;
channel_write(port, out.as_ptr(), n);

// reading
let mut off = 0;
while let Some((msg_type, payload, consumed)) = next_frame(&asm[off..asm_len]) {
    if msg_type == MSG_COMMITTED_ENTRY {
        let entry = CommittedEntry::decode(payload)?;
        // ...
    }
    off += consumed;
}
asm.copy_within(off..asm_len, 0);
asm_len -= off;
```

A consumer that carries its own correlation inside the command body
writes `MSG_CLIENT_PROPOSAL` to `consensus.proposals` and recovers the
body from `consensus.committed_entries`; one that wants clustor to
correlate on its behalf wraps a [`build_tagged_proposal`](#propose-lifecycle)
payload and writes to `consensus.proposals_tagged` instead.

---

## Propose lifecycle

A tagged proposal walks through four states across two channels.

### 1) Build

The consumer calls `build_tagged_proposal(buf, correlation_id, body)`
to encode an `8-byte correlation_id || body` payload. The payload
is wrapped in `MSG_CLIENT_PROPOSAL` (3-byte envelope) or its
partitioned variant (5-byte) and written to
`consensus.proposals_tagged` (or `consensus.proposals_partitioned_tagged`).

The consumer also calls `InflightTable::register(correlation_id)`
so the result can be matched later. Capacity exhaustion returns
`ProposeError::InflightTableFull { capacity }` and the consumer
drains commit acks before issuing more proposals.

### 2) Assign

When the leader flushes a batch, it emits
`MSG_PROPOSAL_ASSIGNED { correlation_id, partition_id, wal_index, term }`
on `proposal_assigned`. The consumer matches against its inflight
table via
`InflightTable::record_assignment(correlation_id, partition_id, wal_index, term)`.
An assignment for an unknown `correlation_id` (e.g. cancelled after
a leader change) is silently dropped.

A proposal consensus refuses comes back on the same port as
`MSG_PROPOSAL_REFUSED { correlation_id, status, leader_id }`
(`decode_proposal_refused`); the consumer cancels that correlation.
Every status but `CLIENT_REJECT_OUTCOME_UNKNOWN` means the proposal was
never appended. A consumer on a follower is answered the same way: its
proposals are forwarded to the leader, and the assignment it gets back
is the leader's.

The term is what makes the index name one entry. An index on its own
can be overwritten by conflict repair, so a slot commits only when the
committed entry's term matches the one it was assigned in: a slot at
exactly that index in another term was superseded by another leader's
entry, and a slot below it in another term waits for its own entry to
commit.

### 3) Commit

`consensus.committed_entries` emits
`MSG_COMMITTED_ENTRY { partition_id, term, index, body }` per committed
entry as the commit horizon advances. The consumer feeds each payload to
`CommittedSubscriber::ingest_committed_entry`, which enforces gap-free
monotonic ordering per partition, then calls
`InflightTable::record_commit(partition_id, term, index)` to promote any
in-flight of that partition and term whose `assigned_index ≤ index` to
`Committed`. Another partition's in-flights are untouched: each
partition's indexes start at 1, so one index names unrelated entries.

### 4) Drain

The consumer calls `InflightTable::take_committed()` in a loop to
release the resulting `(correlation_id, CommitAck)` pairs to its
own API surface.

---

## Per-entry committed stream

A consumer that needs to **apply** entries deterministically (i.e.
transform local state by interpreting the command), or only to learn
that its proposals committed, wires its own input to
`consensus.committed_entries`, which emits
`MSG_COMMITTED_ENTRY { partition_id, term, index, body }` per committed
entry in strict commit-index order within each partition. Partitions
hosted by one engine interleave on the port.

The fanout chain is interior to `consensus` up to the last hop:

<p align="center">
  <img src="../diagrams/committed-stream.svg"
       alt="Inside consensus, raft passes each appended entry to apply on the body ring and to durability on log_append, and commit tells apply how far entries are committed. apply sends committed entries to the consumer on committed_entries, and keeps and offers again any the consumer refuses."
       width="920">
</p>

The raft component writes every appended entry to `log_append` (to
`durability`, durability-load-bearing) and, in the same step, into
the apply component's body ring (fanout to observers,
non-load-bearing). The apply component buffers up to
`PENDING_ENTRY_SLOTS = 64` entries by index and drains them onto
`committed_entries` once the commit horizon advances past their
index.

Backpressure on `committed_entries` does NOT fail open. A write the
port refuses leaves the entry in its buffer slot with its
partial-delivery state intact, and `apply_index` stays behind it until
the port takes it; the next step re-offers exactly what is still
outstanding. This is deliberate: `apply_index` advancing past an
undelivered entry is what makes it unrecoverable, since the apply
component only ever re-reads `apply_index + 1` from the WAL. A consumer
that stops draining therefore stalls its producer's apply cursor rather
than being skipped past — visible as `apply.caught_up = 0`, a climbing
`apply.delivery_stalls`, and a failing `/readyz` on that node.

The lossiness that remains is all upstream of the cursor and is
repaired automatically: raft's body ring may drop a fan-out under
overdrive, and a full pending buffer refuses new entries, but in both
cases the entry is still durable in the WAL and is re-read through
`entry_request` before `apply_index` moves. `apply.refetched` counts
those recoveries.

Gap handling in the facade therefore remains as a defensive check
rather than an expected path, except across an install, where a
consumer built on `committed_core` waits at the gap for the image (see
[Applying the committed stream](#applying-the-committed-stream)). If a
`CommittedSubscriber` consumer does observe
`GapInPerEntryStream` — for instance after being rebound to a
different producer — recovery is via snapshot install: the image's last chunk names the
`(term, index)` it was captured at, which the consumer seeds into
`CommittedSubscriber::reset_to(partition_id, index, term)` for the
partition the snapshot belongs to.

### Per-entry ingest contract

Consumers use `CommittedSubscriber::ingest_committed_entry(payload)`
when wired to `committed_entries`. The subscriber keeps one cursor per
partition in a fixed table, `CommittedSubscriber<P>` (`P = 1` by
default, for a consumer the graph routes one partition to). A partition
takes a cursor at its first entry, which must be index 1, or when
`reset_to` arms it. Per partition, the method enforces:

- `index == cursor + 1` — no gaps. Gaps return
  `CommitOrderError::GapInPerEntryStream`.
- `index > cursor` — no duplicates. Duplicates return
  `CommitOrderError::NonMonotonicIndex`.
- `payload.len() >= COMMITTED_ENTRY_HDR` — malformed envelopes are
  rejected (`CommitOrderError::MalformedEntry`).
- A partition beyond the `P` cursors is refused
  (`CommitOrderError::TooManyPartitions`); size `P` for the partitions
  the graph routes to the consumer.

A refusal changes no cursor.

### No horizon-only stream

`consensus` once emitted `MSG_COMMITTED_BATCH` horizon updates, and the
facade had an `ingest_committed_batch` for them. Consensus fuses the
horizon internally now, so the per-entry stream is the only committed
feed a graph can wire, and the batch path is gone from the facade.

## Applying the committed stream

`modules/common/committed_core.rs` (in clustor-common as
`committed_core`) is the apply core a state machine is built on. It
covers what every consumer otherwise re-implements between its
channels and its state: per-partition cursors, the images durability
sends when the state must be replaced, and the capture requests it
answers. `example_consumer` is the reference module built on it.

A consumer reads two channels. Committed entries arrive on
`consensus.committed_entries`; images and capture requests arrive on
durability's `app_snapshot_ctl`. Nothing orders one against the other,
so the core never consumes a frame. The consumer peeks a committed
frame (`wire_channels::peek_msg`), asks `CommittedCore::next`, and
discards the frame (`discard_msg`) only once it is applied or a
duplicate:

| `Next` | Meaning | The consumer |
|---|---|---|
| `Apply(entry)` | The partition's next entry | applies it, calls `applied(&entry)`, discards the frame |
| `Duplicate` | At or below the cursor, or covered by the image being installed | discards the frame |
| `Gap { expected, got }` | Past the next index | **leaves the frame**: an image on its way may cover it, after which the same frame reads `Apply` or `Duplicate` |
| `Hold` | Past the image being installed, or the install was abandoned | leaves the frame |

A frame the state machine cannot take yet simply stays in the channel,
so no consumer needs a retain buffer. A gap no image ever closes is a
stream that lost entries. `committed_entries` does not lose entries
under load (see above), so count such gaps and surface them.
All partitions share `committed_entries`, so a frame left there holds up
the others' behind it. An install does not do that. The entries its image
covers are discarded as `Duplicate`, and consensus sends that partition no
later ones until the install is acknowledged, so the others go on applying
while the image is fed. Two things still hold up every partition: an
entry that came before an image which does not cover it, until that install
ends, and a `Gap`. The partitions also share the one state machine, so
time it spends feeding an image is time it does not apply.

`next` takes `&mut self`: it records what it has discarded. An image that
then fails part-way has cost those entries, and the state, so `install`
takes after it only an image that covers everything applied or discarded
so far. An older one is `Abandoned`, is never acknowledged, and makes way
for a later one.
`TermRegressed` (the next index under an older term) is a producer
fault: stop applying.

Images arrive as an optional `MSG_APP_SNAPSHOT_RESET`
`[term][index]`, then `MSG_APP_SNAPSHOT_CHUNK`s in offset order, the last
with `done = 1`. `CommittedCore::install(partition_id, msg_type,
payload)` turns each into one of these:

- `Begin`: discard the state.
- `Chunk { body, begins }`: feed `body`. When `begins` is set (the chunk
  is at offset 0), discard the state first.
- `Reset { base_index, base_term, body, begins }`: the last chunk. The
  partition's cursor is now the image's base, wherever it was, because
  the image replaces the position along with the state.
- `Abandoned`: a chunk arrived out of order, or the image lacks entries
  that an earlier, failed install cost. The partition holds until an image
  starts again.

Every frame in both directions travels in the partitioned envelope, and
the envelope alone names the partition: read with
`wire_channels::read_partitioned`, and answer with
`channel_write_partitioned` under the partition that asked. One consumer
therefore serves every partition the group hosts, keeping state, owed
answers and owed acknowledgements apart for each. Frames for different
partitions interleave. The receive buffer holds
`wire::APP_SNAPSHOT_FRAME_MAX` bytes.

A chunk at offset 0 starts an image whether or not a reset preceded
it, so a sender that restarts its transfer is not refused for it.
Images are labelled with the last included entry's term, so the term
check holds across an install. Durability waits for the consumer's
acknowledgement before it tells raft that a peer install landed
(`encode_install_ack` gives the `MSG_APP_SNAPSHOT_INSTALLED` payload,
which goes on durability's `app_install_ack`). A consumer that restores
its own persisted state sets its base with `reseed`.

Capture requests share the image channel. `capture_request` names
`MSG_APP_SNAPSHOT_REQUEST` (`Capture::Local`, a snapshot of this node's
own) and `MSG_APP_SNAPSHOT_EXPORT_REQUEST` (`Capture::Portable`, a copy
for a peer's install, which is how a leader with a state machine rebuilds
a follower). `encode_capture_chunk` frames the answer with the right
message type and id. Label the answer with the position the
state machine has applied through (`cursor`, `last_term`), never the
request's position: the request's is a hint, and an image that claimed
an earlier index than the state it holds would have its installer apply
the entries between twice. Do not answer over a half-fed install
(`holding`). Two more rules:

- **An image is never empty.** A capture with no bytes is taken as a
  snapshot without state, and the log is then kept rather than trimmed. A
  state machine that stores its own state durably answers with a marker
  of at least one byte.
- **Take control frames promptly.** The control port is shared by all the
  partitions, so a consumer that leaves one unread holds up the rest.

The graph edges, with the consumer's port names as in `example_consumer`:

```yaml
- from: consensus.committed_entries
  to: my_app.committed_entries
- from: durability.app_snapshot_ctl
  to: my_app.snapshot_ctl
- from: my_app.snapshot_export
  to: durability.app_snapshot_body
- from: my_app.install_ack
  to: durability.app_install_ack
```

The edges are the same for any number of partitions.
`configs/example-consumer-3node-2p.yaml` runs two on disk over one
`consensus`, one `durability` and one `example_consumer`.
`configs/example-consumer-3node-volatile.yaml` is this wiring on a
volatile cluster. Its e2e (`tests/example_consumer_e2e.rs`) restarts a
follower empty, rebuilds its state machine from the leader's portable
copy, and requires the three replicas to agree. In a graph with no
filesystem, durability relays a peer install's chunks to the app as they
arrive rather than staging them in a snapshot file.

`CommittedSubscriber` (below) remains for consumers that order-check
entries without images.

---

## Membership and topology invariance

`MembershipView::voter_count` and `MembershipView::self_id` are
static configuration. `MembershipView::leader` is mutated by the
consumer when it observes a leader-changed signal (e.g. a new term
on `consensus.leader_state`, or a term change in
`consensus.leader_state`). `members()` returns the configured voter
set.

In a group whose members change, read the configuration from
`MSG_MEMBERSHIP_STATE` on `consensus.leader_state` instead
([wire](wire.md)): `wire::decode_membership_state` gives the voters, the
joint set, the learners and which of them are caught up, and the
configuration's version. Keep the newest record per partition. Nothing in
it needs acknowledging, and one missed is made good by the next.

**A single-replica graph (`voter_count == 1`) walks the same facade
contract as a multi-replica graph.** The commit horizon advances
faster, but `propose → assign → commit → drain` is the same code
path. Consumer code does not branch on cluster size; Loam captures
the same guarantee as its TOPOLOGY-INVARIANT.

---

## Leader change

When a consumer observes a term jump on its leader (via
`consensus.leader_state`), the safe protocol
is:

1. Call `InflightTable::cancel_all()` to drop the entire pending
   set.
2. Re-propose with fresh `correlation_id`s if the consumer is the
   originator.
3. Drop any late `MSG_PROPOSAL_ASSIGNED` arriving after the cancel.
   `record_assignment` returns `None` for unknown correlations and
   takes no other action.

This protocol is conservative. Some of the assigned-but-not-committed
proposals may have actually been replicated by the new leader. The
cost of re-proposing them is a duplicate entry the consumer's own
dedup logic filters; the cost of returning a stale `CommitAck` to a
caller is a correctness violation. The facade favours conservative
cancellation.

That dedup logic does not have to be the consumer's own.
`proposer_core::Outbox` handles the re-proposing: it resends until an
entry commits and needs no `cancel_all`, because an answer to an
earlier session names an old generation. `dedup_core::Dedup` is the
filter in the state machine. Together they give exactly-once apply;
see [proposal correlation](../guides/proposal_correlation.md#delivery-contract).
`InflightTable` remains the at-most-once building block for a
consumer that reports failures instead of retrying.

---

## Snapshot install and export

App snapshots travel on durability's `app_snapshot_ctl` (to the
consumer) and `app_snapshot_body` (from it), in the
`MSG_APP_SNAPSHOT_*` envelopes of `wire.rs`. `committed_core` reads and
writes them:

- `capture_request(msg, payload)` turns a control frame into a
  `Capture`: `Local { capture_id }` for `MSG_APP_SNAPSHOT_REQUEST` (a
  snapshot of this node's own), `Portable { xfer_id }` for
  `MSG_APP_SNAPSHOT_EXPORT_REQUEST` (a copy durability relays to a
  lagging peer). `encode_capture_chunk` writes each answering chunk,
  labelled with the position applied through.
- `CommittedCore::install` turns `MSG_APP_SNAPSHOT_RESET` and
  `MSG_APP_SNAPSHOT_CHUNK` into `Install::Begin`, `Chunk`, `Reset` (the
  last chunk: the cursor moves to the image's index) or `Abandoned`. An
  image at or below the cursor is `Held`: keep the state and acknowledge
  it. A consumer that does not use the core must do the same, or it loses
  the entries it applied after the image's index.
- `encode_install_ack` is the `MSG_APP_SNAPSHOT_INSTALLED` a consumer
  owes durability once an installed image is resident; a follower's
  durability tells raft the install landed only then.

A consumer that wires `app_snapshot_ctl` must wire all three edges,
`app_snapshot_body` and `app_install_ack` included: durability then
treats the snapshot as the app's, and a peer's catch-up waits on the
portable export and the acknowledgement.

A consumer on `committed_entries` that wires none of them is rebuilt from
the log alone, so consensus keeps the whole log: it refuses to trim on a
snapshot without that state, counts each refusal (`raft_trims_refused`) and
logs `[raft] log kept: snapshot has no app state` once.

### Several partitions

One `durability` takes the partitions' captures in turn, one at a time: a
turn ends when the snapshot is durable, when it fails, or after two seconds
in which the app sends nothing. Copies for peers have a turn of their own
beside it. Such a copy is abandoned, and asked for again later, if a slow
peer link keeps it from moving for a second while a capture is waiting.
Installs and boot restores of different partitions overlap.

`committed_entries` is one channel for all partitions. While an entry at
its head waits for an image of its partition (`Gap`, `Hold`), the entries
of the other partitions behind it wait too. A partition's install therefore
delays the others' applies on that node until the image is in. It loses
nothing and does not delay their commits.

---

## Read-gate inputs

`ReadGateInputs` mirrors the inputs the read gate inside
`admission` consumes. Consumers populate the four fields from the
following sources:

| Field | Source |
|---|---|
| `cache_state` | Most recent `MSG_CACHE_STATE` from `admission.cache_state` (or `admission.fresh_state`) — `CACHE_FRESH` / `CACHE_CACHED` / `CACHE_STALE` / `CACHE_EXPIRED` |
| `raft_commit_index` | The consumer's `CommittedSubscriber::cursor(partition_id)` |
| `durable_index` | Most recent `MSG_DURABILITY_PROOF` index from `durability.quorum_durable` |
| `strict_fallback` | Latched true on `MSG_FALLBACK_SIGNAL` from `admission.strict_fallback` |

`ReadGateInputs::can_read()` returns the read-gate verdict:

```
can_read = !strict_fallback
        && cache_state <= CACHE_CACHED
        && raft_commit_index == durable_index
```

This is the same predicate the read gate evaluates inside
`admission`. The duplicate copy in the consumer lets reads be
admitted without a cross-core permit round-trip when the consumer is
co-located with `admission`.

---

## Invariants and out-of-scope

- The facade adds no control-plane state, no new wire envelopes, and
  no new Raft semantics. It is strictly a typed encode/decode plus
  state-bookkeeping layer over the existing module graph.
- Changing the membership (`add_replica` / `remove_replica`) is **out of
  scope**: that is an admin operation
  ([lifecycle.md](lifecycle.md#membership-changes-and-joint-consensus)).
  `MembershipView::members()` is static.
- Bulk data transfer is **out of scope**. The
  `MAX_COMMAND_BYTES = 2048` cap is enforced and consumers partition
  bulk payloads out-of-band.

---

## Per-entry stream configuration

To receive `MSG_COMMITTED_ENTRY` on the consumer side, the
deployment graph wires one edge:

```yaml
- from: consensus.committed_entries
  to: <consumer-module>.committed_entries
  edge_class: cross_core
```

The entry-body fanout that feeds it is interior to `consensus` (see
[Per-entry committed stream](#per-entry-committed-stream)) and every
deployment gets it by construction. The edge
above is optional from the consensus core's standpoint: omitting it
does not affect quorum, durability, or read-gate behaviour, it
simply leaves the per-entry stream with no destination. It is
consumer-specific and lives in the downstream graph (see
`modules/app/example_consumer/manifest.toml` for the port shape).
