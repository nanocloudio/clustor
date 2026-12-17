# Proposal correlation: tagged proposals + assignment events

`consensus` accepts client proposals on two distinct input ports. They
carry the same `MSG_CLIENT_PROPOSAL` opcode but have different payload
shapes, and only one of them rides a feedback loop back to the proposer.

## Ports

| Port | Direction | Index | Purpose |
|------|-----------|-------|---------|
| `proposals` | input | in[1] | Untagged proposals. Payload is the bare body. No feedback. |
| `proposals_tagged` | input | in[3] | Tagged proposals carrying a per-message correlation id. Acknowledged via `proposal_assigned`. |
| `proposal_assigned` | output | out[4] | One `MSG_PROPOSAL_ASSIGNED` per tagged proposal once a log index is assigned, or a `MSG_PROPOSAL_REFUSED` when consensus refuses it. |

The partitioned pair `proposals_partitioned` (in[4]) and
`proposals_partitioned_tagged` (in[5]) carry the same two shapes
behind a 5-byte `[partition_id:u16][msg_type:u8][len:u16]` envelope
for multi-Raft graphs.

`operations` puts an operator's `ADMIN_OP_PROPOSE` body on `proposals`, for
instance, and `control_plane` its records, each proposed again until it is
seen to commit. Wiring the tagged port is
opt-in; clustor's own client path takes it, since the gateway's
codec component needs the assignment feedback to route responses.

## The exchange

<p align="center">
  <img src="../diagrams/proposal-correlation.svg"
       alt="The proposer sends MSG_CLIENT_PROPOSAL, a correlation_id and the body, on proposals_tagged. Consensus answers with MSG_PROPOSAL_ASSIGNED, the correlation_id, partition_id, wal_index and term, or with MSG_PROPOSAL_REFUSED, the correlation_id, a status and leader_id."
       width="920">
</p>

All integers are little-endian.

## Forward envelope (proposer → consensus)

`MSG_CLIENT_PROPOSAL` on `proposals_tagged` is the 8-byte
`correlation_id`, opaque to raft, then the same body an untagged proposal
carries.

The body lands in the WAL exactly as it does for untagged proposals —
the correlation header is stripped before batching, so the appliers
(`consensus`'s apply component, downstream state machines) see no
change.

`correlation_id == 0` is reserved as "untagged"; raft will accept the
proposal but emit no assignment event for it. Producers SHOULD pick a
strictly-positive id (e.g. monotonic counter, packet id ⊕ session
generation, FNV hash of `(session, msg_id)`).

Helper: `wire::encode_tagged_proposal(dst, correlation_id, body)`.

## Backward envelope (consensus → proposer)

`MSG_PROPOSAL_ASSIGNED` on `proposal_assigned` echoes the
`correlation_id` and names where the entry went: the accepting
`partition_id`, the `wal_index` the leader gave it, which is not yet
durable, and the `term` it was appended in.

`PROPOSAL_ASSIGNED_LEN = 26`. The `(partition_id, wal_index)` tuple
— not `wal_index` alone — is the canonical key, because one consumer
process may host replicas of several partitions.

One assignment event is emitted per tagged proposal. Multiple proposals
batched into the same Raft log entry share the same `wal_index`; that is
the intended semantics: ack-on-durability (`durable_index >= wal_index`)
will fire for all of them at once.

Helpers: `wire::encode_proposal_assigned`, `wire::decode_proposal_assigned`.

## Consumer pattern (e.g. quantum/session_processor)

1. On outbound proposal, allocate a non-zero `correlation_id` and remember
   `correlation_id → (session_slot, packet_id)` in an inflight map.
2. Send via `proposals_tagged` using `encode_tagged_proposal`.
3. When `MSG_PROPOSAL_ASSIGNED` arrives, look up the proposer-side state,
   then forward the real `wal_index` to `ack_tracker` via
   `MSG_ACK_REGISTER`.
4. `ack_tracker` matches on the real `wal_index` rather than inferring
   one from `last_durable_index + 1`.

## Loss & ordering guarantees

- Assignment events are emitted in the same step as `flush_proposal_batch`
  and in the same order proposals were appended to the batch.
- If `out_proposal_assigned` back-pressures (channel full), the assignment
  is **owed**, not dropped: it is sent, in order, once the port has room,
  and proposal intake holds meanwhile (new proposals wait in their
  channels).
- A role transition discards the pending, not-yet-appended batch. Each
  local tagged proposal in it is answered `MSG_PROPOSAL_REFUSED`
  `NOT_LEADER` (counter `raft_batch_refusals`). Nothing of it was
  appended, so a retry is safe.
- A tagged proposal read off its channel that the batch cannot take is
  refused at once: `TOO_LARGE` past the batch's capacity, otherwise
  `THROTTLED`. If even that refusal finds the port full it is counted
  (`raft_proposals_unanswered`), and this is the one case left
  unanswered. A full batch is flushed first, so with
  `proposal_batch_max` > 1 a body that does not fit starts the next
  entry rather than being dropped.
- A tagged proposal on a FOLLOWER is forwarded to the leader of its term
  and always answered: the leader's assignment, re-emitted as
  `MSG_PROPOSAL_ASSIGNED` (the index names the entry only with its term —
  match both, a leader change can put another entry there), or

  `MSG_PROPOSAL_REFUSED`, whose `status` is a `CLIENT_REJECT_*` code
  ([errors.md](../architecture/errors.md)) and whose `leader_id` is
  `0xFF` when no leader is known.

  `NOT_LEADER`, `THROTTLED`, `FALLBACK` and `TOO_LARGE` mean never
  appended (safe to retry); `OUTCOME_UNKNOWN` means the leader went
  silent before saying, so the write may still commit. A forward is
  proposed to one leader only, never re-proposed. See
  [replication.md](../architecture/replication.md) "Follower writes".
  Helpers: `wire::encode_proposal_refused`, `wire::decode_proposal_refused`.

## Delivery contract

What consensus promises, by port:

- **Untagged** (`proposals`, `proposals_partitioned`): at most once, and
  nothing tells the proposer whether it was appended. Ordinary backpressure
  holds it: a channel that is full while its partition goes on taking
  proposals loses nothing. When the partition is stalled it is dropped and
  counted (`raft_proposals_dropped_stalled`, and `untagged_dropped=` on
  `[raft] eng`), so it never holds up another partition's writes for longer
  than the stall limit of two election timeouts
  ([replication.md](../architecture/replication.md)). A follower takes
  untagged writes only with `forward_proposals` set, and is stalled for them
  without it. With it set, a relay that is lost or that the leader cannot
  take is dropped and counted (`raft_forwards_dropped`, `fwd_dropped=`). Use
  the tagged port if the loss matters, or propose again until the entry is
  seen to commit.
- **Tagged** (`proposals_tagged`): exactly one answer for every proposal
  consensus takes off the port. The answer is `MSG_PROPOSAL_ASSIGNED`,
  after which the entry either commits or another term's entry takes its
  index, or it is `MSG_PROPOSAL_REFUSED`. The exceptions are a node that
  crashes and the counted `raft_proposals_unanswered` case above. An
  answer is not an outcome, though. An assigned entry can still be
  truncated, and `OUTCOME_UNKNOWN` may yet commit. A proposer that needs
  its command applied once still keeps a timeout and resends; the halves
  below make that safe.

Exactly-once is built on top, in two halves that share a key format
(`wire::IDEMPOTENCY_CMD_MAGIC` `"IDK1"`, registered in `registry.rs`):

- **`proposer_core::Outbox`**, on the proposer. It opens a session by
  proposing an open entry; the log index that commits it is the proposer's
  id. It then keys every command `(proposer_id, seq)` and resends each until
  an entry carrying it commits. It resends on a retryable refusal
  (`proposer_core::retryable`), when another term's entry commits at its
  index, when no answer arrives within `answer_timeout_ms`, and when an
  assigned entry has not committed within `commit_timeout_ms`. The last
  case covers an entry truncated by a leader change whose index no later
  entry reaches. Resends back off. A refusal that resending cannot change,
  such as `TOO_LARGE`, fails the command.
- **`dedup_core::Dedup`**, in the state machine. It judges each keyed entry
  in apply order: `Apply`, `Duplicate` (skip it), `Opened`, or `Expired`.
  The table keeps a high-water mark and a 64-bit window per proposer, and
  rides in the app snapshot (`Dedup::encode` / `Dedup::decode`). When the
  table is full, the proposer whose last applied entry is oldest is evicted.
  Every replica evicts the same one.

Two rules a consumer must keep:

- **Done means committed, not applied.** `Outbox::take_done` reports that
  the command's entry committed. Whether it applied is the state machine's
  answer. If that answer is `Expired`, the session was evicted, or the
  command ran past the window. Surface it, call `Outbox::reopen`, and
  submit the command again: under a new session the command is new.
- **Dedup state is replicated state.** Load it from the app snapshot before
  applying the entries after the snapshot. A replica rebuilt without it
  applies a duplicate that the other replicas skipped.

`tests/delivery.rs` checks the two halves together against a model log
that injects `NOT_LEADER`, `OUTCOME_UNKNOWN`, lost answers, dropped
assignments, duplicated appends and leader changes that truncate. The
model log is a simulation and not consensus itself: it pins the contract
the cores rely on, as listed above. Ceilings are in
[limit_register.md](../architecture/limit_register.md).

The session directory's request namespaces follow the same rule from
the other side. Each command carries an operation id that the registry
answers from its record, so a byte-identical retry is safe. A request
whose proposal consensus refuses `NOT_LEADER` is answered at once with
`MSG_DIR_NOT_LEADER` (0x8F)
`[request_id:u64][request msg:u8][leader:u8]`, where `0xFF` means no
leader is known. The requester can redirect instead of waiting out its
timeout.

## See also

- [architecture/replication.md](../architecture/replication.md) — the
  surrounding propose / commit pipeline this protocol rides on.
- [architecture/consumer_facade.md](../architecture/consumer_facade.md)
  — typed Rust helpers (`build_tagged_proposal`, `InflightTable`)
  that implement the proposer-side bookkeeping described above.
- `modules/common/proposer_core.rs`, `modules/common/dedup_core.rs` —
  the exactly-once halves, in clustor-common.
- [architecture/wire.md](../architecture/wire.md) — `MSG_CLIENT_PROPOSAL`
  and `MSG_PROPOSAL_ASSIGNED` opcode catalog entries.
