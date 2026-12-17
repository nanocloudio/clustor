# Error Handling

The structured rejections a client or operator actually observes:
wire-level client rejects, admin status codes, the WAL's continuity
rejection, and the HTTP status behaviour of the operations module.
Byte layouts and message ids are defined in
[wire.md](wire.md#message-catalog); this document explains when each
rejection occurs. Sources: `modules/common/wire.rs`,
`modules/app/gateway/`, `modules/app/consensus/apply.rs`,
`modules/app/operations/`.

## Client rejections (`MSG_CLIENT_REJECT`)

A request denied before it can be replicated is answered with a
12-byte `MSG_CLIENT_REJECT` payload:

| Offset | Field | Type |
|---|---|---|
| 0 | `conn_id` | `u16` LE — peer_router's slot index (`wire::ConnId`) |
| 2 | `status` | `u8` |
| 3 | `reserved` | `u8` — carries `leader_id` when `status` is NOT_LEADER, otherwise 0 |
| 4 | `retry_after_ms` | `u16` LE |
| 6 | `entry_credits` | `i16` LE |
| 8 | `byte_credits` | `i32` LE |

Between the gateway's throttle and its codec the same 10-byte body
rides an internal envelope (`MSG_CLIENT_REJECT_INTERNAL`) keyed by an
8-byte correlation id instead of the conn_id.

| Status | Value | When it occurs |
|---|---|---|
| `CLIENT_REJECT_THROTTLED` | 0x01 | The gateway's throttle could not admit the proposal: credits are exhausted, or raft's intake channel was full and nothing was written; or the leader refused a forwarded write under backpressure (its uncommitted window full, its WAL deferring). Never appended; the client should retry. |
| `CLIENT_REJECT_NOT_LEADER` | 0x02 | A write that was never appended for want of a leader: the node knew none for 8 s (`NO_LEADER_HOLD_MS`, or two election timeouts if longer — the write stays queued through an election and is proposed if a leader appears), or the node a follower forwarded it to no longer led the term it was asked in, or the partition had held up its shared proposal channel for two election timeouts with no leader (`STALL_TIMEOUTS`). Also a write whose assigned position applied in another term (a leader change took it): it did not commit. Always safe to retry. The `reserved` byte carries the leader this node believes in (`0xFF` for none). A follower does not redirect: it forwards writes to the leader of its term and serves linearizable reads itself (follower ReadIndex). |
| `CLIENT_REJECT_STALE_EPOCH` | 0x03 | The local node has seen a newer placement epoch than the request implies. The client refreshes placement and retries. |
| `CLIENT_REJECT_FALLBACK` | 0x04 | A write refused because the node forwarding it, or its leader, is frozen or in strict fallback (never appended). A linearizable read failed in the consensus apply pipeline: the ReadIndex probe was unconfirmed (the node is repairing, no leader known, the probe timed out, the leader or term changed underneath it, or a follower's forwarded read was refused by the leader), the read aged past its 5 s queue timeout, or it was evicted from the bounded read queue. A read is never served at a submission-time horizon: when the probe queue is full the read waits on its channel. |
| `CLIENT_REJECT_READ_UNSUPPORTED` | 0x05 | A read arrived but the graph has no read path wired to consensus, so a structured reject replaces a silent drop. |
| `CLIENT_REJECT_OUTCOME_UNKNOWN` | 0x07 | A write forwarded from a follower whose leader went silent (crashed, or partitioned away) before saying whether it appended it, and that no node that led the term could answer for within 4 s (`FWD_DEADLINE_MS`). It may commit or may not: it is never proposed a second time, so a blind retry of a non-idempotent write can apply it twice. The etcd equivalent is "request timed out, possibly due to previous leader failure". |
| `CLIENT_REJECT_NO_SPACE` | 0x08 | The leader's WAL is out of disk space; the write was not appended (HTTP `/propose`: 507). Retry after backoff: the leader frees space by snapshot and compaction on its own ([lifecycle.md](lifecycle.md#disk-full)). |
| `CLIENT_REJECT_RESERVED` | 0x09 | The body begins `0xFF`, as clustor's own log entries do ([wire.md](wire.md#log-entries)), and is never appended (HTTP `/propose`: 400). Final: retrying the same body gets the same answer. Put a tag of your own in front of it. |
| `CLIENT_REJECT_TOO_LARGE` | 0x06 | The record's payload exceeds the largest proposal the log can carry (`MAX_ENTRY_BODY`, see [formats.md](formats.md#wal-segments)). Rejected at the gateway surface before any bytes are consumed downstream — proposing a truncated prefix would commit a corrupted entry while acking the full write. |

`retry_after_ms` is only populated by the throttle: 5 ms when entry
credits remain (the raft channel was momentarily full), 50 ms when
credits are exhausted. Throttle rejects also carry the current
(clamped) entry and byte credit balances; every other status leaves
all three fields at zero.

## Admin status codes (`MSG_ADMIN_RESPONSE` / `MSG_ADMIN_APPLIED`)

The first payload byte of an admin response is one of:

| Status | Value | When it occurs |
|---|---|---|
| `ADMIN_STATUS_OK` | 0x00 | The op applied, or — for a controller-routed op — was accepted by the control-plane controller. |
| `ADMIN_STATUS_DUPLICATE` | 0x01 | Idempotency collapse of a rapid retransmit — a command byte-identical to its immediate predecessor within the in-flight window. |
| `ADMIN_STATUS_UNSUPPORTED` | 0x80 | The op code is outside the supported set, or it is a controller-routed op (migration, placement, tenant quota, shard map) on a graph with no controller wired or whose controller channel is full. |
| `ADMIN_STATUS_REJECTED` | 0x81 | The command is malformed or names something it cannot act on: too large to stage in the admin envelope buffer, a short body, a transfer target that is this node or not a current voter, a durability mode outside strict / group_fsync / relaxed, a `FREEZE` or `THAW` while another change to the configuration is uncommitted or another replicated op is waiting to be appended (send it again), or a membership change the group cannot make (see [lifecycle.md](lifecycle.md#membership-changes-and-joint-consensus)). |
| `ADMIN_STATUS_NOT_LEADER` | 0x82 | A leader's op (every one but `SNAPSHOT`) on a follower that knows no leader to forward it to, or forwarded to a node that no longer leads the term. |
| `ADMIN_STATUS_FALLBACK` | 0x83 | `FREEZE` or `DURABILITY_MODE` refused by a leader in strict fallback, before reaching the log. Every other op passes, and a frozen group takes them all. Retry once the node recovers. |
| `ADMIN_STATUS_PARTITION_UNNAMED` | 0x84 | The command names no partition, and the node hosts several or has heard from none yet. Nothing was done: name one. |
| `ADMIN_STATUS_PARTITION_UNKNOWN` | 0x85 | The command names a partition the node does not host, or names one for a control-plane op, which belongs to none. Nothing was done. |

## WAL continuity rejection (`MSG_WAL_REJECT`)

Emitted by the durability module to consensus when the WAL is handed
an entry whose index is not `wal_current_index + 1` — raft's log has
diverged from what the WAL actually holds. The 8-byte payload is the
index the WAL will accept next. A successful channel write only means
the frame entered the WAL's input channel; this message is raft's only
signal that a counted entry was never persisted. Raft resyncs its tip
down to `expected_index − 1` and replays from there
(the `raft_wal_resyncs` counter counts the repairs).

## HTTP status behaviour

The operations module serves `GET /readyz`, `GET /why`,
`GET /status`, `POST /propose`, and `POST /admin/<op>` through its
http component, behind wave's `http` module on the diagnostic
listener.

- `/readyz` answers with a one-byte body: 1 and 200 when the node is
  ready, 0 and 503 otherwise.
- Malformed HTTP is answered by wave at the wire; an unknown
  `/admin/<op>` name is answered 400 `unknown admin op`; any other
  unknown path is 404 `not found`.
- Requests are collected whole by the exchange contract's
  `Collector`: a body over `MAX_EXT_BODY` (1 KiB), a target over
  `MAX_EXT_TARGET` (256 bytes) or a header block over
  `MAX_EXT_HEADERS` (2 KiB) is answered 413 `request too large` —
  never truncated; a request arriving while all `REQ_SLOTS` (4)
  exchanges are being collected is answered 503 `request slots busy`;
  a record out of order for its exchange is answered 400
  `bad request`; a body announced with MORE that does not finish
  within 10 s is answered 408 `request body timeout`. Requests too
  large for wave's own wire buffers never reach this module; wave
  answers those itself.
- A requester ABORT ends the exchange: nothing is written for it,
  including a deferred `/propose` answer.
- `POST /propose` (the synchronous write bridge) answers 200
  `committed` once apply acknowledges the assigned WAL index, and 503
  with a reason body otherwise: `propose queue unavailable` (the
  proposal channel refused the frame), `proposal refused` (the throttle
  or consensus refused it, and it may be sent again), `proposal timeout`
  or `commit timeout` (the 10 s in-flight backstops expired). A refusal
  with a status of its own above is answered 400 (`RESERVED`), 413
  (`TOO_LARGE`), 504 (`OUTCOME_UNKNOWN`) or 507 (`NO_SPACE`).
- `POST /admin/<op>` is answered with the command's outcome where the
  graph wires consensus' `admin_applied` back to operations: 200 `ok`
  (or `duplicate of the previous command`), 409 `rejected`, 501
  `unsupported`, 421 `not leader` (no leader hint: the admin status
  vocabulary carries none), 503 `refused: strict fallback`, 400 `name a
  partition: the node hosts several, or has heard from none`, 404 `no such
  partition for this op`. The partition is named in the query,
  `?partition=<id>`; any other query is 400 `query takes partition=<id>`.
  An outcome that does not arrive within 5 s (`ADMIN_TIMEOUT_MS`) is
  answered 504 `admin outcome unknown`: the op may still apply. Where
  `admin_applied` is not wired the request is answered 202
  `accepted; outcome not routed back` at admission. 403 `forbidden`
  when authorisation fails, which is the default: HTTP admin evaluates
  as `default_role`, observer unless the graph sets operator; 413 `admin body too large` when the body
  is past the admin envelope's `ADMIN_BODY_MAX` (1019 bytes), as every size refusal; 503 `admin busy`, before the command is routed,
  when all 8 admin exchanges (`ADMIN_INFLIGHT`) are waiting on
  outcomes.
