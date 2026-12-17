# Clustor Wire Format

How bytes flow between clustor's modules and between clustor nodes.
One shared file, `modules/common/wire.rs`, defines every message id,
payload layout, and envelope helper; each module compiles it in via
`#[path]`, so producers and consumers agree by construction. The WAL's
on-disk frame layout lives in its own shared file,
`modules/common/wal_frame.rs`, summarised in
[WAL frames](#wal-frames).

## Stability

External consumers go through `modules/common/replica_facade.rs`
rather than importing `MSG_*` constants directly; the facade is the
integration surface, and this file documents the encodings behind
it.

## Encoding rules

All on-wire integers are fixed-width little-endian. There is no
schema-version header, no handshake or extension negotiation, and no
numeric wire-error registry: a decoder that receives a truncated or
malformed payload returns `None` and the frame is dropped.

`None` is the only failure channel, and it is uniform — every decoder
in `modules/common/wire.rs` returns `Option`. That matters because a
zeroed tuple would be a *legal* record on several of these payloads: a
vote request at term 0 from candidate 0, a durability proof at index 0,
a `(term 0, index 0)` replay high-water. A decoder that answered a
truncated frame with zeros would hand the election and commit paths
something they act on. Each decoder therefore checks the payload's
fixed width itself rather than trusting the caller, and callers pass
the declared payload length rather than their whole receive buffer —
a scratch buffer outlives the message in it, so an unbounded decode
would read the previous frame's tail.

Every message travels in an envelope. Four envelope shapes exist, on
distinct channels — the shape is a property of the port, never
signalled in-band. Source: `modules/common/wire.rs`.

### Plain envelope (3-byte header, `ENVELOPE_HDR`)

| Offset | Field | Type |
|---|---|---|
| 0 | `msg_type` | `u8` |
| 1 | `len` | `u16` LE |
| 3 | payload | `len` bytes |

### Partitioned envelope (5-byte header, `PARTITIONED_HDR`)

Used between partition-aware modules (multi-Raft channels).

| Offset | Field | Type |
|---|---|---|
| 0 | `partition_id` | `u16` LE |
| 2 | `msg_type` | `u8` |
| 3 | `len` | `u16` LE |
| 5 | payload | `len` bytes |

### Routed envelope (4-byte header, `ROUTED_HDR`)

Used on the `peer_tx` channel from consensus/replicator to
`peer_router`: a 1-byte `target_replica` precedes the plain envelope.
`target_replica = 0xFF` (`TARGET_BROADCAST`) means "send to all
peers".

### Routed partitioned envelope (6-byte header, `ROUTED_PARTITIONED_HDR`)

`[target_replica:u8][partition_id:u16 LE][msg_type:u8][len:u16 LE]`
then the payload. `target_replica` is scoped to the named partition;
`peer_router` keys its connection table by
`(partition_id, target_replica)`.

### Payload cap

The `len` field is a `u16`, so a single envelope carries at most
`MAX_PAYLOAD = 0xFFFF` bytes (64 KiB − 1). Larger transfers (snapshot
bodies, catch-up entries) are chunked at the message layer. Individual
messages carry much smaller caps of their own — a proposal body is
bounded by the WAL entry cap below.

## Message catalog

Ids are grouped by area. Layouts shown field-by-field are the encode /
decode helpers in `modules/common/wire.rs`; messages listed without a
layout carry payloads private to their producer and consumer. This
catalog covers the major families rather than every id.

### Raft RPCs (0x01–0x0E)

| Id | Message | Payload |
|---|---|---|
| 0x01 | `MSG_APPEND_ENTRIES` | 49-byte header + entry body (below) |
| 0x02 | `MSG_APPEND_ENTRIES_RESP` | 26 bytes (below) |
| 0x03 / 0x04 | `MSG_REQUEST_VOTE` / `_RESP` | request 25 B, response 10 B (below) |
| 0x05 / 0x06 | `MSG_PRE_VOTE` / `_RESP` | same shapes as RequestVote |
| 0x07 / 0x08 | `MSG_HEARTBEAT` / `_RESP` | leader liveness |
| 0x09 | `MSG_LEADER_HINT` | `[leader_id:u8 (0xFF = unknown)][term:u64 LE]`, group 0's only. Every group's leader is in `MSG_MEMBERSHIP_STATE` |
| 0x0A | `MSG_TIMEOUT_NOW` | `[caller_term:u64 LE]` — leader-transfer promotion |
| 0x0B / 0x0C | `MSG_READ_INDEX_PROBE` / `_RESP` | probe `[probe_id:u64][term:u64]`; response adds `[replica:u8]` |
| 0x0D / 0x0E | `MSG_READ_PROBE_REQ` / `_REPLY` | internal apply ↔ raft read-confirmation seam |
| 0x1D | `MSG_PROPOSAL_FORWARD_TAGGED` | follower → leader response-owed write `[origin:u8][fwd_id:u64][term:u64][body]` (17 B header); an empty body is a status query for `fwd_id`. Only the leader of `term` appends it, at most once |
| 0x1E | `MSG_PROPOSAL_ASSIGNED_REMOTE` | leader → origin forward answer `[fwd_id:u64][partition_id:u16][wal_index:u64][term:u64][status:u8]` (27 B): `0x00` appended at `(wal_index, term)`, `0xFF` unknown (the answering node did not lead that term since it booted), else a `CLIENT_REJECT_*` refusal — never appended |
| 0x28 / 0x34 | `MSG_ADMIN_FORWARD` / `_RESP` | follower → leader leader-only admin op `[origin:u8][command_id:u32][term:u64][op_code][op_body]` (13 B header); the answer `[command_id:u32][status:u8]` is the op's `ADMIN_STATUS_*` on the leader (`NOT_LEADER` from a node that does not lead `term`). For a replicated op, `OK` says the op is in the leader's log; the asked replica reports the outcome when it applies it |
| 0x1F | `MSG_READ_INDEX_REQ` | follower → leader read-index request `[read_id:u64][term:u64][origin:u8]` (17 B) |
| 0x26 | `MSG_READ_INDEX_RESP` | leader → origin `[read_id:u64][term:u64][read_index:u64][granted:u8]` (25 B); `granted = 0` refuses |

**Cluster epoch.** Every record one replica sends another for raft ends
with 4 more bytes, `[cluster_epoch:u32 LE]` (`RPC_EPOCH_LEN`), after the
payload shown here. That covers the RPCs above, the replicator's
AppendEntries and the snapshot install records. The receiver drops a record
of any epoch but its own, so a replica a [forced
reconfiguration](lifecycle.md#forced-reconfiguration) left behind can
neither vote, lead, nor acknowledge. One with an empty log takes on a newer
epoch from the first AppendEntries that carries it, saves it, and only then
takes entries.

`MSG_APPEND_ENTRIES` fixed header (`AE_HDR_LEN = 49`), one entry per
frame; an empty-entry log-matching probe sets
`entry_term = entry_index = 0`:

| Offset | Field | Type |
|---|---|---|
| 0 | `term` | `u64` LE |
| 8 | `leader_id` | `u8` |
| 9 | `prev_log_index` | `u64` LE |
| 17 | `prev_log_term` | `u64` LE |
| 25 | `leader_commit` | `u64` LE |
| 33 | `entry_term` | `u64` LE |
| 41 | `entry_index` | `u64` LE |
| 49 | entry body | variable |

`MSG_APPEND_ENTRIES_RESP` (`AE_RESP_LEN = 26`):
`[term:u64][last_log_index:u64][replica_byte:u8][durable_index:u64][busy:u8]`,
where `replica_byte = self_id | (success << 7)`. `durable_index` is
the follower's locally durable WAL index, which the leader's
replicator forwards as a synthesised `MSG_FSYNC_ACK` so quorum
durability covers every voter. `busy = 1` marks a failure caused by
follower WAL backpressure, not log divergence — the leader retries
without rolling `next_index` back.

Vote request (25 bytes): `[term:u64][candidate_id:u8]
[last_log_index:u64][last_log_term:u64]`. Vote response (10 bytes):
`[term:u64][granted:u8][voter_id:u8]`. Pre-vote uses the same layouts
under its own ids; there is no `high_rtt` field.

### Client path (0x10–0x1B)

| Id | Message | Notes |
|---|---|---|
| 0x10 | `MSG_CLIENT_PROPOSAL` | body is opaque; tagged form prefixes `[correlation_id:u64 LE]` (must be non-zero) on the `proposals_tagged` port |
| 0x11 | `MSG_CLIENT_RESPONSE` | commit ack. From consensus: `[partition_id:u16][term:u64][index:u64]`; to a wire client the gateway sends the connection number in the place of the partition |
| 0x12 / 0x13 | `MSG_ADMIN_COMMAND` / `_RESPONSE` | a client sends `[partition:u16][op_code:u8][op_body...]`; inside the node `[conn_id:u16]` goes in front (`ADMIN_COMMAND_HDR`, 5 B with the op code). `partition` is a hosted partition, or `0xFFFF` (`ADMIN_PARTITION_UNNAMED`): the only one of a node that hosts one, and what the control-plane ops, which belong to no partition, are sent with. `0xFFFE` (`ADMIN_PARTITION_ALL`) is every partition, for a command with conn id `0xFFFF` (`ADMIN_CONN_NONE`), whose answer nobody waits for. The response is `[status:u8]`, an `ADMIN_STATUS_*` code ([errors.md](errors.md#admin-status-codes-msg_admin_response--msg_admin_applied)). On `consensus.admin_proposals` the payload is `[command_id:u32][op_code:u8][op_body...]` and the partition is the envelope's |
| 0x14 | `MSG_PROPOSAL_ASSIGNED` | `[correlation_id:u64][partition_id:u16][wal_index:u64][term:u64]` (26 B) — binds a tagged proposal to its log index. The term is what makes the index name one entry: an index alone can be overwritten by conflict repair, so a proposer tracking acks matches on both |
| 0x27 | `MSG_PROPOSAL_REFUSED` | `[correlation_id:u64][status:u8][leader_id:u8]` (10 B) on `proposal_assigned` — consensus refused a tagged proposal (`CLIENT_REJECT_*` status, see [errors.md](errors.md)); `leader_id` `0xFF` for none |
| 0x15 | `MSG_CLIENT_REJECT` | structured rejection, 11 B — see [errors.md](errors.md) |
| 0x16 | `MSG_CLIENT_READ_REQUEST` | linearizable read: `[read_id:u64 LE][body]` after the gateway's conn_id prefix |
| 0x17 | `MSG_CLIENT_REJECT_INTERNAL` | throttle → codec rejection, 18 B — see [errors.md](errors.md) |
| 0x18 | `MSG_CLIENT_READ_RESPONSE` | `[correlation_id:u64]` — the linearization point was reached; the state-machine query is the application's job |
| 0x19 | `MSG_ADMIN_APPLIED` | `[command_id:u32][status:u8]` — apply confirmation to the admin component |
| 0x1A | `MSG_ADMIN_COMMITTED` | internal consensus seam: the term and index of a committed admin entry, then its body minus the two bytes it begins with |
| 0x1B | `MSG_CONFIG_COMMITTED` | internal consensus seam: `[term:u64][index:u64]` of a committed config entry, then its body verbatim |

### Persistence and durability (0x20–0x2F)

| Id | Message | Notes |
|---|---|---|
| 0x20 | `MSG_WAL_ENTRY` | entry to append |
| 0x21 | `MSG_FSYNC_ACK` | `[term:u64][index:u64][replica:u8]` (17 B) — emitted by the WAL on `wal.flushed`, and synthesised by the replicator from follower AE responses |
| 0x22 | `MSG_DURABILITY_PROOF` | `[partition_id:u16][term:u64][index:u64][replica:u8]` (19 B) — cross-partition fan-in to the ack tracker |
| 0x24 | `MSG_COMMITTED_ENTRY` | `[partition_id:u16][term:u64][index:u64][body...]` — per-entry committed stream in strict commit order per partition; body is opaque |
| 0x25 | `MSG_WAL_TRUNCATE_ACK` | `[keep_through_index:u64][request_id:u32][durable:u8]` (13 B) — the WAL's answer to a truncation request; `durable = 0` means the suffix is still on disk and the tip must not be rewound |
| 0x29 / 0x2A | `MSG_WAL_ENTRY_REQUEST` / `_REPLY` | random-access read-back; request `[request_id:u32][wal_index:u64]`, reply header `[request_id:u32][term:u64][index:u64][prev_term:u64]` (28 B) + body. Term 0 means the entry is not held: compacted away, or never in the ring a cold reader is served from. Term 0 and index 0, on a replication request only, mean the log has not taken the entry in yet: ask again |
| 0x2B | `MSG_APPLY_PIPELINE_RESET` | `[term:u64][index:u64]` after a snapshot install fast-forwards commit |
| 0x2C | `MSG_WAL_COMPACT_BEFORE` | `[before_index:u64]` — drop segments below the floor |
| 0x2D | `MSG_WAL_REPLAY_COMPLETE` | `[term:u64][high_water_index:u64][flags:u8][first_index:u64]` (`REPLAY_COMPLETE_LEN` = 25) — boot replay finished; raft resumes its index here, and takes nothing in the log as committed until a leader says so. `first_index` is the oldest entry the log holds when a snapshot holds everything before it, else 0: apply starts there. `flags` bit 0 `REPLAY_FLAG_SKIPPED`: replay stopped at a mid-log fault with non-empty segments beyond it |
| 0x2E | `MSG_WAL_TRUNCATE_AFTER` | `[keep_through_index:u64][request_id:u32]` (12 B) — Raft §5.3 conflict repair; never crosses `commit_index`. The request id correlates the `MSG_WAL_TRUNCATE_ACK` that releases the tip |
| 0x2F | `MSG_WAL_REJECT` | `[expected_index:u64]` — continuity rejection, see [errors.md](errors.md) |

### Control plane (0x30–0x33)

`MSG_CP_PROOF` (0x30), `MSG_CACHE_STATE` (0x31, one `CP_*` state
byte), `MSG_FALLBACK_SIGNAL` (0x32), `MSG_READ_PERMIT` (0x33).

`MSG_WAL_NO_SPACE` (0x35, `[full:u8]`) is the WAL telling consensus,
on the `flushed` edge, whether it is out of disk space
([lifecycle.md](lifecycle.md#disk-full)).

### Flow control (0x40–0x43)

`MSG_THROTTLE_CREDITS` (0x40, `[entry_credits:i32][byte_credits:i32]`),
`MSG_THROTTLE_ENVELOPE` (0x41), `MSG_LAG_SIGNAL` (0x42,
`[replication_lag:u32][durability_lag:u32]`, in entries), and
`MSG_THROTTLE_REFILL` (0x43,
`[entry_grant:i32][byte_grant:i32][entry_capacity:i32][byte_capacity:i32]`).

### Snapshots (0x50–0x5F) and peer identity (0xC8–0xC9)

| Id | Message | Notes |
|---|---|---|
| 0x50–0x52 | `MSG_SNAPSHOT_CHUNK` / `_MANIFEST` / `_TRIGGER` | snapshot plumbing. `_TRIGGER` is `[term:u64][index:u64]` (16 B): on durability's trigger port, a capture at that point; on consensus' `snapshot_request` port, beside install requests, an applied `/admin/snapshot`, captured at the WAL high-water |
| 0x53 | `MSG_INSTALL_SNAPSHOT` | 57-byte header `[term:u64][last_included_index:u64][last_included_term:u64][offset:u64][done:u8][membership:24]` + data |
| 0x54 | `MSG_INSTALL_SNAPSHOT_RESP` | `[term:u64][success:u8]` |
| 0x55 | `MSG_SNAPSHOT_INSTALLED` | `[term:u64][last_included_index:u64][last_included_term:u64][membership:24][basis:u8]` (49 B). `basis` says why the index is known to be committed: bit 0 `SNAPSHOT_HAS_STATE`, it carries application state now held; bit 1 `SNAPSHOT_FROM_LEADER`, a leader sent it at its commit index. 0 is this replica's own manifest, which proves nothing about commit; see below |
| 0x56 | `MSG_SNAPSHOT_INSTALL_REQUEST` | `[target_replica_id:u8][commit_index:u64][leader_term:u64]` (17 B) — a follower fell below the WAL retention floor; the install is shipped at the leader's commit index, since the follower adopts the installed index as committed |
| 0x57 | `MSG_APP_SNAPSHOT_CHUNK` | 28-byte header `[term:u64][last_included_index:u64][offset:u64][done:u8][stream_id:u24]` + opaque body, at most 4096 bytes. App → durability, `stream_id` echoes the `capture_id` of the request it answers; a chunk under any other id is dropped and counted. Durability → app (an image), it is 0. Like every `MSG_APP_SNAPSHOT_*` frame, in both directions, it travels in the partitioned envelope whatever the number of partitions, and only the envelope says whose it is |
| 0x58 / 0x59 | `MSG_APP_SNAPSHOT_REQUEST` / `_RESET` | `_REQUEST` is `[term:u64][last_included_index:u64][capture_id:u32]`, the id 24 bits wide; `_RESET` is `[term:u64][last_included_index:u64]`. On `_REQUEST` the position is a hint: the app labels its answer with the position it has applied through. On `_RESET` (and the image's chunks) `term` is the last included entry's term, the term of the index the app's cursor lands on |
| 0x5B | `MSG_APP_SNAPSHOT_DURABLE` | `[term:u64][last_included_index:u64]` — durability → app: the snapshot at that index is durable on this node, so the app may advance its garbage-collection floor past it. Leader-local; a follower learns durability through install |
| 0x5C | `MSG_APP_SNAPSHOT_INSTALLED` | `[applied_index:u64]` — app → durability: a portable install completed and the state is resident. A follower's durability reports the peer install to raft only once this names its index. lattice defined it; clustor mirrors it |
| 0x5D | `MSG_APP_SNAPSHOT_EXPORT_REQUEST` | `[term:u64][index:u64][xfer_id:u32]` — durability → app: export a portable copy of the state for a peer's install |
| 0x5E | `MSG_APP_SNAPSHOT_EXPORT_CHUNK` | the 28-byte `MSG_APP_SNAPSHOT_CHUNK` header, its `stream_id` the request's `xfer_id` (low 24 bits), then the body. `(term, index)` is the position the app had applied when the export began |
| 0x5F | `MSG_INSTALL_SNAPSHOT_TO` | `[target:u8]` then a `MSG_INSTALL_SNAPSHOT` payload — durability → replicator: one install frame for one peer, which the replicator sends to that peer alone |
| 0xC8 | `MSG_PEER_IDENTITY` | `[session_id:u32][verification_result:u8][credential_kind:u8][profile_id:u16][not_before:u64][not_after:u64][verification_flags:u32][key_fp_alg:u8][key_fp_len:u8][principal_len:u16][key_fingerprint][principal]` — TLS identity binding to `peer_router`; the record is fluxor's and this is a mirror of it |
| 0xC9 | `MSG_PEER_SURFACE` | `[digest:32]` — the sender's `CLUSTOR_SURFACE_DIGEST`, sent once per bound peer link (the dialler first, the acceptor in answer), as a partitioned record naming partition 0. It is a link control record: `peer_router` answers it before partition scope and never routes it, and holds raft records on the link until it has arrived and matched ([compatibility.md](compatibility.md#the-surface-digest)) |

`basis` separates what raft may do with the index. Application state is
captured at an applied index, and a leader sends an install at its commit
index, so either may move raft past the end of its log, whatever the
current term: what is committed stays committed. Where the log already
reaches the index, a snapshot with state is still a base: commit is at
least there, and apply starts above it. A replica's own manifest marks
the log position a rotation reached, which may run ahead of commit, so it
can only raise the compaction floor as far as commit already stands.

`membership:24` above is a group's configuration, in the [layout the
stores share](formats.md#raft-metadata-slots): the voters, the joint set
while a change is under way (empty otherwise), the learners, and the
cluster epoch and config entry they come from. `(epoch, config_index)`
orders any two configurations of one group. Carrying it on both snapshot records is what lets a replica
rebuilt from a snapshot know who the voters are, since the
configuration entries that named them were compacted away.

### Key management, node state, and membership (0x60–0x7B)

`MSG_DEK_EPOCH` (0x60) and `MSG_CERT_REFRESH` (0x61) cover key
management. What a node knows of its partitions, and decides:

- `MSG_PARTITION_STATE` (0x78), `consensus` → `operations` every 250 ms for
  each hosted partition, 105 bytes:
  `[partition_id:u16][flags:u8][hold:u8][role:u8][leader:u8 (0xFF = unknown)][voters:u8][learners:u8][joint:u8][term:u64][last:u64][commit:u64][applied:u64][durable:u64]`
  then `[lag:u64]` for each of the 7 replica ids. `flags` bit 0 is raft
  ready, bit 1 apply caught up; `u64::MAX` is an absent `durable` or `lag`.
  It is state: each record replaces the last one for its partition, and one
  the channel had no room for is said again the next time round.
- `MSG_TIMING_STATE` (0x7A), `session_directory` → `operations` once a
  second: `[partition_id:u16][reason:u8]` (`TIMING_PAUSE_*`).
- `MSG_READYZ` (0x71), `[ready:u8]`, and `MSG_WHY` (0x72), the three-byte
  `/why` body: the node's verdicts, on `operations.readyz` and `why`.
- `MSG_ADMIN_AUDIT` (0x7B), on `operations.audit_events` for each admission
  decision: `[authorized:u8][role:u8][conn_id:u16]`.
- `MSG_QUORUM_CONFIG` (0x76), raft → durability on the WAL-entry
  channel, 18 bytes:
  `[current:u8][joint:u8][joint_active:u8][learners:u8][initial:u8][site_map:u32][min_sites:u8][leader_term:u64]`.
  The voter sets are bitmasks and `current` is never empty; `initial` is
  the group's first `initial` ids, its configuration before any config
  entry; `leader_term` is the term this node leads, or 0. Raft owes one
  at boot, after loading its metadata, on every configuration change and
  on taking office, and writes no WAL entry while one is owed, so the
  durability ledger tallies each entry's acks under the configuration
  ahead of it. When `leader_term` rises the ledger forgets the other
  replicas' fsyncs: the entries they covered may have been replaced
  under another leader. The ledger refuses one whose `initial`
  differs from durability's own `voter_count`.

- `MSG_MEMBERSHIP_STATE` (0x77), on `consensus.leader_state` beside the
  leader hint, 37 bytes:
  `[partition_id:u16][leader:u8 (0xFF = unknown)][term:u64][membership:24][caught_up:u8][durability_mode:u8]`.
  It is state, not an event: each record is complete and replaces the last
  one for its partition. Every hosted group sends one at boot, when its
  leader or term changes, when a configuration commits, and when a learner
  catches up or falls behind (at most every 100 ms for that alone). A
  consumer derives its quorum from the sets rather than from parameters of
  its own. `caught_up` is the learners an `ADD_VOTER` would be taken for
  now, and only the leader fills it in. `durability_mode` is what the
  group commits under. Read it with `decode_membership_state`, and skip the
  other message types on the port.

### Routing and session registry

`MSG_PLACEMENT_UPDATE` (0x80); `MSG_SR_REQUEST` (0x90) and
`MSG_SR_REPLY` (0x91), the replicated session-registry boundary of
`modules/app/session_directory` — a reply is sent only after the
command is quorum-committed and applied; `MSG_TR_REQUEST` (0x92) /
`MSG_TR_REPLY` (0x93), `MSG_VB_REQUEST` (0x94) / `MSG_VB_REPLY`
(0x95), `MSG_FO_REQUEST` (0x96) / `MSG_FO_REPLY` (0x97),
`MSG_RG_REQUEST` (0x98) / `MSG_RG_REPLY` (0x99), `MSG_OP_REQUEST`
(0x9A) / `MSG_OP_REPLY` (0x9B), `MSG_AT_REQUEST` (0x9C) / `MSG_AT_REPLY`
(0x9D) and `MSG_RS_REQUEST` (0x9E) / `MSG_RS_REPLY` (0x9F), the same
boundary for the directory's transport, VIP, failover-operation, region,
operation, attachment and reservation namespaces (`[request_id:u64
LE][command body]` / `[request_id:u64 LE][reply]`, see
`architecture/session_directory.md`); `MSG_DIR_OUT_OF_SCOPE` (0xA0,
`[request_id:u64 LE][request msg:u8][reason:u8]`), a request refused
before it is proposed — by a directory of the other tier, or by a
`directory_front` — and sent at once; `MSG_DIR_NOT_LEADER` (0x8F,
`[request_id:u64 LE][request msg:u8][leader:u8]`, `0xFF` none known), a
request whose proposal consensus refused `NOT_LEADER`, so it was never
appended; `MSG_PLACEMENT_EPOCH_EVENT`
(0xD5, `[kpg_id:u16][new_epoch:u32][reason:u8]`);
`MSG_COMPACTION_FLOOR` (0xE1, `[kpg_id:u16][floor_revision:u64]`;
`u64::MAX` releases the kpg's floor, and a publisher re-sends each floor
every `floor_republish_ms`, see [modules.md](modules.md));
`MSG_CLIENT_FRAME` (0xEA, `[conn_id:u16 LE][raw client bytes]`, the
multiplexed cleartext client lane — the conn id is peer_router's
slot index, `wire::ConnId`); `MSG_CONN_CLOSED` (0xEB,
`[conn_id:u16 LE]`); `MSG_CONN_CLOSE_REQUEST` (0xEC,
`[conn_id:u16 LE]`); `MSG_CLIENT_PEER` (0xED, `[conn_id:u16 LE]
[family:u8][addr:16][port:u16 LE]`, a client connection's peer ahead of
its first client frame, under `peer_router`'s `forward_peer: 1`; never
for a replica link); `MSG_CLIENT_HORIZON` (0xEE, `[conn_id:u16 LE]
[bytes_through:u64 LE]`, how much of a client connection's output the
transport's standby holds, under the same param and rule);
`MSG_CLIENT_DELIVERED` (0xEF, `[conn_id:u16 LE][consumer_cursor:u64 LE]
[in_bytes:u64 LE]`, on `client_resp` in order with the client's
responses: its deliveries through `in_bytes` are consumed, relayed
unchanged to the transport as `CMD_DELIVERED`, under the same param and
rule); `MSG_CLIENT_RESUMED`
(0xF0, `[conn_id:u16 LE][consumer_cursor:u64 LE][in_bytes:u64 LE]
[out_bytes:u64 LE]`, a connection a takeover resumed here — the last
cursor and consumed count its predecessor's `MSG_CLIENT_DELIVERED`
carried, and its output horizon — after its
`MSG_CLIENT_PEER` and ahead of its frames, under the same param and
rule).

## Log entries

A log entry's body is opaque: clustor delivers it as it was proposed. A
partition's log also carries clustor's own entries, and every module that
reads it sees them all. They are told apart by how a body begins:

- Every entry of clustor's begins `[0xFF][kind:u8]`
  (`wire::RecordKind`), except the empty one a leader opens its term with.
- Nothing else may begin `0xFF`.

> **The rule for an application.** Never begin a command with `0xFF`. Skip
> committed entries that do, and empty ones.

No UTF-8 text begins `0xFF`. A raw binary body may: a JPEG does, and so does
little-endian UTF-16 text with a byte-order mark. One submitted as it is, to
`POST /propose` say, is refused. Put a tag of your own in front of it.

| Kind | Name | Written by | After the two bytes |
|---|---|---|---|
| 0x01 | `Admin` | `consensus` | `[command_id:u32 LE][op_code:u8][op_body...]`, applied on every replica as it commits. The id's top byte is the replica that was asked, which alone answers |
| 0x02 | `ConfigChange` | `consensus` | `[op_code:u8 (1 = C_old,new, 2 = C_new, 3 = learners, 4 = forced)][count:u8][replica ids...]`, and for a forced one `[cluster_epoch:u32 LE]` |
| 0x03 | `Timing` | the leader's `session_directory` | `[op:u8 (1 = TimeAdvance, 2 = TimeDrain)][time_ms:u64 LE]` |
| 0x04 | `TenantQuota` | `control_plane` | `[tenant_id:u32 LE][max_rate:u32 LE]` |
| 0x05 | `ShardMap` | `control_plane` | `[shard_id:u32 LE][prg:u16 LE]` |
| 0x06 | `Migration` | `control_plane` | a migration's phase record |
| 0x07 | `RoutingEpoch` | `control_plane` | `[epoch:u32 LE]`, then optionally `[prg_count:u16 LE]` and the node serving each |
| 0x08 | `TokenCheck` | `session_directory` | nothing: a token check's barrier |
| 0x09–0x10 | `Session` `Transport` `Vip` `Failover` `Region` `Operation` `Attachment` `Reservation` | `session_directory` | a command of that registry |

**Who may propose what.** Each is refused where it enters, so nothing it says
reaches the log:

| Entrance | Refused | Answer |
|---|---|---|
| A client's bytes: the gateway's wire clients, `client_requests` and `proposals`; `POST /propose`; `ADMIN_OP_PROPOSE` | any body beginning `0xFF` | `CLIENT_REJECT_RESERVED`; HTTP 400; `ADMIN_STATUS_REJECTED` |
| `consensus`'s proposal ports, on the leader or a follower, and forwarded proposals | `Admin` and `ConfigChange`, which only `consensus` writes | `CLIENT_REJECT_RESERVED`, or dropped when untagged. Counted either way (`raft_proposals_reserved`) |

The body is what counts, past any correlation id or shard id in front of it.
Modules of one graph are trusted not to pose as each other, so a module that
passes outside bytes to `consensus` itself, rather than through the gateway,
checks them with `wire::is_reserved`.

Applications that share a partition agree on tags among themselves. One
prefix is defined here for proposers and state machines to agree on, and
clustor never reads it:

| Prefix | Proposed by | Record |
|---|---|---|
| `IDK1` (`dedup_core::IDEMPOTENCY_CMD_MAGIC`) | an application's `proposer_core::Outbox` | `[proposer_id:u64 LE][seq:u64 LE][command]`; `(0, 0)` with no command opens a session. Judged by the application's `dedup_core::Dedup` (see [proposal correlation](../guides/proposal_correlation.md#delivery-contract)) |

## WAL frames

Entries are stored in the frames [formats.md](formats.md#wal-segments)
specifies. A body is at most `MAX_ENTRY_BODY` = 2048 bytes, one
proposal, which is what every proposal-carrying buffer in the graph
sizes against.
